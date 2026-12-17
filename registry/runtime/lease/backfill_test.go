package lease

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

const backfillChange = "ST-CHG-01"

// observations records the schema backfill observations, as the probe recorder does.
type observations struct {
	mu        sync.Mutex
	rows      int64
	failed    int64
	groups    int64
	completed int
	stalled   []time.Time
	changes   []string
	onRows    func(batch int)
	batches   int
	throttled []string
	// onThrottle runs after each throttle with its count.
	onThrottle func(n int)
}

func (o *observations) BackfillRows(change string, rows int64) {
	o.mu.Lock()
	o.rows += rows
	o.changes = append(o.changes, change)
	o.batches++
	batch, on := o.batches, o.onRows
	o.mu.Unlock()
	if on != nil {
		on(batch)
	}
}

func (o *observations) BackfillFailedRows(change string, rows int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.failed += rows
	o.changes = append(o.changes, change)
}

func (o *observations) BackfillDuplicateGroups(change string, groups int64) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.groups += groups
	o.changes = append(o.changes, change)
}

func (o *observations) BackfillCompleted(change string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.completed++
	o.changes = append(o.changes, change)
}

func (o *observations) BackfillStalled(change string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stalled = append(o.stalled, time.Now())
	o.changes = append(o.changes, change)
}

func (o *observations) BackfillThrottled(change, reason string) {
	o.mu.Lock()
	o.throttled = append(o.throttled, reason)
	o.changes = append(o.changes, change)
	n, on := len(o.throttled), o.onThrottle
	o.mu.Unlock()
	if on != nil {
		on(n)
	}
}

func (o *observations) throttledReasons() []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]string(nil), o.throttled...)
}

func (o *observations) stalls() []time.Time {
	o.mu.Lock()
	defer o.mu.Unlock()
	return append([]time.Time(nil), o.stalled...)
}

// call is one call of the test step: the key it started after and the keys it wrote.
type call struct {
	after   sql.NullString
	written []int64
	err     error
}

// items is the table of a retype from text to bigint: old is the old column, new_value the new one. The step is
// the stand-in for the generated step: it reads the rows after the key whose new value is unset, in key order,
// converts old, and gives the fill value to a row that does not convert when the declaration has one.
type items struct {
	d    *database
	fill *int64

	mu    sync.Mutex
	calls []call
	gate  func(n int)
}

func newItems(t *testing.T, d *database, rows int, bad ...int64) *items {
	t.Helper()
	d.exec(t, "CREATE TABLE items (id bigint PRIMARY KEY, old text NOT NULL, new_value bigint)")
	d.exec(t, "INSERT INTO items (id, old) SELECT n, n::text FROM generate_series(1, $1) AS n", rows)
	for _, id := range bad {
		d.exec(t, "UPDATE items SET old='not a number' WHERE id=$1", id)
	}
	d.exec(t, "INSERT INTO stego_schema.backfills (change_id) VALUES ($1)", backfillChange)
	return &items{d: d}
}

func (it *items) step(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
	var after sql.NullString
	var arg any
	if key != nil {
		after = sql.NullString{String: key.Value, Valid: true}
		arg = key.Args()[0]
	}
	it.mu.Lock()
	n := len(it.calls)
	it.calls = append(it.calls, call{after: after})
	gate := it.gate
	it.mu.Unlock()
	if gate != nil {
		gate(n)
	}
	result, written, err := it.move(ctx, tx, arg, limit)
	it.mu.Lock()
	it.calls[n].written, it.calls[n].err = written, err
	it.mu.Unlock()
	return result, err
}

func (it *items) move(ctx context.Context, tx *sql.Tx, after any, limit int) (Batch, []int64, error) {
	rows, err := tx.QueryContext(ctx, "SELECT id, old FROM items WHERE ($1::bigint IS NULL OR id > $1::bigint) AND new_value IS NULL ORDER BY id LIMIT $2 FOR UPDATE", after, limit)
	if err != nil {
		return Batch{}, nil, err
	}
	type row struct {
		id  int64
		old string
	}
	var picked []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.old); err != nil {
			rows.Close()
			return Batch{}, nil, err
		}
		picked = append(picked, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return Batch{}, nil, err
	}
	var result Batch
	var written []int64
	for _, r := range picked {
		result.Read++
		result.LastKey = IntegerKey(r.id)
		value, err := strconv.ParseInt(r.old, 10, 64)
		if err != nil {
			if it.fill == nil {
				result.Failed++
				continue
			}
			value = *it.fill
		}
		if _, err := tx.ExecContext(ctx, "UPDATE items SET new_value=$1 WHERE id=$2", value, r.id); err != nil {
			return Batch{}, nil, err
		}
		result.Moved++
		written = append(written, r.id)
	}
	return result, written, nil
}

func (it *items) allCalls() []call {
	it.mu.Lock()
	defer it.mu.Unlock()
	return append([]call(nil), it.calls...)
}

// row is the checkpoint row of the change as the second session reads it.
type row struct {
	lastKey    sql.NullString
	keyType    sql.NullString
	stored     []byte
	moved      int64
	failed     int64
	fillDigest string
	token      int64
	completed  sql.NullTime
}

func checkpointRow(t *testing.T, d *database) row {
	t.Helper()
	var r row
	var stored []byte
	err := d.other.QueryRowContext(context.Background(), "SELECT last_key, last_key_type, rows_moved, failed_rows, fill_digest, token, completed_at FROM stego_schema.backfills WHERE change_id=$1", backfillChange).
		Scan(&stored, &r.keyType, &r.moved, &r.failed, &r.fillDigest, &r.token, &r.completed)
	if err != nil {
		t.Fatal(err)
	}
	r.stored = stored
	r.lastKey = sql.NullString{String: string(stored), Valid: stored != nil}
	return r
}

func newBackfill(t *testing.T, it *items, settings BackfillSettings) *Backfill {
	t.Helper()
	if settings.Key == "" {
		settings.Key = KeyInteger
	}
	b, err := NewBackfill(backfillChange, it.step, settings)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func heldLease(t *testing.T, d *database, holder string, settings Settings) *Held {
	t.Helper()
	if err := Declare(context.Background(), d.db, "stego.backfill."+backfillChange); err != nil {
		t.Fatal(err)
	}
	return acquire(t, newClient(t, d.db, "stego.backfill."+backfillChange, holder, settings))
}

func TestBackfillCheckpoint(t *testing.T) {
	t.Run("ST-SUP-RP09-LC03-T04 A backfill batch of a holder whose lease was taken writes nothing", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		ctx := context.Background()
		a := heldLease(t, d, "a", Settings{})
		// B takes the lease before it writes its first checkpoint; the checkpoint row still holds no higher token.
		d.expire(t, "stego.backfill."+backfillChange)
		b := acquire(t, newClient(t, d.db, "stego.backfill."+backfillChange, "b", Settings{}))
		err := newBackfill(t, it, BackfillSettings{BatchSize: 100}).Run(ctx, d.db, a)
		if !errors.Is(err, ErrFenced) {
			t.Fatalf("the backfill of A gave %v, want ErrFenced", err)
		}
		if calls := it.allCalls(); len(calls) != 0 {
			t.Fatalf("the step of A ran %d times, want none", len(calls))
		}
		var moved int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM items WHERE new_value IS NOT NULL").Scan(&moved); err != nil || moved != 0 {
			t.Fatalf("%d rows hold the new value (%v), want none", moved, err)
		}
		if got := checkpointRow(t, d); got.token != 0 || got.lastKey.Valid {
			t.Fatalf("the checkpoint row is %+v, want it unchanged", got)
		}
		if err := newBackfill(t, it, BackfillSettings{BatchSize: 100}).Run(ctx, d.db, b); err != nil {
			t.Fatalf("the backfill of B gave %v", err)
		}
		if got := checkpointRow(t, d); got.token != b.Token() || got.moved != 250 || !got.completed.Valid {
			t.Fatalf("after B the checkpoint row is %+v, want B's token, 250 rows and complete", got)
		}
	})

	// The batch locks the lease row only after its step (ST-SUP-RP09-LC12-T01), so another holder can take the lease
	// while the step runs. Each commit after a step is fenced: with a checkpoint to write, and with none, as when the
	// step reads no row and the change has a completeness CHECK to validate.
	takeover := func(t *testing.T, d *database) {
		d.expire(t, "stego.backfill."+backfillChange)
		acquire(t, newClient(t, d.db, "stego.backfill."+backfillChange, "b", Settings{}))
	}
	moved := func(t *testing.T, d *database) int {
		var n int
		if err := d.other.QueryRowContext(context.Background(), "SELECT count(*) FROM items WHERE new_value IS NOT NULL").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	t.Run("ST-SUP-RP09-LC03-T04 A backfill batch of a holder whose lease was taken writes nothing: lease taken during a step that moves rows", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		it.gate = func(n int) {
			if n == 0 {
				takeover(t, d)
			}
		}
		a := heldLease(t, d, "a", Settings{})
		err := newBackfill(t, it, BackfillSettings{BatchSize: 100}).Run(context.Background(), d.db, a)
		if !errors.Is(err, ErrFenced) {
			t.Fatalf("the backfill of A gave %v, want ErrFenced", err)
		}
		if calls := it.allCalls(); len(calls) != 1 || len(calls[0].written) != 100 {
			t.Fatalf("the step of A ran %d times, want once with 100 rows written in its transaction", len(calls))
		}
		if n := moved(t, d); n != 0 {
			t.Fatalf("%d rows hold the new value, want none: the step's writes roll back", n)
		}
		if got := checkpointRow(t, d); got.token != 0 || got.lastKey.Valid || got.moved != 0 {
			t.Fatalf("the checkpoint row is %+v, want it unchanged", got)
		}
	})
	t.Run("ST-SUP-RP09-LC03-T04 A backfill batch of a holder whose lease was taken writes nothing: lease taken during a step that reads no row", func(t *testing.T) {
		d := openDatabase(t)
		newItems(t, d, 10)
		settings := withCompleteCheck(t, d, BackfillSettings{Key: KeyInteger, BatchSize: 100})
		var runs int
		// A step that reads no row and still writes one, so the batch writes no checkpoint and validates the CHECK.
		step := func(ctx context.Context, tx *sql.Tx, _ *Key, _ int) (Batch, error) {
			runs++
			takeover(t, d)
			if _, err := tx.ExecContext(ctx, "UPDATE items SET new_value = 1 WHERE id = 1"); err != nil {
				return Batch{}, err
			}
			return Batch{}, nil
		}
		b, err := NewBackfill(backfillChange, step, settings)
		if err != nil {
			t.Fatal(err)
		}
		err = b.Run(context.Background(), d.db, heldLease(t, d, "a", Settings{}))
		if !errors.Is(err, ErrFenced) {
			t.Fatalf("the backfill of A gave %v, want ErrFenced", err)
		}
		if runs != 1 {
			t.Fatalf("the step of A ran %d times, want once", runs)
		}
		if n := moved(t, d); n != 0 {
			t.Fatalf("%d rows hold the new value, want none: the step's write rolls back", n)
		}
		if got := checkpointRow(t, d); got.token != 0 || got.lastKey.Valid || got.completed.Valid {
			t.Fatalf("the checkpoint row is %+v, want it unchanged", got)
		}
	})

	t.Run("ST-SUP-RP09-LC07-T01 A checkpoint write with a lower token than the row's fails as fenced and changes nothing", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		ctx := context.Background()
		a := heldLease(t, d, "a", Settings{})

		// A commits one batch. Then a newer holder's checkpoint gives the row a higher token, while the lease row still
		// holds A, so the lease fence of the batch (ST-SUP-RP09-LC03-T04) and the lease check of the function
		// (ST-SUP-RP09-LC07-T02) do not stop A, and the token comparison is the only guard. The lease of the change is
		// bound to its name, so two holders cannot hold two lease rows of one change (recheck of PR #291).
		aObserved := &observations{onRows: func(batch int) {
			if batch == 1 {
				d.exec(t, "UPDATE stego_schema.backfills SET token = 1000 WHERE change_id = $1", backfillChange)
			}
		}}
		aBackfill := newBackfill(t, it, BackfillSettings{BatchSize: 100, Observer: aObserved})
		if err := aBackfill.Run(ctx, d.db, a); !errors.Is(err, ErrFenced) {
			t.Fatalf("the batch of A gave %v, want ErrFenced", err)
		}
		got := checkpointRow(t, d)
		if got.token != 1000 || got.moved != 100 {
			t.Fatalf("the row holds token %d with %d rows moved, want the newer 1000 with A's first 100", got.token, got.moved)
		}
		var moved int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM items WHERE new_value IS NOT NULL").Scan(&moved); err != nil || moved != 100 {
			t.Fatalf("%d rows hold the new value (%v), want 100: A's second batch rolled back", moved, err)
		}
	})
}

// waitForLockWait waits until a session of the test database waits on a lock.
func waitForLockWait(t *testing.T, d *database) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var waiting int
		err := d.other.QueryRowContext(context.Background(), "SELECT count(*) FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock'").Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("no session waits on the row lock")
}

func TestBackfillProgress(t *testing.T) {
	t.Run("ST-SUP-RP09-LC08-T01 Backfill progress is recorded as counts with no row value", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250, 17, 101, 230)
		observed := &observations{}
		b := newBackfill(t, it, BackfillSettings{Observer: observed})
		if err := b.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if observed.rows != 247 || observed.failed != 3 || observed.completed != 1 {
			t.Fatalf("the counts are rows %d, failed rows %d, completed %d, want 247, 3 and 1", observed.rows, observed.failed, observed.completed)
		}
		for _, change := range observed.changes {
			if change != backfillChange {
				t.Fatalf("an emission carries %q, want only the change ID", change)
			}
		}
	})
}

// keyedStep is a stand-in for a generated step that orders by the key alone, with no filter on the new value, so
// that only the checkpoint key keeps a row from being moved twice. It records the order of the moves.
type keyedStep struct {
	mu    sync.Mutex
	moved []string
}

func (k *keyedStep) record(row string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.moved = append(k.moved, row)
}

func (k *keyedStep) all() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.moved...)
}

func newKeyedBackfill(t *testing.T, step Step, settings BackfillSettings) *Backfill {
	t.Helper()
	b, err := NewBackfill(backfillChange, step, settings)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestBackfillKeyTypes(t *testing.T) {
	t.Run("ST-SUP-RP09-LC09-T02 An integer checkpoint compares as an integer", func(t *testing.T) {
		d := openDatabase(t)
		ctx := context.Background()
		d.exec(t, "CREATE TABLE numbers (id bigint PRIMARY KEY, moves int NOT NULL DEFAULT 0)")
		d.exec(t, "INSERT INTO numbers (id) SELECT generate_series(1, 20)")
		d.exec(t, "INSERT INTO stego_schema.backfills (change_id) VALUES ($1)", backfillChange)
		k := &keyedStep{}
		step := func(ctx context.Context, tx *sql.Tx, after *Key, limit int) (Batch, error) {
			var arg any
			if after != nil {
				arg = after.Args()[0]
			}
			rows, err := tx.QueryContext(ctx, "UPDATE numbers SET moves=moves+1 WHERE id IN (SELECT id FROM numbers WHERE ($1::bigint IS NULL OR id > $1::bigint) ORDER BY id LIMIT $2 FOR UPDATE) RETURNING id", arg, limit)
			if err != nil {
				return Batch{}, err
			}
			var ids []int64
			for rows.Next() {
				var id int64
				if err := rows.Scan(&id); err != nil {
					rows.Close()
					return Batch{}, err
				}
				ids = append(ids, id)
			}
			rows.Close()
			slices.Sort(ids)
			var batch Batch
			for _, id := range ids {
				k.record(strconv.FormatInt(id, 10))
				batch.Read++
				batch.Moved++
				batch.LastKey = IntegerKey(id)
			}
			return batch, rows.Err()
		}
		var checkpoints []string
		observed := &observations{}
		observed.onRows = func(int) {
			r := checkpointRow(t, d)
			checkpoints = append(checkpoints, r.keyType.String+":"+r.lastKey.String)
		}
		b := newKeyedBackfill(t, step, BackfillSettings{Key: KeyInteger, BatchSize: 9, Observer: observed})
		// A key that compares wrong moves the same rows again and again; the bound ends such a run.
		bounded, cancel := context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
		if err := b.Run(bounded, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if fmt.Sprint(checkpoints) != "[integer:9 integer:18 integer:20]" {
			t.Fatalf("the checkpoints are %v, want 9, 18 and 20 stored as integers", checkpoints)
		}
		var wrong int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM numbers WHERE moves <> 1").Scan(&wrong); err != nil || wrong != 0 {
			t.Fatalf("%d rows were not moved exactly once (%v)", wrong, err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 20 || observed.completed != 1 {
			t.Fatalf("the change is complete %v with %d rows moved, want complete after key 20 with 20", got.completed.Valid, got.moved)
		}
	})

	t.Run("ST-SUP-RP09-LC09-T03 A composite checkpoint resumes between two rows of one leading part", func(t *testing.T) {
		d := openDatabase(t)
		d.exec(t, "CREATE TABLE pairs (a integer NOT NULL, b text NOT NULL, moves int NOT NULL DEFAULT 0, PRIMARY KEY (a, b))")
		d.exec(t, "INSERT INTO pairs (a, b) VALUES (1, 'x'), (1, 'y'), (2, 'a'), (2, 'b'), (2, 'c'), (3, 'a'), (3, 'b')")
		d.exec(t, "INSERT INTO stego_schema.backfills (change_id) VALUES ($1)", backfillChange)
		k := &keyedStep{}
		step := func(ctx context.Context, tx *sql.Tx, after *Key, limit int) (Batch, error) {
			query := "SELECT a, b FROM pairs ORDER BY a, b LIMIT $1 FOR UPDATE"
			args := []any{limit}
			if after != nil {
				query = "SELECT a, b FROM pairs WHERE (a, b) > ($2::integer, $3::text) ORDER BY a, b LIMIT $1 FOR UPDATE"
				args = append(args, after.Args()...)
			}
			rows, err := tx.QueryContext(ctx, query, args...)
			if err != nil {
				return Batch{}, err
			}
			type pair struct {
				a int64
				b string
			}
			var picked []pair
			for rows.Next() {
				var p pair
				if err := rows.Scan(&p.a, &p.b); err != nil {
					rows.Close()
					return Batch{}, err
				}
				picked = append(picked, p)
			}
			rows.Close()
			if err := rows.Err(); err != nil {
				return Batch{}, err
			}
			var batch Batch
			for _, p := range picked {
				if _, err := tx.ExecContext(ctx, "UPDATE pairs SET moves=moves+1 WHERE a=$1 AND b=$2", p.a, p.b); err != nil {
					return Batch{}, err
				}
				k.record(fmt.Sprintf("%d%s", p.a, p.b))
				batch.Read++
				batch.Moved++
				batch.LastKey = CompositeKey(IntegerKey(p.a), TextKey(p.b))
			}
			return batch, nil
		}
		settings := BackfillSettings{Key: KeyComposite, KeyParts: []KeyType{KeyInteger, KeyText}, BatchSize: 3}
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		first := settings
		first.Observer = &observations{onRows: func(int) { stop() }}
		if err := newKeyedBackfill(t, step, first).Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); !errors.Is(err, context.Canceled) {
			t.Fatalf("the first runner gave %v, want its stop after one batch", err)
		}
		got := checkpointRow(t, d)
		part := func(field string) []byte {
			return append(binary.BigEndian.AppendUint32(nil, uint32(len(field))), field...)
		}
		var want []byte
		for _, field := range []string{"integer", "2", "text", "a"} {
			want = append(want, part(field)...)
		}
		if got.keyType.String != "composite" || !bytes.Equal(got.stored, want) {
			t.Fatalf("the checkpoint is %q of type %q, want the two typed, length-prefixed parts %q", got.stored, got.keyType.String, want)
		}
		bounded, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if err := newKeyedBackfill(t, step, settings).Run(bounded, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if moved := fmt.Sprint(k.all()); moved != "[1x 1y 2a 2b 2c 3a 3b]" {
			t.Fatalf("the rows moved in the order %s, want each once in (a, b) order", moved)
		}
		var wrong int
		if err := d.other.QueryRowContext(context.Background(), "SELECT count(*) FROM pairs WHERE moves <> 1").Scan(&wrong); err != nil || wrong != 0 {
			t.Fatalf("%d rows were not moved exactly once (%v)", wrong, err)
		}
	})
}

func TestBackfillBatch(t *testing.T) {
	t.Run("ST-SUP-RP09-LC09-T01 A batch is bounded, in key order, and times out on a lock with the checkpoint unchanged", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		ctx := context.Background()
		lock, err := d.other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback() }()
		var lockedCheckpoint row
		observed := &observations{onRows: func(batch int) {
			if batch == 1 {
				if _, err := lock.ExecContext(ctx, "SELECT id FROM items WHERE id=150 FOR UPDATE"); err != nil {
					t.Error(err)
				}
			}
		}}
		it.gate = func(n int) {
			if n == 2 {
				// The second batch met the lock and timed out; the third runs after the lock is gone.
				lockedCheckpoint = checkpointRow(t, d)
				_ = lock.Rollback()
			}
		}
		b := newBackfill(t, it, BackfillSettings{BatchSize: 100, LockTimeout: 300 * time.Millisecond, Observer: observed})
		d.rec.reset()
		if err := b.Run(ctx, d.db, heldLease(t, d, "h1", Settings{Retry: 50 * time.Millisecond})); err != nil {
			t.Fatal(err)
		}
		calls := it.allCalls()
		if len(calls) < 3 {
			t.Fatalf("the step ran %d times, want the lock timeout and a retry", len(calls))
		}
		var pgErr *pgconn.PgError
		if !errors.As(calls[1].err, &pgErr) || pgErr.Code != "55P03" {
			t.Fatalf("the batch that met the lock gave %v, want the lock timeout 55P03", calls[1].err)
		}
		if lockedCheckpoint.lastKey.String != "100" || lockedCheckpoint.moved != 100 {
			t.Fatalf("after the lock timeout the checkpoint is %v with %d moved, want 100 and 100 unchanged", lockedCheckpoint.lastKey, lockedCheckpoint.moved)
		}
		var last int64
		for i, c := range calls {
			if len(c.written) > 100 {
				t.Fatalf("batch %d moved %d rows, more than 100", i, len(c.written))
			}
			if c.err != nil {
				continue
			}
			for _, id := range c.written {
				if id <= last {
					t.Fatalf("batch %d wrote %d after %d, not in key order", i, id, last)
				}
				last = id
			}
		}
		checkpointInTransaction(t, d.rec.all())
	})
}

// checkpointInTransaction checks that each transaction of the backfill that moved rows and committed wrote the
// checkpoint between its begin and its commit, on its own connection.
func checkpointInTransaction(t *testing.T, statements []statement) {
	t.Helper()
	type transaction struct{ moved, checkpoint bool }
	open := make(map[any]*transaction)
	committed := 0
	for _, s := range statements {
		text := strings.ToLower(strings.TrimSpace(s.sql))
		switch {
		case strings.HasPrefix(text, "begin"):
			open[s.conn] = &transaction{}
		case strings.HasPrefix(text, "update items"):
			if tx := open[s.conn]; tx != nil {
				tx.moved = true
			}
		case strings.HasPrefix(text, "select stego_schema.backfill_checkpoint("):
			if tx := open[s.conn]; tx != nil {
				tx.checkpoint = true
			}
		case text == "commit":
			tx := open[s.conn]
			if tx != nil && tx.moved {
				committed++
				if !tx.checkpoint {
					t.Fatal("a batch committed rows with no checkpoint in its transaction")
				}
			}
			delete(open, s.conn)
		case text == "rollback":
			delete(open, s.conn)
		}
	}
	if committed != 3 {
		t.Fatalf("%d batches committed rows, want 3", committed)
	}
}

func TestBackfillResumes(t *testing.T) {
	t.Run("ST-SUP-RP09-LC10-T01 A new runner starts after the checkpoint and marks the change complete", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		first := newBackfill(t, it, BackfillSettings{BatchSize: 100, Observer: &observations{onRows: func(batch int) {
			if batch == 2 {
				stop()
			}
		}}})
		if err := first.Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); !errors.Is(err, context.Canceled) {
			t.Fatalf("the first runner gave %v, want its stop", err)
		}
		if err := first.Flush(context.Background()); !errors.Is(err, ErrNotFlushed) {
			t.Fatalf("the flush of a runner that ended with no flush gave %v, want ErrNotFlushed", err)
		}
		if got := checkpointRow(t, d); got.lastKey.String != "200" || got.completed.Valid {
			t.Fatalf("after two batches the checkpoint is %v, complete %v, want 200 and not complete", got.lastKey, got.completed.Valid)
		}
		started := len(it.allCalls())
		lastBatch := time.Now()
		d.expire(t, "stego.backfill."+backfillChange)
		second := newBackfill(t, it, BackfillSettings{BatchSize: 100})
		if err := second.Run(context.Background(), d.db, heldLease(t, d, "h2", Settings{})); err != nil {
			t.Fatal(err)
		}
		calls := it.allCalls()[started:]
		if len(calls) == 0 || calls[0].after.String != "200" {
			t.Fatalf("the new runner started after %v, want 200", calls)
		}
		got := checkpointRow(t, d)
		if !got.completed.Valid || got.moved != 250 {
			t.Fatalf("the change is complete %v with %d rows moved, want complete with 250", got.completed.Valid, got.moved)
		}
		if got.completed.Time.Before(lastBatch.Add(-time.Second)) {
			t.Fatalf("the completed time %s is before the last batch at %s", got.completed.Time, lastBatch)
		}
	})
}

func TestBackfillRepair(t *testing.T) {
	t.Run("ST-SUP-RP09-LC11-T01 A new fill value passes again over the unset rows only", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250, 3, 120, 249)
		ctx := context.Background()
		if err := newBackfill(t, it, BackfillSettings{}).Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.failed != 3 {
			t.Fatalf("the first pass is complete %v with %d failed rows, want complete with 3", got.completed.Valid, got.failed)
		}
		fill := int64(-1)
		it.fill = &fill
		started := len(it.allCalls())
		var cleared row
		it.gate = func(n int) {
			if n == started {
				cleared = checkpointRow(t, d)
			}
		}
		const digest = "sha256:fill-minus-one"
		if err := newBackfill(t, it, BackfillSettings{FillDigest: digest}).Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if cleared.completed.Valid || cleared.lastKey.Valid || cleared.fillDigest != digest {
			t.Fatalf("before the repair pass the row is %+v, want no completed time, no key and the new digest", cleared)
		}
		var written []int64
		for _, c := range it.allCalls()[started:] {
			written = append(written, c.written...)
		}
		if fmt.Sprint(written) != "[3 120 249]" {
			t.Fatalf("the repair pass wrote %v, want only 3, 120 and 249", written)
		}
		var filled int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM items WHERE new_value=-1").Scan(&filled); err != nil || filled != 3 {
			t.Fatalf("%d rows hold the fill value (%v), want 3", filled, err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.fillDigest != digest {
			t.Fatalf("after the repair the row is %+v, want complete with the new digest", got)
		}
		// A declaration with no fill value starts no repair pass.
		started = len(it.allCalls())
		if err := newBackfill(t, it, BackfillSettings{}).Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if calls := it.allCalls()[started:]; len(calls) != 0 {
			t.Fatalf("a run with no fill value ran the step %d times, want none", len(calls))
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.fillDigest != digest {
			t.Fatalf("after a run with no fill value the row is %+v, want it unchanged", got)
		}
	})
}

func TestBackfillStall(t *testing.T) {
	t.Run("ST-SUP-RP09-LC12-T01 A stall emits schema.backfill.stalled once and keeps the backfill running", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 250)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		ttl := time.Second
		renew := 600 * time.Millisecond
		lock, err := d.other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback() }()
		var lastCommit time.Time
		var commitMu sync.Mutex
		locked := make(chan struct{})
		nextBatch := make(chan struct{})
		checked := make(chan struct{})
		observed := &observations{}
		observed.onRows = func(batch int) {
			commitMu.Lock()
			lastCommit = time.Now()
			commitMu.Unlock()
			if batch == 1 {
				if _, err := lock.ExecContext(ctx, "SELECT id FROM items WHERE id=101 FOR UPDATE"); err != nil {
					t.Error(err)
				}
				close(locked)
			}
			if batch == 2 {
				// The first batch after the stall committed: hold the next one until the test read readiness.
				close(nextBatch)
				<-checked
			}
		}
		b := newBackfill(t, it, BackfillSettings{BatchSize: 100, LockTimeout: 200 * time.Millisecond, Observer: observed})
		c := newClient(t, d.db, "stego.backfill."+backfillChange, "h1", Settings{TTL: ttl, Renew: renew, Retry: 100 * time.Millisecond})
		if err := Declare(ctx, d.db, c.Name()); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			result <- c.Hold(ctx, func(ctx context.Context, h *Held) error { return b.Run(ctx, d.db, h) })
		}()
		within(t, locked, "the first batch")
		commitMu.Lock()
		stallFrom := lastCommit
		commitMu.Unlock()
		for time.Since(stallFrom) < 4*ttl {
			select {
			case err := <-result:
				t.Fatalf("the holder stopped during the stall: %v", err)
			default:
			}
			time.Sleep(200 * time.Millisecond)
		}
		if !b.Stalled() {
			t.Fatal("the backfill is not stalled after four TTLs with no batch")
		}
		stalls := observed.stalls()
		if len(stalls) != 1 || stalls[0].Sub(stallFrom) > 3*ttl+renew+200*time.Millisecond {
			t.Fatalf("schema.backfill.stalled was emitted %d times (%v), want once within three TTLs and one renew interval", len(stalls), stalls)
		}
		_ = lock.Rollback()
		within(t, nextBatch, "the next batch")
		stalled := b.Stalled()
		close(checked)
		if stalled {
			t.Fatal("the backfill is still stalled after the next batch committed")
		}
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("the holder gave %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the backfill did not complete")
		}
		if !checkpointRow(t, d).completed.Valid {
			t.Fatal("the change is not complete")
		}
	})
	t.Run("ST-SUP-RP09-LC12-T01 A stall emits schema.backfill.stalled once and keeps the backfill running: a renew does not wait for a batch that waits on a row lock", func(t *testing.T) {
		// Proof run 49817233329 lost the lease during a stall: the batch held the lease row FOR SHARE while its step
		// waited on a row lock, and a renew, an UPDATE of that row, waited for the batch past the lease bound. Here the
		// lease and its renew run on a hand clock, so the test can renew with one second of lease left while the step
		// waits on the row lock with a lock timeout of 10 s; the batch's own bound (15 s) stays far.
		d := openDatabase(t)
		it := newItems(t, d, 10)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		lock, err := d.other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lock.Rollback() }()
		if _, err := lock.ExecContext(ctx, "SELECT id FROM items WHERE id=1 FOR UPDATE"); err != nil {
			t.Fatal(err)
		}
		clock := newFakeClock()
		name := "stego.backfill." + backfillChange
		b := newBackfill(t, it, BackfillSettings{BatchSize: 100, LockTimeout: 10 * time.Second})
		c := newClient(t, d.db, name, "h1", Settings{Clock: clock})
		if err := Declare(ctx, d.db, name); err != nil {
			t.Fatal(err)
		}
		result := make(chan error, 1)
		go func() {
			result <- c.Hold(ctx, func(ctx context.Context, h *Held) error { return b.Run(ctx, d.db, h) })
		}()
		waitForLockWait(t, d)
		// The renew timer of Hold and the stall watcher of Run wait on the clock.
		clock.waitWaiters(t, 2)
		_, before, _ := d.leaseRow(t, name)
		// The renew fires with 1 s of the 15 s lease left, so it must answer within 1 s.
		clock.Advance(14 * time.Second)
		deadline := time.Now().Add(10 * time.Second)
		for {
			if _, token, _ := d.leaseRow(t, name); token == before+1 {
				break
			}
			select {
			case err := <-result:
				t.Fatalf("the holder stopped while its batch waited on the row lock: %v", err)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatal("the renew did not commit within 10 s")
			}
			time.Sleep(20 * time.Millisecond)
		}
		// The batch still waits on the row lock: the renew passed it, it did not wait for its end.
		waitForLockWait(t, d)
		select {
		case err := <-result:
			t.Fatalf("the holder stopped after the renew: %v", err)
		default:
		}
		_ = lock.Rollback()
		select {
		case err := <-result:
			if err != nil {
				t.Fatalf("the holder gave %v", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the backfill did not complete")
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 || got.token != before+1 {
			t.Fatalf("the checkpoint row is %+v, want 10 rows moved, complete, with the renewed token %d", got, before+1)
		}
	})
	// Batch stego-2026-12-16-1116 stopped the holder in the first subtest: a batch started with less lease left than
	// its lock timeout, the server ended its session at the transaction timeout of Fence (25P04) while its step waited
	// on the row lock, and Run ended with ErrSession. Here the lease runs on a hand clock with a lease of 15 s, a renew
	// interval of 14 s and a retry period of 6 s, and the batches of 5 rows over 10 rows run on one session, as in the
	// migration job, so a session that the server or the deadline of the batch ends breaks every batch after it. After
	// the first batch a test session locks a row, and the clock moves, so the second batch starts with less lease left
	// than its lock timeout of 10 s. In the first case the step of the second batch waits on row 6 with 2 s of lease
	// left. In the second case the second batch starts with 6 s left, its step uses 4 s, and Fence then waits on the
	// lease row with 2 s left: the cap that inTx sets before the step (3 s) is longer than that, so only the cap that it
	// sets again before Fence ends the wait in time.
	for _, c := range []struct {
		name, busy string
		advance    time.Duration
		step       time.Duration
	}{
		{"a row that the step reads", "SELECT id FROM items WHERE id=6 FOR UPDATE", 13 * time.Second, 0},
		{"the lease row that Fence locks after a step that uses most of the lease", "SELECT name FROM leases WHERE name='stego.backfill." + backfillChange + "' FOR UPDATE", 9 * time.Second, 4 * time.Second},
	} {
		t.Run("ST-SUP-RP09-LC12-T01 A stall emits schema.backfill.stalled once and keeps the backfill running: a lock wait with less lease left than the lock timeout ends as a lock timeout, busy: "+c.name, func(t *testing.T) {
			d := openDatabase(t)
			it := newItems(t, d, 10)
			ctx, stop := context.WithCancel(context.Background())
			defer stop()
			lock, err := d.other.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = lock.Rollback() }()
			clock := newFakeClock()
			name := "stego.backfill." + backfillChange
			observed := &observations{onRows: func(batch int) {
				if batch == 1 {
					if _, err := lock.ExecContext(ctx, c.busy); err != nil {
						t.Error(err)
					}
					// No timer is due: the renew and the stall watcher wait 14 s.
					clock.Advance(c.advance)
				}
			}}
			// The step of the second batch (the second call; prepare runs no step) uses c.step of the real clock, on
			// which the deadline of the batch and its transaction timeout run.
			it.gate = func(n int) {
				if n == 1 {
					time.Sleep(c.step)
				}
			}
			b := newBackfill(t, it, BackfillSettings{BatchSize: 5, LockTimeout: 10 * time.Second, Observer: observed})
			cl := newClient(t, d.db, name, "h1", Settings{TTL: 15 * time.Second, Renew: 14 * time.Second, Retry: 6 * time.Second, Clock: clock})
			if err := Declare(ctx, d.db, name); err != nil {
				t.Fatal(err)
			}
			session, err := d.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = session.Close() }()
			result := make(chan error, 1)
			var holder atomic.Pointer[Held]
			go func() {
				result <- cl.Hold(ctx, func(ctx context.Context, h *Held) error {
					holder.Store(h)
					return b.Run(ctx, session, h)
				})
			}()
			// The second batch waits on the busy row with less lease left than its lock timeout. Its lock wait must end
			// before the lease's time left, as a lock timeout, and Run must wait for its retry: then the renew timer,
			// the stall watcher and the retry wait on the clock.
			deadline := time.Now().Add(20 * time.Second)
			for {
				select {
				case err := <-result:
					t.Fatalf("the holder stopped while its batch waited on the busy row with less lease left than the lock timeout: %v", err)
				default:
				}
				// A holder that stops releases the lease, and its release waits for the busy lease row: the holder's
				// cause tells the stop before Hold returns.
				if h := holder.Load(); h != nil && h.Err() != nil {
					t.Fatalf("the holder stopped while its batch waited on the busy row with less lease left than the lock timeout: %v", h.Err())
				}
				clock.mu.Lock()
				waiting := len(clock.waiters)
				clock.mu.Unlock()
				if waiting >= 3 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("Run does not wait for the retry of the batch within 20 s (%d timers wait on the clock)", waiting)
				}
				time.Sleep(10 * time.Millisecond)
			}
			if got := checkpointRow(t, d); got.moved != 5 {
				t.Fatalf("the checkpoint row is %+v, want the 5 rows of the first batch: the second batch rolled back", got)
			}
			_ = lock.Rollback()
			// The renew fires at 14 s, and the retry of the batch 6 s after the lock timeout, at 19 s or at 15 s, on the
			// same session.
			_, before, _ := d.leaseRow(t, name)
			clock.Advance(14*time.Second - c.advance)
			for deadline = time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				if _, token, _ := d.leaseRow(t, name); token == before+1 {
					break
				}
				if time.Now().After(deadline) {
					t.Fatal("the renew did not commit within 10 s")
				}
			}
			clock.waitWaiters(t, 3)
			clock.Advance(c.advance + 6*time.Second - 14*time.Second)
			select {
			case err := <-result:
				if err != nil {
					t.Fatalf("the holder gave %v", err)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the backfill did not complete")
			}
			if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 || got.token != before+1 {
				t.Fatalf("the checkpoint row is %+v, want 10 rows moved, complete, with the renewed token %d", got, before+1)
			}
		})
	}
	// Proof run 49893782399 (TestMigrateBackfillStall): the batch reads the lease row with no lock before its step, so a
	// renew can commit and return between that read and the comparison with the holder's token. The read then holds the
	// token before the renew, which is the holder's own. Here a tracer renews the lease right after that read.
	t.Run("ST-SUP-RP09-LC12-T01 A stall emits schema.backfill.stalled once and keeps the backfill running: a renew between the unlocked read of the lease row and its check does not fence the batch", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10)
		ctx := context.Background()
		held := heldLease(t, d, "h1", Settings{})
		before := held.Token()
		var once sync.Once
		renewed := make(chan error, 1)
		config, err := pgx.ParseConfig(d.dsn)
		if err != nil {
			t.Fatal(err)
		}
		config.Tracer = &leaseReads{after: func(int) {
			once.Do(func() { renewed <- held.Renew(ctx) })
		}}
		traced := stdlib.OpenDB(*config)
		defer func() { _ = traced.Close() }()
		if err := newBackfill(t, it, BackfillSettings{BatchSize: 100}).Run(ctx, traced, held); err != nil {
			t.Fatalf("the backfill gave %v, want it complete", err)
		}
		if err := within(t, renewed, "the renew"); err != nil {
			t.Fatalf("the renew gave %v", err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 || got.token != before+1 {
			t.Fatalf("the checkpoint row is %+v, want 10 rows moved, complete, with the renewed token %d", got, before+1)
		}
	})
	// The unlocked read accepts only the holder's own tokens from its token before the read on: another holder, a
	// token below that and a token above it with no renew running still fence the batch before its step. A tracer
	// changes the lease row right before the read of the first batch, after prepare, whose Fence would find it first.
	for _, c := range []struct{ name, change string }{
		{"another holder", "UPDATE leases SET holder='h2' WHERE name=$1"},
		{"a token below the holder's", "UPDATE leases SET token=token-1 WHERE name=$1"},
		{"a token above the holder's with no renew running", "UPDATE leases SET token=token+1 WHERE name=$1"},
	} {
		t.Run("ST-SUP-RP09-LC12-T01 A stall emits schema.backfill.stalled once and keeps the backfill running: the unlocked read of the lease row fences the batch on "+c.name, func(t *testing.T) {
			d := openDatabase(t)
			it := newItems(t, d, 10)
			held := heldLease(t, d, "h1", Settings{})
			config, err := pgx.ParseConfig(d.dsn)
			if err != nil {
				t.Fatal(err)
			}
			config.Tracer = &leaseReads{before: func(n int) {
				if n == 2 {
					d.exec(t, c.change, "stego.backfill."+backfillChange)
				}
			}}
			traced := stdlib.OpenDB(*config)
			defer func() { _ = traced.Close() }()
			err = newBackfill(t, it, BackfillSettings{BatchSize: 100}).Run(context.Background(), traced, held)
			if !errors.Is(err, ErrFenced) {
				t.Fatalf("the backfill gave %v, want ErrFenced", err)
			}
			if !errors.Is(held.Err(), ErrFenced) {
				t.Fatalf("the holder stopped with %v, want ErrFenced", held.Err())
			}
			if calls := it.allCalls(); len(calls) != 0 {
				t.Fatalf("the step ran %d times, want none", len(calls))
			}
			if got := checkpointRow(t, d); got.token != 0 || got.lastKey.Valid || got.moved != 0 {
				t.Fatalf("the checkpoint row is %+v, want it unchanged", got)
			}
		})
	}
}

// leaseReads is a tracer that counts the reads of the lease row with no lock (leaseRowStatement): it runs before with
// the number of the read before the read is sent, and after with it when the read ends, before its caller gets the
// row. Either may be nil.
type leaseReads struct {
	before, after func(n int)
	mu            sync.Mutex
	n             int
}

type leaseReadKey struct{}

func (l *leaseReads) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if data.SQL != leaseRowStatement {
		return ctx
	}
	l.mu.Lock()
	l.n++
	n := l.n
	l.mu.Unlock()
	if l.before != nil {
		l.before(n)
	}
	return context.WithValue(ctx, leaseReadKey{}, n)
}

func (l *leaseReads) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryEndData) {
	if n, ok := ctx.Value(leaseReadKey{}).(int); ok && data.Err == nil && l.after != nil {
		l.after(n)
	}
}

func TestBackfillThrottle(t *testing.T) {
	const id = "ST-SUP-RP09-LC09-T04 A backfill pauses between batches, halves a slow batch, waits for a lagging replica and bounds each statement"
	t.Run(id+": pause", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 30)
		var mu sync.Mutex
		var commits []time.Time
		b := newBackfill(t, it, BackfillSettings{BatchSize: 10, Pause: 300 * time.Millisecond, Observer: &observations{onRows: func(int) {
			mu.Lock()
			commits = append(commits, time.Now())
			mu.Unlock()
		}}})
		if err := b.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatal(err)
		}
		if len(commits) != 3 {
			t.Fatalf("%d batches committed, want 3", len(commits))
		}
		for i := 1; i < len(commits); i++ {
			if gap := commits[i].Sub(commits[i-1]); gap < 300*time.Millisecond {
				t.Fatalf("batch %d committed %s after the one before, less than the pause", i+1, gap)
			}
		}
	})
	t.Run(id+": target batch time", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 40)
		// The backfill reads the time of a batch on the process clock of the lease client. The clock is a hand clock
		// that only the step moves: 300 ms in each of the first two batches and nothing in the others, so a batch is slow
		// or fast by its step alone, never by the load of the runner.
		clock := newFakeClock()
		var limits []int
		slow := func(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
			limits = append(limits, limit)
			if len(limits) <= 2 {
				clock.Advance(300 * time.Millisecond)
			}
			return it.step(ctx, tx, key, limit)
		}
		observed := &observations{}
		b, err := NewBackfill(backfillChange, slow, BackfillSettings{Key: KeyInteger, BatchSize: 16, TargetBatchTime: 200 * time.Millisecond, Observer: observed})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{Clock: clock})); err != nil {
			t.Fatal(err)
		}
		if len(limits) < 4 || limits[0] != 16 || limits[1] != 8 || limits[2] != 4 || limits[3] != 8 {
			t.Fatalf("the batch sizes were %v, want 16, 8, 4 and then 8 after a fast batch", limits)
		}
		if got := observed.throttledReasons(); len(got) != 2 || got[0] != ThrottleBatchTime {
			t.Fatalf("schema.backfill.throttled was %v, want batch_time twice", got)
		}
	})
	t.Run(id+": maximum replica lag", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 20)
		lagging := "SELECT 5000::bigint"
		saved := replicaLagStatement
		replicaLagStatement = lagging
		defer func() { replicaLagStatement = saved }()
		observed := &observations{}
		var once sync.Once
		observed.onThrottle = func(n int) {
			if n == 3 {
				once.Do(func() { replicaLagStatement = "SELECT 10::bigint" })
			}
		}
		b := newBackfill(t, it, BackfillSettings{BatchSize: 10, MaxReplicaLag: time.Second, Observer: observed})
		if err := b.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{Retry: 50 * time.Millisecond})); err != nil {
			t.Fatal(err)
		}
		calls := it.allCalls()
		if got := observed.throttledReasons(); len(got) != 3 || got[0] != ThrottleReplicaLag {
			t.Fatalf("schema.backfill.throttled was %v, want replica_lag three times before the first batch", got)
		}
		if len(calls) != 3 || observed.rows != 20 {
			t.Fatalf("the step ran %d times and moved %d rows, want 3 runs and 20 rows after the lag dropped", len(calls), observed.rows)
		}
	})
	t.Run(id+": statement timeout", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10)
		var runs int
		hang := func(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
			runs++
			if runs == 1 {
				if _, err := tx.ExecContext(ctx, "SELECT pg_sleep(2)"); err != nil {
					return Batch{}, err
				}
			}
			return it.step(ctx, tx, key, limit)
		}
		var first error
		check := func(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
			b, err := hang(ctx, tx, key, limit)
			if runs == 1 {
				first = err
			}
			return b, err
		}
		b, err := NewBackfill(backfillChange, check, BackfillSettings{Key: KeyInteger, BatchSize: 10, StatementTimeout: 200 * time.Millisecond})
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{Retry: 50 * time.Millisecond})); err != nil {
			t.Fatal(err)
		}
		var pgErr *pgconn.PgError
		if !errors.As(first, &pgErr) || pgErr.Code != "57014" {
			t.Fatalf("the first batch gave %v, want the statement timeout 57014", first)
		}
		if r := checkpointRow(t, d); r.moved != 10 || !r.completed.Valid {
			t.Fatalf("the checkpoint moved %d rows, complete %v; want 10 and complete after the retry", r.moved, r.completed.Valid)
		}
	})
}

// completeCheck is the completeness CHECK of the items table, which the step adds NOT VALID: the new value is set
// wherever the old value is set (decision on ST-SUP-Q120 (c)).
const completeCheck = "items_new_value_complete"

func withCompleteCheck(t *testing.T, d *database, settings BackfillSettings) BackfillSettings {
	t.Helper()
	d.exec(t, "ALTER TABLE items ADD CONSTRAINT "+completeCheck+" CHECK ((new_value IS NOT NULL) OR (old IS NULL)) NOT VALID")
	settings.Validate, settings.Check = "ALTER TABLE public.items VALIDATE CONSTRAINT "+completeCheck, completeCheck
	return settings
}

func TestBackfillComplete(t *testing.T) {
	t.Run("ST-SUP-RP09-LC10-T02 A row left unset blocks completion, fails Run with a message that names the change, and the next Run completes after the row is fixed", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 50, 7)
		settings := withCompleteCheck(t, d, BackfillSettings{BatchSize: 20})
		observed := &observations{}
		settings.Observer = observed
		first := newBackfill(t, it, settings)
		err := first.Run(context.Background(), d.db, heldLease(t, d, "h1", Settings{}))
		if !errors.Is(err, ErrIncomplete) {
			t.Fatalf("Run with a row left unset gave %v, want ErrIncomplete", err)
		}
		for _, want := range []string{backfillChange, completeCheck} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error %q does not name %s", err, want)
			}
		}
		if strings.Contains(err.Error(), "not a number") {
			t.Errorf("the error %q holds a row value", err)
		}
		got := checkpointRow(t, d)
		if got.completed.Valid || got.lastKey.Valid {
			t.Fatalf("after the failed validation the checkpoint is %v, complete %v, want no key and not complete", got.lastKey, got.completed.Valid)
		}
		var validated bool
		if err := d.other.QueryRow("SELECT convalidated FROM pg_constraint WHERE conname = $1", completeCheck).Scan(&validated); err != nil || validated {
			t.Fatalf("the CHECK is validated %v (%v), want not validated", validated, err)
		}
		if observed.completed != 0 {
			t.Fatalf("the backfill emitted completion %d times, want none", observed.completed)
		}
		// The row is fixed: the declaration now gives a fill value, so the row moves. The next Run passes over the
		// rows again from the start.
		fill := int64(0)
		it.fill = &fill
		started := len(it.allCalls())
		d.expire(t, "stego.backfill."+backfillChange)
		second := newBackfill(t, it, settings)
		if err := second.Run(context.Background(), d.db, heldLease(t, d, "h2", Settings{})); err != nil {
			t.Fatalf("the next Run after the fix: %v", err)
		}
		if calls := it.allCalls()[started:]; len(calls) == 0 || calls[0].after.Valid {
			t.Fatalf("the next Run started after %v, want the start", calls)
		}
		got = checkpointRow(t, d)
		if !got.completed.Valid {
			t.Fatal("the change is not complete after the fix")
		}
		if err := d.other.QueryRow("SELECT convalidated FROM pg_constraint WHERE conname = $1", completeCheck).Scan(&validated); err != nil || !validated {
			t.Fatalf("the CHECK is validated %v (%v), want validated", validated, err)
		}
		if observed.completed != 1 {
			t.Fatalf("the backfill emitted completion %d times, want once", observed.completed)
		}
	})
	t.Run("ST-SUP-RP09-LC10-T04 A validation that fails with an error that a run again cannot fix ends Run at once with its cause, and the change stays open", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10, 0)
		settings := withCompleteCheck(t, d, BackfillSettings{BatchSize: 20})
		// The validate statement names a constraint that the table does not have: SQLSTATE 42704, which no run again
		// can fix.
		settings.Validate = "ALTER TABLE public.items VALIDATE CONSTRAINT items_no_such_check"
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		start := time.Now()
		err := newBackfill(t, it, settings).Run(ctx, d.db, heldLease(t, d, "h1", Settings{}))
		var pgErr interface{ SQLState() string }
		if !errors.Is(err, ErrValidate) || !errors.As(err, &pgErr) || pgErr.SQLState() != "42704" {
			t.Fatalf("Run with a validate statement that cannot pass gave %v, want ErrValidate with the cause 42704", err)
		}
		if elapsed := time.Since(start); elapsed > 10*time.Second {
			t.Fatalf("Run returned after %v, want at once", elapsed)
		}
		for _, want := range []string{backfillChange, completeCheck} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the error %q does not name %s", err, want)
			}
		}
		if got := checkpointRow(t, d); got.completed.Valid {
			t.Fatal("the change is complete after a validation that failed")
		}
	})
	t.Run("ST-SUP-RP09-LC10-T05 A validation whose session an administrator ends, as at a failover, ends Run with ErrSession at once, and a Run on a new session completes the change", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10, 0)
		settings := withCompleteCheck(t, d, BackfillSettings{BatchSize: 20, LockTimeout: 20 * time.Second})
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		// A session holds SHARE UPDATE EXCLUSIVE on the table, so the validation waits, and its backend is ended
		// with pg_terminate_backend while it waits: SQLSTATE 57P01 (review of PR #305).
		hold, err := d.other.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = hold.Rollback() }()
		if _, err := hold.ExecContext(ctx, "LOCK TABLE public.items IN SHARE UPDATE EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		ended := make(chan int, 1)
		go func() {
			defer close(ended)
			for ctx.Err() == nil {
				var n int
				_ = d.other.QueryRowContext(ctx, `SELECT count(pg_catalog.pg_terminate_backend(pid)) FROM pg_catalog.pg_stat_activity
  WHERE query LIKE '%VALIDATE CONSTRAINT `+completeCheck+`%' AND wait_event_type = 'Lock' AND pid <> pg_catalog.pg_backend_pid()`).Scan(&n)
				if n > 0 {
					_ = hold.Rollback()
					ended <- n
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		held := heldLease(t, d, "h1", Settings{})
		b := newBackfill(t, it, settings)
		err = b.Run(ctx, d.db, held)
		if n := <-ended; n == 0 {
			t.Fatal("no validation was ended")
		}
		// The session is broken: Run returns at once, and the caller holds the lease again with new sessions
		// (review of PR #305, L3).
		if !errors.Is(err, ErrSession) || errors.Is(err, ErrValidate) {
			t.Fatalf("Run after the validation was ended gave %v, want ErrSession", err)
		}
		if got := checkpointRow(t, d); got.completed.Valid {
			t.Fatal("the change is complete after the validation was ended")
		}
		if err := b.Run(ctx, d.db, held); err != nil {
			t.Fatalf("the Run on a new session gave %v, want the change complete", err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid {
			t.Fatal("the change is not complete")
		}
	})
	t.Run("ST-SUP-RP09-LC10-T03 The validation takes no lock stronger than SHARE UPDATE EXCLUSIVE, blocks no write, and the change is complete only after it", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 30)
		settings := withCompleteCheck(t, d, BackfillSettings{BatchSize: 10, LockTimeout: 20 * time.Second})
		ctx := context.Background()
		// A session holds SHARE UPDATE EXCLUSIVE on the table, as a VACUUM or another VALIDATE does, so the validation
		// waits and its lock request can be read.
		holder, err := d.other.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer holder.Close()
		if _, err := holder.ExecContext(ctx, "BEGIN; LOCK TABLE items IN SHARE UPDATE EXCLUSIVE MODE"); err != nil {
			t.Fatal(err)
		}
		b := newBackfill(t, it, settings)
		done := make(chan error, 1)
		go func() { done <- b.Run(ctx, d.db, heldLease(t, d, "h1", Settings{})) }()
		var mode string
		deadline := time.Now().Add(15 * time.Second)
		for time.Now().Before(deadline) {
			err := d.other.QueryRowContext(ctx, "SELECT mode FROM pg_locks WHERE relation = 'public.items'::regclass AND NOT granted").Scan(&mode)
			if err == nil {
				break
			}
			if !errors.Is(err, sql.ErrNoRows) {
				t.Fatal(err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		if mode != "ShareUpdateExclusiveLock" {
			t.Fatalf("the validation waits for %q, want ShareUpdateExclusiveLock", mode)
		}
		if got := checkpointRow(t, d); got.completed.Valid || got.moved != 30 {
			t.Fatalf("while the validation waits the checkpoint is complete %v with %d rows moved, want not complete with 30", got.completed.Valid, got.moved)
		}
		// A write of the running release takes ROW EXCLUSIVE, which the waiting validation does not block.
		if _, err := d.other.ExecContext(ctx, "SET lock_timeout = '1s'; INSERT INTO items (id, old, new_value) VALUES (1000, '1000', 1000); RESET lock_timeout"); err != nil {
			t.Fatalf("a write while the validation waits: %v", err)
		}
		if _, err := holder.ExecContext(ctx, "COMMIT"); err != nil {
			t.Fatal(err)
		}
		if err := <-done; err != nil {
			t.Fatalf("Run after the lock is released: %v", err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid {
			t.Fatal("the change is not complete after the validation")
		}
	})
}

func TestBackfillTriggers(t *testing.T) {
	t.Run("ST-SUP-RP09-LC09-T05 A batch refuses a trigger on its table that its settings do not name before its step, and no trigger can be made on the table while a batch runs", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		for _, statement := range []string{
			"CREATE TABLE public.trigger_log (fired text)",
			`CREATE FUNCTION public.items_named() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN INSERT INTO public.trigger_log VALUES ('named'); RETURN NEW; END$$`,
			`CREATE FUNCTION public.items_other() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN INSERT INTO public.trigger_log VALUES ('other'); RETURN NEW; END$$`,
			"CREATE TRIGGER items_named BEFORE UPDATE ON public.items FOR EACH ROW EXECUTE FUNCTION public.items_named()",
		} {
			d.exec(t, statement)
		}
		settings := BackfillSettings{BatchSize: 4, Schema: "public", Table: "items", Triggers: map[string]string{"items_named": "public.items_named"}}
		held := heldLease(t, d, "h1", Settings{})
		fired := func() int {
			t.Helper()
			var n int
			if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM public.trigger_log").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		refused := func(what, name string) {
			t.Helper()
			err := newBackfill(t, it, settings).Run(ctx, d.db, held)
			if !errors.Is(err, ErrTrigger) || !strings.Contains(err.Error(), `trigger "`+name+`" on public.items`) {
				t.Fatalf("Run with %s gave %v, want ErrTrigger that names the trigger %s", what, err, name)
			}
			if got := checkpointRow(t, d); len(it.allCalls()) != 0 || got.moved != 0 || got.completed.Valid || fired() != 0 {
				t.Fatalf("Run with %s ran the step %d times, moved %d rows, complete %v, fired %d triggers, want nothing", what, len(it.allCalls()), got.moved, got.completed.Valid, fired())
			}
		}
		// A trigger that the settings do not name, of the kind of review of PR #305 (M1): it would run as the role
		// of the backfill on each batch.
		d.exec(t, "CREATE TRIGGER items_extra AFTER UPDATE ON public.items FOR EACH STATEMENT EXECUTE FUNCTION public.items_other()")
		refused("a trigger that the settings do not name", "items_extra")
		d.exec(t, "DROP TRIGGER items_extra ON public.items")
		// A trigger of a name that the settings name, which runs another function.
		d.exec(t, "CREATE OR REPLACE TRIGGER items_named BEFORE UPDATE ON public.items FOR EACH ROW EXECUTE FUNCTION public.items_other()")
		refused("a named trigger that runs another function", "items_named")
		d.exec(t, "CREATE OR REPLACE TRIGGER items_named BEFORE UPDATE ON public.items FOR EACH ROW EXECUTE FUNCTION public.items_named()")
		// While the first batch runs its step, after the check, a trigger cannot be made on the table: CREATE
		// TRIGGER waits for the lock of the batch and ends at its lock timeout.
		var made error
		it.gate = func(n int) {
			if n != 0 {
				return
			}
			tx, err := d.other.BeginTx(ctx, nil)
			if err != nil {
				made = err
				return
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, "SET LOCAL lock_timeout = '200ms'"); err != nil {
				made = err
				return
			}
			_, made = tx.ExecContext(ctx, "CREATE TRIGGER items_late AFTER UPDATE ON public.items FOR EACH STATEMENT EXECUTE FUNCTION public.items_other()")
		}
		if err := newBackfill(t, it, settings).Run(ctx, d.db, held); err != nil {
			t.Fatalf("Run with the named trigger alone gave %v, want the change complete", err)
		}
		var state interface{ SQLState() string }
		if !errors.As(made, &state) || state.SQLState() != "55P03" {
			t.Fatalf("CREATE TRIGGER while a batch ran its step gave %v, want the lock timeout 55P03", made)
		}
		var other int
		if err := d.other.QueryRowContext(ctx, "SELECT count(*) FILTER (WHERE fired = 'other') FROM public.trigger_log").Scan(&other); err != nil {
			t.Fatal(err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 || fired() != 10 || other != 0 {
			t.Fatalf("the change is complete %v with %d rows moved, %d triggers fired, %d of another function, want complete, 10, 10 and 0", got.completed.Valid, got.moved, fired(), other)
		}
	})
}

func TestBackfillSessionTimeouts(t *testing.T) {
	t.Run("ST-SUP-RP09-LC10-T06 A batch session that the idle in transaction timeout or the transaction timeout ends ends Run with ErrSession at once", func(t *testing.T) {
		// The fence of each batch sets the idle in transaction timeout of its transaction to the time left on the
		// lease, so the first batch sets a shorter one in its transaction; the transaction timeout applies from the
		// start of a transaction, so the sessions of the first Run get it as a connection parameter.
		for _, c := range []struct {
			code, setting string
			local         bool
		}{{"25P03", "idle_in_transaction_session_timeout", true}, {"25P04", "transaction_timeout", false}} {
			t.Run(c.code, func(t *testing.T) {
				d := openDatabase(t)
				it := newItems(t, d, 10)
				ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
				defer cancel()
				config, err := pgx.ParseConfig(d.dsn)
				if err != nil {
					t.Fatal(err)
				}
				if !c.local {
					config.RuntimeParams[c.setting] = "500ms"
				}
				timedDB := stdlib.OpenDB(*config)
				defer func() { _ = timedDB.Close() }()
				timed := false
				step := func(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
					if !timed {
						// The first batch waits past the timeout, so the server ends its session.
						timed = true
						if c.local {
							if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config($1, '500ms', true)", c.setting); err != nil {
								return Batch{}, err
							}
						}
						time.Sleep(2 * time.Second)
					}
					return it.step(ctx, tx, key, limit)
				}
				b, err := NewBackfill(backfillChange, step, BackfillSettings{Key: KeyInteger, BatchSize: 20})
				if err != nil {
					t.Fatal(err)
				}
				// A retry period of 20 s: a batch that failed for another reason would run again only after it.
				held := heldLease(t, d, "h1", Settings{TTL: 60 * time.Second, Renew: 20 * time.Second, Retry: 20 * time.Second})
				start := time.Now()
				err = b.Run(ctx, timedDB, held)
				var state interface{ SQLState() string }
				if !errors.Is(err, ErrSession) || !errors.As(err, &state) || state.SQLState() != c.code {
					t.Fatalf("Run after %s ended the session gave %v, want ErrSession with SQLSTATE %s", c.setting, err, c.code)
				}
				if took := time.Since(start); took > 10*time.Second {
					t.Fatalf("Run took %v, want it to end at once and not after the retry period", took)
				}
				if got := checkpointRow(t, d); got.moved != 0 || got.completed.Valid {
					t.Fatalf("after the ended session %d rows moved, complete %v, want none", got.moved, got.completed.Valid)
				}
				if err := b.Run(ctx, d.db, held); err != nil {
					t.Fatalf("the Run on a new session gave %v, want the change complete", err)
				}
				if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 {
					t.Fatalf("after the second Run the change is complete %v with %d rows moved", got.completed.Valid, got.moved)
				}
			})
		}
	})
}

func TestBackfillTriggerOperator(t *testing.T) {
	t.Run("ST-SUP-RP09-LC09-T06 The trigger check of a batch reads the catalog with the operators of pg_catalog, so an operator of another schema does not run in it", func(t *testing.T) {
		d := openDatabase(t)
		it := newItems(t, d, 10)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		// Review of PR #311 (L1): an operator public.||(name, text) is a better match for name || text than
		// pg_catalog.||(text, text), and it ran in the trigger check with the role of the backfill.
		for _, statement := range []string{
			"CREATE TABLE public.operator_log (n int)",
			`CREATE FUNCTION public.logged_cat(name, text) RETURNS text LANGUAGE plpgsql AS $$BEGIN INSERT INTO public.operator_log VALUES (1); RETURN $1::text || $2; END$$`,
			"CREATE OPERATOR public.|| (LEFTARG = name, RIGHTARG = text, FUNCTION = public.logged_cat)",
			// A named trigger, so the catalog read of each check has a row whose names it joins.
			`CREATE FUNCTION public.items_named() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN RETURN NEW; END$$`,
			"CREATE TRIGGER items_named BEFORE UPDATE ON public.items FOR EACH ROW EXECUTE FUNCTION public.items_named()",
		} {
			d.exec(t, statement)
		}
		calls := func() int {
			t.Helper()
			var n int
			if err := d.other.QueryRowContext(ctx, "SELECT count(*) FROM public.operator_log").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		// The operator is live for a plain query of the session of the backfill.
		var joined string
		if err := d.db.QueryRowContext(ctx, "SELECT n.nspname || '.x' FROM pg_catalog.pg_namespace n WHERE n.nspname = 'public'").Scan(&joined); err != nil || calls() != 1 {
			t.Fatalf("a plain name || text gave %q (error %v) with %d operator calls, want the operator of public to run once", joined, err, calls())
		}
		d.exec(t, "TRUNCATE public.operator_log")
		var session string
		if err := d.db.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('search_path')").Scan(&session); err != nil {
			t.Fatal(err)
		}
		// The step reads the search path in its own transaction, after the trigger check of its batch, so a check
		// that does not set the path of the session back is seen inside the step and not only after Run (review of
		// PR #311, low).
		var paths []string
		step := func(ctx context.Context, tx *sql.Tx, key *Key, limit int) (Batch, error) {
			var path string
			if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('search_path')").Scan(&path); err != nil {
				return Batch{}, err
			}
			paths = append(paths, path)
			return it.step(ctx, tx, key, limit)
		}
		settings := BackfillSettings{Key: KeyInteger, BatchSize: 4, Schema: "public", Table: "items", Triggers: map[string]string{"items_named": "public.items_named"}}
		b, err := NewBackfill(backfillChange, step, settings)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.Run(ctx, d.db, heldLease(t, d, "h1", Settings{})); err != nil {
			t.Fatalf("Run gave %v, want the change complete", err)
		}
		if got := checkpointRow(t, d); !got.completed.Valid || got.moved != 10 || calls() != 0 {
			t.Fatalf("the change is complete %v with %d rows moved, and the operator of public ran %d times in the trigger checks, want none", got.completed.Valid, got.moved, calls())
		}
		// Each step after the check runs with the search path of the session again.
		if len(paths) == 0 {
			t.Fatal("the step never ran")
		}
		for i, path := range paths {
			if path != session {
				t.Fatalf("the step of batch %d ran with the search path %q, want the session's %q", i+1, path, session)
			}
		}
	})
}
