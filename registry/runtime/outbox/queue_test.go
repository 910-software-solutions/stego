package outbox

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The integration tests of this package use the PostgreSQL server of pgtest: the local container that pgtest
// starts, unprivileged and pinned by digest, or the server that STEGO_TEST_POSTGRES_DSN names (ST-STD-LOCAL). Each
// test makes its own database and runtime role, applies Migration and drops both at the end. The tests reach
// PostgreSQL through pgx's database/sql driver (ST-STD-RUNTIME-R06).

// crashEnv names the mode of the helper process of the crash tests.
const crashEnv = "STEGO_OUTBOX_CRASH_MODE"

func TestMain(m *testing.M) {
	if mode := os.Getenv(crashEnv); mode != "" {
		crashHelper(mode)
		return
	}
	os.Exit(pgtest.Main(m))
}

// decided is a stand-in for an allow of the authorization runtime; only a package of the runtime module can make one.
type decided struct{ seal.DecisionMark }

func decidedTenant(id string) (tenant.Tenant, error) {
	return tenant.New(tenant.Requested(tenant.ProvisionAction, id, decided{seal.NewDecisionMark(id, string(tenant.ProvisionAction))}))
}

func testTenant(t testing.TB, id string) tenant.Tenant {
	t.Helper()
	tn, err := decidedTenant(id)
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

// fakeClock is a clock that the test advances. It starts at a whole second, so the database keeps its times exactly.
type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *fakeClock {
	return &fakeClock{now: time.Now().UTC().Truncate(time.Second).Add(time.Hour)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func (c *fakeClock) Set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = t
}

// admins maps the worker pool of each test database to its superuser pool, which the tests use to read and set up
// rows past row-level security, and requests maps it to the pool of the request-path runtime role.
var admins, requests sync.Map

// relays maps the worker pool of each test database to the relay role of that database.
var relays sync.Map

// relayRole gives the relay role of the test database of db.
func relayRole(t testing.TB, db *sql.DB) string {
	t.Helper()
	r, ok := relays.Load(db)
	if !ok {
		t.Fatal("the pool is not a runtime pool of testDatabase")
	}
	return r.(string)
}

// requestPool returns the pool of the request-path runtime role of the test database whose worker pool is db.
func requestPool(t testing.TB, db *sql.DB) *sql.DB {
	t.Helper()
	r, ok := requests.Load(db)
	if !ok {
		t.Fatal("the pool is not a worker pool of testDatabase")
	}
	return r.(*sql.DB)
}

// admin returns the superuser pool of the test database whose runtime pool is db.
func admin(t testing.TB, db *sql.DB) *sql.DB {
	t.Helper()
	a, ok := admins.Load(db)
	if !ok {
		t.Fatal("the pool is not a runtime pool of testDatabase")
	}
	return a.(*sql.DB)
}

func randomSuffix(t testing.TB) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// testDatabase makes a database for one test on the server of pgtest, with a request-path runtime role and a worker
// role of its own, each no superuser, owning nothing and holding no BYPASSRLS. As superuser it applies Migration for
// the two roles and makes the application tables records, audit_rows and hook_rows. It returns the pool of the
// worker role, which every queue and worker of the test uses, and the DSN of the worker role; requestPool gives the
// pool of the runtime role. The roles and the database are dropped at the end.
func testDatabase(t testing.TB) (*sql.DB, string) {
	t.Helper()
	server := pgtest.DSN(t)
	root, err := sql.Open("pgx", server)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	suffix := randomSuffix(t)
	request, role, relay := "outbox_runtime_"+suffix, "outbox_worker_"+suffix, "outbox_"+suffix+RelaySuffix
	password := randomSuffix(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	// The migration makes the relay role of the test; it is dropped after the database, as the other roles are.
	t.Cleanup(func() {
		if _, err := root.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+relay); err != nil {
			t.Errorf("drop the role %s: %v", relay, err)
		}
	})
	for _, r := range []string{request, role} {
		if _, err := root.ExecContext(ctx, "CREATE ROLE "+r+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+password+"'"); err != nil {
			t.Fatal(err)
		}
		// Registered before the database, so it runs after the drop of the database.
		t.Cleanup(func() {
			if _, err := root.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+r); err != nil {
				t.Errorf("drop the role %s: %v", r, err)
			}
		})
	}
	dsn := pgtest.Database(t, "outbox")
	adminDB, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = adminDB.Close() })
	ddl, err := Migration(relay, request, role)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.ExecContext(ctx, ddl); err != nil {
		t.Fatal(err)
	}
	if _, err := adminDB.ExecContext(ctx, `CREATE TABLE records (id text PRIMARY KEY);
		CREATE TABLE audit_rows (message_id uuid NOT NULL, tenant_id text NOT NULL, destination text NOT NULL,
			subject text NOT NULL, resolution text NOT NULL, at timestamptz NOT NULL);
		CREATE TABLE hook_rows (message_id uuid NOT NULL, group_id text NOT NULL, state text NOT NULL,
			tenant_id text NOT NULL);
		GRANT SELECT, INSERT ON records, audit_rows, hook_rows TO `+role+`, `+request); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(role, password)
	db, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(12)
	t.Cleanup(func() { _ = db.Close() })
	admins.Store(db, adminDB)
	t.Cleanup(func() { admins.Delete(db) })
	r := *u
	r.User = url.UserPassword(request, password)
	requestDB, err := sql.Open("pgx", r.String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = requestDB.Close() })
	requests.Store(db, requestDB)
	t.Cleanup(func() { requests.Delete(db) })
	relays.Store(db, relay)
	t.Cleanup(func() { relays.Delete(db) })
	return db, u.String()
}

func message(destination, key string) Message {
	return Message{ID: uuid.New(), Destination: destination, ResourceKey: key, Kind: "record.created",
		Payload: []byte(`{"version":1}`)}
}

// enqueue writes messages in one transaction of tenant-a through tenant.Begin and tenant.Commit.
func enqueue(t testing.TB, db *sql.DB, q *Queue, messages ...Message) {
	t.Helper()
	enqueueAs(t, db, q, "tenant-a", messages...)
}

// enqueueAs writes messages in one transaction of the tenant tenantID.
func enqueueAs(t testing.TB, db *sql.DB, q *Queue, tenantID string, messages ...Message) {
	t.Helper()
	ctx := context.Background()
	tn := testTenant(t, tenantID)
	tx, err := tenant.Begin(ctx, db, tn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := q.Enqueue(ctx, tx, messages...); err != nil {
		t.Fatal(err)
	}
	if err := tenant.Commit(ctx, tx, tn); err != nil {
		t.Fatal(err)
	}
}

func count(t testing.TB, db *sql.DB, query string, args ...any) int {
	t.Helper()
	var n int
	if err := admin(t, db).QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// stored is one row of the queue table as the tests read it.
type stored struct {
	State       State
	Attempts    int64
	Conflicts   int64
	Lookups     int64
	Token       uuid.NullUUID
	OutgoingKey string
	FailureCode string
	ParkedFrom  sql.NullString
	AvailableAt time.Time
	Resolution  sql.NullString
	ResolvedBy  sql.NullString
	ResolvedAt  sql.NullTime
	TenantID    string
}

func readRow(t testing.TB, db *sql.DB, id uuid.UUID) stored {
	t.Helper()
	var s stored
	var state string
	if err := admin(t, db).QueryRow(`SELECT state, attempts, conflicts, lookups, lease_token, outgoing_key, failure_code,
		parked_from, available_at, resolution, resolved_by, resolved_at, tenant_id
		FROM stego_outbox.messages WHERE id = $1`, id).Scan(&state, &s.Attempts, &s.Conflicts, &s.Lookups, &s.Token,
		&s.OutgoingKey, &s.FailureCode, &s.ParkedFrom, &s.AvailableAt, &s.Resolution, &s.ResolvedBy, &s.ResolvedAt,
		&s.TenantID); err != nil {
		t.Fatal(err)
	}
	s.State = State(state)
	return s
}

// deadLetters lists the dead letters of tenant-a in a transaction of that tenant.
func deadLetters(t testing.TB, db *sql.DB, q *Queue, limit int) ([]DeadLetter, error) {
	t.Helper()
	ctx := context.Background()
	tn := testTenant(t, "tenant-a")
	tx, err := tenant.Begin(ctx, db, tn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	return q.DeadLetters(ctx, tx, limit)
}

func newQueue(t testing.TB, db *sql.DB, clock Clock) *Queue {
	t.Helper()
	q, err := New(db, Options{Clock: clock})
	if err != nil {
		t.Fatal(err)
	}
	return q
}

func TestQueueTransaction(t *testing.T) {
	t.Run("ST-SUP-RP01-LC01-T01 The emitted queue commits the message with the application write", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		ctx := context.Background()
		tn := testTenant(t, "tenant-a")
		for _, commit := range []bool{false, true} {
			tx, err := tenant.Begin(ctx, db, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("INSERT INTO records VALUES ('one')"); err != nil {
				t.Fatal(err)
			}
			m := message("audit", "one")
			if err := q.Enqueue(ctx, tx, m); err != nil {
				t.Fatal(err)
			}
			if count(t, db, "SELECT count(*) FROM records") != 0 || count(t, db, "SELECT count(*) FROM stego_outbox.messages") != 0 {
				t.Fatal("data of an open transaction is visible")
			}
			want := 0
			if commit {
				err, want = tenant.Commit(ctx, tx, tn), 1
			} else {
				err = tx.Rollback()
			}
			if err != nil {
				t.Fatal(err)
			}
			if count(t, db, "SELECT count(*) FROM records") != want || count(t, db, "SELECT count(*) FROM stego_outbox.messages") != want {
				t.Fatal("the application row and the message did not commit together")
			}
			if commit {
				if row := readRow(t, db, m.ID); row.State != Pending || row.TenantID != "tenant-a" || row.OutgoingKey != m.ID.String() {
					t.Fatalf("the committed message is %+v", row)
				}
			}
		}
		// A transaction with no tenant writes no message, and a payload that is not valid sends no statement.
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := q.Enqueue(ctx, tx, message("audit", "two")); err == nil {
			t.Fatal("a transaction with no tenant enqueued a message")
		}
		bad := message("audit", "three")
		bad.Payload = []byte(`{"a":1,"a":2}`)
		if err := q.Enqueue(ctx, nil, bad); err == nil || ValidateMessage(bad) == nil {
			t.Fatal("a payload with a duplicate member was accepted")
		}
		for _, payload := range []string{`{"a":"x\u0000y"}`, `[1]`, `{"a":1} {}`, "{\"a\":\"\xff\"}"} {
			bad.Payload = []byte(payload)
			if err := ValidateMessage(bad); err == nil {
				t.Fatalf("the payload %q was accepted", payload)
			}
		}
	})
}

func TestQueueClaim(t *testing.T) {
	t.Run("ST-SUP-RP01-LC02-T01 Concurrent workers claim distinct messages", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		for i := 0; i < 32; i++ {
			enqueue(t, db, q, message("audit", fmt.Sprint(i)))
		}
		var workers sync.WaitGroup
		results := make(chan []Delivery, 8)
		failures := make(chan error, 8)
		for i := 0; i < 8; i++ {
			workers.Go(func() {
				deliveries, err := q.Claim(context.Background(), 8, time.Minute)
				if err != nil {
					failures <- err
					return
				}
				results <- deliveries
			})
		}
		workers.Wait()
		close(results)
		close(failures)
		for err := range failures {
			t.Error(err)
		}
		seen := map[uuid.UUID]bool{}
		for batch := range results {
			for _, d := range batch {
				if seen[d.ID] {
					t.Fatal("two workers claimed one message")
				}
				seen[d.ID] = true
				if d.Tenant.ID() != "tenant-a" || d.Receipt.State != Dispatching {
					t.Fatalf("the claim gave %+v", d)
				}
			}
		}
		if len(seen) != 32 {
			t.Fatalf("the workers claimed %d messages, want 32", len(seen))
		}
	})

	t.Run("ST-SUP-RP01-LC02-T02 An expired lease cannot acknowledge or retry a message", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		m := message("audit", "one")
		enqueue(t, db, q, m)
		first, err := q.Claim(context.Background(), 1, time.Second)
		if err != nil || len(first) != 1 {
			t.Fatalf("claim: %v %v", first, err)
		}
		clock.Advance(2 * time.Second)
		if ok, err := q.acknowledge(context.Background(), first[0].Receipt); ok || err != nil {
			t.Fatalf("an expired receipt acknowledged the message: %v %v", ok, err)
		}
		if ok, err := q.retry(context.Background(), first[0].Receipt, 0, "failure"); ok || err != nil {
			t.Fatalf("an expired receipt retried the message: %v %v", ok, err)
		}
		if row := readRow(t, db, m.ID); row.State != Dispatching || row.Token.UUID != first[0].Receipt.Token {
			t.Fatalf("the message changed: %+v", row)
		}
	})

	t.Run("ST-SUP-RP01-LC03-T01 Concurrent enqueues serialize before the sequence", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		ctx := context.Background()
		tn := testTenant(t, "tenant-a")
		a, b := message("audit", "one"), message("audit", "one")
		first, err := tenant.Begin(ctx, db, tn, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = first.Rollback() }()
		if err := q.Enqueue(ctx, first, a); err != nil {
			t.Fatal(err)
		}
		second, err := tenant.Begin(ctx, db, tn, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = second.Rollback() }()
		result := make(chan error, 1)
		go func() { result <- q.Enqueue(ctx, second, b) }()
		select {
		case err := <-result:
			t.Fatalf("the second enqueue passed an open predecessor: %v", err)
		case <-time.After(100 * time.Millisecond):
		}
		if err := tenant.Commit(ctx, first, tn); err != nil {
			t.Fatal(err)
		}
		if err := <-result; err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(ctx, second, tn); err != nil {
			t.Fatal(err)
		}
		deliveries, err := q.Claim(ctx, 32, time.Minute)
		if err != nil || len(deliveries) != 1 || deliveries[0].ID != a.ID {
			t.Fatalf("the commit order was lost: %v %v", deliveries, err)
		}
	})

	t.Run("ST-SUP-RP01-LC03-T02 Two workers keep the order of one key", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		first, second := message("audit", "one"), message("audit", "one")
		enqueue(t, db, q, first, second)
		var mu sync.Mutex
		var order []uuid.UUID
		entered, release := make(chan struct{}), make(chan struct{})
		handler := func(_ context.Context, _ *sql.Tx, d Delivery) error {
			if d.ID == first.ID {
				close(entered)
				<-release
			}
			mu.Lock()
			order = append(order, d.ID)
			mu.Unlock()
			return nil
		}
		var workers []*Worker
		for i := 0; i < 2; i++ {
			w := newWorker(t, q, func(c *WorkerConfig) { c.AttemptTimeout = 5 * time.Second })
			register(t, w, Destination{Name: "audit", Handler: handler})
			workers = append(workers, w)
			startWorker(t, w)
		}
		<-entered
		// Both workers poll while the first message is in flight; the second message of its key must wait.
		time.Sleep(200 * time.Millisecond)
		if row := readRow(t, db, second.ID); row.State != Pending || row.Attempts != 0 {
			t.Fatalf("the second message of the key was claimed while the first was in flight: %+v", row)
		}
		close(release)
		await(t, func() bool { return workers[0].Stats().Delivered+workers[1].Stats().Delivered == 2 })
		for _, w := range workers {
			w.StopClaiming()
		}
		mu.Lock()
		defer mu.Unlock()
		if len(order) != 2 || order[0] != first.ID || order[1] != second.ID {
			t.Fatalf("the delivery order is %v", order)
		}
	})

	t.Run("ST-SUP-RP01-LC03-T02 A retry holds only its own key", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		a, b, other := message("audit", "one"), message("audit", "one"), message("audit", "two")
		enqueue(t, db, q, a, b, other)
		first, err := q.Claim(ctx, 32, time.Minute)
		if err != nil || len(first) != 2 {
			t.Fatalf("first claim: %v %v", first, err)
		}
		var head, second Delivery
		for _, d := range first {
			switch d.ID {
			case a.ID:
				head = d
			case other.ID:
				second = d
			default:
				t.Fatal("the successor was claimed before its predecessor")
			}
		}
		if ok, err := q.retry(ctx, head.Receipt, time.Hour, "sink-unavailable"); !ok || err != nil {
			t.Fatalf("retry: %v %v", ok, err)
		}
		if ok, err := q.acknowledge(ctx, second.Receipt); !ok || err != nil {
			t.Fatalf("the other key did not progress: %v %v", ok, err)
		}
		if next, err := q.Claim(ctx, 32, time.Minute); err != nil || len(next) != 0 {
			t.Fatalf("the retry did not hold its successor: %v %v", next, err)
		}
		clock.Advance(time.Hour)
		next, err := q.Claim(ctx, 32, time.Minute)
		if err != nil || len(next) != 1 || next[0].ID != a.ID || next[0].Attempts != 2 || string(next[0].Payload) != `{"version":1}` {
			t.Fatalf("the retry lost its identity or attempt count: %+v %v", next, err)
		}
		if ok, err := q.acknowledge(ctx, next[0].Receipt); !ok || err != nil {
			t.Fatalf("acknowledge: %v %v", ok, err)
		}
		next, err = q.Claim(ctx, 32, time.Minute)
		if err != nil || len(next) != 1 || next[0].ID != b.ID {
			t.Fatalf("the successor did not progress: %v %v", next, err)
		}
	})
}

// crashHelper is the helper process of the crash tests. It exits abruptly in the middle of its work.
func crashHelper(mode string) {
	ctx := context.Background()
	db, err := sql.Open("pgx", os.Getenv("STEGO_OUTBOX_CRASH_DSN"))
	if err != nil {
		os.Exit(2)
	}
	q, err := New(db, Options{})
	if err != nil {
		os.Exit(2)
	}
	tn, err := decidedTenant("tenant-a")
	if err != nil {
		os.Exit(2)
	}
	switch mode {
	case "transaction":
		tx, err := tenant.Begin(ctx, db, tn, nil)
		if err != nil {
			os.Exit(2)
		}
		if _, err := tx.Exec("INSERT INTO records VALUES ('crash')"); err != nil {
			os.Exit(2)
		}
		if err := q.Enqueue(ctx, tx, message("audit", "crash")); err != nil {
			os.Exit(2)
		}
		os.Exit(3)
	case "claim":
		deliveries, err := q.Claim(ctx, 1, 5*time.Second)
		if err != nil || len(deliveries) != 1 {
			os.Exit(2)
		}
		os.Exit(3)
	case "handler":
		config := DefaultWorkerConfig()
		config.Concurrency = 1
		w, err := NewWorker(q, config)
		if err != nil {
			os.Exit(2)
		}
		if err := w.Register(Destination{Name: "billing", Handler: func(context.Context, *sql.Tx, Delivery) error {
			os.Exit(3)
			return nil
		}}); err != nil {
			os.Exit(2)
		}
		_, _ = w.cycle(ctx, ctx)
		os.Exit(2)
	}
	os.Exit(2)
}

// runCrash runs the helper process in mode and checks that it exited abruptly, as the mode asks.
func runCrash(t *testing.T, dsn, mode string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	cmd.Env = append(os.Environ(), crashEnv+"="+mode, "STEGO_OUTBOX_CRASH_DSN="+dsn)
	err := cmd.Run()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != 3 {
		t.Fatalf("the helper process in mode %s did not exit at its crash point: %v", mode, err)
	}
}

func TestQueueCrash(t *testing.T) {
	t.Run("ST-SUP-RP01-LC04-T03 A process crash commits nothing and releases its lease", func(t *testing.T) {
		db, dsn := testDatabase(t)
		runCrash(t, dsn, "transaction")
		if count(t, db, "SELECT count(*) FROM records") != 0 || count(t, db, "SELECT count(*) FROM stego_outbox.messages") != 0 {
			t.Fatal("an open transaction of a crashed process committed")
		}
		m := message("audit", "claimed")
		enqueue(t, db, newQueue(t, db, nil), m)
		runCrash(t, dsn, "claim")
		if row := readRow(t, db, m.ID); row.State != Dispatching || row.Attempts != 1 {
			t.Fatalf("the claim of the crashed process is not stored: %+v", row)
		}
		// The lease of the crashed process expires; the destination is idempotent, so the message is sent again.
		clock := newClock()
		q := newQueue(t, db, clock)
		w := newWorker(t, q, nil)
		var got []Delivery
		register(t, w, Destination{Name: "audit", Idempotent: true, Handler: func(_ context.Context, _ *sql.Tx, d Delivery) error {
			got = append(got, d)
			return nil
		}})
		for i := 0; i < 3; i++ {
			cycle(t, w)
		}
		if len(got) != 1 || got[0].ID != m.ID || got[0].Attempts != 2 {
			t.Fatalf("the message did not recover with a higher attempt count: %+v", got)
		}
		if row := readRow(t, db, m.ID); row.State != Done {
			t.Fatalf("the recovered message is %+v", row)
		}
	})
}

func TestQueueViews(t *testing.T) {
	t.Run("ST-SUP-RP01-LC06-T02 The blocked view holds one entry for each stuck key", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		enqueue(t, db, q, message("audit", "stuck"), message("audit", "stuck"), message("audit", "moving"), message("audit", "other"))
		deliveries, err := q.Claim(ctx, 2, time.Minute)
		if err != nil || len(deliveries) != 2 {
			t.Fatalf("the claim did not lease the two oldest keys: %v %v", deliveries, err)
		}
		blocked, err := q.Blocked(ctx, MaxBatchSize)
		if err != nil {
			t.Fatal(err)
		}
		var keys []string
		for _, item := range blocked {
			if item.Destination != "audit" || item.BlockedSince.IsZero() || item.AvailableAt.IsZero() || item.State != Dispatching {
				t.Fatalf("the blocked view is not complete: %+v", item)
			}
			keys = append(keys, item.ResourceKey)
		}
		sort.Strings(keys)
		if strings.Join(keys, ",") != "moving,stuck" {
			t.Fatalf("the blocked view is not one entry for each claimed key: %v", keys)
		}
		if ok, err := q.retry(ctx, deliveries[0].Receipt, time.Minute, "delivery-failed"); !ok || err != nil {
			t.Fatalf("retry: %v %v", ok, err)
		}
		blocked, err = q.Blocked(ctx, MaxBatchSize)
		if err != nil || len(blocked) != 2 {
			t.Fatalf("the retried key is not blocked: %v %v", blocked, err)
		}
		found := ""
		for _, item := range blocked {
			if item.ResourceKey == deliveries[0].ResourceKey {
				found = item.FailureCode
			}
		}
		if found != "delivery-failed" {
			t.Fatalf("the blocked view lost the failure code: %+v", blocked)
		}
		clock.Advance(time.Minute)
		blocked, err = q.Blocked(ctx, MaxBatchSize)
		if err != nil || len(blocked) != 1 || blocked[0].ResourceKey != deliveries[1].ResourceKey {
			t.Fatalf("a ready key is still blocked: %+v %v", blocked, err)
		}
		for _, limit := range []int{0, MaxBatchSize + 1} {
			if _, err := q.Blocked(ctx, limit); err == nil {
				t.Fatalf("the blocked limit %d was accepted", limit)
			}
		}
	})
}

func TestQueuePurge(t *testing.T) {
	t.Run("ST-SUP-RP01-LC16-T01 Dead letters and purge keep the unexhausted messages", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		doomed, fresh := message("audit", "doomed"), message("audit", "fresh")
		enqueue(t, db, q, doomed)
		w := newWorker(t, q, func(c *WorkerConfig) { c.MaxAttempts = 3 })
		register(t, w, Destination{Name: "audit", Handler: func(context.Context, *sql.Tx, Delivery) error {
			return NotSent(errors.New("the sink is down"))
		}})
		for i := 0; i < 3; i++ {
			if n := cycle(t, w); n != 1 {
				t.Fatalf("cycle %d claimed %d messages", i, n)
			}
			clock.Advance(time.Hour)
		}
		enqueue(t, db, q, fresh)
		dead, err := deadLetters(t, db, q, MaxBatchSize)
		if err != nil || len(dead) != 1 || dead[0].ID != doomed.ID || dead[0].Attempts != 3 ||
			dead[0].ParkedFrom != Dispatching || dead[0].FailureCode != "delivery-not-sent" || dead[0].Cause != CauseAttemptsExhausted {
			t.Fatalf("the dead letters are %+v %v", dead, err)
		}
		// A message that a release before the park cause parked has no cause in its row: its failure code is the code of
		// the park, and the dead letter gives its class.
		if result, err := admin(t, db).ExecContext(ctx, `UPDATE stego_outbox.messages SET park_cause = NULL, failure_code = 'attempts-exhausted' WHERE id = $1`, doomed.ID); err != nil {
			t.Fatal(err)
		} else if n, _ := result.RowsAffected(); n != 1 {
			t.Fatalf("the update of the parked row changed %d rows", n)
		}
		if dead, err := deadLetters(t, db, q, MaxBatchSize); err != nil || len(dead) != 1 || dead[0].FailureCode != "attempts-exhausted" ||
			dead[0].Cause != CauseAttemptsExhausted {
			t.Fatalf("the dead letter of an earlier park is %+v %v", dead, err)
		}
		removed, err := w.Purge(ctx, MaxBatchSize, time.Minute)
		if err != nil || removed != 1 {
			t.Fatalf("purge removed %d: %v", removed, err)
		}
		if count(t, db, "SELECT count(*) FROM stego_outbox.messages WHERE id = $1", fresh.ID) != 1 ||
			count(t, db, "SELECT count(*) FROM stego_outbox.messages") != 1 {
			t.Fatal("purge did not remove only the parked message")
		}
		if dead, err := deadLetters(t, db, q, MaxBatchSize); err != nil || len(dead) != 0 {
			t.Fatalf("dead letters stay after the purge: %v %v", dead, err)
		}
		for _, limit := range []int{0, MaxBatchSize + 1} {
			if _, err := w.Purge(ctx, limit, time.Minute); err == nil {
				t.Fatalf("the purge limit %d was accepted", limit)
			}
			if _, err := deadLetters(t, db, q, limit); err == nil {
				t.Fatalf("the dead letter limit %d was accepted", limit)
			}
		}
	})

	t.Run("ST-SUP-RP01-LC16-T07 A message that a release before the park cause parked as not understood lists as not_understood", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		codes := map[string]string{NotUnderstoodCode: CauseNotUnderstood, "authz-payload-newer": CauseNotUnderstood,
			"authz-relation-unknown": CauseNotUnderstood, "authz-type-unknown": CauseNotUnderstood, "poison": CauseRefused,
			"delivery-refused-permanent": CauseRefused, "attempts-exhausted": CauseAttemptsExhausted}
		ids := map[uuid.UUID]string{}
		for code := range codes {
			m := message("audit", code)
			enqueue(t, db, q, m)
			ids[m.ID] = code
		}
		claimed, err := q.Claim(ctx, 32, time.Minute)
		if err != nil || len(claimed) != len(codes) {
			t.Fatalf("the claim gave %d messages: %v", len(claimed), err)
		}
		// Each message parked as a release before the park cause parked it: with its code and no cause.
		for _, d := range claimed {
			if r := olderMoveOn(t, db, clock, d, Parked, ids[d.ID]); r != "moved" {
				t.Fatalf("the park of %s gave %s", ids[d.ID], r)
			}
		}
		dead, err := deadLetters(t, db, q, MaxBatchSize)
		if err != nil || len(dead) != len(codes) {
			t.Fatalf("the dead letters are %+v %v", dead, err)
		}
		for _, letter := range dead {
			if letter.FailureCode != ids[letter.ID] || letter.Cause != codes[letter.FailureCode] {
				t.Errorf("the dead letter of the code %s has the code %s and the cause %s, want %s", ids[letter.ID], letter.FailureCode,
					letter.Cause, codes[ids[letter.ID]])
			}
		}
	})

	t.Run("ST-SUP-RP01-LC16-T02 Purge keeps a parked message whose outcome is unknown", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		known, unknown := message("billing", "known"), message("billing", "unknown")
		enqueue(t, db, q, known, unknown)
		w := newWorker(t, q, func(c *WorkerConfig) { c.MaxAttempts = 1 })
		register(t, w, Destination{Name: "billing", Handler: func(_ context.Context, _ *sql.Tx, d Delivery) error {
			if d.ID == known.ID {
				return NotSent(errors.New("not sent"))
			}
			return errors.New("the connection broke")
		}})
		for i := 0; i < 4; i++ {
			cycle(t, w)
		}
		if a, b := readRow(t, db, known.ID), readRow(t, db, unknown.ID); a.State != Parked || b.State != Parked ||
			a.ParkedFrom.String != "dispatching" || b.ParkedFrom.String != "outcome_unknown" {
			t.Fatalf("the messages are %+v and %+v", a, b)
		}
		clock.Advance(time.Hour)
		removed, err := w.Purge(ctx, MaxBatchSize, time.Minute)
		if err != nil || removed != 1 {
			t.Fatalf("purge removed %d: %v", removed, err)
		}
		if count(t, db, "SELECT count(*) FROM stego_outbox.messages WHERE id = $1", known.ID) != 0 ||
			readRow(t, db, unknown.ID).State != Parked {
			t.Fatal("purge did not keep only the message whose outcome is unknown")
		}
	})

	t.Run("ST-SUP-RP01-LC16-T03 Purge keeps a parked message of a destination that must land", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		m := message("authz", "document:1")
		enqueue(t, db, q, m)
		w := newWorker(t, q, nil)
		register(t, w, Destination{Name: "authz", Idempotent: true, MustLand: true, Handler: func(context.Context, *sql.Tx, Delivery) error {
			return PermanentRefusal(errors.New("bad tuple"))
		}})
		cycle(t, w)
		clock.Advance(time.Hour)
		if removed, err := w.Purge(ctx, MaxBatchSize, time.Minute); err != nil || removed != 0 {
			t.Fatalf("purge removed %d: %v", removed, err)
		}
		dead, err := deadLetters(t, db, q, MaxBatchSize)
		if err != nil || len(dead) != 1 || dead[0].ID != m.ID {
			t.Fatalf("the must-land message is not listed as parked: %+v %v", dead, err)
		}
	})

	t.Run("ST-SUP-RP01-LC16-T04 Purge keeps a discarded message", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()
		m := message("authz", "document:1")
		m.MustLand, m.Idempotent = true, true
		enqueue(t, db, q, m)
		decider := &fakeDecider{allow: true}
		w := newWorker(t, q, func(c *WorkerConfig) { c.Decider = decider; c.Auditor = tableAuditor{} })
		register(t, w, Destination{Name: "authz", Idempotent: true, MustLand: true, Handler: func(context.Context, *sql.Tx, Delivery) error {
			return PermanentRefusal(errors.New("bad tuple"))
		}})
		cycle(t, w)
		resolve(t, db, w, m.ID, Discard)
		clock.Advance(time.Hour)
		if removed, err := w.Purge(ctx, MaxBatchSize, time.Minute); err != nil || removed != 0 {
			t.Fatalf("purge removed %d: %v", removed, err)
		}
		if row := readRow(t, db, m.ID); row.State != Discarded {
			t.Fatalf("the discarded message is %+v", row)
		}
	})
}

func TestQueueNotice(t *testing.T) {
	t.Run("ST-SUP-RP01-LC01-T03 No notice is sent when no live event source is declared", func(t *testing.T) {
		db, dsn := testDatabase(t)
		q := newQueue(t, db, nil)
		ctx := context.Background()
		conn, err := pgx.Connect(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close(ctx) }()
		if _, err := conn.Exec(ctx, "LISTEN "+NoticeChannel); err != nil {
			t.Fatal(err)
		}
		m := message("audit", "one")
		enqueue(t, db, q, m)
		if readRow(t, db, m.ID).State != Pending {
			t.Fatal("the message was not written")
		}
		wait, cancel := context.WithTimeout(ctx, 300*time.Millisecond)
		defer cancel()
		if n, err := conn.WaitForNotification(wait); err == nil {
			t.Fatalf("a notice came with no live event source: %+v", n)
		}
	})
}

func TestQueueTenancy(t *testing.T) {
	t.Run("ST-SUP-RP01-LC19-T09 The runtime role cannot update a queue row", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, newClock())
		ctx := context.Background()
		m := message("billing", "charge:9")
		enqueueAs(t, db, q, "t1", m)
		w := resolvingWorker(t, q, &fakeDecider{allow: true})
		register(t, w, Destination{Name: "billing", Handler: func(context.Context, *sql.Tx, Delivery) error {
			return PermanentRefusal(errors.New("400"))
		}})
		cycle(t, w)
		if readRow(t, db, m.ID).State != Parked {
			t.Fatal("the fixture message did not park")
		}
		request := requestPool(t, db)
		t1 := testTenant(t, "t1")
		tx, err := tenant.Begin(ctx, request, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE stego_outbox.messages SET state = 'done' WHERE id = $1`, m.ID)
		_ = tx.Rollback()
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the runtime role's UPDATE gave %v, want a permission error", err)
		}
		tx, err = tenant.Begin(ctx, request, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		resolved, err := w.Resolve(ctx, tx, ResolveRequest{ID: m.ID, Destination: m.Destination, Principal: person("user:ops-1"),
			Resolution: NotActed})
		if err != nil {
			t.Fatalf("Resolve as the runtime role: %v", err)
		}
		if err := tenant.Commit(ctx, tx, t1); err != nil {
			t.Fatal(err)
		}
		resolved.Committed(ctx)
		if got := readRow(t, db, m.ID); got.State != Pending || got.Resolution.String != "not_acted" {
			t.Fatalf("the resolved message is %+v, want pending through the relay function", got)
		}
		// Nor can the runtime role insert a row in another state than pending.
		itx, err := tenant.Begin(ctx, request, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = itx.ExecContext(ctx, `INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload,
			outgoing_key, state, created_at, available_at) VALUES ($1, 't1', 'billing', 'x', 'k', '{}', 'k', 'done', now(), now())`, uuid.New())
		_ = itx.Rollback()
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the runtime role's INSERT of a done row gave %v, want a permission error", err)
		}
		// The worker role cannot update a row either.
		wtx, err := tenant.Begin(ctx, db, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = wtx.ExecContext(ctx, `UPDATE stego_outbox.messages SET state = 'done' WHERE id = $1`, m.ID)
		_ = wtx.Rollback()
		if err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the worker role's UPDATE gave %v, want a permission error", err)
		}
		// Calls of the relay function resolve that the rules of ST-SUP-RP01-LC13 refuse, as the runtime role: a NULL
		// resolution, acted on a message recorded as idempotent, and discarded on one that need not land.
		idem := message("authz", "document:9")
		idem.MustLand, idem.Idempotent = true, true
		enqueueAs(t, db, q, "t1", idem)
		register(t, w, Destination{Name: "authz", Idempotent: true, MustLand: true, Handler: func(context.Context, *sql.Tx, Delivery) error {
			return PermanentRefusal(errors.New("400"))
		}})
		cycle(t, w)
		cycle(t, w)
		if readRow(t, db, idem.ID).State != Parked || readRow(t, db, m.ID).State != Parked {
			t.Fatal("the fixture messages did not park")
		}
		call := func(id uuid.UUID, to, resolution any) error {
			tx, err := tenant.Begin(ctx, request, t1, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			var at time.Time
			var age float64
			return tx.QueryRowContext(ctx, `SELECT o_resolved_at, o_age_seconds FROM stego_outbox.resolve(NULL, $1, $2, $3, 'user:ops-1')`,
				id, to, resolution).Scan(&at, &age)
		}
		for name, c := range map[string]struct {
			id             uuid.UUID
			to, resolution any
		}{
			"a NULL resolution":                     {idem.ID, "done", nil},
			"acted on an idempotent row":            {idem.ID, "done", "acted"},
			"discarded on a row that need not land": {m.ID, "discarded", "discarded"},
		} {
			if err := call(c.id, c.to, c.resolution); err == nil {
				t.Errorf("%s was resolved", name)
			}
		}
		if readRow(t, db, idem.ID).State != Parked || readRow(t, db, m.ID).State != Parked {
			t.Fatal("a refused call changed a state")
		}
	})

	t.Run("ST-SUP-RP01-LC19-T01 Two tenants cannot see, write or resolve each other's messages", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, newClock())
		ctx := context.Background()
		one, two := message("billing", "charge:1"), message("billing", "charge:2")
		enqueueAs(t, db, q, "t1", one)
		enqueueAs(t, db, q, "t2", two)
		w := resolvingWorker(t, q, &fakeDecider{allow: true})
		register(t, w, Destination{Name: "billing", Handler: func(context.Context, *sql.Tx, Delivery) error {
			return PermanentRefusal(errors.New("400"))
		}})
		cycle(t, w)
		cycle(t, w)
		before := readRow(t, db, one.ID)
		if before.State != Parked || readRow(t, db, two.ID).State != Parked {
			t.Fatal("the fixture messages did not park")
		}
		t2 := testTenant(t, "t2")
		tx, err := tenant.Begin(ctx, db, t2, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		dead, err := q.DeadLetters(ctx, tx, MaxBatchSize)
		if err != nil || len(dead) != 1 || dead[0].ID != two.ID {
			t.Fatalf("t2 lists the dead letters %+v %v", dead, err)
		}
		var ids []uuid.UUID
		rows, err := tx.QueryContext(ctx, `SELECT id FROM stego_outbox.messages`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var id uuid.UUID
			if err := rows.Scan(&id); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, id)
		}
		rows.Close()
		if len(ids) != 1 || ids[0] != two.ID {
			t.Fatalf("t2 reads the queue table rows %v", ids)
		}
		if _, err := w.Resolve(ctx, tx, ResolveRequest{ID: one.ID, Destination: one.Destination, Principal: person("user:ops-1"),
			Resolution: Acted}); !errors.Is(err, ErrNotFound) {
			t.Fatalf("t2 resolving t1's message gave %v", err)
		}
		if _, err := tx.ExecContext(ctx, `SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key,
			kind, payload, outgoing_key, created_at, available_at) VALUES ($1, 't1', 'billing', 'x', 'k', '{}', 'k', now(), now())`,
			uuid.New()); err == nil || !strings.Contains(err.Error(), "row-level security") {
			t.Fatalf("an insert of a t1 row in a t2 transaction gave %v", err)
		}
		if _, err := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT s`); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(ctx, tx, t2); err != nil {
			t.Fatal(err)
		}
		if after := readRow(t, db, one.ID); after != before || auditRows(t, db, one.ID) != 0 {
			t.Fatalf("t1's message changed from %+v to %+v", before, after)
		}
	})

	t.Run("ST-SUP-RP01-LC19-T02 Only the relay functions span tenants, and they cannot be hijacked", func(t *testing.T) {
		db, dsn := testDatabase(t)
		a := admin(t, db)
		role := runtimeUser(t, dsn)
		rows, err := a.Query(`SELECT p.proname, p.prosecdef, pg_get_userbyid(p.proowner), coalesce(array_to_string(p.proconfig, ','), ''),
			has_function_privilege($1, p.oid, 'EXECUTE'), has_function_privilege('public', p.oid, 'EXECUTE')
			FROM pg_proc AS p JOIN pg_namespace AS n ON n.oid = p.pronamespace WHERE n.nspname = 'stego_outbox' ORDER BY 1`, role)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for rows.Next() {
			var name, owner, config string
			var definer, runtime, public bool
			if err := rows.Scan(&name, &definer, &owner, &config, &runtime, &public); err != nil {
				t.Fatal(err)
			}
			if !definer || owner != relayRole(t, db) || config != "search_path=pg_catalog, pg_temp" || !runtime || public {
				t.Fatalf("the function %s is definer %v, owner %s, config %q, runtime %v, public %v", name, definer, owner, config, runtime, public)
			}
			names = append(names, name)
		}
		rows.Close()
		// move has two overloads: the move with the park cause and the move of twelve arguments of the releases before
		// it (ST-SUP-RP01-LC16-T05); each is checked above.
		if strings.Join(names, ",") != "backlog,blocked,claim,claim_ahead,claim_destination,empty_private,expire_leases,failed,free_successors,move,move,oldest,purge_done,purge_parked,release,resolve" {
			t.Fatalf("the relay functions are %v", names)
		}
		var relayCommands []string
		rows, err = a.Query(`SELECT cmd FROM pg_policies WHERE schemaname = 'stego_outbox' AND $1 = ANY(roles) ORDER BY cmd`, relayRole(t, db))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var cmd string
			if err := rows.Scan(&cmd); err != nil {
				t.Fatal(err)
			}
			relayCommands = append(relayCommands, cmd)
		}
		rows.Close()
		if strings.Join(relayCommands, ",") != "DELETE,SELECT,UPDATE" {
			t.Fatalf("the relay policies are for %v", relayCommands)
		}
		var forced, deletes bool
		if err := a.QueryRow(`SELECT relforcerowsecurity, has_table_privilege($1, 'stego_outbox.messages', 'DELETE')
			FROM pg_class WHERE oid = 'stego_outbox.messages'::regclass`, role).Scan(&forced, &deletes); err != nil {
			t.Fatal(err)
		}
		if !forced || deletes {
			t.Fatalf("row-level security forced %v, runtime DELETE %v", forced, deletes)
		}
		// The runtime role puts decoys first on its search_path and in pg_temp, then claims.
		q := newQueue(t, db, nil)
		m := message("billing", "charge:1")
		enqueueAs(t, db, q, "t1", m)
		if _, err := a.Exec(`CREATE SCHEMA decoy AUTHORIZATION ` + role); err != nil {
			t.Fatal(err)
		}
		ctx := context.Background()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		for _, statement := range []string{
			`CREATE TABLE decoy.messages (id uuid)`,
			`CREATE FUNCTION decoy.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$ SELECT timestamptz '2000-01-01' $$`,
			`CREATE FUNCTION decoy.jsonb_array_elements_text(jsonb) RETURNS SETOF text LANGUAGE sql AS $$ SELECT 'billing' $$`,
			`CREATE TEMP TABLE messages (id uuid)`,
			`SET search_path = decoy, pg_temp, public`,
		} {
			if _, err := conn.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		rows, err = conn.QueryContext(ctx, `SELECT r_tenant, r_id FROM stego_outbox.claim(NULL, 32, $1, 60000)`, uuid.New())
		if err != nil {
			t.Fatal(err)
		}
		var claimed []string
		for rows.Next() {
			var tid string
			var id uuid.UUID
			if err := rows.Scan(&tid, &id); err != nil {
				t.Fatal(err)
			}
			claimed = append(claimed, tid+"/"+id.String())
		}
		rows.Close()
		if len(claimed) != 1 || claimed[0] != "t1/"+m.ID.String() {
			t.Fatalf("the claim under decoys gave %v", claimed)
		}
		// The claim of one destination reads the same objects under the same decoys (ST-SUP-RP01-LC34).
		other := message("billing", "charge:2")
		enqueueAs(t, db, q, "t2", other)
		var tid string
		var id uuid.UUID
		if err := conn.QueryRowContext(ctx, `SELECT r_tenant, r_id FROM stego_outbox.claim_destination(NULL, 32, $1, 60000, 'billing')`,
			uuid.New()).Scan(&tid, &id); err != nil || tid != "t2" || id != other.ID {
			t.Fatalf("the claim of one destination under decoys gave %s/%v, %v", tid, id, err)
		}
	})
}

func TestQueueRetention(t *testing.T) {
	t.Run("ST-SUP-RP01-LC24-T01 Done messages older than the retention are purged in batches", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		var old, recent []Message
		for i := 0; i < 70; i++ {
			old = append(old, message("audit", fmt.Sprintf("old-%d", i)))
		}
		for i := 0; i < 5; i++ {
			recent = append(recent, message("audit", fmt.Sprintf("recent-%d", i)))
		}
		parked := message("audit", "parked")
		for i := 0; i < len(old); i += MaxBatchSize {
			enqueue(t, db, q, old[i:min(i+MaxBatchSize, len(old))]...)
		}
		enqueue(t, db, q, recent...)
		enqueue(t, db, q, parked)
		now := clock.Now()
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'done', done_at = $1
			WHERE resource_key LIKE 'old-%'`, now.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'done', done_at = $1
			WHERE resource_key LIKE 'recent-%'`, now.Add(-10*time.Minute)); err != nil {
			t.Fatal(err)
		}
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching',
			parked_at = $1 WHERE resource_key = 'parked'`, now.Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		// The purge timer of the worker runs every second.
		w := newWorker(t, q, func(c *WorkerConfig) { c.Retention = time.Hour; c.PurgeEvery = time.Second })
		// Run starts the timer; the worker has no destination, and no message is due.
		done := make(chan error, 1)
		go func() { done <- w.Run(context.Background()) }()
		deadline := time.Now().Add(10 * time.Second)
		for w.Stats().PurgeBatches < 3 && time.Now().Before(deadline) {
			time.Sleep(20 * time.Millisecond)
		}
		w.StopClaiming()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		if s := w.Stats(); s.DonePurged != 70 || s.PurgeBatches != 3 {
			t.Fatalf("the purge timer removed %d in %d batches", s.DonePurged, s.PurgeBatches)
		}
		if n := count(t, db, "SELECT count(*) FROM stego_outbox.messages"); n != 6 {
			t.Fatalf("%d messages stay, want the 5 recent and the parked one", n)
		}
		if readRow(t, db, parked.ID).State != Parked {
			t.Fatal("the purge removed the parked message")
		}
		config := testConfig()
		config.Retention = 59 * time.Minute
		if _, err := NewWorker(q, config); err == nil {
			t.Fatal("a retention of 59 minutes was accepted")
		}
		if DefaultWorkerConfig().Retention != 7*24*time.Hour {
			t.Fatal("the default retention is not 7 days")
		}
	})
}

// relayCall runs one statement as the runtime role in a transaction of tenant t1 and returns its error.
func relayCall(t *testing.T, db *sql.DB, query string, args ...any) error {
	t.Helper()
	ctx := context.Background()
	tx, err := tenant.Begin(ctx, db, testTenant(t, "t1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	for rows.Next() {
	}
	rows.Close()
	return rows.Err()
}

func TestQueueRelayArguments(t *testing.T) {
	t.Run("ST-SUP-RP01-LC19-T05 Each relay function refuses arguments outside its bounds", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		mine, theirs := message("billing", "charge:1"), message("billing", "charge:2")
		enqueueAs(t, db, q, "t1", mine)
		enqueueAs(t, db, q, "t2", theirs)
		token := uuid.New()
		for _, c := range []struct {
			name  string
			query string
			args  []any
		}{
			{"a claim of 33", `SELECT * FROM stego_outbox.claim(NULL, 33, $1, 60000)`, []any{token}},
			{"a claim of 0", `SELECT * FROM stego_outbox.claim(NULL, 0, $1, 60000)`, []any{token}},
			{"a lease of 9e12 ms", `SELECT * FROM stego_outbox.claim(NULL, 32, $1, 9000000000000)`, []any{token}},
			{"a lease of 999 ms", `SELECT * FROM stego_outbox.claim(NULL, 32, $1, 999)`, []any{token}},
			{"a lease of 5 min 1 s", `SELECT * FROM stego_outbox.claim(NULL, 32, $1, 301000)`, []any{token}},
			{"a move of 2 attempts", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, 2, false, false, '', 0)`, []any{mine.ID, token}},
			{"a claim with no token", `SELECT * FROM stego_outbox.claim(NULL, 32, NULL, 60000)`, nil},
			{"a move of 5 attempts", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, 5, false, false, '', 0)`, []any{mine.ID, token}},
			{"a move of -2 attempts", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, -2, false, false, '', 0)`, []any{mine.ID, token}},
			{"a delay of two days", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 172800000, NULL, 0, false, false, '', 0)`, []any{mine.ID, token}},
			{"a negative delay", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', -1, NULL, 0, false, false, '', 0)`, []any{mine.ID, token}},
			{"a due time in 2312", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'outcome_unknown', 'reconciling', 0, '2312-01-01', 0, false, false, '', 0)`, []any{mine.ID, token}},
			{"a resend lease of 9e12 ms", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'outcome_unknown', 'dispatching', 0, NULL, 1, false, false, '', 9000000000000)`, []any{mine.ID, token}},
			{"a failure code with text", `SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, 0, false, false, 'password=hunter2 x', 0)`, []any{mine.ID, token}},
			{"a release of 2 days", `SELECT stego_outbox.release(NULL, $1, $2, 172800000, '')`, []any{mine.ID, token}},
			{"a purge of a negative age", `SELECT stego_outbox.purge_parked(NULL, 32, -1, '["billing"]')`, nil},
			{"a purge of 33", `SELECT stego_outbox.purge_parked(NULL, 33, 0, '["billing"]')`, nil},
			{"a purge with no list", `SELECT stego_outbox.purge_parked(NULL, 32, 0, NULL)`, nil},
			{"a done purge of a minute", `SELECT stego_outbox.purge_done(NULL, 32, 60000)`, nil},
		} {
			if err := relayCall(t, db, c.query, c.args...); err == nil {
				t.Fatalf("%s was accepted", c.name)
			}
		}
		// A claim of each tenant, then the probes with the claim's token and with others.
		claimed, err := q.Claim(context.Background(), 32, time.Minute)
		if err != nil || len(claimed) != 2 {
			t.Fatalf("claim: %v %v", claimed, err)
		}
		var mineD, theirsD Delivery
		for _, d := range claimed {
			if d.ID == mine.ID {
				mineD = d
			} else {
				theirsD = d
			}
		}
		count := func(query string, args ...any) int {
			t.Helper()
			ctx := context.Background()
			tx, err := tenant.Begin(ctx, db, testTenant(t, "t1"), nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			rows, err := tx.QueryContext(ctx, query, args...)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			n := 0
			for rows.Next() {
				n++
			}
			return n
		}
		// A token that is not the message's last claim learns nothing.
		if n := count(`SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, 0, false, false, '', 0)`, mine.ID, uuid.New()); n != 0 {
			t.Fatalf("a wrong token got %d rows", n)
		}
		// In a transaction of t1, the move of t2's message with t2's own token changes nothing and says nothing.
		if n := count(`SELECT * FROM stego_outbox.move(NULL, $1, $2, 'dispatching', 'pending', 0, NULL, 0, false, false, '', 0)`, theirs.ID, theirsD.Receipt.Token); n != 0 {
			t.Fatalf("t1 moved or read t2's message: %d rows", n)
		}
		if readRow(t, db, theirs.ID).State != Dispatching {
			t.Fatal("t1 moved t2's message")
		}
		// A release of a dispatching message is refused: its next step is a send, not a wait. A release with a token
		// that does not match changes nothing.
		before := readRow(t, db, mine.ID)
		var released int64
		if err := db.QueryRow(`SELECT stego_outbox.release(NULL, $1, $2, 0, '')`, mine.ID, mineD.Receipt.Token).Scan(&released); err != nil || released != 0 {
			t.Fatalf("the release of a dispatching message gave %d, %v", released, err)
		}
		if err := db.QueryRow(`SELECT stego_outbox.release(NULL, $1, $2, 0, '')`, mine.ID, uuid.New()).Scan(&released); err != nil || released != 0 {
			t.Fatalf("the release with a wrong token gave %d, %v", released, err)
		}
		if readRow(t, db, mine.ID) != before {
			t.Fatal("a refused call changed the row")
		}
		// A release of a pending message is refused.
		pending := message("billing", "charge:9")
		enqueueAs(t, db, q, "t1", pending)
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET lease_token = $2, lease_until = now() + interval '1 minute'
			WHERE id = $1`, pending.ID, token); err != nil {
			t.Fatal(err)
		}
		if err := db.QueryRow(`SELECT stego_outbox.release(NULL, $1, $2, 0, '')`, pending.ID, token).Scan(&released); err != nil || released != 0 {
			t.Fatalf("the release of a pending message gave %d, %v", released, err)
		}
		// A parked message enqueued as must land is kept by the purge, whatever list it is given.
		land := message("billing", "charge:3")
		land.MustLand = true
		enqueueAs(t, db, q, "t1", land)
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching',
			parked_at = now() - interval '1 day' WHERE id = $1`, land.ID); err != nil {
			t.Fatal(err)
		}
		var purged int64
		if err := db.QueryRow(`SELECT stego_outbox.purge_parked(NULL, 32, 0, '["billing"]')`).Scan(&purged); err != nil || purged != 0 {
			t.Fatalf("the purge removed %d must-land messages: %v", purged, err)
		}
	})

	t.Run("ST-SUP-RP01-LC08-T01 The transition table of the relay function move is the state machine's", func(t *testing.T) {
		db, _ := testDatabase(t)
		for _, from := range States() {
			for _, to := range States() {
				err := relayCall(t, db, `SELECT * FROM stego_outbox.move(NULL, $1, $2, $3, $4, 0, NULL, 0, false, false, '', 60000)`,
					uuid.New(), uuid.New(), string(from), string(to))
				// The person's moves from parked go through Resolve, not through the relay function.
				want := Transition(from, to) == nil && from != Parked
				if (err == nil) != want {
					t.Fatalf("move from %s to %s gave %v, want allowed %v", from, to, err, want)
				}
			}
		}
	})
}

func TestQueueRelayRoles(t *testing.T) {
	t.Run("ST-SUP-RP01-LC19-T04 Only the worker role can run the relay functions, but resolve and failed", func(t *testing.T) {
		db, dsn := testDatabase(t)
		request := requestPool(t, db)
		token := uuid.New()
		calls := []string{
			`SELECT * FROM stego_outbox.claim(NULL, 1, '` + token.String() + `', 60000)`,
			`SELECT * FROM stego_outbox.move(NULL, '` + uuid.NewString() + `', '` + token.String() + `', 'dispatching', 'pending', 0, NULL, 0, false, false, '', 0)`,
			`SELECT stego_outbox.release(NULL, '` + uuid.NewString() + `', '` + token.String() + `', 0, '')`,
			`SELECT stego_outbox.purge_parked(NULL, 1, 0, '[]')`,
			`SELECT stego_outbox.purge_done(NULL, 1, 3600000)`,
			`SELECT * FROM stego_outbox.blocked(NULL, 1)`,
			`SELECT * FROM stego_outbox.oldest(NULL)`,
			`SELECT * FROM stego_outbox.backlog(NULL, '[]')`,
		}
		for _, call := range calls {
			if err := relayCall(t, request, call); err == nil || !strings.Contains(err.Error(), "permission denied") {
				t.Fatalf("the runtime role ran %s: %v", call, err)
			}
			if err := relayCall(t, db, call); err != nil {
				t.Fatalf("the worker role could not run %s: %v", call, err)
			}
		}
		var request0 string
		if err := request.QueryRow(`SELECT current_user`).Scan(&request0); err != nil {
			t.Fatal(err)
		}
		rows, err := admin(t, db).Query(`SELECT p.proname, array_to_string(ARRAY(SELECT a.grantee::regrole::text FROM aclexplode(p.proacl) AS a
			WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner ORDER BY 1), ',')
			FROM pg_proc AS p JOIN pg_namespace AS n ON n.oid = p.pronamespace WHERE n.nspname = 'stego_outbox'`)
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var name, grantees string
			if err := rows.Scan(&name, &grantees); err != nil {
				t.Fatal(err)
			}
			want := runtimeUser(t, dsn)
			if name == "resolve" || name == "empty_private" || name == "failed" {
				// Resolve and the empty of the private messages of a deleted row (ST-SUP-RP01-LC41) run on the request
				// path too, in a transaction of the message's tenant. failed gives one number and one time for a job that
				// retires, and names no tenant and no message.
				want = strings.Join(sortedRoles(request0, want), ",")
			}
			if grantees != want {
				t.Fatalf("EXECUTE on %s goes to %q, want %q", name, grantees, want)
			}
		}
		rows.Close()
		var del, upd bool
		if err := admin(t, db).QueryRow(`SELECT has_table_privilege($1, 'stego_outbox.messages', 'DELETE'),
			has_table_privilege($1, 'stego_outbox.messages', 'TRUNCATE')`, request0).Scan(&del, &upd); err != nil || del || upd {
			t.Fatalf("the runtime role holds DELETE %v or TRUNCATE %v on the queue table: %v", del, upd, err)
		}
	})

	t.Run("ST-SUP-RP01-LC19-T06 The purge of parked messages refuses a negative age and keeps must-land messages", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		land, other := message("billing", "charge:1"), message("billing", "charge:2")
		land.MustLand = true
		enqueueAs(t, db, q, "t1", land, other)
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching',
			parked_at = now() - interval '400 days'`); err != nil {
			t.Fatal(err)
		}
		if err := relayCall(t, db, `SELECT stego_outbox.purge_parked(NULL, 32, -1000, '["billing"]')`); err == nil {
			t.Fatal("a purge of the age -1 s was accepted")
		}
		var purged int64
		if err := db.QueryRow(`SELECT stego_outbox.purge_parked(NULL, 32, 0, '["billing"]')`).Scan(&purged); err != nil || purged != 1 {
			t.Fatalf("the purge removed %d: %v", purged, err)
		}
		var mustLand bool
		if err := admin(t, db).QueryRow(`SELECT must_land FROM stego_outbox.messages WHERE id = $1`, land.ID).Scan(&mustLand); err != nil || !mustLand {
			t.Fatalf("the must-land message is gone or not marked: %v %v", mustLand, err)
		}
		if count(t, db, `SELECT count(*) FROM stego_outbox.messages WHERE id = $1`, other.ID) != 0 {
			t.Fatal("the other message was kept")
		}
	})

	t.Run("ST-SUP-RP01-LC19-T07 A move checks the tenant setting when it is set", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		ctx := context.Background()
		m := message("billing", "charge:1")
		enqueueAs(t, db, q, "t1", m)
		claimed, err := q.Claim(ctx, 1, time.Minute)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("claim: %v %v", claimed, err)
		}
		r := claimed[0].Receipt
		move := func(tenantID string, to State) (bool, error) {
			t.Helper()
			var tx *sql.Tx
			if tenantID == "" {
				tx, err = db.BeginTx(ctx, nil)
			} else {
				tx, err = tenant.Begin(ctx, db, testTenant(t, tenantID), nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			receipt := r
			ok, _, err := q.move(ctx, tx, &receipt, to, change{failureCode: "x"})
			if err == nil && ok {
				err = tx.Commit()
			}
			return ok, err
		}
		before := readRow(t, db, m.ID)
		if ok, err := move("t2", Pending); ok || err != nil {
			t.Fatalf("the move in a t2 transaction gave %v, %v", ok, err)
		}
		if readRow(t, db, m.ID) != before {
			t.Fatal("the move in a t2 transaction changed the row")
		}
		if ok, err := move("t1", OutcomeUnknown); !ok || err != nil {
			t.Fatalf("the move in a t1 transaction gave %v, %v", ok, err)
		}
		// The worker's next claim takes the message in outcome unknown under a new lease; a move with no tenant set
		// is allowed.
		claimed, err = q.Claim(ctx, 1, time.Minute)
		if err != nil || len(claimed) != 1 {
			t.Fatalf("claim: %v %v", claimed, err)
		}
		r = claimed[0].Receipt
		if ok, err := move("", Parked); !ok || err != nil {
			t.Fatalf("the move with no tenant set gave %v, %v", ok, err)
		}
	})
}

func TestQueueMigration(t *testing.T) {
	t.Run("ST-SUP-RP01-LC19-T08 The migration leaves the relay role no CREATE on the schema", func(t *testing.T) {
		// The relay role is a lower-case name of the form <service role prefix>_outbox_relay, apart from the other
		// two roles.
		for _, roles := range [][3]string{{"stego_relay", "rt", "wk"}, {"outbox_relay", "rt", "wk"}, {"Shop_outbox_relay", "rt", "wk"},
			{"shop_outbox_relay'", "rt", "wk"}, {"x_outbox_relay", "x_outbox_relay", "wk"}, {"x_outbox_relay", "rt", "x_outbox_relay"}, {"x_outbox_relay", "rt", "rt"}} {
			if _, err := Migration(roles[0], roles[1], roles[2]); err == nil {
				t.Errorf("the roles %v are accepted", roles)
			}
		}
		f := newMigrationFixture(t)
		member, stranger := f.owner("outbox_owner", "CREATEROLE", true), f.owner("outbox_stranger", "CREATEROLE", false)
		if err := f.run(member); err != nil {
			t.Fatalf("the migration as a member of the relay role: %v", err)
		}
		err := f.run(stranger)
		if err == nil || !strings.Contains(err.Error(), "needs membership in "+f.relay+" WITH SET TRUE") {
			t.Fatalf("the migration as a role with no membership gave %v", err)
		}
	})
	t.Run("ST-SUP-RP01-LC19-T10 A migration owner without CREATEROLE runs the migration again", func(t *testing.T) {
		f := newMigrationFixture(t)
		owner := f.owner("outbox_plain", "NOCREATEROLE", true)
		var createRole bool
		if err := f.root.QueryRowContext(context.Background(),
			`SELECT rolcreaterole FROM pg_catalog.pg_roles WHERE rolname = $1`, owner).Scan(&createRole); err != nil {
			t.Fatal(err)
		}
		if createRole {
			t.Fatal("the owner has CREATEROLE")
		}
		if err := f.run(owner); err != nil {
			t.Fatalf("the migration as an owner without CREATEROLE: %v", err)
		}
		// A migration login that holds only SET membership in a NOLOGIN owner takes the owner with SET LOCAL ROLE,
		// as the migration job does; the text returns to the owner, not to the login, so it passes twice.
		ctx := context.Background()
		nologin := f.owner("outbox_group", "NOCREATEROLE", true)
		migrator := f.owner("outbox_login", "NOCREATEROLE", false)
		if _, err := f.root.ExecContext(ctx, "ALTER ROLE "+nologin+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		if _, err := f.root.ExecContext(ctx, "GRANT "+nologin+" TO "+migrator+" WITH SET TRUE, INHERIT FALSE"); err != nil {
			t.Fatal(err)
		}
		dsn := pgtest.Database(t, "outbox_login")
		u, err := url.Parse(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.root.ExecContext(ctx, "ALTER DATABASE "+strings.TrimPrefix(u.Path, "/")+" OWNER TO "+nologin); err != nil {
			t.Fatal(err)
		}
		u.User = url.UserPassword(migrator, f.password)
		login, err := sql.Open("pgx", u.String())
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = login.Close() }()
		for run := 1; run <= 2; run++ {
			tx, err := login.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, "SET LOCAL ROLE "+nologin); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, f.ddl); err != nil {
				_ = tx.Rollback()
				t.Fatalf("run %d of the migration by a login with SET membership only in the owner: %v", run, err)
			}
			var role string
			if err := tx.QueryRowContext(ctx, "SELECT current_user").Scan(&role); err != nil || role != nologin {
				t.Fatalf("the text left the role %s, want the owner %s: %v", role, nologin, err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
		}
		var create bool
		if err := login.QueryRowContext(ctx, "SELECT has_schema_privilege($1, 'stego_outbox', 'CREATE')", f.relay).Scan(&create); err != nil || create {
			t.Fatalf("the relay role keeps CREATE on stego_outbox: %v, %v", create, err)
		}
	})
}

func TestSharedRelayRole(t *testing.T) {
	t.Run("ST-SUP-RP01-LC19-T11 A queue whose relay functions belong to the shared role stego_outbox_relay is refused with the remedy, and passes after it", func(t *testing.T) {
		f := newMigrationFixture(t)
		ctx := context.Background()
		db, err := sql.Open("pgx", pgtest.Database(t, "outbox_shared"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = db.Close() }()
		// The queue of a runtime before v0.31.0: a relay function of the shared role. The role is of the server,
		// so it is made only when it is missing, and dropped at the end.
		if _, err := f.root.ExecContext(ctx, `DO $$ BEGIN CREATE ROLE stego_outbox_relay NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END $$`); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = f.root.ExecContext(context.Background(), "DROP ROLE IF EXISTS stego_outbox_relay") })
		for _, statement := range []string{
			"CREATE SCHEMA stego_outbox",
			"CREATE FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) RETURNS integer LANGUAGE sql AS 'SELECT 1'",
			"ALTER FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) OWNER TO stego_outbox_relay",
		} {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		_, err = db.ExecContext(ctx, f.ddl)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "55000" || !strings.Contains(pgErr.Message, "stego_outbox_relay") ||
			!strings.Contains(pgErr.Message, "DROP OWNED BY stego_outbox_relay") || !strings.Contains(pgErr.Message, "run the migration job again") {
			t.Fatalf("the migration on a queue of the shared relay role gave %v, want a refusal (55000) that names stego_outbox_relay and the remedy", err)
		}
		var made bool
		if err := db.QueryRowContext(ctx, "SELECT to_regclass('stego_outbox.messages') IS NOT NULL").Scan(&made); err != nil || made {
			t.Fatalf("the refused migration made the queue table (%v): %v", made, err)
		}
		// The remedy that the refusal names, and the migration passes.
		for _, statement := range []string{"DROP OWNED BY stego_outbox_relay", "DROP ROLE stego_outbox_relay"} {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatalf("%s: %v", statement, err)
			}
		}
		if _, err := db.ExecContext(ctx, f.ddl); err != nil {
			t.Fatalf("the migration after the remedy: %v", err)
		}
	})
}

// migrationFixture holds a server with the relay role of the test, a runtime role and a worker role, and the
// migration text for them.
type migrationFixture struct {
	t        *testing.T
	root     *sql.DB
	password string
	relay    string
	ddl      string
}

func newMigrationFixture(t *testing.T) *migrationFixture {
	t.Helper()
	root, err := sql.Open("pgx", pgtest.DSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = root.Close() })
	suffix := randomSuffix(t)
	runtime, worker, relay := "outbox_rt_"+suffix, "outbox_wk_"+suffix, "outbox_"+suffix+RelaySuffix
	ctx := context.Background()
	for _, r := range []string{runtime, worker} {
		if _, err := root.ExecContext(ctx, "CREATE ROLE "+r+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = root.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+r) })
	}
	// The relay role of the test exists before the migration, as the tenancy role migration makes it.
	if _, err := root.ExecContext(ctx, "CREATE ROLE "+relay+" NOLOGIN NOINHERIT"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = root.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+relay) })
	ddl, err := Migration(relay, runtime, worker)
	if err != nil {
		t.Fatal(err)
	}
	return &migrationFixture{t: t, root: root, password: randomSuffix(t), relay: relay, ddl: ddl}
}

// owner makes a login role with the given attribute, not a superuser, and grants it SET membership in the relay
// role, with no INHERIT, when member is true.
func (f *migrationFixture) owner(prefix, attribute string, member bool) string {
	f.t.Helper()
	ctx := context.Background()
	r := prefix + "_" + randomSuffix(f.t)
	if _, err := f.root.ExecContext(ctx, "CREATE ROLE "+r+" LOGIN "+attribute+" NOSUPERUSER PASSWORD '"+f.password+"'"); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { _, _ = f.root.ExecContext(context.Background(), "DROP ROLE IF EXISTS "+r) })
	if member {
		if _, err := f.root.ExecContext(ctx, `GRANT `+f.relay+` TO `+r+` WITH SET TRUE, INHERIT FALSE`); err != nil {
			f.t.Fatal(err)
		}
	}
	return r
}

// run gives a new database to owner, runs the migration in it as owner, checks that the relay role keeps no CREATE
// on the schema, and runs the migration a second time.
func (f *migrationFixture) run(owner string) error {
	t := f.t
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.Database(t, "outbox_owner")
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	name := strings.TrimPrefix(u.Path, "/")
	if _, err := f.root.ExecContext(ctx, "ALTER DATABASE "+name+" OWNER TO "+owner); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pgtest.DropDatabase(t, f.root, name) })
	u.User = url.UserPassword(owner, f.password)
	ownerDB, err := sql.Open("pgx", u.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ownerDB.Close() }()
	if _, err := ownerDB.ExecContext(ctx, f.ddl); err != nil {
		return err
	}
	var create, public bool
	if err := ownerDB.QueryRowContext(ctx, `SELECT has_schema_privilege($1, 'stego_outbox', 'CREATE'), has_schema_privilege($1, 'public', 'CREATE')`,
		f.relay).Scan(&create, &public); err != nil {
		t.Fatal(err)
	}
	if create || public {
		t.Fatalf("the relay role keeps CREATE on the schema stego_outbox (%v) or has it on public (%v)", create, public)
	}
	// The text runs again with no error.
	_, err = ownerDB.ExecContext(ctx, f.ddl)
	return err
}

// sortedRoles gives the role names in the order of the regrole text sort of the EXECUTE grantee list.
func sortedRoles(roles ...string) []string {
	sort.Strings(roles)
	return roles
}

// olderMove is the statement with which a worker of runtime v0.215.0 moves a claimed message.
const olderMove = `SELECT * FROM stego_outbox.move($1::timestamptz, $2::uuid, $3::uuid, $4::text, $5::text, $6::bigint, $7::timestamptz, $8::bigint, $9::boolean, $10::boolean, $11::text, $12::bigint)`

// queueRoles gives the relay, runtime and worker roles of the test database of db.
func queueRoles(t testing.TB, db *sql.DB) (string, string, string) {
	t.Helper()
	var runtimeRole, workerRole string
	if err := requestPool(t, db).QueryRow("SELECT current_user").Scan(&runtimeRole); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow("SELECT current_user").Scan(&workerRole); err != nil {
		t.Fatal(err)
	}
	return relayRole(t, db), runtimeRole, workerRole
}

// migrateOlder runs the migration of runtime v0.215.0 on the test database of db as its superuser.
func migrateOlder(t testing.TB, db *sql.DB) {
	t.Helper()
	relay, runtimeRole, workerRole := queueRoles(t, db)
	text := strings.NewReplacer("{{relay}}", `"`+relay+`"`, "{{relay_text}}", "'"+relay+"'", "{{runtime}}", `"`+runtimeRole+`"`,
		"{{worker}}", `"`+workerRole+`"`).Replace(olderMigration)
	if _, err := admin(t, db).ExecContext(context.Background(), text); err != nil {
		t.Fatalf("the migration of runtime v0.215.0: %v", err)
	}
}

// migrate runs Migration of this release on the test database of db again.
func migrate(t testing.TB, db *sql.DB) {
	t.Helper()
	ddl, err := Migration(queueRoles(t, db))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin(t, db).ExecContext(context.Background(), ddl); err != nil {
		t.Fatalf("the migration: %v", err)
	}
}

// checkManifest checks the test database of db against Manifest: each relay function, also each move, SECURITY
// DEFINER with its search path, owned by the relay role, run only by the roles of the manifest, and no other function
// in the schema.
func checkManifest(t testing.TB, db *sql.DB) {
	t.Helper()
	m, err := Manifest(queueRoles(t, db))
	if err != nil {
		t.Fatal(err)
	}
	if err := admin(t, db).QueryRow("SELECT pg_get_userbyid(relowner) FROM pg_class WHERE oid = 'stego_outbox.messages'::regclass").Scan(&m.Owner); err != nil {
		t.Fatal(err)
	}
	if err := manifest.Check(context.Background(), admin(t, db), m); err != nil {
		t.Fatalf("the database does not satisfy the manifest: %v", err)
	}
}

// moves gives each move of the schema with the number of its argument defaults.
func moves(t testing.TB, db *sql.DB) map[string]int {
	t.Helper()
	rows, err := admin(t, db).Query(`SELECT p.oid::regprocedure::text, p.pronargdefaults FROM pg_proc AS p
		WHERE p.proname = 'move' AND p.pronamespace = 'stego_outbox'::regnamespace`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	found := map[string]int{}
	for rows.Next() {
		var signature string
		var defaults int
		if err := rows.Scan(&signature, &defaults); err != nil {
			t.Fatal(err)
		}
		found[signature] = defaults
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return found
}

// olderMoveOn moves the claimed message of d to the state to with the statement of a worker of runtime v0.215.0 on
// the connection c, and gives the result of the move.
func olderMoveOn(t testing.TB, c interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}, clock *fakeClock, d Delivery, to State, code string) string {
	t.Helper()
	var result, state string
	var seconds sql.NullFloat64
	var attempts, conflicts, lookups int64
	if err := c.QueryRowContext(context.Background(), olderMove, clock.Now(), d.Receipt.ID, d.Receipt.Token, string(d.Receipt.State), string(to),
		int64(0), nil, int64(0), false, false, code, int64(0)).Scan(&result, &state, &seconds, &attempts, &conflicts, &lookups); err != nil {
		t.Fatalf("the move of twelve arguments of a worker of runtime v0.215.0: %v", err)
	}
	return result
}

func TestQueueOlderRelease(t *testing.T) {
	const (
		twelve   = "stego_outbox.move(timestamp with time zone,uuid,uuid,text,text,bigint,timestamp with time zone,bigint,boolean,boolean,text,bigint)"
		thirteen = "stego_outbox.move(timestamp with time zone,uuid,uuid,text,text,bigint,timestamp with time zone,bigint,boolean,boolean,text,bigint,text)"
	)
	wantMoves := func(t *testing.T, db *sql.DB) {
		t.Helper()
		if found := moves(t, db); len(found) != 2 || found[twelve] != 0 || found[thirteen] != 0 {
			t.Fatalf("the moves are %v, want the move of twelve and of thirteen arguments, with no default", found)
		}
	}
	t.Run("ST-SUP-RP01-LC16-T05 A worker of the release before the park cause moves its messages during the rollout", func(t *testing.T) {
		db, _ := testDatabase(t)
		ctx := context.Background()
		// The database as the migration of runtime v0.215.0 made it.
		if _, err := admin(t, db).ExecContext(ctx, "DROP SCHEMA stego_outbox CASCADE"); err != nil {
			t.Fatal(err)
		}
		migrateOlder(t, db)
		clock := newClock()
		q := newQueue(t, db, clock)
		first, second, third := message("audit", "first"), message("audit", "second"), message("audit", "third")
		enqueue(t, db, q, first, second, third)
		claimed, err := q.Claim(ctx, 8, time.Minute)
		if err != nil || len(claimed) != 3 {
			t.Fatalf("the claim gave %d messages: %v", len(claimed), err)
		}
		byID := map[uuid.UUID]Delivery{}
		for _, d := range claimed {
			byID[d.ID] = d
		}
		// The older worker's connection prepares its move before the migration of this release.
		older, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = older.Close() }()
		if r := olderMoveOn(t, older, clock, byID[first.ID], Done, ""); r != "moved" {
			t.Fatalf("the older move before the migration gave %s", r)
		}
		migrate(t, db)
		// The same connection with its prepared move, and a new connection, after the migration.
		if r := olderMoveOn(t, older, clock, byID[second.ID], Parked, "delivery-refused"); r != "moved" {
			t.Fatalf("the older move on its prepared connection after the migration gave %s", r)
		}
		if r := olderMoveOn(t, db, clock, byID[third.ID], Done, ""); r != "moved" {
			t.Fatalf("the older move on a new connection after the migration gave %s", r)
		}
		if a, b, c := readRow(t, db, first.ID), readRow(t, db, second.ID), readRow(t, db, third.ID); a.State != Done || b.State != Parked ||
			b.FailureCode != "delivery-refused" || b.ParkedFrom.String != "dispatching" || c.State != Done {
			t.Fatalf("the messages are %+v, %+v and %+v", a, b, c)
		}
		if count(t, db, "SELECT count(*) FROM stego_outbox.messages WHERE id = $1 AND park_cause IS NULL", second.ID) != 1 {
			t.Fatal("the older move wrote a park cause")
		}
		if dead, err := deadLetters(t, db, q, MaxBatchSize); err != nil || len(dead) != 1 || dead[0].ID != second.ID ||
			dead[0].FailureCode != "delivery-refused" || dead[0].Cause != CauseRefused {
			t.Fatalf("the dead letters are %+v %v", dead, err)
		}
		wantMoves(t, db)
		checkManifest(t, db)
	})
	t.Run("ST-SUP-RP01-LC16-T06 The migration of the release before the park cause, run again over this one, leaves each move one match", func(t *testing.T) {
		db, _ := testDatabase(t)
		ctx := context.Background()
		clock := newClock()
		q := newQueue(t, db, clock)
		migrateOlder(t, db)
		older, newer := message("audit", "older"), message("audit", "newer")
		enqueue(t, db, q, older, newer)
		claimed, err := q.Claim(ctx, 8, time.Minute)
		if err != nil || len(claimed) != 2 {
			t.Fatalf("the claim gave %d messages: %v", len(claimed), err)
		}
		for _, d := range claimed {
			if d.ID == older.ID {
				if r := olderMoveOn(t, db, clock, d, Done, ""); r != "moved" {
					t.Fatalf("the older move after the older migration gave %s", r)
				}
				continue
			}
			if ok, err := q.acknowledge(ctx, d.Receipt); err != nil || !ok {
				t.Fatalf("the move of this release after the older migration: %v %v", ok, err)
			}
		}
		if a, b := readRow(t, db, older.ID), readRow(t, db, newer.ID); a.State != Done || b.State != Done {
			t.Fatalf("the messages are %+v and %+v", a, b)
		}
		wantMoves(t, db)
		// This migration, run again, makes the move of twelve arguments the wrapper again.
		migrate(t, db)
		wantMoves(t, db)
		checkManifest(t, db)
	})
}

// olderMigration is the migration text of the outbox of runtime v0.215.0, the release before the park cause (and of
// v0.216.0, whose outbox is the same), as Migration of that release gives it, with the role placeholders of
// Migration. Its move has twelve arguments. TestQueueOlderRelease runs it over the migration of this release
// (ST-SUP-RP01-LC16-T05, ST-SUP-RP01-LC16-T06; security review sec-52, L1).
const olderMigration = `CREATE SCHEMA IF NOT EXISTS stego_outbox;

DO $do$ BEGIN
	-- Only a role with CREATEROLE can run CREATE ROLE, even for a role that exists, so the text creates the role
	-- only when it is missing; the tenancy role migration makes it. A run at the same time that creates it first is
	-- not an error.
	IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = {{relay_text}}) THEN
		CREATE ROLE {{relay}} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
	END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $do$;

DO $do$ BEGIN
	-- The owner makes the relay functions as the relay role, so it needs SET membership in it; it needs no INHERIT.
	IF NOT pg_catalog.pg_has_role(CURRENT_USER, {{relay_text}}, 'SET') THEN
		RAISE EXCEPTION 'outbox: the migration role % needs membership in % WITH SET TRUE', CURRENT_USER, {{relay_text}}
			USING HINT = 'GRANT ' || pg_catalog.quote_ident({{relay_text}}) || ' TO ' || pg_catalog.quote_ident(CURRENT_USER) || ' WITH SET TRUE, INHERIT FALSE';
	END IF;
END $do$;

DO $do$ BEGIN
	-- Before v0.31.0 the relay functions belonged to the shared role stego_outbox_relay. This release has no upgrade
	-- path from it (ST-SUP-Q121 (b)): the text refuses such a queue with the remedy, before it makes anything, instead
	-- of failing on a function that it may not replace.
	IF {{relay_text}} <> 'stego_outbox_relay' AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p
		JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace JOIN pg_catalog.pg_roles AS r ON r.oid = p.proowner
		WHERE n.nspname = 'stego_outbox' AND r.rolname = 'stego_outbox_relay') THEN
		RAISE EXCEPTION 'outbox: the relay functions of stego_outbox belong to the shared role stego_outbox_relay of a runtime before v0.31.0, and this release has no upgrade path from it; as a superuser, run DROP OWNED BY stego_outbox_relay and DROP ROLE stego_outbox_relay in this database, then run the migration job again'
			USING ERRCODE = 'object_not_in_prerequisite_state';
	END IF;
END $do$;

CREATE TABLE IF NOT EXISTS stego_outbox.messages (
	id uuid PRIMARY KEY,
	sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
	tenant_id text NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 255),
	destination text NOT NULL CHECK (destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
	resource_key text NOT NULL CHECK (octet_length(resource_key) BETWEEN 1 AND 256),
	kind text NOT NULL CHECK (kind ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
	payload bytea NOT NULL CONSTRAINT messages_payload_check CHECK (octet_length(payload) >= 1 AND octet_length(payload) <= 1048576),
	outgoing_key text NOT NULL CHECK (octet_length(outgoing_key) BETWEEN 1 AND 255),
	group_id text NOT NULL DEFAULT '' CHECK (octet_length(group_id) <= 255),
	principal text NOT NULL DEFAULT '' CHECK (octet_length(principal) <= 255),
	origin text NOT NULL DEFAULT '' CHECK (octet_length(origin) <= 255),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN
		('pending', 'dispatching', 'outcome_unknown', 'reconciling', 'done', 'parked', 'discarded')),
	created_at timestamptz NOT NULL,
	available_at timestamptz NOT NULL,
	attempts bigint NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	conflicts bigint NOT NULL DEFAULT 0 CHECK (conflicts >= 0),
	lookups bigint NOT NULL DEFAULT 0 CHECK (lookups >= 0),
	lease_token uuid,
	lease_until timestamptz,
	last_token uuid,
	must_land boolean NOT NULL DEFAULT false,
	idempotent boolean NOT NULL DEFAULT false,
	dispatched_at timestamptz,
	failure_code text NOT NULL DEFAULT '' CHECK (octet_length(failure_code) <= 128),
	parked_from text CHECK (parked_from IN ('dispatching', 'outcome_unknown', 'reconciling')),
	parked_at timestamptz,
	done_at timestamptz,
	resolved_by text CHECK (octet_length(resolved_by) <= 255),
	resolved_at timestamptz,
	resolution text CHECK (resolution IN ('acted', 'not_acted', 'discarded')),
	source_partition integer,
	source_offset bigint,
	place bigint,
	CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
	CHECK ((state = 'parked') = (parked_from IS NOT NULL)),
	CONSTRAINT messages_source_check CHECK ((source_partition IS NULL) = (source_offset IS NULL)
		AND source_partition >= 0 AND source_offset >= 0 AND (place IS NULL OR source_offset IS NOT NULL) AND place >= 1)
);

-- A queue of an earlier migration gets the source position of the Kafka inbox and the place of a record that comes
-- again (ST-SUP-RP01-LC03, ST-SUP-RP01-LC35): three nullable columns with no default, which change no row, and their
-- check, which holds on each row that has them NULL. The catalog is read first, so a run that changes nothing takes
-- no lock on the queue.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'place' AND NOT a.attisdropped) THEN
		PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS source_partition integer,
			ADD COLUMN IF NOT EXISTS source_offset bigint, ADD COLUMN IF NOT EXISTS place bigint,
			ADD CONSTRAINT messages_source_check CHECK ((source_partition IS NULL) = (source_offset IS NULL)
				AND source_partition >= 0 AND source_offset >= 0 AND (place IS NULL OR source_offset IS NOT NULL) AND place >= 1);
	END IF;
END $do$;

-- A queue of an earlier migration gets the column idempotent. The catalog is read first, because ADD COLUMN IF NOT
-- EXISTS takes ACCESS EXCLUSIVE on the queue even when the column is there, and the job runs this text at each run.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'idempotent' AND NOT a.attisdropped) THEN
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS idempotent boolean NOT NULL DEFAULT false;
	END IF;
END $do$;

-- The payload is stored as bytea, exactly the bytes that Enqueue checked, and a destination may carry up to 1 MiB
-- (MaxDestinationPayloadBytes) of them (ST-SUP-RP01-LC28). A table of an earlier migration with a jsonb payload
-- column is changed to bytea, and the check is changed only when its definition differs: it is added NOT VALID and
-- then validated, and each step waits at most the lock timeout for its lock.
DO $do$
DECLARE
	want constant text := 'CHECK (((octet_length(payload) >= 1) AND (octet_length(payload) <= 1048576)))';
	have text;
BEGIN
	PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
	IF (SELECT pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute AS a
		WHERE a.attrelid = 'stego_outbox.messages'::regclass AND a.attname = 'payload') = 'jsonb' THEN
		-- jsonb kept the values of a payload but not its bytes, so an audit-sink message stored before this change
		-- is no longer the canonical form that the sink checks, and would park. The migration runs only when no
		-- such message is open. The owner sees every row only while row-level security is not forced on it; the
		-- change is undone with the transaction when the check fails.
		ALTER TABLE stego_outbox.messages NO FORCE ROW LEVEL SECURITY;
		IF EXISTS (SELECT 1 FROM stego_outbox.messages AS m WHERE m.destination = 'audit-sink'
			AND m.state NOT IN ('done', 'discarded')) THEN
			RAISE EXCEPTION 'outbox: open audit-sink messages are stored as jsonb; drain them first, then run this migration again'
				USING HINT = 'run the outbox worker until no audit-sink message is pending, dispatching, outcome_unknown, reconciling or parked';
		END IF;
		ALTER TABLE stego_outbox.messages FORCE ROW LEVEL SECURITY;
		ALTER TABLE stego_outbox.messages DROP CONSTRAINT IF EXISTS messages_payload_check;
		ALTER TABLE stego_outbox.messages ALTER COLUMN payload TYPE bytea
			USING pg_catalog.convert_to(payload::text, 'UTF8');
	END IF;
	SELECT pg_catalog.pg_get_constraintdef(c.oid) INTO have FROM pg_catalog.pg_constraint AS c
		WHERE c.conname = 'messages_payload_check' AND c.conrelid = 'stego_outbox.messages'::regclass;
	IF have IS DISTINCT FROM want THEN
		IF have IS NOT NULL THEN
			ALTER TABLE stego_outbox.messages DROP CONSTRAINT messages_payload_check;
		END IF;
		ALTER TABLE stego_outbox.messages ADD CONSTRAINT messages_payload_check
			CHECK (octet_length(payload) >= 1 AND octet_length(payload) <= 1048576) NOT VALID;
		ALTER TABLE stego_outbox.messages VALIDATE CONSTRAINT messages_payload_check;
	END IF;
END $do$;

DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_open_order') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_open_order ON stego_outbox.messages (tenant_id, destination, resource_key, sequence)
	WHERE state NOT IN ('done', 'discarded');
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_open_place') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_open_place ON stego_outbox.messages (tenant_id, destination, resource_key)
	WHERE state NOT IN ('done', 'discarded') AND place IS NOT NULL;
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_due') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_due ON stego_outbox.messages (available_at, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_done') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_done ON stego_outbox.messages (done_at) WHERE state = 'done';
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_destination_due') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_destination_due ON stego_outbox.messages (destination, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');
END IF;
END $catalog$;

DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c WHERE c.oid = ('stego_outbox.messages')::pg_catalog.regclass AND c.relrowsecurity AND c.relforcerowsecurity)), false) THEN
ALTER TABLE stego_outbox.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE stego_outbox.messages FORCE ROW LEVEL SECURITY;
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_tenant' AND p.polcmd = '*' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[('{{runtime}}')::pg_catalog.regrole::pg_catalog.oid, ('{{worker}}')::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM '(tenant_id = current_setting(''app.tenant''::text, true))' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM '(tenant_id = current_setting(''app.tenant''::text, true))')), false) THEN
DROP POLICY IF EXISTS messages_tenant ON stego_outbox.messages;
CREATE POLICY messages_tenant ON stego_outbox.messages TO {{runtime}}, {{worker}}
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_select' AND p.polcmd = 'r' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM NULL)), false) THEN
DROP POLICY IF EXISTS messages_relay_select ON stego_outbox.messages;
CREATE POLICY messages_relay_select ON stego_outbox.messages FOR SELECT TO {{relay}} USING (true);
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_update' AND p.polcmd = 'w' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM 'true')), false) THEN
DROP POLICY IF EXISTS messages_relay_update ON stego_outbox.messages;
CREATE POLICY messages_relay_update ON stego_outbox.messages FOR UPDATE TO {{relay}} USING (true) WITH CHECK (true);
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_delete' AND p.polcmd = 'd' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM NULL)), false) THEN
DROP POLICY IF EXISTS messages_relay_delete ON stego_outbox.messages;
CREATE POLICY messages_relay_delete ON stego_outbox.messages FOR DELETE TO {{relay}} USING (true);
END IF;
END $catalog$;

REVOKE ALL ON stego_outbox.messages FROM PUBLIC;
GRANT USAGE ON SCHEMA stego_outbox TO {{runtime}}, {{worker}};
GRANT USAGE, CREATE ON SCHEMA stego_outbox TO {{relay}};
-- Neither the request-path runtime role nor the worker role can update or delete a message, and each can insert
-- only the columns that Enqueue writes, so no row starts in a state other than pending: every state change goes
-- through the relay functions (ST-SUP-RP01-LC19).
REVOKE INSERT, UPDATE, DELETE ON stego_outbox.messages FROM {{runtime}}, {{worker}};
GRANT SELECT ON stego_outbox.messages TO {{runtime}}, {{worker}};
GRANT INSERT (id, tenant_id, destination, resource_key, kind, payload, outgoing_key, group_id, principal, origin,
	must_land, idempotent, created_at, available_at) ON stego_outbox.messages TO {{runtime}}, {{worker}};
-- Only the Kafka inbox, on the worker role, writes the source position of a record and its place (ST-SUP-RP01-LC35;
-- security review of PR #457, L1).
REVOKE INSERT (source_partition, source_offset, place) ON stego_outbox.messages FROM {{runtime}};
GRANT INSERT (source_partition, source_offset, place) ON stego_outbox.messages TO {{worker}};
GRANT SELECT, UPDATE, DELETE ON stego_outbox.messages TO {{relay}};

-- The relay functions are made as their owner, so a later run of the same text replaces them.
-- The role that runs the text is kept, so the text returns to it, not to the login of the session, which may hold
-- only SET membership in the owner.
SELECT pg_catalog.set_config('stego.outbox_migration_role', CURRENT_USER, true);
SET LOCAL ROLE {{relay}};

-- The claim gives the payload as bytea; a claim of an earlier migration gave jsonb, and a function's result type
-- changes only when the function is made again.
DO $do$ BEGIN
	IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.oid = 'stego_outbox.claim(timestamptz, integer, uuid, bigint)'::regprocedure
		AND pg_catalog.pg_get_function_result(p.oid) LIKE '%r_payload jsonb%') THEN
		DROP FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint);
	END IF;
EXCEPTION WHEN undefined_function THEN NULL;
END $do$;

CREATE OR REPLACE FUNCTION stego_outbox.claim(p_now timestamptz, p_limit integer, p_token uuid, p_lease_ms bigint)
RETURNS TABLE (r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea,
	r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint,
	r_conflicts bigint, r_lookups bigint, r_lease_until timestamptz, r_dispatched_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the claim limit is 1 to 32';
	END IF;
	IF p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000 THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_token IS NULL THEN
		RAISE EXCEPTION 'outbox: the claim needs a lease token';
	END IF;
	RETURN QUERY
	WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t),
	expired AS (
		UPDATE stego_outbox.messages AS x
		SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
			available_at = now.t, conflicts = 0
		FROM now
		WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e, now
			WHERE e.state = 'dispatching' AND e.lease_until <= now.t
			ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED)
		RETURNING x.id
	),
	ready AS (
		SELECT m.id FROM stego_outbox.messages AS m, now
		WHERE m.state IN ('pending', 'outcome_unknown', 'reconciling')
			AND m.available_at <= now.t
			AND (m.lease_until IS NULL OR m.lease_until <= now.t)
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key
					AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED
	)
	UPDATE stego_outbox.messages AS m
	SET lease_token = p_token, last_token = p_token, lease_until = now.t + p_lease_ms * interval '1 millisecond',
		state = CASE WHEN m.state = 'pending' THEN 'dispatching' ELSE m.state END,
		attempts = CASE WHEN m.state = 'pending' THEN m.attempts + 1 ELSE m.attempts END,
		dispatched_at = CASE WHEN m.state = 'pending' THEN now.t ELSE m.dispatched_at END
	FROM ready, now
	WHERE m.id = ready.id
	RETURNING m.tenant_id, m.id, m.destination, m.resource_key, m.kind, m.payload, m.outgoing_key, m.principal,
		m.origin, m.group_id, m.state, m.attempts, m.conflicts, m.lookups, m.lease_until, m.dispatched_at;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.claim_destination(p_now timestamptz, p_limit integer, p_token uuid, p_lease_ms bigint,
	p_destination text)
RETURNS TABLE (r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea,
	r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint,
	r_conflicts bigint, r_lookups bigint, r_lease_until timestamptz, r_dispatched_at timestamptz, r_failure_code text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the claim limit is 1 to 32';
	END IF;
	IF p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000 THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_token IS NULL THEN
		RAISE EXCEPTION 'outbox: the claim needs a lease token';
	END IF;
	IF p_destination IS NULL OR p_destination !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$' THEN
		RAISE EXCEPTION 'outbox: the claim needs a destination name';
	END IF;
	-- The claim of one destination reads and leases only the messages of that destination, so a destination whose
	-- attempts are slow or refused never delays the claim of another (ST-SUP-RP01-LC34).
	RETURN QUERY
	WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t),
	expired AS (
		UPDATE stego_outbox.messages AS x
		SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
			available_at = now.t, conflicts = 0
		FROM now
		WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e, now
			WHERE e.state = 'dispatching' AND e.destination = p_destination AND e.lease_until <= now.t
			ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED)
		RETURNING x.id
	),
	ready AS (
		SELECT m.id FROM stego_outbox.messages AS m, now
		WHERE m.destination = p_destination
			AND m.state IN ('pending', 'outcome_unknown', 'reconciling')
			AND m.available_at <= now.t
			AND (m.lease_until IS NULL OR m.lease_until <= now.t)
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key
					AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED
	)
	UPDATE stego_outbox.messages AS m
	SET lease_token = p_token, last_token = p_token, lease_until = now.t + p_lease_ms * interval '1 millisecond',
		state = CASE WHEN m.state = 'pending' THEN 'dispatching' ELSE m.state END,
		attempts = CASE WHEN m.state = 'pending' THEN m.attempts + 1 ELSE m.attempts END,
		dispatched_at = CASE WHEN m.state = 'pending' THEN now.t ELSE m.dispatched_at END
	FROM ready, now
	WHERE m.id = ready.id
	RETURNING m.tenant_id, m.id, m.destination, m.resource_key, m.kind, m.payload, m.outgoing_key, m.principal,
		m.origin, m.group_id, m.state, m.attempts, m.conflicts, m.lookups, m.lease_until, m.dispatched_at, m.failure_code;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.move(p_now timestamptz, p_id uuid, p_token uuid, p_from text, p_to text,
	p_delay_ms bigint, p_due timestamptz, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text,
	p_lease_ms bigint)
RETURNS TABLE (r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint,
	r_lookups bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
BEGIN
	IF p_attempts IS NULL OR p_attempts NOT IN (-1, 0, 1) THEN
		RAISE EXCEPTION 'outbox: a move adds -1, 0 or 1 attempt';
	END IF;
	IF p_delay_ms IS NULL OR p_delay_ms < 0 OR p_delay_ms > 86400000 THEN
		RAISE EXCEPTION 'outbox: the delay is 0 to 24 h';
	END IF;
	IF p_due IS NOT NULL AND (p_due < v_now - interval '1 day' OR p_due > v_now + interval '2 hours') THEN
		RAISE EXCEPTION 'outbox: the due time is out of its bounds';
	END IF;
	IF p_to = 'dispatching' AND (p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000) THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_code IS NULL OR p_code !~ '^([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})?$' THEN
		RAISE EXCEPTION 'outbox: the failure code is not a short label';
	END IF;
	IF NOT EXISTS (SELECT 1 FROM (VALUES ('pending', 'dispatching'), ('dispatching', 'done'),
		('dispatching', 'pending'), ('dispatching', 'outcome_unknown'), ('dispatching', 'parked'),
		('outcome_unknown', 'dispatching'), ('outcome_unknown', 'reconciling'), ('outcome_unknown', 'parked'),
		('reconciling', 'done'), ('reconciling', 'pending'), ('reconciling', 'parked'),
		('reconciling', 'reconciling')) AS t (f, s) WHERE t.f = p_from AND t.s = p_to) THEN
		RAISE EXCEPTION 'outbox: a message in % cannot move to %', p_from, p_to;
	END IF;
	UPDATE stego_outbox.messages AS m SET
		state = p_to,
		lease_token = CASE WHEN p_to = 'dispatching' THEN m.lease_token END,
		lease_until = CASE WHEN p_to = 'dispatching' THEN v_now + p_lease_ms * interval '1 millisecond' END,
		available_at = COALESCE(p_due, v_now + p_delay_ms * interval '1 millisecond'),
		attempts = GREATEST(m.attempts + p_attempts, 0),
		conflicts = CASE WHEN p_conflict THEN m.conflicts + 1 ELSE 0 END,
		lookups = CASE WHEN p_lookup THEN m.lookups + 1 ELSE m.lookups END,
		dispatched_at = CASE WHEN p_to = 'dispatching' THEN v_now ELSE m.dispatched_at END,
		failure_code = p_code,
		parked_from = CASE WHEN p_to = 'parked' THEN p_from END,
		parked_at = CASE WHEN p_to = 'parked' THEN v_now END,
		done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END
	WHERE m.id = p_id AND m.lease_token = p_token AND m.lease_until > v_now AND m.state = p_from
		AND (v_tenant IS NULL OR m.tenant_id = v_tenant)
	RETURNING 'moved', m.state, pg_catalog.date_part('epoch', v_now - m.created_at), m.attempts, m.conflicts,
		m.lookups
	INTO r_result, r_state, r_delay, r_attempts, r_conflicts, r_lookups;
	IF FOUND THEN
		RETURN NEXT;
		RETURN;
	END IF;
	-- Only the holder of the message's last claim learns its state, so the function is no state oracle.
	SELECT 'not_moved', m.state, NULL, m.attempts, m.conflicts, m.lookups
	INTO r_result, r_state, r_delay, r_attempts, r_conflicts, r_lookups
	FROM stego_outbox.messages AS m WHERE m.id = p_id AND m.last_token = p_token
		AND (v_tenant IS NULL OR m.tenant_id = v_tenant);
	IF FOUND THEN
		RETURN NEXT;
	END IF;
	RETURN;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.release(p_now timestamptz, p_id uuid, p_token uuid, p_delay_ms bigint,
	p_code text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_count bigint;
BEGIN
	IF p_delay_ms IS NULL OR p_delay_ms < 0 OR p_delay_ms > 86400000 THEN
		RAISE EXCEPTION 'outbox: the delay is 0 to 24 h';
	END IF;
	IF p_code IS NULL OR p_code !~ '^([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})?$' THEN
		RAISE EXCEPTION 'outbox: the failure code is not a short label';
	END IF;
	-- A release keeps the state, so it is only for a message whose next step is not a send.
	UPDATE stego_outbox.messages AS m SET lease_token = NULL, lease_until = NULL,
		available_at = v_now + p_delay_ms * interval '1 millisecond', failure_code = p_code
	WHERE m.id = p_id AND m.lease_token = p_token AND m.lease_until > v_now
		AND m.state IN ('outcome_unknown', 'reconciling') AND (v_tenant IS NULL OR m.tenant_id = v_tenant);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

-- resolve applies a person's resolution of one parked message of the transaction's tenant (ST-SUP-RP01-LC13,
-- ST-SUP-RP01-LC19). It requires the transaction-local tenant and changes only a parked message of that tenant.
CREATE OR REPLACE FUNCTION stego_outbox.resolve(p_now timestamptz, p_id uuid, p_to text, p_resolution text, p_by text)
RETURNS TABLE (o_resolved_at timestamptz, o_age_seconds double precision)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_must_land boolean;
	v_idempotent boolean;
BEGIN
	IF v_tenant IS NULL THEN
		RAISE EXCEPTION 'outbox: a resolution runs in a transaction of one tenant';
	END IF;
	IF ((p_resolution = 'acted' AND p_to = 'done') OR (p_resolution = 'not_acted' AND p_to = 'pending')
		OR (p_resolution = 'discarded' AND p_to = 'discarded')) IS NOT TRUE THEN
		-- IS NOT TRUE also refuses a NULL resolution or state, which makes the comparison NULL.
		RAISE EXCEPTION 'outbox: the resolution and the new state do not match';
	END IF;
	IF p_by IS NULL OR octet_length(p_by) NOT BETWEEN 1 AND 255 THEN
		RAISE EXCEPTION 'outbox: a resolution needs a subject';
	END IF;
	SELECT m.must_land, m.idempotent INTO v_must_land, v_idempotent FROM stego_outbox.messages AS m
		WHERE m.id = p_id AND m.state = 'parked' AND m.tenant_id = v_tenant FOR UPDATE;
	IF NOT FOUND THEN
		RETURN;
	END IF;
	-- The rules of ST-SUP-RP01-LC13, from what the row recorded at enqueue: acted is refused for an idempotent
	-- message, and discarded for a message that need not land.
	IF p_resolution = 'acted' AND v_idempotent THEN
		RAISE EXCEPTION 'outbox: a message of an idempotent destination is not resolved as acted';
	END IF;
	IF p_resolution = 'discarded' AND NOT v_must_land THEN
		RAISE EXCEPTION 'outbox: a message that need not land is not discarded';
	END IF;
	RETURN QUERY
	UPDATE stego_outbox.messages AS m SET state = p_to, resolution = p_resolution, resolved_by = p_by,
		resolved_at = v_now, parked_from = NULL, parked_at = NULL, available_at = v_now, failure_code = '',
		conflicts = 0, lookups = 0, done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END
	WHERE m.id = p_id AND m.state = 'parked' AND m.tenant_id = v_tenant
	RETURNING v_now, pg_catalog.date_part('epoch', v_now - m.created_at)::float8;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.purge_parked(p_now timestamptz, p_limit integer, p_older_ms bigint,
	p_destinations jsonb)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the purge limit is 1 to 32';
	END IF;
	IF p_older_ms IS NULL OR p_older_ms < 0 THEN
		RAISE EXCEPTION 'outbox: the purge age is not negative';
	END IF;
	IF p_destinations IS NULL OR pg_catalog.jsonb_typeof(p_destinations) <> 'array' THEN
		RAISE EXCEPTION 'outbox: the purge needs a list of destinations';
	END IF;
	DELETE FROM stego_outbox.messages WHERE id IN (
		SELECT m.id FROM stego_outbox.messages AS m
		WHERE m.state = 'parked' AND m.parked_from = 'dispatching' AND NOT m.must_land
			AND m.parked_at <= v_now - p_older_ms * interval '1 millisecond'
			AND m.destination IN (SELECT pg_catalog.jsonb_array_elements_text(p_destinations))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.purge_done(p_now timestamptz, p_limit integer, p_older_ms bigint)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the purge limit is 1 to 32';
	END IF;
	IF p_older_ms IS NULL OR p_older_ms < 3600000 THEN
		RAISE EXCEPTION 'outbox: the retention is at least 1 hour';
	END IF;
	DELETE FROM stego_outbox.messages WHERE id IN (
		SELECT m.id FROM stego_outbox.messages AS m
		WHERE m.state = 'done' AND m.done_at <= v_now - p_older_ms * interval '1 millisecond'
		ORDER BY m.done_at LIMIT p_limit FOR UPDATE OF m SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.expire_leases(p_now timestamptz)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	-- The claim of each destination moves its own expired leases; this pass moves the expired leases of every
	-- destination, also one that no worker registers any more, at most 32 in one call (security review of PR #411,
	-- L1). The outcome of each is not known, as for a claim.
	UPDATE stego_outbox.messages AS x
	SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
		available_at = v_now, conflicts = 0
	WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e
		WHERE e.state = 'dispatching' AND e.lease_until <= v_now
		ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

-- free_successors moves, in the transaction of the tenant of a message of the Kafka inbox that is done, each later
-- message of its key that is parked as poison back to pending, as a resolution not_acted by the subject p_by, which
-- the worker gives from its own registration, and gives each one (ST-SUP-RP01-LC39; security review of PR #457, L2).
-- Later is the order of the claim (ST-SUP-RP01-LC03). The function of an earlier text with no subject goes.
DROP FUNCTION IF EXISTS stego_outbox.free_successors(timestamptz, uuid);
CREATE OR REPLACE FUNCTION stego_outbox.free_successors(p_now timestamptz, p_id uuid, p_by text)
RETURNS TABLE (r_id uuid, r_group text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_destination text;
	v_key text;
	v_place bigint;
	v_offset bigint;
	v_sequence bigint;
BEGIN
	IF v_tenant IS NULL THEN
		RAISE EXCEPTION 'outbox: a message frees its successors in a transaction of one tenant';
	END IF;
	IF p_by IS NULL OR octet_length(p_by) NOT BETWEEN 1 AND 255 THEN
		RAISE EXCEPTION 'outbox: a resolution needs a subject';
	END IF;
	SELECT m.destination, m.resource_key, COALESCE(m.place, m.sequence), m.source_offset, m.sequence
	INTO v_destination, v_key, v_place, v_offset, v_sequence
	FROM stego_outbox.messages AS m
	WHERE m.id = p_id AND m.tenant_id = v_tenant AND m.state = 'done' AND m.source_offset IS NOT NULL;
	IF NOT FOUND THEN
		RETURN;
	END IF;
	RETURN QUERY
	UPDATE stego_outbox.messages AS x SET state = 'pending', attempts = 0, failure_code = '', resolution = 'not_acted',
		resolved_by = p_by, resolved_at = v_now, parked_from = NULL,
		parked_at = NULL, available_at = v_now, conflicts = 0, lookups = 0
	WHERE x.tenant_id = v_tenant AND x.destination = v_destination AND x.resource_key = v_key
		AND x.state = 'parked' AND x.failure_code = 'poison'
		AND (COALESCE(x.place, x.sequence), COALESCE(x.source_offset, -1), x.sequence) > (v_place, v_offset, v_sequence)
	RETURNING x.id, x.group_id;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.blocked(p_now timestamptz, p_limit integer)
RETURNS TABLE (r_tenant text, r_destination text, r_resource_key text, r_state text, r_attempts bigint,
	r_failure_code text, r_available_at timestamptz, r_created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t)
SELECT m.tenant_id, m.destination, m.resource_key, m.state, m.attempts, m.failure_code, m.available_at, m.created_at
FROM stego_outbox.messages AS m, now
WHERE m.state NOT IN ('done', 'discarded')
	AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
		WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
			AND earlier.resource_key = m.resource_key
			AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
	AND (m.state IN ('dispatching', 'outcome_unknown', 'reconciling', 'parked')
		OR (m.lease_until IS NOT NULL AND m.lease_until > now.t)
		OR (m.failure_code <> '' AND m.available_at > now.t))
ORDER BY m.sequence LIMIT LEAST(GREATEST(p_limit, 1), 32)
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.oldest(p_now timestamptz)
RETURNS TABLE (r_destination text, r_age double precision)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t)
SELECT m.destination, GREATEST(pg_catalog.date_part('epoch', now.t - pg_catalog.min(m.created_at)), 0)
FROM stego_outbox.messages AS m, now WHERE m.state NOT IN ('done', 'discarded')
GROUP BY m.destination, now.t
$fn$;

DO $do$
DECLARE
	f text;
BEGIN
	FOREACH f IN ARRAY ARRAY[
		'stego_outbox.claim(timestamptz, integer, uuid, bigint)',
		'stego_outbox.claim_destination(timestamptz, integer, uuid, bigint, text)',
		'stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint)',
		'stego_outbox.release(timestamptz, uuid, uuid, bigint, text)',
		'stego_outbox.purge_parked(timestamptz, integer, bigint, jsonb)',
		'stego_outbox.purge_done(timestamptz, integer, bigint)',
		'stego_outbox.expire_leases(timestamptz)',
		'stego_outbox.blocked(timestamptz, integer)',
		'stego_outbox.oldest(timestamptz)',
		'stego_outbox.resolve(timestamptz, uuid, text, text, text)',
		'stego_outbox.free_successors(timestamptz, uuid, text)'] LOOP
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM PUBLIC';
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM {{runtime}}';
		EXECUTE 'GRANT EXECUTE ON FUNCTION ' || f || ' TO {{worker}}';
	END LOOP;
	-- Resolve runs on the request path too, in a transaction of the message's tenant.
	EXECUTE 'GRANT EXECUTE ON FUNCTION stego_outbox.resolve(timestamptz, uuid, text, text, text) TO {{runtime}}';
END
$do$;

DO $do$ BEGIN
	EXECUTE pg_catalog.format('SET LOCAL ROLE %I', pg_catalog.current_setting('stego.outbox_migration_role'));
END $do$;
-- CREATE was only for the relay functions: the relay role keeps USAGE.
REVOKE CREATE ON SCHEMA stego_outbox FROM {{relay}};
`
