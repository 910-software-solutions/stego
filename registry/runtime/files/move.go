package files

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The defaults and the periods of the job that moves files (ST-SUP-RP31-LC04): MoveAbove is the size above which a file
// leaves the database, WaitingBytes the most bytes that wait for it before a new upload is refused, MoveEvery the
// interval of the job, checkEvery and sweepEvery the periods of the check of the store and of the removal of the objects
// that no record names, and orphanAfter the age that such an object has at least.
const (
	MoveAbove    = PieceBytes
	WaitingBytes = 10 << 30
	MoveEvery    = time.Minute
	checkEvery   = 24 * time.Hour
	sweepEvery   = 24 * time.Hour
	orphanAfter  = 48 * time.Hour
	// stoppedFor is the time after which a daily search that Guard stopped begins again, and sweepMost the most objects
	// with no name that one search removes.
	stoppedFor = time.Hour
	sweepMost  = 10_000
	// moveBatch is the most files of one read of the records, and moveFaults the most files in a row that fail before a
	// run ends, because then the store fails and not a file.
	moveBatch  = 100
	moveFaults = 3
)

// MoveConfig is what the job needs.
type MoveConfig struct {
	// DB is a pool of the runtime role that pgconn.Open returned, and Schema the schema of the tenant list.
	DB     *sql.DB
	Schema string
	// Store reads each store that a record can name (WithOutside).
	Store *Store
	// To names the store that takes the files by its name in the settings: one of Store, InDatabase to bring them back, or
	// empty for no move: the files stay where they are, such as while pods of a release that does not know the store
	// still run.
	To string
	// Above is the size above which a file leaves the database.
	Above int64
	// TakeOver is the mark that an operator names to take a store over, or empty (newKeeper).
	TakeOver string
	// Leave queues the removal of objects, in the transaction of the tenant that frees them (ST-SUP-RP31-LC03).
	Leave func(ctx context.Context, tx *sql.Tx, objects []Object) error
	// Oldest gives the age of the oldest removal of the tenant of tx that waits, or nil.
	Oldest func(ctx context.Context, tx Tx, tenant string) (time.Duration, error)
	// Guard stops the daily search when the database hides records, or when too many objects would go.
	Guard Guard
}

// Mover is the job that moves files between stores with no stop, holds the mark of each store and removes the objects
// that no record names. The controller runs it under its lease.
type Mover struct {
	cfg     MoveConfig
	keepers map[*place]*Keeper
	checked map[*place]time.Time
	stopped map[*place]stop
	// to is the ID of the store that takes the files in this run, or empty while it is not known.
	to  string
	now func() time.Time

	mu      sync.Mutex
	reasons []string
}

// stop is the time and the reason of a daily search that Guard stopped.
type stop struct {
	at  time.Time
	why error
}

// NewMover checks cfg and gives the job.
func NewMover(cfg MoveConfig) (*Mover, error) {
	if cfg.DB == nil || cfg.Store == nil || cfg.Leave == nil || len(cfg.Store.outside) == 0 || cfg.Above < 0 {
		return nil, errors.New("files: the move needs the database, a store outside it and the queue of the removals")
	}
	if cfg.To != "" && cfg.To != InDatabase && cfg.Store.named(cfg.To) == nil {
		return nil, fmt.Errorf("files: the move has no store %q", cfg.To)
	}
	m := &Mover{cfg: cfg, keepers: map[*place]*Keeper{}, checked: map[*place]time.Time{}, stopped: map[*place]stop{}, now: time.Now}
	for _, p := range cfg.Store.outside {
		m.keepers[p] = newKeeper(cfg.DB, p, cfg.TakeOver)
	}
	return m, nil
}

// Degraded tells what keeps the job from its work, or gives empty text. The service runs on meanwhile: files stay
// readable where they are, and new ones wait in the database.
func (m *Mover) Degraded() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return strings.Join(m.reasons, "; ")
}

// Run does the job once. A store that does not answer, that must not hold files or that this installation does not hold
// is a reason of Degraded and no error; an error is a failure of the database.
func (m *Mover) Run(ctx context.Context, held *lease.Held) error {
	var reasons []string
	defer func() {
		m.mu.Lock()
		m.reasons = reasons
		m.mu.Unlock()
	}()
	ready := map[string]bool{InDatabase: true}
	m.to = ""
	if m.cfg.To == InDatabase {
		m.to = InDatabase
	}
	for _, p := range m.cfg.Store.outside {
		if err := m.prepare(ctx, held, p); err != nil {
			reasons = append(reasons, err.Error())
			continue
		}
		ready[p.known()] = true
		if p.Name() == m.cfg.To {
			m.to = p.known()
		}
	}
	tenants, err := tenant.ListAll(ctx, m.cfg.DB, m.cfg.Schema)
	if err != nil {
		return err
	}
	var failed []error
	if ready[m.to] {
		faults, first := 0, ""
		for _, t := range tenants {
			if err := m.moveAll(ctx, held, t, ready, func(err error) bool {
				if first == "" {
					first = err.Error()
				}
				// A file whose bytes are gone, such as after a restore of the database, says nothing of the store: the
				// others go on.
				if !errors.Is(err, errNoSource) {
					faults++
				}
				return faults < moveFaults
			}); err != nil {
				failed = append(failed, err)
			}
			if faults >= moveFaults || ctx.Err() != nil {
				break
			}
		}
		if first != "" {
			reasons = append(reasons, "a file did not move: "+first)
		}
	}
	if m.cfg.To != InDatabase && m.cfg.To != "" {
		if err := m.countWaiting(ctx, held, tenants); err != nil {
			failed = append(failed, err)
		}
	}
	if m.cfg.To == InDatabase {
		n, err := m.countLarge(ctx, tenants)
		if err != nil {
			failed = append(failed, err)
		} else if n > 0 {
			reasons = append(reasons, fmt.Sprintf("%d files of more than %d MiB stay in the object storage, because such a file does not go into the database: keep the bucket", n, LargeBytes>>20))
		}
	}
	for _, p := range m.cfg.Store.outside {
		if id := p.known(); ready[id] && id != "" {
			if err := m.clear(ctx, held, p); err != nil {
				reasons = append(reasons, "the removal of the objects of a dropped field stopped: "+err.Error())
			}
			if err := m.sweep(ctx, held, p, tenants); err != nil {
				reasons = append(reasons, "the search for objects with no record stopped: "+err.Error())
			}
		}
	}
	if m.cfg.Oldest != nil {
		var oldest time.Duration
		for _, t := range tenants {
			if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
				age, err := m.cfg.Oldest(ctx, tx, t.ID())
				oldest = max(oldest, age)
				return err
			}); err != nil {
				failed = append(failed, err)
				break
			}
		}
		if oldest > removalLate {
			reasons = append(reasons, "the bytes of a deleted file wait for more than 24 hours for their removal from the store")
		}
	}
	return errors.Join(append(failed, ctx.Err())...)
}

// removalLate is the age of a waiting removal that the health signal shows (ST-SUP-RP31-LC03).
const removalLate = 24 * time.Hour

// prepare checks the settings of the store once a day and holds its mark.
func (m *Mover) prepare(ctx context.Context, held *lease.Held, p *place) error {
	if at, ok := m.checked[p]; !ok || m.now().Sub(at) >= checkEvery {
		if _, err := p.Check(ctx); err != nil {
			delete(m.checked, p)
			return err
		}
		m.checked[p] = m.now()
	}
	return m.keepers[p].Hold(ctx, held)
}

// at gives the store outside with the ID, which this run holds.
func (m *Mover) at(id string) *place {
	for _, p := range m.cfg.Store.outside {
		if p.known() == id {
			return p
		}
	}
	return nil
}

// errNoSource is the error of a move whose file is not in the store that its record names.
var errNoSource = errors.New("files: the bytes of the file are not in its store")

// moving is one file that moves: its record, and the name of its new object, or empty for the database.
type moving struct {
	id, from, object, to, next string
	bytes                      int64
	// parts are the objects of a large file, which moves object by object, and moved how many of them have their copy.
	parts []string
	moved int
}

// moveAll moves the files of one tenant that are not where they must be. fault takes the error of a file that did not
// move, and gives false to end the run. The error that it gives is one of the database.
func (m *Mover) moveAll(ctx context.Context, held *lease.Held, t tenant.Tenant, ready map[string]bool, fault func(error) bool) error {
	bytes, id := int64(-1), "00000000-0000-0000-0000-000000000000"
	for ctx.Err() == nil {
		type candidate struct {
			id, store string
			bytes     int64
		}
		var batch []candidate
		err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
			rows, err := tx.QueryContext(ctx, candidatesSQL, t.ID(), m.to, bytes, id, moveBatch, m.cfg.Above)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var c candidate
				if err := rows.Scan(&c.id, &c.store, &c.bytes); err != nil {
					return err
				}
				batch = append(batch, c)
			}
			return rows.Err()
		})
		if err != nil {
			return err
		}
		for _, c := range batch {
			bytes, id = c.bytes, c.id
			if !ready[c.store] {
				// The old object could not be removed, or not read. The file moves in a later run.
				continue
			}
			if err := m.move(ctx, held, t, c.id); err != nil && !fault(err) {
				return nil
			}
			if err := ctx.Err(); err != nil {
				return err
			}
		}
		if len(batch) < moveBatch {
			return nil
		}
	}
	return ctx.Err()
}

// candidatesSQL gives the files of a tenant that are in another store than $2, by their size: those of the database only
// above $6 bytes, and never a large file into the database (ST-SUP-RP31-LC07).
const candidatesSQL = `SELECT id::text, store, bytes FROM (
	(SELECT id, store, bytes FROM stego_files.files WHERE tenant_id = $1 AND store = 'database' AND state <> 'staged' AND state <> 'refused' AND $2 <> 'database'
		AND bytes > $6 AND (bytes, id) > ($3, $4::uuid) ORDER BY bytes, id LIMIT $5)
	UNION ALL
	(SELECT id, store, bytes FROM stego_files.files WHERE tenant_id = $1 AND store <> 'database' AND store <> $2 AND state <> 'refused' AND state <> 'staged' AND ($2 <> 'database' OR parts IS NULL)
		AND (bytes, id) > ($3, $4::uuid) ORDER BY bytes, id LIMIT $5)) AS f
ORDER BY bytes, id LIMIT $5`

// move moves one file (ST-SUP-RP31-LC04): it writes the name of the new object in the record, copies the sealed pieces
// without opening them, reads the copy back and compares its hash, and then changes the store of the record and frees
// the old bytes in one transaction. A stop at any place leaves the file readable: the next run writes the same object
// again. A file whose row went meanwhile leaves no object.
func (m *Mover) move(ctx context.Context, held *lease.Held, t tenant.Tenant, id string) error {
	f, err := m.name(ctx, t, id)
	if err != nil || f == nil {
		return err
	}
	if f.parts != nil {
		return m.moveLarge(ctx, held, t, f)
	}
	if f.to != InDatabase {
		if err := m.keepers[m.at(f.to)].Hold(ctx, held); err != nil {
			return err
		}
	}
	err = copied(sealedSize(f.bytes), func() (io.ReadCloser, error) { return m.sealed(ctx, t, f.id, f.from, f.object, f.bytes) },
		func(from io.Reader) error { return m.put(ctx, t, f, from) },
		func() (io.ReadCloser, error) { return m.sealed(ctx, t, f.id, f.to, f.next, f.bytes) })
	moved := false
	if err == nil {
		moved, err = m.settle(ctx, t, f)
	}
	if errors.Is(err, ErrGone) {
		// The row, or its field, went while the file was read: there is nothing to move.
		err = nil
	}
	if err != nil || !moved {
		return errors.Join(err, m.drop(ctx, t, f))
	}
	return nil
}

// copied copies the size sealed bytes of source with put, reads them back, and compares the hash of both.
func copied(size int64, source func() (io.ReadCloser, error), put func(from io.Reader) error, back func() (io.ReadCloser, error)) error {
	from, err := source()
	if errors.Is(err, ErrNoObject) || errors.Is(err, ErrObject) {
		return fmt.Errorf("%w: %w", errNoSource, err)
	}
	if err != nil {
		return err
	}
	sum, again := sha256.New(), sha256.New()
	err = put(io.TeeReader(from, sum))
	_ = from.Close()
	if err != nil {
		return err
	}
	to, err := back()
	if err != nil {
		return err
	}
	n, err := io.Copy(again, to)
	_ = to.Close()
	if err == nil && (n != size || string(again.Sum(nil)) != string(sum.Sum(nil))) {
		err = ErrObject
	}
	return err
}

// name writes the name of the new object in the record before the object is there, or gives the name that a run before
// wrote. It gives nil for a file that went or that is where it must be.
func (m *Mover) name(ctx context.Context, t tenant.Tenant, id string) (*moving, error) {
	f := &moving{id: id, to: m.to}
	var object, nextStore, next sql.NullString
	var parts, copies []byte
	found := false
	err := m.write(ctx, t, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT store, object, next_store, next_object, bytes, pg_catalog.to_jsonb(parts), pg_catalog.to_jsonb(next_parts) FROM stego_files.files
WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('ready', 'checking') AND store <> $3 FOR UPDATE`, t.ID(), id, f.to).Scan(&f.from, &object, &nextStore, &next, &f.bytes, &parts, &copies)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		found, f.object = true, object.String
		if parts != nil {
			return m.nameLarge(ctx, tx, t, f, nextStore.String, next, parts, copies)
		}
		if nextStore.String == f.to && (next.Valid || f.to == InDatabase) {
			f.next = next.String
			return nil
		}
		if next.Valid {
			// A copy to another store that an earlier setting began.
			if err := m.cfg.Leave(ctx, tx, []Object{{Store: nextStore.String, Name: next.String}}); err != nil {
				return err
			}
		}
		if f.to != InDatabase {
			f.next = newObject()
			if _, err := tx.ExecContext(ctx, `SELECT stego_files.object_add($1, $2)`, f.next, f.to); err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, `UPDATE stego_files.files SET next_store = $3, next_object = nullif($4, '') WHERE tenant_id = $1 AND id = $2::uuid`, t.ID(), id, f.to, f.next)
		return err
	})
	if err != nil || !found {
		return nil, err
	}
	return f, nil
}

// put writes the sealed bytes to the new place.
func (m *Mover) put(ctx context.Context, t tenant.Tenant, f *moving, from io.Reader) error {
	if f.to != InDatabase {
		return m.at(f.to).Put(ctx, f.next, sealedSize(f.bytes), from)
	}
	count := pieces(f.bytes)
	for n := 0; n < count; {
		var ids []string
		var numbers []int32
		var sealed [][]byte
		for ; n < count && len(ids) < putBatch; n++ {
			piece := make([]byte, min(sealedPiece, sealedSize(f.bytes)-int64(n)*sealedPiece))
			if _, err := io.ReadFull(from, piece); err != nil {
				return fmt.Errorf("files: the read of an object stopped: %w", err)
			}
			ids, numbers, sealed = append(ids, f.id), append(numbers, int32(n)), append(sealed, piece)
		}
		if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
			_, err := tx.ExecContext(ctx, putPiecesSQL+` ON CONFLICT (tenant_id, file_id, number) DO NOTHING`, t.ID(), ids, numbers, sealed)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// settle changes the store of the record and frees the old bytes, in one transaction. It gives false when the file went
// or moved meanwhile.
func (m *Mover) settle(ctx context.Context, t tenant.Tenant, f *moving) (bool, error) {
	moved := false
	err := m.write(ctx, t, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET store = next_store, object = next_object, next_store = NULL, next_object = NULL
WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('ready', 'checking') AND store = $3 AND next_store = $4 AND next_object IS NOT DISTINCT FROM nullif($5, '')`, t.ID(), f.id, f.from, f.to, f.next)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		moved = true
		if f.from == InDatabase {
			_, err = tx.ExecContext(ctx, `DELETE FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid`, t.ID(), f.id)
			return err
		}
		return m.cfg.Leave(ctx, tx, []Object{{Store: f.from, Name: f.object}})
	})
	return moved && err == nil, err
}

// drop removes the new object of a file that went while it moved: the delete of the row queued the removal of the
// object, but the copy can have ended after it. It leaves an object that a record names.
func (m *Mover) drop(ctx context.Context, t tenant.Tenant, f *moving) error {
	if f.to == InDatabase {
		return nil
	}
	named := true
	if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
		return tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM stego_files.files WHERE tenant_id = $1 AND id = $2::uuid AND (object = $3 OR next_object = $3 OR $3 = ANY (parts) OR $3 = ANY (next_parts)))`, t.ID(), f.id, f.next).Scan(&named)
	}); err != nil || named {
		return err
	}
	return m.at(f.to).Remove(ctx, f.next)
}

// nameLarge is name for a large file: it writes the name of the copy of the next object that has none.
func (m *Mover) nameLarge(ctx context.Context, tx *sql.Tx, t tenant.Tenant, f *moving, nextStore string, next sql.NullString, parts, copies []byte) error {
	var there []string
	if err := json.Unmarshal(parts, &f.parts); err != nil {
		return err
	}
	if copies != nil {
		if err := json.Unmarshal(copies, &there); err != nil {
			return err
		}
	}
	if len(f.parts) != groups(f.bytes) || f.to == InDatabase {
		return fmt.Errorf("files: the record of the large file %s does not name each object of it", f.id)
	}
	if nextStore != "" && nextStore != f.to {
		// Copies in another store, which an earlier setting began.
		var left []Object
		for _, name := range there {
			left = append(left, Object{Store: nextStore, Name: name})
		}
		if next.Valid {
			left = append(left, Object{Store: nextStore, Name: next.String})
		}
		if err := m.cfg.Leave(ctx, tx, left); err != nil {
			return err
		}
		there, next = nil, sql.NullString{}
	}
	f.moved, f.next = len(there), next.String
	if f.moved == len(f.parts) || next.Valid {
		return nil
	}
	f.next = newObject()
	if _, err := tx.ExecContext(ctx, `SELECT stego_files.object_add_large($1, $2, $3::uuid)`, f.next, f.to, f.id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET next_store = $3, next_object = $4, next_parts = CASE WHEN $5 = 0 THEN '{}'::text[] ELSE next_parts END WHERE tenant_id = $1 AND id = $2::uuid`,
		t.ID(), f.id, f.to, f.next, f.moved)
	return err
}

// moveLarge moves a large file to another store outside the database, object by object, each as move does with a whole
// file. The record names the copies that are there, so a move that stops goes on behind them. Only the last step changes
// the store of the record, and queues the removal of the old objects.
func (m *Mover) moveLarge(ctx context.Context, held *lease.Held, t tenant.Tenant, f *moving) error {
	for f != nil && f.moved < len(f.parts) {
		if err := m.keepers[m.at(f.to)].Hold(ctx, held); err != nil {
			return err
		}
		_, size := group(f.bytes, f.moved)
		get := func(where, name string) func() (io.ReadCloser, error) {
			return func() (io.ReadCloser, error) { return m.at(where).Get(ctx, name, 0, size) }
		}
		if err := copied(size, get(f.from, f.parts[f.moved]), func(from io.Reader) error { return m.at(f.to).Put(ctx, f.next, size, from) }, get(f.to, f.next)); err != nil {
			return errors.Join(err, m.drop(ctx, t, f))
		}
		added := false
		if err := m.write(ctx, t, func(tx *sql.Tx) error {
			result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET next_parts = pg_catalog.array_append(next_parts, next_object), next_object = NULL
WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('ready', 'checking') AND store = $3 AND next_store = $4 AND next_object = $5 AND pg_catalog.cardinality(next_parts) = $6`, t.ID(), f.id, f.from, f.to, f.next, f.moved)
			if err == nil {
				var n int64
				n, err = result.RowsAffected()
				added = n == 1
			}
			return err
		}); err != nil {
			return err
		}
		if !added {
			// The row went meanwhile.
			return m.drop(ctx, t, f)
		}
		var err error
		if f, err = m.name(ctx, t, f.id); err != nil {
			return err
		}
	}
	if f == nil {
		return nil
	}
	return m.write(ctx, t, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE stego_files.files SET store = next_store, parts = next_parts, next_store = NULL, next_parts = NULL
WHERE tenant_id = $1 AND id = $2::uuid AND state IN ('ready', 'checking') AND store = $3 AND next_store = $4 AND pg_catalog.cardinality(next_parts) = pg_catalog.cardinality(parts)`, t.ID(), f.id, f.from, f.to)
		if err != nil {
			return err
		}
		if n, err := result.RowsAffected(); err != nil || n == 0 {
			return err
		}
		var old []Object
		for _, name := range f.parts {
			old = append(old, Object{Store: f.from, Name: name})
		}
		return m.cfg.Leave(ctx, tx, old)
	})
}

// countLarge counts the large files, which stay in the store outside also when the other files go back into the database.
func (m *Mover) countLarge(ctx context.Context, tenants []tenant.Tenant) (n int64, err error) {
	for _, t := range tenants {
		if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
			var some int64
			err := tx.QueryRowContext(ctx, `SELECT pg_catalog.count(*) FROM stego_files.files WHERE tenant_id = $1 AND store <> 'database' AND parts IS NOT NULL`, t.ID()).Scan(&some)
			n += some
			return err
		}); err != nil {
			return 0, err
		}
	}
	return n, nil
}

// sealed gives the sealed pieces of a file one after the other, as they are in the store where.
func (m *Mover) sealed(ctx context.Context, t tenant.Tenant, id, where, object string, bytes int64) (io.ReadCloser, error) {
	if where != InDatabase {
		return m.at(where).Get(ctx, object, 0, sealedSize(bytes))
	}
	return io.NopCloser(&storedPieces{ctx: ctx, in: m.in(t), tenant: t.ID(), id: id, count: pieces(bytes)}), nil
}

// storedPieces reads the sealed pieces of a file in the database, one in a short transaction at a time, so it holds no
// transaction while the store outside takes them.
type storedPieces struct {
	ctx         context.Context
	in          InTx
	tenant, id  string
	next, count int
	rest        []byte
}

func (p *storedPieces) Read(out []byte) (int, error) {
	if len(p.rest) == 0 {
		if p.next == p.count {
			return 0, io.EOF
		}
		err := p.in(p.ctx, func(ctx context.Context, tx Tx) error {
			return tx.QueryRowContext(ctx, `SELECT sealed FROM stego_files.chunks WHERE tenant_id = $1 AND file_id = $2::uuid AND number = $3`, p.tenant, p.id, p.next).Scan(&p.rest)
		})
		if errors.Is(err, sql.ErrNoRows) {
			return 0, ErrGone
		}
		if err != nil {
			return 0, err
		}
		p.next++
	}
	n := copy(out, p.rest)
	p.rest = p.rest[n:]
	return n, nil
}

// countWaiting counts the bytes that wait in the database for the move, which Full compares with the limit.
func (m *Mover) countWaiting(ctx context.Context, held *lease.Held, tenants []tenant.Tenant) error {
	var total int64
	for _, t := range tenants {
		if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
			var n int64
			err := tx.QueryRowContext(ctx, `SELECT coalesce(pg_catalog.sum(bytes), 0)::bigint FROM stego_files.files WHERE tenant_id = $1 AND store = 'database' AND state <> 'staged' AND state <> 'refused' AND bytes > $2`, t.ID(), m.cfg.Above).Scan(&n)
			total += n
			return err
		}); err != nil {
			return err
		}
	}
	return writeStore(ctx, held, InDatabase, "waiting", nil, nil, total)
}

// clear removes the objects whose records went with their field: the migration that drops a file field marks them, and
// their names stay until the bytes are gone, so a release that has no store outside any more is refused until then.
func (m *Mover) clear(ctx context.Context, held *lease.Held, p *place) error {
	for {
		names, err := objects(ctx, m.cfg.DB, `SELECT * FROM stego_files.objects_dropped($1)`, p.known())
		if err != nil || len(names) == 0 {
			return err
		}
		for _, name := range names {
			if err := m.keepers[p].Hold(ctx, held); err != nil {
				return err
			}
			if err := p.Remove(ctx, name); err != nil {
				return err
			}
			if err := held.WithToken(ctx, func(ctx context.Context, tx *sql.Tx, _ int64) error {
				_, err := tx.ExecContext(ctx, `SELECT stego_files.object_gone($1)`, name)
				return err
			}); err != nil {
				return err
			}
		}
	}
}

// sweep removes, once a day, the objects older than orphanAfter that no record names (ST-SUP-RP31-LC05). The name of an
// object is in the database before the object is in the store, so an old object with no name there has no file.
func (m *Mover) sweep(ctx context.Context, held *lease.Held, p *place, tenants []tenant.Tenant) error {
	id := p.known()
	state, err := readState(ctx, m.cfg.DB, id)
	if err != nil || state.swept && state.sweptAge < sweepEvery {
		return err
	}
	if last, ok := m.stopped[p]; ok && m.now().Sub(last.at) < stoppedFor {
		return last.why
	}
	delete(m.stopped, p)
	whole, err := m.search(ctx, held, p, id, tenants)
	var stopped *StoppedError
	if errors.As(err, &stopped) {
		m.stopped[p] = stop{m.now(), err}
	}
	if err != nil || !whole {
		return err
	}
	return writeStore(ctx, held, id, "swept", nil, nil, 0)
}

// search does the work of sweep. It looks at the whole bucket before it removes the first object, so that Guard knows how
// many would go. whole is false when more than sweepMost objects have no name: the next run goes on.
func (m *Mover) search(ctx context.Context, held *lease.Held, p *place, id string, tenants []tenant.Tenant) (whole bool, err error) {
	if err := m.leftovers(ctx, held, id, tenants); err != nil {
		return false, err
	}
	var orphans []string
	var gone, all int64
	for after, more := "", true; more; {
		var page []Listed
		if page, more, err = p.List(ctx, ObjectPrefix, after); err != nil {
			return false, err
		}
		var old []string
		for _, o := range page {
			after = o.Name
			if m.now().Sub(o.Changed) > orphanAfter {
				old = append(old, o.Name)
			}
		}
		all += int64(len(page))
		if err := m.keepers[p].Hold(ctx, held); err != nil {
			return false, err
		}
		if len(old) == 0 {
			continue
		}
		names, err := unknown(ctx, m.cfg.DB, id, old)
		if err != nil {
			return false, err
		}
		gone += int64(len(names))
		orphans = append(orphans, names[:min(len(names), sweepMost-len(orphans))]...)
	}
	if err := m.cfg.Guard.allow(ctx, "objects of the bucket have no name in the database", gone, all); err != nil {
		return false, err
	}
	for i, orphan := range orphans {
		if i%moveBatch == 0 {
			if err := m.keepers[p].Hold(ctx, held); err != nil {
				return false, err
			}
		}
		if err := p.Remove(ctx, orphan); err != nil {
			return false, err
		}
	}
	return gone == int64(len(orphans)), nil
}

// leftovers marks the objects of the large files whose record is gone for orphanAfter while no removal named them, so that
// clear removes them. A pod of a release that does not know large files leaves such ones when it deletes a row
// (ST-SUP-RP31-LC02). A name and its record come in one transaction, and tenants are all of them, the retired ones too. It
// reads the names first, so that each upload that goes on has its record when the records are read.
func (m *Mover) leftovers(ctx context.Context, held *lease.Held, store string, tenants []tenant.Tenant) error {
	var ids []string
	for after := "00000000-0000-0000-0000-000000000000"; ; {
		page, err := objects(ctx, m.cfg.DB, `SELECT * FROM stego_files.objects_files($1, $2::uuid)`, store, after)
		if err != nil {
			return err
		}
		if len(page) == 0 {
			break
		}
		ids, after = append(ids, page...), page[len(page)-1]
	}
	if len(ids) == 0 {
		return nil
	}
	lost := make(map[string]bool, len(ids))
	for _, id := range ids {
		lost[id] = true
	}
	// Each tenant tells its own large files, so a tenant with none costs one short read.
	for _, t := range tenants {
		if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
			for bytes, after := largeAbove, "ffffffff-ffff-ffff-ffff-ffffffffffff"; ; {
				var found []byte
				var n int
				if err := tx.QueryRowContext(ctx, `WITH page AS (
	SELECT f.bytes, f.id FROM stego_files.files AS f WHERE f.tenant_id = $1 AND f.store <> 'database' AND (f.bytes, f.id) > ($2, $3::uuid) ORDER BY f.bytes, f.id LIMIT $4
), last AS (SELECT * FROM page ORDER BY bytes DESC, id DESC LIMIT 1)
SELECT pg_catalog.count(*), coalesce(pg_catalog.jsonb_agg(id), '[]'), coalesce((SELECT bytes FROM last), 0), coalesce((SELECT id::text FROM last), '') FROM page`,
					t.ID(), bytes, after, cleanRows).Scan(&n, &found, &bytes, &after); err != nil {
					return err
				}
				if err := there(lost, found); err != nil || n < cleanRows {
					return err
				}
			}
		}); err != nil {
			return err
		}
	}
	// What is left is looked for by its ID, so that a wrong size in a record costs no file.
	if len(lost) > 0 {
		if err := m.cfg.Guard.right(ctx); err != nil {
			return err
		}
	}
	for rest := slices.Sorted(maps.Keys(lost)); len(rest) > 0; rest = rest[min(len(rest), cleanRows):] {
		list, err := json.Marshal(rest[:min(len(rest), cleanRows)])
		if err != nil {
			return err
		}
		for _, t := range tenants {
			if err := m.in(t)(ctx, func(ctx context.Context, tx Tx) error {
				var found []byte
				if err := tx.QueryRowContext(ctx, `SELECT coalesce(pg_catalog.jsonb_agg(f.id), '[]') FROM stego_files.files AS f
	JOIN pg_catalog.jsonb_array_elements_text($2::jsonb) AS n(id) ON f.id = n.id::uuid WHERE f.tenant_id = $1`, t.ID(), string(list)).Scan(&found); err != nil {
					return err
				}
				return there(lost, found)
			}); err != nil {
				return err
			}
		}
	}
	if err := m.cfg.Guard.allow(ctx, "files of more than 100 MiB have no record", int64(len(lost)), int64(len(ids))); err != nil {
		return err
	}
	for page := range slices.Chunk(ids, cleanRows) {
		all, err := json.Marshal(page)
		if err != nil {
			return err
		}
		gone, err := json.Marshal(slices.DeleteFunc(slices.Clone(page), func(id string) bool { return !lost[id] }))
		if err != nil {
			return err
		}
		if err := held.WithToken(ctx, func(ctx context.Context, tx *sql.Tx, _ int64) error {
			_, err := tx.ExecContext(ctx, `SELECT stego_files.objects_lost($1, $2::jsonb, $3::jsonb, $4)`, store, string(all), string(gone), orphanAfter.Seconds())
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

// largeAbove is the size above which leftovers looks for the records of a tenant; a test sets another one.
var largeAbove int64 = LargeBytes

// there takes the IDs of the JSON list found out of lost.
func there(lost map[string]bool, found []byte) error {
	var ids []string
	if err := json.Unmarshal(found, &ids); err != nil {
		return err
	}
	for _, id := range ids {
		delete(lost, id)
	}
	return nil
}

func unknown(ctx context.Context, db *sql.DB, store string, names []string) ([]string, error) {
	list, err := json.Marshal(names)
	if err != nil {
		return nil, err
	}
	return objects(ctx, db, `SELECT * FROM stego_files.objects_unknown($1, $2::jsonb)`, store, string(list))
}

// objects gives the names that a function of the objects gives.
func objects(ctx context.Context, db *sql.DB, query string, args ...any) ([]string, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, err
		}
		out = append(out, name)
	}
	return out, rows.Err()
}

// RemoveObject removes one object that a deleted or moved file left, in the transaction of its message
// (ST-SUP-RP31-LC03). It fails with a *NotHeldError while this installation does not hold the store, so a copy of the
// database never removes an object of the live service, and with ErrOtherStore for a store that the service does not
// know: the message then waits.
func (s *Store) RemoveObject(ctx context.Context, tx Tx, o Object) error {
	outside, err := s.at(ctx, o.Store)
	if err != nil {
		return err
	}
	if err := Holds(ctx, tx, o.Store); err != nil {
		return err
	}
	if err := outside.Remove(ctx, o.Name); err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `SELECT stego_files.object_gone($1)`, o.Name)
	return err
}

// in gives short transactions of the tenant.
func (m *Mover) in(t tenant.Tenant) InTx {
	return func(ctx context.Context, fn func(ctx context.Context, tx Tx) error) error {
		return m.write(ctx, t, func(tx *sql.Tx) error { return fn(ctx, tx) })
	}
}

// write runs fn in one transaction of the tenant and commits it.
func (m *Mover) write(ctx context.Context, t tenant.Tenant, fn func(tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, m.cfg.DB, t, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	return tenant.Commit(ctx, tx, t)
}
