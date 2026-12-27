package files

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// memory is a store outside the database in the memory of the test, with the faults that a real one has on some days.
type memory struct {
	mu      sync.Mutex
	name    string
	objects map[string][]byte
	changed map[string]time.Time
	down    error
	check   error
	// put runs before the store takes an object, and get before it gives one.
	put, get func(name string) error
	// change, when set, changes the bytes that the store keeps.
	change func([]byte) []byte
	gets   int
	// cut, when set, is the number of bytes after which each answer breaks.
	cut int
}

func newMemory(name string) *memory {
	return &memory{name: name, objects: map[string][]byte{}, changed: map[string]time.Time{}}
}

func (m *memory) Name() string { return m.name }
func (m *memory) Close()       {}

func (m *memory) Put(_ context.Context, name string, size int64, body io.Reader) error {
	if m.down != nil {
		return m.down
	}
	if m.put != nil {
		if err := m.put(name); err != nil {
			return err
		}
	}
	data, err := io.ReadAll(body)
	if err != nil {
		return err
	}
	if int64(len(data)) != size {
		return fmt.Errorf("the object has %d bytes, and its size is %d", len(data), size)
	}
	if m.change != nil {
		data = m.change(data)
	}
	m.set(name, data, time.Now())
	return nil
}

func (m *memory) set(name string, data []byte, at time.Time) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.objects[name], m.changed[name] = data, at
}

func (m *memory) Get(_ context.Context, name string, offset, size int64) (io.ReadCloser, error) {
	if m.down != nil {
		return nil, m.down
	}
	if m.get != nil {
		if err := m.get(name); err != nil {
			return nil, err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.gets++
	data, ok := m.objects[name]
	if !ok {
		return nil, ErrNoObject
	}
	if int64(len(data)) != size {
		return nil, ErrObject
	}
	if m.cut > 0 && len(data)-int(offset) > m.cut {
		return io.NopCloser(io.MultiReader(bytes.NewReader(data[offset:int(offset)+m.cut]), iotest.ErrReader(errors.New("the connection broke")))), nil
	}
	return io.NopCloser(bytes.NewReader(data[offset:])), nil
}

func (m *memory) Remove(_ context.Context, name string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down != nil {
		return m.down
	}
	delete(m.objects, name)
	return nil
}

func (m *memory) List(_ context.Context, prefix, after string) ([]Listed, bool, error) {
	if m.down != nil {
		return nil, false, m.down
	}
	names := m.names(prefix)
	var out []Listed
	for _, name := range names {
		if name > after {
			if len(out) == 2 {
				return out, true, nil
			}
			out = append(out, Listed{Name: name, Changed: m.changed[name]})
		}
	}
	return out, false, nil
}

func (m *memory) names(prefix string) (names []string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for name := range m.objects {
		if strings.HasPrefix(name, prefix) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

func (m *memory) ReadMark(_ context.Context, name string) ([]byte, string, error) {
	if m.down != nil {
		return nil, "", m.down
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	data, ok := m.objects[name]
	if !ok {
		return nil, "", ErrNoObject
	}
	return data, string(data), nil
}

func (m *memory) WriteMark(_ context.Context, name string, data []byte, tag string) error {
	if m.down != nil {
		return m.down
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if string(m.objects[name]) != tag {
		return ErrChanged
	}
	m.objects[name] = data
	return nil
}

func (m *memory) Check(context.Context) (BucketState, error) { return BucketState{}, m.check }

// outsideEnv is the store with its tables for a store outside, the lease of the controller, and the job.
type outsideEnv struct {
	*env
	held  *lease.Held
	left  []Object
	mover *Mover
}

func newOutsideEnv(t *testing.T, to string, outside ...*memory) *outsideEnv {
	t.Helper()
	ctx := context.Background()
	e := &outsideEnv{env: newEnv(t)}
	text, err := OutsideMigration(e.role, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{text, text, lease.LeasesTable, "GRANT SELECT, UPDATE ON public.leases TO " + e.role} {
		if _, err := e.admin.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%v in %.300s", err, statement)
		}
	}
	if err := lease.Declare(ctx, e.admin, "test"); err != nil {
		t.Fatal(err)
	}
	client, err := lease.New(e.db, "test", "one", lease.Settings{})
	if err != nil {
		t.Fatal(err)
	}
	if e.held, err = client.Acquire(ctx); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		for {
			select {
			case <-stop:
				return
			case <-time.After(e.held.RenewEvery()):
				_ = e.held.Renew(ctx)
			}
		}
	}()
	t.Cleanup(func() { close(stop); <-ended })
	var stores []Outside
	for _, o := range outside {
		stores = append(stores, o)
	}
	if e.store, err = e.store.WithOutside(stores...); err != nil {
		t.Fatal(err)
	}
	e.mover = e.newMover(t, to, "")
	return e
}

func (e *outsideEnv) newMover(t *testing.T, to, takeOver string) *Mover {
	t.Helper()
	m, err := NewMover(MoveConfig{DB: e.db, Schema: "public", Store: e.store, To: to, Above: PieceBytes, TakeOver: takeOver,
		Leave: func(_ context.Context, _ *sql.Tx, objects []Object) error {
			e.left = append(e.left, objects...)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func (e *outsideEnv) run(t *testing.T, m *Mover) string {
	t.Helper()
	if err := m.Run(context.Background(), e.held); err != nil {
		t.Fatalf("the job failed: %v", err)
	}
	return m.Degraded()
}

func (e *outsideEnv) must(t *testing.T, statement string, args ...any) {
	t.Helper()
	if _, err := e.admin.ExecContext(context.Background(), statement, args...); err != nil {
		t.Fatalf("%v in %s", err, statement)
	}
}

// anywhere reads a file from the store that holds it. between runs before each piece but the first.
func (e *outsideEnv) anywhere(t *testing.T, of, id string, between func(piece int)) ([]byte, error) {
	t.Helper()
	ctx := context.Background()
	in := func(_ context.Context, fn func(ctx context.Context, tx Tx) error) error { return e.in(t, of, fn) }
	var r *Reader
	if err := in(ctx, func(ctx context.Context, tx Tx) (err error) { r, err = e.store.Open(ctx, tx, of, id); return err }); err != nil {
		return nil, err
	}
	defer r.Close()
	var out []byte
	for n := range r.Pieces() {
		if n > 0 && between != nil {
			between(n)
		}
		piece, err := r.Read(ctx, in, n)
		if err != nil {
			return out, err
		}
		out = append(out, piece...)
	}
	return out, nil
}

// id gives the ID in the mark of the store b, which its records name.
func (m *memory) id(t *testing.T) string {
	t.Helper()
	var found mark
	if err := json.Unmarshal(m.objects[MarkName], &found); err != nil || found.Store == "" {
		t.Fatalf("the store %s has the mark %s: %v", m.name, m.objects[MarkName], err)
	}
	return found.Store
}

func (e *outsideEnv) stored(t *testing.T, id string) (store, object string) {
	t.Helper()
	var o sql.NullString
	if err := e.admin.QueryRowContext(context.Background(), `SELECT store, object FROM stego_files.files WHERE id = $1`, id).Scan(&store, &o); err != nil {
		t.Fatal(err)
	}
	return store, o.String
}

func (e *outsideEnv) remove(t *testing.T, of, id string) []Object {
	t.Helper()
	var gone Removed
	if err := e.in(t, of, func(ctx context.Context, tx Tx) (err error) {
		gone, err = Delete(ctx, tx, of, []string{id})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return gone.Outside
}

func TestMove(t *testing.T) {
	t.Run("ST-SUP-RP31-LC04-T01 A file of more than the set size leaves the database byte for byte, and each reader finds it", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		small, edge, large := bytesOf(100), bytesOf(PieceBytes), bytesOf(3*PieceBytes+17)
		copy(large, "MARK-IN-CLEAR")
		files := map[string][]byte{e.upload(t, "a", "small", small).ID(): small, e.upload(t, "a", "edge", edge).ID(): edge}
		moved := e.upload(t, "a", "large", large).ID()
		files[moved] = large
		other := e.upload(t, "b", "large", large).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatalf("the job is degraded: %s", why)
		}
		for id, want := range files {
			got, err := e.anywhere(t, "a", id, nil)
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("the file of %d bytes gives %d bytes and %v", len(want), len(got), err)
			}
		}
		store, object := e.stored(t, moved)
		if store != b.id(t) || !strings.HasPrefix(object, ObjectPrefix) || len(object) != len(ObjectPrefix)+32 {
			t.Errorf("the large file is in %q as %q", store, object)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.chunks AS c JOIN stego_files.files AS f ON f.id = c.file_id WHERE f.store <> 'database'`); n != 0 {
			t.Errorf("%d pieces of moved files are left in the database", n)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE store = 'database'`); n != 2 {
			t.Errorf("%d files are in the database, want the 2 of at most one piece", n)
		}
		if names := b.names(ObjectPrefix); len(names) != 2 {
			t.Errorf("the store holds %v, want 2 objects", names)
		}
		for name, data := range b.objects {
			if name != MarkName && bytes.Contains(data, []byte("MARK-IN-CLEAR")) || strings.Contains(name, moved) {
				t.Errorf("the object %s shows the file or its ID", name)
			}
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { _, err := e.store.Open(ctx, tx, "a", other); return err }); !errors.Is(err, ErrNotFound) {
			t.Errorf("the tenant a opens the moved file of the tenant b: %v", err)
		}
		if b.gets = 0; true {
			if _, err := e.anywhere(t, "a", moved, nil); err != nil || b.gets != 1 {
				t.Errorf("a read of the file in order made %d requests, want 1 (%v)", b.gets, err)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC04-T02 A move that stops at any step loses no file and leaves it one time", func(t *testing.T) {
		stop := errors.New("stopped here")
		for _, c := range []struct {
			name  string
			fault func(b *memory)
		}{
			{"before the object", func(b *memory) { b.put = func(string) error { return stop } }},
			{"after the object and before the read back", func(b *memory) { b.get = func(string) error { return stop } }},
			{"with other bytes in the store", func(b *memory) {
				b.change = func(data []byte) []byte { data[len(data)/2] ^= 1; return data }
			}},
			{"while the store is down", func(b *memory) { b.put = func(string) error { b.down = stop; return stop } }},
		} {
			t.Run(c.name, func(t *testing.T) {
				b := newMemory("bucket")
				e := newOutsideEnv(t, "bucket", b)
				data := bytesOf(2*PieceBytes + 5)
				id := e.upload(t, "a", "r", data).ID()
				c.fault(b)
				if why := e.run(t, e.mover); why == "" {
					t.Error("the job does not tell that a file did not move")
				}
				if store, _ := e.stored(t, id); store != InDatabase {
					t.Fatalf("the file is in %q after a move that stopped", store)
				}
				if got, err := e.anywhere(t, "a", id, nil); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("the file does not read after the stop: %v", err)
				}
				b.put, b.get, b.change, b.down = nil, nil, nil, nil
				if why := e.run(t, e.mover); why != "" {
					t.Fatalf("the next run is degraded: %s", why)
				}
				if got, err := e.anywhere(t, "a", id, nil); err != nil || !bytes.Equal(got, data) {
					t.Fatalf("the file does not read after the next run: %v", err)
				}
				if store, object := e.stored(t, id); store != b.id(t) || !slices.Equal(b.names(ObjectPrefix), []string{object}) {
					t.Errorf("the file is in %s, and the store holds %v", store, b.names(ObjectPrefix))
				}
				if n := e.count(t, `SELECT count(*) FROM stego_files.chunks`); n != 0 {
					t.Errorf("%d pieces are left in the database", n)
				}
			})
		}
	})

	t.Run("ST-SUP-RP31-LC04-T03 A read goes on in the new store with the same bytes when the file moves between two pieces", func(t *testing.T) {
		b, second := newMemory("bucket"), newMemory("second")
		e := newOutsideEnv(t, "bucket", b, second)
		data := bytesOf(4*PieceBytes + 1)
		id := e.upload(t, "a", "r", data).ID()
		to := map[int]string{1: "bucket", 2: "second", 3: InDatabase}
		got, err := e.anywhere(t, "a", id, func(piece int) {
			if to[piece] == "" {
				return
			}
			if why := e.run(t, e.newMover(t, to[piece], "")); why != "" {
				t.Fatalf("the move to %s: %s", to[piece], why)
			}
			want := InDatabase
			if p := e.store.named(to[piece]); p != nil {
				want = p.known()
			}
			if store, _ := e.stored(t, id); store != want {
				t.Fatalf("the file is in %s, want %s", store, want)
			}
			for _, o := range e.left {
				if p, err := e.store.at(context.Background(), o.Store); err == nil {
					_ = p.Remove(context.Background(), o.Name)
				}
			}
		})
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("the read gave %d of %d bytes and %v", len(got), len(data), err)
		}
		if len(b.names(ObjectPrefix))+len(second.names(ObjectPrefix)) != 0 {
			t.Errorf("objects are left: %v %v", b.names(ObjectPrefix), second.names(ObjectPrefix))
		}
	})

	t.Run("ST-SUP-RP31-LC04-T04 A file whose row goes while it moves leaves no object and no piece", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		id := e.upload(t, "a", "r", bytesOf(2*PieceBytes)).ID()
		var gone []Object
		b.put = func(name string) error {
			// The delete commits, and its message removes the object, before the store has the object.
			if gone == nil {
				gone = e.remove(t, "a", id)
				if len(gone) != 1 || gone[0] != (Object{Store: b.id(t), Name: name}) {
					t.Errorf("the delete names %v, want the new object %s", gone, name)
				}
			}
			return nil
		}
		b.get = func(string) error { return nil }
		e.run(t, e.mover)
		if n := e.count(t, `SELECT count(*) FROM stego_files.chunks`); n != 0 || len(b.names(ObjectPrefix)) != 0 {
			t.Errorf("%d pieces and the objects %v are left", n, b.names(ObjectPrefix))
		}
		// The same when the whole object is there and the row goes before the record changes.
		id = e.upload(t, "a", "r2", bytesOf(2*PieceBytes)).ID()
		b.put, gone = nil, nil
		b.get = func(string) error {
			if gone == nil {
				gone = e.remove(t, "a", id)
			}
			return nil
		}
		e.run(t, e.mover)
		if len(gone) != 1 || len(b.names(ObjectPrefix)) != 0 {
			t.Errorf("the delete named %v, and the objects %v are left", gone, b.names(ObjectPrefix))
		}
	})

	t.Run("ST-SUP-RP31-LC04-T05 The waiting bytes are counted while the store is down, and a new file is refused above the limit", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		b.down = errors.New("the store is down")
		e.upload(t, "a", "small", bytesOf(10))
		e.upload(t, "a", "r1", bytesOf(2*PieceBytes))
		e.upload(t, "b", "r2", bytesOf(3*PieceBytes))
		full := func(limit int64) error {
			return e.in(t, "a", func(ctx context.Context, tx Tx) error { return Full(ctx, tx, limit) })
		}
		if err := full(0); err != nil {
			t.Errorf("before the first count: %v", err)
		}
		if why := e.run(t, e.mover); !strings.Contains(why, "the store is down") {
			t.Errorf("the job says %q", why)
		}
		if err := full(5 * PieceBytes); err != nil {
			t.Errorf("at the limit: %v", err)
		}
		if err := full(5*PieceBytes - 1); !errors.Is(err, ErrWaiting) {
			t.Errorf("above the limit: %v", err)
		}
		b.down = nil
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		if err := full(0); err != nil {
			t.Errorf("after the move: %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T06 A release that does not know the store of a file says so, and an object that is gone is not a missing file", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		id := e.upload(t, "a", "r", bytesOf(2*PieceBytes)).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		_, object := e.stored(t, id)
		data := b.objects[object]
		delete(b.objects, object)
		if _, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrLost) {
			t.Errorf("an object that is gone gives %v", err)
		}
		data = slices.Clone(data)
		data[sealedPiece+100] ^= 1
		b.set(object, data, time.Now())
		if got, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrOpen) || len(got) != PieceBytes {
			t.Errorf("a changed second piece gives %d bytes and %v", len(got), err)
		}
		old, err := NewStore(e.store.ring)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { _, err := old.Open(ctx, tx, "a", id); return err }); !errors.Is(err, ErrOtherStore) {
			t.Errorf("a release with no store outside gives %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T23 Files whose objects are gone are told and keep no other file from its move to another bucket", func(t *testing.T) {
		old, b := newMemory("old"), newMemory("bucket")
		e := newOutsideEnv(t, "old", old, b)
		for n := range 2 * moveFaults {
			e.upload(t, "a", fmt.Sprint("r", n), bytesOf(2*PieceBytes+n))
		}
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		// The smallest files move first, and their objects are gone, as after a restore of the database.
		for n := range moveFaults {
			_, object := e.stored(t, e.scalar(t, fmt.Sprintf(`SELECT id::text FROM stego_files.files WHERE bytes = %d`, 2*PieceBytes+n)))
			delete(old.objects, object)
		}
		if why := e.run(t, e.newMover(t, "bucket", "")); !strings.Contains(why, "the bytes of the file are not in its store") {
			t.Errorf("the job says %q", why)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE store = '`+b.id(t)+`'`); n != moveFaults || len(b.names(ObjectPrefix)) != moveFaults {
			t.Errorf("%d files moved, and the new bucket holds %v", n, b.names(ObjectPrefix))
		}
	})
}

func TestRemoval(t *testing.T) {
	t.Run("ST-SUP-RP31-LC03-T11 A deleted file in a store outside is unreadable from the commit, and its message removes the object when the store is back", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		id := e.upload(t, "a", "r", bytesOf(2*PieceBytes)).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		b.down = errors.New("the store is down")
		gone := e.remove(t, "a", id)
		if len(gone) != 1 || e.count(t, `SELECT count(*) FROM stego_files.files`) != 0 {
			t.Fatalf("the delete names %v", gone)
		}
		if _, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrNotFound) {
			t.Errorf("a read after the delete gives %v", err)
		}
		deliver := func() error {
			return e.in(t, "a", func(ctx context.Context, tx Tx) error { return e.store.RemoveObject(ctx, tx, gone[0]) })
		}
		if err := deliver(); err == nil {
			t.Error("the removal passed while the store was down")
		}
		b.down = nil
		for range 2 {
			if err := deliver(); err != nil {
				t.Errorf("the removal gives %v", err)
			}
		}
		if len(b.names(ObjectPrefix)) != 0 || e.count(t, `SELECT count(*) FROM stego_files.objects`) != 0 {
			t.Errorf("the object is left: %v", b.names(ObjectPrefix))
		}
	})

	t.Run("ST-SUP-RP31-LC03-T17 The cleaning removes the record and the key of a file in a store outside whose row is gone, and queues each object of it in the same transaction", func(t *testing.T) {
		ctx := context.Background()
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		e.photos(t)
		row := func(n int) string { return fmt.Sprintf("0190b6f0-0000-7000-8000-%012d", n) }
		// The rows 1 to 3 are gone, as after the delete of a pod that does not know the field. The file of 3 is small, so
		// it stays in the database.
		for n, size := range []int{0: 2 * PieceBytes, 1: 2 * PieceBytes, 2: 2*PieceBytes + 1, 3: 100} {
			e.upload(t, "a", row(n), bytesOf(size))
		}
		e.must(t, `INSERT INTO public.photos VALUES ('a', $1)`, row(0))
		if why := e.run(t, e.mover); why != "" || len(b.names(ObjectPrefix)) != 3 {
			t.Fatalf("the move says %q, and the store holds %v", why, b.names(ObjectPrefix))
		}
		// The file of the row 2 is on its way to a second object.
		e.must(t, `UPDATE stego_files.files SET next_store = store, next_object = 'files/next' WHERE row_id = $1`, row(2))
		entity := Entity{ID: owner("").EntityID, Table: "photos"}
		if n, err := Clean(ctx, e.db, "public", Cleaning{}, entity); err != nil || n != 1 || e.count(t, `SELECT count(*) FROM stego_files.files`) != 3 {
			t.Errorf("with no way to remove an object the cleaning removed %d files, %v", n, err)
		}
		stop := errors.New("the queue does not answer")
		if _, err := Clean(ctx, e.db, "public", Cleaning{Leave: func(context.Context, *sql.Tx, []Object) error { return stop }}, entity); !errors.Is(err, stop) || e.count(t, `SELECT count(*) FROM stego_files.files`) != 3 {
			t.Errorf("a removal that is not queued gives %v, and leaves %d records", err, e.count(t, `SELECT count(*) FROM stego_files.files`))
		}
		var left []Object
		n, err := Clean(ctx, e.db, "public", Cleaning{Leave: func(_ context.Context, _ *sql.Tx, objects []Object) error {
			left = append(left, objects...)
			return nil
		}}, entity)
		if err != nil || n != 2 || len(left) != 3 || e.count(t, `SELECT count(*) FROM stego_files.files WHERE row_id <> $1`, row(0)) != 0 {
			t.Errorf("the cleaning removed %d files and queued %v, %v", n, left, err)
		}
		if used := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`); used != 2*PieceBytes {
			t.Errorf("%d bytes are used, want those of the one row", used)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T12 A store that must not hold files gets none, and the health signal shows it and a late removal", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		b.check = &UnsafeError{Store: "bucket", Reason: "it has object lock"}
		id := e.upload(t, "a", "r", bytesOf(2*PieceBytes)).ID()
		if why := e.run(t, e.mover); !strings.Contains(why, "object lock") || len(b.objects) != 0 {
			t.Errorf("the job says %q, and the store holds %d objects", why, len(b.objects))
		}
		if store, _ := e.stored(t, id); store != InDatabase {
			t.Errorf("the file is in %s", store)
		}
		b.check = nil
		age := 23 * time.Hour
		e.mover.cfg.Oldest = func(context.Context, Tx, string) (time.Duration, error) { return age, nil }
		if why := e.run(t, e.mover); why != "" {
			t.Errorf("the job says %q", why)
		}
		age = 25 * time.Hour
		if why := e.run(t, e.mover); !strings.Contains(why, "24 hours") {
			t.Errorf("a removal of 25 hours gives %q", why)
		}
	})
}

func TestOwner(t *testing.T) {
	ctx := context.Background()
	old := time.Now().Add(-72 * time.Hour)
	due := `UPDATE stego_files.stores SET beat_at = now() - interval '11 minutes'`

	t.Run("ST-SUP-RP31-LC05-T01 The owner removes only old objects with no record, once a day", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		id := e.upload(t, "a", "r", bytesOf(2*PieceBytes)).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		_, object := e.stored(t, id)
		b.changed[object] = old
		var orphans []string
		for range 5 {
			orphans = append(orphans, newObject())
			b.set(orphans[len(orphans)-1], []byte("x"), old)
		}
		young := newObject()
		b.set(young, []byte("x"), time.Now().Add(-47*time.Hour))
		if e.run(t, e.mover); len(b.names(ObjectPrefix)) != 7 {
			t.Errorf("a second search on the same day removed objects: %v", b.names(ObjectPrefix))
		}
		e.must(t, `UPDATE stego_files.stores SET swept_at = now() - interval '25 hours'`)
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		want := []string{object, young}
		slices.Sort(want)
		if got := b.names(ObjectPrefix); !slices.Equal(got, want) {
			t.Errorf("the store holds %v, want the file and the young object %v", got, want)
		}
	})

	t.Run("ST-SUP-RP31-LC05-T02 A copy of the database reads objects, and writes and removes none", func(t *testing.T) {
		restart := `UPDATE stego_files.stores SET started = started - interval '1 day'`
		for _, c := range []struct {
			name string
			// copy makes the database a copy, and live is what the live service does meanwhile.
			copy       []string
			live       bool
			says, then string
		}{
			{"a restore from a dump, at once, with the live service stopped", []string{`UPDATE stego_files.stores SET cluster = 'another/1/2'`}, false, "restored copy", "restored copy"},
			{"a copy of the server while the live service runs", []string{restart}, true, "went on", "went on"},
			{"a copy of the server, and the live service goes on later", []string{restart}, false, "started again", "went on"},
			{"an older copy of the server", []string{restart, `UPDATE stego_files.stores SET beat = '11111111-1111-1111-1111-111111111111', next_beat = NULL`}, false, "went on", "went on"},
		} {
			t.Run(c.name, func(t *testing.T) {
				b := newMemory("bucket")
				e := newOutsideEnv(t, "bucket", b)
				data := bytesOf(2 * PieceBytes)
				id := e.upload(t, "a", "r", data).ID()
				if why := e.run(t, e.mover); why != "" {
					t.Fatal(why)
				}
				var installation string
				if err := e.admin.QueryRowContext(ctx, `SELECT installation FROM stego_files.stores WHERE installation IS NOT NULL`).Scan(&installation); err != nil {
					t.Fatal(err)
				}
				goOn := func() {
					b.set(MarkName, []byte(`{"store":"`+b.id(t)+`","installation":"`+installation+`","beat":"22222222-2222-2222-2222-222222222222"}`), time.Now())
				}
				for _, statement := range c.copy {
					e.must(t, statement)
				}
				b.set(newObject(), []byte("of the live service"), old)
				e.must(t, `UPDATE stego_files.stores SET swept_at = NULL`)
				waiting := e.upload(t, "a", "r2", data).ID()
				// The removal of a deleted row stops before the job of the copy ran one time.
				gone := e.remove(t, "a", id)
				remove := func() error {
					return e.in(t, "a", func(ctx context.Context, tx Tx) error { return e.store.RemoveObject(ctx, tx, gone[0]) })
				}
				var not *NotHeldError
				if err := remove(); len(c.copy) == 1 && !errors.As(err, &not) {
					t.Errorf("the copy removed an object: %v", err)
				}
				if c.live {
					goOn()
				}
				mover := e.newMover(t, "bucket", "")
				if why := e.run(t, mover); !strings.Contains(why, c.says) {
					t.Errorf("the copy says %q, want %q", why, c.says)
				}
				if !c.live && c.then == "went on" {
					goOn()
				}
				e.must(t, `UPDATE stego_files.stores SET armed_at = armed_at - interval '2 hours'`)
				if why := e.run(t, mover); !strings.Contains(why, c.then) {
					t.Errorf("two hours later the copy says %q, want %q", why, c.then)
				}
				if err := remove(); !errors.As(err, &not) {
					t.Errorf("the copy removed an object: %v", err)
				}
				if store, _ := e.stored(t, waiting); store != InDatabase || len(b.names(ObjectPrefix)) != 2 {
					t.Errorf("the copy wrote or removed an object: %s %v", store, b.names(ObjectPrefix))
				}
				// An operator names the mark that the store holds, and an old value does nothing.
				if why := e.run(t, e.newMover(t, "bucket", "33333333-3333-3333-3333-333333333333")); !strings.Contains(why, installation) {
					t.Errorf("another mark took the store over, or the report does not name the mark: %q", why)
				}
				if why := e.run(t, e.newMover(t, "bucket", installation)); why != "" {
					t.Errorf("the operator could not take the store over: %q", why)
				}
				if err := remove(); err != nil {
					t.Errorf("the new owner cannot remove an object: %v", err)
				}
			})
		}
	})

	t.Run("ST-SUP-RP31-LC02-T12 The record of a file names its store by an ID that stays when the store gets another address, loses its mark or gets another owner", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		data := bytesOf(2 * PieceBytes)
		id := e.upload(t, "a", "r", data).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		store, _ := e.stored(t, id)
		if store != b.id(t) {
			t.Fatalf("the record names %q, and the mark of the store %q", store, b.id(t))
		}
		plain := &Store{ring: e.store.ring}
		// with makes the stores of the service from its settings again, as a new process does.
		with := func(stores ...Outside) {
			t.Helper()
			var err error
			if e.store, err = plain.WithOutside(stores...); err != nil {
				t.Fatal(err)
			}
		}
		reads := func(what string) {
			t.Helper()
			if got, err := e.anywhere(t, "a", id, nil); err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s: the read gave %d bytes and %v", what, len(got), err)
			}
		}
		// The same bucket at another address, alone and beside the old address.
		moved := &memory{name: "elsewhere", objects: b.objects, changed: b.changed}
		with(moved)
		reads("at another address")
		if why := e.run(t, e.newMover(t, "elsewhere", "")); why != "" {
			t.Errorf("at another address the job says %q", why)
		}
		with(moved, b)
		reads("at two addresses")
		if why := e.run(t, e.newMover(t, "elsewhere", "")); why != "" || len(e.left) != 0 {
			t.Errorf("at two addresses the job says %q and left %v", why, e.left)
		}
		// Another bucket is not taken for the one of the file, and one that does not answer is not a lost file.
		empty := newMemory("empty")
		with(empty)
		if _, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrUnreachable) {
			t.Errorf("an empty bucket in its place gives %v", err)
		}
		if why := e.run(t, e.newMover(t, "empty", "")); why != "" {
			t.Errorf("an empty bucket in its place: %q", why)
		}
		if _, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrOtherStore) || empty.id(t) == store {
			t.Errorf("another bucket in its place gives %v", err)
		}
		with(b)
		b.down = errors.New("the store is down")
		if _, err := e.anywhere(t, "a", id, nil); !errors.Is(err, ErrUnreachable) {
			t.Errorf("a bucket that does not answer gives %v", err)
		}
		b.down = nil
		// The mark is lost: the file reads, and the operator makes a new mark with the same ID.
		delete(b.objects, MarkName)
		with(b)
		reads("with no mark")
		e.must(t, due)
		if why := e.run(t, e.newMover(t, "bucket", "")); !strings.Contains(why, NoMark) {
			t.Errorf("with no mark the job says %q", why)
		}
		if why := e.run(t, e.newMover(t, "bucket", NoMark)); why != "" || b.id(t) != store {
			t.Errorf("the new mark holds %s, want %s: %q", b.id(t), store, why)
		}
		// Another installation takes the store over: its ID stays.
		var owner mark
		_ = json.Unmarshal(b.objects[MarkName], &owner)
		e.must(t, `UPDATE stego_files.stores SET cluster = 'another/1/2'`)
		if why := e.run(t, e.newMover(t, "bucket", owner.Installation)); why != "" || b.id(t) != store {
			t.Errorf("after the change of the owner the mark holds %s, want %s: %q", b.id(t), store, why)
		}
		reads("with another owner")
	})

	t.Run("ST-SUP-RP31-LC05-T03 The live service goes on by itself after a restart of its database, and after each stop of a beat", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		first := string(b.objects[MarkName])
		if e.run(t, e.mover); string(b.objects[MarkName]) != first {
			t.Error("a beat that is not due changed the mark")
		}
		e.must(t, due)
		if why := e.run(t, e.mover); why != "" || string(b.objects[MarkName]) == first {
			t.Errorf("a due beat did not change the mark: %q", why)
		}
		// The store took the beat and the database did not hear of it.
		e.must(t, `UPDATE stego_files.stores SET next_beat = beat, beat = '11111111-1111-1111-1111-111111111111', beat_at = now() - interval '11 minutes'`)
		if why := e.run(t, e.mover); why != "" {
			t.Errorf("after a beat with no answer: %q", why)
		}
		e.must(t, `UPDATE stego_files.stores SET started = started - interval '1 day'`)
		if why := e.run(t, e.mover); !strings.Contains(why, "started again") {
			t.Errorf("after a restart: %q", why)
		}
		e.must(t, `UPDATE stego_files.stores SET armed_at = now() - interval '59 minutes'`)
		if why := e.run(t, e.mover); !strings.Contains(why, "started again") {
			t.Errorf("59 minutes after a restart: %q", why)
		}
		e.must(t, `UPDATE stego_files.stores SET armed_at = now() - interval '61 minutes'`)
		if why := e.run(t, e.mover); why != "" {
			t.Errorf("61 minutes after a restart: %q", why)
		}
		// The store is down for longer than a beat holds: nothing is removed, and the service holds the store again after.
		b.down = errors.New("the store is down")
		e.must(t, `UPDATE stego_files.stores SET beat_at = now() - interval '31 minutes'`)
		e.run(t, e.mover)
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return Holds(ctx, tx, b.id(t)) }); err == nil {
			t.Error("a beat of 31 minutes still holds")
		}
		b.down = nil
		if why := e.run(t, e.mover); why != "" {
			t.Errorf("after the store came back: %q", why)
		}
	})

	t.Run("ST-SUP-RP31-LC05-T04 A new service takes only a store with no mark and no object", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		b.set(newObject(), []byte("x"), old)
		if why := e.run(t, e.mover); !strings.Contains(why, NoMark) || len(b.objects) != 1 {
			t.Errorf("a store with objects and no mark gives %q", why)
		}
		b.set(MarkName, []byte(`{"store":"77777777-7777-7777-7777-777777777777","installation":"44444444-4444-4444-4444-444444444444","beat":"22222222-2222-2222-2222-222222222222"}`), old)
		if why := e.run(t, e.mover); !strings.Contains(why, "another installation owns it") || len(b.objects) != 2 {
			t.Errorf("a store of another service gives %q", why)
		}
		// Two new services claim one store at the same time: one of them holds it.
		c := newMemory("bucket")
		e = newOutsideEnv(t, "bucket", c)
		keeper := newKeeper(e.db, &place{Outside: c}, "")
		c.mu.Lock()
		c.objects = map[string][]byte{}
		c.mu.Unlock()
		if err := writeStore(ctx, e.held, "88888888-8888-8888-8888-888888888888", "claim", "55555555-5555-5555-5555-555555555555", "66666666-6666-6666-6666-666666666666", 0); err != nil {
			t.Fatal(err)
		}
		c.set(MarkName, []byte(`{"store":"77777777-7777-7777-7777-777777777777","installation":"44444444-4444-4444-4444-444444444444","beat":"22222222-2222-2222-2222-222222222222"}`), old)
		var not *NotHeldError
		if err := keeper.beat(ctx, e.held, mark{Store: "88888888-8888-8888-8888-888888888888", Installation: "55555555-5555-5555-5555-555555555555", Beat: "66666666-6666-6666-6666-666666666666"}, ""); !errors.As(err, &not) {
			t.Errorf("the second of two new services gives %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC05-T05 The roles have no right on the tables of the stores, and a restore from a dump is another database", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		for _, statement := range []string{`SELECT * FROM stego_files.stores`, `DELETE FROM stego_files.objects`, `SELECT stego_files.cluster()`} {
			if _, err := e.db.ExecContext(ctx, statement); code(err) != "42501" {
				t.Errorf("%s gives %v", statement, err)
			}
		}
		// A restore makes the table again, with another OID, also in the same database.
		e.must(t, `CREATE TABLE stego_files.saved AS SELECT * FROM stego_files.stores`)
		text, err := OutsideMigration(e.role, "")
		if err != nil {
			t.Fatal(err)
		}
		e.must(t, `DROP TABLE stego_files.stores; DROP TABLE stego_files.objects`)
		e.must(t, text)
		e.must(t, `INSERT INTO stego_files.stores SELECT * FROM stego_files.saved`)
		if why := e.run(t, e.newMover(t, "bucket", "")); !strings.Contains(why, "restored copy") {
			t.Errorf("after a restore the job says %q", why)
		}
	})
}

func TestDroppedObjects(t *testing.T) {
	t.Run("ST-SUP-RP31-LC05-T06 The objects of a dropped field go, only by the owner of the store, and their names stay until then", func(t *testing.T) {
		ctx := context.Background()
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		data := bytesOf(2 * PieceBytes)
		orphan, kept := e.upload(t, "a", "r", data).ID(), e.upload(t, "a", "r2", data).ID()
		if why := e.run(t, e.mover); why != "" {
			t.Fatal(why)
		}
		// drop is what the migration does at the contract of a dropped field with a file whose row is gone.
		drop := func(id string) {
			t.Helper()
			e.must(t, `WITH gone AS (DELETE FROM stego_files.files WHERE id = $1 RETURNING id, object, next_object),
pieces AS (DELETE FROM stego_files.chunks AS c USING gone WHERE c.file_id = gone.id)
UPDATE stego_files.objects AS o SET dropped = true FROM gone WHERE o.name IN (gone.object, gone.next_object)`, id)
		}
		b.down = errors.New("the store is down")
		drop(orphan)
		if why := e.run(t, e.mover); !strings.Contains(why, "the store is down") {
			t.Errorf("with the store down the job says %q", why)
		}
		if _, err := e.admin.ExecContext(ctx, PlainMigration(false, false)); err == nil {
			t.Error("a release with no store outside was accepted while an object of a dropped field is there")
		}
		b.down = nil
		e.must(t, `UPDATE stego_files.stores SET cluster = 'another/1/2'`)
		if e.run(t, e.mover); len(b.names(ObjectPrefix)) != 2 {
			t.Error("a copy of the database removed the object of a dropped field")
		}
		e.must(t, `UPDATE stego_files.stores SET cluster = stego_files.cluster()`)
		e.must(t, `UPDATE stego_files.stores SET beat_at = now() - interval '11 minutes'`)
		if why := e.run(t, e.mover); why != "" || len(b.names(ObjectPrefix)) != 1 || e.count(t, `SELECT count(*) FROM stego_files.objects`) != 1 {
			t.Errorf("the job says %q, and the objects are %v", why, b.names(ObjectPrefix))
		}
		// The job of the release before copies a file while its field is dropped: its copy goes too.
		moving := e.upload(t, "a", "r3", data).ID()
		b.put = func(string) error { b.put = nil; drop(moving); return nil }
		if why := e.run(t, e.mover); why != "" {
			t.Errorf("a file that was dropped while it moved: %q", why)
		}
		if why := e.run(t, e.mover); why != "" || len(b.names(ObjectPrefix)) != 1 || e.count(t, `SELECT count(*) FROM stego_files.objects`) != 1 {
			t.Errorf("after a drop during a move the job says %q, and the objects are %v", why, b.names(ObjectPrefix))
		}
		if got, err := e.anywhere(t, "a", kept, nil); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the other file reads %d bytes, %v", len(got), err)
		}
	})
}

func TestOutsideTables(t *testing.T) {
	ctx := context.Background()
	extended := func(t *testing.T, e *outsideEnv, worker string, outside, scan bool) manifest.Manifest {
		t.Helper()
		m, err := Manifest(e.role)
		if err != nil {
			t.Fatal(err)
		}
		if m, err = ExtendManifest(m, outside, scan, e.role, worker); err != nil {
			t.Fatal(err)
		}
		if err := e.admin.QueryRowContext(ctx, `SELECT current_user`).Scan(&m.Owner); err != nil {
			t.Fatal(err)
		}
		return m
	}

	t.Run("ST-SUP-RP31-LC04-T14 The tables, indexes and functions of a store outside and of a scan are those of the manifest, and the worker role of the outbox only removes objects", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		worker := e.role + "_w"
		text, err := OutsideMigration(e.role, worker)
		if err != nil {
			t.Fatal(err)
		}
		e.must(t, "CREATE ROLE "+worker)
		t.Cleanup(func() {
			_, _ = e.admin.Exec("DROP OWNED BY " + worker)
			_, _ = e.admin.Exec("DROP ROLE " + worker)
		})
		for _, statement := range []string{text, ScanMigration(), text, ScanMigration(), PlainMigration(true, true)} {
			if statement != "" {
				e.must(t, statement)
			}
		}
		if err := manifest.Check(ctx, e.admin, extended(t, e, worker, true, true)); err != nil {
			t.Error(err)
		}
		for name, statement := range map[string]string{"a right on a table": "GRANT SELECT ON stego_files.objects TO " + worker, "a right on a function": "GRANT EXECUTE ON FUNCTION stego_files.store_write(text, text, uuid, uuid, bigint) TO " + worker,
			"no index": "DROP INDEX stego_files.files_checking", "another index": "CREATE INDEX extra ON stego_files.files (tenant_id) WHERE state = 'x'"} {
			e.must(t, statement)
			if err := manifest.Check(ctx, e.admin, extended(t, e, worker, true, true)); err == nil {
				t.Errorf("%s passes the check", name)
			}
			e.must(t, "REVOKE ALL ON stego_files.objects FROM "+worker)
			e.must(t, "REVOKE EXECUTE ON FUNCTION stego_files.store_write(text, text, uuid, uuid, bigint) FROM "+worker)
			e.must(t, "DROP INDEX IF EXISTS stego_files.extra")
			e.must(t, ScanMigration())
		}
		if err := manifest.Check(ctx, e.admin, extended(t, e, worker, true, true)); err != nil {
			t.Error(err)
		}
		for name, right := range map[string]string{"object_add": "'stego_files.object_add(text, text)'", "store_write": "'stego_files.store_write(text, text, uuid, uuid, bigint)'", "objects_unknown": "'stego_files.objects_unknown(text, jsonb)'"} {
			if e.count(t, "SELECT has_function_privilege('"+worker+"', "+right+", 'EXECUTE')::int") != 0 {
				t.Errorf("the worker role runs %s", name)
			}
		}
		if e.count(t, "SELECT has_function_privilege('"+worker+"', 'stego_files.object_gone(text)', 'EXECUTE')::int") != 1 {
			t.Error("the worker role cannot remove an object")
		}
	})

	t.Run("ST-SUP-RP31-LC04-T15 A release that declares no object storage any more is refused while the store outside holds a file, and leaves nothing of it after the files are back", func(t *testing.T) {
		b := newMemory("bucket")
		e := newOutsideEnv(t, "bucket", b)
		data := bytesOf(2 * PieceBytes)
		id := e.upload(t, "a", "r", data).ID()
		if why := e.run(t, e.mover); why != "" || len(b.names(ObjectPrefix)) != 1 {
			t.Fatalf("the move says %q", why)
		}
		_, err := e.admin.ExecContext(ctx, PlainMigration(false, false))
		if err == nil || !strings.Contains(err.Error(), "still holds files") {
			t.Fatalf("the migration with a file outside gave %v", err)
		}
		if why := e.run(t, e.newMover(t, "", "")); why != "" || e.count(t, `SELECT count(*) FROM stego_files.files WHERE store = $1`, b.id(t)) != 1 {
			t.Errorf("a job with no home for the files moved one, %q", why)
		}
		back := e.newMover(t, InDatabase, "")
		if why := e.run(t, back); why != "" {
			t.Fatal(why)
		}
		for _, o := range e.left {
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return e.store.RemoveObject(ctx, tx, o) }); err != nil {
				t.Fatal(err)
			}
		}
		e.must(t, PlainMigration(false, false))
		e.must(t, PlainMigration(false, false))
		if err := manifest.Check(ctx, e.admin, extended(t, e, "", false, false)); err != nil {
			t.Error(err)
		}
		if got, err := e.read(t, "a", id); err != nil || !bytes.Equal(got, data) {
			t.Errorf("the file reads %d bytes, %v", len(got), err)
		}
	})
}
