package files

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	runtimepg "github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// env is one database with the store, its admin pool and the pool of the runtime role.
type env struct {
	admin, db *sql.DB
	store     *Store
	role      string
}

func ringOf(t *testing.T, ids ...string) *sealed.Ring {
	t.Helper()
	var text strings.Builder
	for _, id := range ids {
		key := sha256.Sum256([]byte("files-test-" + id))
		text.WriteString(id + " " + base64.StdEncoding.EncodeToString(key[:]) + "\n")
	}
	ring, err := sealed.ParseRing([]byte(text.String()))
	if err != nil {
		t.Fatal(err)
	}
	return ring
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	dsn := pgtest.Database(t, "files")
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	var b [6]byte
	_, _ = rand.Read(b[:])
	e := &env{admin: admin, role: "files_rt_" + hex.EncodeToString(b[:])}
	t.Cleanup(func() {
		_, _ = admin.ExecContext(ctx, "DROP OWNED BY "+e.role)
		_, _ = admin.ExecContext(ctx, "DROP ROLE IF EXISTS "+e.role)
		_ = admin.Close()
	})
	migration, err := Migration(e.role)
	if err != nil {
		t.Fatal(err)
	}
	list, err := tenant.Migration("stego", e.role)
	if err != nil {
		t.Fatal(err)
	}
	for _, text := range []string{"CREATE ROLE " + e.role + " LOGIN PASSWORD 'files-test' NOSUPERUSER NOBYPASSRLS", pgtest.RuntimeSchema(e.role), list,
		"INSERT INTO stego.stego_tenants (tenant_id) VALUES ('a'), ('b')", migration, migration} {
		if _, err := admin.ExecContext(ctx, text); err != nil {
			t.Fatalf("%v in %.200s", err, text)
		}
	}
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(e.role, "files-test")
	if e.db, err = runtimepg.Open(ctx, runtimepg.Config{InsecureLoopback: true, DSN: u.String()}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = e.db.Close() })
	if e.store, err = NewStore(ringOf(t, "1")); err != nil {
		t.Fatal(err)
	}
	return e
}

// in runs fn in a transaction of the tenant as the runtime role and commits it when fn gives no error.
func (e *env) in(t *testing.T, of string, fn func(ctx context.Context, tx Tx) error) error {
	t.Helper()
	all, err := tenant.ListAll(context.Background(), e.db, "stego")
	if err != nil {
		t.Fatal(err)
	}
	k := slices.IndexFunc(all, func(one tenant.Tenant) bool { return one.ID() == of })
	if k < 0 {
		t.Fatalf("the tenant list has no %s", of)
	}
	err = tenant.Each(context.Background(), e.db, all[k:k+1], func(ctx context.Context, tx tenant.Querier, _ tenant.Tenant) error { return fn(ctx, tx) })
	var each *tenant.EachError
	if errors.As(err, &each) {
		return each.Failures[0].Err
	}
	return err
}

func (e *env) count(t *testing.T, query string, args ...any) (n int64) {
	t.Helper()
	if err := e.admin.QueryRowContext(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) scalar(t *testing.T, query string) (text string) {
	t.Helper()
	if err := e.admin.QueryRowContext(context.Background(), query).Scan(&text); err != nil {
		t.Fatal(err)
	}
	return text
}

func owner(row string) Owner {
	return Owner{EntityID: "Photo", Row: row, FieldID: "content", Version: 1}
}

func bytesOf(n int) []byte {
	out := make([]byte, n)
	_, _ = rand.Read(out)
	return out
}

// upload stores data as a staged upload, piece by piece, each in a transaction of its own, and finishes it.
func (e *env) upload(t *testing.T, of, row string, data []byte) File {
	t.Helper()
	var u *Upload
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(e.in(t, of, func(ctx context.Context, tx Tx) (err error) {
		u, err = e.store.Stage(ctx, tx, of, owner(row), "image/png", int64(len(data)), DefaultTenantBytes)
		return err
	}))
	for at := 0; at == 0 || at < len(data); at += PieceBytes {
		must(e.in(t, of, func(ctx context.Context, tx Tx) error {
			return u.Append(ctx, tx, data[at:min(len(data), at+PieceBytes)])
		}))
	}
	f, err := u.Done()
	must(err)
	must(e.in(t, of, func(ctx context.Context, tx Tx) error {
		_, err := e.store.Put(ctx, tx, of, []New{{Owner: owner(row), File: f}})
		return err
	}))
	return f
}

// read reads the whole file as the tenant.
func (e *env) read(t *testing.T, of, id string) ([]byte, error) {
	t.Helper()
	var out bytes.Buffer
	err := e.in(t, of, func(ctx context.Context, tx Tx) error {
		r, err := e.store.Open(ctx, tx, of, id)
		if err != nil {
			return err
		}
		defer r.Close()
		for n := range r.Pieces() {
			piece, err := r.Piece(ctx, tx, n)
			if err != nil {
				return err
			}
			out.Write(piece)
		}
		return nil
	})
	return out.Bytes(), err
}

// photos makes the table of the rows of the entity Photo, with the wall of its tenants.
func (e *env) photos(t *testing.T) {
	t.Helper()
	if _, err := e.admin.ExecContext(context.Background(), `CREATE TABLE public.photos (tenant_id text NOT NULL, id uuid NOT NULL, PRIMARY KEY (tenant_id, id));
		ALTER TABLE public.photos ENABLE ROW LEVEL SECURITY; ALTER TABLE public.photos FORCE ROW LEVEL SECURITY;
		CREATE POLICY wall ON public.photos USING (tenant_id = current_setting('app.tenant', true));
		GRANT SELECT ON public.photos TO `+e.role); err != nil {
		t.Fatal(err)
	}
}

func TestStore(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP31-LC01-T01 A file comes back byte for byte at each size round a piece, and the database holds no byte of it in clear", func(t *testing.T) {
		e := newEnv(t)
		mark := []byte("ONE-MARK-IN-CLEAR")
		for _, size := range []int{0, 1, PieceBytes - 1, PieceBytes, PieceBytes + 1, 3*PieceBytes + 7} {
			data := bytesOf(size)
			if size > len(mark) {
				copy(data[size-len(mark):], mark)
			}
			f := e.upload(t, "a", fmt.Sprint("large-", size), data)
			var small File
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
				if small, err = e.store.Prepare("a", "image/png", data); err != nil {
					return err
				}
				_, err = e.store.Put(ctx, tx, "a", []New{{Owner: owner(fmt.Sprint("small-", size)), File: small}})
				return err
			}); err != nil {
				t.Fatal(err)
			}
			for _, got := range []File{f, small} {
				back, err := e.read(t, "a", got.id)
				if err != nil || !bytes.Equal(back, data) {
					t.Fatalf("a file of %d bytes came back with %d bytes, %v", size, len(back), err)
				}
				if sum := sha256.Sum256(data); got.sha256 != hex.EncodeToString(sum[:]) || got.bytes != int64(size) {
					t.Fatalf("the file of %d bytes says %+v", size, got.View())
				}
			}
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.chunks WHERE position($1::bytea IN sealed) > 0`, mark); n != 0 {
			t.Errorf("%d pieces hold the mark in clear", n)
		}
	})

	t.Run("ST-SUP-RP31-LC01-T02 A piece that is changed, moved, cut or of another file does not open, and a missing last piece is found", func(t *testing.T) {
		e := newEnv(t)
		data := bytesOf(3 * PieceBytes)
		one, two := e.upload(t, "a", "one", data), e.upload(t, "a", "two", data)
		other := e.upload(t, "b", "one", data)
		for name, change := range map[string]string{
			"a changed byte":        `UPDATE stego_files.chunks SET sealed = set_byte(sealed, 40, get_byte(sealed, 40) # 1) WHERE file_id = $1 AND number = 1`,
			"a changed nonce":       `UPDATE stego_files.chunks SET sealed = set_byte(sealed, 0, get_byte(sealed, 0) # 1) WHERE file_id = $1 AND number = 1`,
			"a cut piece":           `UPDATE stego_files.chunks SET sealed = substr(sealed, 1, 20) WHERE file_id = $1 AND number = 1`,
			"two pieces in turn":    `UPDATE stego_files.chunks c SET sealed = o.sealed FROM stego_files.chunks o WHERE c.file_id = $1 AND o.file_id = $1 AND c.number + o.number = 1`,
			"a piece of a file":     `UPDATE stego_files.chunks c SET sealed = o.sealed FROM stego_files.chunks o WHERE c.file_id = $1 AND o.file_id = '` + two.id + `' AND c.number = o.number AND c.number = 1`,
			"a piece of a tenant":   `UPDATE stego_files.chunks c SET sealed = o.sealed FROM stego_files.chunks o WHERE c.file_id = $1 AND o.file_id = '` + other.id + `' AND c.number = o.number AND c.number = 1`,
			"the key of a file":     `UPDATE stego_files.files c SET file_key = o.file_key FROM stego_files.files o WHERE c.id = $1 AND o.id = '` + two.id + `'`,
			"a size without a tail": `UPDATE stego_files.files SET bytes = bytes - 262144 WHERE id = $1`,
		} {
			tx, err := e.admin.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.ExecContext(ctx, change, one.id); err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			r, err := e.store.Open(ctx, tx, "a", one.id)
			for n := 0; err == nil && n < r.Pieces(); n++ {
				_, err = r.Piece(ctx, tx, n)
			}
			if !errors.Is(err, ErrOpen) {
				t.Errorf("%s gave %v, want a file that does not open", name, err)
			}
			_ = tx.Rollback()
		}
		if back, err := e.read(t, "a", one.id); err != nil || !bytes.Equal(back, data) {
			t.Errorf("the file that nothing changed gave %d bytes, %v", len(back), err)
		}
	})

	t.Run("ST-SUP-RP31-LC01-T03 One piece number that is sealed two times gets two nonces, and the stored key is sealed at its place", func(t *testing.T) {
		ring := ringOf(t, "1")
		key, stored, err := newKey(ring, "a", "f1")
		if err != nil {
			t.Fatal(err)
		}
		first, err1 := key.seal([]byte("one"), 0, false)
		second, err2 := key.seal([]byte("two"), 0, false)
		if err := errors.Join(err1, err2); err != nil || bytes.Equal(first[:sealed.NonceSize], second[:sealed.NonceSize]) {
			t.Fatalf("two seals of one number gave one nonce, or %v", err)
		}
		if _, err := key.open(first, 0, true); !errors.Is(err, ErrOpen) {
			t.Errorf("a piece that is not the last opened as the last: %v", err)
		}
		for _, at := range [][2]string{{"b", "f1"}, {"a", "f2"}} {
			if _, err := openKey(ring, at[0], at[1], stored); !errors.Is(err, ErrOpen) {
				t.Errorf("the key opened at %v: %v", at, err)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC02-T01 The record is there before the first byte, an upload in the middle is not readable, and a wrong size does not end", func(t *testing.T) {
		e := newEnv(t)
		var u *Upload
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
			u, err = e.store.Stage(ctx, tx, "a", owner("r"), "image/png", 2*PieceBytes, DefaultTenantBytes)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE id = $1 AND state = 'staged' AND entity_id = 'Photo' AND row_id = 'r' AND field_id = 'content' AND version = 1 AND store = 'database'`, u.ID()); n != 1 {
			t.Fatalf("%d records before the first byte, want 1", n)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return u.Append(ctx, tx, bytesOf(10)) }); !errors.Is(err, ErrIncomplete) {
			t.Errorf("a first piece of 10 bytes gave %v", err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return u.Append(ctx, tx, bytesOf(PieceBytes)) }); err != nil {
			t.Fatal(err)
		}
		if _, err := u.Done(); !errors.Is(err, ErrIncomplete) {
			t.Errorf("an upload with half its bytes gave %v", err)
		}
		if _, err := e.read(t, "a", u.ID()); !errors.Is(err, ErrNotFound) {
			t.Errorf("a read of a staged file gave %v, want no such file", err)
		}
		put := func(row string, f File) error {
			return e.in(t, "a", func(ctx context.Context, tx Tx) error {
				_, err := e.store.Put(ctx, tx, "a", []New{{Owner: owner(row), File: f}})
				return err
			})
		}
		half := File{id: u.ID(), bytes: 2 * PieceBytes, sha256: strings.Repeat("0", 64), content: &content{tenant: "a", staged: true}}
		if err := put("r", half); !errors.Is(err, ErrGone) {
			t.Errorf("a finish with a missing piece gave %v", err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return u.Append(ctx, tx, bytesOf(PieceBytes)) }); err != nil {
			t.Fatal(err)
		}
		whole, err := u.Done()
		if err != nil {
			t.Fatal(err)
		}
		if err := put("other", whole); !errors.Is(err, ErrGone) {
			t.Errorf("another row took the upload: %v", err)
		}
		if err := put("r", whole); err != nil {
			t.Error(err)
		}
		if err := put("r", File{id: whole.id, state: Ready}); err == nil {
			t.Error("a file that is not new was stored again")
		}
	})

	t.Run("ST-SUP-RP31-LC02-T02 The cleaning removes an upload with no new piece for an hour, with its pieces and its space, and nothing else, for each tenant", func(t *testing.T) {
		e := newEnv(t)
		ready := e.upload(t, "a", "ready", bytesOf(PieceBytes))
		start := func(of, row string) *Upload {
			var u *Upload
			if err := e.in(t, of, func(ctx context.Context, tx Tx) (err error) {
				if u, err = e.store.Stage(ctx, tx, of, owner(row), "image/png", 2*PieceBytes, DefaultTenantBytes); err != nil {
					return err
				}
				return u.Append(ctx, tx, bytesOf(PieceBytes))
			}); err != nil {
				t.Fatal(err)
			}
			return u
		}
		for k := range CleanBatch + 1 {
			start("a", fmt.Sprint("old-", k))
		}
		oldB, live := start("b", "old"), start("a", "live")
		dayOld, resumed := start("a", "old-resumable"), start("a", "live-resumable")
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET resumable = true, touched_at = now() - CASE row_id WHEN 'old-resumable' THEN interval '25 hours' ELSE interval '23 hours' END WHERE row_id LIKE '%resumable'`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET touched_at = now() - interval '61 minutes' WHERE row_id LIKE 'old%' AND NOT resumable OR row_id = 'ready'`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego.stego_tenants SET retired_at = now() WHERE tenant_id = 'b'`); err != nil {
			t.Fatal(err)
		}
		n, err := Clean(ctx, e.db, "stego", Cleaning{})
		if err != nil || n != CleanBatch+3 {
			t.Fatalf("Clean = %d, %v; want %d", n, err, CleanBatch+3)
		}
		if left := e.count(t, `SELECT count(*) FROM stego_files.files`); left != 3 {
			t.Errorf("%d files are left, want the ready one and the two live ones", left)
		}
		if left := e.count(t, `SELECT count(*) FROM stego_files.chunks WHERE file_id NOT IN ($1, $2, $3)`, ready.id, live.ID(), resumed.ID()); left != 0 {
			t.Errorf("%d pieces of removed uploads are left", left)
		}
		if a, b := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`), e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'b'`); a != 5*PieceBytes || b != 0 {
			t.Errorf("the space after the cleaning is %d and %d", a, b)
		}
		if err := e.in(t, "b", func(ctx context.Context, tx Tx) error { return oldB.Append(ctx, tx, bytesOf(PieceBytes)) }); !errors.Is(err, ErrGone) {
			t.Errorf("a piece after the cleaning gave %v", err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return dayOld.Append(ctx, tx, bytesOf(PieceBytes)) }); !errors.Is(err, ErrGone) {
			t.Errorf("a piece of a resumable upload after 25 hours gave %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T15 The cleaning removes the files whose row is gone with their pieces and their space, in steps, for each tenant, and no file whose row is there", func(t *testing.T) {
		e := newEnv(t)
		e.photos(t)
		row := func(n int) string { return fmt.Sprintf("0190b6f0-0000-7000-8000-%012d", n) }
		var kept []string
		// put stores a small file of the row n of the tenant, and its row when it is not gone.
		put := func(of string, n int, o Owner, gone bool) {
			f, err := e.store.Prepare(of, "image/png", bytesOf(10))
			if err != nil {
				t.Fatal(err)
			}
			o.Row = row(n)
			if err := e.in(t, of, func(ctx context.Context, tx Tx) error {
				if _, err := e.store.Put(ctx, tx, of, []New{{Owner: o, File: f}}); err != nil {
					return err
				}
				return Reserve(ctx, tx, of, 10, DefaultTenantBytes)
			}); err != nil {
				t.Fatal(err)
			}
			if gone {
				return
			}
			kept = append(kept, f.ID())
			if _, err := e.admin.ExecContext(ctx, `INSERT INTO public.photos VALUES ($1, $2) ON CONFLICT DO NOTHING`, of, row(n)); err != nil {
				t.Fatal(err)
			}
		}
		photo, back := owner(""), owner("")
		back.FieldID = "back"
		// More rows than one step looks for, with files that must go at both ends of a step and more than one batch.
		for n := range cleanRows + 60 {
			put("a", n, photo, n < 45 || n >= cleanRows-3)
		}
		put("a", 1, back, true)
		put("a", 50, back, false)
		// The row of the tenant b has the ID of a row that only the tenant a holds.
		put("b", 50, photo, true)
		put("b", 51, photo, false)
		other := owner("")
		other.EntityID = "Scan"
		put("a", 2000, other, true)
		kept = append(kept, e.scalar(t, `SELECT id::text FROM stego_files.files WHERE entity_id = 'Scan'`))
		put("a", 2001, photo, true)
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET store = 'bucket', object = 'x' WHERE row_id = $1`, row(2001)); err != nil {
			t.Fatal(err)
		}
		kept = append(kept, e.scalar(t, `SELECT id::text FROM stego_files.files WHERE store = 'bucket'`))
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego.stego_tenants SET retired_at = now() WHERE tenant_id = 'b'`); err != nil {
			t.Fatal(err)
		}
		const gone = 45 + 63 + 1 + 1
		if n, err := Clean(ctx, e.db, "stego", Cleaning{Guard: Guard{Share: 100}}, Entity{ID: "Photo", Table: "photos"}); err != nil || n != gone {
			t.Fatalf("Clean = %d, %v; want %d", n, err, gone)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE id::text = ANY($1)`, kept); int(n) != len(kept) || e.count(t, `SELECT count(*) FROM stego_files.files`) != n {
			t.Errorf("%d of %d files that must stay are there", n, len(kept))
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.chunks WHERE file_id::text <> ALL($1)`, kept); n != 0 {
			t.Errorf("%d pieces of the removed files are left", n)
		}
		if a, b := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`), e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'b'`); a != 10*int64(len(kept)-1) || b != 10 {
			t.Errorf("the space after the cleaning is %d and %d", a, b)
		}
		if n, err := Clean(ctx, e.db, "stego", Cleaning{}, Entity{ID: "Photo", Table: "photos"}); err != nil || n != 0 {
			t.Errorf("a second Clean = %d, %v", n, err)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T17 A file whose row is gone stays for the set time from the first run that saw it so, and for good when the row is back, such as after a policy that was dropped by mistake", func(t *testing.T) {
		e := newEnv(t)
		e.photos(t)
		const first, second = "0190b6f0-0000-7000-8000-000000000001", "0190b6f0-0000-7000-8000-000000000002"
		for _, row := range []string{first, second} {
			f, err := e.store.Prepare("a", "image/png", bytesOf(10))
			if err != nil {
				t.Fatal(err)
			}
			o := owner("")
			o.Row = row
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
				if _, err := e.store.Put(ctx, tx, "a", []New{{Owner: o, File: f}}); err != nil {
					return err
				}
				return Reserve(ctx, tx, "a", 10, DefaultTenantBytes)
			}); err != nil {
				t.Fatal(err)
			}
		}
		do := func(statement string) {
			t.Helper()
			if _, err := e.admin.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
		run := func(when string, removed int64, waiting int64) {
			t.Helper()
			n, err := Clean(ctx, e.db, "stego", Cleaning{RowGone: 24 * time.Hour}, Entity{ID: "Photo", Table: "photos"})
			if left := e.count(t, `SELECT count(*) FROM stego_files.files WHERE row_gone_at IS NOT NULL`); err != nil || n != removed || left != waiting {
				t.Errorf("%s: %d files went and %d wait, %v; want %d and %d", when, n, left, err, removed, waiting)
			}
		}
		do(`INSERT INTO public.photos VALUES ('a', '` + first + `'), ('a', '` + second + `')`)
		run("with both rows", 0, 0)
		do(`DROP POLICY wall ON public.photos`)
		run("with no policy", 0, 2)
		do(`UPDATE stego_files.files SET row_gone_at = row_gone_at - interval '23 hours'`)
		run("after 23 hours", 0, 2)
		do(`CREATE POLICY wall ON public.photos USING (tenant_id = current_setting('app.tenant', true))`)
		run("with the policy again", 0, 0)
		do(`DELETE FROM public.photos WHERE id = '` + first + `'`)
		run("with one row deleted by hand", 0, 1)
		do(`UPDATE stego_files.files SET row_gone_at = row_gone_at - interval '24 hours'`)
		run("after 24 hours", 1, 0)
		if id := e.scalar(t, `SELECT row_id FROM stego_files.files`); id != second {
			t.Errorf("the file of %s is left", id)
		}
		// A delete that names the row does not wait.
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			gone, err := DeleteOf(ctx, tx, "a", "Photo", []string{second})
			if gone.Bytes != 10 {
				t.Errorf("the delete freed %d bytes", gone.Bytes)
			}
			return err
		}); err != nil || e.count(t, `SELECT count(*) FROM stego_files.files`) != 0 {
			t.Errorf("a delete of the row left its file: %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T03 A role of one tenant reads, writes and deletes no file of another one, and changes no piece", func(t *testing.T) {
		e := newEnv(t)
		f := e.upload(t, "a", "r", bytesOf(PieceBytes+1))
		if _, err := e.read(t, "b", f.id); !errors.Is(err, ErrNotFound) {
			t.Errorf("tenant b read the file of a: %v", err)
		}
		err := e.in(t, "b", func(ctx context.Context, tx Tx) error {
			if freed, err := Delete(ctx, tx, "a", []string{f.id}); err != nil || freed.Bytes != 0 {
				t.Errorf("tenant b deleted %+v of a: %v", freed, err)
			}
			for _, table := range tables {
				var n int
				if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM stego_files."+table).Scan(&n); err != nil || n != 0 {
					t.Errorf("tenant b sees %d rows of %s: %v", n, table, err)
				}
			}
			_, err := tx.ExecContext(ctx, `INSERT INTO stego_files.usage (tenant_id, bytes) VALUES ('a2', 1)`)
			return err
		})
		if code(err) != "42501" {
			t.Errorf("a write for another tenant gave %v, want the refusal of the policy", err)
		}
		for _, change := range []string{"UPDATE stego_files.chunks SET number = number", "DELETE FROM stego_files.files"} {
			// The second one is a delete of a record while its pieces are there, which the foreign key refuses.
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { _, err := tx.ExecContext(ctx, change); return err }); code(err) != "42501" && code(err) != "23503" {
				t.Errorf("%s gave %v, want a refusal", change, err)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC02-T04 The manifest holds for the database of the migration, and names each object that is missing or changed", func(t *testing.T) {
		e := newEnv(t)
		m, err := Manifest(e.role)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.admin.QueryRowContext(ctx, "SELECT current_user").Scan(&m.Owner); err != nil {
			t.Fatal(err)
		}
		owns := m.Owner
		if err := manifest.Check(ctx, e.admin, m); err != nil {
			t.Fatal(err)
		}
		for _, change := range []string{"ALTER TABLE stego_files.chunks NO FORCE ROW LEVEL SECURITY", "GRANT UPDATE ON stego_files.chunks TO {role}",
			"ALTER TABLE stego_files.files DROP CONSTRAINT files_state_check", "ALTER TABLE stego_files.usage ALTER bytes DROP NOT NULL"} {
			e := newEnv(t)
			change = strings.ReplaceAll(change, "{role}", e.role)
			m, err := Manifest(e.role)
			if err != nil {
				t.Fatal(err)
			}
			m.Owner = owns
			if _, err := e.admin.ExecContext(ctx, change); err != nil {
				t.Fatal(err)
			}
			if err := manifest.Check(ctx, e.admin, m); err == nil {
				t.Errorf("the manifest holds after %s", change)
			}
		}
		for _, role := range []string{"", "A", `x"; DROP`} {
			if _, err := Migration(role); err == nil {
				t.Errorf("the migration takes the role %q", role)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC02-T05 A file in a store that this release does not know is there, and is not a missing file", func(t *testing.T) {
		e := newEnv(t)
		f := e.upload(t, "a", "r", bytesOf(10))
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET store = 'bucket-1', object = 'x'`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.read(t, "a", f.id); !errors.Is(err, ErrOtherStore) {
			t.Errorf("the read gave %v, want the error of another store", err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			gone, err := Delete(ctx, tx, "a", []string{f.id})
			if len(gone.Outside) != 1 || gone.Outside[0] != (Object{Store: "bucket-1", Name: "x"}) {
				t.Errorf("the delete names %+v, want the object in the other store", gone)
			}
			return err
		}); err != nil {
			t.Error(err)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T08 A version of a field has one file from the end of its upload, also while it is checked, and no reader opens a file that is not ready", func(t *testing.T) {
		e := newEnv(t)
		put := func(f File) error {
			return e.in(t, "a", func(ctx context.Context, tx Tx) error {
				_, err := e.store.Put(ctx, tx, "a", []New{{Owner: owner("r"), File: f}})
				return err
			})
		}
		small, err := e.store.Prepare("a", "image/png", bytesOf(10))
		if err != nil {
			t.Fatal(err)
		}
		if err := put(small.ToCheck()); err != nil {
			t.Fatal(err)
		}
		second, err := e.store.Prepare("a", "image/png", bytesOf(10))
		if err != nil {
			t.Fatal(err)
		}
		if err := put(second); code(err) != "23505" {
			t.Errorf("a second file of a version that is checked gave %v, want a unique violation", err)
		}
		large := bytesOf(PieceBytes + 1)
		var u *Upload
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) (err error) {
			if u, err = e.store.Stage(ctx, tx, "a", owner("large"), "image/png", int64(len(large)), DefaultTenantBytes); err != nil {
				return err
			}
			return errors.Join(u.Append(ctx, tx, large[:PieceBytes]), u.Append(ctx, tx, large[PieceBytes:]))
		}); err != nil {
			t.Fatal(err)
		}
		done, err := u.Done()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			_, err := e.store.Put(ctx, tx, "a", []New{{Owner: owner("large"), File: done.ToCheck()}})
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{small.id, done.id} {
			if n := e.count(t, `SELECT count(*) FROM stego_files.files WHERE id = $1 AND state = 'checking'`, id); n != 1 {
				t.Errorf("the file %s is not in the state checking", id)
			}
			if _, err := e.read(t, "a", id); !errors.Is(err, ErrNotFound) {
				t.Errorf("a read of a file that is checked gave %v, want no such file", err)
			}
		}
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET state = 'refused'`); err != nil {
			t.Fatal(err)
		}
		if _, err := e.read(t, "a", small.id); !errors.Is(err, ErrNotFound) {
			t.Errorf("a read of a refused file gave %v, want no such file", err)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T02 A delete does not free the bytes of a file that was emptied a second time, and names each object of a move that did not end", func(t *testing.T) {
		e := newEnv(t)
		one, two := e.upload(t, "a", "one", bytesOf(100)), e.upload(t, "a", "two", bytesOf(30))
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET state = 'refused', emptied = true WHERE id = $1`, one.id); err != nil {
			t.Fatal(err)
		}
		if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.files SET next_store = 'bucket-1', next_object = 'o-2' WHERE id = $1`, two.id); err != nil {
			t.Fatal(err)
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			gone, err := Delete(ctx, tx, "a", []string{one.id, two.id})
			if want := (Removed{Bytes: 30, Outside: []Object{{Store: "bucket-1", Name: "o-2"}}}); fmt.Sprint(gone) != fmt.Sprint(want) {
				t.Errorf("the delete removed %+v, want %+v", gone, want)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T09 An upload that its request gives up goes with its pieces and its space, and never the file that a row took", func(t *testing.T) {
		e := newEnv(t)
		uploads := map[string]*Upload{}
		for _, row := range []string{"taken", "stopped"} {
			if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
				u, err := e.store.Stage(ctx, tx, "a", owner(row), "image/png", 10, DefaultTenantBytes)
				if err != nil {
					return err
				}
				uploads[row] = u
				return u.Append(ctx, tx, bytesOf(10))
			}); err != nil {
				t.Fatal(err)
			}
		}
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			f, err := uploads["taken"].Done()
			if err == nil {
				_, err = e.store.Put(ctx, tx, "a", []New{{Owner: owner("taken"), File: f}})
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		for range 2 {
			for _, u := range uploads {
				if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return u.Abandon(ctx, tx, nil) }); err != nil {
					t.Fatal(err)
				}
			}
		}
		if got := e.count(t, `SELECT count(*) FROM stego_files.files WHERE row_id = 'taken' AND state = 'ready'`)*100 + e.count(t, `SELECT count(*) FROM stego_files.chunks`)*10 + e.count(t, `SELECT count(*) FROM stego_files.files`); got != 111 {
			t.Errorf("ready, pieces and records are %d, want one of each", got)
		}
		if used := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`); used != 10 {
			t.Errorf("the tenant uses %d bytes, want 10", used)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T01 A delete removes the record, the key and each piece in its transaction, and gives the space back", func(t *testing.T) {
		e := newEnv(t)
		one, two := e.upload(t, "a", "one", bytesOf(2*PieceBytes)), e.upload(t, "a", "two", bytesOf(5))
		remove := func(ctx context.Context, tx Tx) error {
			freed, err := Delete(ctx, tx, "a", []string{one.id, one.id, "00000000-0000-0000-0000-000000000001"})
			if err != nil || freed.Bytes != 2*PieceBytes || freed.Outside != nil {
				t.Errorf("Delete = %+v, %v", freed, err)
			}
			return Release(ctx, tx, "a", freed.Bytes)
		}
		stop := errors.New("stop")
		if err := e.in(t, "a", func(ctx context.Context, tx Tx) error { return errors.Join(remove(ctx, tx), stop) }); !errors.Is(err, stop) {
			t.Fatal(err)
		}
		if _, err := e.read(t, "a", one.id); err != nil {
			t.Fatalf("a delete that rolled back took the file: %v", err)
		}
		if err := e.in(t, "a", remove); err != nil {
			t.Fatal(err)
		}
		if n := e.count(t, `SELECT (SELECT count(*) FROM stego_files.files WHERE id = $1) + (SELECT count(*) FROM stego_files.chunks WHERE file_id = $1)`, one.id); n != 0 {
			t.Errorf("%d rows of the deleted file are left", n)
		}
		if _, err := e.read(t, "a", two.id); err != nil {
			t.Errorf("the other file: %v", err)
		}
		if n := e.count(t, `SELECT bytes FROM stego_files.usage WHERE tenant_id = 'a'`); n != 5 {
			t.Errorf("the tenant uses %d bytes after the delete, want 5", n)
		}
	})
}

func code(err error) string {
	var pg *pgconn.PgError
	if errors.As(err, &pg) {
		return pg.Code
	}
	return ""
}

func TestSpace(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RC20-OC65-T01 The files of a tenant take at most its limit, the refusal names the used bytes, and two at one time cannot pass it", func(t *testing.T) {
		e := newEnv(t)
		reserve := func(of string, n, limit int64) error {
			return e.in(t, of, func(ctx context.Context, tx Tx) error { return Reserve(ctx, tx, of, n, limit) })
		}
		if err := reserve("a", 60, 100); err != nil {
			t.Fatal(err)
		}
		var full *SpaceError
		if err := reserve("a", 41, 100); !errors.As(err, &full) || full.Used != 60 || full.Limit != 100 {
			t.Errorf("41 more bytes gave %v", err)
		}
		if err := reserve("b", 101, 100); !errors.As(err, &full) || full.Used != 0 || full.Limit != 100 {
			t.Errorf("a first file over the limit gave %v", err)
		}
		done := make(chan error, 2)
		for range 2 {
			go func() { done <- reserve("a", 40, 100) }()
		}
		if one, two := <-done, <-done; (one == nil) == (two == nil) {
			t.Errorf("two files of 40 bytes with room for one gave %v and %v", one, two)
		}
		// A limit of the tenant's own row wins over that of the service, up and down.
		for _, c := range []struct {
			own, more int64
			ok        bool
		}{{1000, 500, true}, {1000, 401, false}, {600, 1, false}} {
			if _, err := e.admin.ExecContext(ctx, `UPDATE stego_files.usage SET limit_bytes = $1 WHERE tenant_id = 'a'`, c.own); err != nil {
				t.Fatal(err)
			}
			if err := reserve("a", c.more, 100); (err == nil) != c.ok {
				t.Errorf("%d more bytes with the own limit %d gave %v", c.more, c.own, err)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC65-T02 An upload that the space does not hold leaves no record", func(t *testing.T) {
		e := newEnv(t)
		err := e.in(t, "a", func(ctx context.Context, tx Tx) error {
			_, err := e.store.Stage(ctx, tx, "a", owner("r"), "image/png", 200, 100)
			return err
		})
		var full *SpaceError
		if !errors.As(err, &full) {
			t.Errorf("the upload gave %v", err)
		}
		if n := e.count(t, `SELECT count(*) FROM stego_files.files`); n != 0 {
			t.Errorf("%d records are left", n)
		}
	})
}

func TestTypesAndNames(t *testing.T) {
	heads := map[string]string{
		"image/jpeg": "\xff\xd8\xff\xe0", "image/png": "\x89PNG\r\n\x1a\n", "image/webp": "RIFF\x00\x00\x00\x00WEBP", "image/heic": "\x00\x00\x00\x18ftypheic",
		"video/mp4": "\x00\x00\x00\x20ftypisom", "video/quicktime": "\x00\x00\x00\x14ftypqt  ", "application/pdf": "%PDF-1.7", "audio/flac": "fLaC\x00", "audio/wav": "RIFF\x00\x00\x00\x00WAVE",
	}

	t.Run("ST-SUP-RC20-OC63-T01 Each type that a declaration may name is known by its first bytes, and a file that its bytes do not fit is refused", func(t *testing.T) {
		for _, name := range Types() {
			head, ok := heads[name]
			if !ok {
				t.Fatalf("the test has no first bytes of %s", name)
			}
			if got, ok := Accept([]string{name}, name+"; x=1", []byte(head)); !ok || got != name {
				t.Errorf("%s gave %s, %t", name, got, ok)
			}
			if _, ok := Accept([]string{name}, name, []byte("MZ\x90\x00 a program")); ok {
				t.Errorf("a program was taken as %s", name)
			}
			if _, ok := Accept([]string{name}, "text/html", []byte(head)); ok {
				t.Errorf("a stated text/html was taken for a field of %s", name)
			}
		}
		if _, ok := Accept([]string{"image/png"}, "image/png", []byte(heads["image/jpeg"])); ok {
			t.Error("a JPEG was taken as a PNG")
		}
	})

	t.Run("ST-SUP-RC20-OC63-T02 With any, each file is taken, its type is what its bytes show, and never what the client states", func(t *testing.T) {
		for stated, want := range map[string]string{"text/html": Binary, "image/svg+xml": Binary, "image/png": Binary, "": Binary, "not a type": Binary} {
			if got, ok := Accept([]string{Any}, stated, []byte("<html><script>")); !ok || got != want || !Stated([]string{Any}, stated) {
				t.Errorf("a page stated as %q gave %s, %t", stated, got, ok)
			}
		}
		if got, ok := Accept([]string{Any}, "text/html", []byte(heads["application/pdf"])); !ok || got != "application/pdf" {
			t.Errorf("a PDF gave %s, %t", got, ok)
		}
	})

	t.Run("ST-SUP-RC20-OC64-T02 A name of a file is refused when it is a path, hides its ending or is not in NFC", func(t *testing.T) {
		for _, good := range []string{"Kitchen plan.pdf", "IMG_0001.HEIC", "Plan (final) – v2.pdf", "Küche.jpg", "计划.pdf", "a..b", ".profile", "👩\u200d🔧.png"} {
			if why, ok := SafeName(good); !ok {
				t.Errorf("%q is refused: %s", good, why)
			}
		}
		for _, bad := range []string{"", ".", "..", "../x", `a\b`, "a/b", " a", "a ", "a\nb", "a\x00", "a\x7f", "gpj.\u202eexe", "a\u200bb", "\ufeffa", "Ku\u0308che.jpg", "a\xff"} {
			if _, ok := SafeName(bad); ok {
				t.Errorf("%q is a safe name", bad)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC64-T01 The name of a download cannot end its header or start another one", func(t *testing.T) {
		for name, want := range map[string]string{
			"":                    "attachment",
			"plan.pdf":            "attachment; filename=plan.pdf",
			`a"; filename=b.html`: `attachment; filename="a\"; filename=b.html"`,
			"a\r\nSet-Cookie: x":  "attachment",
			"Küche.jpg":           "attachment; filename*=utf-8''K%C3%BCche.jpg",
		} {
			if got := Disposition(name); got != want {
				t.Errorf("%q gave %q, want %q", name, got, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC64-T16 A file that no provider checked has a name with the ending of its type and no other one, and each other file keeps its name", func(t *testing.T) {
		film := File{mediaType: "video/mp4", scan: ScanTooLarge, scans: true}
		for name, want := range map[string]string{"holiday.mp4": "holiday.mp4", "Holiday.MP4": "Holiday.MP4", "holiday.mp4.exe": "holiday.mp4", "plan.zip": "plan.mp4",
			"holiday": "holiday.mp4", "12.05.2026": "12.05.2026.mp4", "": "video.mp4", ".exe": "video.mp4", ".mp4": "video.mp4", "a. ": "a.mp4"} {
			if got := DownloadName(film, name); got != want {
				t.Errorf("%q gave %q, want %q", name, got, want)
			}
		}
		if got := DownloadName(File{mediaType: "video/mp4", scan: ScanPassed, scans: true}, "plan.zip"); got != "plan.zip" {
			t.Errorf("the name of a scanned file became %q", got)
		}
	})
}

func TestSortedLists(t *testing.T) {
	t.Run("ST-SUP-RP31-LC02-T07 A list of rows pages by the size and by the type of their files in the order of an index with the tenant first, and rows with no file come last", func(t *testing.T) {
		e := newEnv(t)
		ctx := context.Background()
		exec := func(text string, args ...any) {
			t.Helper()
			if _, err := e.admin.ExecContext(ctx, text, args...); err != nil {
				t.Fatalf("%v in %s", err, text)
			}
		}
		exec(`CREATE SCHEMA sorted; CREATE TABLE sorted.docs (tenant_id text NOT NULL, id uuid NOT NULL, content jsonb, PRIMARY KEY (tenant_id, id))`)
		t.Cleanup(func() { _, _ = e.admin.ExecContext(ctx, `DROP SCHEMA sorted CASCADE`) })
		// Each size and each type is there many times, and one row of ten has no file.
		exec(`INSERT INTO sorted.docs SELECT t, gen_random_uuid(), CASE WHEN i % 10 > 0 THEN jsonb_build_object('id', gen_random_uuid(), 'state', 'ready',
			'bytes', (i * 7919) % 500, 'media_type', (ARRAY['image/png', 'image/jpeg', 'application/pdf'])[i % 3 + 1], 'sha256', '') END
			FROM generate_series(1, 3000) AS i, (VALUES ('a'), ('b')) AS v(t)`)
		for name, c := range map[string]struct{ by, direction, compare string }{
			"size up": {SizeSQL("content"), "ASC", ">"}, "size down": {SizeSQL("content"), "DESC", "<"}, "type up": {TypeSQL("content") + ` COLLATE "C"`, "ASC", ">"},
		} {
			index := "by_" + strings.ReplaceAll(name, " ", "_")
			exec(`CREATE INDEX ` + index + ` ON sorted.docs (tenant_id, (` + c.by + `) ` + c.direction + ` NULLS LAST, id); ANALYZE sorted.docs`)
			// The statement of a list page of the query runtime: the rows after the last value and key, with NULL last.
			page := func(at any, id string) (string, []any) {
				text := `SELECT docs.id::text, ` + c.by + ` FROM sorted.docs WHERE tenant_id = 'a'`
				var args []any
				switch {
				case id != "" && at == nil:
					text, args = text+` AND `+c.by+` IS NULL AND id > $1`, []any{id}
				case id != "":
					text, args = text+` AND ((`+c.by+` IS NULL OR `+c.by+` `+c.compare+` $1) OR (`+c.by+` = $1 AND id > $2))`, []any{at, id}
				}
				return text + ` ORDER BY ` + c.by + ` ` + c.direction + ` NULLS LAST, docs.id LIMIT 100`, args
			}
			rows := func(text string, args []any) (out [][2]any) {
				t.Helper()
				r, err := e.admin.QueryContext(ctx, text, args...)
				if err != nil {
					t.Fatal(err)
				}
				defer r.Close()
				for r.Next() {
					var one [2]any
					if err := r.Scan(&one[0], &one[1]); err != nil {
						t.Fatal(err)
					}
					out = append(out, one)
				}
				return out
			}
			var got [][2]any
			for at, id := any(nil), ""; ; {
				text, args := page(at, id)
				var plan strings.Builder
				for _, line := range explain(t, e, text, args) {
					plan.WriteString(line + "\n")
				}
				// Near the end, the planner may read the few rows that are left through the index and sort them.
				if !strings.Contains(plan.String(), index) || strings.Contains(plan.String(), "Seq Scan") || (len(got) < 1500 && strings.Contains(plan.String(), "Sort")) {
					t.Fatalf("%s: a page after %v does not walk the index:\n%s", name, at, plan.String())
				}
				next := rows(text, args)
				got = append(got, next...)
				if len(next) < 100 {
					break
				}
				id, at = next[len(next)-1][0].(string), next[len(next)-1][1]
			}
			text, _ := page(nil, "")
			want := rows(strings.TrimSuffix(text, " LIMIT 100"), nil)
			if len(got) != 3000 || !slices.Equal(got, want) {
				t.Errorf("%s: the pages gave %d rows in another order than the whole list", name, len(got))
			}
			if last := got[2700:]; slices.ContainsFunc(last, func(r [2]any) bool { return r[1] != nil }) || got[2699][1] == nil {
				t.Errorf("%s: the rows with no file are not the last ones", name)
			}
		}
	})
}

// explain gives the lines of the plan of a statement.
func explain(t *testing.T, e *env, text string, args []any) (out []string) {
	t.Helper()
	r, err := e.admin.QueryContext(context.Background(), "EXPLAIN "+text, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	for r.Next() {
		var line string
		if err := r.Scan(&line); err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	return out
}

func TestFileColumn(t *testing.T) {
	t.Run("ST-SUP-RP31-LC02-T06 The column of a row holds the file and no byte of it, and the API gives no ID", func(t *testing.T) {
		store, err := NewStore(ringOf(t, "1"))
		if err != nil {
			t.Fatal(err)
		}
		f, err := store.Prepare("a", "image/png", []byte("some bytes"))
		if err != nil {
			t.Fatal(err)
		}
		value, err := Column(f).Value()
		if err != nil {
			t.Fatal(err)
		}
		var back File
		if err := Into(&back).Scan(value); err != nil || back.id != f.id || fmt.Sprint(back.state, back.bytes, back.mediaType, back.sha256) != fmt.Sprint(f.state, f.bytes, f.mediaType, f.sha256) || back.IsNew() || !f.IsNew() {
			t.Errorf("the column gave %+v, %v", back, err)
		}
		text, err := json.Marshal(map[string]File{"a": f, "none": {}})
		if want := `{"a":{"state":"ready","bytes":10,"media_type":"application/octet-stream","sha256":"` + f.sha256 + `"},"none":{"state":"empty"}}`; err != nil || string(text) != want {
			t.Errorf("the API gives %s, %v; want %s", text, err, want)
		}
		if strings.Contains(fmt.Sprint(value), "some bytes") {
			t.Errorf("the column holds the bytes: %v", value)
		}
		var none, given File
		if value, err := Column(none).Value(); value != nil || err != nil || Into(&given).Scan(nil) != nil || !given.IsZero() {
			t.Errorf("a row with no file gave %v, %v", value, err)
		}
		if err := json.Unmarshal([]byte(`{"state":"ready","bytes":10,"id":"x"}`), &given); err != nil || !given.IsZero() || given.State() != Ready || none.State() != Empty || given.bytes != 10 {
			t.Errorf("a file from JSON gave %+v, %v", given, err)
		}
		var scanned, bare File
		if err := errors.Join(IntoScanned(&scanned).Scan(value), IntoScanned(&bare).Scan(nil)); err != nil || scanned.Scan() != ScanNone || back.Scan() != "" || bare.View() != (View{State: Empty, Scan: ScanNone}) || !bare.IsZero() {
			t.Errorf("a file of a field with a scan has the mark %q, %+v, %v", scanned.Scan(), bare, err)
		}
		if !f.Accepted([]string{Any}) || f.Accepted([]string{"image/png"}) {
			t.Error("a file whose bytes show no type is taken by a list, or refused by any")
		}
		if _, err := NewStore(nil); err == nil {
			t.Error("a store with no key ring was made")
		}
		if StagedFor < time.Hour {
			t.Error("an upload stays for less than an hour")
		}
	})
}
