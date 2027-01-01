package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// picture is an entity with two file fields: its content, which takes a PNG of at most 100 bytes, and extra, which
// takes any file of at most 3 MiB. It refers to an order.
type picture struct {
	ID, OrderID    string
	Content, Extra files.File
}

const pictureDDL = `
CREATE TABLE pictures (tenant_id text NOT NULL, id text NOT NULL, order_id text NOT NULL, content jsonb, extra jsonb,
  version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id));
CREATE INDEX pictures_order ON pictures (tenant_id, order_id, id);`

// filer is the command test env with the entity picture, the file store and a runtime with a key ring.
type filer struct {
	*eraser
	pictures *Entity[picture]
	ofOrder  *List[picture]
	cmd      *Command[testProbe]
}

// newFiler makes the env; before, when given, runs before the runtime is made and may add tables and entities.
func newFiler(t *testing.T, atMost int, change func(*Config), before ...func(*filer)) *filer {
	t.Helper()
	return newFilerOf(t, atMost, change, nil, before...)
}

// newFilerOf is newFiler with a change of the declaration of the entity picture.
func newFilerOf(t *testing.T, atMost int, change func(*Config), shape func(*EntitySpec[picture]), before ...func(*filer)) *filer {
	t.Helper()
	base := &eraser{env: newEnv(t), ring: vaultRing(t, "1 "+throwawayKey(t))}
	f := &filer{eraser: base}
	ddl, err := files.Migration(f.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	f.exec(ddl, pictureDDL, "GRANT SELECT, INSERT, UPDATE, DELETE ON pictures TO "+f.roles[0], "ALTER TABLE pictures ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE pictures FORCE ROW LEVEL SECURITY", "CREATE POLICY pictures_tenant ON pictures USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))")
	s := spec("Picture", "picture", "pictures", []string{"order_id", "content", "extra"},
		func(s Scanner) (picture, Meta, error) {
			var v picture
			var m Meta
			err := s.Scan(&v.ID, &v.OrderID, files.Into(&v.Content), files.Into(&v.Extra), &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		},
		func(v picture) []any {
			return []any{v.ID, v.OrderID, files.Column(v.Content), files.Column(v.Extra)}
		},
		func(v picture) map[string]any {
			return map[string]any{"id": v.ID, "order_id": v.OrderID, "content": v.Content.Audited(), "extra": v.Extra.Audited()}
		})
	s.Fields = audit.Fields{"content": audit.PII}
	s.Files = []FileField[picture]{
		{EntityID: "Picture", ID: "content", Name: "content", MediaTypes: []string{"image/png"}, MaxBytes: 100, Get: func(v picture) files.File { return v.Content }, Set: func(v *picture, f files.File) { v.Content = f }},
		{EntityID: "Picture", ID: "extra-field", Name: "extra", MediaTypes: []string{files.Any}, MaxBytes: 3 * files.SmallBytes, Get: func(v picture) files.File { return v.Extra }, Set: func(v *picture, f files.File) { v.Extra = f }},
	}
	s.Parent = []Reference[picture]{{Entity: "Order", ResourceType: "order", ID: func(v picture) string { return v.OrderID }, Permission: "add", Relation: "order", Field: "order_id"}}
	s.Relations = []string{"order", "viewer"}
	s.LockAtMost = atMost
	s.DeleteRows = "DELETE FROM pictures WHERE tenant_id = $1 AND id = ANY($2)"
	if shape != nil {
		shape(&s)
	}
	if f.pictures, err = NewEntity(s); err != nil {
		t.Fatal(err)
	}
	cols, live := "id, order_id, content, extra, version, authz_token", strings.Join(s.Marks.nots(), "")
	if s.Marks != nil {
		cols += ", trashed_at, archived_at"
	}
	if f.ofOrder, err = NewList(f.pictures, ListSpec{Name: "of-order",
		Read:   "SELECT " + cols + " FROM pictures WHERE tenant_id = $1 AND order_id = $3" + live + " ORDER BY id LIMIT $2",
		Lock:   "SELECT " + cols + " FROM pictures WHERE tenant_id = $1 AND id = ANY($2) AND order_id = $3" + live + " ORDER BY id FOR NO KEY UPDATE",
		Values: DeclaredValues(ListValue{Param: "order_id"})}); err != nil {
		t.Fatal(err)
	}
	for _, run := range before {
		run(f)
	}
	f.rt = f.env.runtime(func(c *Config) {
		c.Ring, c.ProblemBase = f.ring, "https://problems.example/"
		c.Entities = append(c.Entities, f.pictures)
		if change != nil {
			change(c)
		}
	})
	f.cmd = f.command("edit-pictures", func(s *CommandSpec[testProbe]) { s.Lists = []AnyList{f.ofOrder} }, f.pictures, f.orders)
	f.exec(`INSERT INTO orders (tenant_id, id, status) VALUES ('t1', 'o1', 'new'), ('t1', 'o2', 'new'), ('t2', 'o1', 'new')`)
	return f
}

// pictureOf gives n different bytes that start as a PNG.
func pictureOf(n int, mark string) []byte {
	b := append([]byte("\x89PNG\r\n\x1a\n"), mark...)
	return append(b, bytes.Repeat([]byte{7}, max(0, n-len(b)))...)
}

// edit runs the command as user:u-7 of t1 with the loaded order o1 and the repository of the pictures.
func (f *filer) edit(key string, fill func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error) error {
	_, err := f.send(f.cmd, key, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		o, err := repo(f.t, h, f.orders).Get(ctx, "o1")
		if err != nil {
			return idempotency.Response{}, err
		}
		return ok, fill(ctx, h, repo(f.t, h, f.pictures), o)
	})
	return err
}

// add creates the picture id of o1 with a content.
func (f *filer) add(id string) {
	f.t.Helper()
	if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
		file, err := h.NewFile("image/png", pictureOf(50, id))
		if err != nil {
			return err
		}
		_, err = r.Create(ctx, picture{ID: id, OrderID: "o1", Content: file}, o)
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
}

// stored counts the records and the pieces of the store, and gives the used bytes of t1.
func (f *filer) stored() [3]int {
	f.t.Helper()
	return [3]int{f.count(`SELECT count(*) FROM stego_files.files`), f.count(`SELECT count(*) FROM stego_files.chunks`),
		f.count(`SELECT coalesce(sum(bytes), 0) FROM stego_files.usage WHERE tenant_id = 't1'`)}
}

func refusedWith(err error, status int, code string) bool {
	var refused *FileError
	o := OutcomeOf(err)
	return errors.As(err, &refused) && refused.Code == code && o.Status == status && o.Code == code
}

func TestFilesOfARow(t *testing.T) {
	t.Run("ST-SUP-RC20-OC63-T03 A file commits with its row, with its audit row and no byte in it, and a rollback leaves nothing", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		f.add("p1")
		if got := f.stored(); got != [3]int{1, 1, 50} {
			t.Fatalf("the store holds %v", got)
		}
		if n := f.count(`SELECT count(*) FROM stego_files.files r JOIN pictures p ON p.content->>'id' = r.id::text
			WHERE r.entity_id = 'Picture' AND r.row_id = 'p1' AND r.field_id = 'content' AND r.version = 1 AND r.state = 'ready' AND p.content->>'state' = 'ready'`); n != 1 {
			t.Errorf("%d records name the row, want 1", n)
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE resource_id = 'p1' AND action = 'edit-pictures'`); n != 1 {
			t.Errorf("%d audit rows, want 1", n)
		}
		stop := errors.New("stop")
		err := f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
			file, err := h.NewFile("image/png", pictureOf(50, "x"))
			if err != nil {
				return err
			}
			if _, err := r.Create(ctx, picture{ID: "p2", OrderID: "o1", Content: file}, o); err != nil {
				t.Error(err)
			}
			return stop
		})
		if !errors.Is(err, stop) || f.stored() != [3]int{1, 1, 50} {
			t.Errorf("after a rollback, %v, the store holds %v", err, f.stored())
		}
	})

	t.Run("ST-SUP-RC20-OC63-T04 A file is written once: the same bytes change nothing, other bytes are refused, and no fill takes a file off or gives it to another row", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		f.add("p1")
		change := func(fill func(h *Handle[testProbe], v picture) picture) error {
			return f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
				from, err := r.GetForUpdate(ctx, "p1")
				if err != nil {
					return err
				}
				next, err := r.Update(ctx, from, fill(h, from.Value()))
				if err == nil && next.Value().Content != from.Value().Content {
					t.Errorf("the file changed from %+v to %+v", from.Value().Content.View(), next.Value().Content.View())
				}
				return err
			})
		}
		content := func(data []byte) func(*Handle[testProbe], picture) picture {
			return func(h *Handle[testProbe], v picture) picture {
				file, err := h.NewFile("image/png", data)
				if err != nil {
					t.Error(err)
				}
				v.Content = file
				return v
			}
		}
		if err := change(content(pictureOf(50, "p1"))); err != nil {
			t.Errorf("the same bytes gave %v", err)
		}
		if err := change(content(pictureOf(50, "p2"))); !refusedWith(err, http.StatusConflict, CodeFileExists) {
			t.Errorf("other bytes gave %v", err)
		}
		if err := change(func(_ *Handle[testProbe], v picture) picture { v.Content = files.File{}; return v }); !errors.Is(err, ErrInternal) {
			t.Errorf("an update with no file gave %v", err)
		}
		if err := change(func(_ *Handle[testProbe], v picture) picture { v.Extra = v.Content; return v }); !errors.Is(err, ErrInternal) {
			t.Errorf("a file in two fields gave %v", err)
		}
		if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
			from, err := r.Get(ctx, "p1")
			if err != nil {
				return err
			}
			_, err = r.Create(ctx, picture{ID: "p9", OrderID: "o1", Content: from.Value().Content}, o)
			return err
		}); !errors.Is(err, ErrInternal) {
			t.Errorf("the file of another row gave %v", err)
		}
		if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
			file, err := h.NewFile("image/png", pictureOf(50, "two"))
			if err != nil {
				return err
			}
			if _, err := r.Create(ctx, picture{ID: "p8", OrderID: "o1", Content: file}, o); err != nil {
				return err
			}
			_, err = r.Create(ctx, picture{ID: "p9", OrderID: "o1", Content: file}, o)
			return err
		}); !errors.Is(err, ErrInternal) {
			t.Errorf("one new file for two rows gave %v", err)
		}
		if got := f.stored(); got != [3]int{1, 1, 50} {
			t.Errorf("the store holds %v", got)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T05 A file of a fill is held to the type and the size of its field, and a call makes at most 4 MiB of files", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		create := func(mediaType string, data []byte, extra bool) error {
			return f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
				file, err := h.NewFile(mediaType, data)
				if err != nil {
					return err
				}
				v := picture{ID: "p1", OrderID: "o1", Content: file}
				if extra {
					v.Content, v.Extra = files.File{}, file
				}
				_, err = r.Create(ctx, v, o)
				return err
			})
		}
		if err := create("image/png", pictureOf(101, "x"), false); !refusedWith(err, http.StatusRequestEntityTooLarge, CodeFileTooLarge) {
			t.Errorf("101 bytes gave %v", err)
		}
		for name, c := range map[string]struct {
			stated string
			data   []byte
		}{"a stated type that is not declared": {"image/jpeg", pictureOf(50, "x")}, "bytes that do not fit": {"image/png", []byte("<html>")}} {
			if err := create(c.stated, c.data, false); !refusedWith(err, http.StatusUnsupportedMediaType, CodeFileType) {
				t.Errorf("%s gave %v", name, err)
			}
		}
		if err := create("image/png", make([]byte, files.SmallBytes+1), true); !refusedWith(err, http.StatusRequestEntityTooLarge, CodeFileTooLarge) {
			t.Errorf("a file of more than 1 MiB gave %v", err)
		}
		if err := f.edit("", func(_ context.Context, h *Handle[testProbe], _ *Repository[picture], _ Loaded[order]) error {
			for range 4 {
				if _, err := h.NewFile("text/plain", make([]byte, files.SmallBytes)); err != nil {
					return err
				}
			}
			_, err := h.NewFile("text/plain", []byte("one more"))
			return err
		}); !errors.Is(err, ErrInternal) {
			t.Errorf("more than 4 MiB in one call gave %v", err)
		}
		if err := create("text/html", []byte("<html>"), true); err != nil {
			t.Error(err)
		}
		if n := f.count(`SELECT count(*) FROM pictures WHERE extra->>'media_type' = 'application/octet-stream'`); n != 1 {
			t.Error("a page in a field that takes any is not a neutral type")
		}
	})

	t.Run("ST-SUP-RC20-OC65-T03 A write whose file does not fit the space of the tenant changes nothing, and a delete gives the space back", func(t *testing.T) {
		f := newFiler(t, 10, func(c *Config) { c.FileSpace = 120 })
		f.add("p1")
		f.add("p2")
		over := func() error {
			return f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
				file, err := h.NewFile("image/png", pictureOf(50, "x"))
				if err != nil {
					return err
				}
				_, err = r.Create(ctx, picture{ID: "p3", OrderID: "o1", Content: file}, o)
				return err
			})
		}
		err := over()
		if !refusedWith(err, http.StatusRequestEntityTooLarge, CodeFileSpace) || !strings.Contains(OutcomeOf(err).Reason, "100 of 120 bytes") {
			t.Errorf("a third file gave %v, %s", err, OutcomeOf(err).Reason)
		}
		if n := f.count(`SELECT count(*) FROM pictures`); n != 2 || f.stored() != [3]int{2, 2, 100} {
			t.Errorf("%d rows and %v in the store after the refusal", n, f.stored())
		}
		if err := f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			from, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, from)
		}); err != nil {
			t.Fatal(err)
		}
		if err := over(); err != nil {
			t.Errorf("after a delete, the file does not fit: %v", err)
		}
	})

	t.Run("ST-SUP-RC20-OC65-T04 Commands that add and delete files at one time end with the true space, and none waits for ever", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		for k := range 8 {
			f.add(fmt.Sprint("old-", k))
		}
		var wg sync.WaitGroup
		for k := range 8 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
					from, err := r.GetForDelete(ctx, fmt.Sprint("old-", k))
					if err != nil {
						return err
					}
					if err := r.Delete(ctx, from); err != nil {
						return err
					}
					file, err := h.NewFile("image/png", pictureOf(60, "new"))
					if err != nil {
						return err
					}
					_, err = r.Create(ctx, picture{ID: fmt.Sprint("new-", k), OrderID: "o1", Content: file}, o)
					return err
				}); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
		if got := f.stored(); got != [3]int{8, 8, 480} {
			t.Errorf("the store holds %v", got)
		}
	})
}

func TestFilesErased(t *testing.T) {
	t.Run("ST-SUP-RP10-LC62-T09 A delete in a command and in a worker removes the files with the row, and a store that fails keeps both", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		f.add("p1")
		f.add("p2")
		f.add("p3")
		remove := func(ctx context.Context, h *Handle[testProbe], id string) error {
			r := repo(t, h, f.pictures)
			from, err := r.GetForDelete(ctx, id)
			if err != nil {
				return err
			}
			return r.Delete(ctx, from)
		}
		if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], _ *Repository[picture], _ Loaded[order]) error {
			return remove(ctx, h, "p1")
		}); err != nil {
			t.Fatal(err)
		}
		w := f.worker("sweep", "sweep", nil, f.pictures)
		if err := RunWorker(f.ctx, f.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) error {
			return remove(ctx, h, "p2")
		})); err != nil {
			t.Fatal(err)
		}
		if got := f.stored(); got != [3]int{1, 1, 50} {
			t.Errorf("after the deletes the store holds %v", got)
		}
		f.exec("REVOKE DELETE ON stego_files.chunks FROM " + f.roles[0])
		if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], _ *Repository[picture], _ Loaded[order]) error {
			return remove(ctx, h, "p3")
		}); err == nil {
			t.Error("a delete whose files cannot go succeeded")
		}
		if n := f.count(`SELECT count(*) FROM pictures`); n != 1 || f.stored() != [3]int{1, 1, 50} {
			t.Errorf("%d rows and %v in the store after a failed delete", n, f.stored())
		}
	})

	t.Run("ST-SUP-RP10-LC62-T10 A delete removes also a file of the row that its value does not name, and keeps the files of another row and an upload that did not end", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		f.add("p1")
		f.add("p2")
		f.exec(`INSERT INTO stego_files.files SELECT (jsonb_populate_record(f, jsonb_build_object('id', gen_random_uuid(), 'version', f.version + v.n, 'state', v.state))).*
			FROM stego_files.files AS f, (VALUES (1, 'ready'), (2, 'staged')) AS v (n, state) WHERE f.row_id = 'p1'`)
		if n := f.count(`SELECT count(*) FROM stego_files.files WHERE row_id = 'p1'`); n != 3 {
			t.Fatalf("p1 has %d files, want 3", n)
		}
		if err := f.edit("", func(ctx context.Context, h *Handle[testProbe], _ *Repository[picture], _ Loaded[order]) error {
			r := repo(t, h, f.pictures)
			from, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, from)
		}); err != nil {
			t.Fatal(err)
		}
		if ready, staged, other := f.count(`SELECT count(*) FROM stego_files.files WHERE row_id = 'p1' AND state = 'ready'`), f.count(`SELECT count(*) FROM stego_files.files WHERE row_id = 'p1' AND state = 'staged'`),
			f.count(`SELECT count(*) FROM stego_files.files WHERE row_id = 'p2'`); ready != 0 || staged != 1 || other != 1 {
			t.Errorf("%d files and %d started uploads of the deleted row and %d of the other one are left, want 0, 1 and 1", ready, staged, other)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T15 The stored answer of a row with a file and no pii field closes with the row", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		create := func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			o, err := repo(t, h, f.orders).Get(ctx, "o1")
			if err != nil {
				return idempotency.Response{}, err
			}
			file, err := h.NewFile("image/png", pictureOf(50, "x"))
			if err != nil {
				return idempotency.Response{}, err
			}
			p, err := repo(t, h, f.pictures).Create(ctx, picture{ID: "p1", OrderID: "o1", Content: file}, o)
			if err != nil {
				return idempotency.Response{}, err
			}
			body, err := json.Marshal(p.Value().Content)
			return idempotency.Response{Status: 201, Body: body}, err
		}
		if res := f.must(f.cmd, "k1", create); !strings.Contains(string(res.Response.Body), `"sha256"`) {
			t.Fatalf("the create answered %s", res.Response.Body)
		}
		if n := f.entries("k1"); n != 1 {
			t.Errorf("%d entries of the answer, want 1", n)
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'read'`); n != 0 {
			t.Errorf("%d read audit rows of an entity whose only personal field is a file", n)
		}
		if err := f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			from, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, from)
		}); err != nil {
			t.Fatal(err)
		}
		res, err := f.send(f.cmd, "k1", never(t))
		closed(t, "the create", res, err)
	})
}

func TestManyRows(t *testing.T) {
	t.Run("ST-SUP-RP10-LC64-T01 CreateAll decides each parent once, and writes each row with its file, its relations, its audit row and its change event", func(t *testing.T) {
		f := newFiler(t, 1000, nil)
		f.cmd = f.command("add-pictures", withChanges, f.pictures, f.orders)
		f.decision.taken()
		if err := f.edit("k", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
			second, err := repo(t, h, f.orders).Get(ctx, "o2")
			if err != nil {
				return err
			}
			f.decision.taken()
			var all []picture
			for k := range 50 {
				file, err := h.NewFile("image/png", pictureOf(50, fmt.Sprint(k)))
				if err != nil {
					return err
				}
				all = append(all, picture{ID: fmt.Sprintf("p%02d", k), OrderID: []string{"o1", "o2"}[k%2], Content: file})
			}
			got, err := r.CreateAll(ctx, all, o, second)
			if err != nil {
				return err
			}
			var asked []string
			for _, c := range f.decision.taken() {
				asked = append(asked, c.Action+" "+c.Resource)
			}
			if !slices.Equal(asked, []string{"add order:o1", "add order:o2"}) {
				t.Errorf("the provider decided %v", asked)
			}
			for k, p := range got {
				if v := p.Value(); v.ID != all[k].ID || v.Content.SHA256() != all[k].Content.SHA256() || v.Content.IsNew() {
					t.Errorf("row %d is %+v", k, v)
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if got := f.stored(); got != [3]int{50, 50, 2500} {
			t.Errorf("the store holds %v", got)
		}
		if a, r, c := f.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'add-pictures'`), len(f.tuples()), f.outboxRows("t1", ChangeEventDestination); a != 50 || r != 50 || c != 50 {
			t.Errorf("%d audit rows, %d relations and %d change events, want 50 of each", a, r, c)
		}
		if !slices.Contains(f.tuples(), "touch picture:p01#order@order:o2") {
			t.Errorf("no relation of p01 to its order: %v", f.tuples()[:3])
		}
	})

	t.Run("ST-SUP-RP10-LC64-T02 CreateAll refuses more than 1,000 rows, a row under a denied, a missing or an unused parent, and one bad value, and writes nothing", func(t *testing.T) {
		f := newFiler(t, 1000, nil)
		row := func(id, order string) picture { return picture{ID: id, OrderID: order} }
		call := func(all []picture, two bool) error {
			return f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], o Loaded[order]) error {
				parents := []Ref{o}
				if two {
					second, err := repo(t, h, f.orders).Get(ctx, "o2")
					if err != nil {
						return err
					}
					parents = append(parents, second)
				}
				_, err := r.CreateAll(ctx, all, parents...)
				return err
			})
		}
		f.decision.setAllow(func(_, action, resource string) bool { return action != "add" || resource != "order:o2" })
		many := make([]picture, MaxRows+1)
		for k := range many {
			many[k] = row(fmt.Sprint(k), "o1")
		}
		for name, c := range map[string]struct {
			all  []picture
			two  bool
			want error
		}{
			"1,001 rows":              {many, false, ErrInternal},
			"a denied parent":         {[]picture{row("a", "o1"), row("b", "o2")}, true, ErrNotFound},
			"a parent that is absent": {[]picture{row("a", "o1"), row("b", "o2")}, false, ErrInternal},
			"a parent of no row":      {[]picture{row("a", "o1")}, true, ErrInternal},
			"one ID two times":        {[]picture{row("a", "o1"), row("a", "o1")}, false, ErrConflict},
		} {
			if err := call(c.all, c.two); !errors.Is(err, c.want) {
				t.Errorf("%s gave %v, want %v", name, err, c.want)
			}
		}
		if n := f.count(`SELECT count(*) FROM pictures`); n != 0 || len(f.tuples()) != 0 {
			t.Errorf("%d rows and %d relations are left", n, len(f.tuples()))
		}
		if err := call(nil, false); !errors.Is(err, ErrInternal) {
			t.Errorf("no row with a parent gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC64-T03 DeleteAll deletes the rows with their files and relations, gives no value, and audits each delete and no read", func(t *testing.T) {
		f := newFiler(t, 1000, nil)
		f.cmd = f.command("drop-pictures", func(s *CommandSpec[testProbe]) { withChanges(s); s.Lists = []AnyList{f.ofOrder} }, f.pictures, f.orders)
		for k := range 5 {
			f.add(fmt.Sprint("p", k))
		}
		f.exec(`INSERT INTO pictures (tenant_id, id, order_id) VALUES ('t1', 'other', 'o2'), ('t2', 'p0', 'o1')`)
		before := f.count(`SELECT count(*) FROM stego.audit_event`)
		var deleted int
		if err := f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) (err error) {
			deleted, err = r.DeleteAll(ctx, f.ofOrder.With("o1"), nil)
			return err
		}); err != nil || deleted != 5 {
			t.Fatalf("DeleteAll = %d, %v", deleted, err)
		}
		if n := f.count(`SELECT count(*) FROM pictures`); n != 2 || f.stored() != [3]int{0, 0, 0} {
			t.Errorf("%d rows and %v in the store", n, f.stored())
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event`) - before; n != 5 {
			t.Errorf("%d audit rows, want one for each delete", n)
		}
		gone := 0
		for _, tuple := range f.tuples() {
			if strings.HasPrefix(tuple, "delete_relation picture:p") {
				gone++
			}
		}
		if gone != 10 {
			t.Errorf("%d relation deletes, want two for each row", gone)
		}
	})

	t.Run("ST-SUP-RP06-LC30-T02 A delete of one row and of many marks each removal of their relationships, and a create marks nothing", func(t *testing.T) {
		f := newFiler(t, 3, nil)
		for k := range 3 {
			f.add(fmt.Sprint("p", k))
		}
		if n := f.count(`SELECT count(*) FROM stego_outbox.messages WHERE yields`); n != 0 {
			t.Fatalf("%d messages of the creates yield", n)
		}
		all := f.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = 'authz'`)
		for _, remove := range []func(context.Context, *Repository[picture]) error{
			func(ctx context.Context, r *Repository[picture]) error {
				from, err := r.GetForDelete(ctx, "p0")
				if err != nil {
					return err
				}
				return r.Delete(ctx, from)
			},
			func(ctx context.Context, r *Repository[picture]) error {
				_, err := r.DeleteAll(ctx, f.ofOrder.With("o1"), nil)
				return err
			},
		} {
			if err := f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
				return remove(ctx, r)
			}); err != nil {
				t.Fatal(err)
			}
		}
		if n := f.count(`SELECT count(*) FROM stego_outbox.messages WHERE yields AND kind = 'authz.delete_relation'`); n != 6 {
			t.Errorf("%d removals yield, want two for each row", n)
		}
		if n := f.count(`SELECT count(*) FROM stego_outbox.messages WHERE destination = 'authz'`) - all; n != 6 {
			t.Errorf("the deletes wrote %d messages for the relay, want 6", n)
		}
	})

	t.Run("ST-SUP-RP10-LC64-T04 One denied row, also one that is denied after its lock, makes DeleteAll not found and deletes nothing, and more rows than its bound are refused", func(t *testing.T) {
		f := newFiler(t, 3, nil)
		for k := range 3 {
			f.add(fmt.Sprint("p", k))
		}
		call := func(some int) error {
			return f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) (err error) {
				if some > 0 {
					_, _, err = r.DeleteSome(ctx, f.ofOrder.With("o1"), some, nil)
				} else {
					_, err = r.DeleteAll(ctx, f.ofOrder.With("o1"), nil)
				}
				// A fill that goes on after the refusal deletes nothing either.
				if errors.Is(err, ErrNotFound) {
					return nil
				}
				return err
			})
		}
		f.decision.setAllow(deny("picture:p1"))
		for _, some := range []int{0, 2} {
			if err := call(some); err != nil || f.count(`SELECT count(*) FROM pictures`) != 3 {
				t.Errorf("with a denied row, a part of %d gave %v, and %d rows are left", some, err, f.count(`SELECT count(*) FROM pictures`))
			}
		}
		f.decision.setAllow(nil)
		var once sync.Once
		f.decision.setAfter(func(ev evaluation) {
			if ev.Resource == "picture:p2" {
				once.Do(func() {
					f.decision.setAllow(deny("picture:p2"))
					f.exec(`UPDATE pictures SET authz_token = 'moved' WHERE id = 'p2'`)
				})
			}
		})
		if err := call(0); err != nil || f.count(`SELECT count(*) FROM pictures`) != 3 {
			t.Errorf("with a row denied after its lock: %v, and %d rows are left", err, f.count(`SELECT count(*) FROM pictures`))
		}
		f.decision.setAfter(nil)
		f.decision.setAllow(nil)
		f.add("p3")
		if err := call(0); !errors.Is(err, ErrInternal) || f.count(`SELECT count(*) FROM pictures`) != 4 {
			t.Errorf("four rows with a bound of three gave %v", err)
		}
	})

	t.Run("ST-SUP-RP10-LC64-T05 A worker deletes more rows than two calls take in runs of its own, goes on after a run that stopped, and tells when none is left", func(t *testing.T) {
		f := newFiler(t, 10, nil)
		for k := range 25 {
			f.add(fmt.Sprintf("p%02d", k))
		}
		w := f.worker("empty-order", "sweep", func(s *WorkerSpec[testProbe]) { s.Lists = []AnyList{f.ofOrder} }, f.pictures)
		run := func(stop error) (n int, more bool, err error) {
			err = RunWorker(f.ctx, f.rt, w, tick, mustTenant(t, "t1"), nil, tickFill(func(ctx context.Context, h *Handle[testProbe]) (err error) {
				if n, more, err = repo(t, h, f.pictures).DeleteSome(ctx, f.ofOrder.With("o1"), 10, nil); err != nil {
					return err
				}
				return stop
			}))
			return n, more, err
		}
		left := func() int { return f.count(`SELECT count(*) FROM pictures`) }
		if n, more, err := run(nil); n != 10 || !more || err != nil || left() != 15 {
			t.Fatalf("the first run: %d, more %t, %v, %d left", n, more, err, left())
		}
		if f.count(`SELECT count(*) FROM pictures WHERE id < 'p10'`) != 0 {
			t.Error("the first run did not take the first rows by their keys")
		}
		if _, _, err := run(errors.New("the pod stopped")); err == nil || left() != 15 || f.stored() != [3]int{15, 15, 750} {
			t.Fatalf("the run that stopped: %v, %d left, %v in the store", err, left(), f.stored())
		}
		if n, more, err := run(nil); n != 10 || !more || err != nil || left() != 5 {
			t.Fatalf("the second run: %d, more %t, %v, %d left", n, more, err, left())
		}
		// A denied row is an error of the run that the worker reports, so the same first rows never block it silently.
		f.decision.setAllow(deny("picture:p21"))
		if _, _, err := run(nil); !errors.Is(err, ErrNotFound) || left() != 5 {
			t.Fatalf("a run with a denied row gave %v, %d left", err, left())
		}
		f.decision.setAllow(nil)
		if n, more, err := run(nil); n != 5 || more || err != nil || left() != 0 {
			t.Fatalf("the last run: %d, more %t, %v, %d left", n, more, err, left())
		}
		if n, more, err := run(nil); n != 0 || more || err != nil {
			t.Fatalf("a run with no row: %d, more %t, %v", n, more, err)
		}
		if f.stored() != [3]int{0, 0, 0} {
			t.Errorf("the store holds %v", f.stored())
		}
	})
}

// withChanges declares the change events of the pictures.
func withChanges(s *CommandSpec[testProbe]) {
	s.ChangeEvents = changeEventsOf("Picture", "Order")
}
