package command

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// paper is a row of a tree with a file: ParentID is the ID of the paper above it, or empty.
type paper struct {
	ID, OrderID, ParentID, By string
	Content                   files.File
}

const paperDDL = `
CREATE TABLE papers (tenant_id text NOT NULL, id text NOT NULL, order_id text NOT NULL, parent_id text, made_by text NOT NULL DEFAULT '', content jsonb,
  tree_removed_at timestamptz, version bigint NOT NULL DEFAULT 1, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id));
CREATE INDEX papers_parent ON papers (tenant_id, parent_id, id);
GRANT SELECT, INSERT, UPDATE, DELETE ON papers TO %s;
ALTER TABLE papers ENABLE ROW LEVEL SECURITY;
ALTER TABLE papers FORCE ROW LEVEL SECURITY;
CREATE POLICY papers_tenant ON papers USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true));`

// paperDestination takes the private messages of the papers.
const paperDestination = "after-papers"

// cabinet is the command test env with the entity paper, the file store and a runtime with a key ring.
type cabinet struct {
	*filer
	papers  *Entity[paper]
	ofOrder *List[paper]
	cmd     *Command[testProbe]
}

// newCabinet makes the cabinet; its papers keep the versions of their files.
func newCabinet(t *testing.T) *cabinet {
	t.Helper()
	c := &cabinet{}
	const cols = "id, order_id, parent_id, made_by, content, version, authz_token"
	c.filer = newFiler(t, 1000, func(config *Config) { config.Entities = append(config.Entities, c.papers) }, func(f *filer) {
		f.exec(fmt.Sprintf(paperDDL, f.roles[0]))
		s := spec("Paper", "paper", "papers", []string{"order_id", "parent_id", "made_by", "content"},
			func(s Scanner) (paper, Meta, error) {
				var v paper
				var m Meta
				var parent sql.NullString
				err := s.Scan(&v.ID, &v.OrderID, &parent, &v.By, files.IntoKept(&v.Content), &m.Version, &m.Token)
				v.ParentID, m.ID = parent.String, v.ID
				return v, m, err
			},
			func(v paper) []any {
				return []any{v.ID, v.OrderID, sql.NullString{String: v.ParentID, Valid: v.ParentID != ""}, v.By, files.Column(v.Content)}
			},
			func(v paper) map[string]any {
				return map[string]any{"id": v.ID, "order_id": v.OrderID, "parent_id": v.ParentID, "made_by": v.By, "content": v.Content.Audited()}
			})
		s.Fields = audit.Fields{"content": audit.PII}
		s.Files = []FileField[paper]{{EntityID: "Paper", ID: "content", Name: "content", MediaTypes: []string{"image/png"}, MaxBytes: 100, Keep: true,
			Get: func(v paper) files.File { return v.Content }, Set: func(v *paper, f files.File) { v.Content = f }}}
		s.Parent = []Reference[paper]{
			{Entity: "Order", ResourceType: "order", ID: func(v paper) string { return v.OrderID }, Permission: "add", Relation: "order", Field: "order_id", Required: true},
			{Entity: "Paper", ResourceType: "paper", ID: func(v paper) string { return v.ParentID }, Permission: "add", Relation: "parent", Field: "parent_id"},
		}
		s.Relations = []string{"order", "parent"}
		s.Caller = []CallerField[paper]{{Field: "made_by", Of: func(v *paper) *string { return &v.By }}}
		s.LockAtMost = 1000
		s.DeleteRows = "DELETE FROM papers WHERE tenant_id = $1 AND id = ANY($2)"
		tree := treeStatements()
		for _, statement := range []*string{&tree.Above, &tree.AboveAll, &tree.Height, &tree.HasBelow, &tree.Mark, &tree.Below, &tree.SelectMarked} {
			*statement = strings.ReplaceAll(*statement, "tree_nodes", "papers")
		}
		s.Tree = &tree
		row := "SELECT " + cols + " FROM papers WHERE tenant_id = $1 AND id = $2 AND tree_removed_at IS NULL"
		s.Select, s.SelectForUpdate, s.SelectForDelete = row, row+" FOR NO KEY UPDATE", row+" FOR UPDATE"
		var err error
		if c.papers, err = NewEntity(s); err != nil {
			t.Fatal(err)
		}
		if c.ofOrder, err = NewList(c.papers, ListSpec{Name: "of-order",
			Read:   "SELECT " + cols + " FROM papers WHERE tenant_id = $1 AND order_id = $3 AND tree_removed_at IS NULL ORDER BY id LIMIT $2",
			Lock:   "SELECT " + cols + " FROM papers WHERE tenant_id = $1 AND id = ANY($2) AND order_id = $3 AND tree_removed_at IS NULL ORDER BY id FOR NO KEY UPDATE",
			Values: DeclaredValues(ListValue{Param: "order_id"})}); err != nil {
			t.Fatal(err)
		}
	})
	c.cmd = c.command("file-papers", func(s *CommandSpec[testProbe]) {
		s.Lists, s.ChangeEvents = []AnyList{c.ofOrder}, changeEventsOf("Paper", "Order")
		s.Destinations = []Destination{{Name: paperDestination, Idempotent: true, MustLand: true, Private: true, Effects: []string{"papers.after_create"}}}
	}, c.papers, c.orders)
	return c
}

// write runs the command as user:u-7 of t1 with the loaded order o1 and the repository of the papers.
func (c *cabinet) write(key string, fill func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], o Loaded[order]) error) (Result, error) {
	return c.send(c.cmd, key, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
		o, err := repo(c.t, h, c.orders).Get(ctx, "o1")
		if err != nil {
			return idempotency.Response{}, err
		}
		return ok, fill(ctx, h, repo(c.t, h, c.papers), o)
	})
}

// addAll creates papers with one CreateAll, each as id or id<parent, a parent before the papers below it: the
// papers of one level in one call.
func (c *cabinet) addAll(levels ...[]string) {
	c.t.Helper()
	for _, level := range levels {
		if _, err := c.write("", func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
			parents := []Ref{o}
			seen := map[string]bool{}
			var all []paper
			for _, one := range level {
				id, parent, _ := strings.Cut(one, "<")
				file, err := h.NewFile("image/png", pictureOf(50, id))
				if err != nil {
					return err
				}
				all = append(all, paper{ID: id, OrderID: "o1", ParentID: parent, By: "mallory", Content: file})
				if parent != "" && !seen[parent] {
					above, err := r.Get(ctx, parent)
					if err != nil {
						return err
					}
					parents, seen[parent] = append(parents, above), true
				}
			}
			_, err := r.CreateAll(ctx, all, parents...)
			return err
		}); err != nil {
			c.t.Fatal(err)
		}
	}
}

// rows are the papers, a marked one with an exclamation mark.
func (c *cabinet) rows() string {
	c.t.Helper()
	var out string
	if err := c.admin.QueryRowContext(c.ctx, `SELECT coalesce(string_agg(id || CASE WHEN tree_removed_at IS NULL THEN '' ELSE '!' END, ' ' ORDER BY id), '') FROM papers`).Scan(&out); err != nil {
		c.t.Fatal(err)
	}
	return out
}

// finish runs the steps of the worker until no removal waits.
func (c *cabinet) finish() {
	c.t.Helper()
	for range 20 {
		if waits, err := c.step(true); err != nil {
			c.t.Fatal(err)
		} else if !waits {
			return
		}
	}
	c.t.Fatal("the removal does not end")
}

// step runs one step of the worker, and tells whether a removal waited. commit is false for a worker that stops before
// its commit. An error leaves the message as it is.
func (c *cabinet) step(commit bool) (bool, error) {
	c.t.Helper()
	var d outbox.Delivery
	var payload []byte
	err := c.admin.QueryRowContext(c.ctx, `SELECT id, destination, resource_key, kind, payload, principal, origin FROM stego_outbox.messages
 WHERE destination = $1 AND state = 'pending' ORDER BY sequence LIMIT 1`, TreeRemovalDestination).
		Scan(&d.ID, &d.Destination, &d.ResourceKey, &d.Kind, &payload, &d.Principal, &d.Origin)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		c.t.Fatal(err)
	}
	d.Payload, d.Tenant = payload, mustTenant(c.t, "t1")
	tx, err := tenant.Begin(c.ctx, c.workerDB, d.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		c.t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := RemoveBelow(c.ctx, c.rt, map[string]TreeEntity{"Paper": c.papers}, tx, d); err != nil || !commit {
		return true, err
	}
	if err := tenant.Commit(c.ctx, tx, d.Tenant); err != nil {
		c.t.Fatal(err)
	}
	c.exec(fmt.Sprintf(`UPDATE stego_outbox.messages SET state = 'done', done_at = now() WHERE id = '%s'`, d.ID))
	return true, nil
}

// revise gives the paper id a new file with the mark, the next version of its file.
func (c *cabinet) revise(id, mark string) error {
	_, err := c.write("", func(ctx context.Context, h *Handle[testProbe], r *Repository[paper], _ Loaded[order]) error {
		from, err := r.GetForUpdate(ctx, id)
		if err != nil {
			return err
		}
		v := from.Value()
		if v.Content, err = h.NewFile("image/png", pictureOf(50, mark)); err != nil {
			return err
		}
		_, err = r.Update(ctx, from, v)
		return err
	})
	return err
}

func (c *cabinet) removeOne(id string) error {
	_, err := c.write("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[paper], _ Loaded[order]) error {
		from, err := r.GetForDelete(ctx, id)
		if err != nil {
			return err
		}
		return r.Delete(ctx, from)
	})
	return err
}

func TestTreeWithFiles(t *testing.T) {
	t.Run("ST-SUP-RP10-LC66-T23 CreateAll puts rows in a tree under the checks of Create, and one row at a wrong place writes nothing", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a"}, []string{"b<a", "c<a"}, []string{"d<b"}, []string{"e<d"}, []string{"f<e"})
		all := func(value paper, above string) error {
			_, err := c.write("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
				parent, err := r.Get(ctx, above)
				if err != nil {
					return err
				}
				_, err = r.CreateAll(ctx, []paper{{ID: "g", OrderID: "o1"}, value}, o, parent)
				return err
			})
			return err
		}
		// The tree has at most 5 levels, and f is in the fifth.
		if err := all(paper{ID: "h", OrderID: "o1", ParentID: "f"}, "f"); !errors.Is(err, ErrTreeDepth) {
			t.Errorf("a row in the sixth level gave %v", err)
		}
		if got := c.rows(); got != "a b c d e f" {
			t.Errorf("the papers are %q", got)
		}
		c.decision.setAllow(func(_, action, resource string) bool { return action != "add" || resource != "paper:c" })
		if err := all(paper{ID: "h", OrderID: "o1", ParentID: "c"}, "c"); !errors.Is(err, ErrNotFound) {
			t.Errorf("a row below a denied paper gave %v", err)
		}
		if got := c.rows(); got != "a b c d e f" {
			t.Errorf("the papers are %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC70-T08 CreateAll stores the subject ID of the caller in each row, whatever the fill gives, and leaves the values of the fill as they are", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a", "b"})
		if n := c.count(`SELECT count(*) FROM papers WHERE made_by = $1`, u7(t).Subject().ID); n != 2 {
			t.Errorf("%d of 2 rows hold the caller", n)
		}
		if _, err := c.write("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[paper], o Loaded[order]) error {
			given := []paper{{ID: "c", OrderID: "o1", By: "mallory"}}
			_, err := r.CreateAll(ctx, given, o)
			if given[0].By != "mallory" {
				t.Errorf("the slice of the fill was changed to %q", given[0].By)
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("ST-SUP-RP10-LC67-T15 DeleteAll and DeleteSome delete a row with rows below as Delete does, and the others at once", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a", "b", "z"}, []string{"c<b"}, []string{"d<c"})
		c.exec(`UPDATE papers SET order_id = 'o2' WHERE id = 'd'`)
		remove := func(limit int) (n int, more bool) {
			if _, err := c.write("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[paper], _ Loaded[order]) (err error) {
				if limit > 0 {
					n, more, err = r.DeleteSome(ctx, c.ofOrder.With("o1"), limit, nil)
					return err
				}
				n, err = r.DeleteAll(ctx, c.ofOrder.With("o1"), nil)
				return err
			}); err != nil {
				t.Fatal(err)
			}
			return n, more
		}
		// a has no row below it and goes at once, b keeps its place for the worker.
		if n, more := remove(2); n != 2 || !more || c.rows() != "b! c d z" {
			t.Fatalf("DeleteSome deleted %d rows, more %v, and the papers are %q", n, more, c.rows())
		}
		if got := c.stored(); got != [3]int{3, 3, 150} {
			t.Errorf("the store holds %v, want no file of a and b", got)
		}
		if n, _ := remove(0); n != 1 || c.rows() != "b! c d" {
			t.Fatalf("DeleteAll deleted %d rows, and the papers are %q", n, c.rows())
		}
		c.finish()
		if got := c.rows(); got != "" || c.stored() != [3]int{0, 0, 0} {
			t.Errorf("the papers are %q and the store holds %v", got, c.stored())
		}
		// Each row has one deleted event and one audit row of its delete, from the call or from the worker.
		for _, id := range []string{"a", "b", "c", "d", "z"} {
			if n := c.count(`SELECT count(*) FROM stego.audit_event WHERE resource_type = 'paper' AND resource_id = $1 AND action = 'file-papers' AND after IS NULL`, id); n != 1 {
				t.Errorf("%d audit rows of the delete of %s, want 1", n, id)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC67-T17 A file that a paper gets while the paper above it is deleted goes with the removal, and a step that meets the write runs again", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a", "keep"}, []string{"b<a"})
		// The delete commits while the write of b holds its row and has decided its place.
		met := 0
		c.rt.step = func(name string, _ *sql.Tx) {
			if name != "store files" || met > 0 {
				return
			}
			met++
			if err := c.removeOne("a"); err != nil {
				t.Errorf("the delete of a during the write of b gave %v", err)
			}
			if waits, err := c.step(true); !waits || !outbox.IsConflict(err) {
				t.Errorf("a step of the worker during the write of b gave %v, %v; want a conflict", waits, err)
			}
			if got := c.rows(); got != "a! b keep" {
				t.Errorf("after the step the papers are %q", got)
			}
		}
		if err := c.revise("b", "second"); err != nil || met != 1 {
			t.Fatalf("the write of b gave %v after %d deletes", err, met)
		}
		if got := c.stored(); got != [3]int{3, 3, 150} {
			t.Errorf("after the write the store holds %v, want keep and two versions of b", got)
		}
		if err := c.revise("b", "third"); !errors.Is(err, ErrNotFound) {
			t.Errorf("a write of b after the delete gave %v", err)
		}
		c.finish()
		if got := c.rows(); got != "keep" || c.stored() != [3]int{1, 1, 50} {
			t.Errorf("after the removal the papers are %q and the store holds %v", got, c.stored())
		}
	})
	t.Run("ST-SUP-RP10-LC67-T18 A worker that stops before the commit of a step leaves the rows and the files as they were, and the next one ends the removal with each version", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a", "keep"}, []string{"b<a"})
		var leaves []string
		for i := range treeStepRows + 30 {
			leaves = append(leaves, fmt.Sprintf("c%03d<b", i))
		}
		c.addAll(leaves)
		for _, id := range []string{"b", "c000", "c229"} {
			if err := c.revise(id, "second"); err != nil {
				t.Fatal(err)
			}
		}
		if err := c.removeOne("a"); err != nil {
			t.Fatal(err)
		}
		audits := func() int {
			return c.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'delete' OR operation = 'file-papers' AND after IS NULL`)
		}
		for step := 1; ; step++ {
			rows, stored, written := c.rows(), c.stored(), audits()
			waits, err := c.step(false)
			if err != nil {
				t.Fatal(err)
			}
			if got := c.rows(); got != rows || c.stored() != stored || audits() != written {
				t.Fatalf("a step that did not commit left %d bytes of papers and %v in the store, want %d and %v", len(got), c.stored(), len(rows), stored)
			}
			if !waits {
				if step != 3 {
					t.Errorf("the removal took %d steps, want 2", step-1)
				}
				break
			}
			if _, err := c.step(true); err != nil {
				t.Fatal(err)
			}
			if left := len(strings.Fields(c.rows())); step == 1 && left != 3+30 {
				t.Errorf("after the first step %d papers are left, want a, b, keep and 30", left)
			}
		}
		if got := c.rows(); got != "keep" || c.stored() != [3]int{1, 1, 50} {
			t.Errorf("after the removal the papers are %q and the store holds %v", got, c.stored())
		}
	})
	t.Run("ST-SUP-RP10-LC67-T16 A removal takes the files of the rows below with their bytes, closes their stored answers and empties their private messages", func(t *testing.T) {
		c := newCabinet(t)
		c.addAll([]string{"a", "keep"})
		created, err := c.send(c.cmd, "k-b", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			o, err := repo(t, h, c.orders).Get(ctx, "o1")
			if err != nil {
				return idempotency.Response{}, err
			}
			r := repo(t, h, c.papers)
			a, err := r.Get(ctx, "a")
			if err != nil {
				return idempotency.Response{}, err
			}
			file, err := h.NewFile("image/png", pictureOf(50, "b"))
			if err != nil {
				return idempotency.Response{}, err
			}
			b, err := r.Create(ctx, paper{ID: "b", OrderID: "o1", ParentID: "a", Content: file}, o, a)
			if err != nil {
				return idempotency.Response{}, err
			}
			body, err := json.Marshal(b.Value().Content)
			if err != nil {
				return idempotency.Response{}, err
			}
			return idempotency.Response{Status: http.StatusCreated, Body: body}, h.Effects().Stage(ctx, paperDestination, "papers.after_create", b, []byte(`{"Entity":"Paper"}`))
		})
		if err != nil {
			t.Fatal(err)
		}
		if created.Response.Status != http.StatusCreated || c.stored() != [3]int{3, 3, 150} {
			t.Fatalf("the create gave %d and the store holds %v", created.Response.Status, c.stored())
		}
		message := func() (payload string) {
			if err := c.admin.QueryRowContext(c.ctx, `SELECT coalesce(payload::text, '') FROM stego_outbox.messages WHERE resource_key = 'paper:b' AND kind = 'papers.after_create'`).Scan(&payload); err != nil {
				t.Fatal(err)
			}
			return payload
		}
		before := message()
		if err := c.removeOne("a"); err != nil {
			t.Fatal(err)
		}
		// The bytes of the deleted row do not wait for the worker.
		if got := c.stored(); got != [3]int{2, 2, 100} {
			t.Errorf("after the delete the store holds %v", got)
		}
		c.finish()
		if got := c.rows(); got != "keep" || c.stored() != [3]int{1, 1, 50} {
			t.Errorf("after the removal the papers are %q and the store holds %v", got, c.stored())
		}
		res, err := c.send(c.cmd, "k-b", never(t))
		closed(t, "the create of a removed row", res, err)
		if after := message(); after == before {
			t.Errorf("the private message of a removed row is still %s", after)
		}
		if !slices.ContainsFunc(c.tuples(), func(tuple string) bool { return strings.HasPrefix(tuple, "delete_relation paper:b#parent@") }) {
			t.Errorf("the relation of b to its parent is not deleted: %v", c.tuples())
		}
	})
}
