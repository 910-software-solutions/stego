package query

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The times of the marks of the tests, one day apart, and none.
var (
	day1 = time.Date(2026, 1, 1, 12, 0, 0, 1000, time.UTC)
	day2 = day1.AddDate(0, 0, 1)
	day3 = day1.AddDate(0, 0, 2)
	none time.Time
)

// newMarksEnv is newTreeEnv whose nodes have the columns and the indexes of both marks, and app.notes, a child entity
// that refers to one or two nodes.
func newMarksEnv(t *testing.T) *env {
	t.Helper()
	e := newTreeEnv(t)
	for _, statement := range []string{
		`ALTER TABLE app.nodes ADD COLUMN trashed_at timestamptz, ADD COLUMN trashed_by text, ADD COLUMN archived_at timestamptz, ADD COLUMN archived_by text`,
		`CREATE INDEX nodes_trashed ON app.nodes (tenant_id, trashed_at) WHERE trashed_at IS NOT NULL`,
		`CREATE INDEX nodes_archived ON app.nodes (tenant_id, archived_at) WHERE archived_at IS NOT NULL`,
		`CREATE TABLE app.notes (tenant_id text NOT NULL, id uuid NOT NULL, node_id uuid NOT NULL, about_id uuid, line text NOT NULL, PRIMARY KEY (tenant_id, id))`,
		`CREATE INDEX notes_node ON app.notes (tenant_id, node_id)`,
		`ALTER TABLE app.notes ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE app.notes FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY notes_tenant ON app.notes USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))`,
		`GRANT SELECT ON app.notes TO ` + e.runtime,
	} {
		e.insert(t, statement)
	}
	return e
}

// markedNodes is the entity of the nodes with both marks.
func markedNodes(t *testing.T, change func(*Spec)) *Entity[Node] {
	t.Helper()
	return nodeEntity(t, func(s *Spec) {
		s.Marks = &Marks{Trashed: "trashed_at", Archived: "archived_at", RestorePermission: "restore", KeepFor: 30 * 24 * time.Hour}
		if change != nil {
			change(s)
		}
	})
}

// mark sets a column of the marks of the node n of t1.
func (e *env) mark(t *testing.T, column string, n int, at time.Time) {
	t.Helper()
	e.insert(t, "UPDATE app.nodes SET "+column+" = $2 WHERE tenant_id = 't1' AND id = $1", nid(n), sql.NullTime{Time: at, Valid: !at.IsZero()})
}

// brief gives the marks of a row as text: T and A for its own, t and a for one above it, each with the day.
func brief(m RowMarks) string {
	var b strings.Builder
	for _, mark := range []struct {
		name string
		at   time.Time
	}{{"T", m.Trashed}, {"A", m.Archived}, {"t", m.TrashedAbove}, {"a", m.ArchivedAbove}} {
		if !mark.at.IsZero() {
			fmt.Fprintf(&b, "%s%d", mark.name, 1+int(mark.at.Sub(day1)/(24*time.Hour)))
		}
	}
	return b.String()
}

// told gives each value as its name and its marks, in the order of the values.
func told(values []Loaded[Node]) string {
	out := make([]string, len(values))
	for i, v := range values {
		if out[i] = v.Value().Name; brief(v.Marks()) != "" {
			out[i] += ":" + brief(v.Marks())
		}
	}
	return strings.Join(out, " ")
}

// answer runs read as u-7 of t1 and gives its text, or the error.
func answer(t *testing.T, rt *Runtime, nodes *Entity[Node], read func(context.Context, *Repository[Node]) (string, error)) string {
	t.Helper()
	got, err := onNodes(t, rt, nodes, "t1", "user:u-7", read)
	if err != nil {
		return "error: " + err.Error()
	}
	return got
}

// reads are the reads of the nodes in a view, each with its name.
type nodeRead = func(context.Context, *Repository[Node]) (string, error)

func getOf(n int) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) {
		v, err := r.Get(ctx, nid(n))
		if err != nil {
			return "", err
		}
		return told([]Loaded[Node]{v}), nil
	}
}

func pathTo(n int) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) {
		path, err := r.Path(ctx, nid(n))
		return told(path), err
	}
}

func sizeBelow(n int) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) {
		size, err := r.Size(ctx, nid(n))
		return fmt.Sprint(size.Rows, size.More), err
	}
}

// items gives the rows of a page of a tree as told does, each with the count of its children by kind.
func items(page TreePage[Node], err error) (string, error) {
	out := make([]string, len(page.Items))
	for i, item := range page.Items {
		out[i] = told([]Loaded[Node]{item.Value}) + fmt.Sprintf("(%d,%d)", item.Children.Rows, item.Children.By["folder"])
	}
	return strings.Join(out, " "), err
}

var byNoCase = []OrderBy{{Field: "name", NoCase: true}}

func childrenBelow(n int) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) {
		request := TreeRequest{ListRequest: ListRequest{Order: byNoCase}}
		if n != 0 {
			request.Parent = nid(n)
		}
		return items(r.Children(ctx, request))
	}
}

func sharedRows(ctx context.Context, r *Repository[Node]) (string, error) {
	return items(r.Shared(ctx, TreeRequest{ListRequest: ListRequest{Order: byNoCase}}, []string{"viewer"}))
}

// all reads each page of a list, limit rows a page.
func all(limit int, read func(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error), order ...OrderBy) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) {
		var got []Loaded[Node]
		request := ListRequest{Limit: limit, Order: order}
		for range 100 {
			page, err := read(ctx, r, request)
			if err != nil {
				return "", err
			}
			if got = append(got, page.Items...); !page.More {
				return told(got), nil
			}
			request.After = page.Next
		}
		return "", errors.New("the pages do not end")
	}
}

func list(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error) {
	return r.List(ctx, request)
}

func listWhere(where ...Equal) func(context.Context, *Repository[Node], ListRequest) (ListResult[Node], error) {
	return func(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error) {
		request.Where = where
		return r.List(ctx, request)
	}
}

func trash(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error) {
	return r.Trashed(ctx, request)
}

func archive(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error) {
	return r.Archived(ctx, request)
}

// in gives read in a view.
func in(v View, read nodeRead) nodeRead {
	return func(ctx context.Context, r *Repository[Node]) (string, error) { return read(ctx, r.With(v)) }
}

// grantsAll answers a search and a read of grants with each of the nodes.
func grantsAll(t *testing.T, port *fakeDecision, numbers ...int) *fakeDecision {
	var resources []authz.Resource
	for _, n := range numbers {
		resources = append(resources, resourceIn(t, "t1", "node", nid(n)))
	}
	port.search = func(authz.SearchRequest) authz.SearchResult { return authz.SearchResult{Resources: resources} }
	port.grants = func(authz.GrantRequest) authz.GrantResult { return authz.GrantResult{Resources: resources} }
	return port
}

// forest writes the rows of the tests to t1, and the same keys with no mark to t2:
//
//	1 Live > 2 Folder > 3 leaf
//	       > 4 Old (archived on day 1) > 5 Inner > 6 paper
//	                                   > 7 earlier (archived itself on day 2)
//	       > 8 Bin (in the trash since day 2) > 9 Lost > 10 gone
//	                                          > 11 before (in the trash itself since day 1)
//	12 Attic (archived on day 3, in the trash since day 3)
//	13 Shelf (archived on day 2) > 14 thrown (in the trash since day 1)
//	                             > 15 kept
func forest(t *testing.T) *env {
	t.Helper()
	e := newMarksEnv(t)
	for _, row := range []struct {
		n, parent         int
		name              string
		trashed, archived time.Time
	}{{1, 0, "Live", none, none}, {2, 1, "Folder", none, none}, {3, 2, "leaf", none, none}, {4, 1, "Old", none, day1}, {5, 4, "Inner", none, none},
		{6, 5, "paper", none, none}, {7, 4, "earlier", none, day2}, {8, 1, "Bin", day2, none}, {9, 8, "Lost", none, none}, {10, 9, "gone", none, none},
		{11, 8, "before", day1, none}, {12, 0, "Attic", day3, day3}, {13, 0, "Shelf", none, day2}, {14, 13, "thrown", day1, none}, {15, 13, "kept", none, none}} {
		e.node(t, "t1", row.n, row.parent, row.name)
		e.node(t, "t2", row.n, row.parent, "T2-"+row.name)
		e.mark(t, "trashed_at", row.n, row.trashed)
		e.mark(t, "archived_at", row.n, row.archived)
	}
	return e
}

func everyNode() []int { return []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15} }

func TestMarksTrash(t *testing.T) {
	t.Run("ST-SUP-RP10-LC72-T21 A row in the trash and each row below it are found by no ID and are in no list, count, size or search, with the decisions and the answer of a missing row", func(t *testing.T) {
		e := forest(t)
		nodes := markedNodes(t, nil)
		searched := markedNodes(t, func(s *Spec) { s.Search = true })
		port := grantsAll(t, &fakeDecision{decide: allowAll}, everyNode()...)
		rt := e.runtimeOf(t, port)
		asked := func(read nodeRead) string {
			before := len(port.recorded())
			got := answer(t, rt, nodes, read)
			var actions []string
			for _, r := range port.recorded()[before:] {
				actions = append(actions, r.Action.Name)
			}
			return fmt.Sprint(got, " after ", actions)
		}
		for name, read := range map[string]func(int) nodeRead{"Get": getOf, "Children": childrenBelow, "Path": pathTo, "Size": sizeBelow} {
			want := asked(read(99))
			if want != "error: "+ErrNotFound.Error()+" after [view]" {
				t.Fatalf("%s of a missing row gave %s", name, want)
			}
			for _, n := range []int{8, 9, 10, 11, 12, 14} {
				if got := asked(read(n)); got != want {
					t.Errorf("%s of row %d gave %s, want %s", name, n, got, want)
				}
			}
		}
		// No answer names Bin, Lost, gone, before, Attic or thrown, and no count holds one.
		for name, c := range map[string]struct {
			nodes *Entity[Node]
			read  nodeRead
			want  string
		}{
			"the top level":            {nodes, childrenBelow(0), "Live(1,1)"},
			"the level below Live":     {nodes, childrenBelow(1), "Folder(1,0)"},
			"the level below Shelf":    {nodes, childrenBelow(13), "kept:a2(0,0)"},
			"the size of Live":         {nodes, sizeBelow(1), "2 false"},
			"the size of Shelf":        {nodes, sizeBelow(13), "1 false"},
			"the shared rows":          {nodes, sharedRows, "Folder(1,0) leaf(0,0) Live(1,1)"},
			"the list by key":          {nodes, all(1, list), "Live Folder leaf"},
			"the list in an order":     {nodes, all(2, list, byNoCase...), "Folder leaf Live"},
			"a prefix search":          {nodes, all(1, listWhere(Equal{Field: "name", Value: "l", Prefix: true})), "Live leaf"},
			"a prefix of trashed rows": {nodes, all(1, listWhere(Equal{Field: "name", Value: "b", Prefix: true})), ""},
			"the resource search":      {searched, all(100, list), "Live Folder leaf"},
			"the search in an order":   {searched, all(1, list, byNoCase...), "Folder leaf Live"},
		} {
			if got := answer(t, rt, c.nodes, c.read); got != c.want {
				t.Errorf("%s gave %q, want %q", name, got, c.want)
			}
		}
		// An entity that is no tree hides its row too, and the same key in the other tenant is another row.
		flat := markedNodes(t, func(s *Spec) { s.Tree = nil })
		for n, want := range map[int]string{8: "error: " + ErrNotFound.Error(), 12: "error: " + ErrNotFound.Error(), 4: "Old:A1", 3: "leaf"} {
			if got := answer(t, rt, flat, getOf(n)); got != want {
				t.Errorf("row %d of an entity that is no tree gave %q, want %q", n, got, want)
			}
		}
		if got, err := onNodes(t, rt, nodes, "t2", "user:u-7", getOf(8)); err != nil || got != "T2-Bin" {
			t.Errorf("the row of the other tenant is %q, %v", got, err)
		}
		// The mark goes: each row is there again, and the row that was in the trash before is still in it.
		e.mark(t, "trashed_at", 8, none)
		if got := answer(t, rt, nodes, childrenBelow(8)); got != "Lost(1,0)" {
			t.Errorf("after the restore the level below Bin is %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC72-T22 The list of the trash holds each row that is in the trash by itself and not below another one, the last one first and then by the key, on the permission of restore alone", func(t *testing.T) {
		e := forest(t)
		// 16 and 17 went at one time with Bin, and a row whose tree is being deleted is in no list.
		e.node(t, "t1", 16, 2, "same")
		e.node(t, "t1", 17, 2, "same2")
		e.node(t, "t1", 18, 0, "Removed")
		for _, n := range []int{16, 17, 18} {
			e.mark(t, "trashed_at", n, day2)
		}
		e.mark(t, "tree_removed_at", 18, day2)
		hidden := ""
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return r.Action.Name == "restore" && keyOf(r.Resource) != hidden }}
		rt := e.runtimeOf(t, port)
		grantsAll(t, port, append(everyNode(), 16, 17, 18)...)
		const want = "Attic:T3A3 Bin:T2 same:T2 same2:T2 thrown:T1a2"
		for _, search := range []bool{false, true} {
			nodes := markedNodes(t, func(s *Spec) { s.Search = search })
			for _, limit := range []int{1, 2, 3, 100} {
				if got := answer(t, rt, nodes, all(limit, trash)); got != want {
					t.Errorf("the trash (search %t), %d a page, is %q, want %q", search, limit, got, want)
				}
			}
		}
		nodes := markedNodes(t, nil)
		hidden = nid(16)
		if got := answer(t, rt, nodes, all(1, trash)); got != strings.Replace(want, "same:T2 ", "", 1) {
			t.Errorf("the trash of a person who may not restore row 16 is %q", got)
		}
		// The permission of a list or of a read gives nothing here.
		port.decide = func(r authz.EvaluationRequest) bool { return r.Action.Name != "restore" }
		if got := answer(t, rt, nodes, all(100, trash)); got != "" {
			t.Errorf("a person who may only read sees %q in the trash", got)
		}
		port.decide = allowAll
		if got, err := onNodes(t, rt, nodes, "t2", "user:u-7", all(100, trash)); err != nil || got != "" {
			t.Errorf("the trash of the other tenant is %q, %v", got, err)
		}
		if got := answer(t, rt, nodes, all(1, func(ctx context.Context, r *Repository[Node], request ListRequest) (ListResult[Node], error) {
			request.Where = []Equal{{Field: "kind", Value: "folder"}}
			return r.Trashed(ctx, request)
		})); got != "Attic:T3A3 Bin:T2" {
			t.Errorf("the folders in the trash are %q", got)
		}
		// A cursor serves only its own list, and the list takes no order.
		_, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, r *Repository[Node]) (struct{}, error) {
			first, err := r.Trashed(ctx, ListRequest{Limit: 1})
			if err != nil {
				return struct{}{}, err
			}
			plain, err := r.List(ctx, ListRequest{Limit: 1})
			if err != nil {
				return struct{}{}, err
			}
			for name, try := range map[string]func() error{
				"the trash in the archive": func() error { _, err := r.Archived(ctx, ListRequest{After: first.Next}); return err },
				"the trash in the list":    func() error { _, err := r.List(ctx, ListRequest{After: first.Next}); return err },
				"the trash in the filtered trash": func() error {
					_, err := r.Trashed(ctx, ListRequest{After: first.Next, Where: []Equal{{Field: "kind", Value: "leaf"}}})
					return err
				},
				"the list in the trash": func() error { _, err := r.Trashed(ctx, ListRequest{After: plain.Next}); return err },
				"the list in the view of the list": func() error {
					_, err := r.With(Trashed).List(ctx, ListRequest{After: plain.Next})
					return err
				},
			} {
				if err := try(); !errors.Is(err, ErrBadCursor) {
					t.Errorf("the cursor of %s gave %v, want ErrBadCursor", name, err)
				}
			}
			if _, err := r.Trashed(ctx, ListRequest{Order: byNoCase}); !errors.Is(err, ErrBadRequest) {
				t.Errorf("an order of the trash gave %v, want ErrBadRequest", err)
			}
			return struct{}{}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
		// The end of the time of a row is that of its own mark, or of the one above it when that ends first.
		for _, c := range []struct {
			marks RowMarks
			want  time.Time
		}{{RowMarks{Trashed: day1}, day1.AddDate(0, 0, 30)}, {RowMarks{TrashedAbove: day2}, day2.AddDate(0, 0, 30)}, {RowMarks{Trashed: day3, TrashedAbove: day2}, day2.AddDate(0, 0, 30)},
			{RowMarks{Trashed: day1, TrashedAbove: day2}, day1.AddDate(0, 0, 30)}, {RowMarks{Archived: day1}, none}} {
			if got, ok := nodes.PurgeTime(c.marks); !got.Equal(c.want) || ok == c.want.IsZero() {
				t.Errorf("the end of %s is %v, %t, want %v", brief(c.marks), got, ok, c.want)
			}
		}
		if at, ok := markedNodes(t, func(s *Spec) { s.Marks.KeepFor = 0 }).PurgeTime(RowMarks{Trashed: day1}); ok || !at.IsZero() {
			t.Errorf("a trash with no time ends at %v", at)
		}
	})

	t.Run("ST-SUP-RP10-LC72-T23 The file of a row in the trash and its versions give the 404 of a missing row, that of an archived row is given, and the view of a download gives both", func(t *testing.T) {
		d := newDownloads(t, 4)
		d.insert(t, "ALTER TABLE app.photos ADD COLUMN trashed_at timestamptz, ADD COLUMN archived_at timestamptz")
		photos, err := NewEntity(Spec{Name: "photo", Schema: "app", Table: "photos", Key: "id", Columns: []string{"id", "name", "content"},
			ResourceType: "photo", ReadPermission: "view", ListPermission: "view", Fields: audit.Fields{"content": audit.PII},
			Types: map[string]ColumnType{"id": ColumnText, "name": ColumnText, "content": ColumnFile},
			Marks: &Marks{Trashed: "trashed_at", Archived: "archived_at", RestorePermission: "restore"}}, d.photos.load)
		if err != nil {
			t.Fatal(err)
		}
		for name, view := range map[string]View{"plain": 0, "export": Trashed | Archived} {
			d.mount(t, name, photos, DownloadSpec[photo]{Personal: true, View: view})
		}
		for _, id := range []string{"live", "bin", "old"} {
			d.put(t, id, "a.jpg", []byte("\xff\xd8\xff"+id))
		}
		d.insert(t, "UPDATE app.photos SET trashed_at = now() WHERE id = 'bin'")
		d.insert(t, "UPDATE app.photos SET archived_at = now() WHERE id = 'old'")
		_, missing, err := d.ask(t, http.MethodGet, "t1", "nowhere", "plain")
		if err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			id, path string
			status   int
		}{{"live", "plain", 200}, {"old", "plain", 200}, {"bin", "plain", 404}, {"live", "plain/versions/1", 200}, {"old", "plain/versions/1", 200}, {"bin", "plain/versions/1", 404},
			{"old", "plain/versions", 200}, {"bin", "plain/versions", 404}, {"nowhere", "plain/versions", 404},
			{"live", "export", 200}, {"old", "export", 200}, {"bin", "export", 200}, {"bin", "export/versions/1", 200}, {"bin", "export/versions", 200}} {
			response, body, err := d.ask(t, http.MethodGet, "t1", c.id, c.path)
			if err != nil || response.StatusCode != c.status {
				t.Errorf("%s of %s gave %v, %v; want %d", c.path, c.id, response, err, c.status)
				continue
			}
			if c.status == 404 && (string(body) != string(missing) || response.Header.Get("Etag") != "") {
				t.Errorf("%s of %s gave %s, want the answer of a missing row %s", c.path, c.id, body, missing)
			}
			if c.status == 200 && !strings.HasSuffix(c.path, "versions") && string(body) != "\xff\xd8\xff"+c.id {
				t.Errorf("%s of %s gave %q", c.path, c.id, body)
			}
		}
		// The read audit of a personal file names the field and the version, and no mark.
		var state string
		if err := d.admin.QueryRow(`SELECT after::text FROM stego.audit_event WHERE operation = 'download' AND resource_id = 'bin' LIMIT 1`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		var fields map[string]any
		if err := json.Unmarshal([]byte(state), &fields); err != nil || len(fields) != 2 || fields["field_id"] == nil || fields["version"] == nil {
			t.Errorf("the audit row holds %s, %v, want the field and the version", state, err)
		}
		d.closed(t, "after the downloads")
	})

	t.Run("ST-SUP-RP10-LC72-T24 A stream drops and counts a row that went to the trash or was deleted after its read, by itself or by a row above it, and sends the others and each row of a view", func(t *testing.T) {
		e := newMarksEnv(t)
		nodes := markedNodes(t, nil)
		for i, name := range []string{"Top", "one", "two", "three", "four"} {
			e.node(t, "t1", i+1, 0, name)
		}
		e.insert(t, "UPDATE app.nodes SET parent_id = $1 WHERE id = $2", nid(1), nid(2))
		e.mark(t, "trashed_at", 5, day1)
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		var sent []string
		dropped, err := RunStream(context.Background(), rt, mustQuery(t, "watch-nodes", nodes), bound(t, "t1", "user:u-7", "watch-nodes"), struct{}{}, nodes,
			func(n Node) error { sent = append(sent, n.Name); return nil },
			func(ctx context.Context, _ struct{}, s *Stream[Node, noProbe]) error {
				repo, err := Repo(s.Handle(), nodes)
				if err != nil {
					return err
				}
				page, err := repo.List(ctx, ListRequest{})
				if err != nil {
					return err
				}
				bin, err := repo.Trashed(ctx, ListRequest{})
				if err != nil {
					return err
				}
				if told(page.Items) != "Top one two three" || told(bin.Items) != "four:T1" {
					return fmt.Errorf("the lists hold %s and %s", told(page.Items), told(bin.Items))
				}
				// Top goes with one below it, two is deleted, and three is archived.
				e.mark(t, "trashed_at", 1, day1)
				e.insert(t, "DELETE FROM app.nodes WHERE tenant_id = 't1' AND id = $1", nid(3))
				e.mark(t, "archived_at", 4, day1)
				for _, v := range append(page.Items, bin.Items...) {
					if err := s.Send(ctx, v); err != nil {
						return err
					}
				}
				return nil
			})
		if err != nil || !slices.Equal(sent, []string{"three", "four"}) || dropped != 3 {
			t.Errorf("the stream sent %v and dropped %d, %v; want three and four, and 3 dropped", sent, dropped, err)
		}
	})
}

func TestMarksArchive(t *testing.T) {
	t.Run("ST-SUP-RP10-LC73-T21 An archived row is given by its ID, its path and its size with its time, and is in no list, count or size but those of an archived row that the request names", func(t *testing.T) {
		e := forest(t)
		nodes := markedNodes(t, nil)
		searched := markedNodes(t, func(s *Spec) { s.Search = true })
		rt := e.runtimeOf(t, grantsAll(t, &fakeDecision{decide: allowAll}, everyNode()...))
		for name, c := range map[string]struct {
			nodes *Entity[Node]
			read  nodeRead
			want  string
		}{
			"an archived row":                            {nodes, getOf(4), "Old:A1"},
			"a row below it":                             {nodes, getOf(6), "paper:a1"},
			"one with both":                              {nodes, getOf(7), "earlier:A2a1"},
			"a live row":                                 {nodes, getOf(2), "Folder"},
			"the path of a row below it":                 {nodes, pathTo(6), "Live Old:A1 Inner:a1 paper:a1"},
			"the path of a live row":                     {nodes, pathTo(3), "Live Folder leaf"},
			"the level below an archived":                {nodes, childrenBelow(4), "earlier:A2a1(0,0) Inner:a1(1,0)"},
			"the level below one below it":               {nodes, childrenBelow(5), "paper:a1(0,0)"},
			"the level below a live row":                 {nodes, childrenBelow(1), "Folder(1,0)"},
			"the top level":                              {nodes, childrenBelow(0), "Live(1,1)"},
			"the size of an archived row":                {nodes, sizeBelow(4), "3 false"},
			"the size of a live row":                     {nodes, sizeBelow(1), "2 false"},
			"the shared rows":                            {nodes, sharedRows, "Folder(1,0) leaf(0,0) Live(1,1)"},
			"the list":                                   {nodes, all(1, list), "Live Folder leaf"},
			"the list below an archived row by a filter": {nodes, all(1, listWhere(Equal{Field: "parent_id", Value: nid(4)})), ""},
			"a prefix search":                            {nodes, all(1, listWhere(Equal{Field: "name", Value: "O", Prefix: true})), ""},
			"the resource search":                        {searched, all(100, list), "Live Folder leaf"},
			"the resource search in an order":            {searched, all(1, list, byNoCase...), "Folder leaf Live"},
			"the top level that counts archived":         {nodes, in(Archived, childrenBelow(0)), "Live(2,2) Shelf:A2(1,0)"},
		} {
			if got := answer(t, rt, c.nodes, c.read); got != c.want {
				t.Errorf("%s gave %q, want %q", name, got, c.want)
			}
		}
		// An archived row counts a child that was archived itself before, as its level lists it.
		e.mark(t, "archived_at", 6, day2)
		if got := answer(t, rt, nodes, childrenBelow(4)) + "|" + answer(t, rt, nodes, childrenBelow(5)) + "|" + answer(t, rt, nodes, sizeBelow(4)); got != "earlier:A2a1(0,0) Inner:a1(1,0)|paper:A2a1(0,0)|3 false" {
			t.Errorf("with a row below it that is archived itself the row gives %q", got)
		}
		e.mark(t, "archived_at", 6, none)
		// A row that was archived before stays so when the mark above it goes, and the others come back.
		e.mark(t, "archived_at", 4, none)
		if got := answer(t, rt, nodes, childrenBelow(4)) + "|" + answer(t, rt, nodes, sizeBelow(4)) + "|" + answer(t, rt, nodes, getOf(7)); got != "Inner(1,0)|2 false|earlier:A2" {
			t.Errorf("after the unarchive the row gives %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC73-T22 The list of the archive holds each row that is archived by itself and not below another one or in the trash, the last one first, on the permission of a list", func(t *testing.T) {
		e := forest(t)
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return r.Action.Name == "list_nodes" }}
		rt := e.runtimeOf(t, port)
		grantsAll(t, port, everyNode()...)
		for _, search := range []bool{false, true} {
			nodes := markedNodes(t, func(s *Spec) { s.Search, s.ListPermission = search, "list_nodes" })
			for _, limit := range []int{1, 100} {
				if got := answer(t, rt, nodes, all(limit, archive)); got != "Shelf:A2 Old:A1" {
					t.Errorf("the archive (search %t), %d a page, is %q", search, limit, got)
				}
			}
			if !search {
				continue
			}
			for _, asked := range port.asked {
				if asked.Action.Name != "list_nodes" {
					t.Errorf("the archive searched the permission %s", asked.Action.Name)
				}
			}
		}
		// An entity with one mark alone has one list alone.
		only := markedNodes(t, func(s *Spec) { s.Marks, s.ListPermission = &Marks{Archived: "archived_at"}, "list_nodes" })
		if got := answer(t, rt, only, all(1, archive)); got != "Attic:A3 Shelf:A2 Old:A1" {
			t.Errorf("the archive of an entity with no trash is %q", got)
		}
		if got := answer(t, rt, only, all(1, trash)); !strings.HasPrefix(got, "error: ") {
			t.Errorf("the trash of an entity with none gave %q, want an error", got)
		}
		if got := answer(t, rt, nodeEntity(t, nil), all(1, archive)); !strings.HasPrefix(got, "error: ") {
			t.Errorf("the archive of an entity with no marks gave %q, want an error", got)
		}
	})
}

func TestMarksView(t *testing.T) {
	t.Run("ST-SUP-RP10-LC75-T21 A view gives in each read the rows that have the marks that it names and no other, each with its marks and decided as before, and the counts of its lists", func(t *testing.T) {
		e := forest(t)
		nodes := markedNodes(t, nil)
		searched := markedNodes(t, func(s *Spec) { s.Search = true })
		port := grantsAll(t, &fakeDecision{decide: allowAll}, everyNode()...)
		rt := e.runtimeOf(t, port)
		const both = Trashed | Archived
		missing := "error: " + ErrNotFound.Error()
		for name, c := range map[string]struct {
			nodes *Entity[Node]
			read  nodeRead
			want  string
		}{
			"the trash by ID":                     {nodes, in(Trashed, getOf(10)), "gone:t2"},
			"the trash by ID in the archive":      {nodes, in(Archived, getOf(10)), missing},
			"a row with both marks":               {nodes, in(Trashed, getOf(12)), "Attic:T3A3"},
			"a row in the trash itself and above": {nodes, in(both, getOf(11)), "before:T1t2"},
			"the path in the trash":               {nodes, in(Trashed, pathTo(10)), "Live Bin:T2 Lost:t2 gone:t2"},
			"the size with the trash":             {nodes, in(Trashed, sizeBelow(1)), "6 false"},
			"the size with the archive":           {nodes, in(Archived, sizeBelow(1)), "6 false"},
			"the size with both":                  {nodes, in(both, sizeBelow(1)), "10 false"},
			"the level below a row in the trash":  {nodes, in(Trashed, childrenBelow(8)), "before:T1t2(0,0) Lost:t2(1,0)"},
			"a level with the trash":              {nodes, in(Trashed, childrenBelow(1)), "Bin:T2(2,1) Folder(1,0)"},
			"a level with both":                   {nodes, in(both, childrenBelow(1)), "Bin:T2(2,1) Folder(1,0) Old:A1(2,1)"},
			"a list with the trash": {nodes, all(2, func(ctx context.Context, r *Repository[Node], q ListRequest) (ListResult[Node], error) {
				return r.With(Trashed).List(ctx, q)
			}), "Live Folder leaf Bin:T2 Lost:t2 gone:t2 before:T1t2"},
			"a list with the archive": {nodes, in(Archived, all(2, list)), "Live Folder leaf Old:A1 Inner:a1 paper:a1 earlier:A2a1 Shelf:A2 kept:a2"},
			"a list with both, one after the other": {nodes, in(Archived, in(Trashed, all(3, list))),
				"Live Folder leaf Old:A1 Inner:a1 paper:a1 earlier:A2a1 Bin:T2 Lost:t2 gone:t2 before:T1t2 Attic:T3A3 Shelf:A2 thrown:T1a2 kept:a2"},
			"a resource search with the trash": {searched, in(Trashed, all(100, list)), "Live Folder leaf Bin:T2 Lost:t2 gone:t2 before:T1t2"},
			"the shared rows with the trash":   {nodes, in(Trashed, sharedRows), "before:T1t2(0,0) Bin:T2(2,1) Folder(1,0) gone:t2(0,0) leaf(0,0) Live(2,2) Lost:t2(1,0)"},
			"a list of a view of nothing":      {nodes, in(0, all(100, list)), "Live Folder leaf"},
		} {
			if got := answer(t, rt, c.nodes, c.read); got != c.want {
				t.Errorf("%s gave %q, want %q", name, got, c.want)
			}
		}
		// The view makes no decision: a row that the person may not read stays hidden.
		port.decide = hiding(10, 12)
		for name, c := range map[string][2]string{"by ID": {answer(t, rt, nodes, in(both, getOf(10))), missing},
			"in a list": {answer(t, rt, nodes, in(both, all(100, listWhere(Equal{Field: "kind", Value: "leaf"})))), "leaf paper:a1 earlier:A2a1 before:T1t2 thrown:T1a2 kept:a2"}} {
			if c[0] != c[1] {
				t.Errorf("a hidden row %s gave %q, want %q", name, c[0], c[1])
			}
		}
		// The view is of the repository that With gives, and the one before it stays plain.
		if got := answer(t, rt, nodes, func(ctx context.Context, r *Repository[Node]) (string, error) {
			_ = r.With(both)
			return getOf(8)(ctx, r)
		}); got != missing {
			t.Errorf("the plain repository gave %q after With", got)
		}
	})

	t.Run("ST-SUP-RP10-LC75-T22 A read of personal data in the trash writes the audit row of a live one, with the fields of the row and no mark", func(t *testing.T) {
		e := forest(t)
		nodes := markedNodes(t, func(s *Spec) { s.Fields = audit.Fields{"name": audit.PII}; s.Prefixed = nil })
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		if got := answer(t, rt, nodes, in(Trashed, getOf(8))) + " " + answer(t, rt, nodes, getOf(1)) + " " + answer(t, rt, nodes, getOf(9)); got != "Bin:T2 Live error: "+ErrNotFound.Error() {
			t.Fatalf("the reads gave %q", got)
		}
		rows, err := e.admin.Query("SELECT right(resource_id, 1), outcome, (SELECT string_agg(k, ' ' ORDER BY k) FROM jsonb_object_keys(after::jsonb) AS k) FROM " + audit.RecordSchema + "." + audit.EventsTable + " WHERE action = 'read' ORDER BY 1")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var id, outcome, fields string
			if err := rows.Scan(&id, &outcome, &fields); err != nil {
				t.Fatal(err)
			}
			got = append(got, id+" "+outcome+" "+fields)
		}
		const fields = " ok created_time id kind name parent_id space_id updated_time"
		if err := rows.Err(); err != nil || !slices.Equal(got, []string{"1" + fields, "8" + fields}) {
			t.Errorf("the audit rows are %q, %v", got, err)
		}
	})
}

// Note is a row of app.notes, a child entity.
type Note struct{ ID, Line string }

func noteSpec() Spec {
	node := ParentMark{Entity: "node", Column: "node_id", Schema: "app", Table: "nodes", Key: "id", Trashed: "trashed_at", Archived: "archived_at",
		Tree: &ParentTree{Parent: "parent_id", Removed: "tree_removed_at"}}
	about := node
	about.Column = "about_id"
	return Spec{Name: "note", Schema: "app", Table: "notes", Key: "id", Columns: []string{"id", "node_id", "about_id", "line"}, ValidID: ValidUUID,
		ParentMarks: []ParentMark{node, about}}
}

func loadNote(r Row) (n Note, err error) {
	if n.ID, err = r.Text("id"); err != nil {
		return n, err
	}
	n.Line, err = r.Text("line")
	return n, err
}

func noteEntity(t *testing.T, change func(*Spec)) *Entity[Note] {
	t.Helper()
	spec := noteSpec()
	if change != nil {
		change(&spec)
	}
	notes, err := NewEntity(spec, loadNote)
	if err != nil {
		t.Fatal(err)
	}
	return notes
}

func TestMarksAbove(t *testing.T) {
	t.Run("ST-SUP-RP10-LC74-T21 A walk goes on above a marked row, gives the nearest mark, sees a mark above the declared depth, ends at a tree that is being deleted, and takes a mark on a circle for each row of it", func(t *testing.T) {
		e := newMarksEnv(t)
		// A line of 12 rows, archived at 1 and 6, and in the trash at 3 for a while.
		for n := 1; n <= 12; n++ {
			e.node(t, "t1", n, n-1, fmt.Sprintf("n%d", n))
		}
		e.mark(t, "archived_at", 1, day1)
		e.mark(t, "archived_at", 6, day2)
		// 21 and 22 are a circle of old data, with 23 below 21 and 24 below 22; 21 is archived.
		e.node(t, "t1", 21, 22, "C21")
		e.node(t, "t1", 22, 21, "C22")
		e.node(t, "t1", 23, 21, "c23")
		e.node(t, "t1", 24, 22, "c24")
		e.mark(t, "archived_at", 21, day3)
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		// The declared depth is 3 now, and the rows are older than that.
		nodes := markedNodes(t, func(s *Spec) { s.Tree.MaxDepth = 3 })
		leaves := in(Archived, all(100, listWhere(Equal{Field: "name", Value: "n1", Prefix: true})))
		check := func(step string, want map[string]string) {
			t.Helper()
			for name, read := range map[string]nodeRead{"5": getOf(5), "6": getOf(6), "12": getOf(12), "list": leaves, "circle": getOf(23), "circle list": in(Archived, all(9, listWhere(Equal{Field: "name", Value: "c", Prefix: true}, Equal{Field: "kind", Value: "leaf"})))} {
				if got := answer(t, rt, nodes, read); got != want[name] {
					t.Errorf("%s: %s gave %q, want %q", step, name, got, want[name])
				}
			}
		}
		missing := "error: " + ErrNotFound.Error()
		check("archived", map[string]string{"5": "n5:a1", "6": "n6:A2a1", "12": "n12:a2", "list": "n1:A1 n10:a2 n11:a2 n12:a2", "circle": "c23:a3", "circle list": "c23:a3 c24:a3"})
		e.mark(t, "trashed_at", 1, day3)
		check("in the trash at the top", map[string]string{"5": missing, "6": missing, "12": missing, "list": "", "circle": "c23:a3", "circle list": "c23:a3 c24:a3"})
		e.mark(t, "trashed_at", 1, none)
		e.mark(t, "tree_removed_at", 3, day3)
		check("removed at 3", map[string]string{"5": missing, "6": missing, "12": missing, "list": "n1:A1", "circle": "c23:a3", "circle list": "c23:a3 c24:a3"})
		if got := answer(t, rt, nodes, in(Trashed|Archived, getOf(5))); got != missing {
			t.Errorf("the view gives %q of a tree that is being deleted", got)
		}
	})

	t.Run("ST-SUP-RP10-LC74-T22 A read by ID takes one statement and each page of a list one more for the rows above, also for a child entity with two parents", func(t *testing.T) {
		e := forest(t)
		e.insert(t, "INSERT INTO app.notes (tenant_id, id, node_id, about_id, line) VALUES ('t1', $1, $2, $3, 'x')", nid(501), nid(3), nid(2))
		port := grantsAll(t, &fakeDecision{decide: allowAll}, everyNode()...)
		plain, searched := markedNodes(t, nil), markedNodes(t, func(s *Spec) { s.Search = true })
		once := func(read nodeRead) func(context.Context, *Repository[Node]) error {
			return func(ctx context.Context, r *Repository[Node]) error { _, err := read(ctx, r); return err }
		}
		for name, c := range map[string]struct {
			nodes            *Entity[Node]
			read             nodeRead
			statements, over int
		}{"Get": {plain, getOf(6), 1, 1}, "Path": {plain, pathTo(6), 1, 1}, "Size": {plain, sizeBelow(4), 2, 2}, "Children": {plain, childrenBelow(4), 3, 1}, "the top level": {plain, childrenBelow(0), 2, 0},
			"List": {plain, all(100, list), 2, 1}, "four pages": {plain, all(1, list), 8, 4}, "Shared": {plain, sharedRows, 5, 1}, "the resource search": {searched, all(100, list), 4, 1},
			"the trash": {plain, all(100, trash), 2, 1}, "the view": {plain, in(Trashed|Archived, all(100, list)), 2, 1}} {
			sent := sentBy(t, e, port, c.nodes, once(c.read))
			over := 0
			for _, s := range sent {
				if strings.Contains(s, "RECURSIVE") {
					over++
				}
			}
			if len(sent) != c.statements || over != c.over {
				t.Errorf("%s sent %d statements, %d of them recursive, want %d and %d:\n%s", name, len(sent), over, c.statements, c.over, strings.Join(sent, "\n"))
			}
		}
		for name, c := range map[string]struct {
			read func(context.Context, *Repository[Note]) error
			want int
		}{"Get": {func(ctx context.Context, r *Repository[Note]) error { _, err := r.Get(ctx, nid(501)); return err }, 1},
			"List": {func(ctx context.Context, r *Repository[Note]) error { _, err := r.List(ctx, ListRequest{}); return err }, 2}} {
			if sent := sentBy(t, e, port, noteEntity(t, nil), c.read); len(sent) != c.want {
				t.Errorf("%s of a child sent %d statements, want %d:\n%s", name, len(sent), c.want, strings.Join(sent, "\n"))
			}
		}
	})

	t.Run("ST-SUP-RP10-LC74-T23 An entity with no marks sends each statement as before marks, byte for byte, as a tree, as a list by search and as a child", func(t *testing.T) {
		e := newTreeEnv(t)
		e.node(t, "t1", 1, 0, "Top")
		e.node(t, "t1", 2, 1, "leaf")
		e.insert(t, "INSERT INTO app.reservations (tenant_id, id, sku) VALUES ('t1', 'r1', 'a')")
		port := grantsAll(t, &fakeDecision{decide: allowAll}, 2)
		var b strings.Builder
		for _, search := range []bool{false, true} {
			nodes := nodeEntity(t, func(s *Spec) { s.Search = search })
			for _, c := range []struct {
				name string
				read nodeRead
			}{{"Get", getOf(2)}, {"Children", func(ctx context.Context, r *Repository[Node]) (string, error) {
				_, err := r.Children(ctx, TreeRequest{Parent: nid(1)})
				return "", err
			}}, {"Path", pathTo(2)}, {"Size", sizeBelow(1)}, {"Shared", func(ctx context.Context, r *Repository[Node]) (string, error) {
				_, err := r.Shared(ctx, TreeRequest{}, []string{"viewer"})
				return "", err
			}}, {"List", all(100, listWhere(Equal{Field: "name", Value: "l", Prefix: true}))}} {
				for _, view := range []View{0, Trashed | Archived} {
					var part strings.Builder
					for _, sent := range sentBy(t, e, port, nodes, func(ctx context.Context, r *Repository[Node]) error { _, err := c.read(ctx, r.With(view)); return err }) {
						fmt.Fprintf(&part, "%s\n", sent)
					}
					// A view of an entity with no marks changes nothing.
					if view == 0 {
						fmt.Fprintf(&b, "-- %s of a tree (search %t)\n%s", c.name, search, part.String())
					} else if !strings.HasSuffix(b.String(), part.String()) {
						t.Errorf("%s with a view sent\n%s", c.name, part.String())
					}
				}
			}
		}
		want, err := os.ReadFile("testdata/statements_before_marks.sql")
		if err != nil {
			t.Fatal(err)
		}
		if b.String() != string(want) {
			t.Errorf("the statements are\n%s\nwant\n%s", b.String(), want)
		}
		// An entity with no resource type and no marked parent.
		flat := reservationEntity(t)
		for name, c := range map[string]struct {
			read func(context.Context, *Repository[Reservation]) error
			want string
		}{"Get": {func(ctx context.Context, r *Repository[Reservation]) error { _, err := r.Get(ctx, "r1"); return err }, "SELECT id, sku FROM app.reservations WHERE tenant_id = $1 AND id = $2"},
			"List": {func(ctx context.Context, r *Repository[Reservation]) error {
				_, err := r.List(ctx, ListRequest{})
				return err
			}, "SELECT id, sku FROM app.reservations WHERE tenant_id = $1 ORDER BY id LIMIT $2"}} {
			if sent := sentBy(t, e, port, flat, c.read); !slices.Equal(sent, []string{c.want}) {
				t.Errorf("%s of a child sent %q, want %q", name, sent, c.want)
			}
		}
	})

	t.Run("ST-SUP-RP10-LC74-T24 A mark of the parent, of a row above it and of each of two parents holds for a row of a child entity, by ID and in each list, and a list that names an archived parent gives its rows", func(t *testing.T) {
		e := forest(t)
		// The note 500+n is on the node n, and 600 is on 3 and about 6, in the archive, and 601 on 3 and about 10, in the trash.
		for _, n := range everyNode() {
			e.insert(t, "INSERT INTO app.notes (tenant_id, id, node_id, line) VALUES ('t1', $1, $2, $3)", nid(500+n), nid(n), fmt.Sprintf("on %d", n))
			e.insert(t, "INSERT INTO app.notes (tenant_id, id, node_id, line) VALUES ('t2', $1, $2, $3)", nid(500+n), nid(n), fmt.Sprintf("t2 on %d", n))
		}
		for n, about := range map[int]int{600: 6, 601: 10} {
			e.insert(t, "INSERT INTO app.notes (tenant_id, id, node_id, about_id, line) VALUES ('t1', $1, $2, $3, $4)", nid(n), nid(3), nid(about), fmt.Sprintf("about %d", about))
		}
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		notes := noteEntity(t, nil)
		ask := func(notes *Entity[Note], tenantID string, read func(context.Context, *Repository[Note]) ([]Loaded[Note], error)) string {
			got, err := Run(context.Background(), rt, mustQuery(t, "notes", notes), bound(t, tenantID, "user:u-7", "notes"), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (string, error) {
					repo, err := Repo(h, notes)
					if err != nil {
						return "", err
					}
					values, err := read(ctx, repo)
					var out []string
					for _, v := range values {
						out = append(out, v.Value().Line)
						if m := brief(v.Marks()); m != "" {
							out[len(out)-1] += ":" + m
						}
					}
					return strings.Join(out, ", "), err
				})
			if err != nil {
				return "error: " + err.Error()
			}
			return got
		}
		get := func(n int, v View) func(context.Context, *Repository[Note]) ([]Loaded[Note], error) {
			return func(ctx context.Context, r *Repository[Note]) ([]Loaded[Note], error) {
				note, err := r.With(v).Get(ctx, nid(n))
				return []Loaded[Note]{note}, err
			}
		}
		listed := func(v View, where ...Equal) func(context.Context, *Repository[Note]) ([]Loaded[Note], error) {
			return func(ctx context.Context, r *Repository[Note]) ([]Loaded[Note], error) {
				var got []Loaded[Note]
				request := ListRequest{Limit: 4, Where: where}
				for {
					page, err := r.With(v).List(ctx, request)
					if err != nil {
						return nil, err
					}
					if got = append(got, page.Items...); !page.More {
						return got, nil
					}
					request.After = page.Next
				}
			}
		}
		on := func(column string, n int) Equal { return Equal{Field: column, Value: nid(n)} }
		missing := "error: " + ErrNotFound.Error()
		link := noteEntity(t, func(s *Spec) {
			// The link of a node of a parent chain reads the node itself, with no decision.
			s.Name, s.Table, s.Columns = "nodeLink", "nodes", []string{"id", "name"}
			s.ParentMarks = s.ParentMarks[:1]
			s.ParentMarks[0].Column = "id"
		})
		linked := func(n int) string {
			_, err := Run(context.Background(), rt, mustQuery(t, "links", link), bound(t, "t1", "user:u-7", "links"), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
					repo, err := Repo(h, link)
					if err == nil {
						_, err = repo.Get(ctx, nid(n))
					}
					return struct{}{}, err
				})
			return fmt.Sprint(err)
		}
		link.load = func(r Row) (Note, error) { return Note{}, nil }
		for _, c := range []struct{ name, got, want string }{
			{"a note on a live row", ask(notes, "t1", get(503, 0)), "on 3"},
			{"a note on an archived row", ask(notes, "t1", get(504, 0)), "on 4:a1"},
			{"a note below an archived row", ask(notes, "t1", get(506, 0)), "on 6:a1"},
			{"a note on a row in the trash", ask(notes, "t1", get(508, 0)), missing},
			{"a note below a row in the trash", ask(notes, "t1", get(510, 0)), missing},
			{"a note on it in the view", ask(notes, "t1", get(510, Trashed)), "on 10:t2"},
			{"a note about an archived row", ask(notes, "t1", get(600, 0)), "about 6:a1"},
			{"a note about a row in the trash", ask(notes, "t1", get(601, 0)), missing},
			{"a missing note", ask(notes, "t1", get(999, 0)), missing},
			{"the note of the other tenant", ask(notes, "t2", get(508, 0)), "t2 on 8"},
			{"the list", ask(notes, "t1", listed(0)), "on 1, on 2, on 3"},
			{"the list with the archive", ask(notes, "t1", listed(Archived)), "on 1, on 2, on 3, on 4:a1, on 5:a1, on 6:a1, on 7:a2, on 13:a2, on 15:a2, about 6:a1"},
			{"the list with the trash", ask(notes, "t1", listed(Trashed)), "on 1, on 2, on 3, on 8:t2, on 9:t2, on 10:t2, on 11:t1, about 10:t2"},
			{"the notes of a live row", ask(notes, "t1", listed(0, on("node_id", 3))), "on 3"},
			{"the notes of an archived row", ask(notes, "t1", listed(0, on("node_id", 6))), "on 6:a1"},
			{"the notes of a row in the trash", ask(notes, "t1", listed(0, on("node_id", 10))), ""},
			{"the notes about an archived row", ask(notes, "t1", listed(0, on("about_id", 6))), "about 6:a1"},
			{"the notes about a row in the trash", ask(notes, "t1", listed(0, on("about_id", 10))), ""},
			{"the link of an archived row", linked(6), "<nil>"},
			{"the link of a row below the trash", linked(10), ErrNotFound.Error()},
			{"the link of a row in the trash", linked(8), ErrNotFound.Error()},
		} {
			if c.got != c.want {
				t.Errorf("%s gave %q, want %q", c.name, c.got, c.want)
			}
		}
		// A parent that is no tree has its own mark alone.
		alone := noteEntity(t, func(s *Spec) {
			s.ParentMarks = s.ParentMarks[:1]
			s.ParentMarks[0].Tree = nil
			s.ParentMarks[0].Archived = ""
		})
		if got := ask(alone, "t1", get(508, 0)) + "|" + ask(alone, "t1", get(510, 0)) + "|" + ask(alone, "t1", listed(0, on("node_id", 8))) + "|" + ask(alone, "t1", listed(0, on("node_id", 4))); got != missing+"|on 10||on 4" {
			t.Errorf("the notes of a parent that is no tree gave %q", got)
		}
	})

	t.Run("ST-SUP-RP10-LC74-T25 With 1,000 rows a page and none marked, the statements for the marks read each row above once by its key and no whole table", func(t *testing.T) {
		e := newMarksEnv(t)
		// 1,000 leaves in 100 folders on five levels, among 20,000 further rows of the tenant.
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT 't1', ('0000000c-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, $1::uuid,
			CASE WHEN g > 20 THEN ('0000000c-0000-7000-8000-' || lpad((g - 20)::text, 12, '0'))::uuid END, 'folder', 'F' || g FROM generate_series(1, 100) AS g`, space)
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT 't1', ('0000000e-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, $1::uuid,
			('0000000c-0000-7000-8000-' || lpad((1 + g % 100)::text, 12, '0'))::uuid, 'leaf', 'leaf-' || g FROM generate_series(1, 21000) AS g`, space)
		e.insert(t, "ANALYZE app.nodes")
		keys := make([]string, 100)
		for i := range keys {
			keys[i] = nid(i + 1)
		}
		plain, marked := nodeEntity(t, nil), markedNodes(t, nil)
		tn := mustTenant(t, "t1")
		byID, args := marked.e.byID(marked.e.selectList, "0000000e-0000-7000-8000-000000000001", 0, true)
		first, _ := marked.e.keyStatements(func() string { filter, _ := marked.e.filterSQL(marked.e.unseen(0), nil, 2); return filter }(), 2, 0)
		trashed, trashArgs := marked.e.orderedStatement([]OrderBy{{Field: "trashed_at", Descending: true, mark: Trashed}}, true, []any{day1}, nid(1), 100, []Equal{{Field: "trashed_at", set: true}}, nil, 0)
		for name, c := range map[string]struct {
			statement string
			args      []any
			index     string
		}{"the walk of a page": {marked.e.aboveAllStatement(), []any{"t1", keys}, "nodes_pkey"}, "the walk before marks": {plain.e.aboveAllStatement(), []any{"t1", keys}, "nodes_pkey"},
			"a read by ID": {byID, append([]any{"t1"}, args...), "nodes_pkey"}, "a page": {first, []any{"t1", 1000}, "nodes_pkey"},
			"the trash": {trashed, append([]any{"t1"}, trashArgs...), "nodes_trashed"}} {
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				plan := explain(t, e.db, tn, mode, c.statement, c.args)
				if strings.Contains(plan, "Seq Scan") || !strings.Contains(plan, c.index) {
					t.Errorf("%s (%s) has the plan\n%s\nwant the index %s and no read of the whole table", name, mode, plan, c.index)
				}
			}
		}
	})

	t.Run("ST-SUP-RP10-LC74-T26 Marks and marks of a parent that the statements cannot serve are refused at the declaration", func(t *testing.T) {
		load := func(Row) (Node, error) { return Node{}, nil }
		good := func() Spec {
			spec := nodeSpec()
			spec.Marks = &Marks{Trashed: "trashed_at", Archived: "archived_at", RestorePermission: "restore", KeepFor: 24 * time.Hour}
			return spec
		}
		if _, err := NewEntity(good(), load); err != nil {
			t.Fatal(err)
		}
		if _, err := NewEntity(noteSpec(), loadNote); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*Spec){
			"no mark":                               func(s *Spec) { s.Marks = &Marks{} },
			"no resource type":                      func(s *Spec) { s.ResourceType, s.Tree = "", nil },
			"a trash that is a field":               func(s *Spec) { s.Marks.Trashed = "updated_time" },
			"a trash that is SQL":                   func(s *Spec) { s.Marks.Trashed = "x IS NULL OR y" },
			"an archive that is the trash":          func(s *Spec) { s.Marks.Archived = "trashed_at" },
			"an archive that is the removed column": func(s *Spec) { s.Marks.Archived = "tree_removed_at" },
			"an archive that is the tenant":         func(s *Spec) { s.Marks.Archived = "tenant_id" },
			"an archive that is the token":          func(s *Spec) { s.Marks.Archived = "authz_token" },
			"no permission of restore":              func(s *Spec) { s.Marks.RestorePermission = "" },
			"a permission that is no name":          func(s *Spec) { s.Marks.RestorePermission = "restore it" },
			"a restore with no trash":               func(s *Spec) { s.Marks.Trashed, s.Marks.KeepFor = "", 0 },
			"a time with no trash":                  func(s *Spec) { s.Marks.Trashed, s.Marks.RestorePermission = "", "" },
			"a time of an hour":                     func(s *Spec) { s.Marks.KeepFor = time.Hour },
			"a time below zero":                     func(s *Spec) { s.Marks.KeepFor = -24 * time.Hour },
			"a time of 366 days":                    func(s *Spec) { s.Marks.KeepFor = 366 * 24 * time.Hour },
			"the marks of a parent too":             func(s *Spec) { s.ParentMarks = noteSpec().ParentMarks[:1] },
		} {
			spec := good()
			change(&spec)
			if _, err := NewEntity(spec, load); err == nil {
				t.Errorf("marks with %s were taken", name)
			}
		}
		for name, change := range map[string]func(*Spec, *ParentMark){
			"a resource type": func(s *Spec, _ *ParentMark) {
				s.ResourceType, s.ReadPermission, s.ListPermission = "note", "view", "view"
			},
			"no name":                          func(_ *Spec, p *ParentMark) { p.Entity = "" },
			"no table":                         func(_ *Spec, p *ParentMark) { p.Table = "" },
			"a table that is SQL":              func(_ *Spec, p *ParentMark) { p.Table = "nodes, app.orders" },
			"a schema that is SQL":             func(_ *Spec, p *ParentMark) { p.Schema = "a b" },
			"no key":                           func(_ *Spec, p *ParentMark) { p.Key = "" },
			"no mark":                          func(_ *Spec, p *ParentMark) { p.Trashed, p.Archived = "", "" },
			"one column for both":              func(_ *Spec, p *ParentMark) { p.Archived = p.Trashed },
			"a mark that is SQL":               func(_ *Spec, p *ParentMark) { p.Trashed = "x IS NULL OR y" },
			"a reference that is no column":    func(_ *Spec, p *ParentMark) { p.Column = "order_id" },
			"a reference that is there twice":  func(_ *Spec, p *ParentMark) { p.Column = "about_id" },
			"a reference that is no text":      func(s *Spec, _ *ParentMark) { s.Types = map[string]ColumnType{"node_id": ColumnInt} },
			"a tree with no parent":            func(_ *Spec, p *ParentMark) { p.Tree.Parent = "" },
			"a tree with no removed column":    func(_ *Spec, p *ParentMark) { p.Tree.Removed = "" },
			"a tree that is removed by a mark": func(_ *Spec, p *ParentMark) { p.Tree.Removed = p.Trashed },
		} {
			spec := noteSpec()
			change(&spec, &spec.ParentMarks[0])
			if _, err := NewEntity(spec, loadNote); err == nil {
				t.Errorf("marks of a parent with %s were taken", name)
			}
		}
		// The declaration keeps its own marks.
		spec := good()
		nodes, err := NewEntity(spec, load)
		if err != nil {
			t.Fatal(err)
		}
		if spec.Marks.Trashed = "gone"; nodes.e.spec.Marks.Trashed != "trashed_at" {
			t.Error("a change of the marks after NewEntity reached the entity")
		}
	})
}

// sentBy gives the text of each statement that read sends on the repository of the entity, but the read of the floor.
func sentBy[T any](t *testing.T, e *env, port authz.Decision, entity *Entity[T], read func(ctx context.Context, repo *Repository[T]) error) []string {
	t.Helper()
	ctx, rec := context.Background(), &statements{}
	tx, err := tenant.Begin(ctx, e.traced(t, rec), mustTenant(t, "t1"), &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	h, err := bind(ctx, e.runtimeOf(t, port), tx, mustTenant(t, "t1"), mustPrincipal(t, "user:u-7"), mustQuery(t, "reads", entity), noProbe{})
	if err != nil {
		t.Fatal(err)
	}
	repo, err := Repo(h, entity)
	if err != nil {
		t.Fatal(err)
	}
	before := len(rec.all())
	if err := read(ctx, repo); err != nil {
		t.Fatal(err)
	}
	var sent []string
	for _, s := range rec.all()[before:] {
		if s.sql != `SELECT token FROM "authz".authz_floor WHERE only_row` {
			sent = append(sent, s.sql)
		}
	}
	return sent
}

// TestMarksGuest proves that the lists of the marked rows tell a guest no more than the other lists do.
func TestMarksGuest(t *testing.T) {
	t.Run("ST-SUP-RP11-LC31-T20 The lists of the trash and of the archive of a guest read only the rows that they may see, so their pages do not tell how many others the tenant has, and fail with no search", func(t *testing.T) {
		e := newMarksEnv(t)
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, name, kind, trashed_at, archived_at) SELECT 't1', gen_random_uuid(), gen_random_uuid(), 'hidden', 'file',
			CASE WHEN g % 2 = 0 THEN now() END, CASE WHEN g % 2 = 1 THEN now() END FROM generate_series(1, 3000) AS g`)
		for n, column := range map[int]string{1: "trashed_at", 2: "archived_at"} {
			e.insert(t, "INSERT INTO app.nodes (tenant_id, id, space_id, name, kind, "+column+") VALUES ('t1', $1, gen_random_uuid(), 'mine', 'file', now() - interval '1 day')", nid(n))
		}
		port := &fakeDecision{decide: func(r authz.EvaluationRequest) bool {
			return keyOf(r.Resource) == nid(1) || keyOf(r.Resource) == nid(2)
		}}
		nodes := markedNodes(t, nil)
		pages := func(subject string, read func(context.Context, *Repository[Node], ListRequest) (ListResult[Node], error)) (rows, calls int, err error) {
			_, err = onNodes(t, e.runtimeOf(t, port), nodes, "t1", subject, func(ctx context.Context, r *Repository[Node]) (string, error) {
				var request ListRequest
				for more := true; more && calls < 40; calls++ {
					page, err := read(ctx, r, request)
					if err != nil {
						return "", err
					}
					rows, more, request.After = rows+len(page.Items), page.More, page.Next
				}
				return "", nil
			})
			return rows, calls, err
		}
		for name, read := range map[string]func(context.Context, *Repository[Node], ListRequest) (ListResult[Node], error){"trash": trash, "archive": archive} {
			port.search = nil
			if _, calls, err := pages("user:g-1", read); err != nil || calls < 2 {
				t.Errorf("the %s gives a member with no search %d pages and %v, want more than one, so the test has enough rows", name, calls, err)
			}
			if _, _, err := pages("guest:g-1", read); !errors.Is(err, authz.ErrNoSearch) {
				t.Errorf("the %s gives a guest with no search %v, want the refusal of a list of a guest", name, err)
			}
			grantsAll(t, port, 1, 2)
			if rows, calls, err := pages("guest:g-1", read); rows != 1 || calls != 1 || err != nil {
				t.Errorf("the %s gives a guest %d rows in %d pages and %v, want the one row in one page", name, rows, calls, err)
			}
		}
	})
}
