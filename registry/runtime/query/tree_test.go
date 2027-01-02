package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestTreeStatements(t *testing.T) {
	t.Run("ST-SUP-RP11-LC26-T01 An entity that is no tree runs each statement of a read and of a list as before trees, byte for byte", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o1', 1), ('t1', 'o2', 2), ('t1', 'o3', 3)")
		found := func(authz.SearchRequest) authz.SearchResult {
			return authz.SearchResult{Resources: []authz.Resource{resourceIn(t, "t1", "order", "o1"), resourceIn(t, "t1", "order", "o2")}}
		}
		where := []Equal{{Field: "total", Value: int64(2)}}
		byTotal := []OrderBy{{Field: "total", Descending: true}}
		for name, c := range map[string]struct {
			search bool
			read   func(ctx context.Context, repo *Repository[Order]) error
			want   []string
		}{
			"a read": {read: func(ctx context.Context, repo *Repository[Order]) error { _, err := repo.Get(ctx, "o1"); return err },
				want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND id = $2"}},
			"a list by key": {read: func(ctx context.Context, repo *Repository[Order]) error {
				page, err := repo.List(ctx, ListRequest{Limit: 1})
				if err == nil {
					_, err = repo.List(ctx, ListRequest{Limit: 1, After: page.Next})
				}
				return err
			}, want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 ORDER BY id LIMIT $2",
				"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND id > $2 ORDER BY id LIMIT $3"}},
			"a filtered list in an order": {read: func(ctx context.Context, repo *Repository[Order]) error {
				page, err := repo.List(ctx, ListRequest{Limit: 1, Where: where, Order: byTotal})
				if err == nil {
					_, err = repo.List(ctx, ListRequest{Limit: 1, Where: where, Order: byTotal, After: page.Next})
				}
				return err
			}, want: []string{"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND total = $2 ORDER BY total DESC NULLS LAST, id ASC LIMIT $3",
				"SELECT id, total, authz_token FROM app.orders WHERE tenant_id = $1 AND total = $4 AND (((total IS NULL OR total < $2)) OR (total = $2 AND id > $3)) ORDER BY total DESC NULLS LAST, id ASC LIMIT $5"}},
			"a list by resource search": {search: true, read: func(ctx context.Context, repo *Repository[Order]) error {
				_, err := repo.List(ctx, ListRequest{Where: where})
				return err
			}, want: []string{"DECLARE stego_searched_list_1 NO SCROLL CURSOR FOR WITH v AS MATERIALIZED (SELECT * FROM app.orders WHERE tenant_id = $1 AND id = ANY($3)) SELECT id, total, authz_token FROM v WHERE true AND total = $2 ORDER BY id ASC",
				"FETCH FORWARD 100 FROM stego_searched_list_1", "CLOSE stego_searched_list_1"}},
			"an ordered list by resource search": {search: true, read: func(ctx context.Context, repo *Repository[Order]) error {
				_, err := repo.List(ctx, ListRequest{Order: byTotal})
				return err
			}, want: []string{"DECLARE stego_searched_list_1 NO SCROLL CURSOR FOR WITH v AS MATERIALIZED (SELECT * FROM app.orders WHERE tenant_id = $1 AND id = ANY($2)) SELECT id, total, authz_token FROM v WHERE true ORDER BY total DESC NULLS LAST, id ASC",
				"FETCH FORWARD 100 FROM stego_searched_list_1", "CLOSE stego_searched_list_1"}},
		} {
			rt := e.runtimeOf(t, &fakeDecision{decide: allowAll, search: found})
			rec := &statements{}
			tx, err := tenant.Begin(context.Background(), e.traced(t, rec), mustTenant(t, "t1"), &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			orders := orderEntity(t, c.search)
			h, err := bind(context.Background(), rt, tx, mustTenant(t, "t1"), mustPrincipal(t, "user:u-7"), mustQuery(t, "orders", orders), noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, orders)
			if err != nil {
				t.Fatal(err)
			}
			before := len(rec.all())
			err = c.read(context.Background(), repo)
			var got []string
			for _, s := range rec.all()[before:] {
				if s.sql != `SELECT token FROM "authz".authz_floor WHERE only_row` {
					got = append(got, s.sql)
				}
			}
			_ = tx.Rollback()
			if err != nil || !slices.Equal(got, c.want) {
				t.Errorf("%s gave %v and the statements\n%q\nwant\n%q", name, err, got, c.want)
			}
		}
	})
}

// Node is a row of app.nodes, the tree of the tests: a row is in a space, below another row of it or none.
type Node struct {
	ID, Space, Parent, Kind, Name string
	Created, Updated              time.Time
}

// nodeSpec is the Spec of the nodes as the generator gives it for a tree with a uuid key and search indexes.
func nodeSpec() Spec {
	return Spec{Name: "node", Schema: "app", Table: "nodes", Key: "id", ResourceType: "node", ReadPermission: "view", ListPermission: "view",
		Columns: []string{"id", "space_id", "parent_id", "kind", "name", "created_time", "updated_time"},
		Types: map[string]ColumnType{"id": ColumnText, "space_id": ColumnText, "parent_id": ColumnText, "kind": ColumnText, "name": ColumnText,
			"created_time": ColumnTime, "updated_time": ColumnTime},
		Prefixed: []string{"name"}, CodePoint: true, Collated: []string{"kind", "name"}, ValidID: ValidUUID,
		Tree: &Tree{Parent: "parent_id", Removed: "tree_removed_at", MaxDepth: 10, MaxRows: 100, CountBy: "kind", Counts: true,
			Permissions: []string{"view", "edit"}, Relations: []string{"viewer", "editor"}}}
}

func nodeEntity(t *testing.T, change func(*Spec)) *Entity[Node] {
	t.Helper()
	spec := nodeSpec()
	if change != nil {
		change(&spec)
	}
	e, err := NewEntity(spec, func(r Row) (Node, error) {
		var n Node
		var err error
		for column, text := range map[string]*string{"id": &n.ID, "space_id": &n.Space, "parent_id": &n.Parent, "kind": &n.Kind, "name": &n.Name} {
			if *text, err = r.Text(column); err != nil {
				return n, err
			}
		}
		if n.Created, err = r.Time("created_time"); err != nil {
			return n, err
		}
		n.Updated, err = r.Time("updated_time")
		return n, err
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// newTreeEnv is an env with the table app.nodes, which has no foreign key, so a test can write a circle.
func newTreeEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	for _, statement := range []string{
		`CREATE TABLE app.nodes (tenant_id text NOT NULL, id uuid NOT NULL, space_id uuid NOT NULL, parent_id uuid, kind text NOT NULL, name character varying(255) NOT NULL,
			created_time timestamptz NOT NULL DEFAULT now(), updated_time timestamptz NOT NULL DEFAULT now(), tree_removed_at timestamptz,
			authz_token text NOT NULL DEFAULT '', name_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(name)) STORED, PRIMARY KEY (tenant_id, id))`,
		`CREATE INDEX nodes_parent ON app.nodes (tenant_id, parent_id)`,
		`CREATE INDEX nodes_name_prefix ON app.nodes (tenant_id, name_lower)`,
		`ALTER TABLE app.nodes ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE app.nodes FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY nodes_tenant ON app.nodes USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))`,
		`GRANT SELECT ON app.nodes TO ` + e.runtime,
	} {
		e.insert(t, statement)
	}
	return e
}

// nid is the key of the node n, and space the key of the space of each node that a test names no space for.
func nid(n int) string { return fmt.Sprintf("0000000c-0000-7000-8000-%012d", n) }

const space = "0000000d-0000-7000-8000-000000000001"

// node writes the row n of the tenant below the row parent, or below none for 0. A name that starts with an
// upper-case letter is a folder.
func (e *env) node(t *testing.T, tenantID string, n, parent int, name string) {
	t.Helper()
	kind, above := "leaf", any(nil)
	if strings.ToLower(name[:1]) != name[:1] {
		kind = "folder"
	}
	if parent != 0 {
		above = nid(parent)
	}
	e.insert(t, "INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) VALUES ($1, $2, $3, $4, $5, $6)", tenantID, nid(n), space, above, kind, name)
}

// onNodes runs read on the repository of nodes as one query of the user of the tenant, and gives its result and its
// own error.
func onNodes[R any](t *testing.T, rt *Runtime, nodes *Entity[Node], tenantID, subject string, read func(context.Context, *Repository[Node]) (R, error)) (R, error) {
	t.Helper()
	var got R
	var readErr error
	_, err := Run(context.Background(), rt, mustQuery(t, "nodes", nodes), bound(t, tenantID, subject, "nodes"), struct{}{},
		func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (struct{}, error) {
			repo, err := Repo(h, nodes)
			if err != nil {
				return struct{}{}, err
			}
			got, readErr = read(ctx, repo)
			return struct{}{}, readErr
		})
	if err != nil && readErr == nil {
		t.Fatal(err)
	}
	return got, readErr
}

// childrenOf reads every page of the children of the row, limit rows a page, and gives the names in order.
func childrenOf(t *testing.T, rt *Runtime, nodes *Entity[Node], tenantID, subject string, request TreeRequest) ([]string, error) {
	t.Helper()
	return namesOf(t, func(after Cursor) (TreePage[Node], error) {
		request.After = after
		return onNodes(t, rt, nodes, tenantID, subject, func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
			return repo.Children(ctx, request)
		})
	})
}

func namesOf(t *testing.T, read func(after Cursor) (TreePage[Node], error)) ([]string, error) {
	t.Helper()
	names, after := []string{}, Cursor{}
	for range 200 {
		page, err := read(after)
		if err != nil {
			return nil, err
		}
		for _, item := range page.Items {
			names = append(names, item.Value.Value().Name)
		}
		if !page.More {
			return names, nil
		}
		after = page.Next
	}
	t.Fatal("the pages do not end")
	return nil, nil
}

func pathOf(t *testing.T, rt *Runtime, nodes *Entity[Node], tenantID, subject, id string) ([]string, error) {
	t.Helper()
	return onNodes(t, rt, nodes, tenantID, subject, func(ctx context.Context, repo *Repository[Node]) ([]string, error) {
		path, err := repo.Path(ctx, id)
		var names []string
		for _, row := range path {
			names = append(names, row.Value().Name)
		}
		return names, err
	})
}

func sizeOf(t *testing.T, rt *Runtime, nodes *Entity[Node], id string) (Count, error) {
	t.Helper()
	return onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (Count, error) { return repo.Size(ctx, id) })
}

// hiding allows every row but the hidden ones.
func hiding(hidden ...int) func(authz.EvaluationRequest) bool {
	return func(r authz.EvaluationRequest) bool {
		return !slices.ContainsFunc(hidden, func(n int) bool { return keyOf(r.Resource) == nid(n) })
	}
}

// relate writes the relationship of the node of the tenant to SpiceDB; subject is type:id, or type:id#relation.
func (s *spiceEnv) relate(t *testing.T, tenantID string, n int, relation, subject string) {
	t.Helper()
	kind, id, _ := strings.Cut(subject, ":")
	id, of, _ := strings.Cut(id, "#")
	if _, err := s.perms.WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{
		Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
		Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "node", ObjectId: resourceIn(t, tenantID, "node", nid(n)).ID}, Relation: relation,
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: kind, ObjectId: id}, OptionalRelation: of}},
	}}}); err != nil {
		t.Fatal(err)
	}
}

func TestTreeSpiceDB(t *testing.T) {
	// The tree of tenant t1, in one space that olivia owns:
	//	1 Alpha > 2 Beta > 3 Gamma > 4 delta, 5 Epsilon > 6 zeta
	//	                 > 7 eta
	//	8 Theta
	// Vera views Gamma alone, and Ed edits Beta. Tenant t2 has the same keys, where vera views each row.
	spice := startSpiceDB(t)
	e := newTreeEnv(t)
	nodes := nodeEntity(t, nil)
	rows := []struct {
		n, parent int
		name      string
	}{{1, 0, "Alpha"}, {2, 1, "Beta"}, {3, 2, "Gamma"}, {4, 3, "delta"}, {5, 3, "Epsilon"}, {6, 5, "zeta"}, {7, 2, "eta"}, {8, 0, "Theta"}}
	for _, row := range rows {
		e.node(t, "t1", row.n, row.parent, row.name)
		e.node(t, "t2", row.n, row.parent, "T2-"+row.name)
		spice.relate(t, "t1", row.n, "space", "space:s-1")
		spice.relate(t, "t2", row.n, "viewer", "user:vera")
		if row.parent != 0 {
			spice.relate(t, "t1", row.n, "parent", "node:"+resourceIn(t, "t1", "node", nid(row.parent)).ID)
		}
	}
	if _, err := spice.perms.WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{
		{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "space", ObjectId: "s-1"},
			Relation: "owner", Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: "olivia"}}}},
		{Operation: v1.RelationshipUpdate_OPERATION_TOUCH, Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "group", ObjectId: "g-1"},
			Relation: "member", Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: "vera"}}}},
	}}); err != nil {
		t.Fatal(err)
	}
	spice.relate(t, "t1", 3, "viewer", "user:vera")
	spice.relate(t, "t1", 2, "editor", "user:ed")
	rt := e.runtimeOf(t, spice.provider)
	byName := []OrderBy{{Field: "name"}}

	t.Run("ST-SUP-RP11-LC26-T02 A person sees one level of a tree below a row that they may read, and a person with a grant deep in the tree sees nothing above it", func(t *testing.T) {
		for _, c := range []struct {
			tenant, user string
			parent       int
			want         []string
			err          error
		}{
			{"t1", "olivia", 0, []string{"Alpha", "Theta"}, nil},
			{"t1", "olivia", 1, []string{"Beta"}, nil},
			{"t1", "olivia", 2, []string{"Gamma", "eta"}, nil},
			{"t1", "olivia", 8, []string{}, nil},
			{"t1", "vera", 0, []string{}, nil},
			{"t1", "vera", 1, nil, ErrNotFound},
			{"t1", "vera", 2, nil, ErrNotFound},
			{"t1", "vera", 3, []string{"Epsilon", "delta"}, nil},
			{"t1", "vera", 5, []string{"zeta"}, nil},
			{"t1", "vera", 8, nil, ErrNotFound},
			{"t1", "vera", 99, nil, ErrNotFound},
			{"t1", "ed", 0, []string{}, nil},
			{"t1", "ed", 2, []string{"Gamma", "eta"}, nil},
			// The same keys in the other tenant are other rows with other grants.
			{"t2", "vera", 0, []string{"T2-Alpha", "T2-Theta"}, nil},
			{"t2", "vera", 1, []string{"T2-Beta"}, nil},
			{"t2", "olivia", 1, nil, ErrNotFound},
		} {
			request := TreeRequest{ListRequest: ListRequest{Order: byName}}
			if c.parent != 0 {
				request.Parent = nid(c.parent)
			}
			got, err := childrenOf(t, rt, nodes, c.tenant, "user:"+c.user, request)
			if !errors.Is(err, c.err) || !slices.Equal(got, c.want) {
				t.Errorf("%s in %s below %d sees %v, %v; want %v, %v", c.user, c.tenant, c.parent, got, err, c.want, c.err)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC26-T03 A path is the unbroken run of rows from the row upwards that the person may read, the top one first", func(t *testing.T) {
		for _, c := range []struct {
			tenant, user string
			n            int
			want         []string
			err          error
		}{
			{"t1", "olivia", 6, []string{"Alpha", "Beta", "Gamma", "Epsilon", "zeta"}, nil},
			{"t1", "olivia", 1, []string{"Alpha"}, nil},
			{"t1", "vera", 6, []string{"Gamma", "Epsilon", "zeta"}, nil},
			{"t1", "vera", 3, []string{"Gamma"}, nil},
			{"t1", "vera", 2, nil, ErrNotFound},
			{"t1", "vera", 99, nil, ErrNotFound},
			{"t2", "vera", 4, []string{"T2-Alpha", "T2-Beta", "T2-Gamma", "T2-delta"}, nil},
			{"t2", "olivia", 4, nil, ErrNotFound},
		} {
			got, err := pathOf(t, rt, nodes, c.tenant, "user:"+c.user, nid(c.n))
			if !errors.Is(err, c.err) || !slices.Equal(got, c.want) {
				t.Errorf("the path of %d for %s in %s is %v, %v; want %v, %v", c.n, c.user, c.tenant, got, err, c.want, c.err)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC26-T04 The shared rows are the rows with a direct grant of the person that they may read, each once, and none that a group, a row above or another tenant gives", func(t *testing.T) {
		// Vera also edits Gamma, and views zeta; a group of hers views Theta.
		spice.relate(t, "t1", 3, "editor", "user:vera")
		spice.relate(t, "t1", 6, "viewer", "user:vera")
		spice.relate(t, "t1", 8, "viewer", "group:g-1#member")
		e.insert(t, "UPDATE app.nodes SET updated_time = '2026-01-02' WHERE tenant_id = 't1' AND id = $1", nid(3))
		e.insert(t, "UPDATE app.nodes SET updated_time = '2026-01-03' WHERE tenant_id = 't1' AND id = $1", nid(6))
		for _, c := range []struct {
			tenant, user string
			relations    []string
			request      ListRequest
			want         []string
		}{
			{"t1", "vera", []string{"viewer", "editor"}, ListRequest{Limit: 1}, []string{"zeta", "Gamma"}},
			{"t1", "vera", []string{"editor", "viewer"}, ListRequest{Order: byName}, []string{"Gamma", "zeta"}},
			{"t1", "vera", []string{"editor"}, ListRequest{}, []string{"Gamma"}},
			{"t1", "vera", []string{"viewer", "editor"}, ListRequest{Where: []Equal{{Field: "kind", Value: "leaf"}}}, []string{"zeta"}},
			{"t1", "ed", []string{"viewer", "editor"}, ListRequest{}, []string{"Beta"}},
			{"t1", "olivia", []string{"viewer", "editor"}, ListRequest{}, []string{}},
			{"t2", "vera", []string{"editor"}, ListRequest{}, []string{}},
		} {
			got, err := namesOf(t, func(after Cursor) (TreePage[Node], error) {
				c.request.After = after
				return onNodes(t, rt, nodes, c.tenant, "user:"+c.user, func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
					return repo.Shared(ctx, TreeRequest{ListRequest: c.request}, c.relations)
				})
			})
			if err != nil || !slices.Equal(got, c.want) {
				t.Errorf("the rows that %s of %s holds as %v are %v, %v; want %v", c.user, c.tenant, c.relations, got, err, c.want)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC27-T04 Each row of a page has the decision of each permission that the request names, of its own row", func(t *testing.T) {
		can := func(user string, parent int) map[string]map[string]bool {
			page, err := onNodes(t, rt, nodes, "t1", "user:"+user, func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
				return repo.Children(ctx, TreeRequest{Parent: nid(parent), Can: []string{"edit", "view"}})
			})
			if err != nil {
				t.Fatal(err)
			}
			got := map[string]map[string]bool{}
			for _, item := range page.Items {
				got[item.Value.Value().Name] = item.Can
			}
			return got
		}
		// Ed edits Beta and so all below it; olivia only views; a grant to olivia on eta reaches eta alone.
		spice.relate(t, "t1", 7, "editor", "user:olivia")
		if got := can("ed", 2); len(got) != 2 || !got["Gamma"]["edit"] || !got["eta"]["edit"] {
			t.Errorf("ed can %v, want edit on both rows", got)
		}
		if got := can("olivia", 2); len(got) != 2 || got["Gamma"]["edit"] || !got["eta"]["edit"] || !got["Gamma"]["view"] || len(got["eta"]) != 2 {
			t.Errorf("olivia can %v, want edit on eta alone and view on both", got)
		}
	})
}

func TestTreeRead(t *testing.T) {
	folder := func(n int) TreeRequest {
		return TreeRequest{Parent: nid(n), ListRequest: ListRequest{Order: []OrderBy{{Field: "name"}}}}
	}

	t.Run("ST-SUP-RP11-LC26-T05 A page below a row is two provider requests, a missing, a hidden and a marked parent give the same answer for the same one request, and a path is one request", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		e.node(t, "t1", 1, 0, "Top")
		e.node(t, "t1", 2, 1, "Hidden")
		e.node(t, "t1", 3, 2, "Low")
		for i := range 150 {
			e.node(t, "t1", 10+i, 1, fmt.Sprintf("leaf-%03d", i))
		}
		e.node(t, "t1", 200, 0, "Marked")
		e.node(t, "t1", 201, 200, "Below")
		e.insert(t, "UPDATE app.nodes SET tree_removed_at = now() WHERE id = $1", nid(200))
		port := &fakeDecision{decide: hiding(2)}
		rt := e.runtimeOf(t, port)
		requests := func(read func() error) (int, error) {
			before := port.requests()
			err := read()
			return port.requests() - before, err
		}
		children := func(id string) func() error {
			return func() error {
				_, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
					return repo.Children(ctx, TreeRequest{Parent: id, ListRequest: ListRequest{Limit: 100}, Can: []string{"edit"}})
				})
				return err
			}
		}
		path := func(id string) func() error {
			return func() error { _, err := pathOf(t, rt, nodes, "t1", "user:u-7", id); return err }
		}
		size := func(id string) func() error { return func() error { _, err := sizeOf(t, rt, nodes, id); return err } }
		get := func(id string) func() error {
			return func() error {
				_, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (Loaded[Node], error) { return repo.Get(ctx, id) })
				return err
			}
		}
		for name, c := range map[string]struct {
			read func() error
			want int
		}{"a row and its page of 100 rows": {children(nid(1)), 2}, "a row with no children": {children(nid(10)), 2}, "the top level": {children(""), 1},
			"a path": {path(nid(3)), 1}, "a size": {size(nid(1)), 1}} {
			// The hidden row sorts first, so the page of 100 rows needs the rest of the level.
			if name == "a row and its page of 100 rows" {
				port.mu.Lock()
				port.decide = allowAll
				port.mu.Unlock()
			}
			n, err := requests(c.read)
			port.mu.Lock()
			port.decide = hiding(2)
			port.mu.Unlock()
			if err != nil || n != c.want {
				t.Errorf("%s gave %v after %d provider requests, want %d", name, err, n, c.want)
			}
		}
		// The answer for a row that is not there, by a key of the right form and by one of a wrong form.
		for _, id := range []string{nid(999), "no-uuid", nid(2), nid(200), nid(201), strings.ToUpper(nid(201))} {
			for name, read := range map[string]func() error{"Children": children(id), "Path": path(id), "Size": size(id), "Get": get(id)} {
				if n, err := requests(read); err != ErrNotFound || n != 1 {
					t.Errorf("%s of %s gave %v after %d provider requests, want ErrNotFound itself after 1", name, id, err, n)
				}
			}
		}
		// A provider that is down gives one error for each.
		port.mu.Lock()
		port.down = true
		port.mu.Unlock()
		for _, id := range []string{nid(1), nid(2), nid(201), nid(999)} {
			for name, read := range map[string]func() error{"Children": children(id), "Path": path(id), "Size": size(id), "Get": get(id)} {
				if err := read(); !errors.Is(err, ErrUndecided) || err.Error() != ErrUndecided.Error() || !Transient(err) {
					t.Errorf("%s of %s with the provider down gave %v, want ErrUndecided alone", name, id, err)
				}
			}
		}
	})

	t.Run("ST-SUP-RP11-LC26-T06 A marked row and each row below it are in no answer: no level, no shared row, no flat list and no search, and found by no ID", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		e.node(t, "t1", 1, 0, "Kept")
		e.node(t, "t1", 2, 0, "Marked")
		e.node(t, "t1", 3, 2, "Below")
		e.node(t, "t1", 4, 3, "deep")
		grants := func(authz.GrantRequest) authz.GrantResult {
			return authz.GrantResult{Resources: []authz.Resource{resourceIn(t, "t1", "node", nid(1)), resourceIn(t, "t1", "node", nid(2)), resourceIn(t, "t1", "node", nid(4))}}
		}
		port := &fakeDecision{decide: allowAll, grants: grants}
		rt := e.runtimeOf(t, port)
		names := func(page TreePage[Node], err error) string {
			var got []string
			for _, item := range page.Items {
				got = append(got, item.Value.Value().Name)
			}
			slices.Sort(got)
			return fmt.Sprint(got, err)
		}
		list := func(order []OrderBy, where []Equal, nodes *Entity[Node]) string {
			got, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) ([]string, error) {
				page, err := repo.List(ctx, ListRequest{Order: order, Where: where})
				var got []string
				for _, item := range page.Items {
					got = append(got, item.Value().Name)
				}
				slices.Sort(got)
				return got, err
			})
			return fmt.Sprint(got, err)
		}
		top := func() string {
			return names(onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
				return repo.Children(ctx, TreeRequest{})
			}))
		}
		shared := func() string {
			return names(onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
				return repo.Shared(ctx, TreeRequest{}, []string{"viewer"})
			}))
		}
		if got := []string{top(), shared(), list(nil, nil, nodes)}; !slices.Equal(got, []string{"[Kept Marked] <nil>", "[Kept Marked deep] <nil>", "[Below Kept Marked deep] <nil>"}) {
			t.Fatalf("before the mark the answers are %q", got)
		}
		e.insert(t, "UPDATE app.nodes SET tree_removed_at = now() WHERE id = $1", nid(2))
		for name, got := range map[string]string{"the top level": top(), "the shared rows": shared()} {
			if got != "[Kept] <nil>" {
				t.Errorf("%s holds %s, want Kept alone", name, got)
			}
		}
		// Each form of the flat list leaves out the marked row and the rows below it, which wait for the worker.
		byName, folders := []OrderBy{{Field: "name", NoCase: true}}, []Equal{{Field: "kind", Value: "folder"}}
		if got := []string{list(nil, nil, nodes), list(byName, nil, nodes), list(byName, folders, nodes)}; !slices.Equal(got,
			[]string{"[Kept] <nil>", "[Kept] <nil>", "[Kept] <nil>"}) {
			t.Errorf("the flat lists hold %q, want Kept alone", got)
		}
		port.search = func(authz.SearchRequest) authz.SearchResult {
			return authz.SearchResult{Resources: grants(authz.GrantRequest{}).Resources}
		}
		searched := nodeEntity(t, func(s *Spec) { s.Search = true })
		if got := []string{list(nil, nil, searched), list(byName, nil, searched)}; !slices.Equal(got, []string{"[Kept] <nil>", "[Kept] <nil>"}) {
			t.Errorf("the lists by resource search hold %q, want Kept alone", got)
		}
		for _, n := range []int{2, 3, 4} {
			_, getErr := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (Loaded[Node], error) { return repo.Get(ctx, nid(n)) })
			_, childrenErr := childrenOf(t, rt, nodes, "t1", "user:u-7", folder(n))
			_, pathErr := pathOf(t, rt, nodes, "t1", "user:u-7", nid(n))
			_, sizeErr := sizeOf(t, rt, nodes, nid(n))
			for name, err := range map[string]error{"Get": getErr, "Children": childrenErr, "Path": pathErr, "Size": sizeErr} {
				if err != ErrNotFound {
					t.Errorf("%s of row %d gave %v, want ErrNotFound", name, n, err)
				}
			}
		}
	})

	t.Run("ST-SUP-RP11-LC26-T07 A path stops below a hidden row and does not tell of it, also when a row above it is readable", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		for i, name := range []string{"One", "Two", "Three", "Four", "five"} {
			e.node(t, "t1", i+1, i, name)
		}
		for _, c := range []struct {
			hidden []int
			want   string
		}{{nil, "[One Two Three Four five] <nil>"}, {[]int{1}, "[Two Three Four five] <nil>"}, {[]int{3}, "[Four five] <nil>"}, {[]int{2, 3}, "[Four five] <nil>"},
			{[]int{4}, "[five] <nil>"}, {[]int{5}, "[] query: not found"}} {
			got, err := pathOf(t, e.runtimeOf(t, &fakeDecision{decide: hiding(c.hidden...)}), nodes, "t1", "user:u-7", nid(5))
			if fmt.Sprint(got, err) != c.want {
				t.Errorf("with %v hidden the path is %v, %v; want %s", c.hidden, got, err, c.want)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC26-T08 A size counts the rows on each level, stops at the declared number and says so, and is refused when the schema proves no read below a row", func(t *testing.T) {
		e := newTreeEnv(t)
		e.node(t, "t1", 1, 0, "Top")
		// Each row n has the parent n/3: a tree of some levels. Tenant t2 has more rows below the same key.
		for n := 2; n <= 21; n++ {
			e.node(t, "t1", n, max(n/3, 1), "leaf")
		}
		for n := 1; n <= 60; n++ {
			e.node(t, "t2", n, max(n/3, 1)*min(n-1, 1), "leaf")
		}
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		for _, c := range []struct {
			n, most int
			want    Count
		}{{1, 21, Count{Rows: 20}}, {1, 20, Count{Rows: 20}}, {1, 19, Count{Rows: 19, More: true}}, {1, 1, Count{Rows: 1, More: true}}, {2, 20, Count{Rows: 7}}, {21, 20, Count{}}} {
			got, err := sizeOf(t, rt, nodeEntity(t, func(s *Spec) { s.Tree.MaxRows = c.most }), nid(c.n))
			if err != nil || got.Rows != c.want.Rows || got.More != c.want.More || got.By != nil {
				t.Errorf("the size of row %d with at most %d is %+v, %v; want %+v", c.n, c.most, got, err, c.want)
			}
		}
		port := &fakeDecision{decide: allowAll}
		unproved := nodeEntity(t, func(s *Spec) { s.Tree.Counts, s.Tree.CountBy = false, "" })
		if _, err := sizeOf(t, e.runtimeOf(t, port), unproved, nid(1)); err == nil || errors.Is(err, ErrNotFound) || port.requests() != 0 {
			t.Errorf("the size of a tree with no counts gave %v after %d provider requests, want an error before any", err, port.requests())
		}
	})

	t.Run("ST-SUP-RP11-LC26-T09 A circle in old data ends each read, and no row is counted or named twice", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		// 1 > 2 > 3 > 1, with one leaf below 3, and row 5 that is its own parent.
		e.node(t, "t1", 1, 3, "One")
		e.node(t, "t1", 2, 1, "Two")
		e.node(t, "t1", 3, 2, "Three")
		e.node(t, "t1", 4, 3, "leaf")
		e.node(t, "t1", 5, 5, "Self")
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		if got, err := pathOf(t, rt, nodes, "t1", "user:u-7", nid(4)); err != nil || !slices.Equal(got, []string{"One", "Two", "Three", "leaf"}) {
			t.Errorf("the path in the circle is %v, %v; want each row once", got, err)
		}
		if got, err := pathOf(t, rt, nodes, "t1", "user:u-7", nid(5)); err != nil || !slices.Equal(got, []string{"Self"}) {
			t.Errorf("the path of the row that is its own parent is %v, %v", got, err)
		}
		for n, want := range map[int]int64{1: 3, 2: 3, 3: 3, 4: 0, 5: 0} {
			if got, err := sizeOf(t, rt, nodes, nid(n)); err != nil || got.Rows != want || got.More {
				t.Errorf("the size of row %d is %+v, %v; want %d", n, got, err, want)
			}
		}
		if got, err := childrenOf(t, rt, nodes, "t1", "user:u-7", folder(3)); err != nil || !slices.Equal(got, []string{"One", "leaf"}) {
			t.Errorf("the level below row 3 is %v, %v", got, err)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T10 A cursor serves only the same parent, the same list and the same relations, and a refused one reads no row", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		e.node(t, "t1", 1, 0, "One")
		e.node(t, "t1", 2, 0, "Two")
		for n := 3; n < 9; n++ {
			e.node(t, "t1", n, 1+n%2, fmt.Sprintf("leaf-%d", n))
		}
		port := &fakeDecision{decide: allowAll, grants: func(r authz.GrantRequest) authz.GrantResult {
			return authz.GrantResult{Resources: []authz.Resource{resourceIn(t, "t1", "node", nid(3)), resourceIn(t, "t1", "node", nid(4)), resourceIn(t, "t1", "node", nid(5))}}
		}}
		rt := e.servedRuntime(t, port)
		type page = func(after Cursor) (Cursor, error)
		children := func(parent string, where ...Equal) page {
			return func(after Cursor) (Cursor, error) {
				got, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
					return repo.Children(ctx, TreeRequest{Parent: parent, ListRequest: ListRequest{Limit: 1, After: after, Order: []OrderBy{{Field: "updated_time", Descending: true}}, Where: where}})
				})
				return got.Next, err
			}
		}
		shared := func(relations ...string) page {
			return func(after Cursor) (Cursor, error) {
				got, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
					return repo.Shared(ctx, TreeRequest{ListRequest: ListRequest{Limit: 1, After: after}}, relations)
				})
				return got.Next, err
			}
		}
		flat := func(after Cursor) (Cursor, error) {
			got, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (ListResult[Node], error) {
				return repo.List(ctx, ListRequest{Limit: 1, After: after, Order: []OrderBy{{Field: "updated_time", Descending: true}}})
			})
			return got.Next, err
		}
		reads := map[string]page{"the children of 1": children(nid(1)), "the children of 2": children(nid(2)), "the filtered children of 1": children(nid(1), Equal{Field: "kind", Value: "leaf"}),
			"the top level": children(""), "the shared rows of viewer": shared("viewer"), "the shared rows of both": shared("viewer", "editor"), "the flat list": flat}
		q, tn, p := mustQuery(t, "nodes", nodes), mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		for from, first := range reads {
			next, err := first(Cursor{})
			if err != nil {
				t.Fatalf("%s: %v", from, err)
			}
			// The cursor keeps what it is bound to over its sealed text.
			text, err := rt.CursorText(q, tn, p, next)
			if err != nil {
				t.Fatal(err)
			}
			if next, err = rt.ParseCursor(q, tn, p, text); err != nil {
				t.Fatal(err)
			}
			for to, second := range reads {
				before := port.requests()
				_, err := second(next)
				if from == to && err != nil {
					t.Errorf("%s refuse their own cursor: %v", from, err)
				}
				if from != to && (!errors.Is(err, ErrBadCursor) || port.requests() != before) {
					t.Errorf("the cursor of %s in %s gave %v after %d provider requests, want ErrBadCursor after none", from, to, err, port.requests()-before)
				}
			}
		}
		// The relations are a set: their order and a double change nothing.
		next, err := shared("viewer", "editor")(Cursor{})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := shared("editor", "viewer", "editor")(next); err != nil {
			t.Errorf("the same relations in another order refuse the cursor: %v", err)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T11 One call reads at most ScanLimit rows of a level and goes on after them, and hidden rows show in no page", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		e.node(t, "t1", 1, 0, "Top")
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT 't1', ('0000000e-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, $1::uuid, $2::uuid, 'leaf', 'n-' || lpad(g::text, 5, '0') FROM generate_series(1, 1200) AS g`, space, nid(1))
		visible := func(r authz.EvaluationRequest) bool {
			return keyOf(r.Resource) == nid(1) || strings.HasSuffix(keyOf(r.Resource), "1150")
		}
		port := &fakeDecision{decide: visible}
		rt := e.runtimeOf(t, port)
		read := func(after Cursor) TreePage[Node] {
			page, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
				return repo.Children(ctx, TreeRequest{Parent: nid(1), ListRequest: ListRequest{Limit: 100, After: after, Order: []OrderBy{{Field: "name", NoCase: true}}}})
			})
			if err != nil {
				t.Fatal(err)
			}
			return page
		}
		first := read(Cursor{})
		if n := len(port.recorded()); len(first.Items) != 0 || !first.More || n != ScanLimit+1 {
			t.Fatalf("the first call gave %d rows (more %t) after %d decisions, want none, more to come, after the parent and %d rows", len(first.Items), first.More, n, ScanLimit)
		}
		second := read(first.Next)
		if len(second.Items) != 1 || second.More || second.Items[0].Value.Value().Name != "n-01150" {
			t.Fatalf("the second call gave %d rows (more %t), want the one visible row and the end", len(second.Items), second.More)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T12 A read of a tree with personal data audits each row whose values it returns, no parent and no size, and each row of a page that is not decided", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, func(s *Spec) { s.Fields = audit.Fields{"name": audit.PII}; s.Prefixed = nil; s.Tree.CountBy = "" })
		e.node(t, "t1", 1, 0, "Top")
		e.node(t, "t1", 2, 1, "Folder")
		e.node(t, "t1", 3, 2, "leaf")
		e.node(t, "t1", 4, 2, "hidden")
		port := &fakeDecision{decide: hiding(4), grants: func(authz.GrantRequest) authz.GrantResult {
			return authz.GrantResult{Resources: []authz.Resource{resourceIn(t, "t1", "node", nid(3)), resourceIn(t, "t1", "node", nid(4))}}
		}}
		rt := e.runtimeOf(t, port)
		audited := func(read func(ctx context.Context, repo *Repository[Node]) error) string {
			e.insert(t, "CREATE TABLE IF NOT EXISTS app.seen AS SELECT seq FROM "+audit.RecordSchema+"."+audit.EventsTable+" WHERE false")
			e.insert(t, "INSERT INTO app.seen SELECT seq FROM "+audit.RecordSchema+"."+audit.EventsTable)
			_, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (struct{}, error) {
				return struct{}{}, read(ctx, repo)
			})
			var got string
			if scanErr := e.admin.QueryRow("SELECT coalesce(string_agg(outcome || right(resource_id, 1), ' ' ORDER BY resource_id), '') FROM " + audit.RecordSchema + "." + audit.EventsTable +
				" WHERE seq NOT IN (SELECT seq FROM app.seen)").Scan(&got); scanErr != nil {
				t.Fatal(scanErr)
			}
			return fmt.Sprint(got, " ", err)
		}
		children := func(ctx context.Context, repo *Repository[Node]) error {
			_, err := repo.Children(ctx, TreeRequest{Parent: nid(2)})
			return err
		}
		path := func(ctx context.Context, repo *Repository[Node]) error { _, err := repo.Path(ctx, nid(3)); return err }
		size := func(ctx context.Context, repo *Repository[Node]) error { _, err := repo.Size(ctx, nid(1)); return err }
		shared := func(ctx context.Context, repo *Repository[Node]) error {
			_, err := repo.Shared(ctx, TreeRequest{}, []string{"viewer"})
			return err
		}
		for _, c := range []struct {
			name string
			read func(ctx context.Context, repo *Repository[Node]) error
			want string
		}{{"children", children, "ok3 <nil>"}, {"path", path, "ok1 ok2 ok3 <nil>"}, {"size", size, " <nil>"}, {"shared", shared, "ok3 <nil>"}} {
			if got := audited(c.read); got != c.want {
				t.Errorf("%s audited %q, want %q", c.name, got, c.want)
			}
		}
		// The provider goes down after the decision of the parent.
		n := 0
		port.hook = func(context.Context) error {
			if n++; n > 1 {
				return port.downError()
			}
			return nil
		}
		if got, want := audited(children), "failed3 failed4 "+ErrUndecided.Error(); got != want {
			t.Errorf("a page that is not decided audited %q, want %q", got, want)
		}
		if got, want := audited(path), "failed1 failed2 failed3 "+ErrUndecided.Error(); got != want {
			t.Errorf("a path that is not decided audited %q, want %q", got, want)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T13 The shared rows fail closed over the most keys and with a provider that reads no grants, and a grant alone shows no row", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		e.node(t, "t1", 1, 0, "One")
		e.node(t, "t1", 2, 0, "Two")
		var keys []string
		port := &fakeDecision{decide: hiding(2), grants: func(r authz.GrantRequest) authz.GrantResult {
			// The provider gives the keys in pages of the limit; the cursor is the place of the next one.
			at := 0
			if cursor, _, ok := r.Page.Token.CursorFor("fake"); ok {
				_, _ = fmt.Sscan(cursor, &at)
			}
			var result authz.GrantResult
			for ; at < len(keys) && len(result.Resources) < r.Page.Limit; at++ {
				result.Resources = append(result.Resources, resourceIn(t, "t1", "node", keys[at]))
			}
			if at < len(keys) {
				result.Next = authz.NewPageToken("fake", fmt.Sprint(at), r.Consistency)
			}
			return result
		}}
		rt := e.runtimeOf(t, port)
		shared := func(relations ...string) string {
			got, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) ([]string, error) {
				page, err := repo.Shared(ctx, TreeRequest{}, relations)
				var got []string
				for _, item := range page.Items {
					got = append(got, item.Value.Value().Name)
				}
				return got, err
			})
			if errors.Is(err, ErrTooManyKeys) {
				return "too many"
			}
			return fmt.Sprint(got, err)
		}
		// Row 2 has a grant and is denied; a key that is no uuid and one with no row have nothing to show.
		keys = []string{nid(1), nid(2), nid(77), "no-uuid"}
		if got := shared("viewer"); got != "[One] <nil>" {
			t.Errorf("the shared rows are %s, want One alone", got)
		}
		// The most keys, each held by two relations, are taken once; one more is refused before the table is read.
		keys = nil
		for n := range MaxSearchKeys {
			keys = append(keys, nid(n+1))
		}
		if got := shared("viewer", "editor"); got != "[One] <nil>" {
			t.Errorf("%d rows with two relations gave %s, want them taken", MaxSearchKeys, got)
		}
		keys = append(keys, nid(MaxSearchKeys+1))
		before := len(port.recorded())
		if got := shared("viewer"); got != "too many" || len(port.recorded()) != before {
			t.Errorf("%d rows gave %s, want ErrTooManyKeys with no decision", len(keys), got)
		}
		port.grants = nil
		if got := shared("viewer"); got != "[] "+authz.ErrNoSearch.Error() {
			t.Errorf("a provider that reads no grants gave %s, want ErrNoSearch", got)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T15 A flat list of the most rows leaves out those below marked rows with one statement for each page, walks a circle of old data once, and an entity that is no tree runs no such statement", func(t *testing.T) {
		e := newTreeEnv(t)
		// 1,000 folders on five levels, each with one leaf; every second folder of the top level is marked.
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name, tree_removed_at) SELECT 't1', ('0000000c-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, $1::uuid,
			CASE WHEN g > 200 THEN ('0000000c-0000-7000-8000-' || lpad((g - 200)::text, 12, '0'))::uuid END, 'folder', 'F' || g, CASE WHEN g <= 200 AND g % 2 = 0 THEN now() END FROM generate_series(1, 1000) AS g`, space)
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT 't1', ('0000000e-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, $1::uuid,
			('0000000c-0000-7000-8000-' || lpad(g::text, 12, '0'))::uuid, 'leaf', 'leaf-' || g FROM generate_series(1, 1000) AS g`, space)
		// The folders 2001 and 2002 are a circle, with one leaf below.
		e.node(t, "t1", 2001, 2002, "One")
		e.node(t, "t1", 2002, 2001, "Two")
		e.node(t, "t1", 2003, 2002, "in-circle")
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), mustTenant(t, "t1"), &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		walks := func(nodes *Entity[Node]) (leaves, statements int) {
			h, err := bind(context.Background(), e.runtimeOf(t, &fakeDecision{decide: allowAll}), tx, mustTenant(t, "t1"), mustPrincipal(t, "user:u-7"), mustQuery(t, "nodes", nodes), noProbe{})
			if err != nil {
				t.Fatal(err)
			}
			repo, err := Repo(h, nodes)
			if err != nil {
				t.Fatal(err)
			}
			before := len(rec.all())
			for after, more := (Cursor{}), true; more; {
				page, err := repo.List(context.Background(), ListRequest{Limit: MaxLimit, After: after, Where: []Equal{{Field: "kind", Value: "leaf"}}})
				if err != nil {
					t.Fatal(err)
				}
				for _, item := range page.Items {
					n := 0
					if _, err := fmt.Sscanf(item.Value().Name, "leaf-%d", &n); err == nil && n%2 == 0 && nodes.e.spec.Tree != nil {
						t.Errorf("the list holds %s, which is below a marked row", item.Value().Name)
					}
				}
				leaves += len(page.Items)
				after, more = page.Next, page.More
			}
			for _, s := range rec.all()[before:] {
				if strings.Contains(s.sql, "RECURSIVE") {
					statements++
				}
			}
			return leaves, statements
		}
		if leaves, statements := walks(nodeEntity(t, nil)); leaves != 501 || statements != 2 {
			t.Errorf("the list holds %d leaves after %d walks, want 501 after one for each of its 2 pages", leaves, statements)
		}
		if leaves, statements := walks(nodeEntity(t, func(s *Spec) { s.Tree = nil })); leaves != 1001 || statements != 0 {
			t.Errorf("the list of an entity that is no tree holds %d leaves after %d walks, want 1001 after none", leaves, statements)
		}
	})

	t.Run("ST-SUP-RP11-LC26-T14 A tree that the statements cannot serve is refused at its declaration, and a request that it does not permit before any read", func(t *testing.T) {
		load := func(Row) (Node, error) { return Node{}, nil }
		if _, err := NewEntity(nodeSpec(), load); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*Spec){
			"no resource type":             func(s *Spec) { s.ResourceType = "" },
			"a parent that is no column":   func(s *Spec) { s.Tree.Parent = "folder_id" },
			"the key as the parent":        func(s *Spec) { s.Tree.Parent = "id" },
			"no removed column":            func(s *Spec) { s.Tree.Removed = "" },
			"a removed column that is SQL": func(s *Spec) { s.Tree.Removed = "x IS NULL OR y" },
			"one level":                    func(s *Spec) { s.Tree.MaxDepth = 1 },
			"41 levels":                    func(s *Spec) { s.Tree.MaxDepth = 41 },
			"no rows":                      func(s *Spec) { s.Tree.MaxRows = 0 },
			"100,001 rows":                 func(s *Spec) { s.Tree.MaxRows = 100001 },
			"a count by no column":         func(s *Spec) { s.Tree.CountBy = "colour" },
			"a count by personal data":     func(s *Spec) { s.Fields = audit.Fields{"kind": audit.PII} },
			"a count by with no counts":    func(s *Spec) { s.Tree.Counts = false },
			"a permission that is no name": func(s *Spec) { s.Tree.Permissions = []string{"edit it"} },
			"a relation that is no name":   func(s *Spec) { s.Tree.Relations = []string{"Viewer"} },
			"shared rows with no time": func(s *Spec) {
				s.Columns = slices.DeleteFunc(s.Columns, func(c string) bool { return c == "updated_time" })
				delete(s.Types, "updated_time")
			},
		} {
			spec := nodeSpec()
			change(&spec)
			if _, err := NewEntity(spec, load); err == nil {
				t.Errorf("a tree with %s was taken", name)
			}
		}
		e := newTreeEnv(t)
		port := &fakeDecision{decide: allowAll, grants: func(authz.GrantRequest) authz.GrantResult { return authz.GrantResult{} }}
		rt := e.runtimeOf(t, port)
		try := func(nodes *Entity[Node], read func(ctx context.Context, repo *Repository[Node]) error) error {
			_, err := onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (struct{}, error) {
				return struct{}{}, read(ctx, repo)
			})
			return err
		}
		children := func(request TreeRequest) func(context.Context, *Repository[Node]) error {
			return func(ctx context.Context, repo *Repository[Node]) error {
				_, err := repo.Children(ctx, request)
				return err
			}
		}
		shared := func(request TreeRequest, relations ...string) func(context.Context, *Repository[Node]) error {
			return func(ctx context.Context, repo *Repository[Node]) error {
				_, err := repo.Shared(ctx, request, relations)
				return err
			}
		}
		nodes := nodeEntity(t, nil)
		for name, read := range map[string]func(context.Context, *Repository[Node]) error{
			"a permission that the tree does not name":         children(TreeRequest{Can: []string{"edit", "remove"}}),
			"a permission that the tree does not name, shared": shared(TreeRequest{Can: []string{"remove"}}, "viewer"),
			"a relation that the tree does not name":           shared(TreeRequest{}, "viewer", "parent"),
			"no relation":                                      shared(TreeRequest{}),
			"a parent of the shared rows":                      shared(TreeRequest{Parent: nid(1)}, "viewer"),
			"a filter on no column":                            children(TreeRequest{ListRequest: ListRequest{Where: []Equal{{Field: "tree_removed_at", Value: "x"}}}}),
			"an order by no column":                            children(TreeRequest{ListRequest: ListRequest{Order: []OrderBy{{Field: "authz_token"}}}}),
		} {
			if err := try(nodes, read); !errors.Is(err, ErrBadRequest) {
				t.Errorf("%s gave %v, want ErrBadRequest", name, err)
			}
		}
		flat := nodeEntity(t, func(s *Spec) { s.Tree = nil })
		for name, read := range map[string]func(context.Context, *Repository[Node]) error{"Children": children(TreeRequest{}), "Shared": shared(TreeRequest{}, "viewer"),
			"Path": func(ctx context.Context, repo *Repository[Node]) error { _, err := repo.Path(ctx, nid(1)); return err },
			"Size": func(ctx context.Context, repo *Repository[Node]) error { _, err := repo.Size(ctx, nid(1)); return err }} {
			if err := try(flat, read); err == nil || errors.Is(err, ErrNotFound) {
				t.Errorf("%s of an entity that is no tree gave %v, want an error", name, err)
			}
		}
		if n := port.requests(); n != 0 {
			t.Errorf("the refused reads made %d provider requests, want none", n)
		}
	})
}

func TestTreeOrder(t *testing.T) {
	t.Run("ST-SUP-RP11-LC27-T05 A list with no regard to case pages through names that differ by case alone, each once, in either direction", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		// The key orders the names that are equal in lower case. Upper-case names sort before lower-case ones with
		// regard to case.
		for i, name := range []string{"beta", "Alpha", "BETA", "alpha", "Gamma", "Beta", "ALPHA", "\u00c9clair", "\u00e9CLAIR", "a%_\\", "A%_\\"} {
			e.node(t, "t1", i+1, 0, name)
		}
		rt := e.runtimeOf(t, &fakeDecision{decide: hiding(5)})
		up := []string{"a%_\\", "A%_\\", "Alpha", "alpha", "ALPHA", "beta", "BETA", "Beta", "\u00c9clair", "\u00e9CLAIR"}
		down := []string{"\u00c9clair", "\u00e9CLAIR", "beta", "BETA", "Beta", "Alpha", "alpha", "ALPHA", "a%_\\", "A%_\\"}
		for _, limit := range []int{1, 2, 3, 100} {
			for descending, want := range map[bool][]string{false: up, true: down} {
				got, err := childrenOf(t, rt, nodes, "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Limit: limit, Order: []OrderBy{{Field: "name", NoCase: true, Descending: descending}}}})
				if err != nil || !slices.Equal(got, want) {
					t.Errorf("%d a page (descending %t) gave %q, %v; want %q", limit, descending, got, err, want)
				}
			}
		}
		// The next field orders the names that are equal in lower case, and the flat list has the order too.
		byKind := []OrderBy{{Field: "name", NoCase: true}, {Field: "kind"}}
		got, err := childrenOf(t, rt, nodes, "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Limit: 1, Order: byKind, Where: []Equal{{Field: "name", Value: "b", Prefix: true}}}})
		if want := []string{"BETA", "Beta", "beta"}; err != nil || !slices.Equal(got, want) {
			t.Errorf("the names that start with b by name and kind are %q, %v; want %q", got, err, want)
		}
		_, err = childrenOf(t, rt, nodeEntity(t, func(s *Spec) { s.Prefixed = nil }), "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Order: []OrderBy{{Field: "name", NoCase: true}}}})
		if !errors.Is(err, ErrBadRequest) {
			t.Errorf("an order with no lower-case copy gave %v, want ErrBadRequest", err)
		}
		// A cursor with regard to case is not one with no regard to it.
		_, err = onNodes(t, rt, nodes, "t1", "user:u-7", func(ctx context.Context, repo *Repository[Node]) (struct{}, error) {
			first, err := repo.Children(ctx, TreeRequest{ListRequest: ListRequest{Limit: 1, Order: []OrderBy{{Field: "name", NoCase: true}}}})
			if err == nil {
				_, err = repo.Children(ctx, TreeRequest{ListRequest: ListRequest{Limit: 1, Order: []OrderBy{{Field: "name"}}, After: first.Next}})
			}
			return struct{}{}, err
		})
		if !errors.Is(err, ErrBadCursor) {
			t.Errorf("the cursor of the other order gave %v, want ErrBadCursor", err)
		}
	})

	t.Run("ST-SUP-RP11-LC27-T06 A level is ordered by the time of the creation and of the last change, also when two rows have one time", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		for i, name := range []string{"a", "b", "c", "d"} {
			e.node(t, "t1", i+1, 0, name)
		}
		// Microseconds count, and b and c have one time.
		for n, at := range map[int]string{1: "2026-01-01 10:00:00.000002+00", 2: "2026-01-01 12:00:00.000001+02", 3: "2026-01-01 10:00:00.000001+00", 4: "2025-12-31 23:59:59+00"} {
			e.insert(t, "UPDATE app.nodes SET created_time = $2::timestamptz, updated_time = '2030-01-01'::timestamptz - ($2::timestamptz - '2025-01-01'::timestamptz) WHERE id = $1", nid(n), at)
		}
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		for _, limit := range []int{1, 3, 100} {
			for _, c := range []struct {
				order OrderBy
				want  string
			}{{OrderBy{Field: "created_time"}, "d b c a"}, {OrderBy{Field: "created_time", Descending: true}, "a b c d"},
				{OrderBy{Field: "updated_time"}, "a b c d"}, {OrderBy{Field: "updated_time", Descending: true}, "d b c a"}} {
				got, err := childrenOf(t, rt, nodes, "t1", "user:u-7", TreeRequest{ListRequest: ListRequest{Limit: limit, Order: []OrderBy{c.order}}})
				if err != nil || strings.Join(got, " ") != c.want {
					t.Errorf("%d a page by %+v gave %v, %v; want %s", limit, c.order, got, err, c.want)
				}
			}
		}
	})

	t.Run("ST-SUP-RP11-LC27-T07 The count of a row is of its direct children, by kind, stops at 1,000 and says so, and a tree with no counts gives none", func(t *testing.T) {
		e := newTreeEnv(t)
		nodes := nodeEntity(t, nil)
		for n, name := range []string{"Empty", "Mixed", "Full", "Over"} {
			e.node(t, "t1", n+1, 0, name)
			e.node(t, "t2", n+1, 0, name)
		}
		e.node(t, "t1", 11, 2, "Folder")
		e.node(t, "t1", 12, 2, "leaf")
		e.node(t, "t1", 13, 2, "leaf")
		e.node(t, "t1", 14, 11, "leaf")
		e.node(t, "t2", 15, 1, "leaf")
		e.insert(t, `INSERT INTO app.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT 't1', ('0000000e-0000-7000-8000-' || lpad((p * 10000 + g)::text, 12, '0'))::uuid, $1::uuid, ('0000000c-0000-7000-8000-00000000000' || p)::uuid, 'leaf', 'n'
			FROM (VALUES (3, 1000), (4, 1001)) AS v (p, n), LATERAL generate_series(1, v.n) AS g`, space)
		port := &fakeDecision{decide: allowAll, grants: func(authz.GrantRequest) authz.GrantResult {
			return authz.GrantResult{Resources: []authz.Resource{resourceIn(t, "t1", "node", nid(2))}}
		}}
		rt := e.runtimeOf(t, port)
		counts := func(nodes *Entity[Node], read func(context.Context, *Repository[Node]) (TreePage[Node], error)) string {
			page, err := onNodes(t, rt, nodes, "t1", "user:u-7", read)
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, item := range page.Items {
				text := "none"
				if c := item.Children; c != nil {
					text = fmt.Sprint(c.Rows, c.More, c.By)
				}
				got = append(got, item.Value.Value().Name+": "+text)
			}
			return strings.Join(got, ", ")
		}
		top := func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
			return repo.Children(ctx, TreeRequest{})
		}
		if got, want := counts(nodes, top), "Empty: 0 false map[], Mixed: 3 false map[folder:1 leaf:2], Full: 1000 false map[leaf:1000], Over: 1000 true map[leaf:1000]"; got != want {
			t.Errorf("the counts are\n%s\nwant\n%s", got, want)
		}
		shared := func(ctx context.Context, repo *Repository[Node]) (TreePage[Node], error) {
			return repo.Shared(ctx, TreeRequest{}, []string{"viewer"})
		}
		if got, want := counts(nodes, shared), "Mixed: 3 false map[folder:1 leaf:2]"; got != want {
			t.Errorf("the count of a shared row is %s, want %s", got, want)
		}
		if got, want := counts(nodeEntity(t, func(s *Spec) { s.Tree.CountBy = "" }), top), "Empty: 0 false map[], Mixed: 3 false map[], Full: 1000 false map[], Over: 1000 true map[]"; got != want {
			t.Errorf("the counts by no field are\n%s\nwant\n%s", got, want)
		}
		// When the schema does not prove the read below a row, a count could tell of a hidden row: there is none.
		port.decide = hiding(12, 13)
		unproved := nodeEntity(t, func(s *Spec) { s.Tree.Counts, s.Tree.CountBy = false, "" })
		if got, want := counts(unproved, top), "Empty: none, Mixed: none, Full: none, Over: none"; got != want {
			t.Errorf("a tree with no counts gave %s, want %s", got, want)
		}
	})
}
