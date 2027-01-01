package query

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Item is a row of app.items, whose name is a text in the C collation and whose total is a number.
type Item struct {
	ID, Name string
	Total    int64
}

// itemSpec is the Spec of the items of the tests: three columns, id, name and total, each with its declared type.
func itemSpec() Spec {
	return Spec{Name: "item", Schema: "app", Table: "items", Key: "id", Columns: []string{"id", "name", "total"},
		Types: map[string]ColumnType{"id": ColumnText, "name": ColumnText, "total": ColumnInt}}
}

func loadItem(r Row) (Item, error) {
	id, err := r.Text("id")
	if err != nil {
		return Item{}, err
	}
	name, err := r.Text("name")
	if err != nil {
		return Item{}, err
	}
	total, err := r.Int("total")
	return Item{ID: id, Name: name, Total: total}, err
}

func mustItems(t *testing.T, spec Spec) *Entity[Item] {
	t.Helper()
	e, err := NewEntity(spec, loadItem)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// listStatements gives each statement text of a list of the entity e: the filter and the filter with keys, the
// first page and the page after a position in an order of two fields, the whole rest of a list of searched keys
// after a NULL position, the two statements in the order of the key and the statement of a search page.
func listStatements(e *entity) map[string]string {
	where := []Equal{{Field: "name", Value: "a"}, {Field: "total", Value: int64(3)}}
	order := []OrderBy{{Field: "name", Descending: true}, {Field: "total"}}
	got := map[string]string{}
	got["filter"], _ = e.filterSQL(where, nil, 2)
	got["filter with keys"], _ = e.filterSQL(where, []string{"k"}, 3)
	got["first ordered page"], _ = e.orderedStatement(order, false, nil, "", 10, where, nil, 0)
	got["next ordered page"], _ = e.orderedStatement(order, true, []any{"n", int64(3)}, "k", 10, where, nil, 0)
	got["searched keys"], _ = e.orderedStatement(order, true, []any{nil, int64(3)}, "k", 0, where, []string{"k1"}, 0)
	filter, _ := e.filterSQL(where, nil, 2)
	got["first key page"], got["next key page"] = e.keyStatements(filter, 4, 0)
	filter, _ = e.filterSQL(where, nil, 3)
	got["searched keys in the order of the key"], _ = e.orderedStatement(nil, true, nil, "k", 0, where, []string{"k"}, 0)
	return got
}

func TestCodePointSQL(t *testing.T) {
	t.Run("ST-SUP-RP11-LC18-T02 A list compares, orders and pages a collated text in the C collation and adds the tenant predicate of the C collation, and an entity with neither keeps each statement as before", func(t *testing.T) {
		// The statements of an entity with no CodePoint and no Collated, as the runtime gave them before CodePoint, so a
		// service of older generated code runs the same SQL.
		before := map[string]string{
			"filter":           ` AND name = $2 AND total = $3`,
			"filter with keys": ` AND name = $3 AND total = $4 AND id = ANY($5)`,
			"first ordered page": `SELECT id, name, total FROM app.items WHERE tenant_id = $1 AND name = $2 AND total = $3` +
				` ORDER BY name DESC NULLS LAST, total ASC NULLS LAST, id ASC LIMIT $4`,
			"next ordered page": `SELECT id, name, total FROM app.items WHERE tenant_id = $1 AND name = $5 AND total = $6` +
				` AND (((name IS NULL OR name < $2)) OR (name = $2 AND (total IS NULL OR total > $3)) OR (name = $2 AND total = $3 AND id > $4))` +
				` ORDER BY name DESC NULLS LAST, total ASC NULLS LAST, id ASC LIMIT $7`,
			"searched keys": `WITH v AS MATERIALIZED (SELECT * FROM app.items WHERE tenant_id = $1 AND id = ANY($6)) SELECT id, name, total FROM v` +
				` WHERE true AND name = $4 AND total = $5 AND ((name IS NULL AND (total IS NULL OR total > $2)) OR (name IS NULL AND total = $2 AND id > $3))` +
				` ORDER BY name DESC NULLS LAST, total ASC NULLS LAST, id ASC`,
			"first key page": `SELECT id, name, total FROM app.items WHERE tenant_id = $1 AND name = $2 AND total = $3 ORDER BY id LIMIT $4`,
			"next key page":  `SELECT id, name, total FROM app.items WHERE tenant_id = $1 AND name = $2 AND total = $3 AND id > $4 ORDER BY id LIMIT $5`,
			"searched keys in the order of the key": `WITH v AS MATERIALIZED (SELECT * FROM app.items WHERE tenant_id = $1 AND id = ANY($5)) SELECT id, name, total FROM v` +
				` WHERE true AND name = $3 AND total = $4 AND ((id > $2)) ORDER BY id ASC`,
		}
		const tenantC = `tenant_id = $1 AND tenant_id COLLATE pg_catalog."C" = $1`
		const nameC = `name COLLATE pg_catalog."C"`
		// The statements of an entity whose search indexes are in the C collation and whose name is collated: the
		// tenant predicate twice, and each comparison and the order of name in the C collation. The prefix condition,
		// the key and the number keep their form.
		collated := map[string]string{
			"filter":           ` AND ` + nameC + ` = $2 AND total = $3`,
			"filter with keys": ` AND ` + nameC + ` = $3 AND total = $4 AND id = ANY($5)`,
			"first ordered page": `SELECT id, name, total FROM app.items WHERE ` + tenantC + ` AND ` + nameC + ` = $2 AND total = $3` +
				` ORDER BY ` + nameC + ` DESC NULLS LAST, total ASC NULLS LAST, id ASC LIMIT $4`,
			"next ordered page": `SELECT id, name, total FROM app.items WHERE ` + tenantC + ` AND ` + nameC + ` = $5 AND total = $6` +
				` AND (((name IS NULL OR ` + nameC + ` < $2)) OR (` + nameC + ` = $2 AND (total IS NULL OR total > $3)) OR (` + nameC + ` = $2 AND total = $3 AND id > $4))` +
				` ORDER BY ` + nameC + ` DESC NULLS LAST, total ASC NULLS LAST, id ASC LIMIT $7`,
			"searched keys": `WITH v AS MATERIALIZED (SELECT * FROM app.items WHERE ` + tenantC + ` AND id = ANY($6)) SELECT id, name, total FROM v` +
				` WHERE true AND ` + nameC + ` = $4 AND total = $5 AND ((name IS NULL AND (total IS NULL OR total > $2)) OR (name IS NULL AND total = $2 AND id > $3))` +
				` ORDER BY ` + nameC + ` DESC NULLS LAST, total ASC NULLS LAST, id ASC`,
			"first key page": `SELECT id, name, total FROM app.items WHERE ` + tenantC + ` AND ` + nameC + ` = $2 AND total = $3 ORDER BY id LIMIT $4`,
			"next key page":  `SELECT id, name, total FROM app.items WHERE ` + tenantC + ` AND ` + nameC + ` = $2 AND total = $3 AND id > $4 ORDER BY id LIMIT $5`,
			"searched keys in the order of the key": `WITH v AS MATERIALIZED (SELECT * FROM app.items WHERE ` + tenantC + ` AND id = ANY($5)) SELECT id, name, total FROM v` +
				` WHERE true AND ` + nameC + ` = $3 AND total = $4 AND ((id > $2)) ORDER BY id ASC`,
		}
		// An entity whose search indexes are in the C collation and that collates no column: the tenant predicate
		// twice, and every other part as before.
		tenantOnly := map[string]string{}
		for name, statement := range before {
			tenantOnly[name] = strings.ReplaceAll(statement, "WHERE tenant_id = $1", "WHERE "+tenantC)
		}
		codePoint := itemSpec()
		codePoint.CodePoint = true
		withCollated := itemSpec()
		withCollated.CodePoint, withCollated.Collated = true, []string{"name"}
		for _, c := range []struct {
			name string
			spec Spec
			want map[string]string
		}{
			{"no CodePoint and no Collated", itemSpec(), before},
			{"CodePoint alone", codePoint, tenantOnly},
			{"CodePoint and a collated name", withCollated, collated},
		} {
			got := listStatements(&mustItems(t, c.spec).e)
			for statement, want := range c.want {
				if got[statement] != want {
					t.Errorf("%s, %s:\n got %s\nwant %s", c.name, statement, got[statement], want)
				}
			}
		}
		// A prefix condition reads the lower-case copy of the C collation already: a collated column keeps it as it is.
		prefixed := withCollated
		prefixed.Prefixed = []string{"name"}
		plain := itemSpec()
		plain.Prefixed = []string{"name"}
		prefix := []Equal{{Field: "name", Value: "ab", Prefix: true}}
		gotPrefix, _ := mustItems(t, prefixed).e.filterSQL(prefix, nil, 2)
		wantPrefix, _ := mustItems(t, plain).e.filterSQL(prefix, nil, 2)
		if gotPrefix != wantPrefix || strings.Contains(gotPrefix, nameC) {
			t.Errorf("the prefix condition of a collated column is %s, want %s", gotPrefix, wantPrefix)
		}
		// NewEntity refuses a collated name that is not a text column of the entity other than the key, and Collated
		// without CodePoint; it keeps a copy of Collated.
		for name, change := range map[string]func(*Spec){
			"Collated without CodePoint": func(s *Spec) { s.Collated = []string{"name"} },
			"the key":                    func(s *Spec) { s.CodePoint, s.Collated = true, []string{"id"} },
			"a number":                   func(s *Spec) { s.CodePoint, s.Collated = true, []string{"total"} },
			"a column it does not have":  func(s *Spec) { s.CodePoint, s.Collated = true, []string{"color"} },
			"the tenant column":          func(s *Spec) { s.CodePoint, s.Collated = true, []string{TenantColumn} },
		} {
			spec := itemSpec()
			change(&spec)
			if _, err := NewEntity(spec, loadItem); err == nil {
				t.Errorf("NewEntity takes %s as a collated column", name)
			}
		}
		untyped := itemSpec()
		untyped.Types = nil
		untyped.CodePoint, untyped.Collated = true, []string{"name"}
		if _, err := NewEntity(untyped, loadItem); err != nil {
			t.Errorf("NewEntity refuses a collated column of an entity that declares no types: %v", err)
		}
		names := []string{"name"}
		kept := itemSpec()
		kept.CodePoint, kept.Collated = true, names
		e := mustItems(t, kept)
		names[0] = "total"
		if !slices.Equal(e.e.spec.Collated, []string{"name"}) {
			t.Errorf("the entity shares Collated with its Spec: %v", e.e.spec.Collated)
		}
	})
}

func TestCodePointPlan(t *testing.T) {
	e := newEnv(t)
	rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
	// items is a table as the generator gives it with code-point order: row-level security enabled and forced for the
	// runtime role, which does not own it, a policy of the tenant in the default collation, and the search index of
	// name with the tenant column and name both in the C collation. The tenants t1 and t2 have 20000 rows each, of
	// 2000 names; t3 has the rows of the order test, with names of each kind of character and some twice.
	for _, statement := range []string{
		`CREATE TABLE app.items (tenant_id text NOT NULL, id text NOT NULL, name text NOT NULL, total bigint NOT NULL, PRIMARY KEY (tenant_id, id))`,
		`ALTER TABLE app.items ENABLE ROW LEVEL SECURITY`,
		`ALTER TABLE app.items FORCE ROW LEVEL SECURITY`,
		`CREATE POLICY items_tenant ON app.items USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))`,
		`GRANT SELECT ON app.items TO ` + e.runtime,
		`CREATE INDEX items_name_search ON app.items (tenant_id COLLATE pg_catalog."C", name COLLATE pg_catalog."C")`,
		`INSERT INTO app.items (tenant_id, id, name, total) SELECT 't' || (g % 2 + 1), 'i-' || g, pg_catalog.md5((g % 4000)::text), g FROM pg_catalog.generate_series(1, 40000) AS g`,
	} {
		e.insert(t, statement)
	}
	names := []string{"B", "a", "é", "\U00020000", "b", "A", "Z", "z", "ä", "\U00020001", "日本", "ab", "aB", "Ab", "a b"}
	for i := range 60 {
		e.insert(t, "INSERT INTO app.items (tenant_id, id, name, total) VALUES ('t3', $1, $2, $3)", fmt.Sprintf("o-%02d", (i*7)%60), names[i%len(names)], i)
	}
	e.insert(t, `ANALYZE app.items`)
	spec := itemSpec()
	spec.CodePoint, spec.Collated = true, []string{"name"}
	items := mustItems(t, spec)
	q := mustQuery(t, "items", items)
	p := mustPrincipal(t, "user:u-7")
	// list runs the requests one after the other in one transaction of the tenant on a pool of the runtime role that
	// records its statements, and gives each page and the statements that read app.items.
	list := func(t *testing.T, tn tenant.Tenant, requests ...func(after Cursor) ListRequest) ([]ListResult[Item], []statement) {
		t.Helper()
		rec := &statements{}
		tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
		if err != nil {
			t.Fatal(err)
		}
		repo, err := Repo(h, items)
		if err != nil {
			t.Fatal(err)
		}
		var pages []ListResult[Item]
		var after Cursor
		for _, request := range requests {
			page, err := repo.List(context.Background(), request(after))
			if err != nil {
				t.Fatal(err)
			}
			pages = append(pages, page)
			after = page.Next
		}
		var read []statement
		for _, s := range rec.all() {
			if strings.Contains(s.sql, "app.items") {
				read = append(read, s)
			}
		}
		return pages, read
	}
	t.Run("ST-SUP-RP11-LC18-T03 Under row-level security, an ordered list of a collated text reads the search index of the C collation on its first and its next page, in the order of the code points, with every row once", func(t *testing.T) {
		tn := mustTenant(t, "t1")
		order := []OrderBy{{Field: "name"}}
		pages, read := list(t, tn, func(Cursor) ListRequest { return ListRequest{Limit: 10, Order: order} },
			func(after Cursor) ListRequest { return ListRequest{Limit: 10, Order: order, After: after} })
		if len(read) != 2 || len(pages[0].Items) != 10 || len(pages[1].Items) != 10 || !pages[1].More {
			t.Fatalf("the two pages read %d statements and gave %d and %d rows, want 2 statements and 10 rows each", len(read), len(pages[0].Items), len(pages[1].Items))
		}
		if !strings.Contains(read[1].sql, `name COLLATE pg_catalog."C" > $2`) {
			t.Fatalf("the next page ran %s, want the cursor on name in the C collation", read[1].sql)
		}
		for i, s := range read {
			for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
				plan := explain(t, e.db, tn, mode, s.sql, s.args)
				if problem := planProblem(plan); problem != "" {
					t.Errorf("page %d (plan_cache_mode %s): %s; the plan is\n%s", i+1, mode, problem, plan)
				}
			}
		}
		// Each page of t3 is in the order of the code points of the name, then of the key, with every row once, in
		// both directions and with a page limit of 7, so a page ends inside a run of equal names.
		var stored []Item
		for i := range 60 {
			stored = append(stored, Item{ID: fmt.Sprintf("o-%02d", (i*7)%60), Name: names[i%len(names)], Total: int64(i)})
		}
		for _, descending := range []bool{false, true} {
			want := slices.Clone(stored)
			slices.SortFunc(want, func(a, b Item) int {
				// Go compares strings by their UTF-8 bytes, which is the order of the code points.
				if c := strings.Compare(a.Name, b.Name); c != 0 {
					if descending {
						return -c
					}
					return c
				}
				return strings.Compare(a.ID, b.ID)
			})
			order := []OrderBy{{Field: "name", Descending: descending}}
			var got []Item
			var after Cursor
			for n := 0; ; n++ {
				if n > 20 {
					t.Fatal("the list of t3 does not end")
				}
				pages, _ := list(t, mustTenant(t, "t3"), func(Cursor) ListRequest { return ListRequest{Limit: 7, Order: order, After: after} })
				for _, item := range pages[0].Items {
					got = append(got, item.Value())
				}
				if !pages[0].More {
					break
				}
				after = pages[0].Next
			}
			if !slices.Equal(got, want) {
				t.Errorf("the list of t3 (descending %v) gave\n%v\nwant\n%v", descending, got, want)
			}
			// In the order of the code points an upper-case letter comes before a lower-case one, a Latin-1 letter
			// after both, and a character of the plane of U+20000 last, which a glibc locale orders otherwise.
			at := func(name string) int { return slices.IndexFunc(got, func(i Item) bool { return i.Name == name }) }
			ascending := at("B") < at("a") && at("a") < at("é") && at("é") < at("\U00020000")
			if at("B") < 0 || ascending == descending {
				t.Errorf("the list of t3 (descending %v) does not give B, a, é and U+20000 in the order of the code points: %v", descending, got)
			}
		}
	})
	t.Run("ST-SUP-RP11-LC20-T14 Under row-level security, a search of a collated text by equality reads the search index of the C collation", func(t *testing.T) {
		tn := mustTenant(t, "t1")
		value := ""
		if err := e.admin.QueryRowContext(context.Background(), `SELECT name FROM app.items WHERE tenant_id = 't1' ORDER BY id LIMIT 1`).Scan(&value); err != nil {
			t.Fatal(err)
		}
		pages, read := list(t, tn, func(Cursor) ListRequest { return ListRequest{Limit: 10, Where: []Equal{{Field: "name", Value: value}}} })
		if len(read) != 1 || len(pages[0].Items) == 0 {
			t.Fatalf("the search read %d statements and gave %d rows, want one statement and rows", len(read), len(pages[0].Items))
		}
		for _, item := range pages[0].Items {
			if item.Value().Name != value {
				t.Fatalf("the search of %q gave the row %+v", value, item.Value())
			}
		}
		for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
			plan := explain(t, e.db, tn, mode, read[0].sql, read[0].args)
			// EXPLAIN shows a column of the C collation as (column)::text: the tenant and the name are both in the
			// index condition of items_name_search, and no row of the tenant is read to test the name.
			if !strings.Contains(plan, "items_name_search") || strings.Contains(plan, "Seq Scan") || strings.Contains(plan, "Bitmap Heap Scan") ||
				!strings.Contains(plan, `Index Cond: (((tenant_id)::text = 't1'::text) AND ((name)::text = `) {
				t.Errorf("the search (plan_cache_mode %s) has the plan\n%s\nwant the tenant and name in the index condition of items_name_search", mode, plan)
			}
		}
	})
}

// planProblem tells what is wrong with the plan of an ordered page of a collated name: it must read the search index
// items_name_search with the tenant in its index condition, and hold no Seq Scan and no Sort of all the rows of a Seq
// Scan or a Bitmap Heap Scan. An Incremental Sort of the key within equal names is presorted by the index. An empty
// text is a good plan.
func planProblem(plan string) string {
	lines := strings.Split(plan, "\n")
	switch {
	case !strings.Contains(plan, "items_name_search"):
		return "it does not read the index items_name_search"
	case strings.Contains(plan, "Seq Scan"):
		return "it has a Seq Scan"
	case !strings.Contains(plan, `Index Cond: ((tenant_id)::text = `):
		// EXPLAIN shows the tenant column of the C collation as (tenant_id)::text.
		return "the tenant is not in the index condition"
	}
	for i, line := range lines {
		node := strings.TrimLeft(line, " ->")
		if !strings.HasPrefix(node, "Sort ") {
			continue
		}
		for _, below := range lines[i+1:] {
			if strings.Contains(below, "Bitmap Heap Scan") {
				return "it sorts all the rows of a Bitmap Heap Scan"
			}
		}
	}
	return ""
}
