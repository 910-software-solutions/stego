package query

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Vendor is a row of app.vendors, whose name is a character varying and whose note is a text.
type Vendor struct{ ID, Name, Note string }

func TestPrefixPlan(t *testing.T) {
	t.Run("ST-SUP-RP11-LC25-T02 On the runtime role's pool, under row-level security, a prefix search reads the prefix index of the lower-case copy of a character varying and of a text field", func(t *testing.T) {
		e := newEnv(t)
		rt := e.runtimeOf(t, &fakeDecision{decide: allowAll})
		// vendors is a table as the generator gives it after an index step of name and of note: row-level security
		// enabled and forced for the runtime role, which does not own the table, each field with its lower-case copy
		// of the C collation and the prefix index of the tenant column and the copy (ST-SUP-RC01-OC55). Each tenant
		// has 20000 rows.
		for _, statement := range []string{
			`CREATE TABLE app.vendors (tenant_id text NOT NULL, id text NOT NULL, name character varying(100) NOT NULL, note text, PRIMARY KEY (tenant_id, id))`,
			`ALTER TABLE app.vendors ENABLE ROW LEVEL SECURITY`,
			`ALTER TABLE app.vendors FORCE ROW LEVEL SECURITY`,
			`CREATE POLICY vendors_tenant ON app.vendors USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))`,
			`GRANT SELECT ON app.vendors TO ` + e.runtime,
			`ALTER TABLE app.vendors ADD COLUMN name_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(name)) STORED`,
			`ALTER TABLE app.vendors ADD COLUMN note_lower text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower(note)) STORED`,
			`CREATE INDEX vendors_name_prefix ON app.vendors (tenant_id, name_lower)`,
			`CREATE INDEX vendors_note_prefix ON app.vendors (tenant_id, note_lower)`,
			`INSERT INTO app.vendors (tenant_id, id, name, note) SELECT 't' || (g % 2 + 1), 'v-' || g, pg_catalog.upper(pg_catalog.md5(g::text)), pg_catalog.md5((g * 7)::text) FROM pg_catalog.generate_series(1, 40000) AS g`,
			`ANALYZE app.vendors`,
		} {
			e.insert(t, statement)
		}
		vendors, err := NewEntity(Spec{Name: "vendor", Schema: "app", Table: "vendors", Key: "id", Columns: []string{"id", "name", "note"},
			Types: map[string]ColumnType{"id": ColumnText, "name": ColumnText, "note": ColumnText}, Prefixed: []string{"name", "note"}},
			func(r Row) (Vendor, error) {
				id, err := r.Text("id")
				if err != nil {
					return Vendor{}, err
				}
				name, err := r.Text("name")
				if err != nil {
					return Vendor{}, err
				}
				note, err := r.Text("note")
				return Vendor{ID: id, Name: name, Note: note}, err
			})
		if err != nil {
			t.Fatal(err)
		}
		q := mustQuery(t, "vendors", vendors)
		tn, p := mustTenant(t, "t1"), mustPrincipal(t, "user:u-7")
		for _, field := range []string{"name", "note"} {
			for _, order := range [][]OrderBy{nil, {{Field: field}}} {
				// The list runs on a pool of the runtime role that records its statements; the plan of the statement
				// that reads vendors is then explained with its arguments on the runtime role's pool, in a
				// transaction of the tenant, for the plan of its parameters and for the generic plan.
				rec := &statements{}
				tx, err := tenant.Begin(context.Background(), e.traced(t, rec), tn, &sql.TxOptions{ReadOnly: true})
				if err != nil {
					t.Fatal(err)
				}
				h, err := bind(context.Background(), rt, tx, tn, p, q, noProbe{})
				if err != nil {
					t.Fatal(err)
				}
				repo, err := Repo(h, vendors)
				if err != nil {
					t.Fatal(err)
				}
				page, err := repo.List(context.Background(), ListRequest{Limit: 10, Order: order, Where: []Equal{{Field: field, Value: "aBc", Prefix: true}}})
				_ = tx.Rollback()
				if err != nil {
					t.Fatal(err)
				}
				if len(page.Items) == 0 {
					t.Fatalf("the prefix search of %s gave no row", field)
				}
				var read *statement
				for _, s := range rec.all() {
					if strings.Contains(s.sql, "app.vendors") {
						read = &s
					}
				}
				if read == nil {
					t.Fatal("no statement read app.vendors")
				}
				for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
					plan := explain(t, e.db, tn, mode, read.sql, read.args)
					if !strings.Contains(plan, "vendors_"+field+"_prefix") || !strings.Contains(plan, field+"_lower >= ") || !strings.Contains(plan, field+"_lower < ") ||
						strings.Contains(plan, "Seq Scan") {
						t.Errorf("the prefix search of %s (order %v, plan_cache_mode %s) on the runtime role's pool has the plan\n%s\nwant an index condition on %s_lower of vendors_%s_prefix",
							field, order, mode, plan, field, field)
					}
				}
			}
		}
	})
}

// explain gives the plan of the statement with its arguments in a transaction of the tenant tn on db, with the
// plan_cache_mode mode.
func explain(t *testing.T, db *sql.DB, tn tenant.Tenant, mode, statement string, args []any) string {
	t.Helper()
	tx, err := tenant.Begin(context.Background(), db, tn, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(context.Background(), "SELECT pg_catalog.set_config('plan_cache_mode', $1, true)", mode); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.QueryContext(context.Background(), "EXPLAIN "+statement, args...)
	if err != nil {
		t.Fatalf("EXPLAIN %s: %v", statement, err)
	}
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
