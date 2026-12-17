package check_test

// The index steps of prefixhead, which add the lower-case copy and build the prefix index of a string field with
// max_length (a character varying column) and of one with none (a text column), of an entity of 001_initial, of an entity that an add step
// adds and of a field that an add step adds, on a new database and on a database of the release before, prefixbase,
// with rows (ST-SUP-RC01-OC55-T02; security review sec-73, H1). The host test TestTables of
// internal/generator/postgresadapter/tables_test.go runs it in the generated module.

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"example.com/tables-check/prefixbase"
	"example.com/tables-check/prefixhead"
	"example.com/tables-check/tenancy"
	"github.com/jackc/pgx/v5"
)

// prefixDefinitions are the definitions of the prefix indexes of prefixhead, as pg_get_indexdef gives them, and of
// the lower-case copy of each, as pg_get_expr gives its expression, with its type and collation: a character varying
// column is cast to text, the argument of lower (decision on the security review sec-73, M2).
var prefixDefinitions = map[string]string{
	"vendors_name_prefix": "CREATE INDEX vendors_name_prefix ON public.vendors USING btree (tenant_id, name_lower)",
	"vendors_code_prefix": "CREATE INDEX vendors_code_prefix ON public.vendors USING btree (tenant_id, code_lower)",
	"vendors_city_prefix": "CREATE INDEX vendors_city_prefix ON public.vendors USING btree (tenant_id, city_lower)",
	"sites_label_prefix":  "CREATE INDEX sites_label_prefix ON public.sites USING btree (tenant_id, label_lower)",
	"depots_label_prefix": "CREATE INDEX depots_label_prefix ON public.depots USING btree (tenant_id, label_lower)",
	"vendors.name_lower":  `s text C lower(((name)::text COLLATE "default"))`,
	"vendors.code_lower":  `s text C lower((code COLLATE "default"))`,
	"vendors.city_lower":  `s text C lower(((city)::text COLLATE "default"))`,
	"sites.label_lower":   `s text C lower(((label)::text COLLATE "default"))`,
	"depots.label_lower":  `s text C lower(((label)::text COLLATE "default"))`,
}

// prefixIndexes gives the definition of each valid and ready prefix index of the database by its name.
func prefixIndexes(t *testing.T, db *sql.DB) map[string]string {
	t.Helper()
	rows, err := db.Query(`SELECT c.relname, pg_catalog.pg_get_indexdef(i.indexrelid) FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class c ON c.oid = i.indexrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relname LIKE '%\_prefix' AND i.indisvalid AND i.indisready`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	got := map[string]string{}
	for rows.Next() {
		var name, definition string
		if err := rows.Scan(&name, &definition); err != nil {
			t.Fatal(err)
		}
		got[name] = definition
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	copies, err := db.Query(`SELECT c.relname || '.' || a.attname, a.attgenerated::text || ' ' || pg_catalog.format_type(a.atttypid, a.atttypmod) || ' ' ||
  co.collname || ' ' || pg_catalog.pg_get_expr(d.adbin, d.adrelid)
  FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_class c ON c.oid = a.attrelid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
  WHERE n.nspname = 'public' AND a.attname LIKE '%\_lower' AND a.attnum > 0 AND NOT a.attisdropped`)
	if err != nil {
		t.Fatal(err)
	}
	defer copies.Close()
	for copies.Next() {
		var name, definition string
		if err := copies.Scan(&name, &definition); err != nil {
			t.Fatal(err)
		}
		got[name] = definition
	}
	if err := copies.Err(); err != nil {
		t.Fatal(err)
	}
	return got
}

// samePrefixIndexes fails the test when the prefix indexes of the database are not prefixDefinitions.
func samePrefixIndexes(t *testing.T, db *sql.DB, when string) {
	t.Helper()
	got := prefixIndexes(t, db)
	if len(got) != len(prefixDefinitions) {
		t.Errorf("%s: the prefix indexes are %v, want %v", when, got, prefixDefinitions)
	}
	for name, want := range prefixDefinitions {
		if got[name] != want {
			t.Errorf("%s: the index %s is %q, want %q", when, name, got[name], want)
		}
	}
}

func TestPrefixSteps(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()

	t.Run("ST-SUP-RC01-OC55-T02 The index steps add the lower-case copy and build the prefix index of a character varying and of a text column, which the migration job and the schema check take, on a new database and on one with rows", func(t *testing.T) {
		// A new database: the migration job builds each index in its one transaction, checks each against the
		// definition of its step, and the schema check of the release takes the database.
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return prefixhead.Migrate(ctx, conn) }, "prefixhead_access.json")
		if err := prefixhead.VerifySchema(ctx, fresh); err != nil {
			t.Errorf("the release of the index steps refuses the new database that its job made: %v", err)
		}
		samePrefixIndexes(t, fresh, "a new database")

		// The release before with rows: the vendors and the sites of two tenants.
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return prefixbase.Migrate(ctx, conn) }, "prefixbase_access.json")
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			if code := write(t, db, tenant, `INSERT INTO public."vendors" ("id", "name", "code") SELECT gen_random_uuid(), 'Vendor ' || g, 'V' || g FROM generate_series(1, 300) g`); code != "" {
				t.Fatalf("no vendors are written: %s", code)
			}
			if code := write(t, db, tenant, `INSERT INTO public."sites" ("id", "label") SELECT gen_random_uuid(), 'Site ' || g FROM generate_series(1, 300) g`); code != "" {
				t.Fatalf("no sites are written: %s", code)
			}
		}
		if got := prefixIndexes(t, db); len(got) != 0 {
			t.Errorf("the release before has the prefix indexes %v, want none", got)
		}

		// The migration job of the release of the index steps builds each index CONCURRENTLY, checks it before its
		// ledger row, and the schema checks of both releases take the database: the release before restarts on it.
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return prefixhead.Migrate(ctx, conn) }, "prefixhead_access.json")
		if err := prefixhead.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release of the index steps refuses the database after its job: %v", err)
		}
		if err := prefixbase.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release before refuses the database after the index steps, so it cannot restart: %v", err)
		}
		samePrefixIndexes(t, db, "a database with rows")
		// A second run of the job applies nothing again.
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return prefixhead.Migrate(ctx, conn) }, "prefixhead_access.json")
		if err := prefixhead.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release of the index steps refuses the database after its second job: %v", err)
		}

		// The copy of each row that was there is its lower case, and a write after the step keeps it so.
		var stale int
		if err := db.QueryRow(`SELECT count(*) FROM public.vendors WHERE name_lower IS DISTINCT FROM pg_catalog.lower(name) OR code_lower IS DISTINCT FROM pg_catalog.lower(code)`).Scan(&stale); err != nil || stale != 0 {
			t.Errorf("%d vendors have a copy that is not the lower case of the column (%v)", stale, err)
		}
		if _, err := db.Exec(`UPDATE public."vendors" SET "name" = 'ÄÖÜ Vendor' WHERE "code" = 'V7' AND "tenant_id" = 'tenant-a'`); err != nil {
			t.Fatalf("the update of a vendor: %v", err)
		}
		if err := db.QueryRow(`SELECT count(*) FROM public.vendors WHERE code = 'V7' AND tenant_id = 'tenant-a' AND name_lower = pg_catalog.lower('ÄÖÜ Vendor')`).Scan(&stale); err != nil || stale != 1 {
			t.Errorf("the copy of the updated vendor is not the lower case of its new name (%d, %v)", stale, err)
		}

		// The predicate of the query runtime, a range of the copy, uses the prefix index of the character varying and
		// of the text column on the runtime role, under row-level security, for the plan of the parameters and for the
		// generic plan.
		if _, err := db.Exec("ANALYZE public.vendors"); err != nil {
			t.Fatal(err)
		}
		for _, column := range []string{"name", "code"} {
			for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
				plan := runtimePlan(t, db, "tenant-a", mode, `SELECT id FROM public.vendors WHERE tenant_id = $1 AND `+column+`_lower OPERATOR(pg_catalog.>=) (pg_catalog.lower($2::pg_catalog.text) COLLATE pg_catalog."C")
  AND `+column+`_lower OPERATOR(pg_catalog.<) ((pg_catalog.left(pg_catalog.rtrim(pg_catalog.lower($2::pg_catalog.text), pg_catalog.chr(1114111)), -1) OPERATOR(pg_catalog.||) pg_catalog.chr((pg_catalog.ascii(pg_catalog.right(pg_catalog.rtrim(pg_catalog.lower($2::pg_catalog.text), pg_catalog.chr(1114111)), 1)) OPERATOR(pg_catalog.+) (1 OPERATOR(pg_catalog.+) (pg_catalog.int4(pg_catalog.ascii(pg_catalog.right(pg_catalog.rtrim(pg_catalog.lower($2::pg_catalog.text), pg_catalog.chr(1114111)), 1)) OPERATOR(pg_catalog.=) 55295) OPERATOR(pg_catalog.*) 2048))))) COLLATE pg_catalog."C")`,
					"tenant-a", "VENDOR 12")
				if !strings.Contains(plan, "vendors_"+column+"_prefix") || strings.Contains(plan, "Seq Scan") {
					t.Errorf("the prefix search of %s (%s) on the runtime role uses no prefix index:\n%s", column, mode, plan)
				}
			}
		}
	})
}

// runtimePlan gives the plan of the statement with its arguments on the runtime role in a transaction of the tenant,
// with the plan_cache_mode mode, so row-level security holds as for the query runtime.
func runtimePlan(t *testing.T, db *sql.DB, tenant, mode, statement string, args ...any) string {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true), pg_catalog.set_config('plan_cache_mode', $2, true)", tenant, mode); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query("EXPLAIN "+statement, args...)
	if err != nil {
		t.Fatalf("EXPLAIN %s: %v", statement, err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line + "\n")
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return plan.String()
}
