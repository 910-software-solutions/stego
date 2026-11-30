package check_test

// The index steps of prefixhead, which build the prefix index of a string field with max_length (a character
// varying column) and of one with none (a text column), of an entity of 001_initial, of an entity that an add step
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
)

// prefixDefinitions are the definitions of the prefix indexes of prefixhead, as pg_get_indexdef gives them: a
// character varying column is cast to text, the argument of lower.
var prefixDefinitions = map[string]string{
	"vendors_name_prefix": "CREATE INDEX vendors_name_prefix ON public.vendors USING btree (tenant_id, lower((name)::text) text_pattern_ops)",
	"vendors_code_prefix": "CREATE INDEX vendors_code_prefix ON public.vendors USING btree (tenant_id, lower(code) text_pattern_ops)",
	"vendors_city_prefix": "CREATE INDEX vendors_city_prefix ON public.vendors USING btree (tenant_id, lower((city)::text) text_pattern_ops)",
	"sites_label_prefix":  "CREATE INDEX sites_label_prefix ON public.sites USING btree (tenant_id, lower((label)::text) text_pattern_ops)",
	"depots_label_prefix": "CREATE INDEX depots_label_prefix ON public.depots USING btree (tenant_id, lower((label)::text) text_pattern_ops)",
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

	t.Run("ST-SUP-RC01-OC55-T02 The index steps build the prefix index of a character varying and of a text column, which the migration job and the schema check take, on a new database and on one with rows", func(t *testing.T) {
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

		// The predicate of the query runtime on the character varying column uses its prefix index.
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		if _, err := tx.Exec("SET LOCAL enable_seqscan = off"); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("ANALYZE public.vendors"); err != nil {
			t.Fatal(err)
		}
		rows, err := tx.Query(`EXPLAIN SELECT id FROM public.vendors WHERE tenant_id = $1 AND pg_catalog.lower(name) OPERATOR(pg_catalog.~~) pg_catalog.like_escape(pg_catalog.lower($2::pg_catalog.text) OPERATOR(pg_catalog.||) '%', E'\\')`, "tenant-a", "vendor 1")
		if err != nil {
			t.Fatal(err)
		}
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
		rows.Close()
		if !strings.Contains(plan.String(), "vendors_name_prefix") {
			t.Errorf("the prefix search of the character varying column name uses no prefix index:\n%s", plan.String())
		}
	})
}
