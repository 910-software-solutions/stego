package check_test

// The table of a tree (ST-SUP-RC01-OC59): treefresh is a first release with the tree Node of at most four levels
// under Space, and treestep the release that makes Node a tree on a database of treebase with rows. The host test
// TestTables of internal/generator/postgresadapter/tables_test.go runs these tests in the generated module.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"example.com/tables-check/tenancy"
	"example.com/tables-check/treebase"
	"example.com/tables-check/treefresh"
	"example.com/tables-check/treestep"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	runtimetenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// treeID gives the ID of the row k of the space s, and spaceID that of the space.
func treeID(s, k int) string { return fmt.Sprintf("00000000-0000-7000-8000-%06d%06d", s, k) }
func spaceID(s int) string   { return treeID(s, 0) }

// asRole runs read in a transaction of the tenant as the role, which holds the row-level security.
func asRole(t *testing.T, db *sql.DB, role, tenant string, read func(tx *sql.Tx)) {
	t.Helper()
	tx, err := db.Begin()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{role}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	read(tx)
}

// treeStatements gives the statements of command.Tree that the command generator writes for treefresh, by their name.
func treeStatements(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("treefresh_statements.json")
	if err != nil {
		t.Fatal(err)
	}
	var statements map[string]string
	if err := json.Unmarshal(data, &statements); err != nil {
		t.Fatal(err)
	}
	return statements
}

// treePlan is a statement of a tree with its arguments, and the index that its plan must read.
type treePlan struct {
	name, statement string
	args            []any
	index           string
}

// planOf gives the plan of the statement with its arguments in the plan_cache_mode mode.
func planOf(t *testing.T, tx *sql.Tx, mode, statement string, args ...any) string {
	t.Helper()
	if _, err := tx.Exec("SELECT pg_catalog.set_config('plan_cache_mode', $1, true)", mode); err != nil {
		t.Fatal(err)
	}
	rows, err := tx.Query("EXPLAIN "+statement, args...)
	if err != nil {
		t.Fatalf("EXPLAIN %s: %v", statement, err)
	}
	defer rows.Close()
	var lines []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, line)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}

// manifestHolds fails the test when the start check of a release with the manifest m, as the runtime role, refuses the
// database.
func manifestHolds(t *testing.T, db *sql.DB, m manifest.Manifest, what string) {
	t.Helper()
	if faults := refusedBy(t, db, m); len(faults) > 0 {
		t.Errorf("%s: %s", what, strings.Join(faults, "; "))
	}
}

// refusedBy gives the faults for which the start check of a release with the manifest m, as the runtime role, refuses
// the database.
func refusedBy(t *testing.T, db *sql.DB, m manifest.Manifest) []string {
	t.Helper()
	conn, err := db.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(context.Background(), "SET ROLE "+pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	refused := manifest.Check(context.Background(), conn, owned(m))
	if _, err := conn.ExecContext(context.Background(), "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	if refused == nil {
		return nil
	}
	return strings.Split(refused.Error(), "; ")
}

func TestTreeSteps(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()

	t.Run("ST-SUP-RC01-OC59-T04 The start check takes the table of a tree, and the key refuses a parent of another space or tenant", func(t *testing.T) {
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return treefresh.Migrate(ctx, conn) }, "treefresh_access.json")
		manifestHolds(t, db, treefresh.SchemaManifest, "the release refuses the database that its job made")
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			for s := 1; s <= 2; s++ {
				if code := write(t, db, tenant, `INSERT INTO public."spaces" ("id", "name") VALUES ($1, 's')`, spaceID(s)); code != "" {
					t.Fatalf("no space is written: %s", code)
				}
			}
		}
		const node = `INSERT INTO public."nodes" ("id", "space_id", "parent_id", "kind", "name") VALUES ($1, $2, $3, 'folder', 'n')`
		if code := write(t, db, "tenant-a", node, treeID(1, 1), spaceID(1), nil); code != "" {
			t.Fatalf("a row with no parent gives %s", code)
		}
		if code := write(t, db, "tenant-a", node, treeID(1, 2), spaceID(1), treeID(1, 1)); code != "" {
			t.Fatalf("a row below a row of its space gives %s", code)
		}
		for what, code := range map[string]string{
			"a parent of another space":                           write(t, db, "tenant-a", node, treeID(2, 1), spaceID(2), treeID(1, 1)),
			"a parent of another tenant":                          write(t, db, "tenant-b", node, treeID(1, 3), spaceID(1), treeID(1, 1)),
			"a move of a row with rows below it to another space": write(t, db, "tenant-a", `UPDATE public."nodes" SET "space_id" = $1 WHERE "id" = $2`, spaceID(2), treeID(1, 1)),
			"a delete of a row with rows below it":                write(t, db, "tenant-a", `DELETE FROM public."nodes" WHERE "id" = $1`, treeID(1, 1)),
		} {
			if code != "23503" {
				t.Errorf("%s gives %q, want 23503", what, code)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC59-T05 On 40,000 rows under row-level security each statement of a tree reads an index, and each one below a row the tree index", func(t *testing.T) {
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return treefresh.Migrate(ctx, conn) }, "treefresh_access.json")
		// Two tenants with 50 spaces of 400 rows each: ten rows with no parent, and ten rows below each of the first 39.
		for _, statement := range []string{
			`INSERT INTO public.spaces (tenant_id, id, name) SELECT t, ('00000000-0000-7000-8000-' || lpad(s::text, 6, '0') || '000000')::uuid, 's' FROM unnest(ARRAY['tenant-a', 'tenant-b']) t, generate_series(1, 50) s`,
			`INSERT INTO public.nodes (tenant_id, id, space_id, parent_id, kind, name) SELECT t, ('00000000-0000-7000-8000-' || lpad(s::text, 6, '0') || lpad(k::text, 6, '0'))::uuid,
			 ('00000000-0000-7000-8000-' || lpad(s::text, 6, '0') || '000000')::uuid,
			 CASE WHEN k > 10 THEN ('00000000-0000-7000-8000-' || lpad(s::text, 6, '0') || lpad(((k - 1) / 10)::text, 6, '0'))::uuid END, 'folder', 'n' || k
			 FROM unnest(ARRAY['tenant-a', 'tenant-b']) t, generate_series(1, 50) s, generate_series(1, 400) k ORDER BY k, s`,
			`ANALYZE public.nodes`,
		} {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		// The statements of command.Tree are the ones that the command generator writes for treefresh, which the host test
		// gives. Those after them are of the query runtime (registry/runtime/query/tree.go) for a collection with a scope.
		commands := treeStatements(t)
		const nodes = `public."nodes"`
		const above = `WITH RECURSIVE above (id, parent, marked, level) AS (SELECT t.id, t.parent_id, t.tree_removed_at IS NOT NULL, 1 FROM ` + nodes + ` AS t WHERE t.tenant_id = $1 AND t.id = $2 UNION ALL ` +
			`SELECT t.id, t.parent_id, t.tree_removed_at IS NOT NULL, a.level + 1 FROM above AS a JOIN ` + nodes + ` AS t ON t.tenant_id = $1 AND t.id = a.parent WHERE a.level < $3 AND NOT a.marked) `
		const mine = ` WHERE t.tenant_id = $1 AND t.tenant_id COLLATE pg_catalog."C" = $1 AND t.tree_removed_at IS NULL`
		root, leaf := treeID(7, 1), treeID(7, 399)
		cases := []treePlan{
			{"Above", commands["Above"], []any{"tenant-a", leaf, 41}, "nodes_pkey"},
			{"AboveAll", commands["AboveAll"], []any{"tenant-a", "{" + leaf + "," + root + "}"}, "nodes_pkey"},
			{"Height", commands["Height"], []any{"tenant-a", root, 4}, "nodes_parent_id_tree"},
			{"HasBelow", commands["HasBelow"], []any{"tenant-a", root}, "nodes_parent_id_tree"},
			{"Below", commands["Below"], []any{"tenant-a", root, 200}, "nodes_parent_id_tree"},
			{"Mark", commands["Mark"], []any{"tenant-a", root, 1}, "nodes_pkey"},
			{"SelectMarked", commands["SelectMarked"], []any{"tenant-a", root}, "nodes_pkey"},
			{"the parent of a page", above + `SELECT id, authz_token FROM ` + nodes + ` AS t` + mine + ` AND t.id = $2 AND NOT EXISTS (SELECT 1 FROM above WHERE above.marked)`,
				[]any{"tenant-a", leaf, 5}, "nodes_pkey"},
			{"a page of children", `SELECT t.id, t.name FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id = $2 AND t.space_id = $3 ORDER BY t.id LIMIT $4`,
				[]any{"tenant-a", root, spaceID(7), 100}, "nodes_parent_id_tree"},
			{"the next page of children", `SELECT t.id, t.name FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id = $2 AND t.space_id = $3 AND t.id > $4 ORDER BY t.id LIMIT $5`,
				[]any{"tenant-a", root, spaceID(7), treeID(7, 15), 100}, "nodes_parent_id_tree"},
			// The rows with no parent of a space come from the index of the scope, the tree index, or both.
			{"the top level of a space", `SELECT t.id, t.name FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id IS NULL AND t.space_id = $2 ORDER BY t.id LIMIT $3`,
				[]any{"tenant-a", spaceID(7), 100}, "nodes_space_id_search"},
			{"the counts of a page", `SELECT p.id, c.value, c.over, c.n FROM ` + nodes + ` AS p CROSS JOIN LATERAL (SELECT r.value, r.place > 1000 AS over, pg_catalog.count(*) AS n FROM (
 SELECT b.value, pg_catalog.row_number() OVER () AS place FROM (SELECT t.kind::pg_catalog.text AS value FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id = p.id LIMIT 1001) AS b) AS r GROUP BY 1, 2) AS c
 WHERE p.tenant_id = $1 AND p.id = ANY($2)`, []any{"tenant-a", "{" + root + "," + treeID(7, 2) + "}"}, "nodes_parent_id_tree"},
			{"Size", `WITH RECURSIVE below (id) AS (SELECT t.id FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id = $2 AND t.id <> $2 UNION SELECT c.id FROM below AS b CROSS JOIN LATERAL (
 SELECT t.id FROM ` + nodes + ` AS t` + mine + ` AND t.parent_id = b.id AND t.id <> $2 OFFSET 0) AS c (id)) SELECT pg_catalog.count(*) FROM (SELECT 1 FROM below LIMIT $3) AS s`,
				[]any{"tenant-a", root, 10001}, "nodes_parent_id_tree"},
		}
		for name := range commands {
			if !slices.ContainsFunc(cases, func(c treePlan) bool { return c.name == name }) {
				t.Errorf("the generator writes the statement %s, and no case reads its plan", name)
			}
		}
		asRole(t, db, tenancy.RuntimeRole, "tenant-a", func(tx *sql.Tx) {
			for _, c := range cases {
				for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
					plan := planOf(t, tx, mode, c.statement, c.args...)
					if !strings.Contains(plan, c.index) || strings.Contains(plan, "Seq Scan") {
						t.Errorf("%s (%s) has the plan\n%s\nwant it to read %s and no whole table", c.name, mode, plan, c.index)
					}
				}
			}
			// The page of the rows below a row is in the order of the keys of the index, so Below sorts nothing.
			if plan := planOf(t, tx, "force_generic_plan", commands["Below"], "tenant-a", root, 200); strings.Contains(plan, "Sort") {
				t.Errorf("Below sorts:\n%s", plan)
			}
		})
	})

	// adopt runs the job of the release of the tree step on a database of the release before with the rows, and gives
	// its error, the database and the connection of the job.
	adopt := func(t *testing.T, rows ...string) (*sql.DB, func() error) {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return treebase.Migrate(ctx, conn) }, "treebase_access.json")
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("SET ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize() + "; " + list + "; RESET ROLE; INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a'), ('tenant-b')"); err != nil {
			t.Fatal(err)
		}
		for _, statement := range append([]string{`INSERT INTO public.spaces (tenant_id, id, name) SELECT t, ('` + spaceID(1)[:24] + `' || lpad(s::text, 6, '0') || '000000')::uuid, 's' FROM unnest(ARRAY['tenant-a', 'tenant-b']) t, generate_series(1, 2) s`}, rows...) {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		job := stdlib.OpenDB(*own)
		t.Cleanup(func() { job.Close() })
		conn, err := job.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		return db, func() error { return treestep.Migrate(ctx, conn) }
	}
	// node gives the statement that writes the row k of the space s of the tenant below the row parent, or below none
	// for 0; the key of the parent is checked at the end of the statement.
	node := func(tenant string, s int, below ...int) string {
		var values []string
		for i := 0; i+1 < len(below); i += 2 {
			parent := "NULL"
			if below[i+1] != 0 {
				parent = "'" + treeID(s, below[i+1]) + "'"
			}
			values = append(values, fmt.Sprintf("('%s', '%s', '%s', %s, 'folder', 'secret-name')", tenant, treeID(s, below[i]), spaceID(s), parent))
		}
		return "INSERT INTO public.nodes (tenant_id, id, space_id, parent_id, kind, name) VALUES " + strings.Join(values, ", ")
	}
	// The rows 1 > 2 > 3 > 4 fill the four levels of the tree.
	full := []int{1, 0, 2, 1, 3, 2, 4, 3}

	t.Run("ST-SUP-RC01-OC59-T06 A tree step on a table with rows gives the schema of a new database, and the release before goes on writing it", func(t *testing.T) {
		db, run := adopt(t, node("tenant-a", 1, full...), node("tenant-b", 2, full...))
		if err := run(); err != nil {
			t.Fatal(err)
		}
		manifestHolds(t, db, treestep.SchemaManifest, "the release of the step refuses the database")
		// As after a within step, a pod of the release before that runs goes on, and one that starts refuses the key.
		for _, fault := range refusedBy(t, db, treebase.SchemaManifest) {
			if !strings.Contains(fault, "nodes_parent_id_within_fkey") {
				t.Errorf("the release before refuses more than the key of the parent after the step: %s", fault)
			}
		}
		if err := run(); err != nil {
			t.Errorf("a second run of the job gives %v", err)
		}
		if code := write(t, db, "tenant-a", node("tenant-a", 2, 9, 0)); code != "" {
			t.Errorf("a write of the release before gives %s", code)
		}
		if code := write(t, db, "tenant-a", `UPDATE public.nodes SET parent_id = $1 WHERE id = $2`, treeID(1, 1), treeID(2, 9)); code != "23503" {
			t.Errorf("a parent of another space gives %q after the step, want 23503", code)
		}
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return treestep.Migrate(ctx, conn) }, "treestep_access.json")
		manifestHolds(t, fresh, treestep.SchemaManifest, "the release of the step refuses a new database")
		shape := func(db *sql.DB) string {
			var text string
			if err := db.QueryRow(`SELECT string_agg(line, E'\n' ORDER BY line) FROM (
 SELECT indexdef AS line FROM pg_catalog.pg_indexes WHERE schemaname = 'public' AND tablename = 'nodes' UNION ALL
 SELECT conname || ' ' || pg_catalog.pg_get_constraintdef(oid) || ' ' || convalidated FROM pg_catalog.pg_constraint WHERE conrelid = 'public.nodes'::regclass UNION ALL
 SELECT attname || ' ' || pg_catalog.format_type(atttypid, atttypmod) || ' ' || attnotnull FROM pg_catalog.pg_attribute WHERE attrelid = 'public.nodes'::regclass AND attnum > 0) s`).Scan(&text); err != nil {
				t.Fatal(err)
			}
			return text
		}
		if old, now := shape(db), shape(fresh); old != now {
			t.Errorf("the table after the step is\n%s\nand that of a new database\n%s", old, now)
		}
	})

	t.Run("ST-SUP-RC01-OC59-T07 A tree step refuses rows in a circle and rows past the limit with their counts and no value, and goes on when they are repaired", func(t *testing.T) {
		db, run := adopt(t,
			// Tenant tenant-a has the circle 11 > 12 > 11 with 13 below it, and tenant-b two rows below the fourth level.
			node("tenant-a", 1, full...), node("tenant-a", 1, 11, 12, 12, 11, 13, 12),
			node("tenant-b", 2, append(slices.Clone(full), 5, 4, 6, 5)...))
		check := func(circles, deep int) {
			t.Helper()
			err := run()
			var refused interface{ Refusal() string }
			if !errors.As(err, &refused) {
				t.Fatalf("the job gives %v, want a refusal", err)
			}
			text := refused.Refusal()
			for _, part := range []string{"step_0001_node-tree_expand_validate", "public.nodes", fmt.Sprintf("%d rows are in a circle", circles), fmt.Sprintf("%d rows are deeper than the max_depth 4", deep)} {
				if !strings.Contains(text, part) {
					t.Errorf("the refusal %q does not name %q", text, part)
				}
			}
			for _, value := range []string{"00000000-", "tenant-a", "tenant-b", "secret-name"} {
				if strings.Contains(err.Error(), value) {
					t.Errorf("the refusal %q holds the value %s", err, value)
				}
			}
			var named interface {
				FaultClass() string
				FaultObject() string
				FaultRemedy() string
			}
			if !errors.As(err, &named) || named.FaultClass() != "schema_change.tree_broken" || named.FaultObject() != "public.nodes" || named.FaultRemedy() == "" {
				t.Errorf("the refusal %v names no fault of the tree", err)
			}
		}
		check(3, 2)
		if _, err := db.Exec(`UPDATE public.nodes SET parent_id = NULL WHERE tenant_id = 'tenant-a' AND id = $1`, treeID(1, 11)); err != nil {
			t.Fatal(err)
		}
		check(0, 2)
		if _, err := db.Exec(`UPDATE public.nodes SET parent_id = NULL WHERE tenant_id = 'tenant-b' AND id = $1`, treeID(2, 5)); err != nil {
			t.Fatal(err)
		}
		if err := run(); err != nil {
			t.Fatalf("the job after the rows are repaired gives %v", err)
		}
		manifestHolds(t, db, treestep.SchemaManifest, "the release of the step refuses the database")
	})
}
