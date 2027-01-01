package check_test

// The table of an entity with trash or archive (ST-SUP-RC01-OC60): marksfresh is a first release with every mark, and
// marksbase one with none, whose database with rows the releases markson, marksondone, marksoff and marksoffdone migrate in
// turn. The host test TestTables of internal/generator/postgresadapter/tables_test.go runs these tests in the generated
// module.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"example.com/tables-check/marksbase"
	"example.com/tables-check/marksdrop"
	"example.com/tables-check/marksfresh"
	"example.com/tables-check/marksoff"
	"example.com/tables-check/marksoffdone"
	"example.com/tables-check/markson"
	"example.com/tables-check/marksondone"
	"example.com/tables-check/marksunique"
	"example.com/tables-check/tenancy"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	runtimetenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

const (
	trashRow   = `UPDATE public."%s" SET "trashed_at" = now(), "trashed_by" = 'person-1' WHERE "id" = $1`
	restoreRow = `UPDATE public."%s" SET "trashed_at" = NULL, "trashed_by" = NULL WHERE "id" = $1`
	archiveRow = `UPDATE public."%s" SET "archived_at" = now(), "archived_by" = 'person-1' WHERE "id" = $1`
	addNode    = `INSERT INTO public."nodes" ("id", "space_id", "parent_id", "kind", "name", "number") VALUES ($1, $2, $3, $4, $5, $6)`
	addTask    = `INSERT INTO public."tasks" ("id", "name", "budget_id", "amount") VALUES ($1, $2, $3, $4)`
	addLabel   = `INSERT INTO public."labels" ("id", "code") VALUES ($1, 'secret-name')`
	addBudget  = `INSERT INTO public."budgets" ("id", "limit") VALUES ($1, $2)`
	addSpace   = `INSERT INTO public."spaces" ("id", "name") VALUES ($1, 's')`
)

func TestMarkSteps(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()
	// want fails the test when the write of the tenant does not end with the SQLSTATE code, or with none for "".
	want := func(t *testing.T, db *sql.DB, code, what, tenant, statement string, args ...any) {
		t.Helper()
		if got := write(t, db, tenant, statement, args...); got != code {
			t.Errorf("%s gives %q, want %q", what, got, code)
		}
	}
	mark := func(statement, table string) string { return fmt.Sprintf(statement, table) }
	// fresh makes a database of the first release with every mark, with a space, and budgets of the two tenants.
	fresh := func(t *testing.T) *sql.DB {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return marksfresh.Migrate(ctx, conn) }, "marksfresh_access.json")
		manifestHolds(t, db, marksfresh.SchemaManifest, "the release refuses the database that its job made")
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			want(t, db, "", "a space", tenant, addSpace, spaceID(1))
			want(t, db, "", "a budget", tenant, addBudget, spaceID(1), 100)
		}
		return db
	}

	t.Run("ST-SUP-RC01-OC60-T05 A value of a row in the trash is free for its tenant alone, the row comes back only while the value is free, and an archived row keeps it", func(t *testing.T) {
		db := fresh(t)
		want(t, db, "", "a folder", "tenant-a", addNode, treeID(1, 1), spaceID(1), nil, "folder", "f", "1")
		want(t, db, "", "a row in the folder", "tenant-a", addNode, treeID(1, 2), spaceID(1), treeID(1, 1), "main", "m", "2")
		want(t, db, "23505", "a second row with the number", "tenant-a", addNode, treeID(1, 3), spaceID(1), nil, "leaf", "x", "2")
		want(t, db, "23505", "a second main row of the space", "tenant-a", addNode, treeID(1, 3), spaceID(1), nil, "main", "x", "3")
		for what, set := range map[string]string{"a time with no subject": `"trashed_at" = now()`, "a subject with no time": `"trashed_by" = 'person-1'`,
			"an archive with no subject": `"archived_at" = now()`, "a subject with no archive": `"archived_by" = 'person-1'`} {
			want(t, db, "23514", what, "tenant-a", `UPDATE public."nodes" SET `+set)
		}
		// A write of another tenant reaches no row of this one, and its own rows have their own values.
		want(t, db, "", "the trash of a row of another tenant", "tenant-b", mark(trashRow, "nodes"), treeID(1, 1))
		want(t, db, "", "the archive of a row of another tenant", "tenant-b", mark(archiveRow, "nodes"), treeID(1, 1))
		var marked int
		if err := db.QueryRow(`SELECT count(*) FROM public.nodes WHERE trashed_at IS NOT NULL OR archived_at IS NOT NULL`).Scan(&marked); err != nil || marked != 0 {
			t.Errorf("another tenant marked %d rows (%v)", marked, err)
		}
		want(t, db, "", "the number in another tenant", "tenant-b", addNode, treeID(1, 1), spaceID(1), nil, "main", "f", "2")

		// The folder and the row below it go to the trash, which frees the values of both.
		want(t, db, "", "the trash of the folder", "tenant-a", mark(trashRow, "nodes"), treeID(1, 1))
		want(t, db, "", "the mark of the row below", "tenant-a", `UPDATE public."nodes" SET "trashed_under" = $1 WHERE "parent_id" = $1`, treeID(1, 1))
		want(t, db, "", "a row with the values of the row below", "tenant-a", addNode, treeID(1, 3), spaceID(1), nil, "main", "f", "2")
		want(t, db, "23505", "a third row with the number", "tenant-a", addNode, treeID(1, 4), spaceID(1), nil, "leaf", "y", "2")
		want(t, db, "23505", "the return of the row below while its number is taken", "tenant-a", `UPDATE public."nodes" SET "trashed_under" = NULL WHERE "trashed_under" = $1`, treeID(1, 1))
		want(t, db, "", "the return of the row below with new values", "tenant-a", `UPDATE public."nodes" SET "trashed_under" = NULL, "number" = '9', "kind" = 'leaf' WHERE "trashed_under" = $1`, treeID(1, 1))
		want(t, db, "", "the return of the folder", "tenant-a", mark(restoreRow, "nodes"), treeID(1, 1))
		// The key of the parent holds each row: a row below a row in the trash keeps its parent.
		want(t, db, "", "the trash of the folder again", "tenant-a", mark(trashRow, "nodes"), treeID(1, 1))
		want(t, db, "23503", "a delete of a row in the trash with a row below it", "tenant-a", `DELETE FROM public."nodes" WHERE "id" = $1`, treeID(1, 1))

		// An archived row keeps its values, and a row with both marks frees them.
		want(t, db, "", "a task", "tenant-a", addTask, treeID(2, 1), "plan", nil, 0)
		want(t, db, "", "the archive of the task", "tenant-a", mark(archiveRow, "tasks"), treeID(2, 1))
		want(t, db, "23505", "a task with the name of an archived one", "tenant-a", addTask, treeID(2, 2), "plan", nil, 0)
		want(t, db, "", "the trash of the archived task", "tenant-a", mark(trashRow, "tasks"), treeID(2, 1))
		want(t, db, "", "a task with its name", "tenant-a", addTask, treeID(2, 2), "plan", nil, 0)
		want(t, db, "23505", "the return of the task while its name is taken", "tenant-a", mark(restoreRow, "tasks"), treeID(2, 1))
	})

	t.Run("ST-SUP-RC01-OC60-T06 A row in the trash is not in the sum of a sum_limit, and a row that comes back over the limit is refused, alone and below a row", func(t *testing.T) {
		db := fresh(t)
		// failed gives the constraint and the column that a write of tenant-a names.
		failed := func(statement string, args ...any) string {
			t.Helper()
			var out string
			asRole(t, db, tenancy.RuntimeRole, "tenant-a", func(tx *sql.Tx) {
				var refused *pgconn.PgError
				if _, err := tx.Exec(statement, args...); errors.As(err, &refused) {
					out = refused.Code + " " + refused.ConstraintName + " " + refused.ColumnName
				}
			})
			return out
		}
		want(t, db, "", "a task of 60", "tenant-a", addTask, treeID(1, 1), "one", spaceID(1), 60)
		want(t, db, "", "a task of 40", "tenant-a", addTask, treeID(1, 2), "two", spaceID(1), 40)
		want(t, db, "", "the archive of the task of 60", "tenant-a", mark(archiveRow, "tasks"), treeID(1, 1))
		if got := failed(addTask, treeID(1, 3), "three", spaceID(1), 1); got != "23514 tasks_in_budget amount" {
			t.Errorf("a task of 1 beside an archived one of 60 gives %q", got)
		}
		want(t, db, "", "the trash of the task of 60", "tenant-a", mark(trashRow, "tasks"), treeID(1, 1))
		want(t, db, "", "a task of 60 in its place", "tenant-a", addTask, treeID(1, 3), "three", spaceID(1), 60)
		want(t, db, "", "a write of the row in the trash", "tenant-a", `UPDATE public."tasks" SET "name" = 'gone' WHERE "id" = $1`, treeID(1, 1))
		if got := failed(mark(restoreRow, "tasks"), treeID(1, 1)); got != "23514 tasks_in_budget amount" {
			t.Errorf("the return of the task of 60 over the limit gives %q", got)
		}
		want(t, db, "", "a limit of 160", "tenant-a", `UPDATE public."budgets" SET "limit" = 160 WHERE "id" = $1`, spaceID(1))
		want(t, db, "", "the return of the task of 60 below the limit", "tenant-a", mark(restoreRow, "tasks"), treeID(1, 1))
		want(t, db, "23514", "a limit under the sum", "tenant-a", `UPDATE public."budgets" SET "limit" = 159 WHERE "id" = $1`, spaceID(1))
		want(t, db, "", "the trash of the task of 40", "tenant-a", mark(trashRow, "tasks"), treeID(1, 2))
		want(t, db, "", "a limit that the live rows keep", "tenant-a", `UPDATE public."budgets" SET "limit" = 120 WHERE "id" = $1`, spaceID(1))

		// 2,000 rows of 1 below a folder, half of them of each of two budgets.
		want(t, db, "", "a second budget", "tenant-a", addBudget, spaceID(2), 1000)
		want(t, db, "", "the limit of the first", "tenant-a", `UPDATE public."budgets" SET "limit" = 1000 WHERE "id" = $1`, spaceID(1))
		want(t, db, "", "a folder", "tenant-a", addNode, treeID(3, 1), spaceID(1), nil, "folder", "f", "f")
		if _, err := db.Exec(`INSERT INTO public.nodes (tenant_id, id, space_id, parent_id, kind, name, number, budget_id, amount) SELECT 'tenant-a', gen_random_uuid(), $1::uuid, $2::uuid, 'leaf', n, n,
 CASE WHEN n % 2 = 0 THEN $1::uuid ELSE $3::uuid END, 1 FROM generate_series(1, 2000) n`, spaceID(1), treeID(3, 1), spaceID(2)); err != nil {
			t.Fatal(err)
		}
		const back = `UPDATE public."nodes" SET "trashed_under" = NULL WHERE "trashed_under" = $1`
		want(t, db, "", "the trash of the rows below", "tenant-a", `UPDATE public."nodes" SET "trashed_under" = $1 WHERE "parent_id" = $1`, treeID(3, 1))
		want(t, db, "", "a row of 1 in their place", "tenant-a", `INSERT INTO public."nodes" ("id", "space_id", "kind", "name", "number", "budget_id", "amount") VALUES ($1, $2, 'leaf', 'x', 'x', $3, 1)`, treeID(3, 2), spaceID(1), spaceID(2))
		if got := failed(back, treeID(3, 1)); got != "23514 nodes_in_budget amount" {
			t.Errorf("the return of the rows below over one of the limits gives %q", got)
		}
		want(t, db, "", "the delete of the row of 1", "tenant-a", `DELETE FROM public."nodes" WHERE "id" = $1`, treeID(3, 2))
		// The restore trigger checks each budget once for the statement, and not once for each row.
		asRole(t, db, tenancy.RuntimeRole, "tenant-a", func(tx *sql.Tx) {
			rows, err := tx.Query("EXPLAIN (ANALYZE, TIMING OFF, COSTS OFF) "+back, treeID(3, 1))
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var plan []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				plan = append(plan, line)
			}
			if text := strings.Join(plan, "\n"); rows.Err() != nil || !strings.Contains(text, "Trigger nodes_in_budget_restore: calls=1") {
				t.Errorf("the return of 2,000 rows runs (%v)\n%s", rows.Err(), text)
			}
		})
		want(t, db, "", "the return of the rows below", "tenant-a", back, treeID(3, 1))
		// An update of a live row is checked as before.
		want(t, db, "23514", "a live row over the limit", "tenant-a", `UPDATE public."nodes" SET "amount" = 2 WHERE "number" = '2'`)
	})

	// release makes a database of a first release, with its tenant list and rows of the two tenants, and gives a run of
	// the job of a release on it.
	release := func(t *testing.T, first func(context.Context, *sql.Conn) error, access string) (*sql.DB, func(migrate func(context.Context, *sql.Conn) error) error) {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, first, access)
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("SET ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize() + "; " + list + "; RESET ROLE; INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a'), ('tenant-b')"); err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			want(t, db, "", "a space", tenant, addSpace, spaceID(1))
			want(t, db, "", "a budget", tenant, addBudget, spaceID(1), 100)
			want(t, db, "", "a folder", tenant, addNode, treeID(1, 1), spaceID(1), nil, "folder", "secret-name", "1")
			want(t, db, "", "a row below", tenant, addNode, treeID(1, 2), spaceID(1), treeID(1, 1), "main", "secret-name", "2")
			want(t, db, "", "a task", tenant, addTask, treeID(2, 1), "secret-name", spaceID(1), 60)
		}
		job := stdlib.OpenDB(*own)
		t.Cleanup(func() { job.Close() })
		return db, func(run func(context.Context, *sql.Conn) error) error {
			conn, err := job.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			return run(ctx, conn)
		}
	}
	base := func(t *testing.T) (*sql.DB, func(migrate func(context.Context, *sql.Conn) error) error) {
		t.Helper()
		return release(t, func(ctx context.Context, conn *sql.Conn) error { return marksbase.Migrate(ctx, conn) }, "marksbase_access.json")
	}
	on := func(ctx context.Context, conn *sql.Conn) error { return markson.Migrate(ctx, conn) }
	onDone := func(ctx context.Context, conn *sql.Conn) error { return marksondone.Migrate(ctx, conn) }
	off := func(ctx context.Context, conn *sql.Conn) error { return marksoff.Migrate(ctx, conn) }
	offDone := func(ctx context.Context, conn *sql.Conn) error { return marksoffdone.Migrate(ctx, conn) }
	// refusal gives the refusal of a job, with the class of its fault, and fails the test when it holds a value of a row.
	refusal := func(t *testing.T, err error) (string, string) {
		t.Helper()
		var refused interface{ Refusal() string }
		var named interface {
			FaultClass() string
			FaultRemedy() string
		}
		if !errors.As(err, &refused) || !errors.As(err, &named) || named.FaultRemedy() == "" {
			t.Fatalf("the job gives %v, want a refusal with a fault", err)
		}
		for _, value := range []string{"00000000-", "tenant-a", "tenant-b", "tenant-c", "secret-name", "person-1"} {
			if strings.Contains(err.Error(), value) || strings.Contains(refused.Refusal(), value) {
				t.Errorf("the refusal %q holds the value %s", err, value)
			}
		}
		return refused.Refusal(), named.FaultClass()
	}
	// runs reports a process of the release whose last migration is release, and stopped takes the report away.
	runs := func(t *testing.T, db *sql.DB, release string) {
		t.Helper()
		if _, err := db.Exec(`INSERT INTO stego_schema.releases (holder, release, version, every_ms, seen_at) VALUES ('h', $1, 'v1', 60000, now())`, release); err != nil {
			t.Fatal(err)
		}
	}
	stopped := func(t *testing.T, db *sql.DB) {
		t.Helper()
		if _, err := db.Exec(`DELETE FROM stego_schema.releases`); err != nil {
			t.Fatal(err)
		}
	}
	// shape gives the columns, constraints, indexes, triggers and functions of the tables of the declaration.
	shape := func(t *testing.T, db *sql.DB) string {
		t.Helper()
		var text string
		if err := db.QueryRow(`WITH t AS (SELECT oid, relname FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace AND relname IN ('nodes', 'tasks', 'budgets', 'spaces'))
SELECT string_agg(line, E'\n' ORDER BY line COLLATE "C") FROM (
 SELECT i.indexdef AS line FROM pg_catalog.pg_indexes i JOIN t ON i.schemaname = 'public' AND i.tablename = t.relname UNION ALL
 SELECT t.relname || ' ' || k.conname || ' ' || pg_catalog.pg_get_constraintdef(k.oid) || ' ' || k.convalidated FROM pg_catalog.pg_constraint k JOIN t ON t.oid = k.conrelid UNION ALL
 SELECT t.relname || ' ' || a.attname || ' ' || pg_catalog.format_type(a.atttypid, a.atttypmod) || ' ' || a.attnotnull FROM pg_catalog.pg_attribute a JOIN t ON t.oid = a.attrelid WHERE a.attnum > 0 AND NOT a.attisdropped UNION ALL
 SELECT t.relname || ' ' || c.relrowsecurity || c.relforcerowsecurity FROM t JOIN pg_catalog.pg_class c ON c.oid = t.oid UNION ALL
 SELECT pg_catalog.pg_get_triggerdef(g.oid) || ' ' || pg_catalog.md5(p.prosrc) FROM pg_catalog.pg_trigger g JOIN t ON t.oid = g.tgrelid JOIN pg_catalog.pg_proc p ON p.oid = g.tgfoid WHERE NOT g.tgisinternal UNION ALL
 SELECT 'function ' || p.proname FROM pg_catalog.pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND p.proname NOT LIKE 'stego_%') s`).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text
	}
	same := func(t *testing.T, db *sql.DB, run func(context.Context, *sql.Conn) error, access, what string) {
		t.Helper()
		freshCfg, made := database(t, cfg, admin)
		migrate(t, freshCfg, made, run, access)
		old, now := strings.Split(shape(t, db), "\n"), strings.Split(shape(t, made), "\n")
		for _, line := range old {
			if !slices.Contains(now, line) {
				t.Errorf("%s has, and a new database has not, %s", what, line)
			}
		}
		for _, line := range now {
			if !slices.Contains(old, line) {
				t.Errorf("%s has not, and a new database has, %s", what, line)
			}
		}
	}

	t.Run("ST-SUP-RC01-OC60-T07 The steps of trash and archive on a table with rows give the schema of a new database, the release before goes on writing it, and no value is there twice", func(t *testing.T) {
		db, run := base(t)
		if err := run(on); err != nil {
			t.Fatal(err)
		}
		if err := run(on); err != nil {
			t.Errorf("a second run of the job gives %v", err)
		}
		manifestHolds(t, db, markson.SchemaManifest, "the release of the expand steps refuses the database")
		// A pod of the release before that starts again gives an alert for the objects of the marks, and serves.
		before := func(what string, m manifest.Manifest) {
			t.Helper()
			conn, err := db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			defer conn.ExecContext(ctx, "RESET ROLE")
			var mismatch *manifest.Mismatch
			if err := manifest.Check(ctx, conn, owned(m)); errors.As(err, &mismatch) {
				if len(mismatch.Blocking) > 0 {
					t.Errorf("%s: %v block the release before", what, mismatch.Blocking)
				}
				for _, fault := range mismatch.Faults {
					if !strings.Contains(fault, "_live") && !strings.Contains(fault, "_marked") && !strings.Contains(fault, "ed_at_check") && !strings.Contains(fault, "ed_at_unmarked") && !strings.Contains(fault, "in_budget") {
						t.Errorf("%s: the release before refuses %s", what, fault)
					}
				}
			} else if err != nil {
				t.Errorf("%s: %v", what, err)
			}
		}
		before("after the expand steps", marksbase.SchemaManifest)
		want(t, db, "", "a write of the release before", "tenant-a", addNode, treeID(1, 3), spaceID(1), treeID(1, 1), "leaf", "n", "3")
		want(t, db, "", "a change of the release before", "tenant-a", `UPDATE public."tasks" SET "amount" = 50 WHERE "id" = $1`, treeID(2, 1))
		want(t, db, "23505", "a double of the release before", "tenant-a", addTask, treeID(2, 2), "secret-name", nil, 0)

		// The new release has the mark. Until the contract step the old index keeps the value of the row in the trash.
		want(t, db, "", "the trash of a task", "tenant-a", mark(trashRow, "tasks"), treeID(2, 1))
		want(t, db, "23505", "the name of a task in the trash between the steps", "tenant-a", addTask, treeID(2, 2), "secret-name", nil, 0)
		want(t, db, "", "its amount", "tenant-a", addTask, treeID(2, 2), "other", spaceID(1), 100)

		runs(t, db, "100_tenancy_row_security")
		text, class := refusal(t, run(onDone))
		if class != "schema_change.release_before_running" || !strings.Contains(text, "node-trash") || !strings.Contains(text, "they still need the unique indexes that hold each row") || !strings.Contains(text, "v1 (1 processes)") {
			t.Errorf("the contract step beside the release before gives %q of the class %s", text, class)
		}
		want(t, db, "23505", "the name after the refused contract step", "tenant-a", addTask, treeID(2, 3), "secret-name", nil, 0)
		stopped(t, db)
		runs(t, db, markson.SchemaRelease)
		if err := run(onDone); err != nil {
			t.Fatalf("the contract step beside the release of the expand steps gives %v", err)
		}
		if err := run(onDone); err != nil {
			t.Errorf("a second run of the contract step gives %v", err)
		}
		manifestHolds(t, db, marksondone.SchemaManifest, "the release of the contract steps refuses the database")
		manifestHolds(t, db, markson.SchemaManifest, "the release of the expand steps refuses the database after the contract steps")
		want(t, db, "", "the name of the task in the trash", "tenant-a", addTask, treeID(2, 3), "secret-name", nil, 0)
		want(t, db, "23505", "a double", "tenant-a", addTask, treeID(2, 4), "secret-name", nil, 0)
		same(t, db, onDone, "marksondone_access.json", "the table with rows after the steps")
		same(t, db, func(ctx context.Context, conn *sql.Conn) error { return marksfresh.Migrate(ctx, conn) }, "marksfresh_access.json", "the table with rows after the steps, beside a first release,")
	})

	t.Run("ST-SUP-RC01-OC60-T08 Each step of an untrash and an unarchive refuses with the count of the marked rows of every tenant, no release marks a row after it, and the table ends as one that had no mark", func(t *testing.T) {
		db, run := base(t)
		if err := run(onDone); err != nil {
			t.Fatal(err)
		}
		// Rows in the trash of two tenants of the tenant list and of one that is not in it, and an archived row.
		for _, statement := range []string{`INSERT INTO public.tasks (tenant_id, id, name) VALUES ('tenant-c', gen_random_uuid(), 'secret-name')`,
			`UPDATE public.tasks SET trashed_at = now(), trashed_by = 'person-1'`,
			`UPDATE public.nodes SET trashed_at = now(), trashed_by = 'person-1' WHERE tenant_id = 'tenant-b' AND parent_id IS NULL`,
			`UPDATE public.nodes SET trashed_under = parent_id WHERE tenant_id = 'tenant-b' AND parent_id IS NOT NULL`,
			`UPDATE public.nodes SET archived_at = now(), archived_by = 'person-1' WHERE tenant_id = 'tenant-a' AND parent_id IS NOT NULL`} {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		// waits checks that the job waits for the rows, and that the refused step changed nothing.
		waits := func(run error, step string, counts ...string) {
			t.Helper()
			text, class := refusal(t, run)
			if class != "schema_change.rows_marked" {
				t.Errorf("the class of the fault is %s", class)
			}
			for _, part := range append(counts, step) {
				if !strings.Contains(text, part) {
					t.Errorf("the refusal %q does not say %q", text, part)
				}
			}
		}
		before := shape(t, db)
		waits(run(off), "step_0007_node-untrash_expand", "public.nodes", "1 rows have trashed_at set and 1 rows have trashed_under set")
		if after := shape(t, db); after != before {
			t.Errorf("the refused step changed the tables to\n%s", after)
		}
		want(t, db, "", "the trash of a row after the refused step", "tenant-a", mark(trashRow, "nodes"), treeID(1, 1))
		want(t, db, "", "its return", "tenant-a", mark(restoreRow, "nodes"), treeID(1, 1))
		want(t, db, "", "the return of the folder", "tenant-b", mark(restoreRow, "nodes"), treeID(1, 1))
		want(t, db, "", "the return of the row below", "tenant-b", `UPDATE public."nodes" SET "trashed_under" = NULL`)

		// The trash of the nodes goes, and the step of their archive waits.
		waits(run(off), "step_0008_node-unarchive_expand", "1 rows have archived_at set")
		for what, statement := range map[string]string{"the trash": mark(trashRow, "nodes"), "a mark below": `UPDATE public."nodes" SET "trashed_under" = "id" WHERE "id" = $1`} {
			want(t, db, "23514", what+" after the count", "tenant-a", statement, treeID(1, 1))
		}
		want(t, db, "23505", "a double between the steps", "tenant-a", addNode, treeID(1, 4), spaceID(1), nil, "leaf", "n", "2")
		want(t, db, "", "the archive of a row before its step", "tenant-a", mark(archiveRow, "nodes"), treeID(1, 1))
		if _, err := db.Exec(`UPDATE public.nodes SET archived_at = NULL, archived_by = NULL`); err != nil {
			t.Fatal(err)
		}
		waits(run(off), "step_0009_task-untrash_expand", "public.tasks", "3 rows have trashed_at set")
		if _, err := db.Exec(`DELETE FROM public.tasks WHERE trashed_at IS NOT NULL`); err != nil {
			t.Fatal(err)
		}
		if err := run(off); err != nil {
			t.Fatal(err)
		}
		manifestHolds(t, db, marksoff.SchemaManifest, "the release of the expand steps refuses the database")
		want(t, db, "23514", "the archive after the count", "tenant-a", mark(archiveRow, "nodes"), treeID(1, 1))
		want(t, db, "", "a write of the release before", "tenant-a", addNode, treeID(1, 4), spaceID(1), nil, "leaf", "n", "4")

		runs(t, db, marksondone.SchemaRelease)
		if text, class := refusal(t, run(offDone)); class != "schema_change.release_before_running" || !strings.Contains(text, "they still need the columns of the mark") {
			t.Errorf("the contract step beside the release before gives %q of the class %s", text, class)
		}
		stopped(t, db)
		// A person who takes the CHECK away and marks a row by hand stops the contract step too.
		if _, err := db.Exec(`ALTER TABLE public.nodes DROP CONSTRAINT nodes_trashed_at_unmarked; UPDATE public.nodes SET trashed_at = now(), trashed_by = 'person-1' WHERE number = '4'`); err != nil {
			t.Fatal(err)
		}
		waits(run(offDone), "step_0011_node-untrash_contract", "1 rows have trashed_at set")
		if _, err := db.Exec(`DELETE FROM public.nodes WHERE number = '4'`); err != nil {
			t.Fatal(err)
		}
		runs(t, db, marksoff.SchemaRelease)
		if err := run(offDone); err != nil {
			t.Fatal(err)
		}
		if err := run(offDone); err != nil {
			t.Errorf("a second run of the contract steps gives %v", err)
		}
		manifestHolds(t, db, marksoffdone.SchemaManifest, "the release of the contract steps refuses the database")
		manifestHolds(t, db, marksoff.SchemaManifest, "the release of the expand steps refuses the database after the contract steps")
		same(t, db, offDone, "marksoffdone_access.json", "the table with rows after the steps")
		same(t, db, func(ctx context.Context, conn *sql.Conn) error { return marksbase.Migrate(ctx, conn) }, "marksbase_access.json", "the table with rows after the steps, beside a release with no mark,")
	})

	t.Run("ST-SUP-RC01-OC60-T09 On 40,000 rows under row-level security each statement that reads or writes marked rows reads an index, and a list of them sorts nothing", func(t *testing.T) {
		db := fresh(t)
		// Two tenants of 100 folders with 199 rows each. In each tenant 200 rows have each mark, and the rows of three folders are below a row in
		// the trash.
		for _, statement := range []string{
			`INSERT INTO public.nodes (tenant_id, id, space_id, parent_id, kind, name, number) SELECT t, ('00000000-0000-7000-8000-' || lpad(f::text, 6, '0') || lpad(k::text, 6, '0'))::uuid, '` + spaceID(1) + `',
 CASE WHEN k > 1 THEN ('00000000-0000-7000-8000-' || lpad(f::text, 6, '0') || '000001')::uuid END, 'leaf', 'n' || f || '-' || k, 'n' || f || '-' || k
 FROM unnest(ARRAY['tenant-a', 'tenant-b']) t, generate_series(1, 100) f, generate_series(1, 200) k ORDER BY k, f`,
			`UPDATE public.nodes SET trashed_at = now() - random() * interval '30 days', trashed_by = 'p' WHERE (name LIKE 'n%-50' OR name LIKE 'n%-60')`,
			`UPDATE public.nodes SET archived_at = now() - random() * interval '30 days', archived_by = 'p' WHERE (name LIKE 'n%-70' OR name LIKE 'n%-80')`,
			`UPDATE public.nodes SET trashed_under = parent_id WHERE parent_id IS NOT NULL AND name ~ '^n[789]-' AND trashed_at IS NULL`,
			`VACUUM ANALYZE public.nodes`,
		} {
			if _, err := db.Exec(statement); err != nil {
				t.Fatal(err)
			}
		}
		const nodes = `public."nodes"`
		root, now := treeID(7, 1), "2027-01-01T00:00:00Z"
		const ended = `SELECT "id", "trashed_at", "trashed_by" FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "trashed_at" <= $2 AND ($4::timestamptz IS NULL OR ("trashed_at", "id") > ($4, $5::uuid)) ORDER BY "trashed_at", "id" LIMIT $3`
		cases := []struct {
			treePlan
			sorted bool
		}{
			{treePlan{"the trash of a row", `UPDATE ` + nodes + ` SET "trashed_at" = pg_catalog.now(), "trashed_by" = $4, "version" = "version" + 1 WHERE "tenant_id" = $1 AND "id" = $2 AND "version" = $3 AND "trashed_at" IS NULL RETURNING "version", "trashed_at", "archived_at"`,
				[]any{"tenant-a", root, 1, "p"}, "nodes_pkey"}, false},
			{treePlan{"the return of a row", `UPDATE ` + nodes + ` SET "trashed_at" = NULL, "trashed_by" = NULL, "version" = "version" + 1 WHERE "tenant_id" = $1 AND "id" = $2 AND "version" = $3 AND "trashed_at" IS NOT NULL RETURNING "version", "trashed_at", "archived_at"`,
				[]any{"tenant-a", root, 1}, "nodes_"}, false},
			{treePlan{"the first rows whose time has ended", ended, []any{"tenant-a", now, 100, nil, nil}, "nodes_trashed_at_marked"}, false},
			{treePlan{"the next rows whose time has ended", ended, []any{"tenant-a", now, 100, "2026-01-01T00:00:00Z", root}, "nodes_trashed_at_marked"}, false},
			{treePlan{"the marks of rows and of the rows above them", `WITH RECURSIVE up AS (SELECT "id", "parent_id", "tree_removed_at", "trashed_at", "archived_at" FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "id" = ANY ($2::text[]::uuid[])
 UNION SELECT u.* FROM up CROSS JOIN LATERAL (SELECT n."id", n."parent_id", n."tree_removed_at", n."trashed_at", n."archived_at" FROM ` + nodes + ` AS n WHERE n."tenant_id" = $1 AND n."id" = up."parent_id" OFFSET 0) AS u
 WHERE up."tree_removed_at" IS NULL) SELECT "id", "parent_id", "tree_removed_at" IS NOT NULL, "trashed_at", "archived_at" FROM up`,
				[]any{"tenant-a", []string{treeID(7, 2), treeID(8, 2)}}, "nodes_pkey"}, false},
			{treePlan{"the first page of the trash", `SELECT "id", "trashed_at" FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "trashed_at" IS NOT NULL AND "tree_removed_at" IS NULL ORDER BY "trashed_at" DESC, "id" DESC LIMIT $2`,
				[]any{"tenant-a", 100}, "nodes_trashed_at_marked"}, false},
			{treePlan{"the next page of the trash", `SELECT "id", "trashed_at" FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "trashed_at" IS NOT NULL AND ("trashed_at", "id") < ($2, $3) AND "tree_removed_at" IS NULL ORDER BY "trashed_at" DESC, "id" DESC LIMIT $4`,
				[]any{"tenant-a", now, root, 100}, "nodes_trashed_at_marked"}, false},
			{treePlan{"the first page of the archive", `SELECT "id", "archived_at" FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "archived_at" IS NOT NULL AND "trashed_at" IS NULL ORDER BY "archived_at" DESC, "id" DESC LIMIT $2`,
				[]any{"tenant-a", 100}, "nodes_archived_at_marked"}, false},
			{treePlan{"a tenant with a mark", `SELECT EXISTS (SELECT 1 FROM ` + nodes + ` WHERE "tenant_id" = $1 AND "trashed_at" IS NOT NULL)`, []any{"tenant-a"}, "nodes_trashed_at_marked"}, false},
			// The rows below a row in the trash, the values that are taken, and the way back. The update names the rows by an array:
			// joined to the rows of the walk, whose number PostgreSQL cannot tell, it reads the whole table for a small folder.
			{treePlan{"the trash of the rows below", `WITH RECURSIVE below (id) AS (SELECT n."id" FROM ` + nodes + ` AS n WHERE n."tenant_id" = $1 AND n."parent_id" = $2 AND n."trashed_at" IS NULL
 UNION SELECT c.id FROM below AS b CROSS JOIN LATERAL (SELECT n."id" FROM ` + nodes + ` AS n WHERE n."tenant_id" = $1 AND n."parent_id" = b.id AND n."trashed_at" IS NULL OFFSET 0) AS c (id)),
 found AS (SELECT id FROM below LIMIT $3), total AS (SELECT pg_catalog.count(*) AS n FROM found),
 marked AS (UPDATE ` + nodes + ` AS n SET "trashed_under" = $2 WHERE n."tenant_id" = $1 AND n."id" = ANY (ARRAY(SELECT f.id FROM found AS f)) AND (SELECT t.n FROM total AS t) < $3 RETURNING 1) SELECT n FROM total`,
				[]any{"tenant-a", treeID(20, 1), 100001}, "nodes_parent_id_tree"}, true},
			{treePlan{"the rows below whose number is taken", `SELECT u."id" FROM ` + nodes + ` AS u WHERE u."tenant_id" = $1 AND u."trashed_under" = $2 AND EXISTS (SELECT 1 FROM ` + nodes + ` AS l
 WHERE l."tenant_id" = $1 AND l."tenant_id" COLLATE pg_catalog."C" = $1 AND l."number" COLLATE pg_catalog."C" = u."number" AND l."trashed_at" IS NULL AND l."trashed_under" IS NULL) ORDER BY u."id" LIMIT $3`,
				[]any{"tenant-a", root, 100}, "nodes_trashed_under_marked"}, true},
			{treePlan{"the return of the rows below", `UPDATE ` + nodes + ` SET "trashed_under" = NULL WHERE "tenant_id" = $1 AND "trashed_under" = $2`, []any{"tenant-a", root}, "nodes_trashed_under_marked"}, true},
		}
		asRole(t, db, tenancy.RuntimeRole, "tenant-a", func(tx *sql.Tx) {
			for _, c := range cases {
				for _, mode := range []string{"force_custom_plan", "force_generic_plan"} {
					plan := planOf(t, tx, mode, c.statement, c.args...)
					if !strings.Contains(plan, c.index) || strings.Contains(plan, "Seq Scan") {
						t.Errorf("%s (%s) has the plan\n%s\nwant it to read %s and no whole table", c.name, mode, plan, c.index)
					}
					if !c.sorted && strings.Contains(plan, "Sort") {
						t.Errorf("%s (%s) sorts:\n%s", c.name, mode, plan)
					}
				}
			}
			if plan := planOf(t, tx, "force_generic_plan", cases[10].statement, cases[10].args...); !strings.Contains(plan, "nodes_number_live") {
				t.Errorf("the taken values read no index of the live rows:\n%s", plan)
			}
		})
	})

	t.Run("ST-SUP-RC01-OC60-T10 The refusal of a step for the content of rows says how many rows are in the trash and in the archive", func(t *testing.T) {
		db, run := release(t, func(ctx context.Context, conn *sql.Conn) error { return marksfresh.Migrate(ctx, conn) }, "marksfresh_access.json")
		// The step of a drop waits for the files of rows, also of a row in the trash. The table of the files is the part of the one
		// of the runtime that the step reads.
		if _, err := db.Exec(`CREATE SCHEMA stego_files; CREATE TABLE stego_files.files (tenant_id text, id uuid, entity_id text, field_id text, row_id text, state text);
GRANT USAGE ON SCHEMA stego_files TO ` + pgx.Identifier{tenancy.OwnerRole}.Sanitize() + `; GRANT SELECT ON stego_files.files TO ` + pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		// Two labels of one tenant have one code: the one is archived, so no list shows it.
		for k, tenant := range []string{"tenant-a", "tenant-a", "tenant-b", "tenant-b"} {
			want(t, db, "", "a label", tenant, addLabel, treeID(1, k))
		}
		want(t, db, "", "the archive of a label", "tenant-a", mark(archiveRow, "labels"), treeID(1, 0))
		want(t, db, "", "the trash of a label", "tenant-b", mark(trashRow, "labels"), treeID(1, 2))
		if _, err := db.Exec(`INSERT INTO stego_files.files SELECT tenant_id, gen_random_uuid(), 'Label', 'scan', id::text, 'ready' FROM public.labels WHERE tenant_id = 'tenant-b'`); err != nil {
			t.Fatal(err)
		}
		var held *pgconn.PgError
		if err := run(func(ctx context.Context, conn *sql.Conn) error { return marksdrop.Migrate(ctx, conn) }); !errors.As(err, &held) || held.Code != "23001" ||
			!strings.Contains(held.Message, "the drop of Label.scan waits while a row holds a file of it") || !strings.HasSuffix(held.Message, "of the rows of one tenant, 1 are in the trash or in the archive, where no list shows them") {
			t.Errorf("the step of the drop gives %v", err)
		}
		unique := func(ctx context.Context, conn *sql.Conn) error { return marksunique.Migrate(ctx, conn) }
		text, class := refusal(t, run(unique))
		if class != "schema_change.unique_duplicates" || !strings.Contains(text, "labels_code_live") || !strings.HasSuffix(text, "1 rows of public.labels are in the trash, 1 rows of public.labels are in the archive") {
			t.Errorf("the refusal is %q of the class %s", text, class)
		}
		// The label in the trash of tenant-b holds the code of a live one, which does not stop the step.
		if _, err := db.Exec(`DELETE FROM public.labels WHERE archived_at IS NOT NULL`); err != nil {
			t.Fatal(err)
		}
		if err := run(unique); err != nil {
			t.Fatal(err)
		}
		manifestHolds(t, db, marksunique.SchemaManifest, "the release refuses the database")
	})
}
