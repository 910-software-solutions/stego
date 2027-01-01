package check_test

// The three releases that take follows off each reference of a service with rows (ST-SUP-RC01-OC61): unfbase, whose
// tasks and checks follow their project and whose leaves follow a node of a tree, unfexp with the expand steps and
// unfcon with the contract steps. The host test TestTables of internal/generator/postgresadapter/tables_test.go runs it
// in the generated module.

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"

	"example.com/tables-check/tenancy"
	"example.com/tables-check/unfbase"
	"example.com/tables-check/unfcon"
	"example.com/tables-check/unfexp"
	runtimetenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestUnfollowsSteps(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()
	// before makes a database that the release before and then the release of the expand steps migrated, with the tenants
	// active and retired, and gives the run of the contract steps.
	before := func(t *testing.T) (*sql.DB, func() error) {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return unfbase.Migrate(ctx, conn) }, "unfbase_access.json")
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list, "INSERT INTO public.stego_tenants (tenant_id, retired_at) VALUES ('active', NULL), ('other', NULL), ('retired', now())"} {
			if _, err := tx.Exec(statement); err != nil {
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return unfexp.Migrate(ctx, conn) }, "unfexp_access.json")
		return db, func() error {
			job := stdlib.OpenDB(*own)
			defer job.Close()
			conn, err := job.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			return unfcon.Migrate(ctx, conn)
		}
	}
	id := func() string { return uuid.Must(uuid.NewV7()).String() }

	t.Run("ST-SUP-RC01-OC61-T03 The contract steps of an unfollows refuse while the release before reports itself, and while a removed row is left of a tenant that is not retired, each with its change and its count, and change nothing", func(t *testing.T) {
		db, contract := before(t)
		exec := func(tenant, statement string, args ...any) {
			t.Helper()
			if code := write(t, db, tenant, statement, args...); code != "" {
				t.Fatalf("%s: SQLSTATE %s", statement, code)
			}
		}
		project, free, space, root, node := id(), id(), id(), id(), id()
		for _, tenant := range []string{"active", "retired"} {
			exec(tenant, `INSERT INTO public."projects" ("id", "name", "removed_at") VALUES ($1, 'p', now())`, project)
			exec(tenant, `INSERT INTO public."tasks" ("id", "project_id", "name") VALUES ($1, $2, 'the name of a task')`, id(), project)
			exec(tenant, `INSERT INTO public."tasks" ("id", "project_id", "name") VALUES ($1, $2, 'the name of a task')`, id(), project)
		}
		// A project that is there, with a task of its own, holds nothing back.
		exec("other", `INSERT INTO public."projects" ("id", "name") VALUES ($1, 'p')`, free)
		exec("other", `INSERT INTO public."tasks" ("id", "project_id", "name") VALUES ($1, $2, 'n')`, id(), free)
		exec("other", `INSERT INTO public."spaces" ("id", "name") VALUES ($1, 's')`, space)
		exec("other", `INSERT INTO public."nodes" ("id", "space_id", "kind", "name", "tree_removed_at") VALUES ($1, $2, 'folder', 'n', now())`, root, space)
		exec("other", `INSERT INTO public."nodes" ("id", "space_id", "parent_id", "kind", "name") VALUES ($1, $2, $3, 'folder', 'n')`, node, space, root)
		exec("other", `INSERT INTO public."leafs" ("id", "node_id") VALUES ($1, $2)`, id(), node)

		refused := func(change, want string) {
			t.Helper()
			state := catalog(t, db)
			var refusal interface {
				Refusal() string
				FaultClass() string
			}
			if err := contract(); !errors.As(err, &refusal) || !strings.Contains(refusal.Refusal(), change) || !strings.Contains(refusal.Refusal(), want) {
				t.Fatalf("the contract ends with %v, want a refusal of %s with %q", err, change, want)
			}
			if want != "waits for the release before" && refusal.FaultClass() != "schema_change.removals_pending" {
				t.Errorf("the refusal has the fault class %s", refusal.FaultClass())
			}
			if strings.Contains(refusal.Refusal(), project) || strings.Contains(refusal.Refusal(), "the name of a task") || strings.Contains(refusal.Refusal(), "active") {
				t.Errorf("the refusal holds a value of a row: %s", refusal.Refusal())
			}
			if after := catalog(t, db); change == "task-ends" && !slices.Equal(state, after) {
				t.Errorf("the refused contract changed the catalog or the ledger:\n%s", strings.Join(after, "\n"))
			}
		}
		holder := strings.Repeat("e", 32)
		if _, err := db.Exec("SELECT stego_schema.release_beat($1, '001_initial', 'v', 10000)", holder); err != nil {
			t.Fatal(err)
		}
		refused("task-ends", "waits for the release before")
		if _, err := db.Exec("SELECT stego_schema.release_stop($1)", holder); err != nil {
			t.Fatal(err)
		}
		// The release of the expand steps itself holds nothing back.
		if _, err := db.Exec("SELECT stego_schema.release_beat($1, 'step_0003_leaf-ends_expand', 'v', 10000)", holder); err != nil {
			t.Fatal(err)
		}
		refused("task-ends", "2 rows are left")
		exec("active", `DELETE FROM public."tasks"`)
		// The project itself is left, and nothing hides it after the last reference that its rows follow by.
		refused("check-ends", "1 rows are left")
		exec("active", `DELETE FROM public."projects"`)
		refused("leaf-ends", "1 rows are left")
		exec("other", `DELETE FROM public."leafs"`)
		// The rest of a removed tree is the work of the tree, which every release does.
		if err := contract(); err != nil {
			t.Fatalf("the contract with no removed row left: %v", err)
		}
	})

	t.Run("ST-SUP-RC01-OC61-T04 A database that the three releases of an unfollows migrated in turn and a new one have the same schema, which the release of the expand steps takes too", func(t *testing.T) {
		db, contract := before(t)
		if err := unfbase.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release before refuses the database after the expand steps: %v", err)
		}
		if err := contract(); err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(unfexp.VerifySchema(ctx, db), unfcon.VerifySchema(ctx, db)); err != nil {
			t.Errorf("a release refuses the database after the contract steps: %v", err)
		}
		again := catalog(t, db)
		if err := contract(); err != nil {
			t.Errorf("the migration job again: %v", err)
		}
		freshCfg, fresh := database(t, cfg, admin)
		migrate(t, freshCfg, fresh, func(ctx context.Context, conn *sql.Conn) error { return unfcon.Migrate(ctx, conn) }, "unfcon_access.json")
		own := func(lines []string) string {
			return strings.Join(slices.DeleteFunc(lines, func(l string) bool { return strings.Contains(l, "stego_tenants") || strings.Contains(l, "stego_join") }), "\n")
		}
		if a, b, c := own(catalog(t, fresh)), own(catalog(t, db)), own(again); a != b || b != c {
			t.Errorf("the upgraded database and a new one differ:\n%s\n----\n%s", b, a)
		}
	})
}
