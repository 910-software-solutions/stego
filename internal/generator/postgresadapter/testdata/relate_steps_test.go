package check_test

// The page statement of the relate job of relate, the release of ST-SUP-RC01-OC52-T01 with the relate steps of the
// relations tenant and approver of Payout, on PostgreSQL (security review sec-40, L2). The host test TestTables of
// internal/generator/postgresadapter/tables_test.go runs it in the generated module.

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"example.com/tables-check/relate"
	"example.com/tables-check/tenancy"
	runtimetenant "github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

func TestRelatePlans(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()

	t.Run("ST-SUP-RC01-OC52-T03 The page statement of the relate job reads the page from the primary key index with no sort", func(t *testing.T) {
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return relate.Migrate(ctx, conn) }, "relate_access.json")
		list, err := runtimetenant.Migration("public", tenancy.RuntimeRole)
		if err != nil {
			t.Fatal(err)
		}
		tx, err := db.Begin()
		if err != nil {
			t.Fatal(err)
		}
		for _, statement := range []string{"SET LOCAL ROLE " + pgx.Identifier{tenancy.OwnerRole}.Sanitize(), list,
			"INSERT INTO public.stego_tenants (tenant_id) VALUES ('tenant-a'), ('tenant-b')"} {
			if _, err := tx.Exec(statement); err != nil {
				_ = tx.Rollback()
				t.Fatalf("%.60s: %v", statement, err)
			}
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		for _, tenant := range []string{"tenant-a", "tenant-b"} {
			if code := write(t, db, tenant, `INSERT INTO public."payouts" ("id", "amount", "approver_id") SELECT gen_random_uuid(), g, 'user-' || g FROM generate_series(1, 30) g`); code != "" {
				t.Fatalf("no payouts are written: %s", code)
			}
		}
		if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize() + " LOGIN PASSWORD 'relate-check'"); err != nil {
			t.Fatal(err)
		}
		runtime := own.Copy()
		runtime.User, runtime.Password = tenancy.RuntimeRole, "relate-check"
		reader := stdlib.OpenDB(*runtime)
		t.Cleanup(func() { _ = reader.Close() })

		// plan gives the plan of a page statement as the runtime role reads it in the place of tenant-a, with no
		// sequential scan, no bitmap scan and no sort where the planner has another path. A page in the order of the
		// uuid primary key has an index path with no sort; a page in the order of the text of the ID has none, so its
		// plan keeps the sort.
		plan := func(t *testing.T, statement string, args ...any) string {
			t.Helper()
			tx, err := reader.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', 'tenant-a', true), pg_catalog.set_config('enable_seqscan', 'off', true), "+
				"pg_catalog.set_config('enable_bitmapscan', 'off', true), pg_catalog.set_config('enable_sort', 'off', true)"); err != nil {
				t.Fatal(err)
			}
			rows, err := tx.QueryContext(ctx, "EXPLAIN (COSTS OFF) "+statement, args...)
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
		if len(relate.RelateChanges) != 2 {
			t.Fatalf("the release of the relates has %d relate changes, want 2", len(relate.RelateChanges))
		}
		for _, c := range relate.RelateChanges {
			for _, after := range []any{nil, uuid.NewString()} {
				got := plan(t, c.Select, "tenant-a", after, 100)
				if strings.Contains(got, "Sort") || !strings.Contains(got, "Index") || !strings.Contains(got, "payouts_pkey") {
					t.Errorf("the plan of %s does not read the page from the primary key index with no sort:\n%s", c.Change, got)
				}
			}
		}
	})
}
