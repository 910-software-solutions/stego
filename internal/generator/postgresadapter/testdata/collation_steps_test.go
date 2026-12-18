package check_test

// The rebuild of the search indexes in the C collation (code-point order, decided by the owner, John, 2026-12-17,
// recorded in ST-SUP-Q305): a database of a release before, whose search indexes are in the default collation of the
// database and whose ledger holds the digests of the bodies that such a release applied, goes through the migration
// job of the release of boards to the C indexes, which the statements of the query runtime use; a job that stops part
// way converges on its next run. The host test TestTables of internal/generator/postgresadapter/tables_test.go runs
// it in the generated module.

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/tables-check/boards"
	"example.com/tables-check/tenancy"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/stdlib"
)

// defaultDefinition gives the definition of an index of the C collation as a release before the code-point order
// built it: the same key with no COLLATE clause.
func defaultDefinition(definition string) string {
	return strings.ReplaceAll(definition, ` COLLATE "C"`, "")
}

// oldRelease takes the database db, which the job of boards migrated, back to the state of a release before the
// code-point order: each search index in the default collation under its own name, and the ledger row of each
// migration whose body held one with the digest of the body with the default collation, which the release registers
// as an earlier digest. It checks that each such earlier digest is the digest of the golden body of that release,
// given by name in old.
func oldRelease(t *testing.T, db *sql.DB, old map[string]string) {
	t.Helper()
	for _, i := range boards.CollationIndexes() {
		if _, err := db.Exec("DROP INDEX " + i.Name); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec(defaultDefinition(i.Definition)); err != nil {
			t.Fatal(err)
		}
	}
	earlier := boards.EarlierMigrationDigests()
	if len(earlier) == 0 {
		t.Fatal("the release registers no earlier digest of a body with a search index")
	}
	for name, digests := range earlier {
		body, ok := old[name]
		if !ok {
			t.Errorf("the release registers an earlier digest of %s, which the release before did not apply", name)
			continue
		}
		// A body that holds a unique index of text has a second earlier digest, of its form in release 3.353.0, whose
		// search indexes were in the C collation already (ST-SUP-RC01-OC57); the body of the release before the
		// code-point order is one of them.
		sum := sha256.Sum256([]byte(body))
		want := hex.EncodeToString(sum[:])
		if !slices.Contains(digests, want) || len(digests) > 2 {
			t.Errorf("the earlier digests of %s are %v, want the digest %s of the body of the release before among at most two", name, digests, want)
		}
		if _, err := db.Exec(`UPDATE stego_schema.migrations SET digest = $1 WHERE version = $2`, want, name); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range old {
		if _, ok := earlier[name]; !ok && strings.Contains(body, "_search\"") {
			t.Errorf("the body of %s of the release before has a search index, and the release registers no earlier digest of it", name)
		}
	}
}

// collationState gives, for each search index of the release, the definition that the database holds and whether
// it is valid and ready, and the names of the temporary indexes of the rebuild that are there.
func collationState(t *testing.T, db *sql.DB) (map[string]string, []string) {
	t.Helper()
	got := map[string]string{}
	for _, i := range boards.CollationIndexes() {
		var definition string
		var valid bool
		err := db.QueryRow(`SELECT pg_catalog.pg_get_indexdef(i.indexrelid), i.indisvalid AND i.indisready FROM pg_catalog.pg_index i WHERE i.indexrelid = pg_catalog.to_regclass($1)`, i.Name).Scan(&definition, &valid)
		switch {
		case errors.Is(err, sql.ErrNoRows):
			got[i.Name] = "missing"
		case err != nil:
			t.Fatal(err)
		case !valid:
			got[i.Name] = "invalid " + definition
		default:
			got[i.Name] = definition
		}
	}
	rows, err := db.Query(`SELECT c.relname FROM pg_catalog.pg_class c WHERE c.relkind = 'i' AND c.relname LIKE 'stego\_cp\_%' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var temps []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		temps = append(temps, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return got, temps
}

// converged fails the test when a search index of the release is not in its C form or a temporary index is left.
func converged(t *testing.T, db *sql.DB, when string) {
	t.Helper()
	got, temps := collationState(t, db)
	for _, i := range boards.CollationIndexes() {
		if got[i.Name] != i.Definition {
			t.Errorf("%s: the index %s is %q, want %q", when, i.Name, got[i.Name], i.Definition)
		}
	}
	if len(temps) > 0 {
		t.Errorf("%s: the temporary indexes %v are left", when, temps)
	}
}

// jobConn gives a connection of a migration job as the owner role on the database of cfg.
func jobConn(t *testing.T, cfg *pgx.ConnConfig) *sql.Conn {
	t.Helper()
	job := stdlib.OpenDB(*cfg)
	t.Cleanup(func() { _ = job.Close() })
	conn, err := job.Conn(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	if _, err := conn.ExecContext(context.Background(), "SET ROLE "+pgx.Identifier{tenancy.OwnerRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	return conn
}

// fullSort tells whether a plan sorts its rows with a Sort node that is not an Incremental Sort, whose input the index
// gives in the order of its first key.
func fullSort(plan string) bool {
	for _, line := range strings.Split(plan, "\n") {
		if strings.Contains(line, "Sort  (") && !strings.Contains(line, "Incremental Sort") {
			return true
		}
	}
	return false
}

// The statements of a list of boards as the query runtime writes them for an entity of the code-point order: the
// tenant predicate in the default collation for the primary key and the row-level security, and in the C collation
// for the search index, and the text column in the C collation in its filter, its order and its cursor.
const (
	boardSearch  = `SELECT id FROM public.boards WHERE tenant_id = $1 AND tenant_id COLLATE pg_catalog."C" = $1 AND title COLLATE pg_catalog."C" = $2 ORDER BY id LIMIT $3`
	boardOrdered = `SELECT id FROM public.boards WHERE tenant_id = $1 AND tenant_id COLLATE pg_catalog."C" = $1 ORDER BY title COLLATE pg_catalog."C" ASC NULLS LAST, id ASC LIMIT $2`
	boardNext    = `SELECT id FROM public.boards WHERE tenant_id = $1 AND tenant_id COLLATE pg_catalog."C" = $1 AND (((title IS NULL OR title COLLATE pg_catalog."C" > $2)) OR (title COLLATE pg_catalog."C" = $2 AND id > $3)) ORDER BY title COLLATE pg_catalog."C" ASC NULLS LAST, id ASC LIMIT $4`
)

func TestCollationSteps(t *testing.T) {
	cfg, admin := server(t)
	ctx := context.Background()
	old := oldBodies(t)

	// upgraded makes a database that the job of boards migrated, with 20000 boards of tenant-a and 200 of tenant-b,
	// and takes it back to the release before the code-point order.
	upgraded := func(t *testing.T) (*pgx.ConnConfig, *sql.DB) {
		t.Helper()
		own, db := database(t, cfg, admin)
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		for _, rows := range []struct {
			tenant string
			n      int
		}{{"tenant-a", 20000}, {"tenant-b", 200}} {
			if code := write(t, db, rows.tenant, `INSERT INTO public."boards" ("id", "title", "note") SELECT gen_random_uuid(), 'b-' || g, 'n-' || (g % 7) FROM generate_series(1, $1::integer) g`, rows.n); code != "" {
				t.Fatalf("no boards are written: %s", code)
			}
		}
		if _, err := db.Exec(`ANALYZE public.boards`); err != nil {
			t.Fatal(err)
		}
		oldRelease(t, db, old)
		got, _ := collationState(t, db)
		for _, i := range boards.CollationIndexes() {
			if got[i.Name] != defaultDefinition(i.Definition) {
				t.Fatalf("the release before has the index %s as %q, want %q", i.Name, got[i.Name], defaultDefinition(i.Definition))
			}
		}
		return own, db
	}

	t.Run("ST-SUP-RC01-OC56-T01 The migration job takes the search indexes of a database of a release before to the C collation, which the search, the ordered page and the next page use", func(t *testing.T) {
		own, db := upgraded(t)
		var before int
		if err := db.QueryRow(`SELECT count(*) FROM public.boards`).Scan(&before); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		converged(t, db, "after the job")
		if err := boards.CheckLedger(ctx, db); err != nil {
			t.Errorf("the ledger check refuses the database after the job: %v", err)
		}
		if err := boards.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release refuses the database after the job: %v", err)
		}
		var after int
		if err := db.QueryRow(`SELECT count(*) FROM public.boards`).Scan(&after); err != nil || after != before {
			t.Errorf("the job keeps %d of %d boards (%v)", after, before, err)
		}
		// A second run changes nothing.
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		converged(t, db, "after a second job")

		// The plans are of the runtime role in a transaction of tenant-a, under row-level security (runtimePlan of
		// prefix_steps_test.go).
		for _, mode := range []string{"auto", "force_custom_plan", "force_generic_plan"} {
			// The ordered pages take their order from the index, so their plans hold no full Sort; the search orders its
			// few matching rows by the key, which an index of the tenant and the field cannot give, so it may sort them.
			for _, c := range []struct {
				name, statement string
				args            []any
				ordered         bool
			}{
				{"the search of title", boardSearch, []any{"b-7", 101}, false},
				{"the first page in the order of title", boardOrdered, []any{101}, true},
				{"the next page in the order of title", boardNext, []any{"b-500", "00000000-0000-0000-0000-000000000000", 101}, true},
			} {
				plan := runtimePlan(t, db, "tenant-a", mode, c.statement, append([]any{"tenant-a"}, c.args...)...)
				if !strings.Contains(plan, "boards_title_search") || strings.Contains(plan, "Seq Scan") || (c.ordered && fullSort(plan)) {
					t.Errorf("%s (plan_cache_mode %s) on the runtime role's pool has the plan\n%s\nwant the C index boards_title_search, no Seq Scan and, for a page in the order of title, no full Sort", c.name, mode, plan)
				}
				// EXPLAIN writes a key of the C collation that the index serves as its cast to text, such as
				// ((tenant_id)::text = ...): the index condition holds the tenant column in the C collation.
				if !strings.Contains(plan, "Index Cond: ((tenant_id)::text") && !strings.Contains(plan, "Index Cond: (((tenant_id)::text") {
					t.Errorf("%s (plan_cache_mode %s) holds the tenant column of the C collation in no index condition:\n%s", c.name, mode, plan)
				}
			}
		}
	})

	t.Run("ST-SUP-RC01-OC56-T02 A rebuild that stops part way, at the build or after the build, converges on the next run of the job, and a missing index beside a valid temporary index is not made", func(t *testing.T) {
		own, db := upgraded(t)
		// The index of the rebuild is found by its name, not its place, so an index that a later change adds to the
		// list before it does not change the case.
		var title boards.CollationIndex
		for _, i := range boards.CollationIndexes() {
			if strings.HasSuffix(i.Name, `"boards_title_search"`) {
				title = i
			}
		}
		if title.Name == "" {
			t.Fatalf("the rebuild holds no index boards_title_search: %v", boards.CollationIndexes())
		}

		// A job whose session is killed while its build of the C index waits for an older transaction leaves the
		// temporary index invalid; the next run drops it and builds it again.
		holder, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := holder.Exec(`SELECT count(*) FROM public.boards`); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		conn := jobConn(t, own)
		go func() { done <- boards.Migrate(ctx, conn) }()
		killed := false
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline) && !killed; time.Sleep(50 * time.Millisecond) {
			var n int
			if err := admin.QueryRow(`SELECT count(pg_catalog.pg_terminate_backend(pid)) FROM pg_catalog.pg_stat_activity WHERE datname = $1 AND query LIKE 'CREATE INDEX CONCURRENTLY IF NOT EXISTS "stego\_cp\_%'`, own.Database).Scan(&n); err != nil {
				t.Fatal(err)
			}
			killed = n > 0
		}
		if !killed {
			t.Fatal("no build of a temporary index waited for the older transaction")
		}
		if err := <-done; err == nil {
			t.Error("the job whose session was killed reports no error")
		}
		_ = holder.Rollback()
		got, temps := collationState(t, db)
		if got[title.Name] != defaultDefinition(title.Definition) || len(temps) != 1 {
			t.Fatalf("after the killed build the index is %q and the temporary indexes are %v, want the old index and one invalid temporary index", got[title.Name], temps)
		}
		var invalid bool
		if err := db.QueryRow(`SELECT NOT i.indisvalid FROM pg_catalog.pg_index i WHERE i.indexrelid = pg_catalog.to_regclass($1)`, title.Temp).Scan(&invalid); err != nil || !invalid {
			t.Fatalf("the killed build left the temporary index valid (%v)", err)
		}
		if err := boards.VerifySchema(ctx, db); err != nil {
			t.Errorf("the release refuses the database after the killed build: %v", err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		converged(t, db, "after the run after the killed build")

		// A job that stopped after its build, before the swap: the old index and the valid temporary index.
		oldRelease(t, db, old)
		if _, err := db.Exec(strings.Replace(title.Build, "CONCURRENTLY IF NOT EXISTS ", "", 1)); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		converged(t, db, "after the run after a stop before the swap")

		// No index of the name with a valid temporary index beside it: the swap drops and renames in one transaction,
		// so no run of the job leaves this state, and the job does not make the index from the temporary one. It leaves
		// both as they are, and the check of the schema manifest refuses the database (ST-SUP-RC01-OC12-T08).
		oldRelease(t, db, old)
		if _, err := db.Exec(strings.Replace(title.Build, "CONCURRENTLY IF NOT EXISTS ", "", 1)); err != nil {
			t.Fatal(err)
		}
		if _, err := db.Exec("DROP INDEX " + title.Name); err != nil {
			t.Fatal(err)
		}
		migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
		if got, temps := collationState(t, db); got[title.Name] != "missing" || len(temps) != 1 {
			t.Errorf("after the job over a missing index with a valid temporary index the index is %q and the temporary indexes are %v, want it missing and the temporary index left as it was", got[title.Name], temps)
		}
	})

	t.Run("ST-SUP-RC01-OC56-T03 The swap waits behind a reader of the table at most its lock timeout at a time, so a write behind it waits no longer, and the job completes", func(t *testing.T) {
		own, db := upgraded(t)
		// The temporary indexes are built, as by a job that stopped before its swaps, so the job of this case only
		// swaps: a build CONCURRENTLY waits for the reader by design, and blocks no write while it waits.
		for _, i := range boards.CollationIndexes() {
			if _, err := db.Exec(strings.Replace(i.Build, "CONCURRENTLY IF NOT EXISTS ", "", 1)); err != nil {
				t.Fatal(err)
			}
		}
		// A reader that holds its lock on boards for 3 s: each try of the swap waits 1 s for its lock, gives it up, and
		// tries again after a pause, until the reader commits.
		reader := make(chan error, 1)
		go func() {
			_, err := db.Exec(`SELECT count(*), pg_catalog.pg_sleep(3) FROM public.boards`)
			reader <- err
		}()
		time.Sleep(200 * time.Millisecond)
		job := make(chan error, 1)
		conn := jobConn(t, own)
		started := time.Now()
		go func() { job <- boards.Migrate(ctx, conn) }()
		// Writes of tenant-b while the swap waits: each waits at most the lock timeout of the swap, 1 s, and a margin.
		var slowest time.Duration
		for i := 0; i < 6; i++ {
			time.Sleep(300 * time.Millisecond)
			begun := time.Now()
			if code := write(t, db, "tenant-b", `INSERT INTO public."boards" ("id", "title") VALUES (gen_random_uuid(), 'w')`); code != "" {
				t.Errorf("a write while the swap waits fails with %s", code)
			}
			slowest = max(slowest, time.Since(begun))
		}
		if err := <-job; err != nil {
			t.Fatalf("the job behind a reader: %v", err)
		}
		if err := <-reader; err != nil {
			t.Fatal(err)
		}
		t.Logf("the job took %v, and the slowest write %v", time.Since(started), slowest)
		if slowest > 2*time.Second {
			t.Errorf("a write waited %v behind the swap, want at most the lock timeout of 1 s and a margin", slowest)
		}
		converged(t, db, "after the job behind a reader")
	})

	t.Run("ST-SUP-RC01-OC56-T04 The migration job converts only a search index of its earlier form, and leaves a missing index, one on other columns or with a predicate as it is", func(t *testing.T) {
		var title string
		for _, i := range boards.CollationIndexes() {
			if strings.HasSuffix(i.Name, `"boards_title_search"`) {
				title = i.Name
			}
		}
		if title == "" {
			t.Fatal("the release rebuilds no index boards_title_search")
		}
		for _, c := range []struct{ name, statement, want string }{
			{"a missing index", "DROP INDEX " + title, "missing"},
			{"an index on other columns", "DROP INDEX " + title + `; CREATE INDEX boards_title_search ON public.boards (tenant_id, id)`,
				"CREATE INDEX boards_title_search ON public.boards USING btree (tenant_id, id)"},
			{"an index with a predicate", "DROP INDEX " + title + `; CREATE INDEX boards_title_search ON public.boards (tenant_id, title) WHERE title <> ''`,
				"CREATE INDEX boards_title_search ON public.boards USING btree (tenant_id, title) WHERE (title <> ''::text)"},
		} {
			t.Run(c.name, func(t *testing.T) {
				own, db := database(t, cfg, admin)
				migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
				if _, err := db.Exec(c.statement); err != nil {
					t.Fatal(err)
				}
				// The job of the release passes, and changes nothing of the index: the check of the schema manifest
				// (ST-SUP-RC01-OC12), which the migration job of the service runs before its backfills, refuses it.
				migrate(t, own, db, func(ctx context.Context, conn *sql.Conn) error { return boards.Migrate(ctx, conn) }, "boards_access.json")
				got, temps := collationState(t, db)
				if got[title] != c.want || len(temps) != 0 {
					t.Errorf("after the job the index is %q and the temporary indexes are %v, want %q and none", got[title], temps, c.want)
				}
				if err := boards.VerifySchema(ctx, db); err != nil {
					t.Errorf("the marker check refuses the database: %v", err)
				}
			})
		}
	})
}

// oldBodies reads the migration bodies of boards as the release before the code-point order wrote them: the golden
// file boards_steps_before_code_point.sql, which the host test writes beside this file, each body after a line
// == <name>.sql.
func oldBodies(t *testing.T) map[string]string {
	t.Helper()
	data, err := os.ReadFile("boards_steps_before_code_point.sql")
	if err != nil {
		t.Fatal(err)
	}
	bodies := map[string]string{}
	for _, part := range strings.Split(string(data), "== ")[1:] {
		name, body, _ := strings.Cut(part, "\n")
		bodies[strings.TrimSuffix(name, ".sql")] = body
	}
	if len(bodies) == 0 {
		t.Fatal("the golden file holds no migration body")
	}
	return bodies
}
