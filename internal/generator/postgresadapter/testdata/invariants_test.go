package check_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"

	"example.com/tables-check/bookings"
	tenancy "example.com/tables-check/bookingtenancy"
	"example.com/tables-check/overlaps"
	"example.com/tables-check/overlaptenancy"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"
)

// The checks of the declared invariants of the postgres adapter (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19) on the local
// PostgreSQL server of localtest: the migration of the service bookings, run as the owner role, and the writes of
// the runtime role in a transaction of a tenant, as a generated command makes them.

// storeService is one generated service of the module: its migration, its schema manifest, the role migration of its
// tenancy and its roles, and the file of the grants of its runtime role.
type storeService struct {
	migrate        func(context.Context, *sql.Conn) error
	manifest       manifest.Manifest
	roles          string
	owner, runtime string
	access         string
}

// bookingService is the service bookings of the unique and sum_limit invariants (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19),
// and overlapService the service overlaps of the no_overlap invariant (ST-SUP-RC01-OC18).
var (
	bookingService = storeService{migrate: func(ctx context.Context, conn *sql.Conn) error { return bookings.Migrate(ctx, conn) },
		manifest: bookings.SchemaManifest, roles: tenancy.Roles, owner: tenancy.OwnerRole, runtime: tenancy.RuntimeRole, access: "access.json"}
	overlapService = storeService{migrate: func(ctx context.Context, conn *sql.Conn) error { return overlaps.Migrate(ctx, conn) },
		manifest: overlaps.SchemaManifest, roles: overlaptenancy.Roles, owner: overlaptenancy.OwnerRole, runtime: overlaptenancy.RuntimeRole,
		access: "overlap_access.json"}
)

// invariantDatabase makes the database of bookings on the server of STEGO_TEST_POSTGRES_DSN, as serviceDatabase does.
func invariantDatabase(t *testing.T) *sql.DB {
	t.Helper()
	return serviceDatabase(t, "STEGO_TEST_POSTGRES_DSN", bookingService)
}

// serviceDatabase makes a new database on the server that the variable names, with the roles of the tenancy
// component, runs the migration of the service as the owner role, grants the runtime role what the adapter declares,
// checks the schema manifest as the runtime role reads it at startup, and gives the administrator's connection to the
// database.
func serviceDatabase(t *testing.T, variable string, service storeService) *sql.DB {
	t.Helper()
	dsn := os.Getenv(variable)
	if dsn == "" {
		t.Fatal(variable + " names no PostgreSQL server")
	}
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*cfg)
	name := "invariants_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	if _, err := admin.Exec("CREATE DATABASE " + pgx.Identifier{name}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	own := cfg.Copy()
	own.Database = name
	db := stdlib.OpenDB(*own)
	t.Cleanup(func() {
		db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+pgx.Identifier{name}.Sanitize()+" WITH (FORCE)"); err != nil {
			t.Logf("pgtest: cleanup failed: drop the database %s: %v", name, err)
		}
		for _, role := range []string{service.runtime, service.owner} {
			if _, err := admin.Exec("DROP ROLE IF EXISTS " + pgx.Identifier{role}.Sanitize()); err != nil {
				t.Logf("pgtest: cleanup failed: drop the role %s: %v", role, err)
			}
		}
		admin.Close()
	})
	if _, err := db.Exec(service.roles); err != nil {
		t.Fatalf("role migration: %v", err)
	}
	ctx := context.Background()
	conn, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, "SET ROLE "+pgx.Identifier{service.owner}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if err := service.migrate(ctx, conn); err != nil {
		t.Fatalf("migrate as the owner role: %v", err)
	}
	if _, err := conn.ExecContext(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	conn.Close()
	data, err := os.ReadFile(service.access)
	if err != nil {
		t.Fatal(err)
	}
	var objects []struct {
		Schema, Name, Kind string
		Privileges         []string
	}
	if err := json.Unmarshal(data, &objects); err != nil {
		t.Fatal(err)
	}
	for _, object := range objects {
		if len(object.Privileges) == 0 {
			continue
		}
		kind := "TABLE"
		if object.Kind == "sequence" {
			kind = "SEQUENCE"
		}
		statement := "GRANT " + strings.Join(object.Privileges, ", ") + " ON " + kind + " " + pgx.Identifier{object.Schema, object.Name}.Sanitize() + " TO " + pgx.Identifier{service.runtime}.Sanitize()
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	if _, err := db.Exec("GRANT USAGE ON SCHEMA stego_schema TO " + pgx.Identifier{service.runtime}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	// The runtime role reads the catalog, as the service runtime does at startup: the index, the trigger and the
	// exclusion constraint of the invariants are the manifest's, so the schema check holds.
	if _, err := db.Exec("ALTER ROLE " + pgx.Identifier{service.runtime}.Sanitize() + " LOGIN PASSWORD 'invariants-check'"); err != nil {
		t.Fatal(err)
	}
	runtime := own.Copy()
	runtime.User, runtime.Password = service.runtime, "invariants-check"
	reader := stdlib.OpenDB(*runtime)
	defer reader.Close()
	m := service.manifest
	m.Owner = service.owner
	m.Tables = append([]manifest.Table(nil), m.Tables...)
	for i := range m.Tables {
		if key := m.Tables[i].TenantKey; key != nil {
			m.Tables[i].TenantKey = nil
			var kept []manifest.Constraint
			for _, c := range m.Tables[i].Constraints {
				if c.Name != key.Name {
					kept = append(kept, c)
				}
			}
			m.Tables[i].Constraints = kept
		}
	}
	if err := manifest.Check(ctx, reader, m); err != nil {
		t.Fatalf("the database that the migrations made does not hold the schema manifest: %v", err)
	}
	return db
}

// tenantTx begins a transaction of the tenant as the runtime role.
func tenantTx(t *testing.T, db *sql.DB, tenant string) *sql.Tx {
	t.Helper()
	return tenantTxAt(t, db, tenant, sql.LevelDefault)
}

// tenantTxAt begins a transaction of the tenant as the runtime role at the isolation level.
func tenantTxAt(t *testing.T, db *sql.DB, tenant string, level sql.IsolationLevel) *sql.Tx {
	t.Helper()
	tx, err := db.BeginTx(context.Background(), &sql.TxOptions{Isolation: level})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tx.Rollback() })
	if _, err := tx.Exec("SET LOCAL ROLE " + pgx.Identifier{tenancy.RuntimeRole}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec("SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant); err != nil {
		t.Fatal(err)
	}
	return tx
}

// stateOf gives the SQLSTATE and the constraint of an error, or empty for no error.
func stateOf(t *testing.T, err error) (string, string) {
	t.Helper()
	if err == nil {
		return "", ""
	}
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) {
		t.Fatalf("an error with no SQLSTATE: %v", err)
	}
	return pgErr.Code, pgErr.ConstraintName
}

// writeRow runs one statement as the runtime role in a transaction of the tenant and commits it, and gives the
// SQLSTATE and the constraint of its error.
func writeRow(t *testing.T, db *sql.DB, tenant, statement string, args ...any) (string, string) {
	t.Helper()
	tx := tenantTx(t, db, tenant)
	if _, err := tx.Exec(statement, args...); err != nil {
		return stateOf(t, err)
	}
	return stateOf(t, tx.Commit())
}

const (
	insertRoom       = `INSERT INTO public."rooms" ("id", "name") VALUES ($1, 'room')`
	insertFloorRoom  = `INSERT INTO public."rooms" ("id", "name", "floor") VALUES ($1, $2, $3)`
	setLimit         = `UPDATE public."budgets" SET "limit" = $2 WHERE "id" = $1`
	insertBooking    = `INSERT INTO public."bookings" ("id", "room_id", "status") VALUES ($1, $2, $3)`
	insertBudget     = `INSERT INTO public."budgets" ("id", "name", "limit") VALUES ($1, 'budget', $2)`
	insertAllocation = `INSERT INTO public."allocations" ("id", "budget_id", "amount") VALUES ($1, $2, $3)`
	insertPeriod     = `INSERT INTO public."bookings" ("id", "room_id", "status", "starts_at", "ends_at") VALUES ($1, $2, 'active', $3, $4)`
	// lockBudget is the statement of GetForUpdate of a fill on a budget: the SelectForUpdate of the runtime library,
	// FOR NO KEY UPDATE (ST-SUP-RP10-LC23).
	lockBudget = `SELECT "id" FROM public."budgets" WHERE "id" = $1 FOR NO KEY UPDATE`
)

// budget writes a budget of the limit and gives its ID.
func budget(t *testing.T, db *sql.DB, tenant string, limit int64) string {
	t.Helper()
	id := uuid.NewString()
	if code, _ := writeRow(t, db, tenant, insertBudget, id, limit); code != "" {
		t.Fatalf("a budget is refused with %s", code)
	}
	return id
}

// allocations gives the number and the sum of the allocations of the budget.
func allocations(t *testing.T, db *sql.DB, budgetID string) (int, int64) {
	t.Helper()
	var n int
	var sum int64
	if err := db.QueryRow(`SELECT count(*), COALESCE(sum("amount"), 0) FROM public."allocations" WHERE "budget_id" = $1`, budgetID).Scan(&n, &sum); err != nil {
		t.Fatal(err)
	}
	return n, sum
}

// waitBlocked waits until the backend pid waits for a lock that another backend holds, and fails the test after ten
// seconds.
func waitBlocked(t *testing.T, db *sql.DB, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		var blocked bool
		if err := db.QueryRow(`SELECT cardinality(pg_catalog.pg_blocking_pids($1)) > 0`, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("the backend %d never waited for a lock", pid)
}

// backend gives the backend pid of the transaction.
func backend(t *testing.T, tx *sql.Tx) int {
	t.Helper()
	var pid int
	if err := tx.QueryRow("SELECT pg_catalog.pg_backend_pid()").Scan(&pid); err != nil {
		t.Fatal(err)
	}
	return pid
}

func TestInvariants(t *testing.T) {
	t.Run("ST-SUP-RC01-OC17-T02 A unique invariant refuses a second row in its scope only while the condition holds", func(t *testing.T) {
		db := invariantDatabase(t)
		first, second := uuid.NewString(), uuid.NewString()
		for _, room := range []string{first, second} {
			if code, _ := writeRow(t, db, "tenant-a", insertRoom, room); code != "" {
				t.Fatalf("a room is refused with %s", code)
			}
		}
		if code, _ := writeRow(t, db, "tenant-a", insertBooking, uuid.NewString(), first, "active"); code != "" {
			t.Fatalf("the first active booking of a room is refused with %s", code)
		}
		if code, constraint := writeRow(t, db, "tenant-a", insertBooking, uuid.NewString(), first, "active"); code != "23505" || constraint != "one_active_per_room" {
			t.Errorf("a second active booking of the room: SQLSTATE %q on %q, want the unique violation 23505 on one_active_per_room", code, constraint)
		}
		if code, _ := writeRow(t, db, "tenant-a", insertBooking, uuid.NewString(), second, "active"); code != "" {
			t.Errorf("the active booking of the other room is refused with %s", code)
		}
		if code, _ := writeRow(t, db, "tenant-a", insertBooking, uuid.NewString(), second, "cancelled"); code != "" {
			t.Errorf("a cancelled booking beside the active one is refused with %s", code)
		}
	})

	t.Run("ST-SUP-RC01-OC19-T02 A sum_limit invariant refuses a child row that takes the sum over the parent limit", func(t *testing.T) {
		db := invariantDatabase(t)
		b := budget(t, db, "tenant-a", 100)
		for _, amount := range []int64{60, 40} {
			if code, _ := writeRow(t, db, "tenant-a", insertAllocation, uuid.NewString(), b, amount); code != "" {
				t.Fatalf("an allocation of %d is refused with %s", amount, code)
			}
		}
		if code, constraint := writeRow(t, db, "tenant-a", insertAllocation, uuid.NewString(), b, 1); code != "23514" || constraint != "within_budget" {
			t.Errorf("an allocation of 1 over the limit: SQLSTATE %q on %q, want the check violation 23514 that the trigger raises on within_budget", code, constraint)
		}
		if n, sum := allocations(t, db, b); n != 2 || sum != 100 {
			t.Errorf("the budget holds %d allocations of %d, want 2 of 100", n, sum)
		}
	})

	t.Run("ST-SUP-RC01-OC19-T03 Two concurrent child inserts cannot pass the parent limit together", func(t *testing.T) {
		db := invariantDatabase(t)
		b := budget(t, db, "tenant-a", 100)
		first := tenantTx(t, db, "tenant-a")
		second := tenantTx(t, db, "tenant-a")
		if _, err := first.Exec(insertAllocation, uuid.NewString(), b, 60); err != nil {
			t.Fatal(err)
		}
		pid := backend(t, second)
		done := make(chan error, 1)
		go func() {
			if _, err := second.Exec(insertAllocation, uuid.NewString(), b, 60); err != nil {
				done <- err
				return
			}
			done <- second.Commit()
		}()
		// Without the lock of the parent both would commit under READ COMMITTED; the second waits for the first.
		waitBlocked(t, db, pid)
		if err := first.Commit(); err != nil {
			t.Fatalf("the first commit failed: %v", err)
		}
		select {
		case err := <-done:
			if code, constraint := stateOf(t, err); code != "23514" || constraint != "within_budget" {
				t.Errorf("the second transaction: SQLSTATE %q on %q, want the check violation 23514 on within_budget", code, constraint)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("the second transaction did not end after the first committed")
		}
		if n, sum := allocations(t, db, b); n != 1 || sum != 60 {
			t.Errorf("the budget holds %d allocations of %d, want one of 60", n, sum)
		}
	})

	t.Run("ST-SUP-RC01-OC19-T04 A fill that holds the budget and an insert that does not lock it do not deadlock, and the sum sees the committed row", func(t *testing.T) {
		db := invariantDatabase(t)
		for _, c := range []struct {
			name           string
			first, second  int64
			secondRefused  bool
			wantN          int
			wantSum, limit int64
		}{
			{name: "both fit", first: 30, second: 40, limit: 100, wantN: 2, wantSum: 70},
			{name: "only one fits", first: 60, second: 60, limit: 100, secondRefused: true, wantN: 1, wantSum: 60},
		} {
			b := budget(t, db, "tenant-a", c.limit)
			// T1 runs add-allocation: its fill holds the budget from GetForUpdate and waits.
			t1 := tenantTx(t, db, "tenant-a")
			if _, err := t1.Exec(lockBudget, b); err != nil {
				t.Fatal(err)
			}
			// T2 runs create-allocation, which takes no parent lock: its foreign key check takes FOR KEY SHARE on the
			// budget, and its trigger waits for T1.
			t2 := tenantTx(t, db, "tenant-a")
			pid := backend(t, t2)
			done := make(chan error, 1)
			go func() {
				if _, err := t2.Exec(insertAllocation, uuid.NewString(), b, c.second); err != nil {
					done <- err
					return
				}
				done <- t2.Commit()
			}()
			waitBlocked(t, db, pid)
			// T1 then inserts its allocation and commits.
			if _, err := t1.Exec(insertAllocation, uuid.NewString(), b, c.first); err != nil {
				code, _ := stateOf(t, err)
				t.Fatalf("%s: the insert of T1 failed with %s: %v", c.name, code, err)
			}
			if err := t1.Commit(); err != nil {
				code, _ := stateOf(t, err)
				t.Fatalf("%s: T1 did not commit: %s", c.name, code)
			}
			select {
			case err := <-done:
				code, constraint := stateOf(t, err)
				switch {
				case code == "40P01":
					t.Errorf("%s: T2 deadlocked with T1", c.name)
				case c.secondRefused && (code != "23514" || constraint != "within_budget"):
					t.Errorf("%s: T2 ended with SQLSTATE %q on %q, want the check violation 23514 on within_budget: its sum must hold T1's committed row", c.name, code, constraint)
				case !c.secondRefused && code != "":
					t.Errorf("%s: T2 was refused with %s", c.name, code)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("%s: T2 did not end after T1 committed", c.name)
			}
			if n, sum := allocations(t, db, b); n != c.wantN || sum != c.wantSum {
				t.Errorf("%s: the budget holds %d allocations of %d, want %d of %d", c.name, n, sum, c.wantN, c.wantSum)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC17-T03 The predicate of a unique invariant in the schema manifest is the text that PostgreSQL gives for its index", func(t *testing.T) {
		// Security review of PR #75, L2: a predicate that is not the text of pg_get_expr fails the schema check of
		// every start. invariantDatabase checks the manifest; this compares the two texts of each partial index.
		db := invariantDatabase(t)
		want := map[string]string{}
		for _, table := range bookings.SchemaManifest.Tables {
			for _, index := range table.Indexes {
				if index.Predicate != "" {
					want[index.Name] = index.Predicate
				}
			}
		}
		if want["one_name_per_floor"] == "" || want["one_active_per_room"] == "" {
			t.Fatalf("the schema manifest names no predicate of one_name_per_floor or one_active_per_room: %v", want)
		}
		for name, predicate := range want {
			var got string
			if err := db.QueryRow(`SELECT pg_catalog.pg_get_expr(i.indpred, i.indrelid) FROM pg_catalog.pg_index i WHERE i.indexrelid = ('public.' || $1)::pg_catalog.regclass`, name).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != predicate {
				t.Errorf("the index %s: PostgreSQL gives the predicate %q, the schema manifest %q", name, got, predicate)
			}
		}
		// The index holds where its condition holds: a second room of a name on floor 3 is refused, on floor 0 not.
		for i, c := range []struct {
			floor int
			code  string
		}{{3, ""}, {3, "23505"}, {0, ""}, {0, ""}, {-12, ""}, {-12, ""}} {
			if code, constraint := writeRow(t, db, "tenant-a", insertFloorRoom, uuid.NewString(), "hall", c.floor); code != c.code || (code != "" && constraint != "one_name_per_floor") {
				t.Errorf("room %d on floor %d: SQLSTATE %q on %q, want %q on one_name_per_floor", i, c.floor, code, constraint, c.code)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC19-T06 A change of the parent that lowers its limit under the sum is refused, also while a child insert holds the parent", func(t *testing.T) {
		// Security review of PR #75, M1.
		db := invariantDatabase(t)
		b := budget(t, db, "tenant-a", 100)
		for _, amount := range []int64{60, 40} {
			if code, _ := writeRow(t, db, "tenant-a", insertAllocation, uuid.NewString(), b, amount); code != "" {
				t.Fatalf("an allocation of %d is refused with %s", amount, code)
			}
		}
		for _, c := range []struct {
			limit int64
			code  string
		}{{99, "23514"}, {150, ""}, {100, ""}, {10, "23514"}} {
			if code, constraint := writeRow(t, db, "tenant-a", setLimit, b, c.limit); code != c.code || (code != "" && constraint != "within_budget") {
				t.Errorf("the limit set to %d under the sum 100: SQLSTATE %q on %q, want %q on within_budget", c.limit, code, constraint, c.code)
			}
		}
		var limit int64
		if err := db.QueryRow(`SELECT "limit" FROM public."budgets" WHERE "id" = $1`, b).Scan(&limit); err != nil || limit != 100 {
			t.Errorf("the budget has the limit %d (%v), want 100", limit, err)
		}
		// A budget of another tenant with the same limit counts none of these allocations.
		other := budget(t, db, "tenant-b", 100)
		if code, _ := writeRow(t, db, "tenant-b", setLimit, other, 1); code != "" {
			t.Errorf("the limit of an empty budget of another tenant set to 1: %s", code)
		}

		// Two orders of a child insert and a change of the limit in two transactions: the second waits for the first
		// and then sees its row.
		for _, insertFirst := range []bool{true, false} {
			b := budget(t, db, "tenant-a", 100)
			first, second := tenantTx(t, db, "tenant-a"), tenantTx(t, db, "tenant-a")
			insert := func(tx *sql.Tx) error {
				_, err := tx.Exec(insertAllocation, uuid.NewString(), b, 60)
				return err
			}
			lower := func(tx *sql.Tx) error {
				_, err := tx.Exec(setLimit, b, 50)
				return err
			}
			run1, run2 := insert, lower
			if !insertFirst {
				run1, run2 = lower, insert
			}
			if err := run1(first); err != nil {
				t.Fatal(err)
			}
			pid := backend(t, second)
			done := make(chan error, 1)
			go func() {
				if err := run2(second); err != nil {
					done <- err
					return
				}
				done <- second.Commit()
			}()
			waitBlocked(t, db, pid)
			if err := first.Commit(); err != nil {
				t.Fatalf("insert first %t: the first commit failed: %v", insertFirst, err)
			}
			select {
			case err := <-done:
				if code, constraint := stateOf(t, err); code != "23514" || constraint != "within_budget" {
					t.Errorf("insert first %t: the second transaction: SQLSTATE %q on %q, want the check violation 23514 on within_budget", insertFirst, code, constraint)
				}
			case <-time.After(10 * time.Second):
				t.Fatalf("insert first %t: the second transaction did not end after the first committed", insertFirst)
			}
			var limit int64
			if err := db.QueryRow(`SELECT "limit" FROM public."budgets" WHERE "id" = $1`, b).Scan(&limit); err != nil {
				t.Fatal(err)
			}
			if n, sum := allocations(t, db, b); sum > limit {
				t.Errorf("insert first %t: the budget holds %d allocations of %d over its limit %d", insertFirst, n, sum, limit)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC19-T07 A sum_limit refuses a write outside READ COMMITTED with a serialization failure", func(t *testing.T) {
		// Security review of PR #75, L1: a statement of a REPEATABLE READ transaction keeps the snapshot of the
		// transaction after a lock wait, so its sum could miss a child that committed meanwhile.
		db := invariantDatabase(t)
		b := budget(t, db, "tenant-a", 100)
		for _, level := range []sql.IsolationLevel{sql.LevelRepeatableRead, sql.LevelSerializable} {
			for _, c := range []struct {
				name, statement string
				args            []any
			}{
				{"an allocation", insertAllocation, []any{uuid.NewString(), b, 10}},
				{"a new limit", setLimit, []any{b, 90}},
			} {
				tx := tenantTxAt(t, db, "tenant-a", level)
				_, err := tx.Exec(c.statement, c.args...)
				if code, constraint := stateOf(t, err); code != "40001" || constraint != "within_budget" {
					t.Errorf("%s at %s: SQLSTATE %q on %q, want the serialization failure 40001 on within_budget", c.name, level, code, constraint)
				}
				tx.Rollback()
			}
		}
		// READ COMMITTED takes both.
		if code, _ := writeRow(t, db, "tenant-a", insertAllocation, uuid.NewString(), b, 10); code != "" {
			t.Errorf("an allocation at READ COMMITTED is refused with %s", code)
		}
		if code, _ := writeRow(t, db, "tenant-a", setLimit, b, 90); code != "" {
			t.Errorf("a new limit at READ COMMITTED is refused with %s", code)
		}
		// A change of the budget that keeps its limit does not sum, so it is taken at any level.
		tx := tenantTxAt(t, db, "tenant-a", sql.LevelRepeatableRead)
		if _, err := tx.Exec(`UPDATE public."budgets" SET "name" = 'renamed' WHERE "id" = $1`, b); err != nil {
			code, _ := stateOf(t, err)
			t.Errorf("a new name of the budget at REPEATABLE READ is refused with %s", code)
		}
	})
}

func TestNoOverlap(t *testing.T) {
	t.Run("ST-SUP-RC01-OC18-T02 A no_overlap invariant refuses an overlapping range for one key", func(t *testing.T) {
		db := serviceDatabase(t, "STEGO_TEST_POSTGRES16_DSN", overlapService)
		var version int
		if err := db.QueryRow("SELECT pg_catalog.current_setting('server_version_num')::integer").Scan(&version); err != nil {
			t.Fatal(err)
		}
		if version/10000 != 16 {
			t.Fatalf("the server is version %d, want PostgreSQL 16", version)
		}
		first, second := uuid.NewString(), uuid.NewString()
		for _, room := range []string{first, second} {
			if code, _ := writeRow(t, db, "tenant-a", insertRoom, room); code != "" {
				t.Fatalf("a room is refused with %s", code)
			}
		}
		at := func(hour, minute int) time.Time { return time.Date(2026, 12, 17, hour, minute, 0, 0, time.UTC) }
		if code, _ := writeRow(t, db, "tenant-a", insertPeriod, uuid.NewString(), first, at(10, 0), at(11, 0)); code != "" {
			t.Fatalf("the booking of room 1 from 10:00 to 11:00 is refused with %s", code)
		}
		if code, constraint := writeRow(t, db, "tenant-a", insertPeriod, uuid.NewString(), first, at(10, 30), at(11, 30)); code != "23P01" || constraint != "no_double_booking" {
			t.Errorf("the overlapping booking of room 1 from 10:30 to 11:30: SQLSTATE %q on %q, want the exclusion violation 23P01 on no_double_booking", code, constraint)
		}
		// The range is half-open, so a booking that starts when the first ends does not overlap it.
		if code, _ := writeRow(t, db, "tenant-a", insertPeriod, uuid.NewString(), first, at(11, 0), at(12, 0)); code != "" {
			t.Errorf("the adjacent booking of room 1 from 11:00 to 12:00 is refused with %s", code)
		}
		if code, _ := writeRow(t, db, "tenant-a", insertPeriod, uuid.NewString(), second, at(10, 30), at(11, 30)); code != "" {
			t.Errorf("the booking of room 2 from 10:30 to 11:30 is refused with %s", code)
		}
	})
}
