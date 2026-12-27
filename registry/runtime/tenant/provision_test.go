package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestTenantProvisioning(t *testing.T) {
	t.Run("ST-SUP-RP04-LC07-T01 The iterator visits the provisioned tenants, and a failed hook adds no tenant", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		writeRow := func(ctx context.Context, tx Querier, tenant Tenant) error {
			_, err := tx.ExecContext(ctx, "INSERT INTO items (tenant_id, note) VALUES ($1, 'hook')", tenant.ID())
			return err
		}
		hookFailure := errors.New("the hook fails")
		failAfterWrite := func(ctx context.Context, tx Querier, tenant Tenant) error {
			if err := writeRow(ctx, tx, tenant); err != nil {
				return err
			}
			return hookFailure
		}
		for _, id := range []string{"t2", "t1"} {
			if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, id), []Hook{writeRow}); err != nil {
				t.Fatalf("provision %s: %v", id, err)
			}
		}
		if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, "t3"), []Hook{failAfterWrite}); !errors.Is(err, hookFailure) {
			t.Fatalf("provision t3 with a failing hook returned %v, want the hook's error", err)
		}

		visit := func() (visited []string, rows map[string]int) {
			t.Helper()
			rows = map[string]int{}
			err := EachListed(ctx, env.runtimeDB, "public", func(ctx context.Context, tx Querier, tenant Tenant) error {
				visited = append(visited, tenant.ID())
				var count int
				if err := tx.QueryRowContext(ctx, "SELECT count(*) FROM items").Scan(&count); err != nil {
					return err
				}
				rows[tenant.ID()] = count
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			return visited, rows
		}
		visited, rows := visit()
		if strings.Join(visited, ",") != "t1,t2" || rows["t1"] != 1 || rows["t2"] != 1 {
			t.Fatalf("Each visited %v with the hook rows %v, want t1 and t2 in that order with one hook row each", visited, rows)
		}
		var listed, hookRows int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM stego_tenants WHERE tenant_id = 't3'").Scan(&listed); err != nil {
			t.Fatal(err)
		}
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM items WHERE tenant_id = 't3'").Scan(&hookRows); err != nil {
			t.Fatal(err)
		}
		if listed != 0 || hookRows != 0 {
			t.Fatalf("after the failed hook the list holds %d rows and items %d rows of t3, want none", listed, hookRows)
		}

		if err := Retire(ctx, env.runtimeDB, "public", mustRequested(t, "t2"), nil); err != nil {
			t.Fatalf("retire t2: %v", err)
		}
		visited, _ = visit()
		if strings.Join(visited, ",") != "t1" {
			t.Fatalf("after the retirement of t2 Each visited %v, want t1 only", visited)
		}
		var retired sql.NullTime
		if err := env.db.QueryRowContext(ctx, "SELECT retired_at FROM stego_tenants WHERE tenant_id = 't2'").Scan(&retired); err != nil {
			t.Fatalf("the row of t2 is not in the tenant list after the retirement: %v", err)
		}
		if !retired.Valid {
			t.Fatal("the row of t2 has no retire time after the retirement")
		}
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM items WHERE tenant_id = 't2'").Scan(&hookRows); err != nil || hookRows != 1 {
			t.Fatalf("after the retirement items holds %d rows of t2 (%v), want its hook row", hookRows, err)
		}

		_, err := env.runtimeDB.ExecContext(ctx, "INSERT INTO stego_tenants (tenant_id) VALUES ('t4')")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("the insert into stego_tenants as the runtime role returned %v, want a refusal for privilege (42501)", err)
		}

	})

	t.Run("ST-SUP-RP04-LC07-T02 The provisioning functions cannot be hijacked through search_path", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		for _, function := range []string{"stego_provision_tenant", "stego_retire_tenant"} {
			var config string
			var definer bool
			if err := env.db.QueryRowContext(ctx,
				"SELECT array_to_string(coalesce(proconfig, '{}'), ';'), prosecdef FROM pg_proc WHERE proname = $1", function).Scan(&config, &definer); err != nil {
				t.Fatal(err)
			}
			if !definer || config != "search_path=pg_catalog, pg_temp" {
				t.Fatalf("%s has SECURITY DEFINER %v and proconfig %q, want search_path=pg_catalog, pg_temp", function, definer, config)
			}
		}
		// A decoy schema first on the caller's search_path, with a table stego_tenants and functions named like
		// the ones the provisioning statements call; each decoy function raises, so a call of one fails the test.
		adminExec(t, env.db,
			"CREATE SCHEMA decoy",
			"CREATE TABLE decoy.stego_tenants (tenant_id text, provisioned_at timestamptz, retired_at timestamptz)",
			"CREATE FUNCTION decoy.current_setting(text, boolean) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'decoy current_setting'; END $$",
			"CREATE FUNCTION decoy.set_config(text, text, boolean) RETURNS text LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'decoy set_config'; END $$",
			"CREATE FUNCTION decoy.now() RETURNS timestamptz LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'decoy now'; END $$",
			"GRANT USAGE ON SCHEMA decoy TO "+env.runtime,
			"GRANT ALL ON decoy.stego_tenants TO "+env.runtime,
			"GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA decoy TO "+env.runtime,
		)
		decoyURL := env.url(env.runtime, rolePassword)
		query := decoyURL.Query()
		query.Set("search_path", "decoy,pg_catalog,public")
		decoyURL.RawQuery = query.Encode()
		db := openURL(t, decoyURL, nil)
		db.SetMaxOpenConns(1)
		var path string
		if err := db.QueryRowContext(ctx, "SHOW search_path").Scan(&path); err != nil || strings.ReplaceAll(path, " ", "") != "decoy,pg_catalog,public" {
			t.Fatalf("the caller's search_path is %q (%v), want the decoy schema first", path, err)
		}
		if err := Provision(ctx, db, "public", mustRequested(t, "t1"), nil); err != nil {
			t.Fatalf("Provision with the decoy search_path: %v", err)
		}
		if err := Retire(ctx, db, "public", mustRequested(t, "t1"), nil); err != nil {
			t.Fatalf("Retire with the decoy search_path: %v", err)
		}
		var real, decoy int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM public.stego_tenants WHERE tenant_id = 't1' AND retired_at IS NOT NULL").Scan(&real); err != nil {
			t.Fatal(err)
		}
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM decoy.stego_tenants").Scan(&decoy); err != nil {
			t.Fatal(err)
		}
		if real != 1 || decoy != 0 {
			t.Fatalf("the real tenant list holds %d retired rows of t1 and the decoy %d rows, want 1 and 0", real, decoy)
		}

		// A temporary table stego_tenants on the connection that runs Provision, Retire and List is never the
		// tenant list either.
		env.runtimeDB.SetMaxOpenConns(1)
		pinned, err := env.runtimeDB.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pinned.ExecContext(ctx, "CREATE TEMP TABLE stego_tenants (tenant_id text PRIMARY KEY,"+
			" provisioned_at timestamptz NOT NULL DEFAULT now(), retired_at timestamptz)"); err != nil {
			t.Fatal(err)
		}
		if _, err := pinned.ExecContext(ctx, "INSERT INTO stego_tenants (tenant_id) VALUES ('t9')"); err != nil {
			t.Fatal(err)
		}
		_ = pinned.Close() // the one connection, with its temporary table, goes back to the pool
		if err := Retire(ctx, env.runtimeDB, "public", mustRequested(t, "t9"), nil); !errors.Is(err, ErrNotProvisioned) {
			t.Fatalf("Retire of t9, which only the temporary table holds, returned %v, want ErrNotProvisioned", err)
		}
		if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, "t5"), nil); err != nil {
			t.Fatal(err)
		}
		listed, err := List(ctx, env.runtimeDB, "public")
		if err != nil || len(listed) != 1 || listed[0].ID() != "t5" {
			t.Fatalf("with the temporary table List gave %v (%v), want t5 only", listed, err)
		}
		var temp int
		if err := env.runtimeDB.QueryRowContext(ctx, "SELECT count(*) FROM pg_temp.stego_tenants").Scan(&temp); err != nil || temp != 1 {
			t.Fatalf("the temporary table is not on the connection of the test (%d rows, %v)", temp, err)
		}
	})

	t.Run("ST-SUP-RP04-LC07-T03 A tenant ID outside the CHECK is refused", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		hookRuns := 0
		hook := func(context.Context, Querier, Tenant) error { hookRuns++; return nil }
		for _, bad := range []string{"", strings.Repeat("x", 256), "t\nnewline"} {
			// New refuses the ID by the same rule as the CHECK, so Provision cannot get it; the CHECK refuses it
			// for any other writer of the table.
			if tenant, err := New(Requested(ProvisionAction, bad, allowedFor(bad))); err == nil {
				t.Errorf("New accepted the tenant ID %q", bad)
				_ = Provision(ctx, env.runtimeDB, "public", tenant, []Hook{hook})
			}
			_, err := env.db.ExecContext(ctx, "INSERT INTO stego_tenants (tenant_id) VALUES ($1)", bad)
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
				t.Errorf("the CHECK did not refuse the tenant ID %q: %v", bad, err)
			}
		}
		longest := strings.Repeat("x", 255)
		if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, longest), []Hook{hook}); err != nil {
			t.Fatalf("Provision of a tenant ID of 255 bytes: %v", err)
		}
		var rows int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM stego_tenants").Scan(&rows); err != nil {
			t.Fatal(err)
		}
		if rows != 1 || hookRuns != 1 {
			t.Fatalf("the tenant list holds %d rows and the hook ran %d times, want the one tenant of 255 bytes", rows, hookRuns)
		}
	})
	t.Run("ST-SUP-RP04-LC07-T06 ListAll gives the retired tenants with the active ones, and List only the active ones", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		for _, id := range []string{"t3", "t1", "t2"} {
			if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, id), nil); err != nil {
				t.Fatalf("provision %s: %v", id, err)
			}
		}
		if err := Retire(ctx, env.runtimeDB, "public", mustRequested(t, "t2"), nil); err != nil {
			t.Fatalf("retire t2: %v", err)
		}
		ids := func(tenants []Tenant, err error) string {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, tenant := range tenants {
				out = append(out, tenant.ID())
			}
			return strings.Join(out, ",")
		}
		if got := ids(ListAll(ctx, env.runtimeDB, "public")); got != "t1,t2,t3" {
			t.Fatalf("ListAll gave %s, want t1,t2,t3 with the retired t2", got)
		}
		if got := ids(List(ctx, env.runtimeDB, "public")); got != "t1,t3" {
			t.Fatalf("List gave %s, want t1,t3 with no retired tenant", got)
		}
		if _, err := ListAll(ctx, env.runtimeDB, ""); err == nil {
			t.Fatal("ListAll with no schema gave no error")
		}
		if _, err := ListAll(ctx, nil, "public"); err == nil {
			t.Fatal("ListAll with no database gave no error")
		}
	})

	t.Run("ST-SUP-RP04-LC07-T05 The migration text of the tenant list runs again with no error", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, "t1"), nil); err != nil {
			t.Fatalf("provision t1: %v", err)
		}
		// newPG ran the text once as the owner role; the migration job runs it again on every release.
		migration, err := Migration("public", env.runtime)
		if err != nil {
			t.Fatal(err)
		}
		for run := 2; run <= 3; run++ {
			if _, err := env.ownerDB.ExecContext(ctx, migration); err != nil {
				t.Fatalf("run %d of the migration text: %v", run, err)
			}
		}
		var rows int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM stego_tenants WHERE tenant_id = 't1' AND retired_at IS NULL").Scan(&rows); err != nil || rows != 1 {
			t.Fatalf("after the runs the tenant list holds %d rows of t1 (%v), want the provisioned row", rows, err)
		}
		if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, "t2"), nil); err != nil {
			t.Fatalf("provision t2 after the runs: %v", err)
		}
		var listed []string
		if err := EachListed(ctx, env.runtimeDB, "public", func(_ context.Context, _ Querier, tenant Tenant) error {
			listed = append(listed, tenant.ID())
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if strings.Join(listed, ",") != "t1,t2" {
			t.Fatalf("after the runs Each visited %v, want t1 and t2", listed)
		}
		// The runs keep the privileges: the runtime role still writes the table only through the functions.
		_, err = env.runtimeDB.ExecContext(ctx, "INSERT INTO stego_tenants (tenant_id) VALUES ('t4')")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Fatalf("the insert into stego_tenants as the runtime role after the runs returned %v, want a refusal for privilege (42501)", err)
		}
		var config string
		if err := env.db.QueryRowContext(ctx, "SELECT array_to_string(proconfig, ';') FROM pg_proc WHERE proname = 'stego_provision_tenant'").Scan(&config); err != nil || config != "search_path=pg_catalog, pg_temp" {
			t.Fatalf("after the runs the provisioning function has the settings %q (%v), want search_path=pg_catalog, pg_temp", config, err)
		}
	})
}

func TestOpenWait(t *testing.T) {
	t.Run("ST-SUP-RC27-OC19-T01 A full hour makes an opening wait until the oldest tenant of the hour leaves it", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		wait := func(id string, perHour int) time.Duration {
			t.Helper()
			own := mustRequested(t, id)
			tx, err := Begin(ctx, env.runtimeDB, own, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			d, err := OpenWait(ctx, querier{tx: tx}, "public", own, perHour)
			if err != nil {
				t.Fatal(err)
			}
			return d
		}
		if d := wait("new", 1); d != 0 {
			t.Fatalf("an opening of an empty service waits %s", d)
		}
		// Two tenants of an hour ago, one that is retired, and two of 50 and 10 minutes ago.
		for id, minutes := range map[string]int{"old-1": 61, "old-2": 600, "a": 50, "b": 10} {
			if err := Provision(ctx, env.runtimeDB, "public", mustRequested(t, id), nil); err != nil {
				t.Fatal(err)
			}
			if _, err := env.db.ExecContext(ctx, "UPDATE stego_tenants SET provisioned_at = now() - make_interval(mins => $2) WHERE tenant_id = $1", id, minutes); err != nil {
				t.Fatal(err)
			}
		}
		if err := Retire(ctx, env.runtimeDB, "public", mustRequested(t, "b"), nil); err != nil {
			t.Fatal(err)
		}
		if d := wait("new", 3); d != 0 {
			t.Errorf("the third opening of an hour of 3 waits %s", d)
		}
		// With a limit of 2 the tenant of 50 minutes ago leaves the hour in 10 minutes; with 1, the retired one of 10
		// minutes ago in 50.
		for limit, want := range map[int]time.Duration{2: 10 * time.Minute, 1: 50 * time.Minute} {
			if d := wait("new", limit); d < want-time.Minute || d > want {
				t.Errorf("an opening over the limit %d waits %s, want about %s", limit, d, want)
			}
		}
		// A person whose tenant the list holds already makes no new tenant, so the limit does not hold them back.
		for _, id := range []string{"old-1", "a", "b"} {
			if d := wait(id, 1); d != 0 {
				t.Errorf("the owner of the listed tenant %s waits %s", id, d)
			}
		}
		if _, err := OpenWait(ctx, nil, "public", mustRequested(t, "new"), 0); err == nil {
			t.Error("a limit of 0 openings was taken")
		}
		var plan strings.Builder
		rows, err := env.db.QueryContext(ctx, "SELECT indexdef FROM pg_indexes WHERE tablename = 'stego_tenants'")
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		for rows.Next() {
			var definition string
			if err := rows.Scan(&definition); err != nil {
				t.Fatal(err)
			}
			fmt.Fprintln(&plan, definition)
		}
		if err := rows.Err(); err != nil || !strings.Contains(plan.String(), "(provisioned_at)") {
			t.Errorf("the tenant list has no index on provisioned_at (%v):\n%s", err, plan.String())
		}
	})
	t.Run("ST-SUP-RC27-OC19-T01 An opening that waits for another change of the same tenant ends at its lock timeout and changes nothing", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		own := mustRequested(t, "person-1")
		held, release, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
		go func() {
			done <- Provision(ctx, env.runtimeDB, "public", own, []Hook{func(context.Context, Querier, Tenant) error {
				close(held)
				<-release
				return errors.New("the first change fails")
			}})
		}()
		<-held
		started := time.Now()
		err := ProvisionOwn(ctx, env.runtimeDB, "public", own, 100*time.Millisecond, nil)
		took := time.Since(started)
		close(release)
		<-done
		var refused *pgconn.PgError
		if !errors.As(err, &refused) || refused.Code != "55P03" || took > 5*time.Second {
			t.Fatalf("the opening behind a held lock ended after %s with %v, want the lock timeout", took, err)
		}
		var listed int
		if err := env.db.QueryRowContext(ctx, "SELECT count(*) FROM stego_tenants").Scan(&listed); err != nil || listed != 0 {
			t.Errorf("the tenant list holds %d tenants (%v), want none", listed, err)
		}
		if err := ProvisionOwn(ctx, env.runtimeDB, "public", own, 0, nil); err == nil {
			t.Error("an opening with no lock timeout was taken")
		}
	})
}
