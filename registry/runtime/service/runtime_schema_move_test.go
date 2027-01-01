package service

import (
	"context"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// oldDatabase is a database of the released runtime v0.270.0 (stego v0.7.0), and lastDatabase one of v0.272.0, the last
// release whose runtime has its tables in the schema public. Each has a row in each table of the runtime.
var (
	//go:embed testdata/database_runtime_v0.270.0.sql
	oldDatabase string
	//go:embed testdata/database_runtime_v0.272.0.sql
	lastDatabase string
)

// allParts gives p each part of the service that has tables of its own: the roles and the invitations of the members,
// the two ways of a company to join, the recovery of an account, and the guests.
func allParts(p *Parts) {
	p.Members = &MemberRoles{Permission: "manage_members", View: "see_members", Admin: "admin", Roles: map[string]command.MemberRole{
		"admin": {GivenBy: "manage_admins", Givers: []string{"admin"}}, "editor": {GivenBy: "manage_members", Givers: []string{"admin"}}},
		SignInWithin: 15 * time.Minute, SignInProof: authn.SignInByAuthTime, Life: time.Hour, OpenInvitations: 10, MaxMembers: 10, RecoveryWait: time.Hour,
		DomainRoles: []string{"editor"}, DirectoryRoles: []string{"editor"}, AdminClaimWait: time.Hour, Events: "todo.tenant"}
	p.Guests = &Guests{Permission: "manage_shares", Administrator: "admin", MaxGuests: 10, MaxPeople: 10, SignInWithin: 15 * time.Minute, SignInProof: authn.SignInByAuthTime, Life: time.Hour, OpenInvitations: 10,
		Entities: map[string]command.SharedEntity{"order": {ResourceType: "order", Relations: []string{"viewer"}, GivenBy: map[string]string{"viewer": "share"}, LockRow: "SELECT 1 FROM public.orders WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE"}}}
}

// movedFixture is a fixture whose database is one of an older release.
type movedFixture struct {
	*fixture
	spice SpiceDB
}

func newMovedFixture(t *testing.T) *movedFixture { return newMovedFixtureOf(t, lastDatabase) }

func newMovedFixtureOf(t *testing.T, database string) *movedFixture {
	t.Helper()
	endpoint, key := startSpiceDB(t)
	f := &movedFixture{fixture: newFixture(t), spice: SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}}
	conn, err := sql.Open("pgx", f.database)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// The dump sets the search path of its session, so the session ends with it.
	if _, err := conn.Exec(strings.ReplaceAll(database, "TAG", strings.TrimPrefix(f.owner, "svc_owner_"))); err != nil {
		t.Fatalf("load the database of the older release: %v", err)
	}
	return f
}

// job runs the migration job with all parts, and with the setting of the move when move is true.
func (f *movedFixture) job(move bool, change ...func(*Migration)) error {
	m := f.migration(nil)
	allParts(m.Parts)
	// The rows of the audit record are of a fixed month, so a retention of a few months would end them one day.
	auditText, err := audit.DDL(audit.Config{RuntimeRole: f.runtime, AnchorPeriod: time.Hour, RetentionMonths: 1200})
	if err != nil {
		f.t.Fatal(err)
	}
	m.Audit, m.Parts.Workers.RetentionMonths = auditText, 1200
	for _, c := range change {
		c(&m)
	}
	return Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: f.spice, MoveTables: move}, m)
}

func (f *movedFixture) exec(text string) {
	f.t.Helper()
	if _, err := f.admin.Exec(text); err != nil {
		f.t.Fatalf("%.80s: %v", text, err)
	}
}

// list gives the one text column of a query.
func (f *movedFixture) list(query string, args ...any) []string {
	f.t.Helper()
	out, err := texts(context.Background(), f.admin, query, args...)
	if err != nil {
		f.t.Fatalf("%.80s: %v", query, err)
	}
	return out
}

// rows gives the count and the digest of the rows of each table and partition of the schemas public and stego by its
// name, with the schema before the name when both schemas have a table of it.
func (f *movedFixture) rows(db catalog) map[string]string {
	f.t.Helper()
	tables, err := texts(context.Background(), db, `SELECT pg_catalog.format('%I.%I', n.nspname, c.relname) FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname IN ('public', 'stego') AND c.relkind IN ('r', 'p') ORDER BY 1`)
	if err != nil {
		f.t.Fatal(err)
	}
	out := map[string]string{}
	for _, table := range tables {
		got, err := texts(context.Background(), db, "SELECT count(*) || ' ' || coalesce(md5(string_agg(r::text, E'\n' ORDER BY r::text)), '') FROM "+table+" r")
		if err != nil {
			f.t.Fatal(err)
		}
		_, name, _ := strings.Cut(table, ".")
		if _, twice := out[name]; twice {
			name = table
		}
		out[name] = got[0]
	}
	return out
}

// shape gives each table, index, policy, constraint, trigger, function and grant of the schemas public, stego and
// stego_schema, with the schema and the definition of each.
func (f *movedFixture) shape() []string {
	f.t.Helper()
	return f.list(`SELECT * FROM (
SELECT pg_catalog.format('%s.%s %s %s %s %s', n.nspname, c.relname, c.relkind, c.relrowsecurity, c.relforcerowsecurity, c.relacl) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname IN ('public', 'stego', 'stego_schema')
UNION ALL SELECT pg_catalog.format('%s.%s %s %s %s %s', n.nspname, p.oid::regprocedure, pg_get_userbyid(p.proowner), p.proacl, p.proconfig, md5(p.prosrc)) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname IN ('public', 'stego', 'stego_schema')
UNION ALL SELECT pg_catalog.format('schema %s %s %s', nspname, pg_get_userbyid(nspowner), nspacl) FROM pg_namespace WHERE nspname NOT LIKE 'pg\_%') s ORDER BY 1`)
}

// refused asserts that the job ends with the fault class of the step StepRuntimeSchema on object, and that it changed
// nothing in the database.
func (f *movedFixture) refused(t *testing.T, move bool, class, object string) *runtimeSchemaRefusal {
	t.Helper()
	before, rows := f.shape(), f.rows(f.admin)
	calls := 0
	err := f.job(move, func(m *Migration) {
		write := m.WriteSchema
		m.WriteSchema = func(ctx context.Context, conn grpc.ClientConnInterface) error {
			calls++
			return write(ctx, conn)
		}
	})
	var step *StepError
	var refusal *runtimeSchemaRefusal
	if !errors.As(err, &step) || step.Step != StepRuntimeSchema || !errors.As(err, &refusal) || refusal.class != class || refusal.object != object {
		t.Fatalf("the job gives %v, want the fault %s on %s", err, class, object)
	}
	if refusal.FaultRemedy() == "" {
		t.Errorf("the fault %s has no remedy", class)
	}
	if calls != 0 {
		t.Errorf("the job wrote the schema of SpiceDB %d times before the fault %s", calls, class)
	}
	if after := f.shape(); !slices.Equal(before, after) {
		t.Errorf("the job changed the database before the fault %s:\n%s", class, difference(before, after))
	}
	if after := f.rows(f.admin); !maps.Equal(rows, after) {
		t.Errorf("the job changed rows before the fault %s", class)
	}
	return refusal
}

// difference gives the lines that are in one of two lists alone.
func difference(a, b []string) string {
	var out []string
	for _, line := range a {
		if !slices.Contains(b, line) {
			out = append(out, "- "+line)
		}
	}
	for _, line := range b {
		if !slices.Contains(a, line) {
			out = append(out, "+ "+line)
		}
	}
	return strings.Join(out, "\n")
}

func TestRuntimeSchemaMove(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP14-LC29-T01 The job refuses a database of an older release without the setting, moves it with the setting and keeps each row, and the new release serves it", func(t *testing.T) {
		for release, database := range map[string]string{"runtime v0.270.0": oldDatabase, "runtime v0.272.0": lastDatabase} {
			t.Run(release, func(t *testing.T) {
				f := newMovedFixtureOf(t, database)
				refusal := f.refused(t, false, RuntimeSchemaNotMoved, "public.attempt_counts")
				for _, table := range publicTables {
					if strings.Contains(database, "CREATE TABLE public."+table.name+" ") && !strings.Contains(refusal.text, table.name) {
						t.Errorf("the refusal does not name the table %s: %s", table.name, refusal.text)
					}
				}
				if !strings.Contains(refusal.FaultRemedy(), MoveTablesSetting) {
					t.Errorf("the remedy does not name the setting: %s", refusal.FaultRemedy())
				}

				before := f.rows(f.admin)
				open := f.list(`SELECT p.proname || ' ' || pg_get_function_identity_arguments(p.oid) FROM pg_proc p WHERE p.pronamespace = 'public'::regnamespace AND has_function_privilege('public', p.oid, 'EXECUTE') ORDER BY 1`)
				var moved map[string]string
				var opened, unset, left []string
				stepped = func(step string, conn *sql.Conn) {
					if step == StepRuntimeSchema || moved != nil || step == StepOwnerRole || step == StepJobLock || step == StepLedgerCheck {
						return
					}
					moved = f.rows(f.admin)
					opened = f.list(`SELECT p.proname || ' ' || pg_get_function_identity_arguments(p.oid) FROM pg_proc p WHERE p.pronamespace = 'stego'::regnamespace AND has_function_privilege('public', p.oid, 'EXECUTE') ORDER BY 1`)
					unset = f.list(`SELECT p.proname::text FROM pg_proc p WHERE p.pronamespace = 'stego'::regnamespace AND p.prosecdef AND NOT coalesce(array_to_string(p.proconfig, ' ') LIKE '%search_path=%', false)`)
					left = f.list(`SELECT n.nspname || '.' || p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname LIKE 'stego%' AND p.prosrc ~ '\mpublic\M'`)
				}
				t.Cleanup(func() { stepped = nil })
				err := f.job(true)
				stepped = nil
				if err != nil {
					t.Fatalf("the job with the setting: %v", err)
				}
				if !maps.Equal(before, moved) {
					for name := range before {
						if before[name] != moved[name] {
							t.Errorf("the rows of %s were %s and are %s after the move", name, before[name], moved[name])
						}
					}
				}
				if !slices.Equal(open, opened) {
					t.Errorf("PUBLIC may run %v after the move and %v before it", opened, open)
				}
				if len(unset) > 0 || len(left) > 0 {
					t.Errorf("after the move the functions %v have no fixed search path, and the functions %v name the schema public", unset, left)
				}
				if got := f.list(`SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p', 'S', 'v') UNION ALL SELECT proname::text FROM pg_proc WHERE pronamespace = 'public'::regnamespace`); !slices.Equal(got, []string{"orders"}) {
					t.Errorf("after the move public holds %v, want the table of the entity alone", got)
				}

				// The setting stays on: the next job changes no table, and a job without it is not refused.
				shape := f.shape()
				for _, move := range []bool{true, false} {
					if err := f.job(move); err != nil {
						t.Fatalf("the job after the move, with the setting %v: %v", move, err)
					}
					if after := f.shape(); !slices.Equal(shape, after) {
						t.Errorf("the job after the move changed the database:\n%s", difference(shape, after))
					}
				}

				f.serves(t)
			})
		}
	})

	t.Run("ST-SUP-RP14-LC29-T02 A move that fails in the middle changes nothing, and the next job moves the database", func(t *testing.T) {
		f := newMovedFixture(t)
		// The statement that moves one of the last functions fails, after the tables have moved.
		f.exec(`CREATE FUNCTION pg_temp_stop() RETURNS event_trigger LANGUAGE plpgsql AS $$ DECLARE c record; BEGIN
  FOR c IN SELECT object_identity FROM pg_event_trigger_ddl_commands() LOOP
    IF c.object_identity LIKE 'stego.stego_withdraw%' THEN RAISE EXCEPTION 'cut'; END IF;
  END LOOP; END $$;
CREATE EVENT TRIGGER stop_move ON ddl_command_end EXECUTE FUNCTION pg_temp_stop()`)
		before, rows := f.shape(), f.rows(f.admin)
		err := f.job(true)
		f.exec("DROP EVENT TRIGGER stop_move")
		var step *StepError
		if !errors.As(err, &step) || step.Step != StepRuntimeSchema {
			t.Fatalf("the job that is cut gives %v, want a fault of the step %s", err, StepRuntimeSchema)
		}
		if after := f.shape(); !slices.Equal(before, after) || !maps.Equal(rows, f.rows(f.admin)) {
			t.Fatalf("the move that failed changed the database:\n%s", difference(before, after))
		}
		f.exec("DROP FUNCTION pg_temp_stop()")
		if err := f.job(true); err != nil {
			t.Fatal(err)
		}
		f.serves(t)
	})

	t.Run("ST-SUP-RP14-LC29-T03 The job refuses a table that it cannot tell, a table in both places and a schema of another owner, with the setting too", func(t *testing.T) {
		for _, c := range []struct{ name, prepare, class, object string }{
			{"a table with the name alone", "ALTER TABLE public.stego_shares RENAME TO kept; CREATE TABLE public.stego_shares (note text); ALTER TABLE public.stego_shares OWNER TO {owner}", RuntimeSchemaUnknownTable, "public.stego_shares"},
			{"a table that the owner role does not own", "ALTER TABLE public.leases OWNER TO CURRENT_USER", RuntimeSchemaUnknownTable, "public.leases"},
			{"a view", "ALTER TABLE public.leases RENAME TO kept; CREATE VIEW public.leases AS SELECT * FROM public.kept; ALTER VIEW public.leases OWNER TO {owner}", RuntimeSchemaUnknownTable, "public.leases"},
			{"a table in both places", "CREATE SCHEMA stego AUTHORIZATION {owner}; CREATE TABLE stego.stego_members (LIKE public.stego_members)", RuntimeSchemaTwoPlaces, "public.stego_members"},
			{"an owner role that may not make a schema", "DO $$ BEGIN EXECUTE format('REVOKE CREATE ON DATABASE %I FROM {owner}', current_database()); END $$", RuntimeSchemaNotGranted, "stego"},
			{"a schema of another owner", "CREATE SCHEMA stego", RuntimeSchemaForeignOwner, "stego"},
		} {
			t.Run(c.name, func(t *testing.T) {
				f := newMovedFixture(t)
				f.exec(strings.ReplaceAll(c.prepare, "{owner}", f.owner))
				f.refused(t, true, c.class, c.object)
				f.refused(t, false, c.class, c.object)
			})
		}
	})

	t.Run("ST-SUP-RP14-LC29-T04 The move waits for no process of the service: it refuses while one reports or keeps a session", func(t *testing.T) {
		f := newMovedFixture(t)
		f.exec("INSERT INTO stego_schema.releases (holder, release, version, every_ms, seen_at) VALUES ('pod-1', '1/20261101000000000000', '1.0.0', 15000, clock_timestamp())")
		f.refused(t, true, RuntimeSchemaReleaseRunning, "stego_schema.releases")
		f.exec("UPDATE stego_schema.releases SET seen_at = clock_timestamp() - interval '1 hour'")
		pool, err := sql.Open("pgx", f.runtimeURL())
		if err != nil {
			t.Fatal(err)
		}
		defer pool.Close()
		conn, err := pool.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		f.refused(t, true, RuntimeSchemaReleaseRunning, "stego_schema.releases")
		// A session that ends, such as of a pod of the new release that waits for the job, does not stop the move.
		go func() {
			time.Sleep(sessionSample / 2)
			_ = conn.Close()
			_ = pool.Close()
		}()
		if err := f.job(true); err != nil {
			t.Fatalf("the job after the processes ended: %v", err)
		}
	})

	t.Run("ST-SUP-RP14-LC29-T05 The table of an entity with the name of a table of stego stays in public, in a new database and after a move", func(t *testing.T) {
		const entity = `CREATE TABLE IF NOT EXISTS public.leases (id text NOT NULL, created_time timestamptz NOT NULL DEFAULT now(), updated_time timestamptz NOT NULL DEFAULT now(),
  name text NOT NULL, holder text NOT NULL, expires_at timestamptz, token bigint)`
		withEntity := func(m *Migration) {
			ledger := m.Ledger
			m.Ledger = func(ctx context.Context, conn *sql.Conn) error {
				if err := ledger(ctx, conn); err != nil {
					return err
				}
				_, err := conn.ExecContext(ctx, entity)
				return err
			}
		}
		moved := newMovedFixture(t)
		if err := moved.job(true); err != nil {
			t.Fatal(err)
		}
		for name, f := range map[string]*movedFixture{"a new database": {fixture: newFixture(t), spice: moved.spice}, "a moved database": moved} {
			for _, move := range []bool{false, true, false} {
				if err := f.job(move, withEntity, func(m *Migration) { f.useRoles(m) }); err != nil {
					t.Fatalf("the job on %s, with the setting %v: %v", name, move, err)
				}
			}
			if got := f.list(`SELECT n.nspname || ' ' || (SELECT count(*) FROM pg_attribute a WHERE a.attrelid = c.oid AND a.attnum > 0) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = 'leases' AND c.relkind = 'r' ORDER BY 1`); !slices.Equal(got, []string{"public 7", "stego 4"}) {
				t.Errorf("%s has the tables leases %v, want that of the entity in public and that of stego in stego", name, got)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC29-T07 After the job of an older release ran on a moved database, the refusal gives the statements that remove what it left, and only when that holds nothing", func(t *testing.T) {
		f := newMovedFixture(t)
		if err := f.job(true); err != nil {
			t.Fatal(err)
		}
		// What the older job makes: each table again, with the first rows of the leases and of the revocation floor, and
		// the functions.
		var again strings.Builder
		for _, table := range publicTables {
			if table.name == "audit_event" {
				continue
			}
			fmt.Fprintf(&again, "CREATE TABLE public.%[1]s (LIKE stego.%[1]s INCLUDING ALL); ALTER TABLE public.%[1]s OWNER TO %[2]s; ALTER TABLE public.%[1]s ENABLE ROW LEVEL SECURITY; ALTER TABLE public.%[1]s FORCE ROW LEVEL SECURITY;", table.name, f.owner)
		}
		again.WriteString(`ALTER TABLE public.leases DISABLE ROW LEVEL SECURITY; ALTER TABLE public.authz_floor DISABLE ROW LEVEL SECURITY;
CREATE TABLE public.audit_event (LIKE stego.audit_event INCLUDING ALL) PARTITION BY RANGE (recorded_at); CREATE TABLE public.audit_event_p202701 PARTITION OF public.audit_event FOR VALUES FROM ('2027-01-01') TO ('2027-02-01');
CREATE FUNCTION public.audit_reject_change() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$;
CREATE TRIGGER audit_event_reject BEFORE DELETE ON public.audit_event FOR EACH ROW EXECUTE FUNCTION public.audit_reject_change();
CREATE FUNCTION public.stego_tenants_of(text) RETURNS SETOF text LANGUAGE sql AS 'SELECT tenant_id FROM public.stego_tenants';
INSERT INTO public.leases (name) VALUES ('stego.controller'); INSERT INTO public.authz_floor DEFAULT VALUES;
ALTER TABLE public.audit_event OWNER TO ` + f.owner + `; ALTER FUNCTION public.audit_reject_change() OWNER TO ` + f.owner + `; ALTER FUNCTION public.stego_tenants_of(text) OWNER TO ` + f.owner)
		f.exec(again.String())
		const start = "So these statements remove what the older release left there: "
		f.exec("INSERT INTO public.stego_tenants (tenant_id) VALUES ('t9')")
		if refusal := f.refused(t, true, RuntimeSchemaTwoPlaces, "public.attempt_counts"); strings.Contains(refusal.text, start) || strings.Contains(refusal.text, "these hold nothing: stego_tenants") {
			t.Errorf("the refusal gives statements that remove a row: %s", refusal.text)
		}
		f.exec("TRUNCATE public.stego_tenants; UPDATE public.leases SET token = 3")
		if refusal := f.refused(t, false, RuntimeSchemaTwoPlaces, "public.attempt_counts"); strings.Contains(refusal.text, start) {
			t.Errorf("the refusal gives statements that remove a lease that was taken: %s", refusal.text)
		}
		f.exec("UPDATE public.leases SET token = 0")
		refusal := f.refused(t, false, RuntimeSchemaTwoPlaces, "public.attempt_counts")
		_, statements, given := strings.Cut(refusal.text, start)
		statements, _, _ = strings.Cut(statements, ". In the schema stego")
		if !given || strings.Contains(statements, "orders") {
			t.Fatalf("the refusal gives the statements %q: %s", statements, refusal.text)
		}
		rows := f.list("SELECT count(*)::text FROM stego.stego_members")
		f.exec(statements)
		if err := f.job(false); err != nil {
			t.Fatalf("the job after the statements: %v", err)
		}
		if got := f.list(`SELECT relname::text FROM pg_class WHERE relnamespace = 'public'::regnamespace AND relkind IN ('r', 'p') UNION ALL SELECT proname::text FROM pg_proc WHERE pronamespace = 'public'::regnamespace`); !slices.Equal(got, []string{"orders"}) ||
			!slices.Equal(rows, f.list("SELECT count(*)::text FROM stego.stego_members")) {
			t.Errorf("after the statements public holds %v", got)
		}
		f.serves(t)
	})

	t.Run("ST-SUP-RP14-LC29-T08 A policy, a view and a default that use a function of stego go on after the move, and the log names each function of an operator that has the old place", func(t *testing.T) {
		f := newMovedFixture(t)
		f.exec(`CREATE POLICY own ON public.orders AS RESTRICTIVE USING (tenant_id IN (SELECT * FROM public.stego_tenants_of('user:ann')));
CREATE VIEW public.report AS SELECT tenant_id FROM public.stego_members; CREATE SCHEMA mine;
CREATE FUNCTION mine.count_members() RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM public.stego_members';
CREATE FUNCTION mine.other() RETURNS bigint LANGUAGE sql AS 'SELECT count(*) FROM public.orders'`)
		db, err := sql.Open("pgx", f.runtimeURL())
		if err != nil {
			t.Fatal(err)
		}
		// Read before the move on a connection that ends, since an open session stops the move.
		orders := func() string {
			t.Helper()
			tx, err := db.Begin()
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback(); db.SetMaxIdleConns(0) }()
			var n string
			if err := tx.QueryRow("SELECT count(*)::text || set_config('app.tenant', 't1', true) FROM (SELECT set_config('app.tenant', 't1', true)) s").Scan(&n); err != nil {
				t.Fatal(err)
			}
			if err := tx.QueryRow("SELECT count(*)::text FROM public.orders").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		before, report := orders(), f.list("SELECT count(*)::text FROM public.report")
		conn, err := f.admin.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		logs, _ := startCaptured(t, func() { err = runtimeSchema(ctx, conn, f.migration(nil), true) })
		if err != nil {
			t.Fatal(err)
		}
		if after := orders(); before != "1" || after != before || !slices.Equal(report, f.list("SELECT count(*)::text FROM public.report")) {
			t.Errorf("the policy shows %s orders after the move and %s before it, or the view other rows", after, before)
		}
		if !strings.Contains(logs, RuntimeSchemaOwnSQLEvent) || !strings.Contains(logs, "mine.count_members()") || strings.Contains(logs, "mine.other") {
			t.Errorf("the move does not name the function mine.count_members alone: %s", logs)
		}
	})

	t.Run("ST-SUP-RP14-LC29-T09 The move of a name in a text never cuts a longer name", func(t *testing.T) {
		names := publicNames([]string{"audit_event", "stego_tenants", "audit_event_p202701", "stego_tenants_of", "stego_directory"})
		for text, want := range map[string]string{
			"public.audit_event":                               "stego.audit_event",
			"public.audit_event_p202701":                       "stego.audit_event_p202701",
			"public.audit_event_p202702":                       "public.audit_event_p202702",
			`"public"."audit_event_p202701" x`:                 "stego.audit_event_p202701 x",
			`"public".stego_tenants_of($1)`:                    "stego.stego_tenants_of($1)",
			"public.stego_tenants, public.stego_tenants_of(a)": "stego.stego_tenants, stego.stego_tenants_of(a)",
			"public.stego_directory_users":                     "public.stego_directory_users",
			"notpublic.audit_event":                            "notpublic.audit_event",
			"public.audit_events":                              "public.audit_events",
		} {
			if got := names.ReplaceAllString(text, "stego.$1"); got != want {
				t.Errorf("%s becomes %s, want %s", text, got, want)
			}
		}
	})

	// A table or a function that a later release adds is in stego from the start: it goes here and not in the lists.
	var later []string
	t.Run("ST-SUP-RP14-LC29-T06 The lists of the move name each table and each function of stego, and no table of stego has the columns of an entity", func(t *testing.T) {
		f := newMovedFixture(t)
		if err := f.job(true); err != nil {
			t.Fatal(err)
		}
		for _, name := range f.list(`SELECT relname::text FROM pg_class WHERE relnamespace = 'stego'::regnamespace AND relkind IN ('r', 'p') AND NOT relispartition`) {
			i := slices.IndexFunc(publicTables, func(p publicTable) bool { return p.name == name })
			if slices.Contains(later, name) {
				continue
			}
			if i < 0 {
				t.Errorf("the table stego.%s is not in publicTables: each release before made it in public", name)
				continue
			}
			columns := f.list(`SELECT attname::text FROM pg_attribute WHERE attrelid = ('stego.' || $1::text)::regclass AND attnum > 0 AND NOT attisdropped`, name)
			if !containsAll(columns, publicTables[i].columns) || containsAll(columns, entityColumns) {
				t.Errorf("the table stego.%s has the columns %v, want those of publicTables and not those of an entity", name, columns)
			}
		}
		for _, name := range f.list(`SELECT DISTINCT proname::text FROM pg_proc WHERE pronamespace = 'stego'::regnamespace`) {
			if !slices.Contains(publicFunctions, name) && !slices.Contains(later, name) {
				t.Errorf("the function stego.%s is not in publicFunctions", name)
			}
		}
	})
}

// useRoles sets the roles of the parts to those of this fixture, since parts reads those of the last fixture.
func (f *movedFixture) useRoles(m *Migration) {
	m.Parts.OwnerRole, m.Parts.WorkerRole, m.Parts.OutboxRelayRole, m.Parts.RelayRole, m.Parts.PurgeRole = f.owner, f.worker, f.outboxRelay, f.relay, f.purge
}

// serves starts the service of this release on the moved database, and uses what the older release wrote: the chain of
// the audit record goes on, the token of a lease grows, a used key gives its stored answer, and the members, the
// accounts and the floor of the revocations are there.
func (f *movedFixture) serves(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	calls := 0
	declared := parts(nil, &calls)
	allParts(&declared)
	declared.Workers.RetentionMonths = 1200
	signing := authntest.NewKey(t, "k1")
	svc, err := New(ctx, Settings{DatabaseURL: f.runtimeURL(), Issuer: memberIssuer, Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: f.spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
	if err != nil {
		t.Fatalf("the service of this release on the moved database: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	db, err := sql.Open("pgx", f.runtimeURL())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	t1 := f.tenant(t, "t1")
	within := func(fn func(tx *sql.Tx) error) {
		t.Helper()
		tx, err := tenant.Begin(ctx, db, t1, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := fn(tx); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(ctx, tx, t1); err != nil {
			t.Fatal(err)
		}
	}
	w, err := audit.NewWriter(discard{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	within(func(tx *sql.Tx) error {
		_, err := w.Record(ctx, tx, t1, []audit.Event{{TenantID: "t1", ActorID: "user:ann", ActorKind: audit.ActorUser, ActorIP: "203.0.113.9", UserAgent: "test", Action: "update",
			ResourceType: "order", ResourceID: "o1", Outcome: audit.OutcomeOK, RequestID: "r-2", Service: "todo-svc"}})
		return err
	})
	within(func(tx *sql.Tx) error {
		findings, err := audit.Verify(ctx, tx, t1, nil)
		if err == nil && len(findings) != 0 {
			err = fmt.Errorf("the chain of the audit record has the findings %v", findings)
		}
		return err
	})
	if got := f.list(`SELECT token::text FROM stego.leases WHERE name = 'billing'`); !slices.Equal(got, []string{"41"}) {
		t.Errorf("the token of the lease is %v, want 41", got)
	}
	client, err := lease.New(f.admin, "billing", "pod-2", lease.Settings{TTL: 2 * time.Second, Renew: 500 * time.Millisecond, Retry: 100 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	held, err := client.Acquire(ctx)
	if err != nil || held == nil || held.Token() != 42 {
		t.Errorf("the lease gives %+v (error %v), want the token 42", held, err)
	}
	for query, want := range map[string]string{
		`SELECT max(seq)::text FROM stego.audit_event WHERE tenant_id = 't1'`:                                                "4",
		`SELECT token || ' ' || sequence FROM stego.authz_floor`:                                                             "floor-token 7",
		`SELECT response_code || ' ' || convert_from(response_body, 'UTF8') FROM stego.idempotency_keys WHERE key = 'key-1'`: "201 kept",
		`SELECT string_agg(t::text, ',' ORDER BY t::text) FROM stego.stego_tenants_of('user:ann') t`:                         "t1,t2",
	} {
		if got := f.list(query); !slices.Equal(got, []string{want}) {
			t.Errorf("%s gives %v, want %s", query, got, want)
		}
	}
}

func (f *movedFixture) tenant(t *testing.T, id string) tenant.Tenant {
	t.Helper()
	rows, err := f.admin.Query("SELECT $1::text", id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	rows.Next()
	out, err := tenant.ScanRows(rows)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// discard is an outbox that takes each message and keeps none.
type discard struct{}

func (discard) Enqueue(context.Context, audit.Tx, string, string, string, []byte) error { return nil }
