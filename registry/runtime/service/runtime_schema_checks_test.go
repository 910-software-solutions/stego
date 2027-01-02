package service

import (
	"context"
	"database/sql"
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"

	"google.golang.org/grpc"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/ledger"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/pgadapter"
)

// TestRuntimeSchemaGuards holds the move of an older database to what stands around it: the row that keeps an older
// release away, the checks before the move, the ledger of money, the rights after it and what a stranger planted.
func TestRuntimeSchemaGuards(t *testing.T) {
	t.Run("ST-SUP-RP14-LC29-T07 The job writes the row by which an older release refuses the database, with the move and on a new database", func(t *testing.T) {
		moved := newMovedFixture(t)
		fresh := &movedFixture{fixture: newFixture(t), spice: moved.spice}
		known := map[string]string{"001_initial": "d1", "100_tenancy_row_security": "d2", "step_9999_z-last_contract": "d3"}
		for name, f := range map[string]*movedFixture{"a moved database": moved, "a new database": fresh} {
			// The ledger as the adapter makes it: a new one has the column compatible_with, and one of an early release not
			// yet.
			set := ""
			if f == fresh {
				set = ", compatible_with text[]"
			}
			ledger := `CREATE SCHEMA IF NOT EXISTS stego_schema AUTHORIZATION ` + f.owner + `; CREATE TABLE IF NOT EXISTS stego_schema.migrations (version text PRIMARY KEY, digest text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now()` + set + `);
ALTER TABLE stego_schema.migrations OWNER TO ` + f.owner + `; GRANT USAGE ON SCHEMA stego_schema TO ` + f.runtime + `; GRANT SELECT ON stego_schema.migrations TO ` + f.runtime + `;
INSERT INTO stego_schema.migrations (version, digest) VALUES ('001_initial', 'd1'), ('100_tenancy_row_security', 'd2'), ('step_9999_z-last_contract', 'd3') ON CONFLICT DO NOTHING`
			if f == moved {
				f.exec(ledger)
			}
			withLedger := func(m *Migration) {
				f.useRoles(m)
				run := m.Ledger
				m.Ledger = func(ctx context.Context, conn *sql.Conn) error {
					f.exec(ledger)
					return run(ctx, conn)
				}
			}
			for range 2 {
				if err := f.job(true, withLedger); err != nil {
					t.Fatalf("the job on %s: %v", name, err)
				}
			}
			if got := f.list(`SELECT version || ' ' || coalesce(to_jsonb(m) ->> 'compatible_with', 'no set') FROM stego_schema.migrations m ORDER BY version COLLATE "C" DESC LIMIT 1`); !slices.Equal(got, []string{pgadapter.RuntimeSchemaRow + " no set"}) {
				t.Errorf("the last row of the ledger of %s is %v, want %s after each migration and with no set", name, got, pgadapter.RuntimeSchemaRow)
			}
			db, err := sql.Open("pgx", f.runtimeURL())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			if err := checkRelease(context.Background(), db, "todo-svc", "step_9999_z-last_contract", known, nil); err != nil {
				t.Errorf("the service of this release refuses the row on %s: %v", name, err)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC29-T10 A job that a check refuses has moved nothing", func(t *testing.T) {
		f := newMovedFixture(t)
		unchanged := func(name, step string, change func(*Migration)) {
			t.Helper()
			before, rows := f.shape(), f.rows(f.admin)
			err := f.job(true, change)
			var failed *StepError
			if !errors.As(err, &failed) || failed.Step != step {
				t.Fatalf("with %s the job gives %v, want a fault of the step %s", name, err, step)
			}
			if after := f.shape(); !slices.Equal(before, after) || !maps.Equal(rows, f.rows(f.admin)) {
				t.Errorf("with %s the job changed the database:\n%s", name, difference(before, after))
			}
		}
		key := f.spice.Key
		f.spice.Key = "a wrong key"
		unchanged("a wrong key of SpiceDB", StepAuthorizationSchema, func(*Migration) {})
		f.spice.Key = key
		unchanged("a schema that SpiceDB refuses", StepAuthorizationSchema, func(m *Migration) {
			m.WriteSchema = func(context.Context, grpc.ClientConnInterface) error { return errors.New("refused") }
		})
		// The release before still sends messages to a job that this release has no more.
		tx, err := f.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec("SET LOCAL ROLE " + f.owner); err != nil {
			t.Fatal(err)
		}
		if err := outbox.Record(context.Background(), tx, f.owner, f.outboxRelay, []outbox.Declared{{Destination: "billing", Worker: "bill", Senders: map[string]string{"place-order": "create_order"}}}); err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		unchanged("a job that is not drained", StepJobsDrained, func(*Migration) {})
	})

	t.Run("ST-SUP-RP14-LC29-T11 The tables and the functions of the ledger of money move too, and a table of somebody else with such a common name stays", func(t *testing.T) {
		f := newMovedFixture(t)
		text, err := ledger.DDL(ledger.Config{Schema: "public", RuntimeRole: f.runtime, Ledgers: []ledger.Settings{{ID: "wallet", Currency: "EUR", SnapshotEvery: 100}}})
		if err != nil {
			t.Fatal(err)
		}
		f.exec("SET ROLE " + f.owner + "; " + text + "; RESET ROLE")
		if err := f.job(true); err != nil {
			t.Fatal(err)
		}
		if got := f.list(`SELECT DISTINCT n.nspname::text FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname <> 'stego_audit_sink' AND c.relname IN ('accounts', 'transfers', 'entries', 'balance_snapshots')
UNION SELECT DISTINCT n.nspname::text FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname LIKE 'ledger\_%'
UNION SELECT 'body of ' || p.proname FROM pg_proc p WHERE p.pronamespace = 'stego'::regnamespace AND p.prosrc ~ '\mpublic\M'`); !slices.Equal(got, []string{"stego"}) {
			t.Errorf("the ledger of money is in the schemas %v, want stego alone", got)
		}
		other := newMovedFixture(t)
		other.exec("CREATE TABLE public.accounts (id bigint, name text); CREATE VIEW public.entries AS SELECT 1 AS n; SET ROLE " + other.owner +
			"; CREATE FUNCTION public.ledger_text(integer) RETURNS text LANGUAGE sql AS 'SELECT $1::text'; RESET ROLE")
		if err := other.job(true); err != nil {
			t.Fatalf("the job with a table accounts of somebody else: %v", err)
		}
		if got := other.list("SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname <> 'stego_audit_sink' AND c.relname IN ('accounts', 'entries') UNION SELECT n.nspname || '.' || p.proname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname = 'ledger_text' ORDER BY 1"); !slices.Equal(got, []string{"public.accounts", "public.entries", "public.ledger_text"}) {
			t.Errorf("the tables and the function of somebody else are %v, want them in public", got)
		}
	})

	t.Run("ST-SUP-RP14-LC29-T12 The owners, the grants, the policies, the constraints, the triggers and the functions of a moved database are those of a new one", func(t *testing.T) {
		moved := newMovedFixture(t)
		if err := moved.job(true); err != nil {
			t.Fatal(err)
		}
		fresh := &movedFixture{fixture: newFixture(t), spice: moved.spice}
		if err := fresh.job(false); err != nil {
			t.Fatal(err)
		}
		if got := difference(moved.rights(), fresh.rights()); got != "" {
			t.Errorf("a moved database (-) differs from a new one (+):\n%s", got)
		}
	})

	t.Run("ST-SUP-RP14-LC29-T13 The move takes nothing that a role other than those of the owner planted in public", func(t *testing.T) {
		f := newMovedFixture(t)
		f.exec("GRANT CREATE ON SCHEMA public TO " + f.runtime)
		f.exec("SET ROLE " + f.runtime + `; CREATE FUNCTION public.stego_tenants_of(text, integer) RETURNS SETOF text LANGUAGE sql SECURITY DEFINER AS $$ SELECT 'x' $$;
CREATE FUNCTION public.stego_planted() RETURNS text LANGUAGE sql AS $$ SELECT 'x from public.leases' $$; CREATE TABLE public.audit_event_p209901 (id text);
CREATE OPERATOR public.= (LEFTARG = name, RIGHTARG = text, FUNCTION = pg_catalog.nameeqtext); RESET ROLE`)
		if err := f.job(true); err != nil {
			t.Fatal(err)
		}
		if got := f.list(`SELECT n.nspname || ' ' || pg_get_userbyid(p.proowner) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE p.proname IN ('stego_tenants_of', 'stego_planted') AND p.pronargs <> 1
UNION ALL SELECT n.nspname || ' ' || pg_get_userbyid(c.relowner) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE c.relname = 'audit_event_p209901'`); !slices.Equal(got, slices.Repeat([]string{"public " + f.runtime}, 3)) {
			t.Errorf("what the runtime role planted is at %v, want it in public and its own", got)
		}
	})

	t.Run("ST-SUP-RP14-LC29-T14 The service of this release waits for the job on a database that is not moved", func(t *testing.T) {
		f := newMovedFixture(t)
		if err := f.start(t); !errors.Is(err, ErrMigrationPending) {
			t.Errorf("the service on a database that is not moved gives %v, want ErrMigrationPending", err)
		}
	})
}

// start starts the service of this release on the database, and closes it at the end of the test.
func (f *movedFixture) start(t *testing.T) error {
	t.Helper()
	calls := 0
	declared := parts(nil, &calls)
	allParts(&declared)
	declared.Workers.RetentionMonths = 1200
	signing := authntest.NewKey(t, "k1")
	svc, err := New(context.Background(), Settings{DatabaseURL: f.runtimeURL(), Issuer: memberIssuer, Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: f.spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
	if err == nil {
		t.Cleanup(func() { _ = svc.Close() })
	}
	return err
}

// rights gives a line for each owner, grant, column, policy, constraint, trigger, index and function of the schemas
// public, stego, stego_outbox and stego_audit_sink, with the same names of the roles for each database.
func (f *movedFixture) rights() []string {
	f.t.Helper()
	tag := strings.TrimPrefix(f.owner, "svc_owner_")
	lines := f.list(`WITH n AS (SELECT oid, nspname, nspowner, nspacl FROM pg_namespace WHERE nspname IN ('public', 'stego', 'stego_outbox', 'stego_audit_sink')),
acls AS (SELECT format('relation %s.%s', n.nspname, c.relname) AS what, a.* FROM pg_class c JOIN n ON n.oid = c.relnamespace, aclexplode(coalesce(c.relacl, acldefault(CASE WHEN c.relkind = 'S' THEN 's'::"char" ELSE 'r'::"char" END, c.relowner))) a WHERE c.relkind IN ('r', 'p', 'S')
  UNION ALL SELECT format('column %s.%s.%s', n.nspname, c.relname, t.attname), a.* FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
  UNION ALL SELECT format('function %s', p.oid::regprocedure), a.* FROM pg_proc p JOIN n ON n.oid = p.pronamespace, aclexplode(coalesce(p.proacl, acldefault('f', p.proowner))) a
  UNION ALL SELECT format('schema %s', n.nspname), a.* FROM n, aclexplode(coalesce(n.nspacl, acldefault('n', n.nspowner))) a)
SELECT line FROM (
SELECT format('%s grants %s to %s %s', what, privilege_type, CASE WHEN grantee = 0 THEN 'PUBLIC' ELSE pg_get_userbyid(grantee) END, is_grantable) AS line FROM acls
UNION ALL SELECT format('relation %s.%s %s of %s, row-level security %s %s', n.nspname, c.relname, c.relkind, pg_get_userbyid(c.relowner), c.relrowsecurity, c.relforcerowsecurity) FROM pg_class c JOIN n ON n.oid = c.relnamespace
UNION ALL SELECT format('column %s.%s.%s %s %s %s', n.nspname, c.relname, t.attname, format_type(t.atttypid, t.atttypmod), t.attnotnull, pg_get_expr(d.adbin, d.adrelid)) FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid JOIN n ON n.oid = c.relnamespace LEFT JOIN pg_attrdef d ON d.adrelid = c.oid AND d.adnum = t.attnum WHERE t.attnum > 0 AND NOT t.attisdropped AND c.relkind IN ('r', 'p')
UNION ALL SELECT format('policy %s.%s %s %s %s %s %s %s', p.schemaname, p.tablename, p.policyname, p.permissive, p.roles, p.cmd, p.qual, p.with_check) FROM pg_policies p JOIN n ON n.nspname = p.schemaname
UNION ALL SELECT format('constraint %s.%s %s %s %s', n.nspname, c.relname, k.conname, k.convalidated, regexp_replace(pg_get_constraintdef(k.oid), '[()]', '', 'g')) FROM pg_constraint k JOIN pg_class c ON c.oid = k.conrelid JOIN n ON n.oid = c.relnamespace
UNION ALL SELECT format('trigger %s %s', t.tgenabled, pg_get_triggerdef(t.oid)) FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN n ON n.oid = c.relnamespace WHERE NOT t.tgisinternal
UNION ALL SELECT i.indexdef FROM pg_indexes i JOIN n ON n.nspname = i.schemaname
UNION ALL SELECT format('function %s of %s definer %s %s %s', p.oid::regprocedure, pg_get_userbyid(p.proowner), p.prosecdef, p.proconfig, md5(replace(p.prosrc, $1, ''))) FROM pg_proc p JOIN n ON n.oid = p.pronamespace) s`, tag)
	for i := range lines {
		lines[i] = strings.ReplaceAll(lines[i], tag, "TAG")
	}
	slices.Sort(lines)
	return lines
}
