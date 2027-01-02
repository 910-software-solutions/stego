package pgconn

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	pgdriver "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/connector"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds the tests of the tenant runtime's connector (ST-SUP-RP04-LF08), which moved here from the tenant
// package with the code: the connectors, the pooler guard, the opener's configuration, the stale plans and the
// connect errors. The local PostgreSQL server comes from pgtest, through the TestMain of listen_test.go.

// tenantIdentity is a stand-in for a verified identity with a tenant claim; as a type of the runtime module it can
// embed the seal's mark.
// decided is a stand-in for an allow of the authorization runtime.
type decided struct{ seal.DecisionMark }

// decidedTenant builds the Tenant id of an allowed Provision.
func decidedTenant(id string) (tenant.Tenant, error) {
	return tenant.New(tenant.Requested(tenant.ProvisionAction, id, decided{seal.NewDecisionMark(id, string(tenant.ProvisionAction))}))
}

// mustTenant is decidedTenant for an ID that is valid.
func mustTenant(t *testing.T, id string) tenant.Tenant {
	t.Helper()
	tn, err := decidedTenant(id)
	if err != nil {
		t.Fatal(err)
	}
	return tn
}

// pgEnv is one test's own database on the local PostgreSQL server: an owner role that owns the schema, a runtime
// role, a tenant-owned table items with row-level security on tenant_id, and the tenant list of Migration.
type pgEnv struct {
	admin     *sql.DB
	adminURL  *url.URL
	name      string
	owner     string
	runtime   string
	db        *sql.DB // the test database as the superuser of the server, which bypasses row-level security
	ownerDB   *sql.DB
	runtimeDB *sql.DB
}

const rolePassword = "tenant-test-password"

// newPG makes the database of one test, with its own owner and runtime roles. The server is the local PostgreSQL
// server of pgtest: the server that STEGO_TEST_POSTGRES_DSN names (see pgtest.DSN), else a container that the test
// binary starts and removes.
func newPG(t *testing.T) *pgEnv {
	t.Helper()
	return newPGOn(t, pgtest.DSN(t))
}

// newPGOn makes the database of one test, as newPG does, on the server whose superuser URL is server.
func newPGOn(t *testing.T, server string) *pgEnv {
	t.Helper()
	adminURL, err := url.Parse(server)
	if err != nil || adminURL.Scheme == "" {
		t.Fatalf("the server URL must be a postgres:// URL: %v", err)
	}
	ctx := context.Background()
	admin := openURL(t, adminURL, nil)
	suffix := randomSuffix(t)
	env := &pgEnv{admin: admin, adminURL: adminURL, name: "tenant_" + suffix, owner: "owner_" + suffix,
		runtime: "runtime_" + suffix}
	adminExec(t, admin,
		"CREATE ROLE "+env.owner+" LOGIN PASSWORD '"+rolePassword+"'",
		"CREATE ROLE "+env.runtime+" LOGIN PASSWORD '"+rolePassword+"'",
	)
	t.Cleanup(func() {
		for _, db := range []*sql.DB{env.runtimeDB, env.ownerDB, env.db} {
			if db != nil {
				_ = db.Close()
			}
		}
		pgtest.DropDatabase(t, admin, env.name)
		for _, role := range env.roles() {
			if _, err := admin.ExecContext(ctx, "DROP ROLE IF EXISTS "+role); err != nil {
				t.Logf("pgtest: cleanup failed: drop the role %s: %v", role, err)
			}
		}
	})
	// CREATE DATABASE ... OWNER needs SET on the owner role.
	pgtest.TakeRole(t, admin, env.owner)
	adminExec(t, admin, "CREATE DATABASE "+env.name+" OWNER "+env.owner)
	env.db = openURL(t, env.url("", ""), nil)
	env.ownerDB = openURL(t, env.url(env.owner, rolePassword), nil)
	adminExec(t, env.ownerDB,
		"CREATE TABLE items (tenant_id text NOT NULL, note text NOT NULL)",
		"ALTER TABLE items ENABLE ROW LEVEL SECURITY",
		"ALTER TABLE items FORCE ROW LEVEL SECURITY",
		"CREATE POLICY items_tenant ON items USING (tenant_id = current_setting('app.tenant', true))"+
			" WITH CHECK (tenant_id = current_setting('app.tenant', true))",
		"GRANT SELECT, INSERT ON items TO "+env.runtime,
	)
	migration, err := tenant.Migration("stego", env.runtime)
	if err != nil {
		t.Fatal(err)
	}
	adminExec(t, env.ownerDB, pgtest.RuntimeSchema(env.runtime), migration)
	env.runtimeDB = openURL(t, env.url(env.runtime, rolePassword), nil)
	return env
}

var extraRoles sync.Map // test database name -> []string

func (e *pgEnv) roles() []string {
	roles := []string{e.runtime, e.owner}
	if extra, ok := extraRoles.Load(e.name); ok {
		roles = append(extra.([]string), roles...)
	}
	return roles
}

// role makes one more login role for the test and drops it when the test ends.
func (e *pgEnv) role(t *testing.T, name string, options string) string {
	t.Helper()
	role := name + "_" + strings.TrimPrefix(e.name, "tenant_")
	login := "LOGIN "
	if strings.Contains(options, "NOLOGIN") {
		login = ""
	}
	adminExec(t, e.admin, "CREATE ROLE "+role+" "+login+options+" PASSWORD '"+rolePassword+"'")
	previous, _ := extraRoles.Load(e.name)
	list, _ := previous.([]string)
	extraRoles.Store(e.name, append(list, role))
	return role
}

// url is the URL of the test database for user, or for the superuser when user is empty.
func (e *pgEnv) url(user, password string) *url.URL {
	u := *e.adminURL
	u.Path = "/" + e.name
	if user != "" {
		u.User = url.UserPassword(user, password)
	}
	return &u
}

func (e *pgEnv) dsn(user string) string { return e.url(user, rolePassword).String() }

func openURL(t *testing.T, u *url.URL, tracer pgx.QueryTracer) *sql.DB {
	t.Helper()
	config, err := pgx.ParseConfig(u.String())
	if err != nil {
		t.Fatal(err)
	}
	config.Tracer = tracer
	db := stdlib.OpenDB(*config)
	t.Cleanup(func() { _ = db.Close() })
	if err := db.PingContext(context.Background()); err != nil {
		t.Fatalf("connect to %s: %v", u.Redacted(), err)
	}
	return db
}

func adminExec(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := db.ExecContext(context.Background(), statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
}

func randomSuffix(t *testing.T) string {
	t.Helper()
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(b)
}

// countingServer accepts TCP connections and closes them at once, and counts them.
func countingServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	var count atomic.Int64
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			_ = conn.Close()
		}
	}()
	return listener.Addr().String(), &count
}

func TestTenantConnectors(t *testing.T) {
	t.Run("ST-SUP-RP04-LC06-T01 The owner connector opens only in the migration job", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		address, count := countingServer(t)
		cfg := Config{InsecureLoopback: true, DSN: "postgres://owner:secret@" + address + "/service?sslmode=disable&connect_timeout=2"}
		for _, mode := range []string{"api", "worker", "controller", "all"} {
			db, err := OpenOwner(ctx, mode, cfg)
			if err == nil {
				_ = db.Close()
				t.Fatalf("the owner connector opened in the mode %s", mode)
			}
			if !strings.Contains(err.Error(), `"`+mode+`"`) {
				t.Errorf("the refusal in the mode %s does not name the mode: %v", mode, err)
			}
		}
		if got := count.Load(); got != 0 {
			t.Fatalf("the refused calls opened %d connections, want none", got)
		}
		// In the migration job the connector connects: to the counting server, which closes the connection, and
		// to the local PostgreSQL server.
		if db, err := OpenOwner(ctx, tenant.MigrationJob, cfg); err == nil {
			_ = db.Close()
		}
		if count.Load() == 0 {
			t.Fatal("the owner connector made no connection in the migration job")
		}
		env := newPG(t)
		db, err := OpenOwner(ctx, tenant.MigrationJob, Config{InsecureLoopback: true, DSN: env.dsn(env.owner)})
		if err != nil {
			t.Fatalf("the owner connector did not open in the migration job: %v", err)
		}
		_ = db.Close()
	})

	t.Run("ST-SUP-RP04-LC06-T02 The runtime connector refuses a role that owns a table", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		owning := env.role(t, "owning", "")
		adminExec(t, env.db, "CREATE TABLE owned (id int)", "ALTER TABLE owned OWNER TO "+owning)
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(owning)})
		if err == nil {
			_ = db.Close()
			t.Fatal("the runtime connector started as a role that owns a table")
		}
		if !strings.Contains(err.Error(), owning) || !strings.Contains(err.Error(), "public.owned") {
			t.Fatalf("the startup error does not name the role %s and the table public.owned: %v", owning, err)
		}
	})

	t.Run("ST-SUP-RP04-LC06-T03 The runtime connector refuses a role with BYPASSRLS", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		bypassing := env.role(t, "bypassing", "BYPASSRLS")
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(bypassing)})
		if err == nil {
			_ = db.Close()
			t.Fatal("the runtime connector started as a role with BYPASSRLS")
		}
		if !strings.Contains(err.Error(), "BYPASSRLS") {
			t.Errorf("the startup error does not name BYPASSRLS: %v", err)
		}
		// A superuser bypasses row-level security as BYPASSRLS does.
		superuser := env.role(t, "superuser", "SUPERUSER")
		if db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(superuser)}); err == nil {
			_ = db.Close()
			t.Error("the runtime connector started as a superuser")
		} else if !strings.Contains(err.Error(), "is a superuser") {
			t.Errorf("the startup error for the superuser does not say so: %v", err)
		}
		plain, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatalf("the runtime connector did not start as the plain runtime role: %v", err)
		}
		_ = plain.Close()
	})
	t.Run("ST-SUP-RP04-LC06-T04 The runtime connector refuses a role that gets superuser or BYPASSRLS through membership", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		bypassGroup := env.role(t, "bypassgroup", "NOLOGIN BYPASSRLS")
		bypassMember := env.role(t, "bypassmember", "INHERIT")
		superGroup := env.role(t, "supergroup", "NOLOGIN SUPERUSER")
		superMember := env.role(t, "supermember", "INHERIT")
		adminExec(t, env.admin, "GRANT "+bypassGroup+" TO "+bypassMember, "GRANT "+superGroup+" TO "+superMember)
		// A member of the outbox relay role of a service could take it and change every tenant's messages.
		relayMember := env.role(t, "relaymember", "INHERIT")
		relayRole := "shop_" + strings.TrimPrefix(env.name, "tenant_") + "_outbox_relay"
		adminExec(t, env.admin, "CREATE ROLE "+relayRole+" NOLOGIN NOINHERIT", "GRANT "+relayRole+" TO "+relayMember)
		t.Cleanup(func() { _, _ = env.admin.Exec("DROP ROLE IF EXISTS " + relayRole) })
		// A role of another name that owns the relay functions counts as a relay role too: it may run them.
		claimMember := env.role(t, "claimmember", "INHERIT")
		claimOwner := env.role(t, "claimowner", "NOLOGIN NOINHERIT")
		// Every role of the service has USAGE on the schema, as the outbox migration grants it.
		adminExec(t, env.db, "CREATE SCHEMA stego_outbox", "GRANT USAGE ON SCHEMA stego_outbox TO PUBLIC",
			"CREATE FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) RETURNS bigint LANGUAGE sql AS 'SELECT 0::bigint'",
			"REVOKE ALL ON FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) FROM PUBLIC",
			"ALTER FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) OWNER TO "+claimOwner)
		adminExec(t, env.admin, "GRANT "+claimOwner+" TO "+claimMember)
		// A role that may run claim itself is refused for every pool but the worker mode's, and a role whose own name
		// is an outbox relay or purge role name is refused for every pool.
		claimer := env.role(t, "claimer", "INHERIT")
		adminExec(t, env.db, "GRANT EXECUTE ON FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint) TO "+claimer)
		tag := strings.TrimPrefix(env.name, "tenant_")
		named := map[string]string{}
		for _, suffix := range []string{"_outbox_relay", "_idempotency_purge"} {
			role := "own_" + tag + suffix
			adminExec(t, env.admin, "CREATE ROLE "+role+" LOGIN NOINHERIT PASSWORD '"+rolePassword+"'")
			t.Cleanup(func() { _, _ = env.admin.Exec("DROP ROLE IF EXISTS " + role) })
			named[role] = "is named as an outbox relay or idempotency purge role"
		}
		t.Cleanup(func() { _, _ = env.db.Exec("DROP SCHEMA IF EXISTS stego_outbox CASCADE") })
		// A member of the idempotency purge role could take it and read or delete every tenant's key rows.
		purgeMember := env.role(t, "purgemember", "INHERIT")
		purgeRole := "shop_" + strings.TrimPrefix(env.name, "tenant_") + "_idempotency_purge"
		adminExec(t, env.admin, "CREATE ROLE "+purgeRole+" NOLOGIN NOINHERIT", "GRANT "+purgeRole+" TO "+purgeMember)
		t.Cleanup(func() { _, _ = env.admin.Exec("DROP ROLE IF EXISTS " + purgeRole) })
		// A role of another name that owns a purge function counts as a purge role too.
		ownerMember := env.role(t, "fnmember", "INHERIT")
		fnOwner := env.role(t, "fnowner", "NOLOGIN NOINHERIT")
		adminExec(t, env.db, "CREATE FUNCTION stego.idempotency_keys_purge(timestamptz, integer) RETURNS bigint LANGUAGE sql AS 'SELECT 0::bigint'",
			"ALTER FUNCTION stego.idempotency_keys_purge(timestamptz, integer) OWNER TO "+fnOwner)
		adminExec(t, env.admin, "GRANT "+fnOwner+" TO "+ownerMember)
		t.Cleanup(func() {
			_, _ = env.db.Exec("DROP FUNCTION IF EXISTS stego.idempotency_keys_purge(timestamptz, integer)")
		})
		for role, want := range map[string]string{
			bypassMember: "holds BYPASSRLS through its membership of " + bypassGroup,
			superMember:  "is a superuser through its membership of " + superGroup,
			relayMember:  "is a member of the outbox relay, idempotency purge or hook roles " + relayRole,
			claimMember:  "is a member of the outbox relay, idempotency purge or hook roles " + claimOwner,
			purgeMember:  "is a member of the outbox relay, idempotency purge or hook roles " + purgeRole,
			ownerMember:  "is a member of the outbox relay, idempotency purge or hook roles " + fnOwner,
		} {
			db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(role)})
			if err == nil {
				_ = db.Close()
				t.Errorf("the runtime connector started as the role %s", role)
				continue
			}
			if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), role) {
				t.Errorf("the startup error for %s does not say %q: %v", role, want, err)
			}
		}
		for role, want := range named {
			for _, claims := range []bool{false, true} {
				db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(role), Claims: claims})
				if err == nil {
					_ = db.Close()
					t.Errorf("the runtime connector started as the role %s (Claims %v)", role, claims)
				} else if !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), role) {
					t.Errorf("the startup error for %s does not say %q: %v", role, want, err)
				}
			}
		}
		if db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(claimer)}); err == nil {
			_ = db.Close()
			t.Error("the runtime connector started as a role that may run claim itself")
		} else if !strings.Contains(err.Error(), "may run the outbox relay function stego_outbox.claim") {
			t.Errorf("the startup error for %s does not name claim: %v", claimer, err)
		}
		worker, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(claimer), Claims: true})
		if err != nil {
			t.Fatalf("the worker mode's pool did not start as a role that may run claim: %v", err)
		}
		_ = worker.Close()
		plain, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatalf("the runtime connector did not start as the plain runtime role: %v", err)
		}
		_ = plain.Close()
	})
}

func TestStalePlans(t *testing.T) {
	t.Run("ST-SUP-RP04-LC11-T01 After a stale prepared statement each connection of the pool prepares its statements again", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		adminExec(t, env.ownerDB, "CREATE TABLE plans (id text NOT NULL, mark integer)", "INSERT INTO plans VALUES ('a', 1)",
			"GRANT SELECT ON plans TO "+env.runtime)
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime), Pool: PoolBounds{MaxOpen: 2, MaxIdle: 2}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		// read reads the row on each of the two connections of the pool, which it holds together, and gives the
		// error of each. The statement has a parameter, so the connection prepares it and keeps it in its cache.
		read := func() [2]error {
			var conns [2]*sql.Conn
			var errs [2]error
			for i := range conns {
				c, err := db.Conn(ctx)
				if err != nil {
					t.Fatal(err)
				}
				conns[i] = c
				var mark any
				errs[i] = c.QueryRowContext(ctx, "SELECT id, mark FROM plans WHERE id = $1", "a").Scan(new(string), &mark)
			}
			for _, c := range conns {
				_ = c.Close()
			}
			return errs
		}
		if errs := read(); errs[0] != nil || errs[1] != nil {
			t.Fatalf("the first reads fail: %v", errs)
		}
		// A person drops the column and adds it again with another type: the prepared statement of each
		// connection is stale.
		adminExec(t, env.ownerDB, "ALTER TABLE plans DROP COLUMN mark", "ALTER TABLE plans ADD COLUMN mark text")
		c, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		err = c.QueryRowContext(ctx, "SELECT id, mark FROM plans WHERE id = $1", "a").Scan(new(string), new(any))
		_ = c.Close()
		if !StalePlan(err) {
			t.Fatalf("the read after the change gives %v, not a stale prepared statement", err)
		}
		// The server function names the error in each language of lc_messages, also when the text is not English.
		var pg *pgdriver.PgError
		if !errors.As(err, &pg) || !StalePlan(&pgdriver.PgError{Code: "0A000", Message: "translated", Routine: pg.Routine}) {
			t.Fatal("StalePlan does not hold for the error of the server with a message in another language")
		}
		if StalePlan(errors.New("cached plan must not change result type")) || StalePlan(&pgdriver.PgError{Code: "0A000", Message: "other"}) {
			t.Fatal("StalePlan holds for an error that is not the refusal of a stale prepared statement")
		}
		ResetStatements()
		if errs := read(); errs[0] != nil || errs[1] != nil {
			t.Fatalf("after ResetStatements a connection of the pool still runs its stale statement: %v", errs)
		}
	})
}

func TestOpened(t *testing.T) {
	t.Run("ST-SUP-RP04-LC08-T01 Opened is true only for an open pool of Open or OpenOwner", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = db.Close() })
		owner, err := OpenOwner(ctx, tenant.MigrationJob, Config{InsecureLoopback: true, DSN: env.dsn(env.owner)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = owner.Close() })
		plain, err := sql.Open("pgx", env.dsn(env.runtime))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = plain.Close() })
		// A copy of the pool value, made by reflection so that vet does not refuse the copy of its lock.
		copied := reflect.New(reflect.TypeOf(db).Elem())
		copied.Elem().Set(reflect.ValueOf(db).Elem())
		for name, c := range map[string]struct {
			db   *sql.DB
			want bool
		}{
			"the pool of Open":        {db, true},
			"the pool of OpenOwner":   {owner, true},
			"a pool of sql.Open":      {plain, false},
			"a copy of the Open pool": {copied.Interface().(*sql.DB), false},
			"no pool":                 {nil, false},
		} {
			if got := tenant.Opened(c.db); got != c.want {
				t.Errorf("Opened of %s is %v, want %v", name, got, c.want)
			}
		}
		closed, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatal(err)
		}
		if !tenant.Opened(closed) {
			t.Fatal("Opened of a new pool of Open is false")
		}
		_ = closed.Close()
		if tenant.Opened(closed) {
			t.Error("Opened of a closed pool of Open is true")
		}

		// Earlier pools are collected; many new pools, of sql.Open and of Open, are checked by concurrent callers
		// with no false positive.
		for i := 0; i < 5; i++ {
			old, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
			if err != nil {
				t.Fatal(err)
			}
			_ = old.Close()
		}
		for i := 0; i < 5; i++ {
			runtime.GC()
		}
		var fresh []*sql.DB
		for i := 0; i < 3; i++ {
			p, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			fresh = append(fresh, p)
		}
		var others []*sql.DB
		for i := 0; i < 200; i++ {
			p, err := sql.Open("pgx", env.dsn(env.runtime))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			others = append(others, p)
		}
		var wrong atomic.Int64
		var wg sync.WaitGroup
		for g := 0; g < 8; g++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for _, p := range others {
					if tenant.Opened(p) {
						wrong.Add(1)
					}
				}
				for _, p := range fresh {
					if !tenant.Opened(p) {
						wrong.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		if n := wrong.Load(); n != 0 {
			t.Errorf("%d answers of Opened were wrong under concurrent callers", n)
		}
	})
}

// serverTLS makes a CA and a server certificate for localhost and 127.0.0.1, writes the server's certificate and key
// into the data folder of the test server with COPY TO PROGRAM, and turns TLS on with ALTER SYSTEM and a reload. It turns TLS
// off again when the test ends. It gives the pool of the CA. The change is to the whole server, so env must be on a
// server that pgtest.OwnDSN started for this test alone (pgtest.Owned): serverTLS fails the test, and changes
// nothing, on the server of pgtest.DSN, which the other tests and the other packages of the module share.
// reloadReads bounds the reads of serverTLS that wait for the reload by their count, not by a time, so a server that
// does not reload fails the test and does not hang it.
const reloadReads = 100000

func serverTLS(t *testing.T, env *pgEnv) *x509.CertPool {
	t.Helper()
	server := *env.adminURL
	if err := pgtest.Owned(t, server.String()); err != nil {
		t.Fatal(err)
	}
	admin := env.admin
	ctx := context.Background()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tenant test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true,
		KeyUsage: x509.KeyUsageCertSign, BasicConstraintsValid: true}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(2),
		Subject: pkix.Name{CommonName: "localhost"}, DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	var dataDir string
	if err := admin.QueryRowContext(ctx, "SHOW data_directory").Scan(&dataDir); err != nil {
		t.Fatal(err)
	}
	write := func(name, text string) {
		t.Helper()
		lines := strings.Split(strings.TrimSpace(text), "\n")
		quoted := make([]string, len(lines))
		for i, l := range lines {
			quoted[i] = "('" + l + "')"
		}
		// The server reads a key only when no group or other may read it, so the file is written with umask 077
		// by COPY TO PROGRAM, which the superuser may run.
		if _, err := admin.ExecContext(ctx, "COPY (SELECT line FROM (VALUES "+strings.Join(quoted, ", ")+
			") AS v(line)) TO PROGRAM 'rm -f "+dataDir+"/"+name+" && umask 077 && cat > "+dataDir+"/"+name+"'"); err != nil {
			t.Fatalf("write %s on the server: %v", name, err)
		}
	}
	write("stego_test_server.crt", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: serverDER})))
	write("stego_test_server.key", string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})))
	// The reload is asynchronous: the postmaster reads the files and then signals each server process, so a
	// process whose pg_conf_load_time moves past its value before the reload shows that the postmaster, which starts
	// each new connection, runs with TLS on. The test waits for that on one session, with no sleep.
	watch, err := admin.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = watch.Close() }()
	var loaded time.Time
	if err := watch.QueryRowContext(ctx, "SELECT pg_catalog.pg_conf_load_time()").Scan(&loaded); err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{"ALTER SYSTEM SET ssl_cert_file = 'stego_test_server.crt'",
		"ALTER SYSTEM SET ssl_key_file = 'stego_test_server.key'", "ALTER SYSTEM SET ssl = on", "SELECT pg_reload_conf()"} {
		if _, err := admin.ExecContext(ctx, statement); err != nil {
			t.Fatalf("%s: %v", statement, err)
		}
	}
	t.Cleanup(func() {
		for _, statement := range []string{"ALTER SYSTEM RESET ssl", "ALTER SYSTEM RESET ssl_cert_file",
			"ALTER SYSTEM RESET ssl_key_file", "SELECT pg_reload_conf()"} {
			_, _ = admin.ExecContext(context.Background(), statement)
		}
	})
	reloaded := false
	for range reloadReads {
		if err := watch.QueryRowContext(ctx, "SELECT pg_catalog.pg_conf_load_time() > $1", loaded).Scan(&reloaded); err != nil {
			t.Fatal(err)
		}
		if reloaded {
			break
		}
	}
	if !reloaded {
		t.Fatalf("the server did not load its configuration again after %d reads", reloadReads)
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return pool
}

func TestOpener(t *testing.T) {
	t.Run("ST-SUP-RP04-LC09-T02 A connection string whose TLS does not verify the server is refused", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		for _, mode := range []string{"disable", "prefer", "require", "allow"} {
			for _, role := range []string{env.runtime, env.owner} {
				u := env.url(role, rolePassword)
				q := u.Query()
				q.Set("sslmode", mode)
				u.RawQuery = q.Encode()
				if db, err := Open(ctx, Config{DSN: u.String()}); !errors.Is(err, connector.ErrNoVerifiedTLS) {
					if db != nil {
						db.Close()
					}
					t.Errorf("Open of %s with sslmode %s gave %v, want the refusal of TLS that does not verify the server", role, mode, err)
				}
				if db, err := OpenOwner(ctx, tenant.MigrationJob, Config{DSN: u.String()}); !errors.Is(err, connector.ErrNoVerifiedTLS) {
					if db != nil {
						db.Close()
					}
					t.Errorf("OpenOwner of %s with sslmode %s gave %v, want the refusal of TLS that does not verify the server", role, mode, err)
				}
			}
		}
		// The loopback test exception opens a loopback server with no TLS, and only a loopback server.
		plain := env.url(env.runtime, rolePassword)
		q := plain.Query()
		q.Set("sslmode", "disable")
		plain.RawQuery = q.Encode()
		db, err := Open(ctx, Config{DSN: plain.String(), InsecureLoopback: true})
		if err != nil {
			t.Fatalf("Open with the loopback test exception gave %v", err)
		}
		db.Close()
		_, port, err := net.SplitHostPort(plain.Host)
		if err != nil {
			t.Fatal(err)
		}
		for _, host := range []string{"db.example:5432", "localhost:" + port} {
			remote := *plain
			remote.Host = host
			if _, err := Open(ctx, Config{DSN: remote.String(), InsecureLoopback: true}); !errors.Is(err, connector.ErrNoVerifiedTLS) {
				t.Errorf("Open of the host %s, which is not a loopback IP address, with the exception gave %v, want the refusal", host, err)
			}
		}
		socket := plain.Query()
		socket.Set("host", "/var/run/postgresql")
		viaSocket := *plain
		viaSocket.RawQuery = socket.Encode()
		if _, err := Open(ctx, Config{DSN: viaSocket.String(), InsecureLoopback: true}); !errors.Is(err, connector.ErrNoVerifiedTLS) {
			t.Errorf("Open of a socket path with the exception gave %v, want the refusal", err)
		}
	})
	t.Run("ST-SUP-RP04-LC09-T01 A pool from the adapter's configuration keeps verified TLS and its bounds", func(t *testing.T) {
		// The test turns TLS on in its server, so it makes its database on a server of its own.
		env := newPGOn(t, pgtest.OwnDSN(t))
		ctx := context.Background()
		roots := serverTLS(t, env)
		// The opener's configuration: the role and database of the test, verified TLS to localhost, no fallback.
		opener := func(role string) *pgx.ConnConfig {
			t.Helper()
			c, err := pgx.ParseConfig(env.url(role, rolePassword).String())
			if err != nil {
				t.Fatal(err)
			}
			c.Fallbacks = nil
			c.TLSConfig = &tls.Config{RootCAs: roots, ServerName: "localhost", MinVersion: tls.VersionTLS12}
			return c
		}
		bounds := PoolBounds{MaxOpen: 3, MaxIdle: 2, MaxLifetime: time.Minute, MaxIdleTime: 30 * time.Second}
		check := func(name string, db *sql.DB) {
			t.Helper()
			defer db.Close()
			var ssl bool
			if err := db.QueryRowContext(ctx, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()").Scan(&ssl); err != nil || !ssl {
				t.Fatalf("the %s pool does not connect over TLS: %t, %v", name, ssl, err)
			}
			if !tenant.Opened(db) {
				t.Fatalf("Opened is false for the %s pool", name)
			}
			if n := db.Stats().MaxOpenConnections; n != bounds.MaxOpen {
				t.Fatalf("the %s pool holds at most %d connections, want %d", name, n, bounds.MaxOpen)
			}
		}
		runtimeDB, err := Open(ctx, Config{Conn: opener(env.runtime), Pool: bounds})
		if err != nil {
			t.Fatalf("Open with the opener's configuration: %v", err)
		}
		check("runtime", runtimeDB)
		ownerDB, err := OpenOwner(ctx, tenant.MigrationJob, Config{Conn: opener(env.owner), Pool: bounds})
		if err != nil {
			t.Fatalf("OpenOwner with the opener's configuration: %v", err)
		}
		check("owner", ownerDB)

		setting := opener(env.runtime)
		setting.RuntimeParams["search_path"] = "elsewhere"
		if _, err := Open(ctx, Config{Conn: setting}); err == nil || !strings.Contains(err.Error(), "search_path") {
			t.Fatalf("a configuration with a session setting gave %v, want the guard's refusal", err)
		}
		if err := Guard(Config{Conn: setting}); err == nil {
			t.Fatal("Guard took a configuration with a session setting")
		}

		// A configuration with an after-connect hook can set a session value, and is refused.
		hooked := opener(env.runtime)
		hooked.AfterConnect = func(context.Context, *pgdriver.PgConn) error { return nil }
		netHooked := opener(env.runtime)
		netHooked.AfterNetConnect = func(_ context.Context, _ *pgdriver.Config, c net.Conn) (net.Conn, error) { return c, nil }
		for name, c := range map[string]*pgx.ConnConfig{"AfterConnect": hooked, "AfterNetConnect": netHooked} {
			if err := Guard(Config{Conn: c}); err == nil {
				t.Errorf("Guard took a configuration with %s", name)
			}
			if _, err := Open(ctx, Config{Conn: c}); err == nil {
				t.Errorf("Open took a configuration with %s", name)
			}
		}

		// A pool without verified TLS is refused.
		plain := opener(env.runtime)
		plain.TLSConfig = nil
		insecure := opener(env.runtime)
		insecure.TLSConfig = &tls.Config{InsecureSkipVerify: true}
		fallback := opener(env.runtime)
		fallback.Fallbacks = []*pgdriver.FallbackConfig{{Host: "127.0.0.1", Port: fallback.Port}}
		for name, c := range map[string]*pgx.ConnConfig{"no TLS": plain, "TLS that skips the check": insecure,
			"a fallback without TLS": fallback} {
			if _, err := Open(ctx, Config{Conn: c}); !errors.Is(err, connector.ErrNoVerifiedTLS) {
				t.Errorf("a configuration with %s gave %v, want a refusal", name, err)
			}
		}
		// The opener's configuration is used as it is: a DSN beside it is refused, so nothing parses one.
		if _, err := Open(ctx, Config{Conn: opener(env.runtime), DSN: env.url(env.runtime, rolePassword).String()}); err == nil {
			t.Fatal("a configuration with both Conn and DSN was accepted")
		}
		// A certificate of another name is not verified.
		wrong := opener(env.runtime)
		wrong.TLSConfig = &tls.Config{RootCAs: roots, ServerName: "elsewhere.example"}
		if _, err := Open(ctx, Config{Conn: wrong}); err == nil {
			t.Fatal("a server certificate for another name was accepted")
		}
	})
}

func TestReturnedConnection(t *testing.T) {
	t.Run("ST-SUP-RP04-LC03-T04 A connection that comes back with a tenant set is closed", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		db.SetMaxOpenConns(1)
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var before int
		if err := conn.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&before); err != nil {
			t.Fatal(err)
		}
		// The connection holds a session advisory lock, which goes only when its server process ends, so the test
		// can wait for the end of that process on the lock with no poll.
		const gone = 7340032
		if _, err := conn.ExecContext(ctx, "SELECT pg_advisory_lock($1)", gone); err != nil {
			t.Fatal(err)
		}
		if _, err := conn.ExecContext(ctx, "SELECT set_config('app.tenant', 'tenant-a', false)"); err != nil {
			t.Fatal(err)
		}
		_ = conn.Close() // the connection goes back to the pool with app.tenant set
		tx, err := tenant.Begin(ctx, db, mustTenant(t, "tenant-b"), nil)
		if err != nil {
			t.Fatal(err)
		}
		var during int
		if err := tx.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&during); err != nil {
			t.Fatal(err)
		}
		if err := tenant.Commit(ctx, tx, mustTenant(t, "tenant-b")); err != nil {
			t.Fatal(err)
		}
		if during == before {
			t.Fatalf("the next transaction ran on the connection %d, which came back with app.tenant set", before)
		}
		var after int
		var value sql.NullString
		if err := db.QueryRowContext(ctx, "SELECT pg_backend_pid(), current_setting('app.tenant', true)").Scan(&after, &value); err != nil {
			t.Fatal(err)
		}
		if value.String != "" {
			t.Fatalf("the open connection %d holds app.tenant = %q outside a transaction", after, value.String)
		}
		// The pool holds one connection, the one of the next transaction: the pool closed the connection that came
		// back with app.tenant set. Only then does the test wait for its server process to end, so a connection that
		// the pool keeps fails here and does not hang the wait below.
		if open := db.Stats().OpenConnections; open != 1 {
			t.Fatalf("the pool holds %d connections, want 1: the connection %d is not closed", open, before)
		}
		// The lock is free only when the server process of the closed connection ends: that proves the close. The
		// test reads no pg_stat_activity after it, as the server clears that row only after it frees the session
		// locks (review of PR #391, M1).
		if _, err := env.db.ExecContext(ctx, "SELECT pg_advisory_lock($1)", gone); err != nil {
			t.Fatal(err)
		}
	})
}

func TestTenantPoolerGuard(t *testing.T) {
	t.Run("ST-SUP-RP04-LC04-T01 The pooler guard refuses a session-scoped option, startup parameter or statement", func(t *testing.T) {
		const dsn = "postgres://runtime@127.0.0.1:5432/service?sslmode=disable"
		if err := Guard(Config{InsecureLoopback: true, DSN: dsn}); err != nil {
			t.Fatalf("the guard refused a clean configuration: %v", err)
		}
		for name, cfg := range map[string]Config{
			"connection option": {DSN: dsn + "&options=-c%20app.tenant%3DA"},
			"startup parameter": {DSN: dsn, Params: map[string]string{"app.tenant": "A"}},
			"after-connect SET": {DSN: dsn, AfterConnect: []string{"SET app.tenant = 'A'"}},
		} {
			err := Guard(cfg)
			if err == nil {
				t.Errorf("the guard accepted the %s", name)
				continue
			}
			if !strings.Contains(err.Error(), "app.tenant") {
				t.Errorf("the refusal of the %s does not name the setting: %v", name, err)
			}
		}
		for _, statement := range []string{
			"SET SESSION app.tenant TO 'A'",
			"SELECT set_config('app.tenant', 'A', false)",
			"RESET app.tenant",
			"/* comment */ SET app.tenant = 'A'",
			"SELECT 1; SET app.tenant = 'A'",
			"DO $$ BEGIN PERFORM set_config('app.tenant', 'A', false); END $$",
			"ALTER ROLE CURRENT_USER SET app.tenant = 'A'",
			"SET \"app\".\"tenant\" = 'A'",
		} {
			if err := Guard(Config{InsecureLoopback: true, DSN: dsn, AfterConnect: []string{statement}}); err == nil ||
				!strings.Contains(err.Error(), "after-connect statement") {
				t.Errorf("the guard did not refuse the after-connect statement %q: %v", statement, err)
			}
		}
	})

	t.Run("ST-SUP-RP04-LC04-T02 The pooler guard checks that the first connection carries no tenant outside a transaction", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		defaulted := env.role(t, "defaulted", "")
		adminExec(t, env.admin, "ALTER ROLE "+defaulted+" SET app.tenant = 'tenant-a'")
		db, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(defaulted)})
		if err == nil {
			_ = db.Close()
			t.Fatal("the guard accepted a connection whose role default sets app.tenant")
		}
		if !strings.Contains(err.Error(), "app.tenant") {
			t.Errorf("the refusal does not name the setting: %v", err)
		}
		clean, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatalf("the guard refused a clean connection: %v", err)
		}
		_ = clean.Close()
	})
}

func TestUnavailableAtConnect(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T05 A database that takes no new connection is unavailable, and the same state of a statement is not", func(t *testing.T) {
		env := newPG(t)
		ctx := context.Background()
		// The server is up and the database takes no new connection (walkthrough 26, U-503): SQLSTATE 55000 at
		// connect. The pool of Open keeps no idle connection, so Begin connects through the connector and meets the
		// refusal.
		closed, err := Open(ctx, Config{InsecureLoopback: true, DSN: env.dsn(env.runtime)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = closed.Close() })
		closed.SetMaxIdleConns(0)
		adminExec(t, env.admin, "ALTER DATABASE "+env.name+" ALLOW_CONNECTIONS false")
		t.Cleanup(func() { adminExec(t, env.admin, "ALTER DATABASE "+env.name+" ALLOW_CONNECTIONS true") })
		_, err = tenant.Begin(ctx, closed, mustTenant(t, "tenant-a"), nil)
		var coded interface{ SQLState() string }
		if err == nil || !errors.As(err, &coded) || coded.SQLState() != "55000" {
			t.Fatalf("Begin on a database that takes no connection gave %v, want SQLSTATE 55000", err)
		}
		if !tenant.Unavailable(err) {
			t.Fatalf("Begin on a database that takes no connection gave %v, which Unavailable does not report", err)
		}
		adminExec(t, env.admin, "ALTER DATABASE "+env.name+" ALLOW_CONNECTIONS true")
		// The same SQLSTATE of a statement on a live connection (currval before nextval) is an error of the
		// statement, not of the server: not unavailable.
		adminExec(t, env.ownerDB, "CREATE SEQUENCE IF NOT EXISTS t05_seq", "GRANT USAGE ON SEQUENCE t05_seq TO "+env.runtime)
		tx, err := tenant.Begin(ctx, env.runtimeDB, mustTenant(t, "tenant-a"), nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = tx.ExecContext(ctx, "SELECT currval('t05_seq')")
		_ = tx.Rollback()
		if err == nil || !errors.As(err, &coded) || coded.SQLState() != "55000" || tenant.Unavailable(err) {
			t.Fatalf("currval before nextval gave %v (unavailable %v), want SQLSTATE 55000 that is not unavailable", err, tenant.Unavailable(err))
		}
		for code, want := range map[string]bool{"57P05": true, "53000": true, "53100": true, "53200": true, "55000": false, "55P03": false} {
			if got := tenant.Unavailable(fmt.Errorf("wrapped: %w", sqlStateError(code))); got != want {
				t.Fatalf("SQLSTATE %s of a statement is unavailable %v, want %v", code, got, want)
			}
		}
	})
}

func TestConnectionStringError(t *testing.T) {
	t.Run("ST-SUP-RP04-LC09-T03 A connection string that does not parse is refused with an error that holds no part of it", func(t *testing.T) {
		ctx := context.Background()
		for _, dsn := range []string{
			"postgres://app:s3cret-pw@db.example:port/app?sslmode=verify-full",
			"postgres://app:s3cret-pw@db.example/app?sslmode=verify-full&connect_timeout=x",
			"host=db.example user=app password=s3cret-pw sslmode=verify-full port=x",
			"postgres://app:s3cret-pw%zz@db.example/app",
		} {
			_, openErr := Open(ctx, Config{DSN: dsn})
			_, ownerErr := OpenOwner(ctx, tenant.MigrationJob, Config{DSN: dsn})
			for _, err := range []error{openErr, ownerErr, Guard(Config{DSN: dsn})} {
				var parse *pgdriver.ParseConfigError
				if !errors.Is(err, connector.ErrDSN) || errors.As(err, &parse) || errors.Unwrap(err) != nil ||
					strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), "db.example") {
					t.Errorf("the connection string %d gave %v, want the error of a connection string that does not parse and no part of it", len(dsn), err)
				}
			}
		}
	})
}

// sqlStateError is an error with a SQLSTATE, as a driver gives one.
type sqlStateError string

func (e sqlStateError) Error() string    { return "sqlstate " + string(e) }
func (e sqlStateError) SQLState() string { return string(e) }

// TestConnectorConfig checks that the copy into the configuration of the leaf package connector keeps every field:
// both types have the same fields, and a configuration with each field set comes through equal.
func TestConnectorConfig(t *testing.T) {
	for _, pair := range [][2]reflect.Type{
		{reflect.TypeFor[Config](), reflect.TypeFor[connector.Config]()},
		{reflect.TypeFor[PoolBounds](), reflect.TypeFor[connector.PoolBounds]()},
	} {
		if pair[0].NumField() != pair[1].NumField() {
			t.Fatalf("%v has %d fields and %v %d", pair[0], pair[0].NumField(), pair[1], pair[1].NumField())
		}
		for i := range pair[0].NumField() {
			a, b := pair[0].Field(i), pair[1].Field(i)
			if a.Name != b.Name || (a.Type != b.Type && !a.Type.ConvertibleTo(b.Type)) {
				t.Fatalf("field %d of %v is %s %v, and of %v %s %v", i, pair[0], a.Name, a.Type, pair[1], b.Name, b.Type)
			}
		}
	}
	cfg := Config{Conn: &connector.ConnConfig{}, Pool: PoolBounds{MaxOpen: 1, MaxIdle: 2, MaxLifetime: 3, MaxIdleTime: 4},
		DSN: "dsn", Params: map[string]string{"application_name": "a"}, AfterConnect: []string{"s"},
		InsecureLoopback: true, Claims: true}
	got := reflect.ValueOf(connectorConfig(cfg))
	want := reflect.ValueOf(cfg)
	for i := range want.NumField() {
		w, g := want.Field(i), got.Field(i)
		if g.Type() != w.Type() {
			g = g.Convert(w.Type())
		}
		if w.IsZero() || !reflect.DeepEqual(g.Interface(), w.Interface()) {
			t.Fatalf("field %s is %v after the copy, want %v (set)", want.Type().Field(i).Name, g, w)
		}
	}
}
