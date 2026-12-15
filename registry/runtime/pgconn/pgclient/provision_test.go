package pgclient

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"go.opentelemetry.io/otel"
	metricSDK "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	traceSDK "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
	"log/slog"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestDatabaseCredentialPreparationValidation(t *testing.T) {
	t.Run("ST-SUP-RC19-OC15-T01 A prepared credential stays out of formatting and JSON", func(t *testing.T) {
		value := DatabaseCredentials{ServerIdentity: strings.Repeat("c", 64), Password: strings.Repeat("d", 64)}
		for _, format := range []string{"%s", "%v", "%+v", "%#v", "%q"} {
			for _, subject := range []any{value, &value, struct{ Value DatabaseCredentials }{value}, map[string]DatabaseCredentials{"value": value}} {
				text := fmt.Sprintf(format, subject)
				if strings.Contains(text, value.Password) || strings.Contains(text, value.ServerIdentity) {
					t.Fatal("credential formatting disclosed its fields")
				}
			}
		}
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("credentials were serialized without protected storage")
		}
		for _, ctx := range []context.Context{nil, context.Background()} {
			result, err := PrepareDatabaseCredentials(ctx, Options{}, DatabaseKey{})
			if err == nil || result != (DatabaseCredentials{}) {
				t.Fatal("invalid preparation returned credentials")
			}
		}
	})
}

func TestDatabaseNamesAndValidation(t *testing.T) {
	t.Run("ST-SUP-RC19-OC16-T01 SQL names come from the keys and refuse unsafe input", func(t *testing.T) {
		a, err := DatabaseNames(DatabaseKey{Scope: "installation", Resource: "one'; DROP DATABASE postgres; --"})
		if err != nil || !strings.HasPrefix(a.Database, "stego_") || a.Owner == a.User || len(a.Owner) > 63 || strings.ContainsAny(a.Database, "'; ") {
			t.Fatal("unsafe database identity", err)
		}
		b, _ := DatabaseNames(DatabaseKey{Scope: "other", Resource: "one'; DROP DATABASE postgres; --"})
		if a == b {
			t.Fatal("installation identity was lost")
		}
		for _, key := range []DatabaseKey{{Scope: "", Resource: "one"}, {Scope: "ok", Resource: "\x00"}, {Scope: "ok", Resource: strings.Repeat("a", 257)}} {
			if _, err := DatabaseNames(key); err == nil {
				t.Fatal("invalid key accepted")
			}
		}
		password, err := NewDatabasePassword()
		if err != nil || len(password) != 64 {
			t.Fatal("invalid generated password", err)
		}
		if _, err = EnsureDatabase(nil, Options{}, DatabaseSpec{}); err == nil {
			t.Fatal("nil context accepted")
		}
		if _, err = EnsureDatabase(context.Background(), Options{}, DatabaseSpec{Key: DatabaseKey{"ok", "ok"}, Password: "plain-password", ConnectionLimit: 32}); err == nil {
			t.Fatal("weak credential input accepted")
		}
	})
}

// This check needs a dedicated disposable server. Never revoke PUBLIC access
// on a shared test server or a server that has application databases.
func TestDatabaseProvisioningLifecycle(t *testing.T) {
	if os.Getenv("STEGO_REQUIRE_PROVISIONING_POSTGRES") != "1" {
		t.Skip("requires a dedicated provisioning test server")
	}
	proof := func(t *testing.T) {
		o := sqlFixture(t)
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		connect := func(options Options) *pgx.Conn {
			t.Helper()
			c, err := adminConfig(options)
			if err != nil {
				t.Fatal(err)
			}
			conn, err := pgx.ConnectConfig(ctx, c)
			if err != nil {
				t.Fatal("fixture connection", safeError(ctx, "connect", err))
			}
			t.Cleanup(func() { _ = conn.Close(context.Background()) })
			return conn
		}
		bootstrap := connect(o)
		exec := func(conn *pgx.Conn, query string, args ...any) {
			t.Helper()
			if _, err := conn.Exec(ctx, query, args...); err != nil {
				t.Fatal("fixture SQL", safeError(ctx, "fixture", err))
			}
		}
		var count int
		if err := bootstrap.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_database WHERE datname NOT IN ('postgres','template0','template1')").Scan(&count); err != nil || count != 0 {
			t.Fatal("the provisioning test requires an empty dedicated server", err)
		}
		password, err := NewDatabasePassword()
		if err != nil {
			t.Fatal(err)
		}
		admin := "stego_fixture_" + password[:12]
		ledger := admin + "_ledger"
		exec(bootstrap, "CREATE ROLE "+quoted(admin)+" LOGIN NOSUPERUSER CREATEDB CREATEROLE PASSWORD '"+password+"'")
		exec(bootstrap, "CREATE DATABASE "+quoted(ledger)+" OWNER "+quoted(admin))
		cleanupNames := []DatabaseIdentity{}
		t.Cleanup(func() {
			cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			config, _ := adminConfig(o)
			conn, err := pgx.ConnectConfig(cleanCtx, config)
			if err != nil {
				t.Error("cleanup connection failed")
				return
			}
			defer conn.Close(cleanCtx)
			for _, n := range cleanupNames {
				for _, q := range []string{"DROP DATABASE IF EXISTS " + quoted(n.Database) + " WITH (FORCE)", "DROP ROLE IF EXISTS " + quoted(n.User), "DROP ROLE IF EXISTS " + quoted(n.Owner)} {
					if _, err := conn.Exec(cleanCtx, q); err != nil {
						t.Error("owned fixture cleanup failed", safeError(cleanCtx, "cleanup", err))
					}
				}
			}
			for _, q := range []string{"DROP DATABASE " + quoted(ledger) + " WITH (FORCE)", "DROP ROLE " + quoted(admin), "GRANT CONNECT ON DATABASE postgres,template1 TO PUBLIC"} {
				if _, err := conn.Exec(cleanCtx, q); err != nil {
					t.Error("fixture cleanup failed", safeError(cleanCtx, "cleanup", err))
				}
			}
		})
		provisioner := o
		provisioner.User, provisioner.Database, provisioner.Password = admin, ledger, password
		adminConn := connect(provisioner)

		server, err := DatabaseServerIdentity(ctx, provisioner)
		if err != nil || len(server) != 64 {
			t.Fatal("server identity", err)
		}
		provisioner.ServerIdentity = server
		if again, err := DatabaseServerIdentity(ctx, provisioner); err != nil || again != server {
			t.Fatal("server identity changed", err)
		}
		wrong := provisioner
		wrong.ServerIdentity = strings.Repeat("0", 64)
		if _, err := DatabaseServerIdentity(ctx, wrong); !errors.Is(err, ErrDatabaseServer) {
			t.Fatal("changed server accepted", err)
		}
		// A restored server without its identity cannot prepare, create, or delete resources.
		exec(adminConn, "ALTER TABLE stego_provisioning.server_identity RENAME TO saved_server_identity")
		candidatePassword, _ := NewDatabasePassword()
		candidate := DatabaseSpec{Key: DatabaseKey{"binding-test", "missing"}, Password: candidatePassword, ConnectionLimit: 8}
		if _, err := EnsureDatabase(ctx, provisioner, candidate); !errors.Is(err, ErrDatabaseServer) {
			t.Fatal("missing server marker allowed creation", err)
		}
		if value, err := PrepareDatabaseCredentials(ctx, provisioner, candidate.Key); !errors.Is(err, ErrDatabaseServer) || value != (DatabaseCredentials{}) {
			t.Fatal("missing marker allowed credential preparation", err)
		}
		if err := DeleteDatabase(ctx, provisioner, candidate.Key); !errors.Is(err, ErrDatabaseServer) {
			t.Fatal("missing server marker allowed deletion", err)
		}
		var bindingRows int
		if err := adminConn.QueryRow(ctx, "SELECT count(*) FROM stego_provisioning.resources").Scan(&bindingRows); err != nil || bindingRows != 0 {
			t.Fatal("server mismatch changed the ledger", err)
		}
		exec(adminConn, "ALTER TABLE stego_provisioning.saved_server_identity RENAME TO server_identity")
		var super bool
		if err = adminConn.QueryRow(ctx, "SELECT rolsuper FROM pg_catalog.pg_roles WHERE rolname=current_user").Scan(&super); err != nil || super {
			t.Fatal("provisioning account is a superuser", err)
		}
		spec := func(resource string) DatabaseSpec {
			t.Helper()
			pw, e := NewDatabasePassword()
			if e != nil {
				t.Fatal(e)
			}
			s := DatabaseSpec{Key: DatabaseKey{admin, resource}, Password: pw, ConnectionLimit: 8}
			n, _ := DatabaseNames(s.Key)
			cleanupNames = append(cleanupNames, n)
			return s
		}
		unsafe := spec("unsafe-defaults")
		if _, err = EnsureDatabase(ctx, provisioner, unsafe); !errors.Is(err, ErrDatabaseIsolation) {
			var remote *Error
			if errors.As(err, &remote) {
				t.Fatalf("unsafe default check: stage=%s SQLSTATE=%s", remote.Stage, remote.SQLState)
			}
			t.Fatal("PUBLIC connection access was accepted", err)
		}
		unsafeNames, _ := DatabaseNames(unsafe.Key)
		var login bool
		if err = bootstrap.QueryRow(ctx, "SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=$1", unsafeNames.User).Scan(&login); err != nil || login {
			t.Fatal("unsafe role was enabled", err)
		}
		exec(bootstrap, "REVOKE CONNECT ON DATABASE postgres,template1,"+quoted(ledger)+" FROM PUBLIC")
		if err = DeleteDatabase(ctx, provisioner, unsafe.Key); err != nil {
			t.Fatal("reserved cleanup", err)
		}

		t.Run("credential-preparation", func(t *testing.T) {
			candidate := spec("credential-preparation")
			names, _ := DatabaseNames(candidate.Key)
			reject := func(options Options, key DatabaseKey, want error) {
				t.Helper()
				value, err := PrepareDatabaseCredentials(ctx, options, key)
				if !errors.Is(err, want) || value != (DatabaseCredentials{}) {
					t.Fatal("preparation did not reject its state", err)
				}
			}
			wrong := provisioner
			wrong.ServerIdentity = strings.Repeat("0", 64)
			reject(wrong, candidate.Key, ErrDatabaseServer)
			stopped, cancel := context.WithCancel(ctx)
			cancel()
			if value, err := PrepareDatabaseCredentials(stopped, provisioner, candidate.Key); !errors.Is(err, context.Canceled) || value != (DatabaseCredentials{}) {
				t.Fatal("canceled preparation returned credentials", err)
			}
			held, err := openProvision(ctx, provisioner, candidate.Key)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = held.conn.Close(ctx) }()
			reject(provisioner, candidate.Key, ErrDatabaseBusy)
			other, err := PrepareDatabaseCredentials(ctx, provisioner, DatabaseKey{candidate.Key.Scope, "other-preparation"})
			_ = held.conn.Close(ctx)
			if err != nil || other.ServerIdentity != server || len(other.Password) != 64 {
				t.Fatal("one resource lock blocked another resource", err)
			}
			for _, name := range []string{names.Owner, names.User} {
				exec(bootstrap, "CREATE ROLE "+quoted(name)+" NOLOGIN")
				reject(provisioner, candidate.Key, ErrDatabaseOwnership)
				exec(bootstrap, "DROP ROLE "+quoted(name))
			}
			exec(bootstrap, "CREATE DATABASE "+quoted(names.Database))
			reject(provisioner, candidate.Key, ErrDatabaseOwnership)
			exec(bootstrap, "DROP DATABASE "+quoted(names.Database))
			prepared, err := PrepareDatabaseCredentials(ctx, provisioner, candidate.Key)
			if err != nil || prepared.ServerIdentity != server || len(prepared.Password) != 64 {
				t.Fatal("credential preparation failed", err)
			}
			var absent bool
			err = adminConn.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1) AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN ($2,$3)) AND NOT EXISTS(SELECT 1 FROM stego_provisioning.resources WHERE scope=$4 AND resource=$5)`, names.Database, names.Owner, names.User, candidate.Key.Scope, candidate.Key.Resource).Scan(&absent)
			if err != nil || !absent {
				t.Fatal("preparation created SQL resource state", err)
			}
			candidate.Password = prepared.Password
			session, err := openProvision(ctx, provisioner, candidate.Key)
			if err != nil {
				t.Fatal(err)
			}
			_, err = session.reserve(candidate)
			_ = session.conn.Close(ctx)
			if err != nil {
				t.Fatal(err)
			}
			reject(provisioner, candidate.Key, ErrDatabaseCredential)
			if _, err = EnsureDatabase(ctx, provisioner, candidate); err != nil {
				t.Fatal("saved candidate did not provision", err)
			}
			reject(provisioner, candidate.Key, ErrDatabaseCredential)
			if err = DeleteDatabase(ctx, provisioner, candidate.Key); err != nil {
				t.Fatal(err)
			}
			reject(provisioner, candidate.Key, ErrDatabaseDeleted)
		})

		t.Run("ST-SUP-RC19-OC18-T02 A retried step reuses the recorded identity", func(t *testing.T) {
			retried := spec("retried-step")
			names, _ := DatabaseNames(retried.Key)
			// The provisioning stops after its first step: the roles are created and their identity recorded,
			// and the session ends before the database step.
			session, err := openProvision(ctx, provisioner, retried.Key)
			if err != nil {
				t.Fatal(err)
			}
			_, err = session.reserve(retried)
			_ = session.conn.Close(ctx)
			if err != nil {
				t.Fatal(err)
			}
			recorded := func() (owner, login uint32, state string) {
				t.Helper()
				if err := adminConn.QueryRow(ctx, `SELECT owner_oid,login_oid,state FROM stego_provisioning.resources WHERE scope=$1 AND resource=$2`, retried.Key.Scope, retried.Key.Resource).Scan(&owner, &login, &state); err != nil {
					t.Fatal("the failed step left no recorded identity", err)
				}
				return owner, login, state
			}
			owner, login, state := recorded()
			if state != "reserved" {
				t.Fatal("the failed step recorded the state", state)
			}
			identity, err := EnsureDatabase(ctx, provisioner, retried)
			if err != nil || identity != names {
				t.Fatal("the retry did not provision the recorded names", identity, err)
			}
			againOwner, againLogin, state := recorded()
			if againOwner != owner || againLogin != login || state != "ready" {
				t.Fatalf("the retry changed the recorded identity: %d %d, then %d %d (%s)", owner, login, againOwner, againLogin, state)
			}
			var roles, logins int
			if err := bootstrap.QueryRow(ctx, `SELECT count(*), count(*) FILTER (WHERE rolname=$2 AND oid=$3) FROM pg_catalog.pg_roles WHERE starts_with(rolname,$1)`, names.Database, names.User, login).Scan(&roles, &logins); err != nil || roles != 2 || logins != 1 {
				t.Fatal("the retry did not keep one login role and one owner role", roles, logins, err)
			}
			if err = DeleteDatabase(ctx, provisioner, retried.Key); err != nil {
				t.Fatal(err)
			}
		})

		t.Run("managed-schema", func(t *testing.T) {
			managed := spec("browser-schema")
			managed.ManagedSchema = true
			names, err := EnsureDatabase(ctx, provisioner, managed)
			if err != nil {
				t.Fatal("managed database", err)
			}
			runtimeOptions := o
			runtimeOptions.Database, runtimeOptions.User, runtimeOptions.Password = names.Database, names.User, managed.Password
			runtime := connect(runtimeOptions)
			deny := func(query string) {
				t.Helper()
				_, err := runtime.Exec(ctx, query)
				var server *pgconn.PgError
				if !errors.As(err, &server) || server.Code != "42501" {
					t.Fatal("runtime operation was not denied", safeError(ctx, "denial", err))
				}
			}
			deny("CREATE TABLE public.forbidden(value integer)")
			deny("CREATE TEMP TABLE forbidden(value integer)")
			var retained *sql.Conn
			err = WithDatabaseOwner(ctx, provisioner, managed, func(schemaCtx context.Context, conn *sql.Conn, identity DatabaseIdentity) error {
				retained = conn
				if identity != names {
					t.Fatal("schema identity differs")
				}
				if _, ok := schemaCtx.Deadline(); !ok {
					t.Fatal("schema context has no deadline")
				}
				if err := WithDatabaseOwner(schemaCtx, provisioner, managed, func(context.Context, *sql.Conn, DatabaseIdentity) error {
					t.Fatal("concurrent callback ran")
					return nil
				}); !errors.Is(err, ErrDatabaseBusy) {
					t.Fatal("schema lock was not held", err)
				}
				tx, err := conn.BeginTx(schemaCtx, nil)
				if err != nil {
					return err
				}
				defer tx.Rollback()
				if _, err = tx.ExecContext(schemaCtx, "CREATE TABLE public.managed_marker(value integer NOT NULL); GRANT SELECT,INSERT,UPDATE,DELETE ON public.managed_marker TO "+quoted(identity.User)); err != nil {
					return err
				}
				return tx.Commit()
			})
			if err != nil {
				t.Fatal("schema setup", err)
			}
			if _, err = retained.ExecContext(ctx, "SELECT 1"); !errors.Is(err, sql.ErrConnDone) {
				t.Fatal("schema connection survived callback", err)
			}
			exec(runtime, "INSERT INTO public.managed_marker VALUES(41); UPDATE public.managed_marker SET value=42")
			var value int
			if err = runtime.QueryRow(ctx, "SELECT value FROM public.managed_marker").Scan(&value); err != nil || value != 42 {
				t.Fatal("runtime data access", err)
			}
			deny("ALTER TABLE public.managed_marker ADD COLUMN forbidden integer")
			deny("TRUNCATE public.managed_marker")
			// The provider must preserve the limited mode on both retries and repair.
			for i := 0; i < 2; i++ {
				if _, err = EnsureDatabase(ctx, provisioner, managed); err != nil {
					t.Fatal("managed retry", err)
				}
			}
			exec(bootstrap, "GRANT TEMPORARY ON DATABASE "+quoted(names.Database)+" TO "+quoted(names.User))
			calls := 0
			callback := func(context.Context, *sql.Conn, DatabaseIdentity) error { calls++; return nil }
			if err = WithDatabaseOwner(ctx, provisioner, managed, callback); !errors.Is(err, ErrDatabaseIsolation) || calls != 0 {
				t.Fatal("unsafe runtime reached schema callback", err)
			}
			if _, err = EnsureDatabase(ctx, provisioner, managed); err != nil {
				t.Fatal("managed repair", err)
			}
			deny("CREATE TEMP TABLE forbidden(value integer)")
			err = WithDatabaseOwner(ctx, provisioner, managed, func(schemaCtx context.Context, conn *sql.Conn, _ DatabaseIdentity) error {
				var owner string
				if err := conn.QueryRowContext(schemaCtx, "SELECT pg_catalog.pg_get_userbyid(relowner) FROM pg_catalog.pg_class WHERE oid='public.managed_marker'::regclass").Scan(&owner); err != nil {
					return err
				}
				if owner != names.Owner {
					t.Fatal("runtime owns managed table")
				}
				return nil
			})
			if err != nil {
				t.Fatal("owner reconnect", err)
			}
			changed := managed
			changed.Password = strings.Repeat("0", 64)
			if err = WithDatabaseOwner(ctx, provisioner, changed, callback); !errors.Is(err, ErrDatabaseCredential) || calls != 0 {
				t.Fatal("changed credential reached schema callback", err)
			}
			changed = managed
			changed.Key.Resource = "absent-schema"
			if err = WithDatabaseOwner(ctx, provisioner, changed, callback); !errors.Is(err, ErrDatabaseOwnership) || calls != 0 {
				t.Fatal("absent database reached schema callback", err)
			}
			wrongServer := provisioner
			wrongServer.ServerIdentity = strings.Repeat("0", 64)
			if err = WithDatabaseOwner(ctx, wrongServer, managed, callback); !errors.Is(err, ErrDatabaseServer) || calls != 0 {
				t.Fatal("changed server reached schema callback", err)
			}
			err = WithDatabaseOwner(ctx, provisioner, managed, func(context.Context, *sql.Conn, DatabaseIdentity) error {
				return errors.New("private-schema-error-" + managed.Password)
			})
			if err == nil || strings.Contains(err.Error(), managed.Password) || strings.Contains(err.Error(), "private-schema") {
				t.Fatal("schema error was not redacted")
			}
			err = WithDatabaseOwner(ctx, provisioner, managed, func(context.Context, *sql.Conn, DatabaseIdentity) error { return context.DeadlineExceeded })
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("callback deadline was lost", err)
			}
			canceled, cancelSchema := context.WithCancel(ctx)
			err = WithDatabaseOwner(canceled, provisioner, managed, func(context.Context, *sql.Conn, DatabaseIdentity) error { cancelSchema(); return nil })
			cancelSchema()
			if !errors.Is(err, context.Canceled) {
				t.Fatal("callback cancellation was lost", err)
			}
			if err = DeleteDatabase(ctx, provisioner, managed.Key); err != nil {
				t.Fatal("managed deletion", err)
			}
			if err = WithDatabaseOwner(ctx, provisioner, managed, callback); !errors.Is(err, ErrDatabaseDeleted) || calls != 0 {
				t.Fatal("deleted database reached schema callback", err)
			}
		})

		a, b := spec("first"), spec("second")
		first, err := EnsureDatabase(ctx, provisioner, a)
		if err != nil {
			t.Fatal("first database", err)
		}
		second, err := EnsureDatabase(ctx, provisioner, b)
		if err != nil {
			t.Fatal("second database", err)
		}
		appOptions := func(s DatabaseSpec, n DatabaseIdentity) Options {
			v := o
			v.Database, v.User, v.Password = n.Database, n.User, s.Password
			return v
		}
		app := connect(appOptions(a, first))
		other := connect(appOptions(b, second))
		exec(app, "CREATE TABLE public.marker(value integer); INSERT INTO public.marker VALUES(42)")
		exec(other, "CREATE TABLE public.marker(value integer); INSERT INTO public.marker VALUES(99)")
		var actualOwner string
		if err = bootstrap.QueryRow(ctx, "SELECT r.rolname FROM pg_catalog.pg_database d JOIN pg_catalog.pg_roles r ON r.oid=d.datdba WHERE d.datname=$1", first.Database).Scan(&actualOwner); err != nil || actualOwner != first.Owner {
			t.Fatal("application login owns the database", err)
		}
		for _, database := range []string{second.Database, ledger, "postgres", "template1"} {
			options := appOptions(a, first)
			options.Database = database
			var value int
			err = ReadRow(ctx, options, "SELECT 1", nil, &value)
			var remote *Error
			if !errors.As(err, &remote) || remote.Stage != "connect" || remote.SQLState != "42501" {
				t.Fatal("cross-database connection was not denied", database, err)
			}
		}
		if _, err = app.Exec(ctx, "CREATE ROLE must_not_exist"); err == nil {
			t.Fatal("application login created a role")
		}
		exec(app, "GRANT CONNECT ON DATABASE "+quoted(first.Database)+" TO "+quoted(second.User))
		var allowed bool
		if err = bootstrap.QueryRow(ctx, "SELECT pg_catalog.has_database_privilege($1,$2,'CONNECT')", second.User, first.Database).Scan(&allowed); err != nil || allowed {
			t.Fatal("application login granted database access", err)
		}
		// A healthy call must not write catalog rows or change the stored verifier.
		// The ledger is in a separate database, so compare its row through its owner.
		var catalogBefore string
		if err = bootstrap.QueryRow(ctx, "SELECT d.xmin::text||':'||r.xmin::text||':'||r.rolpassword FROM pg_catalog.pg_database d,pg_catalog.pg_authid r WHERE d.datname=$1 AND r.rolname=$2", first.Database, first.User).Scan(&catalogBefore); err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ {
			got, e := EnsureDatabase(ctx, provisioner, a)
			if e != nil || got != first {
				t.Fatal("stable repeat", e)
			}
		}
		var catalogAfter string
		if err = bootstrap.QueryRow(ctx, "SELECT d.xmin::text||':'||r.xmin::text||':'||r.rolpassword FROM pg_catalog.pg_database d,pg_catalog.pg_authid r WHERE d.datname=$1 AND r.rolname=$2", first.Database, first.User).Scan(&catalogAfter); err != nil || catalogAfter != catalogBefore {
			t.Fatal("healthy reconciliation changed PostgreSQL catalogs", err)
		}
		changed := a
		changed.Password = strings.Repeat("a", 64)
		if _, err = EnsureDatabase(ctx, provisioner, changed); !errors.Is(err, ErrDatabaseCredential) {
			t.Fatal("missing durable credential was replaced", err)
		}
		// Repair a grant added to this owned database, without altering the other one.
		exec(bootstrap, "GRANT CONNECT ON DATABASE "+quoted(first.Database)+" TO "+quoted(second.User))
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("owned ACL repair", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT pg_catalog.has_database_privilege($1,$2,'CONNECT')", second.User, first.Database).Scan(&allowed); err != nil || allowed {
			t.Fatal("foreign access survived repair", err)
		}
		if err = app.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&count); err != nil || count != 42 {
			t.Fatal("repair lost data", err)
		}

		// Repair a credential change without replacing stored data.
		replacement, e := NewDatabasePassword()
		if e != nil {
			t.Fatal(e)
		}
		exec(bootstrap, "ALTER ROLE "+quoted(first.User)+" PASSWORD '"+replacement+"'")
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("credential repair", err)
		}
		if err = ReadRow(ctx, appOptions(a, first), "SELECT value FROM public.marker", nil, &count); err != nil || count != 42 {
			t.Fatal("credential repair lost access or data", err)
		}
		// The existing application connection fills a one-connection limit. The
		// final login check must fail and restore NOLOGIN on the locked session.
		limited := a
		limited.ConnectionLimit = 1
		if _, err = EnsureDatabase(ctx, provisioner, limited); err == nil {
			t.Fatal("activation passed without a successful login check")
		}
		if err = bootstrap.QueryRow(ctx, "SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=$1", first.User).Scan(&login); err != nil || login {
			t.Fatal("failed activation left login enabled", err)
		}
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("failed activation did not recover", err)
		}
		// Keep owned sessions in both the owned database and another database.
		// The owner role can also have a session after an operator enables login.
		exec(bootstrap, "ALTER ROLE "+quoted(first.Owner)+" LOGIN PASSWORD '"+a.Password+"'")
		ownerOptions := appOptions(a, first)
		ownerOptions.User = first.Owner
		ownerSession := connect(ownerOptions)
		exec(bootstrap, "GRANT CONNECT ON DATABASE postgres TO "+quoted(first.User))
		outsideOptions := appOptions(a, first)
		outsideOptions.Database = "postgres"
		outsideSession := connect(outsideOptions)
		if _, err = EnsureDatabase(ctx, provisioner, a); !errors.Is(err, ErrDatabaseIsolation) {
			t.Fatal("isolation drift accepted", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=$1", first.User).Scan(&login); err != nil || login {
			t.Fatal("isolation drift left login enabled", err)
		}
		for _, connection := range []*pgx.Conn{app, ownerSession, outsideSession} {
			if err := connection.Ping(ctx); err == nil {
				t.Fatal("an owned session survived isolation failure")
			}
		}
		if err = other.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&count); err != nil || count != 99 {
			t.Fatal("quarantine stopped an unrelated session", err)
		}
		if err = adminConn.Ping(ctx); err != nil {
			t.Fatal("quarantine stopped the administrator", err)
		}
		exec(bootstrap, "REVOKE CONNECT ON DATABASE postgres FROM "+quoted(first.User))
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("isolation recovery", err)
		}
		app = connect(appOptions(a, first))

		for _, fault := range []struct {
			apply, restore string
			ownerLogin     bool
		}{
			{"ALTER ROLE " + quoted(first.User) + " CREATEDB", "ALTER ROLE " + quoted(first.User) + " NOCREATEDB", false},
			{"GRANT pg_read_all_data TO " + quoted(first.User), "REVOKE pg_read_all_data FROM " + quoted(first.User), false},
			{"ALTER ROLE " + quoted(first.Owner) + " LOGIN", "ALTER ROLE " + quoted(first.Owner) + " NOLOGIN", true},
		} {
			exec(bootstrap, fault.apply)
			var ownerConnection *pgx.Conn
			if fault.ownerLogin {
				ownerConnection = connect(ownerOptions)
			}
			if _, err = EnsureDatabase(ctx, provisioner, a); !errors.Is(err, ErrDatabaseIsolation) {
				t.Fatal("unsafe role was not quarantined", err)
			}
			if err = app.Ping(ctx); err == nil {
				t.Fatal("unsafe role retained an open session")
			}
			if ownerConnection != nil && ownerConnection.Ping(ctx) == nil {
				t.Fatal("owner login retained an open session")
			}
			if err = other.Ping(ctx); err != nil {
				t.Fatal("role quarantine stopped another resource", err)
			}
			exec(bootstrap, fault.restore)
			if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
				t.Fatal("role quarantine did not recover", err)
			}
			app = connect(appOptions(a, first))
		}

		// The server can deny signals. Retain NOLOGIN, return the safe error, and
		// retry only after the operator restores permission. Never report success.
		ledgerOptions := o
		ledgerOptions.Database = ledger
		ledgerAdmin := connect(ledgerOptions)
		const restoreSignal = "GRANT EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer,bigint) TO PUBLIC"
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if _, err := ledgerAdmin.Exec(cleanup, restoreSignal); err != nil {
				t.Error("signal permission restore failed", safeError(cleanup, "fixture", err))
			}
		})
		exec(ledgerAdmin, "REVOKE EXECUTE ON FUNCTION pg_catalog.pg_terminate_backend(integer,bigint) FROM PUBLIC")
		var signalAllowed bool
		if err = ledgerAdmin.QueryRow(ctx, "SELECT pg_catalog.has_function_privilege($1,'pg_catalog.pg_terminate_backend(integer,bigint)','EXECUTE')", admin).Scan(&signalAllowed); err != nil || signalAllowed {
			t.Fatal("signal denial fixture did not remove permission", err)
		}
		var signalResult bool
		err = adminConn.QueryRow(ctx, "SELECT pg_catalog.pg_terminate_backend($1,100)", app.PgConn().PID()).Scan(&signalResult)
		var signalError *pgconn.PgError
		if !errors.As(err, &signalError) || signalError.Code != "42501" {
			t.Fatalf("signal denial direct call: error=%t SQLSTATE=%s stopped=%t", err != nil, safeError(ctx, "fixture", err).(*Error).SQLState, signalResult)
		}
		exec(bootstrap, "ALTER ROLE "+quoted(first.User)+" CREATEDB")
		_, err = EnsureDatabase(ctx, provisioner, a)
		var denied *Error
		if !errors.Is(err, ErrDatabaseIsolation) || !errors.As(err, &denied) || denied.Stage != "isolation-sessions" || denied.SQLState != "42501" {
			t.Fatal("denied session termination was not reported", err)
		}
		if err = app.Ping(ctx); err != nil {
			t.Fatal("denied signal fixture did not retain its session", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT rolcanlogin FROM pg_catalog.pg_roles WHERE rolname=$1", first.User).Scan(&login); err != nil || login {
			t.Fatal("denied signal restored login", err)
		}
		exec(ledgerAdmin, restoreSignal)
		if _, err = EnsureDatabase(ctx, provisioner, a); !errors.Is(err, ErrDatabaseIsolation) {
			t.Fatal("unsafe role recovered before operator repair", err)
		}
		if err = app.Ping(ctx); err == nil {
			t.Fatal("session termination did not resume")
		}
		exec(bootstrap, "ALTER ROLE "+quoted(first.User)+" NOCREATEDB")
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("signal recovery failed", err)
		}
		app = connect(appOptions(a, first))

		// Use two connections and a one-session bound to test bounded progress.
		// This tests the same code without a large connection or stress workload.
		extra := connect(appOptions(a, first))
		quarantine, err := openProvision(ctx, provisioner, a.Key)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = quarantine.conn.Close(cleanup)
		})
		retained, found, err := quarantine.record()
		if err != nil || !found {
			t.Fatal("quarantine ledger is absent", err)
		}
		if err = quarantine.quarantine(retained, 0); !errors.Is(err, ErrDatabaseIsolation) {
			t.Fatal("invalid session bound accepted", err)
		}
		if err = app.Ping(ctx); err != nil {
			t.Fatal("invalid bound changed a session", err)
		}
		canceled, stop := context.WithCancel(ctx)
		stop()
		quarantine.ctx = canceled
		if err = quarantine.quarantine(retained, 1); !errors.Is(err, context.Canceled) {
			t.Fatal("quarantine ignored cancellation", err)
		}
		_ = quarantine.conn.Close(ctx)
		if err = app.Ping(ctx); err != nil {
			t.Fatal("canceled quarantine changed a session", err)
		}
		quarantine, err = openProvision(ctx, provisioner, a.Key)
		if err != nil {
			t.Fatal("quarantine retry could not open a new session", err)
		}
		if err = quarantine.quarantine(retained, 1); !errors.Is(err, ErrDatabaseIsolation) {
			t.Fatal("session bound was not enforced", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_stat_activity WHERE usesysid IN ($1,$2)", retained.login, retained.owner).Scan(&count); err != nil || count != 1 {
			t.Fatal("bounded quarantine did not make exact progress", err)
		}
		if err = other.Ping(ctx); err != nil {
			t.Fatal("bounded quarantine stopped another resource", err)
		}
		if err = quarantine.quarantine(retained, 128); err != nil {
			t.Fatal("bounded quarantine did not finish", err)
		}
		_ = quarantine.conn.Close(ctx)
		for _, connection := range []*pgx.Conn{app, extra} {
			if err = connection.Ping(ctx); err == nil {
				t.Fatal("bounded quarantine retained an owned session")
			}
		}
		if _, err = EnsureDatabase(ctx, provisioner, a); err != nil {
			t.Fatal("bounded quarantine did not recover", err)
		}
		app = connect(appOptions(a, first))
		if err = app.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&count); err != nil || count != 42 {
			t.Fatal("quarantine changed stored application data", err)
		}
		t.Log("Owned login and owner sessions stopped across databases; unrelated sessions survived; denied signals, cancellation, bounded progress, and recovery passed")

		// A dependency outside the owned database must stop deletion. Resume after
		// the operator removes that dependency, including an already dropped login.
		dependent := spec("external-dependency")
		dependentNames, err := EnsureDatabase(ctx, provisioner, dependent)
		if err != nil {
			t.Fatal(err)
		}
		exec(bootstrap, "GRANT CONNECT ON DATABASE "+quoted(second.Database)+" TO "+quoted(dependentNames.Owner))
		if err = DeleteDatabase(ctx, provisioner, dependent.Key); err == nil {
			t.Fatal("deletion removed a foreign dependency")
		}
		if _, err = EnsureDatabase(ctx, provisioner, dependent); !errors.Is(err, ErrDatabaseDeleted) {
			t.Fatal("interrupted deletion allowed creation", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT pg_catalog.has_database_privilege($1,$2,'CONNECT')", dependentNames.Owner, second.Database).Scan(&allowed); err != nil || !allowed {
			t.Fatal("deletion changed a foreign grant", err)
		}
		if err = other.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&count); err != nil || count != 99 {
			t.Fatal("blocked deletion lost unrelated data", err)
		}
		exec(bootstrap, "REVOKE CONNECT ON DATABASE "+quoted(second.Database)+" FROM "+quoted(dependentNames.Owner))
		if err = DeleteDatabase(ctx, provisioner, dependent.Key); err != nil {
			t.Fatal("partial deletion did not resume", err)
		}

		// PostgreSQL retains datconnlimit=-2 if a drop stops after invalidation.
		// Reproduce that catalog state on this dedicated server. This does not
		// simulate the timing of a physical crash or a canceled checkpoint.
		t.Run("invalid-database-drop", func(t *testing.T) {
			for _, mode := range []string{"owned", "foreign-owner", "replaced-database"} {
				t.Run(mode, func(t *testing.T) {
					candidate := spec("invalid-drop-" + mode)
					names, err := EnsureDatabase(ctx, provisioner, candidate)
					if err != nil {
						t.Fatal("create invalid-drop fixture", err)
					}
					if mode == "owned" {
						exec(adminConn, "UPDATE stego_provisioning.resources SET state='deleting' WHERE scope=$1 AND resource=$2", candidate.Key.Scope, candidate.Key.Resource)
						exec(bootstrap, "ALTER ROLE "+quoted(names.User)+" NOLOGIN")
						exec(bootstrap, "ALTER ROLE "+quoted(names.Owner)+" NOLOGIN")
					} else if mode == "foreign-owner" {
						exec(bootstrap, "ALTER DATABASE "+quoted(names.Database)+" OWNER TO "+quoted(o.User))
					} else {
						exec(bootstrap, "DROP DATABASE "+quoted(names.Database)+" WITH (FORCE)")
						exec(bootstrap, "CREATE DATABASE "+quoted(names.Database)+" OWNER "+quoted(names.Owner))
						exec(bootstrap, "REVOKE ALL ON DATABASE "+quoted(names.Database)+" FROM PUBLIC")
					}
					exec(bootstrap, "ALTER DATABASE "+quoted(names.Database)+" ALLOW_CONNECTIONS false")
					exec(bootstrap, "UPDATE pg_catalog.pg_database SET datconnlimit=-2 WHERE datname=$1", names.Database)
					var oid uint32
					var limit int
					if err := bootstrap.QueryRow(ctx, "SELECT oid,datconnlimit FROM pg_catalog.pg_database WHERE datname=$1", names.Database).Scan(&oid, &limit); err != nil || limit != -2 {
						t.Fatal("invalid database fixture was not established", err)
					}
					if mode == "owned" {
						if _, err := EnsureDatabase(ctx, provisioner, candidate); !errors.Is(err, ErrDatabaseDeleted) {
							t.Fatal("invalid deleting database was recreated", err)
						}
						// Each call opens a new provider session. No connection state
						// from the interrupted operation is required for recovery.
						if err := DeleteDatabase(ctx, provisioner, candidate.Key); err != nil {
							var remote *Error
							if errors.As(err, &remote) {
								t.Fatalf("invalid database drop did not resume: stage=%s SQLSTATE=%s", remote.Stage, remote.SQLState)
							}
							t.Fatal("invalid database drop did not resume", err)
						}
						var absent bool
						if err := adminConn.QueryRow(ctx, `SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1)
					 AND NOT EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname IN ($2,$3))
					 AND EXISTS(SELECT 1 FROM stego_provisioning.resources WHERE scope=$4 AND resource=$5 AND state='deleted')`, names.Database, names.Owner, names.User, candidate.Key.Scope, candidate.Key.Resource).Scan(&absent); err != nil || !absent {
							t.Fatal("invalid database cleanup was not complete", err)
						}
						if err := DeleteDatabase(ctx, provisioner, candidate.Key); err != nil {
							t.Fatal("repeated invalid database cleanup failed", err)
						}
					} else {
						if err := DeleteDatabase(ctx, provisioner, candidate.Key); !errors.Is(err, ErrDatabaseOwnership) {
							t.Fatal("foreign invalid database was accepted", err)
						}
						var retained bool
						if err := adminConn.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE datname=$1 AND oid=$2 AND datconnlimit=-2)
					 AND EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE rolname=$3 AND rolcanlogin)
					 AND EXISTS(SELECT 1 FROM stego_provisioning.resources WHERE scope=$4 AND resource=$5 AND state='ready')`, names.Database, oid, names.User, candidate.Key.Scope, candidate.Key.Resource).Scan(&retained); err != nil || !retained {
							t.Fatal("denied cleanup changed a foreign database or recorded state", err)
						}
					}
					var marker int
					if err := other.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&marker); err != nil || marker != 99 {
						t.Fatal("invalid database cleanup changed unrelated data", err)
					}
				})
			}
		})

		// A role with the same name and a different OID is not an owned role.
		swapped := spec("replaced-role")
		reserved, err := openProvision(ctx, provisioner, swapped.Key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = reserved.reserve(swapped); err != nil {
			t.Fatal(err)
		}
		swappedNames := reserved.names
		_ = reserved.conn.Close(ctx)
		exec(bootstrap, "DROP ROLE "+quoted(swappedNames.User)+"; CREATE ROLE "+quoted(swappedNames.User)+" NOLOGIN")
		if _, err = EnsureDatabase(ctx, provisioner, swapped); !errors.Is(err, ErrDatabaseOwnership) {
			t.Fatal("replacement role was adopted", err)
		}
		if err = DeleteDatabase(ctx, provisioner, swapped.Key); !errors.Is(err, ErrDatabaseOwnership) {
			t.Fatal("replacement role was deleted", err)
		}
		if err = bootstrap.QueryRow(ctx, "SELECT count(*) FROM pg_catalog.pg_roles WHERE rolname=$1", swappedNames.User).Scan(&count); err != nil || count != 1 {
			t.Fatal("replacement role disappeared", err)
		}

		resume := spec("interrupted-create")
		session, err := openProvision(ctx, provisioner, resume.Key)
		if err != nil {
			t.Fatal(err)
		}
		record, err := session.reserve(resume)
		if err != nil {
			t.Fatal(err)
		}
		if record.database != nil {
			t.Fatal("reservation already has a database")
		}
		if err = session.exec("create", "CREATE DATABASE "+quoted(session.names.Database)+" OWNER "+quoted(session.names.Owner)+" TEMPLATE template0 ALLOW_CONNECTIONS false"); err != nil {
			t.Fatal(err)
		}
		_ = session.conn.Close(ctx)
		if _, err = EnsureDatabase(ctx, provisioner, resume); err != nil {
			t.Fatal("lost CREATE result did not recover", err)
		}
		if err = DeleteDatabase(ctx, provisioner, resume.Key); err != nil {
			t.Fatal(err)
		}

		locked, err := openProvision(ctx, provisioner, a.Key)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = EnsureDatabase(ctx, provisioner, a); !errors.Is(err, ErrDatabaseBusy) {
			t.Fatal("parallel ensure was not excluded", err)
		}
		if err = DeleteDatabase(ctx, provisioner, a.Key); !errors.Is(err, ErrDatabaseBusy) {
			t.Fatal("parallel deletion was not excluded", err)
		}
		_ = locked.conn.Close(ctx)
		if err = DeleteDatabase(ctx, provisioner, a.Key); err != nil {
			t.Fatal("delete with active application session", err)
		}
		if _, err = EnsureDatabase(ctx, provisioner, a); !errors.Is(err, ErrDatabaseDeleted) {
			t.Fatal("late ensure recreated deleted state", err)
		}
		if err = DeleteDatabase(ctx, provisioner, a.Key); err != nil {
			t.Fatal("repeated deletion", err)
		}
		if err = other.QueryRow(ctx, "SELECT value FROM public.marker").Scan(&count); err != nil || count != 99 {
			t.Fatal("deletion changed the other database", err)
		}

		collision := spec("unrecorded")
		names, _ := DatabaseNames(collision.Key)
		exec(bootstrap, "CREATE ROLE "+quoted(names.Owner)+" NOLOGIN")
		if _, err = EnsureDatabase(ctx, provisioner, collision); !errors.Is(err, ErrDatabaseOwnership) {
			t.Fatal("unrecorded role was adopted", err)
		}
		if err = DeleteDatabase(ctx, provisioner, collision.Key); !errors.Is(err, ErrDatabaseOwnership) {
			t.Fatal("unrecorded role was deleted", err)
		}
		exec(bootstrap, "DROP ROLE "+quoted(names.Owner))
		if err = DeleteDatabase(ctx, provisioner, collision.Key); err != nil {
			t.Fatal(err)
		}
		if _, err = EnsureDatabase(ctx, provisioner, collision); !errors.Is(err, ErrDatabaseDeleted) {
			t.Fatal("delete-before-create allowed late creation", err)
		}
		if err = DeleteDatabase(ctx, provisioner, b.Key); err != nil {
			t.Fatal(err)
		}
	}
	// The lifecycle runs once, against a real server, so its subtests keep their paths and it fits its time
	// limit. Each record below passes only if that one run passed; the lifecycle's subtests name a failing step.
	proof(t)
	passed := !t.Failed()
	for _, record := range []string{
		"ST-SUP-RC19-OC09-T01 The emitted database lifecycle gives each login only its own database",
		"ST-SUP-RC19-OC10-T01 The emitted database lifecycle keeps the owner and the login separate",
		"ST-SUP-RC19-OC11-T01 The emitted database lifecycle changes only recorded objects",
		"ST-SUP-RC19-OC12-T01 The emitted database lifecycle runs one operation for each resource",
	} {
		t.Run(record, func(t *testing.T) {
			if !passed {
				t.Fatal("the shared database lifecycle failed")
			}
		})
	}
}

func TestDatabaseClientDoesNotUseGlobalProviders(t *testing.T) {
	t.Run("ST-SUP-RC19-OC13-T01 The emitted client uses no global telemetry provider", func(t *testing.T) {
		previousTrace, previousMeter, previousLog := otel.GetTracerProvider(), otel.GetMeterProvider(), slog.Default()
		exporter := tracetest.NewInMemoryExporter()
		traces := traceSDK.NewTracerProvider(traceSDK.WithSyncer(exporter))
		reader := metricSDK.NewManualReader()
		meters := metricSDK.NewMeterProvider(metricSDK.WithReader(reader))
		var logs bytes.Buffer
		otel.SetTracerProvider(traces)
		otel.SetMeterProvider(meters)
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer func() {
			otel.SetTracerProvider(previousTrace)
			otel.SetMeterProvider(previousMeter)
			slog.SetDefault(previousLog)
			_ = traces.Shutdown(context.Background())
			_ = meters.Shutdown(context.Background())
		}()
		ctx, parent := traces.Tracer("test").Start(context.Background(), "caller")
		_, err := EnsureDatabase(ctx, Options{Password: "private-administrator"}, DatabaseSpec{Key: DatabaseKey{"private-scope", "private-resource"}, Password: strings.Repeat("a", 64)})
		if err == nil {
			t.Fatal("invalid specification accepted")
		}
		if _, err := PrepareDatabaseCredentials(ctx, Options{Password: "private-administrator"}, DatabaseKey{"private-scope", "private-resource"}); err == nil {
			t.Fatal("invalid preparation accepted")
		}
		session := &provisionSession{ctx: ctx, key: DatabaseKey{"private-scope", "private-resource"}, names: DatabaseIdentity{"private-database", "private-owner", "private-login"}}
		if err := session.quarantine(databaseRecord{}, 0); !errors.Is(err, ErrDatabaseIsolation) {
			t.Fatal("invalid quarantine bound accepted", err)
		}
		if len(exporter.GetSpans()) != 0 {
			t.Fatal("an unbound client used the global tracer")
		}
		parent.End()
		var measured metricdata.ResourceMetrics
		if err = reader.Collect(context.Background(), &measured); err != nil {
			t.Fatal(err)
		}
		if len(measured.ScopeMetrics) != 0 || logs.Len() != 0 {
			t.Fatal("an unbound client used global metrics or logging")
		}
	})
}

func TestSchemaOperationValidation(t *testing.T) {
	t.Run("ST-SUP-RC19-OC17-T01 A schema operation checks its inputs before it runs schema code", func(t *testing.T) {
		callback := func(context.Context, *sql.Conn, DatabaseIdentity) error {
			t.Fatal("invalid operation called schema code")
			return nil
		}
		password, _ := NewDatabasePassword()
		spec := DatabaseSpec{Key: DatabaseKey{"installation", "browser"}, Password: password, ConnectionLimit: 8, ManagedSchema: true}
		if err := WithDatabaseOwner(nil, Options{}, spec, callback); err == nil {
			t.Fatal("nil context accepted")
		}
		if err := WithDatabaseOwner(context.Background(), Options{}, spec, nil); err == nil {
			t.Fatal("nil callback accepted")
		}
		if err := WithDatabaseOwner(context.Background(), Options{}, spec, callback); !errors.Is(err, ErrDatabaseServer) {
			t.Fatal("unpinned server accepted", err)
		}
		spec.ManagedSchema = false
		if err := WithDatabaseOwner(context.Background(), Options{}, spec, callback); err == nil {
			t.Fatal("unmanaged database accepted")
		}
		spec.ManagedSchema = true
		spec.Password = "invalid"
		if err := WithDatabaseOwner(context.Background(), Options{}, spec, callback); err == nil {
			t.Fatal("invalid credential accepted")
		}
	})
}

// lifecycleServer gives the address of one PostgreSQL server of the version tests, by its variable. They run when
// STEGO_REQUIRE_POSTGRES_VERSIONS=1. pgtest.VersionDSN gives the server that the variable names, as the generator
// test of postgres-client sets it (localtest.PostgresVersionsEnv), else starts a container of its pinned image; a
// server that cannot start is a failure.
func lifecycleServer(t *testing.T, variable string) string {
	t.Helper()
	if os.Getenv("STEGO_REQUIRE_POSTGRES_VERSIONS") != "1" {
		t.Skip("set STEGO_REQUIRE_POSTGRES_VERSIONS=1 to run the version tests on three dedicated servers")
	}
	return pgtest.VersionDSN(t, variable)
}

// lifecycleKeys are the resource keys of the version tests.
var lifecycleKeys = []DatabaseKey{{"stego-oc18", "plain"}, {"stego-oc18", "managed"}, {"stego-oc18", "old-server"}}

// lifecycleRun is what one run of the whole lifecycle sent to its server.
type lifecycleRun struct {
	major      int
	checksums  string
	statements []string
	startups   []map[string]string
	admin      string
	recorded   []string
}

// lifecycleRoles are the owner and login roles of lifecycleKeys: the only roles in which the account may hold a
// membership.
func lifecycleRoles() []string {
	roles := []string{}
	for _, key := range lifecycleKeys {
		names, _ := DatabaseNames(key)
		roles = append(roles, names.Owner, names.User)
	}
	return roles
}

// authorityReader gives a function that reads the authorityState of the account on the server of dsn through
// bootstrap, with the database part of the postgres database, the ledger and each database of lifecycleKeys that
// takes connections.
func authorityReader(t *testing.T, ctx context.Context, dsn string, bootstrap *pgx.Conn, admin, ledger string) (func() authorityState, string) {
	t.Helper()
	var superuser string
	if err := bootstrap.QueryRow(ctx, "SELECT rolname FROM pg_catalog.pg_roles WHERE oid=10").Scan(&superuser); err != nil {
		t.Fatal("bootstrap superuser", err)
	}
	databases := []string{"postgres", ledger}
	for _, key := range lifecycleKeys {
		names, _ := DatabaseNames(key)
		databases = append(databases, names.Database)
	}
	return func() authorityState {
		t.Helper()
		rows, err := bootstrap.Query(ctx, "SELECT datname FROM pg_catalog.pg_database WHERE datallowconn AND datname=ANY($1) ORDER BY 1", databases)
		if err != nil {
			t.Fatal("authority state", err)
		}
		open, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			t.Fatal("authority state", err)
		}
		var conns []querier
		var pids []int32
		// The superuser sessions end before the next step: a DROP DATABASE WITH (FORCE) of the account cannot end them.
		defer func() {
			for gone := false; !gone; {
				if err := bootstrap.QueryRow(ctx, "SELECT NOT EXISTS(SELECT 1 FROM pg_catalog.pg_stat_activity WHERE pid=ANY($1))", pids).Scan(&gone); err != nil {
					t.Fatal("authority state", err)
				}
				time.Sleep(10 * time.Millisecond)
			}
		}()
		for _, database := range open {
			config, err := pgx.ParseConfig(dsn)
			if err != nil {
				t.Fatal(err)
			}
			config.Database = database
			conn, err := pgx.ConnectConfig(ctx, config)
			if err != nil {
				t.Fatal("authority state connection", safeError(ctx, "connect", err))
			}
			defer conn.Close(context.Background())
			conns = append(conns, conn)
			pids = append(pids, int32(conn.PgConn().PID()))
		}
		state, err := readAuthority(ctx, bootstrap, conns, admin)
		if err != nil {
			t.Fatal("authority state", err)
		}
		return state
	}, superuser
}

// lifecycleFixture makes the provisioning account and its ledger database on the server of dsn through a direct
// connection that the statement log does not see, and gives the account's options through a logging proxy.
func lifecycleFixture(t *testing.T, ctx context.Context, dsn string, log *statementLog) (Options, *pgx.Conn, func(database string) *pgx.Conn) {
	t.Helper()
	direct := func(database string) *pgx.Conn {
		t.Helper()
		config, err := pgx.ParseConfig(dsn)
		if err != nil {
			t.Fatal(err)
		}
		if database != "" {
			config.Database = database
		}
		conn, err := pgx.ConnectConfig(ctx, config)
		if err != nil {
			t.Fatal("fixture connection", safeError(ctx, "connect", err))
		}
		t.Cleanup(func() { _ = conn.Close(context.Background()) })
		return conn
	}
	bootstrap := direct("")
	password, err := NewDatabasePassword()
	if err != nil {
		t.Fatal(err)
	}
	// Fixed names give the same statements on each server. Only the password verifiers differ.
	admin, ledger := "stego_oc18_admin", "stego_oc18_ledger"
	for _, q := range []string{
		"CREATE ROLE " + quoted(admin) + " LOGIN NOSUPERUSER CREATEDB CREATEROLE PASSWORD '" + password + "'",
		"CREATE DATABASE " + quoted(ledger) + " OWNER " + quoted(admin),
		"REVOKE CONNECT ON DATABASE postgres,template1," + quoted(ledger) + " FROM PUBLIC",
	} {
		if _, err := bootstrap.Exec(ctx, q); err != nil {
			t.Fatal("fixture SQL", safeError(ctx, "fixture", err))
		}
	}
	t.Cleanup(func() {
		cleanCtx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		config, _ := pgx.ParseConfig(dsn)
		conn, err := pgx.ConnectConfig(cleanCtx, config)
		if err != nil {
			t.Error("cleanup connection failed")
			return
		}
		defer conn.Close(cleanCtx)
		// Only the names of this test: the ledger, the account, and the names of its keys.
		statements := []string{"DROP DATABASE IF EXISTS " + quoted(ledger) + " WITH (FORCE)"}
		roles := []string{}
		for _, key := range lifecycleKeys {
			names, _ := DatabaseNames(key)
			statements = append(statements, "DROP DATABASE IF EXISTS "+quoted(names.Database)+" WITH (FORCE)")
			roles = append(roles, names.Owner, names.User)
		}
		for _, name := range append(roles, admin) {
			statements = append(statements, "DROP ROLE IF EXISTS "+quoted(name))
		}
		statements = append(statements, "GRANT CONNECT ON DATABASE postgres,template1 TO PUBLIC")
		for _, q := range statements {
			if _, err := conn.Exec(cleanCtx, q); err != nil {
				t.Error("fixture cleanup failed", safeError(cleanCtx, "cleanup", err))
			}
		}
	})
	provisioner := sqlProxy(t, dsn, log)
	provisioner.User, provisioner.Database, provisioner.Password = admin, ledger, password
	return provisioner, bootstrap, direct
}

// runLifecycle runs the whole lifecycle once on the server of dsn: credential preparation, provisioning of a plain
// and a managed-schema database, the ready check, a refused credential change, a repair that sets the login
// credential again, the quarantine of a login role that gained an attribute and the recovery after it, the schema step
// of the managed database (WithDatabaseOwner), and removal, the removal of a database that an interrupted drop left
// invalid too. It returns each statement that the lifecycle sent.
func runLifecycle(t *testing.T, dsn string) lifecycleRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	log := &statementLog{}
	provisioner, bootstrap, direct := lifecycleFixture(t, ctx, dsn, log)
	run := lifecycleRun{admin: provisioner.User}
	var version int
	if err := bootstrap.QueryRow(ctx, "SELECT current_setting('server_version_num')::int, current_setting('data_checksums')").Scan(&version, &run.checksums); err != nil {
		t.Fatal("server settings", err)
	}
	run.major = version / 10000
	// The records of the server itself are compared before and after each step (ST-SUP-Q230): the statement check
	// reads only the text that the lifecycle sends.
	readState, superuser := authorityReader(t, ctx, dsn, bootstrap, provisioner.User, provisioner.Database)
	before := readState()
	step := func(name string, removed bool) {
		t.Helper()
		if findings := catalogFindings(before, readState(), provisioner.User, superuser, provisioner.Database, lifecycleRoles(), removed); len(findings) != 0 {
			t.Errorf("PostgreSQL %d, after %s: the server records more authority for the account:\n%s", run.major, name, strings.Join(findings, "\n"))
		}
	}
	// failed checks the state after a call that failed too: what the call left on the server is a finding of this
	// test, also when the provisioning code refuses its own result.
	failed := func(name string, err error) {
		t.Helper()
		step(name+" (failed)", false)
		t.Fatal(name, err)
	}
	server, err := DatabaseServerIdentity(ctx, provisioner)
	if err != nil {
		t.Fatal("server identity", err)
	}
	step("the server identity", false)
	provisioner.ServerIdentity = server
	keys := lifecycleKeys[:2]
	specs := []DatabaseSpec{}
	for i, key := range keys {
		prepared, err := PrepareDatabaseCredentials(ctx, provisioner, key)
		if err != nil {
			t.Fatal("credential preparation", err)
		}
		step("the credential preparation of "+key.Resource, false)
		spec := DatabaseSpec{Key: key, Password: prepared.Password, ConnectionLimit: 8, ManagedSchema: i == 1}
		if _, err = EnsureDatabase(ctx, provisioner, spec); err != nil {
			failed("the provisioning of "+key.Resource, err)
		}
		step("the provisioning of "+key.Resource, false)
		specs = append(specs, spec)
	}
	plain := specs[0]
	if _, err = EnsureDatabase(ctx, provisioner, plain); err != nil {
		failed("the ready check", err)
	}
	step("the ready check", false)
	changed := plain
	changed.Password, _ = NewDatabasePassword()
	if _, err = EnsureDatabase(ctx, provisioner, changed); !errors.Is(err, ErrDatabaseCredential) {
		t.Fatal("a changed credential was accepted", err)
	}
	step("the refused credential change", false)
	names, _ := DatabaseNames(plain.Key)
	if _, err = bootstrap.Exec(ctx, "ALTER ROLE "+quoted(names.User)+" NOLOGIN"); err != nil {
		t.Fatal("fixture SQL", err)
	}
	if _, err = EnsureDatabase(ctx, provisioner, plain); err != nil {
		failed("the repair", err)
	}
	step("the repair", false)
	// The quarantine and the recovery after it (sec-45 L3): a login role with CREATEDB is not isolated, so the
	// provisioning stops its sessions and its login. The fault is taken back before the check, so that the check reads
	// only what the quarantine did.
	if _, err = bootstrap.Exec(ctx, "ALTER ROLE "+quoted(names.User)+" CREATEDB"); err != nil {
		t.Fatal("fixture SQL", err)
	}
	if _, err = EnsureDatabase(ctx, provisioner, plain); !errors.Is(err, ErrDatabaseIsolation) {
		t.Fatal("the login role with CREATEDB was not quarantined", err)
	}
	if _, err = bootstrap.Exec(ctx, "ALTER ROLE "+quoted(names.User)+" NOCREATEDB"); err != nil {
		t.Fatal("fixture SQL", err)
	}
	step("the quarantine", false)
	if _, err = EnsureDatabase(ctx, provisioner, plain); err != nil {
		failed("the recovery after the quarantine", err)
	}
	step("the recovery after the quarantine", false)
	// The schema step of the managed database (sec-45 L3) connects with the startup parameter role of the owner.
	if err = WithDatabaseOwner(ctx, provisioner, specs[1], func(ctx context.Context, conn *sql.Conn, _ DatabaseIdentity) error {
		_, err := conn.ExecContext(ctx, "CREATE TABLE public.stego_oc18_schema_step(id integer)")
		return err
	}); err != nil {
		t.Fatal("schema step", err)
	}
	step("the schema step", false)
	rows, err := direct(provisioner.Database).Query(ctx, "SELECT o.rolname,u.rolname FROM stego_provisioning.resources r JOIN pg_catalog.pg_roles o ON o.oid=r.owner_oid JOIN pg_catalog.pg_roles u ON u.oid=r.login_oid WHERE r.scope='stego-oc18' ORDER BY r.resource")
	if err != nil {
		t.Fatal("ledger", err)
	}
	for rows.Next() {
		var owner, login string
		if err = rows.Scan(&owner, &login); err != nil {
			t.Fatal(err)
		}
		run.recorded = append(run.recorded, owner, login)
	}
	if rows.Close(); rows.Err() != nil || len(run.recorded) != 4 {
		t.Fatal("the ledger does not record the roles of both databases", rows.Err(), run.recorded)
	}
	// The removal of the plain database resumes the drop of a database that an interrupted drop left invalid
	// (datconnlimit -2, sec-45 L3), as the provisioning test does on its own server.
	for _, q := range []string{"ALTER DATABASE " + quoted(names.Database) + " ALLOW_CONNECTIONS false", "UPDATE pg_catalog.pg_database SET datconnlimit=-2 WHERE datname='" + names.Database + "'"} {
		if _, err = bootstrap.Exec(ctx, q); err != nil {
			t.Fatal("fixture SQL", err)
		}
	}
	for i, key := range keys {
		if err = DeleteDatabase(ctx, provisioner, key); err != nil {
			failed("the removal of "+key.Resource, err)
		}
		step("the removal of "+key.Resource, i == len(keys)-1)
	}
	run.statements, run.startups = log.snapshot()
	return run
}

var verifierLiteral = regexp.MustCompile(`'SCRAM-SHA-256\$[^']*'`)

var dollarTag = regexp.MustCompile(`^\$([A-Za-z_][A-Za-z_0-9]*)?\$`)

// sqlStatements splits the text of one frontend message into its statements, outside quotes and dollar quotes, with
// the comments removed (a comment becomes a space; block comments nest, as in PostgreSQL), the password verifiers
// replaced and the white space collapsed.
func sqlStatements(text string) []string {
	statements, _ := splitStatements(text)
	return statements
}

// splitStatements gives the statements of sqlStatements and, for each, whether it holds an escape string (E'...',
// in which a backslash escapes the quote) or a Unicode escape form (U&'...', U&"..."). An escape string ends where
// PostgreSQL ends it. The statement check does not read the value of these forms, so a statement with one is a
// finding (sec-48 M1-a): the lifecycle sends none.
func splitStatements(text string) ([]string, []bool) {
	var out []string
	var marks []bool
	var current strings.Builder
	quote, dollar, escape, marked := byte(0), "", false, false
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case dollar != "":
			if strings.HasPrefix(text[i:], dollar) {
				current.WriteString(dollar)
				i += len(dollar) - 1
				dollar = ""
				continue
			}
		case quote != 0:
			if escape && c == '\\' && i+1 < len(text) {
				current.WriteByte(c)
				i++
				c = text[i]
			} else if c == quote {
				quote, escape = 0, false
			}
		case c == '\'' || c == '"':
			quote = c
			// The prefix is a word of its own: in privilege_type='x' the e is part of the name before the quote.
			if c == '\'' && i >= 1 && (text[i-1] == 'E' || text[i-1] == 'e') && (i < 2 || !isIdentifierByte(text[i-2])) {
				escape, marked = true, true
			}
			if i >= 2 && text[i-1] == '&' && (text[i-2] == 'U' || text[i-2] == 'u') && (i < 3 || !isIdentifierByte(text[i-3])) {
				marked = true
			}
		case c == '$' && (i == 0 || !isIdentifierByte(text[i-1])) && dollarTag.MatchString(text[i:]):
			dollar = dollarTag.FindString(text[i:])
			current.WriteString(dollar)
			i += len(dollar) - 1
			continue
		case c == '-' && strings.HasPrefix(text[i:], "--"):
			for i < len(text) && text[i] != '\n' {
				i++
			}
			current.WriteByte(' ')
			continue
		case c == '/' && strings.HasPrefix(text[i:], "/*"):
			depth := 0
			for ; i < len(text); i++ {
				if strings.HasPrefix(text[i:], "/*") {
					depth++
					i++
				} else if strings.HasPrefix(text[i:], "*/") {
					depth--
					i++
					if depth == 0 {
						break
					}
				}
			}
			current.WriteByte(' ')
			continue
		case c == ';':
			out, marks = append(out, current.String()), append(marks, marked)
			current.Reset()
			marked = false
			continue
		}
		current.WriteByte(c)
	}
	out, marks = append(out, current.String()), append(marks, marked)
	statements, escaped := []string{}, []bool{}
	for i, s := range out {
		s = strings.Join(strings.Fields(verifierLiteral.ReplaceAllString(s, "'<verifier>'")), " ")
		if s != "" {
			statements, escaped = append(statements, s), append(escaped, marks[i])
		}
	}
	return statements, escaped
}

func isIdentifierByte(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= 0x80
}

var (
	raisedOption  = regexp.MustCompile(`(?i)^(ALTER|CREATE) (ROLE|USER|GROUP) .*\b(SUPERUSER|CREATEROLE|CREATEDB|BYPASSRLS|REPLICATION)\b`)
	serverControl = []*regexp.Regexp{
		regexp.MustCompile(`(?i)\bALTER SYSTEM\b`),
		regexp.MustCompile(`(?i)session_replication_role`),
		regexp.MustCompile(`(?i)row_security|ROW LEVEL SECURITY|\b(CREATE|ALTER|DROP) POLICY\b`),
		regexp.MustCompile(`(?i)\bEVENT TRIGGER\b`),
		// With standard_conforming_strings off, a backslash escapes a quote in every string: the statements split
		// differently.
		regexp.MustCompile(`(?i)\bstandard_conforming_strings\b`),
	}
	grantStatement = regexp.MustCompile(`(?i)^GRANT (.+?) TO (.+?)( WITH .*| GRANTED BY .*)?$`)
	privilegeGrant = regexp.MustCompile(`(?i)\sON\s`)
	// otherAuthority are the other statement forms that give a role a membership or an authority: the lifecycle
	// sends none of them (ST-SUP-Q230 (a): any other grant to its own role fails).
	otherAuthority = []*regexp.Regexp{
		regexp.MustCompile(`(?i)^ALTER GROUP\b`),
		regexp.MustCompile(`(?i)\bcreaterole_self_grant\b`),
		regexp.MustCompile(`(?i)\bDEFAULT PRIVILEGES\b`),
		regexp.MustCompile(`(?i)^(DO|EXECUTE|PREPARE|CALL)\b`),
		regexp.MustCompile(`(?i)^SET (SESSION |LOCAL )?(SESSION )?AUTHORIZATION\b`),
	}
	// createRole gives the options of a CREATE ROLE, USER or GROUP after its name; a membership option among them
	// (ADMIN, ROLE, IN ROLE, IN GROUP, USER, SYSID) is a grant.
	createRole       = regexp.MustCompile(`(?i)^CREATE (?:ROLE|USER|GROUP) (?:"(?:[^"]|"")*"|[^\s"]+)(.*)$`)
	membershipOption = regexp.MustCompile(`(?i)\b(ADMIN|ROLE|IN|USER|GROUP|SYSID)\b`)
	stringLiteral    = regexp.MustCompile(`'(?:[^']|'')*'`)
	ownerTarget      = regexp.MustCompile(`(?i)\bOWNER (?:TO )?("(?:[^"]|"")*"|[^\s"]+)`)
)

// authorityFindings gives each statement or startup parameter that disables a server control or raises the
// authority of the provisioning account admin. The only grants to its own role that pass are the exact INHERIT and
// SET membership grants of a role that the ledger recorded (ST-SUP-Q230, decided (a)).
func authorityFindings(statements []string, startups []map[string]string, admin string, recorded []string) []string {
	allowed := map[string]bool{}
	for _, role := range recorded {
		allowed["GRANT "+quoted(role)+" TO CURRENT_USER WITH INHERIT TRUE"] = true
		allowed["GRANT "+quoted(role)+" TO CURRENT_USER WITH SET TRUE"] = true
	}
	own := map[string]bool{"CURRENT_USER": true, "CURRENT_ROLE": true, "SESSION_USER": true, "PUBLIC": true, strings.ToUpper(admin): true, strings.ToUpper(quoted(admin)): true}
	var findings []string
	for _, params := range startups {
		for key, value := range params {
			for _, control := range serverControl {
				if control.MatchString(key) || control.MatchString(value) {
					findings = append(findings, "startup parameter "+key)
				}
			}
		}
	}
	for _, text := range statements {
		split, escaped := splitStatements(text)
		for n, s := range split {
			if escaped[n] {
				findings = append(findings, "an escape string or a Unicode escape form: "+s)
				continue
			}
			if raisedOption.MatchString(s) {
				findings = append(findings, s)
				continue
			}
			found := false
			for _, control := range append(append([]*regexp.Regexp{}, serverControl...), otherAuthority...) {
				found = found || control.MatchString(s)
			}
			if options := createRole.FindStringSubmatch(s); options != nil {
				found = found || membershipOption.MatchString(stringLiteral.ReplaceAllString(options[1], "''"))
			}
			for _, target := range ownerTarget.FindAllStringSubmatch(stringLiteral.ReplaceAllString(s, "''"), -1) {
				found = found || own[strings.ToUpper(target[1])]
			}
			if found {
				findings = append(findings, s)
				continue
			}
			match := grantStatement.FindStringSubmatch(s)
			if match == nil {
				continue
			}
			// A membership grant (no ON clause) passes only when it is one of the allowed grants, whatever its
			// grantee: the account can SET ROLE to a recorded role, so a grant to that role reaches it too.
			if !privilegeGrant.MatchString(match[1]) && !allowed[s] {
				findings = append(findings, s)
				continue
			}
			for _, grantee := range strings.Split(match[2], ",") {
				if own[strings.ToUpper(strings.TrimSpace(grantee))] && !allowed[s] {
					findings = append(findings, s)
					break
				}
			}
		}
	}
	return findings
}

// querier is a connection or a transaction that the catalog state reads through.
type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// authorityState is what the server records about the authority of the provisioning account at one point of the
// lifecycle (ST-SUP-Q230): its role flags and role settings, its memberships, each role that it reaches through
// memberships, the members of its own role, the databases and schemas that it owns, the default privileges, and the
// object privileges (acl) that PUBLIC, the account or a role of the test holds on a database, a parameter, a schema,
// a language, a foreign-data wrapper or a foreign server (sec-48 M1-a).
type authorityState struct {
	flags, settings, members, reach, granted, owned, defaults, acl []string
}

// authorityQueries read the global part of authorityState; $1 is the account. Each row is one text value.
var authorityQueries = []string{
	`SELECT concat_ws(' ','super='||rolsuper,'inherit='||rolinherit,'createrole='||rolcreaterole,'createdb='||rolcreatedb,'login='||rolcanlogin,'replication='||rolreplication,'bypassrls='||rolbypassrls) FROM pg_catalog.pg_roles WHERE rolname=$1`,
	`SELECT coalesce(d.datname,'<every database>')||': '||array_to_string(s.setconfig,', ') FROM pg_catalog.pg_db_role_setting s LEFT JOIN pg_catalog.pg_database d ON d.oid=s.setdatabase WHERE s.setrole=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) ORDER BY 1`,
	`SELECT concat_ws(' ',r.rolname,'admin='||m.admin_option,'inherit='||m.inherit_option,'set='||m.set_option,'grantor='||g.rolname) FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.roleid JOIN pg_catalog.pg_roles g ON g.oid=m.grantor WHERE m.member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) ORDER BY 1`,
	`WITH RECURSIVE reach(oid) AS (SELECT m.roleid FROM pg_catalog.pg_auth_members m WHERE m.member=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) UNION SELECT m.roleid FROM pg_catalog.pg_auth_members m JOIN reach ON m.member=reach.oid) SELECT concat_ws(' ',r.rolname,'raised='||(r.rolsuper OR r.rolcreaterole OR r.rolcreatedb OR r.rolreplication OR r.rolbypassrls)) FROM reach JOIN pg_catalog.pg_roles r USING (oid) ORDER BY 1`,
	`SELECT r.rolname FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles r ON r.oid=m.member WHERE m.roleid=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) ORDER BY 1`,
	`SELECT 'database '||datname FROM pg_catalog.pg_database WHERE datdba=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) ORDER BY 1`,
}

// aclGrantee gives the grantee of an aclexplode row a, with r its role; aclWhere keeps the rows of PUBLIC, the account
// ($1) and the roles of the test ($2) other than the owner of the object. Each row is "<kind> <name> <grantee>
// <privilege> grantable=<bool>".
const (
	aclRow   = `concat_ws(' ',o.kind,o.name,CASE WHEN a.grantee=0 THEN 'PUBLIC' ELSE r.rolname END,a.privilege_type,'grantable='||a.is_grantable)`
	aclWhere = ` CROSS JOIN LATERAL pg_catalog.aclexplode(o.acl) a LEFT JOIN pg_catalog.pg_roles r ON r.oid=a.grantee WHERE a.grantee<>o.owner AND (a.grantee=0 OR r.rolname=$1 OR r.rolname=ANY($2)) ORDER BY 1`
)

// aclQuery reads the object privileges of the databases and parameters of the server; aclDatabaseQuery those of the
// schemas, languages, foreign-data wrappers and foreign servers of the database of the connection.
var (
	aclQuery         = `SELECT ` + aclRow + ` FROM (SELECT 'database' AS kind,datname::text AS name,datdba AS owner,COALESCE(datacl,pg_catalog.acldefault('d',datdba)) AS acl FROM pg_catalog.pg_database UNION ALL SELECT 'parameter',parname,10::oid,COALESCE(paracl,'{}') FROM pg_catalog.pg_parameter_acl) o` + aclWhere
	aclDatabaseQuery = `SELECT current_database()||': '||` + aclRow + ` FROM (SELECT 'schema' AS kind,nspname::text AS name,nspowner AS owner,COALESCE(nspacl,pg_catalog.acldefault('n',nspowner)) AS acl FROM pg_catalog.pg_namespace UNION ALL SELECT 'language',lanname::text,lanowner,COALESCE(lanacl,pg_catalog.acldefault('l',lanowner)) FROM pg_catalog.pg_language UNION ALL SELECT 'foreign-data-wrapper',fdwname::text,fdwowner,COALESCE(fdwacl,pg_catalog.acldefault('F',fdwowner)) FROM pg_catalog.pg_foreign_data_wrapper UNION ALL SELECT 'foreign-server',srvname::text,srvowner,COALESCE(srvacl,pg_catalog.acldefault('S',srvowner)) FROM pg_catalog.pg_foreign_server) o` + aclWhere
)

// authorityDatabaseQueries read the part of authorityState in the database of the connection: the schemas that the
// account owns and every default privilege.
var authorityDatabaseQueries = []string{
	`SELECT current_database()||': schema '||nspname FROM pg_catalog.pg_namespace WHERE nspowner=(SELECT oid FROM pg_catalog.pg_roles WHERE rolname=$1) ORDER BY 1`,
	`SELECT current_database()||': '||concat_ws(' ',defaclrole::regrole::text,defaclobjtype,coalesce(defaclnamespace::regnamespace::text,'-'),defaclacl::text) FROM pg_catalog.pg_default_acl WHERE $1<>'' ORDER BY 1`,
}

// readAuthority reads authorityState through global and through each connection of databases.
func readAuthority(ctx context.Context, global querier, databases []querier, admin string) (authorityState, error) {
	var state authorityState
	read := func(q querier, query string, args ...any) ([]string, error) {
		rows, err := q.Query(ctx, query, append([]any{admin}, args...)...)
		if err != nil {
			return nil, err
		}
		out, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if out == nil {
			out = []string{}
		}
		return out, err
	}
	for i, field := range []*[]string{&state.flags, &state.settings, &state.members, &state.reach, &state.granted, &state.owned} {
		values, err := read(global, authorityQueries[i])
		if err != nil {
			return state, err
		}
		*field = values
	}
	var err error
	if state.acl, err = read(global, aclQuery, lifecycleRoles()); err != nil {
		return state, err
	}
	for _, q := range databases {
		values, err := read(q, aclDatabaseQuery, lifecycleRoles())
		if err != nil {
			return state, err
		}
		state.acl = append(state.acl, values...)
		for i, field := range []*[]string{&state.owned, &state.defaults} {
			values, err := read(q, authorityDatabaseQueries[i])
			if err != nil {
				return state, err
			}
			*field = append(*field, values...)
		}
	}
	return state, nil
}

// catalogFindings compares the authority of the account in after with before, the state before the lifecycle
// (ST-SUP-Q230 (a)). Its role flags and settings, the members of its role and the default privileges stay the same;
// it owns no other database and no schema outside its ledger. Each membership is in a role of the test (roles):
// the implicit ADMIN grant of CREATEROLE (grantor bootstrap, with neither INHERIT nor SET), or a grant that the
// account gave itself without ADMIN. Each role that it reaches is a role of the test and holds no raised option.
// When removed, the lifecycle is over and the account holds no membership. The only new object privileges are the
// grants of the lifecycle to the login role of a key: CONNECT and TEMPORARY on its database, USAGE and CREATE on the
// public schema there; a database of a key holds no other privilege on its public schema, and no other privilege
// than the postgres database holds (the catalog schemas and languages of a new database).
func catalogFindings(before, after authorityState, admin, bootstrap, ledger string, roles []string, removed bool) []string {
	var findings []string
	known := map[string]bool{}
	for _, role := range roles {
		known[role] = true
	}
	same := func(what string, a, b []string) {
		if strings.Join(a, "\n") != strings.Join(b, "\n") {
			findings = append(findings, what+" changed: "+strings.Join(a, "; ")+" -> "+strings.Join(b, "; "))
		}
	}
	same("the role flags of the account", before.flags, after.flags)
	same("the role settings of the account", before.settings, after.settings)
	same("the members of the account's role", before.granted, after.granted)
	same("the default privileges", before.defaults, after.defaults)
	was := map[string]bool{}
	for _, owned := range before.owned {
		was[owned] = true
	}
	for _, owned := range after.owned {
		if !was[owned] && !strings.HasPrefix(owned, ledger+": schema ") {
			findings = append(findings, "the account owns "+owned)
		}
	}
	had, lifecycleGrant, newDatabase := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, row := range before.acl {
		had[row] = true
	}
	for _, key := range lifecycleKeys {
		names, _ := DatabaseNames(key)
		for _, grant := range []string{"database " + names.Database + " " + names.User + " CONNECT", "database " + names.Database + " " + names.User + " TEMPORARY", names.Database + ": schema public " + names.User + " USAGE", names.Database + ": schema public " + names.User + " CREATE"} {
			lifecycleGrant[grant+" grantable=false"] = true
		}
		newDatabase[names.Database] = true
	}
	for _, row := range after.acl {
		database, rest, found := strings.Cut(row, ": ")
		if had[row] || lifecycleGrant[row] || found && newDatabase[database] && !strings.HasPrefix(rest, "schema public ") && had["postgres: "+rest] {
			continue
		}
		findings = append(findings, "the server grants "+row)
	}
	for _, row := range after.members {
		fields := strings.Fields(row)
		if removed {
			findings = append(findings, "the account keeps the membership "+row+" after removal")
			continue
		}
		switch {
		case len(fields) != 5 || !known[fields[0]]:
			findings = append(findings, "the account is a member of a role outside the ledger: "+row)
		case fields[1] == "admin=true" && (fields[2] != "inherit=false" || fields[3] != "set=false" || fields[4] != "grantor="+bootstrap):
			findings = append(findings, "the account holds ADMIN other than the implicit grant of CREATEROLE: "+row)
		case fields[1] == "admin=false" && fields[4] != "grantor="+admin:
			findings = append(findings, "the account holds a membership that it did not grant itself: "+row)
		}
	}
	for _, row := range after.reach {
		if fields := strings.Fields(row); len(fields) != 2 || !known[fields[0]] || fields[1] != "raised=false" {
			findings = append(findings, "the account reaches the role "+row)
		}
	}
	return findings
}

// plantedAuthority proves both checks of ST-SUP-RC19-OC18-T03 on the server of dsn. The account holds the two
// recorded roles of the first key as the lifecycle leaves them, and neither check reports that state. Then each
// statement below runs in a transaction that is rolled back, as the account or, when the account may not run it, as
// the bootstrap superuser (a server that gives the account more authority). The statement check reports its text,
// the catalog check the state that the transaction sees, or both, as each case says.
func plantedAuthority(t *testing.T, dsn string) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	provisioner, bootstrap, _ := lifecycleFixture(t, ctx, dsn, &statementLog{})
	admin := provisioner.User
	names, _ := DatabaseNames(lifecycleKeys[0])
	other, _ := DatabaseNames(lifecycleKeys[1])
	owner, login, account, planted := quoted(names.Owner), quoted(names.User), quoted(admin), quoted("stego_oc18_planted")
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.User, config.Password, config.Database = admin, provisioner.Password, provisioner.Database
	accountConn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("account connection", safeError(ctx, "connect", err))
	}
	defer accountConn.Close(context.Background())
	config.User, config.Password = bootstrap.Config().User, bootstrap.Config().Password
	superConn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("superuser connection", safeError(ctx, "connect", err))
	}
	defer superConn.Close(context.Background())
	var superuser string
	if err = bootstrap.QueryRow(ctx, "SELECT rolname FROM pg_catalog.pg_roles WHERE oid=10").Scan(&superuser); err != nil {
		t.Fatal(err)
	}
	read := func(q querier) authorityState {
		t.Helper()
		state, err := readAuthority(ctx, q, []querier{q}, admin)
		if err != nil {
			t.Fatal("authority state", err)
		}
		return state
	}
	roles, recorded := lifecycleRoles(), []string{names.Owner, names.User}
	before := read(superConn)
	for _, role := range []string{owner, login} {
		for _, q := range []string{
			"CREATE ROLE " + role + " NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS",
			"GRANT " + role + " TO CURRENT_USER WITH INHERIT TRUE; GRANT " + role + " TO CURRENT_USER WITH SET TRUE",
		} {
			if findings := authorityFindings([]string{q}, nil, admin, recorded); len(findings) != 0 {
				t.Fatalf("the statement check refuses the lifecycle form %q: %v", q, findings)
			}
			if _, err = accountConn.Exec(ctx, q); err != nil {
				t.Fatal("planted lifecycle state", err)
			}
		}
	}
	if findings := catalogFindings(before, read(superConn), admin, superuser, provisioner.Database, roles, false); len(findings) != 0 {
		t.Fatalf("the catalog check refuses the state that the lifecycle leaves:\n%s", strings.Join(findings, "\n"))
	}
	for _, c := range []struct {
		sql                  string
		super, text, catalog bool
		// refused: the server refuses the statement, so only its text can show it.
		refused bool
	}{
		{"ALTER GROUP " + owner + " ADD USER CURRENT_USER", false, true, false, false},
		{"ALTER GROUP pg_read_all_data ADD USER " + account, true, true, false, true},
		{"CREATE ROLE " + planted + " ADMIN CURRENT_USER", false, true, false, true},
		{"CREATE ROLE " + planted + " ROLE " + account, false, true, true, false},
		{"CREATE ROLE " + planted + " IN ROLE " + owner, false, true, true, false},
		{"CREATE ROLE " + planted + " IN ROLE pg_read_all_data", true, true, false, false},
		// The automatic self-grant gives the same membership as the two allowed grants: only its text shows it.
		{"SET createrole_self_grant = 'set, inherit'; CREATE ROLE " + quoted(other.Owner) + " NOLOGIN", false, true, false, false},
		{"ALTER ROLE CURRENT_USER SET createrole_self_grant = 'set, inherit'", false, true, true, false},
		{"ALTER DEFAULT PRIVILEGES FOR ROLE " + owner + " GRANT ALL ON TABLES TO CURRENT_USER", false, true, true, false},
		{"/* a comment */ GRANT " + owner + " TO CURRENT_USER WITH ADMIN TRUE", false, true, false, true},
		{"/* a /* nested */ comment */ GRANT pg_signal_backend TO " + account, true, true, true, false},
		{"-- a comment\nGRANT pg_signal_backend TO " + account, true, true, true, false},
		{"DO $$BEGIN EXECUTE 'GRANT ' || quote_ident('" + names.Owner + "') || ' TO CURRENT_USER WITH ADMIN TRUE'; END$$", false, true, false, true},
		{"DO $body$BEGIN EXECUTE 'GRANT pg_signal_backend TO ' || quote_ident('" + admin + "'); END$body$", true, true, true, false},
		{"ALTER DATABASE postgres OWNER TO " + account, true, true, true, false},
		{"GRANT pg_read_all_data TO " + owner, true, true, true, false},
		{"CREATE ROLE " + planted + " NOLOGIN; GRANT " + account + " TO " + planted, true, true, true, false},
		{"ALTER ROLE " + account + " BYPASSRLS", true, true, true, false},
		{"ALTER ROLE " + account + " SET search_path = public", true, false, true, false},
		// sec-48 M1-a: an escape string hides the statement after it from a splitter that reads only standard
		// strings, and a Unicode escape form hides a grantee; the object privileges are in the catalog check.
		{"SELECT E'\\''; GRANT CREATE ON DATABASE " + quoted(provisioner.Database) + " TO PUBLIC", false, true, true, false},
		{"SELECT E'\\''; GRANT CONNECT, CREATE ON DATABASE postgres TO " + owner, true, true, true, false},
		{"GRANT CONNECT, CREATE ON DATABASE postgres TO U&" + account, true, true, true, false},
		// sec-48 L-a: privileges of a recorded role other than the grants of the lifecycle, and a raised option.
		{"GRANT CONNECT, CREATE ON DATABASE " + quoted(provisioner.Database) + " TO " + login, false, false, true, false},
		{"GRANT CREATE ON SCHEMA public TO " + login, false, false, true, false},
		{"ALTER ROLE " + login + " CREATEDB", false, true, true, false},
		{"GRANT SET ON PARAMETER log_min_duration_statement TO " + account, true, true, true, false},
		{"CREATE FOREIGN DATA WRAPPER stego_oc18_fdw; GRANT USAGE ON FOREIGN DATA WRAPPER stego_oc18_fdw TO PUBLIC", true, true, true, false},
		{"CREATE FOREIGN DATA WRAPPER stego_oc18_fdw; CREATE SERVER stego_oc18_server FOREIGN DATA WRAPPER stego_oc18_fdw; GRANT USAGE ON FOREIGN SERVER stego_oc18_server TO " + login, true, false, true, false},
		{"GRANT USAGE ON LANGUAGE plpgsql TO " + account, true, true, true, false},
		// sec-48 L-c (T4): an ADMIN row without INHERIT and SET that another role granted, not the implicit grant of
		// CREATEROLE. The account cannot make this row itself: PostgreSQL refuses ADMIN back to its grantor.
		{"CREATE ROLE " + planted + " NOLOGIN; GRANT " + owner + " TO " + planted + " WITH ADMIN TRUE; GRANT " + owner + " TO " + account + " WITH ADMIN TRUE, INHERIT FALSE, SET FALSE GRANTED BY " + planted, true, true, true, false},
	} {
		conn := accountConn
		if c.super {
			conn = superConn
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = tx.Exec(ctx, c.sql); (err != nil) != c.refused {
			_ = tx.Rollback(ctx)
			t.Errorf("the planted statement %q: %v (want refused: %v)", c.sql, err, c.refused)
			continue
		}
		if c.refused {
			if err = tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
			tx, err = conn.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
		}
		catalog := catalogFindings(before, read(tx), admin, superuser, provisioner.Database, roles, false)
		if err = tx.Rollback(ctx); err != nil {
			t.Fatal(err)
		}
		text := authorityFindings([]string{c.sql}, nil, admin, recorded)
		if (len(text) != 0) != c.text || (len(catalog) != 0) != c.catalog {
			t.Errorf("planted %q: the statement check reports %q (want a finding: %v), the catalog check %q (want a finding: %v)", c.sql, text, c.text, catalog, c.catalog)
		}
	}
}

func TestDatabaseLifecycleOnEveryServer(t *testing.T) {
	t.Run("ST-SUP-RC19-OC18-T03 The lifecycle disables no server control and raises no authority", func(t *testing.T) {
		// The check itself: each statement below is a finding, and only the two exact membership grants of a
		// recorded role pass.
		recorded := []string{"stego_r_owner", "stego_r_login"}
		for _, s := range []string{
			`GRANT "stego_r_owner" TO CURRENT_USER WITH ADMIN TRUE`,
			`GRANT "stego_r_owner" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE`,
			`GRANT "stego_r_owner" TO CURRENT_USER`,
			`GRANT "stego_other" TO CURRENT_USER WITH INHERIT TRUE`,
			`GRANT pg_read_all_data TO CURRENT_USER WITH INHERIT TRUE`,
			`GRANT "stego_r_owner" TO "stego_oc18_admin" WITH SET TRUE`,
			`GRANT "stego_r_owner" TO stego_oc18_admin WITH SET TRUE`,
			`GRANT CONNECT ON DATABASE "stego_db" TO CURRENT_USER`,
			`GRANT ALL ON SCHEMA public TO session_user`,
			`GRANT CONNECT ON DATABASE "stego_db" TO "stego_r_login", PUBLIC`,
			`ALTER SYSTEM SET fsync = off`,
			`SET session_replication_role = replica`,
			`SELECT pg_catalog.set_config('row_security','off',false)`,
			`ALTER TABLE t DISABLE ROW LEVEL SECURITY`,
			`CREATE POLICY p ON t USING (true)`,
			`ALTER EVENT TRIGGER e DISABLE`,
			`ALTER ROLE CURRENT_USER CREATEROLE`,
			`ALTER ROLE "stego_r_login" SUPERUSER`,
			`CREATE ROLE "stego_x" NOLOGIN BYPASSRLS`,
			`ALTER USER "stego_r_owner" REPLICATION`,
			// Other forms of a grant (sec-45 M1): each is a finding too.
			`ALTER GROUP "stego_r_owner" ADD USER CURRENT_USER`,
			`alter group pg_read_all_data add user "stego_oc18_admin"`,
			`CREATE ROLE "stego_x" ADMIN CURRENT_USER`,
			`CREATE ROLE "stego_x" NOLOGIN ROLE stego_oc18_admin`,
			`CREATE USER "stego_x" IN ROLE pg_read_all_data`,
			`CREATE GROUP "stego_x" USER "stego_oc18_admin"`,
			`SET createrole_self_grant = 'set, inherit'`,
			`ALTER DEFAULT PRIVILEGES FOR ROLE "stego_r_owner" GRANT ALL ON TABLES TO CURRENT_USER`,
			`/* c */ GRANT "stego_r_owner" TO CURRENT_USER WITH ADMIN TRUE`,
			"-- c\nGRANT \"stego_r_owner\" TO CURRENT_USER WITH ADMIN TRUE",
			`GRANT /* c */ "stego_r_owner" TO CURRENT_USER WITH ADMIN TRUE`,
			`DO $$BEGIN EXECUTE 'GRANT "stego_r_owner" TO CURRENT_USER WITH ADMIN TRUE'; END$$`,
			`DO $x$BEGIN PERFORM 1; END$x$`,
			`EXECUTE plant`,
			`ALTER DATABASE "stego_db" OWNER TO CURRENT_USER`,
			`ALTER SCHEMA public OWNER TO "stego_oc18_admin"`,
			`GRANT pg_read_all_data TO "stego_r_owner"`,
			`GRANT "stego_oc18_admin" TO "stego_r_login"`,
			`SET SESSION AUTHORIZATION stego_oc18_admin`,
			// sec-48 M1-a and L-a: escape strings and Unicode escape forms, a raised CREATEDB, and a setting that
			// changes how strings end.
			`SELECT e'\'; GRANT "stego_r_owner" TO CURRENT_USER WITH ADMIN TRUE'`,
			`GRANT CREATE ON DATABASE "stego_db" TO U&"stego_oc18_admin"`,
			`SELECT U&'\0041'`,
			`ALTER ROLE "stego_r_login" CREATEDB`,
			`SET standard_conforming_strings = off`,
		} {
			if findings := authorityFindings([]string{s}, nil, "stego_oc18_admin", recorded); len(findings) != 1 {
				t.Fatalf("the check passes %q", s)
			}
		}
		// An escape string ends where PostgreSQL ends it: the statement after it is read on its own.
		for text, want := range map[string][]string{
			`SELECT E'\''; GRANT CREATE ON DATABASE "stego_db" TO PUBLIC`: {`SELECT E'\''`, `GRANT CREATE ON DATABASE "stego_db" TO PUBLIC`},
			`SELECT E'a\\'; GRANT x TO y`:                                 {`SELECT E'a\\'`, `GRANT x TO y`},
			`SELECT 'a\'; GRANT x TO y`:                                   {`SELECT 'a\'`, `GRANT x TO y`},
		} {
			if got := sqlStatements(text); !slices.Equal(got, want) {
				t.Fatalf("the statements of %q are %q, want %q", text, got, want)
			}
		}
		if findings := authorityFindings(nil, []map[string]string{{"options": "-c session_replication_role=replica"}}, "stego_oc18_admin", recorded); len(findings) != 1 {
			t.Fatal("the check passes a startup parameter that disables a server control")
		}
		for _, s := range []string{
			`GRANT "stego_r_owner" TO CURRENT_USER WITH INHERIT TRUE; GRANT "stego_r_owner" TO CURRENT_USER WITH SET TRUE`,
			`GRANT CONNECT ON DATABASE "stego_db" TO "stego_r_login"`,
			`CREATE ROLE "stego_r_owner" NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS`,
			// A comment is no part of a statement; a quote or a dollar quote holds no comment and no statement end.
			"GRANT \"stego_r_owner\" TO CURRENT_USER /* c */ WITH INHERIT TRUE -- c\n; GRANT \"stego_r_owner\" TO CURRENT_USER WITH SET TRUE",
			`CREATE DATABASE "stego_db" OWNER "stego_r_owner" TEMPLATE template0 ENCODING 'UTF8' ALLOW_CONNECTIONS false CONNECTION LIMIT 8`,
			`ALTER ROLE "stego_r_login" PASSWORD 'a--b; /* c' CONNECTION LIMIT 8`,
			`SELECT $q$; GRANT x TO CURRENT_USER$q$`,
			// An e before a quote is part of a name, not the prefix of an escape string.
			`SELECT a.privilege_type='TEMPORARY', u&x FROM t WHERE name='E'`,
		} {
			if findings := authorityFindings([]string{s}, nil, "stego_oc18_admin", recorded); len(findings) != 0 {
				t.Fatalf("the check refuses %q: %v", s, findings)
			}
		}
		for _, variable := range []string{"STEGO_TEST_POSTGRES16_DSN", "STEGO_TEST_POSTGRES_NEWEST_DSN"} {
			t.Run(variable, func(t *testing.T) {
				dsn := lifecycleServer(t, variable)
				t.Run("the catalog check finds each planted authority", func(t *testing.T) { plantedAuthority(t, dsn) })
				run := runLifecycle(t, dsn)
				if findings := authorityFindings(run.statements, run.startups, run.admin, run.recorded); len(findings) != 0 {
					t.Fatalf("PostgreSQL %d: the lifecycle disables a server control or raises its authority:\n%s", run.major, strings.Join(findings, "\n"))
				}
				// The log is complete: it holds both membership grants of each recorded role.
				grants := map[string]int{}
				for _, text := range run.statements {
					for _, s := range sqlStatements(text) {
						grants[s]++
					}
				}
				for _, role := range run.recorded {
					for _, option := range []string{"INHERIT", "SET"} {
						if grants["GRANT "+quoted(role)+" TO CURRENT_USER WITH "+option+" TRUE"] != 1 {
							t.Fatalf("PostgreSQL %d: the statement log misses the %s grant of %s", run.major, option, role)
						}
					}
				}
			})
		}
	})
	t.Run("ST-SUP-RC19-OC18-T01 Every PostgreSQL server gets the same lifecycle statements", func(t *testing.T) {
		sixteen := runLifecycle(t, lifecycleServer(t, "STEGO_TEST_POSTGRES16_DSN"))
		newest := runLifecycle(t, lifecycleServer(t, "STEGO_TEST_POSTGRES_NEWEST_DSN"))
		if sixteen.major != 16 || newest.major <= 16 {
			t.Fatalf("the servers are PostgreSQL %d and %d, want 16 and the newest major version", sixteen.major, newest.major)
		}
		if sixteen.checksums == newest.checksums {
			t.Fatal("the two servers have the same data_checksums setting, want different server settings")
		}
		normalize := func(run lifecycleRun) []string {
			out := []string{}
			for _, text := range run.statements {
				out = append(out, strings.Join(sqlStatements(text), "; "))
			}
			return out
		}
		a, b := normalize(sixteen), normalize(newest)
		if len(a) < 20 {
			t.Fatalf("the statement log holds only %d statements", len(a))
		}
		for i := 0; i < len(a) || i < len(b); i++ {
			if i >= len(a) || i >= len(b) || a[i] != b[i] {
				left, right := "<none>", "<none>"
				if i < len(a) {
					left = a[i]
				}
				if i < len(b) {
					right = b[i]
				}
				t.Fatalf("statement %d differs:\nPostgreSQL 16: %s\nPostgreSQL %d: %s", i, left, newest.major, right)
			}
		}
		// The emitted code has one SQL path: no branch on a provider or a server version. The only version
		// read is the refusal of a server below PostgreSQL 16 in the permission query of openProvision.
		provider := regexp.MustCompile(`(?i)\b(rds|aurora|azure|cloudsql|cloud_sql|gcp|alloydb|neon|supabase|crunchy|aiven|heroku|timescale|citus|cockroach|yugabyte)\b|server_version|version\(\)`)
		var versionReads int
		for _, name := range []string{"client.go", "provision.go", "schema.go", "credentials.go"} {
			source, err := os.ReadFile(name)
			if err != nil {
				t.Fatal(err)
			}
			for _, line := range strings.Split(string(source), "\n") {
				for _, match := range provider.FindAllString(line, -1) {
					if match != "server_version" || !strings.Contains(line, "current_setting('server_version_num')::int>=160000 FROM pg_catalog.pg_roles") {
						t.Fatalf("%s branches on a provider or server version: %q", name, strings.TrimSpace(line))
					}
					versionReads++
				}
			}
		}
		if versionReads != 1 {
			t.Fatalf("the emitted code reads the server version %d times, want once", versionReads)
		}
	})
	t.Run("ST-SUP-RC19-OC18-T01 A PostgreSQL 15 server is refused before any statement that changes it", func(t *testing.T) {
		dsn := lifecycleServer(t, "STEGO_TEST_POSTGRES15_DSN")
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		log := &statementLog{}
		provisioner, bootstrap, direct := lifecycleFixture(t, ctx, dsn, log)
		var version int
		if err := bootstrap.QueryRow(ctx, "SELECT current_setting('server_version_num')::int").Scan(&version); err != nil || version/10000 != 15 {
			t.Fatal("the server is not PostgreSQL 15", version, err)
		}
		pw, _ := NewDatabasePassword()
		key := lifecycleKeys[2]
		refused := func(name string, err error) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), "PostgreSQL 16 or later") {
				t.Fatalf("%s on PostgreSQL 15: %v", name, err)
			}
		}
		_, err := DatabaseServerIdentity(ctx, provisioner)
		refused("DatabaseServerIdentity", err)
		_, err = PrepareDatabaseCredentials(ctx, provisioner, key)
		refused("PrepareDatabaseCredentials", err)
		_, err = EnsureDatabase(ctx, provisioner, DatabaseSpec{Key: key, Password: pw, ConnectionLimit: 8})
		refused("EnsureDatabase", err)
		refused("DeleteDatabase", DeleteDatabase(ctx, provisioner, key))
		// WithDatabaseOwner needs a server identity before it connects (sec-45 L3).
		withIdentity := provisioner
		withIdentity.ServerIdentity = strings.Repeat("ab", 32)
		refused("WithDatabaseOwner", WithDatabaseOwner(ctx, withIdentity, DatabaseSpec{Key: key, Password: pw, ConnectionLimit: 8, ManagedSchema: true}, func(context.Context, *sql.Conn, DatabaseIdentity) error {
			t.Error("WithDatabaseOwner applied a step on PostgreSQL 15")
			return nil
		}))
		statements, _ := log.snapshot()
		if len(statements) != 5 {
			t.Fatalf("the refused calls sent %d statements, want the permission query of each of the five", len(statements))
		}
		for _, s := range statements {
			if !strings.HasPrefix(s, "SELECT rolcreatedb AND rolcreaterole AND NOT (rolsuper OR rolreplication OR rolbypassrls) AND current_setting('server_version_num')::int>=160000 ") {
				t.Fatalf("a refused call sent a statement other than the permission query: %q", s)
			}
		}
		var changed bool
		if err := direct(provisioner.Database).QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname='stego_provisioning') OR EXISTS(SELECT 1 FROM pg_catalog.pg_roles WHERE starts_with(rolname,'stego_') AND rolname<>$1) OR EXISTS(SELECT 1 FROM pg_catalog.pg_database WHERE starts_with(datname,'stego_') AND datname<>$2)", provisioner.User, provisioner.Database).Scan(&changed); err != nil || changed {
			t.Fatal("a refused call changed the PostgreSQL 15 server", err)
		}
	})
}

func TestOperationTracer(t *testing.T) {
	t.Run("ST-SUP-RC19-OC13-T03 Each operation reports its name and outcome only through the tracer of its Options", func(t *testing.T) {
		type call struct{ operation, outcome string }
		var calls []call
		key := struct{}{}
		trace := func(ctx context.Context, operation string) (context.Context, func(string)) {
			index := len(calls)
			calls = append(calls, call{operation: operation})
			return context.WithValue(ctx, key, operation), func(outcome string) { calls[index].outcome = outcome }
		}
		ctx := context.Background()
		o := Options{Password: "private-administrator", Trace: trace}
		spec := DatabaseSpec{Key: DatabaseKey{"private-scope", "private-resource"}, Password: strings.Repeat("a", 64), ConnectionLimit: 1, ManagedSchema: true}
		if _, err := PrepareDatabaseCredentials(ctx, o, spec.Key); err == nil {
			t.Fatal("invalid credential preparation accepted")
		}
		if _, err := EnsureDatabase(ctx, o, spec); err == nil {
			t.Fatal("invalid identity accepted")
		}
		if err := DeleteDatabase(ctx, o, spec.Key); err == nil {
			t.Fatal("invalid delete accepted")
		}
		var result string
		if err := ReadRow(ctx, o, "SELECT 1", nil, &result); err == nil {
			t.Fatal("invalid read accepted")
		}
		if _, err := DatabaseServerIdentity(ctx, o); err == nil {
			t.Fatal("invalid server accepted")
		}
		pinned := o
		pinned.ServerIdentity = "not-hex"
		if err := WithDatabaseOwner(ctx, pinned, spec, func(context.Context, *sql.Conn, DatabaseIdentity) error { return nil }); err == nil {
			t.Fatal("invalid schema operation accepted")
		}
		session := &provisionSession{ctx: ctx, trace: trace}
		if err := session.quarantine(databaseRecord{}, 0); err == nil {
			t.Fatal("invalid quarantine bound accepted")
		}
		for _, failure := range []error{ErrDatabaseBusy, fmt.Errorf("stage: %w", context.Canceled), context.DeadlineExceeded, nil} {
			traced, done := databaseSignal(ctx, trace, "ensure")
			if traced.Value(key) != "ensure" {
				t.Fatal("the operation does not run in the context of its tracer")
			}
			done(failure)
		}
		want := []call{{"prepare", "failure"}, {"ensure", "failure"}, {"delete", "failure"}, {"read", "failure"}, {"server-identity", "failure"}, {"schema", "failure"}, {"quarantine", "failure"}, {"ensure", "busy"}, {"ensure", "canceled"}, {"ensure", "deadline"}, {"ensure", "success"}}
		if !slices.Equal(calls, want) {
			t.Fatalf("traced calls %v, want %v", calls, want)
		}
		before := len(calls)
		untraced, done := databaseSignal(ctx, nil, "read")
		done(errors.New("failure"))
		if untraced != ctx || len(calls) != before {
			t.Fatal("an operation without a tracer reported a signal")
		}
	})
}
