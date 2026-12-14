package storage

import (
	"context"
	"errors"
	"net"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	runtimeconn "github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNoPrivateValueLeavesTheRuntimeConnectors(t *testing.T) {
	t.Run("ST-SUP-RC01-OC13-T01 No credential reaches a log, a metric or an error of the emitted database code", testNoCredentialLeavesTheRuntimeConnectors)
}

// testNoCredentialLeavesTheRuntimeConnectors opens the pools of a generated service as it does: the configuration of
// TenantConfig given to the runtime library's connectors pgconn.Open and pgconn.OpenOwner, which open the api,
// worker, relay, audit, charge and migration pools, and pgconn.Listen, which opens the listener session (security
// review sec-46b, N1). It looks for the marker in each value that an error of the chain holds, for a password that
// the server refuses, for a password that the URL does not encode, and for a server that does not answer before the
// deadline of the caller. It checks that a closed port and a database that takes no new connection stay unavailable.
func testNoCredentialLeavesTheRuntimeConnectors(t *testing.T) {
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
			t.Fatal("PostgreSQL is required")
		}
		t.Skip("PostgreSQL is not configured")
	}
	t.Setenv("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", "1")
	target, err := url.Parse(dsn)
	if err != nil || target.User == nil {
		t.Fatal("the test server URL has no user")
	}
	refused := *target
	refused.User = url.UserPassword(target.User.Username(), privateMarker)
	connectors := map[string]func(ctx context.Context, cfg runtimeconn.Config) error{
		"pgconn.Open": func(ctx context.Context, cfg runtimeconn.Config) error {
			db, err := runtimeconn.Open(ctx, cfg)
			if err == nil {
				_ = db.Close()
			}
			return err
		},
		"pgconn.OpenOwner": func(ctx context.Context, cfg runtimeconn.Config) error {
			db, err := runtimeconn.OpenOwner(ctx, tenant.MigrationJob, cfg)
			if err == nil {
				_ = db.Close()
			}
			return err
		},
		"pgconn.Listen": func(ctx context.Context, cfg runtimeconn.Config) error {
			listener, err := runtimeconn.Listen(ctx, cfg)
			if err == nil {
				_ = listener.Close(ctx)
			}
			return err
		},
	}
	run := func(t *testing.T, name string, cfg runtimeconn.Config, timeout time.Duration) error {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), timeout)
		defer cancel()
		err := connectors[name](ctx, cfg)
		for _, fault := range privateChainFaults(err) {
			t.Errorf("%s: %s", name, fault)
		}
		return err
	}
	t.Run("a password that the server refuses", func(t *testing.T) {
		cfg, err := TenantConfig(refused.String())
		if err != nil {
			t.Fatal(err)
		}
		for name := range connectors {
			err := run(t, name, cfg, 15*time.Second)
			var answer *pgconn.PgError
			if !errors.As(err, &answer) || answer.Code != "28P01" || !strings.Contains(err.Error(), "SQLSTATE 28P01") {
				t.Errorf("%s gave %v, want the refusal of the password with SQLSTATE 28P01", name, err)
				continue
			}
			if user := target.User.Username(); strings.Contains(err.Error(), user) || strings.Contains(err.Error(), "failed to connect") {
				t.Errorf("%s: the error text names the user %s or holds the pgx text: %q", name, user, err.Error())
			}
		}
	})
	t.Run("a password with a slash that the URL does not encode", func(t *testing.T) {
		unencoded := "postgres://" + target.Host + "/" + privateMarker + "@" + target.Host + "/postgres?sslmode=disable"
		// A '/' and then a '?' in the password puts the '@' in the query (security review sec-46c, L1); so does a '@'
		// and then a '?' in the password of a URL with user info (security review sec-62, L1).
		for i, dsn := range []string{unencoded, "postgres://" + target.Host + "/" + privateMarker + "?sslmode=disable&application_name=" + privateMarker + "@" + target.Host + "/postgres",
			"postgres://app:Xy@" + privateMarker + "-k9.invalid?Qz@db.example.com/app?application_name=a&sslmode=verify-full",
			// No '/' and a '?' or a '#' before the first '@': the rest of the password is the host name (check of PR #62).
			"postgres://" + target.Host + "?password=" + privateMarker + "@" + privateMarker + "-k9.invalid?sslmode=verify-full",
			"postgres://" + target.Host + "#" + privateMarker + "@" + privateMarker + "-k9.invalid?sslmode=verify-full",
			// A '?' or a '#' before the first '@' with a '/' after the moved host, and a '?' and a '#' in a password
			// that the URL does not encode as %3F and %23 (security review sec-65, L1).
			"postgres://db.example.com?password=Ab@" + privateMarker + "-k9.invalid/Zz?sslmode=verify-full",
			"postgres://db.example.com#" + privateMarker + "@" + privateMarker + "-k9.invalid/db?sslmode=verify-full",
			"postgres://h1,h2?password=" + privateMarker + "@cret/db",
			"postgres://[::1]?password=" + privateMarker + "@cret/db",
			"postgres://db.example.com:5432?password=Ab@" + privateMarker + "-k9.invalid:99/Zz",
			"postgres://app:" + privateMarker + "?a#b@db.example.com/app?sslmode=verify-full"} {
			if _, err := TenantConfig(dsn); err == nil || strings.Contains(err.Error(), privateMarker) {
				t.Errorf("TenantConfig gave %v, want a refusal of unencoded URL %d", err, i)
			}
		}
		// The connectors also take a connection string of their own, which pgx reads with the rest of the password,
		// with the real host, as the database name.
		for name := range connectors {
			if run(t, name, runtimeconn.Config{DSN: unencoded, InsecureLoopback: true}, 15*time.Second) == nil {
				t.Errorf("%s: the server accepted the connection; the test needs a server that checks passwords", name)
			}
		}
	})
	t.Run("a server that names the database in its refusal", func(t *testing.T) {
		hba := privateServer(t, func(conn net.Conn, settings map[string]string) {
			privateRefusal(conn, "28000", "no pg_hba.conf entry for host \"127.0.0.1\", user \""+settings["user"]+"\", database \""+settings["database"]+"\", no encryption")
		})
		named := refused
		named.Host, named.Path = hba, "/"+privateMarker
		cfg, err := TenantConfig(named.String())
		if err != nil {
			t.Fatal(err)
		}
		for name := range connectors {
			var answer *pgconn.PgError
			if err := run(t, name, cfg, 15*time.Second); !errors.As(err, &answer) || answer.Code != "28000" {
				t.Errorf("%s gave %v, want the refusal with SQLSTATE 28000", name, err)
			}
		}
	})
	t.Run("a database that takes no new connection now is unavailable", func(t *testing.T) {
		// SQLSTATE 55000 at connect tells that the server is up and the database takes no new connection now, so the
		// service answers 503. The chain no longer holds the *pgconn.ConnectError that tells it, so the error of the
		// connector must keep it (security review sec-46c, L3).
		busy := refused
		busy.Host = privateServer(t, func(conn net.Conn, _ map[string]string) {
			privateRefusal(conn, "55000", "the database takes no new connection now")
		})
		cfg, err := TenantConfig(busy.String())
		if err != nil {
			t.Fatal(err)
		}
		for name := range connectors {
			var answer *pgconn.PgError
			if err := run(t, name, cfg, 15*time.Second); !errors.As(err, &answer) || answer.Code != "55000" || !tenant.Unavailable(err) {
				t.Errorf("%s gave %v, want the refusal with SQLSTATE 55000 that Unavailable reports", name, err)
			}
		}
	})
	t.Run("a server that does not answer before the deadline of the caller", func(t *testing.T) {
		silent := refused
		silent.Host = privateServer(t, func(conn net.Conn, _ map[string]string) { time.Sleep(3 * time.Second) })
		cfg, err := TenantConfig(silent.String())
		if err != nil {
			t.Fatal(err)
		}
		for name := range connectors {
			if err := run(t, name, cfg, 300*time.Millisecond); !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("%s gave %v, want the end of the deadline of the caller", name, err)
			}
		}
	})
	t.Run("a closed port is unavailable", func(t *testing.T) {
		closed := refused
		closed.Host = privateClosedPort(t)
		cfg, err := TenantConfig(closed.String())
		if err != nil {
			t.Fatal(err)
		}
		for name := range connectors {
			if err := run(t, name, cfg, 15*time.Second); err == nil || !tenant.Unavailable(err) {
				t.Errorf("%s gave %v, want an error that Unavailable reports", name, err)
			}
		}
	})
}
