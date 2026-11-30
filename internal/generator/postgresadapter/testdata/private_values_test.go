package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"example.com/dbprobe/tracing"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNoPrivateValueLeavesTheDatabaseCode(t *testing.T) {
	t.Run("ST-SUP-RC01-OC13-T01 No credential reaches a log, a metric or an error of the emitted database code", testNoCredentialLeavesTheDatabaseCode)
}

// unencodedURL is the fixed error of a connection URL with a character that it does not encode.
const unencodedURL = "invalid database configuration: the connection URL holds a character that it does not encode"

// testNoCredentialLeavesTheDatabaseCode opens the pool with the marker in its password, runs one read with a log
// handler and a telemetry stand-in that record everything, and looks for the marker in each log record, each
// telemetry record and each value that an error of the chain holds. It does this for a password that the server
// refuses, for a password that the URL does not encode, for a connection string that does not parse, for a server
// that names the database in its refusal, for a closed port and for a server that does not answer in time.
func testNoCredentialLeavesTheDatabaseCode(t *testing.T) {
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
			t.Fatal("PostgreSQL is required")
		}
		t.Skip("PostgreSQL is not configured")
	}
	target, err := url.Parse(dsn)
	if err != nil || target.User == nil {
		t.Fatal("the test server URL has no user")
	}
	refused := *target
	refused.User = url.UserPassword(target.User.Username(), privateMarker)
	t.Run("a password that the server refuses", func(t *testing.T) {
		err := privateValueRun(t, refused.String(), 15*time.Second)
		var answer *pgconn.PgError
		if !errors.As(err, &answer) || answer.Code != "28P01" {
			t.Fatalf("the open did not fail on the refused password: %v", err)
		}
		// The text of the error names neither the user nor the database, which a password that the URL does not
		// encode can fill (the next case).
		if user := target.User.Username(); strings.Contains(err.Error(), user) {
			t.Errorf("the error text names the user %s: %q", user, err.Error())
		}
	})
	t.Run("a password with a slash or an @ that the URL does not encode", func(t *testing.T) {
		// pgx ends the user info at the first '@' before the first '/'. With a '/' in the password it reads the user
		// and the start of the password as the host and its port, and the rest of the password, with the real host,
		// as the database name. With a '@' in the password it reads the rest of the password as the host name, which
		// a DNS query sends to the resolver (security review sec-46b, N2). The URL is refused before any lookup.
		for _, unencoded := range []string{
			"postgres://" + target.Host + "/" + privateMarker + "@" + target.Host + "/postgres?sslmode=disable",
			"postgres://postgres:x@" + privateMarker + "@" + target.Host + "/postgres?sslmode=disable",
			"postgres://postgres:x@" + privateMarker + "/y@" + target.Host + "/postgres?sslmode=disable",
			// A '/' and then a '?' in the password: with no user info, the '?' starts the query, which holds the '@'
			// (security review sec-46c, L1).
			"postgres://" + target.Host + "/" + privateMarker + "?sslmode=disable&application_name=" + privateMarker + "@" + target.Host + "/postgres",
			// A '@' and then a '?' in the password of a URL with user info: pgx reads the rest of the password as the
			// host name, and the '@' after it is in the query (security review sec-62, L1).
			"postgres://app:Xy@" + privateMarker + "-k9.invalid?Qz@db.example.com/app?application_name=a&sslmode=verify-full",
			// A '?' or a '#' before the first '@': pgx reads the password of the query or the fragment as user info
			// and the rest of it as the host name, with no '/' (check of PR #62) and with a '/' after the moved host
			// (security review sec-65, L1).
			"postgres://" + target.Host + "?password=" + privateMarker + "@" + privateMarker + "-k9.invalid?sslmode=verify-full",
			"postgres://" + target.Host + "#" + privateMarker + "@" + privateMarker + "-k9.invalid?sslmode=verify-full",
			"postgres://db.example.com?password=Ab@" + privateMarker + "-k9.invalid/Zz?sslmode=verify-full",
			"postgres://db.example.com#" + privateMarker + "@" + privateMarker + "-k9.invalid/db?sslmode=verify-full",
			"postgres://h1,h2?password=" + privateMarker + "@cret/db",
			"postgres://[::1]?password=" + privateMarker + "@cret/db",
			"postgres://db.example.com:5432?password=Ab@" + privateMarker + "-k9.invalid:99/Zz",
			// A '?' and a '#' in the password of a URL with user info and a path: pgx keeps them in the password, but
			// the URL must encode them as %3F and %23 (ST-SUP-RC01-OC01-T02; security review sec-65, L1).
			"postgres://" + target.User.Username() + ":" + privateMarker + "?a#b@" + target.Host + target.Path + "?" + target.RawQuery,
		} {
			err := privateValueRun(t, unencoded, 15*time.Second)
			if err == nil || err.Error() != unencodedURL {
				t.Errorf("the open gave %v, want the fixed error %s", err, unencodedURL)
			}
		}
		// The same characters encoded, and an encoded '@' (%40) in the query, are a valid URL.
		encoded := *target
		encoded.User = url.UserPassword(target.User.Username(), privateMarker+"/@?a#b")
		encoded.RawQuery = strings.TrimPrefix(encoded.RawQuery+"&application_name=a%40b", "&")
		if err := privateValueRun(t, encoded.String(), 15*time.Second); err == nil || err.Error() != "database connection failed: SQLSTATE 28P01" {
			t.Errorf("the open with the encoded password gave %v, want the refusal of the password", err)
		}
	})
	t.Run("a connection string that does not parse", func(t *testing.T) {
		query := refused.Query()
		query.Set("connect_timeout", "abc")
		malformed := refused
		malformed.RawQuery = query.Encode()
		err := privateValueRun(t, malformed.String(), 15*time.Second)
		if err == nil || err.Error() != "invalid database configuration" {
			t.Fatalf("the open gave %v, want the fixed error invalid database configuration", err)
		}
	})
	t.Run("a server that names the database in its refusal", func(t *testing.T) {
		// A server whose pg_hba.conf names its databases refuses another database with SQLSTATE 28000 and a message
		// that names the user and the database (security review sec-46b, N2). The stand-in answers so; the real server
		// refuses a database that it does not have with 3D000 and a message that names it, or with 28000 when its
		// pg_hba.conf names its databases (security review sec-46c, L2). The database name stands for a password that
		// the URL moved there.
		hba := privateServer(t, func(conn net.Conn, settings map[string]string) {
			privateRefusal(conn, "28000", fmt.Sprintf("no pg_hba.conf entry for host \"127.0.0.1\", user %q, database %q, no encryption", settings["user"], settings["database"]))
		})
		for address, codes := range map[string][]string{hba: {"28000"}, target.Host: {"3D000", "28000"}} {
			named := *target
			named.Host, named.Path = address, "/"+privateMarker
			err := privateValueRun(t, named.String(), 15*time.Second)
			var answer *pgconn.PgError
			if !errors.As(err, &answer) || !slices.Contains(codes, answer.Code) || err.Error() != "database connection failed: SQLSTATE "+answer.Code {
				t.Errorf("the open gave %v, want the refusal with SQLSTATE %s", err, strings.Join(codes, " or "))
			}
		}
	})
	t.Run("a closed port", func(t *testing.T) {
		// No server answers, so the chain holds no PgError; the error still holds no pgx error and no text of it.
		closed := *target
		closed.Host = privateClosedPort(t)
		err := privateValueRun(t, closed.String(), 15*time.Second)
		if err == nil || err.Error() != "database connection failed" {
			t.Fatalf("the open gave %v, want the fixed error database connection failed", err)
		}
	})
	t.Run("a server that does not answer before the deadline of the caller", func(t *testing.T) {
		silent := *target
		silent.Host = privateServer(t, func(conn net.Conn, _ map[string]string) { time.Sleep(3 * time.Second) })
		err := privateValueRun(t, silent.String(), 300*time.Millisecond)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("the open gave %v, want the end of the deadline of the caller", err)
		}
	})
}

// privateValueRun opens the pool for dsn and runs one read within timeout, and fails the test when the marker
// reaches a log record, a telemetry record or a value that an error of the chain holds, or when the chain holds a
// pgx error that keeps the connection settings. It gives the error of the open or of the read.
func privateValueRun(t *testing.T, dsn string, timeout time.Duration) error {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug, AddSource: true})))
	defer slog.SetDefault(previous)
	defer log.SetOutput(os.Stderr)
	log.SetOutput(&logs)
	for len(tracing.Events) > 0 {
		<-tracing.Events
	}
	clearPoolSettings(t)
	pool, err := OpenDatabase(dsn)
	if err == nil {
		defer pool.Close()
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), tracing.Key{}, "owner"), timeout)
		defer cancel()
		var one int
		err = pool.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	}
	var events []string
	for len(tracing.Events) > 0 {
		events = append(events, fmt.Sprintf("%#v", <-tracing.Events))
	}
	for _, fault := range privateChainFaults(err, append(events, logs.String())...) {
		t.Error(fault)
	}
	return err
}
