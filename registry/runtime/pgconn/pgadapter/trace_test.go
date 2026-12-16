package pgadapter

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
)

func TestDatabaseConfigurationDoesNotReadSettingsFromCredentials(t *testing.T) {
	t.Setenv("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", "1")
	t.Setenv("PGTZ", "")
	t.Setenv("PGSERVICE", "")
	for _, dsn := range []string{
		"postgres://user:TimeZone%3DEurope%2FParis@127.0.0.1/db?sslmode=disable",
		"host=127.0.0.1 user=user password='TimeZone=Europe/Paris' dbname=db sslmode=disable",
	} {
		config, err := configureTraced(dsn)
		if err != nil || config.Password != "TimeZone=Europe/Paris" {
			t.Fatal("credential parsing changed", err)
		}
		for key := range config.RuntimeParams {
			if strings.EqualFold(key, "timezone") {
				t.Fatal("credential text changed the database timezone")
			}
		}
	}
	config, err := configureTraced("postgres://user:secret@127.0.0.1/db?sslmode=disable&TimeZone=UTC")
	if err != nil || config.RuntimeParams["TimeZone"] != "UTC" {
		t.Fatal("explicit database setting was lost", err)
	}
	if _, err := configureTraced("host='private-unclosed"); err == nil || err.Error() != "invalid database configuration" {
		t.Fatal("invalid connection settings exposed parser details")
	}
}

func TestDriverQueryLifetimeAndTransactions(t *testing.T) {
	t.Run("ST-SUP-RC01-OC14-T03 The emitted driver tracer ends a query that returns rows at the close of its rows and reports each statement", func(t *testing.T) {
		dsn := pgtest.DSN(t)
		db, err := openTraced(dsn)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey{}, "owner"), 15*time.Second)
		defer cancel()
		conn, err := db.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		require := func(call, outcome string) {
			t.Helper()
			select {
			case event := <-traceEvents:
				if event.Call != call || event.Outcome != outcome || event.Value != "owner" {
					t.Fatalf("wrong driver event: %+v", event)
				}
			case <-ctx.Done():
				t.Fatal("driver completion missing")
			}
		}
		require("connect", "success")
		rows, err := conn.QueryContext(ctx, "SELECT 1")
		if err != nil {
			t.Fatal(err)
		}
		require("prepare", "success")
		select {
		case event := <-traceEvents:
			t.Fatalf("query completed before rows closed: %+v", event)
		default:
		}
		rows.Close()
		require("query", "success")
		tx, err := conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		if _, err = tx.ExecContext(ctx, "CREATE TEMP TABLE private_probe (value text UNIQUE)"); err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		if _, err = conn.ExecContext(ctx, "INSERT INTO private_probe VALUES ('private-value')"); err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		if _, err = conn.ExecContext(ctx, "INSERT INTO private_probe VALUES ('private-value')"); err == nil {
			t.Fatal("constraint failure missing")
		}
		require("query", "failure")
		tx, err = conn.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		if err = tx.Rollback(); err != nil {
			t.Fatal(err)
		}
		require("query", "success")
		short, stop := context.WithTimeout(ctx, 40*time.Millisecond)
		_, err = conn.ExecContext(short, "SELECT pg_sleep(2)")
		stop()
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("deadline changed: %v", err)
		}
		require("query", "deadline")
	})
}

func TestDriverNativeOperations(t *testing.T) {
	dsn := pgtest.DSN(t)
	config, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	config.Tracer = tracer{trace: traceDatabase}
	ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), traceKey{}, "owner"), 10*time.Second)
	defer cancel()
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err = conn.Prepare(ctx, "private-statement", "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.Exec(ctx, "CREATE TEMP TABLE private_copy (value text)"); err != nil {
		t.Fatal(err)
	}
	if _, err = conn.CopyFrom(ctx, pgx.Identifier{"private_copy"}, []string{"value"}, pgx.CopyFromRows([][]any{{"private-copy-value"}})); err != nil {
		t.Fatal(err)
	}
	batch := &pgx.Batch{}
	batch.Queue("SELECT 1")
	if err = conn.SendBatch(ctx, batch).Close(); err != nil {
		t.Fatal(err)
	}
	found := map[string]bool{}
	for len(traceEvents) > 0 {
		event := <-traceEvents
		if event.Outcome != "success" || event.Value != "owner" {
			t.Fatal("native call lost its context or result")
		}
		found[event.Call] = true
	}
	for _, name := range []string{"connect", "prepare", "query", "copy", "batch"} {
		if !found[name] {
			t.Fatal("native call missing", name)
		}
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := conn.Exec(canceled, "SELECT 1"); !errors.Is(err, context.Canceled) {
		t.Fatal("caller cancellation changed", err)
	}
	select {
	case event := <-traceEvents:
		if event.Call != "query" || event.Outcome != "canceled" || event.Value != "owner" {
			t.Fatal("canceled query lost its result or context")
		}
	case <-ctx.Done():
		t.Fatal("canceled query completion missing")
	}
}

// The tests of this package moved from the code that the postgres-adapter generator emitted (ST-STD-RUNTIME-R05,
// 01a27760-0cb1), where they ran in a module whose telemetry runtime was a stand-in that records each call. Here the
// stand-in is traceDatabase, the Trace of the Options of a traced service, and the local PostgreSQL server comes from
// pgtest. The server of the test listens on a loopback address with no TLS, so the tests run in the loopback test
// mode of STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK unless a test sets it.

func TestMain(m *testing.M) {
	if _, set := os.LookupEnv("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK"); !set {
		os.Setenv("STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK", "1")
	}
	os.Exit(pgtest.Main(m))
}

// traceKey is the context key whose value a record of the stand-in keeps, so a test sees that a call kept the
// context of its caller.
type traceKey struct{}

// traceRecord is one call that the opener reports, with the time from its start to its completion.
type traceRecord struct {
	Call, Outcome string
	Value         any
	Start, End    time.Time
}

// traceEvents holds the records of the calls whose context holds a traceKey.
var traceEvents = make(chan traceRecord, 128)

// traceDatabase is the stand-in of tracing.TraceDatabase: it records each call whose context holds a traceKey, once.
func traceDatabase(ctx context.Context, call string) (context.Context, func(string)) {
	if ctx.Value(traceKey{}) == nil {
		return ctx, func(string) {}
	}
	var once sync.Once
	start := time.Now()
	return ctx, func(outcome string) {
		once.Do(func() { traceEvents <- traceRecord{call, outcome, ctx.Value(traceKey{}), start, time.Now()} })
	}
}

// traced is the Options of a traced service.
var traced = Options{Trace: traceDatabase}

// openTraced opens the pool of a traced service, as OpenDatabase of the emitted code did.
func openTraced(dsn string) (*sql.DB, error) { return Open(dsn, traced) }

// configureTraced gives the configuration of a traced service, as databaseConfiguration of the emitted code did.
func configureTraced(dsn string) (*pgx.ConnConfig, error) { return Configuration(dsn, traced) }
