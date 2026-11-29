package storage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"log/slog"
	"net/url"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"example.com/dbprobe/tracing"
	"github.com/jackc/pgx/v5/pgconn"
)

const privateMarker = "pw-MARK-7f3"

func TestNoPrivateValueLeavesTheDatabaseCode(t *testing.T) {
	t.Run("ST-SUP-RC01-OC13-T01 No credential reaches a log, a metric or an error of the emitted database code", testNoCredentialLeavesTheDatabaseCode)
}

// testNoCredentialLeavesTheDatabaseCode opens the pool with the marker in its password, runs one read with a log
// handler and a telemetry stand-in that record everything, and looks for the marker in each log record, each
// telemetry record and each value that an error of the chain holds. It does this for a password that the server
// refuses, for a password that the URL does not encode, and for a connection string that does not parse.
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
		err := privateValueRun(t, refused.String())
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
	t.Run("a password with a slash that the URL does not encode", func(t *testing.T) {
		// url.Parse reads the user and the start of the password as the host and its port, and the rest of the
		// password, with the real host, as the database name.
		unencoded := "postgres://" + target.Host + "/" + privateMarker + "@" + target.Host + "/postgres?sslmode=disable"
		if privateValueRun(t, unencoded) == nil {
			t.Fatal("the server accepted the connection; the test needs a server that checks passwords")
		}
	})
	t.Run("a connection string that does not parse", func(t *testing.T) {
		query := refused.Query()
		query.Set("connect_timeout", "abc")
		malformed := refused
		malformed.RawQuery = query.Encode()
		err := privateValueRun(t, malformed.String())
		if err == nil || err.Error() != "invalid database configuration" {
			t.Fatalf("the open gave %v, want the fixed error invalid database configuration", err)
		}
	})
}

// privateValueRun opens the pool for dsn and runs one read, and fails the test when the marker reaches a log record,
// a telemetry record or a value that an error of the chain holds, or when the chain holds a pgx error that keeps
// the connection settings. It gives the error of the open or of the read.
func privateValueRun(t *testing.T, dsn string) error {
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
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), tracing.Key{}, "owner"), 15*time.Second)
		defer cancel()
		var one int
		err = pool.QueryRowContext(ctx, "SELECT 1").Scan(&one)
	}
	var connect *pgconn.ConnectError
	if errors.As(err, &connect) {
		t.Errorf("the error chain holds a *pgconn.ConnectError, whose Config holds the password: %T", err)
	}
	var parse *pgconn.ParseConfigError
	if errors.As(err, &parse) {
		t.Errorf("the error chain holds a *pgconn.ParseConfigError, whose ConnString holds the password: %T", err)
	}
	texts := errorTexts(err)
	for len(tracing.Events) > 0 {
		texts = append(texts, fmt.Sprintf("%#v", <-tracing.Events))
	}
	texts = append(texts, logs.String())
	for _, text := range texts {
		if strings.Contains(text, privateMarker) {
			t.Errorf("the credential reached the output of the database code: %q", strings.ReplaceAll(text, privateMarker, "<marker>"))
		}
	}
	return err
}

// errorTexts gives the text of err and of each error that it wraps, with each string that their fields hold,
// exported or not.
func errorTexts(err error) []string {
	if err == nil {
		return nil
	}
	texts := []string{err.Error(), fmt.Sprintf("%+v", err)}
	texts = append(texts, valueStrings(reflect.ValueOf(err), map[uintptr]bool{}, 0)...)
	switch wrapped := err.(type) {
	case interface{ Unwrap() error }:
		texts = append(texts, errorTexts(wrapped.Unwrap())...)
	case interface{ Unwrap() []error }:
		for _, inner := range wrapped.Unwrap() {
			texts = append(texts, errorTexts(inner)...)
		}
	}
	return texts
}

// valueStrings gives each string that v holds, through pointers, interfaces, structs, slices and maps, to a depth
// of 8. It reads fields that are not exported too, and visits each pointer once.
func valueStrings(v reflect.Value, seen map[uintptr]bool, depth int) []string {
	if !v.IsValid() || depth > 8 {
		return nil
	}
	switch v.Kind() {
	case reflect.String:
		return []string{v.String()}
	case reflect.Pointer:
		if v.IsNil() || seen[v.Pointer()] {
			return nil
		}
		seen[v.Pointer()] = true
		return valueStrings(v.Elem(), seen, depth+1)
	case reflect.Interface:
		return valueStrings(v.Elem(), seen, depth+1)
	case reflect.Struct:
		var texts []string
		for i := range v.NumField() {
			texts = append(texts, valueStrings(v.Field(i), seen, depth+1)...)
		}
		return texts
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return []string{string(v.Bytes())}
		}
		var texts []string
		for i := range v.Len() {
			texts = append(texts, valueStrings(v.Index(i), seen, depth+1)...)
		}
		return texts
	case reflect.Map:
		var texts []string
		for _, key := range v.MapKeys() {
			texts = append(texts, valueStrings(key, seen, depth+1)...)
			texts = append(texts, valueStrings(v.MapIndex(key), seen, depth+1)...)
		}
		return texts
	}
	return nil
}
