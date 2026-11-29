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
	"strings"
	"testing"
	"time"

	"example.com/dbprobe/tracing"
	"github.com/jackc/pgx/v5/pgconn"
)

func TestNoPrivateValueLeavesTheDatabaseCode(t *testing.T) {
	t.Run("ST-SUP-RC01-OC13-T01 No credential reaches a log, a metric or an error of the emitted database code", testNoCredentialLeavesTheDatabaseCode)
}

// testNoCredentialLeavesTheDatabaseCode opens the pool with the marker as its password on a server that refuses it,
// runs one read with a log handler and a telemetry stand-in that record everything, and looks for the marker in each
// log record, each telemetry record, each error of the chain and each field of the driver error.
func testNoCredentialLeavesTheDatabaseCode(t *testing.T) {
	const marker = "pw-MARK-7f3"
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
	target.User = url.UserPassword(target.User.Username(), marker)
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
	var texts []string
	pool, err := OpenDatabase(target.String())
	if err != nil {
		texts = append(texts, errorTexts(err)...)
	} else {
		defer pool.Close()
		ctx, cancel := context.WithTimeout(context.WithValue(context.Background(), tracing.Key{}, "owner"), 15*time.Second)
		defer cancel()
		var one int
		err = pool.QueryRowContext(ctx, "SELECT 1").Scan(&one)
		texts = append(texts, errorTexts(err)...)
		if err == nil {
			t.Fatal("the server accepted the wrong password; the test needs a server that checks passwords")
		}
	}
	var refused *pgconn.PgError
	if !errors.As(err, &refused) || refused.Code != "28P01" {
		t.Fatalf("the open did not fail on the refused password: %v", err)
	}
	for len(tracing.Events) > 0 {
		texts = append(texts, fmt.Sprintf("%#v", <-tracing.Events))
	}
	texts = append(texts, logs.String())
	for _, text := range texts {
		if strings.Contains(text, marker) {
			t.Fatalf("the credential reached the output of the database code: %q", text)
		}
	}
}

// errorTexts gives the text of err and of each error that it wraps, with every field of a driver error.
func errorTexts(err error) []string {
	if err == nil {
		return nil
	}
	texts := []string{err.Error(), fmt.Sprintf("%+v", err)}
	var driver *pgconn.PgError
	if errors.As(err, &driver) {
		texts = append(texts, fmt.Sprintf("%#v", *driver))
	}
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
