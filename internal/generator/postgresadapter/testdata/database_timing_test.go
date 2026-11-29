package storage

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"example.com/dbprobe/tracing"
)

func TestPoolWaitAndDriverTimeAreApart(t *testing.T) {
	t.Run("ST-SUP-RC01-OC14-T01 The pool wait of an operation is a duration apart from its driver time", testPoolWaitApartFromDriverTime)
	t.Run("ST-SUP-RC01-OC14-T02 The driver time of an operation is a duration apart from its pool wait", testDriverTimeApartFromPoolWait)
}

// timedPool opens the pool with an open limit of 1 and empties the telemetry stand-in.
func timedPool(t *testing.T) (*sql.DB, context.Context, func() time.Duration, func() []tracing.Record) {
	t.Helper()
	clearPoolSettings(t)
	t.Setenv(poolVariables[0], "1")
	t.Setenv(poolVariables[1], "1")
	pool, err := OpenDatabase(poolTestDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pool.Close() })
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	t.Cleanup(cancel)
	if err := pool.PingContext(ctx); err != nil {
		t.Fatal(err)
	}
	for len(tracing.Events) > 0 {
		<-tracing.Events
	}
	wait := func() time.Duration { return pool.Stats().WaitDuration }
	records := func() []tracing.Record {
		var got []tracing.Record
		for len(tracing.Events) > 0 {
			got = append(got, <-tracing.Events)
		}
		return got
	}
	return pool, ctx, wait, records
}

func testPoolWaitApartFromDriverTime(t *testing.T) {
	pool, ctx, wait, records := timedPool(t)
	holder, err := pool.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := holder.ExecContext(ctx, "SELECT 1"); err != nil {
		t.Fatal(err)
	}
	released := make(chan error, 1)
	go func() {
		time.Sleep(300 * time.Millisecond)
		released <- holder.Commit()
	}()
	before := wait()
	traced := context.WithValue(ctx, tracing.Key{}, "second")
	var one int
	if err := pool.QueryRowContext(traced, "SELECT 1").Scan(&one); err != nil {
		t.Fatal(err)
	}
	if err := <-released; err != nil {
		t.Fatal(err)
	}
	waited := wait() - before
	var driver []time.Duration
	for _, record := range records() {
		if record.Value == "second" && record.Call == "query" {
			driver = append(driver, record.End.Sub(record.Start))
		}
	}
	if waited < 250*time.Millisecond {
		t.Fatalf("pool wait of the second operation is %v, want at least 250ms", waited)
	}
	if len(driver) != 1 {
		t.Fatalf("the second operation has %d driver durations, want 1", len(driver))
	}
	if driver[0] >= 100*time.Millisecond {
		t.Fatalf("driver duration of the second operation is %v, want below 100ms: it holds the pool wait", driver[0])
	}
}

func testDriverTimeApartFromPoolWait(t *testing.T) {
	pool, ctx, wait, records := timedPool(t)
	before := wait()
	traced := context.WithValue(ctx, tracing.Key{}, "sleep")
	tx, err := pool.BeginTx(traced, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.ExecContext(traced, "SELECT pg_sleep(0.3)"); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	waited := wait() - before
	var longest time.Duration
	for _, record := range records() {
		if record.Value == "sleep" && record.Call == "query" && record.End.Sub(record.Start) > longest {
			longest = record.End.Sub(record.Start)
		}
	}
	if longest < 250*time.Millisecond {
		t.Fatalf("driver duration of the operation is %v, want at least 250ms", longest)
	}
	if waited >= 50*time.Millisecond {
		t.Fatalf("pool wait of the operation is %v, want below 50ms", waited)
	}
}
