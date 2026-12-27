package outbox

import (
	"context"
	"database/sql"
	"errors"
	"reflect"
	"strings"
	"sync"
	"testing"

	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/noop"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

// drainLogger keeps the lines of worker.retiring and outbox.stranded.
type drainLogger struct {
	noop.Logger
	mu    sync.Mutex
	lines []string
}

func (l *drainLogger) Emit(_ context.Context, r otellog.Record) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if r.EventName() == RetiringEvent || r.EventName() == StrandedEvent {
		l.lines = append(l.lines, r.SeverityText()+" "+r.EventName()+": "+r.Body().AsString())
	}
}

// drainLogs gives its one logger for every name.
type drainLogs struct {
	noop.LoggerProvider
	logger *drainLogger
}

func (p drainLogs) Logger(string, ...otellog.LoggerOption) otellog.Logger { return p.logger }

func (l *drainLogger) take() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	lines := l.lines
	l.lines = nil
	return lines
}

// asOwner runs f in a transaction of the owner of the queue table of the test database of db, as the migration job.
func asOwner(t testing.TB, db *sql.DB, f func(ctx context.Context, tx *sql.Tx, owner, relay string) error) error {
	t.Helper()
	ctx := context.Background()
	tx, err := admin(t, db).BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	var owner string
	if err := tx.QueryRowContext(ctx, `SELECT current_user`).Scan(&owner); err != nil {
		t.Fatal(err)
	}
	if err := f(ctx, tx, owner, relayRole(t, db)); err != nil {
		return err
	}
	return tx.Commit()
}

// release is one migration job of a release with the destinations declared: the check and then the record.
func release(t testing.TB, db *sql.DB, retired []string, declared ...Declared) error {
	t.Helper()
	return asOwner(t, db, func(ctx context.Context, tx *sql.Tx, owner, relay string) error {
		if err := CheckRemoved(ctx, tx, owner, relay, declared, retired); err != nil {
			return err
		}
		return Record(ctx, tx, owner, relay, declared)
	})
}

func mustRelease(t testing.TB, db *sql.DB, declared ...Declared) {
	t.Helper()
	if err := release(t, db, nil, declared...); err != nil {
		t.Fatal(err)
	}
}

func park(t testing.TB, db *sql.DB, keys ...string) {
	t.Helper()
	for _, key := range keys {
		if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'parked', parked_from = 'dispatching', parked_at = now(),
			failure_code = 'delivery-refused' WHERE resource_key = $1`, key); err != nil {
			t.Fatal(err)
		}
	}
}

func finish(t testing.TB, db *sql.DB, where string) {
	t.Helper()
	if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = 'done', done_at = now(), parked_from = NULL, parked_at = NULL WHERE ` + where); err != nil {
		t.Fatal(err)
	}
}

func TestDrain(t *testing.T) {
	authz := Declared{Destination: "authz", Runtime: true}
	sending := Declared{Destination: "send-emails.placed", Worker: "send-emails", Senders: map[string]string{"place-order": "order_place"}}
	retiring := Declared{Destination: "send-emails.placed", Worker: "send-emails"}

	t.Run("ST-SUP-RP01-LC42-T01 A job goes in two releases, and a release that takes it out while messages are open is stopped", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		mustRelease(t, db, authz, sending)
		enqueue(t, db, q, message(sending.Destination, "one"), message(sending.Destination, "two"), message(sending.Destination, "three"),
			message(sending.Destination, "failed"), message("authz", "document:1"))
		park(t, db, "failed")

		// The release that takes the job out at once.
		refused := func(want ...string) {
			t.Helper()
			err := release(t, db, nil, authz)
			var stop *NotDrainedError
			if !errors.As(err, &stop) || stop.FaultObject() != "send-emails" {
				t.Fatalf("the release was not refused for the job: %v", err)
			}
			for _, w := range want {
				if !strings.Contains(stop.Refusal(), w) {
					t.Fatalf("the refusal %q does not hold %q", stop.Refusal(), w)
				}
			}
			if strings.Contains(stop.Refusal(), "tenant-a") {
				t.Fatalf("the refusal names a tenant: %s", stop.Refusal())
			}
		}
		refused("still sends to it", "takes its senders out first")
		mustRelease(t, db, authz, retiring)
		refused("3 waiting, 1 failed", "Run this job again when nothing waits")
		finish(t, db, "resource_key IN ('one', 'two', 'three')")
		refused("0 waiting, 1 failed", "Send the failed ones again or drop them, all at once with POST /stego/retiring/send-emails.placed:resolve")
		if n := count(t, db, `SELECT count(*) FROM stego_outbox.destinations`); n != 2 {
			t.Fatalf("a refused release changed the record: %d rows", n)
		}
		finish(t, db, "resource_key = 'failed'")
		mustRelease(t, db, authz)
		if n := count(t, db, `SELECT count(*) FROM stego_outbox.destinations WHERE destination = $1 AND declared`, sending.Destination); n != 0 {
			t.Fatal("the record still names the removed job as one of the release")
		}
		if all, err := q.Backlog(context.Background(), nil); err != nil || len(all) != 1 || all[0].Destination != "authz" {
			t.Fatalf("the backlog after the removal is %+v, %v", all, err)
		}

		// A message that an old pod sent too late holds no release back, and the release that brings the job back works
		// it off with the permission of its sender.
		enqueue(t, db, q, message(sending.Destination, "late"))
		mustRelease(t, db, authz)
		if all, err := q.Backlog(context.Background(), nil); err != nil || len(all) != 2 || all[1].State != BacklogUnknown || all[1].Worker != "send-emails" || all[1].Waiting != 1 {
			t.Fatalf("the backlog with a late message is %+v, %v", all, err)
		}
		mustRelease(t, db, authz, retiring)
		if senders, err := q.Senders(context.Background()); err != nil || senders[sending.Destination]["place-order"] != "order_place" {
			t.Fatalf("the senders after the return of the job are %v, %v", senders, err)
		}
		if err := release(t, db, nil, authz); err == nil {
			t.Fatal("the job that came back went with its late message open")
		}
	})

	t.Run("ST-SUP-RP01-LC42-T02 A database of an earlier runtime has no record, and its open messages still stop the release", func(t *testing.T) {
		db, _ := testDatabase(t)
		if _, err := admin(t, db).Exec("DROP SCHEMA stego_outbox CASCADE"); err != nil {
			t.Fatal(err)
		}
		if err := asOwner(t, db, func(ctx context.Context, tx *sql.Tx, owner, relay string) error {
			return CheckRemoved(ctx, tx, owner, relay, nil, nil)
		}); err != nil {
			t.Fatalf("a new database: %v", err)
		}
		migrateOlder(t, db)
		q := newQueue(t, db, nil)
		enqueue(t, db, q, message(sending.Destination, "one"))
		check := func() error {
			return asOwner(t, db, func(ctx context.Context, tx *sql.Tx, owner, relay string) error {
				return CheckRemoved(ctx, tx, owner, relay, []Declared{authz}, nil)
			})
		}
		var stop *NotDrainedError
		if err := check(); !errors.As(err, &stop) || !strings.Contains(stop.Refusal(), "1 waiting") {
			t.Fatalf("the open message did not stop the release: %v", err)
		}
		finish(t, db, "true")
		if err := check(); err != nil {
			t.Fatal(err)
		}
		// The first record of a destination that lost its senders in the same release: its messages show that it had some.
		migrate(t, db)
		mustRelease(t, db, retiring)
		if all, err := q.Backlog(context.Background(), nil); err != nil || len(all) != 1 || all[0].State != BacklogRetiring {
			t.Fatalf("the backlog is %+v, %v", all, err)
		}
		checkManifest(t, db)
	})

	t.Run("ST-SUP-RP01-LC42-T03 The messages of a retired tenant stay, are counted apart and hold nothing back", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		mustRelease(t, db, sending)
		enqueueAs(t, db, q, "tenant-gone", message(sending.Destination, "one"), message(sending.Destination, "two"))
		mustRelease(t, db, retiring)
		all, err := q.Backlog(context.Background(), []string{"tenant-gone"})
		if err != nil || len(all) != 1 || all[0].Waiting != 0 || all[0].Retired != 2 || all[0].Oldest != 0 || !all[0].Empty() {
			t.Fatalf("the backlog is %+v, %v", all, err)
		}
		if err := release(t, db, nil); err == nil {
			t.Fatal("the messages of an active tenant did not stop the release")
		}
		if err := release(t, db, []string{"tenant-gone"}); err != nil {
			t.Fatal(err)
		}
		if n := count(t, db, `SELECT count(*) FROM stego_outbox.messages WHERE state = 'pending'`); n != 2 {
			t.Fatalf("%d messages of the retired tenant are left", n)
		}
	})

	t.Run("ST-SUP-RP01-LC42-T04 The record keeps the former senders with their permissions until the job goes", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		want := func(senders map[string]string) {
			t.Helper()
			all, err := q.Senders(context.Background())
			if err != nil || !reflect.DeepEqual(all[sending.Destination], senders) {
				t.Fatalf("the senders are %v, %v; want %v", all, err, senders)
			}
		}
		mustRelease(t, db, sending)
		want(map[string]string{"place-order": "order_place"})
		mustRelease(t, db, Declared{Destination: sending.Destination, Worker: "send-emails", Senders: map[string]string{"import": "order_import"}})
		want(map[string]string{"place-order": "order_place", "import": "order_import"})
		mustRelease(t, db, retiring)
		want(map[string]string{"place-order": "order_place", "import": "order_import"})
		if _, err := db.Exec(`UPDATE stego_outbox.destinations SET sends = true`); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the worker role changed the record: %v", err)
		}
		if _, err := requestPool(t, db).Exec(`SELECT * FROM stego_outbox.destinations`); err == nil || !strings.Contains(err.Error(), "permission denied") {
			t.Fatalf("the runtime role read the record: %v", err)
		}
	})

	t.Run("ST-SUP-RP01-LC42-T05 The worker logs when a job can go, and the gauge outbox.open gives its counts", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		later := Declared{Destination: "archive", Worker: "archive"}
		mustRelease(t, db, sending, later)
		enqueue(t, db, q, message(sending.Destination, "one"), message(sending.Destination, "failed"), message("lost", "one"))
		park(t, db, "failed")
		reader, meter := metricReader()
		logger := &drainLogger{}
		w := newWorker(t, q, func(c *WorkerConfig) {
			c.Meter, c.Logger = meter, drainLogs{logger: logger}
			c.Retired = func(context.Context) ([]string, error) { return nil, nil }
		})
		for _, name := range []string{sending.Destination, "archive", "idle"} {
			register(t, w, Destination{Name: name, Idempotent: true, Handler: func(context.Context, *sql.Tx, Delivery) error { return nil }})
		}
		log := func(want ...string) {
			t.Helper()
			if err := w.logDrain(context.Background()); err != nil {
				t.Fatal(err)
			}
			if got := logger.take(); !reflect.DeepEqual(got, want) {
				t.Fatalf("the lines are %q, want %q", got, want)
			}
		}
		lost := "WARN outbox.stranded: lost has messages that no release here delivers: 1 waiting, 0 failed. Deploy the last release that has its job"
		log(lost)
		log()
		mustRelease(t, db, retiring, later)
		notReady := "INFO worker.retiring: send-emails is retiring: 1 waiting, 1 failed. Not ready to remove"
		log(notReady)
		log(notReady)
		got := map[string]int64{}
		for _, m := range collect(t, reader, "outbox.open") {
			for _, p := range m.Data.(metricdata.Gauge[int64]).DataPoints {
				destination, _ := p.Attributes.Value("destination")
				state, _ := p.Attributes.Value("state")
				got[destination.AsString()+" "+state.AsString()] = p.Value
			}
		}
		if want := map[string]int64{"archive waiting": 0, "archive failed": 0, "idle waiting": 0, "idle failed": 0, "lost waiting": 1, "lost failed": 0,
			"send-emails.placed waiting": 1, "send-emails.placed failed": 1}; !reflect.DeepEqual(got, want) {
			t.Fatalf("outbox.open gives %v, want %v", got, want)
		}
		finish(t, db, "true")
		ready := "INFO worker.retiring: send-emails is retiring: 0 waiting, 0 failed. Ready to remove"
		log(ready)
		log()
		// The line comes again after an hour.
		w.drainLines[sending.Destination] = drainLine{text: w.drainLines[sending.Destination].text, at: w.now().Add(-drainLogEvery)}
		log(ready)
	})
}
