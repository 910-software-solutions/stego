package outbox

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// The behaviour that ST-STD-TXN-R14 (rows are owned by the lock that claimed them) asks of the outbox runtime, on
// one database of the local PostgreSQL server. The scan of ST-STD-TXN-R14-T01 holds the text of every claim of the
// runtime library and of the generators; this test holds what the text cannot show.

// advisoryLocks counts the advisory locks that any session of the database of db holds.
func advisoryLocks(t *testing.T, db *sql.DB) int {
	t.Helper()
	return count(t, db, `SELECT count(*) FROM pg_catalog.pg_locks l JOIN pg_catalog.pg_database d ON d.oid = l.database
		WHERE l.locktype = 'advisory' AND d.datname = pg_catalog.current_database()`)
}

func TestStoreStandardOutbox(t *testing.T) {
	t.Run("ST-STD-TXN-R14-T03 A claim skips a locked row without a wait, an unknown outcome is parked or reconciled and never sent again blindly, and no session lock is held", func(t *testing.T) {
		db, _ := testDatabase(t)
		clock := newClock()
		q := newQueue(t, db, clock)
		ctx := context.Background()

		// Part 1: a claim takes rows with FOR UPDATE SKIP LOCKED. A message whose row another session holds is
		// skipped at once, the claim takes the next one, and once the lock ends the skipped message is claimed.
		held, free := message("records", "record:held"), message("records", "record:free")
		enqueue(t, db, q, held, free)
		lockTx, err := admin(t, db).BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = lockTx.Rollback() }()
		var locked string
		if err := lockTx.QueryRowContext(ctx, "SELECT id::text FROM stego_outbox.messages WHERE id = $1 FOR UPDATE", held.ID).Scan(&locked); err != nil {
			t.Fatal(err)
		}
		claimCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
		start := time.Now()
		claimed, err := q.Claim(claimCtx, 10, time.Minute)
		cancel()
		if err != nil {
			t.Fatalf("the claim beside a locked row failed after %s: %v, want it to skip the row at once", time.Since(start), err)
		}
		if len(claimed) != 1 || claimed[0].ID != free.ID {
			t.Fatalf("the claim beside a locked row took %d messages, want only %s", len(claimed), free.ID)
		}
		if err := lockTx.Rollback(); err != nil {
			t.Fatal(err)
		}
		claimed, err = q.Claim(ctx, 10, time.Minute)
		if err != nil || len(claimed) != 1 || claimed[0].ID != held.ID {
			t.Fatalf("the claim after the lock ended took %d messages (%v), want %s", len(claimed), err, held.ID)
		}
		if n := advisoryLocks(t, db); n != 0 {
			t.Fatalf("%d advisory locks are held after the claims ended, want none: a lock that outlives its transaction is a session lock", n)
		}

		// Part 2, on a database of its own: the relay can crash after it acts and before it records the fact. Each
		// attempt below ends with its outcome unknown, and the next step depends on how the destination is registered.
		db, _ = testDatabase(t)
		clock = newClock()
		q = newQueue(t, db, clock)
		type route struct {
			name       string
			idempotent bool
			lookup     *recordingLookup
		}
		routes := []route{
			{name: "charge"},
			{name: "notify", idempotent: true},
			{name: "ledger", lookup: &recordingLookup{answers: []lookupAnswer{{status: StatusActed}}, clock: clock}},
		}
		messages := map[string]Message{}
		destinations := map[string]*fakeDestination{}
		w := newWorker(t, q, func(c *WorkerConfig) { c.Concurrency = 1 })
		for _, r := range routes {
			m := message(r.name, r.name+":1")
			m.OutgoingKey = idempotency.Derive("tenant-a", "user:alice", "inbound-"+r.name, r.name, "post")
			enqueue(t, db, q, m)
			messages[r.name] = m
			destinations[r.name] = newDestination(t, "hold", "ok")
			d := Destination{Name: r.name, Idempotent: r.idempotent, Handler: destinations[r.name].handler}
			if r.lookup != nil {
				d.Lookup, d.SettleTime = r.lookup.lookup, time.Second
			}
			register(t, w, d)
		}
		for i := 0; i < 12; i++ {
			cycle(t, w)
			clock.Advance(time.Minute)
			if n := advisoryLocks(t, db); n != 0 {
				t.Fatalf("%d advisory locks are held between the worker's cycles, want none", n)
			}
		}

		// A destination that is neither idempotent nor has a status lookup is sent the request once; the message is
		// parked from outcome unknown and is never sent again.
		if keys, row := destinations["charge"].requests(), readRow(t, db, messages["charge"].ID); len(keys) != 1 || row.State != Parked || row.ParkedFrom.String != string(OutcomeUnknown) {
			t.Errorf("the destination that is not idempotent got %d requests and its message is %s from %q, want one request and parked from outcome unknown", len(keys), row.State, row.ParkedFrom.String)
		}
		// An idempotent destination is sent the request again, with the same outgoing key each time.
		if keys, row := destinations["notify"].requests(), readRow(t, db, messages["notify"].ID); len(keys) != 2 || keys[0] != messages["notify"].OutgoingKey || keys[1] != keys[0] || row.State != Done {
			t.Errorf("the idempotent destination got the keys %v and its message is %s, want two requests with %s and done", keys, row.State, messages["notify"].OutgoingKey)
		}
		// A destination with a status lookup is reconciled: the lookup answers acted and the request is not sent again.
		if keys, row := destinations["ledger"].requests(), readRow(t, db, messages["ledger"].ID); len(keys) != 1 || routes[2].lookup.count() == 0 || row.State != Done {
			t.Errorf("the reconciled destination got %d requests and %d lookups and its message is %s, want one request, a lookup and done", len(keys), routes[2].lookup.count(), row.State)
		}
	})
}
