package outbox

import (
	"context"
	"database/sql"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// privateMark is the personal value of the payloads of the tests: no column of the queue may hold it once the message
// has no more use.
const privateMark = "ann@mark.example"

// privateMessage is a private message for the key, which holds privateMark.
func privateMessage(key string) Message {
	m := message("after-slots", key)
	m.Private, m.MustLand, m.Idempotent = true, true, true
	m.Payload = []byte(`{"email":"` + privateMark + `"}`)
	return m
}

// payload gives the payload of the stored message.
func payload(t testing.TB, db *sql.DB, id uuid.UUID) string {
	t.Helper()
	var text []byte
	if err := admin(t, db).QueryRow("SELECT payload FROM stego_outbox.messages WHERE id = $1", id).Scan(&text); err != nil {
		t.Fatal(err)
	}
	return string(text)
}

// emptyPrivate runs EmptyPrivate for the keys in a transaction of the tenant on the pool db.
func emptyPrivate(t testing.TB, db *sql.DB, q *Queue, tenantID string, keys ...string) (int64, error) {
	t.Helper()
	ctx := context.Background()
	tn := testTenant(t, tenantID)
	tx, err := tenant.Begin(ctx, db, tn, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	n, err := q.EmptyPrivate(ctx, tx, keys)
	if err != nil {
		return 0, err
	}
	return n, tenant.Commit(ctx, tx, tn)
}

func TestPrivateMessages(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP01-LC41-T01 The payload of a private message goes when it is done or discarded, and stays while it waits, runs or is parked", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, newClock())
		done, parked, dropped, open := privateMessage("a"), privateMessage("b"), privateMessage("c"), message("after-slots", "d")
		open.Payload = []byte(`{"email":"open"}`)
		enqueue(t, db, q, done, parked, dropped, open)
		claimed, err := q.Claim(ctx, 8, time.Minute)
		if err != nil || len(claimed) != 4 {
			t.Fatalf("the claim gave %d messages: %v", len(claimed), err)
		}
		for _, d := range claimed {
			if d.ID != open.ID && string(d.Payload) != string(done.Payload) {
				t.Fatalf("the delivery holds %s, want the payload of its enqueue", d.Payload)
			}
			if got := payload(t, db, d.ID); !strings.Contains(got, "email") {
				t.Fatalf("the payload of a claimed message is %s", got)
			}
			if d.ID == done.ID || d.ID == open.ID {
				if ok, err := q.acknowledge(ctx, d.Receipt); err != nil || !ok {
					t.Fatalf("the move to done: %v %v", ok, err)
				}
				continue
			}
			if r := olderMoveOn(t, db, q.clock.(*fakeClock), d, Parked, "delivery-refused"); r != "moved" {
				t.Fatalf("the move to parked gave %s", r)
			}
		}
		if got := payload(t, db, done.ID); got != "{}" {
			t.Errorf("the payload of the done private message is %s, want {}", got)
		}
		if got := payload(t, db, open.ID); got != string(open.Payload) {
			t.Errorf("the payload of the done message that is not private is %s, want it unchanged", got)
		}
		for _, m := range []Message{parked, dropped} {
			if got := payload(t, db, m.ID); got != string(m.Payload) {
				t.Errorf("the payload of a parked private message is %s, want it for its next run", got)
			}
		}
		// A person discards one parked message and lets the other run again.
		for id, to := range map[uuid.UUID][2]string{dropped.ID: {"discarded", "discarded"}, parked.ID: {"pending", "not_acted"}} {
			tn := testTenant(t, "tenant-a")
			tx, err := tenant.Begin(ctx, db, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(`SELECT * FROM stego_outbox.resolve(NULL, $1, $2, $3, 'user:u-1')`, id, to[0], to[1]); err != nil {
				t.Fatal(err)
			}
			if err := tenant.Commit(ctx, tx, tn); err != nil {
				t.Fatal(err)
			}
		}
		if a, b := payload(t, db, dropped.ID), payload(t, db, parked.ID); a != "{}" || b != string(parked.Payload) {
			t.Errorf("after the resolutions the discarded message holds %s and the one that runs again %s", a, b)
		}
	})
	t.Run("ST-SUP-RP01-LC41-T02 EmptyPrivate empties and discards the waiting and parked private messages of the key and no other message", func(t *testing.T) {
		db, _ := testDatabase(t)
		request := requestPool(t, db)
		q := newQueue(t, db, nil)
		// One key holds one message in each state; each other message is left.
		inState := func(state string, more string) Message {
			m := privateMessage("customer:1")
			enqueue(t, request, q, m)
			if _, err := admin(t, db).Exec(`UPDATE stego_outbox.messages SET state = $2 `+more+` WHERE id = $1`, m.ID, state); err != nil {
				t.Fatal(err)
			}
			return m
		}
		lease := func(at string) string {
			return `, lease_token = '` + uuid.NewString() + `', lease_until = now() ` + at + ` interval '1 minute'`
		}
		gone := map[string]Message{
			"pending":                  inState("pending", ""),
			"outcome unknown":          inState("outcome_unknown", ""),
			"reconciling":              inState("reconciling", ""),
			"parked":                   inState("parked", ", parked_from = 'dispatching', parked_at = now(), park_cause = 'tenant_not_active'"),
			"with an expired lease":    inState("dispatching", lease("-")),
			"reconciling, lease ended": inState("reconciling", lease("-")),
		}
		left := map[string]Message{
			"claimed":               inState("dispatching", lease("+")),
			"reconciled by a lease": inState("reconciling", lease("+")),
			"done":                  inState("done", ", done_at = now()"),
			"of another key":        privateMessage("customer:2"),
			"of another entity":     privateMessage("charge:1"),
			"not private":           message("after-slots", "customer:1"),
		}
		foreign := privateMessage("customer:1")
		enqueue(t, request, q, left["of another key"], left["of another entity"], left["not private"])
		enqueueAs(t, request, q, "tenant-b", foreign)
		left["of another tenant"] = foreign
		before := map[string]stored{}
		for name, m := range left {
			before[name] = readRow(t, db, m.ID)
		}
		n, err := emptyPrivate(t, request, q, "tenant-a", "customer:1", "customer:1", "customer:9")
		if err != nil || n != int64(len(gone)) {
			t.Fatalf("the runtime role emptied %d messages: %v, want %d", n, err, len(gone))
		}
		for name, m := range gone {
			row := readRow(t, db, m.ID)
			if got := payload(t, db, m.ID); got != "{}" || row.State != Discarded || row.Token.Valid || row.ParkedFrom.Valid ||
				row.Resolution.String != "discarded" || row.FailureCode != "row-deleted" || !row.ResolvedAt.Valid {
				t.Errorf("the message %s holds %s and is %+v, want {} and discarded", name, got, row)
			}
		}
		for name, m := range left {
			if got := payload(t, db, m.ID); got != string(m.Payload) || readRow(t, db, m.ID) != before[name] {
				t.Errorf("the message %s changed: %s %+v", name, got, readRow(t, db, m.ID))
			}
		}
		if n := count(t, db, `SELECT count(*) FROM stego_outbox.messages AS m WHERE m.tenant_id = 'tenant-a' AND m.id = ANY($1::uuid[])
			AND (m::text LIKE '%mark%' OR convert_from(m.payload, 'UTF8') LIKE '%mark%')`, ids(gone)); n != 0 {
			t.Errorf("%d emptied messages hold the value in a column", n)
		}
		if n, err := emptyPrivate(t, db, q, "tenant-b", "customer:1"); err != nil || n != 1 {
			t.Errorf("the worker role emptied %d messages of its tenant: %v, want 1", n, err)
		}
	})
	t.Run("ST-SUP-RP01-LC41-T03 Neither role can change the queue for a private message, and the function needs a tenant and a key", func(t *testing.T) {
		db, _ := testDatabase(t)
		request := requestPool(t, db)
		q := newQueue(t, db, nil)
		enqueue(t, request, q, privateMessage("customer:1"))
		for name, pool := range map[string]*sql.DB{"runtime": request, "worker": db} {
			for _, statement := range []string{`UPDATE stego_outbox.messages SET payload = '{}'::bytea`, `UPDATE stego_outbox.messages SET private = false`,
				`DELETE FROM stego_outbox.messages`} {
				if err := relayCall(t, pool, statement); err == nil || !strings.Contains(err.Error(), "permission denied") {
					t.Errorf("the %s role ran %s: %v", name, statement, err)
				}
			}
			if _, err := pool.Exec(`SELECT stego_outbox.empty_private('customer:1')`); err == nil || !strings.Contains(err.Error(), "one tenant") {
				t.Errorf("the %s role emptied messages with no tenant: %v", name, err)
			}
			if _, err := emptyPrivate(t, pool, q, "tenant-a", ""); err == nil || !strings.Contains(err.Error(), "one resource key") {
				t.Errorf("the %s role emptied messages with no key: %v", name, err)
			}
		}
		m := privateMessage("customer:1")
		m.Position = &Position{}
		if err := ValidateMessage(m); err == nil {
			t.Error("a private message with a source position is valid")
		}
	})
	t.Run("ST-SUP-RP01-LC41-T04 A claim and an EmptyPrivate at one time leave each message claimed or emptied, in 50 rounds", func(t *testing.T) {
		db, _ := testDatabase(t)
		request := requestPool(t, db)
		q := newQueue(t, db, nil)
		claims, empties := 0, 0
		for range 50 {
			m := privateMessage("customer:1")
			enqueue(t, request, q, m)
			var wg sync.WaitGroup
			var claimed []Delivery
			var claimErr, emptyErr error
			wg.Add(2)
			go func() { defer wg.Done(); claimed, claimErr = q.Claim(ctx, 8, time.Minute) }()
			go func() { defer wg.Done(); _, emptyErr = emptyPrivate(t, request, q, "tenant-a", "customer:1") }()
			wg.Wait()
			if err := errors.Join(claimErr, emptyErr); err != nil {
				t.Fatal(err)
			}
			switch row := readRow(t, db, m.ID); {
			case len(claimed) == 1 && row.State == Dispatching:
				claims++
				if string(claimed[0].Payload) != string(m.Payload) {
					t.Fatalf("the claimed message holds %s", claimed[0].Payload)
				}
				if ok, err := q.acknowledge(ctx, claimed[0].Receipt); err != nil || !ok {
					t.Fatalf("the move to done: %v %v", ok, err)
				}
			case len(claimed) == 0 && row.State == Discarded:
				empties++
			default:
				t.Fatalf("the claim gave %d messages and the message is %+v", len(claimed), row)
			}
			if got := payload(t, db, m.ID); got != "{}" {
				t.Fatalf("the payload is %s after the round, want {}", got)
			}
		}
		t.Logf("%d rounds claimed the message and %d emptied it", claims, empties)
	})
	t.Run("ST-SUP-RP01-LC41-T05 A payload that fits its destination fits it sealed too", func(t *testing.T) {
		db, _ := testDatabase(t)
		q := newQueue(t, db, nil)
		m := privateMessage("customer:1")
		m.Payload = []byte(`{"v":"` + strings.Repeat("a", PrivatePayloadLimit(MaxPayloadBytes)-8) + `"}`)
		enqueue(t, db, q, m)
		// The sealed form of 64 KiB: the header, the nonce and the tag of the seal are 33 bytes, in base64 in an object.
		if sealed := (MaxPayloadBytes+33+2)/3*4 + len(`{"Entity":{"sealed":""}}`); sealed > PrivatePayloadLimit(MaxPayloadBytes) {
			t.Errorf("the sealed form of a payload of 64 KiB is %d bytes, more than %d", sealed, PrivatePayloadLimit(MaxPayloadBytes))
		}
		m.ID, m.Payload = uuid.New(), append(m.Payload[:6], []byte(strings.Repeat("a", PrivatePayloadLimit(MaxPayloadBytes)-7)+`"}`)...)
		tn := testTenant(t, "tenant-a")
		tx, err := tenant.Begin(ctx, db, tn, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if err := q.Enqueue(ctx, tx, m); err == nil {
			t.Error("a private message larger than its limit was enqueued")
		}
		if PrivatePayloadLimit(MaxDestinationPayloadBytes) != MaxDestinationPayloadBytes {
			t.Error("a private message may be larger than the queue table takes")
		}
	})
	t.Run("ST-SUP-RP01-LC41-T06 The migration adds the column to a queue of an earlier release, whose messages and statements stay as they are", func(t *testing.T) {
		db, _ := testDatabase(t)
		if _, err := admin(t, db).Exec("DROP SCHEMA stego_outbox CASCADE"); err != nil {
			t.Fatal(err)
		}
		migrateOlder(t, db)
		q := newQueue(t, db, nil)
		old, late := message("after-slots", "customer:1"), message("after-slots", "customer:1")
		enqueue(t, requestPool(t, db), q, old)
		migrate(t, db)
		// The enqueue of a pod of the earlier release names no column private: the enqueue of a message that is not private.
		enqueue(t, requestPool(t, db), q, late, privateMessage("customer:1"))
		if n, err := emptyPrivate(t, requestPool(t, db), q, "tenant-a", "customer:1"); err != nil || n != 1 {
			t.Fatalf("%d messages emptied: %v, want the private one", n, err)
		}
		for _, m := range []Message{old, late} {
			if row := readRow(t, db, m.ID); row.State != Pending || payload(t, db, m.ID) != string(m.Payload) {
				t.Errorf("a message of the earlier release changed: %+v", row)
			}
		}
		checkManifest(t, db)
	})
}

// ids gives the IDs of the messages as an array of PostgreSQL.
func ids(messages map[string]Message) []string {
	var out []string
	for _, m := range messages {
		out = append(out, m.ID.String())
	}
	return out
}
