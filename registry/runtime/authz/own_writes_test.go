package authz

import (
	"context"
	"database/sql"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestWaitForOwn(t *testing.T) {
	t.Run("ST-SUP-RP06-LC27-T01 WaitForOwn reads only the caller's own pending revocations of its tenant made within the wait cap, the newest first and at most OwnWritesMax, and a pending one at the end of the wait is no error", func(t *testing.T) {
		ctx := context.Background()
		env := newPG(t)
		rt := env.runtimeOf(t, &recorder{}, nil)
		alice, bob := mustPerson(t, "alice"), mustPerson(t, "bob")
		// insert writes one revocation record of p in tenantID, made age before now, with the counts and the end
		// given.
		insert := func(tenantID string, p Principal, age time.Duration, done, parked, discarded int, completed bool) uuid.UUID {
			t.Helper()
			id := uuid.New()
			tx, err := env.admin.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if _, err := tx.ExecContext(ctx, "SELECT set_config('app.tenant', $1, true)", tenantID); err != nil {
				t.Fatal(err)
			}
			var end any
			if completed {
				end = time.Now()
			}
			if _, err := tx.ExecContext(ctx, "INSERT INTO authz.authz_revocations (id, tenant_id, principal, tuple_count, done, parked, discarded, created_at, completed_at)"+
				" VALUES ($1, $2, $3, 1, $4, $5, $6, now() - make_interval(secs => $7), $8)",
				id, tenantID, p.Subject().String(), done, parked, discarded, age.Seconds(), end); err != nil {
				t.Fatal(err)
			}
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			return id
		}
		older := insert("t1", alice, 2*time.Second, 0, 0, 0, false)
		newest := insert("t1", alice, time.Second, 0, 0, 0, false)
		insert("t1", alice, time.Minute, 0, 0, 0, false)          // made before the wait cap of 10 s
		insert("t1", alice, time.Second, 1, 0, 0, true)           // complete
		insert("t1", alice, time.Second, 0, 1, 0, false)          // a parked tuple
		insert("t1", alice, time.Second, 0, 0, 1, false)          // a discarded tuple
		insert("t1", bob, time.Second, 0, 0, 0, false)            // another principal
		other := insert("t2", alice, time.Second, 0, 0, 0, false) // another tenant
		t1, t2 := mustTenant(t, "t1"), mustTenant(t, "t2")
		ids, err := rt.ownPending(ctx, t1, alice)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(ids, []uuid.UUID{newest, older}) {
			t.Fatalf("ownPending of alice in t1 gave %v, want only her two pending revocations within the cap, newest first %v", ids, []uuid.UUID{newest, older})
		}
		if ids, err := rt.ownPending(ctx, t2, alice); err != nil || !slices.Equal(ids, []uuid.UUID{other}) {
			t.Fatalf("ownPending of alice in t2 gave %v %v, want only %v", ids, err, other)
		}
		// At most OwnWritesMax, the newest first: the two newest stay first.
		for i := range OwnWritesMax + 2 {
			insert("t1", alice, 3*time.Second+time.Duration(i)*100*time.Millisecond, 0, 0, 0, false)
		}
		ids, err = rt.ownPending(ctx, t1, alice)
		if err != nil {
			t.Fatal(err)
		}
		if len(ids) != OwnWritesMax || ids[0] != newest || ids[1] != older {
			t.Fatalf("ownPending gave %d revocations starting %v, want %d starting %v %v", len(ids), ids[:min(2, len(ids))], OwnWritesMax, newest, older)
		}
		// No relay runs, so each one stays pending: the wait ends at its bound and is no error.
		start := time.Now()
		if err := rt.WaitForOwn(ctx, t1, alice, 300*time.Millisecond); err != nil {
			t.Fatalf("WaitForOwn with pending revocations at the end of its wait gave %v, want no error", err)
		}
		if took := time.Since(start); took < 250*time.Millisecond {
			t.Fatalf("WaitForOwn with pending revocations ended after %v, before its wait of 300ms", took)
		}
		// A wait that is not positive reads nothing: a runtime whose database is closed gives no error.
		closed, err := sql.Open("pgx", "postgres://nobody@127.0.0.1:1/none")
		if err != nil {
			t.Fatal(err)
		}
		_ = closed.Close()
		idle, err := New(Config{Provider: &recorder{}, DB: closed, Schema: env.schema, Outbox: env.queue})
		if err != nil {
			t.Fatal(err)
		}
		for _, wait := range []time.Duration{0, -time.Second} {
			if err := idle.WaitForOwn(ctx, t1, alice, wait); err != nil {
				t.Fatalf("WaitForOwn with the wait %v gave %v, want no read and no error", wait, err)
			}
		}
		if _, err := idle.ownPending(ctx, t1, alice); err == nil {
			t.Fatal("the closed database of the test gave no error")
		}
	})
}
