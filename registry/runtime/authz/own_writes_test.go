package authz

import (
	"context"
	"database/sql"
	"slices"
	"strings"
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

	t.Run("ST-SUP-RP06-LC27-T02 BuildPendingIndex builds the index with no block of a write, builds again an invalid index or one of another definition, and a run after a failed build builds it again", func(t *testing.T) {
		ctx := context.Background()
		env := newPG(t)
		const index = "authz.authz_revocations_pending"
		oid := func() string {
			return env.scalar(t, "SELECT coalesce((SELECT indexrelid::text FROM pg_index WHERE indexrelid = to_regclass('"+index+"')), '')")
		}
		valid := func() string {
			return env.scalar(t, "SELECT coalesce((SELECT indisvalid::text FROM pg_index WHERE indexrelid = to_regclass('"+index+"')), 'missing')")
		}
		build := func(ctx context.Context) error {
			conn, err := env.admin.Conn(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = conn.Close() }()
			return BuildPendingIndex(ctx, conn, env.schema)
		}
		// newPG built it: a second run changes nothing.
		before := oid()
		if err := build(ctx); err != nil || oid() != before || valid() != "true" {
			t.Fatalf("a run on the built index gave %v and the index %s (%s), want no change of %s", err, oid(), valid(), before)
		}
		// An index that a stopped build left invalid, and the index of another definition, are built again.
		if _, err := env.admin.ExecContext(ctx, "UPDATE pg_index SET indisvalid = false WHERE indexrelid = to_regclass('"+index+"')"); err != nil {
			t.Fatal(err)
		}
		if err := build(ctx); err != nil || valid() != "true" || oid() == before {
			t.Fatalf("a run on an invalid index gave %v and the index %s (%s), want a new valid index", err, oid(), valid())
		}
		if _, err := env.admin.ExecContext(ctx, "DROP INDEX "+index+"; CREATE INDEX authz_revocations_pending ON authz.authz_revocations (tenant_id, principal) WHERE completed_at IS NULL"); err != nil {
			t.Fatal(err)
		}
		if err := build(ctx); err != nil || valid() != "true" ||
			!strings.HasSuffix(env.scalar(t, "SELECT pg_get_indexdef(to_regclass('"+index+"'))"), pendingIndexTail) {
			t.Fatalf("a run on an index of another definition gave %v, want the index of the definition", err)
		}
		// While a write transaction is open, the build waits for it and blocks no other write (sec-106, L1).
		if _, err := env.admin.ExecContext(ctx, "DROP INDEX "+index); err != nil {
			t.Fatal(err)
		}
		open, err := env.admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := open.ExecContext(ctx, "INSERT INTO authz.authz_revocations (id, tenant_id, principal, tuple_count) VALUES ($1, 't1', 'user:y', 1)", uuid.New()); err != nil {
			t.Fatal(err)
		}
		built := make(chan error, 1)
		go func() { built <- build(ctx) }()
		time.Sleep(300 * time.Millisecond)
		other, err := env.admin.Conn(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := other.ExecContext(ctx, "SET lock_timeout = '1s'"); err != nil {
			t.Fatal(err)
		}
		if _, err := other.ExecContext(ctx, "INSERT INTO authz.authz_revocations (id, tenant_id, principal, tuple_count) VALUES ($1, 't1', 'user:z', 1)", uuid.New()); err != nil {
			t.Fatalf("a write during the build gave %v, want no block", err)
		}
		_ = other.Close()
		if err := open.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-built; err != nil || valid() != "true" {
			t.Fatalf("the build beside a write gave %v and the index %s, want a valid index", err, valid())
		}
		// A build that fails, here as its call ends while it waits for an open write, leaves no valid index; it drops
		// the invalid index when its connection still serves, and else the next run drops and builds it.
		if _, err := env.admin.ExecContext(ctx, "DROP INDEX "+index); err != nil {
			t.Fatal(err)
		}
		open, err = env.admin.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := open.ExecContext(ctx, "INSERT INTO authz.authz_revocations (id, tenant_id, principal, tuple_count) VALUES ($1, 't1', 'user:w', 1)", uuid.New()); err != nil {
			t.Fatal(err)
		}
		short, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
		defer cancel()
		go func() { built <- build(short) }()
		time.Sleep(time.Second)
		if err := open.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := <-built; err == nil {
			t.Fatal("a build whose call ended gave no error")
		}
		if got := valid(); got == "true" {
			t.Fatalf("the failed build left a valid index")
		}
		if err := build(ctx); err != nil || valid() != "true" {
			t.Fatalf("the run after the failed build gave %v and the index %s, want a valid index", err, valid())
		}
	})
}
