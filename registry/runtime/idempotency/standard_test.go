package idempotency

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"
)

// TestWrapStandard proves ST-STD-TXN-R11 as one scenario: every part of the rule against one key table.
func TestWrapStandard(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-STD-TXN-R11-T01 The key row commits with the write, scoped by tenant, principal and key, with the fingerprint and the response; a 5xx is not stored, a concurrent duplicate gets 409 and another fingerprint 422", func(t *testing.T) {
		db, _ := testDB(t)
		print := func(body string) string {
			t.Helper()
			f, err := Fingerprint("POST", "/v1/orders", []byte(body))
			if err != nil {
				t.Fatal(err)
			}
			return f
		}
		fp := print(`{"note": "x", "qty": 2}`)
		scoped := func(tenant, principal string) Request {
			return Request{Tenant: tenant, Principal: principal, Key: "k1", Fingerprint: fp}
		}

		// A handler that fails rolls back: neither the key row nor the write stays.
		boom := errors.New("boom")
		if _, err := runWrap(ctx, db, scoped("t1", "p1"), func(ctx context.Context, tx Tx) (Response, error) {
			if err := writeOrder(ctx, tx, "o0"); err != nil {
				return Response{}, err
			}
			return Response{}, boom
		}); !errors.Is(err, boom) {
			t.Fatalf("a failed handler gave %v, want its error", err)
		}
		if n := countRows(t, db, `SELECT count(*) FROM idempotency_keys`) + countRows(t, db, `SELECT count(*) FROM orders`); n != 0 {
			t.Fatalf("%d rows after a rolled-back handler, want none", n)
		}

		// A 5xx answer stores no key row and keeps no write, so a retry runs the handler.
		res, err := runWrap(ctx, db, scoped("t1", "p1"), func(ctx context.Context, tx Tx) (Response, error) {
			return Response{Status: 503}, writeOrder(ctx, tx, "o0")
		})
		if err != nil || res.Commit || res.Response.Status != 503 {
			t.Fatalf("a 503 = %+v, %v; want the answer and no commit", res, err)
		}
		if n := countRows(t, db, `SELECT count(*) FROM idempotency_keys`) + countRows(t, db, `SELECT count(*) FROM orders`); n != 0 {
			t.Fatalf("%d rows after a 503, want none", n)
		}

		// The first success commits the key row, with the fingerprint and the response, and the write together.
		runs := 0
		first, err := runWrap(ctx, db, scoped("t1", "p1"), created("o1", &runs))
		if err != nil || !first.Commit || first.Response.Status != 201 || runs != 1 {
			t.Fatalf("the first request = %+v, %v, %d runs; want 201 from one run", first, err, runs)
		}
		var (
			storedPrint, status string
			code                int
			body                []byte
			sameTx              bool
		)
		if err := db.QueryRowContext(ctx, `SELECT k.fingerprint, k.status, k.response_code, k.response_body, k.xmin = o.xmin
FROM idempotency_keys k, orders o WHERE k.tenant_id = 't1' AND k.principal_id = 'p1' AND k.key = 'k1' AND o.id = 'o1'`).
			Scan(&storedPrint, &status, &code, &body, &sameTx); err != nil {
			t.Fatal(err)
		}
		if storedPrint != fp || status != "completed" || code != 201 || !bytes.Equal(body, first.Response.Body) {
			t.Fatalf("the key row = %q %s %d %q, want %q completed 201 %q", storedPrint, status, code, body, fp, first.Response.Body)
		}
		if !sameTx {
			t.Fatal("the key row and the order were committed by different transactions")
		}

		// The same key of another tenant or another principal is another key: its handler runs.
		for _, other := range []Request{scoped("t2", "p1"), scoped("t1", "p2")} {
			res, err := runWrap(ctx, db, other, created("o-"+other.Tenant+"-"+other.Principal, &runs))
			if err != nil || !res.Commit || res.Replayed || res.Response.Status != 201 {
				t.Fatalf("k1 of %s/%s = %+v, %v; want its own 201", other.Tenant, other.Principal, res, err)
			}
		}
		if runs != 3 {
			t.Fatalf("%d runs after three scopes, want 3", runs)
		}

		// The same request, with its body in another key order, replays the stored answer without the handler.
		again := scoped("t1", "p1")
		again.Fingerprint = print(`{"qty":2,"note":"x"}`)
		replay, err := runWrap(ctx, db, again, created("o9", &runs))
		if err != nil || !replay.Replayed || replay.Response.Status != 201 || !bytes.Equal(replay.Response.Body, first.Response.Body) || runs != 3 {
			t.Fatalf("the replay = %+v, %v, %d runs; want the stored 201 and no run", replay, err, runs)
		}

		// The key with another body is refused with 422, and with another path too.
		changed := scoped("t1", "p1")
		changed.Fingerprint = print(`{"note": "y", "qty": 2}`)
		moved := scoped("t1", "p1")
		if moved.Fingerprint, err = Fingerprint("POST", "/v1/invoices", []byte(`{"note": "x", "qty": 2}`)); err != nil {
			t.Fatal(err)
		}
		for _, reused := range []Request{changed, moved} {
			res, err := runWrap(ctx, db, reused, created("o9", &runs))
			if err != nil || res.Response.Status != 422 || res.Problem != ProblemReused || runs != 3 {
				t.Fatalf("a reused key = %+v, %v, %d runs; want 422 %s and no run", res, err, runs, ProblemReused)
			}
		}

		// A duplicate that arrives while the first is in its transaction gets 409 at once.
		entered, release := make(chan struct{}), make(chan struct{})
		done := make(chan error, 1)
		go func() {
			_, err := runWrap(ctx, db, Request{Tenant: "t1", Principal: "p1", Key: "k2", Fingerprint: fp},
				func(ctx context.Context, tx Tx) (Response, error) {
					close(entered)
					<-release
					return Response{Status: 201}, writeOrder(ctx, tx, "o2")
				})
			done <- err
		}()
		<-entered
		waitCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		start := time.Now()
		dup, err := runWrap(waitCtx, db, Request{Tenant: "t1", Principal: "p1", Key: "k2", Fingerprint: fp}, created("o3", &runs))
		took := time.Since(start)
		close(release)
		if err := <-done; err != nil {
			t.Fatalf("the first of the pair: %v", err)
		}
		if err != nil || dup.Response.Status != 409 || dup.Problem != ProblemInProgress || runs != 3 || took > time.Second {
			t.Fatalf("the concurrent duplicate = %+v, %v, %d runs, after %v; want 409 %s at once", dup, err, runs, took, ProblemInProgress)
		}
		if n := countRows(t, db, `SELECT count(*) FROM orders WHERE id IN ('o2', 'o3')`); n != 1 {
			t.Fatalf("%d orders of the pair, want 1", n)
		}
	})
}
