package query

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// TestReadStandard proves ST-STD-TXN-R08 as one scenario: every part of the rule, served over HTTP.
func TestReadStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R08-T01 Each check carries at least the row token, a deny is a decision answered 404 and never an error, a list holds only the allowed rows and an empty list is 200, and rows of another tenant never reach the decision port", func(t *testing.T) {
		e := newEnv(t)
		decision := &fakeDecision{decide: func(r authz.EvaluationRequest) bool { return keyOf(r.Resource) != "o2" }}
		rt := e.servedRuntime(t, decision)
		orders := orderEntity(t, false)
		// Rows of tenant t2 sort between the rows of t1, so a read without the tenant predicate would take them.
		e.insert(t, `INSERT INTO app.orders (tenant_id, id, total, authz_token) VALUES
('t1', 'o1', 1, 'row-1'), ('t1', 'o2', 2, 'row-2'), ('t1', 'o3', 3, 'row-3'),
('t2', 'o0', 10, 'row-10'), ('t2', 'o15', 15, 'row-15'), ('t2', 'o25', 25, 'row-25')`)
		// The row-level security of the test's own database is turned off, so the tenant predicate of the runtime's
		// statements is the only one: the test shows that the runtime applies it before any decision.
		e.insert(t, "ALTER TABLE app.orders DISABLE ROW LEVEL SECURITY")
		getOrder := mustQuery(t, "get-order", orders)
		one, err := Serve(rt, HTTP[string, Order, noProbe]{
			Query:  getOrder,
			Bind:   headerBind(getOrder),
			Decode: func(r *http.Request, _ Cursor) (string, error) { return r.URL.Query().Get("id"), nil },
			Fill: func(ctx context.Context, id string, h *Handle[noProbe]) (Order, error) {
				repo, err := Repo(h, orders)
				if err != nil {
					return Order{}, err
				}
				o, err := repo.Get(ctx, id)
				if err != nil {
					return Order{}, err
				}
				return o.Value(), nil
			},
			Encode: func(o Order, _ string) ([]byte, error) { return json.Marshal(map[string]any{"id": o.ID}) },
		})
		if err != nil {
			t.Fatal(err)
		}
		var fills atomic.Int64
		list := listOrders(t, rt, mustListQuery(t, "list-orders", orders, "view"), orders, &fills)
		reset := func() []authz.EvaluationRequest {
			decision.mu.Lock()
			defer decision.mu.Unlock()
			// The fake records each request of a batch in calls too.
			calls := decision.calls
			decision.calls, decision.batches = nil, nil
			return calls
		}

		// While the floor is zero a read checks at the row's own token, and a list fresh, which no row token passes.
		if got := get(t, one, "/order?id=o1", "t1", "user:u-7"); got.status != http.StatusOK {
			t.Fatalf("the get of o1 gave %d %s, want 200", got.status, got.body)
		}
		if calls := reset(); len(calls) != 1 || consistencyOf(calls[0].Consistency) != "at_least:row-1" {
			t.Fatalf("the get decided %v, want one check at_least:row-1", calls)
		}
		if page := get(t, list, "/orders", "t1", "user:u-7"); page.status != http.StatusOK || strings.Join(page.IDs, ",") != "o1,o3" {
			t.Fatalf("the list gave %d %v, want 200 with o1 and o3", page.status, page.IDs)
		}
		for _, c := range reset() {
			if got := consistencyOf(c.Consistency); got != authz.Fresh().String() {
				t.Fatalf("a list check at a zero floor ran at %s, want fresh", got)
			}
		}

		// Once the relay raised the floor past every row token, every check runs at least at the floor.
		e.insert(t, "UPDATE authz.authz_floor SET token = 'f9'")
		get(t, one, "/order?id=o1", "t1", "user:u-7")
		page := get(t, list, "/orders", "t1", "user:u-7")
		calls := reset()
		if len(calls) < 3 {
			t.Fatalf("%d checks for a get and a list of three rows, want at least 3", len(calls))
		}
		for _, c := range calls {
			if got := consistencyOf(c.Consistency); got != "at_least:f9" {
				t.Fatalf("a check of %s ran at %s, want at_least:f9", c.Resource, got)
			}
			// The tenant predicate ran first: only rows of the caller's tenant were decided.
			if keyOf(c.Resource) == "" {
				t.Fatalf("the decision port got %s, a resource of another tenant", c.Resource.ID)
			}
		}
		if page.status != http.StatusOK || strings.Join(page.IDs, ",") != "o1,o3" {
			t.Fatalf("the list gave %d %v, want 200 with o1 and o3", page.status, page.IDs)
		}

		// A deny is a decision: the get of a denied row is the same 404 as a missing row, not an error.
		denied := get(t, one, "/order?id=o2", "t1", "user:u-7")
		wantProblem(t, denied, http.StatusNotFound, "o2")
		if calls := reset(); len(calls) != 1 || keyOf(calls[0].Resource) != "o2" {
			t.Fatalf("the denied get decided %v, want one check of o2", calls)
		}
		wantProblem(t, get(t, one, "/order?id=o9", "t1", "user:u-7"), http.StatusNotFound, "o9")
		reset()

		// A list of which every row is denied is 200 with an empty list.
		decision.mu.Lock()
		decision.decide = func(authz.EvaluationRequest) bool { return false }
		decision.mu.Unlock()
		empty := get(t, list, "/orders", "t1", "user:u-7")
		if empty.status != http.StatusOK || empty.IDs == nil || len(empty.IDs) != 0 || !strings.Contains(empty.body, `[]`) {
			t.Fatalf("the list with every row denied gave %d %s, want 200 with an empty list", empty.status, empty.body)
		}
		if calls := reset(); len(calls) != 3 {
			t.Fatalf("the denied list decided %d rows, want the 3 rows of t1", len(calls))
		} else {
			for _, c := range calls {
				if keyOf(c.Resource) == "" {
					t.Fatalf("the decision port got %s, a resource of another tenant", c.Resource.ID)
				}
			}
		}

		// An error of the provider is not a deny: it is 503, never an empty 200.
		decision.mu.Lock()
		decision.down = true
		decision.mu.Unlock()
		if got := get(t, list, "/orders", "t1", "user:u-7"); got.status != http.StatusServiceUnavailable {
			t.Fatalf("a list with the provider down gave %d %s, want 503", got.status, got.body)
		}
		if got := get(t, one, "/order?id=o1", "t1", "user:u-7"); got.status != http.StatusServiceUnavailable {
			t.Fatalf("a get with the provider down gave %d %s, want 503", got.status, got.body)
		}
	})
}
