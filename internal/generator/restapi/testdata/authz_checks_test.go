package check

// The checks of the decisions of the generated handlers on the runtime data path (ST-SUP-RC29-OC02, ST-SUP-RC29-OC03):
// they run on the service of crud_test.go, with a decision port that records each call to the provider in order with
// the calls of the fill of customers.validate, and decides through SpiceDB, or allows or denies every request.

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"

	"example.com/crud/out/slots"
)

// decisionCall is one call to the decision port, or one call of the fill (kind fill): the kind (evaluate, batch or
// search), the subject ID, the action, and the resource as type:id (the resource type alone for a search).
type decisionCall struct{ kind, subject, action, resource string }

// recorder is the decision port of these checks. It records each call in calls, in the order of the calls, with the
// calls of the fill, and decides through live, or allows every request when mode is allow, or denies it when mode is
// deny.
type recorder struct {
	live  authz.Decision
	mode  string
	mu    sync.Mutex
	calls []decisionCall
}

func (r *recorder) add(c decisionCall) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.calls = append(r.calls, c)
}

// taken gives the calls recorded so far and starts a new record.
func (r *recorder) taken() []decisionCall {
	r.mu.Lock()
	defer r.mu.Unlock()
	calls := r.calls
	r.calls = nil
	return calls
}

func (r *recorder) Evaluate(ctx context.Context, q authz.EvaluationRequest) (authz.EvaluationResult, error) {
	r.add(decisionCall{"evaluate", q.Subject.ID, q.Action.Name, q.Resource.String()})
	switch r.mode {
	case "allow":
		return authz.EvaluationResult{Allowed: true}, nil
	case "deny":
		return authz.EvaluationResult{}, nil
	}
	return r.live.Evaluate(ctx, q)
}

func (r *recorder) EvaluateBatch(ctx context.Context, q authz.BatchRequest) ([]authz.EvaluationResult, error) {
	for _, e := range q.Evaluations {
		r.add(decisionCall{"batch", e.Subject.ID, e.Action.Name, e.Resource.String()})
	}
	if r.mode == "allow" || r.mode == "deny" {
		results := make([]authz.EvaluationResult, len(q.Evaluations))
		for i := range results {
			results[i].Allowed = r.mode == "allow"
		}
		return results, nil
	}
	return r.live.EvaluateBatch(ctx, q)
}

func (r *recorder) Search(ctx context.Context, q authz.SearchRequest) (authz.SearchResult, error) {
	r.add(decisionCall{"search", q.Subject.ID, q.Action.Name, q.ResourceType})
	return r.live.Search(ctx, q)
}

func (r *recorder) Searches() bool { return r.live.Searches() }

// record makes a recorder of mode the decision port of the service until the test ends, and records each call of the
// fill of customers.validate with it.
func (e *env) record(t *testing.T, mode string) *recorder {
	t.Helper()
	rec := &recorder{live: e.decision.live, mode: mode}
	e.decision.mu.Lock()
	e.decision.fault = rec
	e.decision.mu.Unlock()
	e.mu.Lock()
	e.customerGate = func(req *slots.ValidateRequest) *slots.SlotResult {
		rec.add(decisionCall{kind: "fill"})
		return nil
	}
	e.mu.Unlock()
	t.Cleanup(func() {
		e.decision.mu.Lock()
		e.decision.fault = nil
		e.decision.mu.Unlock()
		e.mu.Lock()
		e.customerGate = nil
		e.mu.Unlock()
	})
	return rec
}

// resourceTenant gives the tenant of a tenant-qualified resource ID type:<base64 tenant>/<base64 key>, or "" for an
// ID that is not one.
func resourceTenant(resource string) string {
	_, id, _ := strings.Cut(resource, ":")
	part, _, ok := strings.Cut(id, "/")
	if !ok {
		return ""
	}
	tenantID, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return ""
	}
	return string(tenantID)
}

// resourceKey gives the key of a tenant-qualified resource ID, or "".
func resourceKey(resource string) string {
	_, id, _ := strings.Cut(resource, ":")
	_, part, ok := strings.Cut(id, "/")
	if !ok {
		return ""
	}
	key, err := base64.RawURLEncoding.DecodeString(part)
	if err != nil {
		return ""
	}
	return string(key)
}

// problemShape gives the members of a problem body other than instance, timestamp and trace_id, which name the
// request and not its answer, with the ID of the request in detail as <id>.
func problemShape(t *testing.T, body []byte, id string) map[string]any {
	t.Helper()
	var problem map[string]any
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("the answer %s is not a JSON object: %v", body, err)
	}
	for _, member := range []string{"instance", "timestamp", "trace_id"} {
		delete(problem, member)
	}
	if detail, ok := problem["detail"].(string); ok {
		problem["detail"] = strings.ReplaceAll(detail, id, "<id>")
	}
	return problem
}

func TestCrudAuthz(t *testing.T) {
	t.Run("ST-SUP-RC29-OC02-T01 Evaluate runs before each operation and before the slot chain", func(t *testing.T) {
		e := service(t)
		tn := newTenant()
		owner := e.as("u-oc02-owner", tn)
		customer := e.create(owner, "customers", "customer", `{"name":"Eve","api_token":"tok","plan":"free"}`)
		subject := owner.principal.Subject().ID
		rec := e.record(t, "live")
		for _, op := range []struct{ name, method, path, body, action string }{
			{"read", http.MethodGet, "/api/v1/customers/" + customer, "", "view"},
			{"list", http.MethodGet, "/api/v1/customers", "", "view"},
			{"update", http.MethodPut, "/api/v1/customers/" + customer, `{"name":"Eve","api_token":"tok","plan":"pro"}`, "edit"},
			{"delete", http.MethodDelete, "/api/v1/customers/" + customer, "", "edit"},
		} {
			rec.taken()
			got := e.send(owner, op.method, op.path, "", op.body)
			if got.status/100 != 2 {
				t.Fatalf("the %s by the owner answered %d %s, want 2xx", op.name, got.status, got.body)
			}
			calls := rec.taken()
			decided, fill := -1, -1
			for i, c := range calls {
				switch {
				case c.kind == "fill":
					if fill < 0 {
						fill = i
					}
				case c.subject == subject && c.action == op.action && resourceKey(c.resource) == customer &&
					strings.HasPrefix(c.resource, "customer:") && resourceTenant(c.resource) == tn && decided < 0:
					decided = i
				}
			}
			if decided < 0 {
				t.Errorf("the %s made no call to the decision port with the subject %s, the permission %s and the resource of customer %s: %v", op.name, subject, op.action, customer, calls)
			}
			if op.name == "update" && (fill < 0 || fill < decided) {
				t.Errorf("the update called the fill of customers.validate at %d and decided at %d, want the decision first: %v", fill, decided, calls)
			}
		}
	})

	t.Run("ST-SUP-RC29-OC02-T03 A deny is answered 404 and is not an error", func(t *testing.T) {
		e := service(t)
		tn := newTenant()
		owner := e.as("u-oc02-deny", tn)
		customer := e.create(owner, "customers", "customer", `{"name":"Eve","api_token":"tok","plan":"free"}`)
		rec := e.record(t, "deny")
		logged := len(e.logs.String())
		update := `{"name":"Eve","api_token":"tok","plan":"pro"}`
		denied := e.send(owner, http.MethodPut, "/api/v1/customers/"+customer, "", update)
		calls := rec.taken()
		absent := uuid.NewString()
		missing := e.send(owner, http.MethodPut, "/api/v1/customers/"+absent, "", update)
		if denied.status != http.StatusNotFound || missing.status != http.StatusNotFound {
			t.Fatalf("a denied update answered %d %s and an update of a missing row %d %s, want 404 both", denied.status, denied.body, missing.status, missing.body)
		}
		if d, m := problemShape(t, denied.body, customer), problemShape(t, missing.body, absent); !jsonEqual(d, m) {
			t.Errorf("a denied update answered %v and an update of a missing row %v, want the same answer", d, m)
		}
		for _, c := range calls {
			if c.kind == "fill" {
				t.Errorf("a denied update called the fill of customers.validate: %v", calls)
			}
		}
		if len(calls) == 0 {
			t.Error("a denied update made no call to the decision port")
		}
		if n := e.count(`SELECT count(*) FROM customers WHERE id = $1::uuid AND plan = 'free'`, customer); n != 1 {
			t.Errorf("the denied update changed the row: %d rows as created, want 1", n)
		}
		if lines := e.logs.String()[logged:]; strings.Contains(lines, `"level":"ERROR"`) {
			t.Errorf("a denied update wrote an error log line:\n%s", lines)
		}
	})

	t.Run("ST-SUP-RC29-OC03-T01 The tenant predicate applies before the authorization filter", func(t *testing.T) {
		e := service(t)
		a, b := newTenant(), newTenant()
		inA, inB := e.as("u-oc03-a", a), e.as("u-oc03-b", b)
		own := map[string]bool{}
		for range 2 {
			own[e.create(inA, "customers", "customer", `{"name":"Ann","api_token":"tok","plan":"free"}`)] = true
			e.create(inB, "customers", "customer", `{"name":"Bob","api_token":"tok","plan":"free"}`)
		}
		rec := e.record(t, "allow")
		got := e.send(inA, http.MethodGet, "/api/v1/customers?pageSize=100", "", "")
		if got.status != http.StatusOK {
			t.Fatalf("the list of tenant A answered %d %s, want 200", got.status, got.body)
		}
		var page struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		if err := json.Unmarshal(got.body, &page); err != nil {
			t.Fatalf("the list answered %s: %v", got.body, err)
		}
		listed := map[string]bool{}
		for _, item := range page.Items {
			listed[item.ID] = true
		}
		if !jsonEqual(listed, own) {
			t.Errorf("the list of tenant A with every resource allowed gave %v, want only the customers of tenant A %v", listed, own)
		}
		calls := rec.taken()
		if len(calls) == 0 {
			t.Error("the list made no call to the decision port")
		}
		for _, c := range calls {
			if c.kind != "search" && resourceTenant(c.resource) != a {
				t.Errorf("the list of tenant A asked the decision port about %s, a resource that is not of tenant A", c.resource)
			}
		}
	})

	t.Run("ST-SUP-RC29-OC03-T02 A permission does not widen a tenant on a single read", func(t *testing.T) {
		e := service(t)
		a, b := newTenant(), newTenant()
		inA, inB := e.as("u-oc03-ra", a), e.as("u-oc03-rb", b)
		other := e.create(inB, "customers", "customer", `{"name":"Bob","api_token":"tok","plan":"free"}`)
		rec := e.record(t, "allow")
		if got := e.send(inA, http.MethodGet, "/api/v1/customers/"+other, "", ""); got.status != http.StatusNotFound {
			t.Errorf("a read of a customer of tenant B as tenant A with every resource allowed answered %d %s, want 404", got.status, got.body)
		}
		for _, c := range rec.taken() {
			if resourceTenant(c.resource) == b || (resourceKey(c.resource) == other && resourceTenant(c.resource) != a) {
				t.Errorf("the read as tenant A asked the decision port about %s of tenant B", c.resource)
			}
		}
	})
}

// jsonEqual tells whether a and b have the same JSON text.
func jsonEqual(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && string(x) == string(y)
}
