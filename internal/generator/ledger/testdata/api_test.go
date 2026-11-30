package ledger

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// serve sends one request to the emitted endpoints, with the tenant acme in its context as the authentication of
// the service puts it there, and gives the status and the body of the answer.
func (f *fixture) serve(mux *http.ServeMux, method, target, body string) (int, string) {
	f.t.Helper()
	req := httptest.NewRequest(method, target, strings.NewReader(body))
	ctx, err := tenant.WithTenant(req.Context(), f.tn())
	if err != nil {
		f.t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	mux.ServeHTTP(rec, req.WithContext(ctx))
	return rec.Code, rec.Body.String()
}

func TestAPI(t *testing.T) {
	t.Run("ST-SUP-RC31-OC09-T01 Endpoints exist only for the declared operations", func(t *testing.T) {
		f := newFixture(t)
		mux := http.NewServeMux()
		Routes(mux, f.runtime)
		pend := `{"idempotency_key": "%s", "code": "topup", "pending": true, "entries": [
 {"account": "st", "side": "debit", "amount": 300, "currency": "EUR"},
 {"account": "cw", "side": "credit", "amount": 300, "currency": "EUR"}]}`
		status, body := f.serve(mux, "POST", "/wallets", strings.Replace(pend, "%s", "k1", 1))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %s, want 201", status, body)
		}
		var created TransferBody
		if err := json.Unmarshal([]byte(body), &created); err != nil || created.Status != "pending" || created.Amount != 300 {
			t.Fatalf("create gave %s (%v), want a pending transfer of 300", body, err)
		}
		status, body = f.serve(mux, "POST", "/wallets/"+created.ID+"/post", `{"idempotency_key": "k2", "amount": 300, "currency": "EUR"}`)
		if status != http.StatusCreated || !strings.Contains(body, `"pending_id":"`+created.ID+`"`) {
			t.Fatalf("post: %d %s, want 201 with the row that names the pending transfer", status, body)
		}
		status, body = f.serve(mux, "GET", "/wallets/"+created.ID, "")
		if status != http.StatusOK || !strings.Contains(body, `"status":"posted"`) {
			t.Fatalf("read: %d %s, want 200 with the posted transfer", status, body)
		}
		status, body = f.serve(mux, "POST", "/wallets", strings.Replace(pend, "%s", "k3", 1))
		if status != http.StatusCreated {
			t.Fatalf("create: %d %s, want 201", status, body)
		}
		if err := json.Unmarshal([]byte(body), &created); err != nil {
			t.Fatal(err)
		}
		transfers := f.count("transfers")
		for _, r := range [][3]string{
			{"POST", "/wallets/" + created.ID + "/void", `{"idempotency_key": "k4"}`},
			{"POST", "/wallets/" + created.ID + "/reverse", `{"idempotency_key": "k5"}`},
			{"GET", "/wallets", ""},
			{"PUT", "/wallets/" + created.ID, `{"amount": 1}`},
			{"PATCH", "/wallets/" + created.ID, `{"amount": 1}`},
			{"DELETE", "/wallets/" + created.ID, ""},
		} {
			if status, body := f.serve(mux, r[0], r[1], r[2]); status != http.StatusNotFound && status != http.StatusMethodNotAllowed {
				t.Fatalf("%s %s, an operation the collection does not declare: %d %s, want 404 or 405", r[0], r[1], status, body)
			}
		}
		if n := f.count("transfers"); n != transfers {
			t.Fatalf("%d transfers after the undeclared operations, want %d", n, transfers)
		}
	})
}
