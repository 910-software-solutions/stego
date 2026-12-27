package browser

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
)

func TestTenantNotForwarded(t *testing.T) {
	if slices.Contains(forwardedRequestHeaders[:], "Stego-Tenant") {
		return // This backend sends the header to its API, which proves it.
	}
	t.Run("ST-SUP-RC02-OC07-T10 A backend that does not send Stego-Tenant refuses a request that carries it, and no such request reaches the API", func(t *testing.T) {
		f := setup(t)
		active, csrf := login(t, f)
		reached := func() int {
			f.mu.Lock()
			defer f.mu.Unlock()
			return len(f.requests)
		}
		before := reached()
		for name, values := range map[string][]string{"one tenant": {"t2"}, "an empty value": {""}, "two tenants": {"t1", "t2"}} {
			for _, method := range []string{"GET", "POST"} {
				headers, body := http.Header{}, ""
				if method == "POST" {
					headers, body = mutationHeaders(csrf), `{"name":"one"}`
				}
				headers["Stego-Tenant"] = values
				w := send(f.backend, method, apiPrefix+"/records", body, []*http.Cookie{active}, headers)
				var problem struct{ Code string }
				if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil || w.Code != 400 || problem.Code != "tenant.not_forwarded" || w.Header().Get("Content-Type") != "application/problem+json" {
					t.Errorf("%s with %s answered %d %s, want 400 with the code tenant.not_forwarded", method, name, w.Code, w.Body)
				}
			}
		}
		if after := reached(); after != before {
			t.Errorf("%d refused requests reached the API", after-before)
		}
		require(t, send(f.backend, "GET", apiPrefix+"/records", "", nil, http.Header{"Stego-Tenant": {"t2"}}).Code == 401, "a request with no session was not sent to the login first")
		w := send(f.backend, "POST", apiPrefix+"/records", `{"name":"one"}`, []*http.Cookie{active}, mutationHeaders(csrf))
		require(t, w.Code == 201 && reached() == before+1, "a request that names no tenant is not as before")
	})
}
