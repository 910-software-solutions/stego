package browser

import (
	"net/http"
	"slices"
	"testing"
)

// A read whose revocation is complete gets no wait slot, because its session has it for another revocation. The proxy then
// reads the state of the revocation itself, from an API that refuses a request that names no tenant (ST-SUP-RC02-OC07).
func TestTenantOfRevocationState(t *testing.T) {
	if !slices.Contains(forwardedRequestHeaders[:], "Stego-Tenant") {
		t.Skip("the backend has no tenant_header")
	}
	t.Run("ST-SUP-RC02-OC07-T09 The proxy names the tenant of the request when it reads the state of a revocation itself", tenantOfRevocationState)
}

func tenantOfRevocationState(t *testing.T) {
	f := setup(t)
	active, _ := login(t, f)
	f.mu.Lock()
	f.requireTenant, f.hold, f.held, f.revocationState = "t1", make(chan struct{}), make(chan struct{}, 8), "complete"
	f.mu.Unlock()
	read := func(after string) int {
		return send(f.backend, "GET", apiPrefix+"/records/record-1", "", []*http.Cookie{active}, http.Header{"Authz-Revocation-After": {after}, "Stego-Tenant": {"t1"}}).Code
	}
	first := make(chan int, 1)
	go func() { first <- read(revocation) }()
	<-f.held
	got := read(secondRevocation)
	close(f.hold)
	<-first
	if got != http.StatusCreated {
		t.Errorf("a read whose revocation is complete answered %d, want the answer of the API", got)
	}
}
