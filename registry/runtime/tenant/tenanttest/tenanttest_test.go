package tenanttest

import (
	"context"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestTenantStandIn(t *testing.T) {
	t.Run("ST-SUP-RP04-LC16-T01 The helper gives the tenant that a test names, and a request in it for one principal only", func(t *testing.T) {
		if got := Tenant(t, "t1"); got.ID() != "t1" {
			t.Fatalf("the tenant is %q, want t1", got.ID())
		}
		principal := func(name string) authz.Principal {
			p, err := authz.System(name)
			if err != nil {
				t.Fatal(err)
			}
			return p
		}
		ann, bob := principal("ann"), principal("bob")
		ctx := Context(t, context.Background(), ann, "t1")
		if got, err := tenant.OfRequest(ctx, ann); err != nil || got.ID() != "t1" {
			t.Errorf("the request of the member has the tenant %q, %v, want t1", got.ID(), err)
		}
		if got, err := tenant.OfRequest(ctx, bob); err == nil {
			t.Errorf("the request of another principal has the tenant %q, want none", got.ID())
		}
	})
}
