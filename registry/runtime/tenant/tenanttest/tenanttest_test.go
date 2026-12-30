package tenanttest

import (
	"context"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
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
	t.Run("ST-SUP-RP04-LC12-T16 One constructor gives the tenant and the principal of a request, a guest for a share and the person for a membership", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		keys, err := authn.ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "shop", ProblemCode: "SHOP", Keys: keys, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		served := 0
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), authntest.Claims("https://issuer.example", "shop", "u-7", time.Now()), key))
		verifier.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			served++
			identity, _ := authn.FromContext(r.Context())
			account := accounttest.ID("https://issuer.example", "u-7")
			for want, ctx := range map[string]context.Context{"user:" + account: Verified(t, r.Context(), "user", "t1"), "guest:" + account: Guest(t, r.Context(), "user", "t1")} {
				got, principal, err := authz.OfRequest(ctx, "user", identity)
				if err != nil || got.ID() != "t1" || principal.Subject().String() != want || principal.IsGuest() != strings.HasPrefix(want, "guest:") {
					t.Errorf("the request is one of %s in %q, %v, want %s in t1", principal.Subject(), got.ID(), err, want)
				}
			}
			// A path that makes the principal of a member for a guest gets no tenant.
			member, err := authz.Person("user", identity)
			if err != nil {
				t.Error(err)
			}
			if got, err := tenant.OfRequest(Guest(t, r.Context(), "user", "t1"), member); err == nil {
				t.Errorf("the request of a guest has the tenant %q for the member of the same account", got.ID())
			}
			if got, _, err := authz.OfRequest(r.Context(), "user", identity); err == nil {
				t.Errorf("a request that passed no tenant check has the tenant %q", got.ID())
			}
		})).ServeHTTP(httptest.NewRecorder(), r)
		if served != 1 {
			t.Fatal("the verifier refused the request of the test")
		}
	})
	t.Run("ST-SUP-RP04-LC12-T17 No other code of the runtime takes the tenant of a request, so none can take a guest for a member", func(t *testing.T) {
		found := map[string]bool{}
		if err := filepath.WalkDir("../..", func(path string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			source, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			if strings.Contains(string(source), "tenant.OfRequest(") {
				found[filepath.ToSlash(path)] = true
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if len(found) != 1 || !found["../../authz/subject.go"] {
			t.Errorf("tenant.OfRequest is called in %v, want in authz.OfRequest only, which gives the guest", found)
		}
	})
}
