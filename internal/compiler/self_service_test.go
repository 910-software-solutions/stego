package compiler

import (
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/generator/oidcauth"
	"github.com/910-software-solutions/stego/internal/generator/rhssoauth"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
)

// TestSelfServiceFacts shows that the check of the self-service gets the subject claim that the active auth provider
// verifies (ST-DECL-INV113): the setting subject_claim of the provider, or sub.
func TestSelfServiceFacts(t *testing.T) {
	provider := func(name string) map[string]*registry.Component {
		return map[string]*registry.Component{
			"tenancy": {Name: "tenancy"},
			name:      {Name: name, Provides: []registry.Port{{Name: "auth-provider"}}},
		}
	}
	for _, c := range []struct {
		name, overrides string
		components      map[string]*registry.Component
		provider, claim string
	}{
		{"jwt-auth", "", provider("jwt-auth"), "jwt-auth", "sub"},
		{"oidc-auth with no subject claim", "overrides:\n  oidc-auth: {audience: shop}\n", provider("oidc-auth"), "oidc-auth", "sub"},
		{"oidc-auth with the subject claim oid", "overrides:\n  oidc-auth: {subject_claim: oid}\n", provider("oidc-auth"), "oidc-auth", "oid"},
		{"no auth provider", "", map[string]*registry.Component{"tenancy": {Name: "tenancy"}}, "", ""},
	} {
		t.Run("ST-DECL-INV113-T The subject claim of the active auth provider: "+c.name, func(t *testing.T) {
			service, _, err := parser.ReadServiceDeclaration([]byte("kind: service\nname: shop\n"+c.overrides), "service.yaml")
			if err != nil {
				t.Fatal(err)
			}
			facts, err := compositionFacts(ReconcilerInput{ProjectDir: t.TempDir()}, service, c.components)
			if err != nil {
				t.Fatal(err)
			}
			if facts.AuthProvider != c.provider || facts.SubjectClaim != c.claim {
				t.Errorf("want the provider %q with the claim %q, got %q with %q", c.provider, c.claim, facts.AuthProvider, facts.SubjectClaim)
			}
		})
	}
}

// TestTenancySourceFacts shows that the check of the tenancy source gets the tenant claim that the active auth provider
// takes for itself (ST-DECL-INV120): org_id for rh-sso-auth, and none for a provider that takes the claim of the
// declaration.
func TestTenancySourceFacts(t *testing.T) {
	for _, c := range []struct {
		provider, claim string
		generator       gen.Generator
	}{
		{"rh-sso-auth", "org_id", &rhssoauth.Generator{}},
		{"oidc-auth", "", &oidcauth.Generator{}},
		{"jwt-auth", "", &jwtauth.Generator{}},
	} {
		t.Run("ST-DECL-INV120-T The tenant claim that the active auth provider takes for itself: "+c.provider, func(t *testing.T) {
			service, _, err := parser.ReadServiceDeclaration([]byte("kind: service\nname: shop\n"), "service.yaml")
			if err != nil {
				t.Fatal(err)
			}
			components := map[string]*registry.Component{c.provider: {Name: c.provider, Provides: []registry.Port{{Name: "auth-provider"}}}}
			facts, err := compositionFacts(ReconcilerInput{ProjectDir: t.TempDir(), Generators: map[string]gen.Generator{c.provider: c.generator}}, service, components)
			if err != nil {
				t.Fatal(err)
			}
			if facts.AuthProvider != c.provider || facts.TenantClaim != c.claim {
				t.Errorf("want the provider %q with the tenant claim %q, got %q with %q", c.provider, c.claim, facts.AuthProvider, facts.TenantClaim)
			}
		})
	}
}
