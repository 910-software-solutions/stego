package service

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
)

func TestOpenTenantRoute(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
	made := func(t *testing.T, p *Provisioning) (*Service, error) {
		t.Helper()
		calls := 0
		declared := parts(nil, &calls)
		declared.Provisioning = p
		svc, err := New(context.Background(), settings, declared)
		if err == nil {
			t.Cleanup(func() { _ = svc.Close() })
		}
		return svc, err
	}
	t.Run("ST-SUP-RC27-OC19-T08 The opening takes a permission and a route of its own", func(t *testing.T) {
		if err := memberProvisioning().check(); err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*Provisioning){
			"the Provision permission":     func(p *Provisioning) { p.Open = "provision" },
			"the Retire permission":        func(p *Provisioning) { p.Open = "retire" },
			"list_tenants":                 func(p *Provisioning) { p.Open = command.ListTenantsPermission },
			"the route of Provision":       func(p *Provisioning) { p.OpenRoute = p.ProvisionRoute },
			"a route of another base path": func(p *Provisioning) { p.OpenRoute = "POST /stego/my-tenants" },
			"no route":                     func(p *Provisioning) { p.OpenRoute = "" },
			"a route with no permission":   func(p *Provisioning) { p.Open = "" },
		} {
			p := memberProvisioning()
			if change(p); p.check() == nil {
				t.Errorf("an opening with %s was taken", name)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC11-T08 The tenant check exempts the exact route of the opening, and only in a service with self-service", func(t *testing.T) {
		svc, err := made(t, memberProvisioning())
		if err != nil {
			t.Fatal(err)
		}
		plain := memberProvisioning()
		plain.Open, plain.OpenRoute, plain.OpenPerHour, plain.OpenPerPerson = "", "", 0, 0
		none, err := made(t, plain)
		if err != nil || none.OpenTenant() != nil {
			t.Fatalf("a service with no self-service gave an opening or %v", err)
		}
		router := http.NewServeMux()
		for _, pattern := range []string{"POST /api/v1/stego/tenants", "POST /api/v1/stego/tenants/{tenantId}/retire", "POST /api/v1/stego/my-tenants", "GET /api/v1/stego/my-tenants", "GET /api/v1/orders", "POST /api/v1/stego/{x}"} {
			router.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) {})
		}
		for _, c := range []struct {
			method, target string
			exempt         bool
		}{{"POST", "/api/v1/stego/my-tenants", true}, {"POST", "/api/v1/stego/my-tenants?tenant=bob", true}, {"POST", "/api/v1/stego/tenants", true},
			{"POST", "/api/v1/stego/my-tenants/", false}, {"POST", "/api/v1/stego/my-tenants/bob", false}, {"POST", "/api/v1//stego/my-tenants", false},
			{"POST", "/api/v1/stego/x/../my-tenants", false}, {"POST", "/api/v1/stego%2Fmy-tenants", false}, {"POST", "/api/v1/stego/MY-TENANTS", false},
			{"POST", "/api/v1/stego/other", false}, {"GET", "/api/v1/stego/my-tenants", true}, {"PUT", "/api/v1/stego/my-tenants", false}, {"GET", "/api/v1/orders", false}} {
			r := httptest.NewRequest(c.method, c.target, nil)
			if got := svc.tenants.exempted(router, r); got != c.exempt {
				t.Errorf("%s %s: exempt %t, want %t", c.method, c.target, got, c.exempt)
			}
			if got := none.tenants.exempted(router, r); got != (c.exempt && (c.method == "GET" || !strings.Contains(c.target, "my-tenants"))) {
				t.Errorf("%s %s: exempt %t in a service with no self-service", c.method, c.target, got)
			}
		}
	})
}
