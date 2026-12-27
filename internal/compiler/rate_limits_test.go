package compiler

import (
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestRateLimitWiring(t *testing.T) {
	t.Run("ST-SUP-RP14-LC19-T12 The service gets each declared limit with the pattern of its route in the main router and its gRPC method", func(t *testing.T) {
		rate := func(rate, burst string) *types.RateLimit { return &types.RateLimit{Rate: rate, Burst: burst} }
		svc := &types.ServiceDeclaration{Name: "billing", BasePath: "/api/v1/",
			RateLimits: &types.RateLimits{Mode: "enforce", Caller: rate("5/s", "")},
			Collections: []types.Collection{{Name: "invoices", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList},
				RateLimits: map[string]*types.RouteLimit{"create": {Caller: rate("60/m", "20")}, "list": {Unlimited: true, Reason: "x"}}},
				{Name: "notes", Operations: []types.Operation{types.OpRead}}},
			Commands: []types.Command{{Name: "send-campaign", Route: "POST /campaigns/{id}", Method: "billing.v1.Billing/Send", RateLimit: &types.RouteLimit{Caller: rate("10/h", "5"), Tenant: rate("50/h", "20")}},
				{Name: "close", Route: "POST /close"}},
			Queries: []types.Query{{Name: "watch", Route: "GET /watch", Method: "billing.v1.Billing/Watch", RateLimit: &types.RouteLimit{Tenant: rate("1/s", "")}}},
		}
		// The list has two patterns, as children of a tree has: its limit holds for both.
		patterns := map[string][]string{"invoices.create": {"POST /api/v1/invoices"}, "invoices.read": {"GET /api/v1/invoices/{id}"}, "invoices.list": {"GET /api/v1/invoices", "GET /api/v1/invoices/{id}/children"}, "notes.read": {"GET /api/v1/notes/{id}"}}
		limits, err := rateLimits(svc, patterns, map[string]bool{"watch": true})
		if err != nil {
			t.Fatal(err)
		}
		source, err := renderRuntimeWiring(runtimeWiringData{Service: "s", ProblemCode: "s", Limits: limits, SingleTenant: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := parser.ParseFile(token.NewFileSet(), "runtime.go", source, 0); err != nil {
			t.Fatal(err)
		}
		_, after, _ := strings.Cut(string(source), "var limits = ")
		got, _, _ := strings.Cut(after, "\n\n")
		want := `service.Limits{Mode: service.LimitEnforce,
	Caller: service.Budget{Rate: "5/s", Burst: 5},
	Tenant: service.Budget{Rate: "200/s", Burst: 1000},
	Routes: []service.RouteLimit{
		{Name: "collections.invoices.create", Patterns: []string{"POST /api/v1/invoices"}, Caller: service.Budget{Rate: "60/m", Burst: 20}},
		{Name: "collections.invoices.list", Patterns: []string{"GET /api/v1/invoices", "GET /api/v1/invoices/{id}/children"}, Unlimited: true},
		{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns/{id}", "/billing.v1.Billing/Send"}, Caller: service.Budget{Rate: "10/h", Burst: 5}, Tenant: service.Budget{Rate: "50/h", Burst: 20}},
		{Name: "queries.watch", Patterns: []string{"/billing.v1.Billing/Watch"}, Tenant: service.Budget{Rate: "1/s", Burst: 1}},
	}}`
		if got != want {
			t.Errorf("the wiring holds\n%s\nwant\n%s", got, want)
		}
		if !strings.Contains(string(source), "Limits: limits,") || !strings.Contains(string(source), "SingleTenant: true,") {
			t.Error("the parts do not take the limits and the tenancy kind")
		}
		// A service that states nothing reports the default numbers, and one with the mode none has none.
		for mode, want := range map[string]string{"": "service.LimitReport,\n\tCaller: service.Budget{Rate: \"20/s\", Burst: 200},\n\tTenant: service.Budget{Rate: \"200/s\", Burst: 1000}}", "none": "service.LimitNone}"} {
			svc := &types.ServiceDeclaration{}
			if mode != "" {
				svc.RateLimits = &types.RateLimits{Mode: mode, Reason: "x"}
			}
			limits, err := rateLimits(svc, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			source, err := renderRuntimeWiring(runtimeWiringData{Service: "s", ProblemCode: "s", Limits: limits})
			if err != nil || !strings.Contains(string(source), "var limits = service.Limits{Mode: "+want+"\n") {
				t.Errorf("the mode %q gave %v and\n%.400s", mode, err, after)
			}
		}
		// A limit whose route no component serves stops the generation.
		delete(patterns, "invoices.create")
		if _, err := rateLimits(svc, patterns, nil); err == nil {
			t.Error("a limit of a route that no component serves passed")
		}
	})
}
