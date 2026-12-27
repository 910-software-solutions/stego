package declaration

import (
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// limited reads a service with the given rate limits of the service, of the collection invoices, of the command
// send-campaign and of the query open-invoices, each as flow YAML, or none when it is empty.
func limited(t *testing.T, tenancy, service, collection, command, query string) *types.ServiceDeclaration {
	t.Helper()
	line := func(key, value string) string {
		if value == "" {
			return ""
		}
		return key + ": " + value + "\n"
	}
	text := "kind: service\nname: billing\narchetype: rest-crud\nlanguage: go\n" + line("tenancy", tenancy) + line("rate_limits", service) +
		"entities:\n  - name: Invoice\n    fields: [{name: total, type: int64}]\n" +
		"collections:\n  invoices:\n    entity: Invoice\n    operations: [create, read, list]\n    " + line("rate_limits", collection) +
		"\ncommands:\n  - name: send-campaign\n    writes: [Invoice]\n    fill: send\n    route: POST /campaigns\n    " + line("rate_limit", command) +
		"\nqueries:\n  - name: open-invoices\n    reads: [Invoice]\n    fill: open\n    route: GET /open\n    " + line("rate_limit", query)
	declared, undeclared, err := parser.ReadServiceDeclaration([]byte(text), "service.yaml")
	if err != nil || len(undeclared) > 0 {
		t.Fatalf("%v %v\n%s", err, undeclared, text)
	}
	return declared
}

func limitFaults(service *types.ServiceDeclaration) []string {
	var paths []string
	for _, f := range Validate(service).All() {
		if f.Rule == ruleRateLimits {
			if !strings.Contains(f.Message, "ST-DECL-INV124") {
				f.Path += " with no ID"
			}
			paths = append(paths, f.Path)
		}
	}
	return paths
}

func TestRateLimits(t *testing.T) {
	t.Run("ST-DECL-INV124-T A: Checking refuses each limit out of its form or bounds with the field and the ID", func(t *testing.T) {
		const single = "{kind: single, reason: one customer}"
		for _, c := range []struct{ tenancy, service, collection, command, query, want string }{
			{service: "{mode: enforce, caller: {rate: 20/s, burst: 200}, tenant: {rate: 200/s, burst: 1000}}", collection: "{default: {caller: {rate: 10/s, burst: 50}}, create: {caller: {rate: 60/m, burst: 20}}}",
				command: "{caller: {rate: 10/h, burst: 5}, tenant: {rate: 50/h}}", query: "{unlimited: true, reason: the gateway limits it}"},
			{service: "{caller: {rate: 100000/s, burst: 100000}, tenant: {rate: 1/h, burst: 1}}"},
			{service: "{mode: none, reason: the gateway limits each caller}"},
			{tenancy: single, service: "{mode: enforce, caller: {rate: 5/s}}"},
			{service: "{mode: Enforce}", want: "rate_limits.mode"},
			{service: "{mode: off}", want: "rate_limits.mode"},
			{service: "{mode: none}", want: "rate_limits.reason"},
			{service: "{mode: none, reason: '  '}", want: "rate_limits.reason"},
			{service: "{mode: report, reason: x}", want: "rate_limits.reason"},
			{service: "{mode: none, reason: x, caller: {rate: 1/s}}", want: "rate_limits.mode"},
			{service: "{mode: none, reason: x}", command: "{caller: {rate: 1/s}}", want: "commands[0].rate_limit"},
			{service: "{caller: {}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {burst: 5}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 20}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 20/d}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 0/s}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 1.5/s}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 020/s}}", want: "rate_limits.caller.rate"},
			{service: "{caller: {rate: 100001/s}}", want: "rate_limits.caller.rate"},
			{service: "{tenant: {rate: 20/s, burst: 0}}", want: "rate_limits.tenant.burst"},
			{service: "{tenant: {rate: 20/s, burst: many}}", want: "rate_limits.tenant.burst"},
			{service: "{tenant: {rate: 20/s, burst: 100001}}", want: "rate_limits.tenant.burst"},
			{service: "{tenant: {rate: 10/h, burst: 11}}", want: "rate_limits.tenant.burst"},
			{tenancy: single, service: "{tenant: {rate: 20/s}}", want: "rate_limits.tenant"},
			{tenancy: single, query: "{tenant: {rate: 20/s}}", want: "queries[0].rate_limit.tenant"},
			{collection: "{delete: {caller: {rate: 1/s}}}", want: "collections.invoices.rate_limits.delete"},
			{collection: "{default: {}}", want: "collections.invoices.rate_limits.default"},
			{collection: "{create: }", want: "collections.invoices.rate_limits.create"},
			{command: "{unlimited: true}", want: "commands[0].rate_limit.reason"},
			{command: "{unlimited: true, reason: x, tenant: {rate: 1/s}}", want: "commands[0].rate_limit.unlimited"},
			{command: "{unlimited: false}", want: "commands[0].rate_limit"},
			{query: "{caller: {rate: 1/s}, reason: x}", want: "queries[0].rate_limit.reason"},
			{query: "{caller: {rate: x}, tenant: {rate: 1/s, burst: 1.5}}", want: "queries[0].rate_limit.caller.rate queries[0].rate_limit.tenant.burst"},
		} {
			if got := strings.Join(limitFaults(limited(t, c.tenancy, c.service, c.collection, c.command, c.query)), " "); got != c.want {
				t.Errorf("the limits %q %q %q %q gave the faults %q, want %q", c.service, c.collection, c.command, c.query, got, c.want)
			}
		}
		// A service with no component that counts requests may state no limit, and one that may still states what it wants.
		unserved := limited(t, "", "", "", "", "{caller: {rate: 1/s}}")
		if faults := validateRateLimitsServed(unserved, Facts{RateLimitsUnserved: true}); len(faults) != 1 || faults[0].Path != "queries[0].rate_limit" {
			t.Errorf("limits that nothing serves gave %v", faults)
		}
		if faults := append(validateRateLimitsServed(unserved, Facts{}), validateRateLimitsServed(limited(t, "", "", "", "", ""), Facts{RateLimitsUnserved: true})...); len(faults) != 0 {
			t.Errorf("limits that are served, and no limits, gave %v", faults)
		}
	})

	t.Run("ST-DECL-INV124-T B: The nearest limit wins, and the caller and the tenant resolve apart", func(t *testing.T) {
		service := limited(t, "", "{mode: enforce, tenant: {rate: 7/s}}",
			"{default: {caller: {rate: 10/s}, tenant: {rate: 40/s}}, create: {caller: {rate: 1/s}}, list: {unlimited: true, reason: x}}", "", "")
		resolved := service.ResolvedRateLimits()
		if resolved.Mode != types.RateLimitsEnforce || resolved.Caller.Rate != "20/s" || resolved.Caller.Burst != "200" || resolved.Tenant.Rate != "7/s" || resolved.Tenant.Burst != "" {
			t.Errorf("the service budget is %+v %+v %+v", resolved, resolved.Caller, resolved.Tenant)
		}
		invoices := service.Collections[0]
		create, read, list := invoices.RateLimitOf(types.OpCreate), invoices.RateLimitOf(types.OpRead), invoices.RateLimitOf(types.OpList)
		if create.Caller.Rate != "1/s" || create.Tenant.Rate != "40/s" || read.Caller.Rate != "10/s" || read.Tenant.Rate != "40/s" {
			t.Errorf("create has %+v and read %+v", create, read)
		}
		if !list.Unlimited || list.Caller != nil || list.Tenant != nil {
			t.Errorf("list has %+v, want no limit and nothing of default", list)
		}
		if invoices.RateLimits["create"].Tenant != nil {
			t.Error("the resolution changed the declaration")
		}
		if none := limited(t, "", "", "", "", ""); none.ResolvedRateLimits().Mode != types.RateLimitsReport || none.Collections[0].RateLimitOf(types.OpRead) != nil {
			t.Error("a service that states nothing does not report the default numbers")
		}
		if single := limited(t, "{kind: single, reason: x}", "", "", "", ""); single.ResolvedRateLimits().Tenant != nil {
			t.Error("a service of one tenant has a limit of a tenant")
		}
	})

	t.Run("ST-DECL-INV124-T C: Checking warns of the mode report, and of each limit that is left out with its reason", func(t *testing.T) {
		for _, c := range []struct {
			service, command string
			want             []string
		}{
			{"", "", []string{"rate-limits-report rate_limits.mode"}},
			{"{caller: {rate: 5/s}}", "", []string{"rate-limits-report rate_limits.mode"}},
			{"{mode: enforce}", "", nil},
			{"{mode: enforce}", "{unlimited: true, reason: the gateway limits it}", []string{"rate-limits-none commands[0].rate_limit"}},
			{"{mode: none, reason: the gateway limits it}", "{unlimited: true, reason: the gateway limits it}", []string{"rate-limits-none rate_limits.mode"}},
		} {
			var got []string
			for _, w := range RateLimitWarnings(limited(t, "", c.service, "", c.command, "")) {
				got = append(got, w.Rule+" "+w.Path)
				if w.Rule == RuleRateLimitsNone && !strings.Contains(w.Message, "the gateway limits it") {
					t.Errorf("the warning %q does not name the reason", w.Message)
				}
			}
			if !slices.Equal(got, c.want) {
				t.Errorf("the limits %q %q gave the warnings %q, want %q", c.service, c.command, got, c.want)
			}
		}
	})

	t.Run("ST-DECL-INV124-T D: A new declaration states the mode enforce and the default numbers, with no example content too", func(t *testing.T) {
		empty, err := Scaffold("billing", "rest-crud", "go", nil, "m", "{{service}}", "{{module}}", true)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(empty), "rate_limits:\n    mode: enforce\n    caller:\n        rate: 20/s\n        burst: 200\n    tenant:\n        rate: 200/s\n        burst: 1000\n") {
			t.Errorf("the empty declaration is\n%s", empty)
		}
		service, err := parser.ParseServiceDeclarationFromBytes(empty, "service.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if faults := limitFaults(service); len(faults) != 0 {
			t.Errorf("the written limits have the faults %v", faults)
		}
		if w := RateLimitWarnings(service); len(w) != 0 {
			t.Errorf("the written limits gave %v", w)
		}
		if other, err := Scaffold("shop", "browser-service", "go", nil, "m", "{{service}}", "{{module}}", false); err != nil || strings.Contains(string(other), "rate_limits") {
			t.Errorf("a service that counts no request states limits: %s %v", other, err)
		}
		example := "kind: service\nname: {{service}}\narchetype: rpc-service\nlanguage: go\n"
		if _, err := Scaffold("greeter", "rpc-service", "go", []byte(example), "m", "{{service}}", "{{module}}", true); err == nil {
			t.Error("an example with no rate limits passed")
		}
		if _, err := Scaffold("greeter", "rpc-service", "go", []byte(example+"rate_limits: {mode: enforce}\n"), "m", "{{service}}", "{{module}}", true); err != nil {
			t.Error(err)
		}
	})
	t.Run("ST-DECL-INV124-T E: A change to the mode enforce and each lower limit is named, and no other change is", func(t *testing.T) {
		enforce := "{mode: enforce, caller: {rate: 20/s, burst: 200}, tenant: {rate: 200/s, burst: 1000}}"
		plain := limited(t, "", enforce, "", "", "")
		routes := limited(t, "", enforce, "{list: {caller: {rate: 5/s, burst: 10}}}", "{caller: {rate: 60/m, burst: 60}}", "{unlimited: true, reason: health}")
		single := "{kind: single}"
		for _, c := range []struct {
			name       string
			base, head *types.ServiceDeclaration
			want       []string
		}{
			{"no change", routes, routes, nil},
			{"nothing stated to the same numbers with enforce", limited(t, "", "", "", "", ""), plain, []string{"rate_limits.mode changes from report to enforce"}},
			{"none to enforce", limited(t, "", "{mode: none, reason: x}", "", "", ""), plain, []string{"rate_limits.mode changes from none to enforce"}},
			{"none to report", limited(t, "", "{mode: none, reason: x}", "", "", ""), limited(t, "", "", "", "", ""), nil},
			{"enforce to none", plain, limited(t, "", "{mode: none, reason: x}", "", "", ""), nil},
			{"a lower rate, and a higher tenant", plain, limited(t, "", "{mode: enforce, caller: {rate: 1199/m, burst: 200}, tenant: {rate: 201/s, burst: 1001}}", "", "", ""),
				[]string{"rate_limits.caller is lower: it was 20/s with a burst of 200 and is 1199/m with a burst of 200"}},
			{"the same rate in another unit", plain, limited(t, "", "{mode: enforce, caller: {rate: 1200/m, burst: 200}}", "", "", ""), nil},
			{"a smaller burst of the tenant", plain, limited(t, "", "{mode: report, tenant: {rate: 200/s}}", "", "", ""), []string{"rate_limits.tenant is lower"}},
			{"a limit of its own below that of the service", plain, routes, []string{"the rate limit of list of the collection invoices.caller", "the rate limit of the command send-campaign.caller"}},
			{"a limit in place of unlimited", routes, limited(t, "", enforce, "{list: {caller: {rate: 5/s, burst: 10}}}", "{caller: {rate: 60/m, burst: 60}}", ""),
				[]string{"the rate limit of the query open-invoices.caller is lower: it was no limit", "the rate limit of the query open-invoices.tenant is lower: it was no limit"}},
			{"a limit of its own taken away", routes, plain, []string{"open-invoices.caller", "open-invoices.tenant"}},
			{"a service of one tenant", limited(t, single, "", "", "", ""), limited(t, single, "", "", "", ""), nil},
			{"a wrong limit", plain, limited(t, "", "{mode: enforce, caller: {rate: fast}}", "", "", ""), nil},
		} {
			got := RateLimitChanges(c.base, c.head)
			if len(got) != len(c.want) {
				t.Errorf("%s: %q, want %q", c.name, got, c.want)
				continue
			}
			for i, want := range c.want {
				if !strings.Contains(got[i], want) {
					t.Errorf("%s: %q, want %q", c.name, got[i], want)
				}
			}
		}
	})
}
