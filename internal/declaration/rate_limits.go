package declaration

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The rules of the rate limits (ST-DECL-INV124): a fault, and the two warnings.
const (
	ruleRateLimits       = "rate-limits"
	RuleRateLimitsReport = "rate-limits-report"
	RuleRateLimitsNone   = "rate-limits-none"
)

// routeLimits calls each for the limit of each route that states one, with its path in the declaration and a name for a
// person, in the order of the declaration.
func routeLimits(service *types.ServiceDeclaration, each func(path, name string, limit *types.RouteLimit)) {
	for _, c := range service.Collections {
		for _, operation := range slices.Sorted(maps.Keys(c.RateLimits)) {
			name := fmt.Sprintf("the operation %s of the collection %q", operation, c.Name)
			if operation == types.DefaultRouteLimit {
				name = fmt.Sprintf("the operations of the collection %q", c.Name)
			}
			each("collections."+c.Name+".rate_limits."+operation, name, c.RateLimits[operation])
		}
	}
	for i, c := range service.Commands {
		if c.RateLimit != nil {
			each(fmt.Sprintf("commands[%d].rate_limit", i), fmt.Sprintf("the command %q", c.Name), c.RateLimit)
		}
	}
	for i, q := range service.Queries {
		if q.RateLimit != nil {
			each(fmt.Sprintf("queries[%d].rate_limit", i), fmt.Sprintf("the query %q", q.Name), q.RateLimit)
		}
	}
}

// validateRateLimits enforces ST-DECL-INV124 on the limits of the service and of each route.
func validateRateLimits(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	fault := func(path, found, message string, allowed ...string) {
		faults = append(faults, ValidationError{Category: "service", Rule: ruleRateLimits, Path: path, Found: found, Allowed: allowed, Message: message + " (ST-DECL-INV124)"})
	}
	numbers := func(path string, caller, tenant *types.RateLimit) {
		for _, part := range []struct {
			name  string
			limit *types.RateLimit
		}{{"caller", caller}, {"tenant", tenant}} {
			if part.limit == nil {
				continue
			}
			if part.name == "tenant" && service.SingleTenant() {
				fault(path+".tenant", "", "a service of the tenancy kind single has one tenant, so it takes no limit of a tenant; remove it")
				continue
			}
			if _, _, field, err := part.limit.Numbers(); err != nil {
				found := part.limit.Rate
				if field == "burst" {
					found = part.limit.Burst
				}
				fault(path+"."+part.name+"."+field, found, err.Error())
			}
		}
	}
	if l := service.RateLimits; l != nil {
		stated := l.Caller != nil || l.Tenant != nil
		switch l.Mode {
		case "", types.RateLimitsEnforce, types.RateLimitsReport:
			if l.Reason != "" {
				fault("rate_limits.reason", l.Reason, "a reason stands only beside the mode none")
			}
		case types.RateLimitsNone:
			if blank(l.Reason) {
				fault("rate_limits.reason", "", "the mode none must state the reason why the service has no limit")
			}
			if stated {
				fault("rate_limits.mode", l.Mode, "the mode none stands beside no limit of a caller or a tenant; remove them or change the mode")
			}
		default:
			fault("rate_limits.mode", l.Mode, "the mode of the rate limits is enforce, report or none", types.RateLimitsEnforce, types.RateLimitsReport, types.RateLimitsNone)
		}
		numbers("rate_limits", l.Caller, l.Tenant)
	}
	for _, c := range service.Collections {
		for _, operation := range slices.Sorted(maps.Keys(c.RateLimits)) {
			if operation != types.DefaultRouteLimit && !slices.Contains(c.Operations, types.Operation(operation)) {
				allowed := []string{types.DefaultRouteLimit}
				for _, op := range c.Operations {
					allowed = append(allowed, string(op))
				}
				fault("collections."+c.Name+".rate_limits."+operation, operation, fmt.Sprintf("a limit of the collection %q names one of its operations or default", c.Name), allowed...)
			}
		}
	}
	routeLimits(service, func(path, name string, l *types.RouteLimit) {
		switch {
		case l == nil || !l.Unlimited && l.Caller == nil && l.Tenant == nil:
			fault(path, "", "the limit of "+name+" states no limit; give caller, tenant or both, or unlimited: true with a reason")
			return
		case l.Unlimited && blank(l.Reason):
			fault(path+".reason", "", "unlimited must state the reason why "+name+" has no limit")
		case !l.Unlimited && l.Reason != "":
			fault(path+".reason", l.Reason, "a reason stands only beside unlimited: true")
		}
		if l.Unlimited && (l.Caller != nil || l.Tenant != nil) {
			fault(path+".unlimited", "true", "unlimited stands beside no limit of a caller or a tenant; remove one of the two")
		}
		if service.RateLimits != nil && service.RateLimits.Mode == types.RateLimitsNone && !l.Unlimited {
			fault(path, "", "the mode of the service is none, so "+name+" can have no limit; change the mode or remove the limit")
		}
		numbers(path, l.Caller, l.Tenant)
	})
	return faults
}

// validateRateLimitsServed refuses rate limits in a service with no part that counts requests, such as a browser-service:
// it would accept each request while its declaration says that it does not.
func validateRateLimitsServed(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if !facts.RateLimitsUnserved {
		return nil
	}
	path := ""
	if service.RateLimits != nil {
		path = "rate_limits"
	}
	routeLimits(service, func(route, _ string, _ *types.RouteLimit) {
		if path == "" {
			path = route
		}
	})
	if path == "" {
		return nil
	}
	return []ValidationError{{Category: "service", Rule: ruleRateLimits, Path: path,
		Message: "no component of this service counts requests, so the rate limits would have no effect: the components command and query serve them; remove the limits (ST-DECL-INV124)"}}
}

// RateLimitWarnings gives the warnings of ST-DECL-INV124 of a service that serves an API on the runtime data path: one
// for a mode that refuses nothing, and one, with the reason, for the service or for each route that has no limit.
func RateLimitWarnings(service *types.ServiceDeclaration) []ValidationError {
	var warnings []ValidationError
	warn := func(rule, path, found, message string) {
		warnings = append(warnings, ValidationError{Category: "service", Rule: rule, Path: path, Found: found, Message: message + " (ST-DECL-INV124)"})
	}
	switch limits := service.ResolvedRateLimits(); limits.Mode {
	case types.RateLimitsReport:
		warn(RuleRateLimitsReport, "rate_limits.mode", limits.Mode, "the service counts the requests of each caller and tenant, reports those over the limit and refuses none; read the counter request.limited, give a number to each caller that needs more, and then write rate_limits: {mode: enforce}")
	case types.RateLimitsNone:
		warn(RuleRateLimitsNone, "rate_limits.mode", limits.Mode, "the service has no rate limit, because: "+strings.TrimSpace(limits.Reason))
		return warnings
	}
	routeLimits(service, func(path, name string, l *types.RouteLimit) {
		if l != nil && l.Unlimited {
			warn(RuleRateLimitsNone, path, "unlimited", name+" has no rate limit, because: "+strings.TrimSpace(l.Reason))
		}
	})
	return warnings
}
