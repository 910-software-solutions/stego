package compiler

import (
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// rateLimitData is the rate limits of the declaration as the runtime wiring writes them for service.Limits
// (ST-DECL-EN30, ST-SUP-RP14-LC19), with each default in place.
type rateLimitData struct {
	Mode           string
	Caller, Tenant string
	Routes         []routeLimitData
}

// routeLimitData is the limit of one route: its member in STEGO_RATE_LIMITS, its pattern in the main router and its full
// gRPC method, and its numbers.
type routeLimitData struct {
	Name           string
	Patterns       []string
	Unlimited      bool
	Caller, Tenant string
}

// budgetLiteral gives a limit as the Go literal of service.Budget, or nothing for no limit.
func budgetLiteral(l *types.RateLimit) (string, error) {
	if l == nil {
		return "", nil
	}
	rate, burst, _, err := l.Numbers()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("service.Budget{Rate: %q, Burst: %d}", rate, burst), nil
}

// rateLimits gives the rate limits of the service. operations gives the pattern of each operation of a collection, by
// <collection>.<operation>, as the rest-api component registers it, and streams the queries that gRPC alone serves.
func rateLimits(svc *types.ServiceDeclaration, operations map[string]string, streams map[string]bool) (rateLimitData, error) {
	limits := svc.ResolvedRateLimits()
	data := rateLimitData{Mode: limits.Mode}
	var err error
	if data.Caller, err = budgetLiteral(limits.Caller); err != nil {
		return data, err
	}
	if data.Tenant, err = budgetLiteral(limits.Tenant); err != nil {
		return data, err
	}
	if limits.Mode == types.RateLimitsNone {
		return data, nil
	}
	add := func(name string, l *types.RouteLimit, patterns ...string) error {
		route := routeLimitData{Name: name, Patterns: patterns, Unlimited: l.Unlimited}
		if route.Caller, err = budgetLiteral(l.Caller); err != nil {
			return fmt.Errorf("the rate limit of %s: %w", name, err)
		}
		if route.Tenant, err = budgetLiteral(l.Tenant); err != nil {
			return fmt.Errorf("the rate limit of %s: %w", name, err)
		}
		if len(patterns) == 0 {
			return fmt.Errorf("the rate limit of %s has no route: no component serves it", name)
		}
		data.Routes = append(data.Routes, route)
		return nil
	}
	for _, c := range svc.Collections {
		for _, op := range c.Operations {
			l := c.RateLimitOf(op)
			if l == nil {
				continue
			}
			var patterns []string
			if pattern := operations[c.Name+"."+string(op)]; pattern != "" {
				patterns = append(patterns, pattern)
			}
			if err := add("collections."+c.Name+"."+string(op), l, patterns...); err != nil {
				return data, err
			}
		}
	}
	// A command and a query have one bucket for HTTP and gRPC, so a caller does not get two by using both.
	declared := func(route, method string, last int, stream bool) []string {
		var patterns []string
		if verb, target, ok := strings.Cut(route, " "); ok && !stream {
			patterns = append(patterns, verb+" "+strings.TrimSuffix(types.VersionBase(svc.BasePath, last), "/")+target)
		}
		if method != "" {
			patterns = append(patterns, "/"+method)
		}
		return patterns
	}
	for _, c := range svc.Commands {
		if c.RateLimit != nil {
			if err := add("commands."+c.Name, c.RateLimit, declared(c.Route, c.Method, c.LastVersion, false)...); err != nil {
				return data, err
			}
		}
	}
	for _, q := range svc.Queries {
		if q.RateLimit != nil {
			if err := add("queries."+q.Name, q.RateLimit, declared(q.Route, q.Method, q.LastVersion, streams[q.Name])...); err != nil {
				return data, err
			}
		}
	}
	return data, nil
}
