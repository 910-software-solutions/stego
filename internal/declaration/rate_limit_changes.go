package declaration

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// RateLimitChanges gives a sentence for each change of head against base that can refuse a request which the base
// serves: the mode enforce in place of report or none, and a lower limit of the service or of a route that both have.
// A client can meet a 429 that it did not know, so the author tells the clients first. It compares no number with a base
// or a head that has no limit: the base has none to compare with, and the head refuses nothing, in no deployment.
func RateLimitChanges(base, head *types.ServiceDeclaration) []string {
	was, is := base.ResolvedRateLimits(), head.ResolvedRateLimits()
	var changes []string
	if is.Mode == types.RateLimitsEnforce && was.Mode != types.RateLimitsEnforce {
		changes = append(changes, fmt.Sprintf("rate_limits.mode changes from %s to enforce, so a caller over a limit now gets a 429", was.Mode))
	}
	if was.Mode == types.RateLimitsNone || is.Mode == types.RateLimitsNone {
		return changes
	}
	compare := func(path string, was, is *types.RateLimit) {
		if lowerLimit(was, is) {
			changes = append(changes, fmt.Sprintf("%s is lower: it was %s and is %s", path, limitText(was), limitText(is)))
		}
	}
	compare("rate_limits.caller", was.Caller, is.Caller)
	compare("rate_limits.tenant", was.Tenant, is.Tenant)
	before := effectiveLimits(base, was)
	for _, route := range effectiveLimits(head, is) {
		i := slices.IndexFunc(before, func(b effectiveLimit) bool { return b.path == route.path })
		if i < 0 {
			continue
		}
		// A route that takes from the service budget in both has the sentence of that budget.
		if old := before[i]; old.ownCaller || route.ownCaller {
			compare(route.path+".caller", old.caller, route.caller)
		}
		if old := before[i]; old.ownTenant || route.ownTenant {
			compare(route.path+".tenant", old.tenant, route.tenant)
		}
	}
	return changes
}

// effectiveLimit is the limit of one route with that of the service in place of what the route does not state. A nil part
// has no limit.
type effectiveLimit struct {
	path                 string
	caller, tenant       *types.RateLimit
	ownCaller, ownTenant bool
}

// effectiveLimits gives the limit of each route of the service, in the order of the declaration.
func effectiveLimits(service *types.ServiceDeclaration, budget types.RateLimits) []effectiveLimit {
	var limits []effectiveLimit
	add := func(path string, own *types.RouteLimit) {
		l := effectiveLimit{path: path, caller: budget.Caller, tenant: budget.Tenant}
		if own != nil && own.Unlimited {
			l.caller, l.tenant, l.ownCaller, l.ownTenant = nil, nil, true, true
		} else if own != nil {
			if own.Caller != nil {
				l.caller, l.ownCaller = own.Caller, true
			}
			if own.Tenant != nil {
				l.tenant, l.ownTenant = own.Tenant, true
			}
		}
		limits = append(limits, l)
	}
	for _, c := range service.Collections {
		for _, operation := range c.Operations {
			add("the rate limit of "+string(operation)+" of the collection "+c.Name, c.RateLimitOf(operation))
		}
	}
	for _, c := range service.Commands {
		add("the rate limit of the command "+c.Name, c.RateLimit)
	}
	for _, q := range service.Queries {
		add("the rate limit of the query "+q.Name, q.RateLimit)
	}
	return limits
}

// lowerLimit tells whether is gives fewer requests than was: a limit in place of none, a lower rate or a smaller burst. A
// limit that checking refuses is no lower one, because its fault says more.
func lowerLimit(was, is *types.RateLimit) bool {
	rate, burst := hourly(is)
	if rate == 0 {
		return false
	}
	if was == nil {
		return true
	}
	oldRate, oldBurst := hourly(was)
	return rate < oldRate || burst < oldBurst
}

// hourly gives the requests of one hour at the rate of l, and its burst, or two zeros for no limit or a wrong one.
func hourly(l *types.RateLimit) (int, int) {
	if l == nil {
		return 0, 0
	}
	rate, burst, _, err := l.Numbers()
	if err != nil {
		return 0, 0
	}
	number, unit, _ := strings.Cut(rate, "/")
	count, _ := strconv.Atoi(number)
	return count * map[string]int{"s": 3600, "m": 60, "h": 1}[unit], burst
}

// limitText gives the limit as a person reads it.
func limitText(l *types.RateLimit) string {
	if l == nil {
		return "no limit"
	}
	if l.Burst == "" {
		return l.Rate
	}
	return l.Rate + " with a burst of " + l.Burst
}
