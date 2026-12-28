package service

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// RateLimitsSetting is one JSON object with the rate limits that the deployment changes (ST-SUP-RP14-LC20).
const RateLimitsSetting = "STEGO_RATE_LIMITS"

// The bounds of the value of RateLimitsSetting.
const (
	maxRateLimits    = 64 << 10
	maxOwnRateLimits = 100
	// maxOwnID is the longest name of one caller: an issuer, a space and a subject.
	maxOwnID = 2*authn.MaxSubjectBytes + 1
)

// LimitMode is the mode of the rate limits of a service (ST-DECL-INV124). The zero value is LimitReport.
type LimitMode string

const (
	// LimitEnforce refuses a request over a limit.
	LimitEnforce LimitMode = "enforce"
	// LimitReport serves a request over a limit, and counts and reports it.
	LimitReport LimitMode = "report"
	// LimitNone has no limit but those that the runtime itself fixes.
	LimitNone LimitMode = "none"
)

// Budget is a rate and a burst as the declaration and RateLimitsSetting state them: a rate of the form <number>/s, /m
// or /h, and a burst, where 0 is the number of the rate. The zero value states no limit.
type Budget struct {
	Rate  string
	Burst int
}

// rate gives the limit of b, and the zero Rate for the zero Budget.
func (b Budget) rate() (limit.Rate, error) {
	if b == (Budget{}) {
		return limit.Rate{}, nil
	}
	return limit.ParseRate(b.Rate, b.Burst)
}

// Limits are the declared rate limits of the service (ST-DECL-EN30).
type Limits struct {
	Mode LimitMode
	// Caller and Tenant are the service budget of one verified caller and of one tenant.
	Caller, Tenant Budget
	// Routes are the routes that declare a limit of their own, or none.
	Routes []RouteLimit
}

// RouteLimit is the declared limit of one route.
type RouteLimit struct {
	// Name is the member of the route in RateLimitsSetting, such as commands.send-campaign.
	Name string
	// Patterns are the pattern of the route in the main router, such as POST /api/v1/commands/send-campaign, and the
	// full gRPC method, such as /orders.v1.Orders/SendCampaign, for each transport that serves it. They share one bucket.
	Patterns []string
	// Unlimited tells that the route takes from no bucket.
	Unlimited bool
	// Caller and Tenant are the limits of the route. For one that it does not state, it takes from the service budget.
	Caller, Tenant Budget
}

// limits are the limits that the service applies: those of the declaration with the changes of the deployment.
type limits struct {
	mode           LimitMode
	caller, tenant limit.Rate
	routes         map[string]*routeLimit
	tenants        map[string]limit.Rate
	// callers are the budgets of single callers by authn.Identity.Person, and accounts tells that one of them is that of
	// an account (nameCallers).
	callers  map[string]limit.Rate
	accounts bool
}

// routeLimit is the limit of one route. The zero Rate takes from the service budget.
type routeLimit struct {
	name           string
	unlimited      bool
	caller, tenant limit.Rate
	// fixed tells that the runtime fixes the caller limit of the route: it holds in each mode, and no declaration and
	// no deployment changes it.
	fixed bool
}

// newLimits checks the declared limits and changes them by the value of RateLimitsSetting, which is nil when the
// environment holds none (ST-SUP-RP14-LC20).
func newLimits(declared Limits, single bool, value *string) (*limits, error) {
	l := &limits{mode: declared.Mode, routes: map[string]*routeLimit{}}
	if l.mode == "" {
		l.mode = LimitReport
	}
	if l.mode != LimitEnforce && l.mode != LimitReport && l.mode != LimitNone {
		return nil, errors.New("service: the mode of the declared rate limits must be enforce, report or none")
	}
	var err error
	if l.caller, err = declared.Caller.rate(); err != nil {
		return nil, fmt.Errorf("service: the declared rate limit of a caller: %w", err)
	}
	if l.tenant, err = declared.Tenant.rate(); err != nil {
		return nil, fmt.Errorf("service: the declared rate limit of a tenant: %w", err)
	}
	byName := map[string]*routeLimit{}
	tenantLimit := declared.Tenant != Budget{}
	for _, d := range declared.Routes {
		r := &routeLimit{name: d.Name, unlimited: d.Unlimited}
		if r.caller, err = d.Caller.rate(); err != nil {
			return nil, fmt.Errorf("service: the declared rate limit of a caller of %s: %w", d.Name, err)
		}
		if r.tenant, err = d.Tenant.rate(); err != nil {
			return nil, fmt.Errorf("service: the declared rate limit of a tenant of %s: %w", d.Name, err)
		}
		tenantLimit = tenantLimit || !r.tenant.IsZero()
		if d.Name == "" || len(d.Patterns) == 0 || byName[d.Name] != nil || d.Unlimited != (r.caller.IsZero() && r.tenant.IsZero()) {
			return nil, errors.New("service: a declared rate limit of a route needs a name of its own, a pattern and either a limit or unlimited")
		}
		byName[d.Name] = r
		for _, pattern := range d.Patterns {
			if l.routes[pattern] != nil {
				return nil, errors.New("service: two declared rate limits have the route " + pattern)
			}
			l.routes[pattern] = r
		}
	}
	if single && tenantLimit {
		return nil, errors.New("service: a service of one tenant has no rate limit of a tenant")
	}
	if value == nil {
		return l, nil
	}
	return l, l.deploy(*value, single, byName)
}

// limitsFault is a fault of the value of RateLimitsSetting. Its text holds fixed member names and never a value.
func limitsFault(problem string) error { return settingError(RateLimitsSetting, problem) }

// nameCallers reads the names of the members of callers, and keys the budgets by authn.Identity.Person
// (ST-SUP-RP14-LC20). A name is that of a person with an account, <subjectType>:<account>, which is the text that the event
// request.over_limit gives, or the sign-in of a caller with none, <issuer> <subject>. A subject alone is refused: each
// issuer gives its own subjects, so the budget could go to another person.
func (l *limits) nameCallers(subjectType string, issuers []string) error {
	named := make(map[string]limit.Rate, len(l.callers))
	for name, rate := range l.callers {
		if account, ok := strings.CutPrefix(name, subjectType+":"); ok && authn.ValidAccount(account) {
			named[account] = rate
			l.accounts = true
			continue
		}
		// No issuer holds a space, so the first one ends it.
		issuer, subject, _ := strings.Cut(name, " ")
		if !slices.Contains(issuers, issuer) || !authn.ValidSubject(subject) {
			return limitsFault("holds under callers a member that is not the subject type and the account of a person, such as user:<account>, or an issuer that the service trusts, a space and a subject")
		}
		named[authn.Principal{Issuer: issuer, Subject: subject}.Key()] = rate
	}
	l.callers = named
	return nil
}

// callerRate is the number of one caller for the service, and whether the caller has one of its own: that of its account,
// or of its sign-in, or that of each caller.
func (l *limits) callerRate(identity authn.Identity) (rate limit.Rate, own bool) {
	if rate, own = l.callers[identity.Person()]; own {
		return rate, true
	}
	if rate, own = l.callers[identity.Principal().Key()]; own {
		return rate, true
	}
	return l.caller, false
}

// deploy changes the limits by the value of RateLimitsSetting, and logs which parts it changed, by count.
func (l *limits) deploy(value string, single bool, byName map[string]*routeLimit) error {
	if l.mode == LimitNone {
		return limitsFault("must not be set: the declaration states the mode none")
	}
	if len(value) > maxRateLimits {
		return limitsFault("holds more than 64 KiB")
	}
	top, err := members([]byte(value))
	if err != nil {
		return limitsFault("is not one JSON object with each member one time")
	}
	budget := func(raw json.RawMessage, where string) (limit.Rate, error) {
		rate, err := readBudget(raw)
		if err != nil {
			return limit.Rate{}, limitsFault("holds under " + where + " a limit that is not a rate, such as 20/s, and a burst within their bounds")
		}
		return rate, nil
	}
	noTenant := func(where string) error {
		if single {
			return limitsFault("must not hold " + where + ": the service has one tenant")
		}
		return nil
	}
	own := func(raw json.RawMessage, where string) (map[string]limit.Rate, error) {
		entries, err := members(raw)
		if err != nil {
			return nil, limitsFault("holds a member " + where + " that is not one JSON object with each member one time")
		}
		if len(entries) > maxOwnRateLimits {
			return nil, limitsFault("holds more than 100 members under " + where)
		}
		rates := make(map[string]limit.Rate, len(entries))
		for id, raw := range entries {
			if id == "" || len(id) > maxOwnID {
				return nil, limitsFault("holds under " + where + " a member that is not an ID")
			}
			if rates[id], err = budget(raw, where); err != nil {
				return nil, err
			}
		}
		return rates, nil
	}
	for name, raw := range top {
		switch name {
		case "mode":
			var mode string
			if json.Unmarshal(raw, &mode) != nil || mode != string(LimitEnforce) && mode != string(LimitReport) {
				return limitsFault("holds a mode that is not enforce or report")
			}
			l.mode = LimitMode(mode)
		case "caller":
			if l.caller, err = budget(raw, name); err != nil {
				return err
			}
		case "tenant":
			if err := noTenant(name); err != nil {
				return err
			}
			if l.tenant, err = budget(raw, name); err != nil {
				return err
			}
		case "tenants":
			if err := noTenant(name); err != nil {
				return err
			}
			if l.tenants, err = own(raw, name); err != nil {
				return err
			}
		case "callers":
			if l.callers, err = own(raw, name); err != nil {
				return err
			}
		case "routes":
			if err := l.deployRoutes(raw, byName, budget, noTenant); err != nil {
				return err
			}
		default:
			return limitsFault("holds a member that is not mode, caller, tenant, routes, tenants or callers")
		}
	}
	return nil
}

// deployRoutes changes the numbers of the routes that declare a limit of their own.
func (l *limits) deployRoutes(raw json.RawMessage, byName map[string]*routeLimit, budget func(json.RawMessage, string) (limit.Rate, error),
	noTenant func(string) error) error {
	entries, err := members(raw)
	if err != nil {
		return limitsFault("holds a member routes that is not one JSON object with each member one time")
	}
	for name, raw := range entries {
		route := byName[name]
		if route == nil {
			return limitsFault("holds under routes a member that is no route with a declared limit")
		}
		numbers, err := members(raw)
		if err != nil || len(numbers) == 0 {
			return limitsFault("holds under routes a member that is not one JSON object with caller, tenant or both")
		}
		for part, raw := range numbers {
			var number *limit.Rate
			switch part {
			case "caller":
				number = &route.caller
			case "tenant":
				if err := noTenant(part); err != nil {
					return err
				}
				number = &route.tenant
			default:
				return limitsFault("holds under routes a member that is not caller or tenant")
			}
			if number.IsZero() {
				return limitsFault("holds under routes a limit that the declaration does not give that route")
			}
			if *number, err = budget(raw, "routes"); err != nil {
				return err
			}
		}
	}
	return nil
}

// readBudget reads one limit of RateLimitsSetting: an object with the member rate, and with burst when it states one.
func readBudget(raw json.RawMessage) (limit.Rate, error) {
	parts, err := members(raw)
	if err != nil {
		return limit.Rate{}, err
	}
	var b Budget
	for name, raw := range parts {
		switch name {
		case "rate":
			err = json.Unmarshal(raw, &b.Rate)
		case "burst":
			// The burst 0 is no burst at all, and not the number of the rate, when the deployment writes it.
			if err = json.Unmarshal(raw, &b.Burst); err == nil && b.Burst < 1 {
				err = errors.New("the burst is less than 1")
			}
		default:
			err = errors.New("another member")
		}
		if err != nil {
			return limit.Rate{}, err
		}
	}
	return limit.ParseRate(b.Rate, b.Burst)
}

// members gives the members of raw, which must be one JSON object with nothing after it, and refuses a member that
// comes two times: encoding/json would take the last one without a word.
func members(raw []byte) (map[string]json.RawMessage, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	malformed := errors.New("not one JSON object with each member one time")
	if token, err := d.Token(); err != nil || token != json.Delim('{') {
		return nil, malformed
	}
	out := map[string]json.RawMessage{}
	for d.More() {
		token, err := d.Token()
		name, ok := token.(string)
		if err != nil || !ok || out[name] != nil {
			return nil, malformed
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return nil, malformed
		}
		out[name] = value
	}
	if _, err := d.Token(); err != nil || len(bytes.TrimSpace(raw[d.InputOffset():])) != 0 {
		return nil, malformed
	}
	return out, nil
}

// rateLimits reads RateLimitsSetting, or gives nil when the environment holds none. New reads the text, as it needs the
// declared limits for it.
func rateLimits() *string {
	if value, set := os.LookupEnv(RateLimitsSetting); set {
		return &value
	}
	return nil
}

// LimitsEvent is the event of the line of the rate limits at the start.
const LimitsEvent = "service.start.rate_limits"

// log writes the line of the rate limits at the start: the mode, whether the deployment changed it, and the count of
// the limits that the deployment changed, with no ID and no number (ST-SUP-RP14-LC20).
func (l *limits) log(ctx context.Context, declared *limits) {
	changed := len(l.tenants) + len(l.callers)
	if l.caller != declared.caller {
		changed++
	}
	if l.tenant != declared.tenant {
		changed++
	}
	seen := map[*routeLimit]bool{}
	for pattern, route := range l.routes {
		if was := declared.routes[pattern]; !seen[route] && was != nil {
			seen[route] = true
			if route.caller != was.caller {
				changed++
			}
			if route.tenant != was.tenant {
				changed++
			}
		}
	}
	message := "service: the rate limits refuse a request over a limit"
	switch l.mode {
	case LimitReport:
		message = "service: the rate limits report a request over a limit, and refuse none"
	case LimitNone:
		message = "service: the declaration states no rate limits"
	}
	slog.InfoContext(ctx, message, otel.SlogEventKey, LimitsEvent, "mode", string(l.mode), "mode_changed", l.mode != declared.mode, "limits_changed", changed)
}
