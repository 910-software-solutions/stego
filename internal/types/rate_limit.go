package types

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// The modes of the rate limits of a service (ST-DECL-INV124).
const (
	RateLimitsEnforce = "enforce"
	RateLimitsReport  = "report"
	RateLimitsNone    = "none"
)

// The numbers of the service budget that a declaration does not state (ST-DECL-EN30).
const (
	DefaultCallerRate  = "20/s"
	DefaultCallerBurst = 200
	DefaultTenantRate  = "200/s"
	DefaultTenantBurst = 1000
)

// The bounds of a rate and a burst (ST-DECL-INV124), which the limits runtime holds too (ST-SUP-RP32).
const (
	MaxRateNumber = 100_000
	MaxRateFill   = time.Hour
)

// RateLimits are the limits of the service (ST-DECL-EN30): the mode, and how many requests one verified caller and one
// tenant may send.
type RateLimits struct {
	// Mode is enforce, report or none. Empty is report.
	Mode string `yaml:"mode,omitempty"`
	// Reason is why the service has no limit. The mode none needs one.
	Reason string `yaml:"reason,omitempty"`
	// Caller is the budget of one verified caller, and Tenant that of all callers of one tenant. Nil is the default.
	Caller *RateLimit `yaml:"caller,omitempty"`
	Tenant *RateLimit `yaml:"tenant,omitempty"`
}

// RateLimit is a rate and a burst: at most Burst requests at one time, and then as many as Rate gives.
type RateLimit struct {
	// Rate is a whole number for each second, minute or hour, such as 20/s, 60/m or 10/h.
	Rate string `yaml:"rate"`
	// Burst is a whole number, as the declaration writes it, so that checking can name another value. Empty is the
	// number of the rate.
	Burst string `yaml:"burst,omitempty"`
}

// MarshalYAML writes the burst as the number that it is, with no quotes.
func (l RateLimit) MarshalYAML() (any, error) {
	type written RateLimit
	burst, whole := wholeNumber(l.Burst)
	if !whole {
		return written(l), nil
	}
	return struct {
		Rate  string `yaml:"rate"`
		Burst int    `yaml:"burst"`
	}{l.Rate, burst}, nil
}

// Numbers gives the rate and the burst of l, or what is wrong with them: the field, rate or burst, and the fault
// (ST-DECL-INV124).
func (l RateLimit) Numbers() (rate string, burst int, field string, err error) {
	number, unit, _ := strings.Cut(l.Rate, "/")
	per := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour}[unit]
	count, ok := wholeNumber(number)
	if per == 0 || !ok {
		return "", 0, "rate", fmt.Errorf("a rate is a whole number from 1 to %d and /s, /m or /h, such as 20/s", MaxRateNumber)
	}
	burst = count
	if l.Burst != "" {
		if burst, ok = wholeNumber(l.Burst); !ok {
			return "", 0, "burst", fmt.Errorf("a burst is a whole number from 1 to %d", MaxRateNumber)
		}
	}
	if int64(burst)*int64(per/time.Second) > int64(count)*int64(MaxRateFill/time.Second) {
		return "", 0, "burst", errors.New("the rate needs more than one hour to fill the burst; give a smaller burst or a higher rate")
	}
	return l.Rate, burst, "", nil
}

// wholeNumber reads a whole number from 1 to MaxRateNumber with no sign and no zero in front.
func wholeNumber(text string) (int, bool) {
	number, err := strconv.Atoi(text)
	return number, err == nil && strconv.Itoa(number) == text && number >= 1 && number <= MaxRateNumber
}

// RouteLimit is the limit of one route (ST-DECL-EN30): a caller limit, a tenant limit or both, each with a bucket of its
// own, or unlimited with a reason. For the one that it does not state, the route takes from the service budget.
type RouteLimit struct {
	Unlimited bool       `yaml:"unlimited,omitempty"`
	Reason    string     `yaml:"reason,omitempty"`
	Caller    *RateLimit `yaml:"caller,omitempty"`
	Tenant    *RateLimit `yaml:"tenant,omitempty"`
}

// DefaultRateLimits are the rate limits with the default numbers in view and the given mode, which a new declaration
// states (ST-DECL-CLI01). A service of one tenant has no limit of a tenant.
func DefaultRateLimits(mode string, single bool) *RateLimits {
	l := &RateLimits{Mode: mode, Caller: &RateLimit{Rate: DefaultCallerRate, Burst: strconv.Itoa(DefaultCallerBurst)}}
	if !single {
		l.Tenant = &RateLimit{Rate: DefaultTenantRate, Burst: strconv.Itoa(DefaultTenantBurst)}
	}
	return l
}

// SingleTenant tells whether the tenancy kind of the service is single.
func (s *ServiceDeclaration) SingleTenant() bool {
	return s.Tenancy != nil && s.Tenancy.Kind == "single"
}

// ResolvedRateLimits gives the rate limits of the service with each default in place: the mode report and the default
// numbers. A service with the mode none has no numbers.
func (s *ServiceDeclaration) ResolvedRateLimits() RateLimits {
	resolved := *DefaultRateLimits(RateLimitsReport, s.SingleTenant())
	if s.RateLimits == nil {
		return resolved
	}
	if s.RateLimits.Mode == RateLimitsNone {
		return RateLimits{Mode: RateLimitsNone, Reason: s.RateLimits.Reason}
	}
	if s.RateLimits.Mode != "" {
		resolved.Mode = s.RateLimits.Mode
	}
	if s.RateLimits.Caller != nil {
		resolved.Caller = s.RateLimits.Caller
	}
	if s.RateLimits.Tenant != nil {
		resolved.Tenant = s.RateLimits.Tenant
	}
	return resolved
}

// DefaultRouteLimit is the member of the rate limits of a collection for each operation that it does not name.
const DefaultRouteLimit = "default"

// RateLimitOf gives the limit of the operation of the collection: that of the operation, and for each part that it does
// not state that of default, or nil when the operation takes from the service budget only. The nearest one wins, and the
// caller and the tenant resolve apart (ST-DECL-EN30).
func (c Collection) RateLimitOf(op Operation) *RouteLimit {
	own, byDefault := c.RateLimits[string(op)], c.RateLimits[DefaultRouteLimit]
	if own == nil {
		return byDefault
	}
	if own.Unlimited || byDefault == nil || byDefault.Unlimited {
		return own
	}
	merged := *own
	if merged.Caller == nil {
		merged.Caller = byDefault.Caller
	}
	if merged.Tenant == nil {
		merged.Tenant = byDefault.Tenant
	}
	return &merged
}
