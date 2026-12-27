package probe

import (
	"context"
	"slices"
	"sync"
	"time"

	"go.opentelemetry.io/otel/trace"
)

// The values of the field limit of request.limited and request.over_limit: whose bucket held no token.
const (
	LimitCaller = "caller"
	LimitTenant = "tenant"
)

// The values of the field outcome of request.limited and request.over_limit. Refused is a request that the limit
// refused, Reported one that the mode report let through, and Untracked one that was not counted, because the table of
// the limits was full.
const (
	RequestRefused   = "refused"
	RequestReported  = "reported"
	RequestUntracked = "untracked"
)

// NoRoute is the value of the field route for a request that no route matches.
const NoRoute = "none"

// The bounds of request.over_limit (ST-SUP-RP12-LC24).
const (
	overLimitEvery = time.Minute
	overLimitMost  = 20
	// overLimitCaller is the most events of one caller in overLimitEvery, so that one caller over its limit on many
	// routes leaves events that name the others (security review of 01a2b7e1, L3).
	overLimitCaller = 3
)

// OverLimit is one request over a limit. Route is the registered pattern or gRPC method, never the path of the request,
// so that the route has a bounded set of values. Tenant and Principal are opaque IDs, which only the event carries.
type OverLimit struct {
	Route, Limit, Outcome string
	Tenant, Principal     string
}

// overLimits bounds request.over_limit. sent holds the time of the last event of each caller, route and limit for one
// minute, so it holds at most overLimitMost entries.
type overLimits struct {
	mu   sync.Mutex
	now  func() time.Time
	sent map[OverLimit]time.Time
	held int64
}

// admit tells whether the event of key may be sent now, and gives the count of the events held back before it.
func (l *overLimits) admit(key OverLimit) (int64, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.now != nil {
		now = l.now()
	}
	own := 0
	for k, at := range l.sent {
		if now.Sub(at) >= overLimitEvery {
			delete(l.sent, k)
		} else if k.Principal == key.Principal {
			own++
		}
	}
	if _, sent := l.sent[key]; sent || own >= overLimitCaller || len(l.sent) >= overLimitMost {
		l.held++
		return 0, false
	}
	if l.sent == nil {
		l.sent = map[OverLimit]time.Time{}
	}
	l.sent[key] = now
	held := l.held
	l.held = 0
	return held, true
}

// overLimit adds one to request.limited and sends request.over_limit within its bound. A request that was not counted
// has no event, because it is not known to be over a limit. A value outside its set is dropped and counted.
func (c *core) overLimit(ctx context.Context, o OverLimit) {
	if o.Route == "" || !slices.Contains([]string{LimitCaller, LimitTenant}, o.Limit) ||
		!slices.Contains([]string{RequestRefused, RequestReported, RequestUntracked}, o.Outcome) {
		c.dropped.Add(1)
		return
	}
	values := []Value{Enum(o.Route), Enum(o.Limit), Enum(o.Outcome)}
	c.send(&record{obs: requestLimited, count: 1, time: time.Now(), values: values})
	if o.Outcome == RequestUntracked {
		return
	}
	// The bound is one for a caller, a route and a limit, whatever the outcome and the tenant.
	held, ok := c.overLimits.admit(OverLimit{Route: o.Route, Limit: o.Limit, Principal: o.Principal})
	if !ok {
		return
	}
	c.send(&record{obs: requestOverLimit, count: 1, time: time.Now(), values: append(slices.Clone(values), Integer(held)),
		spanCtx: trace.SpanContextFromContext(ctx), tenant: cleanText(o.Tenant), principal: cleanText(o.Principal), operation: cleanText(o.Route)})
}

// OverLimit counts a request over its limit, and shows who sent it at a bounded rate (ST-SUP-RP12-LC24).
func (r *Runtime) OverLimit(ctx context.Context, o OverLimit) { r.core.overLimit(ctx, o) }

// OverLimit records a request over its limit.
func (r *Recorder) OverLimit(ctx context.Context, o OverLimit) { r.core.overLimit(ctx, o) }
