package service

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/durationpb"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The codes of a request that a rate limit refused (ST-SUP-RP14-LC19).
const (
	CallerLimitedCode = "rate.caller_limited"
	TenantLimitedCode = "rate.tenant_limited"
)

// The most entries of the tables of the door (ST-SUP-RP32-LC02): of the callers and of the tenants, for the service
// budget and as many for all the routes with a limit of their own.
const (
	doorCallers = 100_000
	doorTenants = 10_000
)

// overLimitObserver takes each request over a limit: the probe runtime of the service.
type overLimitObserver interface {
	OverLimit(ctx context.Context, o probe.OverLimit)
}

// door counts each request against the limits of its caller and its tenant (ST-SUP-RP14-LC19). A nil door limits
// nothing.
type door struct {
	limits      *limits
	observer    overLimitObserver
	subjectType string
	problemType string
	// The tables of the service budget, and of the routes with a limit of their own.
	callers, tenants, routeCallers, routeTenants *limit.Rates
}

func newDoor(l *limits, observer overLimitObserver, subjectType, problemType string) *door {
	return &door{limits: l, observer: observer, subjectType: subjectType, problemType: problemType,
		callers: limit.NewRates(doorCallers), tenants: limit.NewRates(doorTenants),
		routeCallers: limit.NewRates(doorCallers), routeTenants: limit.NewRates(doorTenants)}
}

// fixCaller gives a route of the runtime itself a caller limit that holds in each mode, none too, and that neither the
// declaration nor the deployment changes. It is for a route on which a caller could guess a secret. New calls it before
// the service serves.
func (d *door) fixCaller(name string, r limit.Rate, patterns ...string) error {
	route := &routeLimit{name: "stego." + name, caller: r, fixed: true}
	for _, pattern := range patterns {
		if r.IsZero() || d.limits.routes[pattern] != nil {
			return errors.New("service: the fixed rate limit of the route " + pattern + " is empty or is not the only one")
		}
		d.limits.routes[pattern] = route
	}
	return nil
}

// passage is one request at the door: its verified identity and the pattern of its route, or empty for a request that no
// route matches. callerOnly tells that the request takes nothing from the budget of a tenant.
type passage struct {
	identity   authn.Identity
	route      string
	callerOnly bool
}

// refusal is a request that a limit refused, with the time after which its bucket holds a token.
type refusal struct {
	code string
	wait time.Duration
}

// seconds is the wait in whole seconds, rounded up, from 1 to 3600.
func (r *refusal) seconds() int {
	return int(min(max((r.wait+time.Second-1)/time.Second, 1), 3600))
}

// caller takes one token of the caller of the request, and gives the refusal when the bucket holds none and the limit is
// enforced.
func (d *door) caller(ctx context.Context, p passage) *refusal {
	route := d.limits.routes[p.route]
	fixed := route != nil && route.fixed
	if d.limits.mode == LimitNone && !fixed || route != nil && route.unlimited {
		return nil
	}
	principal := p.identity.Principal()
	if route != nil && !route.caller.IsZero() {
		// The parts are joined by a character that no name of a route and no issuer holds.
		return d.take(ctx, p, probe.LimitCaller, d.routeCallers, route.name+"\x00"+principal.Issuer+"\x00"+principal.Subject, route.caller, fixed)
	}
	r, own := d.limits.callers[principal.Subject]
	if !own {
		r = d.limits.caller
	}
	return d.take(ctx, p, probe.LimitCaller, d.callers, principal.Issuer+"\x00"+principal.Subject, r, false)
}

// provenTenant gives the ID of the tenant whose membership the tenant check proved for the verified person of ctx, or ""
// for a request with none, such as one before that check: a header alone names no tenant.
func provenTenant(ctx context.Context, subjectType string) string {
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return ""
	}
	person, err := authz.Person(subjectType, identity)
	if err != nil {
		return ""
	}
	t, err := tenant.OfRequest(ctx, person)
	if err != nil {
		return ""
	}
	return t.ID()
}

// tenant takes one token of the tenant of the request, which the tenant check proved. A request with no proven tenant
// takes none, because each handler refuses it.
func (d *door) tenant(ctx context.Context, p passage) *refusal {
	route := d.limits.routes[p.route]
	if d.limits.mode == LimitNone || p.callerOnly || route != nil && route.unlimited {
		return nil
	}
	t := provenTenant(ctx, d.subjectType)
	if t == "" {
		return nil
	}
	if route != nil && !route.tenant.IsZero() {
		return d.take(ctx, p, probe.LimitTenant, d.routeTenants, route.name+"\x00"+t, route.tenant, false)
	}
	r, own := d.limits.tenants[t]
	if !own {
		r = d.limits.tenant
	}
	return d.take(ctx, p, probe.LimitTenant, d.tenants, t, r, false)
}

// take takes one token of the bucket of key, and counts and reports a request that gets none.
func (d *door) take(ctx context.Context, p passage, which string, table *limit.Rates, key string, r limit.Rate, fixed bool) *refusal {
	wait, outcome := table.Take(key, r)
	if outcome == limit.Admitted {
		return nil
	}
	// A fixed limit protects a secret, so a request that the full table cannot count is refused too: another limit
	// protects the capacity of the service and admits it.
	refuse := fixed || outcome == limit.Over && d.limits.mode == LimitEnforce
	over := probe.OverLimit{Route: p.route, Limit: which, Outcome: probe.RequestReported}
	switch {
	case refuse:
		over.Outcome = probe.RequestRefused
	case outcome == limit.Untracked:
		over.Outcome = probe.RequestUntracked
	}
	if over.Route == "" {
		over.Route = probe.NoRoute
	}
	// The limit of a caller stands before the tenant check, so its report names no tenant.
	over.Tenant = provenTenant(ctx, d.subjectType)
	if principal, err := authz.Person(d.subjectType, p.identity); err == nil {
		over.Principal = principal.Subject().String()
	}
	d.observer.OverLimit(ctx, over)
	if !refuse {
		return nil
	}
	if which == probe.LimitCaller {
		return &refusal{code: CallerLimitedCode, wait: wait}
	}
	return &refusal{code: TenantLimitedCode, wait: wait}
}

// passageKey is the context key of the passage, which callerLimited gives tenantLimited.
type passageKey struct{}

// callerLimited serves next for a request whose caller has a token. It stands after the verifier and before the tenant
// check, so a refused caller reads no tenant list and takes nothing from the budget of the tenant. exempted tells the
// routes that the tenant check exempts, which count for the caller only.
func (d *door) callerLimited(router *http.ServeMux, exempted func(*http.ServeMux, *http.Request) bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, ok := authn.FromContext(r.Context())
		if !ok {
			// The verifier serves no request with no identity.
			refuseTenant(w, r, http.StatusUnauthorized, d.problemType, "")
			return
		}
		p := passage{identity: identity}
		if router != nil {
			_, p.route = router.Handler(r)
			p.callerOnly = p.route == "" || exempted != nil && exempted(router, r)
		}
		if refused := d.caller(r.Context(), p); refused != nil {
			d.refuse(w, r, refused)
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), passageKey{}, p)))
	})
}

// tenantLimited serves next for a request whose tenant has a token. It stands after the tenant check, so no caller
// takes from the budget of a tenant that is not its own.
func (d *door) tenantLimited(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if p, ok := r.Context().Value(passageKey{}).(passage); ok {
			if refused := d.tenant(r.Context(), p); refused != nil {
				d.refuse(w, r, refused)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

// refuse answers a request over a limit with 429, Retry-After and the code of the limit, and nothing of the limit
// itself, of a count or of an ID.
func (d *door) refuse(w http.ResponseWriter, r *http.Request, refused *refusal) {
	w.Header().Set("Retry-After", strconv.Itoa(refused.seconds()))
	refuseTenant(w, r, http.StatusTooManyRequests, d.problemType, refused.code)
}

// callPassage is the passage of a gRPC call, whose route is its full method.
func callPassage(ctx context.Context) (passage, bool) {
	identity, ok := authn.FromContext(ctx)
	method, _ := grpc.Method(ctx)
	return passage{identity: identity, route: method}, ok
}

// rpcError is the status of a refused call: RESOURCE_EXHAUSTED with the code as the message, and the time to wait.
func (r *refusal) rpcError() error {
	s, err := status.New(codes.ResourceExhausted, r.code).WithDetails(&errdetails.RetryInfo{RetryDelay: durationpb.New(time.Duration(r.seconds()) * time.Second)})
	if err != nil {
		return status.Error(codes.ResourceExhausted, r.code)
	}
	return s.Err()
}
