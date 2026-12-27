package command

import (
	"context"
	"net/http"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// Operator is one call of the operator of a service that names no tenant and is decided on the service-level resource
// <resource type>:<service name>, as Retire is.
type Operator struct {
	Runtime *Runtime
	// Action names the call in the log line of a denied or a failed one, ResourceType is the service-level resource type
	// and Permission its permission that decides the call.
	Action, ResourceType, Permission string
}

// Admit decides the call for the caller b at the floor. For a deny (404 denied) and a decision that failed (503
// undecided, or 500) it logs the outcome, writes the problem response and gives false.
func (o Operator) Admit(w http.ResponseWriter, r *http.Request, b Bound) bool {
	allowed, err := o.decide(r.Context(), b)
	logTenantDecision(r.Context(), tenantLogKey{service: o.Runtime.cfg.Service, step: o.Action, permission: o.Permission}, err)
	switch {
	case err == nil && allowed:
		return true
	case err == nil:
		o.Refuse(w, r, b, ErrDenied)
	case authz.Transient(err):
		o.Refuse(w, r, b, ErrUndecided)
	default:
		o.Refuse(w, r, b, err)
	}
	return false
}

// Refuse writes the counted log line of a call that ended with err, as the tenant list does, because the caller has no
// tenant whose chain could hold an audit row, and writes the problem response with the fixed code only.
func (o Operator) Refuse(w http.ResponseWriter, r *http.Request, b Bound, err error) {
	out := tenantOutcome(err)
	o.Runtime.unlistedOutcome(r.Context(), o.Action, out, b)
	o.Runtime.writeProblem(w, out.Status, "", out.AnswerCode())
}

// decide decides the permission on the service-level resource for the caller, who may belong to no tenant. A caller
// whose sign-in has no account holds no permission.
func (o Operator) decide(ctx context.Context, b Bound) (bool, error) {
	if b.NoAccount {
		return false, nil
	}
	return decideService(ctx, o.Runtime, o.ResourceType, o.Permission, b.Principal)
}

// decideService decides permission on the service-level resource of resourceType for the caller at the floor, with no
// tenant.
func decideService(ctx context.Context, rt *Runtime, resourceType, permission string, caller authz.Principal) (bool, error) {
	resource, err := authz.ServiceResource(resourceType, rt.cfg.Service)
	if err != nil {
		return false, err
	}
	return rt.cfg.Authz.DecideServiceFor(ctx, caller, permission, resource)
}
