package command

import (
	"context"
	"database/sql"
	"errors"
	"net/http"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Operator is one call of the operator of a service that names no tenant and is decided on the service-level resource
// <resource type>:<service name>, as Retire is.
type Operator struct {
	Runtime *Runtime
	// Action is the action of the audit row of a denied or a failed call, ResourceType the service-level resource type
	// and Permission its permission that decides the call.
	Action, ResourceType, Permission string
	// Active tells whether the tenant of the caller is active: only then the call writes an audit row, in the chain of
	// that tenant. Else it writes a counted log line, as Provision does (ST-SUP-RC27-OC10).
	Active func(ctx context.Context, t tenant.Tenant) (bool, error)
}

// Admit decides the call for the caller b at the floor. For a deny (404 denied) and a decision that failed (503
// undecided, or 500) it records the outcome, writes the problem response and gives false.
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

// Refuse records a call that ended with err and writes its problem response, with the fixed code only.
func (o Operator) Refuse(w http.ResponseWriter, r *http.Request, b Bound, err error) {
	out := tenantOutcome(err)
	o.record(r, b, out)
	o.Runtime.writeProblem(w, out.Status, "", out.AnswerCode())
}

func (o Operator) record(r *http.Request, b Bound, out Outcome) {
	ctx := r.Context()
	active, err := o.Active(ctx, b.Tenant)
	if err != nil || !active {
		o.Runtime.unlistedOutcome(ctx, o.Action, out)
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), OutcomeTimeout)
	defer cancel()
	request := Request{Tenant: b.Tenant, Principal: b.Principal, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr),
		UserAgent: r.UserAgent(), Resource: o.Runtime.cfg.Service}
	_ = o.Runtime.RecordOutcome(ctx, request, o.Action, o.ResourceType, o.Runtime.cfg.Service, out.Audit, out.Code)
}

// decide decides the permission on the service-level resource in a read-only transaction of the caller's tenant.
func (o Operator) decide(ctx context.Context, b Bound) (bool, error) {
	if o.Runtime == nil || o.Active == nil {
		return false, errors.New("command: a call of the operator needs the command runtime and the tenant gate")
	}
	return decideService(ctx, o.Runtime, o.ResourceType, o.Permission, b)
}

// decideService decides permission on the service-level resource of resourceType for the caller at the floor, in a
// read-only transaction of the caller's tenant.
func decideService(ctx context.Context, rt *Runtime, resourceType, permission string, b Bound) (bool, error) {
	tx, err := tenant.Begin(ctx, rt.cfg.DB, b.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()
	handle, err := rt.cfg.Authz.Bind(tx, b.Tenant, b.Principal, nil)
	if err != nil {
		return false, err
	}
	resource, err := authz.ServiceResource(resourceType, rt.cfg.Service)
	if err != nil {
		return false, err
	}
	return handle.DecideService(ctx, permission, resource)
}
