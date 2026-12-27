package command

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// OpenTenantCommand is the action of the audit row of a person who opens the tenant of their own token
// (ST-SUP-RC27-OC19).
const OpenTenantCommand = "open-tenant"

// ErrorCodeOpenBusy is the fixed code of an opening that the limit of new tenants in one hour holds back: 503 with
// Retry-After.
const ErrorCodeOpenBusy = "tenant.open_busy"

// OpenBusyEvent is the event name of the warn line of an opening that the limit of the hour holds back.
const OpenBusyEvent = "command.provisioning.open_busy"

// MaxOpeningsPerHour is the most new tenants in one hour that an OpenSpec may state (ST-DECL-INV113).
const MaxOpeningsPerHour = 10_000

// errOpenBusy is the refusal of an opening while the tenant list holds as many tenants of the last hour as the
// declaration allows. wait is the time until the hour has room again.
type errOpenBusy struct{ wait time.Duration }

func (e *errOpenBusy) Error() string { return "command: the hour has no room for a new tenant" }

// OpenSpec is what the opening of a tenant by the person whose token names it needs (ST-SUP-RC27-OC19): the spec of
// the Provision of the service, whose Permission is the permission of the self-service and never the Provision
// permission, with its admin relation; and the most new tenants of the service in one hour.
type OpenSpec struct {
	TenantSpec
	PerHour int
	// PerPerson is the most tenants that one person may have opened and that are not retired, for a service whose tenancy
	// source is membership (Members), and else 0: the tenant is then the one of the token (ST-DECL-INV113).
	PerPerson int
}

// ServeOpenTenant gives the HTTP handler of POST <base path>/stego/my-tenants, through which a signed-in person opens
// the tenant that their own verified token names (ST-SUP-RC27-OC19). No part of the request names a tenant or a
// person: a body with a member is 400, the tenant is the verified claim, which must equal the verified subject, and the
// admin relation goes to the verified caller alone. It requires an Idempotency-Key (400) and decides the declared
// permission on the service-level resource <resource type>:<service name>, whose ID is not tenant-qualified, at the
// floor before it changes anything; a deny is 404. On an allow it runs the Provision of the tenant with every hook and
// answers 201 with tenant_id, or 409 tenant.provisioned or tenant.retired for a tenant that the list holds, unless the
// key of the request holds the answer of an earlier call, which is replayed. While the tenant list holds PerHour
// tenants of the last hour, it is 503 tenant.open_busy with Retry-After. A committed opening writes one audit row
// open-tenant with the caller as the actor in its transaction; a refused call of a caller with no active tenant writes
// a counted log line only (ST-SUP-RC27-OC10).
//
// In a service whose tenancy source is membership (Members), the tenant is a new one with a random ID, and the caller
// becomes its one member (ST-SUP-RP04-LC13). A repeat with the same key then gives the same tenant ID, also after the
// stored answer is gone; a person who has opened PerPerson tenants is 409 tenant.limit, and one who belongs to
// tenant.MaxMemberships tenants is 409 member.limit.
func ServeOpenTenant(rt *Runtime, spec OpenSpec) (http.Handler, error) {
	spec.Action, spec.opening = tenant.ProvisionAction, true
	switch err := spec.check(rt); {
	case err != nil:
		return nil, err
	case spec.AdminRelation == "":
		return nil, errors.New("command: the opening of a tenant needs the admin relation of the tenant provisioning, or the person would hold no grant in it")
	case spec.PerHour < 1 || spec.PerHour > MaxOpeningsPerHour:
		return nil, fmt.Errorf("command: the opening of a tenant needs from 1 to %d new tenants in one hour, not %d", MaxOpeningsPerHour, spec.PerHour)
	case spec.Members == nil && spec.PerPerson != 0:
		return nil, errors.New("command: a person opens more than the one tenant of their token only in a service whose tenancy source is membership")
	case spec.Members != nil && (spec.PerPerson < 1 || spec.PerPerson > tenant.MaxTenantsPerPerson):
		return nil, fmt.Errorf("command: the opening of a tenant needs from 1 to %d tenants for each person, not %d", tenant.MaxTenantsPerPerson, spec.PerPerson)
	}
	spec.perPerson, spec.perHour = spec.PerPerson, spec.PerHour
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		identity, ok := authn.FromContext(r.Context())
		if !ok {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		b, err := spec.bind(r.Context())
		if err != nil {
			// A verified token whose claim is no tenant ID, such as one longer than 255 bytes, names no tenant that can
			// open: the tenant check answers it so on each other route (ST-SUP-RC27-OC11), and a new sign-in changes
			// nothing.
			rt.writeProblem(w, http.StatusForbidden, "", ErrorCodeNotProvisioned)
			return
		}
		key, err := idempotency.KeyFrom(r.Header, true)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, rt.problemType(idempotency.Problem(err)), "")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxTenantBody))
		if err != nil || !emptyObject(body) {
			rt.writeProblem(w, http.StatusBadRequest, "", ErrorCodeInvalid)
			return
		}
		// An empty body and {} are the same request, so a retry with the other form replays the answer.
		fingerprint, err := idempotency.Fingerprint(r.Method, r.URL.Path, nil)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		req := Request{Tenant: b.Tenant, Principal: b.Principal, Key: key, Fingerprint: fingerprint,
			Resource: b.Tenant.ID(), RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(),
			Retention: spec.Retention}
		result, made, err := openTenant(r.Context(), rt, spec, req, identity)
		var busy *errOpenBusy
		if errors.As(err, &busy) {
			w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(busy.wait.Seconds()))))
		}
		rt.answerTenant(w, r, spec.TenantSpec, b, req, result, made, err)
	}), nil
}

// emptyObject tells whether the body of an opening is empty or one JSON object with no member.
func emptyObject(body []byte) bool {
	body = bytes.TrimSpace(body)
	if len(body) == 0 {
		return true
	}
	var members map[string]json.RawMessage
	return body[0] == '{' && json.Unmarshal(body, &members) == nil && len(members) == 0
}

// openTenant decides the opening and runs the Provision of the caller's own tenant with the caller as its one
// administrator.
func openTenant(ctx context.Context, rt *Runtime, spec OpenSpec, req Request, identity authn.Identity) (Result, tenantRevocation, error) {
	if spec.Members != nil {
		return openMembership(ctx, rt, spec, req)
	}
	// One tenant for one person: the tenant of the claim is the subject of the token (ST-DECL-INV113). The start of the
	// service checks it for the names of the two claims, and each opening for their values.
	if req.Tenant.ID() != identity.UserID() {
		return Result{}, tenantRevocation{}, ErrDenied
	}
	if err := decideOpen(ctx, rt, spec, req); err != nil {
		return Result{}, tenantRevocation{}, err
	}
	return changeTenant(ctx, rt, spec.TenantSpec, req, req.Tenant, []authz.Subject{req.Principal.Subject()})
}

// decideOpen decides the permission of the self-service on the service-level resource for the caller at the floor, in
// a read-only transaction of the caller's tenant, and then, in the same transaction, reads whether the hour has room
// for a new tenant. It gives ErrDenied, ErrUndecided or *errOpenBusy.
func decideOpen(ctx context.Context, rt *Runtime, spec OpenSpec, req Request) error {
	tx, err := tenant.Begin(ctx, rt.cfg.DB, req.Tenant, &sql.TxOptions{Isolation: sql.LevelReadCommitted, ReadOnly: true})
	decided := tenantLogKey{service: rt.cfg.Service, step: "open_tenant", permission: spec.Permission}
	begun := decided
	begun.begin = true
	logTenantDecision(ctx, begun, err)
	if err != nil {
		if authz.Transient(err) {
			return ErrUndecided
		}
		return internalf("the transaction of the decision did not begin")
	}
	defer func() { _ = tx.Rollback() }()
	handle, err := rt.cfg.Authz.Bind(tx, req.Tenant, req.Principal, nil)
	if err != nil {
		return internalf("the authorization handle was not bound")
	}
	resource, err := authz.ServiceResource(spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return internalf("the service-level resource was not built")
	}
	allowed, err := handle.DecideService(ctx, spec.Permission, resource)
	logTenantDecision(ctx, decided, err)
	switch {
	case authz.Transient(err):
		return ErrUndecided
	case err != nil:
		return internalf("the permission of the self-service was not decided")
	case !allowed:
		return ErrDenied
	}
	wait, err := tenant.OpenWait(ctx, tx, spec.Schema, req.Tenant, spec.PerHour)
	switch {
	case unavailableDB(err):
		return unavailablef("the tenants of the last hour were not counted")
	case err != nil:
		return internalf("the tenants of the last hour were not counted")
	case wait > 0:
		logOpenBusy(ctx, rt.cfg.Service, spec.PerHour, wait)
		return &errOpenBusy{wait: wait}
	}
	return nil
}

// logOpenBusy writes the warn line of an opening that the limit of the hour holds back, at most one in each
// authz.LogEvery with the count held back: the limit and the wait, and no tenant and no person.
func logOpenBusy(ctx context.Context, service string, perHour int, wait time.Duration) {
	ok, held := decisionLog.Allow("open_busy/" + service)
	if !ok {
		return
	}
	slog.WarnContext(ctx, "command: the service has as many new tenants in the last hour as the declaration allows, so no person can open one now",
		otel.SlogEventKey, OpenBusyEvent, "per_hour", perHour, "retry_after_seconds", int64(math.Ceil(wait.Seconds())), "held_back", held)
}
