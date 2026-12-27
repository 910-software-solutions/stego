package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// OpenTenantCommand is the action of the audit row of a person who opens a tenant (ST-SUP-RC27-OC19).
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

// OpenSpec is what the opening of a new tenant by a signed-in person needs (ST-SUP-RC27-OC19): the spec of the Provision
// of the service, whose Permission is the permission of the self-service and never the Provision permission, with its
// admin relation; the most new tenants of the service in one hour; and the most tenants that one person may have opened
// and that are not retired (ST-DECL-INV113).
type OpenSpec struct {
	TenantSpec
	PerHour, PerPerson int
}

// ServeOpenTenant gives the HTTP handler of POST <base path>/stego/my-tenants, through which a signed-in person opens a
// new tenant (ST-SUP-RC27-OC19). No part of the request names a tenant or a person: a body with a member is 400, the
// runtime makes the ID of the tenant, a random UUID, and the caller becomes its one member and administrator
// (ST-SUP-RP04-LC13). It requires an Idempotency-Key (400) and decides the declared permission on the service-level
// resource <resource type>:<service name>, whose ID is not tenant-qualified, at the floor before it changes anything; a
// deny is 404. On an allow it runs the Provision of the tenant with every hook and answers 201 with tenant_id. A repeat
// with the same key gives the same tenant ID, also after the stored answer is gone, or 409 tenant.retired when that
// tenant is retired since. A person who has opened PerPerson tenants is 409 tenant.limit, and one who belongs to
// tenant.MaxMemberships tenants is 409 member.limit. While the tenant list holds PerHour tenants of the last hour, it is
// 503 tenant.open_busy with Retry-After. A committed opening writes one audit row open-tenant with the caller as the
// actor in its transaction; a refused call writes a counted log line only (ST-SUP-RC27-OC10).
func ServeOpenTenant(rt *Runtime, spec OpenSpec) (http.Handler, error) {
	spec.Action, spec.opening = tenant.ProvisionAction, true
	switch err := spec.check(rt); {
	case err != nil:
		return nil, err
	case spec.PerHour < 1 || spec.PerHour > MaxOpeningsPerHour:
		return nil, fmt.Errorf("command: the opening of a tenant needs from 1 to %d new tenants in one hour, not %d", MaxOpeningsPerHour, spec.PerHour)
	case spec.PerPerson < 1 || spec.PerPerson > tenant.MaxTenantsPerPerson:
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
		b, err := BindCaller(r.Context(), spec.SubjectType)
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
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
		fingerprint, err := idempotency.Fingerprint(r.Method, apiversion.Path(r), nil)
		if err != nil {
			rt.writeProblem(w, http.StatusBadRequest, "", "")
			return
		}
		// The spec of this request names its caller, whose account the opening makes when the sign-in has none.
		spec := spec
		spec.caller, _ = authn.FromContext(r.Context())
		req := Request{Principal: b.Principal, Key: key, Fingerprint: fingerprint, RequestID: NewID(), ActorIP: remoteIP(r.RemoteAddr), UserAgent: r.UserAgent(),
			Retention: spec.Retention}
		result, made, err := openTenant(r.Context(), rt, spec, req)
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
