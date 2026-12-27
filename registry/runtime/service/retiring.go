package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// RetiringPath is the path after the base path of the route that resolves the failed messages of a job that retires,
// where action is <destination>:resolve.
const RetiringPath = "/stego/retiring/{action}"

// RetiringAction is the action of the audit row of a denied or a failed call of that route. Each message that a call
// resolves has its own row in the chain of its tenant, with the action ResolveAction.
const RetiringAction = "resolve-retiring-messages"

// The bounds of one call: the most messages that it resolves, the longest time that it starts new work, and the most
// messages of one transaction.
const (
	RetiringLimit = 500
	RetiringTime  = 10 * time.Second
	retiringBatch = 50
)

// retiringQuery is the query name that binds the cursor of one destination and one resolution.
const retiringQuery = "stego.outbox.retiring:"

// retiring serves POST <base path>/stego/retiring/{destination}:resolve: the operator of the service sends every
// failed message of a job that retires again, or drops them, for all active tenants. It is the last step before a
// release takes the job out, and works only for a destination that the last release does not send to any more.
type retiring struct {
	svc      *Service
	operator command.Operator
	resolver *outbox.Resolver
	schema   string
}

// operatorDecided is the decision port of the resolver of this route: the route decides the Retire permission of the
// service-level resource before it reads or changes a message, and that decision holds for the messages of every
// tenant. Nothing but the route uses it.
type operatorDecided struct{}

func (operatorDecided) Decide(context.Context, outbox.DecisionRequest) (bool, error) {
	return true, nil
}

func newRetiring(svc *Service, p *Provisioning, schema string) (http.Handler, error) {
	auditor := &resolveAuditor{writer: svc.writer, settings: svc.parts.AuditSettings, service: svc.parts.Service,
		version: svc.version, declaration: svc.parts.DeclarationVersion}
	resolver, err := outbox.NewDeclaredResolver(svc.queue, operatorDecided{}, auditor, svc.parts.Destinations, nil)
	if err != nil {
		return nil, err
	}
	return &retiring{svc: svc, resolver: resolver, schema: schema, operator: command.Operator{Runtime: svc.tenants.rt,
		Action: RetiringAction, ResourceType: p.ResourceType, Permission: p.Retire, Active: svc.tenants.gate.Active}}, nil
}

// retiringBody is the body of a call: what to do with the failed messages, how many the operator saw, and next of the
// answer before, to go on after the tenants that are done.
type retiringBody struct {
	Resolution outbox.Resolution `json:"resolution"`
	Count      *int64            `json:"count"`
	Next       string            `json:"next"`
}

// retiringAnswer tells how many messages the call resolved and how many failed ones are left.
type retiringAnswer struct {
	Resolved int64  `json:"resolved"`
	Failed   int64  `json:"failed"`
	Next     string `json:"next,omitempty"`
}

// ServeHTTP binds the caller (401), reads the body (400) and decides the Retire permission (404 denied) before it
// reads a count. It answers 409 for a destination that does not retire, and for a count that is not the number of
// failed messages now, with that number. One call resolves at most RetiringLimit messages, each in a transaction of
// its tenant with its audit row, and may be sent again at any time.
func (h *retiring) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	b, err := command.BindIdentity(ctx, h.svc.parts.SubjectType)
	if err != nil {
		h.problem(ctx, w, http.StatusUnauthorized, "")
		return
	}
	destination, ok := strings.CutSuffix(r.PathValue("action"), resolveSuffix)
	if !ok {
		h.problem(ctx, w, http.StatusNotFound, "")
		return
	}
	body, ok := readRetiring(w, r)
	if !ok {
		h.problem(ctx, w, http.StatusBadRequest, command.ErrorCodeInvalid)
		return
	}
	if !h.operator.Admit(w, r, b) {
		return
	}
	q, err := query.NewQuery(retiringQuery + destination + ":" + string(body.Resolution))
	if err != nil {
		// The path holds no name of a destination.
		h.conflict(ctx, w, 0)
		return
	}
	cursor, err := h.svc.queries.ParseCursor(q, b.Tenant, b.Principal, body.Next)
	after, ok := cursor.Key()
	if err != nil || !ok {
		h.problem(ctx, w, http.StatusBadRequest, command.ErrorCodeInvalid)
		return
	}
	failed, retires, err := h.failed(ctx, destination)
	if err != nil {
		h.refuse(w, r, b, err)
		return
	}
	if !retires || failed != *body.Count {
		h.conflict(ctx, w, failed)
		return
	}
	answer, after, more, err := h.resolveAll(ctx, b.Principal, destination, body.Resolution, after)
	if errors.Is(err, outbox.ErrRefusedOutcome) {
		// The destination refuses the outcome, such as a drop of messages that need not land.
		h.problem(ctx, w, http.StatusConflict, audit.ErrorCodeConflict)
		return
	}
	if err == nil {
		answer.Failed, _, err = h.failed(ctx, destination)
	}
	if err == nil && more && after != "" {
		answer.Next, err = h.svc.queries.CursorText(q, b.Tenant, b.Principal, query.KeyCursor(after))
	}
	if err != nil {
		h.refuse(w, r, b, err)
		return
	}
	text, err := json.Marshal(answer)
	if err != nil {
		h.refuse(w, r, b, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(text)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(text)
}

// failed counts the failed messages of the destination over the active tenants, and tells whether it retires.
func (h *retiring) failed(ctx context.Context, destination string) (int64, bool, error) {
	retired, err := tenant.Retired(ctx, h.svc.pool, h.schema)
	if err != nil {
		return 0, false, err
	}
	all, err := h.svc.queue.Backlog(ctx, retired)
	if err != nil {
		return 0, false, err
	}
	for _, d := range all {
		if d.Destination == destination && d.State == outbox.BacklogRetiring {
			return d.Failed, true, nil
		}
	}
	return 0, false, nil
}

// resolveAll resolves the failed messages of the active tenants after the tenant after, within the bounds of one
// call. It gives the last tenant that is done and whether more tenants can be left.
func (h *retiring) resolveAll(ctx context.Context, principal authz.Principal, destination string, resolution outbox.Resolution, after string) (retiringAnswer, string, bool, error) {
	var answer retiringAnswer
	end := time.Now().Add(RetiringTime)
	for {
		page, err := tenant.ListAfter(ctx, h.svc.pool, h.schema, after, command.DefaultTenantPage)
		if err != nil || len(page) == 0 {
			return answer, after, false, err
		}
		for _, t := range page {
			for left := true; left; {
				if answer.Resolved >= RetiringLimit || time.Now().After(end) {
					return answer, after, true, nil
				}
				var n int64
				if n, left, err = h.batch(ctx, principal, t, destination, resolution); err != nil {
					return answer, after, true, err
				}
				answer.Resolved += n
			}
			after = t.ID()
		}
	}
}

// batch resolves at most retiringBatch failed messages of one tenant in one transaction of it, the oldest first, and
// tells whether the tenant can have more.
func (h *retiring) batch(ctx context.Context, principal authz.Principal, t tenant.Tenant, destination string, resolution outbox.Resolution) (int64, bool, error) {
	tx, err := tenant.Begin(ctx, h.svc.pool, t, nil)
	if err != nil {
		return 0, false, err
	}
	defer func() { _ = tx.Rollback() }()
	messages, more, err := h.svc.queue.Parked(ctx, tx, destination, 0, retiringBatch)
	if err != nil || len(messages) == 0 {
		return 0, false, err
	}
	var resolved int64
	for _, m := range messages {
		err := h.resolver.Resolve(ctx, tx, outbox.ResolveRequest{ID: m.ID, Destination: destination, Principal: principal, Resolution: resolution})
		if errors.Is(err, outbox.ErrNotParked) {
			// Another call resolved it a moment before.
			continue
		}
		if err != nil {
			return 0, false, err
		}
		resolved++
	}
	return resolved, more, tenant.Commit(ctx, tx, t)
}

// readRetiring reads the body of a call: one JSON object with the resolution not_acted or discarded, the count and
// perhaps next. acted is not one of them, because nobody can say it of every message at once.
func readRetiring(w http.ResponseWriter, r *http.Request) (retiringBody, bool) {
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4*maxResolveBody))
	decoder.DisallowUnknownFields()
	var body retiringBody
	if err := decoder.Decode(&body); err != nil || body.Count == nil || *body.Count < 0 {
		return body, false
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return body, false
	}
	return body, body.Resolution == outbox.NotActed || body.Resolution == outbox.Discard
}

// conflict answers 409 with the number of failed messages now, which the operator gives as count in the next call.
func (h *retiring) conflict(ctx context.Context, w http.ResponseWriter, failed int64) {
	otel.SetErrorCode(ctx, audit.ErrorCodeConflict)
	body, err := json.Marshal(struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Code   string `json:"code"`
		Failed int64  `json:"failed"`
	}{authn.ProblemTypeOf(h.svc.parts.ProblemType, http.StatusConflict, audit.ErrorCodeConflict), http.StatusText(http.StatusConflict),
		http.StatusConflict, audit.ErrorCodeConflict, failed})
	if err != nil {
		h.problem(ctx, w, http.StatusInternalServerError, command.ErrorCodeInternal)
		return
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusConflict)
	_, _ = w.Write(body)
}

// refuse records and answers a call that failed after the decision: 503 when the database cannot serve it now, and
// else 500.
func (h *retiring) refuse(w http.ResponseWriter, r *http.Request, b command.Bound, err error) {
	if tenant.Unavailable(err) {
		err = command.ErrUnavailable
	}
	h.operator.Refuse(w, r, b, err)
}

func (h *retiring) problem(ctx context.Context, w http.ResponseWriter, status int, code string) {
	if code != "" {
		otel.SetErrorCode(ctx, code)
	}
	writeTenantProblem(w, status, h.svc.parts.ProblemType, code)
}
