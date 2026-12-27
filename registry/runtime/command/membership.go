package command

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// This file holds what the tenant provisioning does more in a service whose tenancy source is membership
// (ST-DECL-INV120): the opening of a new tenant, the tenants of the caller, and the change of the administrators.

// SetAdminsCommand is the action of the audit row of a change of the administrators of a tenant (ST-SUP-RC27-OC21).
const SetAdminsCommand = "set-admins"

const (
	// ErrorCodeTenantLimit is the fixed code of an opening by a person who has opened as many tenants as the declaration
	// allows: 409 (ST-SUP-RC27-OC19).
	ErrorCodeTenantLimit = "tenant.limit"
	// ErrorCodeMemberLimit is the fixed code of a change that would make a person a member of more than
	// tenant.MaxMemberships tenants: 409 (ST-SUP-RC27-OC13).
	ErrorCodeMemberLimit = "member.limit"
)

// MaxHolders is the most holders of the admin relation of one tenant that a change of its administrators deletes one by
// one. With more, it deletes the relation whole.
const MaxHolders = authz.MaxSubjects

// AdminReader reads, at full consistency, who holds a relation on a resource, at most limit subjects, and whether that
// is each holder, as authz.SpiceDB does.
type AdminReader interface {
	SubjectsOf(ctx context.Context, resource authz.Resource, relation string, limit int) (subjects []authz.Subject, whole bool, err error)
}

// ServiceCursors seals and opens the cursor of a list of the whole service whose caller has no tenant, as the query
// runtime does (ST-SUP-RP11-LC15).
type ServiceCursors interface {
	ServiceCursorText(q *query.Query, p authz.Principal, c query.Cursor) (string, error)
	ParseServiceCursor(q *query.Query, p authz.Principal, text string) (query.Cursor, error)
}

// adminHolders is what an AdminReader gave.
type adminHolders struct {
	subjects []authz.Subject
	whole    bool
}

// bind binds the caller of a provisioning route: with no tenant in a service whose tenancy source is membership, also
// when the request names one, and else with the tenant of the verified claim.
func (s TenantSpec) bind(ctx context.Context) (Bound, error) {
	if s.Members != nil {
		return BindCaller(ctx, s.SubjectType)
	}
	return BindIdentity(ctx, s.SubjectType)
}

// logged gives the principal that the counted log line of a refused call names: the caller in a service whose tenancy
// source is membership, and else none.
func (s TenantSpec) logged(caller authz.Principal) authz.Principal {
	if s.Members != nil {
		return caller
	}
	return authz.Principal{}
}

// openingOf gives the limits and the key of the opening of req.
func (s TenantSpec) openingOf(req Request) tenant.Opening {
	return tenant.Opening{Schema: s.Schema, Key: sha256.Sum256([]byte(req.Key)), PerPerson: s.perPerson, PerWindow: s.perHour, LockTimeout: DefaultLockTimeout}
}

func (s TenantListSpec) bind(ctx context.Context) (Bound, error) {
	if s.ServiceCursors != nil {
		return BindCaller(ctx, s.SubjectType)
	}
	return BindIdentity(ctx, s.SubjectType)
}

func (s TenantListSpec) parse(q *query.Query, b Bound, text string) (query.Cursor, error) {
	if s.ServiceCursors != nil {
		return s.ServiceCursors.ParseServiceCursor(q, b.Principal, text)
	}
	return s.Cursors.ParseCursor(q, b.Tenant, b.Principal, text)
}

func (s TenantListSpec) text(q *query.Query, b Bound, c query.Cursor) (string, error) {
	if s.ServiceCursors != nil {
		return s.ServiceCursors.ServiceCursorText(q, b.Principal, c)
	}
	return s.Cursors.CursorText(q, b.Tenant, b.Principal, c)
}

// decideWithNoTenant is decideTenant for a caller who has no tenant: it opens no transaction, and reads no table of a
// tenant (ST-SUP-RP06-LC17). The Decision of an opening is for the action open, so it can neither provision nor retire.
func decideWithNoTenant(ctx context.Context, rt *Runtime, spec TenantSpec, req Request) (tenant.Decision, error) {
	resource, err := authz.ServiceResource(spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return nil, internalf("the service-level resource was not built")
	}
	action, step := spec.Action, "decide_tenant"
	if spec.opening {
		action, step = tenant.OpenAction, "open_tenant"
	}
	decision, allowed, err := rt.cfg.Authz.DecideTenantFor(ctx, req.Principal, action, spec.Permission, req.Resource, resource)
	logTenantDecision(ctx, tenantLogKey{service: rt.cfg.Service, step: step, permission: spec.Permission}, err)
	return decidedTenant(decision, allowed, err)
}

// holdersOf reads who holds the admin relation on the service-level resource of t now, fully consistent.
func holdersOf(ctx context.Context, rt *Runtime, spec TenantSpec, t tenant.Tenant) (adminHolders, error) {
	resource, err := authz.NewResource(t, spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return adminHolders{}, internalf("the service-level resource of the tenant was not built")
	}
	subjects, whole, err := spec.Holders.SubjectsOf(ctx, resource, spec.AdminRelation, MaxHolders)
	logTenantDecision(ctx, tenantLogKey{service: rt.cfg.Service, step: "read_admins", permission: spec.AdminRelation}, err)
	switch {
	case authz.Transient(err):
		return adminHolders{}, ErrUndecided
	case err != nil:
		return adminHolders{}, internalf("the holders of the admin relation were not read")
	}
	return adminHolders{subjects: subjects, whole: whole}, nil
}

// personsOf gives the subjects as the list of members names them.
func personsOf(subjects []authz.Subject) []string {
	persons := make([]string, len(subjects))
	for i, subject := range subjects {
		persons[i] = subject.String()
	}
	return persons
}

// writeMembers writes the memberships of a change of t in its transaction, and gives the persons that it took out. An
// opening wrote its one membership already (tenant.OpenTenant).
func writeMembers(ctx context.Context, spec TenantSpec, q tenant.Querier, t tenant.Tenant, admins []authz.Subject) (removed []string, err error) {
	switch {
	case spec.Members == nil || spec.opening:
		return nil, nil
	case spec.Action == tenant.RetireAction:
		return nil, tenant.EndMembers(ctx, q, spec.Schema, t)
	}
	return tenant.SetAdmins(ctx, q, spec.Schema, t, personsOf(admins))
}

// unrelateOthers stages, for a change of the administrators of t to admins, the delete of the admin tuple of each other
// person who may hold one, after relateAdmins staged the touch of each of admins (ST-SUP-RC27-OC21).
//
// Two sources together name each such person. removed are the members that the change took out, read under the lock of
// the tenant in the tenant list, which each other writer of these tuples takes too: so they hold each administrator whose
// tuple an earlier call staged, also one that still waits in the outbox. spec.holding is who held the relation in the
// provider before the transaction, so it holds each tuple that no row of the list knows. A tuple that lands between that
// read and the lock was staged by a call that wrote the list too. The relay lands the tuples of one resource in the order
// in which they were staged, so the deletes of this change land after each touch of an earlier one.
//
// When the read could not name each holder, the delete covers the whole relation, and the touches come after it.
func unrelateOthers(ctx context.Context, rt *Runtime, spec TenantSpec, tx *sql.Tx, req Request, t tenant.Tenant, admins []authz.Subject, removed []string) error {
	if spec.Action != tenant.AdminsAction {
		return nil
	}
	resource, err := authz.NewResource(t, spec.ResourceType, rt.cfg.Service)
	if err != nil {
		return err
	}
	handle, err := rt.cfg.Authz.Bind(tx, t, req.Principal, []authz.Relation{{ResourceType: spec.ResourceType, Name: spec.AdminRelation}})
	if err != nil {
		return fmt.Errorf("command: the authorization handle of the admin tuples was not bound: %w", err)
	}
	if !spec.holding.whole {
		if _, err := handle.UnrelateAll(ctx, resource, spec.AdminRelation); err != nil {
			return fmt.Errorf("command: the delete of the admin relation %s#%s of the tenant was not staged: %w", spec.ResourceType, spec.AdminRelation, err)
		}
		return relateAdmins(ctx, rt, spec, tx, req, t, admins)
	}
	others := slices.Clone(spec.holding.subjects)
	for _, person := range removed {
		subjectType, id, _ := strings.Cut(person, ":")
		others = append(others, authz.Subject{Type: subjectType, ID: id})
	}
	done := map[authz.Subject]bool{}
	for _, subject := range admins {
		done[subject] = true
	}
	for _, subject := range others {
		if done[subject] {
			continue
		}
		done[subject] = true
		if _, err := handle.Unrelate(ctx, authz.Tuple{Resource: resource, Relation: spec.AdminRelation, Subject: subject}); err != nil {
			return fmt.Errorf("command: the delete of a tuple %s#%s of the tenant was not staged: %w", spec.ResourceType, spec.AdminRelation, err)
		}
	}
	return nil
}

// openMembership decides the opening of a new tenant for the caller, whose ID is a new random UUID, and makes the tenant
// with the caller as its one member and administrator (ST-SUP-RP04-LC13, ST-SUP-RC27-OC19).
func openMembership(ctx context.Context, rt *Runtime, spec OpenSpec, req Request) (Result, tenantRevocation, error) {
	id, err := uuid.NewRandom()
	if err != nil {
		return Result{}, tenantRevocation{}, internalf("the ID of a new tenant was not made")
	}
	req.Resource = id.String()
	decision, err := decideTenant(ctx, rt, spec.TenantSpec, req)
	if err != nil {
		return Result{}, tenantRevocation{}, err
	}
	target, err := tenant.New(tenant.Requested(tenant.OpenAction, req.Resource, decision))
	if err != nil {
		return Result{}, tenantRevocation{}, internalf("the decided tenant was not built")
	}
	// The read gives the person the tenant that an earlier release opened for them, when the service fills the list of
	// members from its subject claim, so the opening counts it (ST-SUP-RP04-LC12).
	if _, err := spec.Members.Of(ctx, req.Principal); err != nil {
		if unavailableDB(err) {
			return Result{}, tenantRevocation{}, unavailablef("the tenants of the person were not read")
		}
		return Result{}, tenantRevocation{}, internalf("the tenants of the person were not read")
	}
	return changeTenant(ctx, rt, spec.TenantSpec, req, target, []authz.Subject{req.Principal.Subject()})
}

// MyTenantsSpec is what the list of the caller's own tenants needs.
type MyTenantsSpec struct {
	SubjectType string
	Members     *tenant.Members
}

// myTenant is one tenant of the answer of the list of the caller's own tenants.
type myTenant struct {
	TenantID string `json:"tenant_id"`
}

// ServeMyTenants gives the HTTP handler of GET <base path>/stego/my-tenants, which lists the active tenants that the
// verified caller belongs to, at most tenant.MaxMemberships, in tenant ID order (ST-SUP-RC27-OC20). It takes no tenant,
// no person and no cursor from the request, and it reads the list of members and not its cache, so a client that opened
// a tenant or was added to one finds it at once.
func ServeMyTenants(rt *Runtime, spec MyTenantsSpec) (http.Handler, error) {
	if rt == nil || spec.Members == nil || spec.SubjectType == "" {
		return nil, errors.New("command: the list of the caller's tenants needs the command runtime, the list of members and the subject type")
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", http.MethodGet)
			rt.writeProblem(w, http.StatusMethodNotAllowed, "", "")
			return
		}
		b, err := BindCaller(r.Context(), spec.SubjectType)
		if err != nil {
			rt.writeProblem(w, http.StatusUnauthorized, "", "")
			return
		}
		tenants, err := spec.Members.Of(r.Context(), b.Principal)
		if err != nil {
			o := tenantOutcome(internalf("the tenants of the person were not read"))
			if unavailableDB(err) {
				LogUnavailable(r.Context(), myTenantsLog, "my-tenants", "http", err)
				o = tenantOutcome(ErrUnavailable)
			}
			otel.SetErrorCode(r.Context(), o.AnswerCode())
			rt.writeProblem(w, o.Status, "", o.AnswerCode())
			return
		}
		items := make([]myTenant, len(tenants))
		for i, t := range tenants {
			items[i] = myTenant{TenantID: t.ID()}
		}
		body, err := json.Marshal(struct {
			Items []myTenant `json:"items"`
		}{items})
		if err != nil {
			rt.writeProblem(w, http.StatusInternalServerError, "", ErrorCodeInternal)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(body)
	}), nil
}

// myTenantsLog holds back the warn lines of a list that the database could not serve.
var myTenantsLog = authz.NewCauseLog(nil)
