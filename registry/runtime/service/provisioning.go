package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Provisioning is the declared tenant provisioning of a pooled service (ST-DECL-EN27), from its two entries of the
// operation-to-permission table (ST-SUP-RC27-OC09, ST-SUP-RC29-OC15): the resource type of the service-level
// resource, the permission of Provision and of Retire on it, and the route of each.
type Provisioning struct {
	ResourceType      string
	Provision, Retire string
	// ProvisionRoute is POST <base path>/stego/tenants, and RetireRoute POST <base path>/stego/tenants/{tenantId}/retire.
	ProvisionRoute, RetireRoute string
	// AdminRelation is the declared relation of ResourceType that Provision gives each first administrator of a new
	// tenant (ST-SUP-RC27-OC13, ST-DECL-EN27).
	AdminRelation string
	// List is the permission list_tenants of ResourceType when the schema declares it, and ListRoute GET <base
	// path>/stego/tenants, the tenant list of the operator; with no List, the service serves no tenant list
	// (ST-SUP-RC27-OC16).
	List, ListRoute string
	// RetiringRoute is POST <base path>/stego/retiring/{action}, where action is <destination>:resolve: the operator
	// sends every failed message of a job that retires again, or drops them, on the Retire permission. Empty, the
	// generated code is of an earlier runtime, and the service serves no such route.
	RetiringRoute string
	// Open is the permission of the self-service of ResourceType, OpenRoute POST <base path>/stego/my-tenants, through
	// which a signed-in person opens a new tenant, and OpenPerHour the most new tenants of the service in one hour. With no Open, the service serves no such route (ST-SUP-RC27-OC19).
	Open, OpenRoute string
	OpenPerHour     int
	// OpenPerPerson is the most tenants that one person may have opened, MyTenantsRoute GET <base path>/stego/my-tenants,
	// the list of the caller's own tenants, and AdminsRoute POST <base path>/stego/tenants/{tenantId}/admins, which the
	// Provision permission decides (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
	OpenPerPerson               int
	MyTenantsRoute, AdminsRoute string
	// OperatorRelation and OpenerRelation are the declared relations of ResourceType that the migration job gives the
	// operators, and the people who may open a tenant, that the deployment names, or "" (ST-SUP-RP14-LC15).
	// OpenersMayBeEveryone is true when the schema admits the wildcard of the persons on OpenerRelation.
	OperatorRelation, OpenerRelation string
	OpenersMayBeEveryone             bool
}

// The path of the provisioning routes after the base path.
const (
	TenantsPath     = "/stego/tenants"
	MyTenantsPath   = "/stego/my-tenants"
	RetireTailPath  = "/{" + command.TenantPathValue + "}/retire"
	tenantRoutesTag = "POST "
)

// check refuses a provisioning that lacks a part, or whose routes are not POST <base path>/stego/tenants and POST
// <base path>/stego/tenants/{tenantId}/retire of one base path.
func (p *Provisioning) check() error {
	switch {
	case p.ResourceType == "" || p.Provision == "" || p.Retire == "":
		return errors.New("service: the tenant provisioning needs the resource type and the Provision and Retire permissions")
	case p.AdminRelation == "":
		return errors.New("service: the tenant provisioning needs the admin relation, or the first person of a tenant would hold no grant in it")
	}
	base, ok := strings.CutPrefix(p.ProvisionRoute, tenantRoutesTag)
	if !ok || !strings.HasPrefix(base, "/") || !strings.HasSuffix(base, TenantsPath) ||
		p.RetireRoute != p.ProvisionRoute+RetireTailPath || strings.ContainsAny(base, " {}") {
		return fmt.Errorf("service: the provisioning routes must be POST <base path>%s and POST <base path>%s%s", TenantsPath, TenantsPath, RetireTailPath)
	}
	if p.MyTenantsRoute != "GET "+strings.TrimSuffix(base, TenantsPath)+MyTenantsPath || p.AdminsRoute != p.ProvisionRoute+AdminsTailPath {
		return fmt.Errorf("service: the routes of the caller's tenants and of the administrators must be GET <base path>%s and POST <base path>%s%s", MyTenantsPath, TenantsPath, AdminsTailPath)
	}
	if p.ListRoute != "" && p.ListRoute != "GET "+base {
		return fmt.Errorf("service: the route of the tenant list must be GET <base path>%s", TenantsPath)
	}
	if p.RetiringRoute != "" && p.RetiringRoute != tenantRoutesTag+strings.TrimSuffix(base, TenantsPath)+RetiringPath {
		return fmt.Errorf("service: the route of the failed messages of a job that retires must be POST <base path>%s", RetiringPath)
	}
	if p.List != "" && p.ListRoute == "" {
		return errors.New("service: the tenant list needs its route")
	}
	if p.OperatorRelation != "" && p.OperatorRelation == p.OpenerRelation {
		// The exact list of the one would take the grants of the other away, and an opener would be an operator.
		return fmt.Errorf("service: the operators and the openers of the tenant provisioning have the same relation %s; each needs its own", p.OperatorRelation)
	}
	if p.Open == "" {
		if p.OpenRoute != "" {
			return errors.New("service: the opening of a tenant needs the permission of the self-service")
		}
		return nil
	}
	// A grant to open a tenant is a grant for nothing else (ST-DECL-INV113).
	if p.Open == p.Provision || p.Open == p.Retire || p.Open == command.ListTenantsPermission {
		return fmt.Errorf("service: the permission %s of the self-service is another permission of the tenant provisioning; the opening of a tenant needs one of its own", p.Open)
	}
	if want := tenantRoutesTag + strings.TrimSuffix(base, TenantsPath) + MyTenantsPath; p.OpenRoute != want {
		return fmt.Errorf("service: the route of the opening of a tenant must be POST <base path>%s", MyTenantsPath)
	}
	return nil
}

// tenantProvisioning is what New makes of the declared provisioning: the tenant check over the list of members, the
// routes that the check lets through, and the handlers of the provisioning.
type tenantProvisioning struct {
	// gate tells a consumer of messages whether the tenant of a message is active (ST-SUP-RC27-OC12).
	gate      *tenant.Gate
	exempt    *http.ServeMux
	marker    *exemptRoute
	patterns  map[string]bool
	provision http.Handler
	retire    http.Handler
	// list is the tenant list of the operator, or nil when the schema declares no list_tenants (ST-SUP-RC27-OC16).
	list http.Handler
	// retiring resolves the failed messages of a job that retires, or nil when the parts give it no route.
	retiring http.Handler
	// open is the opening of a new tenant by a signed-in person, or nil when the declaration gives no self-service
	// (ST-SUP-RC27-OC19).
	open        http.Handler
	problemType string
	// members is the list of members, which the tenant check reads; subjectType is the subject type of its persons.
	members     *tenant.Members
	subjectType string
	// mine is the list of the caller's own tenants, and admins the change of the administrators of a tenant
	// (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
	mine, admins http.Handler
	// people are the routes of the members of a tenant, or nil for a service with no declared roles (ST-SUP-RC27-OC22).
	people *command.MemberRoutes
	// shares are the routes of the shares, or nil for a service with no guests.
	shares *command.ShareRoutes
	// account serves the caller's own account (ST-SUP-RC27-OC34).
	account *myAccount
	// rt is the command runtime of Provision and Retire, on which the controller mode reconciles the worker tuples
	// (ST-SUP-RC35-OC13).
	rt *command.Runtime
	// service is the resource type of the provisioning when the schema declares the relation service of the type
	// tenant, whose tuple the reconcile touches on each active tenant, and else empty (decision ST-SUP-Q220 (a)).
	service string
}

// newProvisioning makes the handlers of the declared provisioning p on the command runtime rt, whose tenant list in
// schema gate reads.
func newProvisioning(svc *Service, s Settings, rt *command.Runtime, p *Provisioning, schema string, gate *tenant.Gate) (*tenantProvisioning, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	if svc.provider == nil {
		return nil, errors.New("service: the change of the administrators of a tenant needs the authorization provider")
	}
	if gate == nil {
		return nil, errors.New("service: the tenant provisioning needs the gate of the tenant list")
	}
	tp := &tenantProvisioning{gate: gate, exempt: http.NewServeMux(), marker: &exemptRoute{}, problemType: svc.parts.ProblemType, rt: rt,
		subjectType: svc.parts.SubjectType, patterns: map[string]bool{}}
	// The caller of each route of the provisioning may belong to no tenant: each is decided on the service-level resource,
	// or gives only what is the caller's own (ST-SUP-RC27-OC11).
	for _, route := range append(accountRoutes(p.MyTenantsRoute), p.ProvisionRoute, p.RetireRoute, p.AdminsRoute, p.MyTenantsRoute, p.ListRoute, p.OpenRoute, p.RetiringRoute) {
		if route != "" {
			tp.patterns[route] = true
			tp.exempt.Handle(route, tp.marker)
		}
	}
	if svc.parts.Members != nil {
		// Who accepts an invitation belongs to no tenant yet, and the secret names the tenant (ST-SUP-RC27-OC23). Each
		// other route of the members is one of the tenant of the request, behind the check.
		// A person who lost their sign-in belongs to none as the new one either (ST-SUP-RC27-OC35).
		exempt := []string{p.memberRoute(AcceptInvitationPath), p.memberRoute(RecoverAccountPath), p.memberRoute(RefuseRecoveryPath)}
		if svc.parts.Members.joins() {
			// Who joins by their company belongs to no tenant yet either.
			exempt = append(exempt, "GET "+p.basePath()+JoinableTenantsPath, p.memberRoute(JoinPath))
		}
		if len(svc.parts.Members.DomainRoles) > 0 {
			// Who proves the domain of the company may have a sign-in that does not open the tenant now. The body names the
			// tenant, and only one of the tenants of the person.
			exempt = append(exempt, p.memberRoute(CompanyProofPath), p.memberRoute(CheckCompanyProofPath))
		}
		for _, route := range exempt {
			tp.patterns[route] = true
			tp.exempt.Handle(route, tp.marker)
		}
	}
	var err error
	members := tenant.NewMembers
	if svc.parts.Guests != nil {
		members = tenant.NewMembersAndGuests
		// Who accepts a share may have no tenant yet, and the caller's own shares are of no one tenant.
		for _, route := range []string{p.memberRoute(AcceptSharePath), p.mySharesRoute()} {
			tp.patterns[route] = true
			tp.exempt.Handle(route, tp.marker)
		}
	}
	if tp.members, err = members(svc.pool, schema, tenant.MaxMembersAge); err != nil {
		return nil, err
	}
	if p.Open != "" {
		// A tenant that a person opens gets messages at once, on each replica (ST-SUP-RC27-OC12).
		gate.KeepNoAbsent()
	}

	// Provision writes the tuple of each declared worker's relation on the new tenant, and Retire deletes it
	// (ST-SUP-RC35-OC13).
	spec := command.TenantSpec{ResourceType: p.ResourceType, Schema: schema, SubjectType: svc.parts.SubjectType,
		Changed: gate.Forget, Workers: svc.parts.WorkerNames, Release: svc.parts.Release, Members: tp.members, Accounts: svc.accounts,
		Shares: svc.parts.Guests.spec(schema)}
	if svc.parts.Members != nil {
		// A Retire deletes the tuples of each role of the members (ST-SUP-RP04-LC15).
		spec.Roles = svc.parts.Members.others()
	}
	if svc.parts.declaresTenant() {
		// A Retire also deletes the tuples of undeclared workers, under the fence of the release identity row.
		spec.Reader = svc.provider
	}
	// A Retire deletes the tuples of each tenant-qualified type of the schema (ST-SUP-RC27-OC15).
	for _, definition := range svc.parts.Definitions {
		if definition != svc.parts.SubjectType && definition != authz.ServiceAccountType && definition != p.ResourceType &&
			definition != authz.DefaultMarker.Resource.Type {
			spec.TenantTypes = append(spec.TenantTypes, definition)
		}
	}
	// A schema that declares the relation service of the type tenant gets the tuple that relates the tenant resource
	// to the service-level resource of the tenant (ST-SUP-RC27-OC18, ST-SUP-RP10-LC52).
	spec.ServiceRelation = slices.Contains(svc.parts.Relations, authz.Relation{ResourceType: authz.TenantType, Name: command.TenantServiceRelation})
	if spec.ServiceRelation {
		tp.service = p.ResourceType
	}
	spec.Action, spec.Permission, spec.AdminRelation = tenant.ProvisionAction, p.Provision, p.AdminRelation
	// An admin of another issuer than the one the verifier trusts could never call (security review of PR #414, L1).
	spec.TrustedIssuers = svc.issuers
	if tp.provision, err = command.ServeTenant(rt, spec); err != nil {
		return nil, err
	}
	if p.Open != "" {
		open := command.OpenSpec{TenantSpec: spec, PerHour: p.OpenPerHour, PerPerson: p.OpenPerPerson}
		open.Permission = p.Open
		if tp.open, err = command.ServeOpenTenant(rt, open); err != nil {
			return nil, err
		}
	}
	// The change of the administrators writes the members and the admin tuples only: the operator who may provision a
	// tenant may name who administers it (ST-SUP-RC27-OC21).
	admins := command.TenantSpec{Action: tenant.AdminsAction, ResourceType: p.ResourceType, Permission: p.Provision, Schema: schema,
		SubjectType: svc.parts.SubjectType, AdminRelation: p.AdminRelation, TrustedIssuers: spec.TrustedIssuers, Members: tp.members, Accounts: svc.accounts, Holders: svc.provider,
		Shares: spec.Shares}
	if tp.admins, err = command.ServeTenant(rt, admins); err != nil {
		return nil, err
	}
	if tp.mine, err = command.ServeMyTenants(rt, command.MyTenantsSpec{SubjectType: svc.parts.SubjectType, Members: tp.members}); err != nil {
		return nil, err
	}
	if tp.account, err = newMyAccount(svc, s, p); err != nil {
		return nil, err
	}
	// A Retire takes no admins (ST-SUP-RC27-OC13), and deletes the tuples of the admin relation of the tenant
	// (security review of PR #414, L4).
	spec.Action, spec.Permission = tenant.RetireAction, p.Retire
	if tp.retire, err = command.ServeTenant(rt, spec); err != nil {
		return nil, err
	}
	return tp, nil
}

// errNotProvisioned is the refusal of a request that names a tenant to which the verified person does not belong, also when
// no such tenant exists or it is retired (ST-SUP-RC27-OC11).
var errNotProvisioned = errors.New("service: the tenant of the request is not provisioned")

// exemptRoute marks the exempt routes in the ServeMux of exempted. It is a pointer, so the handler that
// the ServeMux gives compares equal to it only for those routes.
type exemptRoute struct{}

func (*exemptRoute) ServeHTTP(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusNotFound)
}

// exempted tells whether r is a request of an exempt route, the routes of the provisioning: a ServeMux with only those
// routes matches it, so a path that a ServeMux would clean or redirect first is not exempt, and the main router of
// the service, router, matches it to the pattern of one of them, the pattern that r.Pattern holds when the
// router serves it. So a route of another handler that the router holds under <base path>/stego/, which would match
// first, is not exempt. With no router, no request is exempt.
func (tp *tenantProvisioning) exempted(router *http.ServeMux, r *http.Request) bool {
	if router == nil {
		return false
	}
	h, pattern := tp.exempt.Handler(r)
	route, ok := h.(*exemptRoute)
	if pattern == "" || !ok || route != tp.marker {
		return false
	}
	_, matched := router.Handler(r)
	return tp.patterns[matched]
}

// unrouted tells whether the main router, router, matches r to no route: the router then answers it itself, 404 for
// a path that no route holds or 405 for a path whose routes take another method, and the tenant check has nothing to
// decide, so it does not run (ST-SUP-RC27-OC14). With no router, every request is routed.
func unrouted(router *http.ServeMux, r *http.Request) bool {
	if router == nil {
		return false
	}
	_, pattern := router.Handler(r)
	return pattern == ""
}

// notRouted serves a request that the main router matches to no route: the answer of the router, 404 or 405 with its
// Allow header, in the one problem form of the service (ST-SUP-RC27-OC14, ST-SUP-RC27-OC17); any other answer of
// the router, such as the redirect of a path that it cleans, goes out as the router gave it.
func (tp *tenantProvisioning) notRouted(router *http.ServeMux, w http.ResponseWriter, r *http.Request) {
	h, _ := router.Handler(r)
	answer := &routerAnswer{header: http.Header{}}
	h.ServeHTTP(answer, r)
	if answer.status == http.StatusNotFound || answer.status == http.StatusMethodNotAllowed {
		if allow := answer.header.Get("Allow"); allow != "" {
			w.Header().Set("Allow", allow)
		}
		writeTenantProblem(w, answer.status, tp.problemType, "")
		return
	}
	for name, values := range answer.header {
		w.Header()[name] = values
	}
	if answer.status == 0 {
		answer.status = http.StatusOK
	}
	w.WriteHeader(answer.status)
	_, _ = w.Write(answer.body.Bytes())
}

// routerAnswer keeps the answer of the main router to a request of no route, which is small: a status, its headers
// and a short body.
type routerAnswer struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (a *routerAnswer) Header() http.Header { return a.header }

func (a *routerAnswer) WriteHeader(status int) {
	if a.status == 0 {
		a.status = status
	}
}

func (a *routerAnswer) Write(b []byte) (int, error) {
	if a.status == 0 {
		a.status = http.StatusOK
	}
	if a.body.Len()+len(b) > maxRouterAnswer {
		return len(b), nil
	}
	return a.body.Write(b)
}

// maxRouterAnswer bounds the body of the router's own answer that notRouted keeps.
const maxRouterAnswer = 4096

// TenantGateAction is the action of the warn line command.database.unavailable of the tenant gate: the step is http
// or grpc, the transport of the call.
const TenantGateAction = "tenant-gate"

// gateUnavailableLog holds back the warn lines of the tenant gate to one for each transport in each authz.LogEvery.
var gateUnavailableLog = authz.NewCauseLog(nil)

// gated serves next only for a request that names a tenant to which the verified person belongs, after the verifier and
// before any handler, decision or fill; the provisioning routes of the main router are exempt, because they are decided on
// the service-level resource and not on a tenant (ST-SUP-RC27-OC11), and a request that the main router matches to no
// route gets the answer of the router (ST-SUP-RC27-OC14). It answers a request that names no tenant with 400 and the code
// tenant.required, and any other request with 403 and the code tenant.not_provisioned, 503 with Retry-After and the code
// unavailable when the database cannot serve the list now, or 500 when the list cannot be read for another cause, with
// Cache-Control no-store.
func (tp *tenantProvisioning) gated(router *http.ServeMux, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if tp.exempted(router, r) {
			next.ServeHTTP(w, r)
			return
		}
		if unrouted(router, r) {
			tp.notRouted(router, w, r)
			return
		}
		admitted, err := tp.admitHTTP(w, r)
		switch {
		case err == nil:
			next.ServeHTTP(w, admitted)
		case errors.Is(err, errTenantRequired):
			otel.SetErrorCode(r.Context(), tenant.ErrRequiredCode)
			writeTenantProblemWith(w, http.StatusBadRequest, tp.problemType, tenant.ErrRequiredCode, tenantRequiredDetail)
		case errors.Is(err, errNotProvisioned):
			refuseTenant(w, r, http.StatusForbidden, tp.problemType, tenant.ErrNotProvisionedCode)
		case errors.Is(err, tenant.ErrCompanySignIn):
			// Only a member gets this answer, so it tells nobody else that the tenant is there.
			refuseTenant(w, r, http.StatusForbidden, tp.problemType, tenant.ErrCompanySignInCode)
		case tenant.Unavailable(err):
			// A tenant list that the database cannot serve now is 503 with Retry-After, never a bare 500
			// (walkthrough 10, B7; ST-SUP-RP10-LC43), with the warn line of its SQLSTATE class (walkthrough 29,
			// SQL53-LOG).
			command.LogUnavailable(r.Context(), gateUnavailableLog, TenantGateAction, "http", err)
			w.Header().Set("Retry-After", authz.RetryAfter())
			refuseTenant(w, r, http.StatusServiceUnavailable, tp.problemType, command.ErrorCodeUnavailable)
		default:
			refuseTenant(w, r, http.StatusInternalServerError, tp.problemType, command.ErrorCodeInternal)
		}
	})
}

// refuseTenant writes the problem response of a refused tenant, as writeTenantProblem does, and gives its fixed code
// to the access line of the request (otel.SetErrorCode): the tenant check answers before the router, so the line has
// no route, and the code tells an operator why (erp-demo production run, ST-SUP-Q210).
func refuseTenant(w http.ResponseWriter, r *http.Request, httpStatus int, base, code string) {
	otel.SetErrorCode(r.Context(), code)
	writeTenantProblem(w, httpStatus, base, code)
}

// writeTenantProblem writes the problem response (RFC 9457) of a refused tenant, with the fixed code only, for the
// declared problem base.
func writeTenantProblem(w http.ResponseWriter, httpStatus int, base, code string) {
	writeTenantProblemWith(w, httpStatus, base, code, "")
}

// writeTenantProblemWith is writeTenantProblem with a fixed detail, which holds no value of the request.
func writeTenantProblemWith(w http.ResponseWriter, httpStatus int, base, code, detail string) {
	// The type is the type of the code under the declared problem base, never the bare base (ST-SUP-RC27-OC17).
	body := "{\"type\":" + strconv.Quote(authn.ProblemTypeOf(base, httpStatus, code)) + ",\"title\":" + strconv.Quote(http.StatusText(httpStatus)) +
		",\"status\":" + strconv.Itoa(httpStatus)
	if detail != "" {
		body += ",\"detail\":" + strconv.Quote(detail)
	}
	if code != "" {
		body += ",\"code\":" + strconv.Quote(code)
	}
	body += "}"
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(httpStatus)
	_, _ = io.WriteString(w, body)
}

// TenantList gives the handler of the tenant list of the operator, GET <base path>/stego/tenants, which the
// generated code registers at the route of its entry of the operation-to-permission table, or nil for a service whose
// schema declares no list_tenants (ST-SUP-RC27-OC16).
func (svc *Service) TenantList() http.Handler {
	return svc.tenants.list
}

// RetiringMessages gives the handler of POST <base path>/stego/retiring/{action}, which the generated code registers at
// Provisioning.RetiringRoute, or nil for a service that has no such route.
func (svc *Service) RetiringMessages() http.Handler {
	return svc.tenants.retiring
}

// OpenTenant gives the handler of the opening of a new tenant by a signed-in person, POST <base
// path>/stego/my-tenants, which the generated code registers at the route of its entry of the operation-to-permission
// table, or nil for a service with no self-service (ST-SUP-RC27-OC19).
func (svc *Service) OpenTenant() http.Handler {
	return svc.tenants.open
}

// TenantRoutes gives the handlers of Provision and Retire, which the generated code registers at the routes of their
// entries of the operation-to-permission table (ST-SUP-RC27-OC09).
func (svc *Service) TenantRoutes() (provision, retire http.Handler) {
	return svc.tenants.provision, svc.tenants.retire
}

// CallTenant gives the function that names the tenant of a call which Authenticate admitted, with which the gRPC
// transport shares its places among the tenants (ST-SUP-RC07-OC22), or nil for a service of one tenant. A call with no
// proven membership has the name "", because each handler refuses it.
func (svc *Service) CallTenant() func(context.Context) string {
	if svc.single {
		return nil
	}
	return func(ctx context.Context) string { return provenTenant(ctx, svc.parts.SubjectType) }
}

// Authenticate verifies the credential of a gRPC call, unary or a stream, and refuses a call before any handler that names
// a tenant to which the verified person does not belong with PERMISSION_DENIED and the code tenant.not_provisioned, and one
// that does not name one tenant in the metadata key stego-tenant with INVALID_ARGUMENT, the code tenant.required and a
// detail that names the key (ST-SUP-RC27-OC11). A call over a rate limit is refused with
// RESOURCE_EXHAUSTED: the caller before the tenant check, and the tenant after it (ST-SUP-RP14-LC19). The transport
// answers any other error as UNAUTHENTICATED.
func (svc *Service) Authenticate(ctx context.Context, credential string) (context.Context, error) {
	var gate func(context.Context, authn.Identity) (context.Context, error)
	if svc.door != nil {
		gate = svc.door.callGate
	}
	verified, err := svc.verifier.GatedAuthenticate(ctx, credential, gate)
	switch {
	case errors.Is(err, authn.ErrKeysAway), errors.Is(err, authn.ErrAccounts) && tenant.Unavailable(err):
		return nil, status.Error(codes.Unavailable, command.ErrorCodeUnavailable)
	case errors.Is(err, authn.ErrAccounts):
		return nil, status.Error(codes.Internal, command.ErrorCodeInternal)
	case err != nil:
		return nil, err
	}
	p := passage{}
	if svc.door != nil {
		var ok bool
		if p, ok = passageOf(verified); !ok {
			return nil, errors.New("service: the call has no verified identity")
		}
		if refused := svc.door.person(verified, p); refused != nil {
			return nil, refused.rpcError()
		}
	}
	admitted, err := svc.tenants.admitMember(verified, metadata.ValueFromIncomingContext(verified, tenant.MetadataKey))
	switch {
	case err == nil:
		if svc.door != nil {
			// The admitted context holds the membership that the tenant check proved, whose tenant pays for the call.
			if refused := svc.door.tenant(admitted, p); refused != nil {
				return nil, refused.rpcError()
			}
		}
		return admitted, nil
	case errors.Is(err, errTenantRequired):
		return nil, command.Outcome{Status: http.StatusBadRequest, Code: tenant.ErrRequiredCode, Field: tenant.MetadataKey, Reason: "required"}.RPCStatus()
	case errors.Is(err, errNotProvisioned):
		return nil, notProvisionedRPC()
	case errors.Is(err, tenant.ErrCompanySignIn):
		return nil, status.Error(codes.PermissionDenied, tenant.ErrCompanySignInCode)
	case tenant.Unavailable(err):
		command.LogUnavailable(ctx, gateUnavailableLog, TenantGateAction, "grpc", err)
		return nil, status.Error(codes.Unavailable, command.ErrorCodeUnavailable)
	default:
		return nil, status.Error(codes.Internal, command.ErrorCodeInternal)
	}
}
