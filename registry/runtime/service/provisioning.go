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
	// tenant, or "" when the provisioning declares none (ST-SUP-RC27-OC13, ST-DECL-EN27).
	AdminRelation string
	// List is the permission list_tenants of ResourceType when the schema declares it, and ListRoute GET <base
	// path>/stego/tenants, the tenant list of the operator; with no List, the service serves no tenant list
	// (ST-SUP-RC27-OC16).
	List, ListRoute string
	// Open is the permission of the self-service of ResourceType, OpenRoute POST <base path>/stego/my-tenants, through
	// which a signed-in person opens the tenant that their own token names, and OpenPerHour the most new tenants of the
	// service in one hour. With no Open, the service serves no such route (ST-SUP-RC27-OC19).
	Open, OpenRoute string
	OpenPerHour     int
	// OpenPerPerson is the most tenants that one person may have opened, MyTenantsRoute GET <base path>/stego/my-tenants,
	// the list of the caller's own tenants, and AdminsRoute POST <base path>/stego/tenants/{tenantId}/admins, which the
	// Provision permission decides (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21). Only a service whose tenancy source is
	// membership (Parts.Membership) has them, and it has both routes.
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
// <base path>/stego/tenants/{tenantId}/retire of one base path. membership tells whether the tenancy source of the service
// is membership, whose two routes the provisioning then has, and else has not.
func (p *Provisioning) check(membership bool) error {
	if p.ResourceType == "" || p.Provision == "" || p.Retire == "" {
		return errors.New("service: the tenant provisioning needs the resource type and the Provision and Retire permissions")
	}
	base, ok := strings.CutPrefix(p.ProvisionRoute, tenantRoutesTag)
	if !ok || !strings.HasPrefix(base, "/") || !strings.HasSuffix(base, TenantsPath) ||
		p.RetireRoute != p.ProvisionRoute+RetireTailPath || strings.ContainsAny(base, " {}") {
		return fmt.Errorf("service: the provisioning routes must be POST <base path>%s and POST <base path>%s%s", TenantsPath, TenantsPath, RetireTailPath)
	}
	mine, admins, perPerson := "", "", 0
	if membership {
		mine, admins, perPerson = "GET "+strings.TrimSuffix(base, TenantsPath)+MyTenantsPath, p.ProvisionRoute+AdminsTailPath, p.OpenPerPerson
	}
	switch {
	case p.MyTenantsRoute != mine || p.AdminsRoute != admins:
		return fmt.Errorf("service: the routes of the caller's tenants and of the administrators must be GET <base path>%s and POST <base path>%s%s for a service whose tenancy source is membership, and no other service has them", MyTenantsPath, TenantsPath, AdminsTailPath)
	case p.OpenPerPerson != perPerson:
		return errors.New("service: a person opens more than the one tenant of their token only in a service whose tenancy source is membership")
	case membership && p.AdminRelation == "":
		return errors.New("service: a service whose tenancy source is membership needs the admin relation of the tenant provisioning, or the first person of a tenant would hold no grant in it")
	}
	if p.ListRoute != "" && p.ListRoute != "GET "+base {
		return fmt.Errorf("service: the route of the tenant list must be GET <base path>%s", TenantsPath)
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

// tenantProvisioning is what New makes of the declared provisioning: the gate of the tenant list, the routes that
// the gate lets through, and the handlers of Provision and Retire.
type tenantProvisioning struct {
	gate      *tenant.Gate
	exempt    *http.ServeMux
	marker    *exemptRoute
	patterns  map[string]bool
	provision http.Handler
	retire    http.Handler
	// list is the tenant list of the operator, or nil when the schema declares no list_tenants (ST-SUP-RC27-OC16).
	list http.Handler
	// open is the opening of a tenant by the person whose token names it, or nil when the declaration gives no
	// self-service (ST-SUP-RC27-OC19).
	open        http.Handler
	problemType string
	// members is the list of members of a service whose tenancy source is membership, which the tenant check reads in
	// place of the claim, and else nil; subjectType is the subject type of its persons.
	members     *tenant.Members
	subjectType string
	// mine is the list of the caller's own tenants, and admins the change of the administrators of a tenant, or nil with no
	// members (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
	mine, admins http.Handler
	// people are the routes of the members of a tenant, or nil for a service with no declared roles (ST-SUP-RC27-OC22).
	people *command.MemberRoutes
	// rt is the command runtime of Provision and Retire, on which the controller mode reconciles the worker tuples
	// (ST-SUP-RC35-OC13).
	rt *command.Runtime
	// service is the resource type of the provisioning when the schema declares the relation service of the type
	// tenant, whose tuple the reconcile touches on each active tenant, and else empty (decision ST-SUP-Q220 (a)).
	service string
}

// newProvisioning makes the handlers of the declared provisioning p on the command runtime rt, whose tenant list in
// schema gate reads.
func newProvisioning(svc *Service, rt *command.Runtime, p *Provisioning, schema string, gate *tenant.Gate) (*tenantProvisioning, error) {
	if err := p.check(svc.parts.Membership != nil); err != nil {
		return nil, err
	}
	if gate == nil {
		return nil, errors.New("service: the tenant provisioning needs the gate of the tenant list")
	}
	tp := &tenantProvisioning{gate: gate, exempt: http.NewServeMux(), problemType: svc.parts.ProblemType, rt: rt,
		patterns: map[string]bool{p.ProvisionRoute: true, p.RetireRoute: true}}
	tp.marker = &exemptRoute{}
	tp.exempt.Handle(p.ProvisionRoute, tp.marker)
	tp.exempt.Handle(p.RetireRoute, tp.marker)
	if p.ListRoute != "" {
		// The tenant list is decided on the service-level resource as Provision and Retire are, so the tenant check
		// exempts it too (ST-SUP-RC27-OC16).
		tp.patterns[p.ListRoute] = true
		tp.exempt.Handle(p.ListRoute, tp.marker)
	}
	var err error
	if svc.parts.Membership != nil {
		if svc.provider == nil {
			return nil, errors.New("service: the change of the administrators of a tenant needs the authorization provider")
		}
		if tp.members, err = svc.members(schema); err != nil {
			return nil, err
		}
		tp.subjectType = svc.parts.SubjectType
		// The caller of either may belong to no tenant, and neither is decided on one (ST-SUP-RC27-OC11).
		for _, route := range []string{p.MyTenantsRoute, p.AdminsRoute} {
			tp.patterns[route] = true
			tp.exempt.Handle(route, tp.marker)
		}
		if svc.parts.Membership.Roles != nil {
			// Who accepts an invitation belongs to no tenant yet, and the secret names the tenant (ST-SUP-RC27-OC23). Each
			// other route of the members is one of the tenant of the request, behind the check.
			accept := p.memberRoute(AcceptInvitationPath)
			tp.patterns[accept] = true
			tp.exempt.Handle(accept, tp.marker)
			if len(svc.parts.Membership.Roles.DomainRoles) > 0 {
				// Who joins by the domain of their company belongs to no tenant yet either.
				base := strings.TrimSuffix(strings.TrimPrefix(p.ProvisionRoute, tenantRoutesTag), TenantsPath)
				for _, route := range []string{"GET " + base + JoinableTenantsPath, tenantRoutesTag + base + JoinPath} {
					tp.patterns[route] = true
					tp.exempt.Handle(route, tp.marker)
				}
			}
		}
	}
	if p.Open != "" {
		if tp.members == nil {
			if err := svc.oneTenantForOnePerson(); err != nil {
				return nil, err
			}
		}
		// The person has no tenant yet, and the opening is decided on the service-level resource, so the tenant check
		// exempts its route as the two others; and it keeps no answer of an absent tenant, so the person is admitted on
		// each replica at once (ST-SUP-RC27-OC11).
		tp.patterns[p.OpenRoute] = true
		tp.exempt.Handle(p.OpenRoute, tp.marker)
		gate.KeepNoAbsent()
	}
	// Provision writes the tuple of each declared worker's relation on the new tenant, and Retire deletes it
	// (ST-SUP-RC35-OC13).
	spec := command.TenantSpec{ResourceType: p.ResourceType, Schema: schema, SubjectType: svc.parts.SubjectType,
		Changed: gate.Forget, Active: gate.Active, Workers: svc.parts.WorkerNames, Release: svc.parts.Release, Members: tp.members}
	if svc.parts.Membership != nil && svc.parts.Membership.Roles != nil {
		// A Retire deletes the tuples of each role of the members (ST-SUP-RP04-LC15).
		spec.Roles = svc.parts.Membership.Roles.others()
	}
	if svc.provider != nil && svc.parts.declaresTenant() {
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
	if p.AdminRelation != "" {
		// An admin of another issuer than the one the verifier trusts could never call (security review of PR #414, L1).
		// The known-as issuer names the same persons, and each grant holds it (ST-SUP-RP13-LC25).
		spec.TrustedIssuers, spec.PersonIssuer = []string{svc.issuer}, svc.person
		if svc.person != svc.issuer {
			spec.TrustedIssuers = append(spec.TrustedIssuers, svc.person)
			// The former issuer names them too, until its end time (ST-SUP-RP13-LC26).
			spec.Accepts = svc.verifier.Accepts
		}
	}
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
	if tp.members != nil {
		// The change of the administrators writes the members and the admin tuples only: the operator who may provision a
		// tenant may name who administers it (ST-SUP-RC27-OC21).
		admins := command.TenantSpec{Action: tenant.AdminsAction, ResourceType: p.ResourceType, Permission: p.Provision, Schema: schema,
			SubjectType: svc.parts.SubjectType, AdminRelation: p.AdminRelation, TrustedIssuers: spec.TrustedIssuers, PersonIssuer: spec.PersonIssuer, Accepts: spec.Accepts, Members: tp.members, Holders: svc.provider}
		if tp.admins, err = command.ServeTenant(rt, admins); err != nil {
			return nil, err
		}
		if tp.mine, err = command.ServeMyTenants(rt, command.MyTenantsSpec{SubjectType: svc.parts.SubjectType, Members: tp.members}); err != nil {
			return nil, err
		}
	}
	// A Retire takes no admins (ST-SUP-RC27-OC13), and deletes the tuples of the admin relation of the tenant
	// (security review of PR #414, L4).
	spec.Action, spec.Permission = tenant.RetireAction, p.Retire
	if tp.retire, err = command.ServeTenant(rt, spec); err != nil {
		return nil, err
	}
	return tp, nil
}

// oneTenantForOnePerson refuses a service with self-service whose tenant claim is not the subject claim of its verifier:
// the first person of an organization who calls would then own the tenant of all of it (ST-DECL-INV113).
func (svc *Service) oneTenantForOnePerson() error {
	subject := svc.subjectClaim
	if subject == "" {
		subject = "sub" // the default of the verifier (ST-SUP-RP13-LC13)
	}
	if svc.parts.TenantClaim != subject {
		return fmt.Errorf("service: a person opens the tenant of their own token only when the tenant claim is the subject claim %s, and the tenant claim is %s", subject, svc.parts.TenantClaim)
	}
	return nil
}

// errNotProvisioned is the refusal of a request whose verified claim names a tenant that is not an active tenant of
// the tenant list (ST-SUP-RC27-OC11).
var errNotProvisioned = errors.New("service: the tenant of the request is not provisioned")

// admit checks the tenant of the verified identity of ctx against the tenant list: it refuses a context with no
// verified identity, a tenant that is absent or retired, and a failed read of the list, so the check fails closed. A
// verified identity whose tenant claim is missing or is not a valid tenant ID names no tenant of the list, so it is
// refused as not provisioned, as an absent tenant is, and not as an internal error.
func (tp *tenantProvisioning) admit(ctx context.Context) error {
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return errors.New("service: the request has no verified identity")
	}
	t, err := tenant.New(tenant.Claim(identity))
	if err != nil {
		return errNotProvisioned
	}
	active, err := tp.gate.Active(ctx, t)
	if err != nil {
		return err
	}
	if !active {
		return errNotProvisioned
	}
	return nil
}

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

// gated serves next only for a request whose verified tenant is an active tenant of the tenant list, after the
// verifier and before any handler, decision or fill; the two provisioning routes of the main router are exempt,
// because they are decided on the service-level resource and not on a tenant (ST-SUP-RC27-OC11), and a request that
// the main router matches to no route gets the answer of the router (ST-SUP-RC27-OC14). It answers any other request with 403 and
// the code tenant.not_provisioned, also a verified token with no valid tenant claim and a request that names another
// tenant than its claim, 503
// with Retry-After and the code unavailable when the database cannot serve the list now, or 500 when the list cannot
// be read for another cause, with Cache-Control no-store.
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
	if svc.tenants == nil || svc.tenants.list == nil {
		return nil
	}
	return svc.tenants.list
}

// OpenTenant gives the handler of the opening of a tenant by the person whose token names it, POST <base
// path>/stego/my-tenants, which the generated code registers at the route of its entry of the operation-to-permission
// table, or nil for a service with no self-service (ST-SUP-RC27-OC19).
func (svc *Service) OpenTenant() http.Handler {
	if svc.tenants == nil || svc.tenants.open == nil {
		return nil
	}
	return svc.tenants.open
}

// TenantRoutes gives the handlers of Provision and Retire, which the generated code registers at the routes of their
// entries of the operation-to-permission table (ST-SUP-RC27-OC09), or nil for a service that declares no
// provisioning.
func (svc *Service) TenantRoutes() (provision, retire http.Handler) {
	if svc.tenants == nil {
		return nil, nil
	}
	return svc.tenants.provision, svc.tenants.retire
}

// Authenticate verifies the credential of a gRPC call and, for a service that declares its provisioning, refuses a
// call whose verified tenant is not an active tenant of the tenant list with PERMISSION_DENIED and the code
// tenant.not_provisioned before any handler (ST-SUP-RC27-OC11). In a service whose tenancy source is membership, a call
// that does not name one tenant in the metadata key stego-tenant gets INVALID_ARGUMENT with the code tenant.required and
// a detail that names the key; in each other service a call that names another tenant than the one of its claim gets
// tenant.not_provisioned. The transport answers any other error as
// UNAUTHENTICATED.
func (svc *Service) Authenticate(ctx context.Context, credential string) (context.Context, error) {
	verified, err := svc.verifier.Authenticate(ctx, credential)
	if err != nil {
		return nil, err
	}
	admitted, err := svc.admitRPC(verified)
	switch {
	case err == nil:
		return admitted, nil
	case errors.Is(err, errTenantRequired):
		return nil, command.Outcome{Status: http.StatusBadRequest, Code: tenant.ErrRequiredCode, Field: tenant.MetadataKey, Reason: "required"}.RPCStatus()
	case errors.Is(err, errNotProvisioned):
		return nil, notProvisionedRPC()
	case tenant.Unavailable(err):
		command.LogUnavailable(ctx, gateUnavailableLog, TenantGateAction, "grpc", err)
		return nil, status.Error(codes.Unavailable, command.ErrorCodeUnavailable)
	default:
		return nil, status.Error(codes.Internal, command.ErrorCodeInternal)
	}
}
