package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// Membership is given for a service whose tenancy source is membership (ST-DECL-INV120): the tenant of a request is one
// that the verified person belongs to in the list of members, which the request selects with the header Stego-Tenant, and
// not a claim of the token.
type Membership struct {
	// FromSubject fills the list of members from the subject claim, for a service whose tenancy claim was the subject
	// claim before: the migration job makes the person whose subject is the ID of a tenant its one member, when the tenant
	// has none (ST-SUP-RP04-LC12).
	FromSubject bool
	// Roles is given for a service that declares tenancy.members (ST-DECL-EN29): its members then invite, give and take
	// roles and remove each other, on the routes of MemberRoutes. With none, no route of theirs exists and the database
	// gets no table of roles.
	Roles *MemberRoles
}

// AdminsTailPath is the path of the change of the administrators of a tenant after the path of the tenants.
const AdminsTailPath = "/{tenantId}/admins"

// checkMembership refuses parts whose tenancy source is stated twice or not at all.
func (p Parts) checkMembership() error {
	switch {
	case p.Membership == nil && p.TenantClaim == "":
		return errors.New("service: the parts need the tenant claim, or the membership as the tenancy source")
	case p.Membership != nil && p.TenantClaim != "":
		return fmt.Errorf("service: the parts name the tenant claim %s and the membership as the tenancy source; the tenant of a request has one source", p.TenantClaim)
	case p.Membership != nil && p.Provisioning == nil:
		return errors.New("service: a service whose tenancy source is membership needs its tenant provisioning, which writes the list of members")
	case p.Membership != nil && p.Membership.Roles != nil:
		return p.Membership.Roles.check(p.Provisioning)
	}
	return nil
}

// checkMembers refuses a database that lacks the list of members that this release reads, as checkRelease refuses one
// whose migration job has not finished (ST-SUP-RP04-LC12): a request would else fail with no word of the cause. With
// roles it asks for the roles and the invitations too (ST-SUP-RP04-LC15), and for the domains when a domain gives a role.
func checkMembers(ctx context.Context, db *sql.DB, service, schema string, roles *MemberRoles) error {
	ready, err := tenant.MembersReady(ctx, db, schema)
	what, table := "the list of members, stego_members", "stego_members"
	if err == nil && ready && roles != nil {
		ready, err = tenant.MemberRolesReady(ctx, db, schema)
		what, table = "the roles and the invitations of the members, stego_member_roles and stego_invitations", "stego_member_roles"
	}
	if err == nil && ready && roles != nil && len(roles.DomainRoles) > 0 {
		ready, err = tenant.DomainsReady(ctx, db, schema)
		what, table = "the domains by which people join a tenant, stego_domains, stego_joins and stego_join_blocks", "stego_domains"
	}
	switch {
	case err != nil:
		return fmt.Errorf("service: %w", err)
	case ready:
		return nil
	}
	text := fmt.Sprintf(what+" of the schema %s with the functions, is not in the database, or the runtime role may not call them. "+
		"Run the migration Job of this release (the service binary with the argument migrate, in Kubernetes the Job %s-migrate-<release> of the base) and wait until it "+
		"completes; this process stops, and it starts again until then", schema, service)
	slog.ErrorContext(ctx, "service: "+text, otel.SlogEventKey, "service.start.migration_refused", "table", table, "stage", "service.start.migration")
	return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationPending, text), cause: MigrationCauseMissing}
}

// members gives the reader of the list of members of the service.
func (svc *Service) members(schema string) (*tenant.Members, error) {
	return tenant.NewMembers(svc.pool, schema, tenant.MaxMembersAge, svc.ownTenant())
}

// ownTenant gives ownTenantOf for the person issuer of the service, whose persons the verifier gives
// (ST-SUP-RP13-LC25), or nil for a service that does not fill the list of members from the subject claim.
func (svc *Service) ownTenant() func(person string) (string, bool) {
	if !svc.parts.Membership.FromSubject {
		return nil
	}
	return ownTenantOf(svc.parts.SubjectType, svc.person)
}

// ownTenantOf gives the tenant ID that is the subject claim of a person of issuer, in a service whose tenancy claim was
// the subject claim. A person of another issuer has none, also when the subject is the same, and so has one whose
// subject no header can carry, because that person could not select the tenant.
func ownTenantOf(subjectType, issuer string) func(person string) (string, bool) {
	return func(person string) (string, bool) {
		id, ok := authz.SubOf(person, subjectType, issuer)
		return id, ok && tenant.Selectable(id)
	}
}

// personOfTenant is the inverse of ownTenantOf, for the migration job.
func personOfTenant(subjectType, issuer string) func(tenantID string) (string, error) {
	return func(tenantID string) (string, error) {
		if !tenant.Selectable(tenantID) {
			return "", errors.New("service: a request cannot name the tenant ID in a header")
		}
		subject, err := authz.PersonSubject(subjectType, issuer, tenantID)
		if err != nil {
			return "", err
		}
		return subject.String(), nil
	}
}

// ReadMembersIssuer reads the person issuer of the persons whom the migration job writes in the list of members, from the
// declaration or the environment as ReadSettings does (ST-SUP-RP13-LC25). The generated migration job of a service with
// Membership.FromSubject calls it before it opens the database, and gives it to Migrate in MigrationSettings.
func ReadMembersIssuer(stated Auth) (PersonIssuer, error) { return readPersonIssuer(stated) }

// MembersFilledEvent is the event name of the line that the migration job writes after it filled the list of members.
const MembersFilledEvent = "migrate.members.filled"

// fillMembers fills the list of members from the subject claim through conn, as the owner role, and logs the counts only.
func fillMembers(ctx context.Context, conn *sql.Conn, schema, subjectType, issuer string) error {
	filled, left, err := tenant.FillMembers(ctx, conn, schema, personOfTenant(subjectType, issuer))
	if err != nil {
		return err
	}
	level, text := slog.LevelInfo, "each active tenant has a member"
	if left > 0 {
		level = slog.LevelWarn
		text = "active tenants have no member, because their IDs are the subject of no person who could select them; the operator sets their administrators"
	}
	slog.Log(ctx, level, "migrate: "+text, otel.SlogEventKey, MembersFilledEvent, "filled", filled, "left", left)
	return nil
}

// errTenantRequired is the refusal of a request that names no tenant, or not exactly one, in a service whose tenancy
// source is membership (ST-SUP-RC27-OC11).
var errTenantRequired = errors.New("service: the request names no tenant")

// tenantRequiredDetail tells a client what is missing, so a proxy that drops the header shows at once.
const tenantRequiredDetail = "The request must name one tenant in the header " + tenant.Header + ". GET /stego/my-tenants under the base path lists the tenants of the caller."

// admitMember gives ctx with the membership of the verified person of ctx in the tenant that selected names, the values
// of the header or the metadata key of the request. It never picks a tenant for a request that names none, also when the
// person has only one. A tenant that the person does not belong to is refused as one that does not exist, and a failed
// read of the list is an error, so the check fails closed.
func (tp *tenantProvisioning) admitMember(ctx context.Context, selected []string) (context.Context, error) {
	identity, ok := authn.FromContext(ctx)
	if !ok {
		return nil, errors.New("service: the request has no verified identity")
	}
	id, err := tenant.SelectionOf(selected)
	if err != nil {
		return nil, errTenantRequired
	}
	person, err := authz.Person(tp.subjectType, identity)
	if err != nil {
		// A subject that no list can hold belongs to no tenant.
		return nil, errNotProvisioned
	}
	membership, err := tp.members.Select(ctx, person, id)
	switch {
	case errors.Is(err, tenant.ErrNotMember):
		return nil, errNotProvisioned
	case err != nil:
		return nil, err
	}
	return tenant.WithMembership(ctx, membership)
}

// admitHTTP checks the tenant of r, and gives the request that the handlers get.
func (tp *tenantProvisioning) admitHTTP(w http.ResponseWriter, r *http.Request) (*http.Request, error) {
	if tp.members == nil {
		if err := claimSelected(r.Context(), r.Header.Values(tenant.Header)); err != nil {
			return nil, err
		}
		return r, tp.admit(r.Context())
	}
	// Each answer behind the check depends on the header, a refusal too, so no cache gives the answer of one tenant to a
	// request of another (ST-SUP-RC27-OC11).
	w.Header().Add("Vary", tenant.Header)
	ctx, err := tp.admitMember(r.Context(), r.Header.Values(tenant.Header))
	if err != nil {
		return nil, err
	}
	return r.WithContext(ctx), nil
}

// MyTenants gives the handler of the list of the caller's own tenants, GET <base path>/stego/my-tenants, which the
// generated code registers at the route of its entry of the operation-to-permission table, or nil for a service whose
// tenancy source is a claim (ST-SUP-RC27-OC20).
func (svc *Service) MyTenants() http.Handler {
	if svc.tenants == nil || svc.tenants.mine == nil {
		return nil
	}
	return svc.tenants.mine
}

// TenantAdmins gives the handler of the change of the administrators of a tenant, POST <base
// path>/stego/tenants/{tenantId}/admins, as MyTenants gives its own (ST-SUP-RC27-OC21).
func (svc *Service) TenantAdmins() http.Handler {
	if svc.tenants == nil || svc.tenants.admins == nil {
		return nil
	}
	return svc.tenants.admins
}
