package service

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// AdminsTailPath is the path of the change of the administrators of a tenant after the path of the tenants.
const AdminsTailPath = "/{tenantId}/admins"

// checkAccounts refuses a database that lacks the accounts that this release reads (ST-SUP-RP33-LC01).
func checkAccounts(ctx context.Context, db *sql.DB, service, schema string) error {
	ready, err := account.Ready(ctx, db, schema)
	return checkMigrated(ready, err, service, schema, "the list of accounts", "stego_accounts")
}

// checkMembers refuses a database that lacks the list of members that this release reads (ST-SUP-RP04-LC12).
// With roles it asks for the roles and the invitations too (ST-SUP-RP04-LC15), for each way to join that they have,
// and with guests for the shares (ST-SUP-RP04-LC23).
func checkMembers(ctx context.Context, db *sql.DB, service, schema string, roles *MemberRoles, guests bool) error {
	for _, part := range []struct {
		needed      bool
		ready       func(ctx context.Context, db *sql.DB, schema string) (bool, error)
		what, table string
	}{
		{true, tenant.MembersReady, "the list of members", "stego_members"},
		{roles != nil, tenant.MemberRolesReady, "the roles and the invitations of the members", "stego_member_roles"},
		{roles != nil && len(roles.DomainRoles) > 0, tenant.DomainsReady, "the domains by which people join a tenant", "stego_domains"},
		{roles != nil && len(roles.DirectoryRoles) > 0, tenant.DirectoryReady, "the directories of the companies", "stego_directories"},
		{roles.joins(), tenant.CompanyReady, "the sign-ins that open a tenant of a company", "stego_company_sign_in"},
		{guests, tenant.SharesReady, "the shares of rows and their invitations", "stego_shares"},
	} {
		if !part.needed {
			continue
		}
		ready, err := part.ready(ctx, db, schema)
		if err := checkMigrated(ready, err, service, schema, part.what, part.table); err != nil {
			return err
		}
	}
	return nil
}

// checkMigrated refuses a database that is not ready for what, the table table with its functions, as checkRelease
// refuses one whose migration job has not finished: a request would else fail with no word of the cause.
func checkMigrated(ready bool, err error, service, schema, what, table string) error {
	switch {
	case err != nil:
		return fmt.Errorf("service: %w", err)
	case ready:
		return nil
	}
	text := fmt.Sprintf("%s, %s of the schema %s with its functions, is not in the database, or the runtime role may not call them. "+
		"Run the migration Job of this release (the service binary with the argument migrate, in Kubernetes the Job %s-migrate-<release> of the base) and wait until it "+
		"completes; this process waits until then, alive and not ready", what, table, schema, service)
	return &migrationError{err: fmt.Errorf("service: %w: %s", ErrMigrationPending, text), cause: MigrationCauseMissing, text: text, table: table}
}

// errTenantRequired is the refusal of a request that names no tenant, or not exactly one (ST-SUP-RC27-OC11).
var errTenantRequired = errors.New("service: the request names no tenant")

// tenantRequiredDetail tells a client what is missing, so a proxy that drops the header shows at once.
const tenantRequiredDetail = "The request must name one tenant in the header " + tenant.Header + ". GET /stego/my-tenants under the base path lists the tenants of the caller."

// admitMember gives ctx with the membership, or in a service with guests the share, of the verified person of ctx in the
// tenant that selected names, the values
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
	signIn, _ := identity.SignIn()
	membership, err := tp.members.Select(ctx, person, signIn, id)
	switch {
	case errors.Is(err, tenant.ErrNotMember):
		return nil, errNotProvisioned
	case err != nil:
		return nil, err // tenant.ErrCompanySignIn among them.
	}
	return tenant.WithMembership(ctx, membership)
}

// notProvisionedRPC is the status of a refused tenant.
func notProvisionedRPC() error {
	return status.Error(codes.PermissionDenied, tenant.ErrNotProvisionedCode)
}

// admitHTTP checks the tenant of r, and gives the request that the handlers get.
func (tp *tenantProvisioning) admitHTTP(w http.ResponseWriter, r *http.Request) (*http.Request, error) {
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
// generated code registers at the route of its entry of the operation-to-permission table (ST-SUP-RC27-OC20).
func (svc *Service) MyTenants() http.Handler { return svc.tenants.mine }

// TenantAdmins gives the handler of the change of the administrators of a tenant, POST <base
// path>/stego/tenants/{tenantId}/admins, as MyTenants gives its own (ST-SUP-RC27-OC21).
func (svc *Service) TenantAdmins() http.Handler { return svc.tenants.admins }
