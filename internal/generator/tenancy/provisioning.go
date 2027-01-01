package tenancy

import (
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The paths of Provision and Retire after the base path of the service (ST-SUP-RC27-OC09). The path value tenantId
// is the one that the command runtime of the runtime library reads.
const (
	ProvisionPath = "/stego/tenants"
	RetirePath    = ProvisionPath + "/{tenantId}/retire"
	// OpenPath is the path of the opening of a tenant by a signed-in person (ST-SUP-RC27-OC19), and of the list of the
	// caller's own tenants (ST-SUP-RC27-OC20).
	OpenPath = "/stego/my-tenants"
	// AdminsPath is the path of the change of the administrators of a tenant (ST-SUP-RC27-OC21).
	AdminsPath = ProvisionPath + "/{tenantId}/admins"
	// The paths of the routes of the members of a tenant (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25). The path value id is the
	// one that the command runtime reads.
	InvitationsPath        = "/stego/invitations"
	WithdrawInvitationPath = InvitationsPath + "/{id}/withdraw"
	AcceptInvitationPath   = InvitationsPath + "/accept"
	MembersPath            = "/stego/members"
	SetMemberRolesPath     = MembersPath + "/roles"
	RemoveMemberPath       = MembersPath + "/remove"
	MakeRecoveryPath       = MembersPath + "/recovery"
	WithdrawRecoveryPath   = MakeRecoveryPath + "/withdraw"
	RecoverAccountPath     = MyAccountPath + "/recover"
	RefuseRecoveryPath     = MyAccountPath + "/recovery/refuse"
	LeaveTenantPath        = MembersPath + "/leave"
	// The paths of the domains of a tenant and of a join by one.
	DomainsPath         = "/stego/domains"
	CheckDomainPath     = DomainsPath + "/{id}/check"
	SetDomainPath       = DomainsPath + "/{id}/set"
	EndDomainPath       = DomainsPath + "/{id}/end"
	JoinableTenantsPath = "/stego/joinable-tenants"
	JoinPath            = "/stego/join"
	// The paths of the directory of a tenant, which its administrators call.
	DirectoryPath           = "/stego/directory"
	SetDirectoryPath        = DirectoryPath + "/set"
	EndDirectoryPath        = DirectoryPath + "/end"
	DirectorySecretsPath    = DirectoryPath + "/secrets"
	EndDirectorySecretPath  = DirectorySecretsPath + "/{id}/end"
	DirectoryUsersPath      = DirectoryPath + "/users"
	DirectoryGroupsPath     = DirectoryPath + "/groups"
	DirectoryGroupRolesPath = DirectoryGroupsPath + "/roles"
	BackupsPath             = MembersPath + "/backups"
	// The paths of the sign-ins that open the tenant of a company, and of the ways back in by a proof of its domain.
	CompanySignInPath     = "/stego/company-sign-in"
	CompanyProofPath      = "/stego/company-proof"
	CheckCompanyProofPath = CompanyProofPath + "/{id}/check"
	RefuseClaimPath       = MembersPath + "/claims/{id}/refuse"
	// SCIMPath is the address that a directory calls, SCIMPath of the package service of the runtime library.
	SCIMPath = "/stego/scim/v2"
	// The routes of the shares of a service with guests.
	ShareInvitationsPath = "/stego/share-invitations"
	WithdrawSharePath    = ShareInvitationsPath + "/{id}/withdraw"
	AcceptSharePath      = ShareInvitationsPath + "/accept"
	SharesPath           = "/stego/shares"
	EndSharePath         = SharesPath + "/end"
	LeaveSharePath       = SharesPath + "/leave"
	MySharesPath         = "/stego/my-shares"
	GuestSharingPath     = "/stego/guest-sharing"
	// MyAccountPath is the path of the caller's own account, AddSignInPath of the addition of a sign-in to it, and
	// DetachSignInPath of the end of one (ST-SUP-RC27-OC34). The path value signInId is the one that the service runtime reads.
	MyAccountPath    = "/stego/my-account"
	AddSignInPath    = MyAccountPath + "/sign-ins"
	DetachSignInPath = AddSignInPath + "/{signInId}/detach"
)

// The operations of Provision and Retire in the operation-to-permission table, which the audit rows of the runtime
// library name as their action (ST-SUP-RC27-OC10, ST-SUP-RC29-OC15).
const (
	ProvisionOperation = "provision-tenant"
	RetireOperation    = "retire-tenant"
	// ListOperation is the tenant list of the operator, and ListPermission the permission of the service-level
	// resource type that decides it, which the schema may declare (ST-SUP-RC27-OC16).
	ListOperation  = "list-tenants"
	ListPermission = "list_tenants"
	// OpenOperation is the opening of a tenant by a signed-in person, which the declaration gives with self-service
	// (ST-SUP-RC27-OC19).
	OpenOperation = "open-tenant"
	// MyTenantsOperation is the list of the caller's own tenants, and AdminsOperation the change of the administrators of
	// a tenant (ST-SUP-RC27-OC20, ST-SUP-RC27-OC21).
	MyTenantsOperation = "my-tenants"
	AdminsOperation    = "set-admins"
	// RetiringOperation resolves all failed messages of a job that retires, which the permission of Retire decides.
	RetiringOperation = "resolve-retiring"
	// The operations of the members of a tenant, which only a service that declares tenancy.members has.
	InviteOperation             = "invite-member"
	ListInvitationsOperation    = "list-invitations"
	WithdrawInvitationOperation = "withdraw-invitation"
	AcceptInvitationOperation   = "accept-invitation"
	ListMembersOperation        = "list-members"
	SetMemberRolesOperation     = "set-member-roles"
	RemoveMemberOperation       = "remove-member"
	LeaveTenantOperation        = "leave-tenant"
	// The operations of the domains and of a join, which only a service that declares tenancy.members.join.domain has.
	ListDomainsOperation     = "list-domains"
	AddDomainOperation       = "add-domain"
	CheckDomainOperation     = "check-domain"
	SetDomainOperation       = "set-domain"
	EndDomainOperation       = "end-domain"
	JoinableTenantsOperation = "joinable-tenants"
	JoinTenantOperation      = "join-tenant"
	// The operations of the directory of a tenant, which only a service that declares tenancy.members.join.directory has.
	GetDirectoryOperation        = "get-directory"
	ConnectDirectoryOperation    = "connect-directory"
	SetDirectoryOperation        = "set-directory"
	EndDirectoryOperation        = "end-directory"
	MakeDirectorySecretOperation = "make-directory-secret"
	EndDirectorySecretOperation  = "end-directory-secret"
	ListDirectoryUsersOperation  = "list-directory-users"
	ListDirectoryGroupsOperation = "list-directory-groups"
	MapDirectoryGroupOperation   = "map-directory-group"
	GetBackupsOperation          = "get-backups"
	NameBackupsOperation         = "name-backups"
	// The operations of the sign-ins of a company, which a service with a way to join has, and of a proof of its domain.
	GetCompanySignInOperation = "get-company-sign-in"
	SetCompanySignInOperation = "set-company-sign-in"
	AskCompanyProofOperation  = "ask-company-proof"
	UseCompanyProofOperation  = "use-company-proof"
	RefuseAdminClaimOperation = "refuse-admin-claim"
	// The operations of the shares of a service with guests.
	ShareRowOperation      = "share-row"
	WithdrawShareOperation = "withdraw-share"
	AcceptShareOperation   = "accept-share"
	ListSharesOperation    = "list-shares"
	EndShareOperation      = "end-share"
	LeaveShareOperation    = "leave-share"
	MySharesOperation      = "my-shares"
	// Whether the tenant allows guests (ST-SUP-RC27-OC43).
	GetGuestSharingOperation = "get-guest-sharing"
	SetGuestSharingOperation = "set-guest-sharing"
	// An administrator makes a recovery, and the person adds their new sign-in with it (ST-SUP-RC27-OC35).
	MakeRecoveryOperation     = "recover-member"
	WithdrawRecoveryOperation = "withdraw-recovery"
	RecoverAccountOperation   = "recover-account"
	RefuseRecoveryOperation   = "refuse-recovery"
	// MyAccountOperation is the caller's own account, and the two others the changes of its sign-ins (ST-SUP-RC27-OC34).
	MyAccountOperation    = "my-account"
	AddSignInOperation    = "add-sign-in"
	DetachSignInOperation = "detach-sign-in"
)

// MemberOperation is one operation of the members of a tenant: its name in the operation-to-permission table, its route
// and the permission of the service-level resource of the tenant that decides it, or "" for an operation that only the
// caller's own membership or secret decides. A change of a role is decided on the permission that gives that role too
// (ST-SUP-RC27-OC24).
type MemberOperation struct {
	Name, Method, Path, Permission string
}

// MemberOperations gives the operations of the members m of a tenant, or none when the declaration states no members
// (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25).
func MemberOperations(m *types.TenantMembers) []MemberOperation {
	if m == nil {
		return nil
	}
	operations := []MemberOperation{
		{InviteOperation, "POST", InvitationsPath, m.Permission},
		{ListInvitationsOperation, "GET", InvitationsPath, m.Permission},
		{WithdrawInvitationOperation, "POST", WithdrawInvitationPath, m.Permission},
		{AcceptInvitationOperation, "POST", AcceptInvitationPath, ""},
		{ListMembersOperation, "GET", MembersPath, m.ViewPermission()},
		{SetMemberRolesOperation, "POST", SetMemberRolesPath, m.Permission},
		{RemoveMemberOperation, "POST", RemoveMemberPath, m.Permission},
		{LeaveTenantOperation, "POST", LeaveTenantPath, ""},
		{MakeRecoveryOperation, "POST", MakeRecoveryPath, m.Permission},
		{WithdrawRecoveryOperation, "POST", WithdrawRecoveryPath, m.Permission},
		{RecoverAccountOperation, "POST", RecoverAccountPath, ""},
		{RefuseRecoveryOperation, "POST", RefuseRecoveryPath, ""},
	}
	if len(m.DomainRoles()) > 0 {
		// Only an administrator opens the tenant to a company; a join is decided by the proved domain of the caller alone.
		operations = append(operations, []MemberOperation{
			{ListDomainsOperation, "GET", DomainsPath, m.AdminGivenBy},
			{AddDomainOperation, "POST", DomainsPath, m.AdminGivenBy},
			{CheckDomainOperation, "POST", CheckDomainPath, m.AdminGivenBy},
			{SetDomainOperation, "POST", SetDomainPath, m.AdminGivenBy},
			{EndDomainOperation, "POST", EndDomainPath, m.AdminGivenBy},
			// A proof is decided by the membership of the caller and the record of the company, and a claim by the time from
			// which the caller is a member.
			{AskCompanyProofOperation, "POST", CompanyProofPath, ""},
			{UseCompanyProofOperation, "POST", CheckCompanyProofPath, ""},
			{RefuseAdminClaimOperation, "POST", RefuseClaimPath, ""},
		}...)
	}
	if len(m.DirectoryRoles()) > 0 {
		operations = append(operations, []MemberOperation{
			{GetDirectoryOperation, "GET", DirectoryPath, m.AdminGivenBy},
			{ConnectDirectoryOperation, "POST", DirectoryPath, m.AdminGivenBy},
			{SetDirectoryOperation, "POST", SetDirectoryPath, m.AdminGivenBy},
			{EndDirectoryOperation, "POST", EndDirectoryPath, m.AdminGivenBy},
			{MakeDirectorySecretOperation, "POST", DirectorySecretsPath, m.AdminGivenBy},
			{EndDirectorySecretOperation, "POST", EndDirectorySecretPath, m.AdminGivenBy},
			{ListDirectoryUsersOperation, "GET", DirectoryUsersPath, m.AdminGivenBy},
			{ListDirectoryGroupsOperation, "GET", DirectoryGroupsPath, m.AdminGivenBy},
			{MapDirectoryGroupOperation, "POST", DirectoryGroupRolesPath, m.AdminGivenBy},
			{GetBackupsOperation, "GET", BackupsPath, m.ViewPermission()},
			{NameBackupsOperation, "POST", BackupsPath, m.AdminGivenBy},
		}...)
	}
	if m.Joins() {
		operations = append(operations, []MemberOperation{
			{JoinableTenantsOperation, "GET", JoinableTenantsPath, ""},
			{JoinTenantOperation, "POST", JoinPath, ""},
			{GetCompanySignInOperation, "GET", CompanySignInPath, m.ViewPermission()},
			{SetCompanySignInOperation, "POST", CompanySignInPath, m.AdminGivenBy},
		}...)
	}
	return operations
}

// ShareOperations gives the operations of the shares of a tenant with the guests g, or none when the declaration states
// none. The permission of one is that of the guests, which the list of all shares needs; a share of one row is decided on
// the permission of the row that gives it too, and the operations with no permission give only what is the caller's own, or
// tell a member whether the tenant allows guests. administrator is types.TenantAdministrator, which alone changes that.
func ShareOperations(g *types.TenantGuests, administrator string) []MemberOperation {
	if g == nil {
		return nil
	}
	return []MemberOperation{
		{ShareRowOperation, "POST", ShareInvitationsPath, ""},
		{WithdrawShareOperation, "POST", WithdrawSharePath, g.Permission},
		{AcceptShareOperation, "POST", AcceptSharePath, ""},
		{ListSharesOperation, "GET", SharesPath, g.Permission},
		{EndShareOperation, "POST", EndSharePath, g.Permission},
		{LeaveShareOperation, "POST", LeaveSharePath, ""},
		{MySharesOperation, "GET", MySharesPath, ""},
		{GetGuestSharingOperation, "GET", GuestSharingPath, ""},
		{SetGuestSharingOperation, "POST", GuestSharingPath, administrator},
	}
}

// Route gives the route of the operation in a service whose base path is basePath.
func (o MemberOperation) Route(basePath string) string {
	return o.Method + " " + strings.TrimSuffix(basePath, "/") + o.Path
}

// OpenRoute gives the route of the opening of a tenant of a service whose base path is basePath: POST <base
// path>/stego/my-tenants (ST-SUP-RC27-OC19).
func OpenRoute(basePath string) string {
	return "POST " + strings.TrimSuffix(basePath, "/") + OpenPath
}

// MyTenantsRoute gives the route of the list of the caller's own tenants: GET <base path>/stego/my-tenants
// (ST-SUP-RC27-OC20).
func MyTenantsRoute(basePath string) string {
	return "GET " + strings.TrimSuffix(basePath, "/") + OpenPath
}

// AccountRoutes gives the routes of the caller's own account: GET <base path>/stego/my-account, POST <base
// path>/stego/my-account/sign-ins and POST <base path>/stego/my-account/sign-ins/{signInId}/detach (ST-SUP-RC27-OC34).
func AccountRoutes(basePath string) (read, add, detach string) {
	base := strings.TrimSuffix(basePath, "/")
	return "GET " + base + MyAccountPath, "POST " + base + AddSignInPath, "POST " + base + DetachSignInPath
}

// AdminsRoute gives the route of the change of the administrators of a tenant: POST <base
// path>/stego/tenants/{tenantId}/admins (ST-SUP-RC27-OC21).
func AdminsRoute(basePath string) string {
	return "POST " + strings.TrimSuffix(basePath, "/") + AdminsPath
}

// SelfService gives the declared self-service of the provisioning p, or nil when p is nil or declares none, so that
// only the operator makes tenants. Checking holds it to ST-DECL-INV113 first.
func SelfService(p *types.TenantProvisioning) *types.SelfService {
	if p == nil {
		return nil
	}
	return p.SelfService
}

// ListRoute gives the route of the tenant list of a service whose base path is basePath: GET <base
// path>/stego/tenants (ST-SUP-RC27-OC16).
func ListRoute(basePath string) string {
	return "GET " + strings.TrimSuffix(basePath, "/") + ProvisionPath
}

// RetiringRoute gives the route by which the operator resolves the failed messages of a job that retires, all at once,
// of a service whose base path is basePath: POST <base path>/stego/retiring/{action}, where action is
// <destination>:resolve.
func RetiringRoute(basePath string) string {
	return "POST " + strings.TrimSuffix(basePath, "/") + "/stego/retiring/{action}"
}

// ownPrefix is the path under the base path that the generated service keeps for its own routes.
const ownPrefix = "/stego"

// ProvisioningRoutes gives the routes of Provision and Retire of a service whose base path is basePath: POST <base
// path>/stego/tenants and POST <base path>/stego/tenants/{tenantId}/retire (ST-SUP-RC27-OC09). The emitted router
// registers them from their entries of the operation-to-permission table only.
func ProvisioningRoutes(basePath string) (provision, retire string) {
	base := strings.TrimSuffix(basePath, "/")
	return "POST " + base + ProvisionPath, "POST " + base + RetirePath
}

// CheckOwnPattern refuses a route pattern of a component, METHOD /path or /path with the base path, such as the
// route of a collection that the REST API registers, whose path is under <base path>/stego/, which the generated
// service keeps for its own routes: a route there would match a request of Provision or Retire, or one near them,
// and answer it with a handler that the tenant check does not expect (ST-SUP-RC27-OC09, ST-SUP-RC27-OC11).
func CheckOwnPattern(basePath, pattern string) error {
	target := pattern
	if _, rest, ok := strings.Cut(pattern, " "); ok {
		target = rest
	}
	own := strings.TrimSuffix(basePath, "/") + ownPrefix
	if target == own || strings.HasPrefix(target, own+"/") {
		return fmt.Errorf("the route %q is under %s/, which the generated service keeps for its own routes, such as the tenant provisioning; give it another path", pattern, own)
	}
	return nil
}

// CheckOwnRoute refuses a declared route, METHOD /path after the base path, that is under /stego/, which the
// generated service keeps for its own routes, such as Provision and Retire: a declared route there would take a
// path of the service or answer it with a handler the tenant check does not expect (ST-SUP-RC27-OC09,
// ST-SUP-RC27-OC11).
func CheckOwnRoute(route string) error {
	_, target, ok := strings.Cut(route, " ")
	if !ok {
		return fmt.Errorf("the route %q has no method and path", route)
	}
	if target == ownPrefix || strings.HasPrefix(target, ownPrefix+"/") {
		return fmt.Errorf("the route %q is under %s/, which the generated service keeps for its own routes, such as the tenant provisioning; give it another path", route, ownPrefix)
	}
	return nil
}

// GrantRelations gives the declared relations of the operators and of the people who may open a tenant, whose lists the
// migration job takes from the deployment (ST-SUP-RP14-LC15), or "" for each that the provisioning p does not name.
// Checking holds them to the schema first (ST-DECL-EN27).
func GrantRelations(p *types.TenantProvisioning) (operator, opener string) {
	if p == nil {
		return "", ""
	}
	return p.Operator, p.Opener
}

// AdminRelation gives the relation that the generated Provision gives each first administrator of a new tenant: the
// admin relation of the provisioning p, or "" when p is nil (ST-SUP-RC27-OC13). Checking holds the relation to the schema first (ST-DECL-INV95).
func AdminRelation(p *types.TenantProvisioning) string {
	if p == nil {
		return ""
	}
	return p.Admin
}
