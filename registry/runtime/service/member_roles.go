package service

import (
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// MemberRoles are the declared roles of the members of a tenant and the limits of the invitations (ST-DECL-EN29,
// ST-DECL-INV121, ST-DECL-INV122). Each role is a relation of the resource type of the tenant provisioning.
type MemberRoles struct {
	// Permission decides who sees the open invitations and who may change a person that has no role, and View who sees the
	// members of the tenant.
	Permission, View string
	// Admin is the admin relation of the tenant provisioning, the role of each tenant that no invitation gives, and Roles
	// are the rules of the declared roles and of Admin, by their relation. The migration job reads Admin here and not in
	// the provisioning, so it is part of the migration identity.
	Admin string
	Roles map[string]command.MemberRole
	// Former are the relations of the schema that can have been roles of an earlier release. A change takes one that a
	// person still holds in the list away at the provider too.
	Former []string
	// SignInWithin is the most time since the sign-in of a person who invites, changes roles or removes, and SignInProof
	// the claim that proves it (ST-SUP-RP13-LC27).
	SignInWithin time.Duration
	SignInProof  authn.SignInProof
	// RecoveryWait is how long a recovery of an account waits before it is good, or 0.
	RecoveryWait time.Duration
	// Life is the life of an invitation, OpenInvitations the most open ones of a tenant, and MaxMembers its most members.
	Life                        time.Duration
	OpenInvitations, MaxMembers int
	// DomainRoles are the declared roles that a proved domain of a tenant may give (tenancy.members.join.domain), and
	// DirectoryRoles those that the directory of a company may give (tenancy.members.join.directory). With none of a way,
	// no route and no table of it exists.
	DomainRoles, DirectoryRoles []string
	// AdminClaimWait is how long a claim of the admin role by a proof in the DNS of the company waits, for a tenant that
	// lost its last administrator.
	AdminClaimWait time.Duration
	// Events is the first part of the names of the events of a tenant, such as todo.tenant, for a service that sends
	// change events. Empty: it sends none.
	Events string
}

// joins tells whether the people of a company join a tenant with no invitation, by one way or both.
func (m *MemberRoles) joins() bool {
	return m != nil && len(m.DomainRoles)+len(m.DirectoryRoles) > 0
}

// The paths of the routes of the members after the base path (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25).
const (
	InvitationsPath        = "/stego/invitations"
	WithdrawInvitationPath = InvitationsPath + "/{" + command.InvitationPathValue + "}/withdraw"
	AcceptInvitationPath   = InvitationsPath + "/accept"
	MembersPath            = "/stego/members"
	SetMemberRolesPath     = MembersPath + "/roles"
	RemoveMemberPath       = MembersPath + "/remove"
	LeaveTenantPath        = MembersPath + "/leave"
	// The paths of the recovery of an account (ST-SUP-RC27-OC35).
	MakeRecoveryPath     = MembersPath + "/recovery"
	WithdrawRecoveryPath = MakeRecoveryPath + "/withdraw"
	RecoverAccountPath   = MyAccountPath + "/recover"
	RefuseRecoveryPath   = MyAccountPath + "/recovery/refuse"
)

// The paths after the base path that the tenant check lets through, because the caller belongs to no tenant yet or their
// sign-in does not open it now, and SCIMPath, the address of a directory, which takes a secret of its own and no token of a
// person.
const (
	JoinableTenantsPath   = "/stego/joinable-tenants"
	JoinPath              = "/stego/join"
	CompanyProofPath      = "/stego/company-proof"
	CheckCompanyProofPath = CompanyProofPath + "/{" + command.InvitationPathValue + "}/check"
	SCIMPath              = "/stego/scim/v2"
)

// memberRoute gives the POST route of the members at path, under the base path of the provisioning.
func (p *Provisioning) memberRoute(path string) string {
	return strings.TrimSuffix(p.ProvisionRoute, TenantsPath) + path
}

// basePath gives the base path of the service, with no slash at the end.
func (p *Provisioning) basePath() string {
	return strings.TrimPrefix(p.memberRoute(""), tenantRoutesTag)
}

// check refuses roles that do not fit the provisioning; ServeMembers checks the rest.
func (m *MemberRoles) check(p *Provisioning) error {
	if m.Admin == "" || m.Admin != p.AdminRelation {
		return errors.New("service: the admin role of the members must be the admin relation of the tenant provisioning")
	}
	for name := range m.Roles {
		if name == p.OperatorRelation || name == p.OpenerRelation {
			return fmt.Errorf("service: the role %s is a relation of the tenant provisioning that the migration job gives; a member of a tenant cannot have it", name)
		}
	}
	return nil
}

// serve makes the routes of the members on the command runtime of the provisioning, and fixes the limit of the acceptance.
func (m *MemberRoles) serve(svc *Service) (*command.MemberRoutes, error) {
	recent, err := authn.NewRecentSignIn(m.SignInWithin, m.SignInProof, svc.parts.ProblemType)
	if err != nil {
		return nil, fmt.Errorf("service: the sign-in of the members: %w", err)
	}
	p := svc.parts.Provisioning
	if err := svc.door.fixAccept("accept-invitation", p.memberRoute(AcceptInvitationPath)); err != nil {
		return nil, err
	}
	if err := svc.door.fixAccept("recover-account", p.memberRoute(RecoverAccountPath)); err != nil {
		return nil, err
	}
	free, err := svc.freeAccount(p)
	if err != nil {
		return nil, err
	}
	spec := command.MembersSpec{ResourceType: p.ResourceType, Schema: svc.parts.Workers.TenantSchema,
		SubjectType: svc.parts.SubjectType, AdminRelation: m.Admin, Permission: m.Permission, View: m.View, Roles: m.Roles, Former: m.Former, Recent: recent,
		Life: m.Life, OpenInvitations: m.OpenInvitations, MaxMembers: m.MaxMembers, Events: m.Events, Accounts: svc.accounts, Members: svc.tenants.members,
		Shares:  svc.parts.Guests.spec(svc.parts.Workers.TenantSchema),
		Cursors: svc.queries, Free: free, RecoveryWait: m.RecoveryWait}
	if len(m.DomainRoles) > 0 {
		spec.Domains = &command.DomainJoin{Roles: m.DomainRoles, Times: svc.domainTimes, AdminClaimWait: m.AdminClaimWait}
	}
	if len(m.DirectoryRoles) > 0 {
		spec.Directory = &command.DirectoryJoin{Roles: m.DirectoryRoles, Path: p.basePath() + SCIMPath}
		if svc.publicURL != "" {
			// The public URL is that of the base path, which a proxy may give another name.
			spec.Directory.Address = svc.publicURL + SCIMPath
		}
	}
	return command.ServeMembers(svc.tenants.rt, spec)
}

// Directory serves the address of the directories of the companies, SCIMPath and each path under it, for the generated
// code to serve outside the verifier: a directory proves itself by the secret of its connection. It answers 404 in a
// service whose tenants connect no directory, and in a process that does not run the api mode.
func (svc *Service) Directory() http.Handler {
	if svc.tenants == nil || svc.tenants.people == nil || svc.tenants.people.SCIM == nil {
		return http.NotFoundHandler()
	}
	return svc.tenants.people.SCIM
}

// MemberRoute gives the handler of one operation of the members of a tenant, by its name in the
// operation-to-permission table, which the generated code registers at the route of that entry, or nil for another
// operation and for a service with no declared roles (ST-SUP-RC27-OC22 to ST-SUP-RC27-OC25).
func (svc *Service) MemberRoute(operation string) http.Handler {
	if svc.tenants == nil || svc.tenants.people == nil {
		return nil
	}
	people := svc.tenants.people
	switch operation {
	case command.InviteCommand:
		return people.Invite
	case command.ListInvitationsCommand:
		return people.Invitations
	case command.WithdrawCommand:
		return people.Withdraw
	case command.AcceptCommand:
		return people.Accept
	case command.ListMembersCommand:
		return people.List
	case command.SetRolesCommand:
		return people.SetRoles
	case command.RemoveMemberCommand:
		return people.Remove
	case command.LeaveCommand:
		return people.Leave
	case command.ListDomainsCommand:
		return people.Domains
	case command.AddDomainCommand:
		return people.AddDomain
	case command.CheckDomainCommand:
		return people.CheckDomain
	case command.SetDomainCommand:
		return people.SetDomain
	case command.EndDomainCommand:
		return people.EndDomain
	case command.JoinableCommand:
		return people.Joinable
	case command.JoinTenantCommand:
		return people.Join
	case command.GetDirectoryCommand:
		return people.Directory
	case command.ConnectDirectoryCommand:
		return people.ConnectDirectory
	case command.SetDirectoryCommand:
		return people.SetDirectory
	case command.EndDirectoryCommand:
		return people.EndDirectory
	case command.AddDirectorySecretCommand:
		return people.AddDirectorySecret
	case command.EndDirectorySecretCommand:
		return people.EndDirectorySecret
	case command.ListDirectoryUsersCommand:
		return people.DirectoryUsers
	case command.ListDirectoryGroupsCommand:
		return people.DirectoryGroups
	case command.MapDirectoryGroupCommand:
		return people.MapGroup
	case command.GetBackupsCommand:
		return people.Backups
	case command.NameBackupsCommand:
		return people.NameBackups
	case command.GetCompanySignInCommand:
		return people.CompanySignIn
	case command.SetCompanySignInCommand:
		return people.SetCompanySignIn
	case command.AskProofCommand:
		return people.AskProof
	case command.UseProofCommand:
		return people.CheckProof
	case command.RefuseClaimCommand:
		return people.RefuseClaim
	case command.MakeRecoveryCommand:
		return people.MakeRecovery
	case command.WithdrawRecoveryCommand:
		return people.WithdrawRecovery
	case command.RecoverAccountCommand:
		return people.RecoverAccount
	case command.RefuseRecoveryCommand:
		return people.RefuseRecovery
	}
	return nil
}

// proofRate is how often one person asks for a proof of the domain of a company, or has one looked up: each one is a lookup
// in the DNS that somebody else serves.
const proofRate = "10/m"

// fixLimits gives the routes of a proof their limit, which no setting changes.
func (m *MemberRoles) fixLimits(d *door, p *Provisioning) error {
	if m == nil || len(m.DomainRoles) == 0 {
		return nil
	}
	rate, err := limit.ParseRate(proofRate, 0)
	if err != nil {
		return err
	}
	return d.fixCaller("company-proof", rate, p.memberRoute(CompanyProofPath), p.memberRoute(CheckCompanyProofPath))
}

// migration gives the statements that create the tables and the functions of the roles in schema, and those of each way to
// join, in the order in which one needs the other.
func (m *MemberRoles) migration(schema, runtimeRole string) (string, error) {
	text, err := tenant.MemberRolesMigration(schema, runtimeRole, m.Admin)
	if err != nil {
		return "", err
	}
	domain, directory := len(m.DomainRoles) > 0, len(m.DirectoryRoles) > 0
	for _, part := range []struct {
		needed bool
		make   func() (string, error)
	}{
		{domain, func() (string, error) { return tenant.DomainsMigration(schema, runtimeRole, m.Admin) }},
		{directory, func() (string, error) { return tenant.DirectoryMigration(schema, runtimeRole, m.Admin, domain) }},
		{m.joins(), func() (string, error) { return tenant.CompanyMigration(schema, runtimeRole, m.Admin, directory) }},
	} {
		if !part.needed {
			continue
		}
		more, err := part.make()
		if err != nil {
			return "", err
		}
		text += more
	}
	return text, nil
}

// others gives the declared roles beside the admin role and those of an earlier release, in order.
func (m *MemberRoles) others() []string {
	return append(slices.DeleteFunc(slices.Sorted(maps.Keys(m.Roles)), func(name string) bool { return name == m.Admin }), m.Former...)
}
