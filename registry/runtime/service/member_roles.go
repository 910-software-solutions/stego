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

// memberRoute gives the POST route of the members at path, under the base path of the provisioning.
func (p *Provisioning) memberRoute(path string) string {
	return strings.TrimSuffix(p.ProvisionRoute, TenantsPath) + path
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
	return command.ServeMembers(svc.tenants.rt, command.MembersSpec{ResourceType: p.ResourceType, Schema: svc.parts.Workers.TenantSchema,
		SubjectType: svc.parts.SubjectType, AdminRelation: m.Admin, Permission: m.Permission, View: m.View, Roles: m.Roles, Former: m.Former, Recent: recent,
		Life: m.Life, OpenInvitations: m.OpenInvitations, MaxMembers: m.MaxMembers, Accounts: svc.accounts, Members: svc.tenants.members,
		Cursors: svc.queries, Free: free, RecoveryWait: m.RecoveryWait})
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

// others gives the declared roles beside the admin role and those of an earlier release, in order.
func (m *MemberRoles) others() []string {
	return append(slices.DeleteFunc(slices.Sorted(maps.Keys(m.Roles)), func(name string) bool { return name == m.Admin }), m.Former...)
}
