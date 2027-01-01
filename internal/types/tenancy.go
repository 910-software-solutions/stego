package types

import "cmp"

// Tenancy is the tenancy setting of a declaration (ST-DECL-EN09): how the service keeps tenants apart. A
// declaration that omits it gets pooled tenancy. The tenant of a request is one that the verified person belongs to, by
// the list of members of the service, and no setting takes it from another place (ST-SUP-RP04-LC12).
type Tenancy struct {
	// Kind is single or pooled. Omitted means pooled.
	Kind string `yaml:"kind,omitempty"`
	// Key is the field that holds the tenant identifier, such as org_id.
	Key string `yaml:"key,omitempty"`
	// Reason is why the service leaves the default. Kind single needs one.
	Reason string `yaml:"reason,omitempty"`
	// Provisioning is how an operator adds and retires a tenant of a pooled service (ST-DECL-EN27).
	Provisioning *TenantProvisioning `yaml:"provisioning,omitempty" json:"Provisioning,omitempty"`
	// Members is what the people of a tenant may do with each other (ST-DECL-EN29). Nil means that
	// only the opening and the operator make members, and that each member is an administrator.
	Members *TenantMembers `yaml:"members,omitempty" json:"Members,omitempty"`
	// Guests lets a person of a tenant share one row with a person outside it, or is nil when nobody can (ST-DECL-EN32).
	Guests *TenantGuests `yaml:"guests,omitempty" json:"Guests,omitempty"`
	// Omitted is true for the default tenancy of a declaration that states none (FillTenancy).
	Omitted bool `yaml:"-" json:"-"`
}

// GuestSubjectType is the subject type of a guest in the authorization schema: a person who reaches one row of a tenant
// through a share and is no member. A person is a subject of another type as a member, so no relationship of the member
// counts for the guest, and no wildcard of the members does (ST-DECL-INV133).
const GuestSubjectType = "guest"

// TenantGuests is the sharing of single rows with people outside a tenant (ST-DECL-EN32). The relations that a person
// can give are the Shares of each entity.
type TenantGuests struct {
	// Permission is the permission on the service-level resource of a tenant that lists all its guests and may end each
	// share.
	Permission string `yaml:"permission,omitempty" json:"Permission,omitempty"`
	// MaxGuests is the most guests of a tenant, from 1 to 10,000. Nil means DefaultMaxGuests.
	MaxGuests *int `yaml:"max_guests,omitempty" json:"MaxGuests,omitempty"`
	// MaxPeople is the most people that one row is shared with, from 1 to 100. Nil means DefaultMaxPeople.
	MaxPeople *int `yaml:"max_people,omitempty" json:"MaxPeople,omitempty"`
	// RecentSignIn is how recent the sign-in of a person must be who shares a row or ends a share of another person.
	RecentSignIn RecentSignIn `yaml:"recent_sign_in,omitempty" json:"RecentSignIn,omitempty"`
	// InvitationLife is how long an invitation to a row is good, from 1h to 168h. Empty means DefaultInvitationLife.
	InvitationLife string `yaml:"invitation_life,omitempty" json:"InvitationLife,omitempty"`
	// OpenInvitations is the most open invitations to rows of a tenant, from 1 to 1,000. Nil means DefaultOpenInvitations.
	OpenInvitations *int `yaml:"open_invitations,omitempty" json:"OpenInvitations,omitempty"`
	// NewTenants is GuestsNotAllowed when a new tenant allows no guests until its administrator says so. Empty means
	// GuestsAllowed (ST-DECL-EN32).
	NewTenants string `yaml:"new_tenants,omitempty" json:"NewTenants,omitempty"`
}

// The values of NewTenants.
const (
	GuestsAllowed    = "allowed"
	GuestsNotAllowed = "not_allowed"
)

// InNewTenants gives the stated choice of a new tenant, or the default.
func (g TenantGuests) InNewTenants() string { return cmp.Or(g.NewTenants, GuestsAllowed) }

// TenantAdministrator gives what decides that a person is an administrator of a tenant: the permission that gives the admin
// role, or with no declared members the admin relation of the provisioning.
func TenantAdministrator(provisioning *TenantProvisioning, members *TenantMembers) string {
	switch {
	case members != nil:
		return members.AdminGivenBy
	case provisioning != nil:
		return provisioning.Admin
	}
	return ""
}

// The numbers of the guests that a declaration does not state (ST-DECL-EN32).
const (
	DefaultMaxGuests = 1000
	DefaultMaxPeople = 20
)

// Guests gives the most guests of a tenant: the stated number, or the default.
func (g TenantGuests) Guests() int {
	if g.MaxGuests == nil {
		return DefaultMaxGuests
	}
	return *g.MaxGuests
}

// People gives the most people that one row is shared with: the stated number, or the default.
func (g TenantGuests) People() int {
	if g.MaxPeople == nil {
		return DefaultMaxPeople
	}
	return *g.MaxPeople
}

// Life gives the stated life of an invitation to a row, or the default.
func (g TenantGuests) Life() string { return cmp.Or(g.InvitationLife, DefaultInvitationLife) }

// Open gives the stated most open invitations to rows of a tenant, or the default.
func (g TenantGuests) Open() int {
	if g.OpenInvitations == nil {
		return DefaultOpenInvitations
	}
	return *g.OpenInvitations
}

// DefaultTenantKey is the field that holds the tenant identifier when a declaration omits its tenancy: the column name
// that the runtime library uses (ST-DECL-INV18).
const DefaultTenantKey = "tenant_id"

// TenantMembers is the people of a tenant and what they may do with each other (ST-DECL-EN29): invite, give and take
// roles, and remove. Each permission is one of the resource type of the provisioning, decided on the service-level
// resource of the tenant.
type TenantMembers struct {
	// Permission lets a member see the open invitations, and gives each role that names no other permission.
	Permission string `yaml:"permission,omitempty" json:"Permission,omitempty"`
	// View lets a member see the list of members. Empty means Permission.
	View string `yaml:"view,omitempty" json:"View,omitempty"`
	// Roles are the roles that a member can hold beside the admin role, by their relation.
	Roles map[string]MemberRole `yaml:"roles,omitempty" json:"Roles,omitempty"`
	// AdminGivenBy is the permission that gives the admin role, which only the admin relation reaches.
	AdminGivenBy string `yaml:"admin_given_by,omitempty" json:"AdminGivenBy,omitempty"`
	// RecentSignIn is how recent the sign-in of a person must be who invites, changes roles or removes a member.
	RecentSignIn RecentSignIn `yaml:"recent_sign_in,omitempty" json:"RecentSignIn,omitempty"`
	// InvitationLife is how long an invitation is good, from 1h to 168h. Empty means DefaultInvitationLife.
	InvitationLife string `yaml:"invitation_life,omitempty" json:"InvitationLife,omitempty"`
	// OpenInvitations is the most open invitations of a tenant, from 1 to 1,000. Nil means DefaultOpenInvitations.
	OpenInvitations *int `yaml:"open_invitations,omitempty" json:"OpenInvitations,omitempty"`
	// RecoveryWait is how long a recovery of an account waits before it is good, from 0s to 720h. Empty means no wait.
	RecoveryWait string `yaml:"recovery_wait,omitempty" json:"RecoveryWait,omitempty"`
	// MaxMembers is the most members of a tenant, from 1 to 10,000. Nil means DefaultMaxMembers.
	MaxMembers *int `yaml:"max_members,omitempty" json:"MaxMembers,omitempty"`
	// Join is the ways in which the people of a company join a tenant with no invitation. Nil means none.
	Join *JoinWays `yaml:"join,omitempty" json:"Join,omitempty"`
}

// JoinWays is the ways in which the people of a company join a tenant with no invitation. Each tenant opens a way for
// itself; the declaration only makes it possible.
type JoinWays struct {
	// Domain lets a tenant admit each person whose sign-in proves a domain that the tenant proved.
	Domain *JoinByDomain `yaml:"domain,omitempty" json:"Domain,omitempty"`
	// Directory lets a tenant connect the directory of its company by SCIM 2.0, which then says who comes, with which role,
	// and who goes.
	Directory *JoinByDirectory `yaml:"directory,omitempty" json:"Directory,omitempty"`
}

// JoinByDomain is the join by the domain of a company.
type JoinByDomain struct {
	// Roles are the roles, of those of the members, that an administrator may give by it.
	Roles []string `yaml:"roles,omitempty" json:"Roles,omitempty"`
	// AdminClaimWait is how long a member of a tenant that lost its last administrator waits, after they proved the domain
	// of the company, until they become the administrator, from 0s to 336h. Each member sees the claim at once. Empty
	// means no wait.
	AdminClaimWait string `yaml:"admin_claim_wait,omitempty" json:"AdminClaimWait,omitempty"`
}

// ClaimWait gives the stated wait of a claim of the admin role, or none.
func (j JoinByDomain) ClaimWait() string { return cmp.Or(j.AdminClaimWait, "0s") }

// JoinByDirectory is the join by the directory of a company.
type JoinByDirectory struct {
	// Roles are the roles, of those of the members, that an administrator may give to all people of the directory or to a
	// group of it.
	Roles []string `yaml:"roles,omitempty" json:"Roles,omitempty"`
}

// MemberRole is one role of the members of a tenant. Its key, the relation, is its permanent ID: the authorization
// provider stores no other one.
type MemberRole struct {
	// GivenBy is the permission that gives the role and takes it. Empty means the permission of the members.
	GivenBy string `yaml:"given_by,omitempty" json:"GivenBy,omitempty"`
	// Label is the name of the role for people. The routes give it beside the role, and nothing stores it.
	Label string `yaml:"label,omitempty" json:"Label,omitempty"`
}

// RecentSignIn is the demand of a recent sign-in (ST-DECL-INV122).
type RecentSignIn struct {
	// Within is the most age of the sign-in, from 1m to 24h. Empty means DefaultSignInWithin.
	Within string `yaml:"within,omitempty" json:"Within,omitempty"`
	// Proof is auth_time, the default, or issued_at, the age of the token, which needs a Reason: a renewed token passes it.
	Proof  string `yaml:"proof,omitempty" json:"Proof,omitempty"`
	Reason string `yaml:"reason,omitempty" json:"Reason,omitempty"`
}

// The defaults of TenantMembers and the proofs of a recent sign-in.
const (
	DefaultSignInWithin    = "15m"
	DefaultInvitationLife  = "168h"
	DefaultOpenInvitations = 100
	DefaultRecoveryWait    = "0s"
	DefaultMaxMembers      = 1000
	SignInByAuthTime       = "auth_time"
	SignInByIssuedAt       = "issued_at"
)

// ViewPermission gives the permission that lets a member see the members.
func (m TenantMembers) ViewPermission() string { return cmp.Or(m.View, m.Permission) }

// GivenBy gives the permission that gives the role name, which is one of Roles.
func (m TenantMembers) GivenBy(name string) string {
	return cmp.Or(m.Roles[name].GivenBy, m.Permission)
}

// DomainRoles gives the roles that a proved domain may give, in the order of the declaration, or none.
func (m TenantMembers) DomainRoles() []string {
	if m.Join == nil || m.Join.Domain == nil {
		return nil
	}
	return m.Join.Domain.Roles
}

// Joins tells whether the people of a company join a tenant with no invitation, by one way or both.
func (m TenantMembers) Joins() bool { return len(m.DomainRoles())+len(m.DirectoryRoles()) > 0 }

// DirectoryRoles gives the roles that the directory of a company may give, in the order of the declaration, or none.
func (m TenantMembers) DirectoryRoles() []string {
	if m.Join == nil || m.Join.Directory == nil {
		return nil
	}
	return m.Join.Directory.Roles
}

// Life gives the stated life of an invitation, or the default.
func (m TenantMembers) Life() string { return cmp.Or(m.InvitationLife, DefaultInvitationLife) }

// Wait gives the stated wait of a recovery, or the default, none.
func (m TenantMembers) Wait() string { return cmp.Or(m.RecoveryWait, DefaultRecoveryWait) }

// Open gives the stated most open invitations of a tenant, or the default.
func (m TenantMembers) Open() int {
	if m.OpenInvitations == nil {
		return DefaultOpenInvitations
	}
	return *m.OpenInvitations
}

// Most gives the stated most members of a tenant, or the default.
func (m TenantMembers) Most() int {
	if m.MaxMembers == nil {
		return DefaultMaxMembers
	}
	return *m.MaxMembers
}

// Age gives the stated most age of the sign-in, or the default.
func (r RecentSignIn) Age() string { return cmp.Or(r.Within, DefaultSignInWithin) }

// ProofClaim gives the stated proof, or the default.
func (r RecentSignIn) ProofClaim() string { return cmp.Or(r.Proof, SignInByAuthTime) }

// FillTenancy gives a declaration that binds authorization the parts of its tenancy that it leaves out: the pooled
// tenancy with the key tenant_id when it states none, and the default tenant provisioning when a pooled tenancy states
// none (ST-DECL-INV18, ST-DECL-INV78). Without a provisioning nobody could ever have a tenant in the service. It changes
// nothing that the declaration states, and nothing in a declaration that binds no authorization or has one tenant.
func (s *ServiceDeclaration) FillTenancy() {
	if s.Authorization == nil {
		return
	}
	if s.Tenancy == nil {
		s.Tenancy = &Tenancy{Key: DefaultTenantKey, Omitted: true}
	}
	if (s.Tenancy.Kind == "" || s.Tenancy.Kind == "pooled") && s.Tenancy.Provisioning == nil {
		s.Tenancy.Provisioning = &TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire", Admin: "admin",
			Operator: "operator", Opener: "opener", SelfService: &SelfService{Permission: "open_tenant"}, Omitted: true}
	}
}

// TenantProvisioning is the tenant provisioning of a pooled service (ST-DECL-EN27): the resource type of the
// service-level resource that Provision and Retire are decided on, whose ID is the service name, and the
// permission of each. The generated service serves Provision and Retire as two commands of its own, decided,
// audited and never public.
type TenantProvisioning struct {
	// ResourceType is the type in the authorization schema of the service-level resource, such as service.
	ResourceType string `yaml:"resource_type,omitempty" json:"ResourceType,omitempty"`
	// Provision is the permission that a principal needs on that resource to provision a tenant.
	Provision string `yaml:"provision,omitempty" json:"Provision,omitempty"`
	// Retire is the permission that a principal needs on that resource to retire a tenant.
	Retire string `yaml:"retire,omitempty" json:"Retire,omitempty"`
	// Admin is the relation of the resource type that Provision gives each first administrator of a new tenant, on
	// the tenant-qualified service-level resource of that tenant only (ST-SUP-RC27-OC13, ST-DECL-INV95).
	Admin string `yaml:"admin,omitempty" json:"Admin,omitempty"`
	// SelfService lets a signed-in person open a new tenant, or nil when only the operator makes tenants (ST-DECL-INV113,
	// ST-SUP-RC27-OC19).
	SelfService *SelfService `yaml:"self_service,omitempty" json:"SelfService,omitempty"`
	// Operator is the relation of the resource type that the migration job gives the operators that the deployment
	// names, and Opener the relation that it gives the people who may open a tenant, or "" when a person writes these
	// grants to the provider directly (ST-SUP-RP14-LC15).
	Operator string `yaml:"operator,omitempty" json:"Operator,omitempty"`
	Opener   string `yaml:"opener,omitempty" json:"Opener,omitempty"`
	// Omitted is true for the default provisioning of a declaration that states none (FillTenancy).
	Omitted bool `yaml:"-" json:"-"`
}

// DefaultOpeningsPerHour is the most new tenants of a service in one hour when its self-service states no number
// (ST-DECL-EN27).
const DefaultOpeningsPerHour = 100

// SelfService is the opening of a tenant by a signed-in person (ST-DECL-EN27): the permission on the service-level
// resource that the opening is decided on, and the most new tenants of the service in one hour and of one person.
type SelfService struct {
	// Permission is the permission that a person needs on the service-level resource to open a tenant, such as
	// open_tenant.
	Permission string `yaml:"permission,omitempty" json:"Permission,omitempty"`
	// PerHour is the most new tenants of the service in one hour, from 1 to 10,000. Nil means DefaultOpeningsPerHour.
	PerHour *int `yaml:"per_hour,omitempty" json:"PerHour,omitempty"`
	// PerPerson is the most tenants that one person may have open, from 1 to 10. Nil means DefaultTenantsPerPerson.
	PerPerson *int `yaml:"per_person,omitempty" json:"PerPerson,omitempty"`
}

// DefaultTenantsPerPerson is the most open tenants that one person opened when the self-service states no number
// (ST-DECL-EN27).
const DefaultTenantsPerPerson = 1

// TenantsPerPerson gives the most tenants that one person may have open: the stated number, or the default.
func (s SelfService) TenantsPerPerson() int {
	if s.PerPerson == nil {
		return DefaultTenantsPerPerson
	}
	return *s.PerPerson
}

// OpeningsPerHour gives the most new tenants of the service in one hour: the stated number, or the default.
func (s SelfService) OpeningsPerHour() int {
	if s.PerHour == nil {
		return DefaultOpeningsPerHour
	}
	return *s.PerHour
}
