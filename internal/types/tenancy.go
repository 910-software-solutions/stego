package types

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

// DefaultTenantKey is the field that holds the tenant identifier when a declaration omits its tenancy: the column name
// that the runtime library uses (ST-DECL-INV18).
const DefaultTenantKey = "tenant_id"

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
			Opener: "opener", SelfService: &SelfService{Permission: "open_tenant"}, Omitted: true}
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
