package types

// Tenancy is the tenancy setting of a declaration (ST-DECL-EN09): how the service keeps tenants apart. A
// declaration that omits it gets pooled tenancy.
type Tenancy struct {
	// Kind is single or pooled. Omitted means pooled.
	Kind string `yaml:"kind,omitempty"`
	// Key is the field that holds the tenant identifier, such as org_id.
	Key string `yaml:"key,omitempty"`
	// Claim is the token claim path in the verified identity token that the tenant comes from, such as org.id.
	Claim string `yaml:"claim,omitempty"`
	// Source is where the tenant of a request comes from (ST-DECL-INV120): claim, the default, the Claim of the verified
	// token; or membership, a row of the list of who belongs to which tenant, which the header Stego-Tenant selects.
	Source string `yaml:"source,omitempty" json:"Source,omitempty"`
	// MembersFrom is subject for the one release that moves a service from the subject claim to the source membership:
	// it fills the list of members from the tenants that the service has (ST-SUP-RP04-LC12).
	MembersFrom string `yaml:"members_from,omitempty" json:"MembersFrom,omitempty"`
	// Reason is why the service leaves the default. Kind single needs one.
	Reason string `yaml:"reason,omitempty"`
	// Provisioning is how an operator adds and retires a tenant of a pooled service (ST-DECL-EN27).
	Provisioning *TenantProvisioning `yaml:"provisioning,omitempty" json:"Provisioning,omitempty"`
}

// The sources of the tenant of a request (ST-DECL-INV120), and the one value of MembersFrom.
const (
	TenancySourceClaim      = "claim"
	TenancySourceMembership = "membership"
	MembersFromSubject      = "subject"
)

// FromMembership tells whether the tenant of a request comes from a membership of the verified person. A nil tenancy,
// which is the default one, takes it from a claim.
func (t *Tenancy) FromMembership() bool { return t != nil && t.Source == TenancySourceMembership }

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
	// the tenant-qualified service-level resource of that tenant only, or "" when Provision takes no administrators
	// (ST-SUP-RC27-OC13, ST-DECL-INV95).
	Admin string `yaml:"admin,omitempty" json:"Admin,omitempty"`
	// SelfService lets a signed-in person open the tenant that their own verified token names, or nil when only the
	// operator makes tenants (ST-DECL-INV113, ST-SUP-RC27-OC19).
	SelfService *SelfService `yaml:"self_service,omitempty" json:"SelfService,omitempty"`
	// Operator is the relation of the resource type that the migration job gives the operators that the deployment
	// names, and Opener the relation that it gives the people who may open a tenant, or "" when a person writes these
	// grants to the provider directly (ST-SUP-RP14-LC15).
	Operator string `yaml:"operator,omitempty" json:"Operator,omitempty"`
	Opener   string `yaml:"opener,omitempty" json:"Opener,omitempty"`
}

// DefaultOpeningsPerHour is the most new tenants of a service in one hour when its self-service states no number
// (ST-DECL-EN27).
const DefaultOpeningsPerHour = 100

// SelfService is the opening of a tenant by a signed-in person (ST-DECL-EN27): the permission on the service-level
// resource that the opening is decided on, and the most new tenants of the service in one hour and of one person.
type SelfService struct {
	// Permission is the permission that a person needs on the service-level resource to open their tenant, such as
	// open_tenant.
	Permission string `yaml:"permission,omitempty" json:"Permission,omitempty"`
	// PerHour is the most new tenants of the service in one hour, from 1 to 10,000. Nil means DefaultOpeningsPerHour.
	PerHour *int `yaml:"per_hour,omitempty" json:"PerHour,omitempty"`
	// PerPerson is the most tenants that one person may have open, from 1 to 10, only with the source membership. Nil
	// means DefaultTenantsPerPerson.
	PerPerson *int `yaml:"per_person,omitempty" json:"PerPerson,omitempty"`
}

// DefaultTenantsPerPerson is the most open tenants that one person opened when the self-service of a service with the
// source membership states no number (ST-DECL-EN27).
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
