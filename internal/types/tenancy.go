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
	// Reason is why the service leaves the default. Kind single needs one.
	Reason string `yaml:"reason,omitempty"`
	// Provisioning is how an operator adds and retires a tenant of a pooled service (ST-DECL-EN27).
	Provisioning *TenantProvisioning `yaml:"provisioning,omitempty" json:"Provisioning,omitempty"`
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

// SelfService is the opening of a tenant by the person whose own token names it (ST-DECL-EN27): the permission on the
// service-level resource that the opening is decided on, and the most new tenants of the service in one hour.
type SelfService struct {
	// Permission is the permission that a person needs on the service-level resource to open their tenant, such as
	// open_tenant.
	Permission string `yaml:"permission,omitempty" json:"Permission,omitempty"`
	// PerHour is the most new tenants of the service in one hour, from 1 to 10,000. Nil means DefaultOpeningsPerHour.
	PerHour *int `yaml:"per_hour,omitempty" json:"PerHour,omitempty"`
}

// OpeningsPerHour gives the most new tenants of the service in one hour: the stated number, or the default.
func (s SelfService) OpeningsPerHour() int {
	if s.PerHour == nil {
		return DefaultOpeningsPerHour
	}
	return *s.PerHour
}
