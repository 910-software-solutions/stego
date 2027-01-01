package declaration

import (
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// statedPooled tells whether the declaration states a tenancy that is pooled. A declaration that omits the tenancy
// selects no tenancy component (ST-GEN-INV37), so it has no tenant list to provision.
func statedPooled(service *types.ServiceDeclaration) bool {
	return service.Tenancy != nil && (service.Tenancy.Kind == "" || service.Tenancy.Kind == tenancyPooled)
}

// validateProvisioning holds the declaration to the parts of ST-DECL-INV78 and ST-DECL-INV95 that need no schema: a
// declaration that states a pooled tenancy binds authorization, and has a tenant provisioning, its own or the default one
// (types.FillTenancy), because nobody could have a tenant without it; the provisioning names a resource type, a
// Provision permission, a Retire permission and an admin relation, and neither permission is public; and a tenancy that
// is not pooled declares no provisioning. Each fault names the tenant provisioning and what is missing or public.
// checkProvisioningSchema holds the names to the schema.
func validateProvisioning(service *types.ServiceDeclaration) []ValidationError {
	const path = "tenancy.provisioning"
	fault := func(at, found, format string, args ...any) ValidationError {
		return ValidationError{Category: "service", Rule: "tenant-provisioning", Path: at, Found: found, Message: fmt.Sprintf(format, args...)}
	}
	if service.Tenancy == nil {
		return nil
	}
	provisioning := service.Tenancy.Provisioning
	switch {
	case !statedPooled(service) && provisioning != nil:
		return []ValidationError{fault(path, "", "the tenancy %q has one tenant, so it declares no tenant provisioning; remove tenancy.provisioning", service.Tenancy.Kind)}
	case !statedPooled(service):
		return nil
	case service.Authorization == nil:
		// Who belongs to a tenant and what they may do there is decided, so a service that cannot decide it is refused now,
		// and does not wait for a generator to fail closed (security review of PR 253, L2).
		return []ValidationError{fault(path, "", "a pooled service needs authorization: the tenant provisioning, through which a person or an operator opens a tenant, is decided on the service-level resource, and nobody could have a tenant without it; bind authorization")}
	case provisioning == nil:
		return []ValidationError{fault(path, "", "a pooled service has a tenant provisioning, through which a person or an operator opens a tenant, or nobody could have one; add tenancy.provisioning, such as {resource_type: service, provision: provision, retire: retire, admin: admin}")}
	}
	var faults []ValidationError
	for _, part := range []struct{ key, value, what string }{
		{"resource_type", provisioning.ResourceType, "the resource type of the service-level resource that Provision and Retire are decided on"},
		{"provision", provisioning.Provision, "the Provision permission"},
		{"retire", provisioning.Retire, "the Retire permission"},
	} {
		switch {
		case part.value == "":
			faults = append(faults, fault(path+"."+part.key, "", "the tenant provisioning names no %s; the service binds authorization, so it needs one", part.what))
		case part.key != "resource_type" && part.value == types.PermissionPublic:
			faults = append(faults, fault(path+"."+part.key, part.value, "the tenant provisioning declares %s public; Provision and Retire are never public, so name a permission of the schema", part.what))
		}
	}
	if provisioning.Admin == "" {
		faults = append(faults, fault(path+".admin", "", "the tenant provisioning names no admin relation, so the first person of a tenant would hold no grant in it; add tenancy.provisioning.admin, such as admin"))
	}
	return append(faults, validateSelfService(service)...)
}

// checkAdminRelation holds the admin relation of the tenant provisioning to the schema (ST-DECL-INV95): a relation
// of the provisioning resource type that admits the subject type of the persons, and not the relation tenant or a
// relation worker_<name>, which the runtime writes itself. validateProvisioning refuses a provisioning with none.
func checkAdminRelation(service *types.ServiceDeclaration, schema *AuthzSchema, definition schemaDefinition) []ValidationError {
	provisioning := service.Tenancy.Provisioning
	admin := provisioning.Admin
	if admin == "" {
		return nil
	}
	const path = "tenancy.provisioning.admin"
	fault := func(allowed []string, format string, args ...any) []ValidationError {
		return []ValidationError{{Category: "authorization", Rule: "tenant-provisioning", Path: path, Found: admin, Allowed: allowed, Message: fmt.Sprintf(format, args...)}}
	}
	subjectType := service.Authorization.SubjectFromIdentity
	switch {
	case admin == "tenant" || strings.HasPrefix(admin, "worker_"):
		return fault(nil, "the tenant provisioning names the admin relation %q, which the runtime writes itself; name a relation of %s for the first administrators, such as admin", admin, provisioning.ResourceType)
	case definition.relations == nil || !hasRelation(definition, admin):
		return fault(sortedKeys(definition.relations), "the tenant provisioning names the admin relation %q, which the resource type %s of the schema %s lacks; add it, such as relation %s: %s", admin, provisioning.ResourceType, schema.Path, admin, subjectType)
	case !schema.RelationAdmits(provisioning.ResourceType, admin, subjectType):
		return fault(nil, "the tenant provisioning names the admin relation %q, which does not admit the subject type %s of the persons; declare it as relation %s: %s", admin, subjectType, admin, subjectType)
	}
	return nil
}

// checkGrantRelations holds the operator relation and the opener relation of the tenant provisioning to the schema
// (ST-DECL-EN27): each is a relation of the provisioning resource type that admits the subject type of the persons, and
// a grant of it does what its name says. The operator relation is one that the Provision or the Retire permission
// reaches; the opener relation is one that the permission of the self-service reaches, so a provisioning with no
// self-service names none. So the two are never one relation (ST-DECL-INV113). A provisioning that names none passes.
func checkGrantRelations(service *types.ServiceDeclaration, schema *AuthzSchema, definition schemaDefinition) []ValidationError {
	provisioning, subjectType := service.Tenancy.Provisioning, service.Authorization.SubjectFromIdentity
	var opens []string
	if self := declaredSelfService(service); self != nil {
		opens = []string{self.Permission}
	}
	var faults []ValidationError
	for _, part := range []struct {
		key, relation, who string
		permissions        []string
	}{
		{"operator", provisioning.Operator, "the operators", []string{provisioning.Provision, provisioning.Retire}},
		{"opener", provisioning.Opener, "the people who may open a tenant", opens},
	} {
		if part.relation == "" {
			continue
		}
		fault := func(allowed []string, format string, args ...any) {
			faults = append(faults, ValidationError{Category: "authorization", Rule: "tenant-provisioning", Path: "tenancy.provisioning." + part.key, Found: part.relation, Allowed: allowed,
				Message: fmt.Sprintf("the tenant provisioning names the relation %q for %s, ", part.relation, part.who) + fmt.Sprintf(format, args...)})
		}
		switch {
		case part.key == "opener" && len(opens) == 0:
			fault(nil, "and declares no self-service; add tenancy.provisioning.self_service, or remove opener")
			continue
		case !hasRelation(definition, part.relation):
			fault(sortedKeys(definition.relations), "which the resource type %s of the schema %s lacks; add it, such as relation %s: %s", provisioning.ResourceType, schema.Path, part.relation, subjectType)
			continue
		case !admitsPerson(schema, provisioning.ResourceType, part.relation, subjectType):
			fault(nil, "which does not admit the subject type %s of the persons; declare it as relation %s: %s", subjectType, part.relation, subjectType)
			continue
		}
		reached := false
		for _, permission := range part.permissions {
			// An unknown or a public permission is a fault of its own.
			reached = reached || !definition.permissions[permission] || schema.expandPermission(provisioning.ResourceType, permission).leaves[provisioning.ResourceType+"#"+part.relation]
		}
		if !reached {
			fault(nil, "which gives them nothing: the schema %s does not use it in the permission %s; name the relation that the permission uses", schema.Path, strings.Join(part.permissions, " or "))
		}
	}
	return faults
}

// admitsPerson tells whether the relation of the type admits one plain subject of the subject type: the migration job
// writes no caveat, no expiration and no relation of the subject.
func admitsPerson(schema *AuthzSchema, typeName, relation, subjectType string) bool {
	subjects, _ := schema.RelationSubjects(typeName, relation)
	for _, subject := range subjects {
		if plainSubject(subject, subjectType) {
			return true
		}
	}
	return false
}

// AdmitsEveryone tells whether the relation of the type admits the plain wildcard of the subject type, such as user:*,
// so the deployment may name everyone in place of persons (ST-SUP-RP14-LC15).
func (s *AuthzSchema) AdmitsEveryone(typeName, relation, subjectType string) bool {
	subjects, _ := s.RelationSubjects(typeName, relation)
	for _, subject := range subjects {
		if subject.Type == subjectType && subject.Wildcard && subject.Caveat == "" && !subject.Expiration {
			return true
		}
	}
	return false
}

// hasRelation tells whether the definition declares the relation.
func hasRelation(definition schemaDefinition, relation string) bool {
	_, ok := definition.relations[relation]
	return ok
}

// checkProvisioningSchema holds the names of the tenant provisioning to the authorization schema (ST-DECL-INV78):
// the schema defines the resource type, and the resource type has the Provision and the Retire permission. Each
// fault names the tenant provisioning and the name that the schema lacks.
func checkProvisioningSchema(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if !statedPooled(service) || service.Tenancy.Provisioning == nil {
		return nil
	}
	provisioning := service.Tenancy.Provisioning
	const path = "tenancy.provisioning"
	definition, defined := schema.definitions[provisioning.ResourceType]
	if provisioning.ResourceType == "" {
		return nil
	}
	if faults := checkDefaultProvisioning(service, schema, definition); faults != nil {
		return faults
	}
	if !defined {
		return []ValidationError{{Category: "authorization", Rule: "tenant-provisioning", Path: path + ".resource_type", Found: provisioning.ResourceType, Allowed: schema.typeNames(),
			Message: fmt.Sprintf("the tenant provisioning names the resource type %q, which the schema %s lacks", provisioning.ResourceType, schema.Path)}}
	}
	var faults []ValidationError
	// The resource of the provisioning has a definition of its own: one that is a subject type, or the resource
	// type of an entity, would share its IDs with principals or with tenant data (security review of PR 253, L1).
	// The relation service of the type tenant admits it as the subject that Provision writes (ST-DECL-INV103).
	if provisioning.ResourceType == service.Authorization.SubjectFromIdentity || schema.grantsBut(provisioning.ResourceType, tenantType, tenantServiceRelation) || declaredResourceTypes(service.Entities)[provisioning.ResourceType] {
		faults = append(faults, ValidationError{Category: "authorization", Rule: "tenant-provisioning", Path: path + ".resource_type", Found: provisioning.ResourceType,
			Message: fmt.Sprintf("the tenant provisioning names the resource type %q, which is a subject type or the resource type of an entity; give the service-level resource a definition of its own, such as service", provisioning.ResourceType)})
	}
	for _, part := range []struct{ key, value, what string }{{"provision", provisioning.Provision, "Provision"}, {"retire", provisioning.Retire, "Retire"}} {
		switch {
		case part.value == "" || part.value == types.PermissionPublic:
		case !definition.permissions[part.value]:
			faults = append(faults, ValidationError{Category: "authorization", Rule: "tenant-provisioning", Path: path + "." + part.key, Found: part.value, Allowed: sortedKeys(definition.permissions),
				Message: fmt.Sprintf("the tenant provisioning names the %s permission %q, which the resource type %s of the schema %s lacks", part.what, part.value, provisioning.ResourceType, schema.Path)})
		case schema.reachesWildcard(provisioning.ResourceType, part.value):
			// A wildcard such as user:* makes the permission public in effect (security review of PR 253, M1).
			faults = append(faults, ValidationError{Category: "authorization", Rule: "tenant-provisioning", Path: path + "." + part.key, Found: part.value,
				Message: fmt.Sprintf("the tenant provisioning names the %s permission %q, which reaches a wildcard subject of the schema %s, so anyone could hold it; Provision and Retire are never public", part.what, part.value, schema.Path)})
		}
	}
	// The tenant list of the operator is decided on list_tenants of the same resource, when the schema declares it,
	// and is never public either (ST-SUP-RC27-OC16).
	if definition.permissions[listTenantsPermission] && schema.reachesWildcard(provisioning.ResourceType, listTenantsPermission) {
		faults = append(faults, ValidationError{Category: "authorization", Rule: "tenant-provisioning", Path: path + ".resource_type", Found: listTenantsPermission,
			Message: fmt.Sprintf("the permission %q of the resource type %s reaches a wildcard subject of the schema %s, so anyone could list the tenants; the tenant list is never public", listTenantsPermission, provisioning.ResourceType, schema.Path)})
	}
	faults = append(faults, checkAdminRelation(service, schema, definition)...)
	faults = append(faults, checkGrantRelations(service, schema, definition)...)
	faults = append(faults, checkSelfServiceSchema(service, schema, definition)...)
	return append(faults, checkMembersSchema(service, schema, definition)...)
}

// checkDefaultProvisioning gives one fault when the schema lacks a name of the default tenant provisioning, which the
// service has because the declaration states none (ST-DECL-INV78): each name that is missing, and the definition to add.
func checkDefaultProvisioning(service *types.ServiceDeclaration, schema *AuthzSchema, definition schemaDefinition) []ValidationError {
	p := service.Tenancy.Provisioning
	if !p.Omitted {
		return nil
	}
	var missing []string
	for _, relation := range []string{p.Admin, p.Operator, p.Opener} {
		if !hasRelation(definition, relation) {
			missing = append(missing, "the relation "+relation)
		}
	}
	for _, permission := range []string{p.Provision, p.Retire, p.SelfService.Permission} {
		if !definition.permissions[permission] {
			missing = append(missing, "the permission "+permission)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	person := subjectTypeOf(service)
	return []ValidationError{{Category: "authorization", Rule: "tenant-provisioning", Path: "tenancy.provisioning",
		Message: fmt.Sprintf("the declaration states no tenant provisioning, so the service has the default one, through which a person opens a tenant, and the schema %s lacks %s of the type %s; "+
			"add what is missing of definition %[3]s { relation operator: %[4]s  relation opener: %[4]s | %[4]s:*  relation admin: %[4]s  permission %[5]s = operator  permission %[6]s = operator  permission %[7]s = opener }, or state tenancy.provisioning with the names of the schema",
			schema.Path, strings.Join(missing, ", "), p.ResourceType, person, p.Provision, p.Retire, p.SelfService.Permission)}}
}

// checkTenantServiceRelation holds the relation service of the type tenant to the tenant provisioning
// (ST-DECL-INV103): Provision writes it with the service-level resource of the tenant as subject (ST-SUP-RC27-OC18),
// so the declaration declares a tenant provisioning and the relation admits its resource type and no other subject
// type. A schema with no such relation passes.
func checkTenantServiceRelation(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	definition, ok := schema.definitions[tenantType]
	if !ok || !hasRelation(definition, tenantServiceRelation) {
		return nil
	}
	const found = tenantType + "#" + tenantServiceRelation
	fault := func(path, format string, args ...any) []ValidationError {
		return []ValidationError{{Category: "authorization", Rule: "tenant-provisioning", Path: path, Found: found, Message: fmt.Sprintf(format, args...)}}
	}
	if !statedPooled(service) || service.Tenancy.Provisioning == nil || service.Tenancy.Provisioning.ResourceType == "" {
		return fault("tenancy.provisioning", "the schema %s declares the relation %s of the type %s, which Provision writes, and the declaration declares no tenant provisioning; declare tenancy.provisioning, or remove the relation", schema.Path, tenantServiceRelation, tenantType)
	}
	resourceType := service.Tenancy.Provisioning.ResourceType
	// The relation admits exactly one plain subject of the resource type: a wildcard, a userset, a caveat or an
	// expiration also has the type name, and Provision then fails at each write (security review of PR 448, L1).
	subjects, _ := schema.RelationSubjects(tenantType, tenantServiceRelation)
	if len(subjects) != 1 || !plainSubject(subjects[0], resourceType) {
		admitted := make([]string, 0, len(subjects))
		for _, subject := range subjects {
			admitted = append(admitted, subjectText(subject))
		}
		return fault("tenancy.provisioning.resource_type", "the relation %s of the type %s in the schema %s admits %s; Provision writes it with the service-level resource of the tenant as subject, so declare it as relation %s: %s and admit no other subject type, and no wildcard, relation, caveat or expiration", tenantServiceRelation, tenantType, schema.Path, strings.Join(admitted, " | "), tenantServiceRelation, resourceType)
	}
	return nil
}

// plainSubject tells whether the subject is the type itself: no wildcard, no relation, no caveat and no expiration.
// The schema compiler gives a plain subject type the relation "...".
func plainSubject(subject SchemaSubject, typeName string) bool {
	return subject.Type == typeName && (subject.Relation == "" || subject.Relation == "...") && !subject.Wildcard && subject.Caveat == "" && !subject.Expiration
}

// subjectText writes a subject of a relation as the schema writes it: service, service:*, group#member, and a
// caveat or an expiration after "with".
func subjectText(subject SchemaSubject) string {
	text := subject.Type
	switch {
	case subject.Wildcard:
		text += ":*"
	case subject.Relation != "" && subject.Relation != "...":
		text += "#" + subject.Relation
	}
	var traits []string
	if subject.Caveat != "" {
		traits = append(traits, subject.Caveat)
	}
	if subject.Expiration {
		traits = append(traits, "expiration")
	}
	if len(traits) > 0 {
		text += " with " + strings.Join(traits, " and ")
	}
	return text
}

// tenantServiceRelation is the relation of the type tenant that relates the tenant resource to the service-level
// resource of the tenant (ST-SUP-RC27-OC18).
const tenantServiceRelation = "service"

// listTenantsPermission is the permission of the service-level resource type that decides the tenant list of the
// operator (ST-SUP-RC27-OC16).
const listTenantsPermission = "list_tenants"
