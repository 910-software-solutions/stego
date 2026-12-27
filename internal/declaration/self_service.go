package declaration

import (
	"fmt"
	"strconv"

	"github.com/910-software-solutions/stego/internal/types"
)

// The paths of the settings of the self-service of the tenant provisioning, and the most new tenants in one hour that
// a declaration may state (ST-DECL-INV113).
const (
	selfServicePath           = "tenancy.provisioning.self_service"
	selfServicePermissionPath = selfServicePath + ".permission"
	maxOpeningsPerHour        = 10_000
	maxTenantsPerPerson       = 10
)

// selfServiceFault gives one fault of the self-service.
func selfServiceFault(category, path, found, format string, args ...any) ValidationError {
	return ValidationError{Category: category, Rule: "tenant-self-service", Path: path, Found: found, Message: fmt.Sprintf(format, args...)}
}

// declaredSelfService gives the self-service of a declaration that states a pooled tenancy, or nil.
func declaredSelfService(service *types.ServiceDeclaration) *types.SelfService {
	if !statedPooled(service) || service.Tenancy.Provisioning == nil {
		return nil
	}
	return service.Tenancy.Provisioning.SelfService
}

// validateSelfService holds the self-service of the tenant provisioning to the parts of ST-DECL-INV113 that need no
// schema and no auth provider: the provisioning gives the admin relation, so the person who opens a tenant holds a
// grant in it; the permission is given, is not public, is not another permission of the provisioning, and no operation
// of the declaration checks it, so a grant to open a tenant is a grant for nothing else; and the openings in one hour
// are from 1 to 10,000. The tenants of one person are from 1 to 10, only with the source membership.
func validateSelfService(service *types.ServiceDeclaration) []ValidationError {
	self := declaredSelfService(service)
	if self == nil {
		return nil
	}
	provisioning := service.Tenancy.Provisioning
	var faults []ValidationError
	if provisioning.Admin == "" {
		faults = append(faults, selfServiceFault("service", selfServicePath, "", "the self-service opens a tenant for the person who calls it, and the tenant provisioning names no admin relation, so that person would hold no grant in the tenant; add tenancy.provisioning.admin, such as admin"))
	}
	permission := self.Permission
	others := map[string]string{provisioning.Provision: "the Provision permission", provisioning.Retire: "the Retire permission", listTenantsPermission: "the permission of the tenant list"}
	switch {
	case permission == "":
		faults = append(faults, selfServiceFault("service", selfServicePermissionPath, "", "the self-service names no permission; name a permission of its own on %s, such as open_tenant", provisioning.ResourceType))
	case permission == types.PermissionPublic:
		faults = append(faults, selfServiceFault("service", selfServicePermissionPath, permission, "the self-service declares its permission public; the opening of a tenant is always decided, so name a permission of the schema, such as open_tenant, and let its relation admit %s:* when each signed-in person may open a tenant", subjectTypeOf(service)))
	case others[permission] != "":
		faults = append(faults, selfServiceFault("service", selfServicePermissionPath, permission, "the self-service names %s, so each person who may open their own tenant could manage the tenants of the service; name a permission of its own, such as open_tenant", others[permission]))
	default:
		if user := sharedPermission(service, -1, provisioning.ResourceType, permission); user != "" {
			faults = append(faults, selfServiceFault("service", selfServicePermissionPath, permission, "%s checks the permission %s of the self-service on %s, so a grant to open a tenant would be a grant for it too; give the self-service a permission of its own, such as open_tenant", user, permission, provisioning.ResourceType))
		}
	}
	if perHour := self.OpeningsPerHour(); perHour < 1 || perHour > maxOpeningsPerHour {
		faults = append(faults, selfServiceFault("service", selfServicePath+".per_hour", strconv.Itoa(perHour), "the self-service allows %d new tenants in one hour; state a whole number from 1 to %d, or omit per_hour for %d", perHour, maxOpeningsPerHour, types.DefaultOpeningsPerHour))
	}
	if self.PerPerson != nil {
		perPerson := self.TenantsPerPerson()
		switch {
		case !service.Tenancy.FromMembership():
			faults = append(faults, selfServiceFault("service", selfServicePath+".per_person", strconv.Itoa(perPerson), "the self-service states per_person, and the tenancy takes the tenant from a claim, so each person can open one tenant only; remove per_person, or declare tenancy.source: membership"))
		case perPerson < 1 || perPerson > maxTenantsPerPerson:
			faults = append(faults, selfServiceFault("service", selfServicePath+".per_person", strconv.Itoa(perPerson), "the self-service allows %d tenants for one person; state a whole number from 1 to %d, or omit per_person for %d", perPerson, maxTenantsPerPerson, types.DefaultTenantsPerPerson))
		}
	}
	return faults
}

// subjectTypeOf gives the subject type of the persons of the service, or user when the declaration binds none.
func subjectTypeOf(service *types.ServiceDeclaration) string {
	if service.Authorization == nil || service.Authorization.SubjectFromIdentity == "" {
		return "user"
	}
	return service.Authorization.SubjectFromIdentity
}

// validateSelfServiceClaim holds the tenancy claim of a declaration with self-service to the subject claim of the
// active auth provider (ST-DECL-INV113): one tenant then belongs to one person. With another claim, such as org_id,
// the first person of an organization who calls would own the tenant of all of it. With the source membership the
// server makes the ID of each opened tenant, so no claim is needed, only an auth provider that verifies a person.
func validateSelfServiceClaim(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if declaredSelfService(service) == nil || facts.ComponentsUnresolved {
		return nil
	}
	claim := service.Tenancy.Claim
	if !service.Tenancy.FromMembership() && (claim == "" || claim == facts.SubjectClaim) {
		return nil // An empty claim is a fault of the tenancy itself.
	}
	if facts.SubjectClaim == "" {
		return []ValidationError{selfServiceFault("service", selfServicePath, "", "the self-service opens the tenant of the verified person, and the service has no auth provider that verifies one; select an auth provider, such as oidc-auth, or remove self_service")}
	}
	if service.Tenancy.FromMembership() {
		return nil
	}
	return []ValidationError{selfServiceFault("service", selfServicePath, claim, "the self-service needs one tenant for each person, and the tenancy claim %s is not %s, the subject claim of the auth provider %s, so the first person of an organization would own the tenant of all of it; declare tenancy.claim: %s, or remove self_service and let the operator provision the tenants", claim, facts.SubjectClaim, facts.AuthProvider, facts.SubjectClaim)}
}

// checkSelfServiceSchema holds the permission of the self-service to the schema (ST-DECL-INV113): the resource type of
// the provisioning declares it, and, with each permission of the type expanded in its place, it shares no relation and
// no arrow with the Provision permission, the Retire permission or list_tenants, so no tuple that lets a person open
// a tenant lets that person manage the tenants of the service. The permission may reach a wildcard, which lets each
// signed-in person open their own tenant.
func checkSelfServiceSchema(service *types.ServiceDeclaration, schema *AuthzSchema, definition schemaDefinition) []ValidationError {
	self := declaredSelfService(service)
	if self == nil || self.Permission == "" || self.Permission == types.PermissionPublic {
		return nil
	}
	provisioning, permission := service.Tenancy.Provisioning, self.Permission
	if !definition.permissions[permission] {
		fault := selfServiceFault("authorization", selfServicePermissionPath, permission, "the self-service names the permission %q, which the resource type %s of the schema %s lacks; add it, such as relation opener: %s | %s:* and permission %s = opener", permission, provisioning.ResourceType, schema.Path, subjectTypeOf(service), subjectTypeOf(service), permission)
		fault.Allowed = sortedKeys(definition.permissions)
		return []ValidationError{fault}
	}
	if permission == provisioning.Provision || permission == provisioning.Retire || permission == listTenantsPermission {
		return nil // validateSelfService refuses the name.
	}
	own := schema.expandPermission(provisioning.ResourceType, permission).leaves
	var faults []ValidationError
	for _, other := range []string{provisioning.Provision, provisioning.Retire, listTenantsPermission} {
		// An unknown name is a fault of checkProvisioningSchema.
		if !definition.permissions[other] {
			continue
		}
		theirs := schema.expandPermission(provisioning.ResourceType, other).leaves
		for _, leaf := range sortedKeys(own) {
			if theirs[leaf] {
				faults = append(faults, selfServiceFault("authorization", selfServicePermissionPath, permission, "the permission %s of the self-service and the permission %s both reach %s in the schema %s, so a grant to open a tenant could be a grant to manage the tenants of the service; give %s a relation of its own, such as opener", permission, other, leaf, schema.Path, permission))
				break
			}
		}
	}
	return faults
}
