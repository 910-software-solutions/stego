package declaration

import (
	"fmt"

	"github.com/910-software-solutions/stego/internal/types"
)

// The paths of the settings of the tenancy source (ST-DECL-INV120).
const (
	tenancySourcePath = "tenancy.source"
	membersFromPath   = "tenancy.members_from"
)

// tenancySourceFault gives one fault of the tenancy source.
func tenancySourceFault(path, found, format string, args ...any) ValidationError {
	return ValidationError{Category: "service", Rule: "tenancy-source", Path: path, Found: found, Message: fmt.Sprintf(format, args...)}
}

// validateTenancySource holds the source of the tenant of a request to the parts of ST-DECL-INV120 that need no auth
// provider: it is claim or membership; with membership the tenancy is pooled, gives no claim, which would be a second
// answer to the same question, and its provisioning gives the admin relation, or the first person of a tenant would hold
// no grant in it; and members_from is subject and is given only with membership.
func validateTenancySource(service *types.ServiceDeclaration) []ValidationError {
	tenancy := service.Tenancy
	if tenancy == nil {
		return nil
	}
	var faults []ValidationError
	switch tenancy.Source {
	case "", types.TenancySourceClaim, types.TenancySourceMembership:
	default:
		fault := tenancySourceFault(tenancySourcePath, tenancy.Source, "the tenancy source %q is not claim or membership", tenancy.Source)
		fault.Allowed = []string{types.TenancySourceClaim, types.TenancySourceMembership}
		faults = append(faults, fault)
	}
	if tenancy.FromMembership() {
		if !statedPooled(service) {
			faults = append(faults, tenancySourceFault(tenancySourcePath, tenancy.Source, "the tenancy %q has one tenant, so no list says who belongs to which; remove tenancy.source", tenancy.Kind))
		}
		if tenancy.Claim != "" {
			faults = append(faults, tenancySourceFault("tenancy.claim", tenancy.Claim, "the tenancy source is membership, so the tenant of a request comes from the list of members and never from the claim %s; remove tenancy.claim, or declare tenancy.source: claim", tenancy.Claim))
		}
		if statedPooled(service) && tenancy.Provisioning != nil && tenancy.Provisioning.Admin == "" {
			faults = append(faults, tenancySourceFault("tenancy.provisioning.admin", "", "the tenancy source is membership, and the tenant provisioning names no admin relation, so the first person of a tenant would hold no grant in it; add tenancy.provisioning.admin, such as admin"))
		}
	}
	switch {
	case tenancy.MembersFrom == "":
	case !tenancy.FromMembership():
		faults = append(faults, tenancySourceFault(membersFromPath, tenancy.MembersFrom, "members_from fills the list of members, and the tenancy source is not membership; declare tenancy.source: membership, or remove members_from"))
	case tenancy.MembersFrom != types.MembersFromSubject:
		fault := tenancySourceFault(membersFromPath, tenancy.MembersFrom, "members_from %q is not subject; subject fills the list from a service whose tenancy claim was the subject claim, and from any other claim the operator sets the administrators of each tenant", tenancy.MembersFrom)
		fault.Allowed = []string{types.MembersFromSubject}
		faults = append(faults, fault)
	}
	return faults
}

// validateSourceProvider refuses the source membership with an auth provider that takes the tenant from a claim of its
// own (ST-DECL-INV120): its verifier refuses a token with no such claim, and would then hold a second tenant.
func validateSourceProvider(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if !service.Tenancy.FromMembership() || facts.TenantClaim == "" {
		return nil
	}
	return []ValidationError{tenancySourceFault(tenancySourcePath, service.Tenancy.Source, "the auth provider %s takes the tenant from the claim %s only, so the tenancy source cannot be membership; declare tenancy.claim: %s, or select another auth provider, such as oidc-auth", facts.AuthProvider, facts.TenantClaim, facts.TenantClaim)}
}
