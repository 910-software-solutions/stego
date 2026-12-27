package declaration

import (
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The audit values that STEGO always gives audit that is on: a SHA-256 hash chain over the redacted records, an
// anchor outside the service, the sink audit-sink, which the platform binds, and pii redact (ST-DECL-EN10).
const (
	auditChain  = "sha-256"
	auditSink   = "audit-sink"
	auditRedact = "redact"
)

// resolved gives the setting at the path with the value stated, or with the default when the declaration omits
// it, marked as a default.
func resolved(path, stated, byDefault string) Setting {
	if stated == "" {
		return Setting{Path: path, Value: byDefault, Default: true}
	}
	return Setting{Path: path, Value: stated}
}

// stated gives the setting at the path when the declaration states it, and nothing when it omits it.
func stated(path, value string) []Setting {
	if value == "" {
		return nil
	}
	return []Setting{{Path: path, Value: value}}
}

// tenancySettings resolves the tenancy setting (ST-DECL-INV18): an omitted tenancy is pooled, with the key and the
// claim path tenant_id. A default left, such as tenancy kind single, is a setting that is not a default, and its
// reason is the setting tenancy.reason.
func tenancySettings(service *types.ServiceDeclaration) []Setting {
	tenancy := service.Tenancy
	if tenancy == nil {
		return []Setting{
			{Path: "tenancy.kind", Value: tenancyPooled, Default: true},
			{Path: "tenancy.key", Value: tenantKey, Default: true},
			{Path: "tenancy.claim", Value: tenantClaim, Default: true},
		}
	}
	settings := []Setting{resolved("tenancy.kind", tenancy.Kind, tenancyPooled)}
	settings = append(settings, stated("tenancy.key", tenancy.Key)...)
	settings = append(settings, stated("tenancy.claim", tenancy.Claim)...)
	settings = append(settings, stated("tenancy.source", tenancy.Source)...)
	settings = append(settings, stated("tenancy.members_from", tenancy.MembersFrom)...)
	settings = append(settings, memberSettings(tenancy.Members)...)
	return append(settings, stated("tenancy.reason", tenancy.Reason)...)
}

// auditSettings resolves the audit setting (ST-DECL-INV18): omitted audit is on at level change, with a SHA-256
// chain and an anchor, which the declaration cannot change, so they are always defaults. Audit off is the setting
// audit.enabled false, and its reason is the setting audit.reason.
func auditSettings(service *types.ServiceDeclaration) []Setting {
	audit := types.Audit{}
	if service.Audit != nil {
		audit = *service.Audit
	}
	enabled := Setting{Path: "audit.enabled", Value: true, Default: true}
	if audit.Enabled != nil {
		enabled = Setting{Path: "audit.enabled", Value: *audit.Enabled}
	}
	settings := []Setting{enabled}
	if enabled.Value == true {
		settings = append(settings,
			resolved("audit.level", audit.Level, auditChange),
			Setting{Path: "audit.chain", Value: auditChain, Default: true},
			Setting{Path: "audit.anchor", Value: true, Default: true},
			resolved("audit.sink", audit.Sink, auditSink),
			resolved("audit.pii", audit.PII, auditRedact),
		)
		settings = append(settings, stated("audit.retention", audit.Retention)...)
	}
	return append(settings, stated("audit.reason", audit.Reason)...)
}

// entitySettings resolves the tenant of each entity, owned when omitted (ST-DECL-UC05-R04), and the sensitivity of
// each field, public when omitted (ST-DECL-UC05-R06), at the paths that the faults use.
func entitySettings(service *types.ServiceDeclaration) []Setting {
	var settings []Setting
	for i, entity := range service.Entities {
		settings = append(settings, resolved(entityPath(i)+".tenant", entity.Tenant, tenantOwned))
		for j, field := range entity.Fields {
			settings = append(settings, resolved(fieldPath(i, j)+".sensitivity", field.Sensitivity, "public"))
		}
	}
	return settings
}

// memberSettings resolves the settings of the members of a tenant (ST-DECL-EN29), or none without members. The proof
// issued_at is a default left, so its reason is the setting tenancy.members.recent_sign_in.reason.
func memberSettings(members *types.TenantMembers) []Setting {
	if members == nil {
		return nil
	}
	const path = "tenancy.members."
	settings := append(stated(path+"permission", members.Permission), stated(path+"admin_given_by", members.AdminGivenBy)...)
	settings = append(settings, resolved(path+"view", members.View, members.Permission))
	for _, role := range sortedKeys(members.Roles) {
		settings = append(settings, resolved(path+"roles."+role+".given_by", members.Roles[role].GivenBy, members.Permission))
		settings = append(settings, stated(path+"roles."+role+".label", members.Roles[role].Label)...)
	}
	number := func(n *int) string {
		if n == nil {
			return ""
		}
		return strconv.Itoa(*n)
	}
	settings = append(settings, resolved(path+"recent_sign_in.within", members.RecentSignIn.Within, types.DefaultSignInWithin),
		resolved(path+"recent_sign_in.proof", members.RecentSignIn.Proof, types.SignInByAuthTime))
	settings = append(settings, stated(path+"recent_sign_in.reason", members.RecentSignIn.Reason)...)
	if roles := members.DomainRoles(); len(roles) > 0 {
		settings = append(settings, stated(path+"join.domain.roles", strings.Join(roles, ", "))...)
	}
	return append(settings, resolved(path+"invitation_life", members.InvitationLife, types.DefaultInvitationLife),
		resolved(path+"open_invitations", number(members.OpenInvitations), strconv.Itoa(types.DefaultOpenInvitations)),
		resolved(path+"max_members", number(members.MaxMembers), strconv.Itoa(types.DefaultMaxMembers)))
}
