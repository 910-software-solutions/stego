package declaration

import (
	"fmt"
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

// tenancySettings resolves the tenancy setting (ST-DECL-INV18): an omitted tenancy is pooled with the key tenant_id, and
// a declaration that binds authorization and states no tenant provisioning has the default one (types.FillTenancy). A
// default left, such as tenancy kind single, is a setting that is not a default, and its reason is the setting
// tenancy.reason.
func tenancySettings(service *types.ServiceDeclaration) []Setting {
	tenancy := service.Tenancy
	if tenancy == nil {
		tenancy = &types.Tenancy{Key: tenantKey, Omitted: true}
	}
	settings := []Setting{resolved("tenancy.kind", tenancy.Kind, tenancyPooled)}
	for _, key := range stated("tenancy.key", tenancy.Key) {
		key.Default = tenancy.Omitted
		settings = append(settings, key)
	}
	settings = append(settings, memberSettings(tenancy.Members)...)
	settings = append(settings, stated("tenancy.reason", tenancy.Reason)...)
	if p := tenancy.Provisioning; p != nil && p.Omitted {
		for _, part := range [][2]string{{"resource_type", p.ResourceType}, {"provision", p.Provision}, {"retire", p.Retire}, {"admin", p.Admin},
			{"operator", p.Operator}, {"opener", p.Opener}, {"self_service.permission", p.SelfService.Permission}} {
			settings = append(settings, Setting{Path: "tenancy.provisioning." + part[0], Value: part[1], Default: true})
		}
	}
	return settings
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
		// How long the entries of the viewers stay is a setting of a service that serves them (ST-DECL-EN10).
		if service.Serves(types.OpViewers) {
			settings = append(settings, resolved("audit.viewers_kept", audit.ViewersKept, fmt.Sprintf("%d days", types.DefaultViewersKeptDays)))
		} else {
			settings = append(settings, stated("audit.viewers_kept", audit.ViewersKept)...)
		}
	}
	return append(settings, stated("audit.reason", audit.Reason)...)
}

// entitySettings resolves the tenant of each entity, owned when omitted (ST-DECL-UC05-R04), and the sensitivity of
// each field, public when omitted (ST-DECL-UC05-R06), at the paths that the faults use, and the limits of its tree
// when it declares one (ST-DECL-INV118).
func entitySettings(service *types.ServiceDeclaration) []Setting {
	var settings []Setting
	for i, entity := range service.Entities {
		settings = append(settings, resolved(entityPath(i)+".tenant", entity.Tenant, tenantOwned))
		for j, field := range entity.Fields {
			if field.SensitivityOmitted {
				// A file field with no sensitivity is pii (ST-DECL-EN03).
				settings = append(settings, Setting{Path: fieldPath(i, j) + ".sensitivity", Value: field.Sensitivity, Default: true})
				continue
			}
			settings = append(settings, resolved(fieldPath(i, j)+".sensitivity", field.Sensitivity, "public"))
		}
		if tree := entity.Tree; tree != nil {
			settings = append(settings, Setting{Path: entityPath(i) + ".tree.max_depth", Value: tree.Depth(), Default: tree.MaxDepth == nil},
				Setting{Path: entityPath(i) + ".tree.max_rows", Value: tree.Rows(), Default: tree.MaxRows == nil})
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
		settings = append(settings, resolved(path+"join.domain.admin_claim_wait", members.Join.Domain.AdminClaimWait, "0s"))
	}
	if roles := members.DirectoryRoles(); len(roles) > 0 {
		settings = append(settings, stated(path+"join.directory.roles", strings.Join(roles, ", "))...)
	}
	return append(settings, resolved(path+"invitation_life", members.InvitationLife, types.DefaultInvitationLife),
		resolved(path+"open_invitations", number(members.OpenInvitations), strconv.Itoa(types.DefaultOpenInvitations)),
		resolved(path+"max_members", number(members.MaxMembers), strconv.Itoa(types.DefaultMaxMembers)))
}
