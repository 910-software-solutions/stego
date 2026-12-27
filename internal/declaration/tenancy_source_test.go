package declaration

import (
	"testing"
)

func TestTenancySource(t *testing.T) {
	const t01 = "ST-DECL-INV120-T A tenancy source that is no claim and no membership, or that comes with a setting of the other one, is refused"
	const line = "  provisioning: {resource_type: service, provision: provision, retire: retire}\n"
	const claimLine = "  claim: tenant\n"
	service, schema := td03Files(t)
	declared := func(source, provisioning string) string {
		return change(t, change(t, service, claimLine, source), line, "  provisioning: {resource_type: service, provision: provision, retire: retire"+provisioning+"}\n")
	}
	const admin = ", admin: admin"
	withAdmin := change(t, schema, "definition service {\n", "definition service {\n\trelation admin: user\n")
	check := func(t *testing.T, declaration string, facts Facts) []ValidationError {
		t.Helper()
		decl := readTD03(t, declaration)
		return append(append(checkTD03(t, declaration, withAdmin), validateSourceProvider(decl, facts)...), validateSelfServiceClaim(decl, facts)...)
	}
	jwt := Facts{AuthProvider: "jwt-auth", SubjectClaim: "sub"}
	t.Run(t01+": accepted as claim, as membership, and as membership that is filled from the subject claim", func(t *testing.T) {
		for _, source := range []string{claimLine, claimLine + "  source: claim\n", "  source: membership\n", "  source: membership\n  members_from: subject\n"} {
			expectAccepted(t, check(t, declared(source, admin), jwt))
		}
	})
	for _, c := range []struct {
		name, source, provisioning, path string
		facts                            Facts
		texts                            []string
	}{
		{"another source", claimLine + "  source: header\n", admin, tenancySourcePath, jwt, []string{"header", "not claim or membership"}},
		{"membership with a claim", claimLine + "  source: membership\n", admin, "tenancy.claim", jwt, []string{"remove tenancy.claim"}},
		{"membership with no admin relation", "  source: membership\n", "", "tenancy.provisioning.admin", jwt, []string{"add tenancy.provisioning.admin"}},
		{"members_from with a claim", claimLine + "  members_from: subject\n", admin, membersFromPath, jwt, []string{"declare tenancy.source: membership"}},
		{"members_from of another claim", "  source: membership\n  members_from: org_id\n", admin, membersFromPath, jwt, []string{"org_id", "is not subject"}},
		{"an auth provider with a tenant claim of its own", "  source: membership\n", admin, tenancySourcePath, Facts{AuthProvider: "rh-sso-auth", SubjectClaim: "sub", TenantClaim: "org_id"}, []string{"rh-sso-auth", "org_id"}},
	} {
		t.Run(t01+": "+c.name, func(t *testing.T) {
			fault := expectOneFault(t, check(t, declared(c.source, c.provisioning), c.facts), "tenancy-source", c.texts...)
			if fault.Path != c.path {
				t.Errorf("want the fault at %s, got %+v", c.path, fault)
			}
		})
	}
	t.Run(t01+": membership of a tenancy with one tenant", func(t *testing.T) {
		single := change(t, change(t, service, claimLine, "  source: membership\n"), line, "  reason: one organisation\n")
		single = change(t, single, "  kind: pooled\n", "  kind: single\n")
		expectOneFault(t, validateTenancySource(readTD03(t, single)), "tenancy-source", "one tenant", "remove tenancy.source")
	})
	t.Run(t01+": no source keeps the claim required", func(t *testing.T) {
		expectOneFault(t, check(t, declared("", admin), jwt), "tenancy-claim", "not a token claim path")
	})
	const inv113 = "ST-DECL-INV113-T Self-service with the source membership"
	open := change(t, withAdmin, "\tpermission provision = operator\n", "\trelation opener: user | user:*\n\tpermission open_tenant = opener\n\tpermission provision = operator\n")
	self := func(setting string) []ValidationError {
		declaration := declared("  source: membership\n", admin+", self_service: "+setting)
		return append(checkTD03(t, declaration, open), validateSelfServiceClaim(readTD03(t, declaration), jwt)...)
	}
	t.Run(inv113+" needs no claim, and takes 1 to 10 tenants for one person", func(t *testing.T) {
		for _, setting := range []string{"{permission: open_tenant}", "{permission: open_tenant, per_person: 1}", "{permission: open_tenant, per_person: 10}"} {
			expectAccepted(t, self(setting))
		}
		if got := readTD03(t, declared("  source: membership\n", admin+", self_service: {permission: open_tenant}")).Tenancy.Provisioning.SelfService.TenantsPerPerson(); got != 1 {
			t.Errorf("want one tenant for one person when none is stated, got %d", got)
		}
		for _, setting := range []string{"0", "11", "-1"} {
			if fault := expectOneFault(t, self("{permission: open_tenant, per_person: "+setting+"}"), "tenant-self-service", setting, "from 1 to 10"); fault.Path != selfServicePath+".per_person" {
				t.Errorf("want the fault at per_person, got %+v", fault)
			}
		}
	})
	t.Run(inv113+": per_person with a claim, and no auth provider", func(t *testing.T) {
		claim := declared("  claim: sub\n", admin+", self_service: {permission: open_tenant, per_person: 2}")
		expectOneFault(t, checkTD03(t, claim, open), "tenant-self-service", "per_person", "declare tenancy.source: membership")
		membership := readTD03(t, declared("  source: membership\n", admin+", self_service: {permission: open_tenant}"))
		expectOneFault(t, validateSelfServiceClaim(membership, Facts{}), "tenant-self-service", "no auth provider")
	})
}
