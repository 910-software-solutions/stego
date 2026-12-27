package declaration

import (
	"strings"
	"testing"
)

func TestSelfService(t *testing.T) {
	const inv113 = "ST-DECL-INV113-T Self-service that could give a person more than the tenant of their own token is refused"
	const line = "  provisioning: {resource_type: service, provision: provision, retire: retire}\n"
	const claimLine = "  claim: tenant\n"
	const plain = "definition service {\n\trelation operator: user\n\tpermission provision = operator\n\tpermission retire = operator\n}\n"
	service, schema := td03Files(t)
	if !strings.Contains(schema, plain) {
		t.Fatal("the schema of TD03 holds no definition service")
	}
	// body gives the schema of TD03 whose definition service has the relations operator, opener and admin, and these
	// permission lines.
	body := func(lines ...string) string {
		return strings.Replace(schema, plain, "definition service {\n\trelation operator: user\n\trelation opener: user | user:*\n\trelation admin: user\n\t"+strings.Join(lines, "\n\t")+"\n}\n", 1)
	}
	const provision, retire, list, open = "permission provision = operator", "permission retire = operator", "permission list_tenants = operator", "permission open_tenant = opener"
	good := body(provision, retire, list, open)
	declared := func(provisioning string) string {
		return change(t, change(t, service, claimLine, "  claim: sub\n"), line, "  provisioning: {resource_type: service, provision: provision, retire: retire"+provisioning+"}\n")
	}
	jwt := Facts{AuthProvider: "jwt-auth", SubjectClaim: "sub"}
	check := func(t *testing.T, declaration, schema string, facts Facts) []ValidationError {
		t.Helper()
		return append(checkTD03(t, declaration, schema), validateSelfServiceClaim(readTD03(t, declaration), facts)...)
	}
	t.Run(inv113+": accepted with a permission of its own that reaches user:*, with the default and at each end of the range", func(t *testing.T) {
		for _, setting := range []string{"{permission: open_tenant}", "{permission: open_tenant, per_hour: 1}", "{permission: open_tenant, per_hour: 10000}"} {
			expectAccepted(t, check(t, declared(", admin: admin, self_service: "+setting), good, jwt))
		}
		if got := readTD03(t, declared(", admin: admin, self_service: {permission: open_tenant}")).Tenancy.Provisioning.SelfService.OpeningsPerHour(); got != 100 {
			t.Errorf("want 100 openings in one hour when none is stated, got %d", got)
		}
		// oidc-auth can take the subject from oid.
		oid := change(t, declared(", admin: admin, self_service: {permission: open_tenant}"), "  claim: sub\n", "  claim: oid\n")
		expectAccepted(t, check(t, oid, good, Facts{AuthProvider: "oidc-auth", SubjectClaim: "oid"}))
	})
	const permissionPath, selfPath = "tenancy.provisioning.self_service.permission", "tenancy.provisioning.self_service"
	for _, c := range []struct {
		name, provisioning, schema, path string
		texts                            []string
	}{
		{"no admin relation", ", self_service: {permission: open_tenant}", good, selfPath, []string{"no admin relation", "add tenancy.provisioning.admin"}},
		{"no permission", ", admin: admin, self_service: {per_hour: 10}", good, permissionPath, []string{"names no permission"}},
		{"a public permission", ", admin: admin, self_service: {permission: public}", good, permissionPath, []string{"public", "always decided", "user:*"}},
		{"the Provision permission", ", admin: admin, self_service: {permission: provision}", good, permissionPath, []string{"the Provision permission"}},
		{"the Retire permission", ", admin: admin, self_service: {permission: retire}", good, permissionPath, []string{"the Retire permission"}},
		{"list_tenants", ", admin: admin, self_service: {permission: list_tenants}", good, permissionPath, []string{"the permission of the tenant list"}},
		{"a permission that the schema lacks", ", admin: admin, self_service: {permission: join}", good, permissionPath, []string{"join", "lacks", "permission join = opener"}},
		{"no opening in one hour", ", admin: admin, self_service: {permission: open_tenant, per_hour: 0}", good, selfPath + ".per_hour", []string{"0", "from 1 to 10000"}},
		{"a number of openings below zero", ", admin: admin, self_service: {permission: open_tenant, per_hour: -1}", good, selfPath + ".per_hour", []string{"-1"}},
		{"10,001 openings in one hour", ", admin: admin, self_service: {permission: open_tenant, per_hour: 10001}", good, selfPath + ".per_hour", []string{"10001"}},
		{"a relation shared with provision", ", admin: admin, self_service: {permission: open_tenant}", body("permission provision = operator + admin", retire, "permission open_tenant = opener + admin"), permissionPath, []string{"open_tenant", "provision", "service#admin"}},
		{"a relation shared with retire through two permissions", ", admin: admin, self_service: {permission: open_tenant}", body(provision, "permission retire = close", "permission close = closer", "permission closer = admin", "permission open_tenant = opener + may_join", "permission may_join = admin"), permissionPath, []string{"open_tenant", "retire", "service#admin"}},
		{"a relation shared with list_tenants", ", admin: admin, self_service: {permission: open_tenant}", body(provision, retire, "permission list_tenants = operator + opener", open), permissionPath, []string{"open_tenant", "list_tenants", "service#opener"}},
		{"a relation that only an exclusion of provision names", ", admin: admin, self_service: {permission: open_tenant}", body("permission provision = operator - admin", retire, "permission open_tenant = opener - admin"), permissionPath, []string{"provision", "service#admin"}},
	} {
		t.Run(inv113+": "+c.name, func(t *testing.T) {
			fault := expectOneFault(t, check(t, declared(c.provisioning), c.schema, jwt), "tenant-self-service", c.texts...)
			if fault.Path != c.path {
				t.Errorf("want the fault at %s, got %+v", c.path, fault)
			}
		})
	}
	t.Run(inv113+": an arrow shared with provision", func(t *testing.T) {
		shared := "definition org {\n\trelation member: user\n\trelation boss: user\n}\n\n" + strings.Replace(schema, plain, "definition service {\n\trelation admin: user\n\trelation operator: user\n\trelation owner: org\n\tpermission provision = owner->boss + owner->member\n\tpermission retire = operator\n\tpermission open_tenant = owner->member\n}\n", 1)
		expectOneFault(t, check(t, declared(", admin: admin, self_service: {permission: open_tenant}"), shared, jwt), "tenant-self-service", "org#member")
	})
	t.Run(inv113+": a wildcard stays refused on provision", func(t *testing.T) {
		wide := body("permission provision = anyone", retire, open, "relation anyone: user:*")
		fault := expectOneFault(t, check(t, declared(", admin: admin, self_service: {permission: open_tenant}"), wide, jwt), "tenant-provisioning", "wildcard")
		if fault.Path != "tenancy.provisioning.provision" {
			t.Errorf("want the fault at tenancy.provisioning.provision, got %+v", fault)
		}
	})
	t.Run(inv113+": a command, a query or a worker that checks the same permission", func(t *testing.T) {
		for _, operation := range []string{
			"commands:\n  - {name: add-one, route: POST /ones, writes: [Todo], permission: open_tenant, resource_type: service, fill: [add-one]}\n",
			"queries:\n  - {name: see-one, route: GET /ones, reads: [Todo], permission: open_tenant, resource_type: service, fill: [see-one]}\n",
			"workers:\n  - {name: do-one, trigger: every 1m, writes: [Todo], permission: open_tenant, resource_type: service, fill: [do-one]}\n",
		} {
			fault := expectOneFault(t, validateSelfService(readTD03(t, declared(", admin: admin, self_service: {permission: open_tenant}")+operation)), "tenant-self-service", "-one", "a permission of its own")
			if fault.Path != permissionPath {
				t.Errorf("want the fault at %s, got %+v", permissionPath, fault)
			}
		}
	})
	t.Run(inv113+": a tenancy claim that is not the subject claim of the auth provider", func(t *testing.T) {
		org := change(t, declared(", admin: admin, self_service: {permission: open_tenant}"), "  claim: sub\n", "  claim: org_id\n")
		for _, facts := range []Facts{jwt, {AuthProvider: "oidc-auth", SubjectClaim: "oid"}, {AuthProvider: "rh-sso-auth", SubjectClaim: "sub"}} {
			fault := expectOneFault(t, check(t, org, good, facts), "tenant-self-service", "org_id", facts.AuthProvider, "tenancy.claim: "+facts.SubjectClaim, "the first person of an organization")
			if fault.Path != selfPath {
				t.Errorf("want the fault at %s, got %+v", selfPath, fault)
			}
		}
		sub := declared(", admin: admin, self_service: {permission: open_tenant}")
		expectOneFault(t, check(t, sub, good, Facts{AuthProvider: "oidc-auth", SubjectClaim: "oid"}), "tenant-self-service", "tenancy.claim: oid")
		expectOneFault(t, check(t, sub, good, Facts{}), "tenant-self-service", "no auth provider")
		// A component set that did not resolve has a fault of its own.
		expectAccepted(t, check(t, sub, good, Facts{ComponentsUnresolved: true}))
	})
}

func TestGrantRelations(t *testing.T) {
	const t06 = "ST-SUP-RP14-LC15-T06 A relation of the operators or the openers that the migration job could not give, or that gives them nothing, is refused"
	const line = "  provisioning: {resource_type: service, provision: provision, retire: retire}\n"
	const plain = "definition service {\n\trelation operator: user\n\tpermission provision = operator\n\tpermission retire = operator\n}\n"
	service, schema := td03Files(t)
	good := strings.Replace(schema, plain, "definition service {\n\trelation operator: user\n\trelation closer: user\n\trelation opener: user | user:*\n\trelation crew: document\n\trelation anyone: user:*\n\trelation spare: user\n\trelation admin: user\n"+
		"\tpermission manage = operator\n\tpermission provision = manage\n\tpermission retire = operator + closer\n\tpermission open_tenant = opener + crew + anyone\n}\n", 1)
	if good == schema {
		t.Fatal("the schema of TD03 holds no definition service")
	}
	const self = ", admin: admin, self_service: {permission: open_tenant}"
	declared := func(more string) string {
		return change(t, change(t, service, "  claim: tenant\n", "  claim: sub\n"), line, "  provisioning: {resource_type: service, provision: provision, retire: retire"+more+"}\n")
	}
	t.Run(t06+": accepted with each of the two, with both, and with a relation of one permission of the operators", func(t *testing.T) {
		for _, more := range []string{", operator: operator", ", operator: closer", self + ", opener: opener", self + ", operator: operator, opener: opener"} {
			expectAccepted(t, checkTD03(t, declared(more), good))
		}
	})
	const operator, opener = "tenancy.provisioning.operator", "tenancy.provisioning.opener"
	for _, c := range []struct {
		name, more, path string
		texts            []string
	}{
		{"an operator relation that the schema lacks", ", operator: boss", operator, []string{"boss", "lacks", "relation boss: user"}},
		{"a permission as the operator relation", ", operator: manage", operator, []string{"manage", "lacks"}},
		{"an operator relation that gives nothing", ", operator: spare", operator, []string{"spare", "gives them nothing", "provision or retire"}},
		{"the opener relation as the operator relation", self + ", operator: opener", operator, []string{"gives them nothing"}},
		{"an opener relation with no self-service", ", opener: opener", opener, []string{"declares no self-service"}},
		{"the operator relation as the opener relation", self + ", operator: operator, opener: operator", opener, []string{"gives them nothing", "open_tenant"}},
		{"an opener relation of another subject type", self + ", opener: crew", opener, []string{"does not admit the subject type user"}},
		{"an opener relation that admits everyone and no person", self + ", opener: anyone", opener, []string{"does not admit the subject type user"}},
	} {
		t.Run(t06+": "+c.name, func(t *testing.T) {
			fault := expectOneFault(t, checkTD03(t, declared(c.more), good), "tenant-provisioning", c.texts...)
			if fault.Path != c.path {
				t.Errorf("want the fault at %s, got %+v", c.path, fault)
			}
		})
	}
	t.Run(t06+": everyone is for a relation that admits the wildcard of the persons", func(t *testing.T) {
		compiled, err := CompileAuthzSchema("authz/schema.zed", []byte(good))
		if err != nil {
			t.Fatal(err)
		}
		if !compiled.AdmitsEveryone("service", "opener", "user") || compiled.AdmitsEveryone("service", "operator", "user") || compiled.AdmitsEveryone("service", "opener", "document") {
			t.Error("the relation opener admits user:*, and the relation operator does not")
		}
	})
}
