package declaration

import (
	"os"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// membersSchema is the example of docs/tenant-members.md, on the schema of TD03.
const membersSchema = `	relation opener: user | user:*
	relation manager: user
	relation editor: user
	permission open_tenant = opener
	permission manage_admins = admin
	permission manage_members = admin + manager
	permission see_members = admin + manager + editor
	permission create_document = admin + manager + editor
	permission provision = operator
`

const goodMembers = "{permission: manage_members, view: see_members, roles: {editor: {label: Contributor}, manager: {given_by: manage_admins}}, admin_given_by: manage_admins}"

func TestTenantMembers(t *testing.T) {
	const line = "  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}\n"
	service, schema := td03Files(t)
	declared := func(t *testing.T, members string) string {
		return change(t, service, line,
			"  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin, operator: operator, self_service: {permission: open_tenant}}\n  members: "+members+"\n")
	}
	with := func(t *testing.T, more string) string {
		return change(t, schema, "\tpermission provision = operator\n", membersSchema+more)
	}
	check := func(t *testing.T, members, more string) []ValidationError {
		return checkTD03(t, declared(t, members), with(t, more))
	}
	const inv121, inv122 = "ST-DECL-INV121-T", "ST-DECL-INV122-T"
	t.Run("ST-DECL-INV121-T The members of the example pass, with each default", func(t *testing.T) {
		expectAccepted(t, check(t, goodMembers, ""))
		got := readTD03(t, declared(t, "{permission: manage_members, roles: {editor: }, admin_given_by: manage_admins}")).Tenancy.Members
		if got.ViewPermission() != "manage_members" || got.GivenBy("editor") != "manage_members" || got.Open() != 100 || got.Most() != 1000 || got.Life() != "168h" ||
			got.RecentSignIn.Age() != "15m" || got.RecentSignIn.ProofClaim() != types.SignInByAuthTime {
			t.Errorf("the defaults are %+v", got)
		}
		values := map[string]Setting{}
		for _, setting := range tenancySettings(readTD03(t, declared(t, goodMembers))) {
			values[strings.TrimPrefix(setting.Path, "tenancy.members.")] = setting
		}
		for path, want := range map[string]Setting{"roles.editor.given_by": {Value: "manage_members", Default: true}, "roles.manager.given_by": {Value: "manage_admins"},
			"roles.editor.label": {Value: "Contributor"}, "recent_sign_in.within": {Value: "15m", Default: true}, "max_members": {Value: "1000", Default: true}, "view": {Value: "see_members"}} {
			if got := values[path]; got.Value != want.Value || got.Default != want.Default {
				t.Errorf("the setting %s is %+v, want %+v", path, got, want)
			}
		}
	})
	t.Run("ST-DECL-INV121-T A hold on a person passes when it holds no giver", func(t *testing.T) {
		expectAccepted(t, check(t, "{permission: manage_members, roles: {editor: {}, suspended: {}}, admin_given_by: manage_admins}",
			"\trelation suspended: user\n\tpermission edit = admin + manager + (create_document - suspended)\n"))
	})
	t.Run("ST-DECL-INV121-T The example of the guide passes, with its schema", func(t *testing.T) {
		guide, err := os.ReadFile("../../docs/tenant-members.md")
		if err != nil {
			t.Fatal(err)
		}
		block := func(language, holds string) string {
			for _, part := range strings.Split(string(guide), "```"+language+"\n")[1:] {
				if text, _, _ := strings.Cut(part, "```"); strings.Contains(text, holds) {
					return text
				}
			}
			t.Fatalf("the guide has no block %s with %s", language, holds)
			return ""
		}
		compiled, err := CompileAuthzSchema("schema.zed", []byte("definition user {}\n"+block("zed", "manage_members")))
		if err != nil {
			t.Fatal(err)
		}
		example, err := parser.ParseServiceDeclarationFromBytes([]byte("kind: service\nname: notes\narchetype: rest-crud\n"+block("yaml", "members:")), "service.yaml")
		if err != nil {
			t.Fatal(err)
		}
		example.Authorization = &types.Authorization{Provider: "spicedb", SchemaPath: "schema.zed", SubjectFromIdentity: "user"}
		expectAccepted(t, append(validateMembers(example), checkProvisioningSchema(example, compiled)...))
		// The schema of the guide for a service that states no tenancy has each name of the default one.
		if compiled, err = CompileAuthzSchema("schema.zed", []byte("definition user {}\n"+block("text", "open_tenant = opener"))); err != nil {
			t.Fatal(err)
		}
		plain := &types.ServiceDeclaration{Name: "notes", Authorization: example.Authorization}
		plain.FillTenancy()
		expectAccepted(t, checkProvisioningSchema(plain, compiled))
	})
	for _, c := range []struct {
		name, members, more, path string
		texts                     []string
	}{
		{"no permission", "{roles: {editor: {given_by: manage_admins}}, view: see_members, admin_given_by: manage_admins}", "", "tenancy.members.permission", []string{"add tenancy.members.permission"}},
		{"no permission of the admin role", "{permission: manage_members, roles: {editor: {}}}", "", "tenancy.members.admin_given_by", []string{"add tenancy.members.admin_given_by"}},
		{"no role", "{permission: manage_members, admin_given_by: manage_admins}", "", "tenancy.members.roles", []string{"declare 1 to 32"}},
		{"an unknown permission", "{permission: manage, roles: {editor: {given_by: manage_admins}}, admin_given_by: manage_admins}", "", "tenancy.members.permission", []string{`"manage"`, "lacks"}},
		{"a public permission", "{permission: manage_members, view: public, roles: {editor: {}}, admin_given_by: manage_admins}", "", "tenancy.members.view", []string{"public"}},
		{"a permission of everyone", "{permission: manage_members, view: open_tenant, roles: {editor: {}}, admin_given_by: manage_admins}", "", "tenancy.members.view", []string{"wildcard"}},
		{"an unknown role", "{permission: manage_members, roles: {auditor: {}}, admin_given_by: manage_admins}", "", "tenancy.members.roles.auditor", []string{"no relation", "relation auditor: user"}},
		{"the admin role", "{permission: manage_members, roles: {editor: {}, admin: {}}, admin_given_by: manage_admins}", "", "tenancy.members.roles.admin", []string{"admin_given_by"}},
		{"a role that a group may hold", "{permission: manage_members, roles: {crew: {}}, admin_given_by: manage_admins}", "\trelation crew: user | service#editor\n", "tenancy.members.roles.crew", []string{"nothing else", "relation crew: user"}},
		{"a role that everyone may hold", "{permission: manage_members, roles: {crew: {}}, admin_given_by: manage_admins}", "\trelation crew: user:*\n", "tenancy.members.roles.crew", []string{"wildcard"}},
		{"an admin role that a manager gives", "{permission: manage_members, roles: {editor: {}}, admin_given_by: manage_members}", "", "tenancy.members.admin_given_by", []string{"admin and manager", "= admin"}},
		{"a giver with less than the role", "{permission: manage_members, roles: {manager: {}, editor: {}}, admin_given_by: manage_admins}", "\tpermission pay = admin + manager\n\tpermission sign = manager\n", "tenancy.members.roles.manager.given_by", []string{"admin", "the permission sign of service"}},
		{"a role that gives itself", "{permission: manage_members, roles: {editor: {given_by: see_members}}, admin_given_by: manage_admins}", "\tpermission ship = admin + editor\n", "tenancy.members.roles.editor.given_by", []string{"manager", "the permission ship of service"}},
		{"a giver that an intersection holds back", "{permission: manage_members, roles: {editor: {}}, admin_given_by: manage_admins}", "\tpermission publish = editor & manager\n", "tenancy.members.roles.editor.given_by", []string{"the permission publish of service"}},
		{"a giver that the role shuts out", "{permission: manage_members, roles: {editor: {}}, admin_given_by: manage_admins}", "\tpermission audit = admin - editor\n", "tenancy.members.roles.editor.given_by", []string{"the permission audit of service"}},
		{"a role that gives itself, past a hold", "{permission: manage_members, roles: {editor: {given_by: see_members}, trainee: {given_by: manage_admins}}, admin_given_by: manage_admins}", "\trelation trainee: user\n\tpermission edit = admin + manager + (editor - trainee)\n", "tenancy.members.roles.editor.given_by", []string{"editor of the schema", "the permission edit of service"}},
		{"a role that gives itself, past a second demand", "{permission: manage_members, roles: {editor: {given_by: see_members}, approver: {given_by: manage_admins}}, admin_given_by: manage_admins}", "\trelation approver: user\n\tpermission publish = admin + manager + (editor & approver)\n", "tenancy.members.roles.editor.given_by", []string{"editor of the schema", "the permission publish of service"}},
		{"a giver that a hold on a permission of the role stops", "{permission: manage_members, roles: {editor: {}}, admin_given_by: manage_admins}", "\trelation suspended: user\n\tpermission edit = create_document - suspended\n", "tenancy.members.roles.editor.given_by", []string{"the permission edit of service"}},
	} {
		t.Run(inv121+" The members of "+c.name+" are refused", func(t *testing.T) {
			if fault := expectOneFault(t, check(t, c.members, c.more), "tenant-members", c.texts...); fault.Path != c.path {
				t.Errorf("want the fault at %s, got %+v", c.path, fault)
			}
		})
	}
	t.Run(inv121+" Members in a service with one tenant, and a role that manages the service, are refused", func(t *testing.T) {
		if fault := expectOneFault(t, validateMembers(&types.ServiceDeclaration{Tenancy: &types.Tenancy{Kind: "single", Members: &types.TenantMembers{}}}), "tenant-members", "need a pooled tenancy"); fault.Path != "tenancy.members" {
			t.Errorf("the fault is at %s", fault.Path)
		}
		expectOneFault(t, checkTD03(t, declared(t, "{permission: manage_members, roles: {support: {given_by: manage_admins}}, admin_given_by: manage_admins}"),
			with(t, "\trelation support: user\n\tpermission list_tenants = operator + helpers\n\tpermission helpers = support\n")), "tenant-members", "support", "list_tenants")
		for _, role := range []string{"operator", "tenant", "worker_sync"} {
			found := false
			for _, fault := range check(t, "{permission: manage_members, roles: {"+role+": {}}, admin_given_by: manage_admins}", "\trelation tenant: user\n\trelation worker_sync: user\n") {
				found = found || fault.Rule == "tenant-members" && fault.Path == "tenancy.members.roles."+role
			}
			if !found {
				t.Errorf("the role %s was taken", role)
			}
		}
	})
	t.Run("ST-DECL-INV121-T A giver with less than the role is refused through arrows of other types and subject sets", func(t *testing.T) {
		compile := func(t *testing.T, body string) *AuthzSchema {
			t.Helper()
			compiled, err := CompileAuthzSchema("schema.zed", []byte(body))
			if err != nil {
				t.Fatal(err)
			}
			return compiled
		}
		const base = "definition user {}\ndefinition service {\n\trelation admin: user\n\trelation editor: user\n\trelation field: user\n\tpermission manage = admin\n\tpermission write = manage + editor\n}\n"
		for _, c := range []struct{ name, more, giver, role, lacks string }{
			{"an arrow to a permission that both hold", "definition doc {\n\trelation place: service\n\trelation owner: user\n\tpermission edit = owner + place->write\n\tpermission share = place->admin + (edit & place->write)\n}", "admin", "editor", ""},
			{"an intersection of two permissions that both hold", "definition doc {\n\trelation place: service\n\tpermission edit = place->write\n\tpermission share = edit & place->write\n}", "admin", "editor", "the permission share of doc"},
			{"an arrow to each relation", "definition doc {\n\trelation place: service\n\tpermission edit = place->editor + place->admin\n}", "admin", "editor", ""},
			{"an arrow to the role and a permission of the giver", "definition doc {\n\trelation place: service\n\tpermission edit = place->editor + place->manage\n}", "admin", "editor", ""},
			{"an arrow to the role alone", "definition doc {\n\trelation place: service\n\tpermission edit = place->editor\n}", "admin", "editor", "the permission edit of doc"},
			{"an arrow through another relation", "definition doc {\n\trelation place: service\n\trelation old: service\n\tpermission edit = place->editor + old->admin\n}", "admin", "editor", "the permission edit of doc"},
			{"an intersection of a type below", "definition doc {\n\trelation place: service\n\trelation owner: user\n\tpermission close = (owner & place->field) + place->admin\n\tpermission report = owner & place->field\n}", "admin", "field", "the permission report of doc"},
			{"an arrow .all()", "definition doc {\n\trelation place: service\n\tpermission edit = place.all(editor) + place.all(admin)\n}", "admin", "editor", "the permission edit of doc"},
			{"an arrow .any()", "definition doc {\n\trelation place: service\n\tpermission edit = place.any(editor) + place.any(admin)\n}", "admin", "editor", ""},
			{"a subject set of the role", "definition doc {\n\trelation reader: user | service#editor\n}", "admin", "editor", "the relation reader of doc, which admits service#editor"},
			{"a subject set of a permission of both", "definition doc {\n\trelation reader: user | service#write\n}", "admin", "editor", ""},
			{"a ban below a permission of both", "definition doc {\n\trelation place: service\n\trelation banned: user\n\tpermission edit = place->write - banned\n}", "admin", "editor", "the permission edit of doc"},
			{"a ban that does not hold the giver", "definition doc {\n\trelation place: service\n\trelation banned: user\n\tpermission edit = place->manage + (place->write - banned)\n}", "admin", "editor", ""},
			{"a ban two types below", "definition folder {\n\trelation place: service\n\tpermission edit = place->write\n}\ndefinition doc {\n\trelation folder: folder\n\trelation banned: user\n\tpermission edit = folder->edit\n\tpermission sign = edit - banned\n}", "admin", "editor", "the permission sign of doc"},
			{"a ban on a subject set of a permission of both", "definition doc {\n\trelation reader: user | service#write\n\trelation banned: user\n\tpermission read = reader - banned\n}", "admin", "editor", "the permission read of doc"},
			{"folders in folders", "definition folder {\n\trelation place: service\n\trelation parent: folder\n\tpermission edit = place->write + parent->edit\n}", "admin", "editor", ""},
			{"folders in folders with a ban", "definition folder {\n\trelation place: service\n\trelation parent: folder\n\trelation banned: user\n\tpermission edit = (place->write + parent->edit) - banned\n}", "admin", "editor", "the permission edit of folder"},
			{"folders in folders with a ban that does not hold the giver", "definition folder {\n\trelation place: service\n\trelation parent: folder\n\trelation banned: user\n\tpermission manage = place->manage + parent->manage\n\tpermission edit = manage + ((place->write + parent->edit) - banned)\n}", "admin", "editor", ""},
			{"folders in folders where only the first one is the giver's", "definition folder {\n\trelation place: service\n\trelation parent: folder\n\trelation banned: user\n\tpermission edit = place->manage + ((place->write + parent->edit) - banned)\n}", "admin", "editor", "the permission edit of folder"},
			{"an exclusion that the role ends in two steps", "definition doc {\n\trelation place: service\n\trelation owner: user\n\tpermission shut = place->manage + (owner - place->editor)\n\tpermission open = owner - shut\n}", "admin", "editor", "the permission open of doc"},
			{"a relation of another type with the name of the role", "definition team {\n\trelation editor: user\n}\ndefinition doc {\n\trelation place: team\n\tpermission edit = place->editor\n}", "admin", "editor", ""},
		} {
			if got := strings.Join(compile(t, base+c.more).uncovered("service", giver{relation: c.giver}, c.role), "; "); got != c.lacks {
				t.Errorf("%s: the giver lacks %q, want %q", c.name, got, c.lacks)
			}
		}
		// A person who gives by an arrow holds the permissions that have the same arrow.
		above := compile(t, "definition user {}\ndefinition group {\n\trelation head: user\n}\ndefinition service {\n\trelation above: group\n\trelation admin: user\n\trelation editor: user\n\trelation viewer: user\n\tpermission manage = admin + above->head\n\tpermission write = manage + editor\n\tpermission read = admin + viewer\n}\n")
		givers, ok := above.giversOf("service", "manage")
		if !ok || len(givers) != 2 || givers[0].String() != "above->head" || givers[1].String() != "admin" {
			t.Fatalf("the givers are %v, %t", givers, ok)
		}
		if lacks := above.uncovered("service", givers[0], "editor"); len(lacks) != 0 {
			t.Errorf("the head of the group lacks %v", lacks)
		}
		if lacks := above.uncovered("service", givers[0], "viewer"); len(lacks) != 1 || lacks[0] != "the permission read of service" {
			t.Errorf("the head of the group lacks %v, want read", lacks)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T12 The runtime learns which relations of the schema can have been a role of an earlier release", func(t *testing.T) {
		compiled, err := CompileAuthzSchema("schema.zed", []byte(with(t, "\trelation support: user\n\trelation crew: user | service#editor\n\trelation guests: user:*\n\trelation place: service\n\trelation worker_sync: user\n")))
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(FormerRoles(readTD03(t, declared(t, "{permission: manage_members, roles: {editor: {}}, admin_given_by: manage_admins}")), compiled), " "); got != "crew manager opener operator support" {
			t.Errorf("the former roles are %q", got)
		}
		if got := FormerRoles(readTD03(t, service), compiled); got != nil {
			t.Errorf("a service with no members has the former roles %v", got)
		}
	})
	t.Run("ST-DECL-INV121-T A giver whose grant can have a condition or an end time is refused, also through an arrow", func(t *testing.T) {
		const head = "use expiration\ncaveat at_work(hour int) {\n\thour < 18\n}\ndefinition user {}\n"
		for _, c := range []struct{ name, schema, want string }{
			{"an end time", "definition service {\n\trelation admin: user\n\trelation manager: user with expiration\n}\n", "service#manager"},
			{"a condition", "definition service {\n\trelation admin: user\n\trelation manager: user with at_work\n}\n", "service#manager"},
			{"a plain grant beside one with an end time", "definition service {\n\trelation admin: user\n\trelation manager: user | user with expiration\n}\n", "service#manager"},
			{"a group whose members have an end time", "definition group {\n\trelation member: user with expiration\n}\ndefinition service {\n\trelation admin: user\n\trelation manager: user | group#member\n}\n", "group#member"},
			{"plain grants, beside a relation that gives nothing", "definition service {\n\trelation admin: user\n\trelation manager: user\n\trelation guest: user with expiration\n}\n", ""},
		} {
			compiled, err := CompileAuthzSchema("schema.zed", []byte(head+c.schema))
			if err != nil {
				t.Fatal(err)
			}
			if got := compiled.limitedGrant("service", giver{relation: "manager"}); got != c.want {
				t.Errorf("%s: got %q, want %q", c.name, got, c.want)
			}
		}
		const arrow = "definition service {\n\trelation above: group\n\trelation admin: user\n\tpermission manage = admin + above->head\n}\n"
		for _, c := range []struct{ name, schema, want string }{
			{"an end time behind the arrow", "definition group {\n\trelation lead: user with expiration\n\trelation parent: group\n\tpermission head = lead + parent->head\n}\n" + arrow, "group#lead"},
			{"an end time on the arrow", "definition group {\n\trelation head: user\n}\n" + strings.Replace(arrow, "above: group", "above: group with expiration", 1), "service#above"},
			{"plain grants", "definition group {\n\trelation lead: user\n\trelation parent: group\n\tpermission head = lead + parent->head\n}\n" + arrow, ""},
		} {
			compiled, err := CompileAuthzSchema("schema.zed", []byte(head+c.schema))
			if err != nil {
				t.Fatal(err)
			}
			if got := compiled.limitedGrant("service", giver{tupleset: "above", computed: "head"}); got != c.want {
				t.Errorf("%s: got %q, want %q", c.name, got, c.want)
			}
		}
		fault := expectOneFault(t, checkTD03(t, declared(t, goodMembers), "use expiration\n"+change(t, with(t, "\trelation deputy: user with expiration\n"), "manage_members = admin + manager", "manage_members = admin + manager + deputy")),
			"tenant-members", "deputy", "service#deputy can have a condition or an end time", "on the things themselves")
		if fault.Path != "tenancy.members.roles.editor.given_by" {
			t.Errorf("the fault is at %s", fault.Path)
		}
	})
	t.Run("ST-DECL-INV121-T The runtime learns which roles reach the permission that gives a role, and none when another way reaches it", func(t *testing.T) {
		decl := readTD03(t, declared(t, goodMembers))
		compiled, err := CompileAuthzSchema("schema.zed", []byte(with(t, "")))
		if err != nil {
			t.Fatal(err)
		}
		for role, want := range map[string]string{"editor": "admin manager", "manager": "admin", "admin": "admin"} {
			if got := strings.Join(MemberGivers(decl, compiled, role), " "); got != want {
				t.Errorf("the givers of %s are %q, want %q", role, got, want)
			}
		}
		other, err := CompileAuthzSchema("schema.zed", []byte(change(t, with(t, "\trelation support: user\n"), "manage_members = admin + manager", "manage_members = admin + manager + support")))
		if err != nil {
			t.Fatal(err)
		}
		if got := MemberGivers(decl, other, "editor"); got != nil {
			t.Errorf("with a giver that is no role the givers are %v, want none", got)
		}
	})
	for _, c := range []struct{ name, setting, path, text string }{
		{"a short sign-in", "recent_sign_in: {within: 30s}", "recent_sign_in.within", "1m to 24h"},
		{"a long sign-in", "recent_sign_in: {within: 25h}", "recent_sign_in.within", "1m to 24h"},
		{"a sign-in of a part of a second", "recent_sign_in: {within: 90500ms}", "recent_sign_in.within", "whole seconds"},
		{"another proof", "recent_sign_in: {proof: iat}", "recent_sign_in.proof", "auth_time or issued_at"},
		{"the weaker proof with no reason", "recent_sign_in: {proof: issued_at}", "recent_sign_in.reason", "state the reason"},
		{"a short invitation", "invitation_life: 59m", "invitation_life", "1h to 168h"},
		{"a long invitation", "invitation_life: 169h", "invitation_life", "1h to 168h"},
		{"a wait below zero", "recovery_wait: -1s", "recovery_wait", "0s, which is no wait, to 720h"},
		{"a long wait", "recovery_wait: 721h", "recovery_wait", "0s, which is no wait, to 720h"},
		{"no open invitation", "open_invitations: 0", "open_invitations", "from 1 to 1000"},
		{"too many open invitations", "open_invitations: 1001", "open_invitations", "from 1 to 1000"},
		{"no member", "max_members: 0", "max_members", "from 1 to 10000"},
		{"too many members", "max_members: 10001", "max_members", "from 1 to 10000"},
		{"a join with no way", "join: {}", "join", "names no way"},
		{"a domain with no role", "join: {domain: {}}", "join.domain.roles", "names no role"},
		{"a domain that gives the admin role", "join: {domain: {roles: [admin]}}", "join.domain.roles[0]", "raises each person by hand"},
		{"a domain that gives an unknown role", "join: {domain: {roles: [editor, auditor]}}", "join.domain.roles[1]", "not one of tenancy.members.roles"},
		{"a wait of a claim that is too long", "join: {domain: {roles: [editor], admin_claim_wait: 337h}}", "join.domain.admin_claim_wait", "from 0s to 336h"},
		{"a wait of a claim that is no time", "join: {domain: {roles: [editor], admin_claim_wait: soon}}", "join.domain.admin_claim_wait", "from 0s to 336h"},
		{"a directory with no role", "join: {directory: {}}", "join.directory.roles", "names no role"},
		{"a directory that gives the admin role", "join: {directory: {roles: [admin]}}", "join.directory.roles[0]", "raises each person by hand"},
		{"a directory that gives an unknown role", "join: {directory: {roles: [auditor]}}", "join.directory.roles[0]", "not one of tenancy.members.roles"},
		{"a domain that names a role two times", "join: {domain: {roles: [editor, editor]}}", "join.domain.roles[1]", "two times"},
	} {
		id := inv122
		if strings.HasPrefix(c.path, "join") {
			id = "ST-DECL-INV131-T"
		}
		t.Run(id+" "+c.name+" is refused", func(t *testing.T) {
			fault := expectOneFault(t, check(t, strings.TrimSuffix(goodMembers, "}")+", "+c.setting+"}", ""), "tenant-members", c.text)
			if fault.Path != "tenancy.members."+c.path {
				t.Errorf("want the fault at %s, got %s", c.path, fault.Path)
			}
		})
	}
	t.Run(inv122+" The two ends of each range and the weaker proof with a reason pass", func(t *testing.T) {
		for _, setting := range []string{"recent_sign_in: {within: 1m}, invitation_life: 1h, recovery_wait: 0s, open_invitations: 1, max_members: 1",
			"recent_sign_in: {within: 24h, proof: issued_at, reason: the provider signs no auth_time}, invitation_life: 168h, recovery_wait: 720h, open_invitations: 1000, max_members: 10000"} {
			expectAccepted(t, check(t, strings.TrimSuffix(goodMembers, "}")+", "+setting+"}", ""))
		}
	})
	t.Run("ST-DECL-INV131-T Each way to join alone and both, with the longest wait, pass", func(t *testing.T) {
		for _, setting := range []string{"join: {domain: {roles: [editor]}}", "join: {directory: {roles: [editor]}}",
			"join: {domain: {roles: [editor], admin_claim_wait: 336h}, directory: {roles: [editor]}}"} {
			expectAccepted(t, check(t, strings.TrimSuffix(goodMembers, "}")+", "+setting+"}", ""))
		}
	})
	t.Run("ST-DECL-INV122-T A service that is not on the runtime data path is refused, and the fault names the field", func(t *testing.T) {
		decl := readTD03(t, declared(t, goodMembers))
		if fault := expectOneFault(t, validateMembersServed(decl, Facts{}), "tenant-members", "runtime data path", "remove tenancy.members"); fault.Path != "tenancy.members" {
			t.Errorf("the fault is at %s", fault.Path)
		}
		expectAccepted(t, validateMembersServed(decl, Facts{RuntimeData: true}))
		expectAccepted(t, validateMembersServed(decl, Facts{ComponentsUnresolved: true}))
		decl.Tenancy.Members = nil
		expectAccepted(t, validateMembersServed(decl, Facts{}))
	})
}
