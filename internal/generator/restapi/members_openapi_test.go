package restapi

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/cliapplication"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	"github.com/910-software-solutions/stego/internal/types"
)

// memberOperationIDs are the operations of the members of a tenant, and whether each selects a tenant.
var memberOperationIDs = map[string]bool{"listTenantInvitations": true, "inviteTenantMember": true, "withdrawTenantInvitation": true, "acceptTenantInvitation": false,
	"listTenantMembers": true, "setTenantMemberRoles": true, "removeTenantMember": true, "leaveTenant": true, "recoverTenantMember": true, "withdrawTenantMemberRecovery": true, "recoverMyAccount": false, "refuseMyRecovery": false}

// secretOperationIDs are the two that take a secret in place of a tenant and of a key.
var secretOperationIDs = []string{"acceptTenantInvitation", "recoverMyAccount"}

func TestMemberDocument(t *testing.T) {
	document := func(t *testing.T, members *types.TenantMembers) []byte {
		t.Helper()
		ctx := todoIdempotencyContext(types.OpCreate)
		ctx.Tenancy = &gen.Tenancy{Key: "tenant_id", Members: members,
			Provisioning: &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire", Admin: "owner"}}
		data, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	members := &types.TenantMembers{Permission: "manage_members", AdminGivenBy: "manage_admins", Roles: map[string]types.MemberRole{"editor": {}, "manager": {GivenBy: "manage_admins"}}}
	data := document(t, members)
	t.Run("ST-SUP-RC20-OC35-T08 The document gives the operations of the members only when the declaration has members, with the secret write-only and the recent sign-in stated", func(t *testing.T) {
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err == nil {
			err = doc.Validate(context.Background())
		}
		if err != nil {
			t.Fatal(err)
		}
		found := map[string]*openapi3.Operation{}
		for path, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				if _, ok := memberOperationIDs[op.OperationID]; !ok {
					continue
				}
				found[op.OperationID] = op
				selects := slices.ContainsFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == "Stego-Tenant" && p.Value.Required })
				keyed := slices.ContainsFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == "Idempotency-Key" && p.Value.Required })
				if selects != memberOperationIDs[op.OperationID] || keyed != (method == "POST" && !slices.Contains(secretOperationIDs, op.OperationID) && op.OperationID != "refuseMyRecovery") {
					t.Errorf("%s %s: the tenant is required %t and the key %t", method, path, selects, keyed)
				}
				recent := strings.Contains(*op.Responses.Value("401").Value.Description, "auth.sign_in_not_recent")
				if want := slices.Contains([]string{"inviteTenantMember", "setTenantMemberRoles", "removeTenantMember", "recoverTenantMember", "recoverMyAccount", "refuseMyRecovery"}, op.OperationID); recent != want {
					t.Errorf("%s states a recent sign-in %t, want %t", op.OperationID, recent, want)
				}
			}
		}
		if len(found) != len(memberOperationIDs) {
			t.Fatalf("the document has %d operations of the members, want %d", len(found), len(memberOperationIDs))
		}
		body := func(id string) *openapi3.Schema {
			return found[id].RequestBody.Value.Content.Get("application/json").Schema.Value
		}
		for _, id := range secretOperationIDs {
			if secret := body(id).Properties["secret"].Value; !secret.WriteOnly || secret.Extensions["x-sensitive"] != true {
				t.Errorf("the secret of %s is not write-only", id)
			}
			if limited := found[id].Responses.Value("429"); limited == nil || !strings.Contains(*limited.Value.Description, "rate.caller_limited") {
				t.Errorf("%s does not state its fixed limit", id)
			}
		}
		if secret := found["recoverTenantMember"].Responses.Value("201").Value.Content.Get("application/json").Schema.Value.Properties["secret"].Value; secret.Extensions["x-sensitive"] != true {
			t.Error("the secret of the answer of a recovery is not marked")
		}
		if secret := found["inviteTenantMember"].Responses.Value("201").Value.Content.Get("application/json").Schema.Value.Properties["secret"].Value; secret.Extensions["x-sensitive"] != true {
			t.Error("the secret of the answer of an invitation is not marked")
		}
		// An invitation gives a declared role only, and a change of roles the admin role too.
		if got := body("inviteTenantMember").Properties["roles"].Value.Items.Value.Enum; len(got) != 2 || got[0] != "editor" || got[1] != "manager" {
			t.Errorf("an invitation takes the roles %v", got)
		}
		if got := body("setTenantMemberRoles").Properties["roles"].Value.Items.Value.Enum; len(got) != 3 || got[2] != "owner" {
			t.Errorf("a change takes the roles %v", got)
		}
		if text := string(document(t, nil)); strings.Contains(text, "nvitation") || strings.Contains(text, "tenantMember") || strings.Contains(text, "leaveTenant") {
			t.Error("the document of a service with no members names an operation of theirs")
		}
	})
	t.Run("ST-SUP-RC20-OC35-T11 The document gives the operations of each declared way to join and of no other one, and the clients are made from it", func(t *testing.T) {
		// Each operation, with the way that has it, and whether it is one of the tenant that Stego-Tenant selects.
		type of struct {
			way    string
			tenant bool
		}
		ids := map[string]of{"listTenantDomains": {"domain", true}, "addTenantDomain": {"domain", true}, "checkTenantDomain": {"domain", true}, "setTenantDomain": {"domain", true},
			"endTenantDomain": {"domain", true}, "refuseAdminClaim": {"domain", true}, "askCompanyProof": {"domain", false}, "checkCompanyProof": {"domain", false},
			"listJoinableTenants": {"", false}, "joinTenant": {"", false}, "getCompanySignIn": {"", true}, "setCompanySignIn": {"", true},
			"getTenantDirectory": {"directory", true}, "connectTenantDirectory": {"directory", true}, "setTenantDirectory": {"directory", true}, "endTenantDirectory": {"directory", true},
			"makeTenantDirectorySecret": {"directory", true}, "endTenantDirectorySecret": {"directory", true}, "listTenantDirectoryUsers": {"directory", true},
			"listTenantDirectoryGroups": {"directory", true}, "setTenantDirectoryGroupRoles": {"directory", true}, "getTenantBackups": {"directory", true}, "setTenantBackups": {"directory", true}}
		for id := range ids {
			if strings.Contains(string(data), `"`+id+`"`) {
				t.Errorf("the document of a service with no way to join names %s", id)
			}
		}
		domain, directory := &types.JoinByDomain{Roles: []string{"editor"}}, &types.JoinByDirectory{Roles: []string{"editor"}}
		var both []byte
		for name, ways := range map[string]types.JoinWays{"domain": {Domain: domain}, "directory": {Directory: directory}, "both": {Domain: domain, Directory: directory}} {
			with := *members
			with.Join = &ways
			joining := document(t, &with)
			if name == "both" {
				both = joining
			}
			doc, err := openapi3.NewLoader().LoadFromData(joining)
			if err == nil {
				err = doc.Validate(context.Background())
			}
			if err != nil {
				t.Fatal(err)
			}
			found := map[string]bool{}
			for path, item := range doc.Paths.Map() {
				for method, op := range item.Operations() {
					want, ok := ids[op.OperationID]
					if !ok {
						continue
					}
					found[op.OperationID] = true
					named := func(name string) bool {
						return slices.ContainsFunc(op.Parameters, func(p *openapi3.ParameterRef) bool { return p.Value.Name == name && p.Value.Required })
					}
					if named("Stego-Tenant") != want.tenant || named("Idempotency-Key") != (want.tenant && method == "POST") {
						t.Errorf("%s %s: the tenant is required %t and the key %t", method, path, named("Stego-Tenant"), named("Idempotency-Key"))
					}
					if op.OperationID == "addTenantDomain" {
						if got := op.RequestBody.Value.Content.Get("application/json").Schema.Value.Properties["role"].Value.Enum; len(got) != 1 || got[0] != "editor" {
							t.Errorf("a domain takes the roles %v", got)
						}
					}
					if op.OperationID == "setTenantDirectoryGroupRoles" {
						if got := op.RequestBody.Value.Content.Get("application/json").Schema.Value.Properties["roles"].Value.Items.Value.Enum; len(got) != 2 {
							t.Errorf("a group takes the roles %v, want the declared one and the admin role", got)
						}
					}
				}
			}
			for id, of := range ids {
				if want := of.way == "" || name == "both" || of.way == name; found[id] != want {
					t.Errorf("a service with the way %s has the operation %s %t, want %t", name, id, found[id], want)
				}
			}
			if strings.Contains(string(joining), "/stego/scim/") {
				t.Error("the document of the people names the address of the directories")
			}
		}
		client := gen.Context{ModuleName: "example.com/todo", OutDirName: "out", OutputNamespace: "sdk", ServiceName: "todo", ServiceOpenAPI: both, ComponentConfig: map[string]any{}}
		for name, c := range map[string]struct {
			generator gen.Generator
			wants     []string
		}{"TypeScript": {new(typescriptsdk.Generator), []string{`"joinTenant"(input`, `"addTenantDomain"(input`, "join.not_open", "domain.exists", "tenant.company_sign_in", "directory.exists"}},
			"Go": {new(gosdk.Generator), []string{"JoinTenant", "CheckTenantDomain", "ConnectTenantDirectory"}}, "command-line": {new(cliapplication.Generator), []string{`"join-tenant"`, `"add-tenant-domain"`, `"connect-tenant-directory"`}}} {
			files, _, err := c.generator.Generate(client)
			if err != nil {
				t.Fatal(err)
			}
			var all strings.Builder
			for _, f := range files {
				all.Write(f.Bytes())
			}
			for _, want := range c.wants {
				if !strings.Contains(all.String(), want) {
					t.Errorf("the %s client lacks %s", name, want)
				}
			}
		}
	})
	t.Run("ST-SUP-RC20-OC35-T09 The TypeScript client, the Go client and the CLI are made from the document of a service with members", func(t *testing.T) {
		client := gen.Context{ModuleName: "example.com/todo", OutDirName: "out", OutputNamespace: "sdk", ServiceName: "todo", ServiceOpenAPI: data, ComponentConfig: map[string]any{}}
		text := func(g gen.Generator) string {
			t.Helper()
			files, _, err := g.Generate(client)
			if err != nil {
				t.Fatal(err)
			}
			var all strings.Builder
			for _, f := range files {
				all.Write(f.Bytes())
			}
			return all.String()
		}
		browser := text(new(typescriptsdk.Generator))
		for id := range memberOperationIDs {
			if !strings.Contains(browser, `"`+id+`"(input`) {
				t.Errorf("the TypeScript client has no method %s", id)
			}
		}
		for _, code := range []string{"tenant.required", "tenant.not_provisioned", "member.last_admin", "member.exists", "member.limit", "invitation.limit", "invitation.not_valid"} {
			if !strings.Contains(browser, code) {
				t.Errorf("the TypeScript client does not name the code %s", code)
			}
		}
		if strings.Contains(browser, "tenant.open_busy") {
			t.Error("the TypeScript client names a code of the opening, which the service does not have")
		}
		if server := text(new(gosdk.Generator)); !strings.Contains(server, "AcceptTenantInvitation") || !strings.Contains(server, "SetTenantMemberRoles") {
			t.Error("the Go client lacks an operation of the members")
		}
		cli := text(new(cliapplication.Generator))
		for _, want := range []string{`{Name: []string{"accept-tenant-invitation"}, Method: "POST"`, `BodyFields: []command.Field{{Flag: "", Key: "secret", Type: "string", Required: true}}`,
			`{Name: []string{"invite-tenant-member"}, Method: "POST"`, `Sensitive: true, Tenant: true, Fields: []command.Field{{Flag: "roles", Key: "roles", Type: "string-list", Required: true}}`} {
			if !strings.Contains(cli, want) {
				t.Errorf("the CLI lacks %s", want)
			}
		}
	})
}
