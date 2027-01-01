package spicedbauthz

import (
	_ "embed"
	"flag"
	"go/ast"
	"go/parser"
	"go/token"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

var update = flag.Bool("update", false, "write the golden files of the emitted wiring")

const componentFile = "../../../registry/components/spicedb-authz/component.yaml"

// documentSchema is the schema authz/schema.zed of the RC29 test records: the resource type document with the
// relations owner and viewer and the permissions view = owner + viewer and edit = owner. The resource type project
// is the second protected resource type, so that a wiring that holds only the first entity is caught.
const documentSchema = `definition user {}

// The operators who resolve a parked outbox message (ST-SUP-RC29-OC20).
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition service_account {}

definition document {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
}

definition project {
	relation owner: user
	permission view = owner
	permission edit = owner
}

definition service {
	relation operator: user
	relation admin: user
	relation creator: user
	permission provision = operator
	permission retire = operator
	permission create = creator
}
`

// provisioning is the tenant provisioning of the RC29 test records: the service-level resource type service, on
// which Provision, Retire and the create of an entity with no parent are decided (ST-SUP-RC29-OC01).
func provisioning() *types.TenantProvisioning {
	return &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "retire"}
}

// component reads the spicedb-authz component of the registry.
func component(t *testing.T) *registry.Component {
	t.Helper()
	c, err := registry.ParseComponent(componentFile)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// componentConfig gives the setting defaults of the component, as the compiler resolves them when the service
// declaration overrides none.
func componentConfig(t *testing.T) map[string]any {
	t.Helper()
	config := map[string]any{}
	for name, field := range component(t).Config {
		if field.Default != nil {
			config[name] = field.Default
		}
	}
	return config
}

var crud = []types.Operation{types.OpCreate, types.OpRead, types.OpUpdate, types.OpDelete, types.OpList}

func permissions(read, list, create, update, delete string) map[types.Operation]string {
	return map[types.Operation]string{types.OpRead: read, types.OpList: list, types.OpCreate: create, types.OpUpdate: update, types.OpDelete: delete}
}

// documentContext is the declaration of the RC29 test records: a rest-crud service with pooled tenancy, the tenant
// provisioning on the resource type service and the spicedb-authz component, the schema authz/schema.zed, and the
// owned entity Document with the resource type document, the permissions read: view, list: view, create: create
// (on service, since Document has no parent), update: edit and delete: edit, and the
// relationship owner from the field owner_id with the subject type user. Project is a second protected entity with
// a resource type of its own, and Note is an entity that no collection reads, so it is not protected.
func documentContext(t *testing.T) gen.Context {
	t.Helper()
	return gen.Context{
		ModuleName:      "example.com/documents",
		OutputNamespace: "internal/authz",
		ServiceName:     "documents",
		ComponentConfig: componentConfig(t),
		Tenancy:         &gen.Tenancy{Key: "tenant_id", Provisioning: provisioning()},
		Authorization:   &types.Authorization{Provider: "spicedb", SchemaPath: "authz/schema.zed", SubjectFromIdentity: "user"},
		Inputs:          map[string][]byte{"authz/schema.zed": []byte(documentSchema)},
		Entities: []types.Entity{
			{Name: "Document", Fields: []types.Field{
				{Name: "title", Type: types.FieldTypeString},
				{Name: "owner_id", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "document",
					Permissions: permissions("view", "view", "create", "edit", "edit"),
					Relationships: []types.Relationship{{Relation: "owner", SubjectSource: types.SubjectSourceField,
						SubjectField: "owner_id", SubjectType: "user"}}}},
			{Name: "Project", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "project",
					Permissions: permissions("view", "view", "create", "edit", "edit")}},
			{Name: "Note", Fields: []types.Field{{Name: "text", Type: types.FieldTypeString}}},
		},
		Collections: []types.Collection{
			{Name: "documents", Entity: "Document", Operations: crud},
			{Name: "projects", Entity: "Project", Operations: crud},
		},
	}
}

// generate runs the generator and fails on a refusal.
func generate(t *testing.T, ctx gen.Context) []gen.File {
	t.Helper()
	files, wiring, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if wiring == nil {
		t.Fatal("the generator gave no wiring")
	}
	return files
}

// emitted returns the emitted file of the name under internal/authz.
func emitted(t *testing.T, files []gen.File, name string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == "internal/authz/"+name {
			return string(f.Bytes())
		}
	}
	t.Fatalf("the generator emitted no internal/authz/%s", name)
	return ""
}

// refused runs the generator, expects a refusal that names each of names, and no file.
func refused(t *testing.T, ctx gen.Context, names ...string) {
	t.Helper()
	files, _, err := new(Generator).Generate(ctx)
	if err == nil {
		t.Fatal("the generation was not refused")
	}
	if len(files) != 0 {
		t.Errorf("the refused generation gave %d files", len(files))
	}
	for _, name := range names {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("the refusal does not name %q: %v", name, err)
		}
	}
	if verr := new(Generator).ValidateContext(ctx); verr == nil || verr.Error() != err.Error() {
		t.Errorf("ValidateContext gives %v, want the refusal of Generate", verr)
	}
}

// operationEntries reads the composite literals of the emitted Operations table.
func operationEntries(t *testing.T, source string) []map[string]string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "authz.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "Operations" || len(spec.Values) != 1 {
			return true
		}
		for _, elt := range spec.Values[0].(*ast.CompositeLit).Elts {
			entry := map[string]string{}
			for _, field := range elt.(*ast.CompositeLit).Elts {
				kv := field.(*ast.KeyValueExpr)
				switch v := kv.Value.(type) {
				case *ast.BasicLit:
					entry[kv.Key.(*ast.Ident).Name], _ = strconv.Unquote(v.Value)
				case *ast.Ident:
					entry[kv.Key.(*ast.Ident).Name] = v.Name
				}
			}
			entries = append(entries, entry)
		}
		return false
	})
	return entries
}

func TestOperations(t *testing.T) {
	t.Run("ST-SUP-RC29-OC01-T01 Each declared operation maps to one permission of the resource type", func(t *testing.T) {
		entries := operationEntries(t, emitted(t, generate(t, documentContext(t)), "authz.go"))
		want := map[string]string{"read": "view", "list": "view", "create": "create", "update": "edit", "delete": "edit"}
		got := map[string]string{}
		projects := 0
		for _, e := range entries {
			switch e["Collection"] {
			case "documents":
				// Document has no parent, so its create is decided on the service-level resource (ST-SUP-RC29-OC01).
				if on := map[bool]string{true: "service", false: "document"}[e["Operation"] == "create"]; e["ResourceType"] != on {
					t.Errorf("the entry %v is not on the resource type %s", e, on)
				}
				if _, twice := got[e["Operation"]]; twice {
					t.Errorf("the operation %s has two entries", e["Operation"])
				}
				got[e["Operation"]] = e["Permission"]
			case "projects":
				projects++
				if on := map[bool]string{true: "service", false: "project"}[e["Operation"] == "create"]; e["ResourceType"] != on {
					t.Errorf("the entry %v is not on the resource type %s", e, on)
				}
			}
		}
		if len(got) != 5 {
			t.Errorf("Document has %d entries, want 5: %v", len(got), got)
		}
		for op, permission := range want {
			if got[op] != permission {
				t.Errorf("%s maps to %q, want %q", op, got[op], permission)
			}
		}
		if projects != 5 {
			t.Errorf("Project has %d entries, want 5: a table that holds only the first entity", projects)
		}
	})

	t.Run("ST-SUP-RC29-OC01-T02 An operation whose permission the schema lacks is refused", func(t *testing.T) {
		ctx := documentContext(t)
		ctx.Entities[0].Permissions[types.OpUpdate] = "rename"
		refused(t, ctx, "Document", "update", "rename")
	})
}

func TestTreeOperations(t *testing.T) {
	t.Run("ST-SUP-RP11-LC27-T08 Each operation of a tree is decided as the read of its entity", func(t *testing.T) {
		// The read permission of Document differs from its other ones, so an operation that takes another entry shows.
		ctx := documentContext(t)
		schema := strings.Replace(documentSchema, "\tpermission view = owner + viewer\n", "\tpermission view = owner + viewer\n\tpermission peek = viewer\n", 1)
		ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(schema)}
		ctx.Entities[0].Permissions[types.OpRead] = "peek"
		ctx.Collections[0].Operations = append([]types.Operation{types.OpCreate, types.OpDelete, types.OpList}, types.TreeOperations...)
		got := map[string]string{}
		for _, e := range operationEntries(t, emitted(t, generate(t, ctx), "authz.go")) {
			if e["Collection"] == "documents" {
				got[e["Operation"]] += e["ResourceType"] + "#" + e["Permission"] + e["Public"]
			}
		}
		want := map[string]string{"create": "service#create", "delete": "document#edit", "list": "document#view", "children": "document#peek", "path": "document#peek", "size": "document#peek", "shared": "document#peek"}
		if !maps.Equal(got, want) {
			t.Errorf("the operations of Document are decided as %v, want %v", got, want)
		}
	})
}

func TestTenantListOperation(t *testing.T) {
	t.Run("ST-SUP-RC27-OC16-T02 The tenant list is an operation of the table only when the schema declares list_tenants", func(t *testing.T) {
		listed := func(ctx gen.Context) []map[string]string {
			var out []map[string]string
			for _, e := range operationEntries(t, emitted(t, generate(t, ctx), "authz.go")) {
				if e["Tenant"] == "list" {
					out = append(out, e)
				}
			}
			return out
		}
		if got := listed(documentContext(t)); len(got) != 0 {
			t.Fatalf("a schema with no list_tenants gave the entries %v, want none", got)
		}
		ctx := documentContext(t)
		ctx.BasePath = "/api/v1"
		ctx.Inputs["authz/schema.zed"] = []byte(strings.Replace(documentSchema, "\tpermission retire = operator\n",
			"\tpermission retire = operator\n\tpermission list_tenants = operator\n", 1))
		got := listed(ctx)
		want := map[string]string{"Operation": "list-tenants", "ResourceType": "service", "Permission": "list_tenants",
			"Route": "GET /api/v1/stego/tenants", "Tenant": "list"}
		if len(got) != 1 || !maps.Equal(got[0], want) {
			t.Fatalf("a schema with list_tenants gave the entries %v, want %v", got, want)
		}
	})
}

func TestOpenTenantOperation(t *testing.T) {
	t.Run("ST-SUP-RC27-OC19-T11 The opening of a tenant is an operation of the table only when the declaration gives self-service", func(t *testing.T) {
		opening := func(provisioning types.TenantProvisioning) gen.Context {
			ctx := documentContext(t)
			ctx.BasePath, ctx.Tenancy.Provisioning = "/api/v1", &provisioning
			ctx.Inputs["authz/schema.zed"] = []byte(strings.Replace(documentSchema, "\tpermission retire = operator\n",
				"\tpermission retire = operator\n\trelation admin: user\n\trelation opener: user | user:*\n\tpermission open_tenant = opener\n", 1))
			return ctx
		}
		declared := *provisioning()
		declared.Admin = "admin"
		entries := func(ctx gen.Context) (all, open []map[string]string) {
			for _, e := range operationEntries(t, emitted(t, generate(t, ctx), "authz.go")) {
				all = append(all, e)
				if e["Tenant"] == "open" {
					open = append(open, e)
				}
			}
			return all, open
		}
		without, none := entries(opening(declared))
		if len(none) != 0 {
			t.Fatalf("a declaration with no self-service gave the entries %v, want none, though the schema declares open_tenant", none)
		}
		declared.SelfService = &types.SelfService{Permission: "open_tenant"}
		all, got := entries(opening(declared))
		want := map[string]string{"Operation": "open-tenant", "ResourceType": "service", "Permission": "open_tenant",
			"Route": "POST /api/v1/stego/my-tenants", "Tenant": "open"}
		if len(got) != 1 || !maps.Equal(got[0], want) || len(all) != len(without)+1 {
			t.Fatalf("a declaration with self-service gave the entries %v of %d, want %v and the %d before", got, len(all), want, len(without))
		}
		for _, permission := range []string{"", "public", "provision", "retire", "list_tenants"} {
			declared.SelfService = &types.SelfService{Permission: permission}
			refused(t, opening(declared), "self-service")
		}
	})
}

func TestMembershipOperations(t *testing.T) {
	t.Run("ST-SUP-RC27-OC20-T03 The own tenants and the change of the administrators are operations of the table of each service", func(t *testing.T) {
		ctx := documentContext(t)
		ctx.BasePath = "/api/v1"
		all := operationEntries(t, emitted(t, generate(t, ctx), "authz.go"))
		for _, want := range []map[string]string{
			{"Operation": "set-admins", "ResourceType": "service", "Permission": "provision", "Route": "POST /api/v1/stego/tenants/{tenantId}/admins", "Tenant": "admins"},
			{"Operation": "my-tenants", "ResourceType": "", "Permission": "", "Route": "GET /api/v1/stego/my-tenants", "Tenant": "mine"},
			{"Operation": "resolve-retiring", "ResourceType": "service", "Permission": "retire", "Route": "POST /api/v1/stego/retiring/{action}", "Tenant": "retiring"},
			{"Operation": "my-account", "ResourceType": "", "Permission": "", "Route": "GET /api/v1/stego/my-account", "Tenant": "account"},
			{"Operation": "add-sign-in", "ResourceType": "", "Permission": "", "Route": "POST /api/v1/stego/my-account/sign-ins", "Tenant": "add-sign-in"},
			{"Operation": "detach-sign-in", "ResourceType": "", "Permission": "", "Route": "POST /api/v1/stego/my-account/sign-ins/{signInId}/detach", "Tenant": "detach-sign-in"},
		} {
			held := 0
			for _, e := range all {
				if maps.Equal(e, want) {
					held++
				}
			}
			if held != 1 {
				t.Errorf("the table holds the operation %v %d times, want once: %v", want, held, all)
			}
		}
	})
}

func TestTopLevelCreate(t *testing.T) {
	t.Run("ST-SUP-RC29-OC01-T03 The create of an entity with no parent is decided on the service-level resource", func(t *testing.T) {
		// create: create, a permission that only the service-level resource type declares, is accepted.
		ctx := documentContext(t)
		ctx.Entities[0].Permissions[types.OpCreate] = "create"
		found := false
		for _, e := range operationEntries(t, emitted(t, generate(t, ctx), "authz.go")) {
			if e["Collection"] == "documents" && e["Operation"] == "create" {
				found = true
				if e["ResourceType"] != "service" || e["Permission"] != "create" {
					t.Errorf("the create of documents is %v, want create on the resource type service", e)
				}
			}
		}
		if !found {
			t.Error("the table has no entry of the create of documents")
		}
		// edit, a permission of document that the service-level resource type lacks, is refused for the create.
		ctx = documentContext(t)
		ctx.Entities[0].Permissions[types.OpCreate] = "edit"
		refused(t, ctx, "Document", "create", `"edit"`, "service")
		// With no tenant provisioning there is no service-level resource, so only a public create is accepted.
		ctx = documentContext(t)
		ctx.Tenancy.Provisioning = nil
		refused(t, ctx, "Document", "create", "tenancy.provisioning")
		// A create under a parent is looked up on the entity's own resource type.
		ctx = documentContext(t)
		ctx.Entities[0].Permissions[types.OpCreate] = "edit"
		ctx.Entities[0].Fields = append(ctx.Entities[0].Fields, types.Field{Name: "project_id", Type: types.FieldTypeRef, To: "Project"})
		ctx.Entities[0].References = map[string]types.Reference{"project_id": {Relation: "project", Permission: "edit"}}
		ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(documentSchema, "relation viewer: user\n", "relation viewer: user\n\trelation project: project\n", 1))}
		ctx.Collections[0].Scope = map[string]string{"project_id": "Project"}
		for _, e := range operationEntries(t, emitted(t, generate(t, ctx), "authz.go")) {
			if e["Collection"] == "documents" && e["Operation"] == "create" && (e["ResourceType"] != "document" || e["Permission"] != "edit") {
				t.Errorf("the create of documents under a project is %v, want edit on the resource type document", e)
			}
		}
	})
}

func TestTopLevelCreatePermission(t *testing.T) {
	t.Run("ST-SUP-RC29-OC01-T05 A top-level create that names the provision or retire permission is refused at checking", func(t *testing.T) {
		for _, permission := range []string{"provision", "retire"} {
			ctx := documentContext(t)
			ctx.Entities[0].Permissions[types.OpCreate] = permission
			refused(t, ctx, "Document", `"`+permission+`"`, "tenancy.provisioning."+permission, "permission of its own")
		}
		// The rule follows the declared names, not the words provision and retire.
		ctx := documentContext(t)
		ctx.Tenancy.Provisioning = &types.TenantProvisioning{ResourceType: "service", Provision: "create", Retire: "retire"}
		ctx.Entities[0].Permissions[types.OpCreate] = "create"
		refused(t, ctx, "Document", `"create"`, "tenancy.provisioning.provision")
		ctx = documentContext(t)
		ctx.Tenancy.Provisioning = &types.TenantProvisioning{ResourceType: "service", Provision: "provision", Retire: "create"}
		ctx.Entities[0].Permissions[types.OpCreate] = "create"
		refused(t, ctx, "Document", `"create"`, "tenancy.provisioning.retire")
	})
}

func TestChecking(t *testing.T) {
	t.Run("ST-SUP-RC29-OC13-T01 An undeclared resource type, permission, relation or caveat parameter is refused at checking", func(t *testing.T) {
		for _, c := range []struct {
			name   string
			change func(*gen.Context)
			names  []string
		}{
			{"resource type folder", func(ctx *gen.Context) { ctx.Entities[0].ResourceType = "folder" }, []string{"folder", "Document"}},
			{"permission share", func(ctx *gen.Context) { ctx.Entities[0].Permissions[types.OpRead] = "share" }, []string{"share", "Document"}},
			{"relationship editor", func(ctx *gen.Context) { ctx.Entities[0].Relationships[0].Relation = "editor" }, []string{"editor", "Document"}},
			{"context field request.ip", func(ctx *gen.Context) { ctx.Entities[0].ContextFields = []string{"request.ip"} }, []string{"ip", "Document"}},
		} {
			t.Run(c.name, func(t *testing.T) {
				ctx := documentContext(t)
				c.change(&ctx)
				refused(t, ctx, c.names...)
			})
		}
	})

	t.Run("ST-SUP-RC29-OC11-T02 A declared relation the schema lacks is refused at generation", func(t *testing.T) {
		ctx := documentContext(t)
		ctx.SlotBindings = []types.SlotDeclaration{{Collection: "documents", Slot: "after_create", Chain: []string{"relate"},
			SlotAuthorization: types.SlotAuthorization{RelationshipsWritten: []string{"document#editor"}}}}
		refused(t, ctx, "slots[0]", "document#editor")
	})
}

// userManagementContext is the declaration of examples/user-management with authorization bound: pooled tenancy,
// a schema with the resource types organization and member, and each collection's entity protected. Its
// collections and their operations are those of the example.
func userManagementContext(t *testing.T) gen.Context {
	t.Helper()
	schema := `definition user {}

// The operators who resolve a parked outbox message (ST-SUP-RC29-OC20).
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition organization {
	relation admin: user
	relation member: user
	permission view = admin + member
	permission manage = admin
}

definition member {
	relation self: user
	relation org: organization
	relation org_admin: user
	permission view = self + org_admin
	permission manage = org_admin
}

definition setting {
	relation org_admin: user
	permission view = org_admin
	permission manage = org_admin
}

definition audit_event {
	relation reader: user
	permission view = reader
	permission write = reader
}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
	permission manage = operator
	permission write = operator
}
`
	all := map[types.Operation]string{}
	for _, op := range []types.Operation{types.OpCreate, types.OpRead, types.OpUpdate, types.OpDelete, types.OpList, types.OpUpsert, types.OpPatch} {
		all[op] = "manage"
	}
	all[types.OpRead], all[types.OpList] = "view", "view"
	audit := map[types.Operation]string{types.OpCreate: "write", types.OpList: "view"}
	return gen.Context{
		ModuleName:      "example.com/user-management",
		OutputNamespace: "internal/authz",
		ServiceName:     "user-management",
		ComponentConfig: componentConfig(t),
		Tenancy:         &gen.Tenancy{Key: "tenant_id", Provisioning: provisioning()},
		Authorization:   &types.Authorization{Provider: "spicedb", SchemaPath: "authz/schema.zed", SubjectFromIdentity: "user"},
		Inputs:          map[string][]byte{"authz/schema.zed": []byte(schema)},
		Entities: []types.Entity{
			{Name: "Organization", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "organization", Permissions: all,
					Relationships: []types.Relationship{{Relation: "admin", SubjectSource: types.SubjectSourceCaller, SubjectType: "user"}}}},
			{Name: "User", Fields: []types.Field{{Name: "email", Type: types.FieldTypeString}, {Name: "org_id", Type: types.FieldTypeRef, To: "Organization"}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "member", Permissions: all,
					Relationships: []types.Relationship{{Relation: "self", SubjectSource: types.SubjectSourceCaller, SubjectType: "user"}},
					// The reference to the organization is a relation that the runtime writes (ST-DECL-INV85).
					References: map[string]types.Reference{"org_id": {Relation: "org", Permission: "manage"}}}},
			{Name: "OrgSetting", Fields: []types.Field{{Name: "key", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "setting", Permissions: all}},
			{Name: "AuditEvent", Fields: []types.Field{{Name: "action", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "audit_event", Permissions: audit}},
		},
		Collections: []types.Collection{
			{Name: "organizations", Entity: "Organization", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpDelete, types.OpList}},
			{Name: "org-users", Entity: "User", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpUpdate, types.OpDelete, types.OpList, types.OpPatch}},
			{Name: "all-users", Entity: "User", Operations: []types.Operation{types.OpList}},
			{Name: "org-settings", Entity: "OrgSetting", Operations: []types.Operation{types.OpList, types.OpUpsert}},
			{Name: "user-audit-events", Entity: "AuditEvent", Operations: []types.Operation{types.OpCreate, types.OpList}},
			{Name: "org-audit-events", Entity: "AuditEvent", Operations: []types.Operation{types.OpCreate, types.OpList}},
		},
	}
}

// resourceIDScan reads the emitted Go for the resources it builds: the calls of the runtime's NewResource and
// ResourceID, and each place that formats a resource ID itself, which is a composite literal of
// stegoauthz.Resource, a call of fmt or strings that builds text, or a string concatenation.
func resourceIDScan(t *testing.T, source string) (built int, formatted []string) {
	t.Helper()
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "authz.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	selector := func(e ast.Expr) (string, string) {
		if sel, ok := e.(*ast.SelectorExpr); ok {
			if x, ok := sel.X.(*ast.Ident); ok {
				return x.Name, sel.Sel.Name
			}
		}
		return "", ""
	}
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name == "Migration" || fn.Name.Name == "WriteSchema" {
			// Migration builds SQL text and WriteSchema an error text, not resource IDs.
			continue
		}
		ast.Inspect(fn, func(n ast.Node) bool {
			switch n := n.(type) {
			case *ast.CallExpr:
				pkg, name := selector(n.Fun)
				switch {
				case pkg == "stegoauthz" && (name == "NewResource" || name == "ResourceID"):
					built++
				case pkg == "fmt" || pkg == "strings" || pkg == "strconv" || pkg == "base64":
					formatted = append(formatted, fset.Position(n.Pos()).String()+" "+pkg+"."+name)
				}
			case *ast.CompositeLit:
				if pkg, name := selector(n.Type); pkg == "stegoauthz" && name == "Resource" {
					formatted = append(formatted, fset.Position(n.Pos()).String()+" stegoauthz.Resource literal")
				}
			case *ast.BinaryExpr:
				if n.Op == token.ADD {
					formatted = append(formatted, fset.Position(n.Pos()).String()+" a string concatenation")
				}
			}
			return true
		})
	}
	return built, formatted
}

func TestResourceIDs(t *testing.T) {
	t.Run("ST-SUP-RC29-OC22-T01 Generated code takes resource IDs from the runtime", func(t *testing.T) {
		ctx := userManagementContext(t)
		source := emitted(t, generate(t, ctx), "authz.go")
		built, formatted := resourceIDScan(t, source)
		if len(formatted) > 0 {
			t.Errorf("the emitted code formats resource IDs itself: %v", formatted)
		}
		if built != len(ctx.Entities) {
			t.Errorf("the emitted code builds %d resources through the runtime, want one for each of the %d protected entities", built, len(ctx.Entities))
		}
		// The scan can fail: a resource formatted in place is found.
		planted := strings.Replace(source, "return stegoauthz.NewResource(t, \"organization\", key)",
			"return stegoauthz.Resource{Type: \"organization\", ID: t.ID() + \"/\" + key}, nil", 1)
		if planted == source {
			t.Fatal("the emitted code has no resource function for organization")
		}
		if _, formatted := resourceIDScan(t, planted); len(formatted) == 0 {
			t.Error("the scan does not find a resource ID formatted in place")
		}
	})
}

func TestMigration(t *testing.T) {
	t.Run("ST-SUP-RC29-OC06-T04 The emitted wiring is the golden wiring, and its migration grants the worker role only authz_token", func(t *testing.T) {
		files := generate(t, documentContext(t))
		for _, name := range []string{"authz.go", "schema.zed"} {
			got := emitted(t, files, name)
			golden := filepath.Join("testdata", "golden", name+".golden")
			if *update {
				if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(want) {
				t.Errorf("internal/authz/%s differs from %s; run go test -update after a deliberate change", name, golden)
			}
		}
		source := emitted(t, files, "authz.go")
		for _, table := range []string{"documents", "projects"} {
			grant := `GRANT SELECT (tenant_id, id), UPDATE (authz_token) ON public.\"` + table + `\" TO`
			if strings.Count(source, grant) != 1 {
				t.Errorf("the migration does not grant the worker role UPDATE on authz_token of %s once", table)
			}
		}
		if strings.Contains(source, "notes") {
			t.Error("the migration names the unprotected table notes")
		}
		schema := emitted(t, files, "schema.zed")
		if strings.Count(schema, "definition stego_floor {") != 1 || !strings.HasPrefix(schema, documentSchema) {
			t.Errorf("schema.zed is not the declared schema with one floor marker definition:\n%s", schema)
		}
	})
}

func TestServiceMark(t *testing.T) {
	t.Run("ST-SUP-RC29-OC23-T03 The emitted schema holds one empty definition that names the service by its ID, which is no resource type, and two IDs never give one definition", func(t *testing.T) {
		// The runtime test ST-SUP-RP14-LC21-T05 writes the same forms to a real SpiceDB and reads the IDs back.
		long := "a" + strings.Repeat("b-", 30) + "c9"
		for name, form := range map[string]string{"a": "x_a", "ab": "sab", "a-b": "sa_b", "a--b": "sa__b", "x-a": "sx_a",
			long: "s" + strings.ReplaceAll(long, "-", "_"), strings.Repeat("z", 63): "s" + strings.Repeat("z", 63)} {
			mark, err := types.ServiceMark(name)
			if err != nil || mark != "stego_service/"+form {
				t.Errorf("the service %s gives the mark %q (%v), want stego_service/%s", name, mark, err, form)
			}
			if _, err := declaration.CompileAuthzSchema("schema.zed", []byte(MarkDefinition(mark))); err != nil {
				t.Errorf("the definition of the service %s does not compile: %v", name, err)
			}
		}
		// Every name of at most five characters of an alphabet with the letters of the two forms, a digit and a hyphen.
		marks, names := map[string]string{}, []string{""}
		for range 5 {
			var next []string
			for _, name := range names {
				for _, c := range "asx0-" {
					next = append(next, name+string(c))
				}
			}
			names = next
			for _, name := range names {
				mark, err := types.ServiceMark(name)
				if err != nil {
					continue // The text is no ID of a service.
				}
				if other, taken := marks[mark]; taken {
					t.Fatalf("the services %s and %s give one mark %s", name, other, mark)
				}
				marks[mark] = name
			}
		}
		if len(marks) < 1000 {
			t.Fatalf("only %d names were compared", len(marks))
		}
		for _, name := range []string{"", "a_b", "A", "1a", "a-", "-a", "a.b", "a\n", strings.Repeat("a", 64)} {
			if mark, err := types.ServiceMark(name); err == nil {
				t.Errorf("the name %q, which is no service name, gives the mark %s", name, mark)
			}
		}
		ctx := documentContext(t)
		ctx.ServiceName = "back-office"
		files := generate(t, ctx)
		source, schema := emitted(t, files, "authz.go"), emitted(t, files, "schema.zed")
		if strings.Count(schema, "definition stego_service/") != 1 || !strings.Contains(schema, "\ndefinition stego_service/sback_office {}\n") ||
			!strings.Contains(source, "const ServiceMark = \"stego_service/sback_office\"\n") {
			t.Errorf("the emitted schema does not hold one definition that names the service:\n%s", schema)
		}
		for _, line := range strings.Split(source, "\n") {
			if (strings.HasPrefix(line, "var Definitions = ") || strings.HasPrefix(line, "var Relations = ")) && strings.Contains(line, "stego_service") {
				t.Errorf("the mark of the service is taken for a type: %s", line)
			}
		}
		ctx.ServiceName = "back_office"
		refused(t, ctx, "back_office")
	})
	t.Run("ST-SUP-RP14-LC21-T07 A service with a new name and the same ID emits the same schema and the same package, byte for byte", func(t *testing.T) {
		// emit gives what the generator emits for the service of a declaration, as the compiler reads it.
		emit := func(text string) (schema, source string) {
			var service types.ServiceDeclaration
			if err := yaml.Unmarshal([]byte(text), &service); err != nil || len(service.IdentityFaults) != 0 {
				t.Fatalf("the declaration is not read: %v %v", err, service.IdentityFaults)
			}
			ctx := documentContext(t)
			ctx.ServiceName = service.Name
			files := generate(t, ctx)
			return emitted(t, files, "schema.zed"), emitted(t, files, "authz.go")
		}
		schema, source := emit("kind: service\nname: back-office\n")
		if !strings.Contains(schema, "\ndefinition stego_service/sback_office {}\n") {
			t.Fatalf("the emitted schema does not name the service:\n%s", schema)
		}
		for _, name := range []string{"store", "documents"} {
			again, sourceAgain := emit("kind: service\nname: " + name + "\nid: back-office\n")
			if again != schema {
				t.Errorf("with the new name %s the emitted schema is\n%s\nwant\n%s", name, again, schema)
			}
			if sourceAgain != source {
				t.Errorf("the new name %s changes the emitted package", name)
			}
		}
	})
}

func TestMigrationNoProtectedTable(t *testing.T) {
	t.Run("ST-SUP-RC29-OC06-T09 A service with no protected table gets the runtime's migration text alone, with no unused name or import", func(t *testing.T) {
		// Found by core builder 14 (walkthrough 7, N1): a consumer service whose one entity has no resource type got
		// the variable worker and the import strings, which it does not use, so its code did not compile.
		ctx := documentContext(t)
		ctx.Entities = ctx.Entities[2:]
		ctx.Collections = nil
		source := emitted(t, generate(t, ctx), "authz.go")
		file, err := parser.ParseFile(token.NewFileSet(), "authz.go", source, parser.ImportsOnly)
		if err != nil {
			t.Fatal(err)
		}
		for _, spec := range file.Imports {
			if spec.Path.Value == `"strings"` && !strings.Contains(source, "strings.") {
				t.Error("authz.go imports strings and does not use it")
			}
		}
		if strings.Contains(source, "worker := ") || strings.Contains(source, "GRANT SELECT (tenant_id, id)") ||
			!strings.Contains(source, "\treturn text, nil\n}") {
			t.Errorf("the migration of a service with no protected table is not the runtime's text alone:\n%s", source)
		}
	})
}

func TestTokenStatements(t *testing.T) {
	t.Run("ST-SUP-RC29-OC06-T07 The migration quotes the table name as an identifier, and as a string literal in the regclass name", func(t *testing.T) {
		// Review of PR #292, L1: the name was put raw into a quoted identifier and a string literal.
		column, grant, err := tokenStatements(`a"b'c`)
		if err != nil {
			t.Fatal(err)
		}
		want := `DO $authz$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute WHERE attrelid = 'public."a""b''c"'::regclass AND attname = 'authz_token' AND NOT attisdropped) THEN ALTER TABLE public."a""b'c" ADD COLUMN IF NOT EXISTS authz_token text NOT NULL DEFAULT '' CHECK (octet_length(authz_token) <= 4096); END IF; END $authz$;` + "\n"
		if column != want {
			t.Errorf("the statement of the column is\n%s\nwant\n%s", column, want)
		}
		if want := `GRANT SELECT (tenant_id, id), UPDATE (authz_token) ON public."a""b'c" TO `; grant != want {
			t.Errorf("the grant is %q, want %q", grant, want)
		}
		// A plain name gives the text of the golden wiring.
		if column, _, _ := tokenStatements("documents"); !strings.Contains(column, `attrelid = 'public."documents"'::regclass`) || !strings.Contains(column, `ALTER TABLE public."documents" ADD`) {
			t.Errorf("the statement of a plain name is %s", column)
		}
	})
	t.Run("ST-SUP-RC29-OC06-T08 The migration refuses a table name that holds a dollar sign", func(t *testing.T) {
		// Review of PR #306, info: a name that holds $authz$ would end the dollar quote of the column statement.
		for _, table := range []string{"a$authz$b", "$authz$", "a$"} {
			column, grant, err := tokenStatements(table)
			if err == nil || !strings.Contains(err.Error(), table) || column != "" || grant != "" {
				t.Errorf("tokenStatements(%q) gives %q, %q, %v; want a refusal that names the table and no statement", table, column, grant, err)
			}
		}
	})
}

func TestTenancy(t *testing.T) {
	t.Run("ST-SUP-RC29-OC06-T05 A service without pooled tenancy on tenant_id is refused", func(t *testing.T) {
		ctx := documentContext(t)
		ctx.Tenancy = nil
		refused(t, ctx, "pooled", "tenant-qualified")
		ctx.Tenancy = &gen.Tenancy{Key: "org_id"}
		refused(t, ctx, "org_id", "tenant_id")
	})
}

// startSpiceDB gives the gRPC endpoint of the local SpiceDB serve-testing container of localtest
// (ST-STD-LOCAL-R04), which keeps one in-memory datastore for each preshared key. localtest runs it without privilege
// and with limits, and removes it when the test ends. STEGO_TEST_SPICEDB_ENDPOINT names a running server in its
// place. When neither podman nor docker is on PATH, localtest fails the test: a missing result is not a pass; only
// STEGO_TEST_NO_CONTAINERS=1 makes it skip.
func startSpiceDB(t *testing.T) string {
	t.Helper()
	if endpoint := os.Getenv("STEGO_TEST_SPICEDB_ENDPOINT"); endpoint != "" {
		return endpoint
	}
	if os.Getenv("STEGO_TEST_NO_CONTAINERS") == "1" {
		_, podman := exec.LookPath("podman")
		_, docker := exec.LookPath("docker")
		if podman != nil && docker != nil {
			t.Skip("neither podman nor docker is on PATH, and STEGO_TEST_NO_CONTAINERS=1: these tests need a local SpiceDB container")
		}
	}
	return localtest.SpiceDB(t, "serve-testing")
}

// The tests of the generated module. They are copied into the generated package and run there with the pinned Go
// SDK against the runtime module of this repository.
var (
	//go:embed testdata/relay_test.go
	relayTests string
)

// service is a generated service module in a temporary folder, which builds against the runtime module of this
// repository.
type service struct {
	t   *testing.T
	dir string
}

// generateService generates ctx into a new module, with the tests of the generated module in its package.
func generateService(t *testing.T, ctx gen.Context) *service {
	t.Helper()
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	s := &service{t: t, dir: t.TempDir()}
	s.write("go.mod", "module "+ctx.ModuleName+"\n\ngo 1.26.12\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.0.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => "+runtimeDir+"\n")
	sum, err := os.ReadFile(filepath.Join(runtimeDir, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	s.write("go.sum", string(sum))
	for _, f := range generate(t, ctx) {
		s.write(f.Path, string(f.Bytes()))
	}
	for name, text := range map[string]string{"relay_test.go": relayTests} {
		s.write(filepath.Join(ctx.OutputNamespace, name), text)
	}
	return s
}

func (s *service) write(name, content string) {
	s.t.Helper()
	full := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// runCheck runs the test of the generated module whose subtest name starts with id, and fails when it fails, or when
// that subtest did not pass: a missing result is not a pass, and a skip is not a pass.
func runCheck(t *testing.T, run func(string) ([]byte, error), id string) {
	t.Helper()
	pattern := "^Test[A-Za-z]+$/^" + id + "(_|$)"
	out, err := run(pattern)
	if err != nil {
		t.Fatalf("go test -run %s: %v\n%s", pattern, err, out)
	}
	text := string(out)
	passed := ownPass(text, `Test[A-Za-z]+`, id)
	if !passed {
		t.Fatalf("the generated test %s did not pass\n%s", id, out)
	}
	t.Log(text)
}

// TestGeneratedAuthzWiring builds the generated authorization wiring against the runtime module and runs the
// tests of the generated module, against the PostgreSQL server that STEGO_TEST_POSTGRES_DSN names, a superuser
// URL, and a local SpiceDB container. The module is generated with the alert bound 1s and the watch interval
// 100ms, so the watch test does not wait for the 5s default.
func TestGeneratedAuthzWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated module")
	}
	ctx := documentContext(t)
	ctx.ComponentConfig["alert_bound"] = "1s"
	ctx.ComponentConfig["watch_interval"] = "100ms"
	s := generateService(t, ctx)
	services := append(localtest.PostgresEnv(t), "STEGO_TEST_SPICEDB_ENDPOINT="+startSpiceDB(t))
	run := localtest.GeneratedChecks(t, s.dir, "internal/authz", "180s", services)
	for _, id := range []string{
		"ST-SUP-RC29-OC05-T04",
		"ST-SUP-RC29-OC06-T01", "ST-SUP-RC29-OC06-T02", "ST-SUP-RC29-OC06-T03", "ST-SUP-RC29-OC06-T06",
		"ST-SUP-RC29-OC07-T01", "ST-SUP-RC29-OC07-T02", "ST-SUP-RC29-OC07-T03", "ST-SUP-RC29-OC07-T04",
		"ST-SUP-RC29-OC07-T05", "ST-SUP-RC29-OC07-T06", "ST-SUP-RC29-OC23-T01",
	} {
		t.Run(id, func(t *testing.T) {
			runCheck(t, run, id)
		})
	}
}

// ownPass tells whether output, the text of go test -v, holds the pass line of the subtest of id itself, directly
// under a test whose name matches parent, a regular expression. A subtest one level down has the same name prefix,
// but go test indents its line four more spaces, so its pass never counts as the pass of its parent
// (ST-STD-CODE-R07).
func ownPass(output, parent, id string) bool {
	return regexp.MustCompile(`(?m)^    --- PASS: ` + parent + `/` + regexp.QuoteMeta(id) + `_`).MatchString(output)
}

func TestOwnPass(t *testing.T) {
	t.Run("ST-STD-CODE-R07-T03 In the spicedbauthz wrapper, a pass of a subtest under the subtest of a record is not its pass", func(t *testing.T) {
		output := "=== RUN   TestAuthz/ST-X-T01_a\n        --- PASS: TestAuthz/ST-X-T01_a/child (0.00s)\n    --- FAIL: TestAuthz/ST-X-T01_a (0.00s)\n" +
			"    --- PASS: TestAuthz/ST-X-T02_b (0.00s)\n        --- FAIL: TestAuthz/ST-X-T02_b/child (0.00s)\n    --- PASS: TestAuthz/ST-X-T03_c/d (0.00s)\n"
		if ownPass(output, "Test[A-Za-z]+", "ST-X-T01") {
			t.Fatal("a failed subtest counts as passed because a subtest under it passed")
		}
		if !ownPass(output, "Test[A-Za-z]+", "ST-X-T02") || !ownPass(output, "Test[A-Za-z]+", "ST-X-T03") {
			t.Fatal("a passed subtest, also one whose title holds a slash, does not count as passed")
		}
	})
}

func TestAlertSettings(t *testing.T) {
	t.Run("ST-SUP-RC29-OC24-T01 The generator refuses an alert bound above 10m and a watch interval below 100ms or above the alert bound", func(t *testing.T) {
		with := func(bound, interval string) gen.Context {
			ctx := documentContext(t)
			config := map[string]any{}
			for k, v := range ctx.ComponentConfig {
				config[k] = v
			}
			config["alert_bound"], config["watch_interval"] = bound, interval
			ctx.ComponentConfig = config
			return ctx
		}
		for _, c := range [][2]string{{"5s", "1s"}, {"10m", "100ms"}, {"10m", "10m"}, {"1s", "1s"}} {
			if _, _, err := new(Generator).Generate(with(c[0], c[1])); err != nil {
				t.Errorf("alert_bound %s and watch_interval %s: refused: %v", c[0], c[1], err)
			}
		}
		for _, bound := range []string{"10m0.001s", "11m", "87600h"} {
			refused(t, with(bound, "1s"), "alert_bound", "more than 10m")
		}
		for _, c := range [][2]string{{"5s", "99ms"}, {"5s", "1ms"}, {"5s", "6s"}, {"10m", "1h"}} {
			refused(t, with(c[0], c[1]), "watch_interval", "100ms", "alert_bound")
		}
	})
}

func TestWaitSettings(t *testing.T) {
	t.Run("ST-SUP-RC29-OC19-T04 The generator refuses a wait cap that is not above zero or is above the write timeout of the server", func(t *testing.T) {
		with := func(cap string) gen.Context {
			ctx := documentContext(t)
			config := map[string]any{}
			for k, v := range ctx.ComponentConfig {
				config[k] = v
			}
			config["wait_cap"] = cap
			ctx.ComponentConfig = config
			return ctx
		}
		for _, cap := range []string{"1s", "10s", "25s"} {
			if !strings.Contains(emitted(t, generate(t, with(cap)), "authz.go"), "wait_cap: "+cap) {
				t.Errorf("the wait cap %s is not in the emitted settings", cap)
			}
		}
		for _, cap := range []string{"25.001s", "30s", "31s", "87600h", "2562047h"} {
			refused(t, with(cap), "wait_cap", "more than 25s", "write timeout")
		}
		for _, cap := range []string{"0s", "-1s", "ten"} {
			refused(t, with(cap), "wait_cap", "not a positive duration")
		}
	})
}
