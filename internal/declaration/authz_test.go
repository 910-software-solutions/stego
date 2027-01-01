package declaration

import (
	"os"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// td03Files reads ST-DECL-TD03: the declaration and its fixture schema.
func td03Files(t *testing.T) (string, string) {
	t.Helper()
	service, err := os.ReadFile("testdata/td03/service.yaml")
	if err != nil {
		t.Fatal(err)
	}
	schema, err := os.ReadFile("testdata/td03/authz/schema.zed")
	if err != nil {
		t.Fatal(err)
	}
	return string(service), string(schema)
}

// change replaces the first match of old in text, which must hold it.
func change(t *testing.T, text, old, new string) string {
	t.Helper()
	if !strings.Contains(text, old) {
		t.Fatalf("the fixture does not hold %q", old)
	}
	return strings.Replace(text, old, new, 1)
}

// readTD03 reads a declaration as a value; the declaration must hold no undeclared field.
func readTD03(t *testing.T, service string) *types.ServiceDeclaration {
	t.Helper()
	decl, undeclared, err := parser.ReadServiceDeclaration([]byte(service), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	return decl
}

// checkTD03 runs checking in process on the declaration and the schema: the declaration's own checks and the
// authorization checks, with the schema at authz/schema.zed of the project folder.
func checkTD03(t *testing.T, service, schema string) []ValidationError {
	t.Helper()
	decl := readTD03(t, service)
	project := fstest.MapFS{"authz/schema.zed": {Data: []byte(schema)}}
	faults := Validate(decl).All()
	return append(faults, CheckAuthorization(decl, project)...)
}

// compileTD03 compiles the schema, which must compile.
func compileTD03(t *testing.T, schema string) *AuthzSchema {
	t.Helper()
	compiled, err := CompileAuthzSchema("authz/schema.zed", []byte(schema))
	if err != nil {
		t.Fatalf("the fixture schema does not compile: %v", err)
	}
	return compiled
}

// compileUnbounded compiles a fixture schema with no shape bound (ST-DECL-INV88), for the tests that show that the
// checks after the compiler stay linear on a schema far beyond the bounds.
func compileUnbounded(t *testing.T, schema string) *AuthzSchema {
	t.Helper()
	compiled, err := compileSchema("authz/schema.zed", []byte(schema))
	if err != nil {
		t.Fatalf("the fixture schema does not compile: %v", err)
	}
	return compiled
}

// expectOneFault expects exactly one fault of the rule, and that it names each text in its found value, path or
// message.
func expectOneFault(t *testing.T, faults []ValidationError, rule string, texts ...string) ValidationError {
	t.Helper()
	var matched []ValidationError
	for _, fault := range faults {
		if fault.Rule == rule {
			matched = append(matched, fault)
		}
	}
	if len(matched) != 1 {
		t.Fatalf("want one fault of %s, got %+v", rule, faults)
	}
	whole := matched[0].Found + " " + matched[0].Path + " " + matched[0].Message
	for _, text := range texts {
		if !strings.Contains(whole, text) {
			t.Errorf("the fault does not name %q: %+v", text, matched[0])
		}
	}
	return matched[0]
}

func expectAccepted(t *testing.T, faults []ValidationError) {
	t.Helper()
	if len(faults) != 0 {
		t.Fatalf("want no fault, got %+v", faults)
	}
}

// withBinding adds a slot binding to the declaration.
func withBinding(service, binding string) string {
	return service + "slots:\n" + binding
}

func TestSchemaNames(t *testing.T) {
	service, schema := td03Files(t)
	t.Run("ST-DECL-INV22-T A schema that does not compile, and a name the schema lacks, are refused", func(t *testing.T) {
		t.Run("syntax error on line 4", func(t *testing.T) {
			broken := change(t, schema, "\trelation viewer: user\n}", "\trelation viewer user\n}")
			fault := expectOneFault(t, checkTD03(t, service, broken), "schema-compile", "authz/schema.zed")
			if fault.Found != "authz/schema.zed:4" || !strings.Contains(fault.Message, "line 4") {
				t.Errorf("the schema fault does not name line 4: %+v", fault)
			}
		})
		cases := []struct{ name, old, new, found, kind, path string }{
			{"resource type archive", "resource_type: document", "resource_type: archive", "archive", "resource type", "entities[0].resource_type"},
			{"permission destroy", "delete: edit", "delete: destroy", "destroy", "permission", "entities[0].permissions.delete"},
			{"relation approver", "{relation: owner,", "{relation: approver,", "approver", "relation", "entities[0].relationships[0].relation"},
			{"context field request.region", "    relationships:\n", "    context_fields: [request.region]\n    relationships:\n", "request.region", "caveat parameter", "entities[0].context_fields[0]"},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				fault := expectOneFault(t, checkTD03(t, change(t, service, c.old, c.new), schema), "schema-names", c.found, c.kind)
				if fault.Found != c.found || fault.Path != c.path {
					t.Errorf("want the fault at %s naming %s, got %+v", c.path, c.found, fault)
				}
			})
		}
		t.Run("TD03 unchanged", func(t *testing.T) {
			expectAccepted(t, checkTD03(t, service, schema))
		})
	})

	t.Run("ST-DECL-SP05-T A resource type, permission, relation or caveat parameter the compiled schema lacks each satisfy it", func(t *testing.T) {
		compiled := compileTD03(t, schema)
		binding := "  - {collection: todos, slot: after_create, chain: [relate], relationships_written: [document#approver]}\n"
		satisfying := map[string]string{
			"resource type archive":        change(t, service, "resource_type: document", "resource_type: archive"),
			"permission destroy":           change(t, service, "delete: edit", "delete: destroy"),
			"binding names approver":       withBinding(service, binding),
			"context field request.region": change(t, service, "    relationships:\n", "    context_fields: [request.region]\n    relationships:\n"),
		}
		for name, changed := range satisfying {
			if !SchemaLacksName(readTD03(t, changed), compiled) {
				t.Errorf("%s does not satisfy the predicate", name)
			}
		}
		if SchemaLacksName(readTD03(t, service), compiled) {
			t.Error("TD03 unchanged satisfies the predicate")
		}
	})
}

func TestIdentitySubject(t *testing.T) {
	service, schema := td03Files(t)
	t.Run("ST-DECL-INV24-T The subject type service_account for a request's identity is refused", func(t *testing.T) {
		changed := change(t, service, "subject_from_identity: user", "subject_from_identity: service_account")
		fault := expectOneFault(t, checkTD03(t, changed, schema), "no-bypass", "service_account")
		if fault.Path != "authorization.subject_from_identity" {
			t.Errorf("want the fault at authorization.subject_from_identity, got %+v", fault)
		}
		expectAccepted(t, checkTD03(t, service, schema))
	})
}

func TestWrittenRelations(t *testing.T) {
	service, schema := td03Files(t)
	binding := func(written string) string {
		return withBinding(service, "  - {collection: todos, slot: after_create, chain: [relate], relationships_written: ["+written+"]}\n")
	}
	t.Run("ST-DECL-INV23-T A slot binding that may write a relation the schema lacks, or one of a type no entity uses, is refused", func(t *testing.T) {
		t.Run("document#viewer", func(t *testing.T) {
			expectAccepted(t, checkTD03(t, binding("document#viewer"), schema))
		})
		for _, c := range []struct{ written, reason string }{
			{"document#approver", "lacks the relation approver"},
			{"folder#viewer", "the resource type of no entity"},
		} {
			t.Run(c.written, func(t *testing.T) {
				fault := expectOneFault(t, checkTD03(t, binding(c.written), schema), "written-relations", c.written, "todos", "after_create", c.reason)
				if fault.Path != "slots[0].relationships_written[0]" {
					t.Errorf("the fault is not at the binding's relation: %+v", fault)
				}
			})
		}
	})

	t.Run("ST-DECL-SP06-T A written relation the schema lacks, or of a type no entity declares, satisfies it", func(t *testing.T) {
		compiled := compileTD03(t, schema)
		for written, want := range map[string]bool{"document#approver": true, "folder#viewer": true, "document#viewer": false} {
			if got := SlotRelationUnknown(readTD03(t, binding(written)), compiled); got != want {
				t.Errorf("%s: the predicate gives %v, want %v", written, got, want)
			}
		}
	})
}

// td03Permissions are the public reason and the permissions of Todo in ST-DECL-TD03, and td03Relationships its
// relationships: the runtime data path form, a public create and an owner that the caller is (ST-SUP-Q118).
const (
	td03Permissions   = "    public_reasons: {create: a new todo has no resource to decide on before it exists}\n    permissions: {create: public, read: view, update: edit, delete: edit, list: view}\n"
	td03Relationships = "    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\n"
)

func TestAuthorizationCoverage(t *testing.T) {
	service, schema := td03Files(t)
	publicList := func(reason string) string {
		changed := change(t, service, "list: view}", "list: public}")
		if reason != "" {
			changed = change(t, changed, "before it exists}\n", "before it exists, list: "+reason+"}\n")
		}
		return changed
	}
	// TD02 states no tenancy: a stated pooled tenancy needs authorization (ST-DECL-INV78).
	td02 := change(t, change(t, change(t, change(t, change(t, service,
		"tenancy:\n  kind: pooled\n  key: tenant_id\n  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}\n", ""),
		"authorization:\n  provider: spicedb\n  schema_path: authz/schema.zed\n  subject_from_identity: user\n", ""),
		"    resource_type: document\n", ""),
		td03Permissions, ""),
		td03Relationships, "")

	t.Run("ST-DECL-INV31-T With authorization bound, an entity with no resource type and an operation with no permission are refused, each named", func(t *testing.T) {
		coverage := func(t *testing.T, changed string) []ValidationError {
			t.Helper()
			var faults []ValidationError
			for _, fault := range checkTD03(t, changed, schema) {
				if fault.Rule == "authorization-coverage" {
					faults = append(faults, fault)
				}
			}
			return faults
		}
		t.Run("Todo with no resource type", func(t *testing.T) {
			noType := change(t, change(t, service, "    resource_type: document\n", ""), td03Relationships, "")
			expectOneFault(t, coverage(t, noType), "authorization-coverage", "Todo")
		})
		t.Run("Tag with no resource type", func(t *testing.T) {
			tag := change(t, service, "collections:\n", "  - name: Tag\n    fields:\n      - {name: label, type: string}\ncollections:\n") + "  tags:\n    entity: Tag\n    operations: [read]\n"
			fault := expectOneFault(t, coverage(t, tag), "authorization-coverage", "Tag")
			if strings.Contains(fault.Message, `"Todo"`) {
				t.Errorf("the fault names Todo, which has its resource type: %+v", fault)
			}
		})
		t.Run("no permission for list", func(t *testing.T) {
			expectOneFault(t, coverage(t, change(t, service, ", list: view}", "}")), "authorization-coverage", "todos", "list")
		})
		t.Run("no permission for update and delete", func(t *testing.T) {
			faults := coverage(t, change(t, service, "update: edit, delete: edit, ", ""))
			if len(faults) != 2 || !strings.Contains(faults[0].Found, "todos.update") || !strings.Contains(faults[1].Found, "todos.delete") {
				t.Fatalf("want two faults, todos with update and todos with delete, got %+v", faults)
			}
		})
		t.Run("list public with no reason", func(t *testing.T) {
			expectOneFault(t, coverage(t, publicList("")), "authorization-coverage", "todos", "list", "public", "no reason")
		})
		t.Run("list public with a reason", func(t *testing.T) {
			expectAccepted(t, checkTD03(t, publicList("the catalog is public by design"), schema))
		})
		t.Run("TD02", func(t *testing.T) {
			expectAccepted(t, checkTD03(t, td02, schema))
		})
	})

	t.Run("ST-DECL-SP18-T With authorization bound, an entity with no resource type or an operation with no permission satisfies it", func(t *testing.T) {
		for name, c := range map[string]struct {
			service string
			want    bool
		}{
			"Todo with no resource type":   {change(t, service, "    resource_type: document\n", ""), true},
			"no permission for list":       {change(t, service, ", list: view}", "}"), true},
			"list public with no reason":   {publicList(""), true},
			"list public with a reason":    {publicList("the catalog is public by design"), false},
			"TD03 unchanged":               {service, false},
			"TD02, no authorization bound": {td02, false},
		} {
			if got := operationUnprotected(readTD03(t, c.service)); got != c.want {
				t.Errorf("%s: the predicate gives %v, want %v", name, got, c.want)
			}
		}
	})
}

func TestAuthorizationTenancy(t *testing.T) {
	t.Run("ST-DECL-INV84-T A declaration that binds authorization with one tenant is refused, and one that omits tenancy is pooled", func(t *testing.T) {
		service, schema := td03Files(t)
		expectAccepted(t, checkTD03(t, service, schema))
		block := "tenancy:\n  kind: pooled\n  key: tenant_id\n  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}\n"
		omitted := change(t, service, block, "")
		expectAccepted(t, checkTD03(t, omitted, withDefaultProvisioning(t, schema)))
		if tenancy := readTD03(t, omitted).Tenancy; tenancy == nil || tenancy.Kind != "" && tenancy.Kind != "pooled" || tenancy.Key != "tenant_id" || tenancy.Provisioning == nil {
			t.Errorf("want the pooled tenancy with its key and its tenant provisioning, got %+v", tenancy)
		}
		single := change(t, service, block, "tenancy:\n  kind: single\n  reason: one customer per deployment\n")
		expectOneFault(t, checkTD03(t, single, schema), "authorization-tenancy", "tenancy.kind", "single", "pooled")
		// A declaration that binds no authorization needs no tenancy.
		unbound := withoutAuthorizationParts(t, omitted)
		for _, fault := range checkTD03(t, unbound, schema) {
			if fault.Rule == "authorization-tenancy" {
				t.Errorf("a declaration without authorization gets %+v", fault)
			}
		}
	})
}

// withDefaultProvisioning is the schema of ST-DECL-TD03 whose definition service has each name of the default tenant
// provisioning (ST-DECL-INV78).
func withDefaultProvisioning(t *testing.T, schema string) string {
	t.Helper()
	return change(t, schema, "\tpermission provision = operator\n", "\trelation opener: user | user:*\n\tpermission open_tenant = opener\n\tpermission provision = operator\n")
}

// withoutAuthorizationParts is a declaration of ST-DECL-TD03 with its authorization setting and the authorization
// parts of Todo left out.
func withoutAuthorizationParts(t *testing.T, service string) string {
	t.Helper()
	service = change(t, service, "authorization:\n  provider: spicedb\n  schema_path: authz/schema.zed\n  subject_from_identity: user\n", "")
	var kept []string
	skip := false
	for _, line := range strings.Split(service, "\n") {
		switch {
		case strings.HasPrefix(line, "    resource_type:"), strings.HasPrefix(line, "    permissions:"):
			continue
		case strings.HasPrefix(line, "    relationships:"):
			skip = true
			continue
		case skip && strings.HasPrefix(line, "      - "):
			continue
		}
		skip = false
		kept = append(kept, line)
	}
	return strings.Join(kept, "\n")
}

func TestOutboxDestination(t *testing.T) {
	const t01 = "ST-SUP-RC29-OC20-T01 A schema without the outbox resolve permission is refused"
	service, withDestination := td03Files(t)
	// The schema of TD03 defines outbox_destination at its end; schema is TD03 with no such type.
	const destination = "\n// The operators who resolve the parked messages of an outbox destination (ST-SUP-RC29-OC20).\ndefinition outbox_destination {\n\trelation operator: user\n\tpermission resolve = operator\n}\n"
	schema := change(t, withDestination, destination, "")
	durable := service + "mixins:\n  - durable-events\n"
	t.Run(t01+": outbox_destination with resolve is accepted, with no mixin and with durable-events", func(t *testing.T) {
		expectAccepted(t, checkTD03(t, service, withDestination))
		expectAccepted(t, checkTD03(t, durable, withDestination))
	})
	// The runtime wiring registers the parked-message routes, and the authz relay uses the outbox, also with no mixin
	// bound (security review of PR #425, M1).
	for _, c := range []struct {
		name, service, schema string
		texts                 []string
	}{
		{"no mixin and no outbox_destination type", service, schema, []string{"outbox_destination", "resolve", "authz/schema.zed"}},
		{"durable-events and no outbox_destination type", durable, schema, []string{"outbox_destination", "resolve"}},
		{"the alias event-publisher and no outbox_destination type", service + "mixins:\n  - event-publisher\n", schema, []string{"outbox_destination", "resolve"}},
		{"an outbox_destination with no resolve permission", service, schema + "\ndefinition outbox_destination {\n\trelation operator: user\n\tpermission view = operator\n}\n", []string{"outbox_destination", "resolve", "no permission"}},
		{"no mixin and a resolve that reaches user:*", service, schema + "\ndefinition outbox_destination {\n\trelation anyone: user:*\n\tpermission resolve = anyone\n}\n", []string{"outbox_destination", "resolve", "wildcard"}},
		{"durable-events and a resolve that reaches user:*", durable, schema + "\ndefinition outbox_destination {\n\trelation anyone: user:*\n\tpermission resolve = anyone\n}\n", []string{"outbox_destination", "resolve", "wildcard"}},
	} {
		t.Run(t01+": "+c.name, func(t *testing.T) {
			fault := expectOneFault(t, checkTD03(t, c.service, c.schema), "outbox-resolve", c.texts...)
			if fault.Path != "authorization.schema_path" {
				t.Errorf("want the fault at authorization.schema_path, got %+v", fault)
			}
		})
	}
	// An entity of the type could take the ID of a destination such as authz (security review of PR #425, L1).
	t.Run(t01+": an entity with the resource type outbox_destination is refused", func(t *testing.T) {
		text := change(t, service, "    resource_type: document\n", "    resource_type: outbox_destination\n")
		var reserved []ValidationError
		for _, fault := range checkTD03(t, text, withDestination) {
			if fault.Found == "outbox_destination" && strings.Contains(fault.Message, "reserved") {
				reserved = append(reserved, fault)
			}
		}
		if len(reserved) != 1 || !strings.HasSuffix(reserved[0].Path, ".resource_type") {
			t.Fatalf("want one fault that names outbox_destination as reserved, got %+v", reserved)
		}
	})
}

func TestDroppedEntitySchema(t *testing.T) {
	service, schema := td03Files(t)
	// The entity Folder of TD03 with the resource type folder, which a drop removes, and the drop with its step.
	dropped := func(resourceType string) string {
		text := change(t, service, "entities:\n", "entities:\n  - name: Folder\n    dropped_by: folder-drop\n    fields:\n      - {name: label, type: string}\n    resource_type: "+resourceType+
			"\n    public_reasons: {create: a folder has no resource to decide on}\n    permissions: {create: public, read: viewer, list: viewer}\n")
		return text + "schema_changes:\n  - {id: folder-drop, kind: drop, entity: Folder}\nschema_history:\n  - {change: folder-drop, phase: expand}\n"
	}
	t.Run("ST-SUP-RC29-OC25-T01 A dropped entity whose definition the schema keeps is accepted", func(t *testing.T) {
		expectAccepted(t, checkTD03(t, dropped("folder"), schema))
	})
	t.Run("ST-SUP-RC29-OC25-T01 A dropped entity whose definition the schema removes is refused", func(t *testing.T) {
		fault := expectOneFault(t, checkTD03(t, dropped("archive"), schema), "schema-names", "dropped entity Folder", "archive", "keep its definition")
		if fault.Path != "entities.Folder.resource_type" {
			t.Errorf("the fault is at %s, want entities.Folder.resource_type", fault.Path)
		}
	})
	t.Run("ST-SUP-RC29-OC25-T01 A live entity with the resource type of a dropped entity is refused", func(t *testing.T) {
		faults := checkTD03(t, dropped("document"), schema)
		found := false
		for _, fault := range faults {
			if fault.Path == "entities[0].resource_type" && strings.Contains(fault.Message, "of the dropped entity Folder") {
				found = true
			}
		}
		if !found {
			t.Errorf("no fault refuses Todo with the resource type of the dropped Folder: %+v", faults)
		}
	})
}

func TestSharedResourceType(t *testing.T) {
	service, schema := td03Files(t)
	// A second entity, Note, with the resource type of Todo or with one of its own.
	second := func(resourceType string) string {
		return change(t, service, "collections:\n", "  - name: Note\n    fields:\n      - {name: body, type: string}\n    resource_type: "+resourceType+
			"\n    public_reasons: {create: a new note has no resource to decide on before it exists}\n    permissions: {create: public, read: view, update: edit, delete: edit, list: view}\n"+
			"    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\ncollections:\n  notes:\n    entity: Note\n    operations: [create, read, list]\n")
	}
	t.Run("ST-DECL-INV107-T Two entities with one resource type are refused, as a row of one with the ID of a row of the other would share its SpiceDB object", func(t *testing.T) {
		// PRIORITY follow-up (2026-11-27): the SpiceDB object of a row is <resource type>:<tenant-qualified ID>, with
		// no part that names the entity, and a fill chooses the row ID.
		var shared []ValidationError
		for _, fault := range checkTD03(t, second("document"), schema) {
			if fault.Rule == "resource-type-shared" {
				shared = append(shared, fault)
			}
		}
		if len(shared) != 1 || shared[0].Path != "entities[1].resource_type" || shared[0].Found != "document" ||
			!strings.Contains(shared[0].Message, "entity Note has the resource type \"document\" of the entity Todo") {
			t.Fatalf("want one fault resource-type-shared at entities[1].resource_type that names Note and Todo, got %+v", shared)
		}
		// A resource type of its own is not refused by the rule.
		schemaWithNote := schema + "\ndefinition note {\n\trelation owner: user\n\tpermission view = owner\n\tpermission edit = owner\n}\n"
		for _, fault := range checkTD03(t, second("note"), schemaWithNote) {
			if fault.Rule == "resource-type-shared" {
				t.Errorf("an entity with a resource type of its own is refused: %+v", fault)
			}
		}
		// Security review of PR #21, L1: the rule compares each entity with each earlier entity, not only with the
		// entity just before or with the first, and an entity with no resource type shares nothing.
		ownSchema := func(types ...string) string {
			out := schema
			for _, resourceType := range types {
				out += "\ndefinition " + resourceType + " {\n\trelation owner: user\n\tpermission view = owner\n\tpermission edit = owner\n}\n"
			}
			return out
		}
		for _, c := range []struct {
			name, schema string
			entities     [][2]string // name, resource type; no resource type is an entity of the tenant system
			want         []string    // path and the two names of each fault
		}{
			{"a third entity with the type of the first", ownSchema("folder"), [][2]string{{"Folder", "folder"}, {"Note", "document"}},
				[]string{"entities[2].resource_type: entity Note has the resource type \"document\" of the entity Todo"}},
			{"two later entities with one type", ownSchema("note"), [][2]string{{"Note", "note"}, {"Memo", "note"}},
				[]string{"entities[2].resource_type: entity Memo has the resource type \"note\" of the entity Note"}},
			{"two entities with no resource type", schema, [][2]string{{"Setting", ""}, {"Counter", ""}}, nil},
		} {
			var entities, collections strings.Builder
			for _, e := range c.entities {
				entities.WriteString("  - name: " + e[0] + "\n")
				if e[1] == "" {
					entities.WriteString("    tenant: system\n    fields:\n      - {name: body, type: string}\n")
					continue
				}
				entities.WriteString("    fields:\n      - {name: body, type: string}\n    resource_type: " + e[1] +
					"\n    public_reasons: {create: a new row has no resource to decide on before it exists}\n    permissions: {create: public, read: view, update: edit, delete: edit, list: view}\n" +
					"    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\n")
				collections.WriteString("  " + strings.ToLower(e[0]) + "s:\n    entity: " + e[0] + "\n    operations: [create, read, list]\n")
			}
			declaration := change(t, service, "collections:\n", entities.String()+"collections:\n"+collections.String())
			var got []string
			for _, fault := range checkTD03(t, declaration, c.schema) {
				if fault.Rule == "resource-type-shared" {
					got = append(got, fault.Path+": "+strings.TrimPrefix(strings.SplitN(fault.Message, ";", 2)[0], "the "))
				}
			}
			if strings.Join(got, "\n") != strings.Join(c.want, "\n") {
				t.Errorf("%s: the faults of resource-type-shared are %q, want %q", c.name, got, c.want)
			}
		}
	})
}
