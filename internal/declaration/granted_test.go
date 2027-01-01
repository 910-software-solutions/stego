package declaration

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestUngrantedPermissionWarnings proves ST-DECL-UC06-R02-T05: checking warns of each permission that nobody can hold.
func TestUngrantedPermissionWarnings(t *testing.T) {
	const base = "definition user {}\ndefinition service_account {}\ndefinition service {\n\trelation operator: user\n\trelation dispatcher: user\n" +
		"\tpermission provision = operator\n\tpermission retire = operator\n\tpermission send = dispatcher\n}\n"
	const tenant = "definition tenant {\n\trelation auditor: user\n\trelation worker_sync_documents: service_account\n\tpermission audit = auditor\n}\n"
	document := func(edit string) string {
		return "definition document {\n\trelation tenant: tenant\n\trelation owner: user\n\trelation viewer: user | service_account\n\trelation reviewer: user\n" +
			"\trelation team: group\n\tpermission view = viewer + owner\n\tpermission edit = " + edit + "\n}\n"
	}
	note := func(view string) string {
		return "definition note {\n\trelation tenant: tenant\n\trelation parent: document\n\trelation owner: user\n\trelation viewer: user | group#member\n\tpermission view = " + view + "\n}\n"
	}
	const group = "definition group {\n\trelation member: user\n}\n"

	// The entity Note refers to its Todo through the relation parent, and declares no relationship.
	service := func(t *testing.T, commands string) string {
		text, _ := td03Files(t)
		text = change(t, text, "collections:\n", "  - name: Note\n    fields:\n      - {name: text, type: string}\n      - {name: todo_id, type: ref, to: Todo}\n    resource_type: note\n"+
			"    public_reasons: {create: a new note is decided on edit of its todo through the reference todo_id}\n"+
			"    permissions: {create: public, read: view, list: view}\n"+
			"    references:\n      todo_id: {relation: parent, permission: edit}\n"+
			"collections:\n  notes:\n    entity: Note\n    operations: [create, read, list]\n")
		if commands != "" {
			text += "commands:\n" + commands
		}
		return text
	}
	grant := standardCommand("grant-viewer", "resource_type: document", "permission: edit", "resource_member: documentId", "relationships_written: [note#viewer]")
	grant = strings.Replace(grant, "writes: [Todo]", "writes: [Todo, Note]", 1)

	for _, c := range []struct {
		name, document, note, commands string
		warned                         []string // the found name of each warning
		named                          []string // what the text of the first warning names
	}{
		{"each permission through a relation that the runtime writes", "owner", "parent->view", "", nil, nil},
		{"a relation that nothing writes", "owner", "owner", "", []string{"note#view"}, []string{"note#owner", "entities[1].permissions.read", "subject_source: caller", "For an entity that a release serves already", "relate step"}},
		{"a relation that a command writes", "owner", "viewer", grant, nil, nil},
		{"one written part of a union", "owner", "owner + parent->view", "", nil, nil},
		{"one part of an intersection that nothing writes", "owner", "owner & parent->view", "", []string{"note#view"}, []string{"note#owner"}},
		{"the base of an exclusion that nothing writes", "owner", "owner - parent->view", "", []string{"note#view"}, []string{"note#owner"}},
		{"the excluded part of an exclusion that nothing writes", "owner", "parent->view - owner", "", nil, nil},
		{"an arrow whose relation nothing writes", "team->member", "parent->view", "", []string{"document#edit"}, []string{"document#team"}},
		{"a relation of a type that no entity has", "tenant->auditor", "tenant->audit", "", nil, nil},
		{"the relation of a worker that the declaration does not declare", "tenant->worker_sync_documents", "parent->view", "", []string{"document#edit"}, []string{"tenant#worker_sync_documents"}},
		{"nil", "nil", "parent->view", "", []string{"document#edit"}, []string{"never true"}},
		{"a permission through a warned permission", "reviewer", "parent->edit", "", []string{"document#edit"}, []string{"document#reviewer", "entities[1].permissions.read", "entities[1].permissions.list", "entities[1].references.todo_id.permission"}},
	} {
		t.Run("ST-DECL-UC06-R02-T05 A permission that nobody can hold gets one warning at its field: "+c.name, func(t *testing.T) {
			schema := compileTD03(t, base+tenant+group+document(c.document)+note(c.note))
			decl := readTD03(t, service(t, c.commands))
			warnings := UngrantedPermissionWarnings(decl, schema)
			var warned []string
			for _, warning := range warnings {
				warned = append(warned, warning.Found)
				if warning.Rule != "permission-ungranted" || warning.Path == "" {
					t.Errorf("the warning has the rule %q and the path %q", warning.Rule, warning.Path)
				}
			}
			if !slices.Equal(warned, c.warned) {
				t.Fatalf("the warnings name %v, want %v: %+v", warned, c.warned, warnings)
			}
			for _, want := range c.named {
				if !strings.Contains(warnings[0].Message, want) {
					t.Errorf("the warning does not name %q: %s", want, warnings[0].Message)
				}
			}
		})
	}
	// The rows of an entity that the declaration only reads come from outside STEGO, and their relations too.
	for _, c := range []struct {
		name, operations, commands string
		warned                     bool
	}{
		{"a collection that only lists and reads", "[read, list]", "", false},
		{"a collection with a create", "[create, read, list]", "", true},
		{"a collection with an upsert", "[read, list, upsert]", "", true},
		{"a command that writes the entity", "[read, list]", strings.Replace(standardCommand("add-note", "resource_type: document", "permission: edit", "resource_member: documentId"), "writes: [Todo]", "writes: [Todo, Note]", 1), true},
		{"a command that only reads the entity", "[read, list]", strings.Replace(standardCommand("read-note", "resource_type: document", "permission: edit", "resource_member: documentId"), "writes: [Todo]", "writes: [Todo]\n    reads: [Note]", 1), false},
	} {
		t.Run("ST-DECL-UC06-R02-T05 Only an entity whose rows the declaration can make gets the warning: "+c.name, func(t *testing.T) {
			text := strings.Replace(service(t, c.commands), "    entity: Note\n    operations: [create, read, list]\n", "    entity: Note\n    operations: "+c.operations+"\n", 1)
			schema := compileTD03(t, base+tenant+group+document("owner")+note("owner"))
			warnings := UngrantedPermissionWarnings(readTD03(t, text), schema)
			if warned := len(warnings) == 1 && warnings[0].Found == "note#view"; warned != c.warned || (!c.warned && len(warnings) != 0) {
				t.Errorf("the warnings are %+v, want a warning of note#view: %v", warnings, c.warned)
			}
		})
	}
	t.Run("ST-DECL-UC06-R02-T05 The scaffold of rpc-service, which makes no Greeting, gives no warning, and one with a command that writes Greeting gives it", func(t *testing.T) {
		example := filepath.Join("..", "..", "registry", "archetypes", "rpc-service", "example")
		read := func(name string) string {
			t.Helper()
			data, err := os.ReadFile(filepath.Join(example, filepath.FromSlash(name)))
			if err != nil {
				t.Fatal(err)
			}
			return strings.ReplaceAll(string(data), "{{service}}", "greeter")
		}
		schema, text := compileTD03(t, read("authz/schema.zed.tmpl")), read("service.yaml.tmpl")
		if warnings := UngrantedPermissionWarnings(readTD03(t, text), schema); len(warnings) != 0 {
			t.Errorf("the scaffold gives the warnings %+v, want none", warnings)
		}
		text += "commands:\n" + strings.Replace(standardCommand("add-greeting", "resource_type: greeting", "permission: view", "resource_member: name"), "writes: [Todo]", "writes: [Greeting]", 1)
		if warnings := UngrantedPermissionWarnings(readTD03(t, text), schema); len(warnings) != 1 || warnings[0].Found != "greeting#view" || !strings.Contains(warnings[0].Message, "greeting#viewer") {
			t.Errorf("the scaffold with a command that writes Greeting gives the warnings %+v, want one of greeting#view that names greeting#viewer", warnings)
		}
	})
	t.Run("ST-DECL-UC06-R02-T05 A cycle of permissions that nobody can hold gets a warning", func(t *testing.T) {
		cycle := "definition document {\n\trelation owner: user\n\trelation note: note\n\tpermission view = owner\n\tpermission edit = note->view\n}\n"
		schema := compileTD03(t, base+cycle+"definition note {\n\trelation parent: document\n\tpermission view = parent->edit\n}\n")
		if warnings := UngrantedPermissionWarnings(readTD03(t, service(t, "")), schema); len(warnings) == 0 {
			t.Error("the cycle gave no warning")
		}
	})
	t.Run("ST-DECL-UC06-R02-T05 No schema gives no warning", func(t *testing.T) {
		if warnings := UngrantedPermissionWarnings(readTD03(t, service(t, "")), nil); warnings != nil {
			t.Errorf("no schema gave the warnings %+v", warnings)
		}
	})
}
