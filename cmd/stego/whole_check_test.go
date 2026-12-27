package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
)

// saysAccepted tells whether the prose of stego validate says that the declaration is accepted.
func saysAccepted(output string) bool {
	return strings.Contains(strings.ToLower(output), "passed")
}

func TestValidateSaysPassedOnlyAfterTheWholeCheck(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC03-R03-T04 A fault that generation finds is a fault of checking, at the path of its field, and no output says that validation passed", func(t *testing.T) {
		t.Parallel()
		title := "      - {name: title, type: string, min_length: 1, max_length: 255}\n"
		field := func(added string) [2]string { return [2]string{title, title + "      - " + added + "\n"} }
		publicList := [][2]string{{"list: view", "list: public"}, {"public_reasons: {", "public_reasons: {list: all may see the titles, "}}
		for _, c := range []struct {
			name       string
			changes    [][2]string
			rule, path string
			// says is a part of the message that says the fix.
			says string
		}{
			{"a field updated_time", [][2]string{field("{name: updated_time, type: timestamp}")}, "kept-column", "entities[0].fields[1].name", "remove the field, or give it another name"},
			{"a list operation declared public with a reason", publicList, "read-permission", "entities[0].permissions.list", "name a permission of todo here, such as view"},
			{"a computed field", [][2]string{field("{name: total, type: int64, computed: true, filled_by: totals}")}, "computed-served", "entities[0].fields[1].computed", "remove computed and filled_by"},
			{"a service name of 45 characters", [][2]string{{"name: todo-svc", "name: " + strings.Repeat("a", 45)}}, "name-length", "name", "use a shorter name"},
			{"no audit", [][2]string{{"audit: {level: change}\n", ""}}, "generator-input", "audit", "declare the audit, such as audit: {level: change}"},
			{"a key_id with no public_key_file", [][2]string{{"overrides:\n", "overrides:\n  jwt-auth: {key_id: k1}\n"}}, "generator-input", "overrides.jwt-auth.key_id", "state the public key file, or drop key_id"},
			{"an entity with the name of a generated link", [][2]string{
				// The parent chain of the collection items has the generated type TodoLink.
				{"collections:\n", "  - name: TodoLink\n    fields:\n      - {name: note, type: string}\n  - name: Item\n    resource_type: item\n    permissions: {create: public, read: view, list: view}\n    public_reasons: {create: a new item is decided on edit of its todo}\n    references: {todo_id: {relation: todo, permission: edit}}\n    fields:\n      - {name: todo_id, type: ref, to: Todo}\ncollections:\n  items:\n    entity: Item\n    scope: {todo_id: Todo}\n    operations: [create, read, list]\n"},
			}, "generator-input", "entities[1]", "TodoLink"},
			{"a schema change that adds a required field with no default", [][2]string{
				field("{name: note, type: string}"),
				{"collections:\n", "schema_changes:\n  - {id: todo-note-add, kind: add, entity: Todo, field: note}\nschema_history:\n  - {change: todo-note-add, phase: expand}\ncollections:\n"},
			}, "generator-input", "schema_changes[0]", "note"},
		} {
			service := td02
			for _, change := range c.changes {
				if strings.Count(service, change[0]) != 1 {
					t.Fatalf("%s: the declaration does not hold %q once:\n%s", c.name, change[0], service)
				}
				service = strings.Replace(service, change[0], change[1], 1)
			}
			project := td02Project(t, service)
			if strings.Contains(service, "resource_type: item\n") {
				schema, err := os.ReadFile(filepath.Join(project, runtimeSchemaPath))
				if err != nil {
					t.Fatal(err)
				}
				putFile(t, project, runtimeSchemaPath, strings.Replace(string(schema), "definition item {\n\trelation owner: user\n\tpermission view = owner\n", "definition item {\n\trelation owner: user\n\trelation todo: todo\n\tpermission view = owner & todo->view\n", 1))
			}
			before := projectFiles(t, project)

			document, structured := validateJSON(t, project)
			if structured.code != 1 || document.Accepted {
				t.Errorf("%s: validate --json exits %d and says accepted %t", c.name, structured.code, document.Accepted)
			}
			var named []declaration.ValidationError
			for _, fault := range document.Faults {
				if fault.Rule == c.rule && fault.Path == c.path {
					named = append(named, fault)
				}
			}
			if len(named) != 1 || len(document.Faults) != 1 || !strings.Contains(named[0].Message, c.says) {
				t.Errorf("%s: want one %s fault at %s that says %q:\n%s", c.name, c.rule, c.path, c.says, structured.stdout)
			}

			text := stegoIn(t, project, nil, "validate")
			if text.code != 1 || saysAccepted(text.stdout+text.stderr) || saysAccepted(structured.stdout+structured.stderr) {
				t.Errorf("%s: validate exits %d; it must exit 1 and never say that validation passed:\n%s%s", c.name, text.code, text.stdout, text.stderr)
			}
			faults := proseFaults(text.stdout)
			if len(faults) != 1 || !strings.HasPrefix(faults[0], "["+c.rule+"] "+c.path+": ") {
				t.Errorf("%s: the text does not name the fault at %s:\n%s", c.name, c.path, text.stdout)
			}
			if apply := stegoIn(t, project, nil, "apply"); apply.code == 0 || !reflect.DeepEqual(proseFaults(apply.stdout+apply.stderr), faults) {
				t.Errorf("%s: apply gives other faults than validate:\n%s%s", c.name, apply.stdout, apply.stderr)
			}
			if after := projectFiles(t, project); !reflect.DeepEqual(before, after) {
				t.Errorf("%s: a refusal changed the project", c.name)
			}
		}
	})

	t.Run("ST-DECL-UC03-R03-T05 A pin that does not stand is a fault of checking, and no output says that validation passed", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		headRegistry(t, s)
		component := otherComponent(t, s)
		digest := pinnedDigest(t, s, component)
		if stdout, stderr, err := s.stego(t, "validate"); err != nil || !saysAccepted(stdout) {
			t.Fatalf("validate does not accept the service before the withdrawal: %v\n%s%s", err, stdout, stderr)
		}
		withdraw(t, s, component, digest, -10)
		for _, args := range [][]string{{"validate"}, {"validate", "--json"}} {
			output := refusedIn(t, s, []string{digest, "past its fail date", "pin-standing"}, args...)
			if saysAccepted(output) || strings.Contains(output, `"accepted": true`) {
				t.Errorf("stego %s says that the declaration is accepted, and a pin does not stand:\n%s", strings.Join(args, " "), output)
			}
		}
	})
}
