package declaration

import (
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

// runtimeDataRules are the rules of validateRuntimeData.
var runtimeDataRules = []string{"name-length", "kept-column", "computed-served", "read-permission"}

// protectedTD02 is ST-DECL-TD02 with the settings of the runtime data path: its entity has a resource type, with a
// permission of the type for its read and its list.
const protectedTD02 = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
tenancy: {kind: pooled, key: tenant_id, claim: tenant, provisioning: {resource_type: service, provision: provision, retire: retire}}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
audit: {level: change}
entities:
  - name: Todo
    resource_type: todo
    permissions: {create: public, read: view, list: view, update: edit, delete: edit}
    public_reasons: {create: a new todo has no resource to decide on before it exists}
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
`

func TestRuntimeDataFaults(t *testing.T) {
	t.Run("ST-DECL-UC03-R03-T03 Checking names the field of each fault that only the generators found before", func(t *testing.T) {
		title := "      - {name: title, type: string, min_length: 1, max_length: 255}\n"
		added := func(field string) [2]string { return [2]string{title, title + "      - " + field + "\n"} }
		// other adds an entity with no collection; its field stands at entities[1].fields[0].
		other := func(lines string) [2]string { return [2]string{"collections:\n", lines + "collections:\n"} }
		cases := []struct {
			name    string
			changes [][2]string
			// rule and path are the one fault that checking gives; an empty rule is an accepted declaration.
			rule, path string
			// says is a part of the message that says the fix.
			says string
		}{
			{name: "TD02"},
			{"updated_time", [][2]string{added("{name: updated_time, type: timestamp}")}, "kept-column", "entities[0].fields[1].name", "remove the field, or give it another name"},
			{"created_time", [][2]string{added("{name: created_time, type: timestamp}")}, "kept-column", "entities[0].fields[1].name", "remove the field, or give it another name"},
			{"version", [][2]string{added("{name: version, type: int64}")}, "kept-column", "entities[0].fields[1].name", "remove the field, or give it another name"},
			{"authz_token", [][2]string{added("{name: authz_token, type: string}")}, "kept-column", "entities[0].fields[1].name", "remove the field, or give it another name"},
			{"the tenant column", [][2]string{added("{name: tenant_id, type: string}")}, "kept-column", "entities[0].fields[1].name", "remove the field"},
			{"updated__time, whose generated name is that of updated_time", [][2]string{added("{name: updated__time, type: timestamp}")}, "kept-column", "entities[0].fields[1].name", "give it another name"},
			{"updated_at, a name that no table adds", [][2]string{added("{name: updated_at, type: timestamp}")}, "", "", ""},
			{"updated_time on an entity that no collection serves", [][2]string{other("  - name: Note\n    fields:\n      - {name: updated_time, type: timestamp}\n")}, "kept-column", "entities[1].fields[0].name", "give it another name"},
			{"authz_token on an entity with no resource type that nothing reads", [][2]string{other("  - name: Note\n    fields:\n      - {name: authz_token, type: string}\n")}, "", "", ""},
			{"a computed field", [][2]string{added("{name: total, type: int64, computed: true, filled_by: totals}")}, "computed-served", "entities[0].fields[1].computed", "remove computed and filled_by"},
			{"a computed field on an entity that nothing reads", [][2]string{other("  - name: Note\n    fields:\n      - {name: total, type: int64, computed: true, filled_by: totals}\n")}, "", "", ""},
			{"a public list with a reason", [][2]string{{"list: view", "list: public"}, {"public_reasons: {", "public_reasons: {list: all may see the titles, "}}, "read-permission", "entities[0].permissions.list", "name a permission of todo here, such as view"},
			{"a public read with a reason", [][2]string{{"read: view", "read: public"}, {"public_reasons: {", "public_reasons: {read: all may see the titles, "}}, "read-permission", "entities[0].permissions.read", "name a permission of todo here, such as view"},
			{"no list permission and no collection that lists", [][2]string{{"list: view, ", ""}, {"delete, list]", "delete]"}}, "read-permission", "entities[0].permissions.list", "name a permission of todo here, such as view"},
			{"a name of 44 characters", [][2]string{{"name: todo-svc", "name: " + strings.Repeat("a", 44)}}, "", "", ""},
			{"a name of 45 characters", [][2]string{{"name: todo-svc", "name: " + strings.Repeat("a", 45)}}, "name-length", "name", "use a shorter name"},
		}
		check := func(t *testing.T, name string, changes [][2]string, facts Facts) []ValidationError {
			t.Helper()
			text := protectedTD02
			for _, change := range changes {
				if strings.Count(text, change[0]) != 1 {
					t.Fatalf("%s: the declaration does not hold %q once", name, change[0])
				}
				text = strings.Replace(text, change[0], change[1], 1)
			}
			service, undeclared, err := parser.ReadServiceDeclaration([]byte(text), "service.yaml")
			if err != nil || len(undeclared) != 0 {
				t.Fatalf("%s: read the declaration: %v %+v", name, err, undeclared)
			}
			return slices.DeleteFunc(ValidateComposition(service, facts), func(f ValidationError) bool {
				return !slices.Contains(runtimeDataRules, f.Rule)
			})
		}
		for _, c := range cases {
			faults := check(t, c.name, c.changes, Facts{RuntimeData: true})
			switch {
			case c.rule == "" && len(faults) != 0:
				t.Errorf("%s: want no fault, got %+v", c.name, faults)
			case c.rule != "" && (len(faults) != 1 || faults[0].Rule != c.rule || faults[0].Path != c.path || !strings.Contains(faults[0].Message, c.says)):
				t.Errorf("%s: want one %s fault at %s that says %q, got %+v", c.name, c.rule, c.path, c.says, faults)
			}
			// A service that is not on the runtime data path has none of these tables and handlers.
			if faults := check(t, c.name, c.changes, Facts{}); len(faults) != 0 {
				t.Errorf("%s: a service off the runtime data path got %+v", c.name, faults)
			}
		}
	})
}
