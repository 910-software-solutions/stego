package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

// keyLengthDeclaration is ST-DECL-TD02 with the entity Project, a Todo field ref, and a collection of todos in a
// project; %s takes the declaration of ref, and %c the settings of the collection project-todos.
const keyLengthDeclaration = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Project
    fields:
      - {name: title, type: string, max_length: 100}
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
      - %s
      - {name: done, type: bool, default: false}
collections:
  projects:
    entity: Project
    operations: [create, read, list]
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
  project-todos:
    entity: Todo
    path_prefix: /project-todos
    operations: [read, list]
%c
`

// keyLengthFaults reads keyLengthDeclaration with the field ref and the collection settings given, and gives its
// key-length faults.
func keyLengthFaults(t *testing.T, field, collection string) []ValidationError {
	t.Helper()
	data := strings.Replace(strings.Replace(keyLengthDeclaration, "%s", field, 1), "%c", collection, 1)
	service, undeclared, err := parser.ReadServiceDeclaration([]byte(data), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	var faults []ValidationError
	for _, fault := range Validate(service).All() {
		if fault.Rule == "key-length" {
			faults = append(faults, fault)
		}
	}
	return faults
}

func TestValidateKeyLength(t *testing.T) {
	// upserts is a collection of todos whose upsert key is ref (decision ST-DECL-Q51 (b)).
	const upserts = "  todo-upserts:\n    entity: Todo\n    path_prefix: /todo-upserts\n    operations: [upsert, read]\n    upsert_key: [ref]"
	t.Run("ST-DECL-INV111-T A long text field that is unique, in a unique_composite, a scope field, an implicit field or an upsert key is refused with its path", func(t *testing.T) {
		const tail = ", and its max_length 1000 can pass the 2000 bytes of an index entry in UTF-8 (4 bytes a character), so the write of a long value would fail; set a max_length of at most 500, or take the field out of the key"
		refused := []struct {
			name, field, collection, message string
		}{
			{"unique", "{name: ref, type: string, max_length: 1000, unique: true}", "",
				`entity "Todo" field "ref" is unique` + tail},
			{"in a unique_composite", "{name: ref, type: string, max_length: 1000, unique_composite: [title, ref]}", "",
				`entity "Todo" field "ref" is in the unique_composite [title, ref]` + tail},
			{"a scope field", "{name: ref, type: string, max_length: 1000}", "    scope: {ref: Project}",
				`entity "Todo" field "ref" is the scope field of the collection project-todos` + tail},
			{"an implicit field", "{name: ref, type: string, max_length: 1000}", "    implicit: {ref: inbox}",
				`entity "Todo" field "ref" is an implicit field of the collection project-todos` + tail},
			{"in an upsert key", "{name: ref, type: string, max_length: 1000}", upserts,
				`entity "Todo" field "ref" is in the upsert key of the collection todo-upserts` + tail},
			{"unique and in an upsert key", "{name: ref, type: string, max_length: 1000, unique: true}", upserts,
				`entity "Todo" field "ref" is unique and in the upsert key of the collection todo-upserts` + tail},
		}
		for _, c := range refused {
			faults := keyLengthFaults(t, c.field, c.collection)
			if len(faults) != 1 || faults[0].Path != "entities[1].fields[1].max_length" || faults[0].Found != "1000" || faults[0].Message != c.message {
				t.Errorf("%s: got %+v, want one key-length fault at entities[1].fields[1].max_length with the message %q", c.name, faults, c.message)
			}
		}
		// The controls: each key at the bound of 500 characters and with no max_length (decision ST-DECL-Q50), and a
		// long field that is in no key.
		for _, c := range []struct{ field, collection string }{
			{"{name: ref, type: string, max_length: 500, unique: true}", ""},
			{"{name: ref, type: string, unique: true}", ""},
			{"{name: ref, type: string, max_length: 500, unique_composite: [title, ref]}", ""},
			{"{name: ref, type: string, max_length: 500}", "    scope: {ref: Project}"},
			{"{name: ref, type: string, max_length: 500}", "    implicit: {ref: inbox}"},
			{"{name: ref, type: string, max_length: 500}", upserts},
			{"{name: ref, type: string}", upserts},
			{"{name: ref, type: string, max_length: 4000}", ""},
		} {
			if faults := keyLengthFaults(t, c.field, c.collection); len(faults) != 0 {
				t.Errorf("%s %s: got %+v, want no key-length fault", c.field, c.collection, faults)
			}
		}
	})
}
