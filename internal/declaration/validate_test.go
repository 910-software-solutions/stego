package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

// td02Fields is ST-DECL-TD02 with its fields left for each case to give.
const td02Fields = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Todo
    fields:
%s
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
`

func defaultFaults(t *testing.T, fields ...string) []ValidationError {
	t.Helper()
	data := strings.Replace(td02Fields, "%s", "      "+strings.Join(fields, "\n      "), 1)
	service, undeclared, err := parser.ReadServiceDeclaration([]byte(data), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	var faults []ValidationError
	for _, fault := range Validate(service).All() {
		if fault.Rule == "default-type" {
			faults = append(faults, fault)
		}
	}
	return faults
}

func TestValidateFieldDefaults(t *testing.T) {
	title := "- {name: title, type: string, min_length: 1, max_length: 255}"
	done := "- {name: done, type: bool, default: false}"
	refused := []struct {
		name, field, default_, typ string
		fields                     []string
	}{
		{"a bool with the default yes", "done", "yes", "bool", []string{title, `- {name: done, type: bool, default: "yes"}`}},
		{"a string with the default 12", "title", "12", "string", []string{"- {name: title, type: string, default: 12}", done}},
		{"an int with the default 1.5", "count", "1.5", "int32", []string{title, done, "- {name: count, type: int32, default: 1.5}"}},
		{"an enum with the default archived", "state", "archived", "enum", []string{title, done, "- {name: state, type: enum, values: [open, closed], default: archived}"}},
		{"a timestamp generation with a default", "generation", "x; panic(1)", "timestamp", []string{title, done, `- {name: generation, type: timestamp, default: "x; panic(1)"}`}},
		{"a ref with a default that is not a UUID", "parent", "main", "ref", []string{title, done, "- {name: parent, type: ref, to: Todo, default: main}"}},
		{"a ref with a UUID default that is one digit short", "parent", "0b5c3f2e-7d4a-4c1b-9e8f-2a6d5c4b3a2", "ref", []string{title, done, "- {name: parent, type: ref, to: Todo, default: 0b5c3f2e-7d4a-4c1b-9e8f-2a6d5c4b3a2}"}},
		{"a ref with a number default", "parent", "12", "ref", []string{title, done, "- {name: parent, type: ref, to: Todo, default: 12}"}},
	}
	for _, c := range refused {
		t.Run("ST-DECL-INV13-T A field default that does not suit the field's type is refused: "+c.name, func(t *testing.T) {
			faults := defaultFaults(t, c.fields...)
			if len(faults) != 1 {
				t.Fatalf("want one default fault, got %+v", faults)
			}
			fault := faults[0]
			for _, part := range []string{`"Todo"`, `"` + c.field + `"`, c.default_, `"` + c.typ + `"`} {
				if !strings.Contains(fault.Message, part) {
					t.Errorf("the fault does not name %s: %s", part, fault.Message)
				}
			}
			if fault.Found != c.default_ {
				t.Errorf("the fault found %q, want %q", fault.Found, c.default_)
			}
		})
	}
	t.Run("ST-DECL-INV13-T A field default that suits the field's type is accepted", func(t *testing.T) {
		if faults := defaultFaults(t, title, "- {name: done, type: bool, default: true}", "- {name: count, type: int32, default: 0}",
			"- {name: parent, type: ref, to: Todo, default: 0B5C3F2E-7d4a-4c1b-9e8f-2a6d5c4b3a21}"); len(faults) != 0 {
			t.Fatalf("want no default fault, got %+v", faults)
		}
	})
}

func TestValidateImplicitPatch(t *testing.T) {
	t.Run("ST-SUP-RC20-OC23-T06 Checking refuses an implicit field in patchable", func(t *testing.T) {
		declaration := `kind: service
name: events
archetype: rest-crud
language: go
base_path: /api/v1
entities:
  - name: Event
    fields:
      - {name: source, type: string}
      - {name: note, type: string}
collections:
  red-events:
    entity: Event
    path_prefix: /red-events
    implicit: {source: red}
    operations: [create, read, list, patch]
    patchable: [%s]
`
		faults := func(patchable string) []ValidationError {
			service, _, err := parser.ReadServiceDeclaration([]byte(strings.Replace(declaration, "%s", patchable, 1)), "service.yaml")
			if err != nil {
				t.Fatal(err)
			}
			var found []ValidationError
			for _, fault := range Validate(service).All() {
				if fault.Rule == "patchable" {
					found = append(found, fault)
				}
			}
			return found
		}
		if got := faults("note, source"); len(got) != 1 || got[0].Found != "source" || !strings.Contains(got[0].Path, "patchable[1]") {
			t.Errorf("an implicit field in patchable gave the faults %+v, want one that names source", got)
		}
		if got := faults("note"); len(got) != 0 {
			t.Errorf("a patchable field that is not implicit gave the faults %+v, want none", got)
		}
	})
}

func TestValidateUpsertKeyRequired(t *testing.T) {
	declaration := `kind: service
name: settings
archetype: rest-crud
language: go
base_path: /api/v1
entities:
  - name: Setting
    fields:
      - {name: key, type: string}
      - {name: scope, type: string%s}
      - {name: value, type: string}
collections:
  settings:
    entity: Setting
    operations: [upsert, read, list]
    upsert_key: [key, scope]
`
	faults := func(t *testing.T, optional string) []ValidationError {
		t.Helper()
		service, undeclared, err := parser.ReadServiceDeclaration([]byte(strings.Replace(declaration, "%s", optional, 1)), "service.yaml")
		if err != nil || len(undeclared) != 0 {
			t.Fatalf("read the declaration: %v %v", err, undeclared)
		}
		var found []ValidationError
		for _, fault := range Validate(service).All() {
			if fault.Rule == "upsert-key" {
				found = append(found, fault)
			}
		}
		return found
	}
	t.Run("ST-DECL-INV99-T An upsert key with an optional field is refused: required fields are accepted", func(t *testing.T) {
		if got := faults(t, ""); len(got) != 0 {
			t.Fatalf("an upsert key of required fields gave the faults %+v, want none", got)
		}
	})
	t.Run("ST-DECL-INV99-T An upsert key with an optional field is refused: an optional field is refused", func(t *testing.T) {
		got := faults(t, ", optional: true")
		if len(got) != 1 {
			t.Fatalf("an upsert key with an optional field gave the faults %+v, want one", got)
		}
		fault := got[0]
		if fault.Path != "collections.settings.upsert_key[1]" || fault.Found != "scope" {
			t.Errorf("the fault has the path %q and found %q, want collections.settings.upsert_key[1] and scope", fault.Path, fault.Found)
		}
		for _, part := range []string{`"settings"`, "upsert_key", `"scope"`, "optional"} {
			if !strings.Contains(fault.Message, part) {
				t.Errorf("the fault does not name %s: %s", part, fault.Message)
			}
		}
	})
}
