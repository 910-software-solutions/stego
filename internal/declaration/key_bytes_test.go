package declaration

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

// keyBytesFaults reads keyLengthDeclaration with the field ref, the collection settings and the top-level settings
// given, and gives its key-bytes faults.
func keyBytesFaults(t *testing.T, field, collection, top string) []ValidationError {
	t.Helper()
	data := strings.Replace(strings.Replace(keyLengthDeclaration, "%s", field, 1), "%c", collection, 1) + top
	service, undeclared, err := parser.ReadServiceDeclaration([]byte(data), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	var faults []ValidationError
	for _, fault := range Validate(service).All() {
		if fault.Rule == "key-bytes" {
			faults = append(faults, fault)
		}
	}
	return faults
}

func TestValidateKeyBytes(t *testing.T) {
	t.Run("ST-DECL-INV112-T A unique index or an upsert key that can pass the bytes of an index entry, or that holds a bytes or a jsonb field, is refused with its path", func(t *testing.T) {
		// upserts is a collection of todos whose upsert key is ref; lookup is one whose upsert lookup is the scope
		// field ref, the implicit field title and the upsert key done.
		const (
			upserts = "  todo-upserts:\n    entity: Todo\n    path_prefix: /todo-upserts\n    operations: [upsert, read]\n    upsert_key: [ref]"
			lookup  = "  todo-upserts:\n    entity: Todo\n    path_prefix: /todo-upserts\n    operations: [upsert, read]\n    scope: {ref: Project}\n    implicit: {title: inbox}\n    upsert_key: [done]"
			single  = "tenancy:\n  kind: single\n  reason: one customer per deployment\n"
			sum     = " bytes (4 bytes a character of a string max_length, 255 bytes of the tenant column on a pooled service), which is more than the 2000 bytes of an index entry, so the write of long values would fail at the unique index; give its string fields smaller max_length values, or take fields out of the key"
			none    = ", whose values have no bound, so the write of a long value would fail at the unique index; take the field out of the key"
		)
		refused := []struct {
			name, field, collection, top, path, found, message string
		}{
			// The cases of the security review sec-39-43, L1: no field alone passes 500 characters.
			{"a unique_composite of two strings", "{name: ref, type: string, max_length: 500, unique_composite: [title, ref]}", "", "", "entities[1].fields[0]", "3275",
				`entity "Todo": the unique_composite [title, ref] can hold 3275` + sum},
			{"a unique bytes field", "{name: ref, type: bytes, unique: true}", "", "", "entities[1].fields[1]", `the field "ref" of type bytes`,
				`entity "Todo": the unique field "ref" holds the field "ref" of type bytes` + none},
			{"a unique jsonb field", "{name: ref, type: jsonb, unique: true}", "", "", "entities[1].fields[1]", `the field "ref" of type jsonb`,
				`entity "Todo": the unique field "ref" holds the field "ref" of type jsonb` + none},
			{"a bytes field in an upsert key", "{name: ref, type: bytes}", upserts, "", "entities[1].fields[1]", `the field "ref" of type bytes`,
				`entity "Todo": the upsert key of the collection todo-upserts [ref] holds the field "ref" of type bytes` + none},
			{"an upsert lookup of scope, implicit and key fields", "{name: ref, type: string, max_length: 300}", lookup, "", "entities[1].fields[1]", "2476",
				`entity "Todo": the upsert key of the collection todo-upserts [ref, title, done] can hold 2476` + sum},
			// The tenant column of a pooled service leads the index: 437 characters and 255 bytes pass 2000.
			{"a unique string with the tenant column", "{name: ref, type: string, max_length: 437, unique: true}", "", "", "entities[1].fields[1]", "2003",
				`entity "Todo": the unique field "ref" can hold 2003` + sum},
			// A unique field that is the upsert key too is one index, so it gets one fault.
			{"a unique field that is the upsert key", "{name: ref, type: string, max_length: 450, unique: true}", upserts, "", "entities[1].fields[1]", "2055",
				`entity "Todo": the unique field "ref" can hold 2055` + sum},
		}
		for _, c := range refused {
			faults := keyBytesFaults(t, c.field, c.collection, c.top)
			if len(faults) != 1 || faults[0].Path != c.path || faults[0].Found != c.found || faults[0].Message != c.message {
				t.Errorf("%s: got %+v, want one key-bytes fault at %s with the value found %q and the message %q", c.name, faults, c.path, c.found, c.message)
			}
		}
		// The controls: a key at the bound with the tenant column, the same key with no tenant column (tenancy
		// single), a string with no max_length (decision ST-DECL-Q50), keys of fixed size, and a bytes or a jsonb
		// field in no key.
		for _, c := range []struct{ field, collection, top string }{
			{"{name: ref, type: string, max_length: 436, unique: true}", "", ""},
			{"{name: ref, type: string, max_length: 500, unique: true}", "", single},
			{"{name: ref, type: string, max_length: 125, unique_composite: [title, ref]}", "", single},
			{"{name: ref, type: string, unique: true}", "", ""},
			{"{name: ref, type: string, unique_composite: [title, ref]}", upserts, ""},
			{"{name: ref, type: string, max_length: 100}", lookup, ""},
			{"{name: ref, type: int64, unique_composite: [title, ref]}", "", ""},
			{"{name: ref, type: timestamp, unique: true}", "", ""},
			{"{name: ref, type: bytes}", "", ""},
			{"{name: ref, type: jsonb}", "", ""},
		} {
			if faults := keyBytesFaults(t, c.field, c.collection, c.top); len(faults) != 0 {
				t.Errorf("%s %s %s: got %+v, want no key-bytes fault", c.field, c.collection, c.top, faults)
			}
		}
	})
}
