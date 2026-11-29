package declaration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
)

// keyBytesFaults reads keyLengthDeclaration with the field ref, the collection settings and the top-level settings
// given, and gives its key-bytes faults.
func keyBytesFaults(t *testing.T, field, collection, top string) []ValidationError {
	t.Helper()
	return keyBytesFaultsOf(t, keyLengthDeclaration, field, collection, top)
}

// keyBytesFaultsOf is keyBytesFaults on the declaration text given in place of keyLengthDeclaration.
func keyBytesFaultsOf(t *testing.T, declaration, field, collection, top string) []ValidationError {
	t.Helper()
	data := strings.Replace(strings.Replace(declaration, "%s", field, 1), "%c", collection, 1) + top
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
		// The size of each type of a key field, at the bound (security review sec-53, L1): a key of the tenant column
		// (255 bytes), a string field code and one field of the type is refused at 2001 to 2004 bytes, and 1999 or
		// 2000 bytes pass. An enum counts the bytes of its longest value, not of its first one.
		long := func(n int) string { return strings.Repeat("v", n) }
		code := func(n int) string {
			return fmt.Sprintf("\n      - {name: code, type: string, max_length: %d, unique_composite: [code, ref]}", n)
		}
		for _, c := range []struct {
			name, field, path string
			bytes             int
		}{
			{"an enum", "{name: ref, type: enum, values: [a, " + long(1746) + "], unique: true}", "entities[1].fields[1]", 2001},
			{"a reference", "{name: ref, type: ref, to: Project}" + code(433), "entities[1].fields[2]", 2003},
			{"an int64", "{name: ref, type: int64}" + code(435), "entities[1].fields[2]", 2003},
			{"a double", "{name: ref, type: double}" + code(435), "entities[1].fields[2]", 2003},
			{"a timestamp", "{name: ref, type: timestamp}" + code(435), "entities[1].fields[2]", 2003},
			{"an int32", "{name: ref, type: int32}" + code(436), "entities[1].fields[2]", 2003},
			{"a float", "{name: ref, type: float}" + code(436), "entities[1].fields[2]", 2003},
			{"a bool", "{name: ref, type: bool}" + code(437), "entities[1].fields[2]", 2004},
		} {
			faults := keyBytesFaults(t, c.field, "", "")
			if len(faults) != 1 || faults[0].Path != c.path || faults[0].Found != fmt.Sprint(c.bytes) {
				t.Errorf("%s at %d bytes: got %+v, want one key-bytes fault at %s with the value found %d", c.name, c.bytes, faults, c.path, c.bytes)
			}
		}
		for _, c := range []struct{ name, field string }{
			{"an enum", "{name: ref, type: enum, values: [a, " + long(1745) + "], unique: true}"},
			{"a reference", "{name: ref, type: ref, to: Project}" + code(432)},
			{"an int64", "{name: ref, type: int64}" + code(434)},
			{"a double", "{name: ref, type: double}" + code(434)},
			{"a timestamp", "{name: ref, type: timestamp}" + code(434)},
			{"an int32", "{name: ref, type: int32}" + code(435)},
			{"a float", "{name: ref, type: float}" + code(435)},
			{"a bool", "{name: ref, type: bool}" + code(436)},
		} {
			if faults := keyBytesFaults(t, c.field, "", ""); len(faults) != 0 {
				t.Errorf("%s below the bound: got %+v, want no key-bytes fault", c.name, faults)
			}
		}
		// A shared entity has no tenant column on a pooled service, so a unique string of 500 characters (2000 bytes)
		// passes, and 501 characters do not.
		shared := func(n int) []ValidationError {
			return keyBytesFaultsOf(t, strings.Replace(keyLengthDeclaration, "  - name: Todo\n", "  - name: Todo\n    tenant: shared\n", 1), fmt.Sprintf("{name: ref, type: string, max_length: %d, unique: true}", n), "", "")
		}
		if faults := shared(500); len(faults) != 0 {
			t.Errorf("a shared entity with a unique string of 500 characters: got %+v, want no key-bytes fault", faults)
		}
		if faults := shared(501); len(faults) != 1 || faults[0].Found != "2004" {
			t.Errorf("a shared entity with a unique string of 501 characters: got %+v, want one key-bytes fault with the value found 2004", faults)
		}
	})
}
