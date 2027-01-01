package declaration

import (
	"fmt"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestStartable holds checking to ST-DECL-INV135: what the database or the runtime would refuse at the start is refused
// with its path, and the value at the bound is accepted.
func TestStartable(t *testing.T) {
	read := func(t *testing.T, field, added string) *types.ServiceDeclaration {
		t.Helper()
		data := strings.Replace(td02Fields, "%s", "      - "+field, 1) + added
		service, undeclared, err := parser.ReadServiceDeclaration([]byte(data), "service.yaml")
		if err != nil || len(undeclared) != 0 {
			t.Fatalf("read the declaration: %v %v", err, undeclared)
		}
		return service
	}
	found := func(service *types.ServiceDeclaration, rule string) []string {
		var paths []string
		for _, fault := range Validate(service).All() {
			if fault.Rule == rule {
				paths = append(paths, fault.Path)
			}
		}
		return paths
	}
	const title = "{name: title, type: string, max_length: 255}"
	for _, c := range []struct{ name, field, added, rule, path string }{
		{"max_length 0", "{name: title, type: string, max_length: 0}", "", "length-bound", ".max_length"},
		{"max_length at the bound", "{name: title, type: string, max_length: 10485760}", "", "length-bound", ""},
		{"max_length past the bound", "{name: title, type: string, max_length: 10485761}", "", "length-bound", ".max_length"},
		{"min_length past the bound", "{name: title, type: string, min_length: 2147483648}", "", "length-bound", ".min_length"},
		{"a negative min_length", "{name: title, type: string, min_length: -1}", "", "length-bound", ".min_length"},
		{"a NUL byte in an enum value", `{name: title, type: enum, values: ["a\0b", c]}`, "", "nul-byte", ".values[0]"},
		{"a NUL byte in a default", `{name: title, type: string, default: "a\0b"}`, "", "nul-byte", ".default"},
		{"a URL as error_type_base", title, "error_type_base: https://errors.example.com/todo/\n", "problem-base-form", ""},
		{"a URN as error_type_base", title, "error_type_base: \"urn:problem:x/\"\n", "problem-base-form", "error_type_base"},
		{"a user in error_type_base", title, "error_type_base: \"https://u@errors.example.com/x/\"\n", "problem-base-form", "error_type_base"},
		{"a wrong escape in error_type_base", title, "error_type_base: \"https://errors.example.com/%zz/\"\n", "problem-base-form", "error_type_base"},
		{"a query in error_type_base", title, "error_type_base: \"https://errors.example.com/?a=b\"\n", "problem-base-form", "error_type_base"},
		{"a time", `{name: title, type: timestamp, default: "2026-02-28T00:00:00+01:00"}`, "", "default-type", ""},
		{"no time", `{name: title, type: timestamp, default: "not a time"}`, "", "default-type", ".default"},
		{"a day that is not", `{name: title, type: timestamp, default: "2026-02-30T00:00:00Z"}`, "", "default-type", ".default"},
		{"a word that PostgreSQL reads once", `{name: title, type: timestamp, default: "yesterday"}`, "", "default-type", ".default"},
		{"a number for a timestamp", `{name: title, type: timestamp, default: 5}`, "", "default-type", ".default"},
		{"JSON", `{name: title, type: jsonb, default: '{"a": "\ud83d\ude00 \\u0000"}'}`, "", "default-type", ""},
		{"no JSON", `{name: title, type: jsonb, default: "{bad"}`, "", "default-type", ".default"},
		{"JSON with a NUL escape", `{name: title, type: jsonb, default: '"\u0000"'}`, "", "default-type", ".default"},
		{"JSON with half a surrogate pair", `{name: title, type: jsonb, default: '"\ud83d"'}`, "", "default-type", ".default"},
		{"JSON with the low half first", `{name: title, type: jsonb, default: '"\ude00\ud83d"'}`, "", "default-type", ".default"},
		{"hexadecimal bytes", `{name: title, type: bytes, default: '\x00ff'}`, "", "default-type", ""},
		{"wrong hexadecimal bytes", `{name: title, type: bytes, default: '\xzz'}`, "", "default-type", ".default"},
	} {
		t.Run("ST-DECL-INV135-T "+c.name, func(t *testing.T) {
			got := found(read(t, c.field, c.added), c.rule)
			if c.path == "" && len(got) != 0 || c.path != "" && (len(got) != 1 || !strings.HasSuffix(got[0], c.path)) {
				t.Errorf("%s gives the faults %v of the rule %s, want one at %q, and none for an empty path", c.field+c.added, got, c.rule, c.path)
			}
		})
	}
	t.Run("ST-DECL-INV135-T More destinations than the outbox worker holds", func(t *testing.T) {
		for _, count := range []int{MaxDestinations, MaxDestinations + 1} {
			service := &types.ServiceDeclaration{}
			// One destination is of a component.
			for i := range count - 1 {
				service.Workers = append(service.Workers, types.Worker{Name: fmt.Sprintf("w%d", i), Trigger: fmt.Sprintf("consumes d%d", i)})
			}
			got := validateDestinationCount(service, Facts{Destinations: map[string]bool{"partner": true}})
			if len(got) != max(0, count-MaxDestinations) {
				t.Errorf("%d destinations give %v", count, got)
			}
		}
	})
}
