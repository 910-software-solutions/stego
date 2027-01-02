package declaration

import (
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestValueFrom(t *testing.T) {
	field := "{name: made_by, type: string, value_from: caller_id}"
	service := change(t, treeService, "max_length: 255}\ncollections:", "max_length: 255}\n      - "+field+"\ncollections:")
	faults := func(t *testing.T, declared string) []ValidationError {
		t.Helper()
		// A field filled from the caller gets no other fault for the settings that this rule speaks for.
		return slices.DeleteFunc(checkTD03(t, declared, treeSchema), func(f ValidationError) bool {
			return f.Rule != "field-value-from" && f.Rule != "writable" && f.Rule != "entity-tree" && f.Rule != "collection-tree"
		})
	}
	t.Run("ST-DECL-INV119-T A: a required string that a create fills with the subject ID of the caller is accepted, and a collection write keeps it", func(t *testing.T) {
		for _, accepted := range []string{field,
			"{name: made_by, type: string, max_length: 250, value_from: caller_id}",
			"{name: made_by, type: string, sensitivity: public, unique: true, value_from: caller_id}",
			"{name: made_by, type: string, sensitivity: pii, searchable: false, value_from: caller_id}",
			"{name: made_by, type: string, optional: true, value_from: caller_id}",
			"{name: made_by, type: string, value_from: last_caller_id}",
			"{name: updated_by, type: string, optional: true, value_from: last_caller_id}",
			"{name: created_by, type: string, value_from: caller_id}",
			`{name: created_by, type: string, default: "", writable: never}`,
		} {
			expectAccepted(t, checkTD03(t, change(t, service, field, accepted), treeSchema))
		}
		f, ok := findField(readTD03(t, service).Entities[1], "made_by")
		if !ok || !f.FromCaller() || !f.Kept() {
			t.Errorf("the field is %+v, want one from the caller that a write keeps", f)
		}
		if other := (types.Field{Name: "name", Type: types.FieldTypeString}); other.FromCaller() || other.Kept() {
			t.Error("a field with no value_from is from the caller, or a write keeps it")
		}
	})
	t.Run("ST-DECL-INV119-T B: a value_from that another setting or a collection contradicts is refused with one fault, naming the field and the fix", func(t *testing.T) {
		for _, c := range []struct {
			name, field, path, found, fix string
		}{
			{"another source", "{name: made_by, type: string, value_from: caller}", ".value_from", "caller", "caller_id"},
			{"another type", "{name: made_by, type: int64, value_from: caller_id}", ".type", "int64", "type string"},
			{"a secret", "{name: made_by, type: string, sensitivity: secret, value_from: caller_id}", ".sensitivity", "secret", "public or pii"},
			{"the latest writer in a unique key", "{name: made_by, type: string, unique: true, value_from: last_caller_id}", ".unique", "true", "unique key"},
			{"a default", "{name: made_by, type: string, default: nobody, value_from: caller_id}", ".default", "nobody", "remove the default"},
			{"a computed field", "{name: made_by, type: string, computed: true, filled_by: x, value_from: caller_id}", ".computed", "true", "remove computed"},
			{"a filled_by alone", "{name: made_by, type: string, filled_by: x, value_from: caller_id}", ".computed", "true", "filled_by"},
			{"writable never", "{name: made_by, type: string, writable: never, value_from: caller_id}", ".writable", "never", "remove writable"},
			{"writable create", "{name: made_by, type: string, writable: create, value_from: caller_id}", ".writable", "create", "remove writable"},
			{"a pattern", "{name: made_by, type: string, pattern: '^a', value_from: caller_id}", ".pattern", "^a", "remove pattern"},
			{"a min_length", "{name: made_by, type: string, min_length: 40, value_from: caller_id}", ".min_length", "40", "remove min_length"},
			{"a max_length with no room for a subject ID", "{name: made_by, type: string, max_length: 249, value_from: caller_id}", ".max_length", "249", "at least 250"},
		} {
			got := faults(t, change(t, service, field, c.field))
			if len(got) != 1 || got[0].Path != "entities[1].fields[4]"+c.path || got[0].Found != c.found ||
				!strings.Contains(got[0].Message, `"made_by"`) || !strings.Contains(got[0].Message, c.fix) || !strings.Contains(got[0].Message, "ST-DECL-INV119") {
				t.Errorf("%s: got %+v, want one fault at %s that names made_by and %q", c.name, got, c.path, c.fix)
			}
		}
		// A field whose name says who made a row takes no value of a client.
		for name, want := range map[string]string{"created_by": "value_from: caller_id", "updated_by": "value_from: last_caller_id"} {
			for _, rest := range []string{"", ", writable: create", ", optional: true"} {
				got := faults(t, change(t, service, field, "{name: "+name+", type: string"+rest+"}"))
				if len(got) != 1 || got[0].Path != "entities[1].fields[4]" || !strings.Contains(got[0].Message, want) || !strings.Contains(got[0].Message, name+"_id") {
					t.Errorf("a bare %s%s: got %+v, want one fault that says %q", name, rest, got, want)
				}
			}
		}
		related := readTD03(t, change(t, service, field, "{name: made_by, type: string, value_from: last_caller_id}"))
		related.Entities[1].Relationships = []types.Relationship{{Relation: "maker", SubjectSource: types.SubjectSourceField, SubjectField: "made_by", SubjectType: "user"}}
		if got := validateValueFrom(related); len(got) != 1 || !strings.Contains(got[0].Message, "never changes") {
			t.Errorf("the latest writer as the subject of a relationship: got %+v", got)
		}
		ledger := readTD03(t, service)
		ledger.Entities[1].Kind = "ledger"
		if got := validateValueFrom(ledger); len(got) != 1 || got[0].Path != "entities[1].fields[4].value_from" || !strings.Contains(got[0].Message, "kind ledger") {
			t.Errorf("an entity of kind ledger: got %+v", got)
		}
		extra := "  made-nodes:\n    entity: Node\n    operations: [read, upsert, patch]\n    upsert_key: [made_by]\n    patchable: [name, made_by]\n    implicit: {made_by: me}\n"
		got := faults(t, service+extra)
		var paths []string
		for _, f := range got {
			paths = append(paths, f.Path)
			if !strings.Contains(f.Message, `"made_by"`) || !strings.Contains(f.Message, "ST-DECL-INV119") {
				t.Errorf("the fault does not name the field: %s", f.Message)
			}
		}
		if want := []string{"collections.made-nodes.implicit.made_by", "collections.made-nodes.upsert_key[0]", "collections.made-nodes.patchable[1]"}; !slices.Equal(paths, want) {
			t.Errorf("a collection that sets the field: got faults at %v, want %v", paths, want)
		}
		scoped := readTD03(t, service)
		scoped.Collections[1].Scope = map[string]string{"made_by": "Space"}
		if got := validateValueFrom(scoped); len(got) != 1 || got[0].Path != "collections.nodes.scope.made_by" {
			t.Errorf("a scope by the field: got %+v", got)
		}
	})
	t.Run("ST-DECL-INV119-T C: the room for a subject ID is what the runtime permits for the subject type of the declaration", func(t *testing.T) {
		decl := readTD03(t, service)
		// authz.MaxSubjectBytes holds type:id, so user: leaves 250.
		if got := maxSubjectID(decl); got != 250 {
			t.Errorf("the room is %d, want 250", got)
		}
		decl.Authorization.SubjectFromIdentity = "person"
		if got := maxSubjectID(decl); got != 248 {
			t.Errorf("the room for a person is %d, want 248", got)
		}
		decl.Authorization = nil
		if got := maxSubjectID(decl); got != 253 {
			t.Errorf("the room with no subject type is %d, want 253", got)
		}
	})
}
