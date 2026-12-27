package declaration

import (
	"slices"
	"strings"
	"testing"
)

// built gives the faults without those of the settings that no component carries out yet (ST-DECL-INV132), for a test
// of the form of such a setting.
func built(faults []ValidationError) []ValidationError {
	return slices.DeleteFunc(faults, func(fault ValidationError) bool { return fault.Rule == "unbuilt-setting" })
}

func TestRefusedSettings(t *testing.T) {
	const title = "      - {name: title, type: string, min_length: 1, max_length: 255}"
	entity := func(setting string) string {
		return change(t, td02, "  - name: Todo\n", "  - name: Todo\n    "+setting+"\n")
	}
	field := func(setting string) string {
		return change(t, td02, title, strings.TrimSuffix(title, "}")+", "+setting+"}")
	}
	const removed = "the store that did is removed (ST-SUP-RC20-OC39)"
	for _, c := range []struct{ id, setting, service, rule, path, instead string }{
		{"ST-DECL-INV33-T", "unique_when_live", field("unique: true, unique_when_live: true"), "removed-setting", "entities[0].fields[0].unique_when_live", "a delete removes the row, so its value is free again"},
		{"ST-DECL-INV34-T", "versioned", entity("versioned: true"), "removed-setting", "entities[0].versioned", "each table already has the column version"},
		{"ST-DECL-INV34-T", "generation_fields", entity("generation_fields: [title]"), "removed-setting", "entities[0].generation_fields", "concurrency: optimistic"},
		{"ST-DECL-INV34-T", "observations", entity("observations: {worker: [title]}"), "removed-setting", "entities[0].observations", "writable: never"},
		{"ST-DECL-INV34-T", "conditions", entity("conditions: {worker: [Ready]}"), "removed-setting", "entities[0].conditions", "writable: never"},
		{"ST-DECL-INV34-T", "cleanup_owners", entity("cleanup_owners: [worker]"), "removed-setting", "entities[0].cleanup_owners", "delete the row last"},
		{"ST-DECL-INV34-T", "cleanup_targets", entity("cleanup_targets: {worker: title}"), "removed-setting", "entities[0].cleanup_targets", "delete the row last"},
		{"ST-DECL-INV34-T", "unobserved", field("unobserved: none"), "removed-setting", "entities[0].fields[0].unobserved", "a default"},
		{"ST-DECL-INV34-T", "deleting", field("deleting: gone"), "removed-setting", "entities[0].fields[0].deleting", "store the state in a field"},
		{"ST-DECL-INV132-T", "controllers", td02 + provisioner("each"), "unbuilt-setting", "controllers", "declare a worker"},
		{"ST-DECL-INV132-T", "context_fields", entity("context_fields: [request.ip]"), "unbuilt-setting", "entities[0].context_fields", "relations with no caveat"},
		{"ST-DECL-INV132-T", "audit_annotations", td02 + todosBinding("{reason: over-limit}"), "unbuilt-setting", "slots[0].audit_annotations", "in a field of the entity"},
	} {
		t.Run(c.id+" The setting "+c.setting+" is refused, with what to do in its place", func(t *testing.T) {
			var found []ValidationError
			for _, fault := range faultsOf(readDeclaration(t, c.service)) {
				if fault.Rule == c.rule {
					found = append(found, fault)
				}
			}
			if len(found) != 1 || found[0].Path != c.path || !strings.Contains(found[0].Message, "remove "+c.setting) || !strings.Contains(found[0].Message, c.instead) {
				t.Fatalf("want one fault of %s at %s that says to remove %s and %q, got %+v", c.rule, c.path, c.setting, c.instead, found)
			}
			if c.rule == "removed-setting" && !strings.Contains(found[0].Message, removed) {
				t.Errorf("the message does not name the removal of the store: %s", found[0].Message)
			}
		})
	}
	t.Run("ST-DECL-INV33-T A declaration with none of these settings has no such fault", func(t *testing.T) {
		if faults := faultsOf(readDeclaration(t, field("unique: true"))); len(faults) != 0 {
			t.Fatalf("want no fault, got %+v", faults)
		}
	})
}
