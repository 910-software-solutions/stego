package declaration

import (
	"strings"
	"testing"
)

// TestIndexChange checks the schema change of kind index, which builds the prefix index of a string field in the
// search of a listed entity at its expand step (ST-SUP-RC01-OC55; decision on the security review sec-73, M1).
func TestIndexChange(t *testing.T) {
	index := "{id: todo-summary-index, kind: index, entity: Todo, field: summary}"
	fields := []string{"{name: summary, type: string, min_length: 1, max_length: 255}", "{name: done, type: bool, default: false}",
		"{name: owner, type: string, sensitivity: pii}", "{name: notes, type: string, searchable: false}"}
	t.Run("ST-DECL-INV57-T An index of a string field in the search with its expand step is accepted", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, todoFields(fields, "", []string{index}, "todo-summary-index expand")))
	})
	t.Run("ST-DECL-INV57-T An index with no field, or with a value that an index does not take, is refused", func(t *testing.T) {
		wantFault(t, schemaFaults(t, todoFields(fields, "", []string{"{id: todo-summary-index, kind: index, entity: Todo}"}, "todo-summary-index expand"), "schema-change-kind"),
			`"todo-summary-index"`, "no field")
		wantFault(t, schemaFaults(t, todoFields(fields, "", []string{"{id: todo-summary-index, kind: index, entity: Todo, field: summary, from: title}"}, "todo-summary-index expand"), "schema-change-kind"),
			`"todo-summary-index"`, "from")
	})
	for _, c := range []struct{ name, field, says string }{
		{"a bool field", "done", "is not a public string field in the search"},
		{"a pii string field", "owner", "is not a public string field in the search"},
		{"a string field out of the search", "notes", "is not a public string field in the search"},
		{"a field that Todo does not declare", "title", "does not declare the field"},
	} {
		t.Run("ST-DECL-INV58-T An index of "+c.name+" is refused", func(t *testing.T) {
			change := strings.Replace(index, "field: summary", "field: "+c.field, 1)
			wantFault(t, schemaFaults(t, todoFields(fields, "", []string{change}, "todo-summary-index expand"), "schema-change-entity"),
				`"todo-summary-index"`, `"Todo"`, `"`+c.field+`"`, c.says)
		})
	}
	t.Run("ST-DECL-INV58-T An index of a field of an entity that no collection lists is refused", func(t *testing.T) {
		service := strings.Replace(todoFields(fields, "", []string{index}, "todo-summary-index expand"), "operations: [create, read, update, delete, list]", "operations: [create, read]", 1)
		wantFault(t, schemaFaults(t, service, "schema-change-entity"), `"todo-summary-index"`, "no collection lists the entity")
	})
	t.Run("ST-DECL-INV58-T A second index of the same field is refused", func(t *testing.T) {
		again := strings.Replace(index, "todo-summary-index", "todo-summary-index-2", 1)
		wantFault(t, schemaFaults(t, todoFields(fields, "", []string{index, again}, "todo-summary-index expand", "todo-summary-index-2 expand"), "schema-change-entity"),
			`"todo-summary-index-2"`, "one index change builds its prefix index")
	})
	t.Run("ST-DECL-INV58-T An index before the add step of its field is refused, as the field is not there at its step", func(t *testing.T) {
		add := "{id: todo-summary-add, kind: add, entity: Todo, field: summary}"
		optional := append([]string{"{name: summary, type: string, optional: true}"}, fields[1:]...)
		wantFault(t, schemaFaults(t, todoFields(optional, "", []string{add, index}, "todo-summary-index expand", "todo-summary-add expand"), "schema-change-entity"),
			`"todo-summary-index"`, "does not declare the field")
		wantNoFault(t, schemaFaults(t, todoFields(optional, "", []string{add, index}, "todo-summary-add expand", "todo-summary-index expand")))
	})
	t.Run("ST-DECL-INV59-T An index with a contract step is refused", func(t *testing.T) {
		wantFault(t, schemaFaults(t, todoFields(fields, "", []string{index}, "todo-summary-index expand", "todo-summary-index contract"), "schema-step"),
			`"todo-summary-index"`, "a change of kind index has an expand step only")
	})
	t.Run("ST-DECL-INV61-T An index is not open at expand, so it needs no controller mode", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, todoFields(fields, "[api]", []string{index}, "todo-summary-index expand"), "schema-change-mode"))
	})
}
