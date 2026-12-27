package gen

import (
	"regexp"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestPermanentID(t *testing.T) {
	changes := []types.SchemaChange{
		{ID: "doc-title-rename", Kind: "rename", Entity: "Doc", Field: "heading", From: "title"},
		{ID: "doc-title-rename-2", Kind: "rename", Entity: "Doc", Field: "headline", From: "heading"},
		{ID: "doc-headline-drop", Kind: "drop", Entity: "Doc", Field: "headline"},
		{ID: "doc-title-add", Kind: "add", Entity: "Doc", Field: "title"},
		{ID: "doc-drop", Kind: "drop", Entity: "Doc"},
		{ID: "doc-add", Kind: "add", Entity: "Doc"},
		{ID: "page-title-rename", Kind: "rename", Entity: "Page", Field: "heading", From: "title"},
	}
	history := []types.SchemaStep{
		{Change: "doc-title-rename", Phase: "expand"}, {Change: "doc-title-rename", Phase: "contract"},
		{Change: "doc-title-rename-2", Phase: "expand"}, {Change: "doc-title-rename-2", Phase: "contract"},
		{Change: "doc-headline-drop", Phase: "expand"}, {Change: "doc-headline-drop", Phase: "contract"},
		{Change: "doc-title-add", Phase: "expand"}, {Change: "page-title-rename", Phase: "expand"},
		{Change: "doc-drop", Phase: "expand"}, {Change: "doc-drop", Phase: "contract"}, {Change: "doc-add", Phase: "expand"},
	}
	at := func(steps int, field string) string { return FieldID(changes, history[:steps], "Doc", field) }
	t.Run("ST-DECL-INV125-T A renamed field keeps its permanent ID, and a field or an entity that takes a name of before gets another one", func(t *testing.T) {
		first := at(0, "title")
		if !regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`).MatchString(first) {
			t.Fatalf("the ID %q is not a UUID of version 8", first)
		}
		// A stored ID never changes, so the function that makes it never changes: this is its value for good.
		if want := "8f4e321b-5324-8483-b0ef-a99ced00a213"; first != want {
			t.Errorf("the ID of Doc.title of the first release is %s, want %s", first, want)
		}
		for steps, field := range map[int]string{1: "heading", 2: "heading", 3: "headline", 4: "headline"} {
			if got := at(steps, field); got != first {
				t.Errorf("after %d steps the ID of %s is %s, want %s of the first name", steps, field, got, first)
			}
		}
		if got := FieldID(changes, StepsBefore(history, "doc-headline-drop"), "Doc", "headline"); got != first {
			t.Errorf("the dropped field has the ID %s, want %s", got, first)
		}
		seen := map[string]string{first: "Doc.title of the first release"}
		for name, id := range map[string]string{
			"Doc.title of its own add step":    at(7, "title"),
			"Doc.title of the added Doc":       at(11, "title"),
			"Doc.name of the first release":    at(0, "name"),
			"Page.heading, renamed from title": FieldID(changes, history, "Page", "heading"),
			"Doc of the first release":         EntityID(changes, StepsBefore(history, "doc-drop"), "Doc"),
			"the added Doc":                    EntityID(changes, history, "Doc"),
			"Page":                             EntityID(changes, history, "Page"),
		} {
			if other, taken := seen[id]; taken {
				t.Errorf("%s has the ID of %s", name, other)
			}
			seen[id] = name
		}
		if EntityID(changes, history[:8], "Doc") != EntityID(changes, nil, "Doc") {
			t.Error("a change of a field changes the ID of its entity")
		}
		entities := FileFieldIDs([]types.Entity{{Name: "Doc", Fields: []types.Field{{Name: "title", Column: "headline", Type: types.FieldTypeFile}, {Name: "note", Type: types.FieldTypeString}}}}, changes, history[:4])
		if f := entities[0].Fields; f[0].PermanentID != first || f[1].PermanentID != "" {
			t.Errorf("the stored fields have the IDs %q and %q, want %s for the file field alone", f[0].PermanentID, f[1].PermanentID, first)
		}
	})
}
