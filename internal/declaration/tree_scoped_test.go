package declaration

import (
	"regexp"
	"strings"
	"testing"
)

// advised gives the permission line that a scoped-access warning tells to write, and its name.
func advised(t *testing.T, message string) (line, name string) {
	t.Helper()
	found := regexp.MustCompile(`permission ([a-z_]+) = .*$`).FindStringSubmatch(message)
	if found == nil {
		t.Fatalf("the warning gives no permission to write: %s", message)
	}
	return found[0], found[1]
}

// follow writes the permission of each scoped-access warning into the schema until there is none.
func follow(t *testing.T, service, schema string) string {
	t.Helper()
	for range 10 {
		warnings := ScopedAccessWarnings(readTD03(t, service), compileTD03(t, schema))
		if len(warnings) == 0 {
			return schema
		}
		line, name := advised(t, warnings[0].Message)
		start := strings.LastIndex(schema, "\tpermission "+name+" = ")
		if start < 0 {
			t.Fatalf("the schema has no permission %s", name)
		}
		end := start + strings.Index(schema[start:], "\n")
		schema = schema[:start] + "\t" + line + schema[end:]
	}
	t.Fatalf("the advice of the scoped-access warnings has no end; the schema is now:\n%s", schema)
	return ""
}

func TestTreeScopedAccess(t *testing.T) {
	const view, remove = "permission view = viewer + edit + space->view + parent->view", "permission remove = owner + space->add + parent->remove"
	t.Run("ST-DECL-INV118-T R: the advice of a scoped-access warning keeps what the schema proves for the rows below a row of a tree", func(t *testing.T) {
		for name, schema := range map[string]string{
			"the schema of the tree":                    treeSchema,
			"a proof through another permission":        change(t, treeSchema, view, "permission view = viewer + seen\n\tpermission seen = editor + (owner + parent->view)"),
			"a proof in a nested union":                 change(t, treeSchema, view, "permission view = space->view + (viewer + (edit + parent->view))"),
			"an arrow any":                              change(t, treeSchema, view, "permission view = viewer + space.any(view) + parent.any(view)"),
			"no term that needs the read of the parent": change(t, treeSchema, view, "permission view = viewer + parent->view"),
		} {
			before := readTD03(t, treeService)
			if !TreeCounts(before, compileTD03(t, schema), before.Entities[1]) {
				t.Fatalf("%s: the schema proves no count before the advice", name)
			}
			after := follow(t, treeService, schema)
			compiled := compileTD03(t, after)
			if !TreeCounts(before, compiled, before.Entities[1]) {
				t.Errorf("%s: the advice removes the proof for counts:\n%s", name, after)
			}
			if ok, reason := TreeRemovable(before, compiled, before.Entities[1]); !ok {
				t.Errorf("%s: the advice removes the proof for the delete (%s):\n%s", name, reason, after)
			}
			if faults := checkTD03(t, treeService, after); len(faults) != 0 {
				t.Errorf("%s: STEGO refuses its own advice: %+v", name, faults)
			}
			if warnings := TreeWarnings(before, compiled); len(warnings) != 0 {
				t.Errorf("%s: STEGO warns about its own advice: %+v", name, warnings)
			}
		}
	})
	t.Run("ST-DECL-INV118-T S: the text of the advice for a tree", func(t *testing.T) {
		of := func(service, schema, path string) string {
			for _, w := range ScopedAccessWarnings(readTD03(t, service), compileTD03(t, schema)) {
				if w.Path == path {
					return w.Message
				}
			}
			return ""
		}
		if got, want := of(treeService, treeSchema, "entities[1].permissions.read"), "permission view = ((viewer + edit) & space->view) + space->view + parent->view"; !strings.HasSuffix(got, want) {
			t.Errorf("the advice is %q, want it to end with %q", got, want)
		}
		if got, want := of(treeService, treeSchema, "entities[1].permissions.delete"), "permission remove = ((owner) & space->view) + space->add + parent->remove"; !strings.HasSuffix(got, want) {
			t.Errorf("the advice is %q, want it to end with %q", got, want)
		}
		// With no within, the row above can belong to another space, so its read stands for nothing.
		guarded := change(t, treeSchema, view, "permission view = ((viewer + edit) & space->view) + space->view + parent->view")
		for _, within := range []string{"", ", within: none"} {
			crossing := change(t, treeService, ", within: space_id", within)
			if got := of(crossing, guarded, "entities[1].permissions.read"); !strings.HasSuffix(got, "Add within: space_id to the reference parent_id, so that a row and the row above it have the same one. The permission can then stay as it is") {
				t.Errorf("within %q: the advice is %q, want the within alone", within, got)
			}
			if got := of(crossing, treeSchema, "entities[1].permissions.read"); !strings.Contains(got, "Add within: space_id to the reference parent_id") || !strings.HasSuffix(got, "+ space->view + parent->view") {
				t.Errorf("within %q: the advice is %q, want the within and the union", within, got)
			}
		}
		if got := of(treeService, guarded, "entities[1].permissions.read"); got != "" {
			t.Errorf("a guarded read of a tree is warned about: %s", got)
		}
		// A permission with no proof keeps the plain intersection, which adds no access.
		if got, want := of(treeService, change(t, treeSchema, remove, "permission remove = owner + space->add"), "entities[1].permissions.delete"), "permission remove = (owner + space->add) & space->view"; !strings.HasSuffix(got, want) {
			t.Errorf("the advice is %q, want it to end with %q", got, want)
		}
	})
}
