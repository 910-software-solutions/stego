package declaration

import (
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// treeService is a pooled declaration whose Node is a tree under a Space, with every key of a tree.
const treeService = `kind: service
name: spaces
archetype: rest-crud
language: go
base_path: /api/spaces/v1
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
entities:
  - name: Space
    resource_type: space
    permissions: {read: view, list: view}
    fields:
      - {name: name, type: string}
  - name: Node
    resource_type: node
    permissions: {read: view, list: view, create: public, update: edit, delete: remove}
    public_reasons: {create: the parent decides it}
    tree: {parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}
    references:
      space_id: {relation: space, permission: add}
      parent_id: {relation: parent, permission: add, within: space_id}
    fields:
      - {name: space_id, type: ref, to: Space}
      - {name: parent_id, type: ref, to: Node, optional: true}
      - {name: variant, type: enum, values: [folder, leaf]}
      - {name: name, type: string, max_length: 255}
collections:
  spaces:
    entity: Space
    operations: [read]
  nodes:
    entity: Node
    scope: {space_id: Space}
    operations: [create, read, update, delete, list, children, path, size, shared]
    can: [edit, remove]
    shared: [viewer, editor]
`

// treeSchema is the schema of treeService: each permission of a node holds for each node below it.
const treeSchema = `definition user {}
definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}
definition group {
	relation member: user | group#member
}
definition space {
	relation owner: user
	relation member: user | group#member
	permission add = owner
	permission view = owner + member
}
definition node {
	relation space: space
	relation parent: node
	relation owner: user
	relation viewer: user | group#member
	relation editor: user
	relation guest: user:*
	permission add = edit
	permission view = viewer + edit + space->view + parent->view
	permission edit = editor + remove + parent->edit
	permission remove = owner + space->add + parent->remove
}
`

// treeFaults gives the faults of ST-DECL-INV118 for the declaration and the schema: those of the rules of a tree.
func treeFaults(t *testing.T, service, schema string) []ValidationError {
	t.Helper()
	return slices.DeleteFunc(checkTD03(t, service, schema), func(f ValidationError) bool { return f.Rule != ruleEntityTree && f.Rule != ruleCollectionTree })
}

// wantTreeFault expects one fault of a tree at the path that names each text and ST-DECL-INV118.
func wantTreeFault(t *testing.T, faults []ValidationError, path string, texts ...string) {
	t.Helper()
	if len(faults) != 1 || faults[0].Path != path || !strings.Contains(faults[0].Message, "ST-DECL-INV118") {
		t.Errorf("want one fault of a tree at %s, got %+v", path, faults)
		return
	}
	for _, text := range texts {
		if !strings.Contains(faults[0].Message, text) {
			t.Errorf("the fault does not name %q: %s", text, faults[0].Message)
		}
	}
}

func TestTreeDeclaration(t *testing.T) {
	t.Run("ST-DECL-INV118-T A: a tree with every key is accepted with no fault and no warning, and its limits have defaults", func(t *testing.T) {
		expectAccepted(t, checkTD03(t, treeService, treeSchema))
		decl := readTD03(t, treeService)
		if warnings := append(Warnings(decl), TreeWarnings(decl, compileTD03(t, treeSchema))...); len(warnings) != 0 {
			t.Errorf("an accepted tree is warned about: %+v", warnings)
		}
		short := change(t, treeService, "tree: {parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}", "tree: {parent: parent_id}")
		expectAccepted(t, checkTD03(t, short, treeSchema))
		tree := readTD03(t, short).Entities[1].Tree
		if tree.Depth() != 20 || tree.Rows() != 10000 {
			t.Errorf("a tree with no limits has %d levels and %d rows, want 20 and 10000", tree.Depth(), tree.Rows())
		}
		for path, value := range map[string]int{"entities[1].tree.max_depth": 20, "entities[1].tree.max_rows": 10000} {
			if !slices.Contains(ResolvedSettings(readTD03(t, short)), Setting{Path: path, Value: value, Default: true}) || !slices.Contains(ResolvedSettings(decl), Setting{Path: path, Value: value}) {
				t.Errorf("the resolved settings do not hold %s as a default and as stated", path)
			}
		}
		// The parent may have each writable setting.
		for _, writable := range types.WritableValues {
			expectAccepted(t, treeFaults(t, change(t, treeService, "to: Node, optional: true}", "to: Node, optional: true, writable: "+writable+"}"), treeSchema))
		}
	})
	t.Run("ST-DECL-INV118-T B: a tree on an entity that cannot hold one, with another parent or a limit out of range is refused, naming the entity, the key and the fix", func(t *testing.T) {
		tree, parent := "{parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}", "{name: parent_id, type: ref, to: Node, optional: true}"
		for _, c := range []struct {
			name, old, new, path string
			texts                []string
		}{
			{"a shared entity", "    resource_type: node\n", "    resource_type: node\n    tenant: shared\n", "entities[1].tenant", []string{`"Node"`, "one tenant"}},
			{"no parent", tree, "{max_depth: 3}", "entities[1].tree.parent", []string{"names no parent"}},
			{"a parent that the entity does not declare", tree, "{parent: above_id}", "entities[1].tree.parent", []string{`"above_id"`, "to: Node"}},
			{"a parent that refers to another entity", tree, "{parent: space_id}", "entities[1].tree.parent", []string{`"space_id"`, "no reference of the entity to itself"}},
			{"a parent that is no reference", tree, "{parent: name}", "entities[1].tree.parent", []string{`"name"`}},
			{"a required parent", parent, "{name: parent_id, type: ref, to: Node}", "entities[1].tree.parent", []string{"is required", "optional: true"}},
			{"a parent with a default", parent, "{name: parent_id, type: ref, to: Node, optional: true, default: 3f2504e0-4f89-41d3-9a0c-0305e82c3301}", "entities[1].tree.parent", []string{"has the default", "remove the default"}},
			{"a computed parent", parent, "{name: parent_id, type: ref, to: Node, optional: true, computed: true, filled_by: x}", "entities[1].tree.parent", []string{"is computed"}},
			{"a pii parent", parent, "{name: parent_id, type: ref, to: Node, optional: true, sensitivity: pii}", "entities[1].tree.parent", []string{"sensitivity pii"}},
			{"a parent as an implicit field", "    can: [edit, remove]\n", "    can: [edit, remove]\n    implicit: {parent_id: 3f2504e0-4f89-41d3-9a0c-0305e82c3301}\n", "entities[1].tree.parent", []string{`collection "nodes"`, "implicit"}},
			{"one level", tree, "{parent: parent_id, max_depth: 1}", "entities[1].tree.max_depth", []string{"2 to 40"}},
			{"41 levels", tree, "{parent: parent_id, max_depth: 41}", "entities[1].tree.max_depth", []string{"max_depth is 41"}},
			{"levels that are not whole", tree, "{parent: parent_id, max_depth: 2.5}", "entities[1].tree.max_depth", []string{"max_depth is 2.5"}},
			{"no rows", tree, "{parent: parent_id, max_rows: 0}", "entities[1].tree.max_rows", []string{"1 to 100000"}},
			{"100,001 rows", tree, "{parent: parent_id, max_rows: 100001}", "entities[1].tree.max_rows", []string{"max_rows is 100001"}},
			{"rows that are not whole", tree, "{parent: parent_id, max_rows: 10.5}", "entities[1].tree.max_rows", []string{"max_rows is 10.5"}},
			{"a count by a field that the entity does not declare", tree, "{parent: parent_id, count_by: sort}", "entities[1].tree.count_by", []string{`"sort"`, "does not declare"}},
			{"a count by a string", tree, "{parent: parent_id, count_by: name}", "entities[1].tree.count_by", []string{`"name"`, "not enum"}},
			{"a count by a pii field", "{name: variant, type: enum, values: [folder, leaf]}", "{name: variant, type: enum, values: [folder, leaf], sensitivity: pii}", "entities[1].tree.count_by", []string{`"variant"`, "sensitivity pii"}},
			{"a field with the name of the column of a tree", "{name: name, type: string, max_length: 255}", "{name: tree_removed_at, type: string}", "entities[1].fields[3].name", []string{`"tree_removed_at"`, "another name"}},
			{"a permission of an operation of a tree", "delete: remove}", "delete: remove, children: view}", "entities[1].permissions.children", []string{"children", "read"}},
		} {
			faults := treeFaults(t, change(t, treeService, c.old, c.new), treeSchema)
			t.Run(c.name, func(t *testing.T) { wantTreeFault(t, faults, c.path, append(c.texts, `"Node"`)...) })
		}
		public := change(t, treeService, "decides it}", "decides it, size: a count is public}")
		wantTreeFault(t, treeFaults(t, public, treeSchema), "entities[1].public_reasons.size", "size", "read")
		scoped := treeService + "  below-nodes:\n    entity: Node\n    scope: {parent_id: Node}\n    operations: [list]\n"
		wantTreeFault(t, treeFaults(t, scoped, treeSchema), "entities[1].tree.parent", `scope field of the collection "below-nodes"`, "children")
		// With no resource type and with no authorization, nothing decides on the rows.
		decl := readTD03(t, treeService)
		decl.Entities[1].ResourceType = ""
		wantTreeFault(t, validateTrees(decl), "entities[1].resource_type", "no resource type")
		decl.Authorization = nil
		wantTreeFault(t, validateTrees(decl), "entities[1].tree", "binds no authorization")
		decl = readTD03(t, treeService)
		decl.Entities[1].Kind = "ledger"
		wantTreeFault(t, validateTrees(decl), "entities[1].kind", "kind ledger")
	})
	t.Run("ST-DECL-INV118-T C: a parent held within no field is warned about, and it is refused when a collection with children, path or size has another scope field", func(t *testing.T) {
		held := "parent_id: {relation: parent, permission: add, within: space_id}"
		for _, open := range []struct{ reference, found string }{{"parent_id: {relation: parent, permission: add}", ""}, {"parent_id: {relation: parent, permission: add, within: none}", "none"}} {
			for _, operation := range []string{"children", "path", "size"} {
				service := change(t, change(t, treeService, held, open.reference), "children, path, size, shared", operation+", shared")
				if operation == "path" || operation == "size" {
					service = change(t, service, "    can: [edit, remove]\n", "    can: [edit]\n")
				}
				faults := treeFaults(t, service, treeSchema)
				wantTreeFault(t, faults, "entities[1].references.parent_id.within", `"nodes"`, operation, "within: space_id")
				if len(faults) == 1 && faults[0].Found != open.found {
					t.Errorf("the fault found %q, want %q", faults[0].Found, open.found)
				}
			}
			// The operation shared reads no row above or below another.
			expectAccepted(t, treeFaults(t, change(t, change(t, treeService, held, open.reference), "children, path, size, shared", "shared"), treeSchema))
		}
		loose := change(t, change(t, treeService, held, "parent_id: {relation: parent, permission: add}"), "    scope: {space_id: Space}\n", "")
		if warnings := WithinWarnings(readTD03(t, loose)); len(warnings) != 1 || warnings[0].Path != "entities[1].references.parent_id" ||
			!slices.Equal(warnings[0].Allowed, []string{"space_id", "none"}) || !strings.Contains(warnings[0].Message, `is a tree by its parent "parent_id"`) ||
			!strings.Contains(warnings[0].Message, "within: space_id") || !strings.Contains(warnings[0].Message, "within: none") {
			t.Errorf("want one warning that a tree may hold the rows of two spaces, got %+v", warnings)
		}
		if warnings := WithinWarnings(readTD03(t, treeService)); len(warnings) != 0 {
			t.Errorf("a parent held within the space is warned about: %+v", warnings)
		}
	})
}

func TestTreeCollections(t *testing.T) {
	t.Run("ST-DECL-INV118-T D: an operation, can or shared of a tree that a collection cannot have is refused, naming the collection, the key and the fix", func(t *testing.T) {
		operations := "operations: [create, read, update, delete, list, children, path, size, shared]"
		for _, c := range []struct {
			name, old, new, path string
			texts                []string
		}{
			{"a permission two times in can", "can: [edit, remove]", "can: [edit, edit]", "collections.nodes.can[1]", []string{`"edit"`, "two times"}},
			{"a relation in can", "can: [edit, remove]", "can: [viewer]", "collections.nodes.can[0]", []string{`"viewer"`, "no permission of node"}},
			{"a relation two times in shared", "shared: [viewer, editor]", "shared: [viewer, viewer]", "collections.nodes.shared[1]", []string{`"viewer"`, "two times"}},
			{"a permission in shared", "shared: [viewer, editor]", "shared: [view]", "collections.nodes.shared[0]", []string{`"view"`, "no relation of node"}},
			{"a relation that admits no person in shared", "shared: [viewer, editor]", "shared: [parent]", "collections.nodes.shared[0]", []string{`"parent"`, "user"}},
			{"a relation that admits only a wildcard in shared", "shared: [viewer, editor]", "shared: [guest]", "collections.nodes.shared[0]", []string{`"guest"`}},
			{"shared with no relation", "    shared: [viewer, editor]\n", "", "collections.nodes.shared", []string{"no key shared"}},
			{"a relation of shared with no operation", "size, shared]", "size]", "collections.nodes.shared", []string{"operation shared"}},
			{"a field can", "{name: name, type: string, max_length: 255}", "{name: can, type: string}", "entities[1].fields[3].name", []string{`"can"`, "another name"}},
			{"a field children", "{name: name, type: string, max_length: 255}", "{name: children, type: int32}", "entities[1].fields[3].name", []string{`"children"`, "another name"}},
			{"an implicit field beside a list of children", "    can: [edit, remove]\n", "    can: [edit, remove]\n    implicit: {variant: leaf}\n", "collections.nodes.implicit", []string{"children, path and size", "the rows above and below a row can be in the other part"}},
			{"a public read", "read: view, list: view, create", "read: public, list: view, create", "entities[1].permissions.read", []string{"children, path, size and shared", "public", "such as view"}},
		} {
			service := change(t, treeService, c.old, c.new)
			if c.name == "a public read" {
				// A public read proves no count, which has its own fault (case E).
				service = change(t, change(t, service, "path, size, shared]", "path, shared]"), ", count_by: variant", "")
				service = change(t, service, "decides it}", "decides it, read: each node is public}")
				c.texts[0] = "children, path and shared"
			}
			faults := treeFaults(t, service, treeSchema)
			t.Run(c.name, func(t *testing.T) { wantTreeFault(t, faults, c.path, append(c.texts, `"nodes"`)...) })
		}
		only := func(text string) string { return change(t, treeService, operations, "operations: ["+text+"]") }
		wantTreeFault(t, treeFaults(t, change(t, only("read, path"), "    shared: [viewer, editor]\n", ""), treeSchema), "collections.nodes.can", "neither the operation children nor shared")
		many := change(t, treeService, "can: [edit, remove]", "can: [edit, remove, view, add, a, b, c, d, e]")
		wantTreeFault(t, slices.DeleteFunc(treeFaults(t, many, treeSchema), func(f ValidationError) bool { return f.Path != "collections.nodes.can" }), "collections.nodes.can", "9 permissions", "at most 8")
		// The permission of read is named one time for the collection: by this rule when no collection has the
		// operation read, and by the coverage of the operation read else.
		unread := change(t, change(t, change(t, only("children, path, shared"), "{read: view, list: view, create: public, ", "{list: view, create: public, "), ", count_by: variant", ""), "can: [edit, remove]", "can: [edit]")
		wantTreeFault(t, treeFaults(t, unread, treeSchema), "entities[1].permissions.read", "names no permission", "resource type node")
		read := checkTD03(t, change(t, unread, "[children, path, shared]", "[read, children, path, shared]"), treeSchema)
		if fault := expectOneFault(t, read, "authorization-coverage", "nodes.read"); len(read) != 1 {
			t.Errorf("want the one fault %+v, got %+v", fault, read)
		}
		// An entity with no tree has none of the operations.
		flat := change(t, treeService, "    tree: {parent: parent_id, max_depth: 20, max_rows: 10000, count_by: variant}\n", "")
		faults := treeFaults(t, flat, treeSchema)
		if len(faults) != 4 {
			t.Errorf("want one fault for each operation of an entity with no tree, got %+v", faults)
		}
		for i, op := range types.TreeOperations {
			if i < len(faults) && (faults[i].Path != fmt.Sprintf("collections.nodes.operations[%d]", 5+i) || !strings.Contains(faults[i].Message, fmt.Sprintf("the operation %q", op)) || !strings.Contains(faults[i].Message, "declares no tree")) {
				t.Errorf("the fault of %s: %+v", op, faults[i])
			}
		}
	})
	t.Run("ST-DECL-INV118-T E: size and count_by are refused when the schema does not prove that the read of a row holds for each row below it, and children then gives no counts", func(t *testing.T) {
		view, relation := "permission view = viewer + edit + space->view + parent->view", "relation parent: node"
		for _, c := range []struct {
			name, view, relation string
			proved               bool
		}{
			{"a term of the union", view, relation, true},
			{"an arrow any", "permission view = viewer + parent.any(view)", relation, true},
			{"a nested union through another permission", "permission view = viewer + seen\n\tpermission seen = editor + (owner + parent->view)", relation, true},
			{"an arrow to a wider permission", "permission wide = viewer + view\n\tpermission view = viewer + parent->wide", relation, true},
			{"no arrow", "permission view = viewer + space->view", relation, false},
			{"an arrow to another permission", "permission view = viewer + edit + parent->edit", relation, false},
			{"an intersection", "permission view = (viewer + parent->view) & space->view", relation, false},
			{"an exclusion", "permission view = (viewer + parent->view) - guest", relation, false},
			{"an arrow all", "permission view = viewer + parent.all(view)", relation, false},
			{"a parent of two types", view, "relation parent: node | space", false},
			{"a parent with a relation of its type", view, "relation parent: node | node#viewer", false},
			{"a parent with a caveat", view, "relation parent: node with only_on", false},
		} {
			schema := change(t, change(t, treeSchema, view, c.view), relation, c.relation) + "caveat only_on(day int) {\n\tday > 0\n}\n"
			decl := readTD03(t, treeService)
			if got := TreeCounts(decl, compileTD03(t, schema), decl.Entities[1]); got != c.proved {
				t.Errorf("%s: TreeCounts gives %t, want %t", c.name, got, c.proved)
			}
			faults := treeFaults(t, treeService, schema)
			if c.proved {
				expectAccepted(t, faults)
				continue
			}
			if len(faults) != 2 || faults[0].Path != "collections.nodes.operations[7]" || faults[1].Path != "entities[1].tree.count_by" ||
				!strings.Contains(faults[0].Message, "parent->view") || !strings.Contains(faults[0].Message, "remove size") || !strings.Contains(faults[1].Message, "remove count_by") {
				t.Errorf("%s: want a fault of size and one of count_by, got %+v", c.name, faults)
			}
			// Without both, the tree is accepted: its list of children gives no counts.
			expectAccepted(t, treeFaults(t, change(t, change(t, treeService, ", size, shared", ", shared"), ", count_by: variant", ""), schema))
		}
	})
	t.Run("ST-DECL-INV118-T F: a delete that cannot take the rows below a row with it is warned about, with the reason and the fix", func(t *testing.T) {
		warned := func(service, schema string) []ValidationError {
			t.Helper()
			return TreeWarnings(readTD03(t, service), compileTD03(t, schema))
		}
		remove := "permission remove = owner + space->add + parent->remove"
		link := "      - {name: name, type: string, max_length: 255}\n"
		for _, c := range []struct {
			name, service, schema string
			texts                 []string
		}{
			{"a delete that the schema does not prove", treeService, change(t, treeSchema, remove, "permission remove = owner + space->add"), []string{"does not prove that the permission remove of node", "parent->remove"}},
			{"a public delete", change(t, change(t, treeService, "delete: remove}", "delete: public}"), "decides it}", "decides it, delete: each node is open}"), treeSchema, []string{"delete of entity \"Node\" is public"}},
			{"another entity that refers to the tree", change(t, treeService, "collections:\n", "  - name: Mark\n    resource_type: mark\n    references:\n      node_id: {relation: node, permission: view}\n    fields:\n      - {name: node_id, type: ref, to: Node}\ncollections:\n"), treeSchema, []string{`field "node_id" of Mark`}},
			{"a dropped entity that refers to the tree", change(t, treeService, "collections:\n", "  - name: Mark\n    dropped_by: drop-mark\n    fields:\n      - {name: node_id, type: ref, to: Node}\ncollections:\n"), treeSchema, []string{`field "node_id" of Mark`}},
			{"a second reference of the entity to itself", change(t, treeService, link, link+"      - {name: source_id, type: ref, to: Node, optional: true}\n"), treeSchema, []string{`field "source_id" of Node`}},
		} {
			warnings := warned(c.service, c.schema)
			if len(warnings) != 1 || warnings[0].Rule != "collection-tree" || warnings[0].Path != "collections.nodes.operations[3]" {
				t.Errorf("%s: want one warning at the delete, got %+v", c.name, warnings)
				continue
			}
			for _, text := range append(c.texts, "409 tree.not_empty", "ST-DECL-INV118") {
				if !strings.Contains(warnings[0].Message, text) {
					t.Errorf("%s: the warning does not name %q: %s", c.name, text, warnings[0].Message)
				}
			}
			// A collection with no delete needs no warning.
			if warnings := warned(change(t, c.service, "update, delete, list", "update, list"), c.schema); len(warnings) != 0 {
				t.Errorf("%s: a collection with no delete is warned about: %+v", c.name, warnings)
			}
		}
		decl := readTD03(t, treeService)
		if ok, reason := TreeRemovable(decl, compileTD03(t, treeSchema), decl.Entities[1]); !ok || reason != "" {
			t.Errorf("a tree whose delete the schema proves is not removable: %s", reason)
		}
	})
	t.Run("ST-DECL-INV118-T G: a relation that each create gives its caller is warned about in shared", func(t *testing.T) {
		service := change(t, change(t, treeService, "    references:\n      space_id", "    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\n    references:\n      space_id"), "shared: [viewer, editor]", "shared: [viewer, owner]")
		expectAccepted(t, checkTD03(t, service, treeSchema))
		warnings := TreeWarnings(readTD03(t, service), compileTD03(t, treeSchema))
		if len(warnings) != 1 || warnings[0].Path != "collections.nodes.shared[1]" || warnings[0].Found != "owner" || !strings.Contains(warnings[0].Message, "each create of Node gives this relation to its caller") {
			t.Errorf("want one warning of owner, got %+v", warnings)
		}
	})
	t.Run("ST-DECL-INV118-T H: an operation of a tree is a read that the permission of read decides, in each place that lists the operations", func(t *testing.T) {
		for _, op := range types.TreeOperations {
			if op.DecidedBy() != types.OpRead || writesRows(op) || writeOperations[op] || operationMethods[op] != "GET" || !types.ValidOperations[op] {
				t.Errorf("%s: decided by %s, writes %t, method %s", op, op.DecidedBy(), writesRows(op), operationMethods[op])
			}
		}
		for op := range types.ValidOperations {
			if operationMethods[op] == "" {
				t.Errorf("the operation %s has no method", op)
			}
			if !op.OfTree() && op != types.OpListTrash && op != types.OpListArchive && op.DecidedBy() != op {
				t.Errorf("the operation %s is decided by %s", op, op.DecidedBy())
			}
		}
		// The read decides on the row alone also through children, path and size of a scoped collection, so the warning
		// of a permission that does not need the read of the parent comes for them too (ST-SUP-Q156).
		for _, op := range types.TreeOperations {
			service := change(t, treeService, "[create, read, update, delete, list, children, path, size, shared]", "["+string(op)+"]")
			warnings := ScopedAccessWarnings(readTD03(t, service), compileTD03(t, treeSchema))
			if want := op != types.OpShared; (len(warnings) == 1 && warnings[0].Path == "entities[1].permissions.read" && strings.Contains(warnings[0].Message, "the "+string(op)+" of collections.nodes")) != want || !want && len(warnings) != 0 {
				t.Errorf("%s: got %+v, want a scoped-access warning %t", op, warnings, want)
			}
		}
	})
	t.Run("ST-DECL-INV118-T I: a declaration with none of the keys has the same YAML and JSON as before them", func(t *testing.T) {
		entity, collection := types.Entity{Name: "Space", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}, types.Collection{Name: "spaces", Entity: "Space"}
		for _, encode := range []func(any) ([]byte, error){json.Marshal, yaml.Marshal} {
			for _, value := range []any{entity, entity.Fields[0], collection} {
				data, err := encode(value)
				if err != nil {
					t.Fatal(err)
				}
				for _, key := range []string{"tree", "valuefrom", "value_from", `"can"`, "can:", "shared"} {
					if strings.Contains(strings.ToLower(string(data)), key) {
						t.Errorf("%T with no %s encodes it: %s", value, key, data)
					}
				}
			}
		}
	})
}

// stepSchema gives a schema whose node has the relations owner, viewer, editor, space and parent and the given
// permissions.
func stepSchema(permissions string) string {
	return "definition user {}\ndefinition group {\n\trelation member: user | group#member\n}\ndefinition space {\n\trelation member: user\n\tpermission read = member\n}\n" +
		"definition node {\n\trelation owner: user\n\trelation viewer: user\n\trelation editor: user | group#member\n\trelation parent: node\n\trelation space: space\n" + permissions + "}\n"
}

func TestTreeDepth(t *testing.T) {
	service := func(entity types.Entity, others ...types.Entity) *types.ServiceDeclaration {
		return &types.ServiceDeclaration{Authorization: &types.Authorization{}, Entities: append([]types.Entity{entity}, others...)}
	}
	node := types.Entity{Name: "Node", Tree: &types.Tree{Parent: "parent_id"}, EntityAuthorization: types.EntityAuthorization{ResourceType: "node",
		Permissions: map[types.Operation]string{types.OpList: "view"}, References: map[string]types.Reference{"parent_id": {Relation: "parent"}}}}
	small := node
	small.ExpectedCardinality = types.CardinalitySmall
	mark := types.Entity{Name: "Mark", EntityAuthorization: types.EntityAuthorization{ResourceType: "mark"}}
	t.Run("ST-DECL-INV118-T J: the steps of a permission grow by the steps of one level, and each other cycle counts one round", func(t *testing.T) {
		for _, c := range []struct {
			name, permissions string
			entity            types.Entity
			want              func(levels int) int
			permission        string
		}{
			{"a relation and the parent", "\tpermission view = viewer + parent->view\n", node, func(l int) int { return l + 1 }, "view"},
			{"two permissions on each level", "\tpermission view = viewer + above\n\tpermission above = owner + parent->view\n", node, func(l int) int { return 2*l + 1 }, "view"},
			{"a chain at the top", "\tpermission view = viewer + parent->view + edit\n\tpermission edit = owner + parent->edit\n", node, func(l int) int { return l + 2 }, "view"},
			{"a permission of another type", "\tpermission view = parent->view + space->read\n", node, func(l int) int { return l + 2 }, "view"},
			{"a group in a group", "\tpermission view = editor + parent->view\n", node, func(l int) int { return l + 3 }, "view"},
			{"an intersection", "\tpermission view = (viewer + parent->view) & (owner + parent->view)\n", node, func(l int) int { return l + 1 }, "view"},
			{"a resource search", "\tpermission view = viewer + parent->view\n", small, func(l int) int { return l + 2 }, "view"},
			{"a resource search with checks", "\tpermission view = viewer + parent.all(view)\n", small, func(l int) int { return 2*(l+1) + 1 }, "view"},
		} {
			schema := compileTD03(t, stepSchema(c.permissions))
			for _, levels := range []int{2, 20, 40} {
				got := TreeSteps(service(c.entity), schema, c.entity, levels)
				if got.Steps != c.want(levels) || got.Permission != c.permission || got.ResourceType != "node" || got.Repeats != (c.name == "a group in a group") {
					t.Errorf("%s with %d levels: got %+v, want %d steps of %s", c.name, levels, got, c.want(levels), c.permission)
				}
			}
		}
		// A type that reaches the tree grows with it.
		schema := compileTD03(t, stepSchema("\tpermission view = viewer + parent->view\n")+"definition mark {\n\trelation node: node\n\tpermission see = node->view\n}\n")
		if got := TreeSteps(service(node, mark), schema, node, 20); got.Steps != 22 || got.ResourceType != "mark" || got.Permission != "see" {
			t.Errorf("a permission of another type that reaches the tree: got %+v, want 22 steps of mark#see", got)
		}
	})
	t.Run("ST-DECL-INV118-T K: a max_depth that needs more than 50 steps is refused, naming the permission, its steps and the largest that fits", func(t *testing.T) {
		levels := func(depth string) string {
			return change(t, treeService, "max_depth: 20", "max_depth: "+depth)
		}
		expectAccepted(t, treeFaults(t, levels("40"), treeSchema))
		// Three steps on each level but the first, whose way to the owner of the space takes five: 16 levels take
		// 50 steps, and 17 levels 53.
		deep := change(t, treeSchema, "space->view + parent->view", "space->view + above\n\tpermission above = editor + over\n\tpermission over = owner + parent->view")
		expectAccepted(t, treeFaults(t, levels("16"), deep))
		faults := treeFaults(t, levels("17"), deep)
		if len(faults) != 1 || faults[0].Path != "entities[1].tree.max_depth" || faults[0].Found != "17" {
			t.Fatalf("want one fault of max_depth, got %+v", faults)
		}
		decl := readTD03(t, levels("17"))
		fits := 0
		for l := 2; l <= 40; l++ {
			if TreeSteps(decl, compileTD03(t, deep), decl.Entities[1], l).Steps <= MaxDispatchSteps {
				fits = l
			}
		}
		for _, text := range []string{"the permission view of node", "needs 53 steps", "takes at most 50", fmt.Sprintf("give max_depth: %d,", fits), "a group in a group"} {
			if !strings.Contains(faults[0].Message, text) {
				t.Errorf("the fault does not name %q: %s", text, faults[0].Message)
			}
		}
		if fits != 16 {
			t.Errorf("%d levels fit, want 16", fits)
		}
		// The default is held to the same limit.
		omitted := change(t, treeService, "max_depth: 20, ", "")
		if faults := treeFaults(t, omitted, deep); len(faults) != 1 || !strings.Contains(faults[0].Message, "max_depth 20, the value when it is left out, but") {
			t.Errorf("want one fault of the default, got %+v", faults)
		}
		// A schema that no depth fits says so.
		var chain strings.Builder
		for i := range 60 {
			fmt.Fprintf(&chain, "\tpermission hop%d = owner + hop%d\n", i, i+1)
		}
		long := change(t, treeSchema, "\tpermission add = edit\n", "\tpermission add = edit\n"+chain.String()+"\tpermission hop60 = owner\n")
		if faults := treeFaults(t, treeService, long); len(faults) != 1 || !strings.Contains(faults[0].Message, "no max_depth fits this schema") {
			t.Errorf("want one fault that no max_depth fits, got %+v", faults)
		}
	})
}

func TestTreeRemovalNames(t *testing.T) {
	adopt := func(changes, steps string) string {
		return treeService + "schema_changes:\n" + changes + "schema_history:\n" + steps
	}
	const change, step = "  - {id: node-tree, kind: tree, entity: Node, field: parent_id}\n", "  - {change: node-tree, phase: expand}\n"
	t.Run("ST-DECL-INV57-T A tree change with its field and its expand step is accepted, and one with no field or another value is refused", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, adopt(change, step)))
		wantFault(t, schemaFaults(t, adopt("  - {id: node-tree, kind: tree, entity: Node}\n", step), "schema-change-kind"), `"node-tree"`, "no field")
		wantFault(t, schemaFaults(t, adopt(strings.Replace(change, "}", ", from: name}", 1), step), "schema-change-kind"), `"node-tree"`, "from")
	})
	for _, c := range []struct{ name, changes, steps, says string }{
		{"a field that is not the parent", strings.Replace(change, "parent_id", "space_id", 1), step, "the entity declares no tree with this parent"},
		{"an entity that is no tree", "  - {id: node-tree, kind: tree, entity: Space, field: name}\n", step, "the entity declares no tree with this parent"},
		{"an entity that another change made a tree", "  - {id: first, kind: tree, entity: Node, field: parent_id}\n" + change, "  - {change: first, phase: expand}\n" + step, `"first" makes the entity a tree too`},
		{"an entity that a later change adds", "  - {id: node-add, kind: add, entity: Node}\n" + change, step + "  - {change: node-add, phase: expand}\n", "declares no such entity"},
		{"a parent whose key a within change before it adds", "  - {id: node-within, kind: within, entity: Node, field: parent_id}\n" + change, "  - {change: node-within, phase: expand}\n" + step, "the step of the tree adds the key too"},
	} {
		t.Run("ST-DECL-INV58-T A tree change of "+c.name+" is refused", func(t *testing.T) {
			faults := schemaFaults(t, adopt(c.changes, c.steps), "schema-change-entity")
			if !slices.ContainsFunc(faults, func(f ValidationError) bool { return strings.Contains(f.Message, c.says) }) {
				t.Errorf("no fault says %q: %v", c.says, faults)
			}
		})
	}
	t.Run("ST-DECL-INV58-T A tree change of an entity that an add step of a release before brought is accepted", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, adopt("  - {id: node-add, kind: add, entity: Node}\n"+change, "  - {change: node-add, phase: expand}\n"+step)))
	})
	t.Run("ST-DECL-INV58-T A drop of the column tree_removed_at that STEGO adds to the table of a tree is refused", func(t *testing.T) {
		drop := "  - {id: mark-drop, kind: drop, entity: Node, field: tree_removed_at, definition: \"timestamp, after name\"}\n"
		wantFault(t, schemaFaults(t, adopt(drop, "  - {change: mark-drop, phase: expand}\n"), "schema-change-entity"), "adds to the table of a tree itself")
	})
	t.Run("ST-DECL-INV59-T A tree change with a contract step is refused", func(t *testing.T) {
		wantFault(t, schemaFaults(t, adopt(change, step+"  - {change: node-tree, phase: contract}\n"), "schema-step"), `"node-tree"`, "a change of kind tree has an expand step only")
	})
	t.Run("ST-DECL-INV61-T A tree change is not open at expand, so it needs no controller mode", func(t *testing.T) {
		wantNoFault(t, schemaFaults(t, adopt(change, step)+"modes: [api]\n", "schema-change-mode"))
	})
	t.Run("ST-DECL-INV118-T Q: no effect names the destination of the removal of a tree, and no worker of a service with a tree has the name of its worker", func(t *testing.T) {
		// The names are those of the runtime library.
		runtime, err := os.ReadFile("../../registry/runtime/command/tree.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, text := range []string{`TreeRemovalDestination = "` + treeRemovalDestination + `"`, `TreeRemovalWorker = "` + treeRemovalWorker + `"`} {
			if !strings.Contains(string(runtime), text) {
				t.Errorf("the runtime library does not hold %s", text)
			}
		}
		effects := []types.Effect{{Destination: treeRemovalDestination, Name: "tree.remove"}}
		// Also when a component declares the destination.
		facts := Facts{Destinations: map[string]bool{treeRemovalDestination: true}}
		if faults := effectFaults("command", "remove-node", "commands[0]", effects, "", facts); len(faults) != 1 || !strings.Contains(faults[0].Message, "only through the delete of their root") {
			t.Errorf("the effect gives %+v", faults)
		}
		service := &types.ServiceDeclaration{Workers: []types.Worker{{Name: treeRemovalWorker}}, Entities: []types.Entity{{Name: "Node"}}}
		if faults := validateWorkerNames(service); len(faults) != 0 {
			t.Errorf("a service with no tree gives %+v", faults)
		}
		service.Entities[0].Tree = &types.Tree{Parent: "parent_id"}
		if faults := validateWorkerNames(service); len(faults) != 1 || faults[0].Path != "workers[0].name" || !strings.Contains(faults[0].Message, "give the worker another name") {
			t.Errorf("a service with a tree gives %+v", faults)
		}
	})
	t.Run("ST-DECL-INV128-T Q: no worker of a service with a trash has the name of the job that empties it", func(t *testing.T) {
		runtime, err := os.ReadFile("../../registry/runtime/command/purge.go")
		if err != nil {
			t.Fatal(err)
		}
		if text := `TrashPurgeWorker = "` + trashPurgeWorker + `"`; !strings.Contains(string(runtime), text) {
			t.Errorf("the runtime library does not hold %s", text)
		}
		service := &types.ServiceDeclaration{Workers: []types.Worker{{Name: trashPurgeWorker}}, Entities: []types.Entity{{Name: "Node", Archive: true}}}
		if faults := validateWorkerNames(service); len(faults) != 0 {
			t.Errorf("a service with no trash gives %+v", faults)
		}
		service.Entities[0].Trash = &types.Trash{}
		if faults := validateWorkerNames(service); len(faults) != 1 || faults[0].Path != "workers[0].name" || !strings.Contains(faults[0].Message, "give the worker another name") {
			t.Errorf("a service with a trash gives %+v", faults)
		}
	})
}
