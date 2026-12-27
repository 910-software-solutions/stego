package compiler

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/types"
)

// treeDeclaration has the tree Node, whose delete the schema does not prove for the rows below a row.
const treeDeclaration = `name: spaces
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
entities:
  - name: Node
    resource_type: node
    permissions: {read: view, delete: remove}
    tree: {parent: parent_id}
    references:
      parent_id: {relation: parent, permission: view}
    fields:
      - {name: parent_id, type: ref, to: Node, optional: true}
collections:
  nodes:
    entity: Node
    operations: [children, delete]
`

const treeDeclarationSchema = `definition user {}
definition node {
	relation owner: user
	relation parent: node
	permission view = owner + parent->view
	permission remove = owner
}
`

func TestTreeCompile(t *testing.T) {
	t.Run("ST-DECL-INV118-T M: validate and plan give the warning of a tree whose delete refuses a row with rows below it", func(t *testing.T) {
		project := t.TempDir()
		if err := os.MkdirAll(filepath.Join(project, "authz"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(project, "authz", "schema.zed"), treeDeclarationSchema)
		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(treeDeclaration), &service); err != nil {
			t.Fatal(err)
		}
		// scopedAccessWarnings gives the warnings of the schema that stego validate and stego plan print.
		warnings := scopedAccessWarnings(&service, project)
		if len(warnings) != 1 || warnings[0].Rule != "collection-tree" || warnings[0].Path != "collections.nodes.operations[1]" || !strings.Contains(warnings[0].Message, "409 tree.not_empty") {
			t.Fatalf("want the one warning of the delete, got %+v", warnings)
		}
	})
	t.Run("ST-DECL-INV118-T N: a tree that a head gives an entity of the base, or takes from it, is refused, because its table has a column and an index more", func(t *testing.T) {
		flat := string(userManagementBase(t))
		const entity = "  - name: User\n"
		tree := strings.Replace(flat, entity, entity+"    tree: {parent: org_id}\n", 1)
		if tree == flat {
			t.Fatal("the base has no User")
		}
		for _, c := range []struct{ name, base, head, says string }{
			{"a tree added", flat, tree, "to tenant owned, kind data, versioned false, generation_fields [], tree by org_id"},
			{"a tree removed", tree, flat, "changes the table settings of User from tenant owned, kind data, versioned false, generation_fields [], tree by org_id"},
		} {
			base := []byte(c.base)
			check, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: base, Record: recordFor(base)}, parseHead(t, c.head))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if !slices.ContainsFunc(check.Faults, func(f BaseFault) bool {
				return f.Rule == BaseCompatRule && f.Entity == "User" && strings.Contains(f.Message, c.says)
			}) {
				t.Errorf("%s: no fault says %q: %+v", c.name, c.says, check.Faults)
			}
		}
		// The settings of an entity with no tree are the text of a release before.
		if got := entitySettings(types.Entity{Name: "User"}); got != "tenant owned, kind data, versioned false, generation_fields []" {
			t.Errorf("the settings of an entity with no tree are %q", got)
		}
	})
	t.Run("ST-DECL-INV118-T O: the architecture model gives each operation of a tree the decision of read, and a service with no tree keeps its model and its view", func(t *testing.T) {
		in := nestedFixture(t)
		before, data := deriveFixture(t, in)
		if verbs := offeredVerbs(before); !slices.Equal(verbs, collectionVerbs) {
			t.Errorf("the view of a service with no tree has the operations %v", verbs)
		}
		// The folders of a shelf are the tree.
		in = nestedFixture(t)
		in.Service.Entities[1].Tree = &types.Tree{Parent: "parent_id"}
		in.Service.Entities[1].Fields = append(in.Service.Entities[1].Fields, types.Field{Name: "parent_id", Type: types.FieldTypeRef, To: "Folder", Optional: true})
		in.Service.Collections[2].Operations = append(in.Service.Collections[2].Operations, types.TreeOperations...)
		model, _ := deriveFixture(t, in)
		if verbs := offeredVerbs(model); !slices.Equal(verbs, append(slices.Clone(collectionVerbs), "children", "path", "size", "shared")) {
			t.Errorf("the view of a tree has the operations %v", verbs)
		}
		found := 0
		for _, check := range model.Access.Checks {
			verb, ok := strings.CutPrefix(check.Subject, "operation:shelf-folders.")
			if !ok || !types.Operation(verb).OfTree() {
				continue
			}
			found++
			if check.ResourceType != "folder" || check.Permission != "view" || check.Source.Declaration != "entities[1].permissions.read" {
				t.Errorf("%s decides %s#%s from %s, want the read of the folder", verb, check.ResourceType, check.Permission, check.Source.Declaration)
			}
			// The children of the top level are decided on the shelf, the path and the size only check that it is there,
			// and shared reads no shelf.
			decided := len(check.Ancestors) == 1 && check.Ancestors[0].Decided
			if want := verb == "children"; decided != want || (len(check.Ancestors) == 0) != (verb == "shared") {
				t.Errorf("%s has the ancestors %+v", verb, check.Ancestors)
			}
		}
		if found != 4 {
			t.Errorf("the model has %d operations of the tree, want 4", found)
		}
		if view, err := RenderArchitectureView(data); err != nil || bytes.Contains(view, []byte("offers children")) {
			t.Errorf("the view of a service with no tree names children, or fails: %v", err)
		}
	})
	t.Run("ST-DECL-INV118-T P: children and shared are lists, whose searched fields need the indexes of a list", func(t *testing.T) {
		for op := range types.ValidOperations {
			c := types.Collection{Entity: "Node", Operations: []types.Operation{op}}
			want := op == types.OpList || op == types.OpChildren || op == types.OpShared
			if c.Lists() != want || listed(&types.ServiceDeclaration{Collections: []types.Collection{c}}, "Node") != want {
				t.Errorf("a collection with %s alone lists %t, want %t", op, c.Lists(), want)
			}
		}
	})
}
