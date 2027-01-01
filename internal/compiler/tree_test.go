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
	t.Run("ST-DECL-INV118-T N: a tree that a head gives an entity of the base is refused with the tree step to declare and passes with it, and one that it removes or moves is refused", func(t *testing.T) {
		flat := string(userManagementBase(t))
		const entity = "  - name: User\n"
		tree := strings.Replace(flat, entity, entity+"    tree: {parent: org_id}\n", 1)
		if tree == flat {
			t.Fatal("the base has no User")
		}
		stepped := withChanges(tree, "  - {id: user-tree, kind: tree, entity: User, field: org_id}\n", "  - {change: user-tree, phase: expand}\n")
		for _, c := range []struct {
			name, base, head string
			says             []string
			suggest          bool
		}{
			{"a tree added", flat, tree, []string{"makes User a tree by org_id", "declare a tree step"}, true},
			{"a tree removed", tree, flat, []string{"takes the tree by org_id from User", "keep the tree", "children, path, size, shared"}, false},
			{"a tree moved", tree, strings.Replace(tree, "parent: org_id", "parent: name", 1), []string{"moves the tree of User from the parent org_id to name", "keep the parent org_id"}, false},
			{"a tree with its step", flat, stepped, nil, false},
			{"a tree of the base", stepped, stepped, nil, false},
		} {
			base := []byte(c.base)
			check, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: base, Record: recordFor(base)}, parseHead(t, c.head))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if c.says == nil {
				if len(check.Faults) != 0 {
					t.Errorf("%s: %+v, want no fault", c.name, check.Faults)
				}
				continue
			}
			if len(check.Faults) != 1 || check.Faults[0].Rule != BaseCompatRule || check.Faults[0].Entity != "User" {
				t.Errorf("%s: %+v, want one fault of User", c.name, check.Faults)
				continue
			}
			for _, part := range c.says {
				if !strings.Contains(check.Faults[0].Message, part) {
					t.Errorf("%s: the fault does not say %q: %s", c.name, part, check.Faults[0].Message)
				}
			}
			want := []SuggestedChange{{ID: "user-tree", Kind: "tree", Entity: "User", Field: "org_id", Phase: "expand"}}
			if c.suggest != slices.Equal(check.Faults[0].Declare, want) {
				t.Errorf("%s: the fault suggests %+v", c.name, check.Faults[0].Declare)
			}
		}
	})
	t.Run("ST-DECL-INV130-T G: a reference of the base that a head lets follow is refused with the follows step to declare and passes with it, and one that it takes follows from is refused with the unfollows step and passes after it", func(t *testing.T) {
		flat := string(userManagementBase(t))
		const reference = "      org_id: {relation: organization, permission: edit"
		follows := strings.Replace(flat, reference, reference+", follows: true", 1)
		if follows == flat {
			t.Fatal("the base has no reference org_id of User")
		}
		stepped := withChanges(follows, "  - {id: user-org-id-follows, kind: follows, entity: User, field: org_id}\n", "  - {change: user-org-id-follows, phase: expand}\n")
		const end, expand, contract = "  - {id: user-ends, kind: unfollows, entity: User, field: org_id}\n", "  - {change: user-ends, phase: expand}\n", "  - {change: user-ends, phase: contract}\n"
		ending, ended := withChanges(follows, end, expand), withChanges(flat, end, expand+contract)
		for _, c := range []struct {
			name, base, head, says string
			suggest                []SuggestedChange
		}{
			{"the first release of an unfollows", follows, ending, "", nil},
			{"the second release of an unfollows", ending, ended, "", nil},
			{"follows removed at expand", ending, withChanges(flat, end, expand), "user-ends has no contract step", []SuggestedChange{{ID: "user-ends", Kind: "unfollows", Entity: "User", Field: "org_id", Phase: "contract"}}},
			{"both steps in one release", follows, ended, "its expand and its contract step in one release", []SuggestedChange{{ID: "user-ends", Kind: "unfollows", Entity: "User", Field: "org_id", Phase: "expand"}}},
			{"follows added", flat, follows, "lets the rows of User follow Organization by org_id, which no schema step declares", []SuggestedChange{{ID: "user-org-id-follows", Kind: "follows", Entity: "User", Field: "org_id", Phase: "expand"}}},
			{"follows removed", stepped, flat, "takes follows from the reference org_id of User", []SuggestedChange{{ID: "user-org-id-unfollows", Kind: "unfollows", Entity: "User", Field: "org_id", Phase: "expand"}}},
			{"follows with its step", flat, stepped, "", nil},
			{"follows of the base", stepped, stepped, "", nil},
		} {
			base := []byte(c.base)
			check, err := CheckBase(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: base, Record: recordFor(base)}, parseHead(t, c.head))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			if c.says == "" && len(check.Faults) != 0 {
				t.Errorf("%s: %+v, want no fault", c.name, check.Faults)
			} else if c.says != "" && !slices.ContainsFunc(check.Faults, func(f BaseFault) bool {
				return strings.Contains(f.Message, c.says) && slices.Equal(f.Declare, c.suggest)
			}) {
				t.Errorf("%s: %+v, want %q with %+v", c.name, check.Faults, c.says, c.suggest)
			}
		}
	})
	t.Run("ST-DECL-INV118-T O: the architecture model gives each operation of a tree the decision of read, and a service with no tree keeps its model and its view", func(t *testing.T) {
		in := nestedFixture(t)
		before, data := deriveFixture(t, in)
		if verbs := matrixVerbs(before); !slices.Equal(verbs, collectionVerbs[:7]) {
			t.Errorf("the view of a service with no tree has the operations %v", verbs)
		}
		// The folders of a shelf are the tree.
		in = nestedFixture(t)
		in.Service.Entities[1].Tree = &types.Tree{Parent: "parent_id"}
		in.Service.Entities[1].Fields = append(in.Service.Entities[1].Fields, types.Field{Name: "parent_id", Type: types.FieldTypeRef, To: "Folder", Optional: true})
		in.Service.Collections[2].Operations = append(in.Service.Collections[2].Operations, types.TreeOperations...)
		model, _ := deriveFixture(t, in)
		if verbs := matrixVerbs(model); !slices.Equal(verbs, append(slices.Clone(collectionVerbs[:7]), "children", "path", "size", "shared")) {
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
