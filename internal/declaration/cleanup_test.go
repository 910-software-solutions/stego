package declaration

import (
	"os"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestNothingBehind(t *testing.T) {
	t.Run("ST-SUP-RP06-LC29-T09 A deleted row leaves nothing behind when each relation that admits its type is of a reference to it, and a row that gives others a permission does", func(t *testing.T) {
		// Each case changes the schema or the declaration of the tree; the answer is for Space and for Node.
		for what, c := range map[string]struct {
			from, to    string
			change      func(*types.ServiceDeclaration)
			space, node bool
		}{
			"the tree as it is": {space: true, node: true},
			"a user of the node is a viewer of a node, by no reference": {from: "relation viewer: user | group#member\n	relation editor", to: "relation viewer: user | group#member | node#viewer\n	relation editor", space: true},
			"a member of the space is a viewer of a node":               {from: "relation viewer: user | group#member\n	relation editor", to: "relation viewer: user | space#member\n	relation editor", node: true},
			"a type of no entity names the space":                       {from: "definition node {", to: "definition board {\n	relation space: space\n}\ndefinition node {", node: true},
			"a slot writes the relation of the reference": {change: func(s *types.ServiceDeclaration) {
				s.Slots = []types.SlotDeclaration{{SlotAuthorization: types.SlotAuthorization{RelationshipsWritten: []string{"node#space"}}}}
			}, node: true},
			"another reference has the relation": {change: func(s *types.ServiceDeclaration) {
				s.Entities[1].Fields = append(s.Entities[1].Fields, types.Field{Name: "author_id", Type: types.FieldTypeRef, To: "Node"})
				s.Entities[1].References["author_id"] = types.Reference{Relation: "space"}
			}, node: true},
			"a declared relationship has the relation": {change: func(s *types.ServiceDeclaration) {
				s.Entities[1].Relationships = []types.Relationship{{Relation: "space", SubjectType: "space"}}
			}, node: true},
			"no reference has the relation": {change: func(s *types.ServiceDeclaration) { delete(s.Entities[1].References, "parent_id") }, space: true},
			"the entity that refers is dropped, and its table is still there": {change: func(s *types.ServiceDeclaration) {
				s.DroppedEntities, s.Entities = s.Entities[1:], s.Entities[:1]
			}, space: true, node: true},
		} {
			if !strings.Contains(treeSchema, c.from) {
				t.Fatalf("%s: the schema does not hold %q", what, c.from)
			}
			service := readTD03(t, treeService)
			node := service.Entities[1]
			if c.change != nil {
				c.change(service)
			}
			schema := compileTD03(t, strings.Replace(treeSchema, c.from, c.to, 1))
			if got := NothingBehind(service, schema, service.Entities[0]); got != c.space {
				t.Errorf("%s: a deleted space leaves nothing behind: %v, want %v", what, got, c.space)
			}
			if len(service.Entities) > 1 {
				node = service.Entities[1]
			}
			if got := NothingBehind(service, schema, node); got != c.node {
				t.Errorf("%s: a deleted node leaves nothing behind: %v, want %v", what, got, c.node)
			}
		}
		service, schema := readTD03(t, treeService), compileTD03(t, treeSchema)
		if NothingBehind(service, nil, service.Entities[1]) || NothingBehind(nil, schema, service.Entities[1]) || NothingBehind(service, schema, types.Entity{Name: "Plain"}) {
			t.Error("a deleted row leaves nothing behind with no schema, no service or no resource type")
		}
		// No effect takes the destination, whose name is that of the runtime library.
		runtime, err := os.ReadFile("../../registry/runtime/authz/cleanup.go")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(runtime), `CleanupDestination = "`+cleanupDestination+`"`) || !reservedDestinations[cleanupDestination] {
			t.Errorf("the destination %s is not that of the runtime, or an effect may name it", cleanupDestination)
		}
	})
}
