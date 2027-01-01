package restapi

import (
	_ "embed"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/marks_test.go
var markChecks []byte

// markContext is the service of the tests of the trash and the archive: treeContext, with both marks on Node, whose
// field number is unique in the tenant, and a trash with no end on Space, whose title is unique. Note is a child entity
// of Node. A new number of a node is checked by the bound validate slot.
func markContext() gen.Context {
	ctx := treeContext(false)
	ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(treeSchema, "permission view = owner + area->view\n}", "permission view = owner + area->view\n\tpermission edit = owner\n}", 1))}
	space, node := &ctx.Entities[0], &ctx.Entities[1]
	space.Fields[0].Unique, space.Trash = true, &types.Trash{}
	space.Permissions[types.OpTrash], space.Permissions[types.OpRestore], space.Permissions[types.OpDelete] = "edit", "edit", "edit"
	node.Trash, node.Archive = &types.Trash{KeepFor: "30d"}, true
	for _, op := range []types.Operation{types.OpTrash, types.OpRestore, types.OpArchive, types.OpUnarchive} {
		node.Permissions[op] = "edit"
	}
	node.Fields = append(node.Fields, types.Field{Name: "number", Type: types.FieldTypeString, Optional: true, Unique: true})
	ctx.Entities = append(ctx.Entities, types.Entity{Name: "Note", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}, {Name: "text", Type: types.FieldTypeString}},
		EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{"node_id": {Permission: "edit"}}}})
	ctx.Collections[0].Operations = append(ctx.Collections[0].Operations, types.OpTrash, types.OpRestore, types.OpListTrash, types.OpDelete)
	for i := range ctx.Collections[1:] {
		c := &ctx.Collections[i+1]
		c.Operations = append(slices.Clone(c.Operations), types.MarkOperations...)
	}
	ctx.SlotBindings = []types.SlotDeclaration{{Slot: "validate", Collection: "space-nodes", Gate: []string{"number-gate"}},
		// The contract of a service whose only slot is validate has no Identity, which the handlers name.
		{Slot: "before_delete", Collection: "spaces", Gate: []string{"space-gate"}}}
	return ctx
}

func TestMarkService(t *testing.T) {
	ctx := markContext()
	p := newCrudProject(t, ctx, crudFiles(t, ctx))
	p.write("check/crud_test.go", markChecks)
	if output, err := p.goCommand(nil, "vet", "./..."); err != nil {
		t.Fatalf("the generated service does not build: %v\n%s", err, output)
	}
	env := []string{"STEGO_TEST_POSTGRES_DSN=" + localtest.PostgresDSN(t)}
	output, err := p.goCommand(env, "test", "-trimpath", "-count=1", "-timeout=300s", "-v", "./check")
	if err != nil {
		t.Errorf("the checks of the generated service failed: %v\n%s", err, output)
	}
	if n := strings.Count(output, "--- PASS: TestMarks/"); n < 7 {
		t.Errorf("%d checks of the generated service passed, want each of them:\n%s", n, output)
	}
}
