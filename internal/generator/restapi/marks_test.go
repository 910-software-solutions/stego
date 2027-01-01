package restapi

import (
	"context"
	_ "embed"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
	"github.com/getkin/kin-openapi/openapi3"
)

//go:embed testdata/marks_test.go
var markChecks []byte

// markContext is the service of the tests of the trash and the archive: treeContext, with both marks on Node, whose
// field number is unique in the tenant, and a trash with no end on Space, whose title is unique. Note is a child entity
// of Node. A new number of a node is checked by the bound validate slot. Label has both marks, and an upsert by its title.
const labelSchema = `
definition label {
	relation owner: user
	permission view = owner
	permission edit = owner
}
`

func markContext() gen.Context {
	ctx := treeContext(false)
	ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(treeSchema, "permission view = owner + area->view\n}", "permission view = owner + area->view\n\tpermission edit = owner\n}", 1) + labelSchema)}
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
	label := types.Entity{Name: "Label", Trash: &types.Trash{}, Archive: true, Fields: []types.Field{{Name: "title", Type: types.FieldTypeString, Unique: true}, {Name: "color", Type: types.FieldTypeString}},
		EntityAuthorization: types.EntityAuthorization{ResourceType: "label", PublicReasons: map[types.Operation]string{types.OpCreate: "a label stands alone"}, Permissions: map[types.Operation]string{
			types.OpCreate: "public", types.OpRead: "view", types.OpList: "view"}}}
	for _, op := range []types.Operation{types.OpUpsert, types.OpTrash, types.OpRestore, types.OpArchive, types.OpUnarchive} {
		label.Permissions[op] = "edit"
	}
	ctx.Entities = append(ctx.Entities, label)
	ctx.Collections = append(ctx.Collections, types.Collection{Name: "labels", Entity: "Label", UpsertKey: []string{"title"},
		Operations: []types.Operation{types.OpUpsert, types.OpRead, types.OpList, types.OpTrash, types.OpArchive, types.OpUnarchive}})
	ctx.Collections[0].Operations = append(ctx.Collections[0].Operations, types.OpTrash, types.OpRestore, types.OpListTrash, types.OpDelete)
	for i := range ctx.Collections[1:3] {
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
	if n := strings.Count(output, "--- PASS: TestMarks/"); n < 8 {
		t.Errorf("%d checks of the generated service passed, want each of them:\n%s", n, output)
	}
}

func TestMarkSearchRefusals(t *testing.T) {
	t.Run("ST-SUP-RC20-OC75-T61 The lists of the trash and of the archive give and state the answer of a long list that got no place, and that of a guest with too many rows", func(t *testing.T) {
		for name, c := range map[string]struct {
			small, guests bool
		}{"an entity of large cardinality": {}, "an entity of small cardinality": {small: true}, "a service with guests": {guests: true}} {
			ctx := markContext()
			if c.small {
				ctx.Entities[1].ExpectedCardinality = types.CardinalitySmall
			}
			if c.guests {
				tenancy := *ctx.Tenancy
				tenancy.Guests = &types.TenantGuests{}
				ctx.Tenancy = &tenancy
			}
			d := treeDocumentOf(t, ctx)
			for _, list := range []string{"", "/trash", "/archive"} {
				answers := d.Paths["/api/v1/spaces/{space_id}/nodes"+list]["get"].Responses
				if got := strings.Contains(answers["429"].Description, "rate.search_limited"); got != (c.small || c.guests) {
					t.Errorf("%s: the list nodes%s states the answer of a long list: %v", name, list, got)
				}
				if got := strings.Contains(answers["422"].Description, "share.list_too_large"); got != c.guests {
					t.Errorf("%s: the list nodes%s states the answer of a guest: %v", name, list, got)
				}
			}
			code := ""
			for _, f := range crudFiles(t, ctx) {
				code += string(f)
			}
			for _, handler := range []string{"List", "ListTrash", "ListArchive"} {
				_, body, found := strings.Cut(code, "func (h *SpaceNodesHandler) "+handler+"(")
				body, _, _ = strings.Cut(body, "\n}\n")
				if !found || strings.Contains(body, "query.ErrSearchBusy") != (c.small || c.guests) || strings.Contains(body, "query.ErrGuestList") != c.guests {
					t.Errorf("%s: the handler %s (found: %v) does not answer as the document states:\n%s", name, handler, found, body)
				}
			}
		}
	})
}

func TestMarkOpenAPI(t *testing.T) {
	ctx := markContext()
	data, err := new(Generator).OpenAPIDocument(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC20-OC75-T47 The OpenAPI document gives each request of the marks with its version, its key and its refusals, and no order of a list of marked rows", func(t *testing.T) {
		if parsed, err := openapi3.NewLoader().LoadFromData(data); err != nil {
			t.Error(err)
		} else if err := parsed.Validate(context.Background()); err != nil {
			t.Error(err)
		}
		d := treeDocumentOf(t, ctx)
		in := "/api/v1/spaces/{space_id}/nodes"
		for path, codes := range map[string][]string{"trash": {"row.archived", "tree.too_large", "tree.not_empty"}, "restore": {"row.not_in_trash", "row.taken", "row.archived"},
			"archive": {"row.archived", "tree.not_empty"}, "unarchive": {"row.not_archived"}} {
			op, ok := d.Paths[in+"/{id}/"+path]["post"]
			if !ok || op.OperationID != path+"SpaceNodes" || op.parameters() != "path space_id, path id" {
				t.Errorf("POST %s is %+v", path, op)
			}
			headers := map[string]bool{}
			for _, p := range op.Parameters {
				headers[p.Name] = p.Required
			}
			if !headers["If-Match"] {
				t.Errorf("POST %s does not require If-Match: %v", path, headers)
			}
			if _, keyed := headers["Idempotency-Key"]; !keyed || op.Responses["412"].Description == "" || op.Responses["428"].Description == "" || op.Responses["404"].Description == "" {
				t.Errorf("POST %s has the headers %v and the responses %v", path, headers, op.Responses)
			}
			for _, code := range codes {
				if !strings.Contains(op.Responses["409"].Description, code) {
					t.Errorf("the 409 of %s does not name %s: %s", path, code, op.Responses["409"].Description)
				}
			}
			if has := len(op.RequestBody.Content) > 0; has != (path == "restore") {
				t.Errorf("POST %s has a body: %t", path, has)
			}
		}
		body := jsonText(t, d.Components.Schemas["SpaceNodesRestoreRequest"])
		for _, want := range []string{`"number":{`, `"rows":{`, `"additionalProperties":false`} {
			if !strings.Contains(body, want) {
				t.Errorf("the body of a restore does not hold %s: %s", want, body)
			}
		}
		if strings.Contains(body, `"name"`) {
			t.Errorf("the body of a restore takes a field of no unique rule: %s", body)
		}
		for _, mark := range []string{"trash", "archive"} {
			if got := d.Paths[in+"/"+mark]["get"].parameters(); !strings.Contains(got, "query pageSize, query cursor") || strings.Contains(got, "orderBy") {
				t.Errorf("GET %s has the parameters %s", mark, got)
			}
		}
		row := jsonText(t, d.Components.Schemas["Node"])
		for _, member := range markMembers {
			if !strings.Contains(row, `"`+member+`":{`) || !strings.Contains(jsonText(t, d.Components.Schemas["NodeCreateRequest"]), `"`+member+`":{`) {
				t.Errorf("the schema of Node or of its create does not hold %s", member)
			}
		}
		if space := jsonText(t, d.Components.Schemas["Space"]); !strings.Contains(space, "trash_time") || strings.Contains(space, "purge_time") || strings.Contains(space, "archive_time") {
			t.Errorf("the schema of Space, with a trash that has no end and no archive, is %s", space)
		}
		if !strings.Contains(d.Paths[in+"/{id}"]["patch"].Responses["409"].Description, "row.archived") || strings.Contains(d.Paths["/api/v1/spaces"]["post"].Responses["409"].Description, "row.archived") {
			t.Error("a patch of a node does not name row.archived, or a create of a space does")
		}
	})
	t.Run("ST-SUP-RC20-OC75-T48 A service with no trash and no archive gets no word of them", func(t *testing.T) {
		for name, source := range crudFiles(t, treeContext(false)) {
			for _, word := range []string{"trash", "archive", "presentMarks", "Marks()"} {
				if strings.Contains(strings.ToLower(string(source)), strings.ToLower(word)) {
					t.Errorf("%s holds %s", name, word)
				}
			}
		}
	})
}
