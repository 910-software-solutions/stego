package restapi

import (
	"encoding/json"
	"go/format"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// treeSchema is the schema of treeContext, in which the read and the delete permission of a node hold for each node
// below it.
const treeSchema = `definition user {}

definition area {
	relation owner: user
	permission view = owner
}

definition space {
	relation area: area
	relation owner: user
	permission add = owner
	permission view = owner + area->view
}

definition node {
	relation space: space
	relation parent: node
	relation viewer: user
	relation editor: user
	permission add = edit
	permission view = viewer + edit + space->view + parent->view
	permission edit = editor + remove + parent->edit
	permission remove = space->add + parent->remove
}
`

// treeContext is the service of the tests of a tree: Node, whose rows form a tree in a Space, with the collection
// space-nodes of the nodes of one space, and all-nodes, which has no scope. With nested, a space is itself in an Area,
// so the path of space-nodes names two parents.
func treeContext(nested bool) gen.Context {
	ctx := crudContext()
	depth, rows, length := 4.0, 500.0, 255
	reasons := map[types.Operation]string{types.OpCreate: "the parent decides it"}
	space := types.Entity{Name: "Space", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString}},
		EntityAuthorization: types.EntityAuthorization{ResourceType: "space", PublicReasons: reasons, Permissions: map[types.Operation]string{types.OpCreate: "public", types.OpRead: "view", types.OpList: "view"}}}
	spaces := types.Collection{Name: "spaces", Entity: "Space", Operations: []types.Operation{types.OpCreate, types.OpRead}}
	node := types.Entity{Name: "Node", Tree: &types.Tree{Parent: "parent_id", MaxDepth: &depth, MaxRows: &rows, CountBy: "variant"},
		Fields: []types.Field{{Name: "space_id", Type: types.FieldTypeRef, To: "Space"}, {Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true},
			{Name: "variant", Type: types.FieldTypeEnum, Values: []string{"folder", "leaf"}}, {Name: "name", Type: types.FieldTypeString, MaxLength: &length},
			{Name: "note", Type: types.FieldTypeString, Optional: true, Sensitivity: "pii"},
			{Name: "made_by", Type: types.FieldTypeString, ValueFrom: types.ValueFromCallerID}},
		EntityAuthorization: types.EntityAuthorization{ResourceType: "node", PublicReasons: reasons,
			Permissions: map[types.Operation]string{types.OpCreate: "public", types.OpRead: "view", types.OpList: "view", types.OpUpdate: "edit", types.OpPatch: "edit", types.OpDelete: "remove"},
			References:  map[string]types.Reference{"space_id": {Relation: "space", Permission: "add"}, "parent_id": {Relation: "parent", Permission: "add", Within: "space_id"}}}}
	ctx.Entities = []types.Entity{space, node}
	ctx.Collections = []types.Collection{spaces,
		{Name: "space-nodes", Entity: "Node", Scope: map[string]string{"space_id": "Space"}, Patchable: []string{"name"}, Can: []string{"edit", "remove"}, Shared: []string{"viewer", "editor"},
			Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpUpdate, types.OpPatch, types.OpDelete, types.OpList, types.OpChildren, types.OpPath, types.OpSize, types.OpShared}},
		{Name: "all-nodes", Entity: "Node", PathPrefix: "/all-nodes", Shared: []string{"viewer"},
			Operations: []types.Operation{types.OpUpdate, types.OpDelete, types.OpChildren, types.OpPath, types.OpSize, types.OpShared}}}
	if nested {
		ctx.Entities[0].Fields = append(ctx.Entities[0].Fields, types.Field{Name: "area_id", Type: types.FieldTypeRef, To: "Area"})
		ctx.Entities[0].References = map[string]types.Reference{"area_id": {Relation: "area", Permission: "view"}}
		ctx.Entities = append(ctx.Entities, types.Entity{Name: "Area", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString}},
			EntityAuthorization: types.EntityAuthorization{ResourceType: "area", Permissions: map[types.Operation]string{types.OpRead: "view", types.OpList: "view"}}})
		ctx.Collections[0].Scope = map[string]string{"area_id": "Area"}
		ctx.Collections = append(ctx.Collections, types.Collection{Name: "areas", Entity: "Area", Operations: []types.Operation{types.OpRead}})
	}
	ctx.SlotBindings = nil
	ctx.SchemaChanges = []types.SchemaChange{{ID: "node-name-index", Kind: "index", Entity: "Node", Field: "name"}}
	ctx.SchemaHistory = []types.SchemaStep{{Change: "node-name-index", Phase: "expand"}}
	ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(treeSchema)}
	return ctx
}

// treeOperation is what the tests read of one operation of the OpenAPI document.
type treeOperation struct {
	OperationID string `json:"operationId"`
	Parameters  []struct {
		Name, In, Description string
		Required              bool
	}
	RequestBody struct {
		Content map[string]struct{ Schema map[string]any }
	}
	Responses map[string]struct {
		Description string
		Content     map[string]struct{ Schema map[string]any }
	}
}

// parameters gives the names of the parameters of the path and of the query string, in their order.
func (o treeOperation) parameters() string {
	var names []string
	for _, p := range o.Parameters {
		if p.In != "header" {
			names = append(names, p.In+" "+p.Name)
		}
	}
	return strings.Join(names, ", ")
}

// answer gives the schema of the 200 as JSON.
func (o treeOperation) answer(t *testing.T) string {
	t.Helper()
	return jsonText(t, o.Responses["200"].Content["application/json"].Schema)
}

// treeItem gives the schema of the items of children and of shared of a collection as JSON.
func (d treeDocument) treeItem(t *testing.T, collection string) string {
	t.Helper()
	return jsonText(t, d.Components.Schemas[collection+"TreeItem"])
}

func jsonText(t *testing.T, v any) string {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// treeDocument is what the tests read of the OpenAPI document.
type treeDocument struct {
	Paths      map[string]map[string]treeOperation
	Components struct {
		Schemas map[string]map[string]any
	}
}

func treeDocumentOf(t *testing.T, ctx gen.Context) treeDocument {
	t.Helper()
	var document treeDocument
	if err := json.Unmarshal(crudFiles(t, ctx)["api/openapi.json"], &document); err != nil {
		t.Fatal(err)
	}
	return document
}

func TestTreeRoutes(t *testing.T) {
	t.Run("ST-SUP-RC20-OC68-T03 A collection of a tree has a route for each operation of the tree that it declares, two for children, at the path of its scope", func(t *testing.T) {
		const nested = "/api/v1/areas/{area_id}/spaces/{space_id}/nodes"
		for _, c := range []struct {
			nested  bool
			base    string
			handler string
		}{{false, "/api/v1/spaces/{space_id}/nodes", "spaceNodes"}, {true, nested, "spaceNodes"}, {false, "/api/v1/all-nodes", "allNodes"}} {
			ctx := treeContext(c.nested)
			_, wiring, err := new(Generator).Generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			served, err := new(Generator).HTTPRoutes(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for path, method := range map[string]string{"/children": "Children", "/{id}/children": "Children", "/{id}/path": "Path", "/{id}/size": "Size", "/shared": "Shared"} {
				pattern := "GET " + c.base + path
				if route := `mux.HandleFunc("` + pattern + `", ` + c.handler + "Handler." + method + ")"; !slices.Contains(wiring.Routes, route) {
					t.Errorf("the wiring does not hold %s: %q", route, wiring.Routes)
				}
				if !slices.Contains(served, gen.HTTPRoute{Pattern: pattern}) {
					t.Errorf("the routes of the service do not hold %s: %v", pattern, served)
				}
			}
		}
		// Each operation is served only when the collection declares it.
		ctx := treeContext(false)
		ctx.Collections[1].Operations, ctx.Collections[1].Patchable = []types.Operation{types.OpRead, types.OpPath}, nil
		ctx.Collections = ctx.Collections[:2]
		served, err := new(Generator).HTTPRoutes(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, route := range served {
			if strings.Contains(route.Pattern, "/children") || strings.Contains(route.Pattern, "/size") || strings.Contains(route.Pattern, "/shared") {
				t.Errorf("a collection with the operation path alone is served at %s", route.Pattern)
			}
		}
		if source := string(crudFiles(t, ctx)["api/space_nodes_handler.go"]); strings.Contains(source, ") Children(") || strings.Contains(source, ") Size(") || strings.Contains(source, ") Shared(") || !strings.Contains(source, ") Path(") {
			t.Errorf("a collection with the operation path alone has another handler, or none of it:\n%s", source)
		}
	})
}

func TestTreeHandlers(t *testing.T) {
	scoped, nested := crudFiles(t, treeContext(false)), crudFiles(t, treeContext(true))
	t.Run("ST-SUP-RC20-OC68-T04 Children, path and size check the place of the row in the path, the top level reads its parent first, and a collection with no scope checks none", func(t *testing.T) {
		const (
			top      = "parents, err := query.Repo(qh, data.EntitySpaceView())"
			row      = "links, err := query.Repo(qh, data.EntityNodeLinkView())"
			space    = "links, err := query.Repo(qh, data.EntitySpaceLinkView())"
			area     = "links, err := query.Repo(qh, data.EntityAreaLinkView())"
			ofScope  = "if link.Value().Link != scope {"
			ofParent = "if link.Value().Link != chain[1] {"
			missing  = "query.ErrNotFound"
		)
		// The top level is not read before the read of the parent has decided it, and no answer of a row leaves before
		// the row is found in the scope.
		inOrder(t, "children of a scope", handlerMethod(t, scoped, "space-nodes", "Children"), "scope := canonicalID(", "query.Run(", `if id == "" {`, top, "parents.Get(ctx, chain[0])",
			"repo.Children(ctx, request)", `if id != "" {`, row, "links.Get(ctx, id)", ofScope, missing, space, "links.Get(ctx, chain[0])", "treePage{items:", `answerTree(w, r, "Space", scope, err)`, `answerTree(w, r, "Node", id, err)`)
		inOrder(t, "children of a nested scope", handlerMethod(t, nested, "space-nodes", "Children"), "query.Run(", `if id == "" {`, top, "parent.Value().AreaID != chain[1]", missing, area,
			"repo.Children(ctx, request)", `if id != "" {`, row, ofScope, missing, area, space, ofParent, missing, "treePage{items:")
		inOrder(t, "path of a scope", handlerMethod(t, scoped, "space-nodes", "Path"), "query.Run(", "repo.Path(ctx, id)", "path[len(path)-1].Value().SpaceID != scope", missing, space, "items := make(")
		inOrder(t, "path of a nested scope", handlerMethod(t, nested, "space-nodes", "Path"), "repo.Path(ctx, id)", "path[len(path)-1].Value().SpaceID != scope", missing, area, space, ofParent, missing, "items := make(")
		inOrder(t, "size of a scope", handlerMethod(t, scoped, "space-nodes", "Size"), "query.Run(", "repo.Size(ctx, id)", row, ofScope, missing, space, "return count, nil")
		inOrder(t, "size of a nested scope", handlerMethod(t, nested, "space-nodes", "Size"), "repo.Size(ctx, id)", row, ofScope, missing, area, space, ofParent, missing, "return count, nil")
		for _, method := range []string{"Children", "Path", "Size"} {
			body := handlerMethod(t, scoped, "all-nodes", method)
			if strings.Contains(body, "scope") || strings.Contains(body, "links") || strings.Contains(body, "parents") || !strings.Contains(body, "repo."+method+"(ctx, ") {
				t.Errorf("%s of a collection with no scope checks a place:\n%s", method, body)
			}
			// A key of another form reads nothing.
			inOrder(t, method+" of a collection with no scope", body, "!command.ValidUUID(id)", `NotFound("Node", id)`, "query.Run(")
		}
		// Each query is on the read permission of its entity and declares the views that its handler reads.
		for files, wants := range map[*map[string][]byte][]string{
			&scoped: {`query.NewQuery("children", data.EntityNodeView(), data.EntitySpaceView(), data.EntitySpaceLinkView(), data.EntityNodeLinkView())`,
				`query.NewQuery("path", data.EntityNodeView(), data.EntitySpaceLinkView())`, `query.NewQuery("size", data.EntityNodeView(), data.EntitySpaceLinkView(), data.EntityNodeLinkView())`, `query.NewQuery("shared", data.EntityNodeView())`},
			&nested: {`query.NewQuery("children", data.EntityNodeView(), data.EntitySpaceView(), data.EntitySpaceLinkView(), data.EntityAreaLinkView(), data.EntityNodeLinkView())`,
				`query.NewQuery("path", data.EntityNodeView(), data.EntitySpaceLinkView(), data.EntityAreaLinkView())`,
				`query.NewQuery("size", data.EntityNodeView(), data.EntitySpaceLinkView(), data.EntityAreaLinkView(), data.EntityNodeLinkView())`, `query.NewQuery("shared", data.EntityNodeView())`},
		} {
			for _, want := range wants {
				if source := string((*files)["api/space_nodes_handler.go"]); strings.Count(source, want) != 1 {
					t.Errorf("the handler does not hold one %s:\n%s", want, source)
				}
			}
		}
	})
	t.Run("ST-SUP-RC20-OC68-T05 Children and shared take the parameters of the list, order also by the times and a name with no regard to case, and ask for the permissions of can", func(t *testing.T) {
		for _, method := range []string{"Children", "Shared"} {
			body := handlerMethod(t, scoped, "space-nodes", method)
			inOrder(t, method, body, "parameters, detail := listQuery(r)", `parameters.Get("pageSize")`, "min(n, query.MaxLimit)",
				// note is personal data, so it orders no list; made_by is a plain text.
				`listOrder(parameters.Get("orderBy"), map[string]bool{"space_id": true, "parent_id": true, "variant": true, "name": true, "made_by": true, "created_time": true, "updated_time": true})`,
				`listFields(parameters.Get("fields"), map[string]bool{"space_id": true, "parent_id": true, "variant": true, "name": true, "note": true, "made_by": true, "created_time": true, "updated_time": true})`,
				"query.ParseSearch(", `query.Equal{Field: "space_id", Value: scope}`, "ParseCursor(spaceNodes"+method+"Query,",
				`lowered := map[string]bool{"name": true}`, "order[i].NoCase = lowered[order[i].Field]",
				"query.TreeRequest{ListRequest: query.ListRequest{Limit: limit, After: after, Order: order, Where: where}", `Can: []string{"edit", "remove"}}`, "AwaitWrite(", "query.Run(")
			if parent := strings.Contains(body, "Parent: id"); parent != (method == "Children") {
				t.Errorf("%s names a parent in its request: %t", method, parent)
			}
			if all := handlerMethod(t, scoped, "all-nodes", method); strings.Contains(all, "Can:") || strings.Contains(all, "query.Equal{") {
				t.Errorf("%s of a collection with no can and no scope asks for a decision or filters by a scope:\n%s", method, all)
			}
		}
		// The list of the collection stays as it is with no tree: it names no time of a row.
		if list := handlerMethod(t, scoped, "space-nodes", "List"); strings.Contains(list, "_time") || strings.Contains(list, "NoCase") {
			t.Errorf("the list of a tree is another one:\n%s", list)
		}
		// With no prefix index no text has a lower-case copy.
		plain := treeContext(false)
		plain.SchemaChanges, plain.SchemaHistory = nil, nil
		if body := handlerMethod(t, crudFiles(t, plain), "space-nodes", "Children"); strings.Contains(body, "NoCase") {
			t.Errorf("children orders with no regard to case by a text with no lower-case copy:\n%s", body)
		}
	})
	t.Run("ST-SUP-RC20-OC69-T05 Shared reads the relations of the collection, decides no parent of the path, and gives the row that changed last first and 422 past the limit", func(t *testing.T) {
		for what, files := range map[string]map[string][]byte{"a scope": scoped, "a nested scope": nested} {
			body := handlerMethod(t, files, "space-nodes", "Shared")
			inOrder(t, "shared of "+what, body, `if parameters.Get("orderBy") == "" {`, "order = nil", "query.Run(", `repo.Shared(ctx, request, []string{"viewer", "editor"})`, `answerTree(w, r, "Node", "", err)`)
			if strings.Contains(body, "links") || strings.Contains(body, "parents") {
				t.Errorf("shared of %s reads a parent of the path:\n%s", what, body)
			}
		}
		if body := handlerMethod(t, scoped, "all-nodes", "Shared"); !strings.Contains(body, `repo.Shared(ctx, request, []string{"viewer"})`) {
			t.Errorf("shared of all-nodes reads other relations than its own:\n%s", body)
		}
		inOrder(t, "the answer of an error", extractMethodBody(string(scoped["api/runtime.go"]), "func answerTree("), "isBadCursor(err)", "errors.Is(err, query.ErrBadRequest)",
			"errors.Is(err, query.ErrTooManyKeys)", "http.StatusUnprocessableEntity", `problem.Code = "tree.too_many_shared"`, "answerRead(w, r, kind, id, err)")
	})
	t.Run("ST-SUP-RC20-OC69-T06 An update that can move a row and a delete take the lock of the tree before the lock of the row, and no other write does", func(t *testing.T) {
		for _, collection := range []string{"space-nodes", "all-nodes"} {
			inOrder(t, "update of "+collection, handlerMethod(t, scoped, collection, "Update"), "treeParent = *node.ParentID", "repo.LockTreeForMove(ctx, id, treeParent)", "repo.GetForDelete(ctx, id)", "repo.Repository.Update(ctx, from,")
			remove := handlerMethod(t, scoped, collection, "Delete")
			inOrder(t, "delete of "+collection, remove, "repo.LockTree(ctx)", "repo.GetForDelete(ctx, id)", "repo.Delete(ctx, from)")
		}
		for _, method := range []string{"Create", "Patch"} {
			if body := handlerMethod(t, scoped, "space-nodes", method); strings.Contains(body, "LockTree") {
				t.Errorf("%s moves no stored row and takes the lock of the tree itself:\n%s", method, body)
			}
		}
		// The space is no tree.
		if source := string(scoped["api/spaces_handler.go"]); strings.Contains(source, "LockTree") {
			t.Errorf("the handler of an entity with no tree takes the lock of one:\n%s", source)
		}
		// An upsert locks after it has found the row, and a parent that a collection write keeps moves no row.
		upsert := treeContext(false)
		upsert.Entities[1].Permissions[types.OpUpsert] = "edit"
		upsert.Collections[1].Operations, upsert.Collections[1].UpsertKey = append(upsert.Collections[1].Operations, types.OpUpsert), []string{"name"}
		inOrder(t, "upsert", handlerMethod(t, crudFiles(t, upsert), "space-nodes", "Upsert"), "repo.LockTreeForMove(ctx, found[0].ID(), treeParent)", "repo.GetForUpdate(ctx, found[0].ID())")
		kept := treeContext(false)
		kept.Entities[1].Fields[1].Writable = types.WritableCreate
		files := crudFiles(t, kept)
		if body := handlerMethod(t, files, "space-nodes", "Update"); strings.Contains(body, "LockTree") {
			t.Errorf("an update that keeps the parent takes the lock of the tree:\n%s", body)
		}
		if body := handlerMethod(t, files, "space-nodes", "Delete"); !strings.Contains(body, "repo.LockTree(ctx)") {
			t.Errorf("a delete takes no lock of the tree when the parent is kept:\n%s", body)
		}
	})
	t.Run("ST-SUP-RP10-LC70-T07 The create stores the caller in a value_from field, no other write takes its value from a body, and the document says that the server sets it", func(t *testing.T) {
		if create := handlerMethod(t, scoped, "space-nodes", "Create"); strings.Count(create, "node.MadeBy = b.Principal.Subject().ID") != 1 || strings.Count(create, "MadeBy") != 1 {
			t.Errorf("the create does not set made_by to the caller:\n%s", create)
		}
		if update := handlerMethod(t, scoped, "space-nodes", "Update"); strings.Count(update, "node.MadeBy = stored.MadeBy") != 1 || strings.Count(update, "node.MadeBy") != 1 {
			t.Errorf("the update does not keep made_by:\n%s", update)
		}
		if patch := handlerMethod(t, scoped, "space-nodes", "Patch"); strings.Contains(patch, "MadeBy") {
			t.Errorf("the patch names made_by:\n%s", patch)
		}
		if decode := handlerFunc(t, scoped, "space-nodes", "decodeSpaceNodes"); !strings.Contains(decode, `[]string{"id", "href", "made_by"}`) || !strings.Contains(decode, `node.MadeBy = ""`) {
			t.Errorf("the decode of a body keeps made_by:\n%s", decode)
		}
		if source := string(scoped["api/space_nodes_handler.go"]); !strings.Contains(source, `var spaceNodesCreateFields = []string{"space_id", "parent_id", "variant", "name", "note"}`) {
			t.Errorf("the fingerprint of a create covers another set of fields:\n%s", source)
		}
		schemas := treeDocumentOf(t, treeContext(false)).Components.Schemas
		members := func(schema string) map[string]any { return schemas[schema]["properties"].(map[string]any) }
		if got := jsonText(t, members("Node")["made_by"]); got != `{"type":"string"}` {
			t.Errorf("a read gives made_by as %s, want a string", got)
		}
		if got, id := jsonText(t, members("NodeCreateRequest")["made_by"]), jsonText(t, members("NodeCreateRequest")["id"]); got != id || !strings.Contains(got, `"x-output-only":true`) {
			t.Errorf("a write gives made_by as %s, want a member that the server sets, as id: %s", got, id)
		}
		if required := schemas["NodeCreateRequest"]["required"].([]any); slices.Contains(required, any("made_by")) {
			t.Errorf("a write requires made_by: %v", required)
		}
		if _, given := members("SpaceNodesPatchRequest")["made_by"]; given {
			t.Error("a patch may give made_by")
		}
	})
}

// treeFileContext is treeContext whose Node has the file field content.
func treeFileContext() gen.Context {
	ctx := treeContext(false)
	node := &ctx.Entities[1]
	node.Fields = append(slices.Clone(node.Fields), types.Field{Name: "content", Type: types.FieldTypeFile, MediaTypes: types.MediaTypes{types.MediaTypeAny}, Sensitivity: "pii"})
	node.Permissions[types.OpUpload] = "edit"
	return ctx
}

func TestTreeFileRoutes(t *testing.T) {
	t.Run("ST-SUP-RC20-OC68-T28 The levels of a tree with a file take the order by its size and its type, the counts and the size state bytes, and a tree with no file has no word of them", func(t *testing.T) {
		files, plain := crudFiles(t, treeFileContext()), crudFiles(t, treeContext(false))
		for _, method := range []string{"Children", "Shared"} {
			body := handlerMethod(t, files, "space-nodes", method)
			start := strings.Index(body, "listOrder(")
			if start < 0 {
				t.Fatalf("%s reads no order:\n%s", method, body)
			}
			order, _, _ := strings.Cut(body[start:], "})")
			if !strings.Contains(order, `"content.bytes": true`) || !strings.Contains(order, `"content.media_type": true`) || strings.Contains(order, `"content": true`) {
				t.Errorf("%s orders by other parts of the file than the size and the type: %s", method, order)
			}
			if rest := strings.Replace(body, order, "", 1); strings.Contains(rest, "content.bytes") || !strings.Contains(rest, "fileOrder(order)") {
				t.Errorf("%s takes a part of a file outside of the order, or does not read the order by one:\n%s", method, body)
			}
		}
		if list := handlerMethod(t, files, "space-nodes", "List"); strings.Contains(list, "content.bytes") || strings.Contains(list, "fileOrder") {
			t.Errorf("the flat list takes the order by a file:\n%s", list)
		}
		document := treeDocumentOf(t, treeFileContext())
		const bytes = `"bytes":{"description":`
		if item := document.treeItem(t, "SpaceNodes"); !strings.Contains(item, bytes) {
			t.Errorf("the count of an item states no bytes: %s", item)
		}
		if answer := document.Paths["/api/v1/spaces/{space_id}/nodes/{id}/size"]["get"].answer(t); !strings.Contains(answer, bytes) || !strings.Contains(answer, `"required":["bytes","count","more"]`) {
			t.Errorf("the size states no bytes: %s", answer)
		}
		for _, p := range document.Paths["/api/v1/spaces/{space_id}/nodes/children"]["get"].Parameters {
			if p.Name == "orderBy" && !strings.Contains(p.Description, "content.bytes") {
				t.Errorf("orderBy says %q", p.Description)
			}
		}
		for path, text := range plain {
			for _, word := range []string{"fileOrder", "media_type", "FileBytes", bytes} {
				if strings.Contains(string(text), word) {
					t.Errorf("%s holds %q for a tree with no file", path, word)
				}
			}
		}
	})
}

func TestTreeOpenAPI(t *testing.T) {
	const (
		envelope = `{"allOf":[{"$ref":"#/components/schemas/Node"},{"properties":{"href":{"type":"string"},"id":{"type":"string"},"kind":{"type":"string"}},"type":"object"}`
		times    = `"created_time":{"format":"date-time","type":"string"}`
		updated  = `"updated_time":{"format":"date-time","type":"string"}},"type":"object"}]}`
		can      = `"can":{"description":"The permissions of the caller on the row","properties":{"edit":{"type":"boolean"},"remove":{"type":"boolean"}},"required":["edit","remove"],"type":"object"},`
		counts   = `"children":{"description":"The number of the rows directly below the row, at most 1000; more tells that there are more","properties":{` +
			`"by":{"description":"The number of them for each variant; a value that is not there has none","properties":{"folder":{"type":"integer"},"leaf":{"type":"integer"}},"type":"object"},` +
			`"count":{"type":"integer"},"more":{"type":"boolean"}},"required":["count","more"],"type":"object"},`
		item = envelope + `,{"properties":{` + can + counts + times + `,` + updated
		list = "query pageSize, query cursor, query orderBy, query fields, query search"
	)
	page := func(item, next string) string {
		return `{"properties":{"items":{"items":` + item + `,"type":"array"},"kind":{"type":"string"},` + next + `"size":{"type":"integer"}},"type":"object"}`
	}
	const next = `"next":{"type":"string"},`
	t.Run("ST-SUP-RC20-OC68-T06 The OpenAPI document gives children, path, size and shared with their parameters, their items and their refusals", func(t *testing.T) {
		for _, c := range []struct {
			nested             bool
			base, name, parent string
			item               string
		}{
			{false, "/api/v1/spaces/{space_id}/nodes", "SpaceNodes", "path space_id, ", item},
			{true, "/api/v1/areas/{area_id}/spaces/{space_id}/nodes", "SpaceNodes", "path area_id, path space_id, ", item},
			// all-nodes has no can, so its items hold none.
			{false, "/api/v1/all-nodes", "AllNodes", "", strings.Replace(item, can, "", 1)},
		} {
			document := treeDocumentOf(t, treeContext(c.nested))
			if got := document.treeItem(t, c.name); got != c.item {
				t.Errorf("an item of %s is\n%s\nwant\n%s", c.name, got, c.item)
			}
			ref := `{"$ref":"#/components/schemas/` + c.name + `TreeItem"}`
			for path, want := range map[string]struct{ id, parameters, answer, statuses string }{
				"/children":      {"listTop", c.parent + list, page(ref, next), "200 400 403 404 429 503"},
				"/{id}/children": {"listChildren", c.parent + "path id, " + list, page(ref, next), "200 400 403 404 429 503"},
				"/{id}/path":     {"readPath", c.parent + "path id", page(envelope+"]}", ""), "200 400 403 404 429 503"},
				"/{id}/size": {"readSize", c.parent + "path id", `{"description":"At most 500 rows are counted; more tells that there are more","properties":{"count":{"type":"integer"},"more":{"type":"boolean"}},"required":["count","more"],"type":"object"}`,
					"200 400 403 404 429 503"},
				"/shared": {"listShared", c.parent + list, page(ref, next), "200 400 403 422 429 503"},
			} {
				if path == "/children" && c.parent == "" {
					want.statuses = "200 400 403 429 503" // The top level of a collection with no scope names no row that could be missing.
				}
				operations := document.Paths[c.base+path]
				got, only := operations["get"], len(operations) == 1
				if !only || got.OperationID != want.id+c.name {
					t.Errorf("%s%s has the operation %q of %d, want %s alone", c.base, path, got.OperationID, len(operations), want.id+c.name)
				}
				if got.parameters() != want.parameters {
					t.Errorf("%s%s takes %s, want %s", c.base, path, got.parameters(), want.parameters)
				}
				if answer := got.answer(t); answer != want.answer {
					t.Errorf("%s%s answers\n%s\nwant\n%s", c.base, path, answer, want.answer)
				}
				statuses := make([]string, 0, len(got.Responses))
				for status := range got.Responses {
					statuses = append(statuses, status)
				}
				slices.Sort(statuses)
				if strings.Join(statuses, " ") != want.statuses {
					t.Errorf("%s%s answers %v, want %s", c.base, path, statuses, want.statuses)
				}
				for _, p := range got.Parameters {
					if p.In == "path" && !p.Required {
						t.Errorf("%s%s: the parameter %s of the path is not required", c.base, path, p.Name)
					}
					if p.Name == "orderBy" && (!strings.Contains(p.Description, "created_time and updated_time") || !strings.Contains(p.Description, "no regard to case")) {
						t.Errorf("%s%s: orderBy says %q", c.base, path, p.Description)
					}
				}
			}
			if shared := document.Paths[c.base+"/shared"]["get"].Responses["422"].Description; !strings.Contains(shared, "tree.too_many_shared") {
				t.Errorf("the 422 of shared does not name its code: %q", shared)
			}
		}
		// The list of the collection keeps its parameters and its items.
		if got := treeDocumentOf(t, treeContext(false)).Paths["/api/v1/spaces/{space_id}/nodes"]["get"]; strings.Contains(got.answer(t), "created_time") || got.parameters() != "path space_id, "+list {
			t.Errorf("the list of a tree is another one: %s, %s", got.parameters(), got.answer(t))
		}
		// With no proof that a caller who reads a row reads the rows below it, the items hold no count. A renamed field
		// keeps its name in the API, and the counts name its values.
		unproved := treeContext(false)
		unproved.Entities[1].Tree.CountBy = ""
		unproved.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(treeSchema, "permission view = viewer + edit + space->view + parent->view", "permission view = viewer + edit + space->view", 1))}
		if got := treeDocumentOf(t, unproved).treeItem(t, "AllNodes"); strings.Contains(got, `"children"`) || !strings.Contains(got, times) {
			t.Errorf("a tree with no counts answers %s", got)
		}
		renamed := treeContext(false)
		entities, err := gen.StoredNames(renamed.Entities, nil, renamed.Collections, []types.SchemaChange{{ID: "node-variant", Kind: "rename", Entity: "Node", Field: "variant", From: "form"}})
		if err != nil {
			t.Fatal(err)
		}
		renamed.Entities = entities
		if got := treeDocumentOf(t, renamed).treeItem(t, "AllNodes"); !strings.Contains(got, `"by":{"description":"The number of them for each form; a value that is not there has none","properties":{"folder":{"type":"integer"},"leaf":{"type":"integer"}}`) {
			t.Errorf("a tree that counts by a renamed field answers %s", got)
		}
	})
	t.Run("ST-SUP-RC20-OC68-T10 An entity with the name of the items of a tree is refused, naming the collection", func(t *testing.T) {
		ctx := treeContext(false)
		ctx.Entities = append(ctx.Entities, types.Entity{Name: "AllNodesTreeItem", EntityAuthorization: types.EntityAuthorization{ResourceType: "node", Permissions: map[types.Operation]string{types.OpRead: "view", types.OpList: "view"}}, Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}})
		ctx.Collections = append(ctx.Collections, types.Collection{Name: "others", Entity: "AllNodesTreeItem", Operations: []types.Operation{types.OpRead}})
		if _, _, err := (&Generator{}).Generate(ctx); err == nil || !strings.Contains(err.Error(), "AllNodesTreeItem") || !strings.Contains(err.Error(), "collection all-nodes") {
			t.Errorf("the document gives one name to two schemas: %v", err)
		}
	})
	t.Run("ST-SUP-RC20-OC69-T07 Each write of a tree answers 409 with the codes of the tree that it can give, in the service and in the document", func(t *testing.T) {
		codes := func(ctx gen.Context) map[string]string {
			out := map[string]string{}
			for path, operations := range treeDocumentOf(t, ctx).Paths {
				for method, op := range operations {
					var named []string
					for _, code := range []string{"tree.circle", "tree.depth", "tree.not_empty"} {
						if strings.Contains(op.Responses["409"].Description, code) {
							named = append(named, code)
						}
					}
					if len(named) > 0 {
						out[method+" "+path] = strings.Join(named, " ")
					}
				}
			}
			return out
		}
		const nodes, all = "/api/v1/spaces/{space_id}/nodes", "/api/v1/all-nodes"
		// A patch gives no reference, so it moves no row and gives no code of a tree.
		want := map[string]string{"post " + nodes: "tree.depth", "put " + nodes + "/{id}": "tree.circle tree.depth", "delete " + nodes + "/{id}": "tree.not_empty",
			"put " + all + "/{id}": "tree.circle tree.depth", "delete " + all + "/{id}": "tree.not_empty"}
		if got := codes(treeContext(false)); jsonText(t, got) != jsonText(t, want) {
			t.Errorf("the document names the codes %v, want %v", got, want)
		}
		kept := treeContext(false)
		kept.Entities[1].Fields[1].Writable = types.WritableCreate
		if got := codes(kept); got["put "+nodes+"/{id}"] != "" || got["post "+nodes] != "tree.depth" {
			t.Errorf("with a parent that an update keeps the document names the codes %v", got)
		}
		runtime := string(crudFiles(t, treeContext(false))["api/runtime.go"])
		for _, code := range []string{"command.ErrorCodeTreeCircle:", "command.ErrorCodeTreeDepth:", "command.ErrorCodeTreeNotEmpty:"} {
			if strings.Count(runtime, code) != 1 {
				t.Errorf("runtime.go does not give one detail for %s", code)
			}
		}
		inOrder(t, "the answer of a refused write", runtime, "\tcase http.StatusConflict:\n\t\tif detail, ok := treeConflicts[o.Code]; ok {", "problem := Conflict(detail)", "problem.Code = o.Code", "handleError(w, r, problem)", "return")
	})
	t.Run("ST-SUP-RC20-OC68-T07 With no envelope children, path and shared answer an array of the bare rows", func(t *testing.T) {
		ctx := treeContext(false)
		ctx.Conventions.ResponseFormat = "bare"
		bare := strings.Replace(item, envelope, `{"allOf":[{"$ref":"#/components/schemas/Node"}`, 1)
		document := treeDocumentOf(t, ctx)
		if got := document.treeItem(t, "SpaceNodes"); got != bare {
			t.Errorf("an item is\n%s\nwant\n%s", got, bare)
		}
		const ref = `{"$ref":"#/components/schemas/SpaceNodesTreeItem"}`
		for path, want := range map[string]string{"/children": ref, "/{id}/children": ref, "/shared": ref, "/{id}/path": `{"$ref":"#/components/schemas/Node"}`} {
			if got := document.Paths["/api/v1/spaces/{space_id}/nodes"+path]["get"].answer(t); got != `{"items":`+want+`,"type":"array"}` {
				t.Errorf("%s answers\n%s\nwant an array of\n%s", path, got, want)
			}
		}
		files := crudFiles(t, ctx)
		for method, encoded := range map[string]string{"Children": "Encode(page.items)", "Shared": "Encode(page.items)", "Path": "Encode(items)", "Size": "Encode(treeCount(count))"} {
			if body := handlerMethod(t, files, "space-nodes", method); strings.Count(body, encoded) != 1 || strings.Contains(body, `"kind"`) || strings.Contains(body, "CursorText(") {
				t.Errorf("%s does not answer the bare form:\n%s", method, body)
			}
		}
	})
}

func TestTreePackages(t *testing.T) {
	t.Run("ST-SUP-RC20-OC68-T08 The generated package of a tree with a scope, a nested scope and no envelope is in the form of gofmt, compiles and starts", func(t *testing.T) {
		if testing.Short() {
			t.Skip("builds the generated packages")
		}
		p := &crudProject{t: t, dir: t.TempDir()}
		for name, ctx := range map[string]gen.Context{"scoped": treeContext(false), "nested": treeContext(true), "bare": treeContext(false)} {
			ctx.OutDirName = name
			if name == "bare" {
				ctx.Conventions.ResponseFormat = "bare"
			}
			for file, source := range crudFiles(t, ctx) {
				if strings.HasSuffix(file, ".go") {
					if formatted, err := format.Source(source); err != nil || string(formatted) != string(source) {
						t.Errorf("%s/%s is not in the form of gofmt: %v", name, file, err)
					}
				}
				p.write(name+"/"+file, source)
			}
			// The runtime checks each query and each command of the package when it starts, and the package panics on a
			// refusal.
			p.write(name+"/api/start_test.go", []byte("package api\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) {}\n"))
		}
		runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
		if err != nil {
			t.Fatal(err)
		}
		sums, err := os.ReadFile(filepath.Join(runtimeDir, "go.sum"))
		if err != nil {
			t.Fatal(err)
		}
		p.write("go.sum", sums)
		p.write("go.mod", []byte("module "+crudModule+"\n\ngo 1.26.12\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.236.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => "+runtimeDir+"\n"))
		p.tidy()
		localtest.CheckSums(t, p.dir)
		p.mustGo("vet", "-trimpath", "./...")
		if output := p.mustGo("test", "-trimpath", "-count=1", "./..."); strings.Count(output, "/api\t") != 3 || strings.Count(output, "ok  \t") != 3 {
			t.Errorf("not each of the three packages started:\n%s", output)
		}
	})
}
