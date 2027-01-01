package query

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// treeSchema is the schema of treeContext, in which the read permission of a node holds for each node below it.
const treeSchema = `definition user {}

definition space {
	relation owner: user
	permission view = owner
}

definition node {
	relation space: space
	relation parent: node
	relation viewer: user
	relation editor: user
	permission view = viewer + editor + space->view + parent->view
	permission edit = editor
	permission remove = editor
}
`

// treeContext is the service of the tests of a tree: the entity Space, and Node, whose rows form a tree in a space, with
// two collections over it that name the permissions of can and the relations of shared.
func treeContext() gen.Context {
	depth, rows := 4.0, 500.0
	return gen.Context{
		ModuleName: shopModule, OutDirName: "out", OutputNamespace: "queries", ServiceName: "spaces", BasePath: "/api/spaces/v1",
		Tenancy:       &gen.Tenancy{Key: "tenant_id"},
		Authorization: &types.Authorization{Provider: "spicedb", SchemaPath: "authz/schema.zed", SubjectFromIdentity: "user"},
		Inputs:        map[string][]byte{"authz/schema.zed": []byte(treeSchema)},
		Entities: []types.Entity{
			{Name: "Space", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "space", Permissions: map[types.Operation]string{types.OpRead: "view", types.OpList: "view"}}},
			{Name: "Node", Tree: &types.Tree{Parent: "parent_id", MaxDepth: &depth, MaxRows: &rows, CountBy: "variant"},
				Fields: []types.Field{{Name: "space_id", Type: types.FieldTypeRef, To: "Space"}, {Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true},
					{Name: "variant", Type: types.FieldTypeEnum, Values: []string{"folder", "leaf"}}, {Name: "name", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "node", Permissions: map[types.Operation]string{types.OpRead: "view", types.OpList: "view"},
					References: map[string]types.Reference{"space_id": {Relation: "space", Permission: "view"}, "parent_id": {Relation: "parent", Permission: "view", Within: "space_id"}}}},
		},
		Collections: []types.Collection{
			{Name: "nodes", Entity: "Node", Scope: map[string]string{"space_id": "Space"}, Operations: []types.Operation{types.OpChildren, types.OpShared}, Can: []string{"remove", "edit"}, Shared: []string{"viewer"}},
			{Name: "all-nodes", Entity: "Node", Operations: []types.Operation{types.OpChildren, types.OpShared}, Can: []string{"edit"}, Shared: []string{"viewer", "editor"}},
			{Name: "spaces", Entity: "Space", Operations: []types.Operation{types.OpRead}},
		},
	}
}

// treeView gives the view file of the entities names of the context, with the reads of its trees.
func treeView(t *testing.T, ctx gen.Context, names ...string) string {
	t.Helper()
	trees, err := TreeReads(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source, err := ViewFile("data", names, ctx.Entities, nil, nil, nil, trees, nil)
	if err != nil {
		t.Fatal(err)
	}
	return string(source)
}

func TestTreeSpec(t *testing.T) {
	// spec gives the Tree of the Spec of Node, on one line, or empty.
	spec := func(source string) string {
		source = strings.Join(strings.Fields(source), " ")
		if at := strings.Index(source, "Tree: &query.Tree{"); at >= 0 {
			// The Types of the Spec come after its Tree.
			return strings.TrimSpace(source[at : at+strings.Index(source[at:], "Types: map")])
		}
		return ""
	}
	t.Run("ST-SUP-RP11-LC26-T16 The view of a tree names the columns, the limits, the counts that the schema proves, and the permissions and relations of its collections", func(t *testing.T) {
		source := treeView(t, treeContext(), "Node", "Space")
		want := `Tree: &query.Tree{Parent: "parent_id", Removed: "tree_removed_at", MaxDepth: 4, MaxRows: 500, CountBy: "variant", Counts: true, ` +
			`Permissions: []string{"edit", "remove"}, Relations: []string{"editor", "viewer"}, },`
		if got := spec(source); got != want {
			t.Errorf("the tree of Node is\n%s\nwant\n%s", got, want)
		}
		if strings.Count(source, "query.Tree{") != 1 {
			t.Errorf("an entity with no tree gets one:\n%s", source)
		}
		// NewEntity of the runtime takes the spec, so the generated package starts.
		buildView(t, source)

		// The defaults, a tree that no collection asks for a permission or a relation, and one that the schema does not
		// prove the counts of.
		plain := treeContext()
		plain.Entities[1].Tree = &types.Tree{Parent: "parent_id"}
		plain.Collections = plain.Collections[2:]
		if got, want := spec(treeView(t, plain, "Node")), `Tree: &query.Tree{Parent: "parent_id", Removed: "tree_removed_at", MaxDepth: 20, MaxRows: 10000, Counts: true, },`; got != want {
			t.Errorf("a tree with no limit and no collection is\n%s\nwant\n%s", got, want)
		}
		unproved := treeContext()
		unproved.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(treeSchema, " + parent->view", "", 1))}
		if got := spec(treeView(t, unproved, "Node")); got == "" || strings.Contains(got, "Count") {
			t.Errorf("a tree whose schema proves no read of the rows below a row is %s, want no counts", got)
		}
	})
	t.Run("ST-SUP-RP11-LC30-T03 The view of a tree names the columns of its files, and one with no file names none", func(t *testing.T) {
		ctx := treeContext()
		if got := spec(treeView(t, ctx, "Node")); strings.Contains(got, "Files:") {
			t.Errorf("a tree with no file is %s", got)
		}
		for _, name := range []string{"content", "preview"} {
			ctx.Entities[1].Fields = append(ctx.Entities[1].Fields, types.Field{Name: name, Type: types.FieldTypeFile, Sensitivity: "pii"})
		}
		source := treeView(t, ctx, "Node")
		if got := spec(source); !strings.Contains(got, `Files: []string{"content", "preview"},`) {
			t.Errorf("a tree with two files is %s", got)
		}
		buildView(t, source)
	})
	t.Run("ST-SUP-RP11-LC26-T17 A tree counts by the column of a renamed and of a retyped field", func(t *testing.T) {
		for _, c := range []struct {
			change         types.SchemaChange
			column, member string
		}{
			// The API keeps the name before the rename, and the column has the declared name.
			{types.SchemaChange{ID: "node-variant", Kind: "rename", Entity: "Node", Field: "variant", From: "form"}, "variant", "form"},
			{types.SchemaChange{ID: "node-variant", Kind: "retype", Entity: "Node", Field: "variant", From: "string"}, "variant_enum", "variant"},
		} {
			ctx := treeContext()
			entities, err := gen.StoredNames(ctx.Entities, nil, ctx.Collections, []types.SchemaChange{c.change})
			if err != nil {
				t.Fatal(err)
			}
			if got := entities[1].Tree.CountBy; got != c.member || ctx.Entities[1].Tree.CountBy != "variant" {
				t.Errorf("after the %s the tree counts by the field %s, want %s, and the declaration stays as it is", c.change.Kind, got, c.member)
			}
			ctx.Entities = entities
			source := treeView(t, ctx, "Node")
			if got := spec(source); !strings.Contains(got, `CountBy: "`+c.column+`",`) || !strings.Contains(source, `"`+c.column+`": query.ColumnText`) {
				t.Errorf("after the %s the tree is %s, want a count by the column %s", c.change.Kind, got, c.column)
			}
		}
	})
	t.Run("ST-SUP-RP11-LC26-T18 A read of a tree with no read of its tree is refused, and so is a tree with no schema", func(t *testing.T) {
		ctx := treeContext()
		if source, err := ViewFile("data", []string{"Node"}, ctx.Entities, nil, nil, nil, nil, nil); err == nil || source != nil || !strings.Contains(err.Error(), "Node") {
			t.Errorf("a view of a tree with no TreeRead gives %v, want a refusal that names Node", err)
		}
		if _, err := ViewFile("data", []string{"Space"}, ctx.Entities, nil, nil, nil, nil, nil); err != nil {
			t.Errorf("a view of an entity with no tree gives %v", err)
		}
		if _, err := ViewFile("data", []string{"Space"}, ctx.Entities, nil, nil, nil, map[string]*TreeRead{"Space": {}}, nil); err == nil {
			t.Error("a TreeRead of an entity with no tree is accepted")
		}
		for what, change := range map[string]func(*gen.Context){
			"no authorization":              func(c *gen.Context) { c.Authorization = nil },
			"a schema that is not an input": func(c *gen.Context) { c.Inputs = nil },
			"a schema that does not compile": func(c *gen.Context) {
				c.Inputs = map[string][]byte{"authz/schema.zed": []byte("definition node {")}
			},
		} {
			broken := treeContext()
			change(&broken)
			if reads, err := TreeReads(broken); err == nil || reads != nil {
				t.Errorf("%s gives the reads %v and %v, want a refusal", what, reads, err)
			}
		}
		// A service with no tree needs none of them.
		none := treeContext()
		none.Entities, none.Authorization, none.Inputs = none.Entities[:1], nil, nil
		if reads, err := TreeReads(none); err != nil || reads != nil {
			t.Errorf("a service with no tree gives the reads %v and %v", reads, err)
		}
	})
	t.Run("ST-SUP-RP11-LC26-T19 The query contract has the request and the page of a tree only when a query reads a tree", func(t *testing.T) {
		shop := shopContext(t)
		contract := func(ctx gen.Context) string { return string(generated(t, ctx)["queries/queries.go"]) }
		if plain := contract(shop); strings.Contains(plain, "Tree") {
			t.Errorf("the contract of a service with no tree names one:\n%s", plain)
		}
		// Order is made a tree. No query reads Charge as one, so a tree of Charge changes the contract no more.
		withTree := func(name string) gen.Context {
			ctx := shopContext(t)
			ctx.Inputs = map[string][]byte{ctx.Authorization.SchemaPath: serviceSchema}
			for i := range ctx.Entities {
				if e := &ctx.Entities[i]; e.Name == name {
					e.Tree = &types.Tree{Parent: "above_id"}
					e.Fields = append(e.Fields, types.Field{Name: "above_id", Type: types.FieldTypeRef, To: name, Optional: true})
				}
			}
			return ctx
		}
		aliases := []string{"type TreeRequest = query.TreeRequest\n", "type TreePage[T any] = query.TreePage[T]\n"}
		read := contract(withTree("Order"))
		for _, alias := range append(aliases, "Tree: &query.Tree{Parent: \"above_id\"") {
			if !strings.Contains(strings.Join(strings.Fields(read), " "), strings.TrimSpace(alias)) {
				t.Errorf("the contract of a query that reads a tree does not hold %s:\n%s", alias, read)
			}
		}
		unread := withTree("Charge")
		unread.Queries = nil
		for _, q := range shop.Queries {
			reads := false
			for _, name := range q.Reads {
				reads = reads || name == "Charge"
			}
			if !reads {
				unread.Queries = append(unread.Queries, q)
			}
		}
		if len(unread.Queries) == 0 || len(unread.Queries) == len(shop.Queries) {
			t.Fatalf("%d of %d queries do not read Charge, so the case proves nothing", len(unread.Queries), len(shop.Queries))
		}
		if source := contract(unread); strings.Contains(source, "Tree") {
			t.Errorf("the contract names a tree that no query reads:\n%s", source)
		}
	})
}

// buildView builds the view file as the package data with the runtime library of this repository, and starts it: each
// declaration of the package goes through NewEntity, which panics on a spec that the runtime refuses.
func buildView(t *testing.T, source string) {
	t.Helper()
	project := t.TempDir()
	runtimeFolder, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(runtimeFolder, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	for name, data := range map[string]string{
		"go.sum": string(sums),
		"go.mod": "module " + shopModule + "\n\ngo " + new(Generator).MinimumGoVersion() +
			"\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.236.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtimeFolder + "\n",
		"data/views.go":      source,
		"data/views_test.go": "package data\n\nimport \"testing\"\n\nfunc TestStart(t *testing.T) {}\n",
	} {
		full := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tidy(t, project)
	localtest.CheckSums(t, project)
	goCommand(t, project, nil, "test", "-trimpath", "./...")
}
