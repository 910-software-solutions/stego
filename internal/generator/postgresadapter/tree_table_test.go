package postgresadapter_test

import (
	_ "embed"
	"encoding/json"
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/tree_steps_test.go
var treeStepsTests []byte

// treeEntities are the owned Space and the owned Node, a row of a space whose optional parent is a node. With tree,
// Node declares the tree of at most four levels and its parent is held within the space.
func treeEntities(tree bool) []types.Entity {
	length := 255
	parent := types.Reference{Relation: "parent", Permission: "add"}
	node := types.Entity{Name: "Node", Fields: []types.Field{
		{Name: "space_id", Type: types.FieldTypeRef, To: "Space"},
		{Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true},
		{Name: "kind", Type: types.FieldTypeEnum, Values: []string{"folder", "leaf"}},
		{Name: "name", Type: types.FieldTypeString, MaxLength: &length},
	}}
	if tree {
		depth := 4.0
		node.Tree, parent.Within = &types.Tree{Parent: "parent_id", MaxDepth: &depth}, "space_id"
	}
	node.EntityAuthorization = types.EntityAuthorization{ResourceType: "node", References: map[string]types.Reference{
		"space_id": {Relation: "space", Permission: "add"}, "parent_id": parent}}
	return []types.Entity{{Name: "Space", EntityAuthorization: types.EntityAuthorization{ResourceType: "space"},
		Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}, node}
}

func treeCollections(operations ...types.Operation) []types.Collection {
	return []types.Collection{{Name: "nodes", Entity: "Node", Scope: map[string]string{"space_id": "Space"}, Operations: operations}}
}

// treeFresh is a first release with the tree, whose collection gives pages through children and shared and has no list.
func treeFresh(ns, tenancyNS string) gen.Context {
	return runtimeService(ns, tenancyNS, treeEntities(true), treeCollections(types.OpCreate, types.OpDelete, types.OpChildren, types.OpShared))
}

// treeStatements gives, as JSON, the statements of command.Tree that the command generator writes for Node of treeFresh,
// by their name, which the generated test explains on PostgreSQL (ST-SUP-RC01-OC59-T05).
func treeStatements(t *testing.T) []byte {
	t.Helper()
	ctx := treeFresh("treefresh", "treefreshtenancy")
	for i := range ctx.Entities {
		ctx.Entities[i].Permissions = map[types.Operation]string{types.OpRead: "view"}
	}
	source, err := command.EntityFile("data", []string{"Node"}, ctx.Entities, ctx.Tenancy.Key, command.Relations{})
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), "entities.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	statements := map[string]string{}
	ast.Inspect(file, func(n ast.Node) bool {
		tree, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if kind, ok := tree.Type.(*ast.SelectorExpr); !ok || kind.Sel.Name != "Tree" {
			return true
		}
		for _, element := range tree.Elts {
			field := element.(*ast.KeyValueExpr)
			if text, ok := field.Value.(*ast.BasicLit); ok && text.Kind == token.STRING && field.Key.(*ast.Ident).Name != "Field" {
				if statements[field.Key.(*ast.Ident).Name], err = strconv.Unquote(text.Value); err != nil {
					t.Fatal(err)
				}
			}
		}
		return false
	})
	if len(statements) != 7 {
		t.Fatalf("the command generator writes %d statements of a tree, want 7:\n%s", len(statements), source)
	}
	data, err := json.Marshal(statements)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// treeBase is the release before the tree step, and treeHead the release of it, which makes Node a tree.
func treeBase(ns, tenancyNS string) gen.Context {
	return runtimeService(ns, tenancyNS, treeEntities(false), treeCollections(types.OpCreate, types.OpDelete, types.OpList))
}

func treeHead(ns, tenancyNS string) gen.Context {
	ctx := runtimeService(ns, tenancyNS, treeEntities(true), treeCollections(types.OpCreate, types.OpDelete, types.OpList, types.OpChildren))
	ctx.SchemaChanges = []types.SchemaChange{{ID: "node-tree", Kind: "tree", Entity: "Node", Field: "parent_id"}}
	ctx.SchemaHistory = []types.SchemaStep{{Change: "node-tree", Phase: "expand"}}
	return ctx
}

func TestTreeTable(t *testing.T) {
	const index = `CREATE INDEX "nodes_parent_id_tree" ON public."nodes" ("tenant_id", "parent_id", "id");`
	t.Run("ST-SUP-RC01-OC59-T01 The table of a tree has the column of the mark, one index of the tenant, the parent and the key, and the key of its parent after the unique index of it", func(t *testing.T) {
		files := generatedFiles(t, treeFresh("tree", "treetenancy"))
		initial := files["tree/migrations/001_initial.sql"]
		key := `ALTER TABLE public."nodes" ADD CONSTRAINT "nodes_parent_id_within_fkey" FOREIGN KEY ("tenant_id", "space_id", "parent_id") REFERENCES public."nodes" ("tenant_id", "space_id", "id");`
		unique := `CREATE UNIQUE INDEX "nodes_space_id_id_key" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id", "id");`
		for _, want := range []string{"\"authz_token\" text NOT NULL DEFAULT '',\n  \"tree_removed_at\" timestamp with time zone,\n", index, unique, key,
			`CONSTRAINT "nodes_parent_id_fkey" FOREIGN KEY ("tenant_id", "parent_id") REFERENCES public."nodes" ("tenant_id", "id")`,
			// children and shared give pages that a request searches, so the scope and the searched fields have their indexes.
			`CREATE INDEX "nodes_space_id_search"`, `CREATE INDEX "nodes_kind_search"`, `CREATE INDEX "nodes_name_search"`} {
			if strings.Count(initial, want) != 1 {
				t.Errorf("001_initial does not hold one %s:\n%s", want, initial)
			}
		}
		if strings.Index(initial, unique) > strings.Index(initial, key) {
			t.Errorf("001_initial adds the key before the unique index that it refers to:\n%s", initial)
		}
		if strings.Contains(initial, "nodes_parent_id_search") || strings.Count(initial, "tree_removed_at") != 1 {
			t.Errorf("the parent has a second index, or a table that is no tree the column:\n%s", initial)
		}
		manifest := files["tree/schema_manifest.go"]
		for _, want := range []string{`{Name: "tree_removed_at", Type: "timestamp with time zone", NotNull: false}`,
			`{Name: "nodes_parent_id_tree", Columns: []string{"tenant_id", "parent_id", "id"}, Lookup: true}`, `{Name: "nodes_space_id_id_key", Columns: []string{"tenant_id", "space_id", "id"}}`,
			`"FOREIGN KEY (tenant_id, space_id, parent_id) REFERENCES public.nodes(tenant_id, space_id, id)"`} {
			if strings.Count(manifest, want) != 1 {
				t.Errorf("the manifest does not hold one %s:\n%s", want, manifest)
			}
		}
		if _, there := files["tree/tree_steps.go"]; there {
			t.Error("a first release has the check of a tree step")
		}
		// A parent in the search has no index beside the tree index, whose first keys it would repeat.
		yes := true
		searched := treeFresh("tree", "treetenancy")
		searched.Entities[1].Fields[1].Searchable = &yes
		if got := generatedFiles(t, searched)["tree/migrations/001_initial.sql"]; got != initial {
			t.Errorf("a searched parent changes the table:\n%s", got)
		}
		// The table of an entity that a step adds is the one of a first release.
		added := treeFresh("tree", "treetenancy")
		added.SchemaChanges = []types.SchemaChange{{ID: "add-node", Kind: "add", Entity: "Node"}}
		added.SchemaHistory = []types.SchemaStep{{Change: "add-node", Phase: "expand"}}
		step := generatedFiles(t, added)["tree/migrations/step_0001_add-node_expand.sql"]
		for _, want := range []string{index, unique, key, `"tree_removed_at" timestamp with time zone`} {
			if strings.Count(step, want) != 1 {
				t.Errorf("the step that adds the entity does not hold one %s:\n%s", want, step)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC59-T02 A tree that the table cannot hold is refused at generation, and a table with no tree is as before", func(t *testing.T) {
		refused := func(change func(*gen.Context), says string) {
			t.Helper()
			ctx := treeHead("tree", "treetenancy")
			change(&ctx)
			if _, _, err := new(postgresadapter.Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), says) {
				t.Errorf("got %v, want a refusal that says %q", err, says)
			}
		}
		refused(func(c *gen.Context) { c.Entities[1].Fields[1].Optional = false }, "is not an optional reference of the entity to itself")
		refused(func(c *gen.Context) { c.Entities[1].Fields[3].Name = "tree_removed_at" }, "takes the name of the column that a tree adds")
		refused(func(c *gen.Context) { c.SchemaChanges[0].Field = "space_id" }, "makes Node a tree by space_id")
		refused(func(c *gen.Context) {
			c.SchemaHistory = append(c.SchemaHistory, types.SchemaStep{Change: "node-tree", Phase: "contract"})
		}, "is not built")
		// A drop does not name the column that the adapter adds.
		refused(func(c *gen.Context) {
			c.SchemaChanges = append(c.SchemaChanges, types.SchemaChange{ID: "drop-mark", Kind: "drop", Entity: "Node", Field: "tree_removed_at", Definition: "timestamp, after name"})
			c.SchemaHistory = append(c.SchemaHistory, types.SchemaStep{Change: "drop-mark", Phase: "expand"})
		}, "tree_removed_at")
		for path, body := range generatedFiles(t, treeBase("tree", "treetenancy")) {
			for _, text := range []string{"tree_removed_at", "_tree\"", "RegisterTreeStep", "space_id_id_key"} {
				if strings.Contains(body, text) {
					t.Errorf("%s of a service with no tree holds %s", path, text)
				}
			}
		}
	})

	t.Run("ST-SUP-RC01-OC59-T03 A tree step adds the nullable column, builds each index CONCURRENTLY, adds the key NOT VALID and checks the rows before it validates the key", func(t *testing.T) {
		base, head := generatedFiles(t, treeBase("tree", "treetenancy")), generatedFiles(t, treeHead("tree", "treetenancy"))
		if base["tree/migrations/001_initial.sql"] != head["tree/migrations/001_initial.sql"] {
			t.Error("the tree step changes 001_initial")
		}
		var steps []string
		for path := range head {
			if name, ok := strings.CutPrefix(path, "tree/migrations/step_0001_node-tree_expand"); ok {
				steps = append(steps, name)
			}
		}
		slices.Sort(steps)
		if want := []string{".sql", "_index_01.sql", "_index_02.sql", "_keys.sql", "_validate.sql"}; !slices.Equal(steps, want) {
			t.Fatalf("the step has the migrations %v, want %v", steps, want)
		}
		for name, want := range map[string]string{
			"":          `ALTER TABLE public."nodes" ADD COLUMN "tree_removed_at" timestamp with time zone;`,
			"_index_01": `CREATE INDEX CONCURRENTLY IF NOT EXISTS "nodes_parent_id_tree" ON public."nodes" ("tenant_id", "parent_id", "id");`,
			"_index_02": `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "nodes_space_id_id_key" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id", "id");`,
			"_keys":     `ALTER TABLE public."nodes" ADD CONSTRAINT "nodes_parent_id_within_fkey" FOREIGN KEY ("tenant_id", "space_id", "parent_id") REFERENCES public."nodes" ("tenant_id", "space_id", "id") NOT VALID;`,
			"_validate": `ALTER TABLE public."nodes" VALIDATE CONSTRAINT "nodes_parent_id_within_fkey";`,
		} {
			if body := head["tree/migrations/step_0001_node-tree_expand"+name+".sql"]; body != want+"\n" {
				t.Errorf("the migration expand%s is %q, want %q", name, body, want)
			}
		}
		const check = `TreeCheck{Schema: "public", Table: "nodes", Parent: "parent_id", TenantColumn: "\"tenant_id\"", TenantSchema: "public", MaxDepth: 4}`
		if !strings.Contains(head["tree/migrate.go"], check) {
			t.Errorf("the job does not check %s", check)
		}
		// Another max_depth in a later release changes no body, so the ledger keeps the digest of each.
		deeper := treeHead("tree", "treetenancy")
		depth := 9.0
		deeper.Entities[1].Tree.MaxDepth = &depth
		for path, body := range generatedFiles(t, deeper) {
			if strings.HasSuffix(path, ".sql") && body != head[path] {
				t.Errorf("another max_depth changes %s", path)
			}
		}
		// A release before brought the entity with an add step: that step keeps its table with no tree.
		grown := treeHead("tree", "treetenancy")
		grown.SchemaChanges = append([]types.SchemaChange{{ID: "node-add", Kind: "add", Entity: "Node"}}, grown.SchemaChanges...)
		grown.SchemaHistory = append([]types.SchemaStep{{Change: "node-add", Phase: "expand"}}, grown.SchemaHistory...)
		files := generatedFiles(t, grown)
		add, tree := files["tree/migrations/step_0001_node-add_expand.sql"], files["tree/migrations/step_0002_node-tree_expand.sql"]
		if !strings.Contains(add, `CREATE TABLE public."nodes"`) || strings.Contains(add, "tree_removed_at") || tree != head["tree/migrations/step_0001_node-tree_expand.sql"] {
			t.Errorf("the add step is\n%s\nand the tree step after it\n%s", add, tree)
		}
		// A table keeps the search index that its parent had, since a step only adds.
		yes := true
		searchedBase, searched := treeBase("tree", "treetenancy"), treeHead("tree", "treetenancy")
		searchedBase.Entities[1].Fields[1].Searchable, searched.Entities[1].Fields[1].Searchable = &yes, &yes
		if a, b := generatedFiles(t, searchedBase)["tree/migrations/001_initial.sql"], generatedFiles(t, searched)["tree/migrations/001_initial.sql"]; a != b || !strings.Contains(a, "nodes_parent_id_search") {
			t.Errorf("the baseline of a searched parent is\n%s\nwant\n%s", b, a)
		}
	})
}
