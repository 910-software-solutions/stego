package postgresadapter_test

import (
	_ "embed"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/unfollows_steps_test.go
var unfollowsStepsTests []byte

// unfollowsRelease is one of the three releases that take follows off each reference of a service: the release before
// with no phase, the release of the expand steps with one, and the release of the contract steps with both. A task and a
// check followed their project, and a leaf follows a node of a tree.
func unfollowsRelease(ns, tenancyNS string, phases ...string) gen.Context {
	follows := []string{"Task.project_id", "Check.project_id", "Leaf.node_id"}
	leaf := types.Entity{Name: "Leaf", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}},
		EntityAuthorization: types.EntityAuthorization{ResourceType: "leaf", References: map[string]types.Reference{"node_id": {Relation: "node", Permission: "add", Follows: len(phases) < 2}}}}
	if len(phases) == 2 {
		follows = nil
	}
	entities := append(append(followsEntities(follows...), treeEntities(true)...), leaf)
	ctx := runtimeService(ns, tenancyNS, entities, append(treeCollections(types.OpCreate, types.OpDelete, types.OpChildren), types.Collection{Name: "projects", Entity: "Project", Operations: []types.Operation{types.OpCreate, types.OpDelete}}))
	if len(phases) == 0 {
		return ctx
	}
	ctx.SchemaChanges = []types.SchemaChange{{ID: "task-ends", Kind: "unfollows", Entity: "Task", Field: "project_id"}, {ID: "check-ends", Kind: "unfollows", Entity: "Check", Field: "project_id"},
		{ID: "leaf-ends", Kind: "unfollows", Entity: "Leaf", Field: "node_id"}}
	for _, phase := range phases {
		for _, change := range ctx.SchemaChanges {
			ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: change.ID, Phase: phase})
		}
	}
	return ctx
}

func TestUnfollowsTable(t *testing.T) {
	t.Run("ST-SUP-RC01-OC61-T01 The steps of an unfollows change no table and no index, and the tables keep the mark and the indexes after both", func(t *testing.T) {
		shape := func(ctx gen.Context) string {
			return strings.Split(generatedFiles(t, ctx)["work/schema_manifest.go"], "// SchemaSteps are")[0]
		}
		before := shape(unfollowsRelease("work", "worktenancy"))
		if strings.Count(before, "removed_at") == 0 || strings.Count(before, "_follows") != 3 {
			t.Fatalf("the release before has no mark and three indexes:\n%s", before)
		}
		for _, phases := range [][]string{{"expand"}, {"expand", "contract"}} {
			ctx := unfollowsRelease("work", "worktenancy", phases...)
			if after := shape(ctx); after != before {
				t.Errorf("after %v the schema check is not the one of the release before:\n%s", phases, after)
			}
			files := generatedFiles(t, ctx)
			for _, name := range []string{"step_0001_task-ends", "step_0003_leaf-ends"} {
				if body := files["work/migrations/"+name+"_expand.sql"]; !strings.HasPrefix(body, "CREATE TABLE IF NOT EXISTS stego_schema.releases") || strings.Contains(body, `public."`) {
					t.Errorf("the migration %s is %s", name, body)
				}
			}
		}
		for name, want := range map[string]string{
			// The checks still follow when the step of the tasks runs, and nothing follows a project after the next one.
			"step_0004_task-ends_contract":  `JOIN public."tasks" AS c ON c."tenant_id" = down.tenant AND c."project_id" = down.id`,
			"step_0005_check-ends_contract": `SELECT pg_catalog.count(*) FROM public."projects" AS t WHERE t."removed_at" IS NOT NULL`,
			"step_0006_leaf-ends_contract":  `JOIN public."nodes" AS t ON t."tenant_id" = down.tenant AND t."parent_id" = down.id) SELECT pg_catalog.count(*) FROM down JOIN public."leafs" AS c`,
		} {
			body := generatedFiles(t, unfollowsRelease("work", "worktenancy", "expand", "contract"))["work/migrations/"+name+".sql"]
			for line := range strings.Lines(body) {
				if !strings.HasPrefix(line, "-- ") {
					t.Errorf("%s runs %s", name, line)
				}
			}
			if !strings.Contains(body, want) {
				t.Errorf("%s does not count with %s:\n%s", name, want, body)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC61-T02 A reference that follows, stops and follows again has its mark and its index once, from the step that added them", func(t *testing.T) {
		ctx := followsRelease(followsEntities("Task.project_id"), types.SchemaChange{ID: "first", Kind: "follows", Entity: "Task", Field: "project_id"}, types.SchemaChange{ID: "end", Kind: "unfollows", Entity: "Task", Field: "project_id"})
		ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "again", Kind: "follows", Entity: "Task", Field: "project_id"})
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "end", Phase: "contract"}, types.SchemaStep{Change: "again", Phase: "expand"})
		var adds []string
		for path, body := range generatedFiles(t, ctx) {
			if strings.HasPrefix(path, "work/migrations/") && strings.Contains(body, "removed_at") && !strings.HasPrefix(body, "--") {
				adds = append(adds, strings.TrimPrefix(path, "work/migrations/"))
			}
		}
		if len(adds) != 2 || !strings.Contains(strings.Join(adds, " "), "step_0001_first_expand.sql") || !strings.Contains(strings.Join(adds, " "), "step_0001_first_expand_index_01.sql") {
			t.Errorf("the mark is in the migrations %v, want those of the first step alone", adds)
		}
	})
}
