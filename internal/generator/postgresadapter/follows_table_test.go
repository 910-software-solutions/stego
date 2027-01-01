package postgresadapter_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// followsEntities are a project, a task and a check of a project, and a note of a task. follows names the references by
// which the rows follow, each as <entity>.<field>.
func followsEntities(follows ...string) []types.Entity {
	refer := func(name, field, to string) types.Entity {
		return types.Entity{Name: name, Fields: []types.Field{{Name: field, Type: types.FieldTypeRef, To: to}, {Name: "name", Type: types.FieldTypeString}},
			EntityAuthorization: types.EntityAuthorization{ResourceType: strings.ToLower(name), References: map[string]types.Reference{
				field: {Relation: strings.ToLower(to), Permission: "add", Follows: slices.Contains(follows, name+"."+field)}}}}
	}
	return []types.Entity{{Name: "Project", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}, EntityAuthorization: types.EntityAuthorization{ResourceType: "project"}},
		refer("Task", "project_id", "Project"), refer("Check", "project_id", "Project"), refer("Note", "task_id", "Task")}
}

func followsRelease(entities []types.Entity, steps ...types.SchemaChange) gen.Context {
	ctx := runtimeService("work", "worktenancy", entities, []types.Collection{{Name: "projects", Entity: "Project", Operations: []types.Operation{types.OpCreate, types.OpDelete}}})
	for _, change := range steps {
		ctx.SchemaChanges = append(ctx.SchemaChanges, change)
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: change.ID, Phase: "expand"})
	}
	return ctx
}

func TestFollowsTable(t *testing.T) {
	const (
		mark        = `"removed_at" timestamp with time zone`
		marked      = `INDEX "projects_removed_at_marked" ON public."projects" ("tenant_id", "id") WHERE "removed_at" IS NOT NULL;`
		taskFollows = `INDEX "tasks_project_id_follows" ON public."tasks" ("tenant_id", "project_id", "id");`
	)
	online := func(index string) string {
		return "CREATE " + strings.Replace(index, "INDEX ", "INDEX CONCURRENTLY IF NOT EXISTS ", 1) + "\n"
	}
	// migrations gives the migrations of the steps of a release, by their name after step_, and the first migration.
	migrations := func(t *testing.T, ctx gen.Context) (steps map[string]string, initial, manifest string) {
		t.Helper()
		files := generatedFiles(t, ctx)
		steps = map[string]string{}
		for path, body := range files {
			if name, ok := strings.CutPrefix(path, "work/migrations/step_"); ok {
				steps[strings.TrimSuffix(name, ".sql")] = body
			}
		}
		return steps, files["work/migrations/001_initial.sql"], strings.Split(files["work/schema_manifest.go"], "// SchemaSteps are")[0]
	}

	t.Run("ST-SUP-RP10-LC79-T15 The table that rows follow has the mark and an index of its marked rows, and each reference that follows has an index that a removal reads", func(t *testing.T) {
		_, initial, manifest := migrations(t, followsRelease(followsEntities("Task.project_id", "Note.task_id")))
		for text, want := range map[string]int{mark: 2, "CREATE " + marked: 1, "CREATE " + taskFollows: 1, `"notes_task_id_follows"`: 1, `"tasks_removed_at_marked"`: 1, "checks_project_id_follows": 0} {
			if got := strings.Count(initial, text); got != want {
				t.Errorf("the first migration holds %s %d times, want %d:\n%s", text, got, want, initial)
			}
		}
		for _, want := range []string{`{Name: "tasks_project_id_follows", Columns: []string{"tenant_id", "project_id", "id"}, Lookup: true}`, `Name: "projects_removed_at_marked"`} {
			if strings.Count(manifest, want) != 1 {
				t.Errorf("the schema manifest does not hold one %s:\n%s", want, manifest)
			}
		}
		_, plain, manifest := migrations(t, followsRelease(followsEntities()))
		if strings.Contains(plain+manifest, "removed_at") || strings.Contains(plain+manifest, "_follows") {
			t.Error("a service whose rows follow no others has the mark or an index of it")
		}
	})

	t.Run("ST-SUP-RP10-LC79-T16 A follows step adds the mark and each index to tables with rows, a second one to the same table only its own index, and the step that adds a reference adds them too", func(t *testing.T) {
		first := types.SchemaChange{ID: "task-follows", Kind: "follows", Entity: "Task", Field: "project_id"}
		second := types.SchemaChange{ID: "check-follows", Kind: "follows", Entity: "Check", Field: "project_id"}
		_, before, _ := migrations(t, followsRelease(followsEntities()))
		steps, initial, manifest := migrations(t, followsRelease(followsEntities("Task.project_id", "Check.project_id"), first, second))
		if initial != before {
			t.Error("the steps change the first migration")
		}
		for name, want := range map[string]string{
			"0001_task-follows_expand":           `ALTER TABLE public."projects" ADD COLUMN ` + mark + ";\n",
			"0001_task-follows_expand_index_01":  online(marked),
			"0001_task-follows_expand_index_02":  online(taskFollows),
			"0002_check-follows_expand":          "",
			"0002_check-follows_expand_index_01": online(strings.ReplaceAll(taskFollows, "tasks", "checks")),
		} {
			if got, ok := steps[name]; !ok || got != want {
				t.Errorf("the migration %s is %q, want %q", name, got, want)
			}
			delete(steps, name)
		}
		if len(steps) != 0 {
			t.Errorf("the steps have more migrations: %v", steps)
		}
		// The release of the steps checks the schema of a new database.
		if _, _, fresh := migrations(t, followsRelease(followsEntities("Task.project_id", "Check.project_id"))); fresh != manifest {
			t.Errorf("the manifest after the steps is not the one of a new database:\n%s", manifest)
		}
		steps, _, _ = migrations(t, followsRelease(followsEntities("Task.project_id"), types.SchemaChange{ID: "task-add", Kind: "add", Entity: "Task"}, types.SchemaChange{ID: "note-add", Kind: "add", Entity: "Note"}))
		if body := steps["0001_task-add_expand"]; !strings.Contains(body, `ALTER TABLE public."projects" ADD COLUMN `+mark) || !strings.Contains(body+steps["0001_task-add_expand_index_02"], "tasks_project_id_follows") {
			t.Errorf("the step that adds the tasks is %v", steps)
		}
	})
}
