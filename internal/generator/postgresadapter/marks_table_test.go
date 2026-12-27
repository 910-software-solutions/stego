package postgresadapter_test

import (
	_ "embed"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/mark_steps_test.go
var markStepsTests []byte

// markEntities are the owned Space and Budget and two entities that can have marks: Node, a tree in a space with one name
// below each parent and one number for the tenant, and Task, which is no tree and has a unique name. Both have an
// amount of a budget.
func markEntities(trash, archive bool) []types.Entity {
	length := 64
	text := func(name string) types.Field {
		return types.Field{Name: name, Type: types.FieldTypeString, MaxLength: &length}
	}
	unique, name := text("number"), text("name")
	unique.Unique, name.Unique = true, true
	inParent := text("name")
	inParent.UniqueComposite = []string{"space_id", "parent_id", "name"}
	money := []types.Field{{Name: "budget_id", Type: types.FieldTypeRef, To: "Budget", Optional: true}, {Name: "amount", Type: types.FieldTypeInt64, Default: 0}}
	node := types.Entity{Name: "Node", Tree: &types.Tree{Parent: "parent_id"}, Fields: append([]types.Field{
		{Name: "space_id", Type: types.FieldTypeRef, To: "Space"},
		{Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true},
		{Name: "kind", Type: types.FieldTypeEnum, Values: []string{"folder", "leaf", "main"}}, inParent, unique}, money...),
		EntityAuthorization: types.EntityAuthorization{ResourceType: "node", References: map[string]types.Reference{
			"space_id": {Relation: "space", Permission: "add"}, "parent_id": {Relation: "parent", Permission: "add", Within: "space_id"}}}}
	task := types.Entity{Name: "Task", Fields: append([]types.Field{name}, money...), EntityAuthorization: types.EntityAuthorization{ResourceType: "task"}}
	for _, e := range []*types.Entity{&node, &task} {
		e.Archive = archive
		if trash {
			e.Trash = &types.Trash{KeepFor: "30d"}
		}
	}
	return []types.Entity{
		{Name: "Space", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}, EntityAuthorization: types.EntityAuthorization{ResourceType: "space"}},
		{Name: "Budget", Fields: []types.Field{{Name: "limit", Type: types.FieldTypeInt64}}, EntityAuthorization: types.EntityAuthorization{ResourceType: "budget"}}, node, task}
}

// markService is a release of the service of markEntities with the schema changes, each step written as change/phase.
func markService(ns string, trash, archive bool, steps ...string) gen.Context {
	ctx := runtimeService(ns, ns+"tenancy", markEntities(trash, archive), []types.Collection{
		{Name: "nodes", Entity: "Node", Scope: map[string]string{"space_id": "Space"}, Operations: []types.Operation{types.OpCreate, types.OpList}},
		{Name: "tasks", Entity: "Task", Operations: []types.Operation{types.OpCreate, types.OpList}}})
	ctx.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: {"runtime_role": "app_runtime", "owner_role": "app_owner"}}
	ctx.Invariants = []types.DeclaredInvariant{
		{Name: "one_main", Kind: "unique", On: "Node", By: []string{"space_id"}, Where: "kind = 'main'"},
		{Name: "nodes_in_budget", Kind: "sum_limit", On: "Node.amount", Parent: "Budget.limit"},
		{Name: "tasks_in_budget", Kind: "sum_limit", On: "Task.amount", Parent: "Budget.limit"}}
	for _, step := range steps {
		id, phase, _ := strings.Cut(step, "/")

		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: id, Phase: phase})
		if entity, kind, _ := strings.Cut(id, "-"); phase == "expand" {
			ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: id, Kind: kind, Entity: map[string]string{"node": "Node", "task": "Task"}[entity]})
		}
	}
	return ctx
}

// The steps of the releases of markService: each release adds its steps to those before it.
var (
	marksOn      = []string{"node-trash/expand", "node-archive/expand", "task-trash/expand", "task-archive/expand"}
	marksOnDone  = append(slices.Clone(marksOn), "node-trash/contract", "task-trash/contract")
	marksOff     = append(slices.Clone(marksOnDone), "node-untrash/expand", "node-unarchive/expand", "task-untrash/expand", "task-unarchive/expand")
	marksOffDone = append(slices.Clone(marksOff), "node-untrash/contract", "node-unarchive/contract", "task-untrash/contract", "task-unarchive/contract")
)

var (
	labelDrop   = types.SchemaChange{ID: "label-scan", Kind: "drop", Entity: "Label", Field: "scan", Definition: "file, after code"}
	labelUnique = types.SchemaChange{ID: "label-code", Kind: "unique", Entity: "Label", Field: "code"}
)

// labelled is a first release of markService with Label, and with the changes a release that carries them out on it.
func labelled(ns string, changes ...types.SchemaChange) gen.Context {
	ctx := markService(ns, true, true)
	fields := []types.Field{{Name: "code", Type: types.FieldTypeString}, {Name: "scan", Type: types.FieldTypeFile, Optional: true}}
	for _, change := range changes {
		switch change.Kind {
		case "drop":
			fields = fields[:1]
		case "unique":
			fields[0].Unique = true
		}
		ctx.SchemaChanges = append(ctx.SchemaChanges, change)
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: change.ID, Phase: "expand"})
	}
	ctx.Entities = append(ctx.Entities, types.Entity{Name: "Label", Trash: &types.Trash{}, Archive: true, EntityAuthorization: types.EntityAuthorization{ResourceType: "label"}, Fields: fields})
	return ctx
}

// markReleases are the releases of the generated test testdata/mark_steps_test.go, by the namespace of the adapter: a first
// release with every mark, one with none, and the releases that give the marks to a table with rows and take them away.
// The first release also has Label, with both marks and no invariant, whose file the release marksdrop drops and whose code
// the release marksunique makes unique.
func markReleases() []gen.Context {
	return []gen.Context{labelled("marksfresh"), markService("marksbase", false, false), markService("markson", true, true, marksOn...),
		markService("marksondone", true, true, marksOnDone...), markService("marksoff", false, false, marksOff...),
		markService("marksoffdone", false, false, marksOffDone...), labelled("marksdrop", labelDrop), labelled("marksunique", labelUnique)}
}

func TestMarksTable(t *testing.T) {
	const live = ` WHERE "trashed_at" IS NULL AND "trashed_under" IS NULL;`
	holds := func(t *testing.T, what, text string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if strings.Count(text, want) != 1 {
				t.Errorf("%s holds %d times, want once:\n%s", what, strings.Count(text, want), want)
			}
		}
	}
	t.Run("ST-SUP-RC01-OC60-T02 The table of an entity with trash or archive has the columns, the CHECK and the index of each mark, and its unique indexes hold the live rows alone", func(t *testing.T) {
		files := generatedFiles(t, markService("marks", true, true))
		initial, manifest := files["marks/migrations/001_initial.sql"], files["marks/schema_manifest.go"]
		holds(t, "001_initial", initial,
			"  \"trashed_at\" timestamp with time zone,\n  \"trashed_by\" text,\n  \"archived_at\" timestamp with time zone,\n  \"archived_by\" text,\n  \"trashed_under\" uuid,\n",
			`CONSTRAINT "nodes_trashed_at_check" CHECK (("trashed_at" IS NULL) = ("trashed_by" IS NULL))`, `CONSTRAINT "nodes_archived_at_check" CHECK (("archived_at" IS NULL) = ("archived_by" IS NULL))`,
			`CREATE INDEX "nodes_trashed_at_marked" ON public."nodes" ("tenant_id", "trashed_at", "id") WHERE "trashed_at" IS NOT NULL;`,
			`CREATE INDEX "nodes_archived_at_marked" ON public."nodes" ("tenant_id", "archived_at", "id") WHERE "archived_at" IS NOT NULL;`,
			`CREATE INDEX "nodes_trashed_under_marked" ON public."nodes" ("tenant_id", "trashed_under", "id") WHERE "trashed_under" IS NOT NULL;`,
			`CREATE UNIQUE INDEX "nodes_number_live" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "number" COLLATE pg_catalog."C")`+live,
			`CREATE UNIQUE INDEX "nodes_space_id_parent_id_name_live" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id", "parent_id", "name" COLLATE pg_catalog."C")`+live,
			`CREATE UNIQUE INDEX "one_main_live" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id") WHERE "kind" = 'main' AND "trashed_at" IS NULL AND "trashed_under" IS NULL;`,
			// The key that the parent refers to holds each row.
			`CREATE UNIQUE INDEX "nodes_space_id_id_key" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id", "id");`,
			// An entity that is no tree has no row below a row.
			`CREATE UNIQUE INDEX "tasks_name_live" ON public."tasks" ("tenant_id" COLLATE pg_catalog."C", "name" COLLATE pg_catalog."C") WHERE "trashed_at" IS NULL;`)
		holds(t, "the manifest", manifest, `{Name: "nodes_number_live", Columns: []string{"tenant_id", "number"}, Predicate: "((trashed_at IS NULL) AND (trashed_under IS NULL))"}`,
			`{Name: "one_main_live", Columns: []string{"tenant_id", "space_id"}, Predicate: "((kind = 'main'::text) AND (trashed_at IS NULL) AND (trashed_under IS NULL))"}`,
			`{Name: "tasks_name_live", Columns: []string{"tenant_id", "name"}, Predicate: "(trashed_at IS NULL)"}`,
			`{Name: "tasks_archived_at_marked", Columns: []string{"tenant_id", "archived_at", "id"}, Predicate: "(archived_at IS NOT NULL)", Lookup: true}`,
			`{Name: "nodes_trashed_at_check", Kind: manifest.KindCheck, Definition: "CHECK (((trashed_at IS NULL) = (trashed_by IS NULL)))"}`, `{Name: "trashed_under", Type: "uuid", NotNull: false}`)
		if strings.Contains(manifest, "Optional") {
			t.Errorf("a first release has an optional object:\n%s", manifest)
		}
		for _, other := range []string{"spaces", "budgets"} {
			table := initial[strings.Index(initial, `CREATE TABLE public."`+other):]
			if table = table[:strings.Index(table, ";")]; strings.Contains(table, "trashed") || strings.Contains(table, "archived") {
				t.Errorf("the table of an entity with no mark has one:\n%s", table)
			}
		}
		// Each mark alone, and a tree whose rules all hold the parent, which needs no trashed_under.
		only := markService("marks", false, true)
		if got := generatedFiles(t, only)["marks/migrations/001_initial.sql"]; strings.Contains(got, "trashed") || !strings.Contains(got, `"archived_at"`) || !strings.Contains(got, `"nodes_number_key"`) {
			t.Errorf("the archive alone gives\n%s", got)
		}
		narrow := markService("marks", true, false)
		narrow.Entities[2].Fields[4].Unique, narrow.Invariants = false, narrow.Invariants[2:]
		if got := generatedFiles(t, narrow)["marks/migrations/001_initial.sql"]; strings.Contains(got, "trashed_under") || strings.Contains(got, "archived") || strings.Contains(got, "in_budget_restore") {
			t.Errorf("a tree whose rules hold the parent gives\n%s", got)
		}
		// The upsert key of a collection is such a rule too.
		narrow.Collections[0].Operations, narrow.Collections[0].UpsertKey = append(narrow.Collections[0].Operations, types.OpUpsert), []string{"number"}
		holds(t, "001_initial with an upsert key", generatedFiles(t, narrow)["marks/migrations/001_initial.sql"],
			`CREATE UNIQUE INDEX "nodes_space_id_number_live" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id", "number" COLLATE pg_catalog."C")`+live)
		// keep_for is no part of the table, so a later release may give another one.
		longer := markService("marks", true, true)
		longer.Entities[2].Trash.KeepFor = "90d"
		for name, body := range generatedFiles(t, longer) {
			if body != files[name] && !strings.HasSuffix(name, "/schema_generation.go") {
				t.Errorf("another keep_for changes %s", name)
			}
		}
		// A conflict of either index of a key names its fields, because both are there until the contract step.
		node := longer.Entities[2]
		if got := postgresadapter.UniqueIndexes(node); len(got) != 4 || !slices.Equal(got["nodes_number_live"], []string{"number"}) || !slices.Equal(got["nodes_number_key"], []string{"number"}) {
			t.Errorf("the unique indexes are %v", got)
		}
		if got := postgresadapter.InvariantIndexes(longer.Invariants, node); len(got) != 2 || !slices.Equal(got["one_main_live"], []string{"space_id"}) {
			t.Errorf("the indexes of the invariants are %v", got)
		}
	})

	t.Run("ST-SUP-RC01-OC60-T03 A mark that the table cannot hold and a step that cannot be carried out are refused at generation", func(t *testing.T) {
		refused := func(says string, change func(*gen.Context), steps ...string) {
			t.Helper()
			ctx := markService("marks", true, true, steps...)
			change(&ctx)
			if _, _, err := new(postgresadapter.Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), says) {
				t.Errorf("got %v, want a refusal that says %q", err, says)
			}
		}
		none := func(*gen.Context) {}
		for _, name := range []string{"trashed_at", "trashed_by", "archived_at", "archived_by", "trashed_under"} {
			refused("takes the name of a column that trash or archive adds", func(c *gen.Context) { c.Entities[2].Fields[4].Name = name })
		}
		refused("the trigger of the declared invariant", func(c *gen.Context) {
			c.Invariants = append(c.Invariants, types.DeclaredInvariant{Name: "nodes_in_budget_restore", Kind: "sum_limit", On: "Task.amount", Parent: "Budget.limit"})
		})
		refused("declares trash: false", func(c *gen.Context) { c.Entities[2].Trash = nil }, "node-trash/expand")
		refused("declares archive: true", none, "node-unarchive/expand")
		refused("is not built", none, "node-archive/expand", "node-archive/contract")
		refused("has one expand step", func(c *gen.Context) {
			c.SchemaHistory = append(c.SchemaHistory, types.SchemaStep{Change: "node-trash", Phase: "expand"})
		}, "node-trash/expand")
		refused("has one expand step", func(c *gen.Context) {
			c.SchemaChanges = []types.SchemaChange{{ID: "node-trash", Kind: "trash", Entity: "Node"}}
		}, "node-trash/contract")
		drop := func(c *gen.Context) {
			c.SchemaChanges = append(c.SchemaChanges, types.SchemaChange{ID: "drop-mark", Kind: "drop", Entity: "Task", Field: "archived_at", Definition: "timestamp, after name"})
			c.SchemaHistory = append(c.SchemaHistory, types.SchemaStep{Change: "drop-mark", Phase: "expand"})
		}
		refused("the field archived_at takes the name of a column that trash or archive adds", func(c *gen.Context) { c.Invariants = nil; drop(c) })
		// A rule wider than one parent on a tree that has the trash would leave the rows below a row in the trash with their
		// values, so the trash goes first.
		reaches := func(kind, field string) func(*gen.Context) {
			return func(c *gen.Context) {
				c.Invariants = c.Invariants[2:]
				c.SchemaChanges = append(c.SchemaChanges, types.SchemaChange{ID: "wide", Kind: kind, Entity: "Node", Field: field})
				c.SchemaHistory = append(c.SchemaHistory, types.SchemaStep{Change: "wide", Phase: "expand"})
			}
		}
		refused("the unique field number is wider than one parent", reaches("unique", "number"))
		refused("the unique field number is wider than one parent", func(c *gen.Context) {
			c.Entities[2].Fields[4].Optional = true
			reaches("add", "number")(c)
		})
		refused("the invariant one_main is wider than one parent", func(c *gen.Context) {
			main := c.Invariants[0]
			c.Entities[2].Fields[4].Unique = false
			reaches("unique", "one_main")(c)
			c.Invariants = append(c.Invariants, main)
		})
	})

	t.Run("ST-SUP-RC01-OC60-T04 The steps of a mark add the columns and build each index beside the old one, and take them away behind a CHECK and a count", func(t *testing.T) {
		base, head := generatedFiles(t, markService("marks", false, false)), generatedFiles(t, markService("marks", false, false, marksOffDone...))
		if base["marks/migrations/001_initial.sql"] != head["marks/migrations/001_initial.sql"] {
			t.Error("the steps change 001_initial")
		}
		steps := map[string]string{}
		for path, body := range head {
			if name, ok := strings.CutPrefix(path, "marks/migrations/step_"); ok {
				steps[strings.TrimSuffix(name, ".sql")] = body
			}
		}
		table := `ALTER TABLE public."nodes" `
		holds(t, "the trash at expand", steps["0001_node-trash_expand"], table+`ADD COLUMN "trashed_at" timestamp with time zone;`, table+`ADD COLUMN "trashed_by" text;`, table+`ADD COLUMN "trashed_under" uuid;`,
			table+`ADD CONSTRAINT "nodes_trashed_at_check" CHECK (("trashed_at" IS NULL) = ("trashed_by" IS NULL)) NOT VALID;`,
			`CREATE OR REPLACE FUNCTION public."nodes_in_budget"()`, `CREATE TRIGGER "nodes_in_budget_restore" AFTER UPDATE ON public."nodes"`, "CREATE TABLE IF NOT EXISTS stego_schema.releases")
		for name, want := range map[string]string{
			"0001_node-trash_expand_index_01":   `CREATE INDEX CONCURRENTLY IF NOT EXISTS "nodes_trashed_at_marked" ON public."nodes" ("tenant_id", "trashed_at", "id") WHERE "trashed_at" IS NOT NULL;`,
			"0001_node-trash_expand_index_02":   `CREATE INDEX CONCURRENTLY IF NOT EXISTS "nodes_trashed_under_marked" ON public."nodes" ("tenant_id", "trashed_under", "id") WHERE "trashed_under" IS NOT NULL;`,
			"0001_node-trash_expand_index_03":   `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "nodes_number_live" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "number" COLLATE pg_catalog."C")` + live,
			"0001_node-trash_expand_validate":   table + `VALIDATE CONSTRAINT "nodes_trashed_at_check";`,
			"0002_node-archive_expand_index_01": `CREATE INDEX CONCURRENTLY IF NOT EXISTS "nodes_archived_at_marked" ON public."nodes" ("tenant_id", "archived_at", "id") WHERE "archived_at" IS NOT NULL;`,
			"0005_node-trash_contract":          "DROP INDEX IF EXISTS public.\"nodes_number_key\";\nDROP INDEX IF EXISTS public.\"nodes_space_id_parent_id_name_key\";\nDROP INDEX IF EXISTS public.\"one_main\";",
			"0007_node-untrash_expand_index_01": `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "nodes_number_key" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "number" COLLATE pg_catalog."C");`,
			"0007_node-untrash_expand_index_03": `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "one_main" ON public."nodes" ("tenant_id" COLLATE pg_catalog."C", "space_id") WHERE "kind" = 'main';`,
			"0007_node-untrash_expand_keys":     "DROP INDEX IF EXISTS public.\"nodes_number_live\";\nDROP INDEX IF EXISTS public.\"nodes_space_id_parent_id_name_live\";\nDROP INDEX IF EXISTS public.\"one_main_live\";",
			"0007_node-untrash_expand_validate": table + `VALIDATE CONSTRAINT "nodes_trashed_at_unmarked";`,
			"0011_node-untrash_contract":        table + `DROP COLUMN IF EXISTS "trashed_at", DROP COLUMN IF EXISTS "trashed_by", DROP COLUMN IF EXISTS "trashed_under";`,
			"0012_node-unarchive_contract":      table + `DROP COLUMN IF EXISTS "archived_at", DROP COLUMN IF EXISTS "archived_by";`,
		} {
			if steps[name] != want+"\n" {
				t.Errorf("the migration %s is %q, want %q", name, steps[name], want)
			}
		}
		holds(t, "the untrash at expand", steps["0007_node-untrash_expand"], table+`ADD CONSTRAINT "nodes_trashed_at_unmarked" CHECK ("trashed_at" IS NULL AND "trashed_under" IS NULL) NOT VALID;`,
			`CREATE OR REPLACE FUNCTION public."nodes_in_budget"()`, `DROP TRIGGER "nodes_in_budget_restore" ON public."nodes";`, `DROP FUNCTION public."nodes_in_budget_restore"();`)
		holds(t, "the unarchive at expand", steps["0008_node-unarchive_expand"], table+`ADD CONSTRAINT "nodes_archived_at_unmarked" CHECK ("archived_at" IS NULL) NOT VALID;`)
		for _, name := range []string{"0008_node-unarchive_expand", "0010_task-unarchive_expand", "0002_node-archive_expand"} {
			if strings.Contains(steps[name], "FUNCTION public.") {
				t.Errorf("the archive changes a sum_limit: %s", steps[name])
			}
		}
		const step = `MarkStep{Change: "node-untrash", Schema: "public", Table: "nodes", Columns: []string{"trashed_at", "trashed_under"}, Secured: true, Expand: `
		holds(t, "the job", head["marks/migrate.go"], step+`"", Needs: ""}`, step+`"step_0007_node-untrash_expand", Needs: "the columns of the mark"}`,
			`MarkStep{Change: "node-trash", Schema: "public", Table: "nodes", Columns: []string(nil), Secured: true, Expand: "step_0001_node-trash_expand", Needs: "the unique indexes that hold each row"}`)
		// Between expand and contract the manifest takes the table with and without what the contract step drops.
		holds(t, "the manifest of the trash at expand", generatedFiles(t, markService("marks", true, true, marksOn...))["marks/schema_manifest.go"],
			"OptionalIndexes: []manifest.Index{\n\t\t\t\t{Name: \"nodes_number_key\", Columns: []string{\"tenant_id\", \"number\"}},", `{Name: "one_main", Columns: []string{"tenant_id", "space_id"}, Predicate: "(kind = 'main'::text)"}`)
		off := generatedFiles(t, markService("marks", false, false, marksOff...))["marks/schema_manifest.go"]
		holds(t, "the manifest of the untrash at expand", off, `{Name: "nodes_trashed_at_unmarked", Kind: manifest.KindCheck, Definition: "CHECK (((trashed_at IS NULL) AND (trashed_under IS NULL)))"}`,
			`{Name: "nodes_archived_at_check", Kind: manifest.KindCheck, Definition: "CHECK (((archived_at IS NULL) = (archived_by IS NULL)))"}`,
			`{Name: "nodes_trashed_under_marked", Columns: []string{"tenant_id", "trashed_under", "id"}, Predicate: "(trashed_under IS NOT NULL)", Lookup: true}`)
		if strings.Contains(off, `{Name: "trashed_at", Type`) || strings.Contains(off, "_live") {
			t.Errorf("the release of the untrash needs a column or an index of the mark:\n%s", off)
		}
		// Another change of a table with marks builds its unique index of the live rows, and an entity that a step adds has its
		// marks in its first table.
		renamed := labelled("marks", types.SchemaChange{ID: "label-sign", Kind: "rename", Entity: "Label", Field: "sign", From: "code"})
		renamed.Entities[4].Fields[0].Column, renamed.Entities[4].Fields[0].Unique = "sign", true
		holds(t, "the rename of a unique field", generatedFiles(t, renamed)["marks/migrations/step_0001_label-sign_expand_index_01.sql"],
			`CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "labels_sign_live" ON public."labels" ("tenant_id" COLLATE pg_catalog."C", "sign" COLLATE pg_catalog."C") WHERE "trashed_at" IS NULL;`)
		added := generatedFiles(t, labelled("marks", types.SchemaChange{ID: "label", Kind: "add", Entity: "Label"}))["marks/migrations/step_0001_label_expand.sql"]
		if first := generatedFiles(t, labelled("marks"))["marks/migrations/001_initial.sql"]; !strings.Contains(first, added[:strings.Index(added, "ALTER TABLE")]) || !strings.Contains(added, `"labels_archived_at_marked"`) {
			t.Errorf("the step that adds the entity is\n%s\nand its first release\n%s", added, first)
		}
		// The unique change of an invariant and the trash can be in either order.
		for _, order := range [][]string{{"order", "trash/expand", "trash/contract"}, {"trash/expand", "order"}, {"trash/expand", "trash/contract", "order"}} {
			ctx := invariantContract("marks", "markstenancy")
			unique, entity := ctx.SchemaHistory, slices.IndexFunc(ctx.Entities, func(e types.Entity) bool { return e.Name == ctx.SchemaChanges[0].Entity })
			ctx.Entities[entity].Trash, ctx.SchemaHistory = &types.Trash{}, nil
			ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "trash", Kind: "trash", Entity: ctx.Entities[entity].Name})
			for _, step := range order {
				if id, phase, ok := strings.Cut(step, "/"); ok {
					ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: id, Phase: phase})
				} else {
					ctx.SchemaHistory = append(ctx.SchemaHistory, unique...)
				}
			}
			name, made := ctx.SchemaChanges[0].Field, 0
			for path, body := range generatedFiles(t, ctx) {
				if strings.HasSuffix(path, ".sql") && strings.Contains(body, `UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "`+name+`_live"`) {
					made++
				}
			}
			if made != 1 {
				t.Errorf("the steps %v build the index of the live rows of %s %d times", order, name, made)
			}
		}
		// A release after the last contract step has the tables of one that never had a mark.
		if got, want := strings.Split(head["marks/schema_manifest.go"], "\n// SchemaSteps")[0], strings.Split(base["marks/schema_manifest.go"], "\n// SchemaSteps")[0]; got != want {
			t.Errorf("the manifest after the last step is\n%s\nwant\n%s", got, want)
		}
	})
}
