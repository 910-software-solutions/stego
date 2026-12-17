package postgresadapter_test

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestTextCollation(t *testing.T) {
	t.Run("ST-SUP-RC01-OC56-T01 Each text column of an entity table has the C collation, the lower-case copy reads it in the default collation, and the setting database keeps the collation of the database", func(t *testing.T) {
		n := func(v int) *int { return &v }
		entities := []types.Entity{{Name: "Memo", Fields: []types.Field{
			{Name: "lead", Type: types.FieldTypeString, MaxLength: n(500), Unique: true},
			{Name: "body", Type: types.FieldTypeString, Optional: true},
			{Name: "kind", Type: types.FieldTypeEnum, Values: []string{"a", "b"}},
			{Name: "rank", Type: types.FieldTypeInt64},
		}}}
		collections := []types.Collection{{Name: "memos", Entity: "Memo", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}}}
		ctx := runtimeService("memosc", "memosctenancy", entities, collections)
		ctx.SchemaChanges = []types.SchemaChange{
			{ID: "add-memo-note", Kind: "add", Entity: "Memo", Field: "note"},
			{ID: "memo-lead-index", Kind: "index", Entity: "Memo", Field: "lead"},
			{ID: "memo-body-index", Kind: "index", Entity: "Memo", Field: "body"},
		}
		ctx.Entities[0].Fields = append(ctx.Entities[0].Fields, types.Field{Name: "note", Type: types.FieldTypeString, Optional: true, MaxLength: n(40)})
		ctx.SchemaHistory = []types.SchemaStep{{Change: "add-memo-note", Phase: "expand"}, {Change: "memo-lead-index", Phase: "expand"}, {Change: "memo-body-index", Phase: "expand"}}
		files := generatedFiles(t, ctx)
		initial := files["memosc/migrations/001_initial.sql"]
		// The tenant column, each string and each enum column has the C collation; a uuid, a number and a timestamp
		// have no collation. The search and the unique indexes stay plain indexes of the columns, so the planner
		// uses them for a comparison and an order in the collation of the column.
		for _, want := range []string{
			`"tenant_id" text COLLATE pg_catalog."C" NOT NULL DEFAULT current_setting('app.tenant'),`,
			`"lead" character varying(500) COLLATE pg_catalog."C" NOT NULL,`,
			`"body" text COLLATE pg_catalog."C",`,
			`"kind" text COLLATE pg_catalog."C" NOT NULL,`,
			`"rank" bigint NOT NULL,`,
			`"id" uuid NOT NULL,`,
			`CREATE INDEX "memos_lead_search" ON public."memos" ("tenant_id", "lead");`,
			`CREATE UNIQUE INDEX "memos_lead_key" ON public."memos" ("tenant_id", "lead");`,
		} {
			if !strings.Contains(initial, want) {
				t.Errorf("001_initial has no %s:\n%s", want, initial)
			}
		}
		// tenant_id, lead, body and kind: note comes with its add step.
		if strings.Count(initial, `COLLATE`) != 4 || strings.Contains(initial, "und-x-icu") {
			t.Errorf("001_initial gives a collation to a column that is not text, or one other than C:\n%s", initial)
		}
		// The add step adds its column with the C collation.
		if step := files["memosc/migrations/step_0001_add-memo-note_expand.sql"]; !strings.Contains(step, `ADD COLUMN "note" character varying(40) COLLATE pg_catalog."C";`) {
			t.Errorf("the add step does not add note with the C collation:\n%s", step)
		}
		// The lower-case copy reads the column in the default collation of the database, so a prefix search maps the
		// case of each letter as the database does, and the manifest names the copy as pg_get_expr writes it.
		for path, want := range map[string]string{
			"memosc/migrations/step_0002_memo-lead-index_expand.sql": `ADD COLUMN "lead_lower" text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower("lead" COLLATE pg_catalog."default")) STORED;`,
			"memosc/migrations/step_0003_memo-body-index_expand.sql": `ADD COLUMN "body_lower" text COLLATE pg_catalog."C" GENERATED ALWAYS AS (pg_catalog.lower("body" COLLATE pg_catalog."default")) STORED;`,
			"memosc/schema_manifest.go":                              `{Name: "lead_lower", Type: "text", NotNull: false, Generated: "lower(((lead)::text COLLATE \"default\"))"}`,
		} {
			if !strings.Contains(files[path], want) {
				t.Errorf("%s has no %s:\n%s", path, want, files[path])
			}
		}
		if !strings.Contains(files["memosc/schema_manifest.go"], `{Name: "body_lower", Type: "text", NotNull: false, Generated: "lower((body COLLATE \"default\"))"}`) {
			t.Errorf("the manifest does not name the copy of the text column body as pg_get_expr writes it:\n%s", files["memosc/schema_manifest.go"])
		}

		// The setting database keeps the collation of the database: no COLLATE on a column, and the copy reads the
		// column as before, so a service of a release before postgres-adapter 7.1.0 keeps its migration bodies.
		kept := generatedFiles(t, databaseCollation(ctx))
		for path, body := range kept {
			if strings.HasPrefix(path, "memosc/migrations/") && strings.Contains(strings.ReplaceAll(body, `text COLLATE pg_catalog."C" GENERATED`, ""), "COLLATE") {
				t.Errorf("with text_collation: database, %s gives a column a collation:\n%s", path, body)
			}
		}
		if want := `GENERATED ALWAYS AS (pg_catalog.lower("lead")) STORED;`; !strings.Contains(kept["memosc/migrations/step_0002_memo-lead-index_expand.sql"], want) {
			t.Errorf("with text_collation: database the copy is not %s", want)
		}

		// Any other value of the setting is refused before a file is written.
		for _, value := range []any{"c", "und-x-icu", "", 1} {
			bad := ctx
			bad.ComponentConfig = map[string]any{"schema_generation": "tables-v1", "writer_lease": "off", "text_collation": value}
			if _, _, err := new(postgresadapter.Generator).Generate(bad); err == nil || !strings.Contains(err.Error(), "text_collation") {
				t.Errorf("text_collation %#v: generation gave %v, want a refusal that names text_collation", value, err)
			}
		}
	})
}
