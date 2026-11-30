package postgresadapter_test

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// vendorRelease is a release whose add step adds the listed entity Vendor (decision ST-SUP-Q244): name, a string
// in the search; code, a string with searchable: false; kind, an enum; and contact, a pii string. Board is an entity
// of 001_initial with the string title in the search. With indexed, an index step after the add gives Vendor.name its
// prefix index, and another one Board.title.
func vendorRelease(indexed bool) gen.Context {
	no := false
	entities := append(boardEntities(), types.Entity{Name: "Vendor", Fields: []types.Field{
		{Name: "name", Type: types.FieldTypeString},
		{Name: "code", Type: types.FieldTypeString, Searchable: &no},
		{Name: "kind", Type: types.FieldTypeEnum, Values: []string{"goods", "services"}},
		{Name: "contact", Type: types.FieldTypeString, Sensitivity: "pii"},
	}})
	collections := append(boardCollections(false),
		types.Collection{Name: "vendors", Entity: "Vendor", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}})
	ctx := runtimeService("vendors", "vendortenancy", entities, collections)
	ctx.SchemaChanges = []types.SchemaChange{{ID: "add-vendor", Kind: "add", Entity: "Vendor"}}
	ctx.SchemaHistory = []types.SchemaStep{{Change: "add-vendor", Phase: "expand"}}
	if indexed {
		ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "vendor-name-index", Kind: "index", Entity: "Vendor", Field: "name"},
			types.SchemaChange{ID: "board-title-index", Kind: "index", Entity: "Board", Field: "title"})
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "vendor-name-index", Phase: "expand"}, types.SchemaStep{Change: "board-title-index", Phase: "expand"})
	}
	return ctx
}

func TestPrefixIndex(t *testing.T) {
	t.Run("ST-SUP-RC01-OC55-T01 Each text field that an index step names has its prefix index, built by that step alone", func(t *testing.T) {
		// With no index step, no table has a prefix index: the step of an add keeps the body that a release before
		// 6.40.0 applied, as does 001_initial (decision on the security review sec-73, M1).
		plain := generatedFiles(t, vendorRelease(false))
		for path, body := range plain {
			if strings.Contains(body, "_prefix") {
				t.Errorf("%s has a prefix index with no index step:\n%s", path, body)
			}
		}
		files := generatedFiles(t, vendorRelease(true))
		if files["vendors/migrations/step_0001_add-vendor_expand.sql"] != plain["vendors/migrations/step_0001_add-vendor_expand.sql"] ||
			files["vendors/migrations/001_initial.sql"] != plain["vendors/migrations/001_initial.sql"] {
			t.Error("an index step changes the body of 001_initial or of the step that adds Vendor")
		}
		// Each index step builds its prefix index CONCURRENTLY in its index migration, on a table of an add step and
		// on a table of 001_initial alike.
		for path, index := range map[string]string{
			"vendors/migrations/step_0002_vendor-name-index_expand_index_01.sql": `CREATE INDEX CONCURRENTLY IF NOT EXISTS "vendors_name_prefix" ON public."vendors" ("tenant_id", pg_catalog.lower("name") text_pattern_ops);`,
			"vendors/migrations/step_0003_board-title-index_expand_index_01.sql": `CREATE INDEX CONCURRENTLY IF NOT EXISTS "boards_title_prefix" ON public."boards" ("tenant_id", pg_catalog.lower("title") text_pattern_ops);`,
		} {
			if body, ok := files[path]; !ok || !strings.Contains(body, index) {
				t.Errorf("%s does not build %s:\n%s", path, index, body)
			}
		}
		for _, column := range []string{"code", "kind", "contact"} {
			for path, body := range files {
				if strings.Contains(body, "vendors_"+column+"_prefix") {
					t.Errorf("the field %s, out of the search or not a public string, has a prefix index in %s", column, path)
				}
			}
		}
		// The manifest names the index in the exact definition that pg_get_indexdef gives, so the schema check of a
		// start takes the expression and the operator class (ST-SUP-RP15-LC01-T20).
		manifest := files["vendors/schema_manifest.go"]
		if want := `{Name: "vendors_name_prefix", Columns: []string{"tenant_id", "name"}, Lookup: true, Definition: "CREATE INDEX vendors_name_prefix ON public.vendors USING btree (tenant_id, lower(name) text_pattern_ops)"}`; !strings.Contains(manifest, want) {
			t.Errorf("the schema manifest does not name the prefix index %s:\n%s", want, manifest)
		}
		// A string field with max_length is a character varying column, whose definition casts it to text, as
		// pg_get_indexdef writes it (security review sec-73, H1).
		long := vendorRelease(true)
		n := 100
		long.Entities[len(long.Entities)-1].Fields[0].MaxLength = &n
		longFiles := generatedFiles(t, long)
		definition := "CREATE INDEX vendors_name_prefix ON public.vendors USING btree (tenant_id, lower((name)::text) text_pattern_ops)"
		if !strings.Contains(longFiles["vendors/schema_manifest.go"], `Definition: "`+definition+`"`) || !strings.Contains(longFiles["vendors/migrate.go"], `"`+definition+`"`) {
			t.Errorf("the manifest or the index step of a max_length field does not have the definition %s:\n%s", definition, longFiles["vendors/migrate.go"])
		}
		// An entity that no collection lists has none.
		unlisted := vendorRelease(true)
		unlisted.Collections = unlisted.Collections[:1]
		unlisted.SchemaChanges = unlisted.SchemaChanges[:2]
		unlisted.SchemaHistory = unlisted.SchemaHistory[:2]
		if _, _, err := new(postgresadapter.Generator).Generate(unlisted); err == nil || !strings.Contains(err.Error(), "adds nothing") {
			t.Errorf("an index step on an entity that no collection lists gave %v, want a refusal", err)
		}
		// A string field that a later add step adds gets its prefix index CONCURRENTLY by the index step after it.
		later := vendorRelease(true)
		later.Entities[len(later.Entities)-1].Fields = append(later.Entities[len(later.Entities)-1].Fields, types.Field{Name: "city", Type: types.FieldTypeString, Optional: true})
		later.SchemaChanges = append(later.SchemaChanges, types.SchemaChange{ID: "add-vendor-city", Kind: "add", Entity: "Vendor", Field: "city"},
			types.SchemaChange{ID: "vendor-city-index", Kind: "index", Entity: "Vendor", Field: "city"})
		later.SchemaHistory = append(later.SchemaHistory, types.SchemaStep{Change: "add-vendor-city", Phase: "expand"}, types.SchemaStep{Change: "vendor-city-index", Phase: "expand"})
		laterFiles := generatedFiles(t, later)
		if strings.Contains(laterFiles["vendors/migrations/step_0004_add-vendor-city_expand.sql"], "_prefix") {
			t.Error("the add of Vendor.city builds a prefix index; only its index step does")
		}
		if body := laterFiles["vendors/migrations/step_0005_vendor-city-index_expand_index_01.sql"]; !strings.Contains(body, `CREATE INDEX CONCURRENTLY IF NOT EXISTS "vendors_city_prefix" ON public."vendors" ("tenant_id", pg_catalog.lower("city") text_pattern_ops);`) {
			t.Errorf("the index step of Vendor.city builds no prefix index of city CONCURRENTLY:\n%s", body)
		}
	})
}

// The services of the prefix index steps on PostgreSQL (ST-SUP-RC01-OC55-T02, security review sec-73, H1), which
// testdata/prefix_steps_test.go runs in the generated module of TestTables.

// prefixEntities are the listed entities of the prefix services: Vendor of 001_initial with name, a string with
// max_length, a character varying column, and code, a string with none, a text column; and Site, which the add step
// add-site adds, with label, a string with max_length. With head, Vendor has city too, a string with max_length that the
// add step add-vendor-city adds, and the add step add-depot adds Depot, with label, a string with max_length.
func prefixEntities(head bool) ([]types.Entity, []types.Collection) {
	n := func(v int) *int { return &v }
	vendor := types.Entity{Name: "Vendor", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString, MaxLength: n(100)}, {Name: "code", Type: types.FieldTypeString}}}
	entities := []types.Entity{vendor, {Name: "Site", Fields: []types.Field{{Name: "label", Type: types.FieldTypeString, MaxLength: n(60)}}}}
	collections := []types.Collection{
		{Name: "vendors", Entity: "Vendor", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}},
		{Name: "sites", Entity: "Site", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}},
	}
	if head {
		entities[0].Fields = append(entities[0].Fields, types.Field{Name: "city", Type: types.FieldTypeString, MaxLength: n(60), Optional: true})
		entities = append(entities, types.Entity{Name: "Depot", Fields: []types.Field{{Name: "label", Type: types.FieldTypeString, MaxLength: n(60)}}})
		collections = append(collections, types.Collection{Name: "depots", Entity: "Depot", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList}})
	}
	return entities, collections
}

// prefixBase is the release before: Vendor of 001_initial and the add step of Site, with no index step.
func prefixBase(ns, tenancyNS string) gen.Context {
	entities, collections := prefixEntities(false)
	ctx := runtimeService(ns, tenancyNS, entities, collections)
	ctx.SchemaChanges = []types.SchemaChange{{ID: "add-site", Kind: "add", Entity: "Site"}}
	ctx.SchemaHistory = []types.SchemaStep{{Change: "add-site", Phase: "expand"}}
	return ctx
}

// prefixHead is the release of the index steps: after the add step of Site, the add steps of Vendor.city and of
// Depot, and then an index step of each string field in the search: Vendor.name and Vendor.code of 001_initial,
// Site.label of the add step of the release before, Vendor.city of the add step of a field and Depot.label of the add
// step of an entity of this release.
func prefixHead(ns, tenancyNS string) gen.Context {
	entities, collections := prefixEntities(true)
	ctx := runtimeService(ns, tenancyNS, entities, collections)
	ctx.SchemaChanges = []types.SchemaChange{{ID: "add-site", Kind: "add", Entity: "Site"}, {ID: "add-vendor-city", Kind: "add", Entity: "Vendor", Field: "city"},
		{ID: "add-depot", Kind: "add", Entity: "Depot"}}
	ctx.SchemaHistory = []types.SchemaStep{{Change: "add-site", Phase: "expand"}, {Change: "add-vendor-city", Phase: "expand"}, {Change: "add-depot", Phase: "expand"}}
	for _, f := range [][2]string{{"Vendor", "name"}, {"Vendor", "code"}, {"Site", "label"}, {"Vendor", "city"}, {"Depot", "label"}} {
		id := types.SchemaChange{ID: kebabOf(f[0]) + "-" + f[1] + "-index", Kind: "index", Entity: f[0], Field: f[1]}
		ctx.SchemaChanges = append(ctx.SchemaChanges, id)
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: id.ID, Phase: "expand"})
	}
	return ctx
}

// kebabOf gives the lower case of an entity name of one word.
func kebabOf(name string) string {
	out := []byte(name)
	if len(out) > 0 && out[0] >= 'A' && out[0] <= 'Z' {
		out[0] += 'a' - 'A'
	}
	return string(out)
}
