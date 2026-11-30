package postgresadapter_test

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// vendorRelease is a release whose add step adds the listed entity Vendor (decision ST-SUP-Q244): name, a string
// in the search; code, a string with searchable: false; kind, an enum; and contact, a pii string. Board is an entity
// of 001_initial with the string title in the search.
func vendorRelease() gen.Context {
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
	return ctx
}

func TestPrefixIndex(t *testing.T) {
	t.Run("ST-SUP-RC01-OC55-T01 Each text field in the search has its prefix index, and a field out of the search has none", func(t *testing.T) {
		files := generatedFiles(t, vendorRelease())
		step := files["vendors/migrations/step_0001_add-vendor_expand.sql"]
		index := `CREATE INDEX "vendors_name_prefix" ON public."vendors" ("tenant_id", pg_catalog.lower("name") text_pattern_ops);`
		if !strings.Contains(step, index) {
			t.Errorf("the step that adds Vendor has no prefix index of name:\n%s", step)
		}
		for _, column := range []string{"code", "kind", "contact"} {
			if strings.Contains(step, "vendors_"+column+"_prefix") {
				t.Errorf("the field %s, out of the search or not a public string, has a prefix index:\n%s", column, step)
			}
		}
		// The manifest names the index in the exact definition that pg_get_indexdef gives, so the schema check of a
		// start takes the expression and the operator class (ST-SUP-RP15-LC01-T20).
		manifest := files["vendors/schema_manifest.go"]
		if want := `{Name: "vendors_name_prefix", Columns: []string{"tenant_id", "name"}, Lookup: true, Definition: "CREATE INDEX vendors_name_prefix ON public.vendors USING btree (tenant_id, lower(name) text_pattern_ops)"}`; !strings.Contains(manifest, want) {
			t.Errorf("the schema manifest does not name the prefix index %s:\n%s", want, manifest)
		}
		// An entity of 001_initial has none, so 001_initial stays the body of its first release (ST-SUP-Q245).
		initial := files["vendors/migrations/001_initial.sql"]
		if strings.Contains(initial, "_prefix") || strings.Contains(manifest, "boards_title_prefix") {
			t.Errorf("an entity of 001_initial has a prefix index:\n%s", initial)
		}
		// An entity that no collection lists has none.
		unlisted := vendorRelease()
		unlisted.Collections = unlisted.Collections[:1]
		if step := generatedFiles(t, unlisted)["vendors/migrations/step_0001_add-vendor_expand.sql"]; strings.Contains(step, "_prefix") {
			t.Errorf("an entity that no collection lists has a prefix index:\n%s", step)
		}
		// A string field that a later add step adds to the added entity gets its prefix index CONCURRENTLY.
		later := vendorRelease()
		later.Entities[1].Fields = append(later.Entities[1].Fields, types.Field{Name: "city", Type: types.FieldTypeString, Optional: true})
		later.SchemaChanges = append(later.SchemaChanges, types.SchemaChange{ID: "add-vendor-city", Kind: "add", Entity: "Vendor", Field: "city"})
		later.SchemaHistory = append(later.SchemaHistory, types.SchemaStep{Change: "add-vendor-city", Phase: "expand"})
		laterFiles := generatedFiles(t, later)
		var built bool
		for path, body := range laterFiles {
			if strings.Contains(path, "add-vendor-city") && strings.Contains(body, `CREATE INDEX CONCURRENTLY IF NOT EXISTS "vendors_city_prefix" ON public."vendors" ("tenant_id", pg_catalog.lower("city") text_pattern_ops);`) {
				built = true
			}
		}
		if !built {
			t.Error("the add of Vendor.city builds no prefix index of city CONCURRENTLY")
		}
	})
}
