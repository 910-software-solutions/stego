package postgresadapter_test

import (
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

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
