package postgresadapter

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestDropFilesBody(t *testing.T) {
	t.Run("ST-SUP-RC01-OC47-T05 The step of a drop of a file field keeps its body in each later release, and waits for an empty bucket only when no file field is left", func(t *testing.T) {
		file := func(outside bool) types.Field {
			return types.Field{Name: "photo", Type: types.FieldTypeFile, Optional: true, Outside: outside}
		}
		drop := func(entity string) types.SchemaChange {
			return types.SchemaChange{ID: "drop-" + entity, Kind: "drop", Entity: entity, Field: "photo", Definition: "file, after name"}
		}
		step := func(entity, phase string) types.SchemaStep {
			return types.SchemaStep{Change: "drop-" + entity, Phase: phase}
		}
		// A service with a file field on Note and one on Plan drops the first one, turns the object storage off, and then
		// drops the other one.
		release := func(plan []types.Field, changes []types.SchemaChange, history ...types.SchemaStep) gen.Context {
			name := types.Field{Name: "name", Type: types.FieldTypeString}
			return gen.Context{Entities: []types.Entity{{Name: "Note", Fields: []types.Field{name}}, {Name: "Plan", Fields: append([]types.Field{name}, plan...)}},
				SchemaChanges: changes, SchemaHistory: history}
		}
		one, two := []types.SchemaChange{drop("Note")}, []types.SchemaChange{drop("Note"), drop("Plan")}
		steps := []types.SchemaStep{step("Note", "expand"), step("Note", "contract"), step("Plan", "expand"), step("Plan", "contract")}
		body := func(c gen.Context, entity string, last bool) string {
			sql, err := filesLeftSQL(c, tableModel{}, drop(entity), last)
			if err != nil || sql == "" {
				t.Fatalf("the step of %s: %q, %v", entity, sql, err)
			}
			return sql
		}
		const empty = "IF EXISTS (SELECT 1 FROM stego_files.objects)"
		for _, last := range []bool{false, true} {
			first := body(release([]types.Field{file(true)}, one, steps[:2]...), "Note", last)
			for name, later := range map[string]gen.Context{"object storage off": release([]types.Field{file(false)}, one, steps[:2]...),
				"the other field at expand": release(nil, two, steps[:3]...), "the other field gone": release(nil, two, steps...)} {
				if body(later, "Note", last) != first {
					t.Errorf("last %t, %s: the body of an earlier step changed", last, name)
				}
			}
			if strings.Contains(first, empty) || strings.Contains(first, "SET dropped = true") != last {
				t.Errorf("last %t: the drop of one of two fields is %s", last, first)
			}
			if gone := body(release(nil, two, steps...), "Plan", last); !strings.Contains(gone, empty) || strings.Contains(gone, "SET dropped") {
				t.Errorf("last %t: the drop of the last field is %s", last, gone)
			}
		}
	})
}
