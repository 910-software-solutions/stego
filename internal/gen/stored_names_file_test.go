package gen

import (
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestStoredNamesOfAFile(t *testing.T) {
	t.Run("ST-SUP-RC20-OC64-T09 A file field takes its download name from a renamed field under the name that the API keeps", func(t *testing.T) {
		entities := []types.Entity{{Name: "Doc", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString},
			{Name: "content", Type: types.FieldTypeFile, NameFrom: "title"}}}}
		changes := []types.SchemaChange{{ID: "doc-title-rename", Kind: "rename", Entity: "Doc", Field: "title", From: "name"}}
		stored, err := StoredNames(entities, nil, nil, changes)
		if err != nil {
			t.Fatal(err)
		}
		if f := stored[0].Fields; f[0].Name != "name" || f[0].ColumnName() != "title" || f[1].NameFrom != "name" {
			t.Errorf("the fields are %+v, want the content to take its name from name", f)
		}
		if entities[0].Fields[1].NameFrom != "title" {
			t.Error("the declaration changed")
		}
	})
}
