package postgresadapter_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// uniqueCollation is the service of the unique indexes of the code-point order (ST-SUP-RC01-OC57): the owned Folder
// with a unique code and a unique_composite group (region, code); the owned Setting of a folder, whose collection
// upserts by name within the folder and whose declared invariant one_open_value holds value unique among the open
// settings; and the owned Project, Sprint and Ticket, whose sprint is held within project_id, so the foreign key of
// the ticket is bound to the unique key (tenant_id, project_id, id) of sprints.
func uniqueCollation(ns, tenancyNS string) gen.Context {
	entities := []types.Entity{
		{Name: "Folder", Fields: []types.Field{{Name: "code", Type: types.FieldTypeString, Unique: true},
			{Name: "region", Type: types.FieldTypeString, UniqueComposite: []string{"region", "code"}}}},
		{Name: "Setting", Fields: []types.Field{{Name: "folder_id", Type: types.FieldTypeRef, To: "Folder"}, {Name: "name", Type: types.FieldTypeString},
			{Name: "value", Type: types.FieldTypeString}, {Name: "state", Type: types.FieldTypeString}}},
	}
	entities = append(entities, withinEntities("project_id")...)
	ctx := runtimeService(ns, tenancyNS, entities, []types.Collection{
		{Name: "folder-settings", Entity: "Setting", Scope: map[string]string{"folder_id": "Folder"}, Operations: []types.Operation{types.OpUpsert}, UpsertKey: []string{"name"}}})
	ctx.Invariants = []types.DeclaredInvariant{{Name: "one_open_value", Kind: "unique", On: "Setting", By: []string{"value"}, Where: "state = 'open'"}}
	return ctx
}

// uniqueCollationLists gives, as JSON, the statements of the lists of uniqueCollation that the command generator
// emits, by name: the upsert-key lookup of the collection folder-settings, as the REST generator builds it
// (types.Collection.UpsertLookup), which the generated test explains on the C index of the upsert key.
func uniqueCollationLists(t *testing.T) []byte {
	t.Helper()
	ctx := uniqueCollation("uniquecp", "uniquecptenancy")
	list := types.WorkerList{Name: "upsert-key", Entity: ctx.Collections[0].Entity}
	for _, key := range ctx.Collections[0].UpsertLookup() {
		list.Filter = append(list.Filter, types.ListTerm{Field: key, Op: types.ListEquals, Param: key})
	}
	plan, err := command.ListStatements(list, ctx.Entities, ctx.Tenancy.Key, nil, command.Relations{})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(map[string]string{"upsert-key": plan.Read})
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestUniqueCollationForms(t *testing.T) {
	files, _, err := new(postgresadapter.Generator).Generate(uniqueCollation("uniquecp", "uniquecptenancy"))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC01-OC57-T04 Each unique index of a text key is in the C collation, the marker of the stored shape keeps the digest of the release before, and the within key is registered with its index", func(t *testing.T) {
		initial := generated(t, files, "uniquecp/migrations/001_initial.sql")
		for _, want := range []string{
			`CREATE UNIQUE INDEX "folders_code_key" ON public."folders" ("tenant_id" COLLATE pg_catalog."C", "code" COLLATE pg_catalog."C");`,
			`CREATE UNIQUE INDEX "folders_region_code_key" ON public."folders" ("tenant_id" COLLATE pg_catalog."C", "region" COLLATE pg_catalog."C", "code" COLLATE pg_catalog."C");`,
			// A uuid key, such as a reference or the key id, takes no collation.
			`CREATE UNIQUE INDEX "settings_folder_id_name_key" ON public."settings" ("tenant_id" COLLATE pg_catalog."C", "folder_id", "name" COLLATE pg_catalog."C");`,
			`CREATE UNIQUE INDEX "one_open_value" ON public."settings" ("tenant_id" COLLATE pg_catalog."C", "value" COLLATE pg_catalog."C") WHERE "state" = 'open';`,
			`CREATE UNIQUE INDEX "sprints_project_id_id_key" ON public."sprints" ("tenant_id" COLLATE pg_catalog."C", "project_id", "id");`,
		} {
			if !strings.Contains(initial, want) {
				t.Errorf("001_initial does not hold %s:\n%s", want, initial)
			}
		}
		// The body with the collations taken out is the body of the release before, byte for byte.
		old, err := os.ReadFile(filepath.Join("testdata", "golden", "uniquecp_before_code_point.sql"))
		if err != nil {
			t.Fatal(err)
		}
		if want := strings.TrimPrefix(string(old), "== 001_initial.sql\n"); postgresadapter.DefaultCollationBody(initial) != want {
			t.Errorf("001_initial with the default collation is not the body of the release before:\n%s", postgresadapter.DefaultCollationBody(initial))
		}
		// The marker of the stored shape is the digest that the release before wrote (b8a4c67a… from origin/main at
		// 16ba5747d), so its marker check takes a database of that release.
		marker := generated(t, files, "uniquecp/schema_generation.go")
		if !strings.Contains(marker, `const SchemaDefinition = "b8a4c67a6fb2ba19f83e1bace247a05cf0e3383e9815a2db6d9b5bff55c6ea4a"`) {
			t.Errorf("the marker of the stored shape changed:\n%s", marker)
		}
		migrate := generated(t, files, "uniquecp/migrate.go")
		for _, want := range []string{
			`Name: "public.\"sprints_project_id_id_key\"", Temp: "public.\"stego_cp_`,
			`Keys: []BoundKey{{Schema: "public", Table: "tickets", Name: "tickets_sprint_id_within_fkey", Definition: "FOREIGN KEY (\"tenant_id\", \"project_id\", \"sprint_id\") REFERENCES public.\"sprints\" (\"tenant_id\", \"project_id\", \"id\")", Constraint: "FOREIGN KEY (tenant_id, project_id, sprint_id) REFERENCES public.sprints(tenant_id, project_id, id)"}}`,
			`Name: "public.\"one_open_value\""`,
			`RegisterEarlierDigests("001_initial", `,
		} {
			if !strings.Contains(migrate, want) {
				t.Errorf("migrate.go does not hold %s", want)
			}
		}
		if strings.Count(migrate, "\tRegisterCollationIndex(CollationIndex{") != 5 || strings.Count(migrate, "Keys: []BoundKey") != 1 {
			t.Errorf("migrate.go registers %d indexes of the C collation and %d with keys, want 5 and 1", strings.Count(migrate, "\tRegisterCollationIndex(CollationIndex{"), strings.Count(migrate, "Keys: []BoundKey"))
		}
	})
	t.Run("ST-SUP-RC01-OC57-T06 The release registers the digest of each body as release 3.353.0 wrote it, with the search indexes in the C collation and the unique indexes in the default collation", func(t *testing.T) {
		// The golden file holds the bodies of boardSteps that the generator of work item 01a2844c at 13abb236c, release
		// 3.353.0, wrote: generated by that code, not written by hand.
		data, err := os.ReadFile(filepath.Join("testdata", "golden", "boards_steps_3.353.0.sql"))
		if err != nil {
			t.Fatal(err)
		}
		released := map[string]string{}
		for _, part := range strings.Split(string(data), "== ")[1:] {
			name, body, _ := strings.Cut(part, "\n")
			released[strings.TrimSuffix(name, ".sql")] = body
		}
		boards, _, err := new(postgresadapter.Generator).Generate(boardSteps("boards", "boardtenancy"))
		if err != nil {
			t.Fatal(err)
		}
		migrate := generated(t, boards, "boards/migrate.go")
		unique := 0
		for name, old := range released {
			body := generated(t, boards, "boards/migrations/"+name+".sql")
			if got := postgresadapter.SearchCollationBody(body); got != old {
				t.Errorf("%s with the unique indexes in the default collation is not the body of release 3.353.0:\n%s\nwant\n%s", name, got, old)
			}
			if body == old {
				continue
			}
			unique++
			sum := sha256.Sum256([]byte(old))
			if !strings.Contains(migrate, hex.EncodeToString(sum[:])) {
				t.Errorf("migrate.go does not register the digest of %s of release 3.353.0 as an earlier digest", name)
			}
		}
		if unique == 0 {
			t.Error("no body of boards changes from release 3.353.0, so the case proves nothing")
		}
	})
}
