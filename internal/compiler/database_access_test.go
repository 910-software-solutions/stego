package compiler

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
)

func TestDatabaseAccessDeclaration(t *testing.T) {
	t.Run("ST-STD-TXN-R03-T04 The compiler refuses an unsafe database access declaration and checks the access before any constructor uses the database", func(t *testing.T) {
		good := gen.DatabaseObject{Schema: "public", Name: "records", Kind: "table", Privileges: []string{"SELECT", "UPDATE"}}
		for _, mode := range []string{"schema", "system-schema", "name", "long-name", "kind", "empty", "ddl", "grant-option", "duplicate-privilege", "sequence-write", "duplicate-object"} {
			t.Run(mode, func(t *testing.T) {
				item := good
				item.Privileges = append([]string(nil), good.Privileges...)
				switch mode {
				case "schema":
					item.Schema = "public;SELECT"
				case "system-schema":
					item.Schema = "pg_catalog"
				case "name":
					item.Name = "records\""
				case "long-name":
					item.Name = strings.Repeat("a", 64)
				case "kind":
					item.Kind = "view"
				case "empty":
					item.Privileges = nil
				case "ddl":
					item.Privileges = []string{"TRUNCATE"}
				case "grant-option":
					item.Privileges = []string{"SELECT WITH GRANT OPTION"}
				case "duplicate-privilege":
					item.Privileges = []string{"SELECT", "SELECT"}
				case "sequence-write":
					item.Kind = "sequence"
					item.Privileges = []string{"UPDATE"}
				}
				wirings := []ComponentWiring{{Name: "records", Wiring: &gen.Wiring{DatabaseAccess: []gen.DatabaseObject{item}}}}
				if mode == "duplicate-object" {
					wirings = append(wirings, ComponentWiring{Name: "other", Wiring: &gen.Wiring{DatabaseAccess: []gen.DatabaseObject{good}}})
				}
				if _, err := generateDatabaseAccess(wirings); err == nil {
					t.Fatal("unsafe database declaration was accepted")
				}
			})
		}
		marker := gen.DatabaseObject{Schema: "stego_schema", Name: "generation", Kind: "table", Privileges: []string{"SELECT"}}
		sequence := gen.DatabaseObject{Schema: "stego_schema", Name: "epoch_seq", Kind: "sequence", Privileges: []string{"SELECT", "USAGE"}}
		first := []ComponentWiring{{Name: "records", Wiring: &gen.Wiring{DatabaseAccess: []gen.DatabaseObject{good, marker, sequence}}}}
		snapshot := append([]string(nil), good.Privileges...)
		a, err := generateDatabaseAccess(first)
		if err != nil {
			t.Fatal(err)
		}
		second := []ComponentWiring{{Name: "records", Wiring: &gen.Wiring{DatabaseAccess: []gen.DatabaseObject{sequence, marker, good}}}}
		b, err := generateDatabaseAccess(second)
		if err != nil || !reflect.DeepEqual(a, b) {
			t.Fatal("database access generation differs by declaration order", err)
		}
		if !reflect.DeepEqual(snapshot, good.Privileges) {
			t.Fatal("generation changed its input")
		}
		if len(a) != 2 {
			t.Fatal("missing database access artifacts")
		}
		var manifest struct {
			Format  int
			Objects []databaseAccessObject
		}
		if json.Unmarshal(a[1].Bytes(), &manifest) != nil || manifest.Format != 1 || len(manifest.Objects) != 3 {
			t.Fatal("invalid database access manifest")
		}
		if !bytes.Contains(a[0].Bytes(), []byte("func GrantRuntime(")) || !bytes.Contains(a[0].Bytes(), []byte("func VerifyRuntime(")) {
			t.Fatal("missing installation boundary")
		}
		empty, err := generateDatabaseAccess(nil)
		if err != nil || len(empty) != 0 {
			t.Fatal("service without database objects changed")
		}
	})
}

func TestBackupContractManifest(t *testing.T) {
	table := gen.BackupObject{Schema: "public", Name: "records", Kind: "table"}
	trigger := gen.BackupObject{Schema: "public", Name: "stego_resource_revision", Kind: "trigger"}
	first := []ComponentWiring{{Name: "records", Wiring: &gen.Wiring{BackupObjects: []gen.BackupObject{table, trigger}}}}
	a, err := generateBackupContract(first)
	if err != nil {
		t.Fatal(err)
	}
	if len(a) != 1 || a[0].Path != gen.BackupContractNamespace+"/backup.json" {
		t.Fatal("missing backup manifest artifact")
	}
	var manifest struct {
		Format  int `json:"format"`
		Objects []struct {
			Component string           `json:"component"`
			Object    gen.BackupObject `json:"object"`
		} `json:"objects"`
	}
	if json.Unmarshal(a[0].Bytes(), &manifest) != nil || manifest.Format != 1 || len(manifest.Objects) != 2 {
		t.Fatal("invalid backup manifest")
	}
	if manifest.Objects[0].Object.Name != "records" || manifest.Objects[0].Component != "records" {
		t.Fatal("backup manifest is not ordered or attributed", manifest.Objects)
	}
	second := []ComponentWiring{{Name: "records", Wiring: &gen.Wiring{BackupObjects: []gen.BackupObject{trigger, table}}}}
	b, err := generateBackupContract(second)
	if err != nil || !reflect.DeepEqual(a, b) {
		t.Fatal("backup manifest differs by declaration order", err)
	}
	for _, mode := range []string{"duplicate", "invalid-kind", "system-schema", "bad-name"} {
		item := table
		switch mode {
		case "duplicate":
			item = table
		case "invalid-kind":
			item = gen.BackupObject{Schema: "public", Name: "records", Kind: "database"}
		case "system-schema":
			item = gen.BackupObject{Schema: "pg_catalog", Name: "records", Kind: "table"}
		case "bad-name":
			item = gen.BackupObject{Schema: "public", Name: "records\"", Kind: "table"}
		}
		wirings := []ComponentWiring{{Name: "other", Wiring: &gen.Wiring{BackupObjects: []gen.BackupObject{item}}}}
		if mode == "duplicate" {
			wirings = append(wirings, ComponentWiring{Name: "records", Wiring: &gen.Wiring{BackupObjects: []gen.BackupObject{table}}})
		}
		other := wirings
		if _, err := generateBackupContract(other); err == nil {
			t.Fatal("unsafe backup declaration was accepted", mode)
		}
	}
	empty, err := generateBackupContract(nil)
	if err != nil || len(empty) != 0 {
		t.Fatal("service without backup objects changed")
	}
	// The assembler emits the manifest next to the access artifacts.
	w := databaseOpenerFixture()
	w.NeedsDB = true
	w.BackupObjects = []gen.BackupObject{table}
	w.DatabaseAccess = []gen.DatabaseObject{{Schema: "public", Name: "records", Kind: "table", Privileges: []string{"SELECT"}}}
	files, err := Assemble(AssemblerInput{ModuleName: "example.com/access", GoVersion: "1.26.12", OutDirName: "out", Wirings: []ComponentWiring{{Name: "store", Wiring: w}}})
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range files {
		if file.Path == gen.BackupContractNamespace+"/backup.json" {
			found = true
		}
	}
	if !found {
		t.Fatal("assembler did not emit the backup manifest")
	}
}

func TestDatabaseAccessStartup(t *testing.T) {
	t.Run("ST-STD-TXN-R03-T04 The compiler refuses an unsafe database access declaration and checks the access before any constructor uses the database", func(t *testing.T) {
		{
			for _, used := range []bool{false, true} {
				w := databaseOpenerFixture()
				w.DatabaseAccess = []gen.DatabaseObject{{Schema: "public", Name: "records", Kind: "table", Privileges: []string{"SELECT"}}}
				w.VerifyDatabaseAccess = true
				if used {
					w.Routes = []string{`mux.Handle("/",store)`}
				}
				files, err := Assemble(AssemblerInput{ModuleName: "example.com/access", GoVersion: "1.26.12", OutDirName: "out", Wirings: []ComponentWiring{{Name: "store", Wiring: w}}})
				if err != nil {
					t.Fatal(err)
				}
				for _, file := range files {
					if file.Path != "main.go" {
						continue
					}
					text := string(file.Bytes())
					call := "stegodatabaseaccess.VerifyRuntime(ctx, db)"
					if strings.Contains(text, call) != used {
						t.Fatal("runtime check did not follow database consumption")
					}
					if used && (strings.Index(text, call) > strings.Index(text, "storage.NewStore(db)") || !strings.Contains(text, `stegoStage = "database.access"`)) {
						t.Fatal("database access was checked after construction")
					}
					if strings.Contains(text, "GrantRuntime(") {
						t.Fatal("runtime can install its own access")
					}
				}
			}
		}
		for _, mode := range []string{"missing-objects", "missing-database"} {
			w := databaseOpenerFixture()
			w.VerifyDatabaseAccess = true
			if mode == "missing-database" {
				w.NeedsDB = false
				w.DatabaseAccess = []gen.DatabaseObject{{Schema: "public", Name: "records", Kind: "table", Privileges: []string{"SELECT"}}}
			}
			if files, err := Assemble(AssemblerInput{ModuleName: "example.com/access", Wirings: []ComponentWiring{{Name: "store", Wiring: w}}}); err == nil || len(files) != 0 {
				t.Fatal("incomplete verification declaration produced files")
			}
		}
	})
}
