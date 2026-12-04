package postgresadapter

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/schema_generation_test.go
var schemaGenerationTests []byte

// schemaEvolutionTests are the tests of the migration ledger of schema steps (ST-SUP-RC01-OC27 to OC29), which run in
// the generated package ledger.
//
//go:embed testdata/schema_evolution_test.go
var schemaEvolutionTests []byte

// schemaContext gives a service with entities on the runtime data path in namespace ns, with the given settings.
func schemaContext(ns string, config map[string]any) gen.Context {
	return gen.Context{OutputNamespace: ns, ModuleName: "example.com/schema-gate",
		PeerNamespaces:  map[string]string{"command": "commands", "query": "queries"},
		ComponentConfig: config,
		Entities:        []types.Entity{{Name: "Record", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}, {Name: "Note", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}}}
}

func TestSchemaGenerationValidationAndWiring(t *testing.T) {
	for _, value := range []any{"", "UPPER", "a/b", "a' OR true", strings.Repeat("a", 65), true, nil} {
		ctx := basicContext()
		ctx.ComponentConfig = map[string]any{"schema_generation": value}
		if _, _, err := new(Generator).Generate(ctx); err == nil {
			t.Fatalf("accepted invalid generation %v", value)
		}
	}
	for _, mode := range []string{"startup", "external"} {
		ctx := basicContext()
		ctx.ComponentConfig = map[string]any{"schema_generation": "fresh-v1", "migrations": mode}
		files, wiring, err := new(Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(findFileContent(t, files, "internal/storage/migrate.go"), "BootstrapSchema(ctx, db, func(ctx context.Context, tx *sql.Tx) error {") {
			t.Fatal("migration has no schema gate")
		}
		// The migration job of the runtime wiring runs the ledger, so no mode adds a call after the database opens;
		// the external mode asks for the check of the runtime role.
		if len(wiring.PostDBCalls) != 0 || wiring.VerifyDatabaseAccess != (mode == "external") {
			t.Fatal("external migration policy changed")
		}
		first := findFileContent(t, files, "internal/storage/schema_generation.go")
		again, _, err := new(Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if first != findFileContent(t, again, "internal/storage/schema_generation.go") {
			t.Fatal("schema generation is unstable")
		}
	}
	ctx := basicContext()
	ctx.ComponentConfig = map[string]any{}
	if files, _, err := new(Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), "schema_generation") || files != nil {
		t.Fatal("a service with entities and no schema_generation is accepted", err)
	}
	for _, name := range []string{"SchemaGeneration", "SchemaDefinition", "BootstrapSchema", "VerifySchema", "readSchemaGeneration", "ErrSchemaGeneration", "ErrMigrationLedger", "AppliedMigrations", "ApplyMigration", "RegisterSQL"} {
		ctx := basicContext()
		ctx.Entities = []types.Entity{{Name: name}}
		if _, _, err := new(Generator).Generate(ctx); err == nil {
			t.Fatal("accepted schema helper entity", name)
		}
	}
}

func TestWriterLeaseModeValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*gen.Context)
		wantErr string
	}{
		{"left out accepted", func(c *gen.Context) {}, ""},
		{"off accepted", func(c *gen.Context) { c.ComponentConfig["writer_lease"] = "off" }, ""},
		{"single refused", func(c *gen.Context) { c.ComponentConfig["writer_lease"] = "single" }, "writer_lease single is refused"},
		{"invalid value rejected", func(c *gen.Context) { c.ComponentConfig["writer_lease"] = "shared" }, "writer_lease must be off or left out"},
		{"non-string rejected", func(c *gen.Context) { c.ComponentConfig["writer_lease"] = 3 }, "writer_lease must be off or left out"},
		{"requires schema_generation", func(c *gen.Context) {
			c.ComponentConfig["writer_lease"] = "off"
			delete(c.ComponentConfig, "schema_generation")
		}, "writer_lease requires schema_generation"},
	}
	for _, tc := range cases {
		ctx := schemaContext("storage", map[string]any{"schema_generation": "fresh-v1"})
		tc.mutate(&ctx)
		files, _, err := new(Generator).Generate(ctx)
		if tc.wantErr == "" {
			if err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), tc.wantErr) || files != nil {
			t.Fatalf("%s: got %v, want %q", tc.name, err, tc.wantErr)
		}
		if tc.name == "single refused" && !strings.Contains(err.Error(), "ST-SUP-RC20-OC39") {
			t.Fatalf("the refusal of the lease does not name its cause: %v", err)
		}
	}
}

func TestWriterLeaseOffOmitsFence(t *testing.T) {
	for _, config := range []map[string]any{{"schema_generation": "fresh-v1", "writer_lease": "off"}, {"schema_generation": "fresh-v1"}} {
		files, wiring, err := new(Generator).Generate(schemaContext("storage", config))
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			for _, banned := range []string{"writerFence", "WriterLeaseCheck", "ErrWriterFenced", "fenceAutocommit", "writer_lease"} {
				if strings.Contains(string(file.Bytes()), banned) {
					t.Fatalf("%s contains %q", file.Path, banned)
				}
			}
		}
		for _, object := range append(append([]gen.DatabaseObject{}, wiring.DatabaseAccess...), backupObjects(wiring)...) {
			if object.Name == "writer_lease" {
				t.Fatal("the wiring names writer_lease")
			}
		}
		if LeaseEnabled(config) {
			t.Fatal("LeaseEnabled reports a lease that the adapter does not emit")
		}
	}
}

// backupObjects gives the backup manifest of the wiring as database objects, so that one loop reads both lists.
func backupObjects(wiring *gen.Wiring) []gen.DatabaseObject {
	var objects []gen.DatabaseObject
	for _, object := range wiring.BackupObjects {
		objects = append(objects, gen.DatabaseObject{Schema: object.Schema, Name: object.Name, Kind: object.Kind})
	}
	return objects
}

func TestGeneratedSchemaGeneration(t *testing.T) {
	project := t.TempDir()
	for _, packageName := range []string{"storage", "future", "changed", "ledger"} {
		c := schemaContext(packageName, map[string]any{"schema_generation": "fresh-v1", "migrations": "external"})
		if packageName == "future" {
			c.ComponentConfig["schema_generation"] = "fresh-v2"
		}
		if packageName == "changed" {
			c.Entities = []types.Entity{{Name: "Record", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}, {Name: "extra", Type: types.FieldTypeString}}}, {Name: "Note", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}}}
		}
		files, _, err := new(Generator).Generate(c)
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			target := filepath.Join(project, file.Path)
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, file.Bytes(), 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	// runtime_access.go imports the runtime library, so the module takes it from this repository's registry/runtime.
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	module := `module example.com/schema-gate

go 1.26.11

require (
 github.com/google/uuid v1.6.0
 github.com/jackc/pgx/v5 v5.11.0
 github.com/910-software-solutions/stego/registry/runtime v0.234.0
)

replace github.com/910-software-solutions/stego/registry/runtime => ` + runtimeDir + "\n"
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(module), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "storage/schema_generation_test.go"), schemaGenerationTests, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "ledger/schema_evolution_test.go"), schemaEvolutionTests, 0644); err != nil {
		t.Fatal(err)
	}
	// ST-SUP-RC01-OC13-T01 for the runtime library's connectors, with the TenantConfig of the storage package.
	for name, body := range map[string][]byte{"storage/private_chain_test.go": privateChainTests, "storage/private_runtime_test.go": privateRuntimeTests} {
		if err := os.WriteFile(filepath.Join(project, name), body, 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, args := range [][]string{{"mod", "tidy"}, {"test", "-race", "-mod=readonly", "-count=1", "-timeout=90s", "-v", "./..."}} {
		cmd := exec.Command("go", args...)
		cmd.Dir = project
		cmd.Env = localtest.GoEnv(localtest.PostgresEnv(t)...)
		result, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("generated schema test: %v\n%s", err, result)
		}
		t.Log(string(result))
	}
	localtest.CheckSums(t, project)
}

func TestFunctionMigrationDigestCoversBody(t *testing.T) {
	seal := func(statement string) string {
		t.Helper()
		source := "package storage\n\nconst probeMigration = " + strconv.Quote(statement) + "\n\nfunc init() {\n\tRegister(\"900_probe\", func(ctx context.Context, tx *sql.Tx) error { _, err := tx.ExecContext(ctx, probeMigration); return err })\n}\n"
		files := []gen.File{{Path: "storage/probe.go", Content: []byte(source)}}
		if err := sealMigrations("storage", files); err != nil {
			t.Fatal(err)
		}
		content := string(files[0].Content)
		start := strings.Index(content, `Register("900_probe", "`)
		if start < 0 {
			t.Fatal("the migration has no digest", content)
		}
		digest := content[start+len(`Register("900_probe", "`):]
		return digest[:strings.Index(digest, `"`)]
	}
	first := seal("CREATE TABLE probe (id boolean PRIMARY KEY)")
	if first != seal("CREATE TABLE probe (id boolean PRIMARY KEY)") {
		t.Fatal("the digest is unstable")
	}
	if first == seal("CREATE TABLE probe (id bigint PRIMARY KEY)") {
		t.Fatal("an edited migration body kept its digest")
	}
	sum := sha256.Sum256([]byte("900_probe"))
	if first == hex.EncodeToString(sum[:]) {
		t.Fatal("the digest covers only the name")
	}
	files, _, err := new(Generator).Generate(basicContext())
	if err != nil {
		t.Fatal(err)
	}
	migrate := findFileContent(t, files, "internal/storage/migrate.go")
	if !strings.Contains(migrate, `RegisterSQL("001_initial", InitialTables)`) || strings.Contains(migrate, "Digest(name)") || strings.Contains(migrate, "Digest(row.Name)") {
		t.Fatal("the initial migration is not sealed by its body", migrate)
	}
}

// runtimeText gives the text between the first backquotes after head in the Go file of the runtime library at path.
func runtimeText(t *testing.T, path, head string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "runtime", path))
	if err != nil {
		t.Fatal(err)
	}
	_, rest, ok := strings.Cut(string(data), head)
	if !ok {
		t.Fatalf("%s holds no %q", path, head)
	}
	text, _, ok := strings.Cut(rest, "`")
	if !ok {
		t.Fatalf("%s: the text after %q has no end", path, head)
	}
	return text
}

// TestSyncTemplateCopy proves that the copies that the generator writes into the migration of a rename are the
// runtime library's texts byte for byte: version 2 of the sync template, which the release before accepts only by
// its text (ST-SUP-RP15-LC02), and the table and the functions of the backfill checkpoints (ST-SUP-RC01-OC25).
func TestSyncTemplateCopy(t *testing.T) {
	t.Run("ST-SUP-RC01-OC23-T03 The generator's copy of sync template version 2 and of the backfill table and functions is the runtime library's text", func(t *testing.T) {
		for _, c := range []struct{ name, path, head, copy string }{
			{"sync template version 2", "manifest/sync.go", "`, 2: `", syncTemplate},
			{"backfill table", "lease/backfill.go", "const BackfillsTable = `", backfillsTable},
			{"backfill functions", "lease/backfill.go", "const BackfillFunctions = `", backfillFunctions},
			{"release reports", "lease/release.go", "const releasesText = `", releasesText},
			{"seal checkpoints", "lease/seal.go", "const sealsText = `", sealsText},
		} {
			if got := runtimeText(t, c.path, c.head); got != c.copy {
				t.Errorf("the generator's copy of the %s differs from registry/runtime/%s", c.name, c.path)
			}
		}
		// The conversion list of the sync template: the generator's copy has the runtime's text with its own names.
		block := func(path, head string) string {
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			_, rest, ok := strings.Cut(string(data), head)
			text, _, end := strings.Cut(rest, "return list")
			if !ok || !end {
				t.Fatalf("%s holds no conversion list", path)
			}
			return text
		}
		runtimeList := block(filepath.Join("..", "..", "..", "registry", "runtime", "manifest", "sync.go"), "list := []Conversion{")
		for _, name := range []string{"Name", "From", "To", "Forward", "Back", "Guard", "Deparsed"} {
			runtimeList = strings.ReplaceAll(runtimeList, name+": ", strings.ToLower(name)+": ")
		}
		runtimeList = strings.ReplaceAll(runtimeList, "Conversion{", "syncConversion{")
		if copied := block("schema_steps.go", "list := []syncConversion{"); copied != runtimeList {
			t.Errorf("the generator's copy of the conversion list differs from registry/runtime/manifest/sync.go:\n%s\nwant:\n%s", copied, runtimeList)
		}
		// The contract check of the ledger takes a report as current for the runtime's window of intervals.
		source, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "runtime", "lease", "release.go"))
		if err != nil {
			t.Fatal(err)
		}
		window := regexp.MustCompile(`ReleaseWindow = ([0-9]+)`).FindSubmatch(source)
		if window == nil || !strings.Contains(migrationLedger, "const releaseWindow = "+string(window[1])+"\n") {
			t.Errorf("the ledger's release window is not the runtime's ReleaseWindow %s", window)
		}
	})
}

func TestLedgerGrant(t *testing.T) {
	t.Run("ST-SUP-RP14-LC07-T02 The adapter grants the runtime role SELECT alone on the migration ledger", func(t *testing.T) {
		ctx := basicContext()
		ctx.ComponentConfig = map[string]any{"schema_generation": "fresh-v1"}
		_, wiring, err := new(Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, object := range wiring.DatabaseAccess {
			if object.Schema != "stego_schema" || object.Name != "migrations" {
				continue
			}
			found++
			// The start check of the service only reads the ledger; the runner of the migration job records it as
			// the owner role, so the runtime role never writes it.
			if object.Kind != "table" || len(object.Privileges) != 1 || object.Privileges[0] != "SELECT" {
				t.Errorf("the runtime role gets %v on the %s stego_schema.migrations, want SELECT alone", object.Privileges, object.Kind)
			}
		}
		if found != 1 {
			t.Errorf("the database access names the ledger %d times, want once", found)
		}
	})
}
