package postgresadapter_test

import (
	"bufio"
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed testdata/tables_test.go
var tablesTests []byte

//go:embed testdata/table_steps_test.go
var tableStepsTests []byte

//go:embed testdata/relax_steps_test.go
var relaxStepsTests []byte

//go:embed testdata/drop_steps_test.go
var dropStepsTests []byte

//go:embed testdata/seal_steps_test.go
var sealStepsTests []byte

//go:embed testdata/relate_steps_test.go
var relateStepsTests []byte

//go:embed testdata/long_text_steps_test.go
var longTextStepsTests []byte

//go:embed testdata/prefix_steps_test.go
var prefixStepsTests []byte

//go:embed testdata/collation_steps_test.go
var collationStepsTests []byte

// boardsBeforeCodePoint are the migration bodies of boardSteps that the adapter wrote before the code-point order,
// with the search indexes in the default collation of the database.
//
//go:embed testdata/golden/boards_steps_before_code_point.sql
var boardsBeforeCodePoint []byte

//go:embed testdata/unique_collation_test.go
var uniqueCollationTests []byte

// uniqueBeforeCodePoint are the migration bodies of uniqueCollation that the adapter wrote before the code-point order,
// with the unique indexes in the default collation of the database.
//
//go:embed testdata/golden/uniquecp_before_code_point.sql
var uniqueBeforeCodePoint []byte

// boards353 are the migration bodies of boardSteps that release 3.353.0 wrote, the generator of work item 01a2844c at
// 13abb236c: the search indexes in the C collation and the unique indexes in the default collation.
//
//go:embed testdata/golden/boards_steps_3.353.0.sql
var boards353 []byte

const tablesModule = "example.com/tables-check"

// runtimeService gives the context of a pooled service on the runtime data path whose adapter writes to ns and
// whose tenancy component writes to tenancyNS.
func runtimeService(ns, tenancyNS string, entities []types.Entity, collections []types.Collection) gen.Context {
	return gen.Context{
		OutputNamespace: ns, ModuleName: tablesModule, ServiceName: "tables-check",
		Tenancy:         &gen.Tenancy{Key: "tenant_id"},
		PeerNamespaces:  map[string]string{"postgres-adapter": ns, gen.TenancyComponent: tenancyNS, "command": "commands", "query": "queries"},
		ComponentConfig: map[string]any{"schema_generation": "tables-v1", "writer_lease": "off"},
		Entities:        entities, Collections: collections,
	}
}

// orderService is the service of ST-SUP-RC01-OC41-T01: pooled tenancy and the protected, owned entity Order with
// the fields sku and qty (its key id is implicit), and the collection orders with create, read, list, patch and
// delete.
func orderService(ns string) gen.Context {
	return runtimeService(ns, "tenancy",
		[]types.Entity{{Name: "Order", EntityAuthorization: types.EntityAuthorization{ResourceType: "order"},
			Fields: []types.Field{{Name: "sku", Type: types.FieldTypeString, Unique: true}, {Name: "qty", Type: types.FieldTypeInt64}}}},
		[]types.Collection{{Name: "orders", Entity: "Order",
			Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpList, types.OpPatch, types.OpDelete}}})
}

// widgetEntities are the entities of ST-SUP-RC01-OC41-T02: the protected, owned Widget with a field of each type
// and each constraint, the owned Order that refers to a Widget and to the shared Catalog, and the system Mark.
func widgetEntities() []types.Entity {
	n := func(v int) *int { return &v }
	f := func(v float64) *float64 { return &v }
	return []types.Entity{
		{Name: "Widget", EntityAuthorization: types.EntityAuthorization{ResourceType: "widget"}, Fields: []types.Field{
			{Name: "name", Type: types.FieldTypeString, Unique: true, MinLength: n(2), MaxLength: n(64)},
			{Name: "kind", Type: types.FieldTypeEnum, Values: []string{"small", "large"}, Default: "small"},
			{Name: "weight", Type: types.FieldTypeDouble, Min: f(0), Max: f(1000)},
			{Name: "ratio", Type: types.FieldTypeFloat, Optional: true, Min: f(0), Max: f(1)},
			{Name: "count", Type: types.FieldTypeInt32, Default: 0},
			{Name: "total", Type: types.FieldTypeInt64, Min: f(1)},
			{Name: "active", Type: types.FieldTypeBool, Default: true},
			{Name: "payload", Type: types.FieldTypeJsonb, Optional: true},
			{Name: "blob", Type: types.FieldTypeBytes, Optional: true},
			{Name: "seen", Type: types.FieldTypeTimestamp, Optional: true},
			{Name: "code", Type: types.FieldTypeString, UniqueComposite: []string{"code", "kind"}},
			{Name: "serial", Type: types.FieldTypeString, Unique: true},
			{Name: "a_long_field_name_that_pushes_the_check_name_past_the_limit", Type: types.FieldTypeString, Optional: true, MinLength: n(1)},
		}},
		{Name: "Order", Fields: []types.Field{{Name: "widget_id", Type: types.FieldTypeRef, To: "Widget"}, {Name: "catalog_id", Type: types.FieldTypeRef, To: "Catalog"}}},
		{Name: "Catalog", Tenant: "shared", Fields: []types.Field{{Name: "code", Type: types.FieldTypeString, Unique: true}}},
		{Name: "Mark", Tenant: "system", Fields: []types.Field{{Name: "note", Type: types.FieldTypeString, Optional: true}}},
	}
}

// boundsService is the service of ST-SUP-RC01-OC12-T09: the owned entity Gauge with bounds of each shape on each
// numeric type (negative, a fraction, a bigint, an exponent), length bounds on a varchar and a text, enums of one and
// of three values, and fields whose names are keywords, so each CHECK definition of the manifest is the text that
// PostgreSQL writes.
func boundsService() gen.Context {
	n := func(v int) *int { return &v }
	f := func(v float64) *float64 { return &v }
	return runtimeService("bounds", "boundstenancy", []types.Entity{{Name: "Gauge", Fields: []types.Field{
		{Name: "small", Type: types.FieldTypeInt32, Min: f(-3), Max: f(1.5)},
		{Name: "wide", Type: types.FieldTypeInt32, Min: f(0), Max: f(3000000000)},
		{Name: "big", Type: types.FieldTypeInt64, Min: f(-3000000000), Max: f(1e6)},
		{Name: "edge", Type: types.FieldTypeInt64, Min: f(1), Max: f(2147483647)},
		{Name: "fine", Type: types.FieldTypeDouble, Min: f(-2.25), Max: f(1e-05)},
		{Name: "rough", Type: types.FieldTypeFloat, Min: f(-3), Max: f(2.5)},
		{Name: "order", Type: types.FieldTypeString, MinLength: n(1), MaxLength: n(10)},
		{Name: "note", Type: types.FieldTypeString, MinLength: n(2)},
		{Name: "user", Type: types.FieldTypeEnum, Values: []string{"a'b"}},
		{Name: "level", Type: types.FieldTypeEnum, Values: []string{"x", "y", "z"}},
	}}}, nil)
}

// widgetService is the service of ST-SUP-RC01-OC41-T02, with an upsert key over Widget.
func widgetService(entities []types.Entity) gen.Context {
	return runtimeService("widgets", "widgettenancy", entities,
		[]types.Collection{{Name: "widgets", Entity: "Widget", Operations: []types.Operation{types.OpUpsert}, UpsertKey: []string{"name", "code"}}})
}

// generated gives the content of the generated file at name, and fails the test when there is none.
func generated(t *testing.T, files []gen.File, name string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == name {
			return string(f.Content)
		}
	}
	t.Fatalf("no file %s", name)
	return ""
}

// noStore fails the test when a generated Go file migrates models or declares a store or an entity model.
func noStore(t *testing.T, files []gen.File, entities []types.Entity) {
	t.Helper()
	banned := []string{"AutoMigrate", "type Store ", "type Store struct", "func NewStore", "type SessionFactory", "type GenericDao", "type Meta struct"}
	for _, entity := range entities {
		banned = append(banned, "type "+entity.Name+" struct")
	}
	for _, f := range files {
		if filepath.Ext(f.Path) != ".go" {
			continue
		}
		for _, text := range banned {
			if strings.Contains(string(f.Content), text) {
				t.Errorf("%s holds %q", f.Path, text)
			}
		}
		for _, name := range []string{"models.go", "store.go", "session_factory.go", "generic_dao.go", "transaction.go"} {
			if filepath.Base(f.Path) == name {
				t.Errorf("the runtime data path emits %s", f.Path)
			}
		}
	}
}

// tableEvent is one line of go test -json.
type tableEvent struct {
	Action string
	Test   string
	Output string
}

// tableModule writes the generated module of the order service, of the release before it, of the widget service
// and of their tenancy components, runs its test file on PostgreSQL and gives the subtests that passed there with
// the output of each test. Both tenancy components name the same roles, so one role migration serves both.
func tableModule(t *testing.T) (map[string]bool, tableOutput) {
	t.Helper()
	project := t.TempDir()
	write := func(files []gen.File) {
		for _, f := range files {
			target := filepath.Join(project, f.Path)
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(target, f.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}
	access := func(name string, wiring *gen.Wiring) {
		data, err := json.Marshal(wiring.DatabaseAccess)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Join(project, "check"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "check", name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	roles := map[string]any{"runtime_role": "tables_" + suffix + "_runtime", "owner_role": "tables_" + suffix + "_owner"}
	services := []struct {
		ctx    gen.Context
		access string
	}{{orderService("storage"), "access.json"}, {orderService("previous"), ""}, {widgetService(widgetEntities()), "widgets_access.json"}, {boundsService(), "bounds_access.json"},
		{boardBase("boardsbase", "boardsbasetenancy"), "boardsbase_access.json"}, {boardSteps("boards", "boardtenancy"), "boards_access.json"},
		{boardNoDefault("boardsnote", "boardsnotetenancy"), "boardsnote_access.json"}, {boardSlug("boardsslug", "boardsslugtenancy"), "boardsslug_access.json"},
		{boardCodeBase("boardscodebase", "boardscodebasetenancy"), "boardscodebase_access.json"}, {boardCodeRetype("boardscode", "boardscodetenancy"), "boardscode_access.json"},
		{boardCodeContract("boardscodec", "boardscodectenancy"), "boardscodec_access.json"},
		{boardRetypeBase("boardsrtbase", "boardsrtbasetenancy"), "boardsrtbase_access.json"}, {boardRetype("boardsrt", "boardsrttenancy"), "boardsrt_access.json"},
		{boardRetypeContract("boardsrtc", "boardsrtctenancy"), "boardsrtc_access.json"},
		{relaxBase("boardsrxbase", "boardsrxbasetenancy"), "boardsrxbase_access.json"}, {relaxHead("boardsrx", "boardsrxtenancy"), "boardsrx_access.json"},
		{withinBase("withinbase", "withinbasetenancy"), "withinbase_access.json"}, {withinHead("within", "withintenancy"), "within_access.json"},
		{withinFresh("withinfresh", "withinfreshtenancy"), "withinfresh_access.json"},
		{uniqueBase("uniquebase", "uniquebasetenancy"), "uniquebase_access.json"}, {uniqueHead("uniquestep", "uniquesteptenancy"), "uniquestep_access.json"},
		{invariantExpand("invstep", "invsteptenancy"), "invstep_access.json"}, {invariantContract("invstepc", "invstepctenancy"), "invstepc_access.json"},
		{dropBase("dropbase", "dropbasetenancy"), "dropbase_access.json"}, {dropHead("drop", "droptenancy"), "drop_access.json"},
		{dropContract("dropc", "dropctenancy"), "dropc_access.json"},
		{sealBase("sealbase", "sealbasetenancy"), "sealbase_access.json"}, {sealSteps("seal", "sealtenancy", false), "seal_access.json"},
		{sealSteps("sealc", "sealctenancy", true), "sealc_access.json"},
		{notesBefore("notesbase", "notesbasetenancy"), "notesbase_access.json"}, {notesUpgrade("notesup", "notesuptenancy"), "notesup_access.json"},
		{notesContract("notesupc", "notesupctenancy"), "notesupc_access.json"},
		{notesFresh("notesfresh", "notesfreshtenancy"), "notesfresh_access.json"},
		{prefixBase("prefixbase", "prefixbasetenancy"), "prefixbase_access.json"}, {prefixHead("prefixhead", "prefixheadtenancy"), "prefixhead_access.json"},
		{uniqueCollation("uniquecp", "uniquecptenancy"), "uniquecp_access.json"},
		{treeFresh("treefresh", "treefreshtenancy"), "treefresh_access.json"}, {treeBase("treebase", "treebasetenancy"), "treebase_access.json"},
		{treeHead("treestep", "treesteptenancy"), "treestep_access.json"},
		{unfollowsRelease("unfbase", "unfbasetenancy"), "unfbase_access.json"}, {unfollowsRelease("unfexp", "unfexptenancy", "expand"), "unfexp_access.json"},
		{unfollowsRelease("unfcon", "unfcontenancy", "expand", "contract"), "unfcon_access.json"},
		{relateService("relate", "relatetenancy", types.SchemaChange{ID: "payout-tenant-relate", Kind: "relate", Entity: "Payout", Relation: "tenant"},
			types.SchemaChange{ID: "payout-approver-relate", Kind: "relate", Entity: "Payout", Relation: "approver"}), "relate_access.json"}}
	for _, ctx := range markReleases() {
		services = append(services, struct {
			ctx    gen.Context
			access string
		}{ctx, ctx.OutputNamespace + "_access.json"})
	}
	for _, service := range services {
		// The adapter names the roles of the tenancy component in the migration of a step.
		service.ctx.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: roles}
		files, wiring, err := new(postgresadapter.Generator).Generate(service.ctx)
		if err != nil {
			t.Fatal(err)
		}
		write(files)
		if service.access != "" {
			access(service.access, wiring)
			own := service.ctx
			own.OutputNamespace = own.PeerNamespaces[gen.TenancyComponent]
			own.ComponentConfig = roles
			security, _, err := new(tenancy.Generator).Generate(own)
			if err != nil {
				t.Fatal(err)
			}
			write(security)
		}
	}
	// The runtime data path takes the connection configuration of the runtime library's connectors from the adapter
	// (runtime_access.go), so the module requires the runtime library of this repository's registry/runtime folder.
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	goMod := "module " + tablesModule + "\n\ngo 1.26.12\n\nrequire (\n github.com/google/uuid v1.6.0\n github.com/jackc/pgx/v5 v5.11.0\n github.com/910-software-solutions/stego/registry/runtime v0.236.0\n)\n\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir + "\n"
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{"tables_test.go": tablesTests, "table_steps_test.go": tableStepsTests, "relax_steps_test.go": relaxStepsTests, "drop_steps_test.go": dropStepsTests,
		"seal_steps_test.go": sealStepsTests, "long_text_steps_test.go": longTextStepsTests, "relate_steps_test.go": relateStepsTests, "prefix_steps_test.go": prefixStepsTests,
		"collation_steps_test.go": collationStepsTests, "boards_steps_before_code_point.sql": boardsBeforeCodePoint,
		"unique_collation_test.go": uniqueCollationTests, "uniquecp_before_code_point.sql": uniqueBeforeCodePoint, "uniquecp_lists.json": uniqueCollationLists(t),
		"boards_steps_3.353.0.sql": boards353, "tree_steps_test.go": treeStepsTests, "unfollows_steps_test.go": unfollowsStepsTests, "mark_steps_test.go": markStepsTests, "treefresh_statements.json": treeStatements(t)} {
		if err := os.WriteFile(filepath.Join(project, "check", name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir, tidy.Env = project, localtest.GoEnv()
	if output, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, output)
	}
	localtest.CheckSums(t, project)
	// The marker digest that a release before ST-SUP-RC01-OC42 wrote for the boards service, which the generated
	// test writes into a database to stand for one that such a release made.
	boardsMarker, err := os.ReadFile(filepath.Join(project, "boards", "schema_generation.go"))
	if err != nil {
		t.Fatal(err)
	}
	before := regexp.MustCompile(`const schemaDefinitionBefore = "([0-9a-f]{64})"`).FindSubmatch(boardsMarker)
	if before == nil {
		t.Fatal("the boards service has no marker digest of a release before")
	}
	args := []string{"test", "-json", "-mod=readonly", "-count=1", "-timeout=300s"}
	// STEGO_TABLES_RUN runs only the generated tests that it matches, for a local run of one case; CI runs them all.
	if only := os.Getenv("STEGO_TABLES_RUN"); only != "" {
		args = append(args, "-run", only)
	}
	run := exec.Command("go", append(args, "./check")...)
	// The cases of the code-point order of unique indexes take a server of a glibc locale too (ST-SUP-RC01-OC57-T03).
	run.Dir, run.Env = project, localtest.GoEnv(append(localtest.PostgresEnv(t), "STEGO_TEST_GLIBC_POSTGRES_DSN="+localtest.GlibcPostgresDSN(t),
		"STEGO_TEST_MARKER_BEFORE="+string(before[1]))...)
	output, _ := run.CombinedOutput()
	return checkOutput(output)
}

// checkOutput reads the go test -json output of a generated module: the tests that passed by name, and the output
// of each test and of the module.
func checkOutput(output []byte) (map[string]bool, tableOutput) {
	passed := map[string]bool{}
	// The output of the module is collected in a local builder and kept as a string. A strings.Builder that holds
	// text keeps its own address, which can be a stack address, so a copy of it in a value that the caller keeps
	// points into a stack that can be freed: the garbage collector then stops the process with "found pointer to
	// free object" (the first CI run of #521).
	out := tableOutput{tests: map[string]*strings.Builder{}, actions: map[string]string{}}
	var module strings.Builder
	scanner := bufio.NewScanner(bytes.NewReader(output))
	scanner.Buffer(make([]byte, 1<<20), 1<<24)
	for scanner.Scan() {
		var event tableEvent
		if json.Unmarshal(scanner.Bytes(), &event) != nil {
			module.WriteString(scanner.Text() + "\n")
			continue
		}
		if event.Test == "" {
			module.WriteString(event.Output)
			continue
		}
		own := out.tests[event.Test]
		if own == nil {
			own = &strings.Builder{}
			out.tests[event.Test] = own
			out.order = append(out.order, event.Test)
		}
		own.WriteString(event.Output)
		switch event.Action {
		case "pass", "fail", "skip":
			out.actions[event.Test] = event.Action
		}
		if event.Action == "pass" {
			passed[event.Test] = true
		}
	}
	out.module = module.String()
	return passed, out
}

// tableOutput is the output of the go test of the generated module: the output of each test and subtest by its name,
// in the order of its first line, the action that ended each, and the output of the module that no test holds, such
// as a build failure, a panic or a timeout.
type tableOutput struct {
	tests   map[string]*strings.Builder
	actions map[string]string
	order   []string
	module  string
}

// of gives the output of the generated subtest name and of each of its own subtests, each with the action that ended
// it. When the module ran no such subtest, it gives the output of the module that no test holds, which tells why.
// When one of them started and did not end, it gives that output of the module too, where a panic or a timeout of the
// run appears (security review of PR #521, info).
func (o tableOutput) of(name string) string {
	var text strings.Builder
	stopped := false
	for _, test := range o.order {
		if test != name && !strings.HasPrefix(test, name+"/") {
			continue
		}
		action := o.actions[test]
		if action == "" {
			action, stopped = "no end: the run stopped in it", true
		}
		fmt.Fprintf(&text, "--- %s (%s)\n%s", test, action, o.tests[test].String())
	}
	switch {
	case text.Len() == 0:
		fmt.Fprintf(&text, "the generated module ran no subtest %s; the output of the module:\n%s", name, o.module)
	case stopped:
		fmt.Fprintf(&text, "the run stopped in a subtest of %s; the output of the module:\n%s", name, o.module)
	}
	return text.String()
}

// passedThere fails the test when the generated subtest of id under TestTables did not pass: the subtest itself, not
// only one of its own subtests, whose names have the same prefix.
func passedThere(t *testing.T, passed map[string]bool, out tableOutput, id string) {
	t.Helper()
	passedIn(t, passed, out, "TestTables", id)
}

// passedIn fails the test when the generated subtest of id under the generated test top did not pass, and gives the
// output of that subtest and its own subtests (a skip is not a pass), not the output of each other test.
func passedIn(t *testing.T, passed map[string]bool, out tableOutput, top, id string) {
	t.Helper()
	for name := range passed {
		if rest, ok := strings.CutPrefix(name, top+"/"+id+"_"); ok && !strings.Contains(rest, "/") {
			return
		}
	}
	for _, name := range out.order {
		if rest, ok := strings.CutPrefix(name, top+"/"+id+"_"); ok && !strings.Contains(rest, "/") {
			t.Errorf("the generated test of %s did not pass:\n%s", id, out.of(name))
			return
		}
	}
	t.Errorf("the generated test of %s did not pass:\n%s", id, out.of(top+"/"+id))
}

// golden compares got with the golden file of name; STEGO_UPDATE_GOLDEN=1 writes it again.
func golden(t *testing.T, name, got string) {
	t.Helper()
	file := filepath.Join("testdata", "golden", name)
	if os.Getenv("STEGO_UPDATE_GOLDEN") == "1" {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if got != string(want) {
		t.Errorf("%s differs from its golden file:\n%s", name, got)
	}
}

func TestTables(t *testing.T) {
	// The checks run against the local PostgreSQL server of localtest; a server that cannot start fails them.
	passed, log := tableModule(t)
	onPostgres := func(t *testing.T, id string) {
		t.Helper()
		passedThere(t, passed, log, id)
	}
	// The cases of testdata/table_steps_test.go run in the same generated module, under TestTableSteps.
	onSteps := func(t *testing.T, id string) {
		t.Helper()
		passedIn(t, passed, log, "TestTableSteps", id)
	}
	onRelax := func(t *testing.T, id string) {
		t.Helper()
		passedIn(t, passed, log, "TestRelaxSteps", id)
	}

	t.Run("ST-SUP-RC01-OC41-T01 The tables are SQL from the declaration, with no store", func(t *testing.T) {
		current := orderService("storage")
		files, _, err := new(postgresadapter.Generator).Generate(current)
		if err != nil {
			t.Fatal(err)
		}
		noStore(t, files, current.Entities)
		if migrate := generated(t, files, "storage/migrate.go"); !strings.Contains(migrate, `RegisterSQL("001_initial", InitialTables)`) {
			t.Errorf("001_initial is not the SQL migration of the tables:\n%s", migrate)
		}
		// The release before this one is generated from the same declaration, as the base ref holds it: its
		// 001_initial must be the same body, so its ledger row is the prefix of this release's ledger.
		before, _, err := new(postgresadapter.Generator).Generate(orderService("previous"))
		if err != nil {
			t.Fatal(err)
		}
		if generated(t, before, "previous/migrations/001_initial.sql") != generated(t, files, "storage/migrations/001_initial.sql") {
			t.Error("the same declaration gives another body of 001_initial")
		}
		onPostgres(t, "ST-SUP-RC01-OC41-T01")
	})

	t.Run("ST-SUP-RC01-OC41-T02 Each field type and constraint is a column that PostgreSQL holds", func(t *testing.T) {
		entities := widgetEntities()
		files, _, err := new(postgresadapter.Generator).Generate(widgetService(entities))
		if err != nil {
			t.Fatal(err)
		}
		noStore(t, files, entities)
		body := generated(t, files, "widgets/migrations/001_initial.sql")
		golden(t, "001_initial.sql", body)
		if constant := generated(t, files, "widgets/tables.go"); !strings.Contains(constant, "const InitialTables = "+strconv.Quote(body)) {
			t.Errorf("InitialTables is not the text of 001_initial.sql:\n%s", constant)
		}
		reversed := make([]types.Entity, len(entities))
		for i, entity := range entities {
			reversed[len(entities)-1-i] = entity
		}
		again, _, err := new(postgresadapter.Generator).Generate(widgetService(reversed))
		if err != nil {
			t.Fatal(err)
		}
		if generated(t, again, "widgets/migrations/001_initial.sql") != body {
			t.Error("the order of the entities in the declaration changes the body of 001_initial")
		}
		onPostgres(t, "ST-SUP-RC01-OC41-T02")
	})

	t.Run("ST-SUP-RC01-OC12-T09 The schema manifest is the model of the migrations, which PostgreSQL holds", func(t *testing.T) {
		files, _, err := new(postgresadapter.Generator).Generate(widgetService(widgetEntities()))
		if err != nil {
			t.Fatal(err)
		}
		source := generated(t, files, "widgets/schema_manifest.go")
		for _, want := range []string{
			`var SchemaManifest = manifest.Manifest{`,
			`{Name: "name", Type: "character varying(64)", NotNull: true}`,
			`{Name: "ratio", Type: "real", NotNull: false}`,
			`{Name: "widgets_pkey", Columns: []string{"tenant_id", "id"}}`,
			`{Name: "widgets_name_key", Columns: []string{"tenant_id", "name"}}`,
			`Using: "(tenant_id = current_setting('app.tenant'::text, true))"`,
		} {
			if !strings.Contains(source, want) {
				t.Errorf("the schema manifest does not hold %s:\n%s", want, source)
			}
		}
		// pg_get_expr quotes a tenant column that is a keyword, so the manifest does too.
		keyword := orderService("storage")
		keyword.Tenancy = &gen.Tenancy{Key: "user"}
		files, _, err = new(postgresadapter.Generator).Generate(keyword)
		if err != nil {
			t.Fatal(err)
		}
		if source := generated(t, files, "storage/schema_manifest.go"); !strings.Contains(source, `Using: "(\"user\" = current_setting('app.tenant'::text, true))"`) {
			t.Errorf("the policy of the tenant column user is not quoted:\n%s", source)
		}
		onPostgres(t, "ST-SUP-RC01-OC12-T09")
	})

	t.Run("ST-SUP-RC01-OC12-T10 The schema manifest names each search index as a lookup index, and a database without one does not satisfy it", func(t *testing.T) {
		files, _, err := new(postgresadapter.Generator).Generate(boardNoDefault("boardsnote", "boardsnotetenancy"))
		if err != nil {
			t.Fatal(err)
		}
		// Decision on ST-SUP-Q123 (b): a plain lookup index is part of the manifest.
		source := generated(t, files, "boardsnote/schema_manifest.go")
		if want := `{Name: "boards_note_search", Columns: []string{"tenant_id", "note"}, Collations: []string{"C", "C"}, Lookup: true}`; !strings.Contains(source, want) {
			t.Errorf("the schema manifest does not hold %s:\n%s", want, source)
		}
		onPostgres(t, "ST-SUP-RC01-OC12-T10")
	})

	t.Run("ST-SUP-RC01-OC42-T02 The marker check accepts the digest of the stored shape and the one a release before wrote, and no other", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC42-T02")
	})

	t.Run("ST-SUP-RC01-OC42-T03 The migration job rewrites the marker digest of a release before to the digest of the stored shape once", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC42-T03")
	})

	t.Run("ST-GEN-UC12-R02-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-GEN-UC12-R02-T02") })
	t.Run("ST-SUP-RC01-OC46-T01 on PostgreSQL", func(t *testing.T) { onSteps(t, "ST-SUP-RC01-OC46-T01") })
	t.Run("ST-SUP-RC01-OC46-T02 on PostgreSQL", func(t *testing.T) { onSteps(t, "ST-SUP-RC01-OC46-T02") })
	t.Run("ST-SUP-RC01-OC38-T10 on PostgreSQL", func(t *testing.T) { onSteps(t, "ST-SUP-RC01-OC38-T10") })
	t.Run("ST-SUP-RC01-OC35-T01 A unique change refuses no write before contract, and its duplicates block the contract", func(t *testing.T) {
		// The expand step of the unique change of an invariant builds no index and makes the checkpoint row of its
		// backfill; the release of the expand step leaves the index out of its tables and its manifest, and gives the
		// batch of the backfill that counts the duplicate groups. The contract step checks and then builds the index in
		// its own migration, as its release names it.
		expanded, _, err := new(postgresadapter.Generator).Generate(invariantExpand("invstep", "invsteptenancy"))
		if err != nil {
			t.Fatal(err)
		}
		body := generated(t, expanded, "invstep/migrations/step_0001_site-name-eu-unique_expand.sql")
		if strings.Contains(body, "INDEX") || !strings.Contains(body, "INSERT INTO stego_schema.backfills (change_id) VALUES ('site-name-eu-unique')") {
			t.Errorf("the expand step of the unique change is:\n%s\nwant the checkpoint row of its backfill and no index", body)
		}
		// Its index migration builds the lookup index of the duplicate count, a plain index of the tenant and the key
		// with no condition, CONCURRENTLY (security review of PR #98, M1).
		if want := `CREATE INDEX CONCURRENTLY IF NOT EXISTS "site_name_eu_dups" ON public."sites" ("tenant_id", "name");` + "\n"; generated(t, expanded, "invstep/migrations/step_0001_site-name-eu-unique_expand_index_01.sql") != want {
			t.Errorf("the index migration of the expand step is not %q", want)
		}
		if migrate := generated(t, expanded, "invstep/migrate.go"); !strings.Contains(migrate, `RegisterIndexStep("step_0001_site-name-eu-unique_expand_index_01", "public.\"site_name_eu_dups\"", `) {
			t.Error("migrate.go of the release of the expand step does not register the lookup index of the duplicate count")
		}
		for _, file := range []string{"invstep/migrations/001_initial.sql", "invstep/schema_manifest.go"} {
			if strings.Contains(generated(t, expanded, file), "site_name_eu") {
				t.Errorf("%s of the release of the expand step names the index of the invariant", file)
			}
		}
		if counts := generated(t, expanded, "invstep/backfill_duplicates.go"); !strings.Contains(counts, `{Change: "site-name-eu-unique", Table: "sites", TenantColumn: "tenant_id", Key: []string{"name"}, Where: "\"region\" = 'eu'"}`) {
			t.Errorf("the release of the expand step has no batch of the duplicate count:\n%s", counts)
		}
		contracted, _, err := new(postgresadapter.Generator).Generate(invariantContract("invstepc", "invstepctenancy"))
		if err != nil {
			t.Fatal(err)
		}
		// The index migration of the contract step builds the unique index and then drops the lookup index of the
		// duplicate count, so the contract leaves the unique index alone.
		if want := `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "site_name_eu" ON public."sites" ("tenant_id" COLLATE pg_catalog."C", "name" COLLATE pg_catalog."C") WHERE "region" = 'eu';` + "\n" +
			`DROP INDEX CONCURRENTLY IF EXISTS public."site_name_eu_dups";` + "\n"; generated(t, contracted, "invstepc/migrations/step_0002_site-name-eu-unique_contract_index_01.sql") != want {
			t.Errorf("the index migration of the contract step is not %q", want)
		}
		if migrate := generated(t, contracted, "invstepc/migrate.go"); !strings.Contains(migrate, `RegisterUniqueIndexStep("step_0002_site-name-eu-unique_contract_index_01", "public.\"site_name_eu\"", `) {
			t.Error("migrate.go of the release of the contract step does not register the unique index with its lookup index drop")
		}
		if body := generated(t, contracted, "invstepc/migrations/step_0002_site-name-eu-unique_contract.sql"); body != "" {
			t.Errorf("the contract migration changes the schema:\n%s", body)
		}
		if source := generated(t, contracted, "invstepc/schema_manifest.go"); !strings.Contains(source, `{Name: "site_name_eu", Columns: []string{"tenant_id", "name"}, Predicate: "(region = 'eu'::text)"}`) {
			t.Errorf("the manifest of the release of the contract step does not name the index of the invariant:\n%s", source)
		}
		for _, f := range contracted {
			if strings.HasSuffix(f.Path, "backfill_duplicates.go") {
				t.Errorf("the release of the contract step still counts duplicates in %s", f.Path)
			}
		}
		onSteps(t, "ST-SUP-RC01-OC35-T01")
	})
	t.Run("ST-SUP-RC01-OC24-T02 The contract migration of a unique refuses while a duplicate group is left", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC24-T02")
	})
	t.Run("ST-SUP-RC01-OC38-T01 A failed index build drops the invalid index at once, leaving no index and no index ledger row; the next run builds it", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC38-T01")
	})
	t.Run("ST-SUP-RC01-OC35-T03 Duplicates of a tenant that the tenant list does not hold stop the index build with a refusal that names that case", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC35-T03")
	})
	t.Run("ST-SUP-RC01-OC23-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC23-T01") })
	t.Run("ST-SUP-RC01-OC25-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC25-T01") })
	t.Run("ST-SUP-RC01-OC23-T05 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC23-T05") })
	t.Run("ST-GEN-UC12-R03-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-GEN-UC12-R03-T02") })
	t.Run("ST-SUP-RC01-OC23-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC23-T02") })
	t.Run("ST-SUP-RC01-OC33-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC33-T01") })
	t.Run("ST-SUP-RC01-OC33-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC33-T02") })
	t.Run("ST-SUP-RC01-OC36-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC36-T01") })
	t.Run("ST-SUP-RC01-OC36-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC36-T02") })
	t.Run("ST-SUP-RC01-OC37-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC37-T02") })
	t.Run("ST-SUP-RC01-OC39-T04 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC39-T04") })
	t.Run("ST-SUP-RC01-OC24-T09 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T09") })
	t.Run("ST-GEN-UC12-R03-T03 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-GEN-UC12-R03-T03") })

	t.Run("ST-SUP-RC01-OC22-T03 An add step takes a database with rows to the schema of a new database, and the release before still runs on it", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC22-T03")
	})

	t.Run("ST-SUP-RC01-OC22-T04 A step waits for a lock only within its lock timeout and runs again, and a reader keeps getting its row", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC22-T04")
	})

	t.Run("ST-SUP-RC01-OC22-T05 An add step on a table with rows scans no row under its strong lock, and the release before restarts after each phase", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC22-T05")
	})

	t.Run("ST-SUP-RC01-OC22-T09 The validate migration of an add step checks each row of an owned table for a new foreign key, past row-level security", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC22-T09")
	})

	t.Run("ST-SUP-RC01-OC38-T02 An index of an add step is built concurrently, and a failed build drops its invalid index at once", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC38-T02")
	})

	t.Run("ST-SUP-RC01-OC38-T03 An index build waits for an older transaction with no lock timeout, and is built once", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC38-T03")
	})

	t.Run("ST-SUP-RC01-OC38-T04 A failed drop of the invalid index after a failed build runs again, and when it still fails the job fails and names the index", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC38-T04")
	})

	t.Run("ST-SUP-RC01-OC38-T05 An index build fails when a relation of its name is there and is not the index of the step", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC38-T05")
	})

	t.Run("ST-SUP-RC01-OC22-T08 A step waits behind a long reader, and each reader still gets its rows", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC22-T08")
	})
	t.Run("ST-SUP-RC01-OC22-T07 A retry after a lock timeout commits each statement once and applies no step twice", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC22-T07")
	})
	t.Run("ST-SUP-RC01-OC38-T06 An index build succeeds while an older transaction is open, and both indexes are valid", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC38-T06")
	})
	t.Run("ST-SUP-RC01-OC38-T07 A unique build that a concurrent duplicate fails leaves no index and no ledger row, and a rerun builds it", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC38-T07")
	})
	t.Run("ST-SUP-RC01-OC38-T08 Each relation that takes the name of a step index fails the step with no ledger row", func(t *testing.T) {
		onSteps(t, "ST-SUP-RC01-OC38-T08")
	})
	t.Run("ST-SUP-RC01-OC24-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T01") })
	t.Run("ST-SUP-RC01-OC44-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC44-T01") })
	t.Run("ST-SUP-RC01-OC27-T01 Each step row records its compatible_with set, and an old row has none", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC27-T01")
	})
	t.Run("ST-SUP-RC01-OC28-T01 Rows ahead of the code are accepted only within their compatible_with set", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC28-T01")
	})
	// The cases of testdata/relax_steps_test.go run in the same generated module, under TestRelaxSteps.
	t.Run("ST-SUP-RC01-OC45-T03 Each relax migration scans no row under its strong lock, and the release before starts and works after each one", func(t *testing.T) {
		onRelax(t, "ST-SUP-RC01-OC45-T03")
	})
	t.Run("ST-SUP-RC01-OC45-T04 The migration job takes a database with rows through the relax steps to the schema of a new database, and the release before migrates again on it", func(t *testing.T) {
		onRelax(t, "ST-SUP-RC01-OC45-T04")
	})
	// The case of testdata/long_text_steps_test.go runs in the same generated module, under TestLongTextSteps.
	t.Run("ST-SUP-RC01-OC53-T03 A new service stores long text, and the upgrade from postgres-adapter 6.32.0 drops the search indexes of the fields out of the search and keeps each row", func(t *testing.T) {
		passedIn(t, passed, log, "TestLongTextSteps", "ST-SUP-RC01-OC53-T03")
	})
	// The cases of testdata/collation_steps_test.go run in the same generated module, under TestCollationSteps.
	for _, c := range []struct{ id, title string }{
		{"ST-SUP-RC01-OC56-T01", "The migration job takes the search indexes of a database of a release before to the C collation, which the search, the ordered page and the next page use"},
		{"ST-SUP-RC01-OC56-T02", "A rebuild that stops part way, at the build or after the build, converges on the next run of the job, and a missing index beside a valid temporary index is not made"},
		{"ST-SUP-RC01-OC56-T03", "The swap waits behind a reader of the table at most its lock timeout at a time, so a write behind it waits no longer, and the job completes"},
		{"ST-SUP-RC01-OC56-T04", "The migration job converts only a search index of its earlier form, and leaves a missing index, one on other columns or with a predicate as it is"},
	} {
		t.Run(c.id+" "+c.title, func(t *testing.T) { passedIn(t, passed, log, "TestCollationSteps", c.id) })
	}
	// The cases of testdata/unique_collation_test.go run in the same generated module, under TestUniqueCollation.
	for _, c := range []struct{ id, title string }{
		{"ST-SUP-RC01-OC57-T01", "The migration job takes the unique indexes of text keys of a database of a release before to the C collation, moves the within key onto its index, and refuses the same writes"},
		{"ST-SUP-RC01-OC57-T02", "A rebuild that stops after the build or after the swap before the validation of the key converges on the next run, a missing index beside a valid temporary index is not made, and a row that breaks the key stops the job"},
		{"ST-SUP-RC01-OC57-T03", "On a database of a glibc locale at 0.4 of one CPU, an insert, an upsert lookup and a conflict of 500 four-byte characters with a tenant of 255 bytes each end far within the statement timeout"},
		{"ST-SUP-RC01-OC57-T05", "The migration job takes a database of release 3.353.0, with its search indexes in the C collation and its unique indexes in the default collation, through the ledger check to the C unique indexes"},
		{"ST-SUP-RC01-OC57-T07", "The migration job converts only a unique index of its earlier form, and leaves a missing unique index, one on other columns or with a predicate as it is"},
		{"ST-SUP-RC01-OC57-T08", "A change by hand to the bound key or to the index during the build leaves the swap to change nothing, and the check of the schema manifest refuses the database"},
	} {
		t.Run(c.id+" "+c.title, func(t *testing.T) { passedIn(t, passed, log, "TestUniqueCollation", c.id) })
	}
	t.Run("ST-SUP-RC01-OC44-T02 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC44-T02") })
	// The case of testdata/prefix_steps_test.go runs in the same generated module, under TestPrefixSteps.
	t.Run("ST-SUP-RC01-OC55-T02 The index steps add the lower-case copy and build the prefix index of a character varying and of a text column, which the migration job and the schema check take, on a new database and on one with rows", func(t *testing.T) {
		passedIn(t, passed, log, "TestPrefixSteps", "ST-SUP-RC01-OC55-T02")
	})
	// The cases of testdata/tree_steps_test.go run in the same generated module, under TestTreeSteps.
	for _, c := range []struct{ id, title string }{
		{"ST-SUP-RC01-OC59-T04", "The start check takes the table of a tree, and the key refuses a parent of another space or tenant"},
		{"ST-SUP-RC01-OC59-T05", "On 40,000 rows under row-level security each statement of a tree reads an index, and each one below a row the tree index"},
		{"ST-SUP-RC01-OC59-T06", "A tree step on a table with rows gives the schema of a new database, and the release before goes on writing it"},
		{"ST-SUP-RC01-OC59-T07", "A tree step refuses rows in a circle and rows past the limit with their counts and no value, and goes on when they are repaired"},
	} {
		t.Run(c.id+" "+c.title, func(t *testing.T) { passedIn(t, passed, log, "TestTreeSteps", c.id) })
	}
	// The cases of testdata/mark_steps_test.go run in the same generated module, under TestMarkSteps.
	for _, c := range []struct{ id, title string }{
		{"ST-SUP-RC01-OC60-T05", "A value of a row in the trash is free for its tenant alone, the row comes back only while the value is free, and an archived row keeps it"},
		{"ST-SUP-RC01-OC60-T06", "A row in the trash is not in the sum of a sum_limit, and a row that comes back over the limit is refused, alone and below a row"},
		{"ST-SUP-RC01-OC60-T07", "The steps of trash and archive on a table with rows give the schema of a new database, the release before goes on writing it, and no value is there twice"},
		{"ST-SUP-RC01-OC60-T08", "Each step of an untrash and an unarchive refuses with the count of the marked rows of every tenant, no release marks a row after it, and the table ends as one that had no mark"},
		{"ST-SUP-RC01-OC60-T09", "On 40,000 rows under row-level security each statement that reads or writes marked rows reads an index, and a list of them sorts nothing"},
		{"ST-SUP-RC01-OC60-T10", "The refusal of a step for the content of rows says how many rows are in the trash and in the archive"},
	} {
		t.Run(c.id+" "+c.title, func(t *testing.T) { passedIn(t, passed, log, "TestMarkSteps", c.id) })
	}

	// The cases of testdata/unfollows_steps_test.go run in the same generated module, under TestUnfollowsSteps.
	for _, c := range []struct{ id, title string }{
		{"ST-SUP-RC01-OC61-T03", "The contract steps of an unfollows refuse while the release before reports itself, and while a removed row is left of a tenant that is not retired, each with its change and its count, and change nothing"},
		{"ST-SUP-RC01-OC61-T04", "A database that the three releases of an unfollows migrated in turn and a new one have the same schema, which the release of the expand steps takes too"},
	} {
		t.Run(c.id+" "+c.title, func(t *testing.T) { passedIn(t, passed, log, "TestUnfollowsSteps", c.id) })
	}
	// The cases of testdata/drop_steps_test.go run in the same generated module, under TestDropSteps.
	onDrop := func(t *testing.T, id string) {
		t.Helper()
		passedIn(t, passed, log, "TestDropSteps", id)
	}
	t.Run("ST-SUP-RC01-OC34-T01 After a drop at expand the old column has a default and no NOT NULL", func(t *testing.T) {
		onDrop(t, "ST-SUP-RC01-OC34-T01")
	})
	t.Run("ST-SUP-RC01-OC44-T03 The contract of a drop refuses while the release before reports itself, and then drops the column and the table", func(t *testing.T) {
		onDrop(t, "ST-SUP-RC01-OC44-T03")
	})
	t.Run("ST-SUP-RC01-OC44-T04 A release before that reports itself while the contract of an entity drop waits for its lock leaves the table with its keys", func(t *testing.T) {
		onDrop(t, "ST-SUP-RC01-OC44-T04")
	})
	t.Run("ST-SUP-RC01-OC47-T02 A database that the three releases migrated in turn and a new one get the same schema", func(t *testing.T) {
		onDrop(t, "ST-SUP-RC01-OC47-T02")
	})
	// The cases of testdata/seal_steps_test.go run in the same generated module, under TestSealSteps.
	onSeal := func(t *testing.T, id string) {
		t.Helper()
		passedIn(t, passed, log, "TestSealSteps", id)
	}
	t.Run("ST-SUP-RC01-OC49-T02 A seal at expand keeps the release before working, the seal job seals each row, and a roll back to the release before loses no write", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC49-T02")
	})
	t.Run("ST-SUP-RC01-OC49-T08 The job of a later release on a database from before the seal makes the lease of the seal job with the expand step", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC49-T08")
	})
	t.Run("ST-SUP-RC01-OC49-T12 A database whose seal expand ran with postgres-adapter 6.19.0 or 6.20.0 passes the ledger check, gets the functions of this release, and then seals and contracts", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC49-T12")
	})
	t.Run("ST-SUP-RC01-OC50-T05 The contract release as the first release of postgres-adapter 6.21.0 on a database of 6.19.0 or 6.20.0 puts the functions of this release in place, refuses with the remedy, and passes after a pass of the expand release", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T05")
	})
	t.Run("ST-SUP-RC01-OC50-T01 The contract of a seal refuses before a completed pass, while a release before runs and while a row is not sealed, and a run again recovers", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T01")
	})
	t.Run("ST-SUP-RC01-OC50-T06 The check of a seal contract runs the functions of this release in its own transaction, also when another job put older functions in place after the start of the job", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T06")
	})
	t.Run("ST-SUP-RC01-OC49-T13 A migration job again on a database with the seal checkpoints takes no ACCESS EXCLUSIVE lock on their table", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC49-T13")
	})
	t.Run("ST-SUP-RC01-OC50-T03 A release before that reports itself while the contract of a seal waits for its lock leaves the clear column", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T03")
	})
	t.Run("ST-SUP-RC01-OC50-T07 A contract of a seal that waits for its pass gives the failure record its fault class, the table, the remedy and the cause class", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T07")
	})
	t.Run("ST-SUP-RC01-OC50-T02 A database that the three releases of a seal migrated in turn and a new one get the same schema", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T02")
	})
	t.Run("ST-SUP-RC01-OC50-T04 The contract of a seal refuses a completed pass that did not run in this database instance until the seal job completes a new pass", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T04")
	})
	t.Run("ST-SUP-RC01-OC50-T09 After a pass of a runtime before v0.207.0 that passed a retired tenant, completed or cut, the seal job of this runtime seals its rows and the contract passes", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T09")
	})
	t.Run("ST-SUP-RC01-OC50-T08 A seal over the rows of a tenant retired before or during the seal completes its contract and leaves no clear value", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC50-T08")
	})
	t.Run("ST-SUP-RC01-OC49-T16 The page statement of the seal job reads the page from the primary key index with no sort", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC49-T16")
	})
	t.Run("ST-SUP-RC01-OC48-T03 The page statement of the re-seal job reads the page from the primary key index with no sort", func(t *testing.T) {
		onSeal(t, "ST-SUP-RC01-OC48-T03")
	})
	t.Run("ST-SUP-RC01-OC52-T03 The page statement of the relate job reads the page from the primary key index with no sort", func(t *testing.T) {
		passedIn(t, passed, log, "TestRelatePlans", "ST-SUP-RC01-OC52-T03")
	})
	t.Run("ST-SUP-RC01-OC39-T01 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC39-T01") })
	t.Run("ST-SUP-RC01-OC24-T03 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T03") })
	t.Run("ST-SUP-RC01-OC24-T04 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T04") })
	t.Run("ST-SUP-RC01-OC24-T05 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T05") })
	t.Run("ST-SUP-RC01-OC24-T06 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T06") })
	t.Run("ST-SUP-RC01-OC24-T07 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T07") })
	t.Run("ST-SUP-RC01-OC24-T10 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC24-T10") })
	t.Run("ST-SUP-RC01-OC40-T04 The schema manifest names the tenant key of each owned table, which holds on PostgreSQL with row-level security", func(t *testing.T) {
		files, _, err := new(postgresadapter.Generator).Generate(widgetService(widgetEntities()))
		if err != nil {
			t.Fatal(err)
		}
		source := generated(t, files, "widgets/schema_manifest.go")
		for _, want := range []string{
			`{Name: "widgets_tenant_id_fkey", Kind: manifest.KindForeignKey, Definition: "FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id)"}`,
			`TenantKey: &manifest.TenantKey{Name: "widgets_tenant_id_fkey", Column: "tenant_id"}`,
			`TenantKey: &manifest.TenantKey{Name: "orders_tenant_id_fkey", Column: "tenant_id"}`,
		} {
			// gofmt aligns the values of the fields of a table.
			if !strings.Contains(strings.ReplaceAll(source, "TenantKey:   &", "TenantKey: &"), want) {
				t.Errorf("the schema manifest does not hold %s:\n%s", want, source)
			}
		}
		if n := strings.Count(strings.ReplaceAll(source, "TenantKey:   &", "TenantKey: &"), "TenantKey: &manifest.TenantKey{"); n != 2 {
			t.Errorf("the schema manifest names %d tenant keys, want one for each owned table and none for the shared catalogs", n)
		}
		// pg_get_constraintdef quotes a tenant column that is a keyword, so the manifest does too.
		keyword := orderService("storage")
		keyword.Tenancy = &gen.Tenancy{Key: "user"}
		if files, _, err = new(postgresadapter.Generator).Generate(keyword); err != nil {
			t.Fatal(err)
		}
		if source := generated(t, files, "storage/schema_manifest.go"); !strings.Contains(source, `Definition: "FOREIGN KEY (\"user\") REFERENCES public.stego_tenants(tenant_id)"`) {
			t.Errorf("the tenant key of the tenant column user is not quoted:\n%s", source)
		}
		onPostgres(t, "ST-SUP-RC01-OC40-T04")
	})
	t.Run("ST-SUP-RC01-OC39-T03 on PostgreSQL", func(t *testing.T) { onPostgres(t, "ST-SUP-RC01-OC39-T03") })
	t.Run("ST-SUP-RP15-LC01-T15 The release before accepts each emitted step form, NOT VALID and validated, and the release of the step refuses NOT VALID", func(t *testing.T) {
		onSteps(t, "ST-SUP-RP15-LC01-T15")
	})
	t.Run("ST-SUP-RC01-OC41-T03 A service that needs the store is refused on the runtime data path", func(t *testing.T) {
		refused := map[string]func(*gen.Context){
			"schema_generation": func(ctx *gen.Context) {
				delete(ctx.ComponentConfig, "schema_generation")
				delete(ctx.ComponentConfig, "writer_lease")
			},
			"writer_lease single": func(ctx *gen.Context) { ctx.ComponentConfig["writer_lease"] = "single" },
			"generation_fields": func(ctx *gen.Context) {
				ctx.Entities[0].Versioned, ctx.Entities[0].GenerationFields = true, []string{"sku"}
			},
			"conditions": func(ctx *gen.Context) {
				ctx.Entities[0].Versioned, ctx.Entities[0].Conditions = true, map[string][]string{"Ready": {"sku"}}
			},
			"cleanup_owners": func(ctx *gen.Context) {
				ctx.Entities[0].Versioned, ctx.Entities[0].CleanupOwners = true, []string{"controller"}
			},
			"versioned": func(ctx *gen.Context) { ctx.Entities[0].Versioned = true },
			"unique_when_live": func(ctx *gen.Context) {
				ctx.Entities[0].Fields[0].Unique, ctx.Entities[0].Fields[0].UniqueWhenLive = true, true
			},
			"63 bytes": func(ctx *gen.Context) {
				ctx.Entities[0].Fields = append(ctx.Entities[0].Fields, types.Field{Name: strings.Repeat("x", 64), Type: types.FieldTypeString})
			},
		}
		for want, change := range refused {
			ctx := orderService("storage")
			change(&ctx)
			files, _, err := new(postgresadapter.Generator).Generate(ctx)
			if err == nil || !strings.Contains(err.Error(), want) || files != nil {
				t.Errorf("%s: files %d, error %v; want a refusal that names %s", want, len(files), err, want)
			}
			if err != nil && want != "schema_generation" && want != "63 bytes" && !strings.Contains(err.Error(), "ST-SUP-RC20-OC39") {
				t.Errorf("%s: the refusal does not name the removal of the GORM store: %v", want, err)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC41-T09 A service with entities and no command or query component is refused", func(t *testing.T) {
		for _, missing := range []string{"command", "query"} {
			ctx := orderService("storage")
			delete(ctx.PeerNamespaces, missing)
			adapter := new(postgresadapter.Generator)
			if err := adapter.ValidateContext(ctx); err == nil || !strings.Contains(err.Error(), "no command or query component") || !strings.Contains(err.Error(), "ST-SUP-RC20-OC39") {
				t.Errorf("without the %s component, ValidateContext gives %v; want the refusal of the removed store", missing, err)
			}
			files, wiring, err := adapter.Generate(ctx)
			if err == nil || !strings.Contains(err.Error(), "add the command and query components") || files != nil || wiring != nil {
				t.Errorf("without the %s component, Generate gives files %d and error %v; want no output and the refusal", missing, len(files), err)
			}
		}
		empty := orderService("storage")
		empty.Entities, empty.Collections = nil, nil
		delete(empty.PeerNamespaces, "command")
		delete(empty.PeerNamespaces, "query")
		delete(empty.ComponentConfig, "schema_generation")
		delete(empty.ComponentConfig, "writer_lease")
		files, _, err := new(postgresadapter.Generator).Generate(empty)
		if err != nil || len(files) != 1 || files[0].Path != "storage/database.go" {
			t.Errorf("a service with no entity gets files %v and error %v; want the database opener alone", len(files), err)
		}
	})
}

// TestDuplicateIndexNameIsFree checks the generation side of ST-SUP-RC01-OC35-T01 that needs no PostgreSQL server.
func TestDuplicateIndexNameIsFree(t *testing.T) {
	t.Run("ST-SUP-RC01-OC35-T01 Generation refuses a unique change whose lookup index name is taken", func(t *testing.T) {
		// The name of the lookup index is free (security review of PR #98, delta, N1): generation refuses the unique
		// change when <invariant>_dups is the name of a declared invariant or of a table, at the expand step, and at
		// the contract step when a step between adds such a table.
		area := types.Entity{Name: "Area", Fields: []types.Field{{Name: "code", Type: types.FieldTypeString}}}
		dups := types.Entity{Name: "SiteNameEuDup", Fields: []types.Field{{Name: "label", Type: types.FieldTypeString}}}
		clashes := map[string]gen.Context{}
		ctx := invariantExpand("invdups", "invdupstenancy")
		ctx.Entities = append(ctx.Entities, area)
		ctx.Invariants = append(ctx.Invariants, types.DeclaredInvariant{Name: "site_name_eu_dups", Kind: "unique", On: "Area", By: []string{"code"}})
		clashes["a declared invariant"] = ctx
		ctx = invariantExpand("invdups", "invdupstenancy")
		ctx.Entities = append(ctx.Entities, dups)
		clashes["a table"] = ctx
		ctx = invariantContract("invdups", "invdupstenancy")
		ctx.Entities = append(ctx.Entities, dups)
		ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "add-dups", Kind: "add", Entity: dups.Name})
		ctx.SchemaHistory = []types.SchemaStep{ctx.SchemaHistory[0], {Change: "add-dups", Phase: "expand"}, ctx.SchemaHistory[1]}
		clashes["a table that a step before the contract step adds"] = ctx
		for name, ctx := range clashes {
			_, _, err := new(postgresadapter.Generator).Generate(ctx)
			if err == nil || !strings.Contains(err.Error(), "the lookup index of the duplicate count of the invariant site_name_eu is site_name_eu_dups") {
				t.Errorf("with the name site_name_eu_dups of %s, generation gives %v; want a refusal that names the lookup index", name, err)
			}
		}
		// The same table added after the contract step, when the lookup index is gone, is no refusal.
		ctx = invariantContract("invdups", "invdupstenancy")
		ctx.Entities = append(ctx.Entities, dups)
		ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "add-dups", Kind: "add", Entity: dups.Name})
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "add-dups", Phase: "expand"})
		if _, _, err := new(postgresadapter.Generator).Generate(ctx); err != nil {
			t.Errorf("a table site_name_eu_dups added after the contract step: %v", err)
		}
	})
}
