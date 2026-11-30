package postgresadapter_test

import (
	_ "embed"
	"encoding/json"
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

//go:embed testdata/invariants_test.go
var invariantsTests []byte

// invariantEntities are the entities of the declared invariants of ST-SUP-RC01-OC17 and ST-SUP-RC01-OC19, all owned
// by the tenant of a pooled service: Room and the Booking of a room with its status, and Budget with its limit and
// the Allocation of an amount of a budget.
func invariantEntities() []types.Entity {
	return []types.Entity{
		{Name: "Room", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}},
		{Name: "Booking", Fields: []types.Field{{Name: "room_id", Type: types.FieldTypeRef, To: "Room"},
			{Name: "status", Type: types.FieldTypeEnum, Values: []string{"active", "cancelled"}}}},
		{Name: "Budget", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}, {Name: "limit", Type: types.FieldTypeInt64}}},
		{Name: "Allocation", Fields: []types.Field{{Name: "budget_id", Type: types.FieldTypeRef, To: "Budget"}, {Name: "amount", Type: types.FieldTypeInt64}}},
	}
}

// invariantService is the pooled service of the invariants with the declared invariants one_active_per_room (unique
// on Booking by room_id where status = 'active') and within_budget (sum_limit on Allocation.amount under
// Budget.limit).
func invariantService(ns, tenancyNS string) gen.Context {
	ctx := runtimeService(ns, tenancyNS, invariantEntities(), nil)
	ctx.Invariants = []types.DeclaredInvariant{
		{Name: "one_active_per_room", Kind: "unique", On: "Booking", By: []string{"room_id"}, Where: "status = 'active'"},
		{Name: "within_budget", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
	}
	return ctx
}

// invariantLines gives the lines of the migration body that name the invariant.
func invariantLines(body, name string) []string {
	var lines []string
	for _, line := range strings.Split(body, "\n") {
		if strings.Contains(line, `"`+name+`"`) {
			lines = append(lines, line)
		}
	}
	return lines
}

func TestInvariantEmission(t *testing.T) {
	files, _, err := new(postgresadapter.Generator).Generate(invariantService("bookings", "bookingtenancy"))
	if err != nil {
		t.Fatal(err)
	}
	body := generated(t, files, "bookings/migrations/001_initial.sql")

	t.Run("ST-SUP-RC01-OC17-T01 A unique invariant renders a partial UNIQUE index over its scope columns", func(t *testing.T) {
		want := `CREATE UNIQUE INDEX "one_active_per_room" ON public."bookings" ("tenant_id", "room_id") WHERE "status" = 'active';`
		if lines := invariantLines(body, "one_active_per_room"); len(lines) != 1 || lines[0] != want {
			t.Errorf("the migration holds for one_active_per_room:\n%s\nwant the one line\n%s", strings.Join(lines, "\n"), want)
		}
		if strings.Count(body, "CREATE UNIQUE INDEX") != 1 {
			t.Errorf("the migration holds another unique index:\n%s", body)
		}
		manifest := generated(t, files, "bookings/schema_manifest.go")
		if !strings.Contains(manifest, `{Name: "one_active_per_room", Columns: []string{"tenant_id", "room_id"}, Predicate: "(status = 'active'::text)"}`) {
			t.Errorf("the schema manifest does not name the partial index with its predicate:\n%s", manifest)
		}
	})

	t.Run("ST-SUP-RC01-OC19-T01 A sum_limit invariant renders a constraint trigger that locks the parent row", func(t *testing.T) {
		trigger := `CREATE CONSTRAINT TRIGGER "within_budget" AFTER INSERT OR UPDATE ON public."allocations" FOR EACH ROW EXECUTE FUNCTION public."within_budget"();`
		if !strings.Contains(body, trigger+"\n") {
			t.Errorf("the migration has no constraint trigger %s:\n%s", trigger, body)
		}
		function := regexp.MustCompile(`(?s)CREATE FUNCTION public\."within_budget"\(\) RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS \$stego\$(.*?)\$stego\$;`).FindStringSubmatch(body)
		if function == nil {
			t.Fatalf("the migration has no function within_budget:\n%s", body)
		}
		source := function[1]
		lock := strings.Index(source, `PERFORM 1 FROM public."budgets" p WHERE p."tenant_id" = NEW."tenant_id" AND p.id = NEW."budget_id" FOR NO KEY UPDATE;`)
		sum := strings.Index(source, `(SELECT COALESCE(sum(c."amount"), 0) FROM public."allocations" c WHERE c."tenant_id" = NEW."tenant_id" AND c."budget_id" = NEW."budget_id")`)
		limit := strings.Index(source, `> (SELECT p."limit" FROM public."budgets" p WHERE p."tenant_id" = NEW."tenant_id" AND p.id = NEW."budget_id") THEN`)
		raise := strings.Index(source, `RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = 'within_budget'`)
		switch {
		case lock < 0 || sum < 0 || limit < 0 || raise < 0:
			t.Errorf("the function does not lock the budget, sum the amounts, read the limit and raise:\n%s", source)
		case !(lock < sum && sum < limit && limit < raise) || strings.Count(source[:sum], ";") < 2:
			// The sum is read in a statement after the one that takes the lock (ST-SUP-RC01-OC19).
			t.Errorf("the function does not read the sum in a statement after the lock:\n%s", source)
		case strings.Contains(source, "FOR UPDATE") || strings.Contains(source, "FOR SHARE"):
			t.Errorf("the function takes a lock other than FOR NO KEY UPDATE:\n%s", source)
		}
		manifest := generated(t, files, "bookings/schema_manifest.go")
		if !strings.Contains(manifest, `Triggers: []manifest.Trigger{`) || !strings.Contains(manifest, `{Name: "within_budget", Timing: "AFTER", Row: true, Events: []string{"INSERT", "UPDATE"},`) ||
			!strings.Contains(manifest, `Function: manifest.Function{Name: "public.within_budget", Language: "plpgsql", Source: `+strconv.Quote(source)) {
			t.Errorf("the schema manifest does not name the trigger and its exact function:\n%s", manifest)
		}
	})

	t.Run("ST-SUP-RC01-OC20-T01 An invariant kind with no emission is refused with the invariant and its slot named", func(t *testing.T) {
		for _, kind := range []string{"max_count", "no_overlap"} {
			ctx := invariantService("bookings", "bookingtenancy")
			ctx.Invariants = []types.DeclaredInvariant{{Name: "at_most_three", Kind: kind, On: "Booking", By: []string{"room_id"}, Range: "starts_at, ends_at"}}
			files, wiring, err := new(postgresadapter.Generator).Generate(ctx)
			if err == nil || files != nil || wiring != nil {
				t.Errorf("%s: the generation gave %d files and %v, want a refusal and no file", kind, len(files), err)
				continue
			}
			for _, part := range []string{"at_most_three", kind, "slot binding at before_create and before_update of the collection of Booking"} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%s: the refusal %q does not name %s", kind, err, part)
				}
			}
		}
	})
}

// invariantModule generates the invariant service and its tenancy into a module with the checks of
// testdata/invariants_test.go, runs them on the local PostgreSQL server of localtest, and gives what passed.
func invariantModule(t *testing.T) (map[string]bool, tableOutput) {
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
	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	roles := map[string]any{"runtime_role": "invariants_" + suffix + "_runtime", "owner_role": "invariants_" + suffix + "_owner"}
	ctx := invariantService("bookings", "bookingtenancy")
	ctx.ModuleName = tablesModule
	ctx.PeerConfigs = map[string]map[string]any{gen.TenancyComponent: roles}
	files, wiring, err := new(postgresadapter.Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	write(files)
	own := ctx
	own.OutputNamespace = own.PeerNamespaces[gen.TenancyComponent]
	own.ComponentConfig = roles
	security, _, err := new(tenancy.Generator).Generate(own)
	if err != nil {
		t.Fatal(err)
	}
	write(security)
	access, err := json.Marshal(wiring.DatabaseAccess)
	if err != nil {
		t.Fatal(err)
	}
	write([]gen.File{{Path: "check/access.json", Content: access}, {Path: "check/invariants_test.go", Content: invariantsTests}})
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	goMod := "module " + tablesModule + "\n\ngo 1.26.11\n\nrequire (\n github.com/google/uuid v1.6.0\n github.com/jackc/pgx/v5 v5.11.0\n github.com/910-software-solutions/stego/registry/runtime v0.219.0\n)\n\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir + "\n"
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(goMod), 0o644); err != nil {
		t.Fatal(err)
	}
	tidy := exec.Command("go", "mod", "tidy")
	tidy.Dir, tidy.Env = project, localtest.GoEnv()
	if output, err := tidy.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, output)
	}
	localtest.CheckSums(t, project)
	run := exec.Command("go", "test", "-json", "-mod=readonly", "-count=1", "-timeout=300s", "./check")
	run.Dir, run.Env = project, localtest.GoEnv(localtest.PostgresEnv(t)...)
	output, _ := run.CombinedOutput()
	return checkOutput(output)
}

func TestInvariants(t *testing.T) {
	// The checks run against the local PostgreSQL server of localtest; a server that cannot start fails them.
	passed, log := invariantModule(t)
	onPostgres := func(t *testing.T, id string) {
		t.Helper()
		passedIn(t, passed, log, "TestInvariants", id)
	}
	t.Run("ST-SUP-RC01-OC17-T02 A unique invariant refuses a second row in its scope only while the condition holds", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC17-T02")
	})
	t.Run("ST-SUP-RC01-OC19-T02 A sum_limit invariant refuses a child row that takes the sum over the parent limit", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC19-T02")
	})
	t.Run("ST-SUP-RC01-OC19-T03 Two concurrent child inserts cannot pass the parent limit together", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC19-T03")
	})
	t.Run("ST-SUP-RC01-OC19-T04 A fill that holds the budget and an insert that does not lock it do not deadlock, and the sum sees the committed row", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC19-T04")
	})
}
