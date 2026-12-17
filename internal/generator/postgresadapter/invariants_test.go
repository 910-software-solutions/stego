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
// by the tenant of a pooled service: Room with its optional floor and the Booking of a room with its status, and
// Budget with its limit and the Allocation of an amount of a budget.
func invariantEntities() []types.Entity {
	return []types.Entity{
		{Name: "Room", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}, {Name: "floor", Type: types.FieldTypeInt32, Optional: true}}},
		{Name: "Booking", Fields: []types.Field{{Name: "room_id", Type: types.FieldTypeRef, To: "Room"},
			{Name: "status", Type: types.FieldTypeEnum, Values: []string{"active", "cancelled"}}}},
		{Name: "Budget", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}, {Name: "limit", Type: types.FieldTypeInt64}}},
		{Name: "Allocation", Fields: []types.Field{{Name: "budget_id", Type: types.FieldTypeRef, To: "Budget"}, {Name: "amount", Type: types.FieldTypeInt64}}},
	}
}

// invariantService is the pooled service of the invariants with the declared invariants one_active_per_room (unique
// on Booking by room_id where status = 'active'), within_budget (sum_limit on Allocation.amount under Budget.limit)
// and one_name_per_floor (unique on Room by name where the floor is none of 0, -12 and 2147483648, whole numbers
// whose predicate PostgreSQL writes in three forms; security review of PR #75, L2).
func invariantService(ns, tenancyNS string) gen.Context {
	ctx := runtimeService(ns, tenancyNS, invariantEntities(), nil)
	ctx.Invariants = []types.DeclaredInvariant{
		{Name: "one_active_per_room", Kind: "unique", On: "Booking", By: []string{"room_id"}, Where: "status = 'active'"},
		{Name: "within_budget", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
		{Name: "one_name_per_floor", Kind: "unique", On: "Room", By: []string{"name"}, Where: "floor <> 0 and floor != -12 and floor <> 2147483648"},
	}
	return ctx
}

// overlapEntities are the entities of the declared invariant of ST-SUP-RC01-OC18, owned by the tenant of a pooled
// service: Room and the Booking of a room with its status and the two time fields that bound its period.
func overlapEntities() []types.Entity {
	return []types.Entity{
		{Name: "Room", Fields: []types.Field{{Name: "name", Type: types.FieldTypeString}}},
		{Name: "Booking", Fields: []types.Field{{Name: "room_id", Type: types.FieldTypeRef, To: "Room"},
			{Name: "status", Type: types.FieldTypeEnum, Values: []string{"active", "cancelled"}},
			{Name: "starts_at", Type: types.FieldTypeTimestamp}, {Name: "ends_at", Type: types.FieldTypeTimestamp}}},
	}
}

// overlapRoomFloor gives the entities of ST-SUP-RC01-OC18 with an optional floor on Booking.
func overlapRoomFloor() []types.Entity {
	entities := overlapEntities()
	entities[1].Fields = append(entities[1].Fields, types.Field{Name: "floor", Type: types.FieldTypeInt32, Optional: true})
	return entities
}

// overlapOpenEnd gives the entities of ST-SUP-RC01-OC18 with an optional ends_at on Booking.
func overlapOpenEnd() []types.Entity {
	entities := overlapEntities()
	entities[1].Fields[3].Optional = true
	return entities
}

// overlapService is the pooled service of ST-SUP-RC01-OC18-T01 and T02 with the one declared invariant
// no_double_booking: no_overlap on Booking by room_id with the range starts_at, ends_at, where status = 'active'.
func overlapService(ns, tenancyNS string) gen.Context {
	ctx := runtimeService(ns, tenancyNS, overlapEntities(), nil)
	ctx.Invariants = []types.DeclaredInvariant{
		{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"room_id"}, Range: "starts_at, ends_at", Where: "status = 'active'"},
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
		if strings.Count(body, "CREATE UNIQUE INDEX") != 2 || len(invariantLines(body, "one_name_per_floor")) != 1 {
			t.Errorf("the migration holds another unique index:\n%s", body)
		}
		manifest := generated(t, files, "bookings/schema_manifest.go")
		if !strings.Contains(manifest, `{Name: "one_active_per_room", Columns: []string{"tenant_id", "room_id"}, Predicate: "(status = 'active'::text)"}`) {
			t.Errorf("the schema manifest does not name the partial index with its predicate:\n%s", manifest)
		}
	})

	t.Run("ST-SUP-RC01-OC18-T01 A no_overlap invariant renders an exclusion constraint with btree_gist", func(t *testing.T) {
		files, _, err := new(postgresadapter.Generator).Generate(overlapService("overlaps", "overlaptenancy"))
		if err != nil {
			t.Fatal(err)
		}
		body := generated(t, files, "overlaps/migrations/001_initial.sql")
		extension := "CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;"
		want := `ALTER TABLE public."bookings" ADD CONSTRAINT "no_double_booking" EXCLUDE USING gist ("tenant_id" WITH =, "room_id" WITH =, tstzrange("starts_at", "ends_at", '[)') WITH &&) WHERE ("status" = 'active');`
		if lines := invariantLines(body, "no_double_booking"); len(lines) != 1 || lines[0] != want {
			t.Errorf("the migration holds for no_double_booking:\n%s\nwant the one line\n%s", strings.Join(lines, "\n"), want)
		}
		at := strings.Index(body, extension)
		if at < 0 || strings.Count(body, extension) != 1 || at > strings.Index(body, want) || strings.Count(body, "EXCLUDE USING gist") != 1 {
			t.Errorf("the migration does not create btree_gist once before the one exclusion constraint:\n%s", body)
		}
		manifest := generated(t, files, "overlaps/schema_manifest.go")
		definition := `EXCLUDE USING gist (tenant_id WITH =, room_id WITH =, tstzrange(starts_at, ends_at, '[)'::text) WITH &&) WHERE ((status = 'active'::text))`
		if !strings.Contains(manifest, `{Name: "no_double_booking", Kind: manifest.KindExclusion, Definition: `+strconv.Quote(definition)+`}`) {
			t.Errorf("the schema manifest does not name the exclusion constraint with its definition:\n%s", manifest)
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
		raise := strings.Index(source, `RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = 'within_budget', TABLE = 'allocations', COLUMN = 'amount'`)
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

	t.Run("ST-SUP-RC01-OC19-T05 A sum_limit invariant renders a second constraint trigger on the parent table, which compares a new limit with the sum", func(t *testing.T) {
		trigger := `CREATE CONSTRAINT TRIGGER "within_budget" AFTER UPDATE ON public."budgets" FOR EACH ROW EXECUTE FUNCTION public."within_budget"();`
		at, table := strings.Index(body, trigger+"\n"), strings.Index(body, `CREATE TABLE public."budgets"`)
		if at < 0 || table < 0 || at < table {
			t.Errorf("the migration has no constraint trigger %s after the table budgets:\n%s", trigger, body)
		}
		function := regexp.MustCompile(`(?s)CREATE FUNCTION public\."within_budget"\(\) RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS \$stego\$(.*?)\$stego\$;`).FindStringSubmatch(body)
		if function == nil {
			t.Fatalf("the migration has no function within_budget:\n%s", body)
		}
		source := function[1]
		parent := strings.Index(source, `IF TG_TABLE_NAME = 'budgets' THEN`)
		unchanged := strings.Index(source, `IF NEW."limit" IS NULL OR NEW."limit" IS NOT DISTINCT FROM OLD."limit" THEN`)
		sum := strings.Index(source, `IF (SELECT COALESCE(sum(c."amount"), 0) FROM public."allocations" c WHERE c."tenant_id" = NEW."tenant_id" AND c."budget_id" = NEW.id) > NEW."limit" THEN`)
		raise := strings.Index(source, `RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = 'within_budget', TABLE = 'budgets', COLUMN = 'limit'`)
		child := strings.Index(source, `IF NEW."budget_id" IS NULL THEN`)
		if parent < 0 || unchanged < 0 || sum < 0 || raise < 0 || child < 0 || !(parent < unchanged && unchanged < sum && sum < raise && raise < child) {
			t.Errorf("the function does not compare the new limit of a budget with the sum of its allocations before the branch of an allocation:\n%s", source)
		}
		manifest := generated(t, files, "bookings/schema_manifest.go")
		start := strings.Index(manifest, `Name: "budgets", Entity: true,`)
		end := strings.Index(manifest[start+1:], "{Schema: ")
		if start < 0 || end < 0 {
			t.Fatalf("the schema manifest has no table budgets followed by another:\n%s", manifest)
		}
		budgets := manifest[start : start+1+end]
		if !strings.Contains(budgets, "Triggers: []manifest.Trigger{") || !strings.Contains(budgets, `{Name: "within_budget", Timing: "AFTER", Row: true, Events: []string{"UPDATE"},`) ||
			!strings.Contains(budgets, `Function: manifest.Function{Name: "public.within_budget", Language: "plpgsql", Source: `+strconv.Quote(source)) {
			t.Errorf("the schema manifest does not name the trigger of the budgets with the exact function:\n%s", budgets)
		}
	})

	t.Run("ST-SUP-RC01-OC20-T02 A declared invariant that the store cannot hold is refused, naming the invariant", func(t *testing.T) {
		shared := invariantEntities()
		shared[2].Tenant = "shared"
		bothShared := invariantEntities()
		bothShared[2].Tenant, bothShared[3].Tenant = "shared", "shared"
		self := invariantEntities()
		self[3].Fields = append(self[3].Fields, types.Field{Name: "cap", Type: types.FieldTypeInt64}, types.Field{Name: "parent_id", Type: types.FieldTypeRef, To: "Allocation"})
		for _, c := range []struct {
			name      string
			entities  []types.Entity
			invariant types.DeclaredInvariant
			says      string
		}{
			// Security review of PR #75, M2.
			{"a shared parent", shared, types.DeclaredInvariant{Name: "within_budget", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
				"the parent Budget is shared and Allocation is owned by the tenant"},
			{"a shared parent of a shared child", bothShared, types.DeclaredInvariant{Name: "within_budget", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
				"the parent Budget is shared and Allocation is shared"},
			{"the entity itself as the parent", self, types.DeclaredInvariant{Name: "within_cap", Kind: "sum_limit", On: "Allocation.amount", Parent: "parent_id.cap"},
				"the parent parent_id is the entity Allocation itself"},
			// Security review of PR #75, I2.
			{"a sum_limit named as a column of its entity", nil, types.DeclaredInvariant{Name: "amount", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
				"its name is the name of the column amount of the table allocations"},
			{"a sum_limit named as a column of its parent", nil, types.DeclaredInvariant{Name: "name", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"},
				"its name is the name of the column name of the table budgets"},
			{"a unique named as the foreign key of its entity", nil, types.DeclaredInvariant{Name: "bookings_room_id_fkey", Kind: "unique", On: "Booking", By: []string{"room_id"}},
				"its name is the name of the foreign key bookings_room_id_fkey of the table bookings"},
			// Security review of PR #75, L2.
			{"a where with -0", nil, types.DeclaredInvariant{Name: "one_name", Kind: "unique", On: "Room", By: []string{"name"}, Where: "floor = -0"},
				`the condition "floor = -0" is not of the form field = value`},
			{"a where with a leading zero", nil, types.DeclaredInvariant{Name: "one_name", Kind: "unique", On: "Room", By: []string{"name"}, Where: "floor <> 007"},
				`the condition "floor <> 007" is not of the form field = value`},
			// Security review of PR #75, L3.
			{"an optional field in by", nil, types.DeclaredInvariant{Name: "one_per_floor", Kind: "unique", On: "Room", By: []string{"floor"}},
				"by names the field Room.floor, which may hold no value"},
			// A no_overlap compares a required key and a range of two required time fields (ST-SUP-RC01-OC18).
			{"a no_overlap with an optional field in by", overlapRoomFloor(), types.DeclaredInvariant{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"floor"}, Range: "starts_at, ends_at"},
				"by names the field Booking.floor, which may hold no value"},
			{"a no_overlap with a bound that is no time field", overlapEntities(), types.DeclaredInvariant{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"room_id"}, Range: "starts_at, status"},
				"the range names Booking.status, and a bound of the range is a required timestamp field"},
			{"a no_overlap with an optional bound", overlapOpenEnd(), types.DeclaredInvariant{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"room_id"}, Range: "starts_at, ends_at"},
				"the range names Booking.ends_at, and a bound of the range is a required timestamp field"},
			{"a no_overlap with one bound twice", overlapEntities(), types.DeclaredInvariant{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"room_id"}, Range: "starts_at, starts_at"},
				`the range "starts_at, starts_at" names one field twice`},
		} {
			ctx := invariantService("bookings", "bookingtenancy")
			if c.entities != nil {
				ctx.Entities = c.entities
			}
			ctx.Invariants = []types.DeclaredInvariant{c.invariant}
			files, wiring, err := new(postgresadapter.Generator).Generate(ctx)
			if err == nil || files != nil || wiring != nil {
				t.Errorf("%s: the generation gave %d files and %v, want a refusal and no file", c.name, len(files), err)
				continue
			}
			for _, part := range []string{"declared invariant " + c.invariant.Name + ":", c.says} {
				if !strings.Contains(err.Error(), part) {
					t.Errorf("%s: the refusal %q does not say %s", c.name, err, part)
				}
			}
		}
	})

	t.Run("ST-SUP-RC01-OC20-T01 An invariant kind with no emission is refused with the invariant and its slot named", func(t *testing.T) {
		for _, kind := range []string{"max_count"} {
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
	// The service of the unique and sum_limit invariants, and the service of the no_overlap of ST-SUP-RC01-OC18, each
	// with its tenancy and the grants of its runtime role.
	for _, service := range []struct {
		ctx    gen.Context
		access string
	}{{invariantService("bookings", "bookingtenancy"), "check/access.json"}, {overlapService("overlaps", "overlaptenancy"), "check/overlap_access.json"}} {
		ctx := service.ctx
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
		write([]gen.File{{Path: service.access, Content: access}})
	}
	write([]gen.File{{Path: "check/invariants_test.go", Content: invariantsTests}})
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	goMod := "module " + tablesModule + "\n\ngo 1.26.12\n\nrequire (\n github.com/google/uuid v1.6.0\n github.com/jackc/pgx/v5 v5.11.0\n github.com/910-software-solutions/stego/registry/runtime v0.219.0\n)\n\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir + "\n"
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
	// ST-SUP-RC01-OC18-T02 runs on PostgreSQL 16, the oldest version that the provisioning lifecycle takes, from the
	// servers of the version tests.
	run.Dir, run.Env = project, localtest.GoEnv(append(localtest.PostgresEnv(t), localtest.PostgresVersionsEnv(t)...)...)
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
	t.Run("ST-SUP-RC01-OC17-T03 The predicate of a unique invariant in the schema manifest is the text that PostgreSQL gives for its index", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC17-T03")
	})
	t.Run("ST-SUP-RC01-OC19-T06 A change of the parent that lowers its limit under the sum is refused, also while a child insert holds the parent", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC19-T06")
	})
	t.Run("ST-SUP-RC01-OC19-T07 A sum_limit refuses a write outside READ COMMITTED with a serialization failure", func(t *testing.T) {
		onPostgres(t, "ST-SUP-RC01-OC19-T07")
	})
	t.Run("ST-SUP-RC01-OC18-T02 A no_overlap invariant refuses an overlapping range for one key", func(t *testing.T) {
		passedIn(t, passed, log, "TestNoOverlap", "ST-SUP-RC01-OC18-T02")
	})
}
