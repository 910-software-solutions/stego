package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of a declared invariant from the declaration to the database, each with the ID of the test record it
// proves.
const (
	invariantApplied = "ST-STD-TXN-R17-T03 stego apply writes the index and the triggers of the declared invariants, and the schema manifest and the commands name them"
	invariantUnique  = "ST-SUP-RC01-OC17-T05 A built service refuses a second row in the scope of a declared unique invariant only while its condition holds, and names its field"
	invariantSum     = "ST-SUP-RC01-OC19-T09 A built service refuses a child row that takes the sum over the limit of its parent, and names the field"
)

// invariantService is a service with the declared invariants one_active_per_room, one active Booking of a Room, and
// within_budget, the Allocations of a Budget up to its limit. The name and the base path are those of ST-DECL-TD02,
// which the checks of a generated service call.
const invariantService = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
tenancy: {kind: pooled, key: tenant_id, provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
audit: {level: change}
entities:
  - name: Room
    resource_type: room
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new room has no resource to decide on before it exists}
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
  - name: Booking
    resource_type: booking
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new booking is decided on edit of its room}
    references:
      room_id: {relation: room, permission: edit}
    fields:
      - {name: room_id, type: ref, to: Room}
      - {name: status, type: enum, values: [active, cancelled]}
  - name: Budget
    resource_type: budget
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new budget has no resource to decide on before it exists}
    fields:
      - {name: limit, type: int64}
  - name: Allocation
    resource_type: allocation
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new allocation is decided on edit of its budget}
    references:
      budget_id: {relation: budget, permission: edit}
    fields:
      - {name: budget_id, type: ref, to: Budget}
      - {name: amount, type: int64}
invariants:
  - {name: one_active_per_room, kind: unique, on: Booking, by: [room_id], where: status = 'active'}
  - {name: within_budget, kind: sum_limit, on: Allocation.amount, parent: Budget.limit}
collections:
  rooms: {entity: Room, operations: [create, read, list]}
  bookings: {entity: Booking, operations: [create, read, list]}
  budgets: {entity: Budget, operations: [create, read, list]}
  allocations: {entity: Allocation, operations: [create, read, list]}
overrides:
  postgres-adapter: {schema_generation: tables-v1}
`

const invariantSchema = `definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition room {
	relation owner: user
	permission view = owner
	permission edit = owner
}

definition booking {
	relation room: room
	permission view = room->view
}

definition budget {
	relation owner: user
	permission view = owner
	permission edit = owner
}

definition allocation {
	relation budget: budget
	permission view = budget->view
}
`

// TestDeclaredInvariant takes a declaration with two invariants through stego validate, plan and apply as a service
// author does, reads the generated database code, and then runs the built service against PostgreSQL and SpiceDB. A
// missing server fails the test: a missing result is not a pass.
func TestDeclaredInvariant(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := &fillProject{dir: serviceFolder(t), keys: testFillKeys(t)}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	p.write(t, "service.yaml", invariantService)
	p.write(t, "authz/schema.zed", invariantSchema)
	p.must(t, "no-key", "validate")
	p.must(t, "no-key", "plan")
	p.must(t, "no-key", "apply")
	t.Run(invariantApplied, func(t *testing.T) {
		contains := func(name string, texts ...string) {
			t.Helper()
			data := string(p.read(t, name))
			for _, text := range texts {
				if !strings.Contains(data, text) {
					t.Errorf("%s does not hold %q", name, text)
				}
			}
		}
		contains("out/internal/storage/migrations/001_initial.sql",
			`CREATE UNIQUE INDEX "one_active_per_room" ON public."bookings"`, `WHERE "status" = 'active'`,
			`CREATE FUNCTION public."within_budget"()`,
			`CREATE CONSTRAINT TRIGGER "within_budget" AFTER INSERT OR UPDATE ON public."allocations"`,
			`CREATE CONSTRAINT TRIGGER "within_budget" AFTER UPDATE ON public."budgets"`)
		contains("out/internal/storage/schema_manifest.go", `"one_active_per_room"`, `"within_budget"`)
		named := false
		_ = filepath.WalkDir(filepath.Join(p.dir, "out"), func(path string, entry os.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && !strings.Contains(filepath.ToSlash(path), "/internal/storage/") {
				data, _ := os.ReadFile(path)
				named = named || strings.Contains(string(data), "one_active_per_room") && strings.Contains(string(data), "within_budget")
			}
			return nil
		})
		if !named {
			t.Error("no code outside the storage maps the errors of the invariants to their fields")
		}
		if again := p.must(t, "no-key", "plan"); !strings.Contains(again, "No changes.") {
			t.Errorf("a plan after apply is not empty:\n%s", again)
		}
		// The base check reads in the schema manifest that the database of this release holds both.
		git(t, p.dir, "init", "-q")
		git(t, p.dir, "add", "-A")
		git(t, p.dir, "commit", "-q", "-m", "a release with both invariants")
		if checked := p.must(t, "no-key", "compat", "--base", "HEAD"); !strings.Contains(checked, "No fault") {
			t.Errorf("the base check does not find the invariants of the release:\n%s", checked)
		}
	})
	output, runErr := runServiceCheck(t, p.dir, "TestDeclaredInvariant", "fingerprint_test.go", "child_entity_test.go", "declared_invariant_test.go")
	for _, name := range []string{invariantUnique, invariantSum} {
		t.Run(name, func(t *testing.T) { checkPassed(t, output, runErr, "TestDeclaredInvariant", name) })
	}
}

// TestInvariantLeftOut takes a service from a release that declared a unique invariant and left it out of the database,
// as the archetypes from rest-crud 3.306.0 did, to the unique index, as its author does on the word of the base check.
func TestInvariantLeftOut(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC14-R03-T06 A unique invariant that the release of the base left out of the database is refused with its unique change named, and that change builds the index in two releases", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		const invariant = "invariants:\n  - {name: unique_title, kind: unique, on: Note, by: [title]}\n"
		commit := func(message string) {
			git(t, s.service, "add", "-A")
			git(t, s.service, "commit", "-q", "-m", message)
		}
		// The release of the base: its record names the declaration with the invariant, and its generated files, with
		// their digests in the record, are those of the declaration without it.
		without := map[string]string{}
		listed := s.record(t)["last_applied"].(map[string]any)["files"].(map[string]any)
		for name := range listed {
			without[name] = s.read(t, "out/"+name)
		}
		if err := os.RemoveAll(filepath.Join(s.service, ".git")); err != nil {
			t.Fatal(err)
		}
		s.write(t, "service.yaml", smallServiceDeclaration+invariant)
		s.must(t, "apply")
		git(t, s.service, "init", "-q")
		record := s.read(t, ".stego/state.yaml")
		for name, digest := range s.record(t)["last_applied"].(map[string]any)["files"].(map[string]any) {
			s.write(t, "out/"+name, without[name])
			record = strings.Replace(record, name+": "+digest.(string), name+": "+listed[name].(string), 1)
		}
		s.write(t, ".stego/state.yaml", sealRecord(record))
		commit("a release that left the invariant out")

		result, code := s.compatJSON(t)
		if code != 1 || len(result.Faults) != 1 {
			t.Fatalf("compat gave exit %d and the faults %+v, want exit 1 and one fault", code, result.Faults)
		}
		fault := result.Faults[0]
		if fault.Field != "unique_title" || !strings.Contains(fault.Message, "left it out of the database") || !strings.Contains(fault.Message, "find and correct them first") {
			t.Fatalf("the fault does not tell what the database holds: %+v", fault)
		}
		if len(fault.Declare) != 1 || fault.Declare[0].Kind != "unique" || fault.Declare[0].Field != "unique_title" || fault.Declare[0].Phase != "expand" {
			t.Fatalf("the fault does not name the unique change: %+v", fault.Declare)
		}
		if stdout, stderr, err := s.stego(t, "plan", "--base", "HEAD"); err == nil {
			t.Fatalf("plan accepts a changed 001_initial:\n%s%s", stdout, stderr)
		}

		before := s.read(t, "out/internal/storage/migrations/001_initial.sql")
		s.write(t, "service.yaml", smallServiceDeclaration+titleUnique)
		s.must(t, "plan", "--base", "HEAD")
		s.must(t, "apply")
		if s.read(t, "out/internal/storage/migrations/001_initial.sql") != before {
			t.Error("the expand release changes 001_initial")
		}
		if strings.Contains(s.read(t, "out/internal/storage/schema_manifest.go"), `"unique_title"`) {
			t.Error("the schema manifest names the index before its contract step")
		}
		commit("expand")
		s.write(t, "service.yaml", smallServiceDeclaration+titleUnique+"  - {change: note-title-unique, phase: contract}\n")
		s.must(t, "plan", "--base", "HEAD")
		s.must(t, "apply")
		index := s.read(t, "out/internal/storage/migrations/step_0002_note-title-unique_contract_index_01.sql")
		if !strings.Contains(index, `CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS "unique_title"`) || !strings.Contains(s.read(t, "out/internal/storage/schema_manifest.go"), `"unique_title"`) {
			t.Errorf("the contract release does not build the index of the invariant:\n%s", index)
		}
	})
}
