package compiler

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/parser"
)

// setupValidateProject creates a temporary project with a valid service.yaml
// and registry. It returns the project dir, registry dir, and a ready-to-use
// ReconcilerInput. Callers can modify the project or registry before calling
// Validate.
func setupValidateProject(t *testing.T) (string, string, ReconcilerInput) {
	t.Helper()
	projectDir := t.TempDir()
	registryDir := t.TempDir()

	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
`
	writeFile(t, filepath.Join(projectDir, "service.yaml"), serviceYAML)

	// Archetype.
	archDir := filepath.Join(registryDir, "archetypes", "test-arch")
	mkdirAll(t, archDir)
	writeFile(t, filepath.Join(archDir, "archetype.yaml"), `kind: archetype
runtime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}
name: test-arch
language: go
version: 1.0.0
components:
  - stub-api
  - stub-store
conventions:
  layout: flat
  error_handling: problem-details-rfc
  logging: structured-json
  test_pattern: table-driven
bindings:
  storage-adapter: stub-store
`)

	// Components.
	for _, comp := range []struct {
		name, yaml string
		slotProtos []string // proto file names to create under slots/
	}{
		{
			name: "stub-api",
			yaml: `kind: component
environment: []
architecture:
  layer: handler
  flow: Serves the test.
  serves: [collection operations]
  ports:
    storage-adapter: outbound
    http-server: inbound
name: stub-api
version: 1.0.0
stage: ga
output_namespace: internal/api
requires:
  - storage-adapter
provides:
  - http-server
slots:
  - name: before_create
    phase: before_store
    operations: [create]
    proto: stego.components.rest_api.slots.BeforeCreate
    default: passthrough
`,
			slotProtos: []string{"before_create.proto"},
		},
		{
			name: "stub-store",
			yaml: `kind: component
environment: []
architecture:
  layer: repository
  flow: Serves the test.
  store: TestStore
  ports:
    storage-adapter: inbound
name: stub-store
version: 1.0.0
stage: ga
output_namespace: internal/storage
requires: []
provides:
  - storage-adapter
slots: []
`,
		},
	} {
		compDir := filepath.Join(registryDir, "components", comp.name)
		mkdirAll(t, compDir)
		writeFile(t, filepath.Join(compDir, "component.yaml"), comp.yaml)
		if len(comp.slotProtos) > 0 {
			slotsDir := filepath.Join(compDir, "slots")
			mkdirAll(t, slotsDir)
			for _, proto := range comp.slotProtos {
				writeFile(t, filepath.Join(slotsDir, proto), `syntax = "proto3";
package stego.components.rest_api.slots;

service BeforeCreate {
  rpc Evaluate(BeforeCreateRequest) returns (SlotResult);
}

message BeforeCreateRequest {
  string input = 1;
}

message SlotResult {
  bool ok = 1;
}
`)
			}
		}
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	return projectDir, registryDir, input
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mkdirAll(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0o755); err != nil {
		t.Fatal(err)
	}
}

func TestValidate_AllValid(t *testing.T) {
	_, _, input := setupValidateProject(t)

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if result.HasErrors() {
		t.Fatalf("expected no errors, got %d:\n%s", len(result.Errors), FormatValidation(result))
	}
}

func TestValidate_MissingArchetype(t *testing.T) {
	t.Run("ST-DECL-INV01-T A declaration without exactly one archetype is refused", func(t *testing.T) {
		const body = `kind: service
name: test-service
%slanguage: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`
		cases := []struct {
			name, archetype string
			refused         bool
			want            []string
		}{
			{"no archetype", "", true, []string{"archetype"}},
			{"two archetypes", "archetype: [test-arch, other-arch]\n", true, []string{"archetype", "test-arch", "other-arch"}},
			{"unknown archetype", "archetype: nonexistent-arch\n", true, []string{"archetype", "nonexistent-arch"}},
			{"one archetype", "archetype: test-arch\n", false, nil},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				projectDir, registryDir, _ := setupValidateProject(t)
				writeFile(t, filepath.Join(projectDir, "service.yaml"), fmt.Sprintf(body, c.archetype))
				input := ReconcilerInput{
					ReadFill:    readTestFill,
					ProjectDir:  projectDir,
					RegistryDir: registryDir,
					Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
					GoVersion:   "1.22",
					ModuleName:  "github.com/test/svc",
				}
				result, err := Validate(input)
				if !c.refused {
					if err != nil || result.HasErrors() {
						t.Fatalf("one archetype refused: %v\n%s", err, FormatValidation(result))
					}
					return
				}
				if err != nil {
					// A document that cannot be read is refused with a reading fault, which must name the field.
					for _, w := range c.want {
						if !strings.Contains(err.Error(), w) {
							t.Fatalf("refusal %q does not name %q", err, w)
						}
					}
					return
				}
				if len(result.Errors) == 1 && result.Errors[0].Rule == "one-document" {
					// A document that cannot be read is refused with its one reading fault, which must name the field.
					for _, w := range c.want {
						if !strings.Contains(result.Errors[0].Message, w) {
							t.Fatalf("reading fault %q does not name %q", result.Errors[0].Message, w)
						}
					}
					return
				}
				for _, w := range c.want[1:] {
					assertHasError(t, result, c.want[0], w)
				}
				if len(c.want) == 1 {
					assertHasError(t, result, c.want[0], "")
				}
			})
		}
	})
}

func TestValidate_MissingComponent(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Modify archetype to reference a non-existent component.
	archPath := filepath.Join(registryDir, "archetypes", "test-arch", "archetype.yaml")
	writeFile(t, archPath, `kind: archetype
runtime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}
name: test-arch
language: go
version: 1.0.0
components:
  - stub-api
  - stub-store
  - nonexistent-component
conventions:
  layout: flat
  error_handling: problem-details-rfc
  logging: structured-json
  test_pattern: table-driven
bindings:
  storage-adapter: stub-store
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "component", "nonexistent-component")
}

func TestValidate_InvalidFieldType(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: foobar }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "foobar")
}

func TestValidate_RefFieldMissingTo(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: owner, type: ref }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "no 'to' attribute")
}

func TestValidate_RefFieldBadTarget(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: owner, type: ref, to: NonexistentEntity }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "NonexistentEntity")
}

func TestValidate_EnumFieldNoValues(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: status, type: enum }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "no values")
}

func TestValidate_UnresolvedPort(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Modify stub-api to require a port that nothing provides.
	compPath := filepath.Join(registryDir, "components", "stub-api", "component.yaml")
	writeFile(t, compPath, `kind: component
environment: []
architecture:
  layer: handler
  flow: Serves the test.
  serves: [collection operations]
  ports:
    storage-adapter: outbound
    magical-port: outbound
    http-server: inbound
name: stub-api
version: 1.0.0
stage: ga
output_namespace: internal/api
requires:
  - storage-adapter
  - magical-port
provides:
  - http-server
slots: []
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "port", "magical-port")
}

func TestValidate_MissingFill(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - nonexistent-fill
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "fill", "nonexistent-fill")
}

func TestValidate_FillExists(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - my-policy
`)

	// Create the fill directory and fill.yaml.
	fillDir := filepath.Join(projectDir, "fills", "my-policy")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: rest-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No fill-related errors.
	for _, e := range result.Errors {
		if e.Category == "fill" {
			t.Errorf("unexpected fill error: %s", e.Message)
		}
	}
}

func TestValidate_FillBadCollection(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - my-policy
`)

	// Create the fill directory and fill.yaml with a bad collection reference.
	fillDir := filepath.Join(projectDir, "fills", "my-policy")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: rest-api.before_create
collection: nonexistent-collection
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "fill", "nonexistent-collection")
}

func TestValidate_CollectionBadEntity(t *testing.T) {
	t.Run("ST-DECL-INV09-T A collection that names an undeclared entity is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  things:
    entity: NonexistentEntity
    operations: [create]
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "collection", "NonexistentEntity")
	})
}

func TestValidate_CollectionBadScopeEntity(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
    scope: { org_id: NonexistentParent }
  orgs:
    entity: Org
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "NonexistentParent")
}

func TestValidate_InvalidOperation(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, explode]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "operation", "explode")
}

func TestValidate_UnknownSlot(t *testing.T) {
	t.Run("ST-GEN-INV31-T A binding to a slot that no active component or bound mixin declares is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: nonexistent_slot
    collection: widgets
    gate:
      - my-policy
`)

		// Create fill so that fill validation passes.
		fillDir := filepath.Join(projectDir, "fills", "my-policy")
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: stub-api.nonexistent_slot
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "slot", "nonexistent_slot")
	})
}

func TestValidate_SlotCollectionNotDefined(t *testing.T) {
	t.Run("ST-DECL-INV35-T A binding to a collection the declaration does not declare is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Gadget
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: before_create
    collection: gadgets
    gate:
      - my-policy
`)

		fillDir := filepath.Join(projectDir, "fills", "my-policy")
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: stub-api.before_create
collection: gadgets
qualified_by: tester
qualified_at: 2026-04-01
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "slot", "gadgets")
	})
}

func TestValidate_MultipleErrors(t *testing.T) {
	t.Run("ST-DECL-UC03-R02-T01 A refusal reports every fault at once", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: foobar }
      - { name: status, type: enum }
collections:
  things:
    entity: NonexistentEntity
    operations: [create, explode]
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		if !result.HasErrors() {
			t.Fatal("expected errors")
		}
		// Should have at least: invalid type, enum no values, bad entity ref, bad operation.
		if len(result.Errors) < 4 {
			t.Errorf("expected at least 4 errors, got %d:\n%s", len(result.Errors), FormatValidation(result))
		}
		assertHasError(t, result, "field-type", "foobar")
		assertHasError(t, result, "field-type", "no values")
		assertHasError(t, result, "collection", "NonexistentEntity")
		assertHasError(t, result, "operation", "explode")
	})
}

func TestFormatValidation_NoErrors(t *testing.T) {
	r := &ValidationResult{}
	got := FormatValidation(r)
	if !strings.Contains(got, "Validation passed") {
		t.Errorf("expected 'Validation passed' message, got: %s", got)
	}
}

func TestFormatValidation_WithErrors(t *testing.T) {
	r := &ValidationResult{
		Errors: []ValidationError{
			{Category: "field-type", Message: "bad type"},
			{Category: "port", Message: "unresolved"},
		},
	}
	got := FormatValidation(r)
	if !strings.Contains(got, "2 error(s)") {
		t.Errorf("expected '2 error(s)' in output, got: %s", got)
	}
	if !strings.Contains(got, "[field-type]") {
		t.Errorf("expected '[field-type]' category in output, got: %s", got)
	}
	if !strings.Contains(got, "[port]") {
		t.Errorf("expected '[port]' category in output, got: %s", got)
	}
}

func TestValidate_ConstraintTypeApplicability(t *testing.T) {
	t.Run("ST-DECL-INV07-T A field's constraints must suit its type", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		// min_length on int32, max on string, pattern on bool, values on string, to on string.
		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: count, type: int32, min_length: 5 }
      - { name: label, type: string, max: 100 }
      - { name: flag, type: bool, pattern: "^true$" }
      - { name: tag, type: string, values: [a, b] }
      - { name: ref_field, type: string, to: Widget }
      - { name: amount, type: float, min_length: 1 }
      - { name: score, type: double, max_length: 10 }
      - { name: note, type: string, client_set: true }
      - { name: created_at, type: timestamp, client_set: true }
      - { name: updated_at, type: timestamp, client_set: true }
      - { name: summed_at, type: timestamp, computed: true, filled_by: agg, client_set: true }
      - { name: due_at, type: timestamp, client_set: true }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}

		// min_length on int32
		assertHasError(t, result, "field-type", "constraint 'min_length' is only valid for string fields, not \"int32\"")
		// max on string
		assertHasError(t, result, "field-type", "constraint 'max' is only valid for numeric fields")
		// pattern on bool
		assertHasError(t, result, "field-type", "constraint 'pattern' is only valid for string fields, not \"bool\"")
		// values on string (not enum)
		assertHasError(t, result, "field-type", "constraint 'values' is only valid for enum fields, not \"string\"")
		// to on string (not ref)
		assertHasError(t, result, "field-type", "attribute 'to' is only valid for ref fields, not \"string\"")
		// min_length on float
		assertHasError(t, result, "field-type", "constraint 'min_length' is only valid for string fields, not \"float\"")
		// max_length on double
		assertHasError(t, result, "field-type", "constraint 'max_length' is only valid for string fields, not \"double\"")
		// client_set suits only a timestamp that the server does not own (ST-DECL-Q16).
		assertHasError(t, result, "field-type", "field \"note\" has 'client_set: true', but client_set is only valid for timestamp fields, not \"string\"")
		assertHasError(t, result, "field-type", "field \"created_at\" has 'client_set: true', but created_at is the time that the server sets")
		assertHasError(t, result, "field-type", "field \"updated_at\" has 'client_set: true', but updated_at is the time that the server sets")
		assertHasError(t, result, "field-type", "field \"summed_at\" has 'client_set: true', but a computed field is filled by its fill")
		for _, e := range result.Errors {
			if strings.Contains(e.Message, `"due_at"`) {
				t.Errorf("the client-set timestamp due_at is refused: %s", e.Message)
			}
		}
	})
}

func TestValidate_ConstraintTypeApplicability_ValidCombinations(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// All constraints applied to their correct types — should produce no errors.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string, min_length: 1, max_length: 255, pattern: "^[a-z]" }
      - { name: count, type: int32, min: 0, max: 100 }
      - { name: score, type: double, min: 0.0, max: 1.0 }
      - { name: role, type: enum, values: [admin, member] }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
  orgs:
    entity: Org
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if result.HasErrors() {
		t.Fatalf("expected no errors for valid constraint combinations, got:\n%s", FormatValidation(result))
	}
}

func TestValidate_ComputedWithoutFilledBy(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: status, type: jsonb, computed: true }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has 'computed: true' but no 'filled_by' attribute")
}

func TestValidate_FilledByWithoutComputed(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: status, type: jsonb, filled_by: aggregator }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has 'filled_by: aggregator' but 'computed' is not set to true")
}

func TestValidate_ComputedAndFilledByTogether(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: status, type: jsonb, computed: true, filled_by: status-aggregator }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No computed/filled_by errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "computed") || strings.Contains(e.Message, "filled_by") {
			t.Errorf("unexpected computed/filled_by error: %s", e.Message)
		}
	}
}

func TestValidate_FillStatError(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - my-policy
`)

	// Create fills/my-policy as a file (not a directory), so that
	// os.Stat("fills/my-policy/fill.yaml") returns a non-IsNotExist error
	// (the parent path component is a file, not a directory).
	fillsDir := filepath.Join(projectDir, "fills")
	mkdirAll(t, fillsDir)
	writeFile(t, filepath.Join(fillsDir, "my-policy"), "not a directory")

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	// Should get an infrastructure error, not a validation result.
	if err == nil {
		t.Fatalf("expected infrastructure error for non-IsNotExist stat failure, got validation result:\n%s", FormatValidation(result))
	}
	if !strings.Contains(err.Error(), "my-policy") {
		t.Errorf("expected error to mention fill name, got: %v", err)
	}
}

func TestValidate_MixinAddedSlotIsValid(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Create a mixin with adds_slots.
	mixinDir := filepath.Join(registryDir, "mixins", "event-publisher")
	mkdirAll(t, filepath.Join(mixinDir, "slots"))
	writeFile(t, filepath.Join(mixinDir, "mixin.yaml"), `kind: mixin
name: event-publisher
version: 1.0.0
adds_components: []
adds_slots:
  - name: on_entity_changed
    phase: before_store
    operations: [create]
    proto: stego.mixins.event_publisher.slots.OnEntityChanged
    default: noop
overrides: none
`)
	writeFile(t, filepath.Join(mixinDir, "slots", "on_entity_changed.proto"), `syntax = "proto3";
package stego.mixins.event_publisher.slots;
service OnEntityChanged { rpc Evaluate(OnEntityChangedRequest) returns (SlotResult); }
message OnEntityChangedRequest { string input = 1; }
message SlotResult { bool ok = 1; }
`)

	// Create fill for the mixin slot.
	fillDir := filepath.Join(projectDir, "fills", "my-notifier")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-notifier
implements: event-publisher.on_entity_changed
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	// Service uses the mixin and binds to its slot.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
mixins:
  - event-publisher
slots:
  - slot: on_entity_changed
    collection: widgets
    fan-out:
      - my-notifier
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &slotConsumingStub{slots: []string{"on_entity_changed"}}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// The mixin-added slot should be recognized — no slot errors.
	for _, e := range result.Errors {
		if e.Category == "slot" {
			t.Errorf("unexpected slot error: %s", e.Message)
		}
	}
}

func TestValidate_MixinAddedSlotNotAvailableWithoutMixin(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Create the mixin in the registry but do NOT declare it in the service.
	mixinDir := filepath.Join(registryDir, "mixins", "event-publisher")
	mkdirAll(t, filepath.Join(mixinDir, "slots"))
	writeFile(t, filepath.Join(mixinDir, "mixin.yaml"), `kind: mixin
name: event-publisher
version: 1.0.0
adds_components: []
adds_slots:
  - name: on_entity_changed
    phase: before_store
    operations: [create]
    proto: stego.mixins.event_publisher.slots.OnEntityChanged
    default: noop
overrides: none
`)
	writeFile(t, filepath.Join(mixinDir, "slots", "on_entity_changed.proto"), `syntax = "proto3";
package stego.mixins.event_publisher.slots;
service OnEntityChanged { rpc Evaluate(OnEntityChangedRequest) returns (SlotResult); }
message OnEntityChangedRequest { string input = 1; }
message SlotResult { bool ok = 1; }
`)

	fillDir := filepath.Join(projectDir, "fills", "my-notifier")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-notifier
implements: event-publisher.on_entity_changed
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	// Service does NOT use the mixin but tries to bind to its slot.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: on_entity_changed
    collection: widgets
    fan-out:
      - my-notifier
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// The mixin slot should NOT be available because the mixin is not declared.
	assertHasError(t, result, "slot", "on_entity_changed")
}

func TestValidate_UniqueCompositeReferencesNonexistentField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: email, type: string, unique_composite: [nonexistent_field] }
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "unique_composite references field \"nonexistent_field\"")
}

func TestValidate_UniqueCompositeValidReferences(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: email, type: string, unique_composite: [label] }
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No unique_composite errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "unique_composite") {
			t.Errorf("unexpected unique_composite error: %s", e.Message)
		}
	}
}

func TestValidate_CollectionScopeNonexistentField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  org-widgets:
    entity: Widget
    operations: [list]
    scope: { nonexistent_field: Org }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "scope field \"nonexistent_field\"")
}

func TestValidate_CollectionScopeValidField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  org-widgets:
    entity: Widget
    operations: [list]
    scope: { org_id: Org }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No scope-related errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "scope") {
			t.Errorf("unexpected scope error: %s", e.Message)
		}
	}
}

func TestValidate_CollectionUpsertKeyNonexistentField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: resource_type, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
    upsert_key: [resource_type, nonexistent_field]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "upsert_key field \"nonexistent_field\"")
	// resource_type should NOT cause an error since it exists.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "resource_type") {
			t.Errorf("unexpected error for valid upsert_key field resource_type: %s", e.Message)
		}
	}
}

func TestValidate_CollectionUpsertKeyValidFields(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
      - { name: adapter, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
    upsert_key: [resource_type, resource_id, adapter]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No upsert_key errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "upsert_key") {
			t.Errorf("unexpected upsert_key error: %s", e.Message)
		}
	}
}

func TestValidate_UpsertKeyComputedFieldRejected(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: status, type: string, computed: true, filled_by: status-aggregator }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
    upsert_key: [resource_type, status]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "upsert_key field \"status\" is computed")
	// resource_type is not computed and should NOT cause an error.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "resource_type") && strings.Contains(e.Message, "computed") {
			t.Errorf("unexpected computed error for non-computed field resource_type: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateEntityName(t *testing.T) {
	t.Run("ST-DECL-INV05-T A repeated entity name is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Widget
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "entity", "entity \"Widget\" is defined more than once")
	})
}

func TestValidate_DuplicateFieldName(t *testing.T) {
	t.Run("ST-DECL-INV06-T A repeated field name in one entity is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: label, type: int32 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "field-type", "entity \"Widget\" has duplicate field name \"label\"")
	})
}

func TestValidate_UpsertKeyWithoutUpsertOperation(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    upsert_key: [resource_type, resource_id]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "specifies upsert_key but does not include 'upsert'")
}

func TestValidate_UpsertKeyWithUpsertOperation(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert, list]
    upsert_key: [resource_type, resource_id]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No upsert_key/operation errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "upsert_key") {
			t.Errorf("unexpected upsert_key error: %s", e.Message)
		}
	}
}

func TestValidate_UpsertOperationWithoutUpsertKey(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "includes 'upsert' operation but does not specify upsert_key")
}

func TestValidate_ConcurrencyWithoutUpsertOperation(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    concurrency: optimistic
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "specifies concurrency")
}

func TestValidate_ConcurrencyWithUpsertOperation(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
      - { name: generation, type: int64 }
collections:
  widgets:
    entity: Widget
    operations: [upsert, list]
    upsert_key: [resource_type, resource_id]
    concurrency: optimistic
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No concurrency errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "concurrency") {
			t.Errorf("unexpected concurrency error: %s", e.Message)
		}
	}
}

func TestValidate_InvalidConcurrencyMode(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert, list]
    upsert_key: [resource_type, resource_id]
    concurrency: pessimistic
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "invalid concurrency mode \"pessimistic\"")
}

func TestValidate_CollectionScopeNonexistentEntity(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Scope value references an entity name that does not exist.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  org-widgets:
    entity: Widget
    operations: [create, read]
    scope: { org_id: Nonexistent }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "scope value \"Nonexistent\" which is not a defined entity")
}

func TestValidate_CollectionScopeValid(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Both Widget and Org are defined, scope references valid field and entity — no error expected.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  orgs:
    entity: Org
    operations: [create, read]
  org-widgets:
    entity: Widget
    operations: [create, read]
    scope: { org_id: Org }
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No scope-related errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "scope") {
			t.Errorf("unexpected scope error: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateCollectionName(t *testing.T) {
	t.Run("ST-DECL-INV08-T A repeated collection name is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		// Duplicate collection keys must fail before custom YAML decoding.
		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
  widgets:
    entity: Widget
    operations: [read]
  orgs:
    entity: Org
    operations: [create]
base_path: /api/v1
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		// The declaration cannot be read as one document, so the refusal is its one reading fault (ST-DECL-UC04-R06).
		result, err := Validate(input)
		if err != nil || len(result.Errors) != 1 || !strings.Contains(result.Errors[0].Message, `duplicate key "widgets"`) {
			t.Fatalf("got %v, %v, want one duplicate collection key fault", result, err)
		}
		if !strings.Contains(result.Errors[0].Message, "service.yaml:16:") || result.Errors[0].Line != 16 {
			t.Fatalf("fault must identify the duplicate declaration: %+v", result.Errors[0])
		}
	})
}

func TestValidate_DuplicateOperationInCollection(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "operation", "duplicate operation \"create\"")
	// "read" should NOT have a duplicate error.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate operation") && strings.Contains(e.Message, "read") {
			t.Errorf("unexpected duplicate operation error for read: %s", e.Message)
		}
	}
}

func TestValidate_ShortCircuitWithoutChain(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - my-policy
    short_circuit: true
`)

	fillDir := filepath.Join(projectDir, "fills", "my-policy")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "short_circuit: true but does not use a chain operator")
}

func TestValidate_ShortCircuitWithChain(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    chain:
      - my-policy
    short_circuit: true
`)

	fillDir := filepath.Join(projectDir, "fills", "my-policy")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No short_circuit errors expected — chain is present.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "short_circuit") {
			t.Errorf("unexpected short_circuit error: %s", e.Message)
		}
	}
}

func TestValidate_ShortCircuitWithFanOut(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    fan-out:
      - my-notifier
    short_circuit: true
`)

	fillDir := filepath.Join(projectDir, "fills", "my-notifier")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-notifier
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "short_circuit: true but does not use a chain operator")
}

func TestValidate_DuplicateSlotBinding(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
  - slot: before_create
    collection: widgets
    gate:
      - policy-b
`)

	for _, fill := range []string{"policy-a", "policy-b"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "duplicate slot binding: slot \"before_create\" for collection \"widgets\" with operator \"gate\"")
}

func TestValidate_DuplicateSlotBindingDifferentOperators(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Same slot and collection but different operators — should NOT be a duplicate.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
  - slot: before_create
    collection: widgets
    chain:
      - policy-b
`)

	for _, fill := range []string{"policy-a", "policy-b"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// Different operators on the same slot+entity — no duplicate error.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate slot binding") {
			t.Errorf("unexpected duplicate slot binding error: %s", e.Message)
		}
	}
}

func TestValidate_EmptyOperationsList(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: []
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "operation", "has no operations")
}

func TestValidate_DuplicateEnumValues(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: role, type: enum, values: [admin, admin, member] }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has duplicate enum value \"admin\"")
	// "member" should NOT have a duplicate error.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate enum value") && strings.Contains(e.Message, "member") {
			t.Errorf("unexpected duplicate enum value error for member: %s", e.Message)
		}
	}
}

func TestValidate_DistinctEnumValues(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: role, type: enum, values: [admin, member, viewer] }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No duplicate enum value errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate enum value") {
			t.Errorf("unexpected duplicate enum value error: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateUpsertKeyEntry(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
    upsert_key: [resource_type, resource_type]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "upsert_key contains duplicate field reference \"resource_type\"")
	// resource_id should NOT have a duplicate error.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate field reference") && strings.Contains(e.Message, "resource_id") {
			t.Errorf("unexpected duplicate error for resource_id: %s", e.Message)
		}
	}
}

func TestValidate_DistinctUpsertKeyEntries(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: resource_type, type: string }
      - { name: resource_id, type: string }
collections:
  widgets:
    entity: Widget
    operations: [upsert]
    upsert_key: [resource_type, resource_id]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No duplicate upsert_key errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate field reference") {
			t.Errorf("unexpected duplicate error: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateUniqueCompositeEntry(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: email, type: string, unique_composite: [label, label] }
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has duplicate entry \"label\" in unique_composite")
}

func TestValidate_DistinctUniqueCompositeEntries(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: email, type: string, unique_composite: [label, name] }
      - { name: label, type: string }
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No duplicate unique_composite errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate entry") && strings.Contains(e.Message, "unique_composite") {
			t.Errorf("unexpected duplicate unique_composite error: %s", e.Message)
		}
	}
}

func TestValidate_SlotBindingWithoutOperator(t *testing.T) {
	t.Run("ST-VO01-C01-T A slot binding needs exactly one operator", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		assertHasError(t, result, "slot", "has no operator")
	})
}

func TestValidate_SlotBindingWithOperatorPasses(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - my-policy
`)

	fillDir := filepath.Join(projectDir, "fills", "my-policy")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: my-policy
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "no operator") {
			t.Errorf("unexpected no-operator error: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateFillInGate(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - rbac-policy
      - rbac-policy
`)

	for _, fill := range []string{"rbac-policy"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "duplicate fill \"rbac-policy\" in gate operator list")
}

func TestValidate_DuplicateFillInChain(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    chain:
      - step-a
      - step-a
`)

	fillDir := filepath.Join(projectDir, "fills", "step-a")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: step-a
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "duplicate fill \"step-a\" in chain operator list")
}

func TestValidate_DuplicateFillInFanOut(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    fan-out:
      - notifier
      - notifier
`)

	fillDir := filepath.Join(projectDir, "fills", "notifier")
	mkdirAll(t, fillDir)
	writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: notifier
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "duplicate fill \"notifier\" in fan-out operator list")
}

func TestValidate_DistinctFillsInOperatorListPass(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
      - policy-b
`)

	for _, fill := range []string{"policy-a", "policy-b"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "duplicate fill") {
			t.Errorf("unexpected duplicate fill error: %s", e.Message)
		}
	}
}

func TestValidate_DuplicateMixinName(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Create a mixin.
	mixinDir := filepath.Join(registryDir, "mixins", "event-publisher")
	mkdirAll(t, filepath.Join(mixinDir, "slots"))
	writeFile(t, filepath.Join(mixinDir, "mixin.yaml"), `kind: mixin
name: event-publisher
version: 1.0.0
adds_components: []
adds_slots:
  - name: on_entity_changed
    phase: before_store
    operations: [create]
    proto: stego.mixins.event_publisher.slots.OnEntityChanged
    default: noop
overrides: none
`)
	writeFile(t, filepath.Join(mixinDir, "slots", "on_entity_changed.proto"), `syntax = "proto3";
package stego.mixins.event_publisher.slots;
service OnEntityChanged { rpc Evaluate(OnEntityChangedRequest) returns (SlotResult); }
message OnEntityChangedRequest { string input = 1; }
message SlotResult { bool ok = 1; }
`)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
mixins:
  - event-publisher
  - event-publisher
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "mixin", "mixin \"event-publisher\" appears more than once")
}

func TestValidate_DistinctMixinNamesPasses(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Create two distinct mixins.
	for _, mixinName := range []string{"event-publisher", "async-worker"} {
		mixinDir := filepath.Join(registryDir, "mixins", mixinName)
		mkdirAll(t, filepath.Join(mixinDir, "slots"))
		writeFile(t, filepath.Join(mixinDir, "mixin.yaml"), `kind: mixin
name: `+mixinName+`
version: 1.0.0
adds_components: []
adds_slots: []
overrides: none
`)
	}

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
mixins:
  - event-publisher
  - async-worker
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if e.Category == "mixin" {
			t.Errorf("unexpected mixin error: %s", e.Message)
		}
	}
}

func TestValidate_SlotBindingMultipleOperators_GateAndChain(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
    chain:
      - step-a
`)

	for _, fill := range []string{"policy-a", "step-a"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "has multiple operators (gate, chain)")
}

func TestValidate_SlotBindingMultipleOperators_GateAndFanOut(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
    fan-out:
      - notifier
`)

	for _, fill := range []string{"policy-a", "notifier"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "has multiple operators (gate, fan-out)")
}

func TestValidate_SlotBindingMultipleOperators_ChainAndFanOut(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    chain:
      - step-a
    fan-out:
      - notifier
`)

	for _, fill := range []string{"step-a", "notifier"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "has multiple operators (chain, fan-out)")
}

func TestValidate_SlotBindingMultipleOperators_AllThree(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
slots:
  - slot: before_create
    collection: widgets
    gate:
      - policy-a
    chain:
      - step-a
    fan-out:
      - notifier
`)

	for _, fill := range []string{"policy-a", "step-a", "notifier"} {
		fillDir := filepath.Join(projectDir, "fills", fill)
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: `+fill+`
implements: stub-api.before_create
collection: widgets
qualified_by: tester
qualified_at: 2026-04-01
`)
	}

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "slot", "has multiple operators (gate, chain, fan-out)")
}

func TestValidate_MinLengthGreaterThanMaxLength(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string, min_length: 10, max_length: 5 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has min_length (10) > max_length (5)")
}

func TestValidate_MinGreaterThanMax(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: count, type: int32, min: 100, max: 10 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has min (100) > max (10)")
}

func TestValidate_MinLengthEqualsMaxLength(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Equal bounds should be valid — it's an exact-length constraint.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: code, type: string, min_length: 5, max_length: 5 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "min_length") && strings.Contains(e.Message, "max_length") {
			t.Errorf("unexpected range constraint error for equal bounds: %s", e.Message)
		}
	}
}

func TestValidate_MinEqualsMax(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// Equal bounds should be valid.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: score, type: double, min: 0.5, max: 0.5 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "min") && strings.Contains(e.Message, "max") && strings.Contains(e.Message, "range is empty") {
			t.Errorf("unexpected range constraint error for equal bounds: %s", e.Message)
		}
	}
}

func TestValidate_ValidRangeConstraints(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	// min_length < max_length and min < max — should produce no range errors.
	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string, min_length: 1, max_length: 255 }
      - { name: count, type: int32, min: 0, max: 100 }
      - { name: score, type: double, min: 0.0, max: 1.0 }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "range is empty") {
			t.Errorf("unexpected range constraint error: %s", e.Message)
		}
	}
}

func TestValidate_InvalidPatternRegex(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string, pattern: "[" }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "field-type", "has invalid pattern constraint")
	assertHasError(t, result, "field-type", "regexp parse error")
}

func TestValidate_ValidPatternRegex(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string, pattern: "^[a-z0-9]" }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "pattern") && strings.Contains(e.Message, "regexp") {
			t.Errorf("unexpected pattern validation error for valid regex: %s", e.Message)
		}
	}
}

func TestValidate_LanguageMatchesArchetype(t *testing.T) {
	_, _, input := setupValidateProject(t)
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("unexpected infrastructure error: %v", err)
	}
	// Default setup has language: go matching archetype language: go.
	for _, e := range result.Errors {
		if e.Category == "language" {
			t.Errorf("unexpected language error: %s", e.Message)
		}
	}
}

func TestValidate_LanguageMismatchReturnsError(t *testing.T) {
	projectDir, _, input := setupValidateProject(t)
	// Change service language to something that doesn't match archetype.
	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: python
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
`
	writeFile(t, filepath.Join(projectDir, "service.yaml"), serviceYAML)

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("unexpected infrastructure error: %v", err)
	}
	assertHasError(t, result, "language", "does not match archetype language")
}

func TestValidate_UnsupportedLanguageReturnsError(t *testing.T) {
	projectDir, _, input := setupValidateProject(t)
	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: rust
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
`
	writeFile(t, filepath.Join(projectDir, "service.yaml"), serviceYAML)

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("unexpected infrastructure error: %v", err)
	}
	assertHasError(t, result, "language", "unsupported language")
}

// assertHasError checks that the result contains at least one error with the
// given category whose message contains the given substring.
func assertHasError(t *testing.T, result *ValidationResult, category, messageSubstring string) {
	t.Helper()
	for _, e := range result.Errors {
		if e.Category == category && strings.Contains(e.Message, messageSubstring) {
			return
		}
	}
	t.Errorf("expected error with category %q containing %q, got:\n%s",
		category, messageSubstring, FormatValidation(result))
}

func TestValidate_BasePathInvalid(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "service", "base_path")
}

func TestValidate_BasePathValid(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if result.HasErrors() {
		t.Fatalf("expected no errors with valid base_path, got:\n%s", FormatValidation(result))
	}
}

func TestValidate_PatchWithoutPatchable(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "includes 'patch' operation but does not specify patchable")
}

func TestValidate_PatchableWithoutPatch(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    patchable: [name]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "specifies patchable but does not include 'patch'")
}

func TestValidate_PatchableFieldNotOnEntity(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
    patchable: [nonexistent]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "patchable field \"nonexistent\" which is not a field on entity")
}

func TestValidate_PatchableComputedField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
      - { name: status, type: string, computed: true, filled_by: status-agg }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
    patchable: [status]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "patchable field \"status\" is computed")
}

func TestValidate_PatchableRefField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
    patchable: [org_id]
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "patchable field \"org_id\" is a ref type")
}

func TestValidate_PatchableDuplicateField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
    patchable: [name, name]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "patchable contains duplicate field reference \"name\"")
}

func TestValidate_PatchWithValidPatchable(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: name, type: string }
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read, patch]
    patchable: [name, label]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if result.HasErrors() {
		t.Fatalf("expected no errors with valid patch+patchable, got:\n%s", FormatValidation(result))
	}
}

func TestValidate_CORSOverrideDisabledAccepted(t *testing.T) {
	projectDir, registryDir, input := setupValidateProject(t)

	// Overwrite service.yaml with cors: disabled override.
	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }

  - name: Org
    fields:
      - { name: name, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]

overrides:
  cors: disabled
`
	if err := os.WriteFile(filepath.Join(projectDir, "service.yaml"), []byte(serviceYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	// Update archetype to have cors: enabled.
	archDir := filepath.Join(registryDir, "archetypes", "test-arch")
	archYAML := `kind: archetype
runtime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}
name: test-arch
language: go
version: 1.0.0
components:
  - stub-api
  - stub-store
conventions:
  layout: flat
  error_handling: problem-details-rfc
  logging: structured-json
  test_pattern: table-driven
  cors: enabled
bindings:
  storage-adapter: stub-store
`
	if err := os.WriteFile(filepath.Join(archDir, "archetype.yaml"), []byte(archYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if result.HasErrors() {
		t.Fatalf("expected no errors with cors: disabled override, got:\n%s", FormatValidation(result))
	}
}

func TestValidate_CORSOverrideInvalidValueRejected(t *testing.T) {
	projectDir, registryDir, input := setupValidateProject(t)

	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }

  - name: Org
    fields:
      - { name: name, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]

overrides:
  cors: maybe
`
	if err := os.WriteFile(filepath.Join(projectDir, "service.yaml"), []byte(serviceYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	archDir := filepath.Join(registryDir, "archetypes", "test-arch")
	archYAML := `kind: archetype
runtime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}
name: test-arch
language: go
version: 1.0.0
components:
  - stub-api
  - stub-store
conventions:
  layout: flat
  error_handling: problem-details-rfc
  logging: structured-json
  test_pattern: table-driven
  cors: enabled
bindings:
  storage-adapter: stub-store
`
	if err := os.WriteFile(filepath.Join(archDir, "archetype.yaml"), []byte(archYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	if !result.HasErrors() {
		t.Fatal("expected validation errors for invalid cors override value")
	}

	found := false
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "cors") && strings.Contains(e.Message, "maybe") {
			found = true
			break
		}
	}
	if !found {
		t.Errorf("expected error mentioning 'cors' and 'maybe', got:\n%s", FormatValidation(result))
	}
}

func TestValidate_CORSOverrideDoesNotAffectPortResolution(t *testing.T) {
	projectDir, registryDir, input := setupValidateProject(t)

	// cors: disabled should not be treated as a port binding override.
	serviceYAML := `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1

entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }

  - name: Org
    fields:
      - { name: name, type: string }

collections:
  widgets:
    entity: Widget
    operations: [create, read]
  orgs:
    entity: Org
    operations: [create, read]

overrides:
  cors: disabled
`
	if err := os.WriteFile(filepath.Join(projectDir, "service.yaml"), []byte(serviceYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	archDir := filepath.Join(registryDir, "archetypes", "test-arch")
	archYAML := `kind: archetype
runtime: {module: github.com/910-software-solutions/stego/registry/runtime, version: v0.1.0, sum: 'h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='}
go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}
name: test-arch
language: go
version: 1.0.0
components:
  - stub-api
  - stub-store
conventions:
  layout: flat
  error_handling: problem-details-rfc
  logging: structured-json
  test_pattern: table-driven
  cors: enabled
bindings:
  storage-adapter: stub-store
`
	if err := os.WriteFile(filepath.Join(archDir, "archetype.yaml"), []byte(archYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// Should not have any port resolution errors — cors should not be treated as
	// a port binding override that tries to find a component named "disabled".
	for _, e := range result.Errors {
		if e.Category == "port" {
			t.Errorf("unexpected port error (cors override should not affect port resolution): %s", e.Message)
		}
	}
}

func TestValidate_ImplicitValid(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: kind, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    implicit: { kind: "gadget" }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	// No implicit-related errors.
	for _, e := range result.Errors {
		if strings.Contains(e.Message, "implicit") {
			t.Errorf("unexpected implicit error: %s", e.Message)
		}
	}
}

func TestValidate_ImplicitKeyNotOnEntity(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    implicit: { nonexistent_field: "value" }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "implicit key \"nonexistent_field\" which is not a field on entity \"Widget\"")
}

func TestValidate_ImplicitOverlapsComputedField(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: status, type: string, computed: true, filled_by: status-agg }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    implicit: { status: "active" }
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "implicit key \"status\" is a computed field")
}

func TestValidate_ImplicitOverlapsScopeKey(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: org_id, type: ref, to: Org }
  - name: Org
    fields:
      - { name: name, type: string }
collections:
  org-widgets:
    entity: Widget
    operations: [list]
    scope: { org_id: Org }
    implicit: { org_id: "fixed-org" }
  orgs:
    entity: Org
    operations: [create, read]
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "implicit key \"org_id\" overlaps with scope key")
}

func TestValidate_ImplicitEmptyValue(t *testing.T) {
	projectDir, registryDir, _ := setupValidateProject(t)

	writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
      - { name: kind, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
    implicit: { kind: "" }
`)

	input := ReconcilerInput{
		ReadFill:    readTestFill,
		ProjectDir:  projectDir,
		RegistryDir: registryDir,
		Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
		GoVersion:   "1.22",
		ModuleName:  "github.com/test/svc",
	}
	result, err := Validate(input)
	if err != nil {
		t.Fatalf("Validate returned error: %v", err)
	}
	assertHasError(t, result, "collection", "implicit key \"kind\" with empty value")
}

func TestValidateLiveUnique(t *testing.T) {
	t.Run("ST-DECL-INV33-T A unique-when-live field without one complete unique key is refused", func(t *testing.T) {
		testValidateLiveUnique(t)
	})
}

// testValidateLiveUnique checks each declaration of ST-DECL-INV33-T: a unique-when-live field that is unique, or a
// member of a composite key whose members are each live, is accepted; one with no key, with both a unique mark and a
// composite key, with a member that is not live, outside its key, with members in another order, computed or in an
// upsert key is refused with its reason.
func testValidateLiveUnique(t *testing.T) {
	for _, tc := range []struct{ name, fields, key, failure string }{
		{"single", "      - {name: name, type: string, unique: true, unique_when_live: true}\n", "", ""},
		{"composite", "      - {name: name, type: string, unique_composite: [name, tenant], unique_when_live: true}\n      - {name: tenant, type: string, unique_composite: [name, tenant], unique_when_live: true}\n", "", ""},
		{"missing_key", "      - {name: name, type: string, unique_when_live: true}\n", "", "requires unique"},
		{"unique_and_composite", "      - {name: name, type: string, unique: true, unique_composite: [name, tenant], unique_when_live: true}\n      - {name: tenant, type: string, unique_composite: [name, tenant], unique_when_live: true}\n", "", "cannot combine unique and unique_composite"},
		{"missing_member", "      - {name: name, type: string, unique_composite: [name, tenant], unique_when_live: true}\n      - {name: tenant, type: string}\n", "", "same ordered composite"},
		{"missing_self", "      - {name: name, type: string, unique_composite: [tenant], unique_when_live: true}\n      - {name: tenant, type: string}\n", "", "requires this field"},
		{"wrong_order", "      - {name: name, type: string, unique_composite: [name, tenant], unique_when_live: true}\n      - {name: tenant, type: string, unique_composite: [tenant, name], unique_when_live: true}\n", "", "same ordered composite"},
		{"computed", "      - {name: name, type: string, computed: true, unique: true, unique_when_live: true}\n", "", "unique_when_live cannot apply to a computed field"},
		{"upsert", "      - {name: name, type: string, unique: true, unique_when_live: true}\n", "    upsert_key: [name]\n", "upsert_key cannot include"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			project, _, input := setupValidateProject(t)
			operations := "[create, read]"
			if tc.key != "" {
				operations = "[create, read, upsert]"
			}
			writeFile(t, filepath.Join(project, "service.yaml"), "kind: service\nname: test-service\narchetype: test-arch\nlanguage: go\nbase_path: /api/v1\nentities:\n  - name: Widget\n    fields:\n"+tc.fields+"collections:\n  widgets:\n    entity: Widget\n    operations: "+operations+"\n"+tc.key)
			result, err := Validate(input)
			if err != nil {
				t.Fatal(err)
			}
			if tc.failure != "" {
				assertHasError(t, result, "field-type", tc.failure)
			} else if len(result.Errors) != 0 {
				t.Fatal(result.Errors)
			}
		})
	}
}

func TestVersionedEntityRequiresStorageSupport(t *testing.T) {
	project, _, input := setupValidateProject(t)
	file := filepath.Join(project, "service.yaml")
	source, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, file, strings.Replace(string(source), "  - name: Widget\n", "  - name: Widget\n    versioned: true\n", 1))
	result, err := Validate(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, problem := range result.Errors {
		if strings.Contains(problem.Message, "versioned entity Widget requires postgres-adapter") {
			return
		}
	}
	t.Fatal("unsupported storage silently accepted resource revisions")
}

// slotConsumingStub declares slot consumption for tests.
type slotConsumingStub struct {
	stubGenerator
	slots []string
}

func (g *slotConsumingStub) ConsumedSlots() []string {
	return append([]string(nil), g.slots...)
}

// A slot binding no generator consumes must fail validation. Generated code
// would wire the operator but never call it, so the bound fills would be
// silent dead code.
func TestValidate_UnconsumedSlotIsRejected(t *testing.T) {
	t.Run("ST-GEN-INV30-T A binding to a slot no generator invokes is refused", func(t *testing.T) {
		projectDir, registryDir, _ := setupValidateProject(t)

		fillDir := filepath.Join(projectDir, "fills", "probe")
		mkdirAll(t, fillDir)
		writeFile(t, filepath.Join(fillDir, "fill.yaml"), `kind: fill
name: probe
implements: test-arch.resolve_field
collection: widgets
qualified_by: tester
qualified_at: 2026-09-25
`)

		writeFile(t, filepath.Join(projectDir, "service.yaml"), `kind: service
name: test-service
archetype: test-arch
language: go
base_path: /api/v1
entities:
  - name: Widget
    fields:
      - { name: label, type: string }
collections:
  widgets:
    entity: Widget
    operations: [create, read]
slots:
  - slot: resolve_field
    collection: widgets
    gate:
      - probe
`)

		// The archetype supplies a slot that no registered generator consumes.
		slotDir := filepath.Join(registryDir, "components", "slot-owner")
		mkdirAll(t, filepath.Join(slotDir, "slots"))
		writeFile(t, filepath.Join(slotDir, "component.yaml"), `kind: component
environment: []
architecture:
  layer: handler
  flow: Serves the test.
  ports: {}
name: slot-owner
version: 1.0.0
stage: ga
slots:
  - name: resolve_field
    phase: before_store
    operations: [create]
    proto: stego.components.slot_owner.slots.ResolveField
    default: noop
`)
		writeFile(t, filepath.Join(slotDir, "slots", "resolve_field.proto"), `syntax = "proto3";
package stego.components.slot_owner.slots;
service ResolveField { rpc Resolve(ResolveFieldRequest) returns (SlotResult); }
message ResolveFieldRequest { string input = 1; }
message SlotResult { bool ok = 1; }
`)

		input := ReconcilerInput{
			ReadFill:    readTestFill,
			ProjectDir:  projectDir,
			RegistryDir: registryDir,
			Generators:  map[string]gen.Generator{"stub-api": &stubGenerator{}, "stub-store": &stubGenerator{}},
			GoVersion:   "1.22",
			ModuleName:  "github.com/test/svc",
		}
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned error: %v", err)
		}
		found := false
		for _, e := range result.Errors {
			if e.Category == "slot" && strings.Contains(e.Message, "no resolved generator consumes") {
				found = true
			}
		}
		if !found {
			t.Fatalf("unconsumed slot binding did not fail validation: %v", result.Errors)
		}
	})
}

// readTestFill decodes a fill manifest through the strict decoder, as
// fill.DecodeCollection does, and gives the collection it serves. The compiler's
// tests use it because Generating may not import Extending (ST-STD-CODE-R03);
// the tests of cmd/stego run the compiler with fill.DecodeCollection.
func readTestFill(data []byte, path string) (string, error) {
	type manifest struct {
		Kind        string    `yaml:"kind"`
		Name        string    `yaml:"name"`
		Implements  string    `yaml:"implements"`
		Collection  string    `yaml:"collection"`
		QualifiedBy string    `yaml:"qualified_by"`
		QualifiedAt time.Time `yaml:"qualified_at"`
	}
	m, err := parser.ParseKind(data, path, "fill", func(m *manifest) string { return m.Kind })
	if err != nil {
		return "", err
	}
	return m.Collection, nil
}

func TestValidateOwnRoutes(t *testing.T) {
	t.Run("ST-SUP-RC27-OC09-T05 A component route under <base path>/stego/ stops the validation", func(t *testing.T) {
		_, _, input := setupValidateProject(t)
		input.Generators["stub-api"] = &routeProvider{stubGenerator: stubGenerator{wiring: &gen.Wiring{}},
			routes: []gen.HTTPRoute{{Pattern: "POST /api/v1/widgets"}, {Pattern: "POST /api/v1/stego/tenants/x/retire"}, {Pattern: "GET /api/v1/stegosaurus"}}}
		result, err := Validate(input)
		if err != nil {
			t.Fatal(err)
		}
		var found []string
		for _, fault := range result.Errors {
			if fault.Rule == "own-route" {
				found = append(found, fault.Found)
			}
		}
		if len(found) != 1 || found[0] != "POST /api/v1/stego/tenants/x/retire" {
			t.Fatalf("the own-route faults are %v, want the one route under /stego/; all faults:\n%s", found, FormatValidation(result))
		}
		// The same routes without the one under /stego/ are valid.
		input.Generators["stub-api"] = &routeProvider{stubGenerator: stubGenerator{wiring: &gen.Wiring{}},
			routes: []gen.HTTPRoute{{Pattern: "POST /api/v1/widgets"}, {Pattern: "GET /api/v1/stegosaurus"}}}
		if result, err := Validate(input); err != nil || result.HasErrors() {
			t.Fatalf("the routes beside /stego/ were refused: %v\n%s", err, FormatValidation(result))
		}
	})
}

func TestFillNameStaysInFills(t *testing.T) {
	t.Run("ST-EXT-UC01-R02-T04 A slot binding fill name outside the fill-name form or a linked fill folder reads no file outside the project", func(t *testing.T) {
		// Security review of PR #499, I1: the check built fills/<name>/fill.yaml from the bound name, so the name
		// ../../outside read a manifest outside the project folder.
		parent := t.TempDir()
		projectDir, registryDir, input := setupValidateProject(t)
		_ = registryDir
		outside := filepath.Join(parent, "outside")
		mkdirAll(t, outside)
		writeFile(t, filepath.Join(outside, "fill.yaml"), "kind: fill\nname: outside\nimplements: stub-api.before_create\ncollection: secret-collection\n")
		escape, err := filepath.Rel(filepath.Join(projectDir, "fills", "x"), outside)
		if err != nil {
			t.Fatal(err)
		}
		escape = filepath.ToSlash(filepath.Join("x", escape))
		var read []string
		input.ReadFill = func(data []byte, path string) (string, error) {
			read = append(read, path)
			return readTestFill(data, path)
		}
		// The fill qualifier of stego validate reads fills/<name>/fill.yaml for each binding it gets (security
		// review of PR #518, finding 1), so the check must give it no binding of the name.
		var qualified []string
		input.QualifyFills = func(check FillCheck) ([]FillFault, error) {
			for _, binding := range check.Bindings {
				qualified = append(qualified, binding.Fill)
			}
			return nil, nil
		}
		service, err := os.ReadFile(filepath.Join(projectDir, "service.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(projectDir, "service.yaml"), string(service)+"slots:\n  - slot: before_create\n    collection: widgets\n    gate: [\""+escape+"\"]\n")
		result, err := Validate(input)
		if err != nil {
			t.Fatalf("Validate returned an error: %v", err)
		}
		if len(read) != 0 {
			t.Fatalf("the check read the fill manifests %v, want none for the name %q", read, escape)
		}
		if len(qualified) != 0 {
			t.Fatalf("the check gave the fill qualifier the bindings %v, want none for the name %q", qualified, escape)
		}
		named := false
		for _, fault := range result.Errors {
			if strings.Contains(fault.Message, "secret-collection") {
				t.Fatalf("a fault quotes the manifest outside the project: %s", fault.Prose())
			}
			if fault.Rule == "name-form" && fault.Found == escape && fault.Path == "slots[0].gate[0]" {
				named = true
			}
		}
		if !named {
			t.Fatalf("no name-form fault names %q at slots[0].gate[0]:\n%s", escape, FormatValidation(result))
		}

		// A fill folder under fills that is a link to a folder outside the project is not read through.
		writeFile(t, filepath.Join(projectDir, "service.yaml"), string(service)+"slots:\n  - slot: before_create\n    collection: widgets\n    gate: [linked]\n")
		mkdirAll(t, filepath.Join(projectDir, "fills"))
		if err := os.Symlink(outside, filepath.Join(projectDir, "fills", "linked")); err != nil {
			t.Fatal(err)
		}
		read = nil
		result, err = Validate(input)
		if err == nil || len(read) != 0 || strings.Contains(err.Error(), "secret-collection") {
			t.Fatalf("a linked fill folder gave the error %v and the reads %v, want an error and no read; result:\n%s", err, read, FormatValidation(result))
		}
	})
}
