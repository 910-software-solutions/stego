package compiler

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// td02Plain is the declaration of ST-DECL-TD02 without the parts of the runtime data path, as a test of a fault
// that checking finds before generation takes it.
const td02Plain = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
      - {name: done, type: bool, default: false}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
rate_limits: {mode: enforce}
`

// TestModesAndMixinsAreKnown proves ST-DECL-INV28 in process, on the declaration as a value: checking refuses an
// unknown mode and kafka-events without durable-events, states all three modes when the declaration states none, and
// accepts event-publisher with a warning, binding durable-events and kafka-events of the shipped registry in its
// place (boundMixins, which the active component set, the slots and the plan read).
func TestModesAndMixinsAreKnown(t *testing.T) {
	const id = "ST-DECL-INV28-T An unknown mode and kafka-events without durable-events are refused, and event-publisher is accepted with a warning"
	reg, err := registry.Load(filepath.Join("..", "..", "registry"))
	if err != nil {
		t.Fatal(err)
	}
	read := func(t *testing.T, added string) *types.ServiceDeclaration {
		t.Helper()
		service, undeclared, err := parser.ReadServiceDeclaration([]byte(td02Plain+added), "service.yaml")
		if err != nil || len(undeclared) != 0 {
			t.Fatalf("read the declaration: %v %v", err, undeclared)
		}
		return service
	}
	// check gives the faults and the warnings of checking the declaration with the added lines in a project folder,
	// as compiler.Validate, which stego validate and plan call, gives them.
	check := func(t *testing.T, added string) ([]ValidationError, []ValidationError) {
		t.Helper()
		project := t.TempDir()
		writeFile(t, filepath.Join(project, "service.yaml"), td02Plain+added)
		result, err := Validate(ReconcilerInput{ProjectDir: project, RegistryDir: filepath.Join("..", "..", "registry"), ModuleName: "example.com/todo-svc", GoVersion: "1.26.12"})
		if err != nil {
			t.Fatal(err)
		}
		// The generators are the stego command's (cmd/stego): this package has none, so each component's fault of
		// the category generator is left out, as acceptanceFaultsOf keeps only its own rule.
		var faults []ValidationError
		for _, fault := range result.Errors {
			if fault.Category != "generator" {
				faults = append(faults, fault)
			}
		}
		return faults, result.Warnings
	}
	// ofRule gives the faults of one rule.
	ofRule := func(faults []ValidationError, rule string) []ValidationError {
		var kept []ValidationError
		for _, fault := range faults {
			if fault.Rule == rule {
				kept = append(kept, fault)
			}
		}
		return kept
	}
	modes := func(t *testing.T, service *types.ServiceDeclaration) []string {
		t.Helper()
		for _, setting := range declaration.ResolvedSettings(service) {
			if setting.Path == "modes" {
				stated, _ := setting.Value.([]string)
				return stated
			}
		}
		t.Fatal("checking resolves no modes")
		return nil
	}

	t.Run(id+": the modes api and worker", func(t *testing.T) {
		service := read(t, "modes: [api, worker]\n")
		// api and worker are modes of the binary. The runtime data path of the archetype also needs controller, a
		// fault of another rule (mode-needed), which is the only fault.
		faults, warnings := check(t, "modes: [api, worker]\n")
		if len(ofRule(faults, "mode")) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault of the rule mode and no warning, got %+v %+v", faults, warnings)
		}
		if len(faults) != 1 || faults[0].Rule != "mode-needed" || !strings.Contains(faults[0].Message, "controller") {
			t.Errorf("want only the fault mode-needed that names controller, got %+v", faults)
		}
		if got := modes(t, service); !slices.Equal(got, []string{"api", "worker"}) || !slices.Equal(declaredModes(service.Modes), got) {
			t.Errorf("want the modes api and worker, got %v and %v", got, declaredModes(service.Modes))
		}
	})
	t.Run(id+": no modes", func(t *testing.T) {
		service := read(t, "")
		if faults, warnings := check(t, ""); len(faults) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault and no warning, got %+v %+v", faults, warnings)
		}
		all := []string{"api", "worker", "controller"}
		if got := modes(t, service); !slices.Equal(got, all) || !slices.Equal(declaredModes(service.Modes), all) {
			t.Errorf("want the modes api, worker and controller, got %v and %v", got, declaredModes(service.Modes))
		}
	})
	t.Run(id+": the modes api and batch", func(t *testing.T) {
		faults, _ := check(t, "modes: [api, batch]\n")
		if faults = ofRule(faults, "mode"); len(faults) != 1 || faults[0].Found != "batch" || !slices.Equal(faults[0].Allowed, []string{"api", "worker", "controller"}) || !strings.Contains(faults[0].Message, "batch") {
			t.Errorf("want one fault that names batch and the allowed modes, got %+v", faults)
		}
	})
	t.Run(id+": the mixin kafka-events alone", func(t *testing.T) {
		service := read(t, "mixins: [kafka-events]\n")
		faults, _ := check(t, "mixins: [kafka-events]\n")
		if required := ofRule(faults, "mixin-requirement"); len(required) != 1 || required[0].Found != "kafka-events" || !strings.Contains(required[0].Message, "durable-events") {
			t.Errorf("want one fault mixin-requirement that names durable-events, got %+v", faults)
		}
		for _, fault := range faults {
			if !strings.Contains(fault.Message, "durable-events") {
				t.Errorf("a fault does not name durable-events: %+v", fault)
			}
		}
		if _, err := boundMixins(reg, service.Mixins); err == nil || !strings.Contains(err.Error(), "durable-events") {
			t.Errorf("the registry binds kafka-events alone: %v", err)
		}
	})
	t.Run(id+": the mixins kafka-events and durable-events", func(t *testing.T) {
		service := read(t, "mixins: [kafka-events, durable-events]\n")
		if faults, warnings := check(t, "mixins: [kafka-events, durable-events]\n"); len(faults) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault and no warning, got %+v %+v", faults, warnings)
		}
		if bound, err := boundMixins(reg, service.Mixins); err != nil || !slices.Equal(bound, []string{"kafka-events", "durable-events"}) {
			t.Errorf("want kafka-events and durable-events bound, got %v %v", bound, err)
		}
	})
	t.Run(id+": the mixin event-publisher", func(t *testing.T) {
		service := read(t, "mixins: [event-publisher]\n")
		faults, warnings := check(t, "mixins: [event-publisher]\n")
		if len(faults) != 0 {
			t.Fatalf("want no fault, got %+v", faults)
		}
		if len(warnings) != 1 || warnings[0].Found != "event-publisher" || warnings[0].Rule != "deprecated-alias" || !strings.Contains(warnings[0].Message, "event-publisher is a deprecated alias") {
			t.Fatalf("want one warning that names event-publisher as a deprecated alias, got %+v", warnings)
		}
		// The notice of the compiler names the sunset that the registry states for the alias, which the notice of the
		// declaration cannot know (aliasNotices, ST-SUP-INV17).
		alias := reg.Mixin("event-publisher")
		if alias == nil || alias.Sunset == "" || !strings.Contains(warnings[0].Message, "sunset on "+alias.Sunset) {
			t.Errorf("the warning does not name the sunset that the registry states for event-publisher: %+v", warnings[0])
		}
		for _, name := range []string{"durable-events", "kafka-events"} {
			if !strings.Contains(warnings[0].Message, name) || !slices.Contains(warnings[0].Allowed, name) {
				t.Errorf("the warning does not name %s: %+v", name, warnings[0])
			}
		}
		bound, err := boundMixins(reg, service.Mixins)
		if err != nil || !slices.Equal(bound, []string{"durable-events", "kafka-events"}) {
			t.Errorf("want durable-events and kafka-events bound in the place of event-publisher, got %v %v", bound, err)
		}
	})
}
