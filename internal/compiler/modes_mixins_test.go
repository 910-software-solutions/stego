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
	// check gives the faults and the warnings of checking for the declaration, as Validate gives them.
	check := func(t *testing.T, service *types.ServiceDeclaration) ([]ValidationError, []ValidationError) {
		t.Helper()
		return declaration.Validate(service).All(), aliasNotices(reg, service, declaration.Warnings(service))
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
		if faults, warnings := check(t, service); len(faults) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault and no warning, got %+v %+v", faults, warnings)
		}
		if got := modes(t, service); !slices.Equal(got, []string{"api", "worker"}) || !slices.Equal(declaredModes(service.Modes), got) {
			t.Errorf("want the modes api and worker, got %v and %v", got, declaredModes(service.Modes))
		}
	})
	t.Run(id+": no modes", func(t *testing.T) {
		service := read(t, "")
		if faults, warnings := check(t, service); len(faults) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault and no warning, got %+v %+v", faults, warnings)
		}
		all := []string{"api", "worker", "controller"}
		if got := modes(t, service); !slices.Equal(got, all) || !slices.Equal(declaredModes(service.Modes), all) {
			t.Errorf("want the modes api, worker and controller, got %v and %v", got, declaredModes(service.Modes))
		}
	})
	t.Run(id+": the modes api and batch", func(t *testing.T) {
		faults, _ := check(t, read(t, "modes: [api, batch]\n"))
		if len(faults) != 1 || faults[0].Found != "batch" || !slices.Equal(faults[0].Allowed, []string{"api", "worker", "controller"}) || !strings.Contains(faults[0].Message, "batch") {
			t.Errorf("want one fault that names batch and the allowed modes, got %+v", faults)
		}
	})
	t.Run(id+": the mixin kafka-events alone", func(t *testing.T) {
		service := read(t, "mixins: [kafka-events]\n")
		faults, _ := check(t, service)
		if len(faults) != 1 || faults[0].Found != "kafka-events" || !strings.Contains(faults[0].Message, "durable-events") {
			t.Errorf("want one fault that names durable-events, got %+v", faults)
		}
		if _, err := boundMixins(reg, service.Mixins); err == nil || !strings.Contains(err.Error(), "durable-events") {
			t.Errorf("the registry binds kafka-events alone: %v", err)
		}
	})
	t.Run(id+": the mixins kafka-events and durable-events", func(t *testing.T) {
		service := read(t, "mixins: [kafka-events, durable-events]\n")
		if faults, warnings := check(t, service); len(faults) != 0 || len(warnings) != 0 {
			t.Fatalf("want no fault and no warning, got %+v %+v", faults, warnings)
		}
		if bound, err := boundMixins(reg, service.Mixins); err != nil || !slices.Equal(bound, []string{"kafka-events", "durable-events"}) {
			t.Errorf("want kafka-events and durable-events bound, got %v %v", bound, err)
		}
	})
	t.Run(id+": the mixin event-publisher", func(t *testing.T) {
		service := read(t, "mixins: [event-publisher]\n")
		faults, warnings := check(t, service)
		if len(faults) != 0 {
			t.Fatalf("want no fault, got %+v", faults)
		}
		if len(warnings) != 1 || warnings[0].Found != "event-publisher" || warnings[0].Rule != "deprecated-alias" || !strings.Contains(warnings[0].Message, "event-publisher is a deprecated alias") {
			t.Fatalf("want one warning that names event-publisher as a deprecated alias, got %+v", warnings)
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
