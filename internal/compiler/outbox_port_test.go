package compiler

import (
	"path/filepath"
	"slices"
	"testing"

	"github.com/910-software-solutions/stego/internal/ports"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestOutboxPort checks, on the shipped registry, that the outbox component provides the durable-outbox port and
// that a declaration that binds the durable-events mixin (ST-SUP-TM34) resolves that port to the outbox alone, as
// checking resolves the active component set (ST-SUP-RC18-OC25).
func TestOutboxPort(t *testing.T) {
	t.Run("ST-SUP-RC18-OC25-T02 The outbox provides durable-outbox and is the one component bound for it with durable-events", func(t *testing.T) {
		reg, err := registry.Load(filepath.Join("..", "..", "registry"))
		if err != nil {
			t.Fatal(err)
		}
		outbox := reg.Component("outbox")
		if outbox == nil {
			t.Fatal("the shipped registry holds no outbox component")
		}
		if !slices.ContainsFunc(outbox.Provides, func(p registry.Port) bool { return p.Name == "durable-outbox" }) {
			t.Fatalf("the outbox provides %v, want durable-outbox", outbox.Provides)
		}
		// resolve gives the active set of a declaration of the archetype that binds the mixins, as checking gives
		// it, and the binding of durable-outbox for each component of the set that requires it.
		resolve := func(archetypeName string, mixins ...string) (map[string]*registry.Component, map[string]string) {
			t.Helper()
			archetype := reg.Archetype(archetypeName)
			if archetype == nil {
				t.Fatalf("the shipped registry holds no archetype %s", archetypeName)
			}
			service := &types.ServiceDeclaration{Kind: "service", Archetype: archetypeName, Language: archetype.Language, Mixins: mixins}
			_, set, faults := activeSet(archetype, service, reg)
			if len(faults) > 0 {
				t.Fatalf("%s with %v: %v", archetypeName, mixins, faults)
			}
			if set["outbox"] == nil {
				t.Fatalf("the active set of %s with %v holds no outbox", archetypeName, mixins)
			}
			if err := ports.HasOneProvider(set, "durable-outbox"); err != nil {
				t.Fatalf("%s with %v: %v", archetypeName, mixins, err)
			}
			resolution, err := ports.Resolve(ports.ResolveInput{Components: set, ArchetypeBindings: archetype.Bindings, ComponentLoader: reg.Component})
			if err != nil {
				t.Fatalf("%s with %v: %v", archetypeName, mixins, err)
			}
			bound := map[string]string{}
			for component, bindings := range resolution.Bindings {
				if provider, ok := bindings["durable-outbox"]; ok {
					bound[component] = provider
				}
			}
			return set, bound
		}
		// The browser-service archetype has no outbox of its own: durable-events brings it.
		if reg.Archetype("browser-service") != nil && slices.Contains(reg.Archetype("browser-service").Components, "outbox") {
			t.Fatal("the browser-service archetype lists the outbox itself; the case of the mixin needs an archetype without it")
		}
		resolve("browser-service", "durable-events")
		// With kafka-events, kafka-producer requires durable-outbox, and the outbox is the component bound for it.
		_, bound := resolve("rest-crud", "durable-events", "kafka-events")
		if len(bound) == 0 {
			t.Fatal("no component of rest-crud with kafka-events requires durable-outbox")
		}
		for component, provider := range bound {
			if provider != "outbox" {
				t.Fatalf("durable-outbox of %s is bound to %s, want outbox", component, provider)
			}
		}
		if bound["kafka-producer"] != "outbox" {
			t.Fatalf("the bindings of durable-outbox are %v, want kafka-producer bound to outbox", bound)
		}
	})
}
