package registry

import (
	"reflect"
	"strings"
	"testing"
)

// eventsComponent is the declaration of a component at a stage, with the sunset an alpha or beta component states.
func eventsComponent(name, version, stage string) string {
	sunset := ""
	if stage != "ga" {
		sunset = "sunset: 2099-01-01\n"
	}
	return "kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    " + name +
		"-port: inbound\nname: " + name + "\nversion: " + version + "\nstage: " + stage + "\n" + sunset + "output_namespace: internal/" + name +
		"\nrequires: []\nprovides: [" + name + "-port]\nslots: []\n"
}

// eventsReleases is the release record of a component with each version, in order.
func eventsReleases(name string, versions ...string) string {
	var record strings.Builder
	record.WriteString("kind: releases\ncomponent: " + name + "\nreleases:\n")
	for _, version := range versions {
		record.WriteString("  - version: " + version + "\n    emitted:\n      first:a.go: sha256:" + strings.Repeat("0", 64) + "\n")
	}
	return record.String()
}

func TestPublishedEvents(t *testing.T) {
	t.Run("ST-STD-TRUST-R06-T01 The published events of Supplying come from two commits of the registry, with no relay", func(t *testing.T) {
		proto := map[string]string{"common/types.proto": "syntax = \"proto3\";\n\npackage stego.common;\n"}
		files := func(changes map[string]string) map[string]string {
			out := map[string]string{
				"components/rel-a/component.yaml":  eventsComponent("rel-a", "1.0.0", "ga"),
				"components/rel-a/releases.yaml":   eventsReleases("rel-a", "1.0.0"),
				"components/exp-b/component.yaml":  eventsComponent("exp-b", "0.2.0", "alpha"),
				"components/old-c/component.yaml":  eventsComponent("old-c", "0.1.0", "beta"),
				"components/kept-d/component.yaml": eventsComponent("kept-d", "2.0.0", "ga"),
			}
			for name, data := range proto {
				out[name] = data
			}
			for name, data := range changes {
				if data == "" {
					delete(out, name)
				} else {
					out[name] = data
				}
			}
			return out
		}
		load := func(changes map[string]string) *Registry {
			reg, err := LoadDirectories(writeRegistryFolder(t, files(changes)))
			if err != nil {
				t.Fatal(err)
			}
			return reg
		}
		before := load(nil)
		after := load(map[string]string{
			"components/rel-a/component.yaml": eventsComponent("rel-a", "1.1.0", "ga"),
			"components/rel-a/releases.yaml":  eventsReleases("rel-a", "1.0.0", "1.1.0"),
			"components/exp-b/component.yaml": eventsComponent("exp-b", "0.2.0", "beta"),
			"components/old-c/component.yaml": "",
			"components/new-e/component.yaml": eventsComponent("new-e", "0.1.0", "alpha"),
		})
		events, err := PublishedBetween(before, after)
		if err != nil {
			t.Fatal(err)
		}
		want := PublishedEvents{
			Released:  []ComponentVersionReleased{{Component: "rel-a", Version: "1.1.0", PreviousVersion: "1.0.0"}},
			Graduated: []ComponentGraduated{{Component: "exp-b", Version: "0.2.0", Stage: "beta"}},
			Withdrawn: []ComponentWithdrawn{{Component: "old-c", Version: "0.1.0"}},
		}
		if !reflect.DeepEqual(events, want) {
			t.Fatalf("PublishedBetween gave %+v, want %+v", events, want)
		}
		// The same commit read twice publishes nothing.
		if events, err := PublishedBetween(after, after); err != nil || len(events.Released)+len(events.Graduated)+len(events.Withdrawn) != 0 {
			t.Fatalf("PublishedBetween of one commit gave %+v, %v; want no event", events, err)
		}
	})
}
