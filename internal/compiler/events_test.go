package compiler

import (
	"reflect"
	"testing"
)

func TestServiceBuildAppliedEvent(t *testing.T) {
	t.Run("ST-STD-TRUST-R06-T02 Service build applied comes from the generation record that a command reads at its next run", func(t *testing.T) {
		applied := func(files, projectFiles map[string]string) *State {
			return &State{FormatVersion: StateFormatVersion, LastApplied: &AppliedState{
				ServiceName: "orders", RegistryContentSHA256: HashBytes([]byte("registry")),
				Components: map[string]ComponentState{"store-a": {Version: "1.0.0", SHA: HashBytes([]byte("store-a"))}},
				Files:      files, ProjectFiles: projectFiles,
			}}
		}
		first := applied(map[string]string{"main.go": "d1", "store.go": "d2"}, map[string]string{"platform.yaml": "p1"})
		event, err := ServiceBuildAppliedIn(nil, first)
		if err != nil {
			t.Fatal(err)
		}
		want := ServiceBuildApplied{Service: "orders", RegistryContentDigest: HashBytes([]byte("registry")),
			ComponentPins: map[string]ComponentState{"store-a": {Version: "1.0.0", SHA: HashBytes([]byte("store-a"))}}, ChangedFiles: 3}
		if !reflect.DeepEqual(event, want) {
			t.Fatalf("the first record gave %+v, want %+v", event, want)
		}
		// The next record changes main.go, deletes store.go, adds api.go and keeps the project file.
		second := applied(map[string]string{"main.go": "d3", "api.go": "d4"}, map[string]string{"platform.yaml": "p1"})
		if event, err := ServiceBuildAppliedIn(first, second); err != nil || event.ChangedFiles != 3 {
			t.Fatalf("the second record gave %+v, %v; want 3 changed files", event, err)
		}
		if event, err := ServiceBuildAppliedIn(second, second); err != nil || event.ChangedFiles != 0 {
			t.Fatalf("the same record read again gave %+v, %v; want no changed file", event, err)
		}
		if _, err := ServiceBuildAppliedIn(nil, &State{}); err == nil {
			t.Fatal("a record with no apply gave an event")
		}
	})
}
