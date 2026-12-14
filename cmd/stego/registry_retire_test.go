package main

import (
	"strings"
	"testing"
)

// retire runs stego registry retire on a component in the common registry checkout of ST-SUP-TD03, with the
// service checkouts given.
func (f *consumersFixture) retire(t *testing.T, component string, checkouts ...string) composeRun {
	t.Helper()
	return f.runStegoIn(t, f.common, nil, append([]string{"registry", "retire", component}, checkouts...)...)
}

func TestRegistryRetire(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC12-R01-T01 Retiring a component removes it from the active registry", func(t *testing.T) {
		f := newConsumersFixture(t)
		output := f.retire(t, "beta-x").accepted(t)
		if !strings.Contains(output, "Retired the component beta-x") {
			t.Fatalf("retire does not print beta-x as retired:\n%s", output)
		}
		// The removal is the reviewed change of the common registry: it is committed and the project pins it.
		commonSHA := commitRegistry(t, f.common, nil)
		registryProject(t, f.project, "", pinned(f.common, commonSHA), pinned(f.local, f.localSHA))
		composed := f.compose(t).accepted(t)
		if strings.Contains(composed, "beta-x") {
			t.Fatalf("compose lists beta-x after it was retired:\n%s", composed)
		}
		if !strings.Contains(composed, "beta-old") {
			t.Fatalf("compose does not list beta-old, so the run did not compose the common registry:\n%s", composed)
		}
		for _, row := range searchRows(t, f.runStegoIn(t, f.project, nil, "registry", "search", "--provides", "beta-x-port").accepted(t)) {
			if len(row) > 0 && row[0] == "beta-x" {
				t.Fatalf("search --provides beta-x-port lists beta-x after it was retired: %v", row)
			}
		}
	})

	t.Run("ST-SUP-UC12-R01-T02 Retiring a component names every recorded service that uses it", func(t *testing.T) {
		f := newConsumersFixture(t)
		output := f.retire(t, "beta-x", f.paths("svc-one", "svc-two", "svc-three", "svc-four")...).accepted(t)
		for _, name := range []string{"svc-one", "svc-two"} {
			if !strings.Contains(output, "  "+name+" ") {
				t.Fatalf("retire does not name %s, which uses beta-x:\n%s", name, output)
			}
		}
		for _, name := range []string{"svc-three", "svc-four"} {
			if strings.Contains(output, "  "+name+" ") {
				t.Fatalf("retire names %s, which does not use beta-x:\n%s", name, output)
			}
		}
	})
}
