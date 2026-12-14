package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// introduceFixture is ST-SUP-TD01, the common registry in a committed checkout, with the folder of the experiment
// exp-a written into it: a component with no stage, no sunset and no generator in the stego binary.
type introduceFixture struct {
	*supplyingFixture
}

// expRequest are the parts of the request of exp-a, each a block of component.yaml; a test leaves one out or
// changes it by its key.
func expRequest() map[string]string {
	return map[string]string{
		"outcome":            "outcome: ST-BO08\n",
		"references":         "references: [ref-1]\n",
		"reference_promises": "reference_promises:\n  ref-1: [p1, p2, p3]\n",
		"promises": "promises:\n" +
			"  - {reference: ref-1, promise: p1, verdict: adopted, contract: contracts/exp-a.yaml}\n" +
			"  - {reference: ref-1, promise: p2, verdict: declined, reason: The experiment keeps no history.}\n" +
			"  - {reference: ref-1, promise: p3, verdict: declined, reason: The experiment serves one region.}\n",
		"contract": "kind: contract\nname: exp-a\npromises: [p1]\n",
	}
}

func newIntroduceFixture(t *testing.T) *introduceFixture {
	t.Helper()
	return &introduceFixture{supplyingFixture: newSupplyingFixture(t)}
}

// writeExp writes the folder of exp-a from the parts of request: component.yaml with each part but contract, and
// contracts/exp-a.yaml when the part contract is not empty.
func (f *introduceFixture) writeExp(t *testing.T, request map[string]string) {
	t.Helper()
	text := "kind: component\nenvironment: []\nname: exp-a\nversion: 0.1.0\noutput_namespace: internal/exp\nrequires: []\nprovides: [exp-port]\nslots: []\n" +
		"architecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    exp-port: inbound\n"
	for _, key := range []string{"outcome", "references", "no_reference_reason", "reference_promises", "promises"} {
		text += request[key]
	}
	folder := filepath.Join(f.common, "components", "exp-a")
	if err := os.RemoveAll(folder); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(folder, "contracts"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, folder, "component.yaml", text, 0o644)
	if request["contract"] != "" {
		writeFile(t, filepath.Join(folder, "contracts"), "exp-a.yaml", request["contract"], 0o644)
	}
}

// declaration gives the bytes of the component.yaml of exp-a.
func (f *introduceFixture) declaration(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.common, "components", "exp-a", "component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// introduce runs stego registry introduce on exp-a in the checkout.
func (f *introduceFixture) introduce(t *testing.T, stage, sunset string) composeRun {
	t.Helper()
	return f.runStegoIn(t, f.common, nil, "registry", "introduce", "components/exp-a", "--stage", stage, "--sunset", sunset)
}

// refusedNotAdded fails the test unless introduce exits non-zero, names each word, and leaves the component.yaml of
// exp-a as it was, so exp-a is not added.
func (f *introduceFixture) refusedNotAdded(t *testing.T, stage, sunset string, words ...string) composeRun {
	t.Helper()
	before := f.declaration(t)
	run := f.introduce(t, stage, sunset)
	run.refused(t, append([]string{"exp-a"}, words...)...)
	if after := f.declaration(t); after != before {
		t.Fatalf("the refused introduce changed components/exp-a/component.yaml:\n%s", after)
	}
	return run
}

// introduced fails the test unless introduce exits 0, prints exp-a with its stage and sunset, and writes both into
// its component.yaml.
func (f *introduceFixture) introduced(t *testing.T, stage, sunset string) {
	t.Helper()
	output := f.introduce(t, stage, sunset).accepted(t)
	for _, word := range []string{"exp-a", stage, sunset} {
		if !strings.Contains(output, word) {
			t.Fatalf("introduce printed no %q:\n%s", word, output)
		}
	}
	declaration := f.declaration(t)
	if !strings.Contains(declaration, "\nstage: "+stage+"\n") || !strings.Contains(declaration, "\nsunset: "+sunset+"\n") {
		t.Fatalf("components/exp-a/component.yaml does not state stage %s and sunset %s:\n%s", stage, sunset, declaration)
	}
}

func TestRegistryIntroduce(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC04-R01-T02 A sunset date that is already past is refused, and a later date is accepted", func(t *testing.T) {
		f := newIntroduceFixture(t)
		f.writeExp(t, expRequest())
		yesterday, tomorrow := daysFromToday(-1), daysFromToday(1)
		f.refusedNotAdded(t, "alpha", yesterday, "sunset date "+yesterday+" is past")
		f.introduced(t, "alpha", tomorrow)
	})

	t.Run("ST-SUP-UC04-R03-T01 An experimental component with no outcome is refused, naming the outcome as missing", func(t *testing.T) {
		f := newIntroduceFixture(t)
		request := expRequest()
		delete(request, "outcome")
		f.writeExp(t, request)
		f.refusedNotAdded(t, "alpha", daysFromToday(60), "outcome is missing")
	})

	t.Run("ST-SUP-UC04-R03-T02 An experimental component with no reference and no reason why none exists is refused", func(t *testing.T) {
		f := newIntroduceFixture(t)
		request := expRequest()
		delete(request, "references")
		delete(request, "reference_promises")
		delete(request, "promises")
		f.writeExp(t, request)
		f.refusedNotAdded(t, "alpha", daysFromToday(60), "references are missing")
		request["no_reference_reason"] = "no_reference_reason: No product in the field serves this outcome yet.\n"
		f.writeExp(t, request)
		f.introduced(t, "alpha", daysFromToday(60))
	})

	t.Run("ST-SUP-UC04-R03-T03 An experimental component with no output contract is refused", func(t *testing.T) {
		f := newIntroduceFixture(t)
		request := expRequest()
		delete(request, "contract")
		f.writeExp(t, request)
		f.refusedNotAdded(t, "alpha", daysFromToday(60), "promise list is missing")
	})

	t.Run("ST-SUP-UC04-R03-T04 A reference promise that the promise list does not mention is refused, naming the promise", func(t *testing.T) {
		f := newIntroduceFixture(t)
		request := expRequest()
		request["promises"] = strings.Replace(request["promises"], "  - {reference: ref-1, promise: p3, verdict: declined, reason: The experiment serves one region.}\n", "", 1)
		f.writeExp(t, request)
		run := f.refusedNotAdded(t, "alpha", daysFromToday(60), "ref-1", "p3", "not mentioned")
		for _, judged := range []string{"promise p1 ", "promise p2 "} {
			if strings.Contains(run.stderr, judged) {
				t.Fatalf("the refusal names the judged %q:\n%s", judged, run.stderr)
			}
		}
		f.writeExp(t, expRequest())
		f.introduced(t, "alpha", daysFromToday(60))
	})

	t.Run("ST-SUP-UC04-R03-T05 A declined promise without a reason is refused", func(t *testing.T) {
		f := newIntroduceFixture(t)
		request := expRequest()
		request["promises"] = strings.Replace(request["promises"], "reason: The experiment keeps no history.", "reason: ''", 1)
		f.writeExp(t, request)
		f.refusedNotAdded(t, "alpha", daysFromToday(60), "declined promise p2", "reason is missing")
	})

	t.Run("ST-SUP-UC04-R03-T06 An experimental component is introduced before its generator is written", func(t *testing.T) {
		f := newIntroduceFixture(t)
		f.writeExp(t, expRequest())
		sunset := daysFromToday(60)
		f.introduced(t, "alpha", sunset)
		inspect := f.runStegoIn(t, t.TempDir(), []string{"STEGO_REGISTRY=" + f.common}, "registry", "inspect", "exp-a").accepted(t)
		if !strings.Contains(inspect, "alpha") || !strings.Contains(inspect, sunset) {
			t.Fatalf("inspect does not show exp-a at alpha with its sunset %s:\n%s", sunset, inspect)
		}
	})
}
