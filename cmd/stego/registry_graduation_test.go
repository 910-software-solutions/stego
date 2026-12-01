package main

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The registry authoring commands stego registry define-port (ST-SUP-UC07), stego registry evidence and stego
// registry graduate (ST-SUP-UC05), run in a registry checkout of ST-SUP-TD01 with the test build of stego, as the
// tests of add and release are (registry_authoring_test.go).

// portDefinition is the text of a port definition: its name, what a provider undertakes, its fields as name and
// meaning pairs, and the folder of its conformance suite; an empty undertakes or conformance leaves the line out.
func portDefinition(name, undertakes string, fields [][2]string, conformance string) string {
	text := "kind: port\nname: " + name + "\n"
	if undertakes != "" {
		text += "undertakes: " + undertakes + "\n"
	}
	text += "fields:\n"
	for _, field := range fields {
		text += "  - name: " + field[0] + "\n    meaning: '" + field[1] + "'\n"
	}
	if conformance != "" {
		text += "conformance: " + conformance + "\n"
	}
	return text
}

// newPortFields are the fields of new-port, each with its meaning.
var newPortFields = [][2]string{{"id", "The identity of the record."}, {"count", "How many records the provider holds."}}

// definePortDraft writes a port folder named name, holding the definition text, outside the checkout, and runs stego
// registry define-port on it in the checkout.
func (f *authoringFixture) definePortDraft(t *testing.T, name, text string) composeRun {
	t.Helper()
	folder := filepath.Join(t.TempDir(), name)
	if err := os.MkdirAll(folder, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "port.yaml"), []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return f.runAuthoring(t, f.root, nil, "registry", "define-port", folder)
}

// recordEvidencePiece writes the evidence text to a file outside the checkout and runs stego registry evidence for
// the component with the kind.
func (f *authoringFixture) recordEvidencePiece(t *testing.T, component, kind, text string) composeRun {
	t.Helper()
	file := filepath.Join(t.TempDir(), kind+".yaml")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return f.runAuthoring(t, f.root, nil, "registry", "evidence", component, "--kind", kind, "--file", file)
}

// barEvidence is the evidence text of each piece of the quality bar that the tests record, by kind; the conformance
// pass is for the port its key names after "conformance:".
var barEvidence = map[string]string{
	"security-review": "reviewer: security-board\nresult: no finding above low\n",
	"design-review":   "reviewer: design-board\nresult: accepted\n",
	"benchmark": "figures:\n  - {reference: ref-1, metric: latency, value: 10, unit: ms, better: lower}\n" +
		"  - {reference: ref-2, metric: throughput, value: 500, unit: requests per second, better: higher}\n",
	"reference-comparison": "references: [ref-1, ref-2]\npromises:\n  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n" +
		"  - {reference: ref-2, promise: holds a million rows, verdict: declined, reason: no service of the fleet needs it}\n",
}

// recordQualityBar records each piece of the quality bar for the component at its current digest, a conformance pass
// for each port, but no piece whose kind, or "conformance:<port>", is in skip. It gives the output of each run by
// the same key.
func (f *authoringFixture) recordQualityBar(t *testing.T, component string, ports []string, skip ...string) map[string]string {
	t.Helper()
	outputs := map[string]string{}
	for _, kind := range []string{"security-review", "benchmark", "design-review", "reference-comparison"} {
		if !listHolds(skip, kind) {
			outputs[kind] = f.recordEvidencePiece(t, component, kind, barEvidence[kind]).accepted(t)
		}
	}
	for _, port := range ports {
		if key := "conformance:" + port; !listHolds(skip, key) {
			outputs[key] = f.recordEvidencePiece(t, component, "conformance", "port: "+port+"\nresult: passed\n").accepted(t)
		}
	}
	return outputs
}

// listHolds tells whether a list holds a value.
func listHolds(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

// graduateComponent runs stego registry graduate for the component in the checkout.
func (f *authoringFixture) graduateComponent(t *testing.T, name string) composeRun {
	t.Helper()
	return f.runAuthoring(t, f.root, nil, "registry", "graduate", name)
}

// declaredStage gives the stage line of the component's component.yaml in the checkout.
func (f *authoringFixture) declaredStage(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "components", name, "component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	return regexp.MustCompile(`(?m)^stage: *(\S+)`).FindStringSubmatch(string(data))[1]
}

// staysBeta fails the test unless the component is still beta in the checkout.
func (f *authoringFixture) staysBeta(t *testing.T, name string) {
	t.Helper()
	if stage := f.declaredStage(t, name); stage != "beta" {
		t.Fatalf("the refused graduation left %s at %s, want beta", name, stage)
	}
}

// digestIn gives the digest that an evidence run printed after "at the digest " or "at the contract set digest ".
func digestIn(t *testing.T, output string) string {
	t.Helper()
	match := regexp.MustCompile(`digest ([0-9a-f]{64})`).FindStringSubmatch(output)
	if match == nil {
		t.Fatalf("the evidence run prints no digest:\n%s", output)
	}
	return match[1]
}

// betaXComponent is the declaration of beta-x of ST-SUP-TD03 for the graduation tests: beta, with a sunset 30 days
// after today, at 0.2.0, naming the references ref-1 and ref-2 and providing the ports given.
func betaXComponent(ports ...string) string {
	sides := ""
	for _, port := range ports {
		sides += "\n    " + port + ": inbound"
	}
	return "kind: component\nenvironment: []\nname: beta-x\nversion: 0.2.0\nstage: beta\nsunset: " + daysFromToday(30) +
		"\noutput_namespace: internal/betax\nconfig:\n  enabled:\n    type: bool\nreferences: [ref-1, ref-2]\nrequires: []\nprovides: [" +
		strings.Join(ports, ", ") + "]\nslots: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports:" + sides + "\n"
}

// newGraduationFixture is the checkout of ST-SUP-TD01 with beta-x of ST-SUP-TD03 added by stego registry add: its
// ports, each defined with its conformance suite, its template data and its output contract contracts/beta-x.yaml.
func newGraduationFixture(t *testing.T, ports ...string) *authoringFixture {
	t.Helper()
	f := newAuthoringFixture(t)
	files := map[string]string{
		"components/beta-x/component.yaml":        betaXComponent(ports...),
		"components/beta-x/templates/b.go.tmpl":   "package {{service}}\n\n// Rows of {{entity}}; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n",
		"components/beta-x/contracts/beta-x.yaml": "kind: contract\nname: beta-x\npromises: [reads its own writes]\n",
	}
	for _, port := range ports {
		files["ports/"+port+"/port.yaml"] = portDefinition(port, "Keeps one row of the test.", [][2]string{{"id", "The identity of the row."}}, "conformance/"+port)
		files["conformance/"+port+"/suite.yaml"] = "kind: suite\nport: " + port + "\n"
	}
	f.putFiles(t, files)
	f.addComponent(t, "beta-x").accepted(t)
	return f
}

// conformanceSuite is a file of the conformance suite of a port in the checkout.
func conformanceSuite(port string) map[string]string {
	return map[string]string{"conformance/" + port + "/suite.yaml": "kind: suite\nport: " + port + "\n"}
}

func TestRegistryDefinePort(t *testing.T) {
	t.Run("ST-SUP-UC07-R01-T01 A port with fields that have no meaning is refused, naming each field", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, conformanceSuite("new-port"))
		fields := [][2]string{{"id", "The identity of the record."}, {"count", ""}, {"region", ""}}
		f.refusedUnchanged(t, false, []string{"field id "}, func() composeRun {
			return f.definePortDraft(t, "new-port", portDefinition("new-port", "Keeps one record.", fields, "conformance/new-port"))
		}, "new-port", "the field count of the port new-port has no meaning", "the field region of the port new-port has no meaning")
	})
	t.Run("ST-SUP-UC07-R01-T02 A port that does not say what a provider undertakes is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, conformanceSuite("new-port"))
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.definePortDraft(t, "new-port", portDefinition("new-port", "", newPortFields, "conformance/new-port"))
		}, "the port new-port does not say what a provider undertakes", "missing")
	})
	t.Run("ST-SUP-UC07-R02-T01 A port with no conformance suite is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		for _, conformance := range []string{"", "conformance/new-port"} {
			f.refusedUnchanged(t, false, nil, func() composeRun {
				return f.definePortDraft(t, "new-port", portDefinition("new-port", "Keeps one record.", newPortFields, conformance))
			}, "new-port", "conformance suite")
		}
	})
	t.Run("ST-SUP-UC07-R03-T01 Defining a port name that is already defined is refused, even with the same content", func(t *testing.T) {
		f := newAuthoringFixture(t)
		defined, err := os.ReadFile(filepath.Join(f.root, "ports", "store-port", "port.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(defined), "The identity of the entity.", "The identity of the entity, unique per tenant.", 1)
		if changed == string(defined) {
			t.Fatal("the changed store-port is the same as the defined one")
		}
		for _, text := range []string{string(defined), changed} {
			f.refusedUnchanged(t, false, nil, func() composeRun { return f.definePortDraft(t, "store-port", text) }, "the port store-port is already defined")
		}
	})
	t.Run("ST-SUP-UC07-R03-T02 A changed meaning under a new port name is accepted", func(t *testing.T) {
		f := newAuthoringFixture(t)
		defined, err := os.ReadFile(filepath.Join(f.root, "ports", "store-port", "port.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		text := strings.Replace(strings.Replace(string(defined), "name: store-port", "name: store-port-v2", 1), "The identity of the entity.", "The identity of the entity, unique per tenant.", 1)
		if output := f.definePortDraft(t, "store-port-v2", text).accepted(t); !strings.Contains(output, "Defined the port store-port-v2") {
			t.Fatalf("define-port does not name store-port-v2 as defined:\n%s", output)
		}
		for _, port := range []string{"store-port", "store-port-v2"} {
			if _, err := os.Stat(filepath.Join(f.root, "ports", port, "port.yaml")); err != nil {
				t.Fatalf("the port %s is not defined: %v", port, err)
			}
		}
		// The checkout with both ports still loads.
		f.runAuthoring(t, f.root, []string{"STEGO_REGISTRY=" + f.root}, "registry", "inspect", "store-a").accepted(t)
	})
}

// betaNewA is the change of new-a to beta, with its sunset 30 days after today.
func betaNewA() map[string]string {
	return map[string]string{"stage": "stage: beta\nsunset: " + daysFromToday(30)}
}

// newAWithPort is the checkout of ST-SUP-TD01 with new-port defined by stego registry define-port, with its suite
// conformance/new-port, and new-a (beta), which provides it, added by stego registry add.
func newAWithPort(t *testing.T) *authoringFixture {
	t.Helper()
	f := newAuthoringFixture(t)
	f.putFiles(t, conformanceSuite("new-port"))
	f.definePortDraft(t, "new-port", portDefinition("new-port", "Keeps one record.", newPortFields, "conformance/new-port")).accepted(t)
	f.putNewA(t, "new-a", "internal/newa", betaNewA(), newATemplate)
	f.addComponent(t, "new-a").accepted(t)
	return f
}

func TestRegistryGraduatePort(t *testing.T) {
	t.Run("ST-SUP-UC07-R02-T02 The first provider of a port whose suite is missing is refused at graduation, naming the port", func(t *testing.T) {
		f := newAWithPort(t)
		f.recordQualityBar(t, "new-a", []string{"new-port"})
		f.putFiles(t, map[string]string{"conformance/new-port": ""})
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "new-a") }, "new-a", "the conformance suite conformance/new-port of the port new-port is missing")
		f.staysBeta(t, "new-a")
	})
	t.Run("ST-SUP-UC07-R04-T01 A provider with no conformance pass does not graduate, naming the port and the suite", func(t *testing.T) {
		f := newAWithPort(t)
		f.recordQualityBar(t, "new-a", []string{"new-port"}, "conformance:new-port")
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "new-a") }, "new-a", "the conformance pass of the port new-port with its suite conformance/new-port is missing")
		f.staysBeta(t, "new-a")
	})
	t.Run("ST-SUP-UC07-R04-T02 A conformance pass at an old digest does not count", func(t *testing.T) {
		f := newAWithPort(t)
		old := digestIn(t, f.recordQualityBar(t, "new-a", []string{"new-port"})["conformance:new-port"])
		f.putNewA(t, "new-a", "internal/newa", betaNewA(), newATemplate+"// Rows are kept in order.\n")
		f.recordQualityBar(t, "new-a", nil)
		f.refusedUnchanged(t, false, []string{"security review", "the benchmark", "design review"}, func() composeRun { return f.graduateComponent(t, "new-a") },
			"the conformance pass of the port new-port with its suite conformance/new-port was made at the old digest "+old)
		f.staysBeta(t, "new-a")
	})
}

func TestRegistryGraduate(t *testing.T) {
	pieces := map[string]string{
		"security-review":         "the security review",
		"benchmark":               "the benchmark",
		"design-review":           "the design review",
		"conformance:beta-x-port": "the conformance pass of the port beta-x-port",
	}
	t.Run("ST-SUP-UC05-R03-T02 Graduation to ga removes the sunset date", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		if output := f.graduateComponent(t, "beta-x").accepted(t); !strings.Contains(output, "beta-x to ga") {
			t.Fatalf("graduate does not print ga:\n%s", output)
		}
		inspect := f.runAuthoring(t, f.root, []string{"STEGO_REGISTRY=" + f.root}, "registry", "inspect", "beta-x").accepted(t)
		if !strings.Contains(inspect, "Stage:     ga") || strings.Contains(inspect, "Sunset") {
			t.Fatalf("inspect does not show beta-x at ga with no sunset date:\n%s", inspect)
		}
	})
	t.Run("ST-SUP-UC05-R04-T01 Graduation to ga is refused for each missing piece of the bar, naming it", func(t *testing.T) {
		for _, missing := range []string{"security-review", "benchmark", "design-review", "conformance:beta-x-port"} {
			f := newGraduationFixture(t, "beta-x-port")
			f.recordQualityBar(t, "beta-x", []string{"beta-x-port"}, missing)
			var absent []string
			for kind, piece := range pieces {
				if kind != missing {
					absent = append(absent, piece)
				}
			}
			f.refusedUnchanged(t, false, absent, func() composeRun { return f.graduateComponent(t, "beta-x") }, "beta-x", pieces[missing]+" ", "is missing")
			f.staysBeta(t, "beta-x")
		}
	})
	t.Run("ST-SUP-UC05-R04-T02 Graduation to ga with no evidence names every missing piece at once", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") },
			"the security review is missing", "the benchmark is missing", "the design review is missing", "the conformance pass of the port beta-x-port with its suite conformance/beta-x-port is missing")
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R04-T03 Evidence at an old digest does not count for graduation", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		old := digestIn(t, f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})["security-review"])
		f.putFiles(t, map[string]string{"components/beta-x/templates/b.go.tmpl": "package {{service}}\n\n// Rows of {{entity}} in order; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"})
		var words []string
		for _, piece := range pieces {
			words = append(words, piece+" ")
		}
		run := f.refusedUnchanged(t, false, []string{"reference comparison"}, func() composeRun { return f.graduateComponent(t, "beta-x") }, words...)
		if strings.Count(run.stderr, "was made at the old digest "+old) != 4 {
			t.Fatalf("the refusal does not name each of the four pieces as made at the old digest %s:\n%s", old, run.stderr)
		}
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R04-T04 A component that provides two ports needs a conformance pass for each", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port", "beta-x-port-2")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port", "beta-x-port-2"}, "conformance:beta-x-port-2")
		f.refusedUnchanged(t, false, []string{"port beta-x-port with"}, func() composeRun { return f.graduateComponent(t, "beta-x") },
			"the conformance pass of the port beta-x-port-2 with its suite conformance/beta-x-port-2 is missing")
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R05-T01 Graduation to ga with no reference comparison is refused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"}, "reference-comparison")
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") }, "the reference comparison is missing")
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R05-T02 A reference comparison at an old contract set digest is stale", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		old := digestIn(t, f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})["reference-comparison"])
		f.putFiles(t, map[string]string{"components/beta-x/contracts/beta-x.yaml": "kind: contract\nname: beta-x\npromises: [reads its own writes, keeps order]\n"})
		run := f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") }, "the reference comparison of beta-x is stale", old)
		current := regexp.MustCompile(`the current digest is ([0-9a-f]{64})`).FindStringSubmatch(run.stderr)
		if current == nil || current[1] == old {
			t.Fatalf("the refusal does not name the current digest of the contract set beside the old one %s:\n%s", old, run.stderr)
		}
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R05-T03 Graduation is refused while a promise is undecided, naming each undecided promise", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"}, "reference-comparison")
		f.recordEvidencePiece(t, "beta-x", "reference-comparison", "references: [ref-1, ref-2]\npromises:\n"+
			"  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n"+
			"  - {reference: ref-2, promise: holds a million rows, verdict: declined, reason: no service of the fleet needs it}\n"+
			"  - {reference: ref-1, promise: replays its log}\n"+
			"  - {reference: ref-2, promise: answers in one millisecond}\n").accepted(t)
		f.refusedUnchanged(t, false, []string{"reads its own writes", "holds a million rows"}, func() composeRun { return f.graduateComponent(t, "beta-x") },
			"undecided", `"replays its log" of ref-1`, `"answers in one millisecond" of ref-2`)
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R05-T04 A comparison that decides every promise lets the component graduate", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"}, "reference-comparison")
		f.recordEvidencePiece(t, "beta-x", "reference-comparison", "references: [ref-1, ref-2]\npromises:\n"+
			"  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n"+
			"  - {reference: ref-2, promise: holds a million rows, verdict: declined, reason: no service of the fleet needs it}\n").accepted(t)
		f.graduateComponent(t, "beta-x").accepted(t)
		if stage := f.declaredStage(t, "beta-x"); stage != "ga" {
			t.Fatalf("beta-x is at %s after graduation, want ga", stage)
		}
	})
}

func TestRegistryEvidence(t *testing.T) {
	t.Run("ST-SUP-UC05-R07-T01 A benchmark of free text only is refused, naming what a figure must hold", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidencePiece(t, "beta-x", "benchmark", "beta-x answers faster than both references in every run we made, and it uses less memory.\n")
		}, "a figure needs a reference, a metric, a value, a unit and a better direction")
		if _, err := os.Stat(filepath.Join(f.root, "evidence", "beta-x.yaml")); err == nil {
			t.Fatal("the refused benchmark was recorded")
		}
	})
	t.Run("ST-SUP-UC05-R07-T02 A benchmark figure without its unit or its better direction is refused, naming the missing field", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		for _, figure := range []struct{ text, word string }{
			{"{reference: ref-1, metric: latency, value: 10, better: lower}", "has no unit"},
			{"{reference: ref-1, metric: latency, value: 10, unit: ms}", "has no better direction"},
			{"{reference: ref-1, metric: latency, value: 10, unit: ms, better: sideways}", `states the better direction "sideways"`},
		} {
			text := "figures:\n  - " + figure.text + "\n  - {reference: ref-2, metric: latency, value: 11, unit: ms, better: lower}\n"
			f.refusedUnchanged(t, false, []string{"figure 2"}, func() composeRun { return f.recordEvidencePiece(t, "beta-x", "benchmark", text) }, "the figure 1 (latency of ref-1)", figure.word)
		}
	})
	t.Run("ST-SUP-UC05-R07-T03 A benchmark with no figure for one of its references is refused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidencePiece(t, "beta-x", "benchmark", "figures:\n  - {reference: ref-1, metric: latency, value: 10, unit: ms, better: lower}\n")
		}, "no figure for the reference ref-2")
	})
	t.Run("ST-SUP-UC05-R07-T04 Each figure that regressed against the previous version is reported, and an improved one is not", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		figures := func(latency, throughput, memory string) string {
			return "figures:\n  - {reference: ref-1, metric: latency, value: " + latency + ", unit: ms, better: lower}\n" +
				"  - {reference: ref-2, metric: throughput, value: " + throughput + ", unit: requests per second, better: higher}\n" +
				"  - {reference: ref-1, metric: memory, value: " + memory + ", unit: MiB, better: lower}\n"
		}
		f.recordEvidencePiece(t, "beta-x", "benchmark", figures("10", "500", "40")).accepted(t)
		f.releaseComponent(t, "beta-x", "0.3.0").accepted(t)
		output := f.recordEvidencePiece(t, "beta-x", "benchmark", figures("12", "450", "30")).accepted(t)
		for _, word := range []string{"latency against ref-1 regressed from 10 ms at 0.2.0 to 12 ms at 0.3.0", "throughput against ref-2 regressed from 500 requests per second at 0.2.0 to 450 requests per second at 0.3.0"} {
			if !strings.Contains(output, word) {
				t.Fatalf("the benchmark of 0.3.0 does not report %q:\n%s", word, output)
			}
		}
		if strings.Contains(output, "memory") {
			t.Fatalf("the benchmark of 0.3.0 reports memory, which improved:\n%s", output)
		}
		// A second benchmark of 0.3.0 is still compared with the figures of 0.2.0, the previous version.
		again := f.recordEvidencePiece(t, "beta-x", "benchmark", figures("12", "450", "30")).accepted(t)
		if !strings.Contains(again, "latency against ref-1 regressed from 10 ms at 0.2.0 to 12 ms at 0.3.0") {
			t.Fatalf("a second benchmark of 0.3.0 is not compared with 0.2.0:\n%s", again)
		}
	})
}
