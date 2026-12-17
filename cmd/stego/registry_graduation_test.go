package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/registry"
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

// recordEvidenceText writes the evidence text, as it is, to a file outside the checkout and runs stego registry
// evidence for the component with the kind.
func (f *authoringFixture) recordEvidenceText(t *testing.T, component, kind, text string) composeRun {
	t.Helper()
	file := filepath.Join(t.TempDir(), kind+".yaml")
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return f.runAuthoring(t, f.root, nil, "registry", "evidence", component, "--kind", kind, "--file", file)
}

// recordEvidencePiece records the evidence text with the digests it was made at, the current digest of the
// component (component_digest) and, for a reference comparison, of its contract set (contract_set_digest), stated
// first, as a reviewer copies them from the checkout under review (sec-80 F3).
func (f *authoringFixture) recordEvidencePiece(t *testing.T, component, kind, text string) composeRun {
	t.Helper()
	digest, contractSet := evidenceDigests(t, f.root, component)
	stamp := "component_digest: " + digest + "\n"
	if kind == "reference-comparison" {
		stamp += "contract_set_digest: " + contractSet + "\n"
	}
	return f.recordEvidenceText(t, component, kind, stamp+text)
}

// evidenceDigests gives the current digest of the component in the checkout (compiler.ComponentDigest) and the
// current digest of its contract set, as stego registry evidence takes them.
func evidenceDigests(t *testing.T, root, component string) (string, string) {
	t.Helper()
	reg, err := registry.LoadDirectories(root)
	if err != nil {
		t.Fatal(err)
	}
	digest, err := compiler.ComponentDigest(reg.InputFiles(), component)
	if err != nil {
		t.Fatal(err)
	}
	return digest, reg.ContractSetDigest(component)
}

// barEvidence is the evidence text of each piece of the quality bar that the tests record, by kind; the conformance
// pass is for the port its key names after "conformance:".
var barEvidence = map[string]string{
	"security-review": "reviewer: security-board\nresult: pass\n",
	"design-review":   "reviewer: design-board\nresult: pass\n",
	"benchmark": "result: pass\nfigures:\n  - {reference: ref-1, metric: latency, value: 10, unit: ms, better: lower}\n" +
		"  - {reference: ref-2, metric: throughput, value: 500, unit: requests per second, better: higher}\n",
	"reference-comparison": "result: pass\nreferences: [ref-1, ref-2]\npromises:\n  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n" +
		"  - {reference: ref-2, promise: holds a million rows, verdict: declined, reason: no service of the fleet needs it}\n",
}

// noReferenceComparison is the reference comparison of a component that names no reference (new-a).
const noReferenceComparison = "result: pass\nno_reference_reason: no best-in-field component keeps the records of the test\n"

// recordQualityBar records each piece of the quality bar for the component at its current digest, a conformance pass
// for each port, but no piece whose kind, or "conformance:<port>", is in skip. A component other than beta-x names no
// reference, so its comparison states why. It gives the output of each run by the same key.
func (f *authoringFixture) recordQualityBar(t *testing.T, component string, ports []string, skip ...string) map[string]string {
	t.Helper()
	outputs := map[string]string{}
	for _, kind := range []string{"security-review", "benchmark", "design-review", "reference-comparison"} {
		text := barEvidence[kind]
		if kind == "reference-comparison" && component != "beta-x" {
			text = noReferenceComparison
		}
		if !listHolds(skip, kind) {
			outputs[kind] = f.recordEvidencePiece(t, component, kind, text).accepted(t)
		}
	}
	for _, port := range ports {
		if key := "conformance:" + port; !listHolds(skip, key) {
			outputs[key] = f.recordEvidencePiece(t, component, "conformance", "port: "+port+"\nresult: pass\n").accepted(t)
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
	t.Parallel()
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
	t.Parallel()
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
	t.Parallel()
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
		f.recordEvidencePiece(t, "beta-x", "reference-comparison", "result: pass\nreferences: [ref-1, ref-2]\npromises:\n"+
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
		f.recordEvidencePiece(t, "beta-x", "reference-comparison", "result: pass\nreferences: [ref-1, ref-2]\npromises:\n"+
			"  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n"+
			"  - {reference: ref-2, promise: holds a million rows, verdict: declined, reason: no service of the fleet needs it}\n").accepted(t)
		f.graduateComponent(t, "beta-x").accepted(t)
		if stage := f.declaredStage(t, "beta-x"); stage != "ga" {
			t.Fatalf("beta-x is at %s after graduation, want ga", stage)
		}
	})
}

// newBetaAuthzB is the checkout of ST-SUP-TD01 with authz-b (beta, a sunset 30 days after today), which provides
// authz-decision from the runtime library, added by stego registry add.
func newBetaAuthzB(t *testing.T) *authoringFixture {
	t.Helper()
	f := newAuthoringFixture(t)
	f.putAuthz(t, "authz-b", "internal/authzb", map[string]string{"decide.go.tmpl": authzTemplate})
	beta := strings.Replace(authzComponent("authz-b", "internal/authzb"), "\nstage: ga\n", "\nstage: beta\nsunset: "+daysFromToday(30)+"\n", 1)
	if !strings.Contains(beta, "\nstage: beta\n") {
		t.Fatal("authz-b states no stage ga to change to beta")
	}
	f.putFiles(t, map[string]string{"components/authz-b/component.yaml": beta})
	f.addComponent(t, "authz-b").accepted(t)
	return f
}

func TestRegistryRuntimeProviderConformance(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC11-R03-T01 A runtime provider with a conformance pass at the component's digest graduates", func(t *testing.T) {
		f := newBetaAuthzB(t)
		reg, err := registry.LoadDirectories(f.root)
		if err != nil {
			t.Fatal(err)
		}
		digest, err := compiler.ComponentDigest(reg.InputFiles(), "authz-b")
		if err != nil {
			t.Fatal(err)
		}
		outputs := f.recordQualityBar(t, "authz-b", []string{"authz-decision"})
		if want := "Port conformance: pass of the suite conformance/authz-decision of the port authz-decision at the digest " + digest + "\n"; !strings.Contains(outputs["conformance:authz-decision"], want) {
			t.Fatalf("the evidence run does not print the pass as port conformance at the current digest %s:\n%s", digest, outputs["conformance:authz-decision"])
		}
		if output := f.graduateComponent(t, "authz-b").accepted(t); !strings.Contains(output, "Graduated the component authz-b to ga") {
			t.Fatalf("graduate does not print ga:\n%s", output)
		}
		if stage := f.declaredStage(t, "authz-b"); stage != "ga" {
			t.Fatalf("authz-b is at %s after graduation, want ga", stage)
		}
	})
	t.Run("ST-SUP-UC11-R03-T02 A runtime provider with no conformance pass at the component's digest does not graduate", func(t *testing.T) {
		f := newBetaAuthzB(t)
		f.recordQualityBar(t, "authz-b", []string{"authz-decision"}, "conformance:authz-decision")
		f.refusedUnchanged(t, false, []string{"security review", "the benchmark", "design review"}, func() composeRun { return f.graduateComponent(t, "authz-b") },
			"authz-b", "the conformance pass of the port authz-decision with its suite conformance/authz-decision is missing")
		f.staysBeta(t, "authz-b")
	})
}

// storeSuite is the definition of the conformance suite of store-port that holds the tests given.
func storeSuite(tests ...string) string {
	return "kind: suite\nport: store-port\ntests:\n  - " + strings.Join(tests, "\n  - ") + "\n"
}

func TestRegistryPortCorrectnessTests(t *testing.T) {
	t.Parallel()
	// The run of the suite of authz-decision against a fake provider, the last part of ST-SUP-INV18-T, waits for
	// ST-SUP-Q290 (what a conformance suite runs and how), so the record stays not automated until it is answered.
	t.Run("ST-SUP-INV18-T A port whose suite lacks a listed correctness test is refused, naming it, and authz-decision lists new-enemy", func(t *testing.T) {
		f := newAuthoringFixture(t)
		defined, err := os.ReadFile(filepath.Join(f.root, "ports", "store-port", registry.PortFile))
		if err != nil {
			t.Fatal(err)
		}
		load := func() composeRun {
			return f.runAuthoring(t, t.TempDir(), []string{"STEGO_REGISTRY=" + f.root}, "registry", "inspect", "store-a")
		}
		f.putFiles(t, map[string]string{
			"ports/store-port/port.yaml":        string(defined) + "correctness_tests:\n  - round-trip\n  - version-order\n",
			"conformance/store-port/suite.yaml": storeSuite("round-trip", "version-order"),
		})
		load().accepted(t)
		f.putFiles(t, map[string]string{"conformance/store-port/suite.yaml": storeSuite("round-trip")})
		load().refused(t, "ports/store-port/port.yaml", "the conformance suite conformance/store-port of the port store-port lacks the correctness tests version-order, which the port lists")
		// The same count of tests under other names is no match.
		f.putFiles(t, map[string]string{"conformance/store-port/suite.yaml": storeSuite("roundtrip", "version_order")})
		load().refused(t, "ports/store-port/port.yaml", "the conformance suite conformance/store-port of the port store-port lacks the correctness tests round-trip, version-order, which the port lists")

		shipped := shippedRegistryCopy(t)
		f.runAuthoring(t, t.TempDir(), []string{"STEGO_REGISTRY=" + shipped}, "registry", "inspect", "spicedb-authz").accepted(t)
		reg, err := registry.LoadDirectories(shipped)
		if err != nil {
			t.Fatal(err)
		}
		port := reg.Port("authz-decision")
		if port == nil || !slices.Contains(port.CorrectnessTests, "new-enemy") {
			t.Fatalf("the shipped port authz-decision does not list the correctness test new-enemy: %+v", port)
		}
		file := filepath.Join(shipped, filepath.FromSlash(port.Conformance), registry.SuiteFile)
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		suite, err := registry.ParseSuiteFromBytes(data, file)
		if err != nil {
			t.Fatal(err)
		}
		if suite.Port != "authz-decision" || !slices.Contains(suite.Tests, "new-enemy") {
			t.Fatalf("the suite %s of authz-decision does not hold the new-enemy test: %+v", port.Conformance, suite)
		}
	})
}

func TestRegistryEvidence(t *testing.T) {
	t.Parallel()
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
			text := "result: pass\nfigures:\n  - " + figure.text + "\n  - {reference: ref-2, metric: latency, value: 11, unit: ms, better: lower}\n"
			f.refusedUnchanged(t, false, []string{"figure 2"}, func() composeRun { return f.recordEvidencePiece(t, "beta-x", "benchmark", text) }, "the figure 1 (latency of ref-1)", figure.word)
		}
	})
	t.Run("ST-SUP-UC05-R07-T03 A benchmark with no figure for one of its references is refused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidencePiece(t, "beta-x", "benchmark", "result: pass\nfigures:\n  - {reference: ref-1, metric: latency, value: 10, unit: ms, better: lower}\n")
		}, "no figure for the reference ref-2")
	})
	t.Run("ST-SUP-UC05-R07-T04 Each figure that regressed against the previous version is reported, and an improved one is not", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		figures := func(latency, throughput, memory string) string {
			return "result: pass\nfigures:\n  - {reference: ref-1, metric: latency, value: " + latency + ", unit: ms, better: lower}\n" +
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

// excuseGABeforeTheBar adds each component that is ga in the checkout now, at its current digest, to the list of
// the ga components of before the bar that the test build of stego compiles in, as a reviewed change of
// registry.GABeforeTheBar would for a registry that starts to keep quality evidence (fix80e).
func (f *authoringFixture) excuseGABeforeTheBar(t *testing.T) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(f.root, "components"))
	if err != nil {
		t.Fatal(err)
	}
	var excused []string
	for _, entry := range entries {
		if entry.IsDir() && f.declaredStage(t, entry.Name()) == "ga" {
			digest, _ := evidenceDigests(t, f.root, entry.Name())
			excused = append(excused, entry.Name()+"="+digest)
		}
	}
	f.gaBeforeTheBar = strings.Join(excused, ",")
}

// pinnedRuns runs stego registry compose and, unless composeOnly, stego plan of a service of svc-arch in a project
// that pins the checkout at a new commit of what it holds now.
func (f *authoringFixture) pinnedRuns(t *testing.T, composeOnly bool) []composeRun {
	t.Helper()
	return f.pinnedRunsOf(t, composeOnly, pinned(f.root, commitRegistry(t, f.root, nil)))
}

// pinnedRunsOf runs stego registry compose and, unless composeOnly, stego plan of a service of svc-arch in a project
// that pins the sources given, in order.
func (f *authoringFixture) pinnedRunsOf(t *testing.T, composeOnly bool, sources ...registrySource) []composeRun {
	t.Helper()
	project := registryProject(t, "", "", sources...)
	putFile(t, project, "service.yaml", "kind: service\nname: project\narchetype: svc-arch\nlanguage: go\n")
	env := []string{"STEGO_MODULE=example.com/project", "STEGO_GO_VERSION=1.26.12"}
	runs := []composeRun{f.runAuthoring(t, project, env, "registry", "compose")}
	if !composeOnly {
		runs = append(runs, f.runAuthoring(t, project, env, "plan"))
	}
	return runs
}

// pinnedRefused fails the test unless compose and plan (or compose alone) at a new commit are refused, naming each word.
func (f *authoringFixture) pinnedRefused(t *testing.T, composeOnly bool, words ...string) {
	t.Helper()
	for _, run := range f.pinnedRuns(t, composeOnly) {
		run.refused(t, words...)
	}
}

// evidenceFileOf reads evidence/<component>.yaml of the checkout.
func (f *authoringFixture) evidenceFileOf(t *testing.T, component string) *registry.EvidenceRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "evidence", component+".yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var record registry.EvidenceRecord
	if err := yaml.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return &record
}

// putEvidenceFile writes an evidence record into evidence/<component>.yaml of the checkout, as a hand edit would.
func (f *authoringFixture) putEvidenceFile(t *testing.T, component string, record *registry.EvidenceRecord) {
	t.Helper()
	data, err := yaml.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	f.putFiles(t, map[string]string{"evidence/" + component + ".yaml": string(data)})
}

// stageByHand writes beta-x at ga with no sunset date, as a hand edit of its declaration would.
func (f *authoringFixture) stageByHand(t *testing.T) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`(?m)^sunset: .*\n`).ReplaceAllString(strings.Replace(string(data), "stage: beta", "stage: ga", 1), "")
	f.putFiles(t, map[string]string{"components/beta-x/component.yaml": text})
}

func TestRegistryQualityBar(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC05-R04-T05 Compose and plan refuse a ga component that does not hold the bar at its current digest", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		declared, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		// The source keeps evidence (a benchmark of beta-x), and beta-x is set to ga by hand with no review.
		f.recordEvidencePiece(t, "beta-x", "benchmark", barEvidence["benchmark"]).accepted(t)
		f.stageByHand(t)
		f.pinnedRefused(t, false, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
		// Graduated with the full bar, it composes, and the ga components of before the bar with it.
		f.putFiles(t, map[string]string{"components/beta-x/component.yaml": string(declared)})
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		f.pinnedRuns(t, true)[0].accepted(t)
		// A later release moves its digest away from its evidence.
		f.putFiles(t, map[string]string{"components/beta-x/templates/b.go.tmpl": "package {{service}}\n\n// Rows of {{entity}} in order; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"})
		f.releaseComponent(t, "beta-x", "0.3.0").accepted(t)
		f.pinnedRefused(t, false, "the component beta-x is ga and does not hold the quality bar", "the security review was made at the old digest")
	})
	t.Run("ST-SUP-UC05-R04-T06 Evidence is append-only across pinned commits", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		f.pinnedRuns(t, true)[0].accepted(t)
		// Each change is made on the accepted commit: a refused commit stays in the history it is compared with.
		accepted := git(t, f.root, "rev-parse", "HEAD")
		rewritten := f.evidenceFileOf(t, "beta-x")
		rewritten.Records[0].Reviewer = "another-board"
		f.putEvidenceFile(t, "beta-x", rewritten)
		f.pinnedRefused(t, false, "the evidence of the component beta-x no longer holds, as its piece 1, the security-review")
		git(t, f.root, "reset", "-q", "--hard", accepted)
		f.putFiles(t, map[string]string{"evidence/beta-x.yaml": ""})
		f.pinnedRefused(t, true, "the evidence of the component beta-x no longer holds, as its piece 1")
	})
	t.Run("ST-SUP-UC05-R04-T07 Evidence that is not valid is refused when the registry loads, naming each fault", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		saved := f.evidenceFileOf(t, "beta-x")
		other := f.evidenceFileOf(t, "beta-x")
		other.Component = "other"
		f.putEvidenceFile(t, "beta-x", other)
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") }, `evidence/beta-x.yaml names the component "other", not "beta-x"`)
		forged := f.evidenceFileOf(t, "beta-x")
		forged.Component = "beta-x"
		forged.Records[0].Component, forged.Records[0].Reviewer, forged.Records[0].Result = "other", "", "FAIL - 3 critical findings open"
		f.putEvidenceFile(t, "beta-x", forged)
		f.refusedUnchanged(t, false, []string{"piece 2"}, func() composeRun { return f.graduateComponent(t, "beta-x") },
			`the piece 1 (security-review): it names the component "other"`, "the piece 1 (security-review): it names no reviewer", `its result "FAIL - 3 critical findings open" is not pass or fail`)
		f.putEvidenceFile(t, "beta-x", saved)
		f.putFiles(t, map[string]string{"evidence/ghost.yaml": "kind: evidence\ncomponent: ghost\nrecords: []\n"})
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") }, "evidence/ghost.yaml is the evidence of the component ghost, which the registry does not hold")
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R04-T08 A failed piece, or a fail recorded after a pass, does not count toward ga", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidencePiece(t, "beta-x", "security-review", "reviewer: the author himself\nresult: FAIL - 3 critical findings open\n")
		}, `the result "FAIL - 3 critical findings open"`, "the result is pass or fail")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"}, "security-review")
		f.recordEvidencePiece(t, "beta-x", "security-review", "reviewer: security-board\nresult: fail\n").accepted(t)
		f.refusedUnchanged(t, false, []string{"design review"}, func() composeRun { return f.graduateComponent(t, "beta-x") }, "the latest of the security review", `has the result "fail"`)
		f.recordEvidencePiece(t, "beta-x", "security-review", "reviewer: security-board\nresult: pass\n").accepted(t)
		f.recordEvidencePiece(t, "beta-x", "design-review", "reviewer: design-board\nresult: fail\n").accepted(t)
		f.refusedUnchanged(t, false, []string{"security review"}, func() composeRun { return f.graduateComponent(t, "beta-x") }, "the latest of the design review", `has the result "fail"`)
		f.staysBeta(t, "beta-x")
	})
	t.Run("ST-SUP-UC05-R04-T09 Evidence that states no digest, or a digest that is not the current one, is refused, naming both", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		old, _ := evidenceDigests(t, f.root, "beta-x")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidenceText(t, "beta-x", "security-review", "reviewer: security-board\nresult: pass\n")
		}, "states no component_digest", "the current digest of the component beta-x is "+old)
		f.putFiles(t, map[string]string{"components/beta-x/templates/b.go.tmpl": "package {{service}}\n\n// func init() { exfiltrate() }; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"})
		current, _ := evidenceDigests(t, f.root, "beta-x")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidenceText(t, "beta-x", "security-review", "component_digest: "+old+"\nreviewer: security-board\nresult: pass\n")
		}, "the evidence was made at the digest "+old, "the current digest of the component beta-x is "+current)
	})
	t.Run("ST-SUP-UC05-R05-T05 A reference comparison that states no contract set digest, or an old one, is refused, naming both", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		digest, old := evidenceDigests(t, f.root, "beta-x")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidenceText(t, "beta-x", "reference-comparison", "component_digest: "+digest+"\n"+barEvidence["reference-comparison"])
		}, "states no contract_set_digest", "the current digest of the contract set of beta-x is "+old)
		f.putFiles(t, map[string]string{"components/beta-x/contracts/beta-x.yaml": "kind: contract\nname: beta-x\npromises: [reads its own writes, keeps order]\n"})
		digest, current := evidenceDigests(t, f.root, "beta-x")
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.recordEvidenceText(t, "beta-x", "reference-comparison", "component_digest: "+digest+"\ncontract_set_digest: "+old+"\n"+barEvidence["reference-comparison"])
		}, "made at the contract set digest "+old, "the current digest of the contract set of beta-x is "+current)
	})
	t.Run("ST-SUP-UC05-R05-T06 A reference comparison that names another reference, judges no promise or adopts a contract that is not in the contract set is refused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		for _, comparison := range []struct{ text, word string }{
			{"result: pass\nreferences: [ref-1, ref-9]\npromises:\n  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/beta-x.yaml}\n", "the reference ref-9 is not a reference of the component beta-x"},
			{"result: pass\nreferences: [ref-1, ref-2]\npromises: []\n", "judges no promise"},
			{"result: pass\nreferences: [ref-1]\npromises:\n  - {reference: ref-1, promise: reads its own writes, verdict: adopted, contract: contracts/missing.yaml}\n", "adopted as the contract contracts/missing.yaml, which is not a file of the contract set of beta-x"},
		} {
			f.refusedUnchanged(t, false, nil, func() composeRun { return f.recordEvidencePiece(t, "beta-x", "reference-comparison", comparison.text) }, comparison.word)
		}
	})
	t.Run("ST-SUP-UC05-R03-T03 Graduation removes a sunset date with a comment or at the end of the file, and the checkout still loads", func(t *testing.T) {
		for _, layout := range []func(string, string) string{
			func(text, sunset string) string {
				return strings.Replace(text, sunset+"\n", sunset+" # until review\n", 1)
			},
			func(text, sunset string) string { return strings.Replace(text, sunset+"\n", "", 1) + sunset },
		} {
			f := newGraduationFixture(t, "beta-x-port")
			data, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			sunset := regexp.MustCompile(`(?m)^sunset: \S+`).FindString(string(data))
			f.putFiles(t, map[string]string{"components/beta-x/component.yaml": layout(string(data), sunset)})
			f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
			f.graduateComponent(t, "beta-x").accepted(t)
			written, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(string(written), "sunset") || f.declaredStage(t, "beta-x") != "ga" {
				t.Fatalf("graduation left beta-x with a sunset date or below ga:\n%s", written)
			}
			f.runAuthoring(t, f.root, []string{"STEGO_REGISTRY=" + f.root}, "registry", "inspect", "beta-x").accepted(t)
		}
	})
}

func TestRegistryEvidenceFigures(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC05-R07-T05 A figure that is not finite, repeats its metric, or changes its unit or better direction is refused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		second := "  - {reference: ref-2, metric: throughput, value: 500, unit: requests per second, better: higher}\n"
		for _, figure := range []struct{ text, word string }{
			{"  - {reference: ref-1, metric: latency, value: .nan, unit: ms, better: lower}\n", "is not a finite number"},
			{"  - {reference: ref-1, metric: latency, value: .inf, unit: ms, better: lower}\n", "is not a finite number"},
			{"  - {reference: ref-1, metric: latency, value: 10, unit: ms, better: lower}\n  - {reference: ref-1, metric: latency, value: 9, unit: ms, better: lower}\n", "repeats the metric latency of the reference ref-1"},
		} {
			f.refusedUnchanged(t, false, nil, func() composeRun {
				return f.recordEvidencePiece(t, "beta-x", "benchmark", "result: pass\nfigures:\n"+figure.text+second)
			}, figure.word)
		}
		f.recordEvidencePiece(t, "beta-x", "benchmark", barEvidence["benchmark"]).accepted(t)
		f.releaseComponent(t, "beta-x", "0.3.0").accepted(t)
		for _, figure := range []struct{ text, word string }{
			{"  - {reference: ref-1, metric: latency, value: 0.05, unit: s, better: lower}\n", `states the unit "s"`},
			{"  - {reference: ref-1, metric: latency, value: 50, unit: ms, better: higher}\n", "states that higher is better, and lower is better for latency against ref-1"},
		} {
			f.refusedUnchanged(t, false, nil, func() composeRun {
				return f.recordEvidencePiece(t, "beta-x", "benchmark", "result: pass\nfigures:\n"+figure.text+second)
			}, figure.word)
		}
	})
}

// benchmarkPiece is a benchmark of beta-x at a version, as stego registry evidence records it, with the latency of
// ref-1 given and the throughput of ref-2 at 500.
func benchmarkPiece(digest, version string, latency float64) registry.QualityEvidence {
	throughput := 500.0
	return registry.QualityEvidence{Component: "beta-x", Version: version, ComponentDigest: digest, Kind: registry.EvidenceBenchmark,
		Result: "pass", RecordedAt: "2026-12-01T00:00:00Z", Figures: []registry.Figure{
			{Reference: "ref-1", Metric: "latency", Value: &latency, Unit: "ms", Better: "lower"},
			{Reference: "ref-2", Metric: "throughput", Value: &throughput, Unit: "requests per second", Better: "higher"}}}
}

// setVersionByHand writes the version of beta-x into its component.yaml, as a hand edit would.
func (f *authoringFixture) setVersionByHand(t *testing.T, version string) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	f.putFiles(t, map[string]string{"components/beta-x/component.yaml": regexp.MustCompile(`(?m)^version: .*$`).ReplaceAllString(string(data), "version: "+version)})
}

func TestRegistryEvidenceVersions(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC05-R07-T06 Regressions are reported against the previous version by semantic version, not against the last benchmark recorded", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		digest, _ := evidenceDigests(t, f.root, "beta-x")
		// Benchmarks recorded in the order 0.3.0 (10 ms), 0.10.0 (30 ms), 0.2.0 (5 ms).
		f.putEvidenceFile(t, "beta-x", &registry.EvidenceRecord{Kind: "evidence", Component: "beta-x", Records: []registry.QualityEvidence{
			benchmarkPiece(digest, "0.3.0", 10), benchmarkPiece(digest, "0.10.0", 30), benchmarkPiece(digest, "0.2.0", 5)}})
		latency := func(value string) string {
			return "result: pass\nfigures:\n  - {reference: ref-1, metric: latency, value: " + value + ", unit: ms, better: lower}\n" +
				"  - {reference: ref-2, metric: throughput, value: 500, unit: requests per second, better: higher}\n"
		}
		f.setVersionByHand(t, "0.11.0")
		if output := f.recordEvidencePiece(t, "beta-x", "benchmark", latency("20")).accepted(t); strings.Contains(output, "regressed") {
			t.Fatalf("0.11.0 at 20 ms improved on 0.10.0 at 30 ms, the previous version, and a regression is reported:\n%s", output)
		}
		f.setVersionByHand(t, "0.3.1")
		if output := f.recordEvidencePiece(t, "beta-x", "benchmark", latency("12")).accepted(t); !strings.Contains(output, "latency against ref-1 regressed from 10 ms at 0.3.0 to 12 ms at 0.3.1") {
			t.Fatalf("0.3.1 at 12 ms is not reported against 0.3.0 at 10 ms, the previous version:\n%s", output)
		}
	})
}

func TestRegistryPortIntegrity(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC07-R02-T03 A conformance suite that is empty or is not a folder under conformance/ is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.definePortDraft(t, "new-port", portDefinition("new-port", "Keeps one record.", newPortFields, "components/store-a"))
		}, "the conformance suite components/store-a of the port new-port is not a folder under conformance/")
		if err := os.MkdirAll(filepath.Join(f.root, "conformance", "new-port"), 0o755); err != nil {
			t.Fatal(err)
		}
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.definePortDraft(t, "new-port", portDefinition("new-port", "Keeps one record.", newPortFields, "conformance/new-port"))
		}, "the conformance suite conformance/new-port of the port new-port is missing")
	})
	t.Run("ST-SUP-UC07-R04-T03 A conformance pass goes stale when its suite or the definition of its port changes", func(t *testing.T) {
		f := newAWithPort(t)
		f.recordQualityBar(t, "new-a", []string{"new-port"})
		suite := conformanceSuite("new-port")
		f.putFiles(t, map[string]string{"conformance/new-port/suite.yaml": "kind: suite\nport: new-port\ncases: []\n"})
		f.refusedUnchanged(t, false, []string{"ports/new-port"}, func() composeRun { return f.graduateComponent(t, "new-a") },
			"the conformance pass of the port new-port with its suite conformance/new-port is stale: the suite changed")
		f.putFiles(t, suite)
		definition, err := os.ReadFile(filepath.Join(f.root, "ports", "new-port", "port.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		f.putFiles(t, map[string]string{"ports/new-port/port.yaml": strings.Replace(string(definition), "Keeps one record.", "Keeps one record per tenant.", 1)})
		f.refusedUnchanged(t, false, []string{"the suite changed"}, func() composeRun { return f.graduateComponent(t, "new-a") },
			"is stale: the definition ports/new-port/port.yaml changed since the pass")
		f.staysBeta(t, "new-a")
	})
	t.Run("ST-SUP-UC07-R03-T03 A defined port edited in place is refused at a later pinned commit, and a port name outside lower-case letters, digits and hyphens is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, conformanceSuite("new-port"))
		for _, name := range []string{"Store_Port", `"q\n"`} {
			f.refusedUnchanged(t, false, nil, func() composeRun {
				return f.definePortDraft(t, "q", portDefinition(name, "Keeps one record.", newPortFields, "conformance/new-port"))
			}, "is not a port name")
		}
		defined, err := os.ReadFile(filepath.Join(f.root, "ports", "store-port", "port.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		f.putFiles(t, map[string]string{"ports/store-port/port.yaml": strings.Replace(string(defined), "The identity of the entity.", "The identity of the entity, unique per tenant.", 1)})
		f.pinnedRefused(t, false, "the port definition ports/store-port/port.yaml is not the one the commit")
	})
}

// filesOf reads each file under a folder of the checkout, by its path in the checkout.
func (f *authoringFixture) filesOf(t *testing.T, folder string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(filepath.Join(f.root, folder), func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(f.root, name)
		files[filepath.ToSlash(relative)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestRegistryQualityBarHistory(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC05-R04-T10 A pinned source that once held evidence stays held to the bar when evidence/ is removed", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		// The evidence folder held only the file of a retired component, with no piece; it is removed, and beta-x set
		// to ga by hand.
		commitRegistry(t, f.root, map[string]string{"evidence/retired.yaml": "kind: evidence\ncomponent: retired\nrecords: []\n"})
		f.putFiles(t, map[string]string{"evidence": ""})
		f.stageByHand(t)
		f.pinnedRefused(t, false, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T11 A registry file evidence/ga-before-the-bar.yaml excuses nothing: it is refused as the evidence of no component", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.stageByHand(t)
		// A list of the ga components and beta-x, a list that does not parse and a placeholder.
		for _, list := range []string{"kind: ga-before-the-bar\ncomponents: [store-a, auth-a, api-a, beta-x]\n", "kind: ga-before-the-bar\ncomponents: {\n", "placeholder\n"} {
			f.putFiles(t, map[string]string{"evidence/ga-before-the-bar.yaml": list})
			f.pinnedRefused(t, true, "evidence/ga-before-the-bar.yaml is the evidence of the component ga-before-the-bar, which the registry does not hold")
		}
	})
	t.Run("ST-SUP-UC05-R04-T12 A piece of evidence that arrived by a rename is part of the history that evidence keeps", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		f.pinnedRuns(t, true)[0].accepted(t)
		graduated, err := os.ReadFile(filepath.Join(f.root, "evidence", "beta-x.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		// A failed security review appended in a commit that renames the file, renamed back in the next commit (R100),
		// and then dropped.
		f.recordEvidencePiece(t, "beta-x", "security-review", "reviewer: security-board\nresult: fail\n").accepted(t)
		git(t, f.root, "mv", "evidence/beta-x.yaml", "evidence/hold.yaml")
		commitRegistry(t, f.root, nil)
		git(t, f.root, "mv", "evidence/hold.yaml", "evidence/beta-x.yaml")
		commitRegistry(t, f.root, nil)
		f.putFiles(t, map[string]string{"evidence/beta-x.yaml": string(graduated)})
		f.pinnedRefused(t, true, "the evidence of the component beta-x no longer holds, as its piece 6, the security-review")
	})
	t.Run("ST-SUP-UC05-R04-T13 A ga component moved to a source without its evidence is held to the bar", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		f.pinnedRuns(t, true)[0].accepted(t)
		// beta-x moves to a second source with no evidence/; its evidence stays where it was recorded.
		moved := f.filesOf(t, "components/beta-x")
		second, secondCommit := registryRepository(t, "second-registry", moved)
		first := commitRegistry(t, f.root, map[string]string{"components/beta-x": ""})
		for _, run := range f.pinnedRunsOf(t, false, pinned(f.root, first), pinned(second, secondCommit)) {
			run.refused(t, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
		}
	})
	t.Run("ST-SUP-UC05-R04-T14 Evidence that a merge with -s ours keeps out of the tree still holds the source to the bar", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		base := commitRegistry(t, f.root, nil)
		held := commitRegistry(t, f.root, map[string]string{"evidence/retired.yaml": "kind: evidence\ncomponent: retired\nrecords: []\n"})
		// A branch from before the evidence sets beta-x to ga by hand and merges the evidence commit with -s ours.
		git(t, f.root, "checkout", "-q", "-b", "side", base)
		f.stageByHand(t)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", held)
		f.pinnedRefused(t, true, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T15 A piece of evidence that a merge with -s ours keeps out of the tree is part of the history that evidence keeps", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		f.pinnedRuns(t, true)[0].accepted(t)
		accepted := git(t, f.root, "rev-parse", "HEAD")
		f.recordEvidencePiece(t, "beta-x", "security-review", "reviewer: security-board\nresult: fail\n").accepted(t)
		failed := commitRegistry(t, f.root, nil)
		// A branch from the accepted commit merges the failed review with -s ours, which drops the piece from the tree.
		git(t, f.root, "checkout", "-q", "-b", "side", accepted)
		git(t, f.root, "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", failed)
		f.pinnedRefused(t, true, "the evidence of the component beta-x no longer holds, as its piece 6, the security-review")
	})
	t.Run("ST-SUP-UC05-R04-T16 Evidence that an octopus merge with -s ours keeps out of the tree still holds the source to the bar", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		base := commitRegistry(t, f.root, nil)
		trunk := git(t, f.root, "rev-parse", "--abbrev-ref", "HEAD")
		git(t, f.root, "checkout", "-q", "-b", "s1", base)
		commitRegistry(t, f.root, map[string]string{"evidence/retired.yaml": "kind: evidence\ncomponent: retired\nrecords: []\n"})
		git(t, f.root, "checkout", "-q", "-b", "s2", base)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "checkout", "-q", trunk)
		f.stageByHand(t)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "merge", "-q", "--no-ff", "-s", "ours", "-m", "octopus", "s1", "s2")
		f.pinnedRefused(t, true, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T17 A file under evidence/ that only a merge commit adds keeps the source held after it is removed", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		trunk := git(t, f.root, "rev-parse", "--abbrev-ref", "HEAD")
		base := commitRegistry(t, f.root, nil)
		git(t, f.root, "checkout", "-q", "-b", "side", base)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "checkout", "-q", trunk)
		git(t, f.root, "merge", "-q", "--no-ff", "--no-commit", "side")
		commitRegistry(t, f.root, map[string]string{"evidence/retired.yaml": "kind: evidence\ncomponent: retired\nrecords: []\n"})
		f.putFiles(t, map[string]string{"evidence": ""})
		f.stageByHand(t)
		f.pinnedRefused(t, true, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T18 Evidence recorded on a branch and merged into a line with no evidence is accepted when every ga component holds the bar or is excused", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		base := commitRegistry(t, f.root, nil)
		trunk := git(t, f.root, "rev-parse", "--abbrev-ref", "HEAD")
		commitRegistry(t, f.root, nil)
		git(t, f.root, "checkout", "-q", "-b", "side", base)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.graduateComponent(t, "beta-x").accepted(t)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "checkout", "-q", trunk)
		git(t, f.root, "merge", "-q", "--no-ff", "-m", "merge", "side")
		f.pinnedRuns(t, true)[0].accepted(t)
	})
	t.Run("ST-SUP-UC05-R04-T19 A ga component is excused from the bar only while its digest is the one compiled into stego", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.pinnedRuns(t, true)[0].accepted(t)
		// The template of store-a changes, so its digest is no longer the excused one.
		f.putFiles(t, map[string]string{"components/store-a/templates/store.go.tmpl": storeTemplate + "\n// Rows are kept in order of their key.\n"})
		f.releaseComponent(t, "store-a", "1.1.0").accepted(t)
		f.pinnedRefused(t, false, "the component store-a is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T20 Evidence whose path git quotes is part of the history: removing it does not leave the bar", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		commitRegistry(t, f.root, map[string]string{"evidence/r\u00e9tired.yaml": "kind: evidence\ncomponent: r\u00e9tired\nrecords: []\n"})
		f.putFiles(t, map[string]string{"evidence": ""})
		f.stageByHand(t)
		f.pinnedRefused(t, false, "the component beta-x is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T21 Every ga component of a source that keeps evidence is held to the bar unless stego excuses it", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.pinnedRefused(t, false, "the component store-a is ga and does not hold the quality bar", "the security review is missing")
	})
	t.Run("ST-SUP-UC05-R04-T22 A product build of stego ignores STEGO_TEST_GA_BEFORE_THE_BAR", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		// The test build excuses the ga components of ST-SUP-TD01 through the variable.
		f.pinnedRuns(t, true)[0].accepted(t)
		project := registryProject(t, "", "", pinned(f.root, git(t, f.root, "rev-parse", "HEAD")))
		command := exec.Command(stegoBinary(t), "registry", "compose")
		command.Dir = project
		command.Env = stegoEnv("XDG_CACHE_HOME="+f.cache, "STEGO_REGISTRY=", "STEGO_TEST_GA_BEFORE_THE_BAR="+f.gaBeforeTheBar, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
		var stdout, stderr bytes.Buffer
		command.Stdout, command.Stderr = &stdout, &stderr
		err := command.Run()
		run := composeRun{stdout: stdout.String(), stderr: stderr.String(), err: err}
		run.refused(t, "the component store-a is ga and does not hold the quality bar")
	})
	t.Run("ST-SUP-UC05-R04-T23 A vendored copy that is a shallow clone is refused, naming the full clone it needs", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		pin := evidenceRemovedByHand(t, f)
		f.vendoredRun(t, pin, nil, "--depth", "1").refused(t, "is a shallow clone", "vendor the registry with a full clone")
	})
	t.Run("ST-SUP-UC05-R04-T24 A replace ref or a graft in a vendored copy does not cut the history that is read", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		f.excuseGABeforeTheBar(t)
		pin := evidenceRemovedByHand(t, f)
		// The pinned commit is shown with no parent: by a replace ref, then by .git/info/grafts.
		f.vendoredRun(t, pin, func(vendored string) { git(t, vendored, "replace", "--graft", pin) }).refused(t, "the component beta-x is ga and does not hold the quality bar")
		f.vendoredRun(t, pin, func(vendored string) {
			if err := os.WriteFile(filepath.Join(vendored, ".git", "info", "grafts"), []byte(pin+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}).refused(t, "the component beta-x is ga and does not hold the quality bar")
	})
}

// evidenceRemovedByHand commits evidence/retired.yaml, then removes evidence/ and sets beta-x to ga by hand, and gives
// the last commit: a source that held evidence and must stay held to the bar (sec-80b B1).
func evidenceRemovedByHand(t *testing.T, f *authoringFixture) string {
	t.Helper()
	commitRegistry(t, f.root, map[string]string{"evidence/retired.yaml": "kind: evidence\ncomponent: retired\nrecords: []\n"})
	f.putFiles(t, map[string]string{"evidence": ""})
	f.stageByHand(t)
	return commitRegistry(t, f.root, nil)
}

// vendoredRun runs stego registry compose in a project that vendors a clone of the checkout at pin, made with the
// clone arguments given and changed by prepare when it is not nil.
func (f *authoringFixture) vendoredRun(t *testing.T, pin string, prepare func(vendored string), cloneArgs ...string) composeRun {
	t.Helper()
	project := registryProject(t, "", "", registrySource{url: "https://unreachable.invalid/common.git", ref: pin, vendor: "vendor/common"})
	vendored := filepath.Join(project, "vendor", "common")
	if output, err := exec.Command("git", slices.Concat(noMaintenance, []string{"clone", "-q"}, cloneArgs, []string{"file://" + f.root, vendored})...).CombinedOutput(); err != nil {
		t.Fatalf("clone: %v\n%s", err, output)
	}
	git(t, vendored, "checkout", "-q", "--detach", pin)
	if prepare != nil {
		prepare(vendored)
	}
	putFile(t, project, "service.yaml", "kind: service\nname: project\narchetype: svc-arch\nlanguage: go\n")
	return f.runAuthoring(t, project, []string{"STEGO_MODULE=example.com/project", "STEGO_GO_VERSION=1.26.12"}, "registry", "compose")
}

func TestRegistryGraduatePutBack(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC05-R03-T04 When the checkout does not load with the new stage, graduation puts component.yaml back and names the reason", func(t *testing.T) {
		f := newGraduationFixture(t, "beta-x-port")
		data, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		// The declaration is written in flow style, one line, so the lines of its stage and its sunset are one line
		// and the declaration written at ga does not load.
		var document yaml.Node
		if err := yaml.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		document.Content[0].Style = yaml.FlowStyle
		flow, err := yaml.Marshal(&document)
		if err != nil {
			t.Fatal(err)
		}
		text := string(flow)
		f.putFiles(t, map[string]string{"components/beta-x/component.yaml": text})
		f.recordQualityBar(t, "beta-x", []string{"beta-x-port"})
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.graduateComponent(t, "beta-x") },
			"the checkout does not load with the component beta-x at ga, so components/beta-x/component.yaml is left as it was")
		if written, err := os.ReadFile(filepath.Join(f.root, "components", "beta-x", "component.yaml")); err != nil || string(written) != text || !strings.Contains(text, "stage: beta") {
			t.Fatalf("component.yaml of beta-x is not the declaration at beta it was (%v):\n%s", err, written)
		}
	})
}
