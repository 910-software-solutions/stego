package delivery

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The pins of the ci-pipeline component of the tests, two sets: each provider's pinned pipeline, pinned STEGO checks
// and trusted signer, as WriteDelivery gets them from the registry.
var (
	firstPins = map[string]PipelinePins{
		GitHubActions: {Pipeline: "platform/pipelines/.github/workflows/stego.yml@" + strings.Repeat("a1", 20),
			Checks: "platform/stego-checks@" + strings.Repeat("b2", 20), Signer: "https://github.com/platform/pipelines/.github/workflows/stego.yml@refs/heads/main"},
		Konflux: {Pipeline: "quay.io/konflux-ci/tekton-catalog/pipeline-docker-build@sha256:" + strings.Repeat("c3", 32),
			Checks: "quay.io/platform/stego-checks-bundle@sha256:" + strings.Repeat("d4", 32), Signer: "k8s://openshift-pipelines/signing-secrets"},
	}
	secondPins = map[string]PipelinePins{
		GitHubActions: {Pipeline: "platform/pipelines-v2/.github/workflows/stego.yml@" + strings.Repeat("e5", 20),
			Checks: "platform/stego-checks-v2@" + strings.Repeat("f6", 20), Signer: "https://github.com/platform-v2/release/.github/workflows/sign.yml@refs/heads/release"},
		Konflux: {Pipeline: "quay.io/konflux-ci/tekton-catalog/pipeline-docker-build-v2@sha256:" + strings.Repeat("a7", 32),
			Checks: "quay.io/platform/stego-checks-bundle-v2@sha256:" + strings.Repeat("b8", 32), Signer: "k8s://openshift-pipelines-v2/chains-key"},
	}
)

// pipelineOf writes the delivery of the service orders for the provider with the pins and gives its CI file.
func pipelineOf(t *testing.T, provider string, pins map[string]PipelinePins) (string, []byte) {
	t.Helper()
	written, err := WriteDelivery("orders", testRelease, workerRequirements(t), &healthCheckProbes, nil, WorkerShutdown{}, ContainerSource{OutputDir: "out"}, nil, provider, pins)
	if err != nil {
		t.Fatalf("%s: %v", provider, err)
	}
	path := PipelineFile(provider, "orders")
	data, held := written.Files[path]
	if !held {
		t.Fatalf("%s: the delivery writes no CI file %s", provider, path)
	}
	return path, data
}

// The pins that ST-DLV-INV03 and ST-DLV-SP02 accept, written here apart from the patterns of pipeline.go so that a
// weaker pattern in the code is caught (security review sec-87 W1): a location at a full 40-character lower-case
// commit, or a reference at a sha256 digest of 64 lower-case hex digits; a location holds no '$', '{' or '}', so
// no expression of the CI provider (security review sec-93 C1).
var (
	wantCommit = regexp.MustCompile(`^[^@\s${}]+@[0-9a-f]{40}$`)
	wantDigest = regexp.MustCompile(`^[^@\s${}]+@sha256:[0-9a-f]{64}$`)
)

// wantPinned tells whether a pin of the provider is pinned as the invariant says: the hosted pipeline and the hosted
// STEGO checks each at a commit, as the registry's ci-pipeline component names them, and both Konflux bundles at a
// digest (security review sec-93 C1).
func wantPinned(provider, which, value string) bool {
	if provider == Konflux {
		return wantDigest.MatchString(value)
	}
	return wantCommit.MatchString(value)
}

// loosePins are references that are not pinned: a branch, a tag, a short or a 39-character commit, a mutable image
// tag, a digest of 63 hex digits and an upper-case digest.
func loosePins(reference string) map[string]string {
	name := strings.SplitN(reference, "@", 2)[0]
	return map[string]string{
		"branch":            name + "@main",
		"tag":               name + "@v1",
		"7-char commit":     name + "@" + strings.Repeat("a", 7),
		"39-char commit":    name + "@" + strings.Repeat("a", 39),
		"mutable tag":       name + ":latest",
		"63-hex digest":     name + "@sha256:" + strings.Repeat("a", 63),
		"upper-case digest": name + "@sha256:" + strings.Repeat("A", 64),
	}
}

// signersOf gives every trusted-signer value of a CI file: the with of each hosted job, or the params of the run.
func signersOf(t *testing.T, provider string, data []byte) []string {
	t.Helper()
	var file map[string]any
	if err := yaml.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	var signers []string
	if provider != Konflux {
		walkValues(file, "", func(at, key string, value any) {
			if key == "trusted-signer" {
				signers = append(signers, fmt.Sprint(value))
			}
		})
		return signers
	}
	// Every parameter list of the run, the bundle resolver's included.
	walkValues(file, "", func(at, key string, value any) {
		params, ok := value.([]any)
		if key != "params" || !ok {
			return
		}
		for _, p := range params {
			if p, ok := p.(map[string]any); ok && p["name"] == "trusted-signer" {
				signers = append(signers, fmt.Sprint(p["value"]))
			}
		}
	})
	return signers
}

// pinValues gives the three values of a set of pins.
func pinValues(pins PipelinePins) []string { return []string{pins.Pipeline, pins.Checks, pins.Signer} }

func TestDeliveryPipelineInvariants(t *testing.T) {
	t.Run("ST-DLV-INV03-T The CI file holds only the pinned call to the shared pipeline and to the STEGO checks", func(t *testing.T) {
		// The hosted CI file: the two jobs of ST-DLV-Q16 (A), each only a call of the shared pipeline at its commit
		// with the pinned STEGO checks, and nothing of its own.
		_, data := pipelineOf(t, GitHubActions, firstPins)
		var workflow map[string]any
		if err := yaml.Unmarshal(data, &workflow); err != nil {
			t.Fatal(err)
		}
		for key := range workflow {
			if !slices.Contains([]string{"name", "on", "permissions", "jobs"}, key) {
				t.Errorf("the hosted CI file holds the top-level field %s", key)
			}
		}
		jobs, _ := workflow["jobs"].(map[string]any)
		if len(jobs) != 2 || jobs["check"] == nil || jobs["release"] == nil {
			t.Fatalf("the hosted CI file holds the jobs %v, want check and release", jobs)
		}
		for name, held := range jobs {
			job := held.(map[string]any)
			for key := range job {
				if !slices.Contains([]string{"if", "uses", "permissions", "with"}, key) {
					t.Errorf("the job %s holds the field %s: a step, a script or a runner of its own", name, key)
				}
			}
			uses, _ := job["uses"].(string)
			if !wantPinned(GitHubActions, "pipeline", uses) {
				t.Errorf("the job %s calls %q, not a location at a 40-character commit", name, uses)
			}
			with, _ := job["with"].(map[string]any)
			if checks, _ := with["stego-checks"].(string); !wantPinned(GitHubActions, "checks", checks) {
				t.Errorf("the job %s passes the STEGO checks %q, not pinned", name, checks)
			}
		}

		// The Konflux PipelineRun: the standard pipeline bundle and the STEGO checks bundle each by a sha256 digest,
		// with no inline pipeline, task or script.
		_, data = pipelineOf(t, Konflux, firstPins)
		var run map[string]any
		if err := yaml.Unmarshal(data, &run); err != nil {
			t.Fatal(err)
		}
		spec, _ := run["spec"].(map[string]any)
		for key := range spec {
			if key != "pipelineRef" && key != "params" {
				t.Errorf("the PipelineRun spec holds %s: an inline pipeline or task", key)
			}
		}
		walkValues(run, "PipelineRun", func(at, key string, value any) {
			if slices.Contains([]string{"pipelineSpec", "taskSpec", "taskRef", "steps", "script", "workspaces"}, key) {
				t.Errorf("the PipelineRun holds %s at %s", key, at)
			}
		})
		ref, _ := spec["pipelineRef"].(map[string]any)
		var bundle, checks string
		for _, p := range ref["params"].([]any) {
			if p := p.(map[string]any); p["name"] == "bundle" {
				bundle, _ = p["value"].(string)
			}
		}
		for _, p := range spec["params"].([]any) {
			if p := p.(map[string]any); p["name"] == "stego-checks" {
				checks, _ = p["value"].(string)
			}
		}
		if !wantPinned(Konflux, "pipeline", bundle) || !wantPinned(Konflux, "checks", checks) {
			t.Errorf("the PipelineRun references the bundle %q and the checks %q, not each by a sha256 digest", bundle, checks)
		}

		// A second registry with other pins: each file differs only in the lines that hold a pin.
		for _, provider := range []string{GitHubActions, Konflux} {
			_, first := pipelineOf(t, provider, firstPins)
			_, second := pipelineOf(t, provider, secondPins)
			a, b := strings.Split(string(first), "\n"), strings.Split(string(second), "\n")
			if len(a) != len(b) {
				t.Errorf("%s: the files of the two registries have %d and %d lines", provider, len(a), len(b))
				continue
			}
			for i := range a {
				if a[i] == b[i] {
					continue
				}
				pinned := func(line string, pins PipelinePins) bool {
					return slices.ContainsFunc(pinValues(pins), func(pin string) bool { return strings.Contains(line, pin) })
				}
				if !pinned(a[i], firstPins[provider]) || !pinned(b[i], secondPins[provider]) {
					t.Errorf("%s: the line %d differs and holds no pin: %q / %q", provider, i+1, a[i], b[i])
				}
			}
		}
		// A reference that is not pinned is refused, for the pipeline and the checks of each provider; a Konflux
		// bundle at a commit is refused too, since Konflux takes a digest only, and a hosted reference at a digest,
		// since the hosted provider takes a commit only. A location that holds an expression of the CI provider is
		// refused at either pin (security review sec-93 C1).
		for _, provider := range []string{GitHubActions, Konflux} {
			for _, which := range []string{"pipeline", "checks"} {
				cases := loosePins(firstPins[provider].Pipeline)
				location, pin, _ := strings.Cut(firstPins[provider].Pipeline, "@")
				if provider == Konflux {
					cases["commit on Konflux"] = location + "@" + strings.Repeat("a", 40)
				} else {
					cases["digest on the hosted provider"] = location + "@sha256:" + strings.Repeat("a", 64)
				}
				cases["expression in the location"] = "o/${{github.event.head_commit.message}}/x.yml@" + pin
				cases["dollar in the location"] = "o/$x/x.yml@" + pin
				cases["open brace in the location"] = "o/{x/x.yml@" + pin
				cases["close brace in the location"] = "o/x}/x.yml@" + pin
				for kind, reference := range cases {
					if wantPinned(provider, which, reference) {
						t.Fatalf("the test case %s %q is pinned", kind, reference)
					}
					loose := firstPins[provider]
					if which == "pipeline" {
						loose.Pipeline = reference
					} else {
						loose.Checks = reference
					}
					// WritePipeline refuses the pin itself, before it writes the file, not only when the file does not read
					// back.
					if _, err := WritePipeline("orders", provider, loose); err == nil {
						t.Errorf("%s: WritePipeline accepts the %s %q (%s)", provider, which, reference, kind)
					} else if !strings.Contains(err.Error(), "are not each pinned by") || strings.Contains(err.Error(), "does not read back") {
						t.Errorf("%s: WritePipeline refuses the %s %q (%s) with %q, not for its pin", provider, which, reference, kind, err)
					}
				}
			}
		}
		// A hosted CI file whose pipeline or checks is changed to a digest, or to a location with an expression, does
		// not read back: LoadPipeline takes the same kind of pin as WritePipeline (security review sec-93 C1).
		_, hosted := pipelineOf(t, GitHubActions, firstPins)
		for _, pin := range []string{firstPins[GitHubActions].Pipeline, firstPins[GitHubActions].Checks} {
			location, _, _ := strings.Cut(pin, "@")
			for kind, changed := range map[string]string{
				"digest":     location + "@sha256:" + strings.Repeat("a", 64),
				"expression": "o/${{github.event.head_commit.message}}/x.yml@" + strings.Repeat("a", 40),
			} {
				data := strings.ReplaceAll(string(hosted), pin, changed)
				if data == string(hosted) {
					t.Fatalf("the hosted CI file does not hold the pin %q", pin)
				}
				if _, err := LoadPipeline(GitHubActions, []byte(data)); err == nil {
					t.Errorf("LoadPipeline accepts the hosted CI file with %q (%s) for %q", changed, kind, pin)
				}
			}
		}
	})

	t.Run("ST-DLV-INV04-T The pins and the trusted signer of the CI file are the ones the registry's ci-pipeline component names", func(t *testing.T) {
		for _, provider := range []string{GitHubActions, Konflux} {
			for _, set := range []map[string]PipelinePins{firstPins, secondPins} {
				_, data := pipelineOf(t, provider, set)
				pipeline, err := LoadPipeline(provider, data)
				if err != nil {
					t.Fatalf("%s: %v", provider, err)
				}
				if pipeline.Pins != set[provider] {
					t.Errorf("%s: the CI file holds the pins %+v, want %+v of the ci-pipeline component", provider, pipeline.Pins, set[provider])
				}
				if !wantPinned(provider, "pipeline", pipeline.Pins.Pipeline) || !wantPinned(provider, "checks", pipeline.Pins.Checks) {
					t.Errorf("%s: the pins %+v are not pinned as ST-DLV-SP02 says", provider, pipeline.Pins)
				}
				// Every trusted signer of the file, each job's and the run's, is the signer of the component, exactly.
				signers := signersOf(t, provider, data)
				want := map[string]int{GitHubActions: 2, Konflux: 1}[provider]
				if len(signers) != want {
					t.Errorf("%s: the CI file holds %d trusted signers %v, want %d", provider, len(signers), signers, want)
				}
				for _, signer := range signers {
					if signer != set[provider].Signer {
						t.Errorf("%s: a trusted signer is %q, want %q of the ci-pipeline component", provider, signer, set[provider].Signer)
					}
				}
				// Every value of the file that looks like a pin or a signer is one of this run's pins.
				text := string(data)
				for _, value := range pinValues(set[provider]) {
					if !strings.Contains(text, value) {
						t.Errorf("%s: the CI file does not hold %q byte for byte", provider, value)
					}
				}
				for _, other := range []map[string]PipelinePins{firstPins, secondPins} {
					if other[provider] == set[provider] {
						continue
					}
					for _, value := range pinValues(other[provider]) {
						if strings.Contains(text, value) {
							t.Errorf("%s: the CI file of one registry holds %q of the other", provider, value)
						}
					}
				}
				// LoadPipeline refuses a hosted file whose check job passes another signer than the release job.
				if provider == GitHubActions {
					changed := strings.Replace(text, "trusted-signer: "+set[provider].Signer, "trusted-signer: cosign.pub", 1)
					if changed == text {
						t.Fatalf("the hosted CI file does not hold the line trusted-signer: %s", set[provider].Signer)
					}
					if _, err := LoadPipeline(provider, []byte(changed)); err == nil {
						t.Error("LoadPipeline accepts a hosted CI file whose jobs pass two trusted signers")
					}
				}
				walkValues(map[string]any{"file": func() any { var v any; _ = yaml.Unmarshal(data, &v); return v }()}, "", func(at, key string, value any) {
					s, ok := value.(string)
					if !ok || !(strings.Contains(s, "@") || strings.Contains(s, "://")) {
						return
					}
					if !slices.Contains(pinValues(set[provider]), s) {
						t.Errorf("%s: %s.%s holds %q, which the ci-pipeline component does not name", provider, at, key, s)
					}
				})
			}
		}
	})
}

// componentPins are the pins of the ci-pipeline component as ST-SUP-RC25-OC01 gives them: for the hosted CI provider
// one keyless signer identity and one shared pipeline definition at one commit, for Konflux one Tekton Chains key
// digest and one standard pipeline bundle at one digest.
var componentPins = map[string]PipelinePins{
	GitHubActions: {Pipeline: "platform/pipelines/.github/workflows/stego.yml@" + strings.Repeat("1a", 20),
		Checks: "platform/stego-checks@" + strings.Repeat("2b", 20), Signer: "https://github.com/platform/pipelines/.github/workflows/stego.yml@refs/heads/main"},
	Konflux: {Pipeline: "quay.io/konflux-ci/tekton-catalog/pipeline-docker-build@sha256:" + strings.Repeat("3c", 32),
		Checks: "quay.io/platform/stego-checks-bundle@sha256:" + strings.Repeat("4d", 32), Signer: "sha256:" + strings.Repeat("5e", 32)},
}

// pipelineReferences gives every shared pipeline reference of a CI file: the uses of each hosted job, or the bundle
// parameter of the Konflux pipelineRef.
func pipelineReferences(t *testing.T, provider string, data []byte) []string {
	t.Helper()
	var file map[string]any
	if err := yaml.Unmarshal(data, &file); err != nil {
		t.Fatal(err)
	}
	var references []string
	walkValues(file, "", func(at, key string, value any) {
		if provider != Konflux && key == "uses" {
			references = append(references, fmt.Sprint(value))
		}
		params, ok := value.([]any)
		if provider == Konflux && key == "params" && ok {
			for _, p := range params {
				if p, ok := p.(map[string]any); ok && p["name"] == "bundle" {
					references = append(references, fmt.Sprint(p["value"]))
				}
			}
		}
	})
	return references
}

// distinct gives the distinct values in their first order.
func distinct(values []string) []string {
	var out []string
	for _, value := range values {
		if !slices.Contains(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func TestCIPipelineComponentOutput(t *testing.T) {
	other := map[string]string{GitHubActions: Konflux, Konflux: GitHubActions}
	oneSignerAndPipeline := func(t *testing.T, provider string) {
		_, data := pipelineOf(t, provider, componentPins)
		want := componentPins[provider]
		if got := distinct(signersOf(t, provider, data)); len(got) != 1 || got[0] != want.Signer {
			t.Errorf("%s: the trusted signers of the CI file are %q, want exactly the component's %q", provider, got, want.Signer)
		}
		if got := distinct(pipelineReferences(t, provider, data)); len(got) != 1 || got[0] != want.Pipeline {
			t.Errorf("%s: the pipeline references of the CI file are %q, want exactly the component's %q", provider, got, want.Pipeline)
		}
		for _, value := range pinValues(componentPins[other[provider]]) {
			if strings.Contains(string(data), value) {
				t.Errorf("%s: the CI file holds %q of the %s entry", provider, value, other[provider])
			}
		}
	}
	t.Run("ST-SUP-RC25-OC01-T01 The GitHub Actions CI file names exactly the component's one signer and one pinned pipeline reference", func(t *testing.T) {
		oneSignerAndPipeline(t, GitHubActions)
	})
	t.Run("ST-SUP-RC25-OC01-T02 The Konflux CI file names exactly the component's one Chains key and one pinned bundle", func(t *testing.T) {
		oneSignerAndPipeline(t, Konflux)
	})
	t.Run("ST-SUP-RC25-OC01-T03 A signer or a pipeline reference in the service declaration does not reach the CI file", func(t *testing.T) {
		// The declaration refuses a delivery.signer or a delivery.pipeline field in every spelling
		// (ST-DLV-UC04-R01-T02 and T03). Here each value that the declaration does give to the delivery carries a
		// marker of a signer or a pipeline reference that cannot occur by chance.
		const signerMarker, pipelineMarker = "signer-marker-6a1f93", "pipeline-marker-c47e02"
		stanza := ArgoCDStanza{Project: signerMarker, SourceRepo: "https://git.example/" + pipelineMarker + ".git", SourcePath: BaseFolder,
			EnvironmentRepo: "https://git.example/" + signerMarker + ".git", EnvironmentRevision: pipelineMarker, EnvironmentPath: "environments/" + pipelineMarker + "/*.yaml"}
		for _, provider := range []string{GitHubActions, Konflux} {
			written, err := WriteDelivery("orders", testRelease, workerRequirements(t), &healthCheckProbes, nil, WorkerShutdown{}, ContainerSource{OutputDir: "out"}, &stanza, provider, componentPins)
			if err != nil {
				t.Fatalf("%s: %v", provider, err)
			}
			data, held := written.Files[PipelineFile(provider, "orders")]
			if !held {
				t.Fatalf("%s: no CI file is written", provider)
			}
			if strings.Contains(string(data), signerMarker) || strings.Contains(string(data), pipelineMarker) {
				t.Errorf("%s: the CI file holds a marker of the declaration:\n%s", provider, data)
			}
			if got := distinct(signersOf(t, provider, data)); len(got) != 1 || got[0] != componentPins[provider].Signer {
				t.Errorf("%s: the trusted signers are %q, want only the component's", provider, got)
			}
			if got := distinct(pipelineReferences(t, provider, data)); len(got) != 1 || got[0] != componentPins[provider].Pipeline {
				t.Errorf("%s: the pipeline references are %q, want only the component's", provider, got)
			}
			// The markers do reach the files that the declaration feeds, so the search above is a real one.
			found := false
			for _, file := range written.Files {
				found = found || strings.Contains(string(file), pipelineMarker)
			}
			if !found {
				t.Errorf("%s: no written file holds the marker, so the test does not reach the declaration's values", provider)
			}
		}
	})
	t.Run("ST-SUP-RC25-OC01-T04 A provider that the component declaration does not cover gets no CI file", func(t *testing.T) {
		for _, provider := range []string{GitHubActions, Konflux} {
			pins := map[string]PipelinePins{other[provider]: componentPins[other[provider]]}
			written, err := WriteDelivery("orders", testRelease, workerRequirements(t), &healthCheckProbes, nil, WorkerShutdown{}, ContainerSource{OutputDir: "out"}, nil, provider, pins)
			if err != nil {
				t.Fatalf("%s: %v", provider, err)
			}
			for name := range written.Files {
				if name == PipelineFile(provider, "orders") || strings.HasPrefix(name, konfluxFolder) || name == GitHubActionsFile {
					t.Errorf("%s: the component does not cover the provider, but the CI file %s is written", provider, name)
				}
			}
			note := strings.Join(written.Notes, "\n")
			if !strings.Contains(note, "no CI file is written") || !strings.Contains(note, "ci-pipeline component") || !strings.Contains(note, provider) {
				t.Errorf("%s: the notes %q do not say that no CI file is written, naming the provider and the ci-pipeline component", provider, written.Notes)
			}
		}
	})
}
