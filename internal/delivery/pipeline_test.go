package delivery

import (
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
			Checks: "ghcr.io/platform/stego-checks@sha256:" + strings.Repeat("b2", 32), Signer: "https://github.com/platform/pipelines/.github/workflows/stego.yml@refs/heads/main"},
		Konflux: {Pipeline: "quay.io/konflux-ci/tekton-catalog/pipeline-docker-build@sha256:" + strings.Repeat("c3", 32),
			Checks: "quay.io/platform/stego-checks-bundle@sha256:" + strings.Repeat("d4", 32), Signer: "k8s://openshift-pipelines/signing-secrets"},
	}
	secondPins = map[string]PipelinePins{
		GitHubActions: {Pipeline: "platform/pipelines-v2/.github/workflows/stego.yml@" + strings.Repeat("e5", 20),
			Checks: "ghcr.io/platform/stego-checks-v2@sha256:" + strings.Repeat("f6", 32), Signer: "https://github.com/platform-v2/release/.github/workflows/sign.yml@refs/heads/release"},
		Konflux: {Pipeline: "quay.io/konflux-ci/tekton-catalog/pipeline-docker-build-v2@sha256:" + strings.Repeat("a7", 32),
			Checks: "quay.io/platform/stego-checks-bundle-v2@sha256:" + strings.Repeat("b8", 32), Signer: "k8s://openshift-pipelines-v2/chains-key"},
	}
)

// pipelineOf writes the delivery of the service orders for the provider with the pins and gives its CI file.
func pipelineOf(t *testing.T, provider string, pins map[string]PipelinePins) (string, []byte) {
	t.Helper()
	written, err := WriteDelivery("orders", testRelease, workerRequirements(t), &healthCheckProbes, nil, ContainerSource{OutputDir: "out"}, nil, provider, pins)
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
			if !commitPin.MatchString(uses) {
				t.Errorf("the job %s calls %q, not a location at a 40-character commit", name, uses)
			}
			with, _ := job["with"].(map[string]any)
			if checks, _ := with["stego-checks"].(string); !IsPinned(checks) {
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
		if !digestPin.MatchString(bundle) || !digestPin.MatchString(checks) {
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
		// A reference that is not pinned is refused.
		for _, provider := range []string{GitHubActions, Konflux} {
			loose := firstPins[provider]
			loose.Pipeline = strings.SplitN(loose.Pipeline, "@", 2)[0] + "@main"
			if _, err := WritePipeline("orders", provider, loose); err == nil {
				t.Errorf("%s: WritePipeline accepts the pipeline %s", provider, loose.Pipeline)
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
