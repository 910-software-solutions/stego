package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/delivery"
)

// These tests prove that applying the plan takes every pinned reference and the trusted signer of the CI file from
// the registry's ci-pipeline component and that the declaration cannot override them (ST-DLV-UC04-R01), on the
// service of ST-DLV-TD01 with the fixture registry of pipeline_test.go.

// The other pins of a second registry: a CI file that keeps the pins of the first registry, or constants of its own,
// is caught.
const (
	otherPipeline     = "platform/pipelines/.github/workflows/stego.yml@fedcba9876543210fedcba9876543210fedcba98"
	otherChecks       = "platform/stego-checks@76543210fedcba9876543210fedcba9876543210"
	otherSigner       = "https://github.com/platform/pipelines/.github/workflows/stego.yml@refs/tags/v2"
	otherBundle       = "quay.io/konflux-ci/pipelines/docker-build@sha256:3333333333333333333333333333333333333333333333333333333333333333"
	otherChecksBundle = "quay.io/stego/checks@sha256:4444444444444444444444444444444444444444444444444444444444444444"
	otherChainsKey    = "k8s://openshift-pipelines/other-signing-secrets"
)

// otherPipelineRegistry is pipelineRegistry with the other pins.
func otherPipelineRegistry(t *testing.T) string {
	t.Helper()
	registry := pipelineRegistry(t)
	file := filepath.Join(registry, "components", "ci-pipeline", "component.yaml")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, swap := range [][2]string{{fixturePipeline, otherPipeline}, {fixtureChecks, otherChecks}, {fixtureSigner, otherSigner},
		{fixtureBundle, otherBundle}, {fixtureChecksBundle, otherChecksBundle}, {fixtureChainsKeyName, otherChainsKey}} {
		if strings.Count(text, swap[0]) != 1 {
			t.Fatalf("the fixture ci-pipeline component holds %s %d times", swap[0], strings.Count(text, swap[0]))
		}
		text = strings.Replace(text, swap[0], swap[1], 1)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	return registry
}

// pinsOfCIFile reads the pins and the signer of the CI file that apply wrote for the provider with LoadPipeline.
func pinsOfCIFile(t *testing.T, dir, provider string) delivery.PipelinePins {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, delivery.PipelineFile(provider, "orders")))
	if err != nil {
		t.Fatalf("apply writes no CI file for %s: %v", provider, err)
	}
	pipeline, err := delivery.LoadPipeline(provider, data)
	if err != nil {
		t.Fatalf("the CI file of %s does not read back: %v", provider, err)
	}
	return pipeline.Pins
}

// projectListing gives each file of the project folder, .git aside, with the digest of its content, so a changed,
// added or removed file is seen whether git tracks it or not.
func projectListing(t *testing.T, dir string) map[string]string {
	t.Helper()
	listing := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		rel, _ := filepath.Rel(dir, path)
		listing[rel] = hex.EncodeToString(sum[:])
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return listing
}

func TestPipelinePinsFromRegistry(t *testing.T) {
	t.Run("ST-DLV-UC04-R01-T01 Applying the plan takes each pin and the trusted signer of the CI file from the registry's ci-pipeline component", func(t *testing.T) {
		for _, registry := range []struct {
			name            string
			dir             string
			github, konflux delivery.PipelinePins
		}{
			{"the fixture registry", pipelineRegistry(t),
				delivery.PipelinePins{Pipeline: fixturePipeline, Checks: fixtureChecks, Signer: fixtureSigner},
				delivery.PipelinePins{Pipeline: fixtureBundle, Checks: fixtureChecksBundle, Signer: fixtureChainsKeyName}},
			{"a registry with other pins", otherPipelineRegistry(t),
				delivery.PipelinePins{Pipeline: otherPipeline, Checks: otherChecks, Signer: otherSigner},
				delivery.PipelinePins{Pipeline: otherBundle, Checks: otherChecksBundle, Signer: otherChainsKey}},
		} {
			env := requirementsEnv(registry.dir)
			for _, provider := range []struct {
				name string
				want delivery.PipelinePins
			}{{delivery.GitHubActions, registry.github}, {delivery.Konflux, registry.konflux}} {
				dir := deliveryProject(t, "delivery:\n  ci: "+provider.name+"\n"+pipelineAcceptance)
				mustRunInProject(t, dir, env, "apply")
				if got := pinsOfCIFile(t, dir, provider.name); got != provider.want {
					t.Errorf("%s, %s: the CI file pins %+v, want the ci-pipeline component's %+v", registry.name, provider.name, got, provider.want)
				}
			}
		}
	})

	// A declaration that sets a pipeline reference or a trusted signer is refused by the strict decoder of the
	// delivery stanza, which has no field for either, naming the path; apply then writes nothing.
	refused := func(t *testing.T, field, value string) {
		t.Helper()
		env := requirementsEnv(pipelineRegistry(t))
		for _, provider := range []string{delivery.GitHubActions, delivery.Konflux} {
			dir := deliveryProject(t, "delivery:\n  ci: "+provider+"\n  "+field+": \""+value+"\"\n"+pipelineAcceptance)
			before := projectListing(t, dir)
			stdout, stderr, err := runInProject(t, dir, env, "apply")
			if err == nil {
				t.Fatalf("%s: stego apply accepts a declaration that sets delivery.%s:\n%s", provider, field, stdout)
			}
			// The strict decoder says a field that the declaration does not declare is unknown, with its whole path.
			if printed := stdout + stderr; !strings.Contains(printed, `unknown field "delivery.`+field+`"`) {
				t.Errorf("%s: stego apply refuses delivery.%s with %q, want the path delivery.%s named as an unknown field", provider, field, printed, field)
			}
			after := projectListing(t, dir)
			for file, sum := range after {
				if before[file] != sum {
					t.Errorf("%s: stego apply changed or wrote %s", provider, file)
				}
			}
			for file := range before {
				if _, held := after[file]; !held {
					t.Errorf("%s: stego apply removed %s", provider, file)
				}
			}
		}
	}

	t.Run("ST-DLV-UC04-R01-T02 A declaration that sets a pipeline reference is refused, naming the path", func(t *testing.T) {
		refused(t, "pipeline", otherPipeline)
	})

	t.Run("ST-DLV-UC04-R01-T03 A declaration that sets a trusted signer is refused, naming the path", func(t *testing.T) {
		refused(t, "signer", otherSigner)
	})
}
