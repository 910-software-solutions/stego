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

// projectListing gives each entry of the project folder, .git included, with its type, its mode bits and, for a
// regular file, the digest of its content, so a file or a folder written, changed, removed or made executable is
// seen, whether git tracks it or not, a hook planted in .git/hooks included. Only .git/index and .git/logs, which a
// git command may refresh, are left out. The tests of a refused command share it: TestPipelinePinsFromRegistry
// (sec-92 B1) and TestChangedDeclarationFills (sec-94 D1).
func projectListing(t *testing.T, dir string) map[string]string {
	t.Helper()
	listing := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git/index" {
			return nil
		}
		if rel == ".git/logs" {
			return filepath.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		described := info.Mode().String()
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			described += " " + hex.EncodeToString(sum[:])
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			described += " -> " + target
		}
		listing[rel] = described
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return listing
}

// pinVariants are the spellings of a declaration that tries to set a pinned reference or the trusted signer of the
// CI file: the field of the record (key) in other cases, flow style, an escaped key, the names the CI file uses, a
// pipelines map as the registry states it, the field at the top level or inside ci, through an anchor and a merge
// key, under a plain anchor, in a repeated delivery key and in a second YAML document. Each gives the text after the
// declaration of ST-DLV-TD01 for the CI provider, the acceptance of the ci-pipeline component included.
func pinVariants(key, escaped string, aliases []string) []struct {
	name   string
	stanza func(provider, value string) string
} {
	type variant = struct {
		name   string
		stanza func(provider, value string) string
	}
	block := func(field string) func(provider, value string) string {
		return func(provider, value string) string {
			return "delivery:\n  ci: " + provider + "\n  " + field + ": \"" + value + "\"\n" + pipelineAcceptance
		}
	}
	variants := []variant{
		{"delivery." + key, block(key)},
		{"title case", block(strings.ToUpper(key[:1]) + key[1:])},
		{"upper case", block(strings.ToUpper(key))},
		{"escaped key", block(`"` + escaped + `"`)},
	}
	for _, alias := range aliases {
		variants = append(variants, variant{alias, block(alias)})
	}
	return append(variants,
		variant{"flow style", func(provider, value string) string {
			return "delivery: {ci: " + provider + ", " + key + ": \"" + value + "\"}\n" + pipelineAcceptance
		}},
		variant{"pipelines map", func(provider, value string) string {
			return "delivery:\n  ci: " + provider + "\n  pipelines:\n    " + provider + ": {" + key + ": \"" + value + "\"}\n" + pipelineAcceptance
		}},
		variant{"top level", func(provider, value string) string {
			return "delivery:\n  ci: " + provider + "\n" + key + ": \"" + value + "\"\n" + pipelineAcceptance
		}},
		variant{"inside ci", func(provider, value string) string {
			return "delivery:\n  ci: {provider: " + provider + ", " + key + ": \"" + value + "\"}\n" + pipelineAcceptance
		}},
		variant{"anchor and merge key", func(provider, value string) string {
			return "x-pins: &pins\n  " + key + ": \"" + value + "\"\ndelivery:\n  <<: *pins\n  ci: " + provider + "\n" + pipelineAcceptance
		}},
		variant{"plain anchor", func(provider, value string) string {
			return "delivery: &stanza\n  ci: " + provider + "\n  " + key + ": \"" + value + "\"\n" + pipelineAcceptance
		}},
		variant{"repeated delivery key", func(provider, value string) string {
			return "delivery:\n  ci: " + provider + "\n" + pipelineAcceptance + "delivery:\n  ci: " + provider + "\n  " + key + ": \"" + value + "\"\n"
		}},
		variant{"second document", func(provider, value string) string {
			return "delivery:\n  ci: " + provider + "\n" + pipelineAcceptance + "---\ndelivery:\n  ci: " + provider + "\n  " + key + ": \"" + value + "\"\n"
		}},
	)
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
			// Variables that name a pin or a signer are no input of apply: the CI file keeps the registry's pins.
			env := append(requirementsEnv(registry.dir), "STEGO_PIPELINE="+otherPipeline, "STEGO_CHECKS="+otherChecks, "STEGO_SIGNER="+otherSigner,
				"STEGO_TRUSTED_SIGNER="+otherSigner, "STEGO_PIPELINE_PINS="+otherBundle, "TRUSTED_SIGNER="+otherChainsKey)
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

	// A declaration that sets a pipeline reference or a trusted signer is refused, whatever its spelling: the strict
	// decoder of the delivery stanza has no field for either and the YAML reader refuses anchors, merge keys,
	// repeated keys and a second document. Apply then changes nothing in the project folder.
	refused := func(t *testing.T, key, escaped string, aliases []string, value string) {
		t.Helper()
		env := requirementsEnv(pipelineRegistry(t))
		for _, variant := range pinVariants(key, escaped, aliases) {
			for _, provider := range []string{delivery.GitHubActions, delivery.Konflux} {
				dir := deliveryProject(t, variant.stanza(provider, value))
				before := projectListing(t, dir)
				stdout, stderr, err := runInProject(t, dir, env, "apply")
				if err == nil {
					t.Errorf("%s, %s: stego apply accepts the declaration:\n%s", variant.name, provider, stdout)
				}
				// The record's own spelling is refused by its path, as a field the declaration does not declare.
				if printed := stdout + stderr; variant.name == "delivery."+key && !strings.Contains(printed, `unknown field "delivery.`+key+`"`) {
					t.Errorf("%s: stego apply refuses delivery.%s with %q, want the path delivery.%s named as an unknown field", provider, key, printed, key)
				}
				after := projectListing(t, dir)
				for entry, described := range after {
					if before[entry] != described {
						t.Errorf("%s, %s: the refused apply wrote or changed %s (%s, was %q)", variant.name, provider, entry, described, before[entry])
					}
				}
				for entry := range before {
					if _, held := after[entry]; !held {
						t.Errorf("%s, %s: the refused apply removed %s", variant.name, provider, entry)
					}
				}
			}
		}
	}

	t.Run("ST-DLV-UC04-R01-T02 A declaration that sets a pipeline reference is refused, naming the path", func(t *testing.T) {
		refused(t, "pipeline", `pip\u0065line`, nil, otherPipeline)
	})

	t.Run("ST-DLV-UC04-R01-T03 A declaration that sets a trusted signer is refused, naming the path", func(t *testing.T) {
		refused(t, "signer", `sig\u006eer`, []string{"trusted_signer", "trusted-signer"}, otherSigner)
	})
}
