package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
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
	t.Parallel()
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

// moveCIPins gives the ci-pipeline component of the registry copy a new version, 0.1.1, that changes only the given
// pins, each of which the component holds once.
func moveCIPins(t *testing.T, registry string, swaps ...[2]string) {
	t.Helper()
	file := filepath.Join(registry, "components", "ci-pipeline", "component.yaml")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := string(data)
	for _, swap := range append(swaps, [2]string{"version: 0.1.0", "version: 0.1.1"}) {
		if strings.Count(text, swap[0]) != 1 {
			t.Fatalf("the fixture ci-pipeline component holds %s %d times", swap[0], strings.Count(text, swap[0]))
		}
		text = strings.Replace(text, swap[0], swap[1], 1)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// changedLines gives the lines that git diff removes from and adds to the file of the project, against its commit.
func changedLines(t *testing.T, dir, file string) (removed, added []string) {
	t.Helper()
	for _, line := range strings.Split(git(t, dir, "diff", "-U0", "--", file), "\n") {
		switch {
		case strings.HasPrefix(line, "---"), strings.HasPrefix(line, "+++"):
		case strings.HasPrefix(line, "-"):
			removed = append(removed, line[1:])
		case strings.HasPrefix(line, "+"):
			added = append(added, line[1:])
		}
	}
	return removed, added
}

// appliedAndCommitted makes the project of ST-DLV-TD01 for the CI provider, applies it with the registry copy and
// commits the result.
func appliedAndCommitted(t *testing.T, provider string, env []string) string {
	t.Helper()
	dir := deliveryProject(t, "delivery:\n  ci: "+provider+"\n"+pipelineAcceptance)
	mustRunInProject(t, dir, env, "apply")
	git(t, dir, "add", "-A")
	git(t, dir, "commit", "-q", "-m", "the applied service")
	return dir
}

// recordedHash gives the hash that the generation record of the project holds for a file it places in the project
// folder.
func recordedHash(t *testing.T, dir, file string) string {
	t.Helper()
	state, err := compiler.LoadState(filepath.Join(dir, ".stego", "state.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if state.LastApplied == nil {
		t.Fatal("the generation record holds no last apply")
	}
	return state.LastApplied.ProjectFiles[file]
}

func TestPipelinePinPatch(t *testing.T) {
	t.Parallel()
	t.Run("ST-DLV-UC04-R02-T01 A ci-pipeline version that moves a pin changes only the line of the pin in the CI file", func(t *testing.T) {
		for _, provider := range []struct{ name, old, new string }{
			{delivery.GitHubActions, fixturePipeline, otherPipeline},
			{delivery.Konflux, fixtureBundle, otherBundle},
		} {
			registry := pipelineRegistry(t)
			env := requirementsEnv(registry)
			dir := appliedAndCommitted(t, provider.name, env)
			ciFile := delivery.PipelineFile(provider.name, "orders")
			moveCIPins(t, registry, [2]string{fixturePipeline, otherPipeline}, [2]string{fixtureBundle, otherBundle})
			mustRunInProject(t, dir, env, "apply")

			changed := strings.Fields(git(t, dir, "diff", "--name-only"))
			if !slices.Equal(changed, []string{".stego/state.yaml", ciFile}) && !slices.Equal(changed, []string{ciFile, ".stego/state.yaml"}) {
				t.Errorf("%s: apply changed %v, want only %s and the generation record", provider.name, changed, ciFile)
			}
			removed, added := changedLines(t, dir, ciFile)
			if len(removed) == 0 || len(removed) != len(added) {
				t.Fatalf("%s: the diff of %s removes %q and adds %q, want each line of the pin replaced", provider.name, ciFile, removed, added)
			}
			for i := range removed {
				if !strings.Contains(removed[i], provider.old) || strings.Replace(removed[i], provider.old, provider.new, 1) != added[i] {
					t.Errorf("%s: the diff of %s replaces %q with %q, want only the pin %s moved to %s", provider.name, ciFile, removed[i], added[i], provider.old, provider.new)
				}
			}
			// The record changes in the hash of the CI file, in the digest of the registry content it read, and in
			// its own digest on its last line; no other line.
			removed, added = changedLines(t, dir, ".stego/state.yaml")
			keys := func(lines []string) []string {
				var named []string
				for _, line := range lines {
					key, _, _ := strings.Cut(strings.TrimSpace(line), ":")
					named = append(named, key)
				}
				slices.Sort(named)
				return named
			}
			want := []string{ciFile, "record_sha256", "registry_content_sha256"}
			slices.Sort(want)
			if !slices.Equal(keys(removed), want) || !slices.Equal(keys(added), want) {
				t.Errorf("%s: the generation record changes the lines %q to %q, want only the hash of %s, the registry content digest and the record digest", provider.name, removed, added, ciFile)
			}
		}
	})

	t.Run("ST-DLV-UC04-R03-T01 A ci-pipeline component that pins the shared pipeline by a tag, a branch or a short hash is refused, and apply writes nothing", func(t *testing.T) {
		for _, reference := range []string{
			"platform/pipelines/.github/workflows/stego.yml@v1.2.0",
			"platform/pipelines/.github/workflows/stego.yml@main",
			"platform/pipelines/.github/workflows/stego.yml@0123456",
		} {
			registry := pipelineRegistry(t)
			moveCIPins(t, registry, [2]string{fixturePipeline, reference})
			dir := deliveryProject(t, "delivery:\n  ci: "+delivery.GitHubActions+"\n"+pipelineAcceptance)
			before := projectListing(t, dir)
			stdout, stderr, err := runInProject(t, dir, requirementsEnv(registry), "apply")
			if err == nil {
				t.Errorf("%s: stego apply accepts the unpinned reference:\n%s", reference, stdout)
			}
			if printed := stdout + stderr; !strings.Contains(printed, "ci-pipeline") || !strings.Contains(printed, reference) {
				t.Errorf("%s: the refusal does not name the ci-pipeline component and the reference:\n%s", reference, printed)
			}
			if after := projectListing(t, dir); !maps.Equal(before, after) {
				t.Errorf("%s: the refused apply changed the project folder", reference)
			}
		}
	})

	// handEdited applies the project for the hosted CI provider, commits it, adds one line to the CI file by hand and
	// moves the pipeline pin of the registry copy.
	const handLine = "# A line written by hand."
	handEdited := func(t *testing.T) (string, []string, []byte) {
		t.Helper()
		registry := pipelineRegistry(t)
		env := requirementsEnv(registry)
		dir := appliedAndCommitted(t, delivery.GitHubActions, env)
		ciFile := filepath.Join(dir, delivery.GitHubActionsFile)
		data, err := os.ReadFile(ciFile)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(ciFile, append(data, []byte(handLine+"\n")...), 0o644); err != nil {
			t.Fatal(err)
		}
		moveCIPins(t, registry, [2]string{fixturePipeline, otherPipeline})
		record, err := os.ReadFile(filepath.Join(dir, ".stego", "state.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		return dir, env, record
	}

	t.Run("ST-DLV-UC04-R04-T01 A CI file edited by hand takes no new pin, and apply names it and changes nothing", func(t *testing.T) {
		dir, env, record := handEdited(t)
		stdout, stderr, err := runInProject(t, dir, env, "apply")
		if err == nil {
			t.Fatalf("stego apply replaces the hand-edited CI file:\n%s", stdout)
		}
		if printed := stdout + stderr; !strings.Contains(printed, delivery.GitHubActionsFile) || !strings.Contains(printed, "hand-edited") {
			t.Errorf("the refusal does not name %s as edited by hand:\n%s", delivery.GitHubActionsFile, printed)
		}
		if status := git(t, dir, "status", "--porcelain"); status != "M "+delivery.GitHubActionsFile {
			t.Errorf("git status is %q, want only the hand edit of %s", status, delivery.GitHubActionsFile)
		}
		if after, err := os.ReadFile(filepath.Join(dir, ".stego", "state.yaml")); err != nil || !bytes.Equal(after, record) {
			t.Errorf("the refused apply changed the generation record (%v)", err)
		}
	})

	t.Run("ST-DLV-UC04-R04-T02 With the statement that it may replace hand-edited files, apply writes the new pin over the hand edit", func(t *testing.T) {
		dir, env, _ := handEdited(t)
		mustRunInProject(t, dir, env, "apply", "--replace-hand-edits")
		data, err := os.ReadFile(filepath.Join(dir, delivery.GitHubActionsFile))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(data), otherPipeline) || strings.Contains(string(data), fixturePipeline) || strings.Contains(string(data), handLine) {
			t.Errorf("the CI file is\n%s\nwant the new pin %s, and not the old pin or the hand-edited line", data, otherPipeline)
		}
		sum := sha256.Sum256(data)
		if got := recordedHash(t, dir, delivery.GitHubActionsFile); got != hex.EncodeToString(sum[:]) {
			t.Errorf("the generation record holds %s for %s, want the hash of the new file %s", got, delivery.GitHubActionsFile, hex.EncodeToString(sum[:]))
		}
	})
}

// writeVerification writes, in the folder, the record of a published compiler release that its verification marks
// verified, as qualify-compiler-release.py --verify-release writes it (ST-DIS-CMD06, qualification.json).
func writeVerification(t *testing.T, folder, revision string) {
	t.Helper()
	record := map[string]any{"revision": revision, "tag_name": "compiler-" + revision, "immutable": true,
		"published": map[string]any{"tag_name": "compiler-" + revision, "immutable": true,
			"verified": map[string]any{"artifact": map[string]any{"sha256": strings.Repeat("5", 64)}, "build_record_sha256": strings.Repeat("6", 64)}}}
	data, err := json.MarshalIndent(record, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, folder, "qualification.json", string(data)+"\n")
}

func TestPipelinePinFollowsTheRegistry(t *testing.T) {
	t.Parallel()
	t.Run("ST-DLV-PO02-T A verified compiler release moves the pipeline pin only when a ci-pipeline version names it, as the one change to the CI file", func(t *testing.T) {
		// The registry's ci-pipeline component pins the STEGO checks at the compiler release R1 (fixtureChecks and
		// fixtureChecksBundle); R2 is the newer release (otherChecks and otherChecksBundle).
		r2 := strings.SplitN(otherChecks, "@", 2)[1]
		for _, provider := range []struct{ name, old, new string }{
			{delivery.GitHubActions, fixtureChecks, otherChecks},
			{delivery.Konflux, fixtureChecksBundle, otherChecksBundle},
		} {
			registry := pipelineRegistry(t)
			env := requirementsEnv(registry)
			dir := appliedAndCommitted(t, provider.name, env)
			ciFile := delivery.PipelineFile(provider.name, "orders")
			before, err := os.ReadFile(filepath.Join(dir, ciFile))
			if err != nil {
				t.Fatal(err)
			}
			// A verification record that marks R2 verified, in the project folder and in the registry copy, and
			// apply again: the pin stays at R1.
			writeVerification(t, dir, r2)
			writeVerification(t, registry, r2)
			mustRunInProject(t, dir, env, "apply")
			after, err := os.ReadFile(filepath.Join(dir, ciFile))
			if err != nil {
				t.Fatal(err)
			}
			if string(after) != string(before) {
				t.Errorf("%s: the verification record alone changed the CI file:\n%s", provider.name, git(t, dir, "diff", "--", ciFile))
			}
			if changed := strings.Fields(git(t, dir, "diff", "--name-only")); len(changed) != 0 {
				t.Errorf("%s: the verification record alone changed %v", provider.name, changed)
			}
			// A ci-pipeline version that names R2: the pin moves, as the one change to the CI file.
			moveCIPins(t, registry, [2]string{fixtureChecks, otherChecks}, [2]string{fixtureChecksBundle, otherChecksBundle})
			mustRunInProject(t, dir, env, "apply")
			changed := strings.Fields(git(t, dir, "diff", "--name-only"))
			if !slices.Equal(changed, []string{".stego/state.yaml", ciFile}) && !slices.Equal(changed, []string{ciFile, ".stego/state.yaml"}) {
				t.Errorf("%s: apply changed %v, want only %s and the generation record", provider.name, changed, ciFile)
			}
			removed, added := changedLines(t, dir, ciFile)
			if len(removed) == 0 || len(removed) != len(added) {
				t.Fatalf("%s: the diff of %s removes %q and adds %q, want each line of the pin replaced", provider.name, ciFile, removed, added)
			}
			for i := range removed {
				if !strings.Contains(removed[i], provider.old) || strings.Replace(removed[i], provider.old, provider.new, 1) != added[i] {
					t.Errorf("%s: the diff of %s replaces %q with %q, want only the pin %s moved to %s", provider.name, ciFile, removed[i], added[i], provider.old, provider.new)
				}
			}
			// The generation record changes in the hash of the CI file, and, as for every registry change, in the
			// digest of the registry content it read and in its own digest; no other line.
			removed, added = changedLines(t, dir, ".stego/state.yaml")
			keys := func(lines []string) []string {
				var named []string
				for _, line := range lines {
					key, _, _ := strings.Cut(strings.TrimSpace(line), ":")
					named = append(named, key)
				}
				slices.Sort(named)
				return named
			}
			want := []string{ciFile, "record_sha256", "registry_content_sha256"}
			slices.Sort(want)
			if !slices.Equal(keys(removed), want) || !slices.Equal(keys(added), want) {
				t.Errorf("%s: the generation record changes the lines %q to %q, want only the hash of %s, the registry content digest and the record digest", provider.name, removed, added, ciFile)
			}
		}
	})
}
