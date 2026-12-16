package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/mod/modfile"

	"github.com/910-software-solutions/stego/internal/registry"
)

// The registry authoring commands stego registry add and stego registry release (ST-SUP-UC01), in the compiled-in
// generator model (decision of 2026-12-01): a component's folder holds its declaration, its template data and its
// contracts, and its generator code is in the stego binary, selected by its name. The tests run the test build of
// stego (the build tag stegotesthook), which holds the generator of each fixture component of ST-SUP-TD01: a template
// generator that renders the folder's templates and appends the component's name to the file
// STEGO_TEST_GENERATOR_MARKER names each time it runs (cmd/stego/registry_fixture_hook.go).

// storeTemplate is the template data of store-a: one file that varies with the entity, the module, the package and
// its setting enabled.
const storeTemplate = "package {{service}}\n\n// Store keeps the rows of {{entity}}; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"

// authoringFixture is the common registry of ST-SUP-TD01 in a Git checkout, with the conformance suites of its ports, store-a added by stego registry add
// at 1.0.0 and committed, and the file of the generator marker.
type authoringFixture struct {
	root, commit, marker, cache string
	// gaBeforeTheBar is the list of the ga components of before the bar, name=digest separated by commas, that each
	// run adds to the compiled-in list of its test build of stego (STEGO_TEST_GA_BEFORE_THE_BAR).
	gaBeforeTheBar string
}

func newAuthoringFixture(t *testing.T) *authoringFixture {
	t.Helper()
	files := commonRegistryFiles()
	files["components/store-a/templates/store.go.tmpl"] = storeTemplate
	for _, port := range []string{"store-port", "auth-port"} {
		files["conformance/"+port+"/suite.yaml"] = "kind: suite\nport: " + port + "\n"
	}
	folder := t.TempDir()
	f := &authoringFixture{marker: filepath.Join(folder, "generator-marker"), cache: filepath.Join(folder, "cache")}
	f.root, _ = registryRepository(t, "common-registry", files)
	f.runAuthoring(t, f.root, nil, "registry", "add", "components/store-a").accepted(t)
	f.commit = commitRegistry(t, f.root, nil)
	if err := os.Remove(f.marker); err != nil {
		t.Fatal(err)
	}
	return f
}

// run runs the test build of stego in a folder, with STEGO_REGISTRY unset unless env sets it and the generator
// marker set.
func (f *authoringFixture) runAuthoring(t *testing.T, folder string, env []string, args ...string) composeRun {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, stegoHookBinary(t), args...)
	command.Dir = folder
	command.Env = stegoEnv(append([]string{"XDG_CACHE_HOME=" + f.cache, "STEGO_REGISTRY=",
		"STEGO_TEST_GENERATOR_MARKER=" + f.marker, "STEGO_TEST_GA_BEFORE_THE_BAR=" + f.gaBeforeTheBar, "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1"}, env...)...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	return composeRun{stdout: stdout.String(), stderr: stderr.String(), err: err}
}

// add runs stego registry add on the folder of a component in the checkout.
func (f *authoringFixture) addComponent(t *testing.T, name string) composeRun {
	t.Helper()
	return f.runAuthoring(t, f.root, nil, "registry", "add", filepath.Join("components", name))
}

// release runs stego registry release in the checkout.
func (f *authoringFixture) releaseComponent(t *testing.T, name, version string) composeRun {
	t.Helper()
	return f.runAuthoring(t, f.root, nil, "registry", "release", name, "--version", version)
}

// put writes files into the checkout, removing each whose content is empty, without a commit.
func (f *authoringFixture) putFiles(t *testing.T, files map[string]string) {
	t.Helper()
	for name, data := range files {
		target := filepath.Join(f.root, filepath.FromSlash(name))
		if data == "" {
			if err := os.RemoveAll(target); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// state is a digest of the path, the mode and the bytes of each file of the checkout outside .git.
func (f *authoringFixture) checkoutDigest(t *testing.T) string {
	t.Helper()
	sum := sha256.New()
	err := filepath.WalkDir(f.root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && entry.Name() == ".git" {
			return filepath.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		sum.Write([]byte(name + "\x00" + info.Mode().String() + "\x00"))
		if !entry.IsDir() {
			data, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			sum.Write(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// ran reports whether a generator ran since the marker was last removed.
func (f *authoringFixture) ran(t *testing.T) bool {
	t.Helper()
	_, err := os.Stat(f.marker)
	return err == nil
}

// refusedUnchanged runs one command, and fails the test unless it was refused naming every word and not one of
// absent, wrote nothing to the checkout and ran no generator when noRun is set.
func (f *authoringFixture) refusedUnchanged(t *testing.T, noRun bool, absent []string, command func() composeRun, words ...string) composeRun {
	t.Helper()
	_ = os.Remove(f.marker)
	before := f.checkoutDigest(t)
	run := command()
	run.refused(t, words...)
	for _, word := range absent {
		if strings.Contains(run.stderr, word) {
			t.Fatalf("the refusal names %q, which it must not:\n%s", word, run.stderr)
		}
	}
	if after := f.checkoutDigest(t); after != before {
		t.Fatalf("the refused run changed the registry checkout:\n%s", run.stderr)
	}
	if noRun && f.ran(t) {
		t.Fatalf("a generator ran before the refusal:\n%s", run.stderr)
	}
	return run
}

// newAComponent is the declaration of new-a of ST-SUP-TD01 restated: it provides new-port and requires store-port,
// with the setting enabled, its namespace internal/newa and a full architecture role; each change replaces or
// removes one part, by the part's first line, with "" to remove it.
func newAComponent(name, namespace string, changes map[string]string) string {
	parts := []string{
		"kind: component",
		"environment: []",
		"name: " + name,
		"version: 1.0.0",
		"stage: ga",
		"output_namespace: " + namespace,
		"config:\n  enabled:\n    type: bool",
		"requires: [store-port]",
		"provides: [new-port]",
		"slots: []",
		"architecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    new-port: inbound\n    store-port: outbound",
	}
	var kept []string
	for _, part := range parts {
		key, _, _ := strings.Cut(part, ":")
		if replacement, changed := changes[key]; changed {
			part = replacement
		}
		if part != "" {
			kept = append(kept, part)
		}
	}
	return strings.Join(kept, "\n") + "\n"
}

// newATemplate is the template data of new-a: it reads the setting enabled and the port store-port.
const newATemplate = "package {{service}}\n\n// Handler of {{entity}} on {{port \"store-port\"}}; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"

// putNewA writes the folder of a component like new-a into the checkout, with its template data.
func (f *authoringFixture) putNewA(t *testing.T, name, namespace string, changes map[string]string, template string) {
	t.Helper()
	f.putFiles(t, map[string]string{
		"components/" + name + "/component.yaml":      newAComponent(name, namespace, changes),
		"components/" + name + "/templates/a.go.tmpl": template,
	})
}

func TestRegistryAdd(t *testing.T) {
	t.Run("ST-SUP-UC01-R01-T01 A component with no config schema is refused, and its generator does not run", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putNewA(t, "new-a", "internal/newa", map[string]string{"config": ""}, newATemplate)
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-a") }, "new-a", "config schema", "missing")
	})
	t.Run("ST-SUP-UC01-R01-T02 A component whose generator reads a setting, a port or a slot that it does not declare is refused before any file is written", func(t *testing.T) {
		f := newAuthoringFixture(t)
		for _, read := range []struct{ template, word string }{
			{newATemplate + "// retries: {{setting \"retries\"}}\n", "the setting retries"},
			{newATemplate + "// cache: {{port \"cache-port\"}}\n", "the port cache-port"},
			{newATemplate + "// {{slot \"after_save\"}}\n", "the slot after_save"},
		} {
			f.putNewA(t, "new-a", "internal/newa", nil, read.template)
			f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-a") }, "new-a", read.word)
		}
	})
	t.Run("ST-SUP-UC01-R01-T03 A component that declares its config schema, its ports and its slots is accepted", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putNewA(t, "new-a", "internal/newa", nil, newATemplate)
		output := f.addComponent(t, "new-a").accepted(t)
		if !strings.Contains(output, "Accepted the component new-a at version 1.0.0") {
			t.Fatalf("add does not name new-a and 1.0.0 as accepted:\n%s", output)
		}
		if _, err := os.Stat(filepath.Join(f.root, "components", "new-a", "releases.yaml")); err != nil {
			t.Fatalf("add recorded no release of new-a: %v", err)
		}
	})
	t.Run("ST-SUP-UC01-R02-T01 A component whose namespace another component claims is refused, naming both", func(t *testing.T) {
		f := newAuthoringFixture(t)
		for _, namespace := range []string{"internal/store", "Internal/Store", "internal/store/cache"} {
			f.putNewA(t, "new-b", namespace, nil, newATemplate)
			f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-b") }, "new-b", "store-a", "namespace "+namespace, "namespace internal/store", "alternative_to")
		}
	})
	t.Run("ST-SUP-UC01-R02-T02 A namespace that only starts with the same letters as a claimed one is accepted", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putNewA(t, "new-b", "internal/storefront", nil, newATemplate)
		if output := f.addComponent(t, "new-b").accepted(t); !strings.Contains(output, "new-b") {
			t.Fatalf("add does not name new-b:\n%s", output)
		}
	})
	t.Run("ST-SUP-UC01-R05-T01 A component that states no architecture role is refused, naming the component", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putNewA(t, "new-a", "internal/newa", map[string]string{"architecture": ""}, newATemplate)
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-a") }, "new-a", "architecture role")
	})
	t.Run("ST-SUP-UC01-R05-T02 A component whose role leaves out its layer, its part in a request flow or the side of one port is refused, naming the part", func(t *testing.T) {
		f := newAuthoringFixture(t)
		for _, role := range []struct{ architecture, word string }{
			{"architecture:\n  flow: Serves the test.\n  ports:\n    new-port: inbound\n    store-port: outbound", "states no layer"},
			{"architecture:\n  layer: handler\n  ports:\n    new-port: inbound\n    store-port: outbound", "part in a request flow"},
			{"architecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    new-port: inbound", "no side for the port store-port"},
		} {
			f.putNewA(t, "new-a", "internal/newa", map[string]string{"architecture": role.architecture}, newATemplate)
			f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-a") }, "new-a", role.word)
		}
	})
	t.Run("ST-SUP-UC01-R06-T01 Adding a component that emits a static file is refused, naming each static file", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{
			"components/static-gen/component.yaml":         newAComponent("static-gen", "internal/static", nil),
			"components/static-gen/templates/util.go.tmpl": "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n",
			"components/static-gen/templates/mod.go.tmpl":  "package {{service}}\n\nconst Path = \"{{module}}\"\n",
			"components/static-gen/templates/var.go.tmpl":  newATemplate,
		})
		f.refusedUnchanged(t, false, []string{"internal/static/var.go"}, func() composeRun { return f.addComponent(t, "static-gen") },
			"static-gen", "internal/static/util.go", "internal/static/mod.go", "runtime library")
	})
	t.Run("ST-SUP-UC01-R07-T01 Adding a component whose schema marks a setting or a slot input as a bypass is refused, naming each marked one", func(t *testing.T) {
		f := newAuthoringFixture(t)
		bypass := func(name, mark string) map[string]string {
			changes := map[string]string{
				"config":       "config:\n  skip_authz:\n    type: bool\n" + mark + "  cache_ttl:\n    type: string",
				"slots":        "slots:\n  - name: before_check\n    phase: before_store\n    operations: [create]\n    proto: stego.components.slots.BeforeCheck",
				"architecture": "architecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    new-port: inbound\n    store-port: outbound",
			}
			skip := "  bool skip_check = 2;" + map[bool]string{true: " // " + "stego:bypass", false: ""}[mark != ""] + "\n"
			return map[string]string{
				"components/" + name + "/component.yaml":           newAComponent(name, "internal/"+strings.ReplaceAll(name, "-", ""), changes),
				"components/" + name + "/templates/a.go.tmpl":      "package {{service}}\n\n// {{entity}} {{setting \"cache_ttl\"}} {{slot \"before_check\"}}\nconst Module = \"{{module}}\"\n",
				"components/" + name + "/slots/before_check.proto": "syntax = \"proto3\";\n\npackage stego.components.slots;\n\nmessage BeforeCheckRequest {\n  string entity = 1;\n" + skip + "}\n\nmessage BeforeCheckResponse {}\n\nservice BeforeCheck {\n  rpc Check(BeforeCheckRequest) returns (BeforeCheckResponse);\n}\n",
			}
		}
		f.putFiles(t, bypass("bypass-a", "    bypass: true\n"))
		f.refusedUnchanged(t, true, []string{"cache_ttl"}, func() composeRun { return f.addComponent(t, "bypass-a") }, "bypass-a", "the setting skip_authz", "the input skip_check of the slot before_check")
		if _, err := os.Stat(filepath.Join(f.root, "components", "bypass-a", "releases.yaml")); err == nil {
			t.Fatal("the refused bypass-a has a release record")
		}
		f.putFiles(t, bypass("plain-a", ""))
		f.addComponent(t, "plain-a").accepted(t)
	})
	t.Run("ST-SUP-UC01-R01-T04 A component whose generator does not declare what it reads is accepted with a warning that its reads were not checked", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putNewA(t, "opaque-a", "internal/opaque", nil, newATemplate)
		run := f.addComponent(t, "opaque-a")
		run.accepted(t)
		if !strings.Contains(run.stderr, "reads not checked") || !strings.Contains(run.stderr, "opaque-a") {
			t.Fatalf("add gives no warning that the reads of opaque-a were not checked:\n%s", run.stderr)
		}
		f.putFiles(t, map[string]string{"components/opaque-a/templates/a.go.tmpl": newATemplate + "// Second release.\n"})
		release := f.releaseComponent(t, "opaque-a", "1.1.0")
		release.accepted(t)
		if !strings.Contains(release.stderr, "reads not checked") || !strings.Contains(release.stderr, "opaque-a") {
			t.Fatalf("release gives no warning that the reads of opaque-a were not checked:\n%s", release.stderr)
		}
		f.putNewA(t, "new-a", "internal/newa", nil, newATemplate)
		declared := f.addComponent(t, "new-a")
		declared.accepted(t)
		if strings.Contains(declared.stderr, "reads not checked") {
			t.Fatalf("add warns for new-a, whose generator declares its reads:\n%s", declared.stderr)
		}
	})
	t.Run("ST-SUP-UC01-R01-T05 Adding a component that is added already is refused, naming its release record", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "store-a") }, "store-a", "added already", "releases.yaml", "1.0.0", "stego registry release")
	})
}

// afterCreateComponent is the folder of a component like new-a that offers the slot after_create, with its contract
// and the given template data (ST-SUP-INV06-T).
func afterCreateComponent(name, template string) map[string]string {
	changes := map[string]string{
		"slots": "slots:\n  - name: after_create\n    phase: after_store\n    operations: [create]\n    proto: stego.components.slots.AfterCreate",
	}
	return map[string]string{
		"components/" + name + "/component.yaml":           newAComponent(name, "internal/"+strings.ReplaceAll(name, "-", ""), changes),
		"components/" + name + "/templates/a.go.tmpl":      template,
		"components/" + name + "/slots/after_create.proto": "syntax = \"proto3\";\n\npackage stego.components.slots;\n\nmessage AfterCreateRequest {\n  string entity = 1;\n}\n\nmessage AfterCreateResponse {}\n\nservice AfterCreate {\n  rpc Handle(AfterCreateRequest) returns (AfterCreateResponse);\n}\n",
	}
}

func TestRegistryAddDeadSlot(t *testing.T) {
	t.Run("ST-SUP-INV06-T A slot that no generator of its component invokes is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		// The generator of api-a names after_create only in a comment: that is not a call of the slot.
		f.putFiles(t, afterCreateComponent("api-a", newATemplate+"// after_create is the slot of api-a; slot \"after_create\" is text here.\n"))
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "api-a") }, "api-a", "the slot after_create", "never invokes")
		// Only the generator of another component calls after_create: that call does not make the slot of api-a live.
		f.putFiles(t, afterCreateComponent("new-b", newATemplate+"// Calls {{slot \"after_create\"}}.\n"))
		f.addComponent(t, "new-b").accepted(t)
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "api-a") }, "api-a", "the slot after_create", "never invokes")
		// The generator of api-a calls after_create: the slot is live, and api-a is accepted.
		f.putFiles(t, afterCreateComponent("api-a", newATemplate+"// Calls {{slot \"after_create\"}}.\n"))
		if output := f.addComponent(t, "api-a").accepted(t); !strings.Contains(output, "Accepted the component api-a") {
			t.Fatalf("add does not name api-a as accepted:\n%s", output)
		}
	})
}

func TestRegistryRelease(t *testing.T) {
	changedStore := map[string]string{"components/store-a/templates/store.go.tmpl": storeTemplate + "\n// Rows are kept in order.\n"}
	t.Run("ST-SUP-UC01-R03-T01 A release whose emitted code changed under the old version is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, changedStore)
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.releaseComponent(t, "store-a", "1.0.0") }, "store-a", "1.0.0", "internal/store/store.go", "changed")
	})
	t.Run("ST-SUP-UC01-R03-T02 A component whose emitted code changed without a new version is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		changed := commitRegistry(t, f.root, changedStore)
		project := registryProject(t, "", "", pinned(f.root, changed))
		putFile(t, project, "service.yaml", "kind: service\nname: project\narchetype: svc-arch\nlanguage: go\n")
		env := []string{"STEGO_MODULE=example.com/project", "STEGO_GO_VERSION=1.26.12"}
		for _, args := range [][]string{{"registry", "compose"}, {"plan"}} {
			f.runAuthoring(t, project, env, args...).refused(t, "store-a 1.0.0 is released with other emitted code", "internal/store/store.go")
		}
		// The same project at the commit of the release composes.
		accepted := registryProject(t, "", "", pinned(f.root, f.commit))
		f.runAuthoring(t, accepted, nil, "registry", "compose").accepted(t)
	})
	t.Run("ST-SUP-UC01-R03-T03 A release at a new version records the version", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, changedStore)
		if output := f.releaseComponent(t, "store-a", "1.1.0").accepted(t); !strings.Contains(output, "1.1.0") {
			t.Fatalf("release does not name 1.1.0:\n%s", output)
		}
		inspect := f.runAuthoring(t, f.root, []string{"STEGO_REGISTRY=" + f.root}, "registry", "inspect", "store-a").accepted(t)
		if !strings.Contains(inspect, "Version:   1.1.0") {
			t.Fatalf("inspect does not show 1.1.0:\n%s", inspect)
		}
		// The released code composes at 1.1.0.
		released := commitRegistry(t, f.root, nil)
		f.runAuthoring(t, registryProject(t, "", "", pinned(f.root, released)), nil, "registry", "compose").accepted(t)
	})
	t.Run("ST-SUP-UC01-R06-T02 Releasing a version that adds a static file is refused, naming the file", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, map[string]string{"components/store-a/templates/version.go.tmpl": "package store\n\nconst Version = \"1.1.0\"\n"})
		f.refusedUnchanged(t, false, []string{"internal/store/store.go"}, func() composeRun { return f.releaseComponent(t, "store-a", "1.1.0") }, "store-a", "internal/store/version.go", "runtime library")
	})
	t.Run("ST-SUP-UC01-R07-T02 Releasing a version of a component that adds a bypass mark is refused, naming the marked setting", func(t *testing.T) {
		f := newAuthoringFixture(t)
		data, err := os.ReadFile(filepath.Join(f.root, "components", "store-a", "component.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		f.putFiles(t, map[string]string{"components/store-a/component.yaml": strings.Replace(string(data), "    type: bool\n", "    type: bool\n    bypass: true\n", 1)})
		f.refusedUnchanged(t, true, nil, func() composeRun { return f.releaseComponent(t, "store-a", "1.1.0") }, "store-a", "1.1.0", "the setting enabled", "bypass")
		if status := git(t, f.root, "status", "--porcelain", "components/store-a/releases.yaml"); status != "" {
			t.Fatalf("the refused release changed the release record of store-a: %s", status)
		}
	})
	t.Run("ST-SUP-UC01-R03-T04 A release at a version not later than the last, or at the version of an earlier release, is refused and leaves the record unchanged", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, changedStore)
		f.releaseComponent(t, "store-a", "1.1.0").accepted(t)
		f.putFiles(t, map[string]string{"components/store-a/templates/store.go.tmpl": storeTemplate + "\n// Rows are kept in order of their key.\n"})
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.releaseComponent(t, "store-a", "1.0.5") }, "store-a", "1.0.5", "not later than 1.1.0")
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.releaseComponent(t, "store-a", "1.0.0") }, "store-a", "released at 1.0.0 already")
	})
	t.Run("ST-SUP-UC01-R03-T05 Add and release refuse a version with pre-release or build metadata", func(t *testing.T) {
		f := newAuthoringFixture(t)
		for _, version := range []string{"1.0.0-rc1", "1.0.0+b"} {
			f.putNewA(t, "new-a", "internal/newa", map[string]string{"version": "version: " + version}, newATemplate)
			f.refusedUnchanged(t, true, nil, func() composeRun { return f.addComponent(t, "new-a") }, "new-a", version, "major.minor.patch")
		}
		f.putFiles(t, map[string]string{"components/new-a": ""})
		f.putFiles(t, changedStore)
		for _, version := range []string{"1.1.0-rc1", "1.1.0+b"} {
			f.refusedUnchanged(t, true, nil, func() composeRun { return f.releaseComponent(t, "store-a", version) }, "store-a", version, "major.minor.patch")
		}
	})
	t.Run("ST-SUP-UC01-R03-T06 A pinned commit whose release record lost a released version or rewrote its digests is refused by compose and plan", func(t *testing.T) {
		f := newAuthoringFixture(t)
		env := []string{"STEGO_MODULE=example.com/project", "STEGO_GO_VERSION=1.26.12"}
		refusedAt := func(commit string, words ...string) {
			t.Helper()
			project := registryProject(t, "", "", pinned(f.root, commit))
			putFile(t, project, "service.yaml", "kind: service\nname: project\narchetype: svc-arch\nlanguage: go\n")
			for _, args := range [][]string{{"registry", "compose"}, {"plan"}} {
				f.runAuthoring(t, project, env, args...).refused(t, words...)
			}
		}
		removed := commitRegistry(t, f.root, map[string]string{"components/store-a/releases.yaml": ""})
		refusedAt(removed, "release record of the component store-a was removed", "1.0.0", f.commit)
		// The template moves and add writes a new record at 1.0.0 with the new digests, as a hand edit would.
		f.putFiles(t, changedStore)
		f.addComponent(t, "store-a").accepted(t)
		rewritten := commitRegistry(t, f.root, nil)
		refusedAt(rewritten, "release record of the component store-a rewrote the digests of the version 1.0.0", "internal/store/store.go", f.commit)
	})
	t.Run("ST-SUP-UC01-R03-T09 A release record that arrived by git mv is compared too: a later rewrite of its digests is refused", func(t *testing.T) {
		folder := t.TempDir()
		files := commonRegistryFiles()
		files["components/store-a/templates/store.go.tmpl"] = storeTemplate
		f := &authoringFixture{marker: filepath.Join(folder, "generator-marker"), cache: filepath.Join(folder, "cache")}
		f.root, _ = registryRepository(t, "common-registry", files)
		// The record of 1.0.0 is written by add, kept under another name in one commit and moved into place with git mv
		// in the next, so it never shows as added under releases.yaml unless renames are off.
		f.addComponent(t, "store-a").accepted(t)
		git(t, f.root, "add", "components/store-a/releases.yaml")
		git(t, f.root, "mv", "components/store-a/releases.yaml", "components/store-a/held.yaml")
		commitRegistry(t, f.root, nil)
		git(t, f.root, "mv", "components/store-a/held.yaml", "components/store-a/releases.yaml")
		moved := commitRegistry(t, f.root, nil)
		if status := git(t, f.root, "show", "--format=", "--name-status", "-M", moved); !strings.HasPrefix(status, "R") {
			t.Fatalf("the commit %s does not show the record as renamed: %s", moved, status)
		}
		// The template moves and add writes the record again at 1.0.0 with the new digests, as a hand edit would.
		f.putFiles(t, changedStore)
		f.putFiles(t, map[string]string{"components/store-a/releases.yaml": ""})
		f.addComponent(t, "store-a").accepted(t)
		rewritten := commitRegistry(t, f.root, nil)
		project := registryProject(t, "", "", pinned(f.root, rewritten))
		f.runAuthoring(t, project, nil, "registry", "compose").refused(t, "release record of the component store-a rewrote the digests of the version 1.0.0", "internal/store/store.go", moved)
	})
	t.Run("ST-SUP-UC01-R03-T10 A release that a merge with -s ours keeps out of the tree is compared too: a rewrite of its digests on the kept side is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putFiles(t, changedStore)
		f.releaseComponent(t, "store-a", "1.1.0").accepted(t)
		released := commitRegistry(t, f.root, nil)
		// A branch from before the release releases other code at 1.1.0 and merges the release with -s ours, so the
		// merge keeps the branch's record and the release commit sits only on the other parent.
		git(t, f.root, "checkout", "-q", "-b", "side", f.commit)
		f.putFiles(t, map[string]string{"components/store-a/templates/store.go.tmpl": storeTemplate + "\n// Rows are kept in order of their key.\n"})
		f.releaseComponent(t, "store-a", "1.1.0").accepted(t)
		commitRegistry(t, f.root, nil)
		git(t, f.root, "merge", "-q", "--no-ff", "-s", "ours", "-m", "merge", released)
		project := registryProject(t, "", "", pinned(f.root, git(t, f.root, "rev-parse", "HEAD")))
		f.runAuthoring(t, project, nil, "registry", "compose").refused(t, "release record of the component store-a rewrote the digests of the version 1.1.0", "internal/store/store.go", released)
	})
	t.Run("ST-SUP-UC01-R03-T11 The release record of a component whose name git quotes is compared too: a later rewrite of its digests is refused", func(t *testing.T) {
		f := newAuthoringFixture(t)
		const name = "st\u00f6re-a"
		declaration := strings.NewReplacer("name: store-a", "name: "+name, "output_namespace: internal/store", "output_namespace: internal/stoere",
			"provides: [store-port]", "provides: []", "  ports:\n    store-port: inbound\n", "  ports: {}\n").Replace(commonRegistryFiles()["components/store-a/component.yaml"])
		f.putFiles(t, map[string]string{"components/" + name + "/component.yaml": declaration, "components/" + name + "/templates/store.go.tmpl": storeTemplate})
		f.addComponent(t, name).accepted(t)
		added := commitRegistry(t, f.root, nil)
		// The template moves and add writes the record again at 1.0.0 with the new digests, as a hand edit would.
		f.putFiles(t, map[string]string{"components/" + name + "/templates/store.go.tmpl": storeTemplate + "\n// Rows are kept in order.\n", "components/" + name + "/releases.yaml": ""})
		f.addComponent(t, name).accepted(t)
		rewritten := commitRegistry(t, f.root, nil)
		project := registryProject(t, "", "", pinned(f.root, rewritten))
		f.runAuthoring(t, project, nil, "registry", "compose").refused(t, "release record of the component "+name+" rewrote the digests of the version 1.0.0", added)
	})
}

func TestRegistryComposeClaims(t *testing.T) {
	t.Run("ST-SUP-UC01-R02-T03 Two components in two sources that claim one namespace are refused, naming both", func(t *testing.T) {
		f := newSupplyingFixture(t)
		files := localRegistryFiles()
		files["components/local-a/component.yaml"] = strings.Replace(files["components/local-a/component.yaml"], "output_namespace: internal/local", "output_namespace: internal/store", 1)
		f.localSHA = commitRegistry(t, f.local, files)
		registryProject(t, f.project, "", pinned(f.common, f.commonSHA), pinned(f.local, f.localSHA))
		f.compose(t).refused(t, "local-a", "store-a", "internal/store", f.common, f.local)
	})
}

// shippedKnownFaults is each fault that the check of stego registry add still finds in a component of the shipped
// registry, by the component's name: a static file (static <path>), a missing config schema (no config schema) or a
// missing generator (no generator). Each is a fault of the release gate, not a pass: TestShippedComponentsRender
// fails when a component has a fault that is not listed here, and when a listed fault is gone, so that the list is
// made shorter in the change that removes the fault.
//
// The owners of the faults that the move of otel-tracing's code into the runtime library (C2) left or made: the
// httpclient template, which renders application/client/client.go of http-application and browser/client/client.go
// of browser-backend, moves in L2 01a27760-08f9-7e08-962c-1edee2b96a8a; browser/telemetry.go of browser-backend
// moves in 01a27760-0dcd-797d-9a0f-8491b7657bca. Those three became static when their tracing import became the
// runtime library's. tracing/runtime.go of otel-tracing differs only by the declared service name, which the check
// of static files normalises; whether it stays (with controller/process.go, ledger's openapi.json and the table lists
// of postgres-adapter and tenancy) waits on the static-file comparison of 01a2797e-f51e-75ba-963d-7e18a1fe620a.
// ci-pipeline states that it emits no code (ST-SUP-RC25-G01), so add accepts it with no generator.
var shippedKnownFaults = map[string][]string{
	"browser-backend":     {"static browser/client/client.go", "static browser/keys.go", "static browser/schema.sql", "static browser/sessionclient/index.d.ts", "static browser/sessionclient/package.json", "static browser/telemetry.go"},
	"browser-telemetry":   {"static browsertelemetry/index.d.ts", "static browsertelemetry/package.json"},
	"cli-application":     {"static cli/buildidentity/runtime.go", "static cli/client/client.go", "static cli/command/apply_input.go", "static cli/command/browser.go", "static cli/command/output.go", "static cli/command/session.go"},
	"controller":          {"static controller/process.go"},
	"domain-probe":        {"static probes/observations.json", "static probes/probes.go"},
	"go-sdk":              {"static sdk/internal/transport/client.go"},
	"grpc-application":    {"static grpcapi/transport/runtime.go"},
	"grpc-processes":      {"static grpcapi/client/stream_headers.go", "static grpcapi/process/health.go", "static grpcapi/transport/conversion.go", "static grpcapi/transport/runtime.go"},
	"health-check":        {"static health/health.go"},
	"http-application":    {"static application/client/client.go", "static application/transport/endpoint.go", "static application/transport/fields.go"},
	"https-destination":   {"static internal/partners/client.go"},
	"idempotency":         {"static internal/idempotency/fingerprint.go", "static internal/idempotency/purge.go", "static internal/idempotency/schema.go"},
	"jwt-auth":            {"static internal/auth/grants.go", "static internal/auth/jwks.go", "static internal/auth/key_source.go", "static internal/auth/telemetry.go"},
	"kubernetes-client":   {"static kubernetes/discovery.go", "static kubernetes/observe.go", "static kubernetes/readiness.go", "static kubernetes/route.go", "static kubernetes/secret_set.go", "static kubernetes/secret_state.go", "static kubernetes/tls_secret.go", "static kubernetes/watch_set.go"},
	"kubernetes-service":  {"static deploy/resources.go"},
	"kubernetes-workload": {"static workload/workload.go"},
	"ledger":              {"static internal/ledger/openapi.json"},
	"otel-tracing":        {"static tracing/runtime.go"},
	"outbox":              {"static internal/outbox/outbox.go"},
	"postgres-adapter":    {"static internal/storage/database.go", "static internal/storage/runtime_access.go"},
	"rh-sso-auth":         {"static internal/auth/context.go", "static internal/auth/grants.go", "static internal/auth/jwks.go", "static internal/auth/key_source.go", "static internal/auth/telemetry.go"},
	"tenancy":             {"static internal/tenancy/isolation.go", "static internal/tenancy/migrations/row_security.sql"},
	"typescript-sdk":      {"static tssdk/package.json"},
}

// TestShippedEmitsNoCodeRecordsExist proves that each emits_no_code of the shipped registry names a record of the
// specification in data/ (01a2797e, ST-SUP-UC01-R01): add checks only the form of the ID, so a made-up ID would pass
// it.
func TestShippedEmitsNoCodeRecordsExist(t *testing.T) {
	t.Run("ST-SUP-UC01-R01 Each emits_no_code of the shipped registry names a record of the specification", func(t *testing.T) {
		reg, err := registry.LoadDirectories(shippedRegistryCopy(t))
		if err != nil {
			t.Fatal(err)
		}
		ids := specificationIDs(t)
		stated := 0
		for name, component := range reg.Components() {
			if component.EmitsNoCode == "" {
				continue
			}
			stated++
			if !ids[component.EmitsNoCode] {
				t.Errorf("the component %s states emits_no_code %s, which no record in data/ has as its ID", name, component.EmitsNoCode)
			}
		}
		if stated == 0 {
			t.Fatal("no component of the shipped registry states emits_no_code; ci-pipeline does (ST-SUP-RC25-G01)")
		}
	})
}

// shippedFault gives the short form of a fault of the check of stego registry add, as shippedKnownFaults holds it.
func shippedFault(fault string) string {
	if match := regexp.MustCompile(`emits the static file (\S+), which`).FindStringSubmatch(fault); match != nil {
		return "static " + match[1]
	}
	if strings.Contains(fault, "is missing its config schema (config)") {
		return "no config schema"
	}
	if strings.Contains(fault, "this stego binary holds no generator for the component") {
		return "no generator"
	}
	return fault
}

// TestShippedComponentsRender renders each component of the shipped registry that has a generator in this binary
// for the two contrast declarations of the release check (registry.ContrastContexts), and runs the check of stego
// registry add (or of stego registry release, for a component with a release record) on each component. Each
// generator must accept both declarations. Each component must be accepted, or refused with exactly its faults in
// shippedKnownFaults.
func TestShippedComponentsRender(t *testing.T) {
	reg, err := registry.LoadDirectories(filepath.Join("..", "..", "registry"))
	if err != nil {
		t.Fatal(err)
	}
	generators := productGenerators()
	names := []string{}
	for name := range generators {
		if reg.Component(name) == nil {
			t.Errorf("the generator table holds %s, which the shipped registry does not hold", name)
		}
	}
	entries, err := os.ReadDir(filepath.Join("..", "..", "registry", "components"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() && reg.Component(entry.Name()) != nil {
			names = append(names, entry.Name())
		}
	}
	for name := range shippedKnownFaults {
		if !slices.Contains(names, name) {
			t.Errorf("shippedKnownFaults names %s, which the shipped registry does not hold", name)
		}
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			component := reg.Component(name)
			if generator := generators[name]; generator != nil {
				contexts := registry.ContrastContexts(reg, component, reg.ComponentTemplates(name))
				for i, ctx := range contexts {
					if _, _, err := generator.Generate(ctx); err != nil {
						t.Errorf("the generator of %s refuses the contrast declaration %d: %v", name, i, err)
					}
				}
				// The two declarations differ in each setting that both give (ST-SUP-TD04).
				for key, first := range contexts[0].ComponentConfig {
					if second, both := contexts[1].ComponentConfig[key]; both && reflect.DeepEqual(first, second) {
						t.Errorf("the two contrast declarations of %s give the setting %s the same value %v", name, key, first)
					}
				}
			}
			record, err := reg.ReleaseRecordOf(name)
			if err != nil {
				t.Fatal(err)
			}
			if record == nil {
				_, _, err = registry.CheckAdd(reg, name, generators)
			} else {
				_, _, _, err = registry.CheckRelease(reg, name, component.Version, generators)
			}
			var faults []string
			if err != nil {
				var refused *registry.AuthoringError
				if !errors.As(err, &refused) {
					t.Fatalf("the check of %s failed: %v", name, err)
				}
				for _, fault := range refused.Faults {
					faults = append(faults, shippedFault(fault))
				}
			}
			slices.Sort(faults)
			known := slices.Sorted(slices.Values(shippedKnownFaults[name]))
			for _, fault := range faults {
				if !slices.Contains(known, fault) {
					t.Errorf("the component %s has the fault %q, which shippedKnownFaults does not list", name, fault)
				}
			}
			for _, fault := range known {
				if !slices.Contains(faults, fault) {
					t.Errorf("the component %s no longer has the fault %q: remove it from shippedKnownFaults", name, fault)
				}
			}
			if len(faults) > 0 {
				t.Logf("known faults of %s, which the release gate still refuses: %s", name, strings.Join(faults, "; "))
			}
		})
	}
}

// The runtime provider fixtures of ST-SUP-TD01: the port authz-decision with its conformance suite, and the
// components authz-copy and authz-b, which provide it and name the runtime package that holds its provider.
const authzProvider = registry.RuntimeModule + "/authz"

// authzComponent is the declaration of a fixture component that provides authz-decision, reads its setting enabled
// and names the runtime package of the provider.
func authzComponent(name, namespace string) string {
	return newAComponent(name, namespace, map[string]string{
		"requires":     "requires: []",
		"provides":     "provides: [authz-decision]",
		"architecture": "architecture:\n  layer: authentication\n  flow: Decides whether the caller may act.\n  ports:\n    authz-decision: inbound",
	}) + "runtime_provider: " + authzProvider + "\n"
}

// authzTemplate is template data that varies with the declaration and imports the provider from the runtime library.
const authzTemplate = "package {{service}}\n\nimport _ \"" + authzProvider + "\"\n\n// Decisions of {{entity}}; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"

// putAuthz writes the port authz-decision and the folder of an authz fixture component with its template data.
func (f *authoringFixture) putAuthz(t *testing.T, name, namespace string, templates map[string]string) {
	t.Helper()
	files := map[string]string{
		"ports/authz-decision/port.yaml": "kind: port\nname: authz-decision\nundertakes: Decides whether a caller may act on a resource.\n" +
			"fields:\n  - name: decision\n    meaning: Whether the caller may act.\nconformance: conformance/authz-decision\n",
		"conformance/authz-decision/suite.yaml":  "kind: suite\nport: authz-decision\n",
		"components/" + name + "/component.yaml": authzComponent(name, namespace),
	}
	for file, data := range templates {
		files["components/"+name+"/templates/"+file] = data
	}
	f.putFiles(t, files)
}

func TestRegistryRuntimeProvider(t *testing.T) {
	t.Run("ST-SUP-UC11-R01-T01 A component with a runtime provider names the runtime package that holds it", func(t *testing.T) {
		shipped := shippedRegistryCopy(t)
		f := &authoringFixture{cache: filepath.Join(t.TempDir(), "cache"), marker: filepath.Join(t.TempDir(), "marker")}
		inspect := f.runAuthoring(t, t.TempDir(), []string{"STEGO_REGISTRY=" + shipped}, "registry", "inspect", "spicedb-authz").accepted(t)
		if !strings.Contains(inspect, "Runtime provider: "+authzProvider+"\n") {
			t.Fatalf("inspect does not name the runtime package %s of the provider of authz-decision:\n%s", authzProvider, inspect)
		}
		reg, err := registry.LoadDirectories(shipped)
		if err != nil {
			t.Fatal(err)
		}
		folder := reg.RuntimeFolder()
		if folder == "" {
			t.Fatal("the shipped registry holds no runtime library")
		}
		// The runtime folder is the version each archetype pins: its module sum is the pinned sum.
		archetypes := reg.Archetypes()
		if len(archetypes) == 0 {
			t.Fatal("the shipped registry holds no archetype")
		}
		for name, archetype := range archetypes {
			sum, err := registry.RuntimeSum(folder, archetype.Runtime.Module, archetype.Runtime.Version, t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			if sum != archetype.Runtime.Sum {
				t.Fatalf("the runtime folder has the sum %s at %s, but the archetype %s pins %s", sum, archetype.Runtime.Version, name, archetype.Runtime.Sum)
			}
		}
		// The packages of the runtime library at that version include the provider's package.
		packages := map[string]bool{}
		err = filepath.WalkDir(folder, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !entry.IsDir() && strings.HasSuffix(name, ".go") && !strings.HasSuffix(name, "_test.go") {
				relative, err := filepath.Rel(folder, filepath.Dir(name))
				if err != nil {
					return err
				}
				packages[registry.RuntimeModule+"/"+filepath.ToSlash(relative)] = true
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if !packages[authzProvider] {
			t.Fatalf("the runtime library at the pinned version has no package %s; it has %v", authzProvider, slices.Sorted(maps.Keys(packages)))
		}
	})
	t.Run("ST-SUP-UC11-R01-T02 A component with a runtime provider emits only files that vary with the declaration", func(t *testing.T) {
		shipped := shippedRegistryCopy(t)
		// The shipped registry holds spicedb-authz's first release record (registry curation, 01a2778e), and add
		// refuses a component that has one; the test's copy drops it, so add runs on the component as it was before.
		if err := os.Remove(filepath.Join(shipped, "components", "spicedb-authz", "releases.yaml")); err != nil {
			t.Fatal(err)
		}
		f := &authoringFixture{root: shipped, cache: filepath.Join(t.TempDir(), "cache"), marker: filepath.Join(t.TempDir(), "marker")}
		// stego registry add renders spicedb-authz for both declarations of ST-SUP-TD04 and refuses each file that is
		// the same in both after the module path and the package name are normalised.
		output := f.addComponent(t, "spicedb-authz").accepted(t)
		if !strings.Contains(output, "Accepted the component spicedb-authz") {
			t.Fatalf("add does not accept spicedb-authz:\n%s", output)
		}
		reg, err := registry.LoadDirectories(shipped)
		if err != nil {
			t.Fatal(err)
		}
		record, err := reg.ReleaseRecordOf("spicedb-authz")
		if err != nil || record == nil || len(record.Releases) != 1 {
			t.Fatalf("the release record of spicedb-authz: %+v, %v", record, err)
		}
		emitted := record.Releases[0].Emitted
		files := 0
		for key, digest := range emitted {
			name, isFirst := strings.CutPrefix(key, "first:")
			if !isFirst {
				continue
			}
			files++
			if second, both := emitted["second:"+name]; both && second == digest {
				t.Errorf("spicedb-authz emits %s with the same bytes for both declarations", name)
			}
		}
		if files == 0 {
			t.Fatal("spicedb-authz emits no file, so nothing was compared")
		}
	})
	t.Run("ST-SUP-UC11-R02-T01 A static file is refused, naming the file and the runtime package it belongs in", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putAuthz(t, "authz-copy", "internal/authzcopy", map[string]string{
			"decide.go.tmpl":   authzTemplate,
			"provider.go.tmpl": "package authz\n\n// Allowed is the provider, the same for every service.\nfunc Allowed() bool { return true }\n",
		})
		f.refusedUnchanged(t, false, []string{"internal/authzcopy/decide.go"}, func() composeRun { return f.addComponent(t, "authz-copy") },
			"authz-copy", "internal/authzcopy/provider.go", "static file", "runtime package "+authzProvider)
	})
	t.Run("ST-SUP-UC11-R04-T01 A component that imports the provider at another runtime library version is refused, naming both versions", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putAuthz(t, "authz-b", "internal/authzb", map[string]string{
			"decide.go.tmpl":      authzTemplate,
			"go.mod.require.tmpl": registry.RuntimeModule + " v0.2.0\n",
		})
		f.refusedUnchanged(t, false, nil, func() composeRun { return f.addComponent(t, "authz-b") },
			"authz-b", "the runtime library "+registry.RuntimeModule+" at v0.2.0", "svc-arch pins "+registry.RuntimeModule+" v0.1.0")
	})
	t.Run("ST-SUP-UC11-R04-T02 The emitted code requires the runtime library at the pinned version", func(t *testing.T) {
		f := newAuthoringFixture(t)
		f.putAuthz(t, "authz-b", "internal/authzb", map[string]string{"decide.go.tmpl": authzTemplate})
		f.addComponent(t, "authz-b").accepted(t)
		archetype := filepath.Join(f.root, "archetypes", "svc-arch", "archetype.yaml")
		data, err := os.ReadFile(archetype)
		if err != nil {
			t.Fatal(err)
		}
		// The declaration of svc-arch holds authz-b. Its default concerns tenancy and audit-log are left out: in the
		// test build their names select the product generators, which need a full service with a database.
		withAuthz := strings.Replace(string(data), "  - tenancy\n  - audit-log\n", "  - authz-b\n", 1)
		if withAuthz == string(data) {
			t.Fatal("svc-arch does not list tenancy and audit-log")
		}
		// apply reads the standing of its pins from the lifecycle folder at the head of the registry, which holds no
		// advisory.
		commit := commitRegistry(t, f.root, map[string]string{"archetypes/svc-arch/archetype.yaml": withAuthz, "lifecycle/README.md": "The lifecycle advisories of the registry.\n"})
		project := registryProject(t, "", "", pinned(f.root, commit))
		putFile(t, project, "service.yaml", "kind: service\nname: project\narchetype: svc-arch\nlanguage: go\n"+
			"overrides:\n  store-a:\n    enabled: true\n  auth-a:\n    enabled: true\n  api-a:\n    enabled: true\n  authz-b:\n    enabled: true\n")
		f.runAuthoring(t, project, []string{"STEGO_MODULE=example.com/project", "STEGO_GO_VERSION=1.26.12"}, "apply").accepted(t)
		// apply wrote the file of authz-b, which imports the provider from the runtime library.
		var emitted []string
		err = filepath.WalkDir(project, func(name string, entry fs.DirEntry, err error) error {
			if err == nil && !entry.IsDir() && strings.HasSuffix(filepath.ToSlash(name), "/internal/authzb/decide.go") {
				emitted = append(emitted, name)
			}
			return err
		})
		if err != nil || len(emitted) != 1 {
			t.Fatalf("apply wrote %v of authz-b, want one decide.go: %v", emitted, err)
		}
		if decide, err := os.ReadFile(emitted[0]); err != nil || !strings.Contains(string(decide), authzProvider) {
			t.Fatalf("%s does not import %s: %v\n%s", emitted[0], authzProvider, err, decide)
		}
		modData, err := os.ReadFile(filepath.Join(project, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		mod, err := modfile.Parse("go.mod", modData, nil)
		if err != nil {
			t.Fatal(err)
		}
		var versions []string
		for _, require := range mod.Require {
			if require.Mod.Path == registry.RuntimeModule {
				versions = append(versions, require.Mod.Version)
			}
		}
		if !slices.Equal(versions, []string{"v0.1.0"}) {
			t.Fatalf("go.mod requires the runtime library at %v, want exactly v0.1.0, the version svc-arch pins:\n%s", versions, modData)
		}
	})
}
