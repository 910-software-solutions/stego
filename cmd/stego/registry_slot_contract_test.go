package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/slot"
)

// The tests of a slot contract's changes under the same slot name (ST-SUP-INV14, ST-SUP-UC08-R02) on the registry of
// ST-SUP-TD01 with the contracts of ST-SUP-TD05. They need the pinned Buf binary (internal/registry/buf.pin): from
// STEGO_BUF, else from PATH, else ../buf/buf beside the checkout, where the setup step of sdlc.yaml installs it. A run
// without it fails; it does not skip.

// The contracts of ST-SUP-TD05. v1 is the contract of before_create of api-a in ST-SUP-TD01.
var (
	tdV1           = commonRegistryFiles()["components/api-a/slots/before_create.proto"]
	tdV2Compatible = strings.Replace(tdV1, "  string actor = 2;\n", "  string actor = 2;\n  string note = 3;\n", 1)
	tdV2Breaking   = strings.Replace(strings.Replace(tdV1, "  string actor = 2;\n", "  string actor = 3;\n", 1),
		"  rpc Check(BeforeCreateRequest) returns (BeforeCreateResponse);\n", "", 1)
	tdV2NoService = strings.Split(tdV1, "service ")[0]
)

// apiATemplate is the template data of api-a: it invokes each named slot.
func apiATemplate(slots ...string) string {
	template := "package {{service}}\n\n// Handler of {{entity}} on {{port \"store-port\"}} and {{port \"auth-port\"}}; enabled: {{setting \"enabled\"}}.\nconst Module = \"{{module}}\"\n"
	for _, name := range slots {
		template += "// Calls {{slot \"" + name + "\"}}.\n"
	}
	return template
}

// pinnedBufPath gives the path of the pinned Buf binary for the tests, or fails the test.
func pinnedBufPath(t *testing.T) string {
	t.Helper()
	if name := os.Getenv("STEGO_BUF"); name != "" {
		return name
	}
	if name, err := exec.LookPath("buf"); err == nil {
		return name
	}
	top, err := exec.Command("git", slices.Concat(noMaintenance, []string{"rev-parse", "--show-toplevel"})...).Output()
	if err == nil {
		name := filepath.Join(strings.TrimSpace(string(top)), "..", "buf", "buf")
		if _, err := os.Stat(name); err == nil {
			return name
		}
	}
	t.Fatalf("the slot contract tests need the pinned Buf %s: install it with sh ci/install-buf.sh <folder>, and put it on PATH or set STEGO_BUF", registry.PinnedBuf().Version)
	return ""
}

// slotContractFixture is the registry of ST-SUP-TD01 in which api-a was added and committed with the contract v1 of
// before_create, the last release of the slot (ST-SUP-TD05), and the environment that names the pinned buf.
type slotContractFixture struct {
	*authoringFixture
	env []string
}

func newSlotContractFixture(t *testing.T) *slotContractFixture {
	t.Helper()
	f := &slotContractFixture{authoringFixture: newAuthoringFixture(t), env: []string{"STEGO_BUF=" + pinnedBufPath(t)}}
	f.putFiles(t, map[string]string{"components/api-a/templates/a.go.tmpl": apiATemplate("before_create")})
	f.runAuthoring(t, f.root, f.env, "registry", "add", "components/api-a").accepted(t)
	commitRegistry(t, f.root, nil)
	return f
}

// contractFile writes a contract into a new file outside the checkout and gives its path.
func contractFile(t *testing.T, contract string) string {
	t.Helper()
	name := filepath.Join(t.TempDir(), "contract.proto")
	if err := os.WriteFile(name, []byte(contract), 0o644); err != nil {
		t.Fatal(err)
	}
	return name
}

// withSlot gives component.yaml of api-a with a second slot entry, name, beside before_create.
func (f *slotContractFixture) withSlot(t *testing.T, name string) string {
	t.Helper()
	declaration, err := os.ReadFile(filepath.Join(f.root, "components/api-a/component.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(declaration)
	entry := "  - name: " + name + "\n    phase: before_store\n    operations: [create]\n    proto: stego.components.api_a.slots.BeforeCreate\n"
	at := strings.Index(text, "\narchitecture:")
	return text[:at+1] + entry + text[at+1:]
}

// releasedVersions gives the versions of the release record of api-a in the checkout.
func (f *slotContractFixture) releasedVersions(t *testing.T) []string {
	t.Helper()
	reg, err := registry.LoadDirectories(f.root)
	if err != nil {
		t.Fatal(err)
	}
	record, err := reg.ReleaseRecordOf("api-a")
	if err != nil || record == nil {
		t.Fatalf("api-a has no release record: %v", err)
	}
	var versions []string
	for _, release := range record.Releases {
		versions = append(versions, release.Version)
	}
	return versions
}

// buildV1Fill builds the fill of before_create scaffolded against v1 (slot.GenerateFill) against the slot code that
// STEGO emits for the contract (slot.GenerateInterface), with go build in a new module.
func buildV1Fill(t *testing.T, contract string) error {
	t.Helper()
	parse := func(text string) *slot.ProtoFile {
		// internal/slot reads a message body over lines, so the empty body {} of BeforeCreateResponse is put on two.
		parsed, err := slot.ParseProto(strings.NewReader(strings.ReplaceAll(text, " {}\n", " {\n}\n")))
		if err != nil {
			t.Fatal(err)
		}
		return parsed
	}
	slotCode, err := slot.GenerateInterface("slots/before_create.go", "slots", parse(contract), nil)
	if err != nil {
		t.Fatal(err)
	}
	fill, err := slot.GenerateFill("fill", "example.com/td05/slots", parse(tdV1))
	if err != nil {
		t.Fatal(err)
	}
	module := t.TempDir()
	writeTestFile(t, module, "go.mod", "module example.com/td05\n\ngo 1.26\n")
	writeTestFile(t, module, slotCode.Path, string(slotCode.Content))
	writeTestFile(t, module, "fill/fill.go", string(fill))
	build := exec.Command(pinnedGo(t), "build", "-trimpath", "./...")
	build.Dir = module
	build.Env = stegoEnv()
	var output bytes.Buffer
	build.Stdout, build.Stderr = &output, &output
	if err := build.Run(); err != nil {
		return &buildError{err: err, output: output.String()}
	}
	return nil
}

type buildError struct {
	err    error
	output string
}

func (e *buildError) Error() string { return e.err.Error() + ": " + e.output }

func TestSlotContractChanges(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-INV14-T A slot contract change that fails a FILE rule is refused under the same slot name", func(t *testing.T) {
		t.Parallel()
		f := newSlotContractFixture(t)
		release := func(version string) composeRun {
			return f.runAuthoring(t, f.root, f.env, "registry", "release", "api-a", "--version", version)
		}
		// v2-compatible adds a field: the release is accepted, and the fill built against v1 compiles against it.
		f.putFiles(t, map[string]string{"components/api-a/slots/before_create.proto": tdV2Compatible})
		release("1.1.0").accepted(t)
		commitRegistry(t, f.root, nil)
		if err := buildV1Fill(t, tdV2Compatible); err != nil {
			t.Fatalf("the v1 fill does not compile against the released v2-compatible contract: %v", err)
		}
		// v2-breaking under the same slot name is refused, naming the slot and each FILE rule that fails.
		f.putFiles(t, map[string]string{"components/api-a/slots/before_create.proto": tdV2Breaking})
		f.refusedUnchanged(t, false, nil, func() composeRun { return release("1.2.0") },
			"before_create", "FIELD_NO_DELETE", "RPC_NO_DELETE", "new slot name")
		if versions := f.releasedVersions(t); !slices.Equal(versions, []string{"1.0.0", "1.1.0"}) {
			t.Fatalf("the refused release changed the release record: %v", versions)
		}
		// v2-breaking under the new slot name before_create_v2 is accepted, beside before_create at v2-compatible.
		f.putFiles(t, map[string]string{
			"components/api-a/slots/before_create.proto":    tdV2Compatible,
			"components/api-a/slots/before_create_v2.proto": tdV2Breaking,
			"components/api-a/component.yaml":               f.withSlot(t, "before_create_v2"),
			"components/api-a/templates/a.go.tmpl":          apiATemplate("before_create", "before_create_v2"),
		})
		release("1.2.0").accepted(t)
		if versions := f.releasedVersions(t); !slices.Equal(versions, []string{"1.0.0", "1.1.0", "1.2.0"}) {
			t.Fatalf("the release record does not hold 1.2.0: %v", versions)
		}
	})
	t.Run("ST-SUP-UC08-R02-T01 Declaring a slot again with a contract that fails FILE rules is refused, naming the slot and each rule", func(t *testing.T) {
		t.Parallel()
		f := newSlotContractFixture(t)
		breaking := contractFile(t, tdV2Breaking)
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.runAuthoring(t, f.root, f.env, "registry", "declare-slot", "api-a", "before_create", "--contract", breaking)
		}, "before_create", "FIELD_NO_DELETE", "RPC_NO_DELETE")
		// A change within the FILE rules is declared: the slot holds the new contract.
		compatible := contractFile(t, tdV2Compatible)
		f.runAuthoring(t, f.root, f.env, "registry", "declare-slot", "api-a", "before_create", "--contract", compatible).accepted(t)
		written, err := os.ReadFile(filepath.Join(f.root, "components/api-a/slots/before_create.proto"))
		if err != nil || string(written) != tdV2Compatible {
			t.Fatalf("the slot does not hold the declared v2-compatible contract: %v\n%s", err, written)
		}
		// The comparison is with the released contract (v1), not with the one the slot holds now: v2-breaking is still
		// refused, and the slot keeps v2-compatible.
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.runAuthoring(t, f.root, f.env, "registry", "declare-slot", "api-a", "before_create", "--contract", breaking)
		}, "before_create", "FIELD_NO_DELETE", "RPC_NO_DELETE", "1.0.0")
	})
	t.Run("ST-SUP-UC08-R02-T02 Releasing a component whose slot contract fails FILE rules is refused, naming the slot and each rule", func(t *testing.T) {
		t.Parallel()
		f := newSlotContractFixture(t)
		f.putFiles(t, map[string]string{"components/api-a/slots/before_create.proto": tdV2Breaking})
		f.refusedUnchanged(t, false, nil, func() composeRun {
			return f.runAuthoring(t, f.root, f.env, "registry", "release", "api-a", "--version", "1.1.0")
		}, "api-a", "1.1.0", "before_create", "FIELD_NO_DELETE", "RPC_NO_DELETE")
		if versions := f.releasedVersions(t); !slices.Equal(versions, []string{"1.0.0"}) {
			t.Fatalf("the refused release recorded a version: %v", versions)
		}
	})
	t.Run("ST-SUP-UC08-R02-T03 A breaking contract under a new slot name is accepted", func(t *testing.T) {
		t.Parallel()
		f := newSlotContractFixture(t)
		f.putFiles(t, map[string]string{
			"components/api-a/component.yaml":      f.withSlot(t, "before_create_v2"),
			"components/api-a/templates/a.go.tmpl": apiATemplate("before_create", "before_create_v2"),
		})
		out := f.runAuthoring(t, f.root, f.env, "registry", "declare-slot", "api-a", "before_create_v2", "--contract", contractFile(t, tdV2Breaking)).accepted(t)
		if !strings.Contains(out, "Declared the slot before_create_v2 of the component api-a") {
			t.Fatalf("the output does not print the declared slot:\n%s", out)
		}
		reg, err := registry.LoadDirectories(f.root)
		if err != nil {
			t.Fatal(err)
		}
		var offered []string
		for _, s := range reg.Component("api-a").Slots {
			offered = append(offered, s.Name)
		}
		if !slices.Equal(offered, []string{"before_create", "before_create_v2"}) {
			t.Fatalf("api-a offers the slots %v, want before_create and before_create_v2", offered)
		}
	})
	t.Run("ST-SUP-UC08-R02-T04 A missing buf, or a buf that is not the pinned one, is refused, naming the pinned version and how to install it", func(t *testing.T) {
		t.Parallel()
		f := newSlotContractFixture(t)
		pin := registry.PinnedBuf()
		impostor := filepath.Join(t.TempDir(), "buf")
		if err := os.WriteFile(impostor, []byte("#!/bin/sh\necho "+pin.Version+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		missing := filepath.Join(t.TempDir(), "absent", "buf")
		compatible := contractFile(t, tdV2Compatible)
		for _, c := range []struct {
			buf  string
			word string
		}{{missing, "missing"}, {impostor, "sha256"}} {
			env := []string{"STEGO_BUF=" + c.buf}
			f.refusedUnchanged(t, true, nil, func() composeRun {
				return f.runAuthoring(t, f.root, env, "registry", "declare-slot", "api-a", "before_create", "--contract", compatible)
			}, "before_create", c.word, "Buf "+pin.Version, "ci/install-buf.sh", "STEGO_BUF")
			f.putFiles(t, map[string]string{"components/api-a/slots/before_create.proto": tdV2Compatible})
			f.refusedUnchanged(t, false, nil, func() composeRun {
				return f.runAuthoring(t, f.root, env, "registry", "release", "api-a", "--version", "1.1.0")
			}, "before_create", c.word, "Buf "+pin.Version, "ci/install-buf.sh", "STEGO_BUF")
			f.putFiles(t, map[string]string{"components/api-a/slots/before_create.proto": tdV1})
		}
		// With no STEGO_BUF and no buf on PATH, the change is refused the same way, never accepted unchecked.
		git, err := exec.LookPath("git")
		if err != nil {
			t.Fatal(err)
		}
		path := t.TempDir()
		if err := os.Symlink(git, filepath.Join(path, "git")); err != nil {
			t.Fatal(err)
		}
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.runAuthoring(t, f.root, []string{"STEGO_BUF=", "PATH=" + path}, "registry", "declare-slot", "api-a", "before_create", "--contract", compatible)
		}, "before_create", "PATH holds no buf", "Buf "+pin.Version, "ci/install-buf.sh")
	})
}
