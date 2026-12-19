package main

import (
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/localtest"
	"golang.org/x/mod/modfile"
)

// These tests run stego deps, as a service author does, against a
// project that stego apply made from the built-in registry. Go's module tools
// fetch through the module proxy that the environment names.

// offlineModules sets the environment of the go commands that stego deps and stego apply run: the module cache of
// localtest is their GOMODCACHE and their only module proxy, with no sum database, no private or insecure module and
// no version control (ST-STD-LOCAL-R03). The test checks the go.sum that a resolution writes (localtest.CheckSums).
func offlineModules(t *testing.T) {
	t.Helper()
	localtest.RequireModules(t)
	for _, entry := range localtest.GoEnv() {
		key, value, _ := strings.Cut(entry, "=")
		switch key {
		case "GOMODCACHE", "GOPROXY", "GOSUMDB", "GONOSUMDB", "GONOSUMCHECK", "GOPRIVATE", "GONOPROXY", "GOINSECURE", "GOVCS", "GOAUTH", "GOENV":
			t.Setenv(key, value)
		}
	}
}

// The tests below run stego deps with the stego binary in the project folder of pmDependencyProject, with the
// environment of pmOffline, so they change neither the working directory nor the environment of the process
// and run in parallel. An error of a command in process is the text that the binary prints after "error: " (pmRun).

func TestDependenciesChangeModuleFilesOnlyOnSuccess(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC01-R01-T01 A failed resolution leaves go.mod and go.sum as they were", func(t *testing.T) {
		t.Parallel()
		dir, env := pmDependencyProject(t)
		pmMustRun(t, dir, env, "deps")
		localtest.CheckSums(t, dir)
		module, sums := pmModuleFiles(t, dir)
		// A source file that imports a module the cache does not hold makes
		// Go's module tools fail.
		pmWrite(t, dir, "extra/extra.go", "package extra\n\nimport _ \"example.invalid/stego-missing/module\"\n")
		printed, err := pmRun(t, dir, env, "deps")
		if err == nil {
			t.Fatalf("a failed resolution reported success:\n%s", printed)
		}
		if after, afterSums := pmModuleFiles(t, dir); after != module || afterSums != sums {
			t.Fatal("a failed resolution changed go.mod or go.sum")
		}
		pmNoPendingTransaction(t, dir)
	})
	t.Run("ST-BLD-UC01-R01-T02 An interrupted resolution leaves the module files as they were, or as resolved", func(t *testing.T) {
		t.Parallel()
		dir, env := pmDependencyProject(t)
		original, originalSums := pmModuleFiles(t, dir)
		// Find the resolved pair once; each round then starts again from the
		// original pair.
		pmMustRun(t, dir, env, "deps")
		localtest.CheckSums(t, dir)
		resolved, resolvedSums := pmModuleFiles(t, dir)
		if resolved == original && resolvedSums == originalSums {
			t.Fatal("the fixture resolves to the same module files; the test shows nothing")
		}
		// The interrupt goes to the stego process alone (pmInterrupted), at every delay, so it ends no other test.
		interrupted := 0
		for _, delay := range []time.Duration{0, time.Millisecond, 5 * time.Millisecond, 20 * time.Millisecond, 50 * time.Millisecond, 100 * time.Millisecond, 250 * time.Millisecond} {
			pmWrite(t, dir, "go.mod", original)
			if originalSums == "" {
				if err := os.Remove(filepath.Join(dir, "go.sum")); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			} else {
				pmWrite(t, dir, "go.sum", originalSums)
			}
			pmMustRun(t, dir, env, "apply")
			_, err := pmInterrupted(t, dir, env, delay, "deps")
			if err != nil {
				interrupted++
			}
			if err != nil && strings.Contains(err.Error(), compiler.ErrRecoveryRequired.Error()) {
				pmMustRun(t, dir, env, "recover")
			}
			pmNoPendingTransaction(t, dir)
			module, sums := pmModuleFiles(t, dir)
			if (module != original || sums != originalSums) && (module != resolved || sums != resolvedSums) {
				t.Fatalf("after an interrupt at %s, go.mod and go.sum are neither the old pair nor the resolved pair: %v", delay, err)
			}
		}
		if interrupted == 0 {
			t.Fatal("no interrupt reached a resolution; the test shows nothing")
		}
		t.Logf("%d of the resolutions were interrupted", interrupted)
	})
}

func TestDependenciesRecordTheResolvedModules(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC01-R01-T04 The record that resolution writes names go.mod and go.sum as resolved, so a later apply of the same sources leaves the record as it is", func(t *testing.T) {
		dir, env := pmDependencyProject(t)
		original, originalSums := pmModuleFiles(t, dir)
		pmMustRun(t, dir, env, "deps")
		localtest.CheckSums(t, dir)
		resolved, resolvedSums := pmModuleFiles(t, dir)
		if resolved == original && resolvedSums == originalSums {
			t.Fatal("the fixture resolves to the same module files; the test shows nothing")
		}
		state, err := compiler.LoadState(filepath.Join(dir, ".stego/state.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string]string{"go.mod": resolved, "go.sum": resolvedSums} {
			if recorded := state.LastApplied.Inputs.Files[name]; !recorded.Exists || recorded.SHA256 != compiler.HashBytes([]byte(data)) {
				t.Errorf("the record names %s with the digest %s, not that of the resolved file", name, recorded.SHA256)
			}
		}
		// An apply of the same sources, as in a fresh clone of the committed project, changes no record.
		record, err := os.ReadFile(filepath.Join(dir, ".stego/state.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		pmMustRun(t, dir, env, "apply")
		after, err := os.ReadFile(filepath.Join(dir, ".stego/state.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		if string(after) != string(record) {
			t.Fatalf("an apply after stego deps changed the record:\n--- after deps\n%s\n--- after apply\n%s", record, after)
		}
	})
}

func TestGeneratedFolderRefusedBeforeBuild(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC02-R02-T13 plan, apply and deps refuse a package under out that holds a file go build takes that is not a Go file, or a link", func(t *testing.T) {
		dir, env := pmDependencyProject(t)
		pmMustRun(t, dir, env, "plan")
		outside := filepath.Join(t.TempDir(), "elsewhere.go")
		if err := os.WriteFile(outside, []byte("package api\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		api := filepath.Join(dir, "out", "internal", "api")
		for _, c := range []struct {
			name string
			add  func(t *testing.T)
			want string
		}{
			{"an assembler file", func(t *testing.T) { pmWrite(t, dir, "out/internal/api/stub.s", "TEXT ·x(SB),0,$0\n") }, `holds "stub.s", which is not a Go file`},
			{"a system object", func(t *testing.T) { pmWrite(t, dir, "out/internal/api/blob_amd64.syso", "\x7fELF") }, `holds "blob_amd64.syso", which is not a Go file`},
			{"a C file", func(t *testing.T) { pmWrite(t, dir, "out/internal/api/glue.c", "int x;\n") }, `holds "glue.c", which is not a Go file`},
			// A name with control characters is named only escaped (sec-431 LOW-1).
			{"a name with control characters", func(t *testing.T) { pmWrite(t, dir, "out/internal/api/x\x1b[2K\r.s", "\n") }, `holds "x\x1b[2K\r.s", which is not a Go file`},
			{"a linked Go file", func(t *testing.T) {
				if err := os.Symlink(outside, filepath.Join(api, "elsewhere.go")); err != nil {
					t.Fatal(err)
				}
			}, `holds "elsewhere.go", which is not a regular file`},
		} {
			before := treeOf(t, filepath.Join(dir, "out"))
			c.add(t)
			for _, command := range []string{"plan", "apply", "deps"} {
				printed, err := pmRun(t, dir, env, command)
				if err == nil || !strings.Contains(err.Error(), c.want) || strings.ContainsAny(err.Error(), "\x1b\r") || !strings.Contains(err.Error(), "plan, apply and deps refuse it too") {
					t.Fatalf("%s: stego %s gave %v, want a refusal that says %q:\n%s", c.name, command, err, c.want, printed)
				}
			}
			// The file is removed, and plan passes again.
			if err := os.RemoveAll(filepath.Join(api, "stub.s")); err != nil {
				t.Fatal(err)
			}
			for _, name := range []string{"x\x1b[2K\r.s", "blob_amd64.syso", "glue.c", "elsewhere.go"} {
				if err := os.Remove(filepath.Join(api, name)); err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
			}
			if after := treeOf(t, filepath.Join(dir, "out")); !maps.Equal(before, after) {
				t.Fatalf("%s: a refused run changed the generated folder", c.name)
			}
			pmMustRun(t, dir, env, "plan")
		}
	})
}

// TestDependenciesFollowTheCapturedSource sets GOENV, GOPROXY, GOFLAGS and GOWORK in the environment of stego deps, in process, to show
// that they change nothing; a stego subprocess may not be given a go setting after the environment of localtest
// (ST-STD-LOCAL-R03), so the test runs as on main, in process and serial.
func TestDependenciesFollowTheCapturedSource(t *testing.T) {
	t.Run("ST-BLD-UC01-R02-T01 A saved overlay flag and ambient GOFLAGS cannot change what resolution reads", func(t *testing.T) {
		dependencyProject(t)
		mustRun(t, runDependencies)
		localtest.CheckSums(t, ".")
		project, err := os.Getwd()
		if err != nil {
			t.Fatal(err)
		}
		dependency := t.TempDir()
		writeProjectFile(t, filepath.Join(dependency, "go.mod"), "module example.com/overlay\ngo 1.26.12\n")
		writeProjectFile(t, filepath.Join(dependency, "overlay.go"), "package overlay\n")
		raw, err := os.ReadFile("go.mod")
		if err != nil {
			t.Fatal(err)
		}
		module, err := modfile.Parse("go.mod", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := module.AddReplace("example.com/overlay", "", dependency, ""); err != nil {
			t.Fatal(err)
		}
		if raw, err = module.Format(); err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, "go.mod", string(raw))
		const source = "package extra\n"
		writeProjectFile(t, "extra/extra.go", source)
		outside := t.TempDir()
		virtual := filepath.Join(outside, "virtual.go")
		writeProjectFile(t, virtual, "package extra\n\nimport _ \"example.com/overlay\"\n")
		encoded, err := json.Marshal(map[string]any{"Replace": map[string]string{filepath.Join(project, "extra/extra.go"): virtual}})
		if err != nil {
			t.Fatal(err)
		}
		overlay := filepath.Join(outside, "overlay.json")
		writeProjectFile(t, overlay, string(encoded))
		config := filepath.Join(outside, "go.env")
		writeProjectFile(t, config, "GOFLAGS=-overlay="+overlay+"\nGOPROXY=off\n")
		t.Setenv("GOENV", config)
		t.Setenv("GOPROXY", "")
		t.Setenv("GOFLAGS", "-stego-invalid-ambient-flag")
		mustRun(t, runDependencies)
		localtest.CheckSums(t, ".")
		raw, err = os.ReadFile("go.mod")
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := modfile.Parse("go.mod", raw, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, requirement := range resolved.Require {
			if requirement.Mod.Path == "example.com/overlay" {
				t.Fatal("a saved overlay flag reached the module requirements")
			}
		}
		if actual, err := os.ReadFile("extra/extra.go"); err != nil || string(actual) != source {
			t.Fatal("resolution changed the source", err)
		}
	})
	t.Run("ST-BLD-UC01-R02-T02 Resolution ignores an ambient vendor flag and a missing go.work", func(t *testing.T) {
		dependencyProject(t)
		writeProjectFile(t, "local/go.mod", "module example.com/local\ngo 1.26.12\n")
		writeProjectFile(t, "local/local.go", "package local\n")
		raw, err := os.ReadFile("go.mod")
		if err != nil {
			t.Fatal(err)
		}
		raw = append(raw, []byte("\nrequire example.com/local v0.0.0\nreplace example.com/local => ./local\n")...)
		writeProjectFile(t, "go.mod", string(raw))
		writeProjectFile(t, "extra/extra.go", "package extra\n\nimport _ \"example.com/local\"\n")
		t.Setenv("GOWORK", filepath.Join(t.TempDir(), "missing.work"))
		t.Setenv("GOFLAGS", "-mod=vendor")
		var first string
		for i := 0; i < 2; i++ {
			mustRun(t, runDependencies)
			localtest.CheckSums(t, ".")
			localtest.CheckSums(t, ".")
			module, _ := moduleFiles(t)
			if i == 0 {
				first = module
			} else if module != first {
				t.Fatal("two resolutions of the same source gave different go.mod files")
			}
		}
		if !strings.Contains(first, "replace example.com/local => ./local") {
			t.Fatal("resolution dropped the local replacement")
		}
	})
}

func TestDependenciesWaitForGeneration(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC01-R03-T01 Resolution refuses out-of-date generated code and names apply", func(t *testing.T) {
		dir := pmProject(t, generatingDeclaration)
		env := pmGenerating(t)
		before := pmTree(t, dir)
		if _, err := pmRun(t, dir, env, "deps"); err == nil || !strings.Contains(err.Error(), "stego apply") {
			t.Fatalf("resolution ran before the first apply: %v", err)
		}
		if !maps.Equal(before, pmTree(t, dir)) {
			t.Fatal("a refused resolution changed the project")
		}
		pmMustRun(t, dir, env, "apply")
		pmWrite(t, dir, "service.yaml", strings.Replace(generatingDeclaration, "body", "text", 1))
		before = pmTree(t, dir)
		if _, err := pmRun(t, dir, env, "deps"); err == nil || !strings.Contains(err.Error(), "stego apply") {
			t.Fatalf("resolution ran on generated code that is out of date: %v", err)
		}
		if !maps.Equal(before, pmTree(t, dir)) {
			t.Fatal("a refused resolution changed the project")
		}
	})
}

// walkthroughFixture gives a file of testdata/walkthrough5.
func walkthroughFixture(t *testing.T, name string) string {
	t.Helper()
	_, source, _, _ := runtime.Caller(0)
	data, err := os.ReadFile(filepath.Join(filepath.Dir(source), "testdata", "walkthrough5", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

// The fills of the walkthrough project, each with its manifest and one Go file that imports only its contract.
var walkthroughFills = map[string]struct{ implements, source string }{
	"place-order": {"command.command", `package place_order

import (
	"context"
	"errors"

	commands "example.com/inventory/out/commands"
)

func New() commands.PlaceOrderFill {
	return func(ctx context.Context, req *commands.PlaceOrderRequest, h *commands.PlaceOrderHandle) (*commands.PlaceOrderResponse, error) {
		return nil, errors.New("place-order: not written")
	}
}
`},
	"open-orders": {"query.query", `package open_orders

import (
	"context"
	"errors"

	queries "example.com/inventory/out/queries"
)

func Fill(ctx context.Context, req queries.OpenOrdersRequest, h *queries.OpenOrdersHandle) (queries.OpenOrdersResponse, error) {
	var none queries.OpenOrdersResponse
	return none, errors.New("open-orders: not written")
}
`},
	"fulfill-orders": {"worker.worker", `package fulfill_orders

import (
	"context"
	"encoding/json"
	"errors"

	workers "example.com/inventory/out/workers"
)

func New() workers.FulfillOrdersFill {
	return func(ctx context.Context, message json.RawMessage, effect string, h *workers.FulfillOrdersHandle) error {
		return errors.New("fulfill-orders: not written")
	}
}
`},
}

func TestDependenciesCheckTheFillsWithTheResolvedModules(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC01-R01-T03 Resolution checks the fills with the go.mod it resolves, once fills exist", func(t *testing.T) {
		p := wpWalkthrough(t)
		wpWriteWalkthroughFills(t, p)
		wpQualify(t, p)
		// The first apply writes the go.mod of the component requirements and a go.sum with the runtime pin only.
		p.must(t, "apply")
		// A go build before stego deps asks for the go.sum entry of the runtime's go.mod, as the fifth walkthrough
		// found. With it, go list loads the module graph, which needs more than the go.mod of the first apply holds.
		// The test writes the go.sum lines that a go mod download of the runtime pin writes, from the registry's
		// runtime folder, so the test needs no published tag and no go command with a proxy other than the checked
		// module cache of localtest (ST-STD-LOCAL-R03).
		wpRuntimeSums(t, p)
		module, sums := wpModuleFiles(t, p)
		list := exec.Command("go", "list", "-mod=readonly", "-e", "-deps", "./fills/...")
		list.Dir, list.Env = p.dir, localtest.GoEnv()
		if output, err := list.CombinedOutput(); err == nil || !strings.Contains(string(output), "updates to go.mod needed") {
			t.Fatalf("the fixture does not show the state of the walkthrough, which the test needs: %v\n%s", err, output)
		}
		// Validate and apply check the fills with a copy of go.mod and go.sum that go list completes, and write
		// neither file.
		p.must(t, "validate")
		p.must(t, "apply")
		if after, afterSums := wpModuleFiles(t, p); after != module || afterSums != sums {
			t.Fatal("validate or apply changed go.mod or go.sum")
		}
		// A fill that breaks the fill rules stops the resolution, which names it and keeps the module files.
		p.write(t, "fills/place-order/bad.go", "package place_order\n\nimport _ \"os\"\n")
		printed, stderr, err := p.stego(t, "deps")
		if failure := wpError(stderr); err == nil || !strings.Contains(failure, "place-order") || !strings.Contains(failure, "may not import os") {
			t.Fatalf("resolution did not refuse the fill that imports os: %v\n%s\n%s", err, printed, stderr)
		}
		if after, afterSums := wpModuleFiles(t, p); after != module || afterSums != sums {
			t.Fatal("a refused resolution changed go.mod or go.sum")
		}
		wpNoPendingTransaction(t, p)
		if err := os.Remove(p.path("fills/place-order/bad.go")); err != nil {
			t.Fatal(err)
		}
		p.must(t, "deps")
		localtest.CheckSums(t, p.dir)
		if after, _ := wpModuleFiles(t, p); after == module {
			t.Fatal("resolution left go.mod as the first apply wrote it")
		}
		p.must(t, "validate")
	})
}

func dependencyProject(t *testing.T) {
	t.Helper()
	generatingProject(t, generatingDeclaration)
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	offlineModules(t)
	mustRun(t, runApply)
}

func moduleFiles(t *testing.T) (string, string) {
	t.Helper()
	module, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile("go.sum")
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(module), string(sums)
}
