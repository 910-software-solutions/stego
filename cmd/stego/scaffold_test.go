package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/fill"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/registry"
	"golang.org/x/mod/sumdb/dirhash"
	"gopkg.in/yaml.v3"
)

func TestFillNamesCannotEscapeApplicationDirectory(t *testing.T) {
	for _, name := range []string{"../escape", "nested/fill", "/tmp/fill", "..", ".", "bad\\name", "CON", "type", "main", "_", "1policy", "bad.name"} {
		if _, err := fillPackageName(name); err == nil {
			t.Errorf("accepted unsafe fill name %q", name)
		}
	}
}

func TestFillScaffoldRejectsExistingDirectoryAndLinks(t *testing.T) {
	project := t.TempDir()
	out := t.TempDir()
	if err := os.Symlink(out, filepath.Join(project, "fills")); err != nil {
		t.Fatal(err)
	}
	if err := writeFillScaffold(project, "policy", []byte("declaration"), []byte("source")); err == nil {
		t.Fatal("accepted a symbolic link for fills")
	}
	if entries, err := os.ReadDir(out); err != nil || len(entries) != 0 {
		t.Fatalf("changed a path outside the project: %v", err)
	}
	project = t.TempDir()
	if err := os.MkdirAll(filepath.Join(project, "fills", "policy"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := writeFillScaffold(project, "policy", []byte("declaration"), []byte("source")); err == nil {
		t.Fatal("accepted an existing application directory")
	}
}

// This test builds the real generated service and executes a scaffold method.
// No database or HTTP server is needed for this contract check.
func TestFillWorkflowBuild(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R01-T01 A scaffolded fill compiles against its slot contract, and its test runs in the generated service", func(t *testing.T) {
		registry := shippedRegistryCopy(t)
		project := serviceFolder(t)
		p := &wpProject{dir: project, registry: registry, goVersion: "1.26.12",
			env: []string{"STEGO_REGISTRY=" + registry, "STEGO_MODULE=example.com/fill-workflow", "STEGO_GO_VERSION=1.26.12"}}
		p.must(t, "init", "--archetype", "rest-crud")
		p.must(t, "fill", "create", "policy", "--slot", "before_create", "--collection", "widgets")
		source, err := os.ReadFile(filepath.Join(project, "fills/policy/fill.go"))
		if err != nil {
			t.Fatal(err)
		}
		declaration := onRuntimePath(`kind: service
name: fill-workflow
archetype: rest-crud
language: go
entities:
  - name: Widget
    fields:
      - {name: label, type: string}
collections:
  widgets:
    entity: Widget
    operations: [create, read]
`)
		binding := `slots:
  - collection: widgets
    slot: before_create
    gate: [policy]
`
		// The first apply, with no fill bound, writes the slot contracts that
		// the fill compiles against.
		p.write(t, "service.yaml", declaration)
		p.must(t, "apply")
		contractTest := `package policy
import (
  "context"
  "errors"
  "testing"
  slots "example.com/fill-workflow/out/slots"
)
func TestScaffoldDeniesUnimplementedPolicy(t *testing.T) {
  var policy slots.BeforeCreateSlot = New()
  result, err := policy.Evaluate(context.Background(), &slots.BeforeCreateRequest{})
  if result != nil || !errors.Is(err, ErrNotImplemented) {
    t.Fatalf("unfinished policy returned success: %v, %v", result, err)
  }
}
`
		if err := os.WriteFile(p.path("fills/policy/fill_test.go"), []byte(contractTest), 0644); err != nil {
			t.Fatal(err)
		}
		p.must(t, "deps")
		// stego test records the fill's evidence, and the service author signs
		// it with a test key that SIGNERS lists, so that apply accepts the
		// bound fill.
		p.must(t, "test")
		keys := testFillKeys(t)
		if err := os.WriteFile(p.path(fill.SignersFile), []byte(keys.signers), 0644); err != nil {
			t.Fatal(err)
		}
		// The signing run has the home of listed-ssh and the checked module cache of localtest (stegoEnv gives it).
		// GOCACHE and GOPATH stay those of the test run (keys.goEnv gives the same values), as HOME changes.
		home := keys.homes["listed-ssh"]
		p.mustWith(t, []string{wpKeyGoSetting(keys, "GOCACHE"), wpKeyGoSetting(keys, "GOPATH"), "HOME=" + home,
			"XDG_CONFIG_HOME=" + filepath.Join(home, ".config"), "GIT_CONFIG_GLOBAL=" + filepath.Join(home, ".gitconfig"),
			"GIT_CONFIG_NOSYSTEM=1", "SSH_AUTH_SOCK="}, "fill", "sign", "policy")
		if err := os.WriteFile(p.path("service.yaml"), []byte(declaration+binding), 0644); err != nil {
			t.Fatal(err)
		}
		p.must(t, "apply")
		for _, args := range [][]string{{"test", "-trimpath", localtest.FixtureSymbols, "-count=1", "-mod=readonly", "./..."}, {"build", "-mod=readonly", "-trimpath", localtest.FixtureSymbols, "-ldflags=-w", "-o", filepath.Join(t.TempDir(), "service"), "./out"}} {
			cmd := exec.Command("go", args...)
			cmd.Dir, cmd.Env = project, localtest.GoEnv()
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("go %v: %v\n%s", args, err, output)
			}
		}
		resolvedModule := p.read(t, "go.mod")
		resolvedSums := p.read(t, "go.sum")
		p.must(t, "apply")
		afterApply, err := os.ReadFile(p.path("go.mod"))
		if err != nil || !bytes.Equal(resolvedModule, afterApply) {
			t.Fatalf("repeated apply changed the resolved module: %v", err)
		}
		p.must(t, "deps")
		for _, args := range [][]string{{"test", "-trimpath", localtest.FixtureSymbols, "-count=1", "-mod=readonly", "./..."}, {"mod", "tidy"}} {
			cmd := exec.Command("go", args...)
			cmd.Dir = project
			cmd.Env = localtest.GoEnv()
			if output, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("after repeated apply, go %v: %v\n%s", args, err, output)
			}
		}
		localtest.CheckSums(t, project)
		afterTidy, err := os.ReadFile(p.path("go.mod"))
		if err != nil || !bytes.Equal(resolvedModule, afterTidy) {
			t.Fatalf("dependency resolution changed the module after repeated apply: %v\nbefore:\n%s\nafter:\n%s", err, resolvedModule, afterTidy)
		}
		afterSums, err := os.ReadFile(p.path("go.sum"))
		if err != nil || !bytes.Equal(resolvedSums, afterSums) {
			t.Fatalf("dependency resolution changed checksums after repeated apply: %v", err)
		}
		// Generation is stable: the binary that applied plans again from the files on disk (compiler.Reconcile) and
		// finds no change (plan.HasChanges in applyPlanned). An in-process plan would differ by the compiler build
		// that the record names, as the test binary is not the stego binary.
		if printed, stderr, err := p.stego(t, "apply"); err != nil || !strings.Contains(printed, "No changes. Infrastructure is up-to-date.") {
			t.Fatalf("generation is not stable after dependency resolution: %v\n%s\n%s", err, printed, stderr)
		}
		drift, err := compiler.DetectDrift(project, filepath.Join(project, "out"))
		if err != nil || drift.HasDrift() {
			t.Fatalf("resolved service has output drift: %v", err)
		}
		after, err := os.ReadFile(p.path("fills/policy/fill.go"))
		if err != nil || !bytes.Equal(source, after) {
			t.Fatalf("apply changed the application fill: %v", err)
		}
	})
}

// --- Reading of the fill manifest (internal/fill) ---

// fillFixture is a fill manifest under testdata/fill.
func fillFixture(name string) string {
	return filepath.Join("testdata", "fill", name)
}

func TestParseFill(t *testing.T) {
	f, err := fill.ParseFill(fillFixture("fill.yaml"))
	if err != nil {
		t.Fatalf("ParseFill: %v", err)
	}
	if f.Kind != "fill" {
		t.Errorf("kind = %q, want %q", f.Kind, "fill")
	}
	if f.Name != "admin-creation-policy" {
		t.Errorf("name = %q, want %q", f.Name, "admin-creation-policy")
	}
	if f.Implements != "rest-api.before_create" {
		t.Errorf("implements = %q, want %q", f.Implements, "rest-api.before_create")
	}
	if f.Collection != "org-users" {
		t.Errorf("collection = %q, want %q", f.Collection, "org-users")
	}
}

func TestParseFillTyped(t *testing.T) {
	f, err := fill.ParseFill(fillFixture("fill.yaml"))
	if err != nil {
		t.Fatalf("ParseFill: %v", err)
	}
	if f.Name != "admin-creation-policy" {
		t.Errorf("name = %q, want %q", f.Name, "admin-creation-policy")
	}
}

func TestRoundTripFill(t *testing.T) {
	f, err := fill.ParseFill(fillFixture("fill.yaml"))
	if err != nil {
		t.Fatalf("ParseFill: %v", err)
	}
	data, err := yaml.Marshal(f)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var f2 fill.Fill
	if err := yaml.Unmarshal(data, &f2); err != nil {
		t.Fatalf("Unmarshal round-trip: %v", err)
	}
	if !reflect.DeepEqual(*f, f2) {
		t.Errorf("round-trip mismatch:\n  original: %+v\n  got:      %+v", *f, f2)
	}
}

func TestFillRejectsDeprecatedEntityKey(t *testing.T) {
	input := `
kind: fill
name: my-policy
implements: rest-api.before_create
entity: User
`
	var f fill.Fill
	err := yaml.Unmarshal([]byte(input), &f)
	if err == nil {
		t.Fatal("expected error for deprecated 'entity' key in fill declaration, got nil")
	}
	if !strings.Contains(err.Error(), "renamed to 'collection'") {
		t.Errorf("error message should mention renaming to 'collection', got: %v", err)
	}
}

func TestFillUnmarshal(t *testing.T) {
	input := `
kind: fill
name: admin-creation-policy
implements: rest-api.before_create
collection: org-users
`
	var f fill.Fill
	if err := yaml.Unmarshal([]byte(input), &f); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if f.Name != "admin-creation-policy" {
		t.Errorf("name = %q, want %q", f.Name, "admin-creation-policy")
	}
	if f.Implements != "rest-api.before_create" {
		t.Errorf("implements = %q, want %q", f.Implements, "rest-api.before_create")
	}
	if f.Collection != "org-users" {
		t.Errorf("collection = %q, want %q", f.Collection, "org-users")
	}
}

func TestStrictFillManifest(t *testing.T) {
	err := parser.DecodeStrict([]byte("kind: fill\nqualifed_by: operator\n"), "fill.yaml", &fill.Fill{})
	if err == nil || !strings.Contains(err.Error(), "qualifed_by") {
		t.Fatalf("got %v, want error containing %q", err, "qualifed_by")
	}
}

// sameProjectInCopy gives an error when a copy of the project in folder is not the same project: a regular file names
// the folder, as it is or with its links resolved, or a symlink has an absolute target, a target that names the folder,
// a target that does not resolve, or a target that resolves out of the folder. The target is resolved through each
// link on its path (filepath.EvalSymlinks) and compared with the resolved folder, so a link such as b/../outside, where
// b links to .., is out of the folder although its text is not (sec-507 L1). A copy of such a link does not point into
// the copy.
func sameProjectInCopy(folder string) error {
	resolved, err := filepath.EvalSymlinks(folder)
	if err != nil {
		return err
	}
	names := [][]byte{[]byte(folder)}
	if resolved != folder {
		names = append(names, []byte(resolved))
	}
	named := func(data []byte) bool {
		for _, name := range names {
			if bytes.Contains(data, name) {
				return true
			}
		}
		return false
	}
	return filepath.WalkDir(folder, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			target, err := os.Readlink(name)
			if err != nil {
				return err
			}
			if filepath.IsAbs(target) || named([]byte(target)) {
				return fmt.Errorf("%s links to %s, so a copy of the project %s is not the same project", name, target, folder)
			}
			end, err := filepath.EvalSymlinks(name)
			if err != nil {
				return fmt.Errorf("%s links to %s, which does not resolve, so a copy of the project %s is not the same project: %w", name, target, folder, err)
			}
			inside, err := filepath.Rel(resolved, end)
			if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) || filepath.IsAbs(inside) {
				return fmt.Errorf("%s links to %s, which resolves to %s out of the folder, so a copy of the project %s is not the same project", name, target, end, folder)
			}
			return nil
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		if named(data) {
			return fmt.Errorf("%s names the folder of the project %s, so a copy of the project is not the same project", name, folder)
		}
		return nil
	})
}

// copyProject copies the project in folder to target with cp -a, and gives an error when the copy is not the same
// project: the guard sameProjectInCopy refuses the folder, or a link of the copy resolves out of the copy. A link
// whose target climbs out of the folder and back in by its base name, such as ../../project/inside, resolves in the
// folder, but in the copy it resolves in the folder too, not in the copy, so only a check of the copy finds it
// (security review of PR #511, L3).
func copyProject(folder, target string) error {
	if err := sameProjectInCopy(folder); err != nil {
		return err
	}
	if output, err := exec.Command("cp", "-a", folder, target).CombinedOutput(); err != nil {
		return fmt.Errorf("copy the project %s: %w\n%s", folder, err, output)
	}
	root, err := filepath.EvalSymlinks(target)
	if err != nil {
		return err
	}
	return filepath.WalkDir(target, func(name string, entry fs.DirEntry, err error) error {
		if err != nil || entry.Type()&fs.ModeSymlink == 0 {
			return err
		}
		end, err := filepath.EvalSymlinks(name)
		if err != nil {
			return fmt.Errorf("the link %s of the copy does not resolve: %w", name, err)
		}
		inside, err := filepath.Rel(root, end)
		if err != nil || inside == ".." || strings.HasPrefix(inside, ".."+string(filepath.Separator)) || filepath.IsAbs(inside) {
			return fmt.Errorf("the link %s of the copy resolves to %s out of the copy, so the copy of the project %s is not the same project", name, end, folder)
		}
		return nil
	})
}

func TestWalkthroughCopyGuard(t *testing.T) {
	t.Run("ST-STD-LOCAL-R05-T04 The walkthrough copy guard refuses a project link that resolves out of the project folder, does not resolve, or leaves the copy", func(t *testing.T) {
		project := func(t *testing.T) string {
			t.Helper()
			root := t.TempDir()
			folder := filepath.Join(root, "project")
			if err := os.MkdirAll(filepath.Join(folder, "deep"), 0o755); err != nil {
				t.Fatal(err)
			}
			for name, data := range map[string]string{filepath.Join(root, "outside"): "x", filepath.Join(folder, "inside"): "y"} {
				if err := os.WriteFile(name, []byte(data), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			return folder
		}
		link := func(t *testing.T, target, name string) {
			t.Helper()
			if err := os.Symlink(target, name); err != nil {
				t.Fatal(err)
			}
		}
		// The reproduction of sec-507 L1: deep/b links to .., so deep/a, whose text b/../outside stays in the folder,
		// resolves to the file beside the folder.
		folder := project(t)
		link(t, "..", filepath.Join(folder, "deep", "b"))
		link(t, "b/../outside", filepath.Join(folder, "deep", "a"))
		if err := sameProjectInCopy(folder); err == nil || !strings.Contains(err.Error(), "out of the folder") {
			t.Fatalf("the guard gave %v for a link that resolves out of the folder through another link", err)
		}
		folder = project(t)
		link(t, "missing", filepath.Join(folder, "deep", "broken"))
		if err := sameProjectInCopy(folder); err == nil || !strings.Contains(err.Error(), "does not resolve") {
			t.Fatalf("the guard gave %v for a link that does not resolve", err)
		}
		// Links that resolve in the folder, also through another link, keep the copy the same project.
		folder = project(t)
		link(t, "deep", filepath.Join(folder, "down"))
		link(t, "../inside", filepath.Join(folder, "deep", "up"))
		link(t, "down/up", filepath.Join(folder, "chain"))
		if err := copyProject(folder, filepath.Join(t.TempDir(), "service")); err != nil {
			t.Fatalf("the guard refused links that resolve in the folder: %v", err)
		}
		// The two cases of the security review of PR #511 (L3): a link that climbs out of the folder and back in by
		// its base name resolves in the folder, but in the copy it resolves in the folder and not in the copy.
		for _, c := range []struct{ name, target string }{{"plain", "../../project/inside"}, {"through a link", "b/../project/inside"}} {
			folder := project(t)
			if c.name == "through a link" {
				link(t, "..", filepath.Join(folder, "deep", "b"))
			}
			link(t, c.target, filepath.Join(folder, "deep", "a"))
			// The copy is beside the folder, so the link of the copy reaches the file of the folder, as in the probe
			// of the review.
			if err := copyProject(folder, filepath.Join(filepath.Dir(folder), "copy")); err == nil || !strings.Contains(err.Error(), "out of the copy") {
				t.Fatalf("the guard gave %v for the link %s (%s), which leaves the copy by the base name of the folder", err, c.target, c.name)
			}
		}
	})
}

func TestCapabilityFillScaffold(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R01-T03 Fills scaffolded for a command, a query and a consuming worker compile against their contracts and build into the service", func(t *testing.T) {
		p, _ := wpFirstBuild(t)
		data, err := os.ReadFile(p.path(filepath.Join("fills", "fulfill-orders", fill.ManifestFile)))
		var manifest fill.Fill
		if err == nil {
			err = yaml.Unmarshal(data, &manifest)
		}
		if err != nil || manifest.Implements != "worker.worker" || manifest.Name != "fulfill-orders" || manifest.Kind != "fill" {
			t.Fatalf("the manifest of fulfill-orders is %+v, %v; want the fill fulfill-orders of the slot worker.worker", manifest, err)
		}
		// The package of a fill is its name with no hyphen, as Go names a package (walkthrough 7, B12).
		for name, pkg := range map[string]string{"place-order": "placeorder", "open-orders": "openorders", "fulfill-orders": "fulfillorders"} {
			for _, file := range []string{"fill.go", "fill_test.go"} {
				source, err := os.ReadFile(p.path(filepath.Join("fills", name, file)))
				if err != nil || !regexp.MustCompile(`(?m)^package `+pkg+`$`).Match(source) {
					t.Fatalf("fills/%s/%s is not in the package %s: %v\n%s", name, file, pkg, err, source)
				}
			}
		}
		// The test of an unfinished fill does not name ErrNotImplemented, so it still compiles when the author writes
		// the fill and removes the variable; when the fill is written, it fails and says to replace it (walkthrough 11,
		// W11-B7).
		for _, name := range []string{"place-order", "open-orders", "fulfill-orders"} {
			if test, err := os.ReadFile(p.path(filepath.Join("fills", name, "fill_test.go"))); err != nil || strings.Contains(string(test), "ErrNotImplemented") {
				t.Fatalf("fills/%s/fill_test.go names ErrNotImplemented: %v\n%s", name, err, test)
			}
		}
		source := p.read(t, filepath.Join("fills", "place-order", "fill.go"))
		written := strings.Replace(string(source), "return nil, ErrNotImplemented", "return nil, nil", 1)
		if written == string(source) {
			t.Fatalf("fills/place-order/fill.go has no unfinished return:\n%s", source)
		}
		p.write(t, "fills/place-order/fill.go", written)
		command := exec.Command("go", "test", "-trimpath", localtest.FixtureSymbols, "-mod=readonly", "-count=1", "./fills/place-order")
		command.Dir, command.Env = p.dir, localtest.GoEnv()
		output, err := command.CombinedOutput()
		p.write(t, "fills/place-order/fill.go", string(source))
		if err == nil || !strings.Contains(string(output), "replace it in fill_test.go with the tests of what the fill does") {
			t.Fatalf("the scaffold test of a written fill gave %v, want a failure that says to replace it:\n%s", err, output)
		}
		// The fill of a worker serves no collection, so its manifest holds no collection key (walkthrough 7, B12).
		if strings.Contains(string(data), "collection") {
			t.Fatalf("the manifest of fulfill-orders holds a collection key:\n%s", data)
		}
		// A fill that the declaration does not name, and a fill that exists, are refused, and nothing is written.
		before := p.tree(t)
		if _, stderr, err := p.stego(t, "fill", "create", "restock", "--slot", "worker.worker"); err == nil || !strings.Contains(wpError(stderr), "no worker of the declaration names the fill") {
			t.Fatalf("fill create wrote a fill that no worker names: %v\n%s", err, stderr)
		}
		if _, _, err := p.stego(t, "fill", "create", "place-order", "--slot", "command.command"); err == nil {
			t.Fatal("fill create wrote over the fill place-order")
		}
		if _, stderr, err := p.stego(t, "fill", "create", "place-order", "--slot", "command"); err == nil || !strings.Contains(wpError(stderr), "command.command") {
			t.Fatalf("fill create of the slot command does not name the slot command.command: %v\n%s", err, stderr)
		}
		if !maps.Equal(before, p.tree(t)) {
			t.Fatal("a refused fill create changed the project")
		}
	})
}

func TestCapabilityAddedLater(t *testing.T) {
	t.Parallel()
	t.Run("ST-EXT-UC01-R01-T04 A command and a worker declared after the first build get their contracts in a later apply", func(t *testing.T) {
		p, binary := wpFirstBuild(t)
		// A second command, declared after go.mod exists, with its fill from fill create before the apply that writes
		// its contract.
		declaration := p.read(t, "service.yaml")
		withCommand := strings.Replace(string(declaration), "\nqueries:", walkthroughFixture(t, "grant-clerk.yaml")+"\nqueries:", 1)
		p.write(t, "service.yaml", withCommand)
		p.must(t, "fill", "create", "grant-clerk", "--slot", "command.command")
		wpQualify(t, p)
		p.must(t, "apply")
		p.must(t, "deps")
		p.goMust(t, "build", "-trimpath", localtest.FixtureSymbols, "-ldflags=-w", "-o", binary, "./out")
		// A worker with an every trigger whose fill folder holds only its manifest: apply writes the worker's
		// contract and then names the fill, which the service needs to build.
		schema := p.read(t, "authz/schema.zed")
		p.write(t, "authz/schema.zed", strings.Replace(string(schema), "\trelation worker_fulfill_orders: service_account\n",
			"\trelation worker_fulfill_orders: service_account\n\trelation worker_low_stock_scan: service_account\n", 1))
		p.write(t, "service.yaml", strings.Replace(withCommand, "    fill: fulfill-orders\n",
			"    fill: fulfill-orders\n  - name: low-stock-scan\n    trigger: every 1m\n    writes: [StockItem]\n    resource_type: stock_item\n    permission: edit\n    fill: low-stock-scan\n", 1))
		p.write(t, "fills/low-stock-scan/fill.yaml", "kind: fill\nname: low-stock-scan\nimplements: worker.worker\n")
		p.must(t, "validate")
		printed, stderr, err := p.stego(t, "apply")
		if failure := wpError(stderr); err == nil || !strings.Contains(failure, `fill "low-stock-scan" holds no Go code yet`) || !strings.Contains(failure, "workers[1].fill") {
			t.Fatalf("apply did not name the fill with no code: %v\n%s\n%s", err, printed, stderr)
		}
		contract, err := os.ReadFile(p.path("out/workers/workers.go"))
		if err != nil || !strings.Contains(string(contract), "type LowStockScanFill func(ctx context.Context, tick time.Time, h *LowStockScanHandle) error") {
			t.Fatalf("apply did not write the contract of low-stock-scan: %v", err)
		}
		p.write(t, "fills/low-stock-scan/fill.go", `package low_stock_scan

import (
	"context"
	"time"

	workers "example.com/inventory/out/workers"
)

func New() workers.LowStockScanFill {
	return func(ctx context.Context, tick time.Time, h *workers.LowStockScanHandle) error { return nil }
}
`)
		// A fill that holds code is held to qualification: apply refuses it until stego test and a sign-off
		// qualify it.
		if _, stderr, err := p.stego(t, "apply"); err == nil || !strings.Contains(wpError(stderr), `fill "low-stock-scan" is untested`) {
			t.Fatalf("apply did not refuse the fill with code and no tests: %v\n%s", err, stderr)
		}
		p.write(t, "fills/low-stock-scan/fill_test.go", "package low_stock_scan\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {}\n")
		wpQualify(t, p)
		if printed := p.must(t, "apply"); !strings.Contains(printed, "No changes") {
			t.Fatalf("apply after the fill was written changed files:\n%s", printed)
		}
		p.must(t, "deps")
		p.goMust(t, "build", "-trimpath", localtest.FixtureSymbols, "-ldflags=-w", "-o", binary, "./out")
		p.goMust(t, "test", "-trimpath", localtest.FixtureSymbols, "-count=1", "./fills/...")
	})
}

// The helpers of this file run the user flow of the fifth walkthrough (testdata/walkthrough5) and the other fill
// flows with the stego binary as a subprocess, with an explicit folder and environment, so that the tests that use
// them can run in parallel: they change no working folder, no environment of the test process and no os.Stdout. Each
// run of stego takes stegoEnv, the checked module cache of localtest with GOPROXY=off, as offlineModules gives the
// commands that run in process.

// wpProject is a project folder that a test runs the stego binary in, with the environment entries of its runs.
type wpProject struct {
	dir string
	// env holds the entries that each run of stego in the project adds to stegoEnv, such as STEGO_REGISTRY.
	env []string
	// registry is the registry folder that STEGO_REGISTRY names for the runs, and goVersion STEGO_GO_VERSION.
	registry, goVersion string
}

// wpWalkthroughEnv is the environment of walkthroughSettings for the registry: the project of the fifth walkthrough.
func wpWalkthroughEnv(registry string) []string {
	return []string{"STEGO_REGISTRY=" + registry, "STEGO_MODULE=example.com/inventory", "STEGO_GO_VERSION=1.26.12"}
}

// wpKeyGoSetting gives the entry name=value of the key holders' Go setting name (GOCACHE or GOPATH, keys.goEnv): those
// of the test run, which a run with the home of a key holder keeps.
func wpKeyGoSetting(keys *fillKeys, name string) string {
	for _, entry := range keys.goEnv {
		if value, ok := strings.CutPrefix(entry, name+"="); ok {
			return name + "=" + value
		}
	}
	return name + "="
}

// wpSigningEnv is the environment of signingSettings: the Git configuration of listed-ssh, and no SSH agent.
func wpSigningEnv(keys *fillKeys) []string {
	return []string{"GIT_CONFIG_GLOBAL=" + filepath.Join(keys.homes["listed-ssh"], ".gitconfig"), "GIT_CONFIG_NOSYSTEM=1", "SSH_AUTH_SOCK="}
}

// wpProjectIn gives the walkthrough project in the folder dir, whose runs take the shipped registry.
func wpProjectIn(t *testing.T, dir string) *wpProject {
	t.Helper()
	registry := shippedRegistry(t)
	return &wpProject{dir: dir, env: wpWalkthroughEnv(registry), registry: registry, goVersion: "1.26.12"}
}

// wpWalkthrough makes the project of the fifth walkthrough in a new folder, as walkthroughProject does: stego init
// with rest-crud, then the schema, the proto file and the declaration of testdata/walkthrough5.
func wpWalkthrough(t *testing.T) *wpProject {
	t.Helper()
	// The go commands that stego runs take the checked module cache of localtest (ST-STD-LOCAL-R03).
	localtest.RequireModules(t)
	p := wpProjectIn(t, serviceFolder(t))
	p.must(t, "init", "--archetype", "rest-crud")
	for name, target := range map[string]string{"schema.zed": "authz/schema.zed", "inventory.proto": "proto/inventory.proto", "service.yaml": "service.yaml"} {
		p.write(t, target, walkthroughFixture(t, name))
	}
	return p
}

// path gives the path of a file of the project.
func (p *wpProject) path(name string) string {
	if filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(p.dir, filepath.FromSlash(name))
}

// wpRun runs the stego binary in the folder with stegoEnv and the entries env, and gives what it printed on standard
// output and on standard error. An error that the command gave in process is on standard error as "error: <text>".
func wpRun(t *testing.T, dir string, env []string, args ...string) (string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, stegoBinary(t), args...)
	command.Dir = dir
	command.Env = stegoEnv(env...)
	var stdout, stderr bytes.Buffer
	command.Stdout, command.Stderr = &stdout, &stderr
	err := command.Run()
	return stdout.String(), stderr.String(), err
}

// stego runs stego in the project with its environment.
func (p *wpProject) stego(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return wpRun(t, p.dir, slices.Clone(p.env), args...)
}

// must runs stego in the project, fails the test when it fails, and gives its standard output.
func (p *wpProject) must(t *testing.T, args ...string) string {
	t.Helper()
	return p.mustWith(t, nil, args...)
}

// mustWith runs stego as must does, with the entries extra added last.
func (p *wpProject) mustWith(t *testing.T, extra []string, args ...string) string {
	t.Helper()
	stdout, stderr, err := wpRun(t, p.dir, append(slices.Clone(p.env), extra...), args...)
	if err != nil {
		t.Fatalf("stego %s: %v\n%s\n%s", strings.Join(args, " "), err, stdout, stderr)
	}
	return stdout
}

// write writes a file of the project as writeProjectFile does in the working folder.
func (p *wpProject) write(t *testing.T, name, data string) {
	t.Helper()
	path := p.path(name)
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(data), 0600); err != nil {
		t.Fatal(err)
	}
	if !filepath.IsAbs(name) {
		withRuntimeSchema(t, p.dir, name, data)
	}
}

// read gives a file of the project.
func (p *wpProject) read(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(p.path(name))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// goMust runs the go command in the project folder, with the module files read only, and fails the test on an error,
// as goInProject did in the working folder.
func (p *wpProject) goMust(t *testing.T, args ...string) {
	t.Helper()
	cmd := exec.Command("go", append([]string{args[0], "-mod=readonly"}, args[1:]...)...)
	cmd.Dir = p.dir
	cmd.Env = localtest.GoEnv()
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, output)
	}
}

// tree gives every file of the project with its content, by its slash path in the project, as projectTree does for
// the working folder.
func (p *wpProject) tree(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	if err := filepath.WalkDir(p.dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		relative, _ := filepath.Rel(p.dir, path)
		files[filepath.ToSlash(relative)] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return files
}

// reconcilerInput gives the input of the compiler for the project as a run of stego with the environment of the
// project makes it (buildReconcilerInput): the registry that STEGO_REGISTRY names as the one source, with the reference
// of an override, and the Go version of STEGO_GO_VERSION. It reads no environment of the test process that a test
// sets: reconcilerInputAt resolves the configured registry, which this replaces as the override does.
func (p *wpProject) reconcilerInput(t *testing.T) compiler.ReconcilerInput {
	t.Helper()
	input, err := reconcilerInputAt(p.dir)
	if err != nil {
		t.Fatal(err)
	}
	input.RegistryDir, input.RegistryDirs, input.RegistryCommits, input.RegistrySHA = p.registry, []string{p.registry}, []string{""}, "env-override"
	input.GoVersion = p.goVersion
	return input
}

// wpWriteWalkthroughFills writes the fills of the walkthrough project (walkthroughFills) into the project, as
// writeWalkthroughFills does in the working folder.
func wpWriteWalkthroughFills(t *testing.T, p *wpProject) {
	t.Helper()
	for name, f := range walkthroughFills {
		p.write(t, "fills/"+name+"/fill.yaml", "kind: fill\nname: "+name+"\nimplements: "+f.implements+"\n")
		p.write(t, "fills/"+name+"/fill.go", f.source)
		pkg := strings.ReplaceAll(name, "-", "_")
		p.write(t, "fills/"+name+"/fill_test.go", "package "+pkg+"\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {}\n")
	}
}

// wpQualify qualifies the fills of the project as qualifyInProcess does: it writes the SIGNERS file of ST-EXT-TD02,
// runs stego test, and signs each fill with evidence with listed-ssh, a key that the test run makes for the test only,
// with the Git configuration of signingSettings. Plan and apply then accept the fills (ST-GEN-INV10).
func wpQualify(t *testing.T, p *wpProject) {
	t.Helper()
	keys := testFillKeys(t)
	p.write(t, "SIGNERS", keys.signers)
	p.mustWith(t, wpSigningEnv(keys), "test")
	entries, err := os.ReadDir(p.path("fills"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		// A fill with no evidence, such as one that holds only fill.yaml, has nothing to sign.
		if f, err := fill.ParseFill(filepath.Join(p.path("fills"), entry.Name(), fill.ManifestFile)); err == nil && f.Evidence != nil {
			p.mustWith(t, wpSigningEnv(keys), "fill", "sign", entry.Name())
		}
	}
}

// wpBuild is the project of the fifth walkthrough after its first build, which the first test that needs it makes,
// and the binary of that build. Each later test works in a copy of it, so the package builds the walkthrough once and
// not once per test. The mutex holds a test that asks while the first build runs until it is kept.
var wpBuild struct {
	sync.Mutex
	project, binary string
}

// wpFirstBuild gives the project of the fifth walkthrough after its first build in a new folder, and the path of the
// binary. The first test that calls it runs the user flow (wpFlow) and keeps a copy of the result; a later test gets a
// copy of that copy. When the flow fails, no copy is kept, and the next test runs the flow again.
func wpFirstBuild(t *testing.T) (*wpProject, string) {
	t.Helper()
	wpBuild.Lock()
	defer wpBuild.Unlock()
	if wpBuild.project == "" {
		p, binary := wpFlow(t)
		// Each attempt copies into a new folder, which it removes when a copy fails, so a later attempt never copies
		// into what an earlier one left. The guard runs before the copy, and the links of the copy are checked after
		// it: a copy is the same project only when no file names the folder that it was made in and each link of the
		// copy stays in the copy.
		keep, err := os.MkdirTemp(fixtureRoot, "walkthrough-first-build-")
		if err != nil {
			t.Fatal(err)
		}
		if err := copyProject(p.dir, filepath.Join(keep, "service")); err != nil {
			_ = os.RemoveAll(keep)
			t.Fatalf("keep the first build of the walkthrough: %v", err)
		}
		if output, err := exec.Command("cp", "-a", binary, filepath.Join(keep, "inventory")).CombinedOutput(); err != nil {
			_ = os.RemoveAll(keep)
			t.Fatalf("keep the binary of the first build of the walkthrough: %v\n%s", err, output)
		}
		wpBuild.project, wpBuild.binary = filepath.Join(keep, "service"), filepath.Join(keep, "inventory")
		return p, binary
	}
	p := wpProjectIn(t, copyFolder(t, wpBuild.project))
	binary := filepath.Join(t.TempDir(), "inventory")
	if output, err := exec.Command("cp", "-a", wpBuild.binary, binary).CombinedOutput(); err != nil {
		t.Fatalf("copy the binary of the walkthrough: %v\n%s", err, output)
	}
	return p, binary
}

// wpFlow runs the user flow of the fifth walkthrough up to its first binary, with no step by hand: stego init, the
// inventory declaration, stego fill create for the command, the query and the consuming worker, validate, apply,
// deps and go build. It gives the project and the path of the binary.
func wpFlow(t *testing.T) (*wpProject, string) {
	t.Helper()
	p := wpWalkthrough(t)
	for name, slot := range map[string]string{"place-order": "command.command", "open-orders": "query.query", "fulfill-orders": "worker.worker"} {
		p.must(t, "fill", "create", name, "--slot", slot)
		for _, file := range []string{"fill.yaml", "fill.go", "fill_test.go"} {
			if _, err := os.Stat(p.path(filepath.Join("fills", name, file))); err != nil {
				t.Fatalf("fill create wrote no %s for %s: %v", file, name, err)
			}
		}
	}
	// The fills are qualified before the first apply, which writes their contracts (ST-GEN-INV10).
	wpQualify(t, p)
	p.must(t, "validate")
	p.must(t, "apply")
	p.must(t, "deps")
	binary := filepath.Join(t.TempDir(), "inventory")
	p.goMust(t, "build", "-trimpath", localtest.FixtureSymbols, "-ldflags=-w", "-o", binary, "./out")
	p.goMust(t, "vet", "-trimpath", localtest.FixtureSymbols, "./fills/...")
	p.goMust(t, "test", "-trimpath", localtest.FixtureSymbols, "-count=1", "./fills/...")
	return p, binary
}

// wpModuleFiles gives go.mod and go.sum of the project, as moduleFiles does for the working folder.
func wpModuleFiles(t *testing.T, p *wpProject) (string, string) {
	t.Helper()
	module, err := os.ReadFile(p.path("go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(p.path("go.sum"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(module), string(sums)
}

// wpNoPendingTransaction fails the test when the project holds an apply journal, as noPendingTransaction does for the
// working folder.
func wpNoPendingTransaction(t *testing.T, p *wpProject) {
	t.Helper()
	if _, err := os.Lstat(p.path(".stego/transaction.yaml")); !os.IsNotExist(err) {
		t.Fatalf("a resolution left an apply journal: %v", err)
	}
}

// wpRuntimeSums adds to go.sum of the project the lines of the runtime pin of rest-crud that go mod download writes
// when it reads the pin from the registry's runtime folder, as runtimeSums does for the working folder.
func wpRuntimeSums(t *testing.T, p *wpProject) {
	t.Helper()
	reg, err := registry.LoadDirectories(shippedRegistry(t))
	if err != nil {
		t.Fatal(err)
	}
	pin := reg.Archetype("rest-crud").Runtime
	modData, err := os.ReadFile(filepath.Join(reg.RuntimeFolder(), "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	modSum, err := dirhash.Hash1([]string{"go.mod"}, func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(modData)), nil })
	if err != nil {
		t.Fatal(err)
	}
	_, sums := wpModuleFiles(t, p)
	for _, line := range []string{pin.Module + " " + pin.Version + " " + pin.Sum, pin.Module + " " + pin.Version + "/go.mod " + modSum} {
		if !strings.Contains(sums, line+"\n") {
			sums += line + "\n"
		}
	}
	if err := os.WriteFile(p.path("go.sum"), []byte(sums), 0o644); err != nil {
		t.Fatal(err)
	}
}

// wpErrorLine matches the line on which the stego binary prints the error of a command.
var wpErrorLine = regexp.MustCompile(`(?m)^error: `)

// wpError gives the error that a run of the stego binary printed on standard error, "error: <text>", as the text
// that the command gave as its error in process; "" when it printed no error.
func wpError(stderr string) string {
	at := wpErrorLine.FindStringIndex(stderr)
	if at == nil {
		return ""
	}
	return stderr[at[1]:]
}
