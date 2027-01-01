package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/appbuild"
	"github.com/910-software-solutions/stego/internal/appbuild/proxytest"
	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"golang.org/x/mod/sumdb/dirhash"
)

// These tests run stego build and its subcommands, in process or through the
// binary, as an operator does. A download or a build needs the Go SDK that STEGO pins: the tests use
// STEGO_TEST_PINNED_GO, else bin/go of the SDK that runs them, and skip only
// when STEGO refuses that SDK as not the pinned one. A download reaches the
// public module proxy.

const tinyModule = "github.com/coder/websocket"
const tinyVersion = "v1.8.15"
const tinySum = "h1:6B2JPeOGlpff2Uz6vOEH1Vzpi0iUz20A+lPVhPHtNUA="
const tinyModSum = "h1:NX3SzP+inril6yawo5CQXx8+fk145lPDC6pumgx0mVg="

func pinnedGo(t *testing.T) string {
	t.Helper()
	if name := os.Getenv("STEGO_TEST_PINNED_GO"); name != "" {
		return name
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

func skipUnlessPinned(t testing.TB, err error) {
	t.Helper()
	if err != nil && strings.Contains(err.Error(), "is not the pinned official release") {
		skipNotPinned(t, fmt.Sprintf("the Go SDK of this run is not the pinned one; set STEGO_TEST_PINNED_GO: %v", err))
	}
}

// requirePinnedVariable set to 1 makes a test that needs the pinned Go SDK fail, and not skip, when the SDK of the
// run is not the pinned one, so a run that must prove the downloads and builds of stego build cannot pass with them
// skipped (security review of PR #8, F4). CI sets it.
const requirePinnedVariable = "STEGO_REQUIRE_PINNED_GO"

// skipNotPinned skips the test for the reason, a Go SDK that is not the pinned one, or fails it when
// requirePinnedVariable is 1.
func skipNotPinned(t testing.TB, reason string) {
	t.Helper()
	if os.Getenv(requirePinnedVariable) == "1" {
		t.Fatal(reason + " (" + requirePinnedVariable + "=1: a test that needs the pinned Go SDK must run)")
	}
	t.Skip(reason)
}

// noMaintenance stops the automatic maintenance of git in the test repositories. From git 2.4x a commit can start a
// maintenance in the background, which makes and removes .git/objects/maintenance.lock while a test copies the
// repository (cp: cannot stat maintenance.lock, PR #27 run 46066145278).
var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}

func git(t testing.TB, directory string, args ...string) string {
	t.Helper()
	command := exec.Command("git", slices.Concat(noMaintenance, []string{"-c", "user.name=STEGO", "-c", "user.email=stego@example.test", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main"}, args)...)
	command.Dir = directory
	command.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_NOSYSTEM=1")
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, output)
	}
	return strings.TrimSpace(string(output))
}

// tinySource commits a module with one small dependency and returns the
// repository and its revision. The files map adds or replaces files.
func tinySource(t *testing.T, files map[string]string) (string, string) {
	t.Helper()
	repository := filepath.Join(t.TempDir(), "source")
	content := map[string]string{
		"go.mod":           "module example.com/tiny\n\ngo 1.26.12\n\nrequire " + tinyModule + " " + tinyVersion + "\n",
		"go.sum":           tinyModule + " " + tinyVersion + " " + tinySum + "\n" + tinyModule + " " + tinyVersion + "/go.mod " + tinyModSum + "\n",
		"cmd/tiny/main.go": "package main\n\nimport _ \"" + tinyModule + "\"\n\nfunc main() {}\n",
	}
	for name, data := range files {
		content[name] = data
	}
	for name, data := range content {
		full := filepath.Join(repository, name)
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, repository, "init", "-q")
	git(t, repository, "add", "-A")
	git(t, repository, "commit", "-q", "-m", "source")
	return repository, git(t, repository, "rev-parse", "HEAD")
}

// folderNames lists the names in a folder.
func folderNames(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	return names
}

// localModuleSources starts the local module proxy and sum database of proxytest (ST-BLD-TOOL10), which play
// proxy.golang.org and sum.golang.org for the downloads and builds of this process until the test ends
// (ST-STD-LOCAL-R03). They serve the modules mods, module@version. The records still name proxy.golang.org.
func localModuleSources(t *testing.T, mods ...string) *proxytest.Servers {
	t.Helper()
	servers := proxytest.Start(t, pinnedGo(t), checkedModules(t), mods...)
	servers.Use(t)
	return servers
}

// checkedModules is the source of the modules of proxytest: the module cache of localtest, which its fill checks
// against go.sum or sum.golang.org, with the environment of that fill (ST-STD-LOCAL-R03). proxytest is of Building,
// which does not import Supplying (ST-STD-CODE-R03), so this cmd package gives it the cache.
func checkedModules(t testing.TB) proxytest.Source {
	t.Helper()
	return proxytest.Source{Cache: localtest.ModuleCache(t), Env: append(localtest.FillEnv(t), "GOFLAGS=")}
}

// runtimeModuleSources starts the local stand-ins with each module that the go.sum of registry/runtime names, as the
// module graph of a service on the runtime library needs them (localModuleSources).
func runtimeModuleSources(t *testing.T) *proxytest.Servers {
	t.Helper()
	return localModuleSources(t, proxytest.ModulesOf(t, filepath.Join("..", "..", "registry", "runtime", "go.sum"))...)
}

func downloadArgs(source, revision, goTool, output string) []string {
	return []string{"download", "--source", source, "--revision", revision, "--target", "cmd/tiny", "--go", goTool, "--output", output}
}

func readCacheRecord(t *testing.T, output string) appbuild.ModuleCacheRecord {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(output, "module-cache.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record appbuild.ModuleCacheRecord
	if err := json.Unmarshal(data, &record); err != nil {
		t.Fatal(err)
	}
	return record
}

func cachedZips(t *testing.T, output string) []string {
	t.Helper()
	var zips []string
	download := filepath.Join(output, "cache", "download")
	if err := filepath.WalkDir(download, func(name string, entry os.DirEntry, err error) error {
		if err == nil && strings.HasSuffix(name, ".zip") {
			relative, _ := filepath.Rel(download, name)
			zips = append(zips, filepath.ToSlash(relative))
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return zips
}

func TestBuildDownloadWritesAStatedRecordedCache(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC02-R01-T01 A downloaded cache holds only the zips whose hashes go.sum states", func(t *testing.T) {
		t.Parallel()
		source, revision := tinySource(t, nil)
		output := filepath.Join(t.TempDir(), "cache")
		servers := moduleStandIns(t, tinyModule+"@"+tinyVersion)
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		if zips := cachedZips(t, output); len(zips) != 1 || zips[0] != tinyModule+"/@v/"+tinyVersion+".zip" {
			t.Fatalf("the cache holds the zips %v; expected only the zip of %s %s", zips, tinyModule, tinyVersion)
		}
	})
	t.Run("ST-BLD-UC02-R01-T02 A zip whose hash differs from go.sum stops the download, which names both hashes", func(t *testing.T) {
		t.Parallel()
		wrong := "h1:" + strings.Repeat("A", 43) + "="
		source, revision := tinySource(t, map[string]string{"go.sum": tinyModule + " " + tinyVersion + " " + wrong + "\n" + tinyModule + " " + tinyVersion + "/go.mod " + tinyModSum + "\n"})
		parent := t.TempDir()
		output := filepath.Join(parent, "cache")
		servers := moduleStandIns(t, tinyModule+"@"+tinyVersion)
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err == nil {
			t.Fatal("a download with a zip that differs from go.sum succeeded")
		}
		for _, part := range []string{tinyModule + " " + tinyVersion, wrong, tinySum} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("the refusal does not name %s: %v", part, err)
			}
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a refused download left %v", names)
		}
	})
	t.Run("ST-BLD-UC02-R02-T01 The cache record lists each module by path, version and hash, and the revision it serves", func(t *testing.T) {
		t.Parallel()
		source, revision := tinySource(t, nil)
		output := filepath.Join(t.TempDir(), "cache")
		servers := moduleStandIns(t, tinyModule+"@"+tinyVersion)
		printed, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		record := readCacheRecord(t, output)
		want := appbuild.CachedModule{Path: tinyModule, Version: tinyVersion, Sum: tinySum, Source: appbuild.ProxySource}
		if record.SourceRevision != revision || len(record.Modules) != 1 || record.Modules[0] != want {
			t.Fatalf("the record names revision %s and modules %v; expected %s and %v", record.SourceRevision, record.Modules, revision, want)
		}
		if wantLine := "Downloaded the module cache of revision " + revision + " into " + output + ": 1 module(s), recorded in " + filepath.Join(output, "module-cache.json") + ".\n"; printed != wantLine {
			t.Errorf("stego build download printed %q, want %q", printed, wantLine)
		}
	})
}

// commitRuntimeSource commits a module that imports one package of the
// runtime library at version, with the runtime folder registry/runtime of the
// files given. go.sum states sum for the zip (the folder's own hash when sum
// is empty), the folder's go.mod hash, and the lines of goSum. Each link is a
// link in the runtime folder to a file outside it. It gives the repository,
// its revision and the hash of the folder's zip.
func commitRuntimeSource(t *testing.T, files map[string]string, version, sum, goSum, imported string, links ...string) (string, string, string) {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "runtime")
	for name, data := range files {
		full := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	archive, err := registry.WriteRuntimeArchive(folder, registry.RuntimeModule, version, filepath.Join(t.TempDir(), "runtime.zip"))
	if err != nil {
		t.Fatal(err)
	}
	stated := archive.Sum
	if sum != "" {
		stated = sum
	}
	source := map[string]string{
		"go.mod":           "module example.com/tiny\n\ngo 1.26.12\n\nrequire " + registry.RuntimeModule + " " + version + "\n",
		"go.sum":           registry.RuntimeModule + " " + version + " " + stated + "\n" + registry.RuntimeModule + " " + version + "/go.mod " + archive.ModSum + "\n" + goSum,
		"cmd/tiny/main.go": "package main\n\nimport _ \"" + registry.RuntimeModule + "/" + imported + "\"\n\nfunc main() {}\n",
	}
	for name, data := range files {
		source["registry/runtime/"+name] = data
	}
	repository := filepath.Join(t.TempDir(), "source")
	for name, data := range source {
		full := filepath.Join(repository, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range links {
		if err := os.Symlink("/etc/hostname", filepath.Join(repository, "registry", "runtime", filepath.FromSlash(name))); err != nil {
			t.Fatal(err)
		}
	}
	git(t, repository, "init", "-q")
	git(t, repository, "add", "-A")
	git(t, repository, "commit", "-q", "-m", "source")
	return repository, git(t, repository, "rev-parse", "HEAD"), archive.Sum
}

// fixtureRuntime is a small runtime folder that is no pin of STEGO's registry.
func fixtureRuntime() map[string]string {
	return map[string]string{
		"go.mod":         "module " + registry.RuntimeModule + "\n\ngo 1.26\n",
		"LICENSE":        "license\n",
		"probe/probe.go": "package probe\n\n// Ready is true.\nconst Ready = true\n",
	}
}

// realRuntime reads STEGO's own runtime folder, gives its files, the pin of
// the binary it is (appbuild.RuntimePins), and the go.mod lines of its
// go.sum, which the module graph of a service on it needs.
func realRuntime(t *testing.T) (map[string]string, string, string) {
	t.Helper()
	folder := filepath.Join("..", "..", "registry", "runtime")
	files := map[string]string{}
	if err := filepath.WalkDir(folder, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(folder, name)
		files[filepath.ToSlash(relative)] = string(data)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	version := ""
	for candidate, sum := range appbuild.RuntimePins() {
		found, err := registry.RuntimeSum(folder, registry.RuntimeModule, candidate, t.TempDir())
		if err == nil && found == sum {
			version = candidate
		}
	}
	if version == "" {
		t.Fatalf("registry/runtime is none of the runtime pins %v", appbuild.RuntimePins())
	}
	var goSum strings.Builder
	for _, line := range strings.Split(files["go.sum"], "\n") {
		if strings.Contains(line, "/go.mod ") {
			goSum.WriteString(line + "\n")
		}
	}
	return files, version, goSum.String()
}

func TestBuildDownloadTakesTheRuntimePinFromTheRuntimeFolder(t *testing.T) {
	t.Parallel()
	const version = "v0.272.0"
	t.Run("ST-BLD-UC02-R05-T01 The runtime folder that is STEGO's registry pin supplies it with no module proxy", func(t *testing.T) {
		t.Parallel()
		servers := runtimeStandIns(t)
		files, pinned, goSum := realRuntime(t)
		source, revision, sum := commitRuntimeSource(t, files, pinned, "", goSum, "money")
		output := filepath.Join(t.TempDir(), "cache")
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		zip := filepath.Join(output, "cache", "download", "github.com", "910-software-solutions", "stego", "registry", "runtime", "@v", pinned+".zip")
		if zips := cachedZips(t, output); len(zips) != 1 || zips[0] != "github.com/910-software-solutions/stego/registry/runtime/@v/"+pinned+".zip" {
			t.Fatalf("the cache holds the zips %v; expected only the runtime pin", zips)
		}
		if found := zipSum(t, zip); found != sum || found != appbuild.RuntimePins()[pinned] {
			t.Fatalf("the cached runtime zip hashes to %s; expected the pin %s", found, appbuild.RuntimePins()[pinned])
		}
	})
	t.Run("ST-BLD-UC02-R05-T04 The cache record names the runtime folder as the source of the runtime pin", func(t *testing.T) {
		t.Parallel()
		servers := runtimeStandIns(t)
		files, pinned, goSum := realRuntime(t)
		source, revision, sum := commitRuntimeSource(t, files, pinned, "", goSum, "money")
		output := filepath.Join(t.TempDir(), "cache")
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		record := readCacheRecord(t, output)
		want := appbuild.CachedModule{Path: registry.RuntimeModule, Version: pinned, Sum: sum, Source: appbuild.RuntimeFolderSource}
		if len(record.Modules) != 1 || record.Modules[0] != want || record.DependencyProxy != appbuild.ProxySource {
			t.Fatalf("the record lists %v from %s; expected %v", record.Modules, record.DependencyProxy, want)
		}
	})
	t.Run("ST-BLD-UC02-R05-T09 A changed runtime folder at a pinned version is refused although go.sum agrees with it", func(t *testing.T) {
		t.Parallel()
		servers := runtimeStandIns(t)
		files, pinned, goSum := realRuntime(t)
		files["money/changed.go"] = "package money\n\n// Changed is not in the pin.\nconst Changed = true\n"
		source, revision, sum := commitRuntimeSource(t, files, pinned, "", goSum, "money")
		parent := t.TempDir()
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), filepath.Join(parent, "cache"))...)
		skipUnlessPinned(t, err)
		if err == nil {
			t.Fatal("a changed runtime folder at a pinned version was taken because go.sum agrees with it")
		}
		for _, part := range []string{registry.RuntimeModule + " " + pinned, sum, appbuild.RuntimePins()[pinned]} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("the refusal does not name %s: %v", part, err)
			}
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a refused download left %v", names)
		}
	})
	t.Run("ST-BLD-UC02-R05-T02 A runtime folder that differs from go.sum stops the download, which names both hashes and leaves nothing", func(t *testing.T) {
		t.Parallel()
		servers := runtimeStandIns(t)
		wrong := "h1:" + strings.Repeat("A", 43) + "="
		source, revision, sum := commitRuntimeSource(t, fixtureRuntime(), version, wrong, "", "probe")
		parent := t.TempDir()
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), filepath.Join(parent, "cache"))...)
		skipUnlessPinned(t, err)
		if err == nil {
			t.Fatal("a download whose runtime folder differs from go.sum succeeded")
		}
		for _, part := range []string{registry.RuntimeModule + " " + version, wrong, sum, appbuild.RuntimeFolder} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("the refusal does not name %s: %v", part, err)
			}
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a refused download left %v", names)
		}
	})
	t.Run("ST-BLD-UC02-R05-T03 A runtime folder that holds a link stops the download, which leaves nothing", func(t *testing.T) {
		t.Parallel()
		servers := runtimeStandIns(t)
		source, revision, _ := commitRuntimeSource(t, fixtureRuntime(), version, "", "", "probe", "probe/linked.go")
		parent := t.TempDir()
		_, err := standInBuild(t, servers, downloadArgs(source, revision, pinnedGo(t), filepath.Join(parent, "cache"))...)
		skipUnlessPinned(t, err)
		if err == nil || !strings.Contains(err.Error(), "link") {
			t.Fatalf("a download whose runtime folder holds a link was not refused for the link: %v", err)
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a refused download left %v", names)
		}
	})
}

// runtimeCheckout writes the files of a runtime folder as registry/runtime of
// a STEGO checkout outside any source, and gives the folder and the hashes of
// its zip and go.mod at version.
func runtimeCheckout(t *testing.T, files map[string]string, version string) (string, string, string) {
	t.Helper()
	folder := filepath.Join(t.TempDir(), "stego", "registry", "runtime")
	for name, data := range files {
		full := filepath.Join(folder, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	archive, err := registry.WriteRuntimeArchive(folder, registry.RuntimeModule, version, filepath.Join(t.TempDir(), "runtime.zip"))
	if err != nil {
		t.Fatal(err)
	}
	return folder, archive.Sum, archive.ModSum
}

// commitUserSource commits a user project with no runtime folder: a module
// that imports one package of the runtime library at version, with go.sum
// stating sum and modSum for it and the lines of goSum. It gives the
// repository and its revision.
func commitUserSource(t *testing.T, version, sum, modSum, goSum, imported string) (string, string) {
	t.Helper()
	repository := filepath.Join(t.TempDir(), "source")
	for name, data := range map[string]string{
		"go.mod":           "module example.com/tiny\n\ngo 1.26.12\n\nrequire " + registry.RuntimeModule + " " + version + "\n",
		"go.sum":           registry.RuntimeModule + " " + version + " " + sum + "\n" + registry.RuntimeModule + " " + version + "/go.mod " + modSum + "\n" + goSum,
		"cmd/tiny/main.go": "package main\n\nimport _ \"" + registry.RuntimeModule + "/" + imported + "\"\n\nfunc main() {}\n",
	} {
		full := filepath.Join(repository, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	git(t, repository, "init", "-q")
	git(t, repository, "add", "-A")
	git(t, repository, "commit", "-q", "-m", "source")
	return repository, git(t, repository, "rev-parse", "HEAD")
}

func TestAnArchetypePinsOneGoSDK(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-INV08-T An archetype whose Go SDK pin is missing, lacks its digest or its version, or is given twice is refused, naming the archetype and the part", func(t *testing.T) {
		pin := "go_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\n"
		archetype := commonRegistryFiles()["archetypes/svc-arch/archetype.yaml"]
		if !strings.Contains(archetype, pin) {
			t.Fatal("the archetype svc-arch of ST-SUP-TD01 pins no Go SDK")
		}
		for name, testCase := range map[string]struct{ pin, part string }{
			"no pin":                  {"", "pins no Go SDK"},
			"a version and no digest": {"go_sdk: {version: go1.26.12, files: 15066, bytes: 233167778}\n", "go_sdk.sha256 is missing"},
			"a digest and no version": {"go_sdk: {sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\n", "go_sdk.version is missing"},
			"two pins":                {pin + pin, `duplicate key "go_sdk"`},
		} {
			t.Run(name, func(t *testing.T) {
				f := newSupplyingFixture(t)
				sha := commitRegistry(t, f.common, map[string]string{"archetypes/svc-arch/archetype.yaml": strings.Replace(archetype, pin, testCase.pin, 1)})
				registryProject(t, f.project, "", pinned(f.common, sha), pinned(f.local, f.localSHA))
				f.compose(t).refused(t, "svc-arch", testCase.part)
			})
		}
		// The fixture as it is loads.
		f := newSupplyingFixture(t)
		f.compose(t).accepted(t)
	})
}

// TestBuildDownloadTakesTheRuntimePinFromACheckoutIntoACleanCache runs stego build download and stego build in
// process with the GOMODCACHE of the developer set to an empty folder (t.Setenv), so it does not run in parallel: a go
// command of a subprocess can be given only the checked module cache of localtest (ST-STD-LOCAL-R03), which holds the
// runtime pin, and the test must show that nothing comes from the developer's cache.
func TestBuildDownloadTakesTheRuntimePinFromACheckoutIntoACleanCache(t *testing.T) {
	t.Run("ST-BLD-UC02-R05-T10 A user project with no runtime folder takes the pin from --runtime-folder into a clean module cache and builds", func(t *testing.T) {
		servers := runtimeStandIns(t)
		files, pinned, goSum := realRuntime(t)
		folder, sum, modSum := runtimeCheckout(t, files, pinned)
		source, revision := generatedSourceIn(t, t.TempDir(), pinned, sum, registry.RuntimeModule+"/money", "",
			registry.RuntimeModule+" "+pinned+" "+sum+"\n"+registry.RuntimeModule+" "+pinned+"/go.mod "+modSum+"\n"+goSum)
		// The module cache of the developer is empty, so nothing can come from it.
		t.Setenv("GOMODCACHE", t.TempDir())
		output := filepath.Join(t.TempDir(), "cache")
		_, err := standInBuild(t, servers, "download", "--source", source, "--revision", revision, "--target", "out/internal/api/tiny",
			"--go", pinnedGo(t), "--output", output, "--runtime-folder", folder)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		if zips := cachedZips(t, output); len(zips) != 1 || zips[0] != "github.com/910-software-solutions/stego/registry/runtime/@v/"+pinned+".zip" {
			t.Fatalf("the cache holds the zips %v; expected only the runtime pin", zips)
		}
		record := readCacheRecord(t, output)
		want := appbuild.CachedModule{Path: registry.RuntimeModule, Version: pinned, Sum: appbuild.RuntimePins()[pinned], Source: appbuild.RuntimeCheckoutSource}
		if len(record.Modules) != 1 || record.Modules[0] != want {
			t.Fatalf("the record lists %v; expected %v", record.Modules, want)
		}
		root := t.TempDir()
		// The build keeps its work folders with the read-only module sources Go extracts; make them writable so the
		// folder can be removed.
		t.Cleanup(func() {
			_ = filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
				if err == nil && entry.IsDir() {
					_ = os.Chmod(name, 0700)
				}
				return nil
			})
		})
		_, err = capture(t, runBuild, buildArgs(source, revision, pinnedGo(t), filepath.Join(root, "work"), filepath.Join(root, "result"), output)...)
		if err != nil {
			t.Fatalf("the user project does not build from the cache: %v", err)
		}
		data, err := os.ReadFile(filepath.Join(root, "result", "build.json"))
		if err != nil {
			t.Fatal(err)
		}
		var built appbuild.Record
		if err := json.Unmarshal(data, &built); err != nil {
			t.Fatal(err)
		}
		named := false
		for _, module := range built.Modules {
			if module.Path == registry.RuntimeModule {
				named = module.Version == pinned && module.Source == appbuild.RuntimeCheckoutSource
			} else if module.Source != "" {
				t.Errorf("the build record names the source %q for %s", module.Source, module.Path)
			}
		}
		if !named {
			t.Fatalf("the build record does not name %s as the source of the runtime pin: %v", appbuild.RuntimeCheckoutSource, built.Modules)
		}
	})
}

func TestBuildDownloadTakesTheRuntimePinFromACheckout(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC02-R05-T11 A --runtime-folder whose module sum is not the pin is refused although go.sum agrees, and leaves nothing", func(t *testing.T) {
		servers := runtimeStandIns(t)
		files, pinned, goSum := realRuntime(t)
		files["money/changed.go"] = "package money\n\n// Changed is not in the pin.\nconst Changed = true\n"
		folder, sum, modSum := runtimeCheckout(t, files, pinned)
		source, revision := commitUserSource(t, pinned, sum, modSum, goSum, "money")
		parent := t.TempDir()
		_, err := standInBuild(t, servers, append(downloadArgs(source, revision, pinnedGo(t), filepath.Join(parent, "cache")), "--runtime-folder", folder)...)
		skipUnlessPinned(t, err)
		if err == nil {
			t.Fatal("a changed runtime folder at a pinned version was taken from --runtime-folder because go.sum agrees with it")
		}
		for _, part := range []string{registry.RuntimeModule + " " + pinned, sum, appbuild.RuntimePins()[pinned]} {
			if !strings.Contains(err.Error(), part) {
				t.Errorf("the refusal does not name %s: %v", part, err)
			}
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a refused download left %v", names)
		}
	})
	t.Run("ST-BLD-UC02-R05-T12 A --runtime-folder is refused for a source with its own runtime folder, a module with no runtime pin, and a folder with no go.mod", func(t *testing.T) {
		servers := runtimeStandIns(t)
		const version = "v0.272.0"
		folder, sum, modSum := runtimeCheckout(t, fixtureRuntime(), version)
		own, ownRevision, _ := commitRuntimeSource(t, fixtureRuntime(), version, "", "", "probe")
		plain, plainRevision := commitUserSource(t, version, sum, modSum, "", "probe")
		if err := os.WriteFile(filepath.Join(plain, "go.mod"), []byte("module example.com/tiny\n\ngo 1.26.12\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(plain, "cmd", "tiny", "main.go"), []byte("package main\n\nfunc main() {}\n"), 0644); err != nil {
			t.Fatal(err)
		}
		git(t, plain, "commit", "-q", "-am", "no runtime")
		plainRevision = git(t, plain, "rev-parse", "HEAD")
		user, userRevision := commitUserSource(t, version, sum, modSum, "", "probe")
		empty := t.TempDir()
		for name, testCase := range map[string]struct {
			source, revision, folder string
			wants                    []string
		}{
			"its own runtime folder": {own, ownRevision, folder, []string{"--runtime-folder", "holds its own runtime folder"}},
			"no runtime pin":         {plain, plainRevision, folder, []string{"--runtime-folder", "requires no runtime library"}},
			"no go.mod":              {user, userRevision, empty, []string{"--runtime-folder", empty, "with its go.mod"}},
		} {
			t.Run(name, func(t *testing.T) {
				parent := t.TempDir()
				_, err := standInBuild(t, servers, append(downloadArgs(testCase.source, testCase.revision, pinnedGo(t), filepath.Join(parent, "cache")), "--runtime-folder", testCase.folder)...)
				skipUnlessPinned(t, err)
				if err == nil {
					t.Fatal("the download was not refused")
				}
				for _, want := range testCase.wants {
					if !strings.Contains(err.Error(), want) {
						t.Errorf("the refusal does not name %q: %v", want, err)
					}
				}
				if names := folderNames(t, parent); len(names) != 0 {
					t.Fatalf("a refused download left %v", names)
				}
			})
		}
	})
}

// zipSum gives the go.sum hash of a module zip.
func zipSum(t *testing.T, name string) string {
	t.Helper()
	sum, err := dirhash.HashZip(name, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	return sum
}

func TestBuildDownloadLeavesNothingWhenItFails(t *testing.T) {
	t.Run("ST-BLD-UC02-R03-T01 A module the proxy cannot supply stops the download, which names it and leaves nothing", func(t *testing.T) {
		missing := "example.invalid/stego-missing"
		sum := "h1:" + strings.Repeat("A", 42) + "E="
		source, revision := tinySource(t, map[string]string{
			"go.mod":           "module example.com/tiny\n\ngo 1.26.12\n\nrequire " + missing + " v1.0.0\n",
			"go.sum":           missing + " v1.0.0 " + sum + "\n" + missing + " v1.0.0/go.mod " + sum + "\n",
			"cmd/tiny/main.go": "package main\n\nimport _ \"" + missing + "\"\n\nfunc main() {}\n",
		})
		parent := t.TempDir()
		// The local proxy holds no module, as the public proxy holds no example.invalid module.
		localModuleSources(t)
		_, err := capture(t, runBuild, downloadArgs(source, revision, pinnedGo(t), filepath.Join(parent, "cache"))...)
		skipUnlessPinned(t, err)
		if err == nil || !strings.Contains(err.Error(), missing+" v1.0.0") {
			t.Fatalf("the download did not fail naming %s v1.0.0: %v", missing, err)
		}
		if names := folderNames(t, parent); len(names) != 0 {
			t.Fatalf("a failed download left %v", names)
		}
	})
	t.Run("ST-BLD-UC02-R03-T02 An interrupted download leaves no cache folder and no record", func(t *testing.T) {
		source, revision := tinySource(t, nil)
		localModuleSources(t, tinyModule+"@"+tinyVersion)
		goTool := pinnedGo(t)
		guard := make(chan os.Signal, 1)
		signal.Notify(guard, os.Interrupt)
		defer signal.Stop(guard)
		interrupted := 0
		for _, delay := range []time.Duration{0, 10 * time.Millisecond, 50 * time.Millisecond, 200 * time.Millisecond, 500 * time.Millisecond, time.Second} {
			parent := t.TempDir()
			output := filepath.Join(parent, "cache")
			timer := time.AfterFunc(delay, func() { _ = syscall.Kill(os.Getpid(), syscall.SIGINT) })
			_, err := capture(t, runBuild, downloadArgs(source, revision, goTool, output)...)
			timer.Stop()
			time.Sleep(10 * time.Millisecond)
			for len(guard) > 0 {
				<-guard
			}
			skipUnlessPinned(t, err)
			names := folderNames(t, parent)
			if err == nil {
				if len(names) != 1 || names[0] != "cache" {
					t.Fatalf("a complete download left %v", names)
				}
				readCacheRecord(t, output)
				continue
			}
			interrupted++
			if len(names) != 0 {
				t.Fatalf("a download interrupted after %s left %v: %v", delay, names, err)
			}
		}
		if interrupted == 0 {
			t.Fatal("no interrupt reached a download; the test shows nothing")
		}
		t.Logf("%d of the downloads were interrupted", interrupted)
	})
}

func TestBuildDownloadChecksTargetAndSDKFirst(t *testing.T) {
	t.Run("ST-BLD-UC02-R04-T01 A target that exists or overlaps, or an SDK that is not pinned, is refused by name before any work", func(t *testing.T) {
		// A refusal before any work fetches nothing: the local proxy holds no module, so a fetch would fail.
		localModuleSources(t)
		root := t.TempDir()
		source := filepath.Join(root, "source")
		fakeSDK := filepath.Join(root, "sdk")
		for _, name := range []string{source, filepath.Join(fakeSDK, "bin"), filepath.Join(root, "exists")} {
			if err := os.MkdirAll(name, 0755); err != nil {
				t.Fatal(err)
			}
		}
		fakeGo := filepath.Join(fakeSDK, "bin", "go")
		if err := os.WriteFile(fakeGo, []byte("not executed\n"), 0755); err != nil {
			t.Fatal(err)
		}
		revision := strings.Repeat("a", 40)
		for name, testCase := range map[string]struct {
			output string
			names  []string
		}{
			"an existing target":        {filepath.Join(root, "exists"), []string{filepath.Join(root, "exists"), "exists", "new folder"}},
			"a target in the source":    {filepath.Join(source, "cache"), []string{filepath.Join(source, "cache"), "inside the source " + source}},
			"a target in the SDK":       {filepath.Join(fakeSDK, "cache"), []string{filepath.Join(fakeSDK, "cache"), "inside the Go SDK " + fakeSDK}},
			"an SDK that is not pinned": {filepath.Join(root, "cache"), []string{fakeSDK, "is not the pinned official release", "found files=1", "expected files="}},
		} {
			t.Run(name, func(t *testing.T) {
				before := folderNames(t, root)
				_, err := capture(t, runBuild, downloadArgs(source, revision, fakeGo, testCase.output)...)
				if err == nil {
					t.Fatal("the download was not refused")
				}
				for _, part := range testCase.names {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("the refusal does not name %q: %v", part, err)
					}
				}
				// The work folder comes before any command, so no network
				// connection was opened when it does not exist.
				if after := folderNames(t, root); strings.Join(after, " ") != strings.Join(before, " ") {
					t.Fatalf("a refused download changed the folder: %v, then %v", before, after)
				}
			})
		}
	})
	t.Run("ST-BLD-UC02-R04-T02 A target with ./ and a file:// source are taken, and a bad flag is refused by its name and value", func(t *testing.T) {
		// A refusal before any work fetches nothing: the local proxy holds no module, so a fetch would fail.
		localModuleSources(t)
		root := t.TempDir()
		source := filepath.Join(root, "source")
		fakeSDK := filepath.Join(root, "sdk")
		for _, name := range []string{source, filepath.Join(fakeSDK, "bin")} {
			if err := os.MkdirAll(name, 0755); err != nil {
				t.Fatal(err)
			}
		}
		fakeGo := filepath.Join(fakeSDK, "bin", "go")
		if err := os.WriteFile(fakeGo, []byte("not executed\n"), 0755); err != nil {
			t.Fatal(err)
		}
		revision := strings.Repeat("a", 40)
		args := func(source, target string) []string {
			return []string{"download", "--source", source, "--revision", revision, "--target", target, "--go", fakeGo, "--output", filepath.Join(root, "cache")}
		}
		for name, testCase := range map[string]struct {
			args  []string
			names []string
		}{
			// Taken: the run goes on to the check of the SDK, which the fake SDK fails.
			"a target with ./":    {args(source, "./cmd/tiny"), []string{"is not the pinned official release"}},
			"a file:// source":    {args("file://"+source, "cmd/tiny"), []string{"is not the pinned official release"}},
			"a target out of it":  {args(source, "../cmd/tiny"), []string{`--target "../cmd/tiny"`, "clean relative path"}},
			"a source URL":        {args("https://example.com/service.git", "cmd/tiny"), []string{`--source "https://example.com"`, "not a https URL"}},
			"a file URL any host": {args("file://host"+source, "cmd/tiny"), []string{"--source", "absolute path and no host"}},
		} {
			t.Run(name, func(t *testing.T) {
				before := folderNames(t, root)
				_, err := capture(t, runBuild, testCase.args...)
				if err == nil {
					t.Fatal("the download was not refused")
				}
				for _, part := range testCase.names {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("the refusal does not name %q: %v", part, err)
					}
				}
				if after := folderNames(t, root); strings.Join(after, " ") != strings.Join(before, " ") {
					t.Fatalf("a refused download changed the folder: %v, then %v", before, after)
				}
			})
		}
	})
}

func TestBuildSourceRefusalHidesUserInfo(t *testing.T) {
	t.Run("ST-BLD-UC02-R04-T03 A refused --source names only the scheme and the host of a URL, so no token is shown", func(t *testing.T) {
		// A refusal before any work fetches nothing: the local proxy holds no module, so a fetch would fail.
		localModuleSources(t)
		root := t.TempDir()
		revision := strings.Repeat("a", 40)
		for _, testCase := range []struct{ source, shown string }{
			{"https://someone:SECRET-TOKEN@example.com/service.git", "https://example.com"},
			{"https://SECRET-TOKEN@example.com/service.git", "https://example.com"},
			{"ssh://SECRET-TOKEN@example.com:22/service.git", "ssh://example.com:22"},
			{"file://SECRET-TOKEN@host/service", "file://host"},
			{"https://a@b:SECRET-TOKEN@example.com/service.git", "https://example.com"},
			{"https://someone:SECRET/TOKEN@example.com/service.git", "https://"},
			{"https://someone:SECRET?TOKEN@example.com/service.git", "https://"},
			{"https://someone:SECRET#TOKEN@example.com/service.git", "https://"},
			{"https://example.com/SECRET-TOKEN/service.git?token=SECRET-TOKEN#SECRET-TOKEN", "https://example.com"},
			{"someone:SECRET-TOKEN@example.com:org/service.git", "--source: cannot read the local repository folder"},
			{"user:SECRET-TOKEN@host://org/x", "--source (a URL): expected a local Git repository folder or a file:// URL, not a local folder"},
			{"https:SECRET-TOKEN@example.com://x", "not a local folder"},
		} {
			runs := map[string][]string{
				"download": {"download", "--source", testCase.source, "--revision", revision, "--target", "cmd/tiny", "--go", filepath.Join(root, "sdk", "bin", "go"),
					"--output", filepath.Join(root, "cache")},
				"build": buildArgs(testCase.source, revision, filepath.Join(root, "sdk", "bin", "go"), filepath.Join(root, "work"), filepath.Join(root, "out"), filepath.Join(root, "cache")),
			}
			for name, args := range runs {
				_, err := capture(t, runBuild, args...)
				if err == nil {
					t.Fatalf("the %s from %s was not refused", name, testCase.source)
				}
				if strings.Contains(err.Error(), "SECRET") || strings.Contains(err.Error(), "TOKEN") || strings.Contains(err.Error(), "someone") {
					t.Fatalf("the %s refusal of %s shows a part of the user info, path, query or fragment: %v", name, testCase.source, err)
				}
				if !strings.Contains(err.Error(), "--source") || !strings.Contains(err.Error(), testCase.shown) {
					t.Fatalf("the %s refusal of %s does not name the flag and %q: %v", name, testCase.source, testCase.shown, err)
				}
			}
		}
	})
}

// buildGenerator writes one generated program that needs the small module.
type buildGenerator struct{ files []gen.File }

func (g buildGenerator) Generate(gen.Context) ([]gen.File, *gen.Wiring, error) {
	return g.files, &gen.Wiring{}, nil
}

// buildSource commits a project that the compiler applied, with a recorded
// generation, whose generated program out/internal/api/tiny needs the small
// module. It returns the repository and its revision.
func buildSource(t *testing.T) (string, string) {
	t.Helper()
	return buildSourceIn(t, t.TempDir())
}

// buildSourceIn commits the project of buildSource in the folder root.
func buildSourceIn(t testing.TB, root string) (string, string) {
	t.Helper()
	return generatedSourceIn(t, root, "v0.1.0", "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", tinyModule,
		tinyModule+" "+tinyVersion, tinyModule+" "+tinyVersion+" "+tinySum+"\n"+tinyModule+" "+tinyVersion+"/go.mod "+tinyModSum+"\n")
}

// generatedSourceIn commits, in the folder root, a generated project whose archetype pins the runtime at version
// with sum, whose program imports the package imported, and whose go.mod gets the requirement require and whose
// go.sum is goSum.
func generatedSourceIn(t testing.TB, root, version, sum, imported, require, goSum string) (string, string) {
	t.Helper()
	return generatedProgramIn(t, root, version, sum, "package main\n\nimport _ \""+imported+"\"\n\nfunc main() {}\n", require, goSum)
}

// generatedProgramIn is generatedSourceIn for a program with the source program.
func generatedProgramIn(t testing.TB, root, version, sum, program, require, goSum string) (string, string) {
	t.Helper()
	project := filepath.Join(root, "source")
	registry := filepath.Join(root, "registry")
	files := map[string]string{
		filepath.Join(project, "service.yaml"):                                "kind: service\nname: tiny\narchetype: tiny-arch\nlanguage: go\nbase_path: /api/v1\nentities:\n  - name: Widget\n    fields:\n      - { name: label, type: string }\ncollections:\n  widgets:\n    entity: Widget\n    operations: [create, read]\n",
		filepath.Join(registry, "archetypes", "tiny-arch", "archetype.yaml"):  "kind: archetype\nruntime: {module: github.com/910-software-solutions/stego/registry/runtime, version: " + version + ", sum: '" + sum + "'}\ngo_sdk: {version: go1.26.12, sha256: 7ceeef3cea1adfd681f61c56ceaa64b854900fa941fc65c9f644c724258a73e2, files: 15066, bytes: 233167778}\nname: tiny-arch\nlanguage: go\nversion: 1.0.0\ncomponents:\n  - tiny-api\n  - tiny-store\nconventions:\n  layout: flat\n  error_handling: problem-details-rfc\n  logging: structured-json\n  test_pattern: table-driven\nbindings:\n  storage-adapter: tiny-store\n",
		filepath.Join(registry, "components", "tiny-api", "component.yaml"):   "kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  serves: [collection operations]\n  ports:\n    storage-adapter: outbound\n    http-server: inbound\nname: tiny-api\nversion: 1.0.0\nstage: ga\noutput_namespace: internal/api\nrequires:\n  - storage-adapter\nprovides:\n  - http-server\nslots: []\n",
		filepath.Join(registry, "components", "tiny-store", "component.yaml"): "kind: component\nenvironment: []\narchitecture:\n  layer: repository\n  flow: Serves the test.\n  store: TestStore\n  ports:\n    storage-adapter: inbound\nname: tiny-store\nversion: 1.0.0\nstage: ga\noutput_namespace: internal/storage\nrequires: []\nprovides:\n  - storage-adapter\nslots: []\n",
	}
	for name, data := range files {
		writeProjectFile(t, name, data)
	}
	input := compiler.ReconcilerInput{
		ProjectDir: project, RegistryDir: registry, ModuleName: "example.com/tiny", GoVersion: "1.26.12",
		Generators: map[string]gen.Generator{
			"tiny-api":   buildGenerator{[]gen.File{{Path: "internal/api/tiny/main.go", Content: []byte(program)}}},
			"tiny-store": buildGenerator{},
		},
	}
	apply := func() {
		t.Helper()
		plan, err := compiler.Reconcile(input)
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.Apply(plan, project, ""); err != nil {
			t.Fatal(err)
		}
	}
	apply()
	module, err := os.ReadFile(filepath.Join(project, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if require != "" {
		writeProjectFile(t, filepath.Join(project, "go.mod"), string(module)+"\nrequire "+require+"\n")
	}
	writeProjectFile(t, filepath.Join(project, "go.sum"), goSum)
	apply()
	git(t, project, "init", "-q")
	git(t, project, "add", "-A")
	git(t, project, "commit", "-q", "-m", "source")
	return project, git(t, project, "rev-parse", "HEAD")
}

// sourceRecorder is the testing.TB of recordedSource: a fatal failure records its message and ends the goroutine
// of the source, not the test.
type sourceRecorder struct {
	testing.TB
	failure string
}

func (r *sourceRecorder) Helper() {}

func (r *sourceRecorder) Fatal(args ...any) {
	r.failure = fmt.Sprint(args...)
	runtime.Goexit()
}

func (r *sourceRecorder) Fatalf(format string, args ...any) {
	r.failure = fmt.Sprintf(format, args...)
	runtime.Goexit()
}

// recordedSource makes the project of buildSource and gives the error of a step that failed, in place of failing t.
func recordedSource(t *testing.T) (string, string, error) {
	recorder := &sourceRecorder{TB: t}
	var source, revision string
	done := make(chan struct{})
	go func() {
		defer close(done)
		source, revision = buildSourceIn(recorder, t.TempDir())
	}()
	<-done
	if recorder.failure != "" || source == "" {
		return "", "", fmt.Errorf("the source of the build: %s", recorder.failure)
	}
	return source, revision, nil
}

func buildArgs(source, revision, goTool, work, output, cache string) []string {
	return []string{"--source", source, "--revision", revision, "--target", "out/internal/api/tiny", "--go", goTool, "--work", work, "--output", output, "--module-cache", cache}
}

// archetypeGoSDK gives the Go SDK pin of the archetype that the generation state of the source records.
func archetypeGoSDK(t *testing.T, source string) registry.GoSDKPin {
	t.Helper()
	state, err := compiler.LoadState(filepath.Join(source, ".stego", "state.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if state.LastApplied == nil || state.LastApplied.Archetype == nil || state.LastApplied.Archetype.GoSDK == nil {
		t.Fatal("the generation state records no Go SDK pin of the archetype")
	}
	return *state.LastApplied.Archetype.GoSDK
}

// dirInventory gives the SDK inventory digest of a folder of plain files: the SHA-256 digest of the JSON list of
// [path, file digest, executable] in path order, as stego build computes it.
func dirInventory(t *testing.T, root string) string {
	t.Helper()
	var tuples [][]any
	err := filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		relative, err := filepath.Rel(root, name)
		if err != nil {
			return err
		}
		tuples = append(tuples, []any{filepath.ToSlash(relative), fileSHA256(t, name), info.Mode().Perm()&0o111 != 0})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(tuples)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func fileSHA256(t *testing.T, name string) string {
	t.Helper()
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// stegoBuild runs stego build with the arguments through the binary, with the environment of the test run and env
// added. When the run fails, the error holds the exit status and what stego printed on standard error, and not the
// arguments, so a check that the error names an input reads only what stego printed.
func stegoBuild(t *testing.T, env []string, args ...string) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, stegoBinary(t), append([]string{"build"}, args...)...)
	command.Env = stegoEnv(env...)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(stderr.String()))
	}
	return nil
}

func TestBuildIsReproducibleAndRecordsEveryInput(t *testing.T) {
	// The test runs stego build download and stego build in process (runBuild), against the local module proxy and
	// sum database of proxytest, which play proxy.golang.org and sum.golang.org (ST-STD-LOCAL-R03); stego build verify
	// runs through the binary. A build reads no ambient setting: appbuild runs each go command with the fixed
	// environment of the build (fixedEnvironment), with paths in its own work folder. The caller's environment of each
	// build is set to a credential and a GOFLAGS that the record must not name, and the same for both builds. The test
	// sets the environment, so it does not run in parallel. TestBuildDownloadFromTheRealProxy runs the binary against
	// proxy.golang.org as a second, external proof.
	// The source is made through a recorder, so its failure too is the outcome of each check below.
	source, revision, sourceErr := recordedSource(t)
	localModuleSources(t, tinyModule+"@"+tinyVersion)
	goTool := pinnedGo(t)
	root := t.TempDir()
	// A build keeps its work folders, which hold the read-only module
	// sources Go extracts. Make them writable so the folder can be removed.
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(name string, entry os.DirEntry, err error) error {
			if err == nil && entry.IsDir() {
				_ = os.Chmod(name, 0700)
			}
			return nil
		})
	})
	cache := filepath.Join(root, "cache")
	// A download or a build that fails, or a Go SDK that is not the pinned one, is reported by each check below, so
	// the proof run holds the cause in the outcome of each test record and not only "did not run".
	var setupErr error
	notPinned := ""
	ready := func(t *testing.T) {
		t.Helper()
		if notPinned != "" {
			skipNotPinned(t, notPinned)
		}
		if setupErr != nil {
			t.Fatal(setupErr)
		}
	}
	err := sourceErr
	if err == nil {
		_, err = capture(t, runBuild, "download", "--source", source, "--revision", revision, "--target", "out/internal/api/tiny", "--go", goTool, "--output", cache)
	}
	if err == sourceErr && err != nil {
		setupErr = err
	} else if err != nil && strings.Contains(err.Error(), "is not the pinned official release") {
		notPinned = fmt.Sprintf("the Go SDK of this run is not the pinned one; set STEGO_TEST_PINNED_GO: %v", err)
	} else if err != nil {
		setupErr = fmt.Errorf("download: %v", err)
	}
	// A credential in the caller's environment must not reach the record.
	t.Setenv("GH_TOKEN", "stego-test-credential")
	t.Setenv("GOFLAGS", "-race")
	results := []string{filepath.Join(root, "first"), filepath.Join(root, "second")}
	for index, result := range results {
		if notPinned != "" || setupErr != nil {
			break
		}
		if _, err := capture(t, runBuild, buildArgs(source, revision, goTool, filepath.Join(root, "work"+string(rune('a'+index))), result, cache)...); err != nil {
			setupErr = fmt.Errorf("build %d: %v", index+1, err)
		}
	}
	// brokenCache copies the cache, with its one zip removed or changed, and
	// runs a build from the copy.
	brokenCache := func(t *testing.T, change string) (error, []string) {
		t.Helper()
		parent := t.TempDir()
		copied := filepath.Join(parent, "cache")
		if output, err := exec.Command("cp", "-a", cache, copied).CombinedOutput(); err != nil {
			t.Fatalf("copy: %v\n%s", err, output)
		}
		zip := filepath.Join(copied, "cache", "download", tinyModule, "@v", tinyVersion+".zip")
		var err error
		if change == "missing" {
			err = os.Remove(zip)
		} else {
			var data []byte
			if data, err = os.ReadFile(zip); err == nil {
				data[len(data)/2] ^= 0xff
				err = os.WriteFile(zip, data, 0600)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		_, err = capture(t, runBuild, buildArgs(source, revision, goTool, filepath.Join(parent, "work"), filepath.Join(parent, "result"), copied)...)
		names := folderNames(t, parent)
		return err, names
	}
	t.Run("ST-BLD-INV04-T A build runs with the proxy off from its recorded cache, and fails when a module is missing or differs", func(t *testing.T) {
		ready(t)
		var record appbuild.Record
		data, err := os.ReadFile(filepath.Join(results[0], "build.json"))
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		if record.DependencyProxy != "off" || record.Environment["GOPROXY"] != "off" || record.ModuleCache == nil || *record.ModuleCache != readCacheRecord(t, cache).DownloadCache {
			t.Fatalf("the record does not show an offline build from the recorded cache: proxy %q, cache %v", record.DependencyProxy, record.ModuleCache)
		}
		for _, change := range []string{"missing", "changed"} {
			if err, _ := brokenCache(t, change); err == nil {
				t.Errorf("a build from a cache whose zip is %s succeeded", change)
			}
		}
	})
	t.Run("ST-BLD-UC03-R01-T02 A build from a cache whose module zip is missing or changed fails and leaves no result", func(t *testing.T) {
		ready(t)
		for _, change := range []string{"missing", "changed"} {
			err, names := brokenCache(t, change)
			if err == nil || !strings.Contains(err.Error(), "module cache") {
				t.Errorf("a build from a cache whose zip is %s did not fail naming the module cache: %v", change, err)
			}
			if strings.Contains(strings.Join(names, " "), "result") {
				t.Errorf("a failed build left a result folder: %v", names)
			}
		}
	})
	t.Run("ST-BLD-INV06-T Two builds from the same inputs give byte-identical executables, records and SBOMs", func(t *testing.T) {
		ready(t)
		for _, name := range []string{"application", "build.json", "sbom.spdx.json", "sbom.cdx.json"} {
			if fileSHA256(t, filepath.Join(results[0], name)) != fileSHA256(t, filepath.Join(results[1], name)) {
				t.Errorf("two builds from the same inputs gave a different %s", name)
			}
		}
	})
	t.Run("ST-BLD-UC03-R04-T01 The record names every input and output, and both SBOMs are written from it", func(t *testing.T) {
		ready(t)
		data, err := os.ReadFile(filepath.Join(results[0], "build.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record appbuild.Record
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		if record.SourceRevision != revision || record.Toolchain.Files < 1 || record.ModuleCache == nil || len(record.BuildFlags) == 0 || record.GenerationStateSHA256 == "" || record.Artifact.SHA256 != fileSHA256(t, filepath.Join(results[0], "application")) {
			t.Fatalf("the record does not name the revision, the SDK, the cache, the settings, the generation record and the executable: %+v", record)
		}
		if strings.Join(record.SBOMs, " ") != "sbom.spdx.json sbom.cdx.json" {
			t.Fatalf("the record names the SBOMs %v; expected an SPDX and a CycloneDX SBOM", record.SBOMs)
		}
		sboms, err := appbuild.WriteSBOMs(&record)
		if err != nil {
			t.Fatal(err)
		}
		sums, err := os.ReadFile(filepath.Join(results[0], "SHA256SUMS"))
		if err != nil {
			t.Fatal(err)
		}
		for _, sbom := range sboms {
			name := sbom.Format.FileName()
			written, err := os.ReadFile(filepath.Join(results[0], name))
			if err != nil || string(written) != string(sbom.Document) {
				t.Errorf("the result's %s is not the SBOM the record gives: %v", name, err)
			}
			if !strings.Contains(string(sums), sbom.Digest+"  "+name+"\n") {
				t.Errorf("SHA256SUMS does not list %s", name)
			}
		}
	})
	t.Run("ST-BLD-UC03-R03-T02 Builds from the same inputs give the same executable and record", func(t *testing.T) {
		ready(t)
		for _, name := range []string{"application", "build.json", "sbom.spdx.json", "sbom.cdx.json", "SHA256SUMS"} {
			if fileSHA256(t, filepath.Join(results[0], name)) != fileSHA256(t, filepath.Join(results[1], name)) {
				t.Errorf("a later build from the same inputs gave a different %s", name)
			}
		}
	})
	t.Run("ST-BLD-INV07-T The record of a real build names every input and the fixed build settings, and no credential", func(t *testing.T) {
		ready(t)
		raw, err := os.ReadFile(filepath.Join(results[0], "build.json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(raw), "stego-test-credential") || strings.Contains(string(raw), "-race") {
			t.Fatal("the record holds a value from the caller's environment")
		}
		var record appbuild.Record
		if err := json.Unmarshal(raw, &record); err != nil {
			t.Fatal(err)
		}
		cacheRecord := readCacheRecord(t, cache)
		if record.SourceRevision != revision || record.IndependentBuilds != 2 || record.DependencyProxy != "off" || record.ModuleCache == nil || *record.ModuleCache != cacheRecord.DownloadCache {
			t.Fatalf("the record does not name the revision, both builds and the module cache: %+v", record)
		}
		if record.GoVersion != appbuild.GoVersion || record.Toolchain.Files < 1 || len(record.Toolchain.SHA256) != 64 {
			t.Fatal("the record does not name the Go SDK")
		}
		if record.Artifact.SHA256 != fileSHA256(t, filepath.Join(results[0], "application")) {
			t.Fatal("the record does not name the executable's digest")
		}
		if record.GenerationStateSHA256 != fileSHA256(t, filepath.Join(source, ".stego", "state.yaml")) {
			t.Fatal("the record does not name the generation record")
		}
		tracked := strings.Split(git(t, source, "ls-files"), "\n")
		if len(record.Inputs) != len(tracked) {
			t.Fatalf("the record names %d inputs; the revision holds %d files", len(record.Inputs), len(tracked))
		}
		for _, input := range record.Inputs {
			if input.SHA256 != fileSHA256(t, filepath.Join(source, filepath.FromSlash(input.Path))) {
				t.Errorf("the record's digest of %s differs from the file", input.Path)
			}
		}
		for key, value := range map[string]string{"CGO_ENABLED": "0", "GOWORK": "off", "GOTOOLCHAIN": "local", "GOFLAGS": "", "GOPROXY": "off"} {
			if got, ok := record.Environment[key]; !ok || got != value {
				t.Errorf("the record sets %s to %q, expected %q", key, got, value)
			}
		}
		for _, key := range []string{"PATH", "HOME", "GH_TOKEN"} {
			if _, ok := record.Environment[key]; ok {
				t.Errorf("the record holds %s from a complete environment", key)
			}
		}
		flags := strings.Join(record.BuildFlags, " ")
		for _, flag := range []string{"-mod=readonly", "-trimpath", "-buildvcs=false", "-pgo=off"} {
			if !strings.Contains(flags, flag) {
				t.Errorf("the record's build settings lack %s", flag)
			}
		}
		if record.GoTelemetry != "off" {
			t.Error("the record does not name telemetry off")
		}
	})
	record := filepath.Join(results[0], "build.json")
	application := filepath.Join(results[0], "application")
	// The checks below need the result of the builds; when the setup failed, each check reports that alone.
	built := notPinned == "" && setupErr == nil
	trusted := ""
	if built {
		trusted = fileSHA256(t, record)
	}
	t.Run("ST-BLD-UC04-R01-T01 A record whose canonical bytes do not hash to the trusted digest is refused", func(t *testing.T) {
		ready(t)
		if err := stegoBuild(t, nil, "verify", "--record", record, "--record-sha256", trusted, "--artifact", application); err != nil {
			t.Fatal(err)
		}
		wrong := strings.Repeat("0", 64)
		err := stegoBuild(t, nil, "verify", "--record", record, "--record-sha256", wrong, "--artifact", application)
		if err == nil || !strings.Contains(err.Error(), "expected digest "+wrong) || !strings.Contains(err.Error(), "found "+trusted) {
			t.Fatalf("an untrusted digest was not refused with the expected and found digests: %v", err)
		}
		raw, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		duplicate := strings.Replace(string(raw), "  \"format\": 1,", "  \"format\": 1,\n  \"format\": 1,", 1)
		copied := filepath.Join(t.TempDir(), "build.json")
		writeProjectFile(t, copied, duplicate)
		if err := stegoBuild(t, nil, "verify", "--record", copied, "--record-sha256", fileSHA256(t, copied), "--artifact", application); err == nil || !strings.Contains(err.Error(), "canonical") {
			t.Fatalf("a record that is not canonical was accepted: %v", err)
		}
	})
	// otherSDK runs stego build, through the binary, with an SDK of the pinned version whose contents differ from the
	// archetype's pin: it must be refused before anything compiles, naming the digest found and the pin's digest, and
	// leave no work or result folder.
	otherSDK := func(t *testing.T) {
		t.Helper()
		parent := t.TempDir()
		writeProjectFile(t, filepath.Join(parent, "sdk", "VERSION"), appbuild.GoVersion+"\n")
		writeProjectFile(t, filepath.Join(parent, "sdk", "bin", "go"), "#!/bin/sh\nexit 1\n")
		found := dirInventory(t, filepath.Join(parent, "sdk"))
		pin := archetypeGoSDK(t, source)
		err := stegoBuild(t, nil, buildArgs(source, revision, filepath.Join(parent, "sdk", "bin", "go"), filepath.Join(parent, "work"), filepath.Join(parent, "result"), cache)...)
		if err == nil {
			t.Fatal("a build with an SDK that is not the archetype's was accepted")
		}
		for _, digest := range []string{found, pin.SHA256} {
			if !strings.Contains(err.Error(), digest) {
				t.Fatalf("the refusal does not name the digest %s: %v", digest, err)
			}
		}
		if strings.Contains(err.Error(), "application compilation") {
			t.Fatalf("the SDK was refused only when it compiled: %v", err)
		}
		if names := folderNames(t, parent); slices.Contains(names, "work") || slices.Contains(names, "result") {
			t.Fatalf("a refused SDK left a work or result folder: %v", names)
		}
	}
	t.Run("ST-BLD-UC03-R02-T02 A build refuses an SDK that is not the archetype's, before it compiles, and names both digests", func(t *testing.T) {
		if sourceErr != nil {
			t.Fatal(sourceErr)
		}
		otherSDK(t)
	})
	t.Run("ST-SUP-INV08-T A build with the archetype's pinned SDK passes and records the pin, and a build with another SDK of the same version is refused before it compiles", func(t *testing.T) {
		ready(t)
		var recorded appbuild.Record
		data, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &recorded); err != nil {
			t.Fatal(err)
		}
		pin := archetypeGoSDK(t, source)
		if pin.Version != recorded.GoVersion || (appbuild.Inventory{SHA256: pin.SHA256, Files: pin.Files, Bytes: pin.Bytes}) != recorded.Toolchain {
			t.Fatalf("the build records the SDK %s %+v, not the archetype's pin %+v", recorded.GoVersion, recorded.Toolchain, pin)
		}
		otherSDK(t)
	})
	t.Run("ST-BLD-UC03-R02-T01 A record whose SDK digest differs is refused", func(t *testing.T) {
		ready(t)
		var recorded appbuild.Record
		data, err := os.ReadFile(record)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(data, &recorded); err != nil {
			t.Fatal(err)
		}
		recorded.Toolchain.SHA256 = strings.Repeat("0", 64)
		changed, err := json.MarshalIndent(recorded, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		copied := filepath.Join(t.TempDir(), "build.json")
		writeProjectFile(t, copied, string(changed)+"\n")
		err = stegoBuild(t, nil, "verify", "--record", copied, "--record-sha256", fileSHA256(t, copied), "--artifact", application)
		if err == nil || !strings.Contains(err.Error(), "violates the build policy") {
			t.Fatalf("a record whose SDK digest differs was not refused by the build policy: %v", err)
		}
	})
	snapshot := filepath.Join(t.TempDir(), "snapshot")
	if built {
		if err := os.Mkdir(snapshot, 0755); err != nil {
			t.Fatal(err)
		}
		archive := exec.Command("sh", "-c", "git -C \"$1\" archive --format=tar \"$2\" | tar -x -C \"$3\"", "sh", source, revision, snapshot)
		if output, err := archive.CombinedOutput(); err != nil {
			t.Fatalf("source snapshot: %v\n%s", err, output)
		}
	}
	t.Run("ST-BLD-UC04-R01-T02 A source check refuses an untrusted record digest", func(t *testing.T) {
		ready(t)
		if err := stegoBuild(t, nil, "verify-source", "--record", record, "--record-sha256", trusted, "--source", snapshot); err != nil {
			t.Fatal(err)
		}
		wrong := strings.Repeat("1", 64)
		if err := stegoBuild(t, nil, "verify-source", "--record", record, "--record-sha256", wrong, "--source", snapshot); err == nil || !strings.Contains(err.Error(), "expected digest "+wrong) {
			t.Fatalf("an untrusted digest was accepted: %v", err)
		}
	})
	t.Run("ST-BLD-UC04-R02-T01 A source snapshot that differs is refused, and each changed, missing or added file is named", func(t *testing.T) {
		ready(t)
		changed := filepath.Join(t.TempDir(), "snapshot")
		copyTree := exec.Command("cp", "-a", snapshot, changed)
		if output, err := copyTree.CombinedOutput(); err != nil {
			t.Fatalf("copy: %v\n%s", err, output)
		}
		writeProjectFile(t, filepath.Join(changed, "go.sum"), "changed\n")
		if err := os.Remove(filepath.Join(changed, "service.yaml")); err != nil {
			t.Fatal(err)
		}
		writeProjectFile(t, filepath.Join(changed, "extra.go"), "package extra\n")
		err := stegoBuild(t, nil, "verify-source", "--record", record, "--record-sha256", trusted, "--source", changed)
		if err == nil {
			t.Fatal("a changed snapshot was accepted")
		}
		for _, want := range []string{"go.sum: changed", "service.yaml: missing", "extra.go: added"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("the check does not name %q: %v", want, err)
			}
		}
	})
	t.Run("ST-BLD-UC04-R02-T02 An executable that differs is refused, and its recorded and found digests are named", func(t *testing.T) {
		ready(t)
		raw, err := os.ReadFile(application)
		if err != nil {
			t.Fatal(err)
		}
		raw[len(raw)-1] ^= 0xff
		changed := filepath.Join(t.TempDir(), "application")
		if err := os.WriteFile(changed, raw, 0500); err != nil {
			t.Fatal(err)
		}
		var recorded appbuild.Record
		data, _ := os.ReadFile(record)
		if err := json.Unmarshal(data, &recorded); err != nil {
			t.Fatal(err)
		}
		err = stegoBuild(t, nil, "verify", "--record", record, "--record-sha256", trusted, "--artifact", changed)
		if err == nil || !strings.Contains(err.Error(), "executable digest: recorded "+recorded.Artifact.SHA256+", found "+fileSHA256(t, changed)) {
			t.Fatalf("a changed executable was not refused with both digests: %v", err)
		}
	})
	t.Run("ST-BLD-UC04-R03-T01 A record or an executable that cannot be read fails the check, is named, and is not changed", func(t *testing.T) {
		ready(t)
		before := map[string]string{record: fileSHA256(t, record), application: fileSHA256(t, application)}
		missing := filepath.Join(t.TempDir(), "missing.json")
		folder := t.TempDir()
		for _, args := range [][]string{
			{"verify", "--record", missing, "--record-sha256", trusted, "--artifact", application},
			{"verify", "--record", folder, "--record-sha256", trusted, "--artifact", application},
			{"verify", "--record", record, "--record-sha256", trusted, "--artifact", missing},
			{"verify", "--record", record, "--record-sha256", trusted, "--artifact", folder},
			{"verify-source", "--record", missing, "--record-sha256", trusted, "--source", snapshot},
			{"verify-source", "--record", record, "--record-sha256", trusted, "--source", missing},
		} {
			err := stegoBuild(t, nil, args...)
			named := false
			for _, name := range []string{missing, folder} {
				if err != nil && strings.Contains(err.Error(), name) && strings.Contains(err.Error(), "cannot read") {
					named = true
				}
			}
			if !named {
				t.Errorf("stego build %v did not fail naming the input it cannot read: %v", args, err)
			}
		}
		for name, digest := range before {
			if fileSHA256(t, name) != digest {
				t.Errorf("a failed check changed %s", name)
			}
		}
	})
}

func TestBuildChecksTheStart(t *testing.T) {
	t.Run("ST-BLD-UC03-R05-T09 stego build runs the start check of the executable, and gives the reason and no result for a service that would stop at its start", func(t *testing.T) {
		localModuleSources(t, tinyModule+"@"+tinyVersion)
		goTool := pinnedGo(t)
		root := t.TempDir()
		t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", root).Run() })
		t.Setenv("DATABASE_URL", "postgres://setting-of-the-host")
		for name, stops := range map[string]string{"sound": "", "stops": "yes"} {
			program := "package main\n\nimport (\n\t\"os\"\n\n\t_ \"" + tinyModule + "\"\n)\n\nconst stops = \"" + stops + "\"\n\nfunc main() {\n" +
				"\tif len(os.Args) == 2 && os.Args[1] == \"check\" {\n\t\tif stops != \"\" || len(os.Environ()) != 0 {\n" +
				"\t\t\tos.Stderr.WriteString(`{\"event.name\":\"service.failed\",\"attributes\":{\"stego.stage\":\"service.run\",\"stego.fault\":\"declaration.destinations\",\"stego.object\":\"outbox_worker\",\"stego.reason\":\"at most 32\"}}`)\n" +
				"\t\t\tos.Exit(1)\n\t\t}\n\t\treturn\n\t}\n\tos.Exit(2)\n}\n"
			source, revision := generatedProgramIn(t, filepath.Join(root, name), "v0.1.0", "h1:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", program,
				tinyModule+" "+tinyVersion, tinyModule+" "+tinyVersion+" "+tinySum+"\n"+tinyModule+" "+tinyVersion+"/go.mod "+tinyModSum+"\n")
			cache, result := filepath.Join(root, name, "cache"), filepath.Join(root, name, "result")
			if _, err := capture(t, runBuild, "download", "--source", source, "--revision", revision, "--target", "out/internal/api/tiny", "--go", goTool, "--output", cache); err != nil {
				if strings.Contains(err.Error(), "is not the pinned official release") {
					skipNotPinned(t, fmt.Sprintf("the Go SDK of this run is not the pinned one; set STEGO_TEST_PINNED_GO: %v", err))
				}
				t.Fatal(err)
			}
			_, err := capture(t, runBuild, append(buildArgs(source, revision, goTool, filepath.Join(root, name, "work"), result, cache), "--check-start-unconfined")...)
			_, missing := os.Lstat(result)
			if stops == "" {
				if err != nil || missing != nil {
					t.Errorf("the build of a sound service gave %v and the result %v", err, missing)
				}
				continue
			}
			want := "build: the service would stop at its start, at the stage service.run, with the fault declaration.destinations of outbox_worker: at most 32"
			if err == nil || err.Error() != want || !os.IsNotExist(missing) {
				t.Errorf("the build of a service that stops gave %v and the result %v, want %q and no result", err, missing, want)
			}
		}
	})
}

func TestBuildNeedsARecordedModuleCache(t *testing.T) {
	t.Run("ST-BLD-UC03-R01-T01 A build without a module cache is refused before any work, and names --module-cache", func(t *testing.T) {
		root := t.TempDir()
		source := filepath.Join(root, "source")
		if err := os.Mkdir(source, 0755); err != nil {
			t.Fatal(err)
		}
		args := []string{"--source", source, "--revision", strings.Repeat("a", 40), "--target", "out", "--go", pinnedGo(t), "--work", filepath.Join(root, "work"), "--output", filepath.Join(root, "result")}
		_, err := capture(t, runBuild, args...)
		if err == nil || !strings.Contains(err.Error(), "--module-cache") {
			t.Fatalf("a build without a module cache was not refused naming --module-cache: %v", err)
		}
		if names := folderNames(t, root); len(names) != 1 {
			t.Fatalf("a refused build made %v", names)
		}
	})
}

func TestBuildRecordThroughTheCommand(t *testing.T) {
	t.Parallel()
	t.Run("ST-BLD-UC03-R03-T01 stego build verify refuses a record of one build, given its own digest", func(t *testing.T) {
		app := builtApplication(t)
		executable := filepath.Join(app.result, "application")
		mustStego(t, "build", "verify", "--record", filepath.Join(app.result, "build.json"), "--record-sha256", app.recordSHA256, "--artifact", executable)
		data, err := os.ReadFile(filepath.Join(app.result, "build.json"))
		if err != nil {
			t.Fatal(err)
		}
		var record appbuild.Record
		if err := json.Unmarshal(data, &record); err != nil {
			t.Fatal(err)
		}
		record.IndependentBuilds = 1
		changed, err := json.MarshalIndent(record, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		name := writeFile(t, t.TempDir(), "build.json", string(changed)+"\n", 0600)
		_, stderr, err := runStego(t, "build", "verify", "--record", name, "--record-sha256", fileSHA256(t, name), "--artifact", executable)
		if err == nil || !strings.Contains(stderr, "violates the build policy") {
			t.Fatalf("stego build verify of a record of one build: %v, %q; expected a refusal by the build policy", err, stderr)
		}
	})
}

// TestCheckBuildFillsGeneratedTree runs the source check of stego build on a copy of the example service with no
// fills folder: the generated folder is checked also then (sec-420 INFO-3), with the output folder that the
// generation state names (sec-420 INFO-4). The refusal of an output folder other than out is proved on
// compiler.CheckGeneratedTree, since the state holds a digest of its options (TestRevisionFaultsGeneratedTree).
func TestCheckBuildFillsGeneratedTree(t *testing.T) {
	const t12 = "ST-EXT-UC02-R02-T12 stego build checks the generated folder of a service with no fill, and the output folder of its state"
	example := filepath.Join("..", "..", "examples", "user-management")
	project := func(t *testing.T) string {
		t.Helper()
		dir := t.TempDir()
		for _, name := range []string{"service.yaml", "go.mod"} {
			if err := copyFile(filepath.Join(example, name), filepath.Join(dir, name)); err != nil {
				t.Fatal(err)
			}
		}
		for _, name := range []string{".stego", "out"} {
			if err := os.CopyFS(filepath.Join(dir, name), os.DirFS(filepath.Join(example, name))); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	t.Run(t12+": the generated folder of the example is accepted", func(t *testing.T) {
		if err := checkBuildFills(project(t), "go", ""); err != nil {
			t.Fatalf("the source check refused the example with no fills folder: %v", err)
		}
	})
	t.Run(t12+": a file that go build takes that is not a Go file is refused", func(t *testing.T) {
		dir := project(t)
		if err := os.WriteFile(filepath.Join(dir, "out", "internal", "api", "stub.s"), []byte("x\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		err := checkBuildFills(dir, "go", "")
		if err == nil || !strings.Contains(err.Error(), `the generated package "out/internal/api" holds "stub.s", which is not a Go file`) {
			t.Fatalf("the source check gave %v, want a refusal of out/internal/api/stub.s", err)
		}
	})
	t.Run(t12+": a state with no generation record is refused", func(t *testing.T) {
		dir := project(t)
		if err := os.Remove(filepath.Join(dir, ".stego", "state.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := checkBuildFills(dir, "go", ""); err == nil || !strings.Contains(err.Error(), "no complete generation state") {
			t.Fatalf("the source check gave %v, want a refusal of the missing state", err)
		}
	})
}

// copyFile copies the regular file from to the new file to.
func copyFile(from, to string) error {
	data, err := os.ReadFile(from)
	if err != nil {
		return err
	}
	return os.WriteFile(to, data, 0o644)
}

// TestBuildDownloadFromTheRealProxy runs the stego binary for one stego build download against proxy.golang.org and
// sum.golang.org, as a second proof beside the tests of the local stand-ins (ST-STD-LOCAL-R03): its record is
// external, and no obligation counts it. It runs only on a GitHub-hosted runner, where the network to the hosted
// proxy is the runner's, and it skips on a workstation.
func TestBuildDownloadFromTheRealProxy(t *testing.T) {
	t.Run("ST-BLD-UC02-R01-T03 stego build download through the binary takes from proxy.golang.org only the zips that go.sum states", func(t *testing.T) {
		if os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" {
			t.Skip("reaches proxy.golang.org, so it runs only on a GitHub-hosted runner; the local stand-ins prove the download")
		}
		source, revision := tinySource(t, nil)
		output := filepath.Join(t.TempDir(), "cache")
		err := stegoBuild(t, nil, downloadArgs(source, revision, pinnedGo(t), output)...)
		skipUnlessPinned(t, err)
		if err != nil {
			t.Fatal(err)
		}
		if zips := cachedZips(t, output); len(zips) != 1 || zips[0] != tinyModule+"/@v/"+tinyVersion+".zip" {
			t.Fatalf("the cache holds the zips %v; expected only the zip of %s %s", zips, tinyModule, tinyVersion)
		}
		if record := readCacheRecord(t, output); record.DependencyProxy != appbuild.ProxySource {
			t.Fatalf("the record names the proxy %q, want %s", record.DependencyProxy, appbuild.ProxySource)
		}
	})
}

// standInMu lets one test at a time point the downloads of this process at its local module proxy and sum database
// (appbuild.UseTestModuleSources), which are global to the process: a second holder is refused. A test that runs in
// parallel starts its servers (moduleStandIns) without the lock, and holds it only for the in-process step that must
// take them (withStandIns), such as a stego build download; its offline builds run through the stego binary, which
// takes no stand-in, so they run while another test downloads.
var standInMu sync.Mutex

// moduleStandIns starts the local module proxy and sum database of proxytest with the modules mods, module@version, as
// localModuleSources does, and does not point the downloads of the process at them: withStandIns does, for one step.
func moduleStandIns(t *testing.T, mods ...string) *proxytest.Servers {
	t.Helper()
	return proxytest.Start(t, pinnedGo(t), checkedModules(t), mods...)
}

// runtimeStandIns starts the local stand-ins with each module that the go.sum of registry/runtime names, as
// runtimeModuleSources does, for withStandIns.
func runtimeStandIns(t *testing.T) *proxytest.Servers {
	t.Helper()
	return moduleStandIns(t, proxytest.ModulesOf(t, filepath.Join("..", "..", "registry", "runtime", "go.sum"))...)
}

// withStandIns runs step while the downloads and builds of this process take the servers in place of
// proxy.golang.org and sum.golang.org, and no other test of the binary holds them.
func withStandIns(t *testing.T, servers *proxytest.Servers, step func()) {
	t.Helper()
	standInMu.Lock()
	defer standInMu.Unlock()
	restore, err := appbuild.UseTestModuleSources(servers.ProxyURL, servers.SumDBKey, servers.SumDBURL)
	if err != nil {
		t.Fatal(err)
	}
	defer restore()
	step()
}

// standInBuild runs stego build in process with the arguments, as capture does, while the downloads take the servers
// (withStandIns), and gives what it printed and its error.
func standInBuild(t *testing.T, servers *proxytest.Servers, args ...string) (string, error) {
	t.Helper()
	var printed string
	var err error
	withStandIns(t, servers, func() { printed, err = capture(t, runBuild, args...) })
	return printed, err
}
