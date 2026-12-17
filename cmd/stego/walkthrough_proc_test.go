package main

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/fill"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"golang.org/x/mod/sumdb/dirhash"
)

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
	return []string{"STEGO_REGISTRY=" + registry, "STEGO_MODULE=example.com/inventory", "STEGO_GO_VERSION=1.26.12", "GOWORK=off", "GOTOOLCHAIN=local"}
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

// run runs stego in the project with its environment and the entries extra, added last.
func (p *wpProject) run(t *testing.T, extra []string, args ...string) (string, string, error) {
	t.Helper()
	return wpRun(t, p.dir, append(append([]string{}, p.env...), extra...), args...)
}

// stego runs stego in the project with its environment.
func (p *wpProject) stego(t *testing.T, args ...string) (string, string, error) {
	t.Helper()
	return p.run(t, nil, args...)
}

// must runs stego in the project, fails the test when it fails, and gives its standard output.
func (p *wpProject) must(t *testing.T, args ...string) string {
	t.Helper()
	return p.mustWith(t, nil, args...)
}

// mustWith runs stego as must does, with the entries extra added last.
func (p *wpProject) mustWith(t *testing.T, extra []string, args ...string) string {
	t.Helper()
	stdout, stderr, err := p.run(t, extra, args...)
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
	signing := wpSigningEnv(keys)
	p.mustWith(t, signing, "test")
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
			p.mustWith(t, signing, "fill", "sign", entry.Name())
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
	p.goMust(t, "build", "-o", binary, "./out")
	p.goMust(t, "vet", "./fills/...")
	p.goMust(t, "test", "./fills/...")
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
