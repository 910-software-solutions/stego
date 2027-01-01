package compiler

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	goruntime "runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// noMaintenance stops the automatic maintenance of git in the test repositories (as in cmd/stego): from git 2.4x a
// commit can start a maintenance in the background, which makes and removes .git/objects/maintenance.lock while a
// test reads or copies the repository, and which can outlive the test (ST-STD-LOCAL-R05-T11).
var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}

// The proofs of the runtime data path through the stego binary: a service with data access on the runtime data path
// only (ST-SUP-RC01-OC41, ST-SUP-RC20-OC39), the examples on it, and a service generated from testdata/runtime_wiring/project/service.yaml whose
// migration job and binary run against a local PostgreSQL server and a local SpiceDB container.

// wiringFixture is the folder of the test service: its project files and the check that runs in its module.
const wiringFixture = "testdata/runtime_wiring"

// wiringModule is the module of the test service, which its fills import.
const wiringModule = "example.com/shop"

// wiringPinnedGo is the Go command that builds the stego binary and the generated service: STEGO_TEST_PINNED_GO, else
// bin/go of the SDK that runs the test.
func wiringPinnedGo() string {
	if name := os.Getenv("STEGO_TEST_PINNED_GO"); name != "" {
		return name
	}
	return filepath.Join(goruntime.GOROOT(), "bin", "go")
}

// wiringPath is the PATH entry of a go command and of the stego binary: the pinned Go first. The tests give it to
// localtest.GoEnv, which adds no workspace, no toolchain switch and no module proxy: the modules come from the module
// cache that localtest fills once (ST-STD-LOCAL-R03).
func wiringPath() string {
	return "PATH=" + filepath.Dir(wiringPinnedGo()) + string(os.PathListSeparator) + os.Getenv("PATH")
}

// stegoFixture is the stego binary of this commit, which the tests share.
var stegoFixture SharedFixture

// stegoBinary builds the stego binary of this commit once per test run and gives its path.
func stegoBinary(t *testing.T) string {
	t.Helper()
	return filepath.Join(stegoFixture.Dir(t, func(t *testing.T, dir string) {
		// The test build of the module sources (stegotestmodules): the fill checks of stego test take the checked module
		// cache of localtest and its checked go.sum lines from localtest.GoEnv, and reach no network (ST-STD-LOCAL-R03-T34).
		cmd := exec.Command(wiringPinnedGo(), "build", "-trimpath", "-tags", "stegotestmodules", "-ldflags=-w", "-o", filepath.Join(dir, "stego"), "./cmd/stego")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = localtest.GoEnv(wiringPath())
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("building stego: %v\n%s", err, output)
		}
	}), "stego")
}

// tlsServers holds the PostgreSQL servers that tlsPostgres started, by their superuser URL, with the name of the test
// that owns each one.
var tlsServers sync.Map

// tlsPostgres starts a PostgreSQL server for the test alone (localtest.OwnPostgresDSN) and gives the entry
// STEGO_TEST_POSTGRES_DSN of its superuser URL, for a check that runTLSCheck runs. The checks of TestRuntimeWiring,
// TestRuntimeGRPC, TestRelationshipOutbox, TestRevocationWiring and TestJWTKeySources turn TLS on in their server
// with ALTER SYSTEM and a certificate of their own; on a server of its own, no other test sees that, so these checks
// run at the same time. The cleanup of the test removes the server.
func tlsPostgres(t *testing.T) string {
	t.Helper()
	dsn := localtest.OwnPostgresDSN(t)
	tlsServers.Store(dsn, t.Name())
	t.Cleanup(func() { tlsServers.Delete(dsn) })
	return "STEGO_TEST_POSTGRES_DSN=" + dsn
}

// ownServer gives an error unless the PostgreSQL server that env names in STEGO_TEST_POSTGRES_DSN, by its last entry
// as exec.Cmd takes it, is one that tlsPostgres started for the test name: never the shared server of
// localtest.PostgresDSN, which the environment of the test can name too, nor the server of another test.
func ownServer(name string, env []string) error {
	dsn := ""
	for _, entry := range env {
		if value, ok := strings.CutPrefix(entry, "STEGO_TEST_POSTGRES_DSN="); ok {
			dsn = value
		}
	}
	if owner, ok := tlsServers.Load(dsn); dsn == "" || !ok || owner != name {
		return fmt.Errorf("the check would turn TLS on in a server that tlsPostgres did not start for %s (started for %v); a server that other tests use must never see it", name, owner)
	}
	return nil
}

// runTLSCheck builds the inner check package pkg of the module in dir with go test -c, with env, then runs the test
// binary in the folder of pkg, as go test does, with the test flags given, and gives the output of the build or of the
// run and its error. The check turns TLS on in the PostgreSQL server of STEGO_TEST_POSTGRES_DSN in env, so it refuses
// to build or run unless that is a server that tlsPostgres started for t (ownServer).
func runTLSCheck(t *testing.T, dir, pkg string, env []string, flags ...string) ([]byte, error) {
	t.Helper()
	if err := ownServer(t.Name(), env); err != nil {
		return nil, err
	}
	binary := filepath.Join(dir, "bin", strings.ReplaceAll(strings.Trim(pkg, "./"), "/", "_")+".test")
	if err := os.MkdirAll(filepath.Dir(binary), 0o755); err != nil {
		return nil, err
	}
	build := exec.Command(wiringPinnedGo(), "test", "-trimpath", "-c", "-ldflags=-w", "-o", binary, pkg)
	build.Dir, build.Env = dir, env
	if output, err := build.CombinedOutput(); err != nil {
		return output, fmt.Errorf("go test -c %s: %w", pkg, err)
	}
	run := exec.Command(binary, flags...)
	run.Dir, run.Env = filepath.Join(dir, pkg), env
	t.Logf("the check %s runs from %s", pkg, time.Now().Format(time.TimeOnly))
	defer func() { t.Logf("the check %s ended at %s", pkg, time.Now().Format(time.TimeOnly)) }()
	return run.CombinedOutput()
}

// tlsCheckModule is a module with one check package, out/check, whose check reaches the PostgreSQL server of
// STEGO_TEST_POSTGRES_DSN over TCP and writes its address on the line "server <host:port>".
var tlsCheckModule = map[string]string{
	"go.mod": "module example.com/tlscheck\n\ngo 1.26\n",
	"out/check/check_test.go": `package check

import (
	"net"
	"net/url"
	"os"
	"testing"
	"time"
)

func TestCheck(t *testing.T) {
	if _, err := os.Stat("check_test.go"); err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(os.Getenv("STEGO_TEST_POSTGRES_DSN"))
	if err != nil || u.Host == "" {
		t.Fatalf("no server in STEGO_TEST_POSTGRES_DSN: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 10*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	t.Log("server " + u.Host)
}
`,
}

func TestTLSCheckOwnServer(t *testing.T) {
	t.Run("ST-STD-LOCAL-R01-T03 A check that turns TLS on in a local PostgreSQL server runs on a server of its own test, which no other test uses", func(t *testing.T) {
		dir := t.TempDir()
		for name, text := range tlsCheckModule {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		flags := []string{"-test.count=1", "-test.v", "-test.run", "^TestCheck$"}
		shared := localtest.PostgresDSN(t)
		// The checks of two tests run at the same time. Each test keeps its server until both checks have run, so the
		// two servers are compared while both run.
		var (
			dsns    [2]string // the superuser URL of the server of each test
			servers [2]string
			started sync.WaitGroup
			checked sync.WaitGroup
		)
		started.Add(2)
		checked.Add(2)
		t.Run("tests", func(t *testing.T) {
			for i, name := range []string{"first", "second"} {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					// started and checked are done also when the test fails early, so the other test does not wait
					// for ever.
					var once, checkedOnce sync.Once
					defer checkedOnce.Do(checked.Done)
					defer once.Do(started.Done)
					env := tlsPostgres(t)
					dsns[i] = strings.TrimPrefix(env, "STEGO_TEST_POSTGRES_DSN=")
					once.Do(started.Done)
					started.Wait()
					if t.Failed() || dsns[1-i] == "" {
						t.Fatal("the server of the other test did not start")
					}
					output, err := runTLSCheck(t, dir, "./out/check", localtest.GoEnv(wiringPath(), env), flags...)
					if err != nil || !strings.Contains(string(output), "--- PASS: TestCheck ") {
						t.Errorf("the check did not run and pass in its package folder on its own server: %v\n%s", err, output)
					}
					if m := regexp.MustCompile(`server (\S+)`).FindStringSubmatch(string(output)); m != nil {
						servers[i] = m[1]
					}
					// The server of the other test is refused, and so are the shared server of localtest and the
					// environment of the test alone, which names the shared server when STEGO_TEST_POSTGRES_DSN is set.
					if _, err := runTLSCheck(t, dir, "./out/check", localtest.GoEnv(wiringPath(), "STEGO_TEST_POSTGRES_DSN="+dsns[1-i]), flags...); err == nil {
						t.Error("the check ran on the server of the other test")
					}
					if _, err := runTLSCheck(t, dir, "./out/check", localtest.GoEnv(wiringPath(), "STEGO_TEST_POSTGRES_DSN="+shared), flags...); err == nil {
						t.Error("the check ran on the shared server of localtest")
					}
					if _, err := runTLSCheck(t, dir, "./out/check", localtest.GoEnv(wiringPath()), flags...); err == nil {
						t.Error("the check ran with no server")
					}
					checkedOnce.Do(checked.Done)
					checked.Wait()
				})
			}
		})
		u, err := url.Parse(shared)
		if err != nil {
			t.Fatal(err)
		}
		if servers[0] == "" || servers[1] == "" || servers[0] == servers[1] || servers[0] == u.Host || servers[1] == u.Host {
			t.Fatalf("the checks of the two tests ran on the servers %q and %q, and the shared server is %q; want two servers of their own", servers[0], servers[1], u.Host)
		}
		// The cleanup of each test forgot its server.
		for _, dsn := range dsns {
			if _, ok := tlsServers.Load(dsn); ok {
				t.Errorf("the server of an ended test is still recorded")
			}
		}
	})
}

// buildBeside runs build in a goroutine and gives a function that waits for build and gives its error. The test waits
// for build when it ends too, also after a failure before the wait, so no build writes in a folder of the test after
// the test removed it. build must call no method of the test that stops it.
func buildBeside(t *testing.T, build func() error) func() error {
	t.Helper()
	done := make(chan struct{})
	var err error
	go func() {
		defer close(done)
		err = build()
	}()
	t.Cleanup(func() { <-done })
	return func() error {
		<-done
		return err
	}
}

// wiringProject is one project folder of the test service with a registry copy of its own.
type wiringProject struct {
	t      *testing.T
	dir    string
	binary string
}

// runtimeArchetype is the components list of the rest-crud archetype of the registry copy on the runtime data path:
// the shipped list with the tenancy component.
const runtimeArchetype = "components:\n  - rest-api\n  - postgres-adapter\n  - tenancy\n  - domain-probe\n  - command\n  - query\n  - outbox\n  - otel-tracing\n  - health-check\n"

// noQueryArchetype is runtimeArchetype without the query generator.
const noQueryArchetype = "components:\n  - rest-api\n  - postgres-adapter\n  - tenancy\n  - domain-probe\n  - command\n  - outbox\n  - otel-tracing\n  - health-check\n"

// storeArchetype is runtimeArchetype without the command and query generators: the component set of a service on the
// GORM store, which is refused now (ST-SUP-RC20-OC39).
const storeArchetype = "components:\n  - rest-api\n  - postgres-adapter\n  - tenancy\n  - domain-probe\n  - outbox\n  - otel-tracing\n  - health-check\n"

// newWiringProject copies the registry of this repository with the components of the archetype given, each alpha
// component of the test staged as ga, and the project files of the fixture into a new folder.
func newWiringProject(t *testing.T, binary, components string) *wiringProject {
	t.Helper()
	p := newRegistryProject(t, binary, components)
	if err := os.CopyFS(p.dir, os.DirFS(filepath.Join(wiringFixture, "project"))); err != nil {
		t.Fatal(err)
	}
	return p
}

// newRegistryProject copies the registry of this repository with the components of the archetype given, each alpha
// component of the test staged as ga, into a new folder, with a go.mod of the module wiringModule and no project
// files.
func newRegistryProject(t *testing.T, binary, components string) *wiringProject {
	t.Helper()
	p := &wiringProject{t: t, dir: t.TempDir(), binary: binary}
	if err := os.CopyFS(filepath.Join(p.dir, "registry"), os.DirFS(filepath.Join("..", "..", "registry"))); err != nil {
		t.Fatal(err)
	}
	p.archetype(components)
	sunset := regexp.MustCompile(`sunset: "?[0-9-]+"?\n`)
	for _, name := range []string{"tenancy", "command", "query", "domain-probe", "audit-log", "idempotency", "spicedb-authz"} {
		file := filepath.Join(p.dir, "registry", "components", name, "component.yaml")
		data, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		p.write(filepath.Join("registry", "components", name, "component.yaml"),
			sunset.ReplaceAllString(strings.Replace(string(data), "stage: alpha\n", "stage: ga\n", 1), ""))
	}
	p.write("go.mod", "module "+wiringModule+"\n\ngo 1.26.12\n")
	return p
}

// archetype sets the components of the rest-crud archetype of the registry copy.
func (p *wiringProject) archetype(components string) {
	p.t.Helper()
	file := filepath.Join(p.dir, "registry", "archetypes", "rest-crud", "archetype.yaml")
	data, err := os.ReadFile(file)
	if err != nil {
		p.t.Fatal(err)
	}
	text := regexp.MustCompile(`(?s)components:\n(  - [a-z-]+\n)+`).ReplaceAllString(string(data), components)
	p.write(filepath.Join("registry", "archetypes", "rest-crud", "archetype.yaml"), text)
}

func (p *wiringProject) write(name, text string) {
	p.t.Helper()
	full := filepath.Join(p.dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		p.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(text), 0o644); err != nil {
		p.t.Fatal(err)
	}
}

func (p *wiringProject) read(name string) string {
	p.t.Helper()
	data, err := os.ReadFile(filepath.Join(p.dir, name))
	if err != nil {
		p.t.Fatal(err)
	}
	return string(data)
}

// stego runs the stego binary in the project with its registry copy, expecting success: before a plan or an apply
// the fills must qualify (qualifyFills), and the test fails with stego test's or fill sign's output when they don't.
func (p *wiringProject) stego(args ...string) string {
	p.t.Helper()
	if len(args) > 0 && (args[0] == "plan" || args[0] == "apply") {
		p.mustQualifyFills()
	}
	output, err := p.stegoExec(nil, args...)
	if err != nil {
		p.t.Fatalf("stego %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	return output
}

// stegoRun runs the stego binary in the project with its registry copy and gives its output and its error, for a
// test that asserts the outcome itself (a refusal included). Before a plan or an apply it qualifies the fills of the
// project, as the service author does; a fixture whose fills can't qualify (a service the plan must refuse) is left
// for plan or apply to give their own fault, which the test asserts.
func (p *wiringProject) stegoRun(args ...string) (string, error) {
	p.t.Helper()
	if len(args) > 0 && (args[0] == "plan" || args[0] == "apply") {
		_ = p.qualifyFills()
	}
	return p.stegoExec(nil, args...)
}

// mustQualifyFills is qualifyFills for a project that must qualify: a failure of stego test or of a fill sign fails
// the test there, with its output (the guest with no DNS once left fills "untested" with no word of why).
func (p *wiringProject) mustQualifyFills() {
	p.t.Helper()
	if err := p.qualifyFills(); err != nil {
		p.t.Fatal(err)
	}
}

// stegoExec runs the stego binary in the project with its registry copy and the environment entries extra.
func (p *wiringProject) stegoExec(extra []string, args ...string) (string, error) {
	p.t.Helper()
	cmd := exec.Command(p.binary, args...)
	cmd.Dir = p.dir
	cmd.Env = localtest.GoEnv(append([]string{wiringPath(), "STEGO_REGISTRY=" + filepath.Join(p.dir, "registry"), "STEGO_MODULE=" + wiringModule}, extra...)...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// qualifyFills qualifies each fill of the project, as plan and apply require (ST-GEN-INV10): it gives a fill that
// holds Go code and no test file a test file that only builds it, lists a key in SIGNERS that the test makes for this
// project only, never a real signing key, runs stego test and signs each fill with that key. It gives the first
// failure of stego test or of a fill sign, with its output (nil when every fill qualified or there are none); a test
// that needs the fills qualified uses mustQualifyFills.
func (p *wiringProject) qualifyFills() error {
	t := p.t
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(p.dir, "fills"))
	if err != nil {
		return nil
	}
	keyDir := filepath.Join(p.dir, "..", filepath.Base(p.dir)+"-signing")
	key := filepath.Join(keyDir, "test-key")
	if _, err := os.Stat(key); err != nil {
		if err := os.MkdirAll(keyDir, 0o700); err != nil {
			t.Fatal(err)
		}
		if output, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "wiring-test", "-f", key).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, output)
		}
		if err := os.WriteFile(filepath.Join(keyDir, "gitconfig"), []byte("[gpg]\n\tformat = ssh\n[user]\n\tsigningkey = "+key+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(public))
	line := "wiring-test@example.com " + fields[0] + " " + fields[1] + "\n"
	signers, _ := os.ReadFile(filepath.Join(p.dir, "SIGNERS"))
	if !strings.Contains(string(signers), line) {
		p.write("SIGNERS", string(signers)+line)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		names = append(names, entry.Name())
		files, err := os.ReadDir(filepath.Join(p.dir, "fills", entry.Name()))
		if err != nil {
			continue
		}
		pkg, tested := "", false
		for _, file := range files {
			name := file.Name()
			if strings.HasSuffix(name, "_test.go") {
				tested = true
			} else if strings.HasSuffix(name, ".go") && pkg == "" {
				data, err := os.ReadFile(filepath.Join(p.dir, "fills", entry.Name(), name))
				if match := regexp.MustCompile(`(?m)^package (\w+)`).FindSubmatch(data); err == nil && match != nil {
					pkg = string(match[1])
				}
			}
		}
		if pkg != "" && !tested {
			p.write(filepath.Join("fills", entry.Name(), "qualify_test.go"), "package "+pkg+"\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds.\nfunc TestBuilds(t *testing.T) {}\n")
		}
	}
	signing := []string{"GIT_CONFIG_GLOBAL=" + filepath.Join(keyDir, "gitconfig"), "GIT_CONFIG_NOSYSTEM=1", "SSH_AUTH_SOCK="}
	if output, err := p.stegoExec(signing, "test"); err != nil {
		return fmt.Errorf("stego test: %v\n%s", err, output)
	}
	for _, name := range names {
		if output, err := p.stegoExec(signing, "fill", "sign", name); err != nil {
			return fmt.Errorf("stego fill sign %s: %v\n%s", name, err, output)
		}
	}
	return nil
}

// git runs git in the project.
func (p *wiringProject) git(args ...string) {
	p.t.Helper()
	cmd := exec.Command("git", slices.Concat(noMaintenance, []string{"-c", "user.name=wiring", "-c", "user.email=wiring@example.com", "-c", "commit.gpgsign=false"}, args)...)
	cmd.Dir = p.dir
	if output, err := cmd.CombinedOutput(); err != nil {
		p.t.Fatalf("git %s: %v\n%s", strings.Join(args, " "), err, output)
	}
}

// goCommand runs the pinned go command in the project.
func (p *wiringProject) goCommand(args ...string) {
	p.t.Helper()
	if err := p.goRun(args...); err != nil {
		p.t.Fatal(err)
	}
}

// tidy resolves the modules of the project from the module cache of the repository's tests alone: localtest.GoEnv sets
// GOPROXY off.
func (p *wiringProject) tidy() {
	p.t.Helper()
	p.goCommand("mod", "tidy")
}

// goRun runs the pinned go command in the project and gives its error with its output.
func (p *wiringProject) goRun(args ...string) error {
	cmd := exec.Command(wiringPinnedGo(), args...)
	cmd.Dir = p.dir
	cmd.Env = localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod")
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("go %s: %v\n%s", strings.Join(args, " "), err, output)
	}
	// A tidy takes only modules that a checked go.sum of the repository names (localtest.SumsChecked).
	if len(args) >= 2 && args[0] == "mod" && args[1] == "tidy" {
		return localtest.SumsChecked(p.dir)
	}
	return nil
}

// useLocalRuntime makes the module of the project take the runtime library from this repository's registry/runtime
// folder, as the work file of scripts/runtime-workspace.sh does for a local build.
func (p *wiringProject) useLocalRuntime() {
	p.t.Helper()
	if err := p.addLocalRuntime(); err != nil {
		p.t.Fatal(err)
	}
}

// addLocalRuntime is useLocalRuntime, and gives its error.
func (p *wiringProject) addLocalRuntime() error {
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "registry", "runtime"))
	if err != nil {
		return err
	}
	replace := "replace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir
	name := filepath.Join(p.dir, "go.mod")
	mod, err := os.ReadFile(name)
	if err != nil {
		return err
	}
	if strings.Contains(string(mod), replace) {
		return nil
	}
	return os.WriteFile(name, []byte(string(mod)+"\n"+replace+"\n"), 0o644)
}

// release applies the project, takes the runtime library from this repository (useLocalRuntime), tidies the module
// and builds the service into binary, and gives the first error. It calls no method of the test that stops it, so it
// can run in a goroutine of its own (buildBeside). The fills of the project are qualified before (qualifyFills).
func (p *wiringProject) release(binary string) error {
	if output, err := p.stegoExec(nil, "apply"); err != nil {
		return fmt.Errorf("stego apply: %v\n%s", err, output)
	}
	if err := p.addLocalRuntime(); err != nil {
		return err
	}
	if err := p.goRun("mod", "tidy"); err != nil {
		return err
	}
	return p.goRun("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
}

// afterSlotBinding binds the fill order-created of testdata/runtime_wiring/after at orders.after_create.
const afterSlotBinding = "slots:\n  - collection: orders\n    slot: after_create\n    fan-out:\n      - order-created\n"

// applyWithAfterSlot applies the project with the after slot of orders bound to a qualified fill, as a service
// author does (ST-EXT-UC02): a first apply writes the slot contracts with no binding, stego test records the fill's
// evidence, a key that SIGNERS lists signs it, and a second apply binds and wires it.
func (p *wiringProject) applyWithAfterSlot() {
	t := p.t
	t.Helper()
	if err := os.CopyFS(filepath.Join(p.dir, "fills"), os.DirFS(filepath.Join(wiringFixture, "after", "fills"))); err != nil {
		t.Fatal(err)
	}
	p.stego("apply")
	p.useLocalRuntime()
	p.goCommand("mod", "tidy")
	keys := t.TempDir()
	key := filepath.Join(keys, "signer")
	if output, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "signer", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, output)
	}
	public, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	fields := strings.Fields(string(public))
	p.write("SIGNERS", "signer@example.com "+fields[0]+" "+fields[1]+"\n")
	home := filepath.Join(keys, "home")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	// GIT_CONFIG_GLOBAL of the environment wins over HOME, so the global configuration is named here: git config
	// --global writes only into the home of the test, never into the configuration of the developer.
	gitConfig := []string{"HOME=" + home, "XDG_CONFIG_HOME=" + filepath.Join(home, ".config"),
		"GIT_CONFIG_GLOBAL=" + filepath.Join(home, ".gitconfig"), "GIT_CONFIG_NOSYSTEM=1"}
	for _, pair := range [][2]string{{"gpg.format", "ssh"}, {"user.signingkey", key}} {
		cmd := exec.Command("git", slices.Concat(noMaintenance, []string{"config", "--global", pair[0], pair[1]})...)
		cmd.Env = append(os.Environ(), gitConfig...)
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git config: %v\n%s", err, output)
		}
	}
	signed := func(args ...string) string {
		cmd := exec.Command(p.binary, args...)
		cmd.Dir = p.dir
		// The entries of gitConfig, one by one: the scan of ST-STD-LOCAL-R03-T12 reads each entry of GoEnv.
		cmd.Env = localtest.GoEnv(wiringPath(), "STEGO_REGISTRY="+filepath.Join(p.dir, "registry"), "STEGO_MODULE="+wiringModule, "GOFLAGS=-mod=mod",
			"HOME="+home, "XDG_CONFIG_HOME="+filepath.Join(home, ".config"),
			"GIT_CONFIG_GLOBAL="+filepath.Join(home, ".gitconfig"), "GIT_CONFIG_NOSYSTEM=1")
		output, _ := cmd.CombinedOutput()
		return string(output)
	}
	if output := signed("test"); !strings.Contains(output, "fill order-created: tests passed") {
		t.Fatalf("stego test did not record the evidence of order-created:\n%s", output)
	}
	if output := signed("fill", "sign", "order-created"); !strings.Contains(output, "signed_at") {
		t.Fatalf("stego fill sign order-created:\n%s", output)
	}
	declaration := p.read("service.yaml")
	p.write("service.yaml", strings.Replace(declaration, "commands:\n", afterSlotBinding+"commands:\n", 1))
	p.stego("apply")
}

// planned gives the paths that a plan output lists with the action given.
func planned(output, action string) map[string]bool {
	paths := map[string]bool{}
	for _, line := range strings.Split(output, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(line), action+":"); ok {
			paths[strings.TrimSpace(rest)] = true
		}
	}
	return paths
}

func TestRuntimeDataPath(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the stego binary")
	}
	t.Parallel()
	stego := stegoBinary(t)
	t.Run("ST-SUP-RC01-OC41-T05 A service with data access is generated on the runtime data path only, and is refused without the command and query components", func(t *testing.T) {
		t.Parallel()
		fresh := newWiringProject(t, stego, runtimeArchetype)
		generated := planned(fresh.stego("plan"), "generate")
		for _, want := range []string{RuntimeWiringNamespace + "/runtime.go", "internal/storage/tables.go", "commands/handlers/handlers.go", "queries/serve/serve.go"} {
			if !generated[want] {
				t.Errorf("the plan of the service does not generate %s", want)
			}
		}
		for _, refused := range []string{"internal/storage/store.go", "internal/storage/models.go"} {
			if generated[refused] {
				t.Errorf("the plan of the service generates the store file %s", refused)
			}
		}
		// The plan qualified and signed the fills. Apply must accept that
		// evidence with no second test run or signature on the same input.
		if out, err := fresh.stegoExec(nil, "apply"); err != nil {
			t.Fatalf("stego apply after plan: %v\n%s", err, out)
		}
		record := fresh.read(".stego/state.yaml")
		if !strings.Contains(record, "format_version: 7") || strings.Contains(record, "data_path") {
			t.Errorf("the record is not of format version 7 without a data path:\n%s", record)
		}

		// The same declaration without the command or the query generator: no component serves its data, so the
		// components that served it on the GORM store refuse the run, and the fault names ST-SUP-RC20-OC39.
		for _, components := range []string{storeArchetype, noQueryArchetype} {
			lacking := newWiringProject(t, stego, components)
			// The rate limits go first, because checking refuses them where no component counts requests (ST-DECL-INV124).
			lacking.write("service.yaml", withoutRateLimits(t, lacking.read("service.yaml")))
			if components == storeArchetype {
				// The declaration of a release on the GORM store: its collections and entities, with no command, no
				// query and no setting of the command component.
				full := lacking.read("service.yaml")
				store := full[:strings.Index(full, "commands:")]
				store = strings.Replace(store, "  command:\n    proto_files:\n      - {path: proto/shop.proto, import_path: shop/v1/shop.proto}\n", "", 1)
				lacking.write("service.yaml", store)
				if err := os.RemoveAll(filepath.Join(lacking.dir, "fills")); err != nil {
					t.Fatal(err)
				}
			}
			output, err := lacking.stegoRun("plan")
			if err == nil || !strings.Contains(output, "ST-SUP-RC20-OC39") || !strings.Contains(output, "command") || !strings.Contains(output, "query component") {
				t.Errorf("the plan of a service with data access and without the command and query generators gave %v, want a refusal that names ST-SUP-RC20-OC39:\n%s", err, output)
			}
			if _, err := os.Stat(filepath.Join(lacking.dir, "out")); !os.IsNotExist(err) {
				t.Errorf("the refused plan wrote the output folder: %v", err)
			}
		}
	})

	// Both checks read the same output of a direct apply. The plan and
	// apply above, and each refusal, keep their own project.
	var output SharedFixture
	applied := func(t *testing.T) *wiringProject {
		t.Helper()
		dir := output.Dir(t, func(t *testing.T, dir string) {
			project := newWiringProject(t, stego, runtimeArchetype)
			project.stego("apply")
			if err := os.CopyFS(filepath.Join(dir, "out"), os.DirFS(filepath.Join(project.dir, "out"))); err != nil {
				t.Fatal(err)
			}
		})
		return &wiringProject{t: t, dir: dir}
	}
	t.Run("ST-SUP-RC11-OC31-T01 A service on the runtime data path gets no jwt-auth middleware and its verifier takes the declared settings", func(t *testing.T) {
		t.Parallel()
		runtime := applied(t)
		if _, err := os.Stat(filepath.Join(runtime.dir, "out", "internal", "auth")); !os.IsNotExist(err) {
			t.Errorf("the service on the runtime data path has the jwt-auth package out/internal/auth: %v", err)
		}
		main := runtime.read("out/main.go")
		if strings.Contains(main, "/out/internal/auth\"") || strings.Contains(main, "NewAuthMiddleware") {
			t.Error("the main.go of the service on the runtime data path wires the jwt-auth middleware")
		}
		if !strings.Contains(main, "service.Middleware(") {
			t.Error("the main.go of the service on the runtime data path does not wrap the routes in the runtime verifier")
		}
		wiring := runtime.read("out/" + RuntimeWiringNamespace + "/runtime.go")
		for _, want := range []string{`declaredIssuer    = "https://issuer.wiring.test/realms/r1"`, `declaredAudience  = "wiring-shop"`} {
			if !strings.Contains(wiring, want) {
				t.Errorf("the runtime verifier does not take the declared setting %s", want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC54-T04 The members token and pin of verify-order, which the fixture proto marks debug_redact, are secrets in the generated service", func(t *testing.T) {
		t.Parallel()
		shop := applied(t)
		var document struct {
			Paths map[string]map[string]struct {
				RequestBody struct {
					Content map[string]struct {
						Schema struct {
							Properties map[string]map[string]any `json:"properties"`
						} `json:"schema"`
					} `json:"content"`
				} `json:"requestBody"`
			} `json:"paths"`
		}
		if err := json.Unmarshal([]byte(shop.read("out/internal/api/openapi.json")), &document); err != nil {
			t.Fatal(err)
		}
		body := document.Paths["/api/shop/v1/orders/{orderId}/verify"]["post"].RequestBody.Content["application/json"].Schema.Properties
		for name, secret := range map[string]bool{"token": true, "pin": true, "orderId": false} {
			member := body[name]
			if secret && (member == nil || member["x-sensitive"] != true || member["writeOnly"] != true || member["format"] != "password") {
				t.Errorf("the request member %s of verify-order is %v, want x-sensitive, writeOnly and the format password", name, member)
			}
			if !secret && member != nil && member["x-sensitive"] != nil {
				t.Errorf("the plain request member %s of verify-order is %v", name, member)
			}
		}
		// The service reads the key ring, which keys the fingerprint of a verify-order body (ST-SUP-RP14-LC12).
		if !strings.Contains(shop.read("out/"+RuntimeWiringNamespace+"/runtime.go"), "service.ReadKeyRing()") {
			t.Error("the runtime wiring of the service does not read the key ring")
		}
	})

	t.Run("ST-SUP-RC01-OC41-T06 An example on the runtime data path keeps its generated output", func(t *testing.T) {
		t.Parallel()
		for _, example := range []string{"user-management", "user-management-rhsso"} {
			p := &wiringProject{t: t, dir: t.TempDir()}
			if err := os.CopyFS(p.dir, os.DirFS(filepath.Join("..", "..", "examples", example))); err != nil {
				t.Fatal(err)
			}
			cmd := exec.Command(stego, "plan")
			cmd.Dir = p.dir
			registryDir, err := filepath.Abs(filepath.Join("..", "..", "registry"))
			if err != nil {
				t.Fatal(err)
			}
			cmd.Env = localtest.GoEnv(wiringPath(), "STEGO_REGISTRY="+registryDir)
			output, err := cmd.CombinedOutput()
			if err != nil {
				t.Fatalf("stego plan of %s: %v\n%s", example, err, output)
			}
			// The plan changes no generated file: it changes at most the record, as a compiler of another build does,
			// or nothing, when the example was applied with a build of this source.
			if !strings.Contains(string(output), "Summary: 0 to generate, 0 to update, 0 to delete") && !strings.Contains(string(output), "No changes.") {
				t.Errorf("the plan of the example %s changes its generated output:\n%s", example, output)
			}
			if record := p.read(".stego/state.yaml"); !strings.Contains(record, "format_version: 7") || strings.Contains(record, "data_path") {
				t.Errorf("the record of the example %s is not of format version 7 without a data path", example)
			}
			if _, err := os.Stat(filepath.Join(p.dir, "out", "internal", "storage", "store.go")); err == nil {
				t.Errorf("the example %s holds the GORM store", example)
			}
			// An apply writes the record again, with the compiler of this commit: it states the runtime data path still.
			apply := exec.Command(stego, "apply")
			apply.Dir, apply.Env = p.dir, cmd.Env
			if output, err := apply.CombinedOutput(); err != nil {
				t.Fatalf("stego apply of %s: %v\n%s", example, err, output)
			}
			if record := p.read(".stego/state.yaml"); strings.Contains(record, "data_path") || !strings.Contains(record, RuntimeWiringNamespace) {
				t.Errorf("the record that apply writes for the example %s states a data path or lacks the runtime wiring", example)
			}
		}
	})
}

// startWiringSpiceDB starts a local SpiceDB container of localtest (ST-STD-LOCAL-R04), with an in-memory datastore, and gives its
// endpoint and preshared key. localtest runs it without privilege, with limits, a time limit and a reaper, and removes
// it when the test ends (security review of PR #7, N2). STEGO_TEST_SPICEDB names a running server on a
// loopback address in its place (localtest.RunningSpiceDB), as in the service tests of the command generator.
func startWiringSpiceDB(t *testing.T) (string, string) {
	t.Helper()
	if endpoint, key, ok := localtest.RunningSpiceDB(t); ok {
		return endpoint, key
	}
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	key := "wiring-" + hex.EncodeToString(suffix)
	return localtest.SpiceDB(t, "serve", "--grpc-preshared-key", key, "--datastore-engine", "memory"), key
}

// wiringCheckIDs are the checks of the generated service that TestRuntimeWiring runs, each with the ID of the test
// record it proves.
var wiringCheckIDs = []string{
	"ST-SUP-RC01-OC21-T03 The generated migration job runs as the owner role and the service as the runtime role",
	"ST-SUP-RC01-OC41-T04 The runtime pool is opened through tenant.Open with the adapter's verified TLS configuration",
	"ST-SUP-RC01-OC41-T07 The generated migration job runs again on its own database and refuses a database with tables it did not make",
	"ST-SUP-RC29-OC23-T02 The generated migration job writes the schema to SpiceDB before the service starts",
	"ST-SUP-RC27-OC11-T02 The provisioning routes pass the tenant check on an empty service",
	"ST-SUP-RC27-OC09-T01 A caller without the provision permission cannot provision a tenant",
	"ST-SUP-RC27-OC09-T03 A grant on the service-level resource of one tenant provisions and retires no tenant",
	"ST-SUP-RP14-LC23-T04 In a generated service, only the holder of the Retire permission on the whole service gets past the route of the failed messages",
	"ST-SUP-RC27-OC10-T01 A provision and a retire each leave one audit row in their transaction",
	"ST-SUP-RC35-OC02-T02 A generated service runs one runner for each declared worker in the worker mode",
	"ST-SUP-RC35-OC06-T04 A consuming worker that writes commits as the worker role, which may write nothing it did not declare",
	"ST-SUP-RC27-OC12-T05 A retired tenant gets no worker run from the next tick, and its rows stay",
	"ST-SUP-RC27-OC11-T01 A request for an unknown or retired tenant is refused before any handler",
	"ST-SUP-RC20-OC37-T07 A collection create and read reach the generated handlers through the generated main.go",
	"ST-SUP-RP14-LC19-T13 A route of the generated service refuses the caller that is over its limit, and no other caller or route",
	"ST-SUP-RC32-OC02-T03 A declared command reaches its fill through the generated main.go",
	"ST-SUP-RC33-OC02-T04 A declared query reaches its fill through the generated main.go",
	"ST-SUP-RP14-LC04-T02 The generated service runs its workers through the service runtime",
	"ST-SUP-RP14-LC04-T03 The generated worker delivers each audit entry and anchor to the default table",
	"ST-SUP-RC18-OC31-T02 The generated worker sends to Kafka with the settings of the process, and does not start without them or with no topic",
	"ST-SUP-RC20-OC40-T02 A change event of a generated write arrives once with its key and headers, waits out a broker outage in the outbox, and keeps the order of its entity",
	"ST-SUP-RC20-OC40-T03 A replay of a write with its idempotency key stages no second event",
	"ST-SUP-RC20-OC40-T04 A write that rolls back after it staged its event leaves no outbox message and no record",
	"ST-SUP-RC32-OC14-T02 The write of a command sends the change event of its row to Kafka",
	"ST-SUP-RC35-OC14-T02 The writes of a worker send the change events of their rows to Kafka",
	"ST-SUP-RC35-OC13-T01 Provisioning a tenant writes one tuple for each worker in that tenant only",
	"ST-SUP-RC27-OC13-T01 Provision gives each first administrator the admin relation in the new tenant only, which the relay writes to SpiceDB",
	"ST-SUP-RC27-OC18-T01 Provision relates the tenant resource to the service-level resource, so the first administrators read the rows of the tenant",
	"ST-SUP-RC35-OC13-T06 The reconcile at start gives a tenant of an earlier release each worker's tuple and deletes the tuple of a removed worker",
	"ST-SUP-RC20-OC48-T01 A secret field is written by a request, never answered, and kept by a write that leaves it out",
	"ST-SUP-RC32-OC20-T01 A command fill reads a readable secret and checks a compare-only one",
	"ST-SUP-RP10-LC44-T03 A sealed value copied to another order does not open in the generated service",
	"ST-SUP-RP10-LC46-T02 After a key rotation the generated controller moves each sealed value to the new key",
	"ST-SUP-RP03-LC16-T03 The generated service writes the lines of a failed charge, the re-seal job and a refused step of the migration job as JSON lines with stego attributes",
}

// secretStoredCheck is the check of the generated service that proves that a secret field is never stored in clear
// (ST-DECL-UC05-R06, decision ST-DECL-Q44).
const secretStoredCheck = "ST-DECL-UC05-R06-T02 A secret field is never stored"

// The checks of the generated service that prove the UC requirements of the tenant provisioning (ST-DECL-UC10),
// which TestRuntimeWiring runs after those of wiringCheckIDs.
const (
	provisionFirstCheck = "ST-DECL-UC10-R04-T02 An operator provisions the first tenant of an empty service"
	provisionDecided    = "ST-DECL-UC10-R01-T01 A caller without the provision permission cannot provision a tenant"
	provisionAudited    = "ST-DECL-UC10-R02-T01 A provision and a retire each leave one audit row in their transaction"
	provisionGated      = "ST-DECL-UC10-R04-T01 A request for an unknown or retired tenant is refused before any handler"
	provisionWorkers    = "ST-DECL-UC10-R03-T01 A provisioned tenant gives each worker its tuple"
	provisionRetired    = "ST-DECL-UC10-R05-T01 A retired tenant's rows stay and its workers stop"
	provisionListed     = "ST-DECL-UC10-R06-T01 Workers visit only provisioned tenants"
)

// withoutRateLimits gives a declaration in block style without the rate limits of the service, of each collection and of
// each query.
func withoutRateLimits(t *testing.T, declaration string) string {
	t.Helper()
	var kept []string
	inside := -1
	for _, line := range strings.Split(declaration, "\n") {
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if inside >= 0 && indent > inside {
			continue
		}
		inside = -1
		if key := strings.TrimSpace(line); key == "rate_limits:" || strings.HasPrefix(key, "rate_limit: ") {
			inside = indent
			continue
		}
		kept = append(kept, line)
	}
	if len(kept) == strings.Count(declaration, "\n")+1 {
		t.Fatal("the declaration states no rate limits")
	}
	return strings.Join(kept, "\n")
}

// TestRuntimeWiring generates the test service with stego apply, builds it with the pinned Go, and runs the check of
// testdata/runtime_wiring/check in its module once: the check runs the migration job and the service binary against
// a PostgreSQL container of localtest for this test alone (tlsPostgres), a local SpiceDB container and the local Kafka broker of
// kafkatest, and sends collection calls, one command and one query over HTTP. A missing server fails the test: a
// missing result is not a pass.
func TestRuntimeWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	postgres := tlsPostgres(t)
	stego := stegoBinary(t)
	// The next release adds the entity Tag with no schema step, and declares its three modes out of order, which the
	// check of ST-GEN-INV26 starts it with. Its apply and build run beside the apply and build of the first release:
	// no step needs its binary before the check.
	next := newWiringProject(t, stego, runtimeArchetype)
	declaration := next.read("service.yaml")
	next.write("service.yaml", strings.Replace(declaration, "entities:\n", "modes: [controller, api, worker]\nentities:\n  - name: Tag\n    fields:\n      - {name: label, type: string}\n", 1))
	next.mustQualifyFills()
	nextBinary := filepath.Join(next.dir, "bin", "service")
	nextBuilt := buildBeside(t, func() error { return next.release(nextBinary) })
	p := newWiringProject(t, stego, runtimeArchetype)
	p.applyWithAfterSlot()
	// The check is the files of testdata/runtime_wiring/check: the wiring checks and the checks of the secret fields.
	for _, name := range []string{"wiring_test.go", "secret_test.go"} {
		check, err := os.ReadFile(filepath.Join(wiringFixture, "check", name))
		if err != nil {
			t.Fatal(err)
		}
		p.write("out/wiringcheck/"+name, string(check))
	}
	p.useLocalRuntime()
	p.goCommand("mod", "tidy")
	// Build before vet so both commands can use the same compiled packages.
	// The independent services still build in parallel.
	binary := filepath.Join(p.dir, "bin", "service")
	p.goCommand("build", "-trimpath", "-ldflags=-w", "-o", binary, "./out")
	p.goCommand("vet", "-trimpath", "./out/...")
	t.Run("ST-SUP-RC18-OC31-T03 The generated service links no test support of the runtime library", func(t *testing.T) {
		cmd := exec.Command(wiringPinnedGo(), "list", "-deps", "./out")
		cmd.Dir = p.dir
		cmd.Env = localtest.GoEnv(wiringPath(), "GOFLAGS=-mod=mod")
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("go list -deps ./out: %v\n%s", err, output)
		}
		deps := strings.Fields(string(output))
		if !slices.Contains(deps, "github.com/910-software-solutions/stego/registry/runtime/outbox/kafkaoutbox") {
			t.Fatalf("the generated service does not link the Kafka destination, so the check proves nothing:\n%s", output)
		}
		for _, dep := range deps {
			if strings.HasSuffix(dep, "/kafkatest") || strings.HasSuffix(dep, "/pgtest") || strings.HasSuffix(dep, "/authntest") ||
				strings.HasSuffix(dep, "/typetest") {
				t.Errorf("the generated service links the test support %s", dep)
			}
		}
	})
	t.Run("ST-SUP-RC32-OC21-T01 The key ring of the secret fields reaches the api and worker pods only", func(t *testing.T) {
		requirements := p.read("deploy/platform-requirements.yaml")
		if !strings.Contains(requirements, "wiring-shop-secret-key-ring") || !strings.Contains(requirements, "STEGO_SECRET_KEY_RING_FILE") {
			t.Fatalf("the platform requirements do not list the key ring and its variable:\n%s", requirements)
		}
		for _, file := range []string{"deploy/base/deployment.yaml", "deploy/base/worker-deployment.yaml"} {
			if !strings.Contains(p.read(file), "STEGO_SECRET_KEY_RING_FILE") {
				t.Errorf("%s does not wire STEGO_SECRET_KEY_RING_FILE", file)
			}
		}
		for _, file := range []string{"deploy/components/secret-files/mount-files.yaml", "deploy/components/secret-files/mount-worker-files.yaml"} {
			if !strings.Contains(p.read(file), "secretName: wiring-shop-secret-key-ring") {
				t.Errorf("%s does not mount the key ring", file)
			}
		}
		if job := p.read("deploy/base/migration-job.yaml"); strings.Contains(job, "SECRET_KEY_RING") || strings.Contains(job, "secret-key-ring") {
			t.Error("the migration Job reads the key ring")
		}
	})
	// A service on the runtime data path needs all three modes: declared modes without worker and controller are
	// refused by validate, naming the features that need them (ST-DECL-INV89).
	subset := newWiringProject(t, stego, runtimeArchetype)
	subset.write("service.yaml", strings.Replace(subset.read("service.yaml"), "entities:\n", "modes: [api]\nentities:\n", 1))
	t.Run("ST-DECL-INV89-T Declared modes that leave out a mode the declared features need are refused", func(t *testing.T) {
		output, err := subset.stegoRun("validate")
		if err == nil || !strings.Contains(output, "[mode-needed] modes") || !strings.Contains(output, "do not hold worker,") ||
			!strings.Contains(output, "do not hold controller,") || !strings.Contains(output, "outbox relay") {
			t.Fatalf("stego validate of the modes [api] gave %v, want the faults of worker and controller:\n%s", err, output)
		}
	})
	// The next release is built beside the steps above; the check needs its binary.
	if err := nextBuilt(); err != nil {
		t.Fatalf("the next release: %v", err)
	}
	endpoint, key := startWiringSpiceDB(t)
	output, runErr := runTLSCheck(t, p.dir, "./out/wiringcheck", localtest.GoEnv(wiringPath(), postgres, "STEGO_TEST_SPICEDB="+endpoint, "STEGO_TEST_SPICEDB_KEY="+key, "STEGO_WIRING_BINARY="+binary,
		"STEGO_WIRING_NEXT_BINARY="+nextBinary),
		"-test.count=1", "-test.timeout=480s", "-test.v", "-test.run", "^TestWiring$")
	passed := func(t *testing.T, id string) {
		t.Helper()
		name := strings.ReplaceAll(id, " ", "_")
		if runErr != nil || !strings.Contains(string(output), "--- PASS: TestWiring/"+name+" ") {
			t.Fatalf("the check %s of the generated service did not run and pass (go test: %v):\n%s", strings.SplitN(id, " ", 2)[0], runErr, output)
		}
	}
	for _, id := range wiringCheckIDs {
		t.Run(id, func(t *testing.T) { passed(t, id) })
	}
	t.Run(provisionFirstCheck, func(t *testing.T) { passed(t, provisionFirstCheck) })
	t.Run(provisionDecided, func(t *testing.T) { passed(t, provisionDecided) })
	t.Run(provisionAudited, func(t *testing.T) { passed(t, provisionAudited) })
	t.Run(provisionGated, func(t *testing.T) { passed(t, provisionGated) })
	t.Run(provisionWorkers, func(t *testing.T) { passed(t, provisionWorkers) })
	t.Run(provisionRetired, func(t *testing.T) { passed(t, provisionRetired) })
	t.Run(provisionListed, func(t *testing.T) { passed(t, provisionListed) })
	t.Run(modesCheck, func(t *testing.T) { passed(t, modesCheck) })
	t.Run(secretStoredCheck, func(t *testing.T) { passed(t, secretStoredCheck) })
}

// modesCheck is the check of the generated service that starts the binary with no mode option, with --mode api and
// with --mode api --mode worker, and the refused starts of the modes (ST-GEN-INV26).
const modesCheck = "ST-GEN-INV26-T The assembler wires each declared mode as a named set in one binary that a repeatable mode flag selects"

func TestKeyRingWiring(t *testing.T) {
	t.Run("ST-SUP-RP14-LC12-T02 A service with a pii field reads the key ring, and the controller seals each open seal under its lease", func(t *testing.T) {
		service := func(sensitivity string) *types.ServiceDeclaration {
			return &types.ServiceDeclaration{Entities: []types.Entity{{Name: "Member", Fields: []types.Field{{Name: "email", Type: types.FieldTypeString, Sensitivity: sensitivity}}}},
				SchemaChanges: []types.SchemaChange{{ID: "member-email-seal", Kind: "seal", Entity: "Member", Field: "email", From: "pii"}, {ID: "member-code-seal", Kind: "seal", Entity: "Member", Field: "code"}},
				SchemaHistory: []types.SchemaStep{{Change: "member-email-seal", Phase: "expand"}, {Change: "member-code-seal", Phase: "expand"}, {Change: "member-code-seal", Phase: "contract"}}}
		}
		for _, c := range []struct {
			sensitivity string
			ring        bool
		}{{"pii", true}, {"secret", true}, {"", false}, {"public", false}} {
			ring, seals := sealing(service(c.sensitivity))
			if ring != c.ring || !slices.Equal(seals, []string{"member-email-seal"}) {
				t.Errorf("a field of the sensitivity %q gives the ring %t and the open seals %v; want %t and member-email-seal alone", c.sensitivity, ring, seals, c.ring)
			}
		}
		withRing, err := renderRuntimeWiring(runtimeWiringData{Ring: true, Seals: []string{"member-email-seal"}})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{`"github.com/910-software-solutions/stego/registry/runtime/sealed"`, "service.ReadKeyRing()", "settings.Ring = ring", "KeyRing: true",
			"Seal: svcstorage.SealColumns", `SealLeases: []string{"member-email-seal"}`} {
			if !strings.Contains(string(withRing), want) {
				t.Errorf("the wiring of a service with a pii field and an open seal does not hold %s", want)
			}
		}
		plain, err := renderRuntimeWiring(runtimeWiringData{})
		if err != nil {
			t.Fatal(err)
		}
		for _, gone := range []string{"registry/runtime/sealed", "ReadKeyRing", "KeyRing:", "SealColumns", "SealLeases"} {
			if strings.Contains(string(plain), gone) {
				t.Errorf("the wiring of a service with no secret and no pii field holds %s", gone)
			}
		}
	})
}

func TestCommandSecretRing(t *testing.T) {
	t.Run("ST-SUP-RC32-OC21-T03 A service whose command message has a member marked debug_redact reads the key ring", func(t *testing.T) {
		proto := func(option string) gen.Context {
			return gen.Context{ComponentConfig: map[string]any{"proto_files": []any{map[string]any{"path": "proto/keys.proto", "import_path": "keys/v1/keys.proto"}}},
				ModuleName: "example.com/keys", OutDirName: "out", OutputNamespace: "commands",
				Inputs: map[string][]byte{"proto/keys.proto": []byte("syntax = \"proto3\";\npackage keys.v1;\nmessage Key { string value = 1" + option + "; }\n" +
					"message IssueKeyRequest { string label = 1; }\nmessage IssueKeyResponse { map<string, Key> keys = 1; }\n")}}
		}
		for _, c := range []struct {
			option string
			ring   bool
		}{{" [debug_redact = true]", true}, {" [debug_redact = false]", false}, {"", false}} {
			ring, err := commandSecrets(proto(c.option))
			if err != nil || ring != c.ring {
				t.Errorf("a member of a map value of a response with the option %q gives the ring %t (%v), want %t", c.option, ring, err, c.ring)
			}
		}
		if ring, err := commandSecrets(gen.Context{}); err != nil || ring {
			t.Errorf("a service with no command component gives the ring %t (%v), want false", ring, err)
		}
	})
}

func TestUnmarkedSecretMembers(t *testing.T) {
	t.Run("ST-SUP-RC32-OC28-T01 Validate warns of a command request member with the name of a secret field of a written entity and no debug_redact", func(t *testing.T) {
		ctx := gen.Context{ComponentConfig: map[string]any{"proto_files": []any{map[string]any{"path": "proto/pay.proto", "import_path": "pay/v1/pay.proto"}}},
			ModuleName: "example.com/pay", OutDirName: "out", OutputNamespace: "commands",
			Inputs: map[string][]byte{"proto/pay.proto": []byte("syntax = \"proto3\";\npackage pay.v1;\n" +
				"message VerifyPayoutRequest { string payout_account_id = 1; string payout_pin = 2; string note = 3; string iban = 4; }\nmessage VerifyPayoutResponse { bool verified = 1; }\n" +
				"message ResetPinRequest { string payout_pin = 1 [debug_redact = true]; }\nmessage ResetPinResponse {}\n")}}
		service := &types.ServiceDeclaration{
			Entities: []types.Entity{{Name: "PayoutAccount", Fields: []types.Field{{Name: "payout_pin", Type: types.FieldTypeString, Sensitivity: "secret", CompareOnly: true},
				{Name: "iban", Type: types.FieldTypeString, Sensitivity: "pii"}, {Name: "note", Type: types.FieldTypeString}}}},
			Commands: []types.Command{{Name: "verify-payout", Writes: []string{"PayoutAccount"}}, {Name: "reset-pin", Writes: []string{"PayoutAccount"}}},
		}
		warnings := unmarkedSecretMembers(service, ctx)
		if len(warnings) != 1 || warnings[0].Rule != "unmarked-secret-member" || warnings[0].Path != "commands[0]" || warnings[0].Found != "payout_pin" ||
			!strings.Contains(warnings[0].Message, "[debug_redact = true]") {
			t.Fatalf("the warnings are %+v, want one unmarked-secret-member of payout_pin at commands[0]", warnings)
		}
		// A command that does not write the entity gets no warning.
		service.Commands[0].Writes = []string{"Other"}
		if warnings := unmarkedSecretMembers(service, ctx); len(warnings) != 0 {
			t.Errorf("a command that does not write the entity gets %+v", warnings)
		}
	})
}

func TestRelateWiring(t *testing.T) {
	t.Run("ST-SUP-RC01-OC52-T02 The wiring of a relate step gives the relate job its changes and the migration job its lease", func(t *testing.T) {
		svc := &types.ServiceDeclaration{
			SchemaChanges: []types.SchemaChange{{ID: "payout-tenant-relate", Kind: "relate", Entity: "Payout", Relation: "tenant"},
				{ID: "payout-note-add", Kind: "add", Entity: "Payout", Field: "note"}},
			SchemaHistory: []types.SchemaStep{{Change: "payout-note-add", Phase: "expand"}, {Change: "payout-tenant-relate", Phase: "expand"}}}
		if got := relating(svc); !slices.Equal(got, []string{"payout-tenant-relate"}) {
			t.Fatalf("the relate steps of the declaration are %v, want payout-tenant-relate alone", got)
		}
		wiring, err := renderRuntimeWiring(runtimeWiringData{Seals: []string{"member-email-seal"}, Relates: relating(svc)})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"Relate: svcstorage.RelateChanges", `SealLeases: []string{"member-email-seal", "payout-tenant-relate"}`} {
			if !strings.Contains(string(wiring), want) {
				t.Errorf("the wiring of a service with a relate step does not hold %s", want)
			}
		}
		none, err := renderRuntimeWiring(runtimeWiringData{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(none), "RelateChanges") || strings.Contains(string(none), "SealLeases") {
			t.Error("the wiring of a service with no relate step and no seal names the relate job or a backfill lease")
		}
	})
}

func TestDuplicateCountWiring(t *testing.T) {
	t.Run("ST-SUP-RC01-OC35-T02 The wiring gives the migration job the duplicate count of each open unique change of a declared invariant, and none after its contract step", func(t *testing.T) {
		invariants := []types.DeclaredInvariant{{Name: "site_name_eu", Kind: "unique", On: "Site", By: []string{"name"}, Where: "region = 'eu'"},
			{Name: "site_code", Kind: "unique", On: "Site", By: []string{"code"}}}
		entities := []types.Entity{{Name: "Site", Fields: []types.Field{{Name: "name", Type: "string"}, {Name: "code", Type: "string"}, {Name: "slug", Type: "string", Unique: true}}}}
		changes := []types.SchemaChange{{ID: "site-name-eu-unique", Kind: "unique", Entity: "Site", Field: "site_name_eu"},
			{ID: "site-code-unique", Kind: "unique", Entity: "Site", Field: "site_code"},
			{ID: "site-slug-unique", Kind: "unique", Entity: "Site", Field: "slug"}}
		svc := &types.ServiceDeclaration{Entities: entities, Invariants: invariants, SchemaChanges: changes,
			SchemaHistory: []types.SchemaStep{{Change: "site-code-unique", Phase: "expand"}, {Change: "site-slug-unique", Phase: "expand"},
				{Change: "site-name-eu-unique", Phase: "expand"}, {Change: "site-code-unique", Phase: "contract"}}}
		// The unique of the field slug builds its index at expand and has no backfill (ST-GEN-Q48); site-code-unique is
		// past its contract step; site-name-eu-unique alone is open.
		if got := duplicateCounts(svc); !slices.Equal(got, []string{"site-name-eu-unique"}) {
			t.Fatalf("the open unique changes of a declared invariant are %v, want site-name-eu-unique alone", got)
		}
		var data runtimeWiringData
		data.schemaSteps(svc)
		wiring, err := renderRuntimeWiring(data)
		if err != nil {
			t.Fatal(err)
		}
		text := string(wiring)
		loop := strings.Index(text, "range svcstorage.BackfillDuplicates")
		migrate := strings.LastIndex(text, "return service.Migration{")
		copies := strings.Index(text, "service.CopyBackfills(svcstorage.BackfillCopies, tenantSchema)")
		if loop < 0 || copies < 0 || migrate < 0 || !(copies < loop && loop < migrate) {
			t.Fatalf("the migration job of the wiring does not add the duplicate counts to its backfills after the copies and before the job runs:\n%s", text)
		}
		body := text[loop:migrate]
		for _, want := range []string{"d.Step(tenantSchema)", "key, parts := d.Settings()",
			"backfills = append(backfills, service.Backfill{Change: d.Change, Step: step, Table: d.Table,",
			"Settings: lease.BackfillSettings{Key: key, KeyParts: parts, Pause: service.BackfillPause, TargetBatchTime: svcstorage.DuplicateBatchTime}})"} {
			if !strings.Contains(body, want) {
				t.Errorf("the duplicate count of the migration job does not hold %s:\n%s", want, body)
			}
		}
		if !strings.Contains(text[migrate:], "Backfills: backfills,") {
			t.Error("the migration job does not run the backfills it holds")
		}
		// After the contract step no backfill counts: the release of the contract step has no BackfillDuplicates.
		svc.SchemaHistory = append(svc.SchemaHistory, types.SchemaStep{Change: "site-name-eu-unique", Phase: "contract"})
		if got := duplicateCounts(svc); len(got) != 0 {
			t.Errorf("after the contract steps the open unique changes are %v, want none", got)
		}
		none, err := renderRuntimeWiring(runtimeWiringData{})
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(none), "BackfillDuplicates") {
			t.Error("the wiring of a service with no open unique change of a declared invariant names BackfillDuplicates")
		}
	})
}
