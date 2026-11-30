package idempotency

import (
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

//go:embed testdata/emitted_test.go
var emittedTests []byte

// pinnedGo is the Go command that builds the emitted package: STEGO_TEST_PINNED_GO, else bin/go of the SDK that
// runs the test.
func pinnedGo() string {
	if name := os.Getenv("STEGO_TEST_PINNED_GO"); name != "" {
		return name
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

// emittedProject writes the emitted package of the test declaration, with testdata/emitted_test.go beside it, into
// a module that requires the runtime library from this repository's registry/runtime folder, and vets it.
func emittedProject(t *testing.T) string {
	t.Helper()
	files := generated(t, todoContext([]types.Operation{types.OpCreate, types.OpPatch}, "48h", todoBase))
	project := t.TempDir()
	write := func(name string, data []byte) {
		full := filepath.Join(project, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for name, data := range files {
		write(name, data)
	}
	write("internal/idempotency/emitted_test.go", emittedTests)
	runtimeFolder, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(runtimeFolder, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	write("go.sum", sums)
	write("go.mod", []byte("module example.com/idempotency-test\n\ngo "+new(Generator).MinimumGoVersion()+
		"\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.1.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => "+runtimeFolder+"\n"))
	for _, args := range [][]string{{"mod", "tidy"}, {"vet", "./..."}} {
		goCommand(t, project, nil, args...)
	}
	localtest.CheckSums(t, project)
	return project
}

func goCommand(t *testing.T, project string, env []string, args ...string) string {
	t.Helper()
	cmd := exec.Command(pinnedGo(), args...)
	cmd.Dir = project
	cmd.Env = localtest.GoEnv(append([]string{"GOFLAGS=-mod=mod"}, env...)...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, output)
	}
	t.Log(string(output))
	return string(output)
}

// runEmitted runs one subtest of testdata/emitted_test.go in the emitted module. A test that needs PostgreSQL
// takes the local PostgreSQL server of localtest, and fails when it cannot start: a missing result is not a pass.
func runEmitted(t *testing.T, project, id string, postgres bool) {
	t.Helper()
	var env []string
	if postgres {
		env = localtest.PostgresEnv(t)
	}
	output := goCommand(t, project, env, "test", "-count=1", "-timeout=60s", "-v", "-run", "^TestEmitted$/^"+id+"_", "./internal/idempotency")
	if !ownPass(output, "TestEmitted", id) {
		t.Fatalf("the emitted test %s did not run and pass:\n%s", id, output)
	}
}

func TestEmittedPackage(t *testing.T) {
	project := emittedProject(t)
	t.Run("ST-SUP-RC30-OC03-T01 The fingerprint covers the method, the path and the canonical body", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC03-T01", false)
	})
	t.Run("ST-SUP-RC30-OC03-T02 The query string is not in the fingerprint", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC03-T02", false)
	})
	t.Run("ST-SUP-RC30-OC03-T03 Only declared fields are canonicalised", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC03-T03", false)
	})
	t.Run("ST-SUP-RC30-OC04-T04 The emitted migration makes the key table scoped by tenant, principal and key", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC04-T04", true)
	})
	t.Run("ST-SUP-RC30-OC04-T06 The purge job deletes the expired key rows and keeps the live ones", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC04-T06", true)
	})
	t.Run("ST-SUP-RC30-OC05-T01 A 5xx, 429 or 503 response keeps no key row, and the row rolls back with the write", func(t *testing.T) {
		runEmitted(t, project, "ST-SUP-RC30-OC05-T01", true)
	})
}

// ownPass tells whether output, the text of go test -v, holds the pass line of the subtest of id itself, directly
// under a test whose name matches parent, a regular expression. A subtest one level down has the same name prefix,
// but go test indents its line four more spaces, so its pass never counts as the pass of its parent
// (ST-STD-CODE-R07).
func ownPass(output, parent, id string) bool {
	return regexp.MustCompile(`(?m)^    --- PASS: ` + parent + `/` + regexp.QuoteMeta(id) + `_`).MatchString(output)
}

func TestOwnPass(t *testing.T) {
	t.Run("ST-STD-CODE-R07-T08 In the idempotency wrapper, a pass of a subtest under the subtest of a record is not its pass", func(t *testing.T) {
		output := "=== RUN   TestEmitted/ST-X-T01_a\n        --- PASS: TestEmitted/ST-X-T01_a/child (0.00s)\n    --- FAIL: TestEmitted/ST-X-T01_a (0.00s)\n" +
			"    --- PASS: TestEmitted/ST-X-T02_b (0.00s)\n        --- FAIL: TestEmitted/ST-X-T02_b/child (0.00s)\n    --- PASS: TestEmitted/ST-X-T03_c/d (0.00s)\n"
		if ownPass(output, "TestEmitted", "ST-X-T01") {
			t.Fatal("a failed subtest counts as passed because a subtest under it passed")
		}
		if !ownPass(output, "TestEmitted", "ST-X-T02") || !ownPass(output, "TestEmitted", "ST-X-T03") {
			t.Fatal("a passed subtest, also one whose title holds a slash, does not count as passed")
		}
	})
}
