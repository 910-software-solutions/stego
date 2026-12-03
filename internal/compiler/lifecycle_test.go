package compiler

import (
	"bytes"
	_ "embed"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
)

//go:embed testdata/http_diagnostics_test.go
var httpDiagnosticsTests []byte

//go:embed testdata/service_failure_test.go
var serviceFailureTests []byte

//go:embed testdata/http_lifecycle_test.go
var httpLifecycleTests []byte

//go:embed testdata/http_tls_test.go
var httpTLSTests []byte

//go:embed testdata/start_stages_test.go
var startStagesTests []byte

func TestGeneratedHTTPLifecycle(t *testing.T) {
	t.Parallel()
	files, err := Assemble(AssemblerInput{
		ModuleName: "example.com/http-lifecycle", GoVersion: "1.26.11",
		Wirings: []ComponentWiring{{Name: "api", Wiring: &gen.Wiring{
			Routes: []string{`mux.Handle("/", http.NotFoundHandler())`},
		}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(project, file.Path), file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "main_test.go"), httpLifecycleTests, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "failure_test.go"), serviceFailureTests, 0644); err != nil {
		t.Fatal(err)
	}
	// The one form of the lines of the runtime: the checks read each record with a copy of its Check
	// (registry/runtime/internal/logline; walkthrough 25, L-1).
	form, err := os.ReadFile(filepath.Join("..", "..", "registry", "runtime", "internal", "logline", "logline.go"))
	if err != nil {
		t.Fatal(err)
	}
	form = bytes.Replace(form, []byte("\npackage logline\n"), []byte("\npackage main\n"), 1)
	form = bytes.Replace(form, []byte("\nfunc Check(line []byte) error {"), []byte("\nfunc CheckLine(line []byte) error {"), 1)
	if err := os.WriteFile(filepath.Join(project, "logline_test.go"), form, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "diagnostics_test.go"), httpDiagnosticsTests, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "tls_test.go"), httpTLSTests, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "stages_test.go"), startStagesTests, 0644); err != nil {
		t.Fatal(err)
	}
	// The stage lines run in their own subtest below, so that its record holds their outcome.
	command := exec.Command("go", "test", "-race", "-mod=readonly", "-timeout=20s", "-skip", "^TestStartStageLines$", "./...")
	command.Dir = project
	command.Env = localtest.GoEnv()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generated HTTP lifecycle: %v\n%s", err, output)
	}
	t.Run("ST-GEN-INV16-T The emitted failure record never formats its cause", func(t *testing.T) {
		// The failure tests of the generated project, run on their own so that
		// this record's outcome is theirs.
		command := exec.Command("go", "test", "-race", "-mod=readonly", "-timeout=20s", "-count=1", "-run", "^(TestFailureRecordDoesNotFormatCause|TestFailureOutputHasDeadline|TestFailureOutputDoesNotRetry|TestFailureTaskNamesAreData)$", "-v", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestFailureRecordDoesNotFormatCause") {
			t.Fatalf("generated failure record: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC02-OC57-T02 The failure record names a fault class and object of the strict form and drops any other", func(t *testing.T) {
		command := exec.Command("go", "test", "-race", "-mod=readonly", "-timeout=20s", "-count=1", "-run", "^TestFailureRecordFaultClass$", "-v", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestFailureRecordFaultClass/ST-SUP-RC02-OC57-T02") {
			t.Fatalf("generated failure record: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RC02-OC57-T03 The failure record names the remedy of a classified fault, a fixed text of printable ASCII, and drops any other", func(t *testing.T) {
		command := exec.Command("go", "test", "-race", "-mod=readonly", "-timeout=20s", "-count=1", "-run", "^TestFailureRecordRemedy$", "-v", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestFailureRecordRemedy/ST-SUP-RC02-OC57-T03") {
			t.Fatalf("generated failure record: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RP03-LC16-T14 The emitted main logs the duration of each stage of the start once the server listens", func(t *testing.T) {
		main := ""
		for _, file := range files {
			if file.Path == "main.go" {
				main = string(file.Bytes())
			}
		}
		listening := strings.Index(main, `"service.listening"`)
		if listening < 0 || !strings.Contains(main[listening:], "stegoLogStartStages(ctx)") ||
			!strings.Contains(main, "stegoStartStage(stegoStage)") || !strings.Contains(main, `stegoStartStage("http.handler")`) ||
			!strings.Contains(main, "func main() {\n\tstegoMainStarted = time.Now()\n") {
			t.Fatal("the emitted main does not mark the stages of its start and log them after the listener line")
		}
		command := exec.Command("go", "test", "-race", "-mod=readonly", "-timeout=20s", "-count=1", "-run", "^TestStartStageLines$", "-v", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil || !strings.Contains(string(output), "--- PASS: TestStartStageLines") {
			t.Fatalf("generated stage lines: %v\n%s", err, output)
		}
	})
	if os.Getenv("STEGO_CROSS_COMPILE") == "1" {
		for _, target := range []struct{ os, arch string }{{"windows", "amd64"}, {"darwin", "arm64"}} {
			command := exec.Command("go", "test", "-c", "-mod=readonly", "-o", filepath.Join(t.TempDir(), "http-test"))
			command.Dir = project
			command.Env = localtest.GoEnv("CGO_ENABLED=0", "GOOS="+target.os, "GOARCH="+target.arch)
			if output, err := command.CombinedOutput(); err != nil {
				t.Fatalf("generated HTTP cross compilation for %s/%s: %v\n%s", target.os, target.arch, err, output)
			}
		}
	}
}

func TestConstructorFailureReturnsAfterCleanup(t *testing.T) {
	t.Parallel()
	input := AssemblerInput{
		ModuleName: "example.com/lifecycle", GoVersion: "1.26.11",
		Wirings: []ComponentWiring{{Name: "api", Wiring: &gen.Wiring{
			Imports:                 []string{"internal/api"},
			Constructors:            []string{"api.NewHandle()", "api.NewBroken(handle)"},
			ConstructorDeps:         map[int][]string{1: {"handle"}},
			ConstructorReturnsError: map[int]bool{0: true, 1: true},
			ConstructorDeferCalls:   map[int]string{0: "Close()"},
			Routes:                  []string{`mux.Handle("/", broken)`},
		}}},
	}
	files, err := Assemble(input)
	if err != nil {
		t.Fatal(err)
	}
	project := t.TempDir()
	for _, file := range files {
		if err := os.WriteFile(filepath.Join(project, file.Path), file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(project, "internal/api"), 0755); err != nil {
		t.Fatal(err)
	}
	api := `package api
import ("errors"; "net/http")
var ErrStartup = errors.New("startup failed")
var Closed bool
var FailStartup = true
type Handle struct{}
func NewHandle() (*Handle, error) { return &Handle{}, nil }
func (h *Handle) Close() { Closed = true }
func NewBroken(h *Handle) (http.Handler, error) {
  if FailStartup { return nil, ErrStartup }
  return http.NotFoundHandler(), nil
}
`
	check := `package main
import ("errors"; "net"; "strconv"; "testing"; "example.com/lifecycle/internal/api")
func TestStartupFailure(t *testing.T) {
  api.FailStartup = true
  api.Closed = false
  if err := run(); !errors.Is(err, api.ErrStartup) { t.Fatalf("lost error: %v", err) }
  if !api.Closed { t.Fatal("earlier constructor resource was not closed") }
}
func TestListenFailure(t *testing.T) {
  listener, err := net.Listen("tcp", "127.0.0.1:0")
  if err != nil { t.Fatal(err) }
  defer listener.Close()
  t.Setenv("PORT", strconv.Itoa(listener.Addr().(*net.TCPAddr).Port))
  api.FailStartup = false
  api.Closed = false
  if err := run(); err == nil { t.Fatal("occupied port returned success") }
  if !api.Closed { t.Fatal("listener failure skipped constructor cleanup") }
}
`
	for name, source := range map[string]string{"internal/api/api.go": api, "main_test.go": check} {
		if err := os.WriteFile(filepath.Join(project, name), []byte(source), 0644); err != nil {
			t.Fatal(err)
		}
	}
	command := exec.Command("go", "test", "-race", "-mod=readonly", "./...")
	command.Dir = project
	command.Env = localtest.GoEnv()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("generated startup test: %v\n%s", err, output)
	}
}

func TestConstructorErrorIndexMustExist(t *testing.T) {
	for _, index := range []int{-1, 1} {
		_, err := Assemble(AssemblerInput{
			ModuleName: "example.com/service", GoVersion: "1.26.11",
			Wirings: []ComponentWiring{{Name: "invalid", Wiring: &gen.Wiring{
				Constructors: []string{"api.New()"}, ConstructorReturnsError: map[int]bool{index: true},
			}}},
		})
		if err == nil {
			t.Errorf("accepted invalid constructor index %d", index)
		}
	}
}

func TestWiringReferencesUseGoSyntax(t *testing.T) {
	for _, test := range []struct {
		source string
		want   string
		found  bool
	}{
		{`mux.Handle("/", handler)`, `mux.Handle("/", handler2)`, true},
		{`mux.HandleFunc("/handler.Get", handler.Get)`, `mux.HandleFunc("/handler.Get", handler2.Get)`, true},
		{`mux.Handle("/handler.Get", other)`, `mux.Handle("/handler.Get", other)`, false},
		{`pkg.handler(other)`, `pkg.handler(other)`, false},
		{`wrap(handler), wrap(handler.Get)`, `wrap(handler2), wrap(handler2.Get)`, true},
	} {
		if got := containsIdentRef(test.source, "handler"); got != test.found {
			t.Errorf("reference detection for %s = %v", test.source, got)
		}
		if got := replaceIdentRef(test.source, "handler", "handler2"); got != test.want {
			t.Errorf("rename = %s, want %s", got, test.want)
		}
	}
}
