package oteltracing_test

import (
	"golang.org/x/mod/modfile"

	"bytes"
	_ "embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/httpclient"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/localtest"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

//go:embed testdata/http_diagnostics_test.go
var httpDiagnosticTests []byte

//go:embed testdata/config_test.go
var configTests []byte

//go:embed testdata/runtime_test.go
var runtimeTests []byte

//go:embed testdata/signals_test.go
var signalTests []byte

//go:embed testdata/service_test.go
var serviceTests []byte

//go:embed testdata/controller_trace_test.go
var controllerTraceTests []byte

//go:embed testdata/controller_test.go
var controllerTests []byte

//go:embed testdata/identity_test.go
var identityTests []byte

//go:embed testdata/client_test.go
var clientTests []byte

//go:embed testdata/http_client_test.go
var httpClientTests []byte

//go:embed testdata/http_client_transport_test.go
var httpClientTransportTests []byte

//go:embed testdata/command_test.go
var commandTests []byte

//go:embed testdata/database_test.go
var databaseTests []byte

//go:embed testdata/browser_test.go
var browserTests []byte

// browserSamplerVectors are the shared vectors of the TraceIdRatio rule that the browser test reads
// (ST-SUP-RC17-OC15-T03).
//
//go:embed testdata/browser_sampler_vectors.json
var browserSamplerVectors []byte

//go:embed testdata/startup_test.go
var startupTests []byte

//go:embed testdata/outbox_test.go
var outboxTests []byte

func TestGeneratedAuthKeyTelemetry(t *testing.T) { testGeneratedTracing(t, "^TestAuthKeyRefresh") }

func TestGeneratedStartupTelemetry(t *testing.T) { testGeneratedTracing(t, "^TestStartup") }

func TestGeneratedHTTPFinalStatus(t *testing.T) {
	testGeneratedTracing(t, "^TestHTTPFinalStatusObservation$")
}

func TestGeneratedTelemetryConfiguration(t *testing.T) {
	testGeneratedTracing(t, "^Test(Telemetry|DisabledAndInvalidSettings|TLSExportContextAndPrivacy)")
}

func TestGeneratedTracing(t *testing.T) { testGeneratedTracing(t, "") }

func TestGeneratedControllerTelemetry(t *testing.T) { testGeneratedTracing(t, "^TestController") }

func TestGeneratedBrowserRelay(t *testing.T) { testGeneratedTracing(t, "^TestBrowser") }

func TestGeneratedPostgresOperationTelemetry(t *testing.T) {
	testGeneratedTracing(t, "^(TestPostgresOperation|TestDatabaseSignals)")
}

func TestGeneratedDatabasePoolTelemetry(t *testing.T) {
	testGeneratedTracing(t, "^TestDatabasePoolMetrics")
}

func TestGeneratedCommandRoute(t *testing.T) {
	testGeneratedTracing(t, "^TestLocalCommandRoute")
}

// TestGeneratedRefusalCode runs ST-SUP-RC17-OC20-T06 of the generated tracing, with the runtime library of this
// commit: the access line of a refusal before the router holds its fixed problem code.
func TestGeneratedRefusalCode(t *testing.T) {
	t.Run("ST-SUP-RC17-OC20-T06 The access line of a refusal before the router holds its fixed problem code and no value", func(t *testing.T) {
		testGeneratedTracing(t, "^TestLocalAccessLineEdges$/^ST-SUP-RC17-OC20-T06")
	})
}

// TestGeneratedAccessLineHostileInput runs ST-SUP-RC17-OC20-T07 of the generated tracing, with the runtime library
// of this commit (security review of PR #14, I1).
func TestGeneratedAccessLineHostileInput(t *testing.T) {
	t.Run("ST-SUP-RC17-OC20-T07 The access line holds only a fixed code of the charset for hostile Authorization values, a forged or shadowed place, long codes and a panic, in the local and the OTLP modes", func(t *testing.T) {
		testGeneratedTracing(t, "^TestAccessLineHostileInput$")
	})
}

func TestGeneratedOutboxTelemetry(t *testing.T) {
	testGeneratedTracing(t, "^TestOutboxMetrics")
}

func testGeneratedTracing(t *testing.T, pattern string) {
	files, wiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "records"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.Render("web", "example.com/records/tracing", httpclient.FollowLinks)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, gen.File{Path: "tracing/startup_test.go", Content: startupTests}, gen.File{Path: "tracing/config_test.go", Content: configTests}, gen.File{Path: "tracing/browser_test.go", Content: browserTests}, gen.File{Path: "tracing/testdata/browser_sampler_vectors.json", Content: browserSamplerVectors}, gen.File{Path: "tracing/database_test.go", Content: databaseTests}, gen.File{Path: "tracing/command_test.go", Content: commandTests}, client, gen.File{Path: "tracing/http_client_test.go", Content: httpClientTests}, gen.File{Path: "tracing/http_client_transport_test.go", Content: httpClientTransportTests})
	files = append(files, gen.File{Path: "tracing/controller_trace_test.go", Content: controllerTraceTests}, gen.File{Path: "tracing/client_test.go", Content: clientTests}, gen.File{Path: "tracing/http_diagnostics_test.go", Content: httpDiagnosticTests}, gen.File{Path: "tracing/runtime_test.go", Content: runtimeTests}, gen.File{Path: "tracing/signals_test.go", Content: signalTests}, gen.File{Path: "tracing/service_test.go", Content: serviceTests}, gen.File{Path: "tracing/controller_test.go", Content: controllerTests}, gen.File{Path: "tracing/identity_test.go", Content: identityTests}, gen.File{Path: "tracing/outbox_test.go", Content: outboxTests})
	// The one form of the lines of the runtime: the checks read each local line with a copy of its Check
	// (registry/runtime/internal/logline; walkthrough 25, L-1).
	form, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "runtime", "internal", "logline", "logline.go"))
	if err != nil {
		t.Fatal(err)
	}
	form = bytes.Replace(form, []byte("\npackage logline\n"), []byte("\npackage tracing\n"), 1)
	form = bytes.Replace(form, []byte("\nfunc Check(line []byte) error {"), []byte("\nfunc CheckLine(line []byte) error {"), 1)
	files = append(files, gen.File{Path: "tracing/logline_test.go", Content: form})
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeMod, err := os.ReadFile(filepath.Join(runtimeDir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	runtimeGo := modfile.ModulePath(runtimeMod)
	if file, err := modfile.ParseLax("go.mod", runtimeMod, nil); err != nil || file.Go == nil {
		t.Fatalf("the go.mod of the runtime library has no go version: %v", err)
	} else {
		runtimeGo = file.Go.Version
	}
	var module strings.Builder
	// The go version of the runtime library, which a service requires.
	module.WriteString("module example.com/records\ngo " + runtimeGo + "\nrequire (\n")
	var names []string
	for name := range wiring.GoModRequires {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&module, "%s %s\n", name, wiring.GoModRequires[name])
	}
	// The generated access line reads the fixed error code through the otel package of the runtime library, which a
	// service requires at its archetype pin; the test takes the runtime of this commit.
	module.WriteString("github.com/910-software-solutions/stego/registry/runtime v0.0.0\n)\n")
	module.WriteString("replace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir + "\n")
	files = append(files, gen.File{Path: "go.mod", Content: []byte(module.String())})
	project := t.TempDir()
	for _, file := range files {
		name := filepath.Join(project, file.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Content, 0644); err != nil {
			t.Fatal(err)
		}
	}
	commands := [][]string{{"mod", "tidy", "-go=" + runtimeGo}}
	if pattern == "" {
		commands = append(commands, []string{"vet", "./..."})
	}
	testArgs := []string{"test", "-race", "-count=1", "-timeout=60s"}
	if pattern != "" {
		testArgs = append(testArgs, "-run", pattern)
	}
	controllerCheck := pattern == "^TestController"
	// A pattern of one subtest must run it: the output must show that it passed.
	parent, subtest, oneSubtest := strings.Cut(pattern, "/^")
	parent = strings.Trim(parent, "^$")
	if controllerCheck || oneSubtest {
		testArgs = append(testArgs, "-v")
	}
	commands = append(commands, append(testArgs, "./..."))
	for _, args := range commands {
		command := exec.Command("go", args...)
		command.Dir = project
		command.Env = localtest.GoEnv()
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("generated tracing %v: %v\n%s", args, err, output)
		} else if controllerCheck && args[0] == "test" {
			for _, name := range []string{"TestControllerTraceBoundaries", "TestControllerTraceBoundaries/0", "TestControllerTraceBoundaries/1"} {
				if !strings.Contains(string(output), "--- PASS: "+name+" ") {
					t.Fatalf("required trace result is absent: %s\n%s", name, output)
				}
			}
			if strings.Contains(string(output), "--- SKIP:") {
				t.Fatalf("controller trace check skipped a case: %s", output)
			}
			t.Logf("generated controller trace results:\n%s", output)
		} else if oneSubtest && args[0] == "test" && (!strings.Contains(string(output), "--- PASS: "+parent+"/"+subtest) || strings.Contains(string(output), "--- SKIP:")) {
			t.Fatalf("the subtest %s of %s did not run and pass:\n%s", subtest, parent, output)
		}
		if args[0] == "mod" {
			localtest.CheckSums(t, project)
		}
	}
	if os.Getenv("STEGO_BENCH_DATABASE") == "1" {
		command := exec.Command("go", "test", "-run=^$", "-bench=^BenchmarkDatabaseSignals$", "-benchtime=200ms", "-count=3", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("database benchmark: %v %s", err, output)
		}
		t.Logf("%s", output)
	}
	if os.Getenv("STEGO_BENCH_CLIENT") == "1" {
		command := exec.Command("go", "test", "-run=^$", "-bench=^Benchmark(ClientSignals|HTTPClientSignals|HTTPTracing|CommandSignals)$", "-benchtime=200ms", "-count=3", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("client benchmark: %v %s", err, output)
		}
		t.Logf("%s", output)
	}
	if os.Getenv("STEGO_BENCH_TRACING") == "1" {
		command := exec.Command("go", "test", "-run=^$", "-bench=^Benchmark(HTTPTracing|RequestSignals|ServiceLogs|ControllerSignals)$", "-benchtime=200ms", "-count=3", "./...")
		command.Dir = project
		command.Env = localtest.GoEnv()
		output, err := command.CombinedOutput()
		if err != nil {
			t.Fatalf("tracing benchmark: %v %s", err, output)
		}
		t.Logf("%s", output)
	}

}
func TestInvalidTracingInput(t *testing.T) {
	for _, ctx := range []gen.Context{{}, {OutputNamespace: "../escape", ServiceName: "records"}, {OutputNamespace: "tracing", ServiceName: "records", ComponentConfig: map[string]any{"enabled": true}}} {
		g := new(oteltracing.Generator)
		if g.ValidateContext(ctx) == nil {
			t.Fatal("invalid input accepted")
		}
		if _, _, err := g.Generate(ctx); err == nil {
			t.Fatal("invalid input rendered")
		}
	}
}
