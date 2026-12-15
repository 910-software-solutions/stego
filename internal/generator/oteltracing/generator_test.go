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

// httpClientTransportTests is the wire test of the HTTPS client that httpclient emits with the telemetry runtime
// (ST-SUP-RC17-OC27-T02). It needs the emitted client, so it runs in a generated module, not in the runtime library.
//
//go:embed testdata/http_client_transport_test.go
var httpClientTransportTests []byte

// controllerTraceTests and outboxTests are fixtures of the telemetry runtime that name no test record yet (ST-SUP-Q267
// asks which design record each proves), so they stay here and run on a copy of the runtime package, as tests of
// the package, until the question is answered.
//
//go:embed testdata/controller_trace_test.go
var controllerTraceTests []byte

//go:embed testdata/outbox_test.go
var outboxTests []byte

// emittedConstructorTest runs the constructor that the generator emits: it gives a runtime of the declared service,
// and the declared name reaches the telemetry when OTEL_SERVICE_NAME has no value.
const emittedConstructorTest = `package tracing_test

import (
	"os"
	"strings"
	"testing"

	"example.com/records/tracing"
)

func TestEmittedConstructor(t *testing.T) {
	for _, entry := range os.Environ() {
		if name, _, _ := strings.Cut(entry, "="); strings.HasPrefix(name, "OTEL_") || name == "STEGO_OTEL_TOKEN_FILE" || name == "STEGO_LOG_LEVEL" {
			t.Setenv(name, "")
		}
	}
	if tracing.Service != "records" {
		t.Fatalf("the declared service name is %q", tracing.Service)
	}
	runtime, err := tracing.NewTracingRuntime()
	if err != nil || runtime == nil || runtime.Instance() == "" {
		t.Fatalf("the emitted constructor gave no runtime: %v", err)
	}
	runtime.Close()
	if _, err := tracing.NewTracingRuntime(nil, nil); err == nil {
		t.Fatal("the emitted constructor took two database pools")
	}
}
`

// runtimeDir is this checkout's registry/runtime folder, which holds the telemetry runtime (registry/runtime/tracing)
// and which the generated module requires by a replace.
func runtimeDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

// TestGeneratedTracing generates the component and builds, vets and tests the emitted constructor in a module that
// requires this checkout's runtime library. The tests of the telemetry runtime itself are those of
// registry/runtime/tracing, where the code moved (ST-STD-RUNTIME-R05).
func TestGeneratedTracing(t *testing.T) {
	files, wiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "records"})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files[0].Path != "tracing/runtime.go" {
		t.Fatalf("the generator emits %d files, not tracing/runtime.go alone", len(files))
	}
	if !bytes.Contains(files[0].Content, []byte(`const Service = "records"`)) || !bytes.Contains(files[0].Content, []byte(`"`+gen.TracingRuntimePackage+`"`)) {
		t.Fatalf("runtime.go does not hold the declared service name and the import of the runtime:\n%s", files[0].Content)
	}
	again, _, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "records"})
	if err != nil || len(again) != 1 || !bytes.Equal(again[0].Content, files[0].Content) {
		t.Fatal("repeat generation changed", err)
	}
	files = append(files, gen.File{Path: "tracing/runtime_test.go", Content: []byte(emittedConstructorTest)})
	project := writeModule(t, files, wiring)
	runGo(t, project, []string{"vet", "./..."}, []string{"test", "-race", "-count=1", "-timeout=60s", "./..."})
}

// TestGeneratedHTTPClientWire runs ST-SUP-RC17-OC27-T02 on the HTTPS client that httpclient emits with the
// telemetry runtime. The wire test reads the spans of the request through HTTPClientTestRuntime, a helper of the
// tests of the runtime package, so the module holds a copy of registry/runtime/tracing of this commit, with its
// tests, at example.com/records/tracing, and the client imports that copy.
func TestGeneratedHTTPClientWire(t *testing.T) {
	_, wiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "records"})
	if err != nil {
		t.Fatal(err)
	}
	client, err := httpclient.Render("web", "example.com/records/tracing", httpclient.FollowLinks)
	if err != nil {
		t.Fatal(err)
	}
	files := []gen.File{client, {Path: "tracing/http_client_transport_test.go", Content: httpClientTransportTests}}
	for name, data := range localtest.TracingRuntimeCopy(t, "tracing", "example.com/records/tracing", true) {
		files = append(files, gen.File{Path: name, Content: data})
	}
	project := writeModule(t, files, wiring)
	runGo(t, project, []string{"vet", "./web/"}, []string{"test", "-race", "-count=1", "-timeout=60s", "-run", "^TestHTTPClientWireCompletion$", "-v", "./tracing/"})
}

// TestGeneratedControllerTelemetry runs the controller trace fixture on a copy of the telemetry runtime: each piece of
// controller work gets its own root trace, its provider calls are its children, and its context stays whole. The
// required results must pass, with no case skipped.
func TestGeneratedControllerTelemetry(t *testing.T) {
	output := testRuntimeCopy(t, gen.File{Path: "tracing/controller_trace_test.go", Content: controllerTraceTests}, "^TestControllerTraceBoundaries$")
	for _, name := range []string{"TestControllerTraceBoundaries", "TestControllerTraceBoundaries/0", "TestControllerTraceBoundaries/1"} {
		if !strings.Contains(output, "--- PASS: "+name+" ") {
			t.Fatalf("required trace result is absent: %s\n%s", name, output)
		}
	}
	if strings.Contains(output, "--- SKIP:") {
		t.Fatalf("controller trace check skipped a case: %s", output)
	}
}

// TestGeneratedOutboxTelemetry runs the outbox metric fixture on a copy of the telemetry runtime.
func TestGeneratedOutboxTelemetry(t *testing.T) {
	testRuntimeCopy(t, gen.File{Path: "tracing/outbox_test.go", Content: outboxTests}, "^TestOutboxMetrics")
}

// testRuntimeCopy runs the tests of pattern of the fixture in a module that holds a copy of registry/runtime/tracing of
// this commit, with its tests, at example.com/records/tracing, and gives the verbose output.
func testRuntimeCopy(t *testing.T, fixture gen.File, pattern string) string {
	t.Helper()
	_, wiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "records"})
	if err != nil {
		t.Fatal(err)
	}
	files := []gen.File{fixture}
	for name, data := range localtest.TracingRuntimeCopy(t, "tracing", "example.com/records/tracing", true) {
		files = append(files, gen.File{Path: name, Content: data})
	}
	project := writeModule(t, files, wiring)
	command := exec.Command("go", "test", "-race", "-count=1", "-timeout=60s", "-run", pattern, "-v", "./tracing/")
	command.Dir = project
	command.Env = localtest.GoEnv()
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatalf("go test %s: %v\n%s", pattern, err, output)
	}
	return string(output)
}

// writeModule writes files and a go.mod with the requirements of wiring and this checkout's runtime library, at the go
// version of the runtime library, into a temporary folder, and gives the folder.
func writeModule(t *testing.T, files []gen.File, wiring *gen.Wiring) string {
	t.Helper()
	runtimeDir := runtimeDir(t)
	runtimeMod, err := os.ReadFile(filepath.Join(runtimeDir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	file, err := modfile.ParseLax("go.mod", runtimeMod, nil)
	if err != nil || file.Go == nil {
		t.Fatalf("the go.mod of the runtime library has no go version: %v", err)
	}
	var module strings.Builder
	module.WriteString("module example.com/records\ngo " + file.Go.Version + "\nrequire (\n")
	var names []string
	for name := range wiring.GoModRequires {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&module, "%s %s\n", name, wiring.GoModRequires[name])
	}
	module.WriteString(file.Module.Mod.Path + " v0.0.0\n)\n")
	module.WriteString("replace " + file.Module.Mod.Path + " => " + runtimeDir + "\n")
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
	command := exec.Command("go", "mod", "tidy", "-go="+file.Go.Version)
	command.Dir = project
	command.Env = localtest.GoEnv()
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("go mod tidy: %v\n%s", err, output)
	}
	localtest.CheckSums(t, project)
	return project
}

// runGo runs each go command in project and fails the test with its output when one fails.
func runGo(t *testing.T, project string, commands ...[]string) {
	t.Helper()
	for _, args := range commands {
		command := exec.Command("go", args...)
		command.Dir = project
		command.Env = localtest.GoEnv()
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("go %v: %v\n%s", args, err, output)
		}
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
	t.Run("ST-SUP-RC17-OC30-T02 The generator refuses an invalid declared service name and does not echo it", func(t *testing.T) {
		for _, name := range []string{"", "records\nforged", strings.Repeat("r", 129), "records=forged"} {
			ctx := gen.Context{OutputNamespace: "tracing", ServiceName: name}
			g := new(oteltracing.Generator)
			err := g.ValidateContext(ctx)
			if err == nil {
				t.Fatalf("the service name %q was accepted", name)
			}
			files, _, generateErr := g.Generate(ctx)
			if generateErr == nil || len(files) != 0 {
				t.Fatalf("the service name %q was rendered", name)
			}
			for _, refusal := range []error{err, generateErr} {
				if name != "" && strings.Contains(refusal.Error(), name) {
					t.Fatalf("the refusal echoes the service name: %v", refusal)
				}
			}
		}
	})
}
