package postgresclient

import (
	"bytes"
	_ "embed"
	"fmt"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/localtest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

//go:embed testdata/telemetry_test.go
var telemetryTests []byte

// runtimeDir is this checkout's registry/runtime folder, which holds the PostgreSQL client (registry/runtime/pgconn/pgclient)
// and which the generated module requires by a replace.
func runtimeDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestGeneratedSchemaValidation(t *testing.T) {
	testGeneratedPostgresClient(t, "^TestSchemaOperationValidation$")
}

func TestGeneratedPostgresClient(t *testing.T) { testGeneratedPostgresClient(t, "") }
func TestGeneratedClientPrivateTelemetry(t *testing.T) {
	testGeneratedPostgresClient(t, "^TestClientPrivateTelemetry$")
}

// testGeneratedPostgresClient generates the component with its otel-tracing peer into a module that requires this
// checkout's runtime library, and runs the tests of the pattern there (the telemetry of the generated Traced), and on
// the runtime library's package registry/runtime/pgconn/pgclient, which holds the client and its tests since the client
// moved there (ST-STD-RUNTIME-R05), with the PostgreSQL servers of the local test setup. An empty pattern runs every
// test, and go vet on the generated module.
func testGeneratedPostgresClient(t *testing.T, pattern string) {
	ctx := gen.Context{ModuleName: "example.com/sql-client", OutputNamespace: "postgres", PeerNamespaces: map[string]string{"otel-tracing": "tracing"}}
	files, wiring, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if wiring.GoModRequires["github.com/jackc/pgx/v5"] != "v5.11.0" {
		t.Fatal("missing dependency")
	}
	again, _, err := new(Generator).Generate(ctx)
	if err != nil || len(again) != len(files) {
		t.Fatal("repeat generation failed", err)
	}
	for i := range files {
		if files[i].Path != again[i].Path || !bytes.Equal(files[i].Bytes(), again[i].Bytes()) {
			t.Fatal("generation changed")
		}
	}
	tracingFiles, tracingWiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "sql-client"})
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, tracingFiles...)
	files = append(files, gen.File{Path: "postgres/telemetry_test.go", Content: telemetryTests})
	for name, version := range tracingWiring.GoModRequires {
		wiring.GoModRequires[name] = version
	}
	dir := t.TempDir()
	for _, file := range files {
		name := filepath.Join(dir, file.Path)
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	runtime := runtimeDir(t)
	var mod strings.Builder
	fmt.Fprintf(&mod, "module example.com/sql-client\ngo %s\nrequire (\n", new(Generator).MinimumGoVersion())
	for name, version := range wiring.GoModRequires {
		fmt.Fprintf(&mod, "%s %s\n", name, version)
	}
	// The client and its telemetry import pgconn/pgclient and the telemetry runtime of this checkout's runtime library.
	mod.WriteString("github.com/910-software-solutions/stego/registry/runtime v0.2.0\n)\n")
	mod.WriteString("replace github.com/910-software-solutions/stego/registry/runtime => " + runtime + "\n")
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(mod.String()), 0644); err != nil {
		t.Fatal(err)
	}
	sums, err := os.ReadFile(filepath.Join(runtime, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "go.sum"), sums, 0644); err != nil {
		t.Fatal(err)
	}
	env := localtest.PostgresEnv(t)
	// The version tests of the lifecycle (ST-SUP-RC19-OC18-T01, T03) need three more servers; they run when asked.
	versions := os.Getenv("STEGO_REQUIRE_POSTGRES_VERSIONS") == "1"
	if versions {
		env = append(env, localtest.PostgresVersionsEnv(t)...)
	}
	run := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("go", args...)
		cmd.Dir = dir
		cmd.Env = localtest.GoEnv(env...)
		if args[0] == "mod" {
			cmd.Env = localtest.GoEnv(append(env, "GOFLAGS=-mod=mod")...)
		}
		output, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("generated SQL client: %v\n%s", err, output)
		}
		return string(output)
	}
	run(dir, "mod", "tidy", "-go="+new(Generator).MinimumGoVersion())
	localtest.CheckSums(t, dir)
	if pattern == "" {
		run(dir, "vet", "-mod=readonly", "./...")
	}
	args := []string{"test", "-v", "-race", "-count=1", "-mod=readonly", "-timeout=120s"}
	if pattern != "" {
		args = append(args, "-run", pattern)
	}
	generated := run(dir, append(args, "./...")...)
	// The same pattern, or every test, runs on the client in the runtime library that the module requires.
	moved := run(runtime, append(args, "./pgconn/pgclient")...)
	output := generated + moved
	t.Logf("%s", output)
	// A run that asks for the version tests fails when they skip, so a lost server address is not a pass.
	// The parent test passes also when its subtests skip, so a skip of any of them is a failure too.
	if versions && pattern == "" && (!strings.Contains(output, "--- PASS: TestDatabaseLifecycleOnEveryServer ") ||
		strings.Contains(output, "--- SKIP: TestDatabaseLifecycleOnEveryServer")) {
		t.Fatal("STEGO_REQUIRE_POSTGRES_VERSIONS=1, but the version tests of the lifecycle did not pass")
	}
	// A pattern that matches no test runs nothing, which is not a pass.
	if strings.Contains(generated, "testing: warning: no tests to run") && strings.Contains(moved, "testing: warning: no tests to run") {
		t.Fatalf("the pattern %q runs no test", pattern)
	}
}

func TestTracingPeer(t *testing.T) {
	t.Run("ST-SUP-RC19-OC13-T02 The emitted client calls no global tracer, meter or default logger, and uses its declared telemetry peer", func(t *testing.T) {
		for _, peer := range []string{"", "tracing", "../escape"} {
			ctx := gen.Context{ModuleName: "example.com/records", OutDirName: "out", OutputNamespace: "postgres", PeerNamespaces: map[string]string{"otel-tracing": peer}}
			files, _, err := new(Generator).Generate(ctx)
			if peer == "../escape" {
				if err == nil || len(files) != 0 {
					t.Fatal("invalid telemetry namespace was accepted")
				}
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			if peer == "" {
				if len(files) != 0 {
					t.Fatal("the component emitted a file without a telemetry peer; the client is the runtime library's", files)
				}
				continue
			}
			if len(files) != 1 || files[0].Path != "postgres/telemetry.go" {
				t.Fatal("the component emitted other files than telemetry.go", files)
			}
			source := string(files[0].Bytes())
			if strings.Contains(source, "otel.Tracer") || strings.Contains(source, "otel.Meter") || strings.Contains(source, "slog.") {
				t.Fatal("client uses global telemetry")
			}
			if !strings.Contains(source, "o.Trace = telemetry.TracePostgresOperation") || !strings.Contains(source, `"github.com/910-software-solutions/stego/registry/runtime/pgconn/pgclient"`) {
				t.Fatal("client does not use its declared telemetry peer")
			}
			if !strings.Contains(source, `"`+gen.TracingRuntimePackage+`"`) {
				t.Fatal("client does not import the telemetry runtime")
			}
		}
	})
}
