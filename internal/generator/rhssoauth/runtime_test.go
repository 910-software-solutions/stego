package rhssoauth

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestGeneratedSSOTrustPolicy(t *testing.T) {
	// Each subtest runs, in the module of the generated handler, the test of the record its name carries.
	t.Run("ST-SUP-RC21-OC09-T05 the generated package gives the runtime SSO handler what the declaration states", func(t *testing.T) { testGeneratedSSOTrustPolicy(t, false) })
	t.Run("ST-SUP-RC21-OC13-T01 with the telemetry peer the generated handler leaves the process runtime open", func(t *testing.T) { testGeneratedSSOTrustPolicy(t, true) })
}
func testGeneratedSSOTrustPolicy(t *testing.T, telemetry bool) {
	project := t.TempDir()
	settings := gen.Context{OutputNamespace: "auth", ModuleName: "example.com/sso-test", ServiceName: "orders-service", ErrorTypeBase: "https://errors.example/",
		ComponentConfig: map[string]any{"issuer": "https://issuer.example/realm", "audience": "service"}}
	if telemetry {
		settings.PeerNamespaces = map[string]string{"otel-tracing": "tracing"}
	}
	files, wiring, err := new(Generator).Generate(settings)
	if err != nil {
		t.Fatal(err)
	}
	if telemetry {
		peerFiles, peerWiring, err := new(oteltracing.Generator).Generate(gen.Context{OutputNamespace: "tracing", ServiceName: "sso-test"})
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, peerFiles...)
		if wiring.GoModRequires == nil {
			wiring.GoModRequires = map[string]string{}
		}
		for name, version := range peerWiring.GoModRequires {
			wiring.GoModRequires[name] = version
		}
		tests, err := os.ReadFile("testdata/startup_telemetry_test.go")
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, gen.File{Path: "auth/startup_telemetry_test.go", Content: tests})
	}
	for _, file := range files {
		target := filepath.Join(project, file.Path)
		if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, file.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tests, err := os.ReadFile("testdata/trust_test.go")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "auth/trust_test.go"), tests, 0600); err != nil {
		t.Fatal(err)
	}
	module := "module example.com/sso-test\ngo 1.26.12\nrequire github.com/golang-jwt/jwt/v5 v5.3.1\n"
	names := make([]string, 0, len(wiring.GoModRequires))
	for name := range wiring.GoModRequires {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		module += fmt.Sprintf("require %s %s\n", name, wiring.GoModRequires[name])
	}
	// The emitted package imports the JWT runtime, and with the telemetry peer the telemetry runtime, of this
	// checkout's runtime library.
	module += localtest.RuntimeRequirement(t)
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(module), 0600); err != nil {
		t.Fatal(err)
	}
	// The module cache is filled once, before the time limit of the command starts.
	localtest.RequireModules(t)
	run := func(args ...string) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		command := exec.CommandContext(ctx, "go", args...)
		command.Dir = project
		command.Env = localtest.GoEnv("GOMAXPROCS=1", "GOMEMLIMIT=384MiB")
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("SSO runtime: %v\n%s", err, output)
		}
	}
	run("mod", "tidy")
	// The test binaries compile before the time limit of the run starts, which then covers the tests alone.
	localtest.CompileTests(t, project, localtest.GoEnv("GOMAXPROCS=1", "GOMEMLIMIT=384MiB"), "-race", "-mod=readonly")
	run("test", "-p=1", "-race", "-count=1", "-mod=readonly", "-timeout=45s", "./...")
	localtest.CheckSums(t, project)
}
