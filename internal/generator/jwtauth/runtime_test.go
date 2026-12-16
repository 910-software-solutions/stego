package jwtauth

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestGeneratedAuthenticationRuntime(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedAuthenticationRuntime(t, telemetry) })
	}
}

// testGeneratedAuthenticationRuntime builds the package that jwt-auth emits for a declaration that states every
// setting, over this checkout's runtime library, and runs testdata/middleware_test.go in it: the emitted package gives
// the runtime verifier of registry/runtime/jwtauth (ST-SUP-RP28) what the declaration states. The verifier itself is
// proved by the tests of that package.
func testGeneratedAuthenticationRuntime(t *testing.T, telemetry bool) {
	project := t.TempDir()
	ctx := gen.Context{OutputNamespace: "auth", ModuleName: "example.com/auth-test", ServiceName: "orders-api", ErrorTypeBase: "https://errors.example/",
		ComponentConfig: map[string]any{"issuer": "https://issuer.example", "audience": "example-api", "key_id": "k7", "roles_claim": "realm_access.roles", "header": "x-api-token"}}
	if telemetry {
		ctx.PeerNamespaces = map[string]string{"otel-tracing": "tracing"}
	}
	files, wiring, err := (&Generator{}).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !wiring.ConstructorReturnsError[0] {
		t.Fatal("authentication startup errors must be handled")
	}
	if len(files) != 1 || files[0].Path != "auth/middleware.go" {
		t.Fatalf("jwt-auth emits %d files; want auth/middleware.go alone", len(files))
	}
	tests, err := os.ReadFile("testdata/middleware_test.go")
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, gen.File{Path: "auth/middleware_test.go", Content: tests})
	for _, file := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(project, file.Path)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, file.Path), file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	module := "module example.com/auth-test\ngo 1.26.12\nrequire (\n"
	requires := map[string]string{"github.com/golang-jwt/jwt/v5": "v5.3.1"}
	for name, version := range wiring.GoModRequires {
		requires[name] = version
	}
	names := make([]string, 0, len(requires))
	for name := range requires {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		module += name + " " + requires[name] + "\n"
	}
	module += ")\n" + localtest.RuntimeRequirement(t)
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(module), 0644); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"mod", "tidy"}, {"test", "-race", "-mod=readonly", "./..."}} {
		command := exec.Command("go", args...)
		command.Dir = project
		command.Env = localtest.GoEnv()
		if output, err := command.CombinedOutput(); err != nil {
			t.Fatalf("generated authentication checks: %v\n%s", err, output)
		}
	}
	localtest.CheckSums(t, project)
}

func TestAuthenticationHeaderMustBeValid(t *testing.T) {
	for _, header := range []string{"Bad Header", "Authorization\nInjected: yes", "Bad:Header", "Ünicode", "Bad\x00Header"} {
		_, _, err := (&Generator{}).Generate(gen.Context{ComponentConfig: map[string]any{"header": header}})
		if err == nil {
			t.Errorf("accepted invalid header %q", header)
		}
	}
}

func TestRolesClaimConfiguration(t *testing.T) {
	for _, value := range []any{42, nil, ".roles", "roles.", "realm..roles", "realm/roles"} {
		if _, _, err := new(Generator).Generate(gen.Context{ComponentConfig: map[string]any{"roles_claim": value}}); err == nil {
			t.Fatalf("invalid roles_claim was accepted: %v", value)
		}
	}
	for _, value := range []string{"", "roles", "realm_access.roles"} {
		if _, _, err := new(Generator).Generate(gen.Context{ComponentConfig: map[string]any{"roles_claim": value}}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAuthenticationTelemetryPeerValidation(t *testing.T) {
	for _, ctx := range []gen.Context{
		{OutputNamespace: "auth", PeerNamespaces: map[string]string{"otel-tracing": "tracing"}},
		{ModuleName: "example.com/test", OutputNamespace: "auth", PeerNamespaces: map[string]string{"otel-tracing": "../outside"}},
	} {
		if _, _, err := new(Generator).Generate(ctx); err == nil {
			t.Fatal("invalid telemetry peer accepted")
		}
	}
}

// TestKeyIDConfiguration: the key_id setting is bounded text, and the emitted verifier takes it as declared
// (ST-SUP-RC11-OC11-T02 proves its behaviour in the generated module).
func TestKeyIDConfiguration(t *testing.T) {
	t.Run("ST-SUP-RC11-OC11-T03 The generator refuses a key_id that is not bounded clean text and gives the emitted verifier the declared key ID", func(t *testing.T) {
		for _, value := range []any{42, nil, strings.Repeat("k", 256), "k\n1", " k1", "k1 ", "k\u200b1", "\ufeffk1", "k\u20281", "k\ufffd1", "k\xff1"} {
			if _, _, err := new(Generator).Generate(gen.Context{ComponentConfig: map[string]any{"key_id": value}}); err == nil {
				t.Errorf("the key_id %q was accepted", value)
			}
		}
		files, _, err := new(Generator).Generate(gen.Context{ComponentConfig: map[string]any{"key_id": "declared-k7"}})
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`KeyID:\s+"declared-k7",`).Match(files[0].Content) {
			t.Errorf("the emitted verifier does not take the declared key_id:\n%s", files[0].Content)
		}
		plain, _, err := new(Generator).Generate(gen.Context{})
		if err != nil {
			t.Fatal(err)
		}
		if !regexp.MustCompile(`KeyID:\s+"",`).Match(plain[0].Content) {
			t.Error("the emitted verifier of no key_id does not state an empty key ID")
		}
	})
}
