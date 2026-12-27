package keycloakprovider

import (
	"bytes"
	"context"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) {
	code := localtest.MainModules(m)
	for _, build := range providerBuilds {
		if build.project != "" {
			if err := os.RemoveAll(build.project); err != nil {
				fmt.Fprintln(os.Stderr, err)
				code = 1
			}
		}
	}
	os.Exit(code)
}

func fixture() gen.Context {
	return gen.Context{ModuleName: "example.com/provider", OutDirName: "out", OutputNamespace: "keycloak", AuthPackage: "example.com/provider/out/auth", PeerNamespaces: map[string]string{"http-application": "application", "jwt-auth": "auth"}}
}

func managedFixture() gen.Context {
	c := fixture()
	c.ComponentConfig = map[string]any{"managed_clients": []any{
		map[string]any{"kind": "service-account", "client_id": "hs-sa-{gateway}-{account}", "ids": []any{"gateway", "account"},
			"attributes": []any{
				map[string]any{"key": "hypershell.service-account", "value": "true"},
				map[string]any{"key": "hypershell.gateway-id", "value": "{gateway}"},
				map[string]any{"key": "hypershell.service-account-id", "value": "{account}"},
			}, "legacy": true, "legacy_client_id": true},
		map[string]any{"kind": "gateway", "client_id": "hs-gateway-{gateway}", "ids": []any{"gateway"},
			"attributes": []any{
				map[string]any{"key": "hypershell.gateway", "value": "true"},
				map[string]any{"key": "hypershell.gateway-id", "value": "{gateway}"},
			}, "legacy": true, "legacy_client_id": true},
		map[string]any{"kind": "console", "client_id": "hs-console-{gateway}", "ids": []any{"gateway"},
			"attributes": []any{
				map[string]any{"key": "hypershell.console", "value": "true"},
				map[string]any{"key": "hypershell.gateway-id", "value": "{gateway}"},
			}},
	}}
	return c
}

func TestProviderValidation(t *testing.T) {
	for _, change := range []func(*gen.Context){
		func(c *gen.Context) { c.AuthPackage = "" },
		func(c *gen.Context) { c.AuthPackage = "example.com/foreign/auth" },
		func(c *gen.Context) { c.OutputNamespace = "bad-name" },
		func(c *gen.Context) { c.PeerNamespaces = nil },
		func(c *gen.Context) { c.PeerNamespaces["http-application"] = "bad-name" },
		func(c *gen.Context) { c.ModuleName = "" },
		func(c *gen.Context) { c.PeerNamespaces["controller"] = "../outside" },
		func(c *gen.Context) { c.ComponentConfig = map[string]any{"gateway_role": "admin"} },
		func(c *gen.Context) {
			c.ComponentConfig = map[string]any{"managed_clients": []any{map[string]any{"kind": "gateway", "client_id": "{gateway}", "ids": []any{"gateway"}, "attributes": []any{map[string]any{"key": "hypershell.gateway", "value": "{missing}"}}}}}
		},
		func(c *gen.Context) {
			c.ComponentConfig = map[string]any{"managed_clients": []any{map[string]any{"kind": "Gateway", "client_id": "gw-{gateway}", "ids": []any{"gateway"}, "attributes": []any{map[string]any{"key": "k", "value": "v"}}}}}
		},
		func(c *gen.Context) { c.ComponentConfig = map[string]any{"managed_clients": "gateway"} },
	} {
		c := fixture()
		change(&c)
		g := new(Generator)
		checked := g.ValidateContext(c)
		if checked == nil {
			t.Fatal("invalid provider declaration accepted")
		}
		files, wiring, err := g.Generate(c)
		if err == nil || err.Error() != checked.Error() || files != nil || wiring != nil {
			t.Fatal("generation bypassed preflight")
		}
	}
}

func TestGeneratedBrowserClient(t *testing.T) {
	testGeneratedProvider(t, false, false, "^TestBrowser")
}

func TestGeneratedAccessLifecycle(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) {
			testGeneratedProvider(t, telemetry, false, "^Test(AccessAbnormalExit|NativeAccess|ServiceAccountAccess)")
		})
	}
}

func TestGeneratedServiceAccountLifecycle(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedProvider(t, telemetry, false, "^TestServiceAccountLifecycle") })
	}
}

func TestGeneratedNativeLifecycle(t *testing.T) {
	for _, telemetry := range []bool{false, true} {
		t.Run(fmt.Sprint(telemetry), func(t *testing.T) { testGeneratedProvider(t, telemetry, false, "^TestNativeLifecycle") })
	}
}
func TestGeneratedClientCursor(t *testing.T) {
	testGeneratedProvider(t, false, false, "^TestClientCursor")
}
func TestGeneratedClientNameSearch(t *testing.T) {
	testGeneratedProvider(t, false, false, "^Test(BoundedClientNameSearch|ClientNameSearchDoesNotExpandFailedQueries)$")
}
func TestGeneratedEmittedClient(t *testing.T) {
	testGeneratedProvider(t, false, false, "^TestPlatform(Client|PinnedBeforeTheMove)$")
}
func TestGeneratedManagedClients(t *testing.T) {
	testGeneratedProviderWith(t, managedFixture, false, false, "^TestManaged")
}

// TestGeneratedKeycloakProvider and TestGeneratedKeycloakProviderTelemetry run
// every fixture test of the generated module, without and with telemetry.
// Commit 70c828909 removed them; no other test selects about 50 of those
// fixture tests.
func TestGeneratedKeycloakProvider(t *testing.T)          { testGeneratedProvider(t, false, false) }
func TestGeneratedKeycloakProviderTelemetry(t *testing.T) { testGeneratedProvider(t, true, false) }

func TestGeneratedKeycloakProviderLive(t *testing.T) {
	if os.Getenv("STEGO_REQUIRE_KEYCLOAK_PROVIDER") != "1" {
		t.Skip("real Keycloak provider gate requires CI")
	}
	if os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Fatal("the real Keycloak provider gate runs only in CI")
	}
	testGeneratedProvider(t, true, true)
}

// generatedPackageTests are the fixture tests of the generated package keycloak (managed_clients.go);
// every other fixture test is a test of the runtime provider, in its copy keycloakruntime.
var generatedPackageTests = map[string]bool{"managed_clients_test.go": true}

// Each focused run of the default provider uses the same files for a
// given telemetry setting. Compile the packages once with the race
// detector. Run each selection in its own process with the original
// limits. The two full runs, managed clients and live tests stay separate.
type providerBuild struct {
	once            sync.Once
	project, binary string
	tests           []string
}

var providerBuilds = map[bool]*providerBuild{false: {}, true: {}}

func testGeneratedProvider(t *testing.T, telemetry, live bool, patterns ...string) {
	t.Helper()
	if live || len(patterns) == 0 {
		testGeneratedProviderWith(t, fixture, telemetry, live, patterns...)
		return
	}
	b := providerBuilds[telemetry]
	b.once.Do(func() {
		var err error
		b.project, err = os.MkdirTemp("", "stego-provider-")
		if err != nil {
			t.Fatal(err)
		}
		writeProvider(t, b.project, fixture(), telemetry, true)
		binaries := filepath.Join(b.project, ".tests")
		if err := os.Mkdir(binaries, 0700); err != nil {
			t.Fatal(err)
		}
		cmd := exec.Command("go", "test", "-race", "-p=1", "-c", "-ldflags=-w", "-o", binaries, "./...")
		cmd.Dir = b.project
		cmd.Env = localtest.GoEnv()
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("compile the generated provider tests: %v\n%s", err, out)
		}
		entries, err := os.ReadDir(binaries)
		if err != nil || len(entries) != 1 || entries[0].Name() != "keycloakruntime.test" {
			t.Fatalf("expected only keycloakruntime.test, got %v (%v)", entries, err)
		}
		binary := filepath.Join(binaries, entries[0].Name())
		list := exec.Command(binary, "-test.list=^Test")
		list.Dir = filepath.Join(b.project, "out", "keycloakruntime")
		list.Env = localtest.GoEnv()
		names, err := list.Output()
		if err != nil || len(names) == 0 {
			t.Fatalf("list the generated provider tests: %v, %q", err, names)
		}
		b.tests = strings.Fields(string(names))
		b.binary = binary
	})
	if b.binary == "" {
		t.Fatal("the generated provider tests did not compile")
	}
	pattern := strings.Join(patterns, "|")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, b.binary, "-test.count=1", "-test.timeout=30s", "-test.v", "-test.run", pattern)
	cmd.Dir = filepath.Join(b.project, "out", "keycloakruntime")
	cmd.Env = localtest.GoEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated provider tests %s: %v\n%s", pattern, err, out)
	}
	t.Logf("%s", out)
	selected := regexp.MustCompile(pattern)
	found := false
	for _, name := range b.tests {
		if selected.MatchString(name) {
			found = true
			if !bytes.Contains(out, []byte("\n--- PASS: "+name+" (")) {
				t.Errorf("generated provider test %s did not pass", name)
			}
		}
	}
	if !found {
		t.Errorf("no generated provider test matches %s", pattern)
	}
}

func writeProvider(t *testing.T, project string, c gen.Context, telemetry, withLifecycle bool) {
	t.Helper()
	g := new(Generator)
	files, wiring, err := g.Generate(c)
	if err != nil {
		t.Fatal(err)
	}
	again, other, err := g.Generate(c)
	if err != nil || !reflect.DeepEqual(files, again) || !reflect.DeepEqual(wiring, other) {
		t.Fatal("unstable provider generation", err)
	}
	tracingImport := ""
	var module strings.Builder
	module.WriteString("module example.com/provider\ngo 1.26.12\n")
	authContext := c
	authContext.OutputNamespace = "auth"
	authContext.ComponentConfig = map[string]any{"mode": "verifier"}
	authFiles, authWiring, err := new(jwtauth.Generator).Generate(authContext)
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, authFiles...)
	requires := map[string]string{}
	for key, value := range authWiring.GoModRequires {
		requires[key] = value
	}
	if telemetry {
		tracingImport = "example.com/provider/out/tracing"
		peer := c
		peer.OutputNamespace = "tracing"
		peer.ServiceName = "provider-test"
		_, wiring, err := new(oteltracing.Generator).Generate(peer)
		if err != nil {
			t.Fatal(err)
		}
		// The fixture below reads the unexported parts of the telemetry runtime, so the module holds a copy of the
		// runtime library's package registry/runtime/tracing of this commit at tracing, which the client imports.
		for name, data := range localtest.TracingRuntimeCopy(t, "tracing", tracingImport, false) {
			files = append(files, gen.File{Path: name, Content: data})
		}
		// The live native login fixture parses Keycloak HTML forms.
		wiring.GoModRequires["golang.org/x/net"] = "v0.64.0"
		for key, value := range wiring.GoModRequires {
			requires[key] = value
		}
		files = append(files, gen.File{Path: "tracing/test_fixture.go", Content: []byte(`package tracing
import (sdktrace "go.opentelemetry.io/otel/sdk/trace"; "go.opentelemetry.io/otel/sdk/trace/tracetest")
func ProviderTestRuntime()(*Runtime,*tracetest.SpanRecorder){
 recorder:=tracetest.NewSpanRecorder()
 r:=&Runtime{provider:sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(recorder))}
 if err:=r.initHTTPClientSignals();err!=nil{panic(err)}
 return r,recorder
}
`)})
	}
	keys := make([]string, 0, len(requires))
	for key := range requires {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	module.WriteString("require (\n")
	for _, key := range keys {
		fmt.Fprintf(&module, "%s %s\n", key, requires[key])
	}
	module.WriteString(")\n")
	// The emitted managed_clients.go imports the provider of the runtime library, and the copy of the provider imports its
	// controller runtime, both from this checkout.
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	module.WriteString("require github.com/910-software-solutions/stego/registry/runtime v0.2.0\nreplace github.com/910-software-solutions/stego/registry/runtime => " + runtimeDir + "\n")
	// The fixture tests of the provider are white-box tests of the runtime package registry/runtime/keycloak: they
	// run in a copy of it, the package keycloakruntime of the module, with the generated HTTPS client and JWT
	// verifier of the module as its Platform (testPlatform of testdata/client_test.go). The tests of
	// generatedPackageTests run in the generated package keycloak itself.
	sources, err := os.ReadDir(filepath.Join(runtimeDir, "keycloak"))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range sources {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".go") || strings.HasSuffix(entry.Name(), "_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(runtimeDir, "keycloak", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, gen.File{Path: filepath.Join("keycloakruntime", entry.Name()), Content: data})
	}
	// The HTTPS client of the fixture platform is the runtime library's package httpclient; with telemetry, it reports
	// to the telemetry copy of the module (testTrace).
	traceOption := "package keycloak\nimport transport \"github.com/910-software-solutions/stego/registry/runtime/httpclient\"\nvar testTrace transport.Tracer\n"
	if telemetry {
		traceOption = "package keycloak\nimport (transport \"github.com/910-software-solutions/stego/registry/runtime/httpclient\"; tracing \"" + tracingImport + "\")\nvar testTrace transport.Tracer = tracing.TraceClientHTTP\n"
	}
	files = append(files, gen.File{Path: "keycloakruntime/trace_option_test.go", Content: []byte(traceOption)})
	entries, err := os.ReadDir("testdata")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if !withLifecycle && (strings.HasPrefix(entry.Name(), "client_cursor") || strings.HasPrefix(entry.Name(), "native_lifecycle") || strings.HasPrefix(entry.Name(), "browser_lifecycle") || strings.HasPrefix(entry.Name(), "service_account_lifecycle")) {
			continue
		}
		if c.ComponentConfig == nil && strings.HasPrefix(entry.Name(), "managed_clients") {
			continue
		}
		if !telemetry && (entry.Name() == "trace_test.go" || entry.Name() == "live_test.go" || strings.HasSuffix(entry.Name(), "_live_test.go")) {
			continue
		}
		data, err := os.ReadFile(filepath.Join("testdata", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		folder := "keycloakruntime"
		if generatedPackageTests[entry.Name()] {
			folder = "keycloak"
		}
		files = append(files, gen.File{Path: filepath.Join(folder, entry.Name()), Content: data})
	}
	for _, file := range files {
		target := filepath.Join(project, "out", file.Path)
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(target, file.Bytes(), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(project, "go.mod"), []byte(module.String()), 0600); err != nil {
		t.Fatal(err)
	}
	{
		// The module cache is filled once, before the time limit of the command starts.
		localtest.RequireModules(t)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		cmd := exec.CommandContext(ctx, "go", "mod", "tidy")
		cmd.Dir = project
		cmd.Env = localtest.GoEnv()
		output, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("provider dependencies: %v\n%s", err, output)
		}
		localtest.CheckSums(t, project)
	}
}

func testGeneratedProviderWith(t *testing.T, supply func() gen.Context, telemetry, live bool, patterns ...string) {
	// The lifecycle fixture tests run with telemetry, live, or a pattern: a run of every fixture test with neither
	// leaves them out, to stay within its time limit, as it did when only a controller peer emitted the lifecycles.
	withLifecycle := telemetry || live || len(patterns) != 0
	project := t.TempDir()
	writeProvider(t, project, supply(), telemetry, withLifecycle)
	// A full run is about 10 s of processor time: 67 tests, most with TLS handshakes under the race detector, one after
	// the other. Alone it takes 10 s, and 12 runs at the same time on 4 processors take 29 to 31 s each. The limit was
	// 30 s, and a slow proof run reached it (run 52110268415). A request that hangs does not wait for this limit: the
	// HTTPS client stops it after 5 s (httpclient.RequestTimeout).
	budget := 120 * time.Second
	args := []string{"test", "-p=1", "-race", "-count=1", "-timeout=90s", "-v"}
	if live {
		budget = 7 * time.Minute
		args = []string{"test", "-p=1", "-race", "-count=1", "-timeout=6m", "-run", "^TestProviderLive$", "-v"}
	}
	if len(patterns) != 0 {
		args = append(args, "-run", strings.Join(patterns, "|"))
	}
	// The test binaries compile before the time limit of the run starts, so the budget covers the tests alone.
	compiled := localtest.CompileTests(t, project, localtest.GoEnv(), "-race")
	started := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), budget)
	defer cancel()
	cmd := exec.CommandContext(ctx, "go", append(args, "./...")...)
	cmd.Dir = project
	cmd.Env = localtest.GoEnv()
	output, err := cmd.CombinedOutput()
	ran := time.Since(started)
	if live {
		if destination := os.Getenv("STEGO_KEYCLOAK_PROVIDER_ARTIFACTS"); destination != "" {
			if !filepath.IsAbs(destination) {
				t.Fatal("provider artifacts require an absolute path")
			}
			if e := os.MkdirAll(destination, 0700); e != nil {
				t.Fatal(e)
			}
			if e := os.WriteFile(filepath.Join(destination, "runtime.log"), output, 0600); e != nil {
				t.Fatal(e)
			}
			if e := os.CopyFS(filepath.Join(destination, "generated"), os.DirFS(project)); e != nil {
				t.Fatal(e)
			}
		}
	}
	if err != nil {
		t.Fatalf("generated Keycloak provider (compile %s, run %s): %v\n%s", compiled, ran, err, output)
	}
	if live && (!bytes.Contains(output, []byte("--- PASS: TestProviderLive ")) || bytes.Contains(output, []byte("--- SKIP: TestProviderLive"))) {
		t.Fatal("real Keycloak provider result is missing")
	}
	t.Logf("compile %s, run %s\n%s", compiled, ran, output)
}

// managedWith gives the context of one managed gateway kind with the client_id and the attribute key given.
func managedWith(clientID, key string) gen.Context {
	c := fixture()
	c.ComponentConfig = map[string]any{"managed_clients": []any{map[string]any{"kind": "gateway", "client_id": clientID, "ids": []any{"gateway"},
		"attributes": []any{map[string]any{"key": key, "value": "{gateway}"}}}}}
	return c
}

// managedID gives the context of one managed gateway kind whose one id has the name given.
func managedID(id string) gen.Context {
	c := fixture()
	c.ComponentConfig = map[string]any{"managed_clients": []any{map[string]any{"kind": "gateway", "client_id": "gw-{" + id + "}", "ids": []any{id},
		"attributes": []any{map[string]any{"key": "hypershell.gateway", "value": "{" + id + "}"}}}}}
	return c
}

func TestManagedClientForms(t *testing.T) {
	t.Run("ST-SUP-RC13-OC18-T02 A managed-client attribute key or client_id placeholder outside its form is refused before generation", func(t *testing.T) {
		cases := map[string]gen.Context{
			"a key that closes the Go string":           managedWith("gw-{gateway}", `x": "y"}; panic(1); _ = map[string]string{"z`),
			"a key with an upper-case letter":           managedWith("gw-{gateway}", "Gateway"),
			"a key with a newline":                      managedWith("gw-{gateway}", "gateway\nid"),
			"a key of 112 characters":                   managedWith("gw-{gateway}", strings.Repeat("a", 112)),
			"a key that starts with a dot":              managedWith("gw-{gateway}", ".gateway"),
			"a client_id placeholder with code":         managedWith("gw-{func()string{panic(1)}()}", "hypershell.gateway"),
			"a client_id placeholder not an id":         managedWith("gw-{account}", "hypershell.gateway"),
			"a client_id with a lone brace":             managedWith("gw-{gateway}}", "hypershell.gateway"),
			"a client_id placeholder that calls panic":  managedWith("gw-{panic(1)}", "hypershell.gateway"),
			"a client_id placeholder that converts":     managedWith("gw-{string(rune(65))}", "hypershell.gateway"),
			"a client_id placeholder with spaces":       managedWith("gw-{ gateway }", "hypershell.gateway"),
			"an empty client_id placeholder":            managedWith("gw-{}", "hypershell.gateway"),
			"a client_id placeholder that slices an id": managedWith("gw-{gateway[:0]}", "hypershell.gateway"),
			"an id named keycloak":                      managedID("keycloak"),
		}
		for name, c := range cases {
			g := new(Generator)
			checked := g.ValidateContext(c)
			files, _, err := g.Generate(c)
			if err == nil || files != nil {
				t.Errorf("%s: generation accepted it", name)
			}
			if checked == nil {
				t.Errorf("%s: the context check accepted it", name)
			}
		}
		files, _, err := new(Generator).Generate(managedWith("gw-{gateway}-x", "a.b-c_d"+strings.Repeat("e", 104)))
		if err != nil {
			t.Fatalf("a key of 111 characters in the form was refused: %v", err)
		}
		for _, f := range files {
			if strings.HasSuffix(f.Path, "managed_clients.go") && !strings.Contains(string(f.Content), `ClientID: "gw-" + gateway + "-x",`) {
				t.Errorf("the client name does not keep its literal after the placeholder:\n%s", f.Content)
			}
		}
	})
	t.Run("ST-SUP-RC13-OC18-T03 The emitted identity helpers write each attribute key as a quoted Go string", func(t *testing.T) {
		key := `x": "y"}; panic(1); _ = map[string]string{"z`
		kind := managedKind{Kind: "gateway", Name: "Gateway", IDs: []string{"gateway"}, ClientID: "gw-{gateway}", Legacy: true,
			Attributes: []managedAttribute{{Key: key, Value: "{gateway}", ValueExpr: "gateway"}}}
		data := struct {
			Package string
			Managed []managedKind
		}{"keycloak", []managedKind{kind}}
		code, err := render("managed_clients.go", data)
		if err != nil {
			t.Fatalf("the template did not render a key with quotes: %v", err)
		}
		for _, want := range []string{strconv.Quote("stego.owner."+key) + ": gateway", strconv.Quote(key) + ": gateway",
			strconv.Quote(key) + ": " + strconv.Quote("stego.owner."+key)} {
			if !strings.Contains(string(code), want) {
				t.Errorf("the emitted helpers do not hold %s:\n%s", want, code)
			}
		}
		file, err := parser.ParseFile(token.NewFileSet(), "managed_clients.go", code, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if name, ok := call.Fun.(*ast.Ident); ok && name.Name == "panic" {
					t.Errorf("the key reached the code as a call of panic:\n%s", code)
				}
			}
			return true
		})
	})
}
