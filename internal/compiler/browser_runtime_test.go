package compiler

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/browserbackend"
	"github.com/910-software-solutions/stego/internal/generator/healthcheck"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesservice"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/coder/websocket"
)

// The tests of this file assemble the browser-backend's wiring with the compiler, and build and run the generated
// module against the fixtures of internal/generator/browserbackend/testdata. They were in that package's tests; they
// live here because a Supplying package may not import the compiler (ST-STD-CODE-R03).

// browserTestdata is the folder of the browser-backend fixtures that the generated module runs.
var browserTestdata = filepath.Join("..", "generator", "browserbackend", "testdata")

// browserFixture is the browser-backend declaration of those fixtures, the same as the fixture of the package's own
// tests.
func browserFixture() gen.Context {
	return gen.Context{ModuleName: "example.com/browser-test", OutDirName: "out", OutputNamespace: "browser", PeerNamespaces: map[string]string{"postgres-adapter": "store", "otel-tracing": "tracing", "health-check": "health"}, ComponentConfig: map[string]any{"api_prefix": "/api/records/v1", "routes": []any{"/", "/records/{id}"}, "assets": []any{map[string]any{"source": "ui/index.html", "path": "/index.html"}, map[string]any{"source": "ui/main.js", "path": "/assets/main.js"}, map[string]any{"source": "ui/symbols.ttf", "path": "/assets/symbols.ttf"}}}, Inputs: map[string][]byte{"ui/index.html": []byte(`<!doctype html><html><head></head><body><script src="/assets/main.js"></script><script>window.ready=true;</script></body></html>`), "ui/main.js": []byte(`"use strict";`), "ui/symbols.ttf": {0, 1, 0, 0, 255, 128}}}
}

func TestStartupAssembly(t *testing.T) {
	ctx := browserFixture()
	_, browser, err := new(browserbackend.Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctx.OutputNamespace = "tracing"
	ctx.ServiceName = "browser"
	ctx.ComponentConfig = nil
	_, runtime, err := new(oteltracing.Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ctx.OutputNamespace = "store"
	ctx.ComponentConfig = map[string]any{"migrations": "external"}
	_, database, err := new(postgresadapter.Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	// The dependency must work even when the input lists the browser first.
	files, err := Assemble(AssemblerInput{ModuleName: ctx.ModuleName, OutDirName: "out", GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "browser-backend", Wiring: browser}, {Name: "otel-tracing", Wiring: runtime}, {Name: "postgres-adapter", Wiring: database}}})
	if err != nil {
		t.Fatal(err)
	}
	var main []byte
	for _, file := range files {
		if file.Path == "main.go" {
			main = file.Content
		}
	}
	call := []byte("browser.NewBrowserBackendWithTelemetry(tracingRuntime, ctx, db)")
	if !bytes.Contains(main, call) || bytes.Index(main, []byte("tracing.NewTracingRuntime(")) > bytes.Index(main, call) {
		t.Fatal("startup lost its telemetry dependency")
	}
}

func TestGeneratedBrowserStartup(t *testing.T) {
	testGeneratedRuntime(t, new(browserbackend.Generator), browserFixture(), false, "^(TestBrowserStartup.*|TestBackendSessionKeyRotation)$")
}

func TestGeneratedBrowserLogout(t *testing.T) {
	if os.Getenv("STEGO_REQUIRE_BROWSER_LOGOUT") != "1" {
		t.Skip("native browser check runs in CI")
	}
	testGeneratedRuntime(t, new(browserbackend.Generator), browserFixture(), false, "^TestNativeLogoutBrowser$")
}

// TestGeneratedRuntime runs the tests of testdata in the generated module, with the declared API second beside
// api_prefix (ST-SUP-RC02-OC58-T01).
func TestGeneratedRuntime(t *testing.T) {
	ctx := browserFixture()
	ctx.ComponentConfig["apis"] = []any{map[string]any{"name": "second", "prefix": "/api/second/v1"}}
	testGeneratedRuntime(t, new(browserbackend.Generator), ctx, false)
}

func TestGeneratedLocalApplicationRuntime(t *testing.T) { testLocalApplicationRuntime(t, false, false) }

func TestGeneratedCapturedApplicationRuntime(t *testing.T) {
	testLocalApplicationRuntime(t, true, false)
}

func TestGeneratedDeclaredApplicationRuntime(t *testing.T) {
	testLocalApplicationRuntime(t, true, true)
}

func TestGeneratedApplicationLoginDocument(t *testing.T) {
	testLocalApplicationRuntime(t, true, false, "^TestApplicationLoginDocumentTargets$")
}

func testLocalApplicationRuntime(t *testing.T, captured, declared bool, pattern ...string) {
	t.Helper()
	var healthStatus atomic.Int32
	healthStatus.Store(200)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/readyz" {
			if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(int(healthStatus.Load()))
			return
		}
		if strings.HasSuffix(r.URL.Path, "/socket") {
			if r.Header.Get("Authorization") != "Bearer initial-access-value" || r.Header.Get("Cookie") != "" || r.Header.Get("X-Forwarded-User") != "" {
				w.WriteHeader(401)
				return
			}
			if r.URL.Query().Get("denied") == "1" {
				w.WriteHeader(403)
				return
			}
			conn, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer conn.CloseNow()
			for {
				kind, data, err := conn.Read(r.Context())
				if err != nil {
					return
				}
				if string(data) == "exit" {
					_ = conn.Close(websocket.StatusNormalClosure, "17")
					return
				}
				if err := conn.Write(r.Context(), kind, data); err != nil {
					return
				}
			}
		}
		w.Header().Set("Set-Cookie", "upstream=private")
		w.Header().Set("X-Private", "private")
		w.Header().Set("Content-Type", "application/json")
		if strings.HasSuffix(r.URL.Path, "/unauthorized") {
			w.WriteHeader(401)
			return
		}
		if r.Header.Get("Authorization") != "Bearer initial-access-value" && r.Header.Get("Authorization") != "Bearer refreshed-access-value" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Path == "/api/records/v1/fixture-health-status" {
			switch r.URL.Query().Get("status") {
			case "200":
				healthStatus.Store(200)
			case "503":
				healthStatus.Store(503)
			default:
				w.WriteHeader(400)
				return
			}
			w.WriteHeader(204)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"path": r.URL.RequestURI(), "headers": r.Header, "method": r.Method})
	}))
	defer server.Close()
	_, rawPort, err := net.SplitHostPort(server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(rawPort)
	if err != nil {
		t.Fatal(err)
	}
	ctx := browserFixture()
	if captured {
		ctx.ComponentConfig["telemetry_service_name"] = "captured-application"
	} else {
		delete(ctx.ComponentConfig, "assets")
		ctx.Inputs = nil
	}
	g := &browserbackend.Generator{LocalApplicationPort: port}
	if declared {
		ctx.ServiceName = "browser"
		ctx.PeerNamespaces["browser-backend"] = "browser"
		ctx.PeerNamespaces["kubernetes-service"] = "deploy"
		ctx.PeerConfigs = map[string]map[string]any{
			"browser-backend": ctx.ComponentConfig, "health-check": {"database": true},
			"kubernetes-service": {"local_applications": []any{map[string]any{"port": port, "image": "registry.example.test/app@sha256:" + strings.Repeat("a", 64), "listen_env": "LISTEN_ADDRESS", "port_env": "PORT", "env_secret": "app-env", "files_secret": "app-files", "health_path": "/readyz"}}},
		}
		g = &browserbackend.Generator{}
	}
	testGeneratedRuntime(t, g, ctx, true, pattern...)
}

func TestGeneratedManagedBrowserSchema(t *testing.T) {
	testGeneratedRuntime(t, new(browserbackend.Generator), browserFixture(), false, "^Test(ManagedBrowserSchema|BrowserSchemaRefusesDrift|BrowserSchemaRefusesRuntimeGrantDrift|BrowserSchemaBootstrapRollsBack)$")
}

// TestGeneratedBrowserSchemaMigrate runs the mode migrate, the fault classes of the schema check and the role move of
// the upgrade guide against the local PostgreSQL server (ST-SUP-RC02-OC56, ST-SUP-RC02-OC57).
func TestGeneratedBrowserSchemaMigrate(t *testing.T) {
	testGeneratedRuntime(t, new(browserbackend.Generator), browserFixture(), false, "^Test(BrowserSchemaMigrate|BrowserSchemaFaultClass|BrowserSchemaAccessFault|ReadmeDatabaseSetup|UpgradeRoleMove|ManagedAdminLayout)$")
}

func TestGeneratedSchemaInputs(t *testing.T) {
	testGeneratedRuntime(t, new(browserbackend.Generator), browserFixture(), false, "^TestSchemaInputValidation$")
}

func testGeneratedRuntime(t *testing.T, g *browserbackend.Generator, ctx gen.Context, local bool, pattern ...string) {
	t.Helper()
	project := t.TempDir()
	files, wiring, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wirings := []ComponentWiring{{Name: "browser-backend", Wiring: wiring}}
	for _, peer := range []struct {
		name      string
		generator gen.Generator
		config    map[string]any
	}{
		{"postgres-adapter", new(postgresadapter.Generator), map[string]any{"migrations": "external"}},
		{"otel-tracing", new(oteltracing.Generator), nil},
		{"health-check", new(healthcheck.Generator), map[string]any{"database": true}},
	} {
		ctx := ctx
		ctx.ServiceName = "browser"
		ctx.OutputNamespace = ctx.PeerNamespaces[peer.name]
		ctx.ComponentConfig = peer.config
		generated, peerWiring, err := peer.generator.Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, generated...)
		wirings = append(wirings, ComponentWiring{Name: peer.name, Wiring: peerWiring})
	}
	if ctx.PeerConfigs["kubernetes-service"] != nil {
		deployment := ctx
		deployment.GoVersion = "1.26.12"
		deployment.OutputNamespace = "deploy"
		deployment.ComponentConfig = ctx.PeerConfigs["kubernetes-service"]
		generated, _, err := new(kubernetesservice.Generator).Generate(deployment)
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, generated...)
	}
	shared, err := Assemble(AssemblerInput{ModuleName: browserFixture().ModuleName, OutDirName: "out", GoVersion: "1.26.12", Wirings: wirings})
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, shared...)
	for _, file := range files {
		name := filepath.Join(project, "out", file.Path)
		if file.Path == "go.mod" {
			name = filepath.Join(project, file.Path)
			// The backend and the emitted telemetry constructor import the runtime of this checkout.
			file.Content = append(file.Bytes(), localtest.RuntimeRequirement(t)...)
		}
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(browserTestdata)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if local && entry.Name() != "fixture_test.go" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(browserTestdata, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "out/browser", entry.Name()), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	// The database setup of the component README, which a test runs as it is written (ST-SUP-RC02-OC56-T03).
	readme, err := os.ReadFile(filepath.Join("..", "..", "registry", "components", "browser-backend", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "out/browser/readme.md"), readme, 0644); err != nil {
		t.Fatal(err)
	}
	// The upgrade guide, whose role move a test runs as it is written (ST-SUP-RC02-OC56-T04).
	guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "upgrade.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "out/browser/upgrade.md"), guide, 0644); err != nil {
		t.Fatal(err)
	}
	if local {
		entries, err := os.ReadDir(filepath.Join(browserTestdata, "application"))
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join(browserTestdata, "application", entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, "out/browser/application_"+entry.Name()), data, 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ctx.PeerConfigs["kubernetes-service"] != nil {
		data, err := os.ReadFile(filepath.Join(browserTestdata, "declared", "health_test.go"))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "out/browser/declared_health_test.go"), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	checks := [][]string{{"mod", "tidy"}, {"test", "-race", "-count=1", "-mod=readonly", "-timeout=90s", "-v", "./..."}}
	if len(pattern) == 1 {
		checks[1] = append(checks[1], "-run", pattern[0])
	}
	if local && os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
		checks = append(checks, []string{"run", "golang.org/x/vuln/cmd/govulncheck@v1.4.0", "./..."})
	}
	// The tests of the generated module run against the local PostgreSQL server of localtest. govulncheck reads the
	// vulnerability database of vuln.go.dev, a hosted service, so it runs only where STEGO_REQUIRE_POSTGRES=1 is set,
	// as in CI. Its go run takes the environment of the fill of localtest (FillEnv): the checked module cache, the sum
	// database sum.golang.org on, no private or unchecked module and no GOFLAGS (GOENV=off), so it builds govulncheck only
	// from modules that go.sum or the sum database checked, never from the shared cache (security review of PR #7, L2).
	postgres := localtest.PostgresEnv(t)
	for _, args := range checks {
		// The module cache is filled once, before the time limit of the command starts.
		localtest.RequireModules(t)
		if args[0] == "test" {
			localtest.CompileTests(t, project, localtest.GoEnv(postgres...), "-race", "-mod=readonly")
		}
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = project
		cmd.Env = localtest.GoEnv(postgres...)
		if args[0] == "run" {
			cmd.Env = localtest.FillEnv(t)
		}
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("generated runtime %v: %v\n%s", args, err, out)
		}
		if args[0] == "mod" {
			localtest.CheckSums(t, project)
		}
		t.Logf("%s", out)
	}
}

func TestBrowserAssemblyUsesDeclaredPool(t *testing.T) {
	t.Run("ST-SUP-RC01-OC41-T13 The browser service opens its pool through the adapter's declared opener, and the adapter emits no store", func(t *testing.T) {
		ctx := browserFixture()
		_, backend, err := new(browserbackend.Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		ctx.OutputNamespace = ctx.PeerNamespaces["postgres-adapter"]
		ctx.ComponentConfig = map[string]any{"migrations": "external"}
		files, pool, err := new(postgresadapter.Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if pool == nil || pool.DatabaseOpener == nil {
			t.Fatal("the browser has no declared pool factory without entities")
		}
		ctx.OutputNamespace = ctx.PeerNamespaces["otel-tracing"]
		ctx.ServiceName = "browser"
		ctx.ComponentConfig = nil
		_, runtime, err := new(oteltracing.Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		shared, err := Assemble(AssemblerInput{ModuleName: ctx.ModuleName, OutDirName: ctx.OutDirName, GoVersion: "1.26.12", Wirings: []ComponentWiring{{Name: "browser-backend", Wiring: backend}, {Name: "postgres-adapter", Wiring: pool}, {Name: "otel-tracing", Wiring: runtime}}})
		if err != nil {
			t.Fatal(err)
		}
		var main string
		for _, file := range shared {
			if file.Path == "main.go" {
				main = string(file.Content)
			}
		}
		if !strings.Contains(main, "store.OpenDatabase(dsn)") || strings.Contains(main, `sql.Open("pgx"`) || strings.Contains(main, "gorm.Open(") {
			t.Fatal("the browser bypassed its SQL pool factory")
		}
		if len(files) != 1 || files[0].Path != "store/database.go" {
			t.Fatal("the browser database generated unrelated storage code")
		}
	})
}
