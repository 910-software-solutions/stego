package browserbackend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/browserassets"
	"github.com/910-software-solutions/stego/internal/compiler"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/healthcheck"
	"github.com/910-software-solutions/stego/internal/generator/kubernetesservice"
	"github.com/910-software-solutions/stego/internal/generator/oteltracing"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/coder/websocket"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) {
	code := localtest.MainModules(m)
	if defaultProject != "" {
		if err := os.RemoveAll(defaultProject); err != nil {
			fmt.Fprintln(os.Stderr, err)
			code = 1
		}
	}
	os.Exit(code)
}

func fixture() gen.Context {
	return gen.Context{ModuleName: "example.com/browser-test", OutDirName: "out", OutputNamespace: "browser", PeerNamespaces: map[string]string{"postgres-adapter": "store", "otel-tracing": "tracing", "health-check": "health"}, ComponentConfig: map[string]any{"api_prefix": "/api/records/v1", "routes": []any{"/", "/records/{id}"}, "assets": []any{map[string]any{"source": "ui/index.html", "path": "/index.html"}, map[string]any{"source": "ui/main.js", "path": "/assets/main.js"}, map[string]any{"source": "ui/symbols.ttf", "path": "/assets/symbols.ttf"}}}, Inputs: map[string][]byte{"ui/index.html": []byte(`<!doctype html><html><head></head><body><script src="/assets/main.js"></script><script>window.ready=true;</script></body></html>`), "ui/main.js": []byte(`"use strict";`), "ui/symbols.ttf": {0, 1, 0, 0, 255, 128}}}
}

func TestGeneration(t *testing.T) {
	g := new(Generator)
	ctx := fixture()
	files, wiring, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	again, other, err := g.Generate(ctx)
	if err != nil || !reflect.DeepEqual(files, again) || !reflect.DeepEqual(wiring, other) {
		t.Fatal("generation is not stable", err)
	}
	inputs, err := g.InputFiles(ctx.ComponentConfig)
	if err != nil || !reflect.DeepEqual(inputs, []gen.InputFile{{Path: "ui/index.html", MaxBytes: browserassets.MaxFile}, {Path: "ui/main.js", MaxBytes: browserassets.MaxFile}, {Path: "ui/symbols.ttf", MaxBytes: browserassets.MaxFile}}) {
		t.Fatal(inputs, err)
	}
	if !wiring.NeedsDB || !wiring.ConstructorReturnsError[0] || !reflect.DeepEqual(wiring.ConstructorResources[0], []gen.Resource{gen.ServiceContext, gen.SQLDatabase}) || wiring.ConstructorDeferCalls[0] != "Close()" || !reflect.DeepEqual(wiring.BackgroundTasks, []int{0}) {
		t.Fatal("missing runtime resource contract")
	}
	if g.MinimumGoVersion() != "1.26.12" {
		t.Fatal("unexpected toolchain")
	}
	for _, file := range files {
		if strings.HasSuffix(file.Path, "oauth.go") && !bytes.Contains(file.Bytes(), []byte("func validUnicodeEscapes")) {
			t.Fatal("missing strict JSON boundary")
		}
	}
}
func TestStartupAssembly(t *testing.T) {
	ctx := fixture()
	_, browser, err := new(Generator).Generate(ctx)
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
	files, err := compiler.Assemble(compiler.AssemblerInput{ModuleName: ctx.ModuleName, OutDirName: "out", GoVersion: "1.26.12", Wirings: []compiler.ComponentWiring{{Name: "browser-backend", Wiring: browser}, {Name: "otel-tracing", Wiring: runtime}, {Name: "postgres-adapter", Wiring: database}}})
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
	testDefaultBrowser(t, "^(TestBrowserStartup.*|TestBackendSessionKeyRotation)$",
		"TestBrowserStartupDiagnostics", "TestBrowserStartupPreservesErrorsAndPanic", "TestBackendSessionKeyRotation")
}

func TestAuthorizationScopes(t *testing.T) {
	g := new(Generator)
	config := fixture().ComponentConfig
	s, err := g.config(config)
	if err != nil || s.OAuthScope != "openid" {
		t.Fatal("default login requests additional privileges", err)
	}
	config["additional_scopes"] = []any{"profile", "email", "records:read"}
	s, err = g.config(config)
	if err != nil || s.OAuthScope != "openid email profile records:read" {
		t.Fatal("declared scopes differ", err)
	}
	for _, value := range []any{nil, "email", []any{""}, []any{"openid"}, []any{"offline_access"}, []any{"email", "email"}, []any{"profile email"}, []any{"email\n"}, []any{true}, []any{strings.Repeat("a", 129)}, []any{"a", "b", "c", "d", "e", "f", "g", "h"}} {
		config["additional_scopes"] = value
		if _, err := g.config(config); err == nil {
			t.Fatalf("invalid scope declaration accepted: %#v", value)
		}
	}
	config["additional_scopes"] = []any{}
	s, err = g.config(config)
	if err != nil || s.OAuthScope != "openid" {
		t.Fatal("empty additional scopes changed OpenID login", err)
	}
}

func TestTenantHeader(t *testing.T) {
	t.Run("ST-SUP-RC02-OC07-T08 Each backend has Stego-Tenant on its allow list, and no setting takes it off", func(t *testing.T) {
		files, _, err := new(Generator).Generate(fixture())
		if err != nil {
			t.Fatal(err)
		}
		if i := slices.IndexFunc(files, func(f gen.File) bool { return f.Path == "browser/handlers.go" }); i < 0 || !strings.Contains(string(files[i].Bytes()), `"Prefer", "Stego-Tenant"}`) {
			t.Error("Stego-Tenant is not on the allow list")
		}
		ctx := fixture()
		ctx.ComponentConfig["tenant_header"] = false
		if _, _, err := new(Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), "tenant_header") {
			t.Errorf("the setting tenant_header gave %v, want a refusal that names it", err)
		}
	})
}

func TestInvalidConfig(t *testing.T) {
	cases := map[string]func(*gen.Context){
		"telemetry service":  func(c *gen.Context) { c.ComponentConfig["telemetry_service_name"] = "invalid service" },
		"reserved telemetry": func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/", "/telemetry/v1/traces"} },
		"logout scope":       func(c *gen.Context) { c.ComponentConfig["logout_scope"] = "all" },
		"unknown accounts":   func(c *gen.Context) { c.ComponentConfig["accounts_api"] = "fulfilment" },
		"no sessions":        func(c *gen.Context) { c.ComponentConfig["sessions_per_person"] = 0 },
		"many sessions":      func(c *gen.Context) { c.ComponentConfig["sessions_per_person"] = 501 },
		"sessions as text":   func(c *gen.Context) { c.ComponentConfig["sessions_per_person"] = "50" },
		"unknown":            func(c *gen.Context) { c.ComponentConfig["tokens_in_cookie"] = true },
		"no database":        func(c *gen.Context) { delete(c.PeerNamespaces, "postgres-adapter") },
		"no telemetry":       func(c *gen.Context) { delete(c.PeerNamespaces, "otel-tracing") },
		"mixed API":          func(c *gen.Context) { c.PeerNamespaces["jwt-auth"] = "auth" },
		"asset missing":      func(c *gen.Context) { delete(c.Inputs, "ui/main.js") },
		"asset too large":    func(c *gen.Context) { c.Inputs["ui/main.js"] = make([]byte, (4<<20)+1) },
		"generated input": func(c *gen.Context) {
			c.ComponentConfig["assets"].([]any)[0].(map[string]any)["source"] = "out/input.html"
		},
		"traversal": func(c *gen.Context) {
			c.ComponentConfig["assets"].([]any)[0].(map[string]any)["source"] = "../input.html"
		},
		"asset outside public": func(c *gen.Context) { c.ComponentConfig["assets"].([]any)[1].(map[string]any)["path"] = "/script.js" },
		"unsupported asset": func(c *gen.Context) {
			c.ComponentConfig["assets"].([]any)[1].(map[string]any)["path"] = "/assets/secret.pem"
		},
		"missing root":      func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/records"} },
		"unknown parameter": func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/", "/records/{other}"} },
		"duplicate route":   func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/", "/"} },
		"roles type":        func(c *gen.Context) { c.ComponentConfig["roles_claim"] = false },
	}
	for _, prefix := range []string{"/", "/auth", "/auth/session", "/assets", "/index.html", "/readyz", "/livez", "/api/../auth", "/api/{id}"} {
		cases["prefix "+prefix] = func(c *gen.Context) { c.ComponentConfig["api_prefix"] = prefix }
	}
	for _, route := range []string{"/auth/callback", "/api/records/v1/a", "/assets/x", "/livez", "/readyz", "/index.html"} {
		cases["route "+route] = func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/", route} }
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			ctx := fixture()
			change(&ctx)
			if _, _, err := new(Generator).Generate(ctx); err == nil {
				t.Fatal("invalid input was accepted")
			}
		})
	}
}
func TestGeneratedBrowserLogout(t *testing.T) {
	if os.Getenv("STEGO_REQUIRE_BROWSER_LOGOUT") != "1" {
		t.Skip("native browser check runs in CI")
	}
	testGeneratedRuntime(t, new(Generator), fixture(), false, "^TestNativeLogoutBrowser$")
}

// TestGeneratedRuntime runs the tests of testdata in the generated module, with the declared API second beside
// api_prefix (ST-SUP-RC02-OC58-T01).
func TestGeneratedRuntime(t *testing.T) {
	ctx := fixture()
	ctx.ComponentConfig["apis"] = []any{map[string]any{"name": "second", "prefix": "/api/second/v1"}}
	testRuntimeInParts(t, new(Generator), ctx)
}

// runtimeParts is the number of parts of testRuntimeInParts.
const runtimeParts = 4

// testRuntimeInParts runs every test of the generated module, in parts that run beside each other, each with the time
// limit of one run. One run of all of them took 62 s on a fast machine and more than its 90 s in CI. The test binary
// lists its tests, so a new test always falls in a part, and each listed test must come out as passed or skipped. Each
// test has its own database and roles, so the parts share nothing.
func testRuntimeInParts(t *testing.T, g *Generator, ctx gen.Context) {
	t.Helper()
	postgres := localtest.PostgresEnv(t)
	project := t.TempDir()
	writeRuntime(t, project, g, ctx, false)
	binary := buildBrowserTests(t, project, postgres)
	run := func(args ...string) ([]byte, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Dir = filepath.Join(project, "out", "browser")
		cmd.Env = localtest.GoEnv(postgres...)
		return cmd.CombinedOutput()
	}
	list, err := run("-test.list=.")
	if err != nil {
		t.Fatalf("list the generated browser tests: %v\n%s", err, list)
	}
	parts := make([][]string, runtimeParts)
	for i, name := range strings.Fields(string(list)) {
		parts[i%runtimeParts] = append(parts[i%runtimeParts], name)
	}
	var running sync.WaitGroup
	for i, names := range parts {
		if len(names) == 0 {
			t.Fatalf("part %d of the generated browser tests is empty: %s", i, list)
		}
		running.Go(func() {
			out, err := run("-test.count=1", "-test.timeout=90s", "-test.v", "-test.run=^("+strings.Join(names, "|")+")$")
			if err != nil {
				t.Errorf("part %d of the generated browser tests: %v\n%s", i, err, out)
				return
			}
			t.Logf("%s", out)
			for _, name := range names {
				if !bytes.Contains(out, []byte("\n--- PASS: "+name+" (")) && !bytes.Contains(out, []byte("\n--- SKIP: "+name+" (")) {
					t.Errorf("the generated browser test %s did not run", name)
				}
			}
		})
	}
	running.Wait()
}

// buildBrowserTests builds the test binary of the generated module and gives its path.
func buildBrowserTests(t *testing.T, project string, postgres []string) string {
	t.Helper()
	binaries := filepath.Join(project, ".tests")
	if err := os.Mkdir(binaries, 0700); err != nil {
		t.Fatal(err)
	}
	// Build all packages. If another package gains tests, update the runner before it can pass.
	cmd := exec.Command("go", "test", "-race", "-mod=readonly", "-c", "-ldflags=-w", "-o", binaries, "./...")
	cmd.Dir = project
	cmd.Env = localtest.GoEnv(postgres...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("compile the generated browser tests: %v\n%s", err, out)
	}
	entries, err := os.ReadDir(binaries)
	if err != nil || len(entries) != 1 || entries[0].Name() != "browser.test" {
		t.Fatalf("expected only browser.test, got %v (%v)", entries, err)
	}
	return filepath.Join(binaries, "browser.test")
}

// fileDocument is an OpenAPI document with file routes, as the rest-api component writes them.
const fileDocument = `{"openapi": "3.0.3", "info": {"title": "Records", "version": "1"}, "paths": {
"/api/records/v1/records/{id}/scan": {
  "get": {"operationId": "downloadScan", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}], "responses": {"200": {"description": "Bytes", "content": {"application/pdf": {"schema": {"type": "string", "format": "binary", "maxLength": 8388608}}}}}},
  "put": {"operationId": "uploadScan", "x-stego-upload": true, "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}], "requestBody": {"required": true, "content": {"application/pdf": {"schema": {"type": "string", "format": "binary", "maxLength": 8388608}}}}, "responses": {"201": {"description": "Stored"}}}},
"/api/records/v1/records:addScans": {
  "post": {"operationId": "addScans", "requestBody": {"required": true, "content": {"application/json": {"schema": {"type": "object"}}, "multipart/form-data": {"schema": {"type": "object", "properties": {"request": {"type": "object"}}, "additionalProperties": {"type": "string", "format": "binary", "maxLength": 1048576}}}}}, "responses": {"201": {"description": "Added"}}}},
"/api/records/v1/records": {"get": {"operationId": "listRecords", "responses": {"200": {"description": "Rows"}}}}}}`

// resumeDocument is the same for a service with object storage, whose uploads can continue. Its download can have 5 GiB,
// which takes hours at the slowest rate.
const resumeDocument = `{"openapi": "3.0.3", "info": {"title": "Clips", "version": "1"}, "paths": {
"/api/records/v1/clips/{id}/sound": {
  "get": {"operationId": "downloadSound", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "Range", "in": "header", "schema": {"type": "string"}}], "responses": {"200": {"description": "Bytes", "content": {"audio/mpeg": {"schema": {"type": "string", "format": "binary", "maxLength": 5368709120}}}}, "206": {"description": "A part", "content": {"audio/mpeg": {"schema": {"type": "string", "format": "binary", "maxLength": 5368709120}}}}}},
  "put": {"operationId": "uploadSound", "x-stego-upload": true, "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "Upload-Complete", "in": "header", "schema": {"type": "string"}}], "requestBody": {"required": true, "content": {"audio/mpeg": {"schema": {"type": "string", "format": "binary", "maxLength": 8388608}}}}, "responses": {"201": {"description": "Stored"}}}},
"/api/records/v1/clips/{id}/sound/uploads/{upload}": {
  "head": {"operationId": "showSoundUpload", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "upload", "in": "path", "required": true, "schema": {"type": "string"}}], "responses": {"204": {"description": "There"}}},
  "patch": {"operationId": "continueSoundUpload", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "upload", "in": "path", "required": true, "schema": {"type": "string"}}], "requestBody": {"required": true, "content": {"application/partial-upload": {"schema": {"type": "string", "format": "binary", "maxLength": 8388608}}}}, "responses": {"204": {"description": "Stored"}}},
  "delete": {"operationId": "cancelSoundUpload", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "string"}}, {"name": "upload", "in": "path", "required": true, "schema": {"type": "string"}}], "responses": {"204": {"description": "Gone"}}}}}}`

// TestGeneratedFiles runs the tests of testdata/files in the generated module of a declaration with file_documents.
func TestGeneratedFiles(t *testing.T) {
	ctx := fixture()
	ctx.ComponentConfig["file_documents"] = []any{"api/records.json", "api/clips.json"}
	ctx.Inputs["api/records.json"] = []byte(fileDocument)
	ctx.Inputs["api/clips.json"] = []byte(resumeDocument)
	testGeneratedRuntime(t, new(Generator), ctx, false, "^Test(Files|Uploads)$")
}

func TestNoUploads(t *testing.T) {
	t.Run("ST-SUP-RC02-OC66-T04 A backend whose documents have no upload that can continue holds no code for one", func(t *testing.T) {
		held := func(document string) (n int) {
			ctx := fixture()
			ctx.ComponentConfig["file_documents"] = []any{"api.json"}
			ctx.Inputs["api.json"] = []byte(document)
			files, _, err := new(Generator).Generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, file := range files {
				for _, word := range []string{"Upload-", "contentRange", "Accept-Ranges", "uploads/"} {
					n += bytes.Count(file.Bytes(), []byte(word))
				}
			}
			return n
		}
		if n := held(fileDocument); n != 0 {
			t.Errorf("the backend holds %d parts of the uploads that can continue", n)
		}
		if held(resumeDocument) == 0 {
			t.Error("the backend of a document with an upload that can continue holds none of it")
		}
	})
}

func TestFileDocuments(t *testing.T) {
	t.Run("ST-SUP-RC02-OC61-T05 A document with no file route, or with one that no API or two documents have, is refused, and a backend with none holds no code for files", func(t *testing.T) {
		for name, c := range map[string]struct {
			value  any
			inputs map[string]string
			local  int
			want   string
		}{
			"no list":              {"api.json", nil, 0, "file_documents"},
			"an empty list":        {[]any{}, nil, 0, "file_documents"},
			"a path out of it":     {[]any{"../api.json"}, nil, 0, "file_documents[0]"},
			"one document twice":   {[]any{"api.json", "api.json"}, map[string]string{"api.json": fileDocument}, 0, "file_documents[1]"},
			"no document":          {[]any{"api.json"}, nil, 0, "file_documents[0]"},
			"no file route":        {[]any{"api.json"}, map[string]string{"api.json": `{"openapi": "3.0.3", "info": {"title": "a", "version": "1"}, "paths": {"/api/records/v1/a": {"get": {"operationId": "a", "responses": {"200": {"description": "a"}}}}}}`}, 0, "file_documents[0]"},
			"a route of no API":    {[]any{"api.json"}, map[string]string{"api.json": strings.ReplaceAll(fileDocument, "/api/records/v1/", "/api/other/v1/")}, 0, "file_documents[0]"},
			"one route two times":  {[]any{"api.json", "b.json"}, map[string]string{"api.json": fileDocument, "b.json": fileDocument}, 0, "file_documents[1]"},
			"no largest size":      {[]any{"api.json"}, map[string]string{"api.json": strings.ReplaceAll(fileDocument, `, "maxLength": 8388608`, "")}, 0, "file_documents[0]"},
			"a local application":  {[]any{"api.json"}, map[string]string{"api.json": fileDocument}, 8080, "file_documents"},
			"a list of no strings": {[]any{1}, nil, 0, "file_documents[0]"},
		} {
			ctx := fixture()
			ctx.ComponentConfig["file_documents"] = c.value
			for input, text := range c.inputs {
				ctx.Inputs[input] = []byte(text)
			}
			_, _, err := (&Generator{LocalApplicationPort: c.local}).Generate(ctx)
			var fault *gen.InputFault
			if !errors.As(err, &fault) || fault.Setting != c.want {
				t.Errorf("%s gives %v, want a fault of %s", name, err, c.want)
			}
		}
		files, _, err := new(Generator).Generate(fixture())
		if err != nil {
			t.Fatal(err)
		}
		for _, file := range files {
			for _, word := range []string{"registry/runtime/files", "fileRoute", "transfers"} {
				if bytes.Contains(file.Bytes(), []byte(word)) {
					t.Errorf("%s of a backend with no file_documents holds %s", file.Path, word)
				}
			}
		}
	})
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
	// Each application has its own listener, generated module, database
	// and roles. It can wait for a service while another one builds.
	t.Parallel()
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
			if r.URL.Query().Get("denied") == "old" {
				w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", max_age="900"`)
				w.WriteHeader(401)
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
	ctx := fixture()
	if captured {
		ctx.ComponentConfig["telemetry_service_name"] = "captured-application"
	} else {
		delete(ctx.ComponentConfig, "assets")
		ctx.Inputs = nil
	}
	g := &Generator{LocalApplicationPort: port}
	if declared {
		ctx.ServiceName = "browser"
		ctx.PeerNamespaces["browser-backend"] = "browser"
		ctx.PeerNamespaces["kubernetes-service"] = "deploy"
		ctx.PeerConfigs = map[string]map[string]any{
			"browser-backend": ctx.ComponentConfig, "health-check": {"database": true},
			"kubernetes-service": {"local_applications": []any{map[string]any{"port": port, "image": "registry.example.test/app@sha256:" + strings.Repeat("a", 64), "listen_env": "LISTEN_ADDRESS", "port_env": "PORT", "env_secret": "app-env", "files_secret": "app-files", "health_path": "/readyz"}}},
		}
		g = &Generator{}
	}
	testGeneratedRuntime(t, g, ctx, true, pattern...)
}
func TestGeneratedManagedBrowserSchema(t *testing.T) {
	testDefaultBrowser(t, "^Test(ManagedBrowserSchema|BrowserSchemaRefusesDrift|BrowserSchemaRefusesRuntimeGrantDrift|BrowserSchemaBootstrapRollsBack)$",
		"TestManagedBrowserSchema", "TestBrowserSchemaRefusesDrift", "TestBrowserSchemaRefusesRuntimeGrantDrift", "TestBrowserSchemaBootstrapRollsBack")
}

// TestGeneratedBrowserSchemaMigrate runs the mode migrate, the fault classes of the schema check and the role move of
// the upgrade guide against the local PostgreSQL server (ST-SUP-RC02-OC56, ST-SUP-RC02-OC57).
func TestGeneratedBrowserSchemaMigrate(t *testing.T) {
	testDefaultBrowser(t, "^Test(BrowserSchemaMigrate|BrowserSchemaFaultClass|BrowserSchemaAccessFault|ReadmeDatabaseSetup|UpgradeRoleMove|ManagedAdminLayout)$",
		"TestBrowserSchemaMigrate", "TestBrowserSchemaFaultClass", "TestBrowserSchemaAccessFault",
		"TestReadmeDatabaseSetup", "TestUpgradeRoleMove", "TestManagedAdminLayout")
}

func TestGeneratedSchemaInputs(t *testing.T) {
	testDefaultBrowser(t, "^TestSchemaInputValidation$", "TestSchemaInputValidation")
}

// TestGeneratedBrowserStartWait runs the tests of testdata/start: the start of the service binary and of the backend
// while a part is away, and the faults that stop it (ST-SUP-RP14-LC26, ST-SUP-RC02-OC57).
func TestGeneratedBrowserStartWait(t *testing.T) {
	testDefaultBrowser(t, "^TestBrowser(ServiceWaits|StartStopsWhileItWaits|StartWaitTelemetry|StartRefusals)$",
		"TestBrowserServiceWaits", "TestBrowserStartStopsWhileItWaits", "TestBrowserStartWaitTelemetry", "TestBrowserStartRefusals")
}

// Only the checks of the unmodified fixture share a binary. Each starts a new process
// in the package folder. The other checks generate different modules or need a live browser.
var (
	defaultBuild                  sync.Once
	defaultProject, defaultBinary string
	// defaultService is the service binary of the same module.
	defaultService string
)

func testDefaultBrowser(t *testing.T, pattern string, required ...string) {
	t.Helper()
	postgres := localtest.PostgresEnv(t)
	defaultBuild.Do(func() {
		var err error
		defaultProject, err = os.MkdirTemp("", "stego-browser-")
		if err != nil {
			t.Fatal(err)
		}
		writeRuntime(t, defaultProject, new(Generator), fixture(), false)
		waits, err := os.ReadFile("testdata/start/wait_test.go")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(defaultProject, "out/browser/start_wait_test.go"), waits, 0644); err != nil {
			t.Fatal(err)
		}
		service := filepath.Join(defaultProject, "service")
		build := exec.Command("go", "build", "-mod=readonly", "-o", service, "./out")
		build.Dir = defaultProject
		build.Env = localtest.GoEnv()
		if out, err := build.CombinedOutput(); err != nil {
			t.Fatalf("build the generated browser service: %v\n%s", err, out)
		}
		defaultBinary, defaultService = buildBrowserTests(t, defaultProject, postgres), service
	})
	if defaultBinary == "" {
		t.Fatal("the generated browser tests did not compile")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, defaultBinary, "-test.count=1", "-test.timeout=90s", "-test.v", "-test.run", pattern)
	cmd.Dir = filepath.Join(defaultProject, "out", "browser")
	cmd.Env = localtest.GoEnv(append(slices.Clone(postgres), "STEGO_TEST_BROWSER_BINARY="+defaultService)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("generated browser tests %s: %v\n%s", pattern, err, out)
	}
	t.Logf("%s", out)
	for _, name := range required {
		if !bytes.Contains(out, []byte("\n--- PASS: "+name+" (")) {
			t.Errorf("generated browser test %s did not pass", name)
		}
	}
}

func writeRuntime(t *testing.T, project string, g *Generator, ctx gen.Context, local bool) {
	t.Helper()
	files, wiring, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	wirings := []compiler.ComponentWiring{{Name: "browser-backend", Wiring: wiring}}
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
		wirings = append(wirings, compiler.ComponentWiring{Name: peer.name, Wiring: peerWiring})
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
	// The runtime pin of the archetype makes main serve its probes first and wait for a part that is away. The replace
	// line of RuntimeRequirement gives the library of this checkout for each version.
	shared, err := compiler.Assemble(compiler.AssemblerInput{ServiceName: "browser", ModuleName: fixture().ModuleName, OutDirName: "out", GoVersion: "1.26.12", Wirings: wirings,
		Runtime: &registry.RuntimePin{Module: path.Dir(gen.TracingRuntimePackage), Version: "v0.0.0"}})
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, shared...)
	for _, file := range files {
		name := filepath.Join(project, "out", file.Path)
		if file.Path == "go.mod" {
			name = filepath.Join(project, file.Path)
			// The backend and the emitted telemetry constructor import the telemetry runtime of this checkout's
			// runtime library.
			file.Content = append(file.Bytes(), localtest.RuntimeRequirement(t)...)
		}
		if err := os.MkdirAll(filepath.Dir(name), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, file.Bytes(), 0644); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir("testdata")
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
		data, err := os.ReadFile(filepath.Join("testdata", entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "out/browser", entry.Name()), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	// The database setup of the component README, which a test runs as it is written (ST-SUP-RC02-OC56-T03).
	readme, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "components", "browser-backend", "README.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "out/browser/readme.md"), readme, 0644); err != nil {
		t.Fatal(err)
	}
	// The upgrade guide, whose role move a test runs as it is written (ST-SUP-RC02-OC56-T04).
	guide, err := os.ReadFile(filepath.Join("..", "..", "..", "docs", "upgrade.md"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(project, "out/browser/upgrade.md"), guide, 0644); err != nil {
		t.Fatal(err)
	}
	if local {
		entries, err := os.ReadDir("testdata/application")
		if err != nil {
			t.Fatal(err)
		}
		for _, entry := range entries {
			data, err := os.ReadFile(filepath.Join("testdata/application", entry.Name()))
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(project, "out/browser/application_"+entry.Name()), data, 0644); err != nil {
				t.Fatal(err)
			}
		}
	}
	if ctx.ComponentConfig["file_documents"] != nil {
		data, err := os.ReadFile("testdata/files/files_test.go")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "out/browser/files_test.go"), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	if ctx.PeerConfigs["kubernetes-service"] != nil {
		data, err := os.ReadFile("testdata/declared/health_test.go")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, "out/browser/declared_health_test.go"), data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	ctxTidy, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctxTidy, "go", "mod", "tidy")
	cmd.Dir = project
	cmd.Env = localtest.GoEnv(localtest.PostgresEnv(t)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("generated runtime go mod tidy: %v\n%s", err, out)
	}
	localtest.CheckSums(t, project)
}

func testGeneratedRuntime(t *testing.T, g *Generator, ctx gen.Context, local bool, pattern ...string) {
	t.Helper()
	project := t.TempDir()
	writeRuntime(t, project, g, ctx, local)
	checks := [][]string{{"test", "-race", "-count=1", "-mod=readonly", "-timeout=90s", "-v", "./..."}}
	if len(pattern) == 1 {
		checks[0] = append(checks[0], "-run", pattern[0])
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
			// The test binaries compile before the time limit of the run starts.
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
		t.Logf("%s", out)
	}
}

func TestAssetBundle(t *testing.T) {
	ctx := fixture()
	g := new(Generator)
	bundle, err := browserassets.Encode([]browserassets.Asset{{Path: "index.html", Data: []byte(`<html><script>window.ready=true;</script></html>`)}})
	if err != nil {
		t.Fatal(err)
	}
	delete(ctx.ComponentConfig, "assets")
	ctx.ComponentConfig["asset_bundle"] = "ui/assets.zip"
	ctx.Inputs = map[string][]byte{"ui/assets.zip": bundle}
	names, err := g.InputFiles(ctx.ComponentConfig)
	if err != nil || !reflect.DeepEqual(names, []gen.InputFile{{Path: "ui/assets.zip", MaxBytes: browserassets.MaxBundle}}) {
		t.Fatal("bundle is not captured", names, err)
	}
	files, _, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range files {
		if file.Path == "browser/backend.go" {
			found = bytes.Contains(file.Bytes(), []byte("sha256-"))
		}
	}
	if !found {
		t.Fatal("captured inline script has no CSP hash")
	}
	ctx.ComponentConfig["assets"] = []any{}
	if g.ValidateContext(ctx) == nil {
		t.Fatal("ambiguous asset source accepted")
	}
}

func TestRuntimeConfigBoundary(t *testing.T) {
	for _, html := range []string{`<html><body>none</body></html>`, `<html><head></head><head></head></html>`, `<html><head><meta name="stego-runtime-config" content="private"></head></html>`} {
		ctx := fixture()
		ctx.ComponentConfig["telemetry_service_name"] = "example-browser"
		ctx.Inputs["ui/index.html"] = []byte(html)
		if new(Generator).ValidateContext(ctx) == nil {
			t.Fatal("ambiguous runtime configuration accepted")
		}
	}
	ctx := fixture()
	ctx.ComponentConfig["telemetry_service_name"] = "example-browser"
	if err := new(Generator).ValidateContext(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDefaultAndSharedTelemetryIdentity(t *testing.T) {
	for _, test := range []struct {
		client, backend map[string]any
		want            string
	}{
		{nil, nil, "service-browser"},
		{nil, map[string]any{"telemetry_service_name": "selected"}, "selected"},
		{map[string]any{"service_name": "selected"}, nil, "selected"},
		{map[string]any{"service_name": "first"}, map[string]any{"telemetry_service_name": "second"}, ""},
	} {
		ctx := fixture()
		ctx.ServiceName = "service-browser"
		for key, value := range test.backend {
			ctx.ComponentConfig[key] = value
		}
		ctx.PeerConfigs = map[string]map[string]any{"browser-telemetry": test.client}
		settings, _, err := new(Generator).resolveAssets(ctx)
		if test.want == "" {
			if err == nil {
				t.Fatal("conflicting identity enabled the relay")
			}
			files, _, err := new(Generator).Generate(ctx)
			if err == nil || len(files) != 0 {
				t.Fatal("conflicting identity produced backend files")
			}
			continue
		}
		if err != nil || settings.TelemetryService != test.want || settings.RuntimeConfigOffset == 0 {
			t.Fatal("backend did not bind the relay and runtime metadata", err)
		}
	}
}

func TestDynamicStyleDeclaration(t *testing.T) {
	g := new(Generator)
	ctx := fixture()
	ctx.ComponentConfig["dynamic_styles"] = true
	files, _, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, file := range files {
		if file.Path == "browser/dom/index.js" {
			found = bytes.Contains(file.Bytes(), []byte("export function replaceTrustedHTML"))
		}
	}
	if !found {
		t.Fatal("declared dynamic styles did not generate the common DOM package")
	}
	for _, value := range []any{nil, "true", 1, []any{true}} {
		ctx.ComponentConfig["dynamic_styles"] = value
		if _, err := g.config(ctx.ComponentConfig); err == nil {
			t.Fatal("invalid dynamic style declaration accepted")
		}
	}
	ctx.ComponentConfig["dynamic_styles"] = true
	ctx.Inputs["ui/index.html"] = []byte(`<html><head><meta name="stego-style-nonce" content="fixed"></head></html>`)
	if g.ValidateContext(ctx) == nil {
		t.Fatal("application nonce metadata accepted")
	}
	ctx = fixture()
	ctx.ComponentConfig["dynamic_styles"] = true
	delete(ctx.ComponentConfig, "assets")
	if (&Generator{LocalApplicationPort: 8080}).ValidateContext(ctx) == nil {
		t.Fatal("dynamic styles without captured HTML accepted")
	}
}

func TestBrowserAssemblyUsesDeclaredPool(t *testing.T) {
	ctx := fixture()
	_, backend, err := new(Generator).Generate(ctx)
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
	shared, err := compiler.Assemble(compiler.AssemblerInput{ModuleName: ctx.ModuleName, OutDirName: ctx.OutDirName, GoVersion: "1.26.12", Wirings: []compiler.ComponentWiring{{Name: "browser-backend", Wiring: backend}, {Name: "postgres-adapter", Wiring: pool}, {Name: "otel-tracing", Wiring: runtime}}})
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
}

func TestLocalApplicationGeneration(t *testing.T) {
	ctx := fixture()
	delete(ctx.ComponentConfig, "assets")
	ctx.Inputs = nil
	g := &Generator{LocalApplicationPort: 8000}
	first, wiring, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, again, err := g.Generate(ctx)
	if err != nil || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(wiring, again) {
		t.Fatal("application generation is not stable", err)
	}
	inputs, err := g.InputFiles(ctx.ComponentConfig)
	if err != nil || len(inputs) != 0 {
		t.Fatal("upstream application has embedded inputs", err)
	}
	for _, file := range first {
		if strings.Contains(file.Path, "/public/") {
			t.Fatal("upstream application has embedded assets")
		}
	}
	for _, key := range []string{"assets", "asset_bundle", "telemetry_service_name", "local_application_port"} {
		ctx := ctx
		ctx.ComponentConfig = map[string]any{"api_prefix": "/api/v1", "routes": []any{"/"}, key: "unsupported"}
		if _, _, err := g.Generate(ctx); err == nil {
			t.Fatal("accepted incompatible configuration", key)
		}
	}
	for _, port := range []int{-1, 80, 65536} {
		if _, _, err := (&Generator{LocalApplicationPort: port}).Generate(ctx); err == nil {
			t.Fatal("accepted invalid application port", port)
		}
	}
}

func TestCapturedApplicationGeneration(t *testing.T) {
	ctx := fixture()
	ctx.ComponentConfig["telemetry_service_name"] = "captured-application"
	g := &Generator{LocalApplicationPort: 8000}
	first, wiring, err := g.Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	second, again, err := g.Generate(ctx)
	if err != nil || !reflect.DeepEqual(first, second) || !reflect.DeepEqual(wiring, again) {
		t.Fatal("captured application generation changed", err)
	}
	config, _, err := g.resolveAssets(ctx)
	if err != nil || len(config.ScriptHashes) != 1 || config.RuntimeConfigOffset == 0 {
		t.Fatal("captured application lost its content checks", err)
	}
	ctx.Inputs["ui/index.html"] = []byte(`<html><head></head><script src="https://external.example/a.js"></script></html>`)
	if _, _, err := g.Generate(ctx); err == nil {
		t.Fatal("captured application accepted an external script")
	}
	bundle, err := browserassets.Encode([]browserassets.Asset{{Path: "index.html", Data: fixture().Inputs["ui/index.html"]}, {Path: "assets/main.js", Data: []byte(`"use strict";`)}})
	if err != nil {
		t.Fatal(err)
	}
	delete(ctx.ComponentConfig, "assets")
	ctx.ComponentConfig["asset_bundle"] = "ui/app.zip"
	ctx.Inputs = map[string][]byte{"ui/app.zip": bundle}
	if _, _, err := g.Generate(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestDatabaseLoginNameLength(t *testing.T) {
	t.Run("ST-SUP-RC02-OC56-T04 A service name whose database logins are longer than 63 bytes is refused, naming the login", func(t *testing.T) {
		ctx := fixture()
		// A name of 54 bytes gives the login <service>_migrator of 63 bytes, the most PostgreSQL holds.
		ctx.ServiceName = "a-" + strings.Repeat("b", 52)
		if err := new(Generator).ValidateContext(ctx); err != nil {
			t.Errorf("a service name of 54 bytes is refused: %v", err)
		}
		ctx.ServiceName = "a-" + strings.Repeat("b", 53)
		if err := new(Generator).ValidateContext(ctx); err == nil || !strings.Contains(err.Error(), "a_"+strings.Repeat("b", 53)+"_migrator, which is longer than the 63 bytes") {
			t.Errorf("a service name of 55 bytes is not refused with its login: %v", err)
		}
		if _, _, err := new(Generator).Generate(ctx); err == nil {
			t.Error("Generate takes a service name of 55 bytes")
		}
	})
}
