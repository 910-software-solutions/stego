package browserbackend

import (
	"bytes"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/browserassets"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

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

func TestInvalidConfig(t *testing.T) {
	cases := map[string]func(*gen.Context){
		"telemetry service":  func(c *gen.Context) { c.ComponentConfig["telemetry_service_name"] = "invalid service" },
		"reserved telemetry": func(c *gen.Context) { c.ComponentConfig["routes"] = []any{"/", "/telemetry/v1/traces"} },
		"logout scope":       func(c *gen.Context) { c.ComponentConfig["logout_scope"] = "all" },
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
