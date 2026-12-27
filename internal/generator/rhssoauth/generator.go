// Package rhssoauth adds SSO claim mapping to the shared verified JWT runtime.
package rhssoauth

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"net/textproto"
	"net/url"
	"path"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/jwtauth"
	"github.com/910-software-solutions/stego/internal/types"
)

//go:embed sso.go.tmpl
var ssoTemplate string

type Generator struct{}

// MinimumGoVersion includes the verified JWT dependency and cancellation API.
func (*Generator) MinimumGoVersion() string { return "1.21.0" }

func (*Generator) ValidateContext(ctx gen.Context) error {
	if err := new(jwtauth.Generator).ValidateContext(ctx); err != nil {
		return err
	}
	for _, name := range []string{"issuer", "audience", "jwk_cert_url", "jwk_cert_file", "jwk_ca_file"} {
		value, exists := ctx.ComponentConfig[name]
		if !exists {
			continue
		}
		s, ok := value.(string)
		if !ok || strings.TrimSpace(s) != s {
			return fmt.Errorf("%s must be a string without surrounding whitespace", name)
		}
		if s != "" && (name == "issuer" || name == "jwk_cert_url") {
			u, err := url.Parse(s)
			if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
				return fmt.Errorf("%s must be an HTTPS URL", name)
			}
		}
	}
	_, err := publicPaths(ctx)
	return err
}

func publicPaths(ctx gen.Context) ([]string, error) {
	paths := []string{"/healthcheck", "/metrics"}
	if value, exists := ctx.ComponentConfig["public_paths"]; exists {
		list, ok := value.([]any)
		if !ok {
			return nil, fmt.Errorf("public_paths must be a list")
		}
		paths = nil
		for _, value := range list {
			s, ok := value.(string)
			if !ok || !strings.HasPrefix(s, "/") || path.Clean(s) != s || strings.ContainsAny(s, "?%#\\\r\n\t ") {
				return nil, fmt.Errorf("public_paths must contain exact absolute URL paths")
			}
			paths = append(paths, s)
		}
	}
	for i, p := range paths {
		if ctx.BasePath != "" && p != ctx.BasePath && !strings.HasPrefix(p, ctx.BasePath+"/") {
			paths[i] = ctx.BasePath + p
		}
	}
	seen := map[string]bool{}
	unique := []string{}
	paths = append(paths, ctx.BasePath+"/openapi")
	for _, version := range ctx.EarlierVersionNumbers() {
		paths = append(paths, types.VersionBase(ctx.BasePath, version)+"/openapi")
	}
	for _, p := range paths {
		if !seen[p] {
			unique = append(unique, p)
			seen[p] = true
		}
	}
	return unique, nil
}

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	ns := ctx.OutputNamespace
	if ns == "" {
		ns = "internal/auth"
	}
	shared := ctx
	// Retain the SSO error code prefix while using the common error response.
	shared.ServiceName = strings.TrimSuffix(strings.TrimSuffix(ctx.ServiceName, "-api"), "-service")
	files, wiring, err := new(jwtauth.Generator).Generate(shared)
	if err != nil {
		return nil, nil, err
	}
	paths, err := publicPaths(ctx)
	if err != nil {
		return nil, nil, err
	}
	setting := func(name, fallback string) string {
		if s, ok := ctx.ComponentConfig[name].(string); ok && s != "" {
			return s
		}
		return fallback
	}
	errorType := "about:blank"
	if ctx.ErrorTypeBase != "" {
		errorType = ctx.ErrorTypeBase + "unauthorized"
	}
	header, _ := ctx.ComponentConfig["header"].(string)
	if header == "" {
		header = "Authorization"
	}
	data := struct {
		Package, Issuer, Audience, URL, File, CAFile, Tracing, Header, ErrorType, ErrorCode string
		PublicPaths                                                                         []string
	}{
		path.Base(ns), setting("issuer", ""), setting("audience", ""),
		setting("jwk_cert_url", "https://sso.redhat.com/auth/realms/redhat-external/protocol/openid-connect/certs"),
		setting("jwk_cert_file", ""), setting("jwk_ca_file", ""), "", textproto.CanonicalMIMEHeaderKey(header), errorType,
		deriveErrorPrefix(ctx.ServiceName) + "-AUT-001", paths,
	}
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		data.Tracing = gen.TracingRuntimePackage
	}
	// The SSO handler, its claim mapping and the key source are the runtime library's package
	// registry/runtime/jwtauth (ST-SUP-RP28, ST-STD-RUNTIME-R05): the component emits only what the declaration
	// states and the constructors that the wiring calls.
	tmpl, err := template.New("sso").Parse(ssoTemplate)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	source, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ns, "sso.go"), Content: source})
	index := 0
	wiring.Constructors = []string{path.Base(ns) + ".NewJWTHandlerWithContext()"}
	wiring.ConstructorResources = map[int][]gen.Resource{0: {gen.ServiceContext}}
	if data.Tracing != "" {
		wiring.Constructors = []string{path.Base(ns) + ".NewJWTHandlerWithTelemetry(tracingRuntime)"}
		wiring.ConstructorDeps = map[int][]string{0: {"tracingRuntime"}}
	}
	wiring.ConstructorReturnsError = map[int]bool{0: true}
	wiring.MiddlewareConstructor = &index
	wiring.MiddlewareWrapExpr = "%s.Build()(%s)"
	wiring.ConstructorDeferCalls = map[int]string{0: "Stop()"}
	if err := gen.ValidateNamespace(ns, files); err != nil {
		return nil, nil, err
	}
	return files, wiring, nil
}

func deriveErrorPrefix(serviceName string) string {
	name := strings.TrimSuffix(strings.TrimSuffix(serviceName, "-api"), "-service")
	return strings.ToUpper(strings.ReplaceAll(name, "-", ""))
}
