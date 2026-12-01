// Package jwtauth generates verified JWT authentication.
package jwtauth

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"net/textproto"
	"path"
	"strings"
	"text/template"
	"unicode"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/internal/gen"
)

//go:embed middleware.go.tmpl
var middlewareTemplate string

//go:embed jwks.go.tmpl
var jwksTemplate string

//go:embed grants.go.tmpl
var grantsTemplate string

//go:embed key_source.go.tmpl
var keySourceTemplate string

//go:embed telemetry.go.tmpl
var telemetryTemplate string

// Generator produces the jwt-auth component.
type Generator struct{}

// MinimumGoVersion includes the verified JWT dependency and cancellation API.
func (*Generator) MinimumGoVersion() string { return "1.21.0" }

func (*Generator) ValidateContext(ctx gen.Context) error {
	if tracing := ctx.PeerNamespaces["otel-tracing"]; tracing != "" {
		if err := gen.ValidateGoPackageNamespace(tracing); err != nil {
			return err
		}
		if ctx.ModuleName == "" {
			return fmt.Errorf("authentication telemetry requires a module name")
		}
	}
	mode := setting(ctx, "mode", "middleware")
	if mode != "middleware" && mode != "verifier" {
		return fmt.Errorf("authentication mode must be middleware or verifier")
	}
	rolesClaim := ""
	if value, present := ctx.ComponentConfig["roles_claim"]; present {
		var ok bool
		rolesClaim, ok = value.(string)
		if !ok || !validRolesClaim(rolesClaim) {
			return fmt.Errorf("roles_claim must be a dotted claim path or an empty string")
		}
	}
	// key_id names the one kid that a token of the key file must name (ST-SUP-RP13-LC19).
	if value, present := ctx.ComponentConfig["key_id"]; present {
		keyID, ok := value.(string)
		if !ok || !validKeyID(keyID) {
			return fmt.Errorf("key_id must be text of at most 255 bytes with no control character and no space at its ends")
		}
	}
	header := setting(ctx, "header", "Authorization")
	if textproto.CanonicalMIMEHeaderKey(header) == "" || strings.ContainsAny(header, " \t\r\n:") {
		return fmt.Errorf("invalid authentication header %q", header)
	}
	for _, ch := range header {
		if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", ch)) {
			return fmt.Errorf("invalid authentication header %q", header)
		}
	}

	ns := ctx.OutputNamespace
	if ns == "" {
		ns = "internal/auth"
	}
	return gen.ValidateGoPackageNamespace(ns)
}
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	mode := setting(ctx, "mode", "middleware")
	rolesClaim, _ := ctx.ComponentConfig["roles_claim"].(string)
	ns := ctx.OutputNamespace
	if ns == "" {
		ns = "internal/auth"
	}
	header := setting(ctx, "header", "Authorization")
	header = textproto.CanonicalMIMEHeaderKey(header)
	errorType := "about:blank"
	if ctx.ErrorTypeBase != "" {
		errorType = ctx.ErrorTypeBase + "unauthorized"
	}
	data := struct{ Package, Header, Issuer, Audience, KeyFile, KeyID, ErrorType, ErrorCode, RolesClaim, Tracing string }{
		Package: path.Base(ns), Header: header,
		Issuer: setting(ctx, "issuer", ""), Audience: setting(ctx, "audience", ""),
		KeyFile: setting(ctx, "public_key_file", ""), KeyID: setting(ctx, "key_id", ""), ErrorType: errorType,
		ErrorCode:  strings.ToUpper(strings.ReplaceAll(ctx.ServiceName, "-", "")) + "-AUT-001",
		RolesClaim: rolesClaim,
	}
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		data.Tracing = path.Join(ctx.ModuleName, ctx.OutDirName, peer)
	}
	tmpl, err := template.New("middleware").Parse(middlewareTemplate)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	source, err := format.Source(append(buf.Bytes(), []byte(gen.UnicodeEscapeValidation)...))
	if err != nil {
		return nil, nil, fmt.Errorf("formatting authentication code: %w", err)
	}
	files := []gen.File{{Path: path.Join(ns, "middleware.go"), Content: source}}
	keys, err := template.New("jwks").Parse(jwksTemplate)
	if err != nil {
		return nil, nil, err
	}
	buf.Reset()
	if err := keys.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	keySource, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ns, "jwks.go"), Content: keySource})
	grants, err := template.New("grants").Parse(grantsTemplate)
	if err != nil {
		return nil, nil, err
	}
	buf.Reset()
	if err := grants.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	grantSource, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ns, "grants.go"), Content: grantSource})
	sourceTemplate, err := template.New("key-source").Parse(keySourceTemplate)
	if err != nil {
		return nil, nil, err
	}
	buf.Reset()
	if err := sourceTemplate.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	remoteSource, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ns, "key_source.go"), Content: remoteSource})
	telemetry, err := template.New("telemetry").Parse(telemetryTemplate)
	if err != nil {
		return nil, nil, err
	}
	buf.Reset()
	if err := telemetry.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	telemetrySource, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, err
	}
	files = append(files, gen.File{Path: path.Join(ns, "telemetry.go"), Content: telemetrySource})
	if err := gen.ValidateNamespace(ns, files); err != nil {
		return nil, nil, err
	}
	middlewareIndex := 0
	wiring := &gen.Wiring{
		Imports: []string{ns}, Constructors: []string{data.Package + ".NewAuthMiddleware()"},
		ConstructorReturnsError: map[int]bool{0: true},
		MiddlewareConstructor:   &middlewareIndex, MiddlewareWrapExpr: "%s(%s)",
		GoModRequires: map[string]string{"github.com/golang-jwt/jwt/v5": "v5.3.1"},
	}
	if mode == "verifier" {
		wiring.Constructors = []string{data.Package + ".NewVerifierFromEnvironment()"}
		wiring.MiddlewareConstructor = nil
		wiring.MiddlewareWrapExpr = ""
	}
	return files, wiring, nil
}

// validKeyID reports whether a declared key ID is at most 255 bytes of valid UTF-8 with no space at its ends and no
// control character, format character (such as U+200B or U+FEFF), line or paragraph separator or U+FFFD: the rule of
// clean in registry/runtime/authn, so generation refuses what the key set of the runtime refuses (ST-SUP-RP13-LC19).
func validKeyID(value string) bool {
	if len(value) > 255 || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) || r == utf8.RuneError {
			return false
		}
	}
	return true
}

func validRolesClaim(value string) bool {
	if value == "" {
		return true
	}
	parts := strings.Split(value, ".")
	if len(value) > 128 || len(parts) > 8 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, ch := range part {
			if !(ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9' || ch == '_' || ch == '-') {
				return false
			}
		}
	}
	return true
}

func setting(ctx gen.Context, name, fallback string) string {
	if value, ok := ctx.ComponentConfig[name].(string); ok && value != "" {
		return value
	}
	return fallback
}
