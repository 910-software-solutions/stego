// Package jwtauth generates verified JWT authentication.
package jwtauth

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"net/textproto"
	"path"
	"slices"
	"strings"
	"text/template"
	"unicode"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/internal/gen"
)

//go:embed middleware.go.tmpl
var middlewareTemplate string

// Algorithms is the allow list of the setting algorithms: the fixed allow list of the runtime verifier
// (ST-SUP-RP13-LC03), as oidc-auth holds it. No none, no HMAC and no other algorithm (ST-SUP-RC11-OC34).
var Algorithms = []string{"RS256", "ES256"}

// defaultAlgorithms is the list of a declaration that states no algorithms, or an empty list: RS256 alone, the
// default of the runtime verifier too, so a service that states none verifies as before (ST-SUP-RC11-OC34).
var defaultAlgorithms = []string{"RS256"}

// DeclaredAlgorithms reads the setting algorithms of jwt-auth from a resolved component configuration: a list of
// names of the allow list, each once; absent, null or empty is RS256 alone. The runtime verifier accepts a token only
// when its alg is in the list and is the one algorithm of the key that its kid selects (ST-SUP-RP13-LC03).
// IsDefault tells whether the list is RS256 alone (ST-SUP-RC11-OC34).
func DeclaredAlgorithms(config map[string]any) (algorithms []string, isDefault bool, err error) {
	refused := fmt.Errorf("the setting algorithms of jwt-auth must name each accepted algorithm once, from %s (no none, HMAC or other algorithm)", strings.Join(Algorithms, " and "))
	switch raw := config["algorithms"].(type) {
	case nil:
	case []string:
		algorithms = slices.Clone(raw)
	case []any:
		for _, item := range raw {
			name, ok := item.(string)
			if !ok {
				return nil, false, refused
			}
			algorithms = append(algorithms, name)
		}
	default:
		return nil, false, refused
	}
	if len(algorithms) == 0 {
		algorithms = slices.Clone(defaultAlgorithms)
	}
	for i, name := range algorithms {
		if !slices.Contains(Algorithms, name) || slices.Contains(algorithms[:i], name) {
			return nil, false, refused
		}
	}
	return algorithms, slices.Equal(algorithms, defaultAlgorithms), nil
}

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
	// algorithms is checked on both data paths; Generate, which runs only off the runtime data path, refuses more.
	if _, _, err := DeclaredAlgorithms(ctx.ComponentConfig); err != nil {
		return err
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
	// The compiler runs Generate only for a service off the runtime data path (on it, the runtime verifier takes the
	// declared algorithms). The verifier that Generate emits checks RS256 alone, so it refuses another list rather
	// than drop it in silence (ST-SUP-RC11-OC34).
	if _, isDefault, _ := DeclaredAlgorithms(ctx.ComponentConfig); !isDefault {
		return nil, nil, fmt.Errorf("the setting algorithms of jwt-auth other than [RS256] is served only on the runtime data path (a service with entities, commands or queries); the verifier that jwt-auth emits for this service accepts RS256 alone")
	}
	for _, name := range []string{"known_as", "known_as_for"} {
		if setting(ctx, name, "") != "" {
			return nil, nil, fmt.Errorf("the setting %s of jwt-auth is served only on the runtime data path (a service with entities, commands or queries), whose persons have an ID with the issuer", name)
		}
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
	data := struct{ Package, Header, Issuer, Audience, KeyFile, KeyID, ErrorType, ErrorCode, RolesClaim string }{
		Package: path.Base(ns), Header: header,
		Issuer: setting(ctx, "issuer", ""), Audience: setting(ctx, "audience", ""),
		KeyFile: setting(ctx, "public_key_file", ""), KeyID: setting(ctx, "key_id", ""), ErrorType: errorType,
		ErrorCode:  strings.ToUpper(strings.ReplaceAll(ctx.ServiceName, "-", "")) + "-AUT-001",
		RolesClaim: rolesClaim,
	}
	// The verifier, the middleware, the key set, the key source with its telemetry hook and the grant policy are the
	// runtime library's package registry/runtime/jwtauth (ST-SUP-RP28, ST-STD-RUNTIME-R05): the component emits only
	// what the declaration states, and the two constructors that the wiring calls.
	tmpl, err := template.New("middleware").Parse(middlewareTemplate)
	if err != nil {
		return nil, nil, err
	}
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, data); err != nil {
		return nil, nil, err
	}
	source, err := format.Source(buf.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("formatting authentication code: %w", err)
	}
	files := []gen.File{{Path: path.Join(ns, "middleware.go"), Content: source}}
	if err := gen.ValidateNamespace(ns, files); err != nil {
		return nil, nil, err
	}
	middlewareIndex := 0
	wiring := &gen.Wiring{
		Imports: []string{ns}, Constructors: []string{data.Package + ".NewAuthMiddleware()"},
		ConstructorReturnsError: map[int]bool{0: true},
		MiddlewareConstructor:   &middlewareIndex, MiddlewareWrapExpr: "%s(%s)",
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
