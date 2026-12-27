// Package oidcauth is the oidc-auth component: sign-in with any OpenID Connect provider on the runtime data path
// (ST-SUP-RC37). It emits no verifier, key set or key source: the verifier of the runtime library verifies each
// token (ST-SUP-RP13), and the component gives the compiler the settings that the declaration states for it, which
// the runtime wiring passes to the service runtime (ST-SUP-RC37-OC04).
package oidcauth

import (
	"fmt"
	"net/url"
	"path"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/internal/gen"
)

// Component is the name of the component.
const Component = "oidc-auth"

// Algorithms is the allow list of the runtime verifier (ST-SUP-RP13-LC03): a declaration may accept only these.
var Algorithms = []string{"RS256", "ES256"}

// SubjectClaims is the allow list of the subject claim, as the runtime verifier holds it (ST-SUP-RP13-LC13): sub,
// and oid, the immutable object ID of Microsoft Entra ID. A claim that the user or the provider can change, such as
// email, preferred_username or upn, could map two accounts to one subject (ST-SUP-RC37-OC03).
var SubjectClaims = []string{"sub", "oid"}

// Generator is the generator of oidc-auth.
type Generator struct{}

// Config is the sign-in that a declaration states for an OpenID Connect provider: the issuer that names the
// provider, the audience, the accepted signing algorithms, the subject claim, the role claim, the header, the CA
// file and the opt-in to an ID token as the bearer. An empty field takes the default of the runtime verifier, except
// the issuer and the audience, which Configure needs unless FromDeployment is true.
type Config struct {
	Issuer, Audience, Header, RoleClaim, SubjectClaim, CAFile string
	Algorithms                                                []string
	// FromDeployment lets the declaration state no issuer or no audience: the running service then takes it from
	// STEGO_AUTHN_ISSUER or STEGO_AUTHN_AUDIENCE and refuses to start without it (ST-SUP-RC37-OC01, ST-SUP-Q311).
	FromDeployment bool
	// AcceptIDToken is the setting accept_id_token: true opts the verifier in to an ID token as the bearer, for a
	// web client and an API that share one client ID at a provider with no JWT access token (ST-SUP-Q218).
	AcceptIDToken bool
}

// ValidateContext refuses a declaration of oidc-auth that RuntimeAuth refuses.
func (g *Generator) ValidateContext(ctx gen.Context) error {
	_, err := g.RuntimeAuth(ctx)
	return err
}

// RuntimeAuth reads the settings of oidc-auth from the declaration and gives them to the runtime wiring, with the
// opt-in accept_id_token, which must be true or false and is false when absent (ST-SUP-Q218). With provider_list, the
// deployment gives the list of the providers (ST-SUP-RC37-OC05). A declaration that
// states no issuer or no audience passes, and the deployment gives it (ST-SUP-RC37-OC01). It refuses
// a service with no entity, no command and no query: the runtime verifier guards the generated commands and queries,
// and such a service has none, so oidc-auth would verify nothing (ST-SUP-RC37-OC04).
func (*Generator) RuntimeAuth(ctx gen.Context) (gen.RuntimeAuth, error) {
	if len(ctx.Entities) == 0 && len(ctx.Commands) == 0 && len(ctx.Queries) == 0 {
		return gen.RuntimeAuth{}, fmt.Errorf("%s verifies through the runtime verifier of the generated commands and queries; a service with no entity, no command and no query has none (ST-SUP-RC37-OC04)", Component)
	}
	c := Config{FromDeployment: true}
	for key, target := range map[string]*string{"issuer": &c.Issuer, "audience": &c.Audience, "header": &c.Header,
		"roles_claim": &c.RoleClaim, "subject_claim": &c.SubjectClaim, "ca_file": &c.CAFile} {
		value, err := text(ctx.ComponentConfig, key)
		if err != nil {
			return gen.RuntimeAuth{}, err
		}
		*target = value
	}
	if raw, present := ctx.ComponentConfig["algorithms"]; present && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return gen.RuntimeAuth{}, SettingFault(Component, "algorithms", "the setting algorithms of %s must be a list of algorithm names", Component)
		}
		for _, item := range list {
			name, ok := item.(string)
			if !ok {
				return gen.RuntimeAuth{}, SettingFault(Component, "algorithms", "the setting algorithms of %s must be a list of algorithm names", Component)
			}
			c.Algorithms = append(c.Algorithms, name)
		}
	}
	if raw, present := ctx.ComponentConfig["accept_id_token"]; present && raw != nil {
		accept, ok := raw.(bool)
		if !ok {
			return gen.RuntimeAuth{}, SettingFault(Component, "accept_id_token", "the setting accept_id_token of %s must be true or false", Component)
		}
		c.AcceptIDToken = accept
	}
	list, ok := false, true
	if raw, present := ctx.ComponentConfig["provider_list"]; present && raw != nil {
		list, ok = raw.(bool)
	}
	switch {
	case !ok:
		return gen.RuntimeAuth{}, SettingFault(Component, "provider_list", "the setting provider_list of %s must be true or false", Component)
	case list:
		return providerList(c)
	}
	return Configure(Component, c)
}

// providerList gives the settings of a declaration that leaves the list of the sign-in providers to the deployment
// (ST-SUP-RC37-OC05): the header alone. It refuses each setting of one provider that is not at its default, because the
// entries of the file state them, each for its own provider.
func providerList(c Config) (gen.RuntimeAuth, error) {
	for _, s := range []struct {
		name   string
		stated bool
	}{{"issuer", c.Issuer != ""}, {"audience", c.Audience != ""}, {"roles_claim", c.RoleClaim != ""}, {"ca_file", c.CAFile != ""},
		{"algorithms", len(c.Algorithms) > 0 && !slices.Equal(c.Algorithms, []string{"RS256"})},
		{"subject_claim", c.SubjectClaim != "" && c.SubjectClaim != "sub"}, {"accept_id_token", c.AcceptIDToken}} {
		if s.stated {
			return gen.RuntimeAuth{}, SettingFault(Component, s.name, "the setting %s of %s is for one provider, and provider_list is true: state it for each provider in the file of STEGO_SIGN_IN_PROVIDERS_FILE", s.name, Component)
		}
	}
	auth, err := Configure(Component, Config{Header: c.Header, FromDeployment: true})
	if err != nil {
		return gen.RuntimeAuth{}, err
	}
	return gen.RuntimeAuth{Header: auth.Header, ProviderList: true}, nil
}

// Generate checks the declaration and emits no file: the runtime verifier does the verification (ST-SUP-RC37-OC04),
// and the compiler passes the settings of RuntimeAuth to it.
func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	return nil, &gen.Wiring{}, nil
}

// SettingFault gives a fault of a setting of a component, so that checking names the setting by its path under
// overrides (gen.InputFault). The text never holds the value.
func SettingFault(component, setting, format string, args ...any) error {
	return &gen.InputFault{Component: component, Setting: setting, Message: fmt.Sprintf(format, args...)}
}

// Configure checks the sign-in that a component states and gives its runtime settings: an issuer that is an HTTPS
// URL with no user, query or fragment (ST-SUP-RC37-OC01), an audience, accepted algorithms of the allow list each
// once (ST-SUP-RC37-OC02), a subject claim of the allow list sub and oid, a role claim that is a dotted path
// (ST-SUP-RC37-OC03), a header that is an HTTP field name and an absolute CA file.
// The checks are those of the runtime verifier, so a declaration it would refuse at start is refused at generation.
// With FromDeployment, an issuer or an audience that is empty is not stated and passes; a stated one gets each check.
// The component name names the component in each refusal.
func Configure(component string, c Config) (gen.RuntimeAuth, error) {
	refuse := func(setting, format string, args ...any) (gen.RuntimeAuth, error) {
		return gen.RuntimeAuth{}, SettingFault(component, setting, "the setting "+setting+" "+format+" of "+component, args...)
	}
	issuer, err := url.Parse(c.Issuer)
	// The check of the runtime verifier: an HTTPS URL with a host and no user or fragment, which is the same text
	// after TrimSpace and holds no control character (ST-SUP-RP13-LC05), and no query.
	issuerStated := c.Issuer != "" || !c.FromDeployment
	if issuerStated && (c.Issuer == "" || err != nil || issuer.Scheme != "https" || issuer.Hostname() == "" || issuer.User != nil ||
		issuer.RawQuery != "" || issuer.ForceQuery || issuer.Fragment != "" || issuer.Opaque != "" || !clean(c.Issuer) ||
		strings.TrimSpace(c.Issuer) != c.Issuer) {
		return refuse("issuer", "must be the HTTPS URL of the provider, with no user, query or fragment;")
	}
	audienceStated := c.Audience != "" || !c.FromDeployment
	if audienceStated && (c.Audience == "" || !clean(c.Audience) || strings.TrimSpace(c.Audience) != c.Audience) {
		return refuse("audience", "must be the audience that each token names;")
	}
	algorithms := slices.Clone(c.Algorithms)
	if len(algorithms) == 0 {
		algorithms = []string{"RS256"}
	}
	for i, name := range algorithms {
		if !slices.Contains(Algorithms, name) || slices.Contains(algorithms[:i], name) {
			return refuse("algorithms", "must name each accepted algorithm once, from %s (no none, HMAC or other algorithm);", strings.Join(Algorithms, " and "))
		}
	}
	subject := c.SubjectClaim
	if subject == "" {
		subject = "sub"
	}
	if !slices.Contains(SubjectClaims, subject) {
		return refuse("subject_claim", "must be sub or oid, a claim that the user cannot change;")
	}
	if c.RoleClaim != "" {
		segments := strings.Split(c.RoleClaim, ".")
		if len(c.RoleClaim) > 128 || len(segments) > 8 {
			return refuse("roles_claim", "must be a dotted claim path;")
		}
		for _, segment := range segments {
			if !claimName(segment) {
				return refuse("roles_claim", "must be a dotted claim path;")
			}
		}
	}
	header := c.Header
	if header == "" {
		header = "Authorization"
	}
	if !headerName(header) {
		return refuse("header", "must be an HTTP header name;")
	}
	if c.CAFile != "" && (!path.IsAbs(c.CAFile) || path.Clean(c.CAFile) != c.CAFile || !clean(c.CAFile)) {
		return refuse("ca_file", "must be an absolute clean path;")
	}
	return gen.RuntimeAuth{Issuer: c.Issuer, Audience: c.Audience, Header: c.Header, RoleClaim: c.RoleClaim,
		SubjectClaim: c.SubjectClaim, CAFile: c.CAFile, Algorithms: algorithms, AcceptIDToken: c.AcceptIDToken}, nil
}

// text gives a setting that is text, or empty when it is absent.
func text(config map[string]any, key string) (string, error) {
	value, present := config[key]
	if !present || value == nil {
		return "", nil
	}
	s, ok := value.(string)
	if !ok {
		return "", SettingFault(Component, key, "the setting %s of %s must be text", key, Component)
	}
	return s, nil
}

// clean reports whether the text holds no control, format or separator character other than the space.
func clean(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r != ' ' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)) {
			return false
		}
	}
	return true
}

// claimName reports whether the name is a claim name that the runtime verifier reads: 1 to 64 letters, digits, _
// or -.
func claimName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

// headerName reports whether the name is an HTTP header field name (an RFC 9110 token) of at most 64 bytes.
func headerName(name string) bool {
	if name == "" || len(name) > 64 {
		return false
	}
	for _, r := range name {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", r)) {
			return false
		}
	}
	return true
}
