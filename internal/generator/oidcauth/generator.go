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
	"time"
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
	// KnownAs and KnownAsFor are the settings known_as and known_as_for: the first issuer of the service, whose persons
	// keep their IDs, and the present issuer that this is stated for (ST-SUP-RP13-LC25).
	KnownAs, KnownAsFor string
	// FormerIssuer, FormerAudience and FormerUntil are the settings former_issuer, former_audience and former_until: a
	// former issuer that the service accepts until a time of RFC 3339 (ST-SUP-RP13-LC26).
	FormerIssuer, FormerAudience, FormerUntil string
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
// opt-in accept_id_token, which must be true or false and is false when absent (ST-SUP-Q218). A declaration that
// states no issuer or no audience passes, and the deployment gives it (ST-SUP-RC37-OC01). It refuses
// a service with no entity, no command and no query: the runtime verifier guards the generated commands and queries,
// and such a service has none, so oidc-auth would verify nothing (ST-SUP-RC37-OC04).
func (*Generator) RuntimeAuth(ctx gen.Context) (gen.RuntimeAuth, error) {
	if len(ctx.Entities) == 0 && len(ctx.Commands) == 0 && len(ctx.Queries) == 0 {
		return gen.RuntimeAuth{}, fmt.Errorf("%s verifies through the runtime verifier of the generated commands and queries; a service with no entity, no command and no query has none (ST-SUP-RC37-OC04)", Component)
	}
	c := Config{FromDeployment: true}
	for key, target := range map[string]*string{"issuer": &c.Issuer, "audience": &c.Audience, "header": &c.Header,
		"roles_claim": &c.RoleClaim, "subject_claim": &c.SubjectClaim, "ca_file": &c.CAFile, "known_as": &c.KnownAs, "known_as_for": &c.KnownAsFor,
		"former_issuer": &c.FormerIssuer, "former_audience": &c.FormerAudience, "former_until": &c.FormerUntil} {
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
	return Configure(Component, c)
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
	issuerStated := c.Issuer != "" || !c.FromDeployment
	if issuerStated && !issuerURL(c.Issuer) {
		return refuse("issuer", "must be the HTTPS URL of the provider, with no user, query or fragment;")
	}
	audienceStated := c.Audience != "" || !c.FromDeployment
	if audienceStated && (c.Audience == "" || !clean(c.Audience) || strings.TrimSpace(c.Audience) != c.Audience) {
		return refuse("audience", "must be the audience that each token names;")
	}
	if err := CheckKnownAs(component, c.Issuer, c.KnownAs, c.KnownAsFor); err != nil {
		return gen.RuntimeAuth{}, err
	}
	if err := checkFormer(component, c); err != nil {
		return gen.RuntimeAuth{}, err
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
		SubjectClaim: c.SubjectClaim, CAFile: c.CAFile, Algorithms: algorithms, AcceptIDToken: c.AcceptIDToken,
		KnownAs: c.KnownAs, KnownAsFor: c.KnownAsFor, FormerIssuer: c.FormerIssuer, FormerAudience: c.FormerAudience, FormerUntil: c.FormerUntil}, nil
}

// checkFormer checks the settings of the former issuer (ST-SUP-RP13-LC26): the issuer and the end time together, beside
// a known_as when the declaration states the issuer, an issuer of the right form that is not the present one, and a time
// of RFC 3339. The running service compares the end time with its clock: a generation gives the same code on each day.
func checkFormer(component string, c Config) error {
	refuse := func(setting, problem string) error {
		return SettingFault(component, setting, "the setting %s %s of %s", setting, problem, component)
	}
	if c.FormerIssuer == "" && c.FormerAudience == "" && c.FormerUntil == "" {
		return nil
	}
	_, err := time.Parse(time.RFC3339, c.FormerUntil)
	switch {
	case c.FormerIssuer == "":
		return refuse("former_issuer", "must be stated with former_until: it is the issuer before the move;")
	case !issuerURL(c.FormerIssuer):
		return refuse("former_issuer", "must be the HTTPS URL of the issuer before the move, with no user, query or fragment;")
	case c.FormerIssuer == c.Issuer:
		return refuse("former_issuer", "must not be the issuer: state the issuer before the move;")
	case c.Issuer != "" && c.KnownAs == "":
		return refuse("former_issuer", "needs known_as and known_as_for, so that a person has one ID at the two issuers;")
	case c.FormerAudience != "" && (!clean(c.FormerAudience) || strings.TrimSpace(c.FormerAudience) != c.FormerAudience):
		return refuse("former_audience", "must be the audience that each token of the former issuer names;")
	case err != nil:
		return refuse("former_until", "must be a time of RFC 3339, such as 2027-03-01T00:00:00Z;")
	}
	return nil
}

// CheckKnownAs checks the settings known_as and known_as_for of a component, which state that the persons of the
// present issuer keep the IDs that they have at the first one (ST-SUP-RP13-LC25): both or none, a known_as that has the
// form of an issuer, and a known_as_for that is the issuer when the declaration states one. When it states none, the
// running service compares known_as_for with the issuer of the deployment.
func CheckKnownAs(component, issuer, knownAs, knownAsFor string) error {
	refuse := func(setting, problem string) error {
		return SettingFault(component, setting, "the setting %s %s of %s", setting, problem, component)
	}
	switch {
	case knownAs == "" && knownAsFor == "":
		return nil
	case knownAs == "":
		return refuse("known_as", "must be stated with known_as_for: it is the first issuer, whose persons keep their IDs;")
	case knownAsFor == "":
		return refuse("known_as_for", "must be stated with known_as: it is the present issuer;")
	case !issuerURL(knownAs):
		return refuse("known_as", "must be the HTTPS URL of the first issuer, with no user, query or fragment;")
	case !issuerURL(knownAsFor) || issuer != "" && knownAsFor != issuer:
		return refuse("known_as_for", "must be the issuer: state for each new issuer again that it names the same persons;")
	}
	return nil
}

// issuerURL reports whether the text passes the check of the runtime verifier: an HTTPS URL with a host and no user or
// fragment, which is the same text after TrimSpace and holds no control character (ST-SUP-RP13-LC05), and no query.
func issuerURL(text string) bool {
	issuer, err := url.Parse(text)
	return err == nil && issuer.Scheme == "https" && issuer.Hostname() != "" && issuer.User == nil && issuer.RawQuery == "" &&
		!issuer.ForceQuery && issuer.Fragment == "" && issuer.Opaque == "" && clean(text) && strings.TrimSpace(text) == text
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
