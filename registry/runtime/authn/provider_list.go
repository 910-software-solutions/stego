package authn

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// ProviderEntry is one entry of the list of the sign-in providers that a deployment gives in one file: one OpenID
// Connect provider whose people the service lets in, and what each token of it must hold. Every provider has this one
// form. The API and the browser backend of one app read the same file (ST-SUP-RP14-LC24, ST-SUP-RC02-OC70).
type ProviderEntry struct {
	// Name is the label of the provider, in the logs and in the addresses of the browser backend. No stored row holds it,
	// so it can change.
	Name string `yaml:"name"`
	// Issuer and Audience are what the iss and the aud of each token of the provider name.
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
	// Algorithms, SubjectClaim, RoleClaim and AcceptIDToken are the settings of the same names of oidc-auth, with its
	// defaults. An entry with no roles_claim gives nobody a role.
	Algorithms    []string `yaml:"algorithms"`
	SubjectClaim  string   `yaml:"subject_claim"`
	RoleClaim     string   `yaml:"roles_claim"`
	AcceptIDToken bool     `yaml:"accept_id_token"`
	// CompanyDomain says which sign-ins of the provider prove the domain of a company, and Company names the claim that
	// tells its companies apart when it serves more than one. An entry with neither proves no company.
	CompanyDomain CompanyDomain `yaml:"company_domain"`
	Company       string        `yaml:"company"`
	// KeysURL and KeysFile name the key document of a provider with no discovery document, at most one of the two.
	KeysURL  string `yaml:"keys_url"`
	KeysFile string `yaml:"keys_file"`
	// CAFile is the PEM file of certificate authorities that adds to the system roots for this provider.
	CAFile string `yaml:"ca_file"`
	// Browser is the client of the browser backend at this provider, or nil when no browser signs in there. The API
	// checks its form and does not use it.
	Browser *BrowserClient `yaml:"browser"`
}

// BrowserClient is the OAuth client of a browser backend at one provider.
type BrowserClient struct {
	ClientID string `yaml:"client_id"`
	// ClientSecretFile is the file of the client secret, which only the browser backend reads.
	ClientSecretFile string `yaml:"client_secret_file"`
	// Scopes are the scopes that a sign-in asks for beside openid, at most maxScopes.
	Scopes []string `yaml:"scopes"`
}

// maxScopes is the most scopes of a BrowserClient, as in the setting additional_scopes of browser-backend.
const maxScopes = 7

// providerName is the form of the name of a provider: it can stand in a URL and in a log line as it is.
var providerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

var scopeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9:._/-]{0,127}$`)

// yamlLine is the place of a fault in the text of a YAML error, whose other words can hold a value of the file.
var yamlLine = regexp.MustCompile(`\bline [0-9]+\b`)

// ParseProviders reads the YAML list of the sign-in providers. It refuses a field that no provider has, a list with no
// provider, more than MaxProviders, two of one name or of one issuer, and an entry that New refuses. The text of a
// refusal goes on after the name of the setting; it names the place in the list, and no value of the file.
func ParseProviders(data []byte) ([]ProviderEntry, error) {
	var providers []ProviderEntry
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&providers); err != nil && !errors.Is(err, io.EOF) {
		place := yamlLine.FindString(err.Error())
		if place != "" {
			place = " at " + place
		}
		return nil, errors.New("names a file that is no YAML list of providers, or that has a field that no provider has" + place)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return nil, errors.New("names a file with more than one YAML document")
	}
	if len(providers) == 0 || len(providers) > MaxProviders {
		return nil, fmt.Errorf("names a file with %d providers; give 1 to %d", len(providers), MaxProviders)
	}
	for i, p := range providers {
		if problem := p.problem(providers[:i], fmt.Sprintf(" at the provider %d of the list", i+1)); problem != "" {
			return nil, errors.New(problem)
		}
	}
	return providers, nil
}

// problem gives the fault of the entry after the earlier ones, with its place, or "".
func (p ProviderEntry) problem(earlier []ProviderEntry, at string) string {
	before := func(same func(ProviderEntry) bool) bool { return slices.ContainsFunc(earlier, same) }
	switch {
	case !providerName.MatchString(p.Name):
		return "has no valid name" + at + ": 1 to 32 lower-case letters, digits and hyphens, with a letter first"
	case before(func(o ProviderEntry) bool { return o.Name == p.Name }):
		return "has the name of an earlier provider" + at
	case before(func(o ProviderEntry) bool { return o.Issuer == p.Issuer }):
		return "has the issuer of an earlier provider" + at
	case p.KeysURL != "" && p.KeysFile != "":
		return "has both keys_url and keys_file" + at + "; give one, or neither to find the keys through the issuer"
	case p.CAFile != "" && p.KeysFile != "":
		return "has a ca_file" + at + ", which is not for a keys_file"
	}
	if err := p.Provider(nil).Check(); err != nil {
		return "is refused" + at + ": " + strings.TrimPrefix(err.Error(), ErrSettings.Error()+": ")
	}
	if p.Browser == nil {
		return ""
	}
	switch {
	case p.Browser.ClientID == "" || len(p.Browser.ClientID) > 256 || !clean(p.Browser.ClientID) || strings.Contains(p.Browser.ClientID, " "):
		return "has no valid client_id of browser" + at
	case p.Browser.ClientSecretFile == "":
		return "has no client_secret_file of browser" + at
	case p.KeysURL != "" || p.KeysFile != "":
		return "has a browser client and no discovery document" + at + ": the browser backend finds the provider through its issuer"
	case p.AcceptIDToken && p.Browser.ClientID != p.Audience:
		// An identity token is for the client that asked for it, so the API would refuse each one of this client.
		return "has accept_id_token and a client_id of browser that is not the audience" + at
	case len(p.Browser.Scopes) > maxScopes:
		return fmt.Sprintf("has more than %d scopes of browser%s", maxScopes, at)
	}
	for i, scope := range p.Browser.Scopes {
		if !scopeName.MatchString(scope) || scope == "openid" || scope == "offline_access" || slices.Contains(p.Browser.Scopes[:i], scope) {
			return "has a scope of browser that is not valid, not allowed or given twice" + at
		}
	}
	return ""
}

// Provider gives the settings of the verifier for the entry, with its key set.
func (p ProviderEntry) Provider(keys *KeySet) Provider {
	return Provider{Issuer: p.Issuer, Audience: p.Audience, Algorithms: p.Algorithms, SubjectClaim: p.SubjectClaim,
		RoleClaim: p.RoleClaim, AcceptIDToken: p.AcceptIDToken, Company: p.Company, CompanyDomain: p.CompanyDomain, Keys: keys}
}

// KeySource gives the key source of the entry: its key document, or the discovery document of its issuer.
func (p ProviderEntry) KeySource() KeySource {
	source := KeySource{URL: p.KeysURL, File: p.KeysFile, CAFile: p.CAFile, Late: true}
	if source.URL == "" && source.File == "" {
		source.Issuer = p.Issuer
	}
	return source
}
