package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// ProvidersFileSetting is the YAML file of the sign-in providers of a service whose declaration leaves them to the
// deployment (Auth.ProviderList, ST-SUP-RP14-LC24). The settings of one provider, such as IssuerSetting, then have no
// value.
const ProvidersFileSetting = "STEGO_SIGN_IN_PROVIDERS_FILE"

// SignInProvider is one entry of the file of ProvidersFileSetting: one OpenID Connect provider whose people the service
// lets in, and what each token of it must hold. Every provider has this one form.
type SignInProvider struct {
	// Name is the label of the provider in the logs of the service. No stored row holds it, so it can change.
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
	CompanyDomain ProviderCompanyDomain `yaml:"company_domain"`
	Company       string                `yaml:"company"`
	// KeysURL and KeysFile name the key document of a provider with no discovery document, at most one of the two.
	KeysURL  string `yaml:"keys_url"`
	KeysFile string `yaml:"keys_file"`
	// CAFile is the PEM file of certificate authorities that adds to the system roots for this provider.
	CAFile string `yaml:"ca_file"`
}

// ProviderCompanyDomain is what makes a sign-in one of a company with a domain of its own, in one of three forms: Claim, the
// claim in which the provider states the domain itself; Email with Verified, the claim of an address and the claim that
// must be true beside it; or Only, the one domain of a provider of one company.
type ProviderCompanyDomain struct {
	Claim    string `yaml:"claim"`
	Email    string `yaml:"email"`
	Verified string `yaml:"verified"`
	Only     string `yaml:"only"`
}

// providerName is the form of the name of a provider: it can stand in a URL and in a log line as it is.
var providerName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

// yamlLine is the place of a fault in the text of a YAML error, whose other words can hold a value of the file.
var yamlLine = regexp.MustCompile(`\bline [0-9]+\b`)

// readProviders reads the list of the sign-in providers from the file of ProvidersFileSetting. It refuses a file with a
// field that it does not know, a list with no provider, more than authn.MaxProviders, two of one name or of one issuer,
// and an entry that the verifier refuses. Each refusal is a *SettingError that names the setting and the place in the
// list, and no value of the file (ST-SUP-RP14-LC24).
func readProviders() ([]SignInProvider, error) {
	path, err := required(ProvidersFileSetting)
	if err != nil {
		return nil, err
	}
	data, err := settingFile(ProvidersFileSetting, path)
	if err != nil {
		return nil, err
	}
	refuse := func(problem string) ([]SignInProvider, error) {
		return nil, settingError(ProvidersFileSetting, problem)
	}
	var providers []SignInProvider
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&providers); err != nil && !errors.Is(err, io.EOF) {
		place := yamlLine.FindString(err.Error())
		if place != "" {
			place = " at " + place
		}
		return refuse("names a file that is no YAML list of providers, or that has a field that no provider has" + place)
	}
	if err := decoder.Decode(new(yaml.Node)); !errors.Is(err, io.EOF) {
		return refuse("names a file with more than one YAML document")
	}
	if len(providers) == 0 || len(providers) > authn.MaxProviders {
		return refuse(fmt.Sprintf("names a file with %d providers; give 1 to %d", len(providers), authn.MaxProviders))
	}
	for i, p := range providers {
		at := fmt.Sprintf(" at the provider %d of the list", i+1)
		before := func(same func(SignInProvider) bool) bool { return slices.ContainsFunc(providers[:i], same) }
		switch {
		case !providerName.MatchString(p.Name):
			return refuse("has no valid name" + at + ": 1 to 32 lower-case letters, digits and hyphens, with a letter first")
		case before(func(o SignInProvider) bool { return o.Name == p.Name }):
			return refuse("has the name of an earlier provider" + at)
		case before(func(o SignInProvider) bool { return o.Issuer == p.Issuer }):
			return refuse("has the issuer of an earlier provider" + at)
		case p.KeysURL != "" && p.KeysFile != "":
			return refuse("has both keys_url and keys_file" + at + "; give one, or neither to find the keys through the issuer")
		case p.CAFile != "" && p.KeysFile != "":
			return refuse("has a ca_file" + at + ", which is not for a keys_file")
		}
		if err := p.trust(nil).Check(); err != nil {
			return refuse("is refused" + at + ": " + strings.TrimPrefix(err.Error(), authn.ErrSettings.Error()+": "))
		}
	}
	return providers, nil
}

// trust gives the settings of the verifier for the provider, with its key set.
func (p SignInProvider) trust(keys *authn.KeySet) authn.Provider {
	return authn.Provider{Issuer: p.Issuer, Audience: p.Audience, Algorithms: p.Algorithms, SubjectClaim: p.SubjectClaim,
		RoleClaim: p.RoleClaim, AcceptIDToken: p.AcceptIDToken, Company: p.Company, CompanyDomain: authn.CompanyDomain(p.CompanyDomain), Keys: keys}
}

// keySource gives the key source of the provider: its key document, or the discovery document of its issuer.
func (p SignInProvider) keySource() authn.KeySource {
	source := authn.KeySource{URL: p.KeysURL, File: p.KeysFile, CAFile: p.CAFile, Late: true}
	if source.URL == "" && source.File == "" {
		source.Issuer = p.Issuer
	}
	return source
}

// issuers gives the issuers whose people the service lets in, in the order of the settings.
func (s Settings) issuers() []string {
	if len(s.Providers) == 0 {
		return []string{s.Issuer}
	}
	issuers := make([]string, len(s.Providers))
	for i, p := range s.Providers {
		issuers[i] = p.Issuer
	}
	return issuers
}

// soleIssuer gives the issuer of a person whom the deployment names with a subject alone: the issuer of the one provider
// of the service. With more than one provider such a person is nobody, because each provider gives its own subjects.
func soleIssuer(stated Auth) (string, error) {
	if !stated.ProviderList {
		issuer, err := declared(IssuerSetting, stated.Issuer)
		return issuer, ofComponent(err, stated)
	}
	providers, err := readProviders()
	if err != nil {
		return "", ofComponent(err, stated)
	}
	if len(providers) > 1 {
		return "", errManyIssuers
	}
	return providers[0].Issuer, nil
}

// errManyIssuers is the refusal of a person with no issuer in a service with more than one provider.
var errManyIssuers = errors.New("service: a person with no issuer in a service with more than one sign-in provider")

// ProviderAwayEvent is the event name of the line of a provider whose keys did not load at the start.
// docs/operations.md describes it.
const ProviderAwayEvent = "authn.provider.away"

// loadKeys loads the key set of each provider of the settings, all at one time. A provider of a list that is away does
// not stop the start: it writes one line, and its keys load when a token asks for them. The start is refused when no
// provider has keys, as with the one provider of the settings, because then nobody can use the service.
func loadKeys(ctx context.Context, s Settings, timed func(string, time.Duration)) (*keySets, error) {
	sources := []authn.KeySource{keySource(s)}
	if len(s.Providers) > 0 {
		sources = sources[:0]
		for _, p := range s.Providers {
			sources = append(sources, p.keySource())
		}
	}
	sets, errs := make([]*authn.KeySet, len(sources)), make([]error, len(sources))
	var loads sync.WaitGroup
	for i, source := range sources {
		source.Timed = timed
		loads.Go(func() { sets[i], errs[i] = authn.NewKeySet(ctx, source) })
	}
	loads.Wait()
	err := errors.Join(errs...)
	away := 0
	for i := range s.Providers {
		if errs[i] != nil {
			continue
		}
		if missing := sets[i].Missing(); missing != nil {
			away++
			// The remedy tells a wrong issuer in the list from a provider that is down.
			var fault interface{ FaultRemedy() string }
			remedy := ""
			if errors.As(missing, &fault) {
				remedy = fault.FaultRemedy()
			}
			slog.WarnContext(ctx, "authn: a sign-in provider is away, and its people cannot use the service until it is back",
				otel.SlogEventKey, ProviderAwayEvent, "provider", s.Providers[i].Name, "error", missing.Error(), "remedy", remedy)
			if err == nil && away == len(sets) {
				err = missing
			}
		}
	}
	if err != nil {
		(&keySets{sets}).stop()
		return nil, err
	}
	return &keySets{sets}, nil
}

// keySets are the key sets of the providers of the settings, in their order.
type keySets struct{ of []*authn.KeySet }

// stop stops each key set; nil has none.
func (k *keySets) stop() {
	if k == nil {
		return
	}
	for _, set := range k.of {
		set.Stop()
	}
}
