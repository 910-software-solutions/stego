package authn

import (
	"encoding/json"
	"net/url"
	"slices"
)

// MaxProviders is the most sign-in providers that one verifier trusts.
const MaxProviders = 10

// Provider is what a verifier trusts of one sign-in provider: its issuer, and the audience, the algorithms, the claims
// and the key set that hold for the tokens of that issuer only (ST-SUP-RP13-LC29). Each field has the meaning and the
// default of the field of Settings with its name.
type Provider struct {
	Issuer        string
	Audience      string
	Algorithms    []string
	SubjectClaim  string
	RoleClaim     string
	AcceptIDToken bool
	CompanyDomain CompanyDomain
	Company       string
	Keys          *KeySet
}

// Check refuses a provider that New refuses for a field other than Keys, with a fixed text that holds no value.
func (p Provider) Check() error {
	_, err := p.trust()
	return err
}

// trust is a checked Provider. Each check of a token takes all of it from one trust, so no token of one provider passes
// with a key, the audience or an algorithm of another.
type trust struct {
	issuer     string
	audience   string
	algorithms []string
	subject    string
	rolePath   []string
	idToken    bool
	company    company
	keys       *KeySet
}

func (p Provider) trust() (trust, error) {
	issuer, err := url.Parse(p.Issuer)
	if err != nil || issuer.Scheme != "https" || issuer.Host == "" || issuer.User != nil || issuer.Fragment != "" ||
		issuer.RawQuery != "" || issuer.ForceQuery || issuer.Opaque != "" || !httpsURL(p.Issuer) {
		return trust{}, setting("the issuer is not an HTTPS URL")
	}
	if p.Audience == "" || !clean(p.Audience) {
		return trust{}, setting("the audience is empty")
	}
	algorithms := slices.Clone(p.Algorithms)
	if len(algorithms) == 0 {
		algorithms = []string{Algorithm}
	}
	for i, alg := range algorithms {
		if !slices.Contains(allowList, alg) || slices.Contains(algorithms[:i], alg) {
			return trust{}, setting("an algorithm is not in the allow list")
		}
	}
	subject := p.SubjectClaim
	if subject == "" {
		subject = "sub"
	}
	if !slices.Contains(subjectClaims, subject) {
		return trust{}, setting("the subject claim is not sub or oid")
	}
	rolePath, err := claimPath(p.RoleClaim)
	if err != nil {
		return trust{}, err
	}
	company, err := newCompany(p.CompanyDomain, p.Company)
	if err != nil {
		return trust{}, err
	}
	return trust{issuer: p.Issuer, audience: p.Audience, algorithms: algorithms, subject: subject, rolePath: rolePath,
		idToken: p.AcceptIDToken, company: company, keys: p.Keys}, nil
}

// trusts gives the checked providers of the settings: Providers, or the one provider that the fields of Settings state.
// It refuses both at one time, more than MaxProviders, two of one issuer and one with no key set.
func (s Settings) trusts() ([]trust, error) {
	providers := s.Providers
	switch {
	case len(providers) == 0:
		providers = []Provider{{Issuer: s.Issuer, Audience: s.Audience, Algorithms: s.Algorithms, SubjectClaim: s.SubjectClaim,
			RoleClaim: s.RoleClaim, AcceptIDToken: s.AcceptIDToken, CompanyDomain: s.CompanyDomain, Company: s.Company, Keys: s.Keys}}
	case s.Issuer != "" || s.Audience != "" || len(s.Algorithms) > 0 || s.SubjectClaim != "" || s.RoleClaim != "" || s.AcceptIDToken || s.CompanyDomain != CompanyDomain{} || s.Company != "" || s.Keys != nil:
		return nil, setting("the settings state one provider beside the list of providers")
	case len(providers) > MaxProviders:
		return nil, setting("too many providers")
	}
	trusted := make([]trust, 0, len(providers))
	for _, p := range providers {
		t, err := p.trust()
		if err != nil {
			return nil, err
		}
		if t.keys == nil {
			return nil, setting("the key set is missing")
		}
		if slices.ContainsFunc(trusted, func(other trust) bool { return other.issuer == t.issuer }) {
			return nil, setting("two providers have one issuer")
		}
		trusted = append(trusted, t)
	}
	return trusted, nil
}

// trustOf gives the one provider whose issuer is the iss of the claims, which nobody has verified yet. The caller uses
// it for nothing but the choice of what each check of the token takes: a token that lies about its issuer meets the keys
// of a provider that did not sign it (ST-SUP-RP13-LC29).
func (v *Verifier) trustOf(claims map[string]json.RawMessage) (trust, error) {
	issuer, ok := stringMember(claims, "iss")
	if ok {
		for _, t := range v.trusted {
			if t.issuer == issuer {
				return t, nil
			}
		}
	}
	return trust{}, errIssuer
}
