package authn

import (
	"encoding/json"

	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
)

// CompanyDomain says what makes a sign-in of the issuer one of a company with a domain of its own: one of its three
// forms, which the deployment picks because it knows the provider. The zero CompanyDomain is none: then no sign-in
// proves a company domain. No form names a provider, and none of them finds an account: the domain opens a tenant to a
// new member, and the issuer and the subject alone say who the person is.
type CompanyDomain struct {
	// Claim is the name of the claim in which the issuer states the domain of the company itself, such as hd.
	Claim string `yaml:"claim"`
	// Email and Verified are the claim that holds an address and the claim that must be the boolean true in the same
	// token, such as email and email_verified. An address with no such proof is no proof of anything: at some providers
	// a user, or the administrator of any company, can write what they want in it.
	Email    string `yaml:"email"`
	Verified string `yaml:"verified"`
	// Only is the one domain of an issuer that signs in the people of one company and nobody else.
	Only string `yaml:"only"`
}

// company reads the company of a verified token by the settings of its issuer.
type company struct {
	only                            companydomain.Domain
	domainOf, idOf, email, verified []string
}

// newCompany checks the settings. claim is the name of the claim that tells apart the companies of an issuer that serves
// more than one, or empty.
func newCompany(domain CompanyDomain, claim string) (company, error) {
	var c company
	forms := 0
	for _, stated := range []bool{domain.Claim != "", domain.Email != "" || domain.Verified != "", domain.Only != ""} {
		if stated {
			forms++
		}
	}
	if forms > 1 {
		return company{}, setting("the company domain has more than one form")
	}
	if (domain.Email == "") != (domain.Verified == "") || domain.Email != "" && domain.Email == domain.Verified {
		return company{}, setting("the company domain needs the claim of the address and another one that proves it")
	}
	var err error
	for _, name := range []struct {
		text string
		path *[]string
	}{{domain.Claim, &c.domainOf}, {domain.Email, &c.email}, {domain.Verified, &c.verified}, {claim, &c.idOf}} {
		if *name.path, err = claimPath(name.text); err != nil {
			return company{}, err
		}
	}
	if domain.Only != "" {
		if c.only, err = companydomain.Parse(domain.Only); err != nil || c.only.Ownable() != nil {
			return company{}, setting("the one company domain of the issuer is no domain that a company can own")
		}
	}
	return c, nil
}

// read gives the domain and the company of the claims. A claim that is absent, of another type or of another form gives
// none and refuses no token: the person is signed in, and only the company is not proved.
func (c company) read(claims map[string]json.RawMessage) (domain companydomain.Domain, id string) {
	id, _ = text(claims, c.idOf)
	switch {
	case !c.only.IsZero():
		domain = c.only
	case len(c.domainOf) > 0:
		if value, ok := text(claims, c.domainOf); ok {
			domain, _ = companydomain.ParseASCII(value)
		}
	case len(c.email) > 0:
		if proof, ok := at(claims, c.verified); ok && string(proof) == "true" {
			if address, ok := text(claims, c.email); ok {
				domain, _ = companydomain.OfAddress(address)
			}
		}
	}
	if domain.Ownable() != nil {
		domain = companydomain.Domain{}
	}
	return domain, id
}

// text gives the clean string of at most MaxProfileBytes at path.
func text(claims map[string]json.RawMessage, path []string) (string, bool) {
	raw, ok := at(claims, path)
	if !ok || len(path) == 0 || len(raw) == 0 || raw[0] != '"' {
		return "", false
	}
	var value string
	if json.Unmarshal(raw, &value) != nil || value == "" || len(value) > MaxProfileBytes || !clean(value) {
		return "", false
	}
	return value, true
}

// CompanyDomain is the company domain that this sign-in proves by the settings of its issuer, and false for none. It
// says that the person may come in where that domain may; it never says who the person is.
func (id Identity) CompanyDomain() (companydomain.Domain, bool) {
	return id.companyDomain, !id.companyDomain.IsZero()
}

// Company is the value of the claim that tells apart the companies of the issuer, and false when the settings name no
// such claim or the token does not hold it.
func (id Identity) Company() (string, bool) { return id.company, id.company != "" }

// CompanyMissing tells that the settings of the issuer name the claim that tells its companies apart, and that the token
// holds none, as for a private account at an issuer of many companies. Such a sign-in is of no company.
func (id Identity) CompanyMissing() bool { return id.companyMissing }
