package service

import (
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
)

func TestCompanyDomainSetting(t *testing.T) {
	for value, want := range map[string]authn.CompanyDomain{
		"":                                    {},
		"claim=hd":                            {Claim: "hd"},
		"only=corp.com":                       {Only: "corp.com"},
		"email=email,verified=email_verified": {Email: "email", Verified: "email_verified"},
	} {
		if got, err := readCompanyDomain(value); err != nil || got != want {
			t.Errorf("%q gives %+v and %v, want %+v", value, got, err, want)
		}
	}
	for _, value := range []string{"hd", "claim=", "email=email", "verified=email_verified", "claim=hd,only=corp.com", "claim=hd,claim=domain", "claim=hd,email=email,verified=v",
		"provider=google", "claim=hd,", ","} {
		if got, err := readCompanyDomain(value); err == nil {
			t.Errorf("%q gives %+v, want a refusal", value, got)
		}
	}
}
