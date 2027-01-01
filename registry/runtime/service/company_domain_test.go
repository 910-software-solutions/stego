package service

import (
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestCompanyDomainSetting(t *testing.T) {
	t.Run("ST-SUP-RP13-LC28-T02 The setting of the company of an issuer is read, and an unclear one is refused", func(t *testing.T) {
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
	})
}

func TestDomainTimesSetting(t *testing.T) {
	t.Run("ST-SUP-RP04-LC17-T01 The two times of a domain have defaults and bounds", func(t *testing.T) {
		for given, want := range map[[2]string]tenant.DomainTimes{
			{}:           {Sight: 24 * time.Hour, Lapse: 168 * time.Hour},
			{"4h", "4h"}: {Sight: 4 * time.Hour, Lapse: 4 * time.Hour},
			{"", "720h"}: {Sight: 24 * time.Hour, Lapse: 720 * time.Hour},
			{"240h", ""}: {Sight: 240 * time.Hour, Lapse: 240 * time.Hour},
		} {
			if got, err := readDomainTimes(given[0], given[1]); err != nil || got != want {
				t.Errorf("%v gives %+v and %v", given, got, err)
			}
		}
		for _, given := range [][2]string{{"3h", ""}, {"", "12h"}, {"", "721h"}, {"-24h", ""}, {"0s", ""}, {"a day", ""}, {"", "7"}} {
			if got, err := readDomainTimes(given[0], given[1]); err == nil {
				t.Errorf("%v gives %+v, want a refusal", given, got)
			}
		}
	})
}
