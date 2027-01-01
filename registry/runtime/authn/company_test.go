package authn

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

func TestCompanyDomain(t *testing.T) {
	t.Run("ST-SUP-RP13-LC28-T01 A sign-in proves a company only by the claims that the settings name", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		signIn := func(t *testing.T, settings func(*Settings), claims map[string]any) Identity {
			t.Helper()
			all := goodClaims()
			for name, value := range claims {
				all[name] = value
			}
			return expectAccepted(t, staticVerifier(t, settings, key), authntest.Mint(t, authntest.Header("k1"), all, key))
		}
		byEmail := func(s *Settings) { s.CompanyDomain = CompanyDomain{Email: "email", Verified: "email_verified"} }
		byClaim := func(s *Settings) { s.CompanyDomain, s.Company = CompanyDomain{Claim: "hd"}, "hd" }

		t.Run("With no setting no sign-in proves a company, whatever its claims say", func(t *testing.T) {
			id := signIn(t, nil, map[string]any{"email": "ann@corp.com", "email_verified": true, "hd": "corp.com", "tid": "t"})
			if d, ok := id.CompanyDomain(); ok {
				t.Errorf("the domain is %s", d)
			}
			if c, ok := id.Company(); ok {
				t.Errorf("the company is %s", c)
			}
		})
		t.Run("An address counts only with its proof, the boolean true, in the same token", func(t *testing.T) {
			if d, ok := signIn(t, byEmail, map[string]any{"email": "Ann@Corp.com", "email_verified": true}).CompanyDomain(); !ok || d.String() != "corp.com" {
				t.Errorf("the domain is %q, %v", d, ok)
			}
			for name, claims := range map[string]map[string]any{
				"no proof":                    {"email": "ann@corp.com"},
				"false":                       {"email": "ann@corp.com", "email_verified": false},
				"the text true":               {"email": "ann@corp.com", "email_verified": "true"},
				"the number 1":                {"email": "ann@corp.com", "email_verified": 1},
				"a list":                      {"email": "ann@corp.com", "email_verified": []bool{true}},
				"null":                        {"email": "ann@corp.com", "email_verified": nil},
				"another proof":               {"email": "ann@corp.com", "xms_edov": true},
				"no address":                  {"email_verified": true},
				"two @":                       {"email": "ann@corp.com@evil.com", "email_verified": true},
				"a public suffix":             {"email": "ann@co.uk", "email_verified": true},
				"a name of a private network": {"email": "ann@corp.local", "email_verified": true},
			} {
				t.Run(name, func(t *testing.T) {
					if d, ok := signIn(t, byEmail, claims).CompanyDomain(); ok {
						t.Errorf("the domain is %s", d)
					}
				})
			}
		})
		t.Run("The proof of an address is the claim that the settings name", func(t *testing.T) {
			edov := func(s *Settings) { s.CompanyDomain = CompanyDomain{Email: "email", Verified: "xms_edov"} }
			if d, ok := signIn(t, edov, map[string]any{"email": "ann@corp.com", "email_verified": true}).CompanyDomain(); ok {
				t.Errorf("email_verified proved %s", d)
			}
			if _, ok := signIn(t, edov, map[string]any{"email": "ann@corp.com", "xms_edov": true}).CompanyDomain(); !ok {
				t.Error("the named proof did not count")
			}
		})
		t.Run("A domain that the issuer states is read from that claim and never from the address", func(t *testing.T) {
			id := signIn(t, byClaim, map[string]any{"hd": "Corp.com", "email": "ann@other.com", "email_verified": true})
			d, ok := id.CompanyDomain()
			if c, has := id.Company(); !ok || d.String() != "corp.com" || !has || c != "Corp.com" {
				t.Errorf("the domain is %q, the company %q", d, c)
			}
			for _, value := range []any{nil, 7, "", "corp", "ｃorp.com", []string{"corp.com"}, "corp.com\x00", strings.Repeat("a", MaxProfileBytes) + ".com"} {
				if d, ok := signIn(t, byClaim, map[string]any{"hd": value, "email": "ann@corp.com", "email_verified": true}).CompanyDomain(); ok {
					t.Errorf("%v gave %s", value, d)
				}
			}
		})
		t.Run("An issuer of one company proves its domain for each sign-in", func(t *testing.T) {
			if d, ok := signIn(t, func(s *Settings) { s.CompanyDomain.Only = "corp.com" }, nil).CompanyDomain(); !ok || d.String() != "corp.com" {
				t.Errorf("the domain is %q, %v", d, ok)
			}
		})
		t.Run("Settings that are not one clear form are refused", func(t *testing.T) {
			for name, domain := range map[string]CompanyDomain{
				"an address with no proof": {Email: "email"}, "a proof with no address": {Verified: "email_verified"},
				"an address that proves itself": {Email: "email", Verified: "email"}, "two forms": {Claim: "hd", Only: "corp.com"},
				"a claim that is no path": {Claim: "h d"}, "a public suffix": {Only: "co.uk"}, "no domain": {Only: "corp"},
			} {
				if _, err := newCompany(domain, ""); err == nil {
					t.Errorf("%s: the settings were taken", name)
				}
			}
			if _, err := newCompany(CompanyDomain{}, "t id"); err == nil {
				t.Error("a claim of the company that is no path was taken")
			}
		})
		t.Run("A refused token gives no company", func(t *testing.T) {
			claims := goodClaims()
			claims["hd"], claims["aud"] = "corp.com", "another"
			id, err := staticVerifier(t, byClaim, key).Verify(context.Background(), authntest.Mint(t, authntest.Header("k1"), claims, key))
			if _, ok := id.CompanyDomain(); err == nil || ok {
				t.Errorf("got %v, %v", ok, err)
			}
		})

		t.Run("Each provider proves the companies of its own people only, and a sign-in of no company is told apart", func(t *testing.T) {
			first, second := authntest.NewKey(t, "k"), authntest.NewKey(t, "k")
			v := listVerifier(t,
				Provider{Issuer: testIssuer, Audience: testAudience, CompanyDomain: CompanyDomain{Claim: "hd"}, Company: "hd", Keys: fixedKeys(t, first.JWK())},
				Provider{Issuer: secondIssuer, Audience: testAudience, Keys: fixedKeys(t, second.JWK())})
			of := func(issuer string, key *authntest.Key, more map[string]any) Identity {
				claims := authntest.Claims(issuer, testAudience, "user-1", time.Now())
				for name, value := range more {
					claims[name] = value
				}
				return expectAccepted(t, v, authntest.Mint(t, authntest.Header("k"), claims, key))
			}
			hd := map[string]any{"hd": "corp.com"}
			id := of(testIssuer, first, hd)
			if d, ok := id.CompanyDomain(); !ok || d.String() != "corp.com" || id.CompanyMissing() {
				t.Errorf("the first provider proves %q, %t", d, ok)
			}
			if id := of(testIssuer, first, nil); !id.CompanyMissing() {
				t.Error("a sign-in with no company at a provider of many is not told apart")
			}
			id = of(secondIssuer, second, hd)
			if d, ok := id.CompanyDomain(); ok || id.CompanyMissing() {
				t.Errorf("the second provider, which states no company, proves %q", d)
			}
			one := Provider{Issuer: testIssuer, Audience: testAudience, Keys: fixedKeys(t, first.JWK())}
			if _, err := New(Settings{Providers: []Provider{one}, Company: "hd", ProblemCode: "SVC"}); err == nil {
				t.Error("the settings took a company beside the list")
			}
		})
	})
}
