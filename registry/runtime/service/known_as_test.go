package service

import (
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
)

func TestKnownAsSettings(t *testing.T) {
	const first, second, third = "https://idm.example/client/1", "https://idm.example/client/2", "https://sso.example/client/3"
	pair := authn.KnownAs{Issuer: first, For: second}
	for name, value := range map[string]string{DatabaseURLSetting: "postgres://rt@db/app", DatabaseURLFileSetting: "", AudienceSetting: "orders",
		KeysURLSetting: "", KeysFileSetting: "", CAFileSetting: "", SpiceDBEndpointSetting: "127.0.0.1:50051",
		SpiceDBKeyFileSetting: writeFile(t, "spicedb.key", []byte("key")), SpiceDBInsecureLoopbackSetting: "", SpiceDBCAFileSetting: "", VersionSetting: ""} {
		t.Setenv(name, value)
	}
	read := func(t *testing.T, stated Auth, issuer, known, knownFor string) (Settings, error) {
		t.Setenv(IssuerSetting, issuer)
		t.Setenv(KnownAsSetting, known)
		t.Setenv(KnownAsForSetting, knownFor)
		stated.Discovery, stated.Component = true, "oidc-auth"
		return ReadModeSettings(stated, false)
	}

	t.Run("ST-SUP-RP13-LC25-T05 The environment states no known-as issuer beside a declared issuer", func(t *testing.T) {
		for name, c := range map[string]struct {
			stated                  Auth
			issuer, known, knownFor string
			want                    authn.KnownAs
		}{
			"no statement":                       {Auth{}, second, "", "", authn.KnownAs{}},
			"the pair of the deployment":         {Auth{}, second, first, second, pair},
			"the pair of the declaration":        {Auth{Issuer: second, KnownAs: first, KnownAsFor: second}, "", "", "", pair},
			"the pair in both places":            {Auth{Issuer: second, KnownAs: first, KnownAsFor: second}, second, first, second, pair},
			"a stated pair, an issuer of theirs": {Auth{KnownAs: first, KnownAsFor: second}, second, "", "", pair},
		} {
			if s, err := read(t, c.stated, c.issuer, c.known, c.knownFor); err != nil || s.KnownAs != c.want {
				t.Errorf("%s gave %+v, %v, want %+v", name, s.KnownAs, err, c.want)
			}
		}
		for name, c := range map[string]struct {
			stated                  Auth
			issuer, known, knownFor string
			variable                string
		}{
			"a pair beside a declared issuer":                {Auth{Issuer: second}, "", first, second, KnownAsSetting},
			"the second part beside a declared issuer":       {Auth{Issuer: second}, "", "", second, KnownAsForSetting},
			"another known-as issuer than the declared one":  {Auth{Issuer: second, KnownAs: first, KnownAsFor: second}, "", third, second, KnownAsSetting},
			"another second part than the declared one":      {Auth{Issuer: second, KnownAs: first, KnownAsFor: second}, "", first, third, KnownAsForSetting},
			"another known-as issuer beside a declared pair": {Auth{KnownAs: first, KnownAsFor: second}, second, third, second, KnownAsSetting},
			"a third issuer under the declared pair":         {Auth{KnownAs: first, KnownAsFor: second}, third, "", "", KnownAsForSetting},
			"a third issuer under the old pair":              {Auth{}, third, first, second, KnownAsForSetting},
			"the known-as issuer alone":                      {Auth{}, second, first, "", KnownAsForSetting},
			"the second part alone":                          {Auth{}, second, "", second, KnownAsSetting},
			"a short name":                                   {Auth{}, second, "main", second, KnownAsSetting},
		} {
			s, err := read(t, c.stated, c.issuer, c.known, c.knownFor)
			var refused *SettingError
			if !errors.As(err, &refused) || refused.Variable != c.variable || refused.Component != "oidc-auth" || s.KnownAs != (authn.KnownAs{}) {
				t.Errorf("%s gave %+v, %v, want a refusal of %s of oidc-auth", name, s.KnownAs, err, c.variable)
				continue
			}
			if text := err.Error() + refused.FaultRemedy(); strings.Contains(text, "example") {
				t.Errorf("the refusal of %s holds a value: %s", name, text)
			}
		}
	})
}
