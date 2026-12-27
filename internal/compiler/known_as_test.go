package compiler

import (
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/oidcauth"
	"github.com/910-software-solutions/stego/internal/generator/rhssoauth"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

func TestKnownAsWiring(t *testing.T) {
	const first = "https://idm.example/auth/realms/first"
	const second = "https://idm.example/auth/realms/second"
	generators := map[string]gen.Generator{"oidc-auth": &oidcauth.Generator{}, "rh-sso-auth": &rhssoauth.Generator{}}
	declare := func(provider string, settings map[string]any) (runtimeWiringData, error) {
		settings["audience"] = "shop"
		in := runtimeWiringInput{Names: []string{provider}, Generators: generators,
			Components: map[string]*registry.Component{provider: {Name: provider, Provides: []registry.Port{{Name: "auth-provider"}}}},
			Contexts:   map[string]gen.Context{provider: {ComponentConfig: settings, Entities: []types.Entity{{Name: "Order"}}}},
			Service:    &types.ServiceDeclaration{Overrides: map[string]any{provider: settings}}}
		data := runtimeWiringData{TenantClaim: "org_id"}
		err := declaredAuthentication(in, &data)
		return data, err
	}

	t.Run("ST-SUP-RP13-LC25-T07 The runtime wiring passes the declared known-as issuer of each auth provider, states none without it, and refuses a wrong pair", func(t *testing.T) {
		for _, provider := range []string{"jwt-auth", "oidc-auth", "rh-sso-auth"} {
			data, err := declare(provider, map[string]any{"issuer": second, "known_as": first, "known_as_for": second})
			if err != nil {
				t.Fatalf("%s refuses the pair: %v", provider, err)
			}
			source, err := renderRuntimeWiring(data)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(source), `KnownAs: "`+first+`", KnownAsFor: "`+second+`"`) {
				t.Errorf("the runtime wiring of %s does not pass the pair:\n%s", provider, source)
			}
			if data, err = declare(provider, map[string]any{"issuer": second}); err != nil {
				t.Fatalf("%s with no pair: %v", provider, err)
			}
			if source, err = renderRuntimeWiring(data); err != nil || strings.Contains(string(source), "KnownAs") {
				t.Errorf("the runtime wiring of %s with no pair states one, or %v", provider, err)
			}
			for name, c := range map[string]struct {
				settings map[string]any
				setting  string
			}{
				"known_as alone":               {map[string]any{"issuer": second, "known_as": first}, "known_as_for"},
				"known_as_for alone":           {map[string]any{"issuer": second, "known_as_for": second}, "known_as"},
				"a pair for the issuer before": {map[string]any{"issuer": second, "known_as": first, "known_as_for": first}, "known_as_for"},
				"a short name":                 {map[string]any{"issuer": second, "known_as": "main", "known_as_for": second}, "known_as"},
				"an http known_as":             {map[string]any{"issuer": second, "known_as": "http://idm.example/first", "known_as_for": second}, "known_as"},
				"a known_as with a query":      {map[string]any{"issuer": second, "known_as": first + "?a=1", "known_as_for": second}, "known_as"},
				"a known_as that is not text":  {map[string]any{"issuer": second, "known_as": 7, "known_as_for": second}, "known_as"},
			} {
				var fault *gen.InputFault
				if _, err := declare(provider, c.settings); !errors.As(err, &fault) || fault.Setting != c.setting || fault.Component != provider {
					t.Errorf("%s with %s gave %v, want a refusal of %s", provider, name, err, c.setting)
				}
			}
		}
		// A declaration that states no issuer may state the pair: the running service compares it with the issuer of the
		// deployment (ST-SUP-RP13-LC25-T05).
		for _, provider := range []string{"jwt-auth", "oidc-auth"} {
			if data, err := declare(provider, map[string]any{"known_as": first, "known_as_for": second}); err != nil || data.KnownAs != first || data.KnownAsFor != second {
				t.Errorf("%s with the pair and no issuer gave %q, %q, %v", provider, data.KnownAs, data.KnownAsFor, err)
			}
		}
	})

	t.Run("ST-SUP-RP13-LC26-T09 The runtime wiring passes the declared former issuer, states none without it, and refuses a wrong one", func(t *testing.T) {
		const until = "2027-03-01T00:00:00Z"
		moved := func(change map[string]any) map[string]any {
			settings := map[string]any{"issuer": second, "known_as": first, "known_as_for": second, "former_issuer": first, "former_audience": "before", "former_until": until}
			for key, value := range change {
				settings[key] = value
				if value == nil {
					delete(settings, key)
				}
			}
			return settings
		}
		for _, provider := range []string{"oidc-auth", "rh-sso-auth"} {
			data, err := declare(provider, moved(nil))
			if err != nil {
				t.Fatalf("%s refuses the former issuer: %v", provider, err)
			}
			source, err := renderRuntimeWiring(data)
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(source), `FormerIssuer: "`+first+`", FormerAudience: "before", FormerUntil: "`+until+`"`) {
				t.Errorf("the runtime wiring of %s does not pass the former issuer:\n%s", provider, source)
			}
			if data, err = declare(provider, map[string]any{"issuer": second}); err != nil {
				t.Fatal(err)
			}
			if source, err = renderRuntimeWiring(data); err != nil || strings.Contains(string(source), "Former") {
				t.Errorf("the runtime wiring of %s with no former issuer states one, or %v", provider, err)
			}
			for name, c := range map[string]struct {
				change  map[string]any
				setting string
			}{
				"no end time":                    {map[string]any{"former_until": nil}, "former_until"},
				"a date with no time":            {map[string]any{"former_until": "2027-03-01"}, "former_until"},
				"an end time alone":              {map[string]any{"former_issuer": nil}, "former_issuer"},
				"the present issuer":             {map[string]any{"former_issuer": second}, "former_issuer"},
				"an http former issuer":          {map[string]any{"former_issuer": "http://idm.example/first"}, "former_issuer"},
				"no known_as":                    {map[string]any{"known_as": nil, "known_as_for": nil}, "former_issuer"},
				"an audience with a space first": {map[string]any{"former_audience": " before"}, "former_audience"},
			} {
				var fault *gen.InputFault
				if _, err := declare(provider, moved(c.change)); !errors.As(err, &fault) || fault.Setting != c.setting || fault.Component != provider {
					t.Errorf("%s with %s gave %v, want a refusal of %s", provider, name, err, c.setting)
				}
			}
		}
	})
}
