package oidcauth

import (
	"errors"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// context is the context of oidc-auth on the runtime data path with the settings given, for a service with one
// entity.
func context(config map[string]any) gen.Context {
	return gen.Context{ComponentConfig: config, Entities: []types.Entity{{Name: "Order"}}}
}

func good() map[string]any {
	return map[string]any{"issuer": "https://sso.example.com/realms/shop", "audience": "orders-api",
		"algorithms": []any{"RS256", "ES256"}, "subject_claim": "sub", "header": "Authorization"}
}

func with(key string, value any) map[string]any {
	config := good()
	if value == nil {
		delete(config, key)
	} else {
		config[key] = value
	}
	return config
}

func TestGenerator(t *testing.T) {
	t.Run("ST-SUP-RC37-OC02-T02 A declaration that the runtime verifier would refuse is refused at generation", func(t *testing.T) {
		g := &Generator{}
		auth, err := g.RuntimeAuth(context(good()))
		if err != nil {
			t.Fatal(err)
		}
		if auth.Issuer != "https://sso.example.com/realms/shop" || auth.Audience != "orders-api" || strings.Join(auth.Algorithms, ",") != "RS256,ES256" ||
			auth.SubjectClaim != "sub" {
			t.Fatalf("the settings are %+v", auth)
		}
		if auth, err := g.RuntimeAuth(context(with("algorithms", nil))); err != nil || strings.Join(auth.Algorithms, ",") != "RS256" {
			t.Fatalf("no algorithms gave %+v, %v, want RS256 alone", auth, err)
		}
		if auth, err := g.RuntimeAuth(context(with("subject_claim", "oid"))); err != nil || auth.SubjectClaim != "oid" {
			t.Fatalf("the subject claim oid gave %+v, %v, want oid", auth, err)
		}
		files, wiring, err := g.Generate(context(good()))
		if err != nil || len(files) != 0 || wiring == nil || len(wiring.Constructors) != 0 || len(wiring.Imports) != 0 {
			t.Fatalf("Generate gave %d files and %+v, %v, want no file and no wiring (ST-SUP-RC37-OC04)", len(files), wiring, err)
		}
		for name, config := range map[string]map[string]any{
			"an http issuer":                       with("issuer", "http://sso.example.com/realms/shop"),
			"an issuer with a query":               with("issuer", "https://sso.example.com/realms/shop?x=1"),
			"an issuer with a user":                with("issuer", "https://u@sso.example.com/realms/shop"),
			"an issuer with a fragment":            with("issuer", "https://sso.example.com/realms/shop#a"),
			"an audience with a space":             with("audience", " orders-api"),
			"alg none":                             with("algorithms", []any{"none"}),
			"HS256":                                with("algorithms", []any{"HS256"}),
			"PS256":                                with("algorithms", []any{"RS256", "PS256"}),
			"RS256 twice":                          with("algorithms", []any{"RS256", "RS256"}),
			"algorithms not a list":                with("algorithms", "RS256"),
			"an algorithm not text":                with("algorithms", []any{256}),
			"the subject claim exp":                with("subject_claim", "exp"),
			"the subject claim email":              with("subject_claim", "email"),
			"the subject claim preferred_username": with("subject_claim", "preferred_username"),
			"the subject claim upn":                with("subject_claim", "upn"),
			"an issuer with a trailing space":      with("issuer", "https://sso.example.com/realms/shop "),
			"an issuer with a leading space":       with("issuer", " https://sso.example.com/realms/shop"),
			"an issuer with an empty query":        with("issuer", "https://sso.example.com/realms/shop?"),
			"an issuer that is not UTF-8":          with("issuer", "https://sso.example.com/realms/sh\xffop"),
			"an audience that is not UTF-8":        with("audience", "orders\xffapi"),
			"a subject claim path":                 with("subject_claim", "a.b"),
			"a role claim with a space":            with("roles_claim", "realm access"),
			"a header with a colon":                with("header", "X-Token:"),
			"a relative CA file":                   with("ca_file", "certs/ca.pem"),
			"an issuer that is not text":           with("issuer", 7),
		} {
			t.Run(name, func(t *testing.T) {
				if err := g.ValidateContext(context(config)); err == nil || !strings.Contains(err.Error(), Component) {
					t.Fatalf("the declaration with %s gave %v, want a refusal that names %s", name, err, Component)
				}
			})
		}
		noData := context(good())
		noData.Entities = nil
		if err := g.ValidateContext(noData); err == nil || !strings.Contains(err.Error(), "no entity, no command and no query") {
			t.Fatalf("oidc-auth on a service with no data access gave %v, want a refusal", err)
		}
	})
}

func TestAcceptIDToken(t *testing.T) {
	t.Run("ST-SUP-RC37-OC02-T03 The declaration opts in to an ID token as the bearer only with accept_id_token true", func(t *testing.T) {
		g := &Generator{}
		for name, c := range map[string]struct {
			value any
			want  bool
		}{"no accept_id_token": {nil, false}, "accept_id_token false": {false, false}, "accept_id_token true": {true, true}} {
			auth, err := g.RuntimeAuth(context(with("accept_id_token", c.value)))
			if err != nil || auth.AcceptIDToken != c.want {
				t.Errorf("%s gave the opt-in %v, %v, want %v", name, auth.AcceptIDToken, err, c.want)
			}
		}
		// The other settings stay as they are under the opt-in.
		auth, err := g.RuntimeAuth(context(with("accept_id_token", true)))
		if err != nil || auth.Audience != "orders-api" || strings.Join(auth.Algorithms, ",") != "RS256,ES256" || auth.SubjectClaim != "sub" {
			t.Fatalf("the settings under the opt-in are %+v, %v", auth, err)
		}
		for name, value := range map[string]any{"the text true": "true", "the text yes": "yes", "a number": 1, "a list": []any{true}} {
			t.Run(name, func(t *testing.T) {
				err := g.ValidateContext(context(with("accept_id_token", value)))
				if err == nil || !strings.Contains(err.Error(), "accept_id_token") || !strings.Contains(err.Error(), Component) {
					t.Fatalf("accept_id_token as %s gave %v, want a refusal that names accept_id_token and %s", name, err, Component)
				}
			})
		}
	})
}

func TestTrustOfTheDeployment(t *testing.T) {
	t.Run("ST-SUP-RC37-OC01-T02 A declaration that states no issuer or no audience passes, and each stated part keeps its checks", func(t *testing.T) {
		g := &Generator{}
		none := with("issuer", nil)
		delete(none, "audience")
		for name, c := range map[string]struct {
			config           map[string]any
			issuer, audience string
		}{
			"no issuer":                 {with("issuer", nil), "", "orders-api"},
			"no audience":               {with("audience", nil), "https://sso.example.com/realms/shop", ""},
			"no issuer and no audience": {none, "", ""},
			"an empty issuer":           {with("issuer", ""), "", "orders-api"},
		} {
			auth, err := g.RuntimeAuth(context(c.config))
			if err != nil || auth.Issuer != c.issuer || auth.Audience != c.audience {
				t.Errorf("%s gave the issuer %q and the audience %q, %v, want %q and %q", name, auth.Issuer, auth.Audience, err, c.issuer, c.audience)
			}
			if strings.Join(auth.Algorithms, ",") != "RS256,ES256" || auth.SubjectClaim != "sub" {
				t.Errorf("%s changed the other settings: %+v", name, auth)
			}
		}
		// The part that is stated gets each check, also beside a part that is not.
		for name, config := range map[string]map[string]any{
			"a space as the issuer, no audience": {"issuer": " "},
			"an http issuer, no audience":        {"issuer": "http://sso.example.com/realms/shop"},
			"a space as the audience, no issuer": {"audience": " "},
		} {
			if err := g.ValidateContext(context(config)); err == nil || !strings.Contains(err.Error(), Component) {
				t.Errorf("%s gave %v, want a refusal that names %s", name, err, Component)
			}
		}
		// A component that does not take them from the deployment, such as rh-sso-auth, still needs both.
		for name, config := range map[string]Config{
			"no issuer":   {Audience: "orders-api"},
			"no audience": {Issuer: "https://sso.example.com/realms/shop"},
		} {
			if _, err := Configure("rh-sso-auth", config); err == nil || !strings.Contains(err.Error(), "rh-sso-auth") {
				t.Errorf("Configure with %s and no FromDeployment gave %v, want a refusal", name, err)
			}
		}
	})
}

func TestProviderList(t *testing.T) {
	t.Run("ST-SUP-RC37-OC05-T01 A declaration leaves the list of providers to the deployment, and then states no setting of one provider", func(t *testing.T) {
		g := &Generator{}
		// The registry fills the defaults of the settings that the declaration does not state.
		list := func(key string, value any) map[string]any {
			config := map[string]any{"provider_list": true, "algorithms": []any{"RS256"}, "subject_claim": "sub", "accept_id_token": false, "header": "X-Token"}
			if key != "" {
				config[key] = value
			}
			return config
		}
		auth, err := g.RuntimeAuth(context(list("", nil)))
		if err != nil || !auth.ProviderList || auth.Header != "X-Token" || auth.Issuer+auth.Audience+auth.RoleClaim+auth.SubjectClaim+auth.CAFile != "" || auth.Algorithms != nil || auth.AcceptIDToken {
			t.Fatalf("the list gave %+v, %v, want the header and the list alone", auth, err)
		}
		if auth, err := g.RuntimeAuth(context(with("provider_list", false))); err != nil || auth.ProviderList || auth.Issuer == "" {
			t.Errorf("no list gave %+v, %v", auth, err)
		}
		for key, value := range map[string]any{"issuer": "https://sso.example.com", "audience": "orders-api", "roles_claim": "roles", "ca_file": "/etc/ca.pem",
			"algorithms": []any{"ES256"}, "subject_claim": "oid", "accept_id_token": true} {
			var fault *gen.InputFault
			if err := g.ValidateContext(context(list(key, value))); !errors.As(err, &fault) || fault.Setting != key || !strings.Contains(err.Error(), "STEGO_SIGN_IN_PROVIDERS_FILE") {
				t.Errorf("%s beside the list gave %v, want a refusal of that setting that names the file", key, err)
			}
		}
		for key, value := range map[string]any{"header": "X Token", "provider_list": "yes"} {
			var fault *gen.InputFault
			if err := g.ValidateContext(context(list(key, value))); !errors.As(err, &fault) || fault.Setting != key {
				t.Errorf("%s %v gave %v, want a refusal of that setting", key, value, err)
			}
		}
	})
}
