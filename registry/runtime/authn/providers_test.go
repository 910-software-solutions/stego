package authn

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

// secondIssuer is a second provider, beside testIssuer.
const secondIssuer = "https://second.authn.test"

// listVerifier gives a verifier of the providers.
func listVerifier(t *testing.T, providers ...Provider) *Verifier {
	t.Helper()
	v, err := New(Settings{Providers: providers, ProblemCode: "SVC", Skew: MaxSkew})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return v
}

func fixedKeys(t *testing.T, keys ...map[string]any) *KeySet {
	t.Helper()
	set, err := ParseKeys(authntest.Document(keys...))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestProviders(t *testing.T) {
	// The two providers name their key the same, so only the choice of the provider can tell the keys apart.
	first, second := authntest.NewKey(t, "k"), authntest.NewECKey(t, "k")
	of := func(issuer, audience string, change func(map[string]any)) map[string]any {
		claims := authntest.Claims(issuer, audience, "user-1", time.Now())
		claims["oid"] = "object-1"
		claims["realm_access"] = map[string]any{"roles": []string{"reader"}}
		if change != nil {
			change(claims)
		}
		return claims
	}
	one := Provider{Issuer: testIssuer, Audience: testAudience, RoleClaim: "realm_access.roles", Keys: fixedKeys(t, first.JWK())}
	two := Provider{Issuer: secondIssuer, Audience: "client-2", Algorithms: []string{AlgorithmES256}, SubjectClaim: "oid",
		AcceptIDToken: true, Keys: fixedKeys(t, second.JWK())}
	v := listVerifier(t, one, two)
	rs, es := authntest.HeaderOf(AlgorithmRS256, "k"), authntest.HeaderOf(AlgorithmES256, "k")

	t.Run("ST-SUP-RP13-LC27-T01 Each provider signs in its own people, with its own claims", func(t *testing.T) {
		id := expectAccepted(t, v, authntest.Mint(t, rs, of(testIssuer, testAudience, nil), first))
		if id.Issuer() != testIssuer || id.UserID() != "user-1" || len(id.Roles()) != 1 {
			t.Errorf("the first provider gave %q %q with the roles %q", id.Issuer(), id.UserID(), id.Roles())
		}
		// The second one has oid as the subject, takes an ID token, and gives no roles: its entry names no role claim.
		id = expectAccepted(t, v, authntest.Mint(t, es, of(secondIssuer, "client-2", func(c map[string]any) { c["nonce"] = "n" }), second))
		if id.Issuer() != secondIssuer || id.UserID() != "object-1" || id.Roles() != nil {
			t.Errorf("the second provider gave %q %q with the roles %q", id.Issuer(), id.UserID(), id.Roles())
		}
	})

	t.Run("ST-SUP-RP13-LC27-T02 Nothing of one provider lets in a token of another", func(t *testing.T) {
		for name, c := range map[string]struct {
			header, claims map[string]any
			key            any
			want           error
		}{
			"the issuer of the first, signed by the second":            {es, of(testIssuer, testAudience, nil), second, errAlgorithm},
			"the issuer of the second, signed by the first":            {rs, of(secondIssuer, "client-2", nil), first, errAlgorithm},
			"the issuer of the second, an EC key of nobody":            {es, of(secondIssuer, "client-2", nil), authntest.NewECKey(t, "k"), errSignature},
			"the audience of the second at the first":                  {rs, of(testIssuer, "client-2", nil), first, errAudience},
			"the audience of the first at the second":                  {es, of(secondIssuer, testAudience, nil), second, errAudience},
			"an ID token of the first, which only the second may give": {rs, of(testIssuer, testAudience, func(c map[string]any) { c["nonce"] = "n" }), first, errIDToken},
			"a sub at the second, whose subject is oid":                {es, of(secondIssuer, "client-2", func(c map[string]any) { delete(c, "oid") }), second, errSubject},
			"an issuer that is in no entry":                            {rs, of("https://third.authn.test", testAudience, nil), first, errIssuer},
			"an issuer with a slash more":                              {rs, of(testIssuer+"/", testAudience, nil), first, errIssuer},
			"an issuer in other case":                                  {es, of("https://SECOND.authn.test", "client-2", nil), second, errIssuer},
			"two issuers in a list":                                    {rs, of(testIssuer, testAudience, func(c map[string]any) { c["iss"] = []string{testIssuer, secondIssuer} }), first, errIssuer},
			"no issuer":                                                {rs, of(testIssuer, testAudience, func(c map[string]any) { delete(c, "iss") }), first, errIssuer},
		} {
			id, err := v.Verify(context.Background(), authntest.Mint(t, c.header, c.claims, c.key))
			if err == nil || !isZero(id) || !errors.Is(err, c.want) {
				t.Errorf("%s gave %+v, %v, want the refusal %q", name, id, err, c.want)
			}
		}
		// One key and one algorithm at both providers: the audience still tells them apart.
		shared := fixedKeys(t, first.JWK())
		both := listVerifier(t, Provider{Issuer: testIssuer, Audience: "a", Keys: shared}, Provider{Issuer: secondIssuer, Audience: "b", Keys: shared})
		id, err := both.Verify(context.Background(), authntest.Mint(t, rs, of(testIssuer, "b", nil), first))
		expectRefused(t, id, err, errAudience)
	})

	t.Run("ST-SUP-RP13-LC27-T03 A list that names no clear providers is refused", func(t *testing.T) {
		many := make([]Provider, MaxProviders+1)
		for i := range many {
			many[i] = one
			many[i].Issuer += string(rune('a' + i))
		}
		if _, err := New(Settings{Providers: many[:MaxProviders], ProblemCode: "SVC"}); err != nil {
			t.Errorf("%d providers gave %v", MaxProviders, err)
		}
		again, noKeys, badClaim := one, two, two
		again.Audience, noKeys.Keys, badClaim.SubjectClaim = "another", nil, "email"
		for name, s := range map[string]Settings{
			"too many":                          {Providers: many},
			"two of one issuer":                 {Providers: []Provider{one, again}},
			"one with no keys":                  {Providers: []Provider{one, noKeys}},
			"one with an email as the subject":  {Providers: []Provider{one, badClaim}},
			"a list and one provider beside it": {Providers: []Provider{two}, Issuer: testIssuer, Audience: testAudience, Keys: one.Keys},
			"a list and a role claim beside it": {Providers: []Provider{two}, RoleClaim: "roles"},
			"none":                              {},
		} {
			s.ProblemCode = "SVC"
			if _, err := New(s); !errors.Is(err, ErrSettings) {
				t.Errorf("%s gave %v, want ErrSettings", name, err)
			}
		}
	})
}

func TestProviderAway(t *testing.T) {
	// start gives the verifier of testIssuer, whose keys are here, and of the provider of server, whose keys load late.
	key := authntest.NewKey(t, "k1")
	start := func(t *testing.T, server *authntest.Server, c *clock) (*Verifier, *KeySet) {
		t.Helper()
		late, err := newKeySet(context.Background(), KeySource{Issuer: server.Issuer(issuerPath), Late: true}, keyOptions{now: c.now, roots: rootsOf(server)})
		if err != nil {
			t.Fatalf("a provider that is away stopped the start: %v", err)
		}
		v := listVerifier(t, Provider{Issuer: testIssuer, Audience: testAudience, Keys: fixedKeys(t, key.JWK())},
			Provider{Issuer: server.Issuer(issuerPath), Audience: testAudience, Keys: late})
		t.Cleanup(v.Stop)
		return v, late
	}
	answer := func(v *Verifier, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, "/orders", nil)
		r.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(w, r)
		return w
	}

	t.Run("ST-SUP-RP13-LC27-T04 A provider that is away stops nobody else, and works when it is back", func(t *testing.T) {
		for name, away := range map[string]func(*authntest.Server){
			"no discovery document": func(s *authntest.Server) { s.SetDiscovery([]byte(`{}`)) },
			"no key document":       func(s *authntest.Server) { s.Fail(http.StatusServiceUnavailable) },
		} {
			t.Run(name, func(t *testing.T) {
				server, c := authntest.NewServer(t), newClock()
				server.Publish(key)
				away(server)
				v, late := start(t, server, c)
				if late.Missing() == nil {
					t.Error("the key set does not tell that its keys are missing")
				}
				token := issuerToken(t, server, AlgorithmRS256, "k1", key)
				id, err := v.Verify(context.Background(), token)
				expectRefused(t, id, err, errNoKeysYet)
				if w := answer(v, token); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || w.Header().Get("WWW-Authenticate") != "" {
					t.Errorf("a token of the provider that is away gave %d %v, want 503 with Retry-After", w.Code, w.Header())
				}
				if w := answer(v, tokenOf(t, key, "k1")); w.Code != http.StatusNoContent {
					t.Errorf("a token of the other provider gave %d, want 204", w.Code)
				}
				server.SetDiscovery(authntest.Discovery(server.Issuer(issuerPath), server.URL()))
				server.Publish(key)
				// The bound of one load in each Cooldown holds for a late key set too.
				requests := server.Requests() + server.Discoveries()
				_, err = v.Verify(context.Background(), token)
				if !errors.Is(err, errNoKeysYet) || server.Requests()+server.Discoveries() != requests {
					t.Errorf("a token in the cooldown gave %v and %d requests, want the refusal and none", err, server.Requests()+server.Discoveries()-requests)
				}
				c.add(Cooldown)
				expectAccepted(t, v, token)
				if late.Missing() != nil {
					t.Errorf("the key set has keys and says %v", late.Missing())
				}
				// It is now as each other key set: an unknown key is a refused token.
				id, err = v.Verify(context.Background(), issuerToken(t, server, AlgorithmRS256, "other", key))
				expectRefused(t, id, err, errUnknownKey)
			})
		}
	})

	t.Run("ST-SUP-RP13-LC27-T05 A late key set refuses a source that is wrong in itself", func(t *testing.T) {
		for name, source := range map[string]KeySource{
			"an http issuer": {Issuer: "http://second.authn.test", Late: true},
			"no CA file":     {Issuer: secondIssuer, CAFile: "/no/such/file", Late: true},
			"a PEM file":     {PEMFile: "/no/such/file", Late: true},
			"no source":      {Late: true},
		} {
			if set, err := NewKeySet(context.Background(), source); err == nil {
				set.Stop()
				t.Errorf("%s gave a key set", name)
			}
		}
	})

	t.Run("ST-SUP-RP13-LC10-T02 Keys that are too old are 503, not a sign-out", func(t *testing.T) {
		server, c := authntest.NewServer(t), newClock()
		server.Publish(key)
		v, set := remoteVerifier(t, server, c)
		token := tokenOf(t, key, "k1")
		server.Fail(http.StatusServiceUnavailable)
		c.add(OutageWindow)
		if w := answer(v, token); w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("a token past the outage window gave %d %v, want 503 with Retry-After", w.Code, w.Header())
		}
		waitFor(t, set.idle, "the load")
		server.Publish(authntest.NewKey(t, "k2"))
		c.add(Cooldown)
		if w := answer(v, token); w.Code != http.StatusUnauthorized {
			t.Errorf("a token of a removed key gave %d, want 401", w.Code)
		}
	})
}
