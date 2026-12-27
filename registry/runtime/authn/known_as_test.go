package authn

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

const firstIssuer = "https://first.authn.test/realms/r1"

func TestKnownAs(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP13-LC25-T02 A third issuer under the old statement, half a statement and a malformed one are refused", func(t *testing.T) {
		set, err := ParseKeys(authntest.Document(authntest.NewKey(t, "k1").JWK()))
		if err != nil {
			t.Fatal(err)
		}
		settings := Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set}
		for name, known := range map[string]KnownAs{"no statement": {}, "the pair": {Issuer: firstIssuer, For: testIssuer}, "a move back to the first issuer": {Issuer: testIssuer, For: testIssuer}} {
			settings.KnownAs = known
			if _, err := New(settings); err != nil {
				t.Errorf("%s is refused: %v", name, err)
			}
		}
		for name, known := range map[string]KnownAs{
			"a statement for the issuer before":     {Issuer: firstIssuer, For: "https://second.authn.test/realms/r1"},
			"a statement for the issuer with a /":   {Issuer: firstIssuer, For: testIssuer + "/"},
			"the known-as issuer alone":             {Issuer: firstIssuer},
			"the issuer that it is stated for":      {For: testIssuer},
			"an http known-as issuer":               {Issuer: "http://first.authn.test/realms/r1", For: testIssuer},
			"a short name":                          {Issuer: "main", For: testIssuer},
			"a known-as issuer with a query":        {Issuer: firstIssuer + "?a=1", For: testIssuer},
			"a known-as issuer with an empty query": {Issuer: firstIssuer + "?", For: testIssuer},
			"a known-as issuer with a fragment":     {Issuer: firstIssuer + "#a", For: testIssuer},
			"a known-as issuer with a user":         {Issuer: "https://u@first.authn.test/realms/r1", For: testIssuer},
			"a known-as issuer with a space":        {Issuer: firstIssuer + " ", For: testIssuer},
			"a known-as issuer with no host":        {Issuer: "https:///realms/r1", For: testIssuer},
		} {
			settings.KnownAs = known
			v, err := New(settings)
			if v != nil || !errors.Is(err, ErrSettings) {
				t.Errorf("%s gave %v, want ErrSettings", name, err)
			} else if strings.Contains(err.Error(), "authn.test") {
				t.Errorf("the refusal of %s holds an issuer: %v", name, err)
			}
		}
	})

	// present is the provider of the service and first the server of the known-as issuer, which holds the same keys, so
	// only the rule of the package keeps it closed.
	present, first := authntest.NewServer(t), authntest.NewServer(t)
	key := authntest.NewKey(t, "k1")
	present.Publish(key)
	first.Publish(key)
	issuer, known := present.Issuer("/realms/r2"), first.Issuer("/realms/r1")
	set, err := NewKeySet(ctx, KeySource{Issuer: issuer, CAFile: present.CAFile(t)})
	if err != nil {
		t.Fatal(err)
	}
	v, err := New(Settings{Issuer: issuer, KnownAs: KnownAs{Issuer: known, For: issuer}, Audience: testAudience, ProblemCode: "SVC", Keys: set})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Stop)
	token := func(iss string, key *authntest.Key) string {
		return authntest.Mint(t, authntest.Header(key.ID), authntest.Claims(iss, testAudience, "user-1", time.Now()), key)
	}

	t.Run("ST-SUP-RP13-LC25-T04 A token that names the known-as issuer is refused, whichever key signs it", func(t *testing.T) {
		id, err := v.Verify(ctx, token(issuer, key))
		if err != nil || id.Issuer() != issuer || id.PersonIssuer() != known {
			t.Fatalf("the token of the issuer gave the issuer %q and the person issuer %q, %v", id.Issuer(), id.PersonIssuer(), err)
		}
		id, err = v.Verify(ctx, token(known, key))
		expectRefused(t, id, err, errIssuer)
		id, err = v.Verify(ctx, token(known, authntest.NewKey(t, "k2")))
		expectRefused(t, id, err, errUnknownKey)
	})

	t.Run("ST-SUP-RP13-LC25-T03 No request goes to the host of the known-as issuer", func(t *testing.T) {
		// The tokens of LC25-T04, one of an unknown key among them, have run; the present issuer had each load.
		if present.Discoveries() != 1 || present.Requests() == 0 {
			t.Errorf("the issuer had %d discovery requests and %d key requests, want 1 and at least 1", present.Discoveries(), present.Requests())
		}
		if first.Discoveries() != 0 || first.Requests() != 0 {
			t.Errorf("the known-as issuer had %d discovery requests and %d key requests, want none", first.Discoveries(), first.Requests())
		}
	})
}
