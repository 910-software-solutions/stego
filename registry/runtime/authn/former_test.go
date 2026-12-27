package authn

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

const formerAudience = "orders-before"

// moved is a service whose provider moved from the server former to the server present: both answer, each with a key of
// its own under the one key ID k1.
type moved struct {
	present, former       *authntest.Server
	presentKey, formerKey *authntest.Key
	issuer, before        string
	keys, formerKeys      *KeySet
	clock                 *clock
	until                 time.Time
}

func newMoved(t *testing.T) *moved {
	t.Helper()
	m := &moved{present: authntest.NewServer(t), former: authntest.NewServer(t), presentKey: authntest.NewKey(t, "k1"),
		formerKey: authntest.NewKey(t, "k1"), clock: newClock()}
	m.present.Publish(m.presentKey)
	m.former.Publish(m.formerKey)
	m.issuer, m.before, m.until = m.present.Issuer("/client/2"), m.former.Issuer("/client/1"), m.clock.now().Add(time.Hour)
	set := func(server *authntest.Server, issuer string) *KeySet {
		keys, err := newKeySet(context.Background(), KeySource{Issuer: issuer}, keyOptions{now: m.clock.now, roots: rootsOf(server)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(keys.Stop)
		return keys
	}
	m.keys, m.formerKeys = set(m.present, m.issuer), set(m.former, m.before)
	return m
}

// settings are the settings of the days of the change: the person issuer is the former one.
func (m *moved) settings() Settings {
	return Settings{Issuer: m.issuer, KnownAs: KnownAs{Issuer: m.before, For: m.issuer}, Audience: testAudience, ProblemCode: "SVC", Keys: m.keys,
		Former: Former{Issuer: m.before, Audience: formerAudience, Until: m.until, Keys: m.formerKeys}}
}

func (m *moved) verifier(t *testing.T) *Verifier {
	t.Helper()
	v, err := newVerifier(m.settings(), m.clock.now)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Stop)
	return v
}

// token mints a token of the person user-1 that ends in 10 hours.
func (m *moved) token(t *testing.T, issuer, audience, kid string, key *authntest.Key) string {
	t.Helper()
	claims := authntest.Claims(issuer, audience, "user-1", m.clock.now())
	claims["exp"] = m.clock.now().Add(10 * time.Hour).Unix()
	return authntest.Mint(t, authntest.Header(kid), claims, key)
}

func TestFormer(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP13-LC26-T01 A person of the issuer and of the former issuer has one ID", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		now := expectAccepted(t, v, m.token(t, m.issuer, testAudience, "k1", m.presentKey))
		before := expectAccepted(t, v, m.token(t, m.before, formerAudience, "k1", m.formerKey))
		if now.Issuer() != m.issuer || before.Issuer() != m.before {
			t.Errorf("the verified issuers are %q and %q", now.Issuer(), before.Issuer())
		}
		if now.Principal() != before.Principal() || now.Principal() != (Principal{Issuer: m.before, Subject: "user-1"}) {
			t.Errorf("the principals are %+v and %+v, want one with the first issuer", now.Principal(), before.Principal())
		}
		if !v.Accepts(m.issuer) || !v.Accepts(m.before) || v.Accepts("") || v.Accepts(m.issuer+"/") {
			t.Error("the verifier does not tell the two issuers that it accepts")
		}
	})

	t.Run("ST-SUP-RP13-LC26-T02 A key of the one issuer proves no token of the other", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		for name, token := range map[string]string{
			"the former issuer with the present key":                  m.token(t, m.before, formerAudience, "k1", m.presentKey),
			"the present issuer with the former key":                  m.token(t, m.issuer, testAudience, "k1", m.formerKey),
			"the former issuer with the present key and its audience": m.token(t, m.before, testAudience, "k1", m.presentKey),
		} {
			t.Run(name, func(t *testing.T) {
				id, err := v.Verify(ctx, token)
				expectRefused(t, id, err, errSignature)
			})
		}
		// A key ID that only the other set holds is unknown, whoever signs.
		other := authntest.NewKey(t, "k2")
		m.present.Publish(m.presentKey, other)
		m.clock.add(Cooldown)
		expectAccepted(t, v, m.token(t, m.issuer, testAudience, "k2", other))
		id, err := v.Verify(ctx, m.token(t, m.before, formerAudience, "k2", other))
		expectRefused(t, id, err, errUnknownKey)
	})

	t.Run("ST-SUP-RP13-LC26-T03 From the end time a token of the former issuer is refused with no restart, and its key set stops", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		token := m.token(t, m.before, formerAudience, "k1", m.formerKey)
		if id := expectAccepted(t, v, token); !id.ExpiresAt().Equal(m.until) {
			t.Errorf("the identity ends at %s, want the end time %s", id.ExpiresAt(), m.until)
		}
		if id := expectAccepted(t, v, m.token(t, m.issuer, testAudience, "k1", m.presentKey)); !id.ExpiresAt().After(m.until) {
			t.Errorf("the identity of the present issuer ends at %s, before its token", id.ExpiresAt())
		}
		m.clock.add(time.Hour - time.Second)
		expectAccepted(t, v, token)
		requests := m.former.Requests()
		m.clock.add(time.Second)
		id, err := v.Verify(ctx, token)
		expectRefused(t, id, err, errSignature) // the key k1 of the issuer, as for a token of an unknown issuer
		if _, err := m.formerKeys.lookup(ctx, "k1", true); !errors.Is(err, errStopped) {
			t.Errorf("the key set of the former issuer gave %v after the end time, want stopped", err)
		}
		if v.Accepts(m.before) || m.former.Requests() != requests {
			t.Errorf("the verifier accepts the former issuer %t after the end time, or asked it for keys (%d requests, then %d)", v.Accepts(m.before), requests, m.former.Requests())
		}
		expectAccepted(t, v, m.token(t, m.issuer, testAudience, "k1", m.presentKey))
	})

	t.Run("ST-SUP-RP13-LC26-T03 The key set of the former issuer stops at the end time with no request", func(t *testing.T) {
		m := newMoved(t)
		m.until = m.clock.now().Add(50 * time.Millisecond)
		m.verifier(t)
		waitFor(t, func() bool {
			_, err := m.formerKeys.lookup(ctx, "k1", true)
			return errors.Is(err, errStopped)
		}, "the stop of the key set of the former issuer")
	})

	t.Run("ST-SUP-RP13-LC26-T03 A wait for a key that passes the end time gives no identity", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		next := authntest.NewKey(t, "k2")
		m.former.Publish(next)
		m.clock.add(Cooldown)
		token := m.token(t, m.before, formerAudience, "k2", next)
		for len(m.former.Arrived()) > 0 { // the loads of the start
			<-m.former.Arrived()
		}
		release := m.former.Hold()
		result := make(chan error, 1)
		go func() { _, err := v.Verify(ctx, token); result <- err }()
		<-m.former.Arrived()
		m.clock.add(time.Hour)
		release()
		if err := <-result; !errors.Is(err, errIssuer) {
			t.Fatalf("the token gave %v, want the refusal %v", err, errIssuer)
		}
	})

	t.Run("ST-SUP-RP13-LC26-T04 An end time of more than 90 days, and each half or false statement, is refused", func(t *testing.T) {
		m := newMoved(t)
		file, err := ParseKeys(authntest.Document(m.formerKey.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		for name, change := range map[string]func(*Settings){
			"90 days and a second":           func(s *Settings) { s.Former.Until = m.clock.now().Add(MaxFormer + time.Second) },
			"91 days":                        func(s *Settings) { s.Former.Until = m.clock.now().Add(91 * 24 * time.Hour) },
			"no end time":                    func(s *Settings) { s.Former.Until = time.Time{} },
			"no known-as issuer":             func(s *Settings) { s.KnownAs = KnownAs{} },
			"the issuer as the former":       func(s *Settings) { s.Former.Issuer = m.issuer },
			"an http former issuer":          func(s *Settings) { s.Former.Issuer = "http://former.example" },
			"no former issuer":               func(s *Settings) { s.Former.Issuer = "" },
			"no audience":                    func(s *Settings) { s.Former.Audience = "" },
			"the key set of the issuer":      func(s *Settings) { s.Former.Keys = m.keys },
			"keys from no discovery":         func(s *Settings) { s.Former.Keys = file },
			"a bad statement with no keys":   func(s *Settings) { s.Former.Keys, s.Former.Audience = nil, "" },
			"a far end time with no key set": func(s *Settings) { s.Former.Keys, s.Former.Until = nil, m.clock.now().Add(91*24*time.Hour) },
		} {
			s := m.settings()
			change(&s)
			v, err := newVerifier(s, m.clock.now)
			if v != nil || !errors.Is(err, ErrSettings) || err != nil && strings.Contains(err.Error(), "127.0.0.1") {
				t.Errorf("%s gave %v, want ErrSettings with no issuer", name, err)
			}
		}
		s := m.settings()
		s.Former.Until = m.clock.now().Add(MaxFormer)
		if v, err := newVerifier(s, m.clock.now); err != nil {
			t.Errorf("an end time in 90 days is refused: %v", err)
		} else {
			v.former.timer.Stop()
		}
	})

	t.Run("ST-SUP-RP13-LC26-T05 A former issuer with no keys, and one whose end time is past, stop no start, and their tokens are refused", func(t *testing.T) {
		for name, change := range map[string]func(*moved, *Settings){
			"no keys":         func(_ *moved, s *Settings) { s.Former.Keys = nil },
			"a past end time": func(m *moved, s *Settings) { s.Former.Until = m.clock.now().Add(-time.Hour) },
			"ends now":        func(m *moved, s *Settings) { s.Former.Until = m.clock.now() },
		} {
			t.Run(name, func(t *testing.T) {
				m := newMoved(t)
				s := m.settings()
				change(m, &s)
				v, err := newVerifier(s, m.clock.now)
				if err != nil {
					t.Fatalf("the start is refused: %v", err)
				}
				t.Cleanup(v.Stop)
				id, err := v.Verify(ctx, m.token(t, m.before, formerAudience, "k1", m.formerKey))
				expectRefused(t, id, err, errSignature)
				expectAccepted(t, v, m.token(t, m.issuer, testAudience, "k1", m.presentKey))
			})
		}
	})

	t.Run("ST-SUP-RP13-LC26-T06 The audience of the one issuer is no audience of the other", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		for name, token := range map[string]string{
			"the former issuer with the present audience": m.token(t, m.before, testAudience, "k1", m.formerKey),
			"the present issuer with the former audience": m.token(t, m.issuer, formerAudience, "k1", m.presentKey),
		} {
			t.Run(name, func(t *testing.T) {
				id, err := v.Verify(ctx, token)
				expectRefused(t, id, err, errAudience)
			})
		}
		// An ID token names the audience of its own issuer too, also with the opt-in.
		s := m.settings()
		s.AcceptIDToken = true
		on, err := newVerifier(s, m.clock.now)
		if err != nil {
			t.Fatal(err)
		}
		idToken := func(issuer, audience string, key *authntest.Key) string {
			claims := authntest.Claims(issuer, audience, "user-1", m.clock.now())
			claims["nonce"], claims["azp"] = "n", audience
			return authntest.Mint(t, authntest.Header("k1"), claims, key)
		}
		expectAccepted(t, on, idToken(m.before, formerAudience, m.formerKey))
		id, err := on.Verify(ctx, idToken(m.before, testAudience, m.formerKey))
		expectRefused(t, id, err, errAudience)
	})

	t.Run("ST-SUP-RP13-LC26-T07 A flood of refused tokens gives one answer for each issuer, and loads each key set at most once in the cooldown", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		refusedLines(t)
		m.clock.add(Cooldown)
		stranger := authntest.NewKey(t, "none")
		present, former := m.present.Requests(), m.former.Requests()
		answers, stamp := map[string]bool{}, regexp.MustCompile(`"timestamp":"[^"]*"`)
		for _, issuer := range []string{m.issuer, m.before, "https://unknown.example/client/1", m.before + "/", ""} {
			for _, kid := range []string{"k1", "k-unknown"} {
				token := m.token(t, issuer, formerAudience, kid, stranger)
				for range 20 {
					response, body, reached := serveWith(v, "/", http.Header{"Authorization": {"Bearer " + token}})
					if reached != nil || response.StatusCode != http.StatusUnauthorized {
						t.Fatalf("a token of %q gave %d, want 401", issuer, response.StatusCode)
					}
					// fmt sorts the header; the timestamp of the problem is the one part that may differ.
					answers[fmt.Sprint(response.Header)+stamp.ReplaceAllString(string(body), "")] = true
				}
			}
		}
		if len(answers) != 1 {
			t.Errorf("the refused tokens got %d answers, want one for each issuer: %v", len(answers), answers)
		}
		if a, b := m.present.Requests()-present, m.former.Requests()-former; a != 1 || b != 1 {
			t.Errorf("the flood made %d and %d loads of the two key sets, want one each", a, b)
		}
	})

	t.Run("ST-SUP-RP13-LC26-T07 The iss that is not verified yet chooses the key set alone", func(t *testing.T) {
		m := newMoved(t)
		v := m.verifier(t)
		for payload, former := range map[string]bool{`{"iss":"` + m.before + `"}`: true, `{"iss":"` + m.issuer + `"}`: false, `{"iss":"` + m.before + `/"}`: false,
			`{"iss":["` + m.before + `"]}`: false, `{"ISS":"` + m.before + `"}`: false, `{}`: false, `{"iss":null}`: false} {
			got, chosen := v.trustOf([]byte(payload))
			want := v.trust
			if former {
				want = trust{issuer: m.before, audience: formerAudience, keys: m.formerKeys}
			}
			if got != want || chosen != former {
				t.Errorf("%s chose the former issuer %t, want %t", payload, chosen, former)
			}
		}
	})
}
