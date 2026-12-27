package authn

import (
	"encoding/json"
	"time"
)

// MaxFormer is the longest time from the start of a verifier to the end time of its former issuer.
const MaxFormer = 90 * 24 * time.Hour

// Former is a former issuer, whose tokens a verifier accepts beside those of its issuer until a fixed time, for the
// days in which installed apps still sign in at the address before (ST-SUP-RP13-LC26). It needs a known-as issuer, so
// a person has one ID at the two issuers.
type Former struct {
	// Issuer is the HTTPS URL that the iss claim of a token of the former issuer must equal exactly.
	Issuer string
	// Audience is the value that the aud claim of such a token must hold.
	Audience string
	// Until is the time from which the verifier refuses each such token, at most MaxFormer after the start of the
	// verifier. A time that is past is no error, and no token of the issuer is accepted.
	Until time.Time
	// Keys is the key set of the discovery document of Issuer (KeySource.Issuer), its own and never that of the issuer
	// of the settings. Nil, when its documents could not be loaded: each token of the former issuer is refused.
	Keys *KeySet
}

// formerTrust is the trust of a former issuer until its end time.
type formerTrust struct {
	trust
	until time.Time
	// timer stops the key set at the end time.
	timer *time.Timer
}

// newFormerTrust checks the former issuer of the settings and gives its trust, or nil when there is none, when its end
// time is past and when it has no keys: a token of the issuer is then one of an unknown issuer.
func newFormerTrust(s Settings, now time.Time) (*formerTrust, error) {
	f := s.Former
	if f == (Former{}) {
		return nil, nil
	}
	switch {
	case s.KnownAs == KnownAs{}:
		return nil, setting("a former issuer needs a known-as issuer")
	case !issuerURL(f.Issuer):
		return nil, setting("the former issuer is not an HTTPS URL")
	case f.Issuer == s.Issuer:
		return nil, setting("the former issuer is the issuer")
	case f.Audience == "" || !clean(f.Audience):
		return nil, setting("the audience of the former issuer is empty")
	case f.Until.IsZero():
		return nil, setting("the former issuer has no end time")
	case f.Until.After(now.Add(MaxFormer)):
		return nil, setting("the end time of the former issuer is more than 90 days ahead")
	case f.Keys != nil && f.Keys == s.Keys:
		return nil, setting("the former issuer has the key set of the issuer")
	case f.Keys != nil && f.Keys.source != sourceDiscovery:
		return nil, setting("the keys of the former issuer are not from its discovery document")
	}
	if f.Keys == nil {
		return nil, nil
	}
	if !now.Before(f.Until) {
		f.Keys.Stop()
		return nil, nil
	}
	return &formerTrust{trust: trust{issuer: f.Issuer, audience: f.Audience, keys: f.Keys}, until: f.Until,
		timer: time.AfterFunc(f.Until.Sub(now), f.Keys.Stop)}, nil
}

// Accepts tells whether the verifier accepts the tokens of the issuer now: its issuer, and the former issuer before its
// end time.
func (v *Verifier) Accepts(issuer string) bool {
	return v != nil && issuer != "" && (issuer == v.issuer || v.former != nil && issuer == v.former.issuer && v.now().Before(v.former.until))
}

// stop stops the key set of the former issuer; nil has none.
func (f *formerTrust) stop() {
	if f == nil {
		return
	}
	f.timer.Stop()
	f.keys.Stop()
}

// trustOf chooses the trust that each check of a token takes, and tells whether it is that of the former issuer. The
// iss of the payload is not verified yet, and it does nothing but this choice: with the exact text of the former
// issuer before its end time, its trust; and with each other value, none, a malformed one and from the end time on,
// the trust of the issuer, whose checks then refuse the token as with no former issuer.
func (v *Verifier) trustOf(payload []byte) (trust, bool) {
	if v.former == nil {
		return v.trust, false
	}
	if !v.now().Before(v.former.until) {
		// The clock of the host can go forward past the timer.
		v.former.stop()
		return v.trust, false
	}
	var claims map[string]json.RawMessage
	if claims, _ = members(payload); claims == nil {
		return v.trust, false
	}
	if issuer, ok := stringMember(claims, "iss"); !ok || issuer != v.former.issuer {
		return v.trust, false
	}
	return v.former.trust, true
}
