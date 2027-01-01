package authn

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/apiversion"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

// SignInProof is the claim that proves when the person signed in (ST-SUP-RP13-LC27).
type SignInProof string

const (
	// SignInByAuthTime takes auth_time, the time when the person last signed in actively. A token that a refresh
	// renewed should keep it (RFC 9470 section 6.1), so a thief who can refresh gets no recent sign-in by that alone.
	// The provider decides: one that keeps the time with its session, as Keycloak does, gives the new time to each
	// token of that session after the person signs in again there. docs/operations.md names the limits. The empty
	// proof is this one.
	SignInByAuthTime SignInProof = "auth_time"
	// SignInByIssueTime takes iat, the age of the token. It is the weaker proof, for a provider that signs no
	// auth_time: it stops a thief with an old access token, and it does not stop one who can refresh, because each
	// renewed token is young.
	SignInByIssueTime SignInProof = "issued_at"
)

// The fixed code of the refusal of a sign-in that is not recent, and the most age that NewRecentSignIn takes.
const (
	ErrorCodeSignInNotRecent = "auth.sign_in_not_recent"
	MaxSignInAge             = 24 * time.Hour
)

// AuthTimeMissingEvent is the event name of the line of a sign-in that was refused because the token holds no
// auth_time that can be read. docs/operations.md describes it.
const AuthTimeMissingEvent = "auth.auth_time_missing"

// authTime reads auth_time (ST-SUP-RP13-LC27): a whole number of seconds up to the end of the year 9999. An absent claim
// and one that is not such a number, such as a text, are no fault and give false: the caller then gets no recent
// sign-in, and the token stays good for each other operation. A time that is later than the clock with the skew is
// refused, because one of the clocks is wrong.
func (v *Verifier) authTime(claims map[string]json.RawMessage) (time.Time, bool, error) {
	at, ok := numericDate(claims, "auth_time")
	if !ok || at.Nanosecond() != 0 {
		return time.Time{}, false, nil
	}
	if at.After(v.now().Add(v.skew)) {
		return time.Time{}, false, errAuthTime
	}
	return at, true, nil
}

// AuthTime is the time of the last active sign-in, the verified auth_time claim, and false when the token has none that
// can be read.
func (id Identity) AuthTime() (time.Time, bool) { return id.authTime, id.hasAuthTime }

// signedInWithin tells whether the sign-in of the identity is at most age old, by the claim that the proof names. It
// tells no for a token without that claim, for an age that is not positive and for a proof that is not one of the two,
// so a caller gets the weaker proof only when it names SignInByIssueTime.
func signedInWithin(id Identity, age time.Duration, proof SignInProof, now time.Time) bool {
	return !recentUntil(id, age, proof, now).IsZero()
}

// recentUntil gives the time until which the sign-in of the identity is at most age old, or the zero time when it is
// not now (signedInWithin).
func recentUntil(id Identity, age time.Duration, proof SignInProof, now time.Time) time.Time {
	var at time.Time
	switch proof {
	case SignInByAuthTime, "":
		if !id.hasAuthTime {
			return time.Time{}
		}
		at = id.authTime
	case SignInByIssueTime:
		at = id.issued
	}
	// A time that is later than the clock by more than the largest skew is no proof: the clock went back after Verify.
	// The zero Identity holds the year 1, which no age reaches.
	if age <= 0 || at.After(now.Add(MaxSkew)) || now.After(at.Add(age)) {
		return time.Time{}
	}
	return at.Add(age)
}

// RecentSignIn is the demand of an operation that the person signed in lately: the most age of the sign-in and its
// proof. It is safe for concurrent use. A nil RecentSignIn refuses each identity.
type RecentSignIn struct {
	within  time.Duration
	proof   SignInProof
	problem string
	now     func() time.Time
	// missing holds back the lines of AuthTimeMissingEvent.
	missing refusalLog
}

// NewRecentSignIn checks the demand: an age of whole seconds up to MaxSignInAge, because max_age has no fraction, and
// one of the two proofs. problemBase is the declared error type base of the service (ProblemTypeOf), or empty.
func NewRecentSignIn(within time.Duration, proof SignInProof, problemBase string) (*RecentSignIn, error) {
	if within < time.Second || within > MaxSignInAge || within%time.Second != 0 {
		return nil, setting("the age of a recent sign-in is out of range")
	}
	if proof == "" {
		proof = SignInByAuthTime
	}
	if proof != SignInByAuthTime && proof != SignInByIssueTime {
		return nil, setting("the proof of a recent sign-in is not auth_time or issued_at")
	}
	return &RecentSignIn{within: within, proof: proof, problem: problemBase, now: time.Now}, nil
}

// Holds tells whether the sign-in of the identity is at most the demanded age, by the demanded proof. A token without
// the claim of the proof never meets the demand, and a RecentSignIn that NewRecentSignIn did not make holds for nobody.
func (s *RecentSignIn) Holds(id Identity) bool {
	return s != nil && s.now != nil && signedInWithin(id, s.within, s.proof, s.now())
}

// Until gives the time until which the sign-in of the identity meets the demand, or the zero time when it does not now.
// An app reads it before it sends the person on a way that ends with the operation.
func (s *RecentSignIn) Until(id Identity) time.Time {
	if s == nil {
		return time.Time{}
	}
	return recentUntil(id, s.within, s.proof, s.now())
}

// MaxAge gives the most age of the sign-in, for the max_age of a request to the sign-in provider.
func (s *RecentSignIn) MaxAge() time.Duration {
	if s == nil {
		return 0
	}
	return s.within
}

// Refuse answers a request whose sign-in does not meet the demand (ST-SUP-RP13-LC27): 401 with the challenge of
// RFC 9470, which tells the client to send the person to an active sign-in, and the code ErrorCodeSignInNotRecent. The
// token is good, so this is no refused token: there is no invalid_token, no ErrDenied and no line of RefusedEvent. The
// answer holds no claim. When the demand needs an auth_time and the token holds none that can be read, no new sign-in can help until
// the provider signs one, so Refuse writes a WARN line for the operator, at most one in RefusedLogEvery.
func (s *RecentSignIn) Refuse(w http.ResponseWriter, r *http.Request, id Identity) {
	seconds, base := "0", ""
	if s != nil {
		seconds, base = strconv.FormatInt(int64(s.within/time.Second), 10), s.problem
		if _, present := id.AuthTime(); !present && s.proof == SignInByAuthTime {
			s.logMissing(r.Context())
		}
	}
	otel.SetErrorCode(r.Context(), ErrorCodeSignInNotRecent)
	writeUnauthorized(w, `Bearer error="insufficient_user_authentication", max_age="`+seconds+`"`, problem{
		Type:  ProblemTypeOf(base, http.StatusUnauthorized, ErrorCodeSignInNotRecent),
		Title: "Unauthorized", Status: http.StatusUnauthorized,
		Detail: "The operation needs a recent sign-in.", Code: ErrorCodeSignInNotRecent, Instance: apiversion.Path(r),
		Timestamp: time.Now().UTC().Format(time.RFC3339)})
}

func (s *RecentSignIn) logMissing(ctx context.Context) {
	if ok, held := s.missing.allow(refusal(AuthTimeMissingEvent), s.now()); ok {
		slog.WarnContext(ctx, "authn: the token holds no auth_time that is a whole number of seconds, so its sign-in is never recent; let the sign-in provider sign auth_time in the access token",
			otel.SlogEventKey, AuthTimeMissingEvent, "held_back", held)
	}
}
