package authn

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
)

func TestRecentSignIn(t *testing.T) {
	const skew = 30 * time.Second
	key := authntest.NewKey(t, "k1")
	set, err := ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	// The clock stands at a whole second, so each limit is exact.
	clock := &clock{t: time.Now().Truncate(time.Second)}
	start := clock.now()
	v, err := newVerifier(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Skew: skew, Keys: set}, clock.now)
	if err != nil {
		t.Fatal(err)
	}
	// token mints a token of two days that was issued now, with the auth_time given as JSON text, or with none.
	token := func(t *testing.T, authTime string) string {
		t.Helper()
		claims := authntest.Claims(testIssuer, testAudience, "user-1", start)
		claims["exp"] = start.Add(48 * time.Hour).Unix()
		if authTime != "" {
			claims["auth_time"] = json.RawMessage(authTime)
		}
		return authntest.Mint(t, authntest.Header("k1"), claims, key)
	}
	at := func(d time.Duration) string {
		data, _ := json.Marshal(start.Add(d).Unix())
		return string(data)
	}

	t.Run("ST-SUP-RP13-LC27-T01 The Identity holds auth_time or tells that it is absent, also for one that cannot be read, and a time ahead is refused", func(t *testing.T) {
		if got, present := expectAccepted(t, v, token(t, "")).AuthTime(); present || !got.IsZero() {
			t.Errorf("a token with no auth_time gave %v, %v", got, present)
		}
		for text, want := range map[string]time.Time{at(-time.Hour): start.Add(-time.Hour), at(0): start, at(skew): start.Add(skew), "0": time.Unix(0, 0)} {
			if got, present := expectAccepted(t, v, token(t, text)).AuthTime(); !present || !got.Equal(want) {
				t.Errorf("the auth_time %s gave %v, %v, want %v", text, got, present, want)
			}
		}
		// Milliseconds are no time before the end of the year 9999.
		for _, text := range []string{at(0) + ".5", "-1", at(0) + "000", "253402300800", "1e300", "null", "true", `"` + at(0) + `"`, `"` + start.UTC().Format(time.RFC3339) + `"`, `""`, "[" + at(0) + "]", "{}"} {
			if got, present := expectAccepted(t, v, token(t, text)).AuthTime(); present || !got.IsZero() {
				t.Errorf("the auth_time %s gave %v, %v, want that it is absent", text, got, present)
			}
		}
		for _, text := range []string{at(skew + time.Second), at(time.Hour), "253402300799"} {
			id, err := v.Verify(context.Background(), token(t, text))
			if err != errAuthTime || !errors.Is(err, ErrDenied) || id.UserID() != "" {
				t.Errorf("the auth_time %s gave %q, %v, want no identity and the refusal of the sign-in time", text, id.UserID(), err)
			}
		}
		// The claim is read after every other check: a token with two faults tells the other one.
		wrong := authntest.Claims(testIssuer, "other", "user-1", start)
		wrong["auth_time"] = start.Add(time.Hour).Unix()
		if _, err := v.Verify(context.Background(), authntest.Mint(t, authntest.Header("k1"), wrong, key)); err != errAudience {
			t.Errorf("a token for another audience gave %v, want the refusal of the audience", err)
		}
	})

	t.Run("ST-SUP-RP13-LC27-T02 A sign-in is recent up to the age and not after it, and an absent auth_time is never recent", func(t *testing.T) {
		within := 15 * time.Minute
		id := expectAccepted(t, v, token(t, at(0)))
		for _, c := range []struct {
			after time.Duration
			want  bool
		}{{0, true}, {within, true}, {within + time.Nanosecond, false}, {24 * time.Hour, false}, {-MaxSkew, true}, {-MaxSkew - time.Second, false}} {
			if got := signedInWithin(id, within, SignInByAuthTime, start.Add(c.after)); got != c.want {
				t.Errorf("%v after the sign-in it is recent: %v, want %v", c.after, got, c.want)
			}
		}
		if demand, err := NewRecentSignIn(within, SignInByAuthTime, ""); err != nil || !demand.Holds(id) || demand.Holds(expectAccepted(t, v, token(t, at(-time.Hour)))) {
			t.Errorf("on the clock of the process a sign-in of now is not recent, or one of an hour ago is: %v", err)
		}
		// A demand that NewRecentSignIn did not make has no clock.
		if (&RecentSignIn{}).Holds(id) || (&RecentSignIn{within: within, proof: SignInByAuthTime}).Holds(id) {
			t.Error("a demand with no clock holds")
		}
		absent := expectAccepted(t, v, token(t, ""))
		for _, age := range []time.Duration{time.Second, within, MaxSignInAge, 200 * 365 * 24 * time.Hour} {
			if signedInWithin(absent, age, SignInByAuthTime, start) || signedInWithin(absent, age, "", start) {
				t.Errorf("a token with no auth_time has a sign-in within %v", age)
			}
		}
		for _, age := range []time.Duration{0, -time.Second} {
			if signedInWithin(id, age, SignInByAuthTime, start) || signedInWithin(id, age, SignInByIssueTime, start) {
				t.Errorf("a sign-in is recent within %v", age)
			}
		}
		for _, proof := range []SignInProof{SignInByAuthTime, SignInByIssueTime, ""} {
			if signedInWithin(Identity{}, 200*365*24*time.Hour, proof, start) {
				t.Errorf("the zero Identity has a recent sign-in by the proof %q", proof)
			}
		}
	})

	t.Run("ST-SUP-RP13-LC27-T03 The issue time counts only when the caller asks for it", func(t *testing.T) {
		within := 15 * time.Minute
		// A renewed token: issued now, and signed in a day before.
		renewed, absent := expectAccepted(t, v, token(t, at(-24*time.Hour))), expectAccepted(t, v, token(t, ""))
		for name, id := range map[string]Identity{"an old auth_time": renewed, "no auth_time": absent} {
			for _, proof := range []SignInProof{SignInByAuthTime, "", "iat", "ISSUED_AT", "auth_time "} {
				if signedInWithin(id, within, proof, start) {
					t.Errorf("a young token with %s is a recent sign-in by the proof %q", name, proof)
				}
			}
			if !signedInWithin(id, within, SignInByIssueTime, start.Add(within)) || signedInWithin(id, within, SignInByIssueTime, start.Add(within+time.Second)) {
				t.Errorf("by the issue time, a token with %s is not recent up to the age and no longer", name)
			}
		}
		demand, err := NewRecentSignIn(within, SignInByIssueTime, "")
		if err != nil || !demand.Holds(expectAccepted(t, v, token(t, ""))) {
			t.Errorf("the demand with the issue time refused a young token: %v", err)
		}
		demand, err = NewRecentSignIn(within, "", "")
		if err != nil || demand.Holds(absent) || demand.Holds(renewed) || !demand.Holds(expectAccepted(t, v, token(t, at(0)))) {
			t.Errorf("the demand with no proof does not take auth_time alone: %v", err)
		}
	})

	t.Run("ST-SUP-RP13-LC27-T04 The refusal has the challenge of RFC 9470 and is no refused token", func(t *testing.T) {
		lines := refusedLines(t)
		demand, err := NewRecentSignIn(15*time.Minute, SignInByAuthTime, "https://api.example.test/errors/")
		if err != nil {
			t.Fatal(err)
		}
		demand.now = clock.now
		handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := FromContext(r.Context())
			if !demand.Holds(id) {
				demand.Refuse(w, r, id)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		serve := func(raw string) *httptest.ResponseRecorder {
			request := httptest.NewRequest(http.MethodPost, "/orders", nil)
			request.Header.Set("Authorization", "Bearer "+raw)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, request)
			return w
		}
		if w := serve(token(t, at(-15*time.Minute))); w.Code != http.StatusNoContent {
			t.Fatalf("a recent sign-in got %d", w.Code)
		}
		w := serve(token(t, at(-16*time.Minute)))
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got := w.Header().Values("WWW-Authenticate"); w.Code != http.StatusUnauthorized || len(got) != 1 || got[0] != `Bearer error="insufficient_user_authentication", max_age="900"` {
			t.Errorf("the refusal is %d with the challenge %q", w.Code, got)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Content-Type") != "application/problem+json" {
			t.Errorf("the refusal has the headers %v", w.Header())
		}
		if body["code"] != "auth.sign_in_not_recent" || body["type"] != "https://api.example.test/errors/auth-sign-in-not-recent" || body["status"] != float64(401) || body["instance"] != "/orders" {
			t.Errorf("the refusal has the document %v", body)
		}
		if strings.Contains(w.Body.String(), "user-1") || strings.Contains(w.Body.String(), "invalid_token") {
			t.Errorf("the refusal holds a claim or names a refused token: %s", w.Body)
		}
		if got := lines(); len(got) != 0 {
			t.Errorf("the refusal of an old sign-in wrote %q, want no line", got)
		}
		// With no auth_time at all, one line tells the operator, and it is not the line of a refused token.
		for range 3 {
			if w := serve(token(t, "")); w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_user_authentication") {
				t.Fatalf("a token with no auth_time got %d and %q", w.Code, w.Header().Get("WWW-Authenticate"))
			}
		}
		if got := lines(); len(got) != 1 || !strings.Contains(got[0], `"auth.auth_time_missing"`) || strings.Contains(got[0], RefusedEvent) || strings.Contains(got[0], "user-1") {
			t.Errorf("three refusals with no auth_time wrote %q, want one line auth.auth_time_missing", got)
		}
		// An auth_time that cannot be read is served as absent, and it tells the operator in the same line.
		clock.add(RefusedLogEvery)
		if w := serve(token(t, `"`+at(0)+`"`)); w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "insufficient_user_authentication") {
			t.Errorf("a token with an auth_time as text got %d and %q", w.Code, w.Header().Get("WWW-Authenticate"))
		}
		if got := lines(); len(got) != 1 || !strings.Contains(got[0], `"stego.held_back":2`) {
			t.Errorf("after the window the refusal wrote %q, want one line that counts 2", got)
		}
		// By the issue time the provider lacks nothing, so an old token writes no line.
		byIssue, err := NewRecentSignIn(time.Minute, SignInByIssueTime, "")
		if err != nil {
			t.Fatal(err)
		}
		absent := expectAccepted(t, v, token(t, ""))
		byIssue.now = func() time.Time { return start.Add(time.Hour) }
		w = httptest.NewRecorder()
		byIssue.Refuse(w, httptest.NewRequest(http.MethodPost, "/orders", nil), absent)
		if got := lines(); byIssue.Holds(absent) || len(got) != 0 {
			t.Errorf("the refusal of an old token by the issue time wrote %q, want no line", got)
		}
		// A demand that is missing refuses, and a demand that no challenge can state is not made.
		var none *RecentSignIn
		if none.Holds(expectAccepted(t, v, token(t, at(0)))) {
			t.Error("a nil demand takes a sign-in")
		}
		w = httptest.NewRecorder()
		none.Refuse(w, httptest.NewRequest(http.MethodPost, "/orders", nil), Identity{})
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer error="insufficient_user_authentication", max_age="0"` {
			t.Errorf("a nil demand answers %d and %q", w.Code, w.Header().Get("WWW-Authenticate"))
		}
		for _, bad := range []struct {
			within time.Duration
			proof  SignInProof
		}{{0, ""}, {-time.Minute, ""}, {500 * time.Millisecond, ""}, {90*time.Second + time.Millisecond, ""}, {MaxSignInAge + time.Second, ""}, {time.Minute, "iat"}} {
			if s, err := NewRecentSignIn(bad.within, bad.proof, ""); s != nil || !errors.Is(err, ErrSettings) {
				t.Errorf("the demand %v by %q gave %v, %v, want the refusal of the settings", bad.within, bad.proof, s, err)
			}
		}
	})
}
