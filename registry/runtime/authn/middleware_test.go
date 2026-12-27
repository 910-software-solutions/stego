package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
)

func TestMiddleware(t *testing.T) {
	t.Run("ST-SUP-RP13-LC14-T01 The middleware takes exactly one Bearer credential and denies safely", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		v := staticVerifier(t, nil, key)
		good := authntest.Mint(t, authntest.Header("k1"), goodClaims(), key)
		bad := authntest.Mint(t, authntest.Header("k1"), goodClaims(), authntest.NewKey(t, "k1"))
		var reached []Identity
		handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, ok := FromContext(r.Context())
			if !ok {
				t.Error("the handler got no Identity in its context")
			}
			reached = append(reached, id)
			w.WriteHeader(http.StatusNoContent)
		}))
		serve := func(header http.Header) *http.Response {
			request := httptest.NewRequest(http.MethodGet, "/orders", nil)
			request.Header = header
			recorder := httptest.NewRecorder()
			handler.ServeHTTP(recorder, request)
			return recorder.Result()
		}

		response := serve(http.Header{"Authorization": {"Bearer " + good}})
		if response.StatusCode != http.StatusNoContent || len(reached) != 1 {
			t.Fatalf("the good request got %d and reached the handler %d times", response.StatusCode, len(reached))
		}
		if reached[0].UserID() != "user-1" || reached[0].Issuer() != testIssuer {
			t.Errorf("the handler got the identity %+v", reached[0])
		}

		const (
			plain   = `Bearer`
			request = `Bearer error="invalid_request"`
			refused = `Bearer error="invalid_token"`
		)
		cases := []struct {
			name      string
			header    http.Header
			challenge string
		}{
			{"no header", http.Header{}, plain},
			{"two Authorization headers", http.Header{"Authorization": {"Bearer " + good, "Bearer " + good}}, request},
			{"a Basic credential", http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}}, plain},
			{"two credentials in one header", http.Header{"Authorization": {"Bearer " + good + ", Bearer " + good}}, request},
			{"two tokens after one scheme", http.Header{"Authorization": {"Bearer " + good + " " + good}}, request},
			{"a bad token", http.Header{"Authorization": {"Bearer " + bad}}, refused},
		}
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				reached = nil
				response := serve(c.header)
				body, _ := io.ReadAll(response.Body)
				if response.StatusCode != http.StatusUnauthorized {
					t.Errorf("the status is %d, want 401", response.StatusCode)
				}
				if got := response.Header.Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control is %q, want no-store", got)
				}
				if got := response.Header.Get("WWW-Authenticate"); got != c.challenge {
					t.Errorf("WWW-Authenticate is %q, want %q", got, c.challenge)
				}
				for _, token := range []string{good, bad, "dXNlcjpwYXNz"} {
					if strings.Contains(string(body), token) || strings.Contains(strings.Join(headerValues(response.Header), " "), token) {
						t.Error("the answer holds the token")
					}
				}
				if len(reached) != 0 {
					t.Error("the refused request reached the handler")
				}
			})
		}

		// A configured header is read in place of Authorization, still with exactly one Bearer credential.
		custom := staticVerifier(t, func(s *Settings) { s.Header = "X-Api-Token" }, key)
		handler = custom.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id, _ := FromContext(r.Context())
			reached = append(reached, id)
		}))
		reached = nil
		if response := serve(http.Header{"X-Api-Token": {"Bearer " + good}}); response.StatusCode != http.StatusOK || len(reached) != 1 {
			t.Errorf("the configured header got %d", response.StatusCode)
		}
		for _, header := range []http.Header{{"X-Api-Token": {good}}, {"Authorization": {"Bearer " + good}}} {
			if response := serve(header); response.StatusCode != http.StatusUnauthorized {
				t.Errorf("the header %v got %d, want 401", header, response.StatusCode)
			}
		}
	})
}

func headerValues(header http.Header) []string {
	var out []string
	for _, values := range header {
		out = append(out, values...)
	}
	return out
}

// serveWith sends one request with the header through the middleware of the verifier and gives the answer and the
// Identity that reached the handler.
func serveWith(v *Verifier, path string, header http.Header) (*http.Response, []byte, *Identity) {
	var reached *Identity
	handler := v.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, _ := FromContext(r.Context())
		reached = &id
	}))
	request := httptest.NewRequest(http.MethodGet, path, nil)
	request.Header = header
	recorder := httptest.NewRecorder()
	handler.ServeHTTP(recorder, request)
	response := recorder.Result()
	body, _ := io.ReadAll(response.Body)
	return response, body, reached
}

func TestMiddlewareBare(t *testing.T) {
	t.Run("ST-SUP-RP13-LC14-T02 A custom header takes a bare token only when the declaration opts it in", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		const name = "X-Forwarded-Access-Token"
		good := authntest.Mint(t, authntest.Header("k1"), goodClaims(), key)
		strict := staticVerifier(t, func(s *Settings) { s.Header = name }, key)
		opted := staticVerifier(t, func(s *Settings) { s.Header, s.BareToken = name, true }, key)
		for _, c := range []struct {
			name   string
			v      *Verifier
			value  string
			reach  bool
			status int
		}{
			{"bare token, no opt-in", strict, good, false, http.StatusUnauthorized},
			{"Bearer token, no opt-in", strict, "Bearer " + good, true, http.StatusOK},
			{"bare token, opt-in", opted, good, true, http.StatusOK},
			{"Bearer token, opt-in", opted, "Bearer " + good, true, http.StatusOK},
			{"two bare tokens, opt-in", opted, good + " " + good, false, http.StatusUnauthorized},
		} {
			t.Run(c.name, func(t *testing.T) {
				response, _, reached := serveWith(c.v, "/orders", http.Header{name: {c.value}})
				if response.StatusCode != c.status || (reached != nil) != c.reach {
					t.Errorf("the answer is %d and the handler reached is %v, want %d and %v",
						response.StatusCode, reached != nil, c.status, c.reach)
				}
				if reached != nil && reached.UserID() != "user-1" {
					t.Errorf("the handler got the user %q", reached.UserID())
				}
			})
		}
		set, err := ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", BareToken: true, Keys: set}); !errors.Is(err, ErrSettings) {
			t.Errorf("a bare-token opt-in for Authorization gave %v, want refused settings", err)
		}
	})
}

func TestMiddlewareProblem(t *testing.T) {
	t.Run("ST-SUP-RP13-LC17-T01 The 401 body follows the declared problem type and code", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		claims := goodClaims()
		claims["iat"], claims["exp"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-30*time.Minute).Unix()
		expired := authntest.Mint(t, authntest.Header("k1"), claims, key)
		read := func(t *testing.T, v *Verifier, header http.Header) map[string]any {
			t.Helper()
			response, body, reached := serveWith(v, "/orders/7", header)
			if response.StatusCode != http.StatusUnauthorized || reached != nil {
				t.Fatalf("the answer is %d", response.StatusCode)
			}
			if got := response.Header.Get("Content-Type"); got != "application/problem+json" {
				t.Errorf("the content type is %q", got)
			}
			if strings.Contains(string(body), expired) || strings.Contains(string(body), "user-1") || strings.Contains(string(body), "k1") {
				t.Errorf("the body holds token, claim or key data: %s", body)
			}
			var document map[string]any
			if err := json.Unmarshal(body, &document); err != nil {
				t.Fatalf("the body is not JSON: %v", err)
			}
			if _, err := time.Parse(time.RFC3339, fmt.Sprint(document["timestamp"])); err != nil {
				t.Errorf("the timestamp %v is not RFC 3339", document["timestamp"])
			}
			delete(document, "timestamp")
			return document
		}
		declared := staticVerifier(t, func(s *Settings) { s.ProblemType = "https://api.example.com/errors/" }, key)
		missing := read(t, declared, http.Header{})
		bad := read(t, declared, http.Header{"Authorization": {"Bearer " + expired}})
		want := map[string]any{"type": "https://api.example.com/errors/unauthorized", "title": "Unauthorized",
			"status": float64(401), "detail": "The request is not authenticated.", "code": "SVC-AUT-001", "instance": "/orders/7"}
		for name, document := range map[string]map[string]any{"no token": missing, "an expired token": bad} {
			if !maps.Equal(document, want) {
				t.Errorf("the body for %s is %v, want %v", name, document, want)
			}
		}
		// A base with no trailing slash is joined with one.
		noSlash := read(t, staticVerifier(t, func(s *Settings) { s.ProblemType = "https://api.example.com/errors" }, key), http.Header{})
		if noSlash["type"] != "https://api.example.com/errors/unauthorized" {
			t.Errorf("with a base of no trailing slash the type is %v", noSlash["type"])
		}
		blank := read(t, staticVerifier(t, nil, key), http.Header{})
		if blank["type"] != "about:blank" || blank["code"] != "SVC-AUT-001" {
			t.Errorf("with no type base the body is %v", blank)
		}
		set, err := ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		for name, s := range map[string]Settings{
			"no code prefix":      {ProblemCode: ""},
			"a lower-case prefix": {ProblemCode: "svc"},
			"a relative type":     {ProblemCode: "SVC", ProblemType: "/errors/"},
		} {
			s.Issuer, s.Audience, s.Keys = testIssuer, testAudience, set
			if _, err := New(s); !errors.Is(err, ErrSettings) {
				t.Errorf("%s gave %v, want refused settings", name, err)
			}
		}
	})
}

func TestAuthenticate(t *testing.T) {
	t.Run("ST-SUP-RP13-LC20-T01 Authenticate gives the same Identity as the middleware", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		good := authntest.Mint(t, authntest.Header("k1"), goodClaims(), key)
		bad := authntest.Mint(t, authntest.Header("k1"), goodClaims(), authntest.NewKey(t, "k1"))
		v := staticVerifier(t, nil, key)
		opted := staticVerifier(t, func(s *Settings) { s.Header, s.BareToken = "X-Forwarded-Access-Token", true }, key)

		_, _, viaMiddleware := serveWith(v, "/orders", http.Header{"Authorization": {"Bearer " + good}})
		ctx, err := v.Authenticate(context.Background(), "Bearer "+good)
		if err != nil || viaMiddleware == nil {
			t.Fatalf("Authenticate gave %v, the middleware reached %v", err, viaMiddleware)
		}
		id, ok := FromContext(ctx)
		if !ok || id.Principal() != viaMiddleware.Principal() || !slices.Equal(id.Roles(), viaMiddleware.Roles()) ||
			!sameTenant(id, *viaMiddleware) || !id.ExpiresAt().Equal(viaMiddleware.ExpiresAt()) {
			t.Errorf("Authenticate gave %+v, the middleware %+v", id, *viaMiddleware)
		}
		if ctx, err := opted.Authenticate(context.Background(), good); err != nil {
			t.Errorf("a bare credential with the opt-in was refused: %v", err)
		} else if id, _ := FromContext(ctx); id.UserID() != "user-1" {
			t.Errorf("a bare credential with the opt-in gave %+v", id)
		}
		for _, c := range []struct {
			name       string
			v          *Verifier
			credential string
			header     http.Header
			want       error
		}{
			{"a bare credential, no opt-in", v, good, http.Header{"Authorization": {good}}, errCredential},
			{"a bad token", v, "Bearer " + bad, http.Header{"Authorization": {"Bearer " + bad}}, errSignature},
			{"a Basic credential", v, "Basic dXNlcjpwYXNz", http.Header{"Authorization": {"Basic dXNlcjpwYXNz"}}, errCredential},
		} {
			t.Run(c.name, func(t *testing.T) {
				ctx, err := c.v.Authenticate(context.Background(), c.credential)
				if ctx != nil || !errors.Is(err, c.want) || !errors.Is(err, ErrDenied) {
					t.Errorf("Authenticate gave %v, %v, want %q", ctx, err, c.want)
				}
				if response, _, reached := serveWith(c.v, "/orders", c.header); response.StatusCode != http.StatusUnauthorized || reached != nil {
					t.Errorf("the middleware gave %d for the same credential", response.StatusCode)
				}
			})
		}
	})
}

func TestProblemType(t *testing.T) {
	t.Run("ST-SUP-RC32-OC19-T01 The problem type is the code under the problem base, the status name with no code, and about:blank with no base", func(t *testing.T) {
		const base = "https://errors.example.test/orders/"
		for _, c := range []struct {
			base   string
			status int
			code   string
			want   string
		}{
			{base, http.StatusForbidden, "tenant.not_provisioned", base + "tenant-not-provisioned"},
			{base, http.StatusNotFound, "denied", base + "denied"},
			{base, http.StatusInternalServerError, "internal", base + "internal"},
			{base, http.StatusServiceUnavailable, "unavailable", base + "service-unavailable"},
			{base, http.StatusServiceUnavailable, "undecided", base + "service-unavailable"},
			{base, http.StatusServiceUnavailable, "", base + "service-unavailable"},
			{base, http.StatusConflict, "Appointment.Not_Booked", base + "appointment-not-booked"},
			{base, http.StatusBadRequest, "", base + "bad-request"},
			{base, http.StatusUnauthorized, "", base + "unauthorized"},
			{base, http.StatusNotFound, "", base + "not-found"},
			{base, http.StatusMethodNotAllowed, "", base + "method-not-allowed"},
			{base, http.StatusPreconditionFailed, "", base + "precondition-failed"},
			{base, http.StatusUnprocessableEntity, "", base + "unprocessable-content"},
			{base, http.StatusTeapot, "", base + "status-418"},
			{"", http.StatusForbidden, "tenant.not_provisioned", "about:blank"},
			{"", http.StatusNotFound, "", "about:blank"},
		} {
			if got := ProblemTypeOf(c.base, c.status, c.code); got != c.want {
				t.Errorf("ProblemTypeOf(%q, %d, %q) = %q, want %q", c.base, c.status, c.code, got, c.want)
			}
		}
	})
}

func TestMiddlewareKeyID(t *testing.T) {
	t.Run("ST-SUP-RP13-LC19-T03 The 401 of a kid that is not the declared key ID names that cause", func(t *testing.T) {
		key := authntest.NewKey(t, "k1")
		other := authntest.NewKey(t, "k1")
		file := filepath.Join(t.TempDir(), "key.pem")
		if err := os.WriteFile(file, key.PublicPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		set, err := NewKeySet(context.Background(), KeySource{PEMFile: file, KeyID: "declared-k7"})
		if err != nil {
			t.Fatal(err)
		}
		v, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set})
		if err != nil {
			t.Fatal(err)
		}
		claims := goodClaims()
		expired := goodClaims()
		expired["iat"], expired["exp"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-30*time.Minute).Unix()
		const named = `Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"`
		const plain = `Bearer error="invalid_token"`
		for _, c := range []struct {
			name, token, challenge, detail string
		}{
			{"another kid", authntest.Mint(t, authntest.Header("sent-k9"), claims, key), named,
				"The key ID (kid) of the token is not the key ID that the service declares."},
			{"no kid", authntest.Mint(t, map[string]any{"alg": "RS256", "typ": "JWT"}, claims, key), named,
				"The key ID (kid) of the token is not the key ID that the service declares."},
			// Another refusal keeps the one fixed answer: a token of another key and an expired token.
			{"another key", authntest.Mint(t, authntest.Header("sent-k9"), claims, other), plain, "The request is not authenticated."},
			{"an expired token", authntest.Mint(t, authntest.Header("declared-k7"), expired, key), plain, "The request is not authenticated."},
		} {
			response, body, reached := serveWith(v, "/orders/7", http.Header{"Authorization": {"Bearer " + c.token}})
			if response.StatusCode != http.StatusUnauthorized || reached != nil {
				t.Fatalf("%s: the answer is %d", c.name, response.StatusCode)
			}
			if got := response.Header.Get("WWW-Authenticate"); got != c.challenge {
				t.Errorf("%s: the challenge is %q, want %q", c.name, got, c.challenge)
			}
			var document map[string]any
			if err := json.Unmarshal(body, &document); err != nil {
				t.Fatalf("%s: the body is not JSON: %v", c.name, err)
			}
			if document["detail"] != c.detail || document["code"] != "SVC-AUT-001" || document["status"] != float64(401) {
				t.Errorf("%s: the body is %s, want the detail %q", c.name, body, c.detail)
			}
			text := string(body) + strings.Join(response.Header.Values("WWW-Authenticate"), " ")
			if strings.Contains(text, "declared-k7") || strings.Contains(text, "sent-k9") || strings.Contains(text, c.token) {
				t.Errorf("%s: the answer holds a key ID or the token: %s", c.name, text)
			}
		}
		expectAccepted(t, v, authntest.Mint(t, authntest.Header("declared-k7"), claims, key))
	})
}

// refusedLines takes the lines that log/slog writes in the format of the runtime while the test runs. The function
// that it gives returns the lines since its last call.
func refusedLines(t *testing.T) func() []string {
	t.Helper()
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(otel.NewSlogHandler(&logs)))
	t.Cleanup(func() { slog.SetDefault(previous) })
	return func() []string {
		defer logs.Reset()
		return slices.DeleteFunc(strings.Split(logs.String(), "\n"), func(l string) bool { return l == "" })
	}
}

func TestMiddlewareRefusalLog(t *testing.T) {
	type line struct {
		Severity   string         `json:"severity"`
		Event      string         `json:"event.name"`
		Message    string         `json:"message"`
		Attributes map[string]any `json:"attributes"`
	}
	read := func(t *testing.T, text string) line {
		t.Helper()
		var l line
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			t.Fatalf("the line %q is not JSON: %v", text, err)
		}
		return l
	}
	key := authntest.NewKey(t, "kid-s3cr3t-4711")
	set, err := ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier := func(t *testing.T, now func() time.Time) *Verifier {
		t.Helper()
		v, err := newVerifier(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: set}, now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	claims := func(change func(map[string]any)) map[string]any {
		c := authntest.Claims(testIssuer, testAudience, "subject-s3cr3t-4711", time.Now())
		if change != nil {
			change(c)
		}
		return c
	}
	header := func(member string, value any) map[string]any {
		h := authntest.Header(key.ID)
		if member != "" {
			h[member] = value
		}
		return h
	}
	send := func(v *Verifier, credential string) (*http.Response, []byte, *Identity) {
		return serveWith(v, "/path-s3cr3t-4711", http.Header{"Authorization": {credential}})
	}

	t.Run("ST-SUP-RP13-LC24-T01 The line of a refused token names the fixed reason and holds no value of the request", func(t *testing.T) {
		lines := refusedLines(t)
		v := verifier(t, time.Now)
		var answer string
		for _, c := range []struct {
			name, token, reason string
		}{
			{"a header typ of another kind", authntest.Mint(t, header("typ", "typ-s3cr3t-4711"), claims(nil), key), "type"},
			{"another algorithm", authntest.Mint(t, header("alg", "HS256"), claims(nil), key.PublicPEM()), "algorithm"},
			{"a jku header", authntest.Mint(t, header("jku", "https://jku-s3cr3t-4711.test"), claims(nil), key), "header member"},
			{"an unknown key ID", authntest.Mint(t, header("kid", "other-s3cr3t-4711"), claims(nil), key), "unknown key"},
			{"another key", authntest.Mint(t, header("", nil), claims(nil), authntest.NewKey(t, key.ID)), "signature"},
			{"an ID token", authntest.Mint(t, header("", nil), claims(func(c map[string]any) { c["nonce"] = "nonce-s3cr3t-4711" }), key), "id token"},
			{"another issuer", authntest.Mint(t, header("", nil), claims(func(c map[string]any) { c["iss"] = "https://iss-s3cr3t-4711.test" }), key), "issuer"},
			{"another audience", authntest.Mint(t, header("", nil), claims(func(c map[string]any) { c["aud"] = "aud-s3cr3t-4711" }), key), "audience"},
			{"an expired token", authntest.Mint(t, header("", nil), claims(func(c map[string]any) {
				c["iat"], c["exp"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-time.Minute).Unix()
			}), key), "expiry"},
			{"no token", "s3cr3t-4711", "format"},
		} {
			t.Run(c.name, func(t *testing.T) {
				response, body, reached := send(v, "Bearer "+c.token)
				if response.StatusCode != http.StatusUnauthorized || reached != nil {
					t.Fatalf("the answer is %d, want 401", response.StatusCode)
				}
				got := lines()
				if len(got) != 1 {
					t.Fatalf("the refusal wrote the lines %q, want one", got)
				}
				if strings.Contains(got[0], "s3cr3t") || strings.Contains(got[0], c.token) {
					t.Errorf("the line %q holds a value of the request", got[0])
				}
				l := read(t, got[0])
				want := map[string]any{"stego.reason": c.reason, "stego.held_back": float64(0)}
				if l.Event != "authn.token.refused" || l.Severity != "WARN" || l.Message != "authn: a token was refused" || !maps.Equal(l.Attributes, want) {
					t.Errorf("the line is %+v, want the event authn.token.refused, WARN and the attributes %v", l, want)
				}
				// The answer tells the caller nothing of the reason: each refusal has the same one.
				var document map[string]any
				if err := json.Unmarshal(body, &document); err != nil {
					t.Fatal(err)
				}
				delete(document, "timestamp")
				text := fmt.Sprint(response.Header, document)
				if answer == "" {
					answer = text
				}
				if text != answer || response.Header.Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
					t.Errorf("the answer is %s, want the one fixed answer %s", text, answer)
				}
			})
		}
		// A good token, a request with no credential and one with a malformed credential write no line.
		for _, credential := range []string{"Bearer " + authntest.Mint(t, header("", nil), claims(nil), key), "Basic dXNlcjpwYXNz", "Bearer a b"} {
			send(v, credential)
		}
		if response, _, _ := serveWith(v, "/orders", http.Header{}); response.StatusCode != http.StatusUnauthorized {
			t.Errorf("no header gave %d, want 401", response.StatusCode)
		}
		if got := lines(); len(got) != 0 {
			t.Errorf("requests with no refused token wrote the lines %q, want none", got)
		}
	})

	t.Run("ST-SUP-RP13-LC24-T02 A flood of refused tokens writes one line for each reason in each window, and keeps no value of a token", func(t *testing.T) {
		lines := refusedLines(t)
		c := newClock()
		v := verifier(t, c.now)
		// Each token differs, and callers send them at the same time.
		var group sync.WaitGroup
		for worker := range 4 {
			group.Go(func() {
				for i := range 100 {
					send(v, fmt.Sprintf("Bearer flood-%d-%d", worker, i))
				}
			})
		}
		group.Wait()
		if got := lines(); len(got) != 1 {
			t.Fatalf("400 refusals of one reason wrote %d lines, want 1", len(got))
		}
		if n := len(v.refused.reasons); n != 1 {
			t.Errorf("400 different tokens left %d entries, want one for the one reason", n)
		}
		// Another reason has its own line.
		send(v, "Bearer "+authntest.Mint(t, header("typ", "JOSE"), claims(nil), key))
		if got := lines(); len(got) != 1 || read(t, got[0]).Attributes["stego.reason"] != "type" {
			t.Fatalf("a refusal of another reason wrote %q, want one line with the reason type", got)
		}
		// The next line of a reason comes after the window, with the count of the refusals that wrote none.
		c.add(RefusedLogEvery - time.Nanosecond)
		send(v, "Bearer flood")
		if got := lines(); len(got) != 0 {
			t.Fatalf("a refusal in the window wrote %q, want no line", got)
		}
		c.add(time.Nanosecond)
		send(v, "Bearer flood")
		send(v, "Bearer flood")
		got := lines()
		if len(got) != 1 || read(t, got[0]).Attributes["stego.held_back"] != float64(400) {
			t.Fatalf("after the window the refusals wrote %q, want one line with stego.held_back 400", got)
		}
	})
}

func TestAuthenticateRefusalLog(t *testing.T) {
	type line struct {
		Severity   string         `json:"severity"`
		Event      string         `json:"event.name"`
		Message    string         `json:"message"`
		Attributes map[string]any `json:"attributes"`
	}
	read := func(t *testing.T, text string) line {
		t.Helper()
		var l line
		if err := json.Unmarshal([]byte(text), &l); err != nil {
			t.Fatalf("the line %q is not JSON: %v", text, err)
		}
		return l
	}
	// The marked text stands in each value that a caller chooses.
	const marked = "s3cr3t-4711"
	key := authntest.NewKey(t, "kid-"+marked)
	set, err := ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier := func(t *testing.T, now func() time.Time) *Verifier {
		t.Helper()
		v, err := newVerifier(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC",
			RoleClaim: "roles", TenantClaim: "tenant", Keys: set}, now)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	mint := func(change func(header, claims map[string]any)) string {
		header, claims := authntest.Header(key.ID), authntest.Claims(testIssuer, testAudience, "subject-"+marked, time.Now())
		claims["tenant"] = "tenant-" + marked
		if change != nil {
			change(header, claims)
		}
		return authntest.Mint(t, header, claims, key)
	}
	header := func(member string, value any) string {
		return mint(func(h, _ map[string]any) { h[member] = value })
	}
	claim := func(name string, value any) string {
		return mint(func(_, c map[string]any) { c[name] = value })
	}
	raw := func(payload string) string { return authntest.Mint(t, authntest.Header(key.ID), []byte(payload), key) }

	t.Run("ST-SUP-RP13-LC24-T03 The line of a token that Authenticate refused names each fixed reason and holds no value of the call", func(t *testing.T) {
		lines := refusedLines(t)
		pem := filepath.Join(t.TempDir(), "key.pem")
		if err := os.WriteFile(pem, key.PublicPEM(), 0o600); err != nil {
			t.Fatal(err)
		}
		pemKeys, err := NewKeySet(context.Background(), KeySource{PEMFile: pem, KeyID: "declared-" + marked})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pemKeys.Stop)
		declared, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: pemKeys})
		if err != nil {
			t.Fatal(err)
		}
		stoppedKeys, err := ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		stopped, err := New(Settings{Issuer: testIssuer, Audience: testAudience, ProblemCode: "SVC", Keys: stoppedKeys})
		if err != nil {
			t.Fatal(err)
		}
		stopped.Stop()
		ended, cancel := context.WithCancel(context.Background())
		cancel()
		good := mint(nil)
		parts := strings.Split(good, ".")
		v := verifier(t, time.Now)
		for _, c := range []struct {
			reason refusal
			token  string
			// v and ctx, when given, replace the verifier and the context of the call.
			v   *Verifier
			ctx context.Context
		}{
			{reason: errFormat, token: marked},
			{reason: errEncoding, token: parts[0] + "." + parts[1] + ".A"},
			{reason: errJSON, token: raw(marked)},
			{reason: errDuplicate, token: raw(`{"sub":"` + marked + `","sub":"admin"}`)},
			{reason: errDepth, token: raw(`{"` + marked + `":` + strings.Repeat("[", MaxDepth) + strings.Repeat("]", MaxDepth) + `}`)},
			{reason: errUnicode, token: raw(`{"sub":"` + marked + `\ud800"}`)},
			{reason: errAlgorithm, token: authntest.Mint(t, authntest.HeaderOf("HS256", key.ID), map[string]any{"sub": marked}, key.PublicPEM())},
			{reason: errType, token: header("typ", "typ-"+marked)},
			{reason: errHeader, token: header("jku", "https://jku-"+marked+".test")},
			{reason: errKeyID, token: header("kid", []string{marked})},
			{reason: errDeclaredKeyID, token: good, v: declared},
			{reason: errUnknownKey, token: header("kid", "other-"+marked)},
			{reason: errSignature, token: authntest.Mint(t, authntest.Header(key.ID), map[string]any{"sub": marked}, authntest.NewKey(t, key.ID))},
			{reason: errIDToken, token: claim("nonce", "nonce-"+marked)},
			{reason: errIssuer, token: claim("iss", "https://iss-"+marked+".test")},
			{reason: errAudience, token: claim("aud", "aud-"+marked)},
			{reason: errSubject, token: claim("sub", []string{marked})},
			{reason: errIssuedAt, token: claim("iat", time.Now().Add(time.Hour).Unix())},
			{reason: errExpiry, token: mint(func(_, c map[string]any) {
				c["iat"], c["exp"] = time.Now().Add(-time.Hour).Unix(), time.Now().Add(-time.Minute).Unix()
			})},
			{reason: errNotBefore, token: claim("nbf", time.Now().Add(time.Hour).Unix())},
			{reason: errRoles, token: claim("roles", "role-"+marked)},
			{reason: errTenant, token: claim("tenant", []string{"tenant-" + marked})},
			{reason: errProfile, token: claim("email", []string{marked + "@authn.test"})},
			{reason: errAuthTime, token: claim("auth_time", time.Now().Add(time.Hour).Unix())},
			{reason: errStopped, token: good, v: stopped},
			{reason: errContext, token: good, ctx: ended},
		} {
			t.Run(string(c.reason), func(t *testing.T) {
				if c.v == nil {
					c.v = v
				}
				if c.ctx == nil {
					c.ctx = context.Background()
				}
				// The error is the refusal of Verify, as before the line.
				if ctx, err := c.v.Authenticate(c.ctx, "Bearer "+c.token); ctx != nil || err != c.reason {
					t.Fatalf("Authenticate gave %v, %v, want the refusal %q", ctx, err, c.reason)
				}
				got := lines()
				if len(got) != 1 {
					t.Fatalf("the refusal wrote the lines %q, want one", got)
				}
				if strings.Contains(got[0], marked) || strings.Contains(got[0], c.token) {
					t.Errorf("the line %q holds a value of the call", got[0])
				}
				l := read(t, got[0])
				want := map[string]any{"stego.reason": string(c.reason), "stego.held_back": float64(0)}
				if l.Event != "authn.token.refused" || l.Severity != "WARN" || l.Message != "authn: a token was refused" || !maps.Equal(l.Attributes, want) {
					t.Errorf("the line is %+v, want the event authn.token.refused, WARN and the attributes %v", l, want)
				}
			})
		}
		// A good token, another scheme and a malformed credential write no line, as over HTTP.
		for _, credential := range []string{"Bearer " + good, "Basic dXNlcjpwYXNz", "Bearer a b", ""} {
			_, _ = v.Authenticate(context.Background(), credential)
		}
		if got := lines(); len(got) != 0 {
			t.Errorf("calls with no refused token wrote the lines %q, want none", got)
		}
	})

	t.Run("ST-SUP-RP13-LC24-T04 A flood over Authenticate and the middleware writes one line for each reason in each window", func(t *testing.T) {
		lines := refusedLines(t)
		c := newClock()
		v := verifier(t, c.now)
		var group sync.WaitGroup
		for worker := range 4 {
			group.Go(func() {
				for i := range 100 {
					credential := fmt.Sprintf("Bearer flood-%d-%d", worker, i)
					if worker%2 == 0 {
						_, _ = v.Authenticate(context.Background(), credential)
					} else {
						serveWith(v, "/orders", http.Header{"Authorization": {credential}})
					}
				}
			})
		}
		group.Wait()
		if got := lines(); len(got) != 1 {
			t.Fatalf("400 refusals of one reason over both paths wrote %d lines, want 1", len(got))
		}
		if n := len(v.refused.reasons); n != 1 {
			t.Errorf("400 different tokens left %d entries, want one for the one reason", n)
		}
		c.add(RefusedLogEvery - time.Nanosecond)
		_, _ = v.Authenticate(context.Background(), "Bearer flood")
		if got := lines(); len(got) != 0 {
			t.Fatalf("a refusal in the window wrote %q, want no line", got)
		}
		c.add(time.Nanosecond)
		_, _ = v.Authenticate(context.Background(), "Bearer flood")
		got := lines()
		if len(got) != 1 || read(t, got[0]).Attributes["stego.held_back"] != float64(400) {
			t.Fatalf("after the window the refusal wrote %q, want one line with stego.held_back 400", got)
		}
	})
}
