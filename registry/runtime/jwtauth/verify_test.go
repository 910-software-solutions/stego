package jwtauth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func keyForTest(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func validClaims() jwt.MapClaims {
	return jwt.MapClaims{
		"iss": "https://issuer.example", "aud": "example-api", "sub": "alice",
		"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Hour).Unix(),
		"role": "admin", "attributes": map[string]string{"team": "engineering"},
	}
}

func signed(t *testing.T, claims jwt.MapClaims, method jwt.SigningMethod, key any, header map[string]any) string {
	t.Helper()
	token := jwt.NewWithClaims(method, claims)
	for name, value := range header {
		token.Header[name] = value
	}
	raw, err := token.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func verifierForTest(t *testing.T, key *rsa.PrivateKey) *Verifier {
	t.Helper()
	verifier, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func TestAuthenticationRequests(t *testing.T) {
	key, otherKey := keyForTest(t), keyForTest(t)
	verifier := verifierForTest(t, key)
	const (
		checks    = "ST-SUP-RC11-OC01-T01 The emitted verifier gives no claim before every check passes"
		algorithm = "ST-SUP-RC11-OC02-T01 The emitted verifier accepts RS256 only and refuses unsupported headers"
		kinds     = "ST-SUP-RC11-OC33-T01 The emitted verifier accepts only an access token"
		denial    = "ST-SUP-RC11-OC07-T01 A denial from the emitted middleware hides the token and sets no-store and WWW-Authenticate"
	)
	tests := []struct {
		record string
		name   string
		change func(jwt.MapClaims)
		method jwt.SigningMethod
		key    any
		header map[string]any
		want   int
	}{
		{record: checks, name: "valid", want: http.StatusNoContent},
		{record: checks, name: "wrong signature", key: otherKey},
		{record: algorithm, name: "none", method: jwt.SigningMethodNone, key: jwt.UnsafeAllowNoneSignatureType},
		{record: algorithm, name: "symmetric key confusion", method: jwt.SigningMethodHS256, key: []byte("public key bytes are not a shared secret")},
		{record: algorithm, name: "unconfigured algorithm", method: jwt.SigningMethodRS384},
		{record: checks, name: "expired", change: func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Second).Unix() }},
		{record: checks, name: "missing expiry", change: func(c jwt.MapClaims) { delete(c, "exp") }},
		{record: checks, name: "missing issue time", change: func(c jwt.MapClaims) { delete(c, "iat") }},
		{record: checks, name: "future issue time", change: func(c jwt.MapClaims) { c["iat"] = time.Now().Add(time.Minute).Unix() }},
		{record: checks, name: "not active", change: func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(time.Minute).Unix() }},
		{record: checks, name: "wrong issuer", change: func(c jwt.MapClaims) { c["iss"] = "https://other.example" }},
		{record: checks, name: "missing issuer", change: func(c jwt.MapClaims) { delete(c, "iss") }},
		{record: checks, name: "wrong audience", change: func(c jwt.MapClaims) { c["aud"] = "other-api" }},
		{record: checks, name: "missing audience", change: func(c jwt.MapClaims) { delete(c, "aud") }},
		{record: checks, name: "missing subject", change: func(c jwt.MapClaims) { delete(c, "sub") }},
		{record: checks, name: "empty subject", change: func(c jwt.MapClaims) { c["sub"] = " " }},
		{record: algorithm, name: "wrong token type", header: map[string]any{"typ": "unexpected"}},
		{record: algorithm, name: "untrusted key URL", header: map[string]any{"jku": "https://attacker.example/keys"}},
		{record: algorithm, name: "embedded key", header: map[string]any{"jwk": map[string]string{"kty": "RSA"}}},
		{record: algorithm, name: "unknown critical header", header: map[string]any{"crit": []string{"unknown"}}},
		{record: kinds, name: "nonce of an ID token", change: func(c jwt.MapClaims) { c["nonce"] = "n-1" }},
		{record: kinds, name: "at_hash of an ID token", change: func(c jwt.MapClaims) { c["at_hash"] = "aGFzaA" }},
		{record: kinds, name: "c_hash of an ID token", change: func(c jwt.MapClaims) { c["c_hash"] = "aGFzaA" }},
		{record: kinds, name: "events of a logout token", change: func(c jwt.MapClaims) { c["events"] = map[string]any{} }},
		{record: kinds, name: "payload typ ID", change: func(c jwt.MapClaims) { c["typ"] = "ID" }},
		{record: kinds, name: "payload typ Refresh", change: func(c jwt.MapClaims) { c["typ"] = "Refresh" }},
		{record: kinds, name: "payload typ Logout", change: func(c jwt.MapClaims) { c["typ"] = "Logout" }},
		{record: kinds, name: "payload typ not text", change: func(c jwt.MapClaims) { c["typ"] = 7 }},
		{record: kinds, name: "payload typ null", change: func(c jwt.MapClaims) { c["typ"] = nil }},
		{record: kinds, name: "payload typ Offline", change: func(c jwt.MapClaims) { c["typ"] = "Offline" }},
		{record: kinds, name: "payload typ of another case", change: func(c jwt.MapClaims) { c["typ"] = "bearer" }},
		{record: kinds, name: "payload typ in a list", change: func(c jwt.MapClaims) { c["typ"] = []string{"Bearer"} }},
		{record: kinds, name: "payload typ Bearer", change: func(c jwt.MapClaims) { c["typ"] = "Bearer" }, want: http.StatusNoContent},
	}
	for _, group := range []string{checks, algorithm, kinds, denial} {
		t.Run(group, func(t *testing.T) {
			for _, test := range tests {
				if test.record != group && (group != denial || test.want != 0) {
					continue
				}
				t.Run(test.name, func(t *testing.T) {
					claims := validClaims()
					if test.change != nil {
						test.change(claims)
					}
					method := test.method
					if method == nil {
						method = jwt.SigningMethodRS256
					}
					signingKey := test.key
					if signingKey == nil {
						signingKey = key
					}
					raw := signed(t, claims, method, signingKey, test.header)
					called := false
					handler := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						called = true
						id := IdentityFromContext(r.Context())
						if id.Issuer != "https://issuer.example" || id.UserID != "alice" || id.Role != "admin" || id.Attributes["team"] != "engineering" {
							t.Errorf("wrong identity: %+v", id)
						}
						w.WriteHeader(http.StatusNoContent)
					}))
					request := httptest.NewRequest(http.MethodGet, "/widgets", nil)
					request.Header.Set("Authorization", "Bearer "+raw)
					response := httptest.NewRecorder()
					handler.ServeHTTP(response, request)
					want := test.want
					if want == 0 {
						want = http.StatusUnauthorized
					}
					if response.Code != want || called != (want == http.StatusNoContent) {
						t.Fatalf("status %d, called %v; want %d", response.Code, called, want)
					}
					if want == http.StatusUnauthorized {
						if response.Header().Get("WWW-Authenticate") == "" || response.Header().Get("Cache-Control") != "no-store" {
							t.Fatal("missing authentication response headers")
						}
						if strings.Contains(response.Body.String(), raw) {
							t.Fatal("response exposes the token")
						}
						id, err := verifier.Verify(raw)
						if err == nil || id.Issuer != "" || id.UserID != "" || id.Role != "" || id.Attributes != nil {
							t.Fatal("unverified claims escaped the verifier")
						}
					}
				})
			}
		})
	}
}

func signRaw(t *testing.T, key *rsa.PrivateKey, header, payload []byte) string {
	t.Helper()
	input := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(payload)
	hash := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestAmbiguousAndMalformedTokens(t *testing.T) {
	key := keyForTest(t)
	verifier := verifierForTest(t, key)
	payload, err := json.Marshal(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	validHeader := []byte(`{"alg":"RS256","typ":"JWT"}`)
	t.Run("ST-SUP-RC11-OC05-T01 The emitted verifier refuses oversize and ambiguous tokens", func(t *testing.T) {
		for _, raw := range []string{
			"", "not-a-token", "x.y.z", strings.Repeat("x", maxTokenBytes+1),
			signRaw(t, key, validHeader, []byte(`{"sub":"attacker",`+string(payload[1:]))),
			signRaw(t, key, []byte(`{"alg":"RS256","alg":"RS256","typ":"JWT"}`), payload),
			signRaw(t, key, validHeader, []byte("[]")),
			signRaw(t, key, validHeader, []byte(`{"nested":`+strings.Repeat("[", 34)+"0"+strings.Repeat("]", 34)+"}")),
		} {
			if _, err := verifier.Verify(raw); err == nil {
				t.Fatal("accepted an ambiguous or malformed token")
			}
		}
	})
	t.Run("ST-SUP-RC11-OC06-T01 The emitted middleware refuses a header without exactly one Bearer credential", func(t *testing.T) {
		valid := signed(t, validClaims(), jwt.SigningMethodRS256, key, nil)
		for _, values := range [][]string{nil, {valid}, {"Basic " + valid}, {"Bearer " + valid, "Bearer " + valid}} {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			for _, value := range values {
				request.Header.Add("Authorization", value)
			}
			response := httptest.NewRecorder()
			verifier.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("invalid header reached the handler") })).ServeHTTP(response, request)
			if response.Code != http.StatusUnauthorized {
				t.Fatalf("invalid header status = %d", response.Code)
			}
		}
	})
}

func TestConfigurationAndKeyValidation(t *testing.T) {
	key := keyForTest(t)
	t.Run("ST-SUP-RC11-OC03-T01 The emitted verifier refuses an RSA key with a weak modulus or exponent", func(t *testing.T) {
		for _, config := range []Config{
			{Issuer: "https://issuer.example", Audience: "api", PublicKey: &rsa.PublicKey{N: big.NewInt(3), E: 65537}},
			{Issuer: "https://issuer.example", Audience: "api", PublicKey: &rsa.PublicKey{N: key.N, E: 3}},
		} {
			if _, err := NewVerifier(config); err == nil {
				t.Fatal("accepted invalid authentication configuration")
			}
		}
	})
	path := filepath.Join(t.TempDir(), "public.pem")
	data, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: data}), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", path)
	t.Setenv("STEGO_AUTH_ISSUER", "https://issuer.example")
	t.Setenv("STEGO_AUTH_AUDIENCE", "example-api")
	if _, err := NewAuthMiddleware(Declaration{}); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC11-OC04-T01 The emitted verifier refuses a plaintext issuer or an absent audience", func(t *testing.T) {
		for _, config := range []Config{
			{},
			{Issuer: "http://issuer.example", Audience: "api", PublicKey: &key.PublicKey},
			{Issuer: "https://issuer.example", PublicKey: &key.PublicKey},
		} {
			if _, err := NewVerifier(config); err == nil {
				t.Fatal("accepted invalid authentication configuration")
			}
		}
		t.Setenv("STEGO_AUTH_AUDIENCE", "")
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Fatal("startup accepted a missing audience")
		}
	})
	t.Run("Startup refuses a malformed or oversize key file", func(t *testing.T) {
		t.Setenv("STEGO_AUTH_AUDIENCE", "example-api")
		if err := os.WriteFile(path, []byte("invalid key"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Fatal("startup accepted a malformed key")
		}
		if err := os.WriteFile(path, []byte(strings.Repeat("x", maxKeyFileBytes+1)), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Fatal("startup accepted an oversized key file")
		}
	})
}

func TestConcurrentVerification(t *testing.T) {
	t.Run("ST-SUP-RC11-OC30-T01 The emitted verifier gives the same identity to concurrent callers", func(t *testing.T) {
		key := keyForTest(t)
		verifier := verifierForTest(t, key)
		raw := signed(t, validClaims(), jwt.SigningMethodRS256, key, nil)
		var workers sync.WaitGroup
		for range 16 {
			workers.Go(func() {
				for range 20 {
					id, err := verifier.Verify(raw)
					if err != nil || id.UserID != "alice" {
						t.Errorf("concurrent verification failed: %v", err)
					}
				}
			})
		}
		workers.Wait()
	})
}

func BenchmarkVerify(b *testing.B) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		b.Fatal(err)
	}
	verifier, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey})
	if err != nil {
		b.Fatal(err)
	}
	raw, err := jwt.NewWithClaims(jwt.SigningMethodRS256, validClaims()).SignedString(key)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := verifier.Verify(raw); err != nil {
			b.Fatal(err)
		}
	}
}

func TestVerifiedProfileAndConfiguredRoles(t *testing.T) {
	key := keyForTest(t)
	config := Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey, RolesClaim: "realm_access.roles"}
	verifier, err := NewVerifier(config)
	if err != nil {
		t.Fatal(err)
	}
	claims := validClaims()
	claims["preferred_username"] = "alice-name"
	claims["email"] = "alice@example.test"
	claims["given_name"] = "Alice"
	claims["family_name"] = "Example"
	claims["roles"] = []string{"unselected-role"}
	claims["realm_access"] = map[string]any{"roles": []string{"creator", "viewer"}}
	raw := signed(t, claims, jwt.SigningMethodRS256, key, nil)
	ctx, err := verifier.Authenticate(context.Background(), raw)
	if err != nil {
		t.Fatal(err)
	}
	id := IdentityFromContext(ctx)
	t.Run("The verified expiry is kept", func(t *testing.T) {
		if id.ExpiresAt.Unix() != claims["exp"].(int64) {
			t.Fatal("verified expiry was lost")
		}
	})
	t.Run("ST-SUP-RC11-OC10-T01 The emitted identity holds the verified subject, the same over HTTP and the shared context", func(t *testing.T) {
		if id.UserID != "alice" || id.Username != "alice-name" || id.Email != "alice@example.test" || id.GivenName != "Alice" || id.FamilyName != "Example" || !slices.Equal(id.Roles, []string{"creator", "viewer"}) {
			t.Fatalf("verified profile: %+v", id)
		}
		httpIdentity := Identity{}
		handler := verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			httpIdentity = IdentityFromContext(r.Context())
			w.WriteHeader(http.StatusNoContent)
		}))
		request := httptest.NewRequest("GET", "/records", nil)
		request.Header.Set("Authorization", "Bearer "+raw)
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent || !reflect.DeepEqual(id, httpIdentity) {
			t.Fatal("HTTP and shared authentication returned different identities")
		}
	})
	t.Run("ST-SUP-RC11-OC08-T01 The emitted verifier reads roles from the configured claim only", func(t *testing.T) {
		if id.UserID != "alice" || id.Username != "alice-name" || id.Email != "alice@example.test" || id.GivenName != "Alice" || id.FamilyName != "Example" || !slices.Equal(id.Roles, []string{"creator", "viewer"}) {
			t.Fatalf("verified profile: %+v", id)
		}
		delete(claims, "realm_access")
		raw = signed(t, claims, jwt.SigningMethodRS256, key, nil)
		id, err = verifier.Verify(raw)
		if err != nil || len(id.Roles) != 0 {
			t.Fatal("an absent configured claim used another role source")
		}
	})
	t.Run("ST-SUP-RC11-OC09-T01 The emitted verifier fails authentication on a malformed role claim", func(t *testing.T) {
		for _, value := range []any{nil, "creator", map[string]any{}, []any{nil}, []any{42}, []string{""}, []string{" creator"}, []string{strings.Repeat("r", 257)}, make([]string, 129)} {
			claims["realm_access"] = map[string]any{"roles": value}
			id, err = verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, nil))
			if err == nil || id.UserID != "" || len(id.Roles) != 0 {
				t.Fatalf("malformed roles escaped: %v", value)
			}
		}
		claims["realm_access"] = "not an object"
		if _, err := verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, nil)); err == nil {
			t.Fatal("malformed claim parent was accepted")
		}
	})
	t.Run("An invalid role claim path or a nil context is refused", func(t *testing.T) {
		for _, path := range []string{".roles", "realm_access..roles", "roles.", "roles/other", "realm_access. roles", strings.Repeat("x", 129)} {
			config.RolesClaim = path
			if _, err := NewVerifier(config); err == nil {
				t.Fatalf("invalid claim path: %q", path)
			}
		}
		if _, err := verifier.Authenticate(nil, raw); err == nil {
			t.Fatal("nil authentication context was accepted")
		}
	})
}

func TestVerifierRejectsUnpairedSurrogatesInIdentity(t *testing.T) {
	t.Run("ST-SUP-RC11-OC24-T01 The emitted verifier refuses invalid Unicode in a token payload", func(t *testing.T) {
		key := keyForTest(t)
		verifier := verifierForTest(t, key)
		claims := validClaims()
		claims["preferred_username"] = "placeholder"
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		for _, escaped := range []string{`\ud800`, `\udc00`, `\ud800\ud800`} {
			raw := signRaw(t, key, []byte(`{"alg":"RS256","typ":"JWT"}`), []byte(strings.Replace(string(payload), "placeholder", escaped, 1)))
			if id, err := verifier.Verify(raw); err == nil || id.Username != "" {
				t.Fatalf("invalid identity Unicode was accepted: %s", escaped)
			}
		}
	})
}

func TestTrustedJWKSSelection(t *testing.T) {
	key, other := keyForTest(t), keyForTest(t)
	config := Config{Issuer: "https://issuer.example", Audience: "example-api"}
	raw := signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"kid": "active"})
	entry := map[string]any{"kid": "active", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}
	encode := func(keys ...map[string]any) []byte {
		data, err := json.Marshal(map[string]any{"keys": keys})
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	t.Run("ST-SUP-RC11-OC12-T01 The emitted key set refuses an invalid or oversize key document", func(t *testing.T) {
		for _, doc := range [][]byte{encode(entry, entry), []byte(`{"keys":[],"keys":[]}`), []byte(`{"keys":null}`), []byte(strings.Repeat(" ", 65537))} {
			if _, err := VerifyWithJWKS(config, raw, doc); err == nil {
				t.Fatal("accepted invalid key document")
			}
		}
	})
	t.Run("An invalid key field, a forged signature or a sign-only key is refused", func(t *testing.T) {
		for _, field := range []string{"kty", "alg", "use", "n", "e"} {
			changed := map[string]any{}
			for k, v := range entry {
				changed[k] = v
			}
			changed[field] = "invalid"
			if _, err := VerifyWithJWKS(config, raw, encode(changed)); err == nil {
				t.Fatalf("accepted invalid %s", field)
			}
		}
		forged := signed(t, validClaims(), jwt.SigningMethodRS256, other, map[string]any{"kid": "active"})
		if _, err := VerifyWithJWKS(config, forged, encode(entry)); err == nil {
			t.Fatal("accepted forged signature")
		}
		entry["key_ops"] = []string{"sign"}
		if _, err := VerifyWithJWKS(config, raw, encode(entry)); err == nil {
			t.Fatal("accepted signing-only key")
		}
		delete(entry, "key_ops")
	})
	t.Run("ST-SUP-RC11-OC11-T01 The emitted key set selects the exact key ID and does not fall back to another key", func(t *testing.T) {
		if id, err := VerifyWithJWKS(config, raw, encode(entry)); err != nil || id.UserID != "alice" {
			t.Fatalf("valid key: %v", err)
		}
		for _, field := range []string{"kid"} {
			changed := map[string]any{}
			for k, v := range entry {
				changed[k] = v
			}
			changed[field] = "invalid"
			if _, err := VerifyWithJWKS(config, raw, encode(changed)); err == nil {
				t.Fatalf("accepted invalid %s", field)
			}
		}
		old := signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"kid": "removed"})
		if _, err := VerifyWithJWKS(config, old, encode(entry)); err == nil {
			t.Fatal("fell back to an unrelated key")
		}
		entry["kid"] = "rotated"
		entry["n"] = base64.RawURLEncoding.EncodeToString(other.N.Bytes())
		next := signed(t, validClaims(), jwt.SigningMethodRS256, other, map[string]any{"kid": "rotated"})
		if _, err := VerifyWithJWKS(config, next, encode(entry)); err != nil {
			t.Fatal(err)
		}
	})
}

func TestDeclaredTrustWins(t *testing.T) {
	t.Run("ST-SUP-RC11-OC04-T02 A trust variable set to another value than the declared issuer or audience is refused, and the declared value wins", func(t *testing.T) {
		const declared = "https://issuer.example"
		for _, name := range []string{"STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE"} {
			t.Setenv(name, "https://other.example")
			if value, err := declaredValue(name, declared); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), "other.example") {
				t.Errorf("%s set to another value gives %q, %v; want a refusal that names the variable and not its value", name, value, err)
			}
			t.Setenv(name, declared)
			if value, err := declaredValue(name, declared); err != nil || value != declared {
				t.Errorf("%s set to the declared value gives %q, %v", name, value, err)
			}
			t.Setenv(name, "")
			if value, err := declaredValue(name, declared); err != nil || value != declared {
				t.Errorf("%s not set gives %q, %v; want the declared value", name, value, err)
			}
			t.Setenv(name, "https://only.example")
			if value, err := declaredValue(name, ""); err != nil || value != "https://only.example" {
				t.Errorf("%s with no declared value gives %q, %v; want the variable", name, value, err)
			}
		}
		// The verifier takes both trust values through the rule, never through envOrDefault.
		source, err := os.ReadFile("middleware.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE"} {
			if !strings.Contains(string(source), `declaredValue("`+name+`"`) || strings.Contains(string(source), `envOrDefault("`+name+`"`) {
				t.Errorf("the emitted middleware does not take %s through declaredValue", name)
			}
		}
	})
}

func TestDeclaredKeyID(t *testing.T) {
	t.Run("ST-SUP-RC11-OC11-T02 The emitted verifier of a key file takes a token whatever its kid, and only the declared key_id when one is declared", func(t *testing.T) {
		key, otherKey := keyForTest(t), keyForTest(t)
		header := func(kid string) map[string]any {
			if kid == "" {
				return nil
			}
			return map[string]any{"kid": kid}
		}
		// With no key_id, the kid of a token is not compared: Keycloak and most issuers always send one.
		open := verifierForTest(t, key)
		for _, kid := range []string{"", "k1", "rotated-2026"} {
			if _, err := open.Verify(signed(t, validClaims(), jwt.SigningMethodRS256, key, header(kid))); err != nil {
				t.Errorf("with no key_id a token with the kid %q was refused: %v", kid, err)
			}
		}
		if _, err := open.Verify(signed(t, validClaims(), jwt.SigningMethodRS256, otherKey, header("k1"))); err == nil {
			t.Error("with no key_id a token of another key was accepted")
		}
		declared, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey, KeyID: "declared-k7"})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := declared.Verify(signed(t, validClaims(), jwt.SigningMethodRS256, key, header("declared-k7"))); err != nil {
			t.Fatalf("a token with the declared kid was refused: %v", err)
		}
		expired := validClaims()
		expired["exp"] = time.Now().Add(-time.Second).Unix()
		for _, c := range []struct {
			name, token string
			named       bool
		}{
			{"another kid", signed(t, validClaims(), jwt.SigningMethodRS256, key, header("sent-k9")), true},
			{"no kid", signed(t, validClaims(), jwt.SigningMethodRS256, key, nil), true},
			{"a kid in another case", signed(t, validClaims(), jwt.SigningMethodRS256, key, header("DECLARED-K7")), true},
			// Only a token that the key signed and that passes each other check learns the cause.
			{"another key", signed(t, validClaims(), jwt.SigningMethodRS256, otherKey, header("sent-k9")), false},
			{"an expired token", signed(t, expired, jwt.SigningMethodRS256, key, header("sent-k9")), false},
			{"alg none", signed(t, validClaims(), jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, header("declared-k7")), false},
		} {
			id, err := declared.Verify(c.token)
			if err == nil || !reflect.DeepEqual(id, Identity{}) {
				t.Errorf("%s: accepted (%+v), want a refusal", c.name, id)
				continue
			}
			if errors.Is(err, ErrKeyID) != c.named || strings.Contains(err.Error(), "k7") || strings.Contains(err.Error(), "k9") {
				t.Errorf("%s: the refusal is %q, want the key ID cause %t and no key ID", c.name, err, c.named)
			}
			request := httptest.NewRequest(http.MethodGet, "/orders/7", nil)
			request.Header.Set("Authorization", "Bearer "+c.token)
			recorder := httptest.NewRecorder()
			declared.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s reached the handler", c.name) })).ServeHTTP(recorder, request)
			var body map[string]any
			if recorder.Code != http.StatusUnauthorized || json.Unmarshal(recorder.Body.Bytes(), &body) != nil {
				t.Fatalf("%s: the answer is %d %s", c.name, recorder.Code, recorder.Body)
			}
			want := "invalid authentication token"
			if c.named {
				want = "the key ID of the token is not the declared key ID"
			}
			if body["detail"] != want || strings.Contains(recorder.Body.String(), "k7") {
				t.Errorf("%s: the 401 body is %s, want the detail %q", c.name, recorder.Body, want)
			}
			challenge := `Bearer error="invalid_token"`
			if c.named {
				challenge = `Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"`
			}
			if got := recorder.Header().Get("WWW-Authenticate"); got != challenge {
				t.Errorf("%s: the challenge is %q, want %q", c.name, got, challenge)
			}
		}
		for _, kid := range []string{strings.Repeat("k", 256), "k\n1", " k1", "k1 ", "k\u200b1", "\ufeffk1", "k\u20281", "k\ufffd1", "k\xff1"} {
			if _, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey, KeyID: kid}); err == nil {
				t.Errorf("the key ID %q was accepted", kid)
			}
		}
	})
}

// TestRefusalsPinnedBeforeTheMove pins refusals and defaults of the verifier and the middleware that no other test
// pinned before their code moved into the runtime library (01a27760-0b69): each case passed on the emitted code first.
func TestRefusalsPinnedBeforeTheMove(t *testing.T) {
	key := keyForTest(t)
	verifier := verifierForTest(t, key)
	payload, err := json.Marshal(validClaims())
	if err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC11-OC02-T02 The emitted verifier refuses each algorithm other than RS256, a token with no typ and an x5u header", func(t *testing.T) {
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		for name, raw := range map[string]string{
			"ES256":   signed(t, validClaims(), jwt.SigningMethodES256, ecKey, nil),
			"PS256":   signed(t, validClaims(), jwt.SigningMethodPS256, key, nil),
			"RS384":   signed(t, validClaims(), jwt.SigningMethodRS384, key, nil),
			"RS512":   signed(t, validClaims(), jwt.SigningMethodRS512, key, nil),
			"HS256":   signed(t, validClaims(), jwt.SigningMethodHS256, []byte("shared secret"), nil),
			"none":    signed(t, validClaims(), jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, nil),
			"no typ":  signRaw(t, key, []byte(`{"alg":"RS256"}`), payload),
			"typ jwt": signRaw(t, key, []byte(`{"alg":"RS256","typ":"jwt"}`), payload),
			"x5u":     signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"x5u": "https://attacker.example/cert"}),
			"x5u nil": signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"x5u": nil}),
		} {
			if id, err := verifier.Verify(raw); err == nil || !reflect.DeepEqual(id, Identity{}) {
				t.Errorf("%s: accepted (%+v)", name, id)
			}
		}
		if _, err := verifier.Verify(signRaw(t, key, []byte(`{"alg":"RS256","typ":"JWT"}`), payload)); err != nil {
			t.Fatalf("the same token with typ JWT is refused: %v", err)
		}
	})
	t.Run("ST-SUP-RC11-OC01-T02 The emitted verifier allows no clock skew and refuses an issue time that is not before the expiry", func(t *testing.T) {
		for name, change := range map[string]func(jwt.MapClaims){
			"expired one second ago":        func(c jwt.MapClaims) { c["exp"] = time.Now().Add(-time.Second).Unix() },
			"not before in two seconds":     func(c jwt.MapClaims) { c["nbf"] = time.Now().Add(2 * time.Second).Unix() },
			"issued in two seconds":         func(c jwt.MapClaims) { c["iat"] = time.Now().Add(2 * time.Second).Unix() },
			"subject not text":              func(c jwt.MapClaims) { c["sub"] = 7 },
			"audience list without the API": func(c jwt.MapClaims) { c["aud"] = []string{"other-api"} },
			"issuer with a slash":           func(c jwt.MapClaims) { c["iss"] = "https://issuer.example/" },
		} {
			claims := validClaims()
			change(claims)
			if _, err := verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, nil)); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		at := jwt.NewNumericDate(time.Now().Add(-time.Minute))
		for name, claims := range map[string]jwtClaims{
			"issue time equal to expiry": {RegisteredClaims: jwt.RegisteredClaims{Subject: "alice", IssuedAt: at, ExpiresAt: at}},
			"issue time after expiry":    {RegisteredClaims: jwt.RegisteredClaims{Subject: "alice", IssuedAt: jwt.NewNumericDate(at.Add(time.Second)), ExpiresAt: at}},
			"no issue time":              {RegisteredClaims: jwt.RegisteredClaims{Subject: "alice", ExpiresAt: at}},
			"blank subject":              {RegisteredClaims: jwt.RegisteredClaims{Subject: "\t", IssuedAt: at, ExpiresAt: jwt.NewNumericDate(at.Add(time.Hour))}},
		} {
			if claims.Validate() == nil {
				t.Errorf("%s: the claim check passed", name)
			}
		}
		// The audience may be a list that holds the API.
		claims := validClaims()
		claims["aud"] = []string{"other-api", "example-api"}
		if _, err := verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, nil)); err != nil {
			t.Errorf("an audience list that holds the API is refused: %v", err)
		}
	})
	t.Run("ST-SUP-RC11-OC03-T02 The emitted verifier refuses a missing, even, too large or too small key, and startup refuses a key file it cannot use", func(t *testing.T) {
		large := new(big.Int).Lsh(big.NewInt(1), 8192)
		large.Add(large, big.NewInt(1))
		even := new(big.Int).Set(key.N)
		even.SetBit(even, 0, 0)
		small, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		for name, public := range map[string]*rsa.PublicKey{
			"nil": nil, "nil modulus": {E: 65537}, "8193 bits": {N: large, E: 65537}, "even": {N: even, E: 65537},
			"1024 bits": &small.PublicKey, "exponent 3": {N: key.N, E: 3}, "negative": {N: new(big.Int).Neg(key.N), E: 65537},
		} {
			if _, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: public}); err == nil {
				t.Errorf("%s: key accepted", name)
			}
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		block := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		ecDER, err := x509.MarshalPKIXPublicKey(&ecKey.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		dir := t.TempDir()
		t.Setenv("STEGO_AUTH_ISSUER", "https://issuer.example")
		t.Setenv("STEGO_AUTH_AUDIENCE", "example-api")
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", "")
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Error("startup with no key file accepted")
		}
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", dir)
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Error("startup with a folder as the key file accepted")
		}
		for name, data := range map[string][]byte{
			"trailing text": append(slices.Clone(block), []byte("extra")...),
			"two blocks":    append(slices.Clone(block), block...),
			"leading text":  append([]byte("text\n"), block...),
			"certificate":   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
			"PEM headers":   pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Headers: map[string]string{"Proc-Type": "4,ENCRYPTED"}, Bytes: der}),
			"EC key":        pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecDER}),
			"private key":   pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)}),
			"empty":         nil,
		} {
			file := filepath.Join(dir, "key.pem")
			if err := os.WriteFile(file, data, 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", file)
			if _, err := NewAuthMiddleware(Declaration{}); err == nil {
				t.Errorf("%s: key file accepted", name)
			}
		}
		file := filepath.Join(dir, "rsa.pem")
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "RSA PUBLIC KEY", Bytes: x509.MarshalPKCS1PublicKey(&key.PublicKey)}), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", file)
		if _, err := NewAuthMiddleware(Declaration{}); err != nil {
			t.Errorf("an RSA PUBLIC KEY file is refused: %v", err)
		}
	})
	t.Run("ST-SUP-RC11-OC06-T02 The emitted middleware of the Authorization header takes only a Bearer credential of bounded size", func(t *testing.T) {
		valid := signed(t, validClaims(), jwt.SigningMethodRS256, key, nil)
		for name, test := range map[string]struct {
			value string
			want  int
		}{
			"Bearer":            {"Bearer " + valid, http.StatusNoContent},
			"bearer":            {"bearer " + valid, http.StatusNoContent},
			"BEARER and spaces": {"BEARER   " + valid + "  ", http.StatusNoContent},
			"bare token":        {valid, http.StatusUnauthorized},
			"three fields":      {"Bearer " + valid + " extra", http.StatusUnauthorized},
			"empty":             {"", http.StatusUnauthorized},
			"Bearer only":       {"Bearer", http.StatusUnauthorized},
			"oversize":          {"Bearer " + valid + strings.Repeat(" ", maxTokenBytes), http.StatusUnauthorized},
		} {
			request := httptest.NewRequest(http.MethodGet, "/", nil)
			request.Header.Set("Authorization", test.value)
			response := httptest.NewRecorder()
			verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
			if response.Code != test.want {
				t.Errorf("%s: status %d, want %d", name, response.Code, test.want)
			}
		}
	})
	t.Run("ST-SUP-RC11-OC07-T02 The emitted middleware answers a refusal with one 401 problem document of fixed type, title and detail", func(t *testing.T) {
		for name, test := range map[string]struct{ header, detail string }{
			"no credential":     {"", "missing authentication token"},
			"invalid token":     {"Bearer x.y.z", "invalid authentication token"},
			"another key":       {"Bearer " + signed(t, validClaims(), jwt.SigningMethodRS256, keyForTest(t), nil), "invalid authentication token"},
			"not Bearer scheme": {"Basic dXNlcjpwYXNz", "missing authentication token"},
		} {
			request := httptest.NewRequest(http.MethodPost, "/orders/7?q=1", nil)
			if test.header != "" {
				request.Header.Set("Authorization", test.header)
			}
			response := httptest.NewRecorder()
			verifier.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s reached the handler", name) })).ServeHTTP(response, request)
			var body map[string]any
			if err := json.Unmarshal(response.Body.Bytes(), &body); err != nil {
				t.Fatalf("%s: the body is not JSON: %s", name, response.Body)
			}
			if response.Code != http.StatusUnauthorized || response.Header().Get("Content-Type") != "application/problem+json" ||
				response.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` || response.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("%s: the answer is %d %v", name, response.Code, response.Header())
			}
			if body["type"] != "about:blank" || body["title"] != "Unauthorized" || body["status"] != float64(401) || body["detail"] != test.detail || body["instance"] != "/orders/7" {
				t.Errorf("%s: the problem document is %v", name, body)
			}
			if _, ok := body["code"].(string); !ok {
				t.Errorf("%s: the problem document has no code: %v", name, body)
			}
			if _, err := time.Parse(time.RFC3339, body["timestamp"].(string)); err != nil {
				t.Errorf("%s: the timestamp is %v", name, body["timestamp"])
			}
		}
	})
	t.Run("ST-SUP-RC11-OC12-T02 The emitted key set refuses short or padded moduli, a set of only other key types, more than 32 keys, and a token with no kid or another alg", func(t *testing.T) {
		config := Config{Issuer: "https://issuer.example", Audience: "example-api"}
		entry := func(kid string, n []byte) map[string]any {
			return map[string]any{"kid": kid, "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(n), "e": "AQAB"}
		}
		encode := func(keys ...map[string]any) []byte {
			data, err := json.Marshal(map[string]any{"keys": keys})
			if err != nil {
				t.Fatal(err)
			}
			return data
		}
		raw := signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"kid": "k"})
		small, err := rsa.GenerateKey(rand.Reader, 1024)
		if err != nil {
			t.Fatal(err)
		}
		many := []map[string]any{}
		for i := range 33 {
			many = append(many, entry(fmt.Sprintf("k%d", i), key.N.Bytes()))
		}
		many[0]["kid"] = "k"
		for name, document := range map[string][]byte{
			"1024 bit modulus": encode(entry("k", small.N.Bytes())),
			"leading zero":     encode(entry("k", append([]byte{0}, key.N.Bytes()...))),
			"exponent 3":       encode(map[string]any{"kid": "k", "kty": "RSA", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "Aw"}),
			"only EC keys":     encode(map[string]any{"kid": "k", "kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"}),
			"only enc keys":    encode(map[string]any{"kid": "k", "kty": "RSA", "use": "enc", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}),
			"33 keys":          encode(many...),
			"empty kid":        encode(entry("", key.N.Bytes())),
		} {
			if _, err := VerifyWithJWKS(config, raw, document); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		good := encode(entry("k", key.N.Bytes()))
		if _, err := VerifyWithJWKS(config, raw, good); err != nil {
			t.Fatalf("the valid key set is refused: %v", err)
		}
		for name, token := range map[string]string{
			"no kid":    signed(t, validClaims(), jwt.SigningMethodRS256, key, nil),
			"RS512":     signed(t, validClaims(), jwt.SigningMethodRS512, key, map[string]any{"kid": "k"}),
			"long kid":  signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"kid": strings.Repeat("k", 256)}),
			"other kid": signed(t, validClaims(), jwt.SigningMethodRS256, key, map[string]any{"kid": "K"}),
			"alg none":  signed(t, validClaims(), jwt.SigningMethodNone, jwt.UnsafeAllowNoneSignatureType, map[string]any{"kid": "k"}),
		} {
			if _, err := VerifyWithJWKS(config, token, good); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
		for name, trust := range map[string]Config{"zero trust": {}, "plaintext issuer": {Issuer: "http://issuer.example", Audience: "example-api"}, "no audience": {Issuer: "https://issuer.example"}} {
			if _, err := VerifyWithJWKS(trust, raw, good); err == nil {
				t.Errorf("%s: accepted", name)
			}
		}
	})
}
