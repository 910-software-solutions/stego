package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/jwtauth"
	"github.com/golang-jwt/jwt/v5"
)

// The module of this test holds the package that rh-sso-auth emits for the service orders-service, whose declaration
// states the issuer https://issuer.example/realm and the audience service, with the problem type base
// https://errors.example/. The SSO handler itself is proved by the tests of registry/runtime/jwtauth.

func ssoFixture(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	document, err := json.Marshal(map[string]any{"keys": []any{map[string]any{"kid": "test", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "keys.json")
	if err := os.WriteFile(file, document, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("JWK_CERT_FILE", file)
	t.Setenv("JWK_CA_FILE", "")
	t.Setenv("STEGO_AUTH_ISSUER", "https://issuer.example/realm")
	t.Setenv("STEGO_AUTH_AUDIENCE", "service")
	t.Setenv("AUTH_ENABLED", "")
	return key
}

func TestGeneratedSSODeclaration(t *testing.T) {
	t.Run("ST-SUP-RC21-OC09-T05 The emitted package gives the runtime SSO handler the declared issuer, audience, public paths and problem document", func(t *testing.T) {
		key := ssoFixture(t)
		for _, name := range []string{"STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE"} {
			t.Setenv(name, "https://other.example/realm")
			if h, err := NewJWTHandler(); err == nil {
				h.Stop()
				t.Errorf("%s set to another value than the declared one is accepted", name)
			}
			t.Setenv(name, "")
		}
		h, err := NewJWTHandler()
		if err != nil {
			t.Fatal(err)
		}
		defer h.Stop()
		var id jwtauth.Identity
		next := h.Build()(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			id = jwtauth.IdentityFromContext(r.Context())
			w.WriteHeader(http.StatusNoContent)
		}))
		for path, want := range map[string]int{"/healthcheck": 204, "/metrics": 204, "/openapi": 204, "/healthcheck/private": 401, "/private": 401} {
			response := httptest.NewRecorder()
			next.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != want {
				t.Errorf("%s without a token gives %d, want %d", path, response.Code, want)
			}
			if want == 401 {
				var body map[string]any
				if json.Unmarshal(response.Body.Bytes(), &body) != nil || body["type"] != "https://errors.example/unauthorized" || body["code"] != "ORDERS-AUT-001" || body["detail"] != "invalid authentication token" {
					t.Errorf("%s: the problem document is %s", path, response.Body)
				}
			}
		}
		token := jwt.NewWithClaims(jwt.SigningMethodRS256, jwt.MapClaims{"iss": "https://issuer.example/realm", "aud": "service", "sub": "caller", "username": "account",
			"iat": time.Now().Add(-time.Minute).Unix(), "exp": time.Now().Add(time.Minute).Unix()})
		token.Header["kid"] = "test"
		raw, err := token.SignedString(key)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodGet, "/private", nil)
		request.Header.Set("Authorization", "Bearer "+raw)
		response := httptest.NewRecorder()
		next.ServeHTTP(response, request)
		if response.Code != http.StatusNoContent || id.UserID != "caller" || id.Username != "account" || id.Issuer != "https://issuer.example/realm" {
			t.Errorf("a valid token gives %d %+v", response.Code, id)
		}
	})
}
