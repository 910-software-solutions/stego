package jwtauth

import (
	"context"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/golang-jwt/jwt/v5"
)

// The values that the generated code held as constants are fields of Config, Declaration and SSOConfig since the move
// into the runtime library (01a27760-0b69). These tests prove that the zero value of each is not more permissive than
// the generated code: it refuses what that code refused, and takes its defaults.

func TestZeroConfigurationRefuses(t *testing.T) {
	key := keyForTest(t)
	t.Run("ST-SUP-RC11-OC04-T04 A zero Config, Declaration or JWKSConfig is refused, and a zero or nil Verifier admits no request", func(t *testing.T) {
		if _, err := NewVerifier(Config{}); err == nil {
			t.Error("a zero Config is accepted")
		}
		if _, err := NewVerifier(Config{PublicKey: &key.PublicKey}); err == nil {
			t.Error("a Config with a key and no issuer or audience is accepted")
		}
		for _, name := range []string{"STEGO_AUTH_PUBLIC_KEY_FILE", "STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE", "STEGO_AUTH_ROLES_CLAIM"} {
			t.Setenv(name, "")
		}
		if _, err := NewVerifierFromEnvironment(Declaration{}); err == nil {
			t.Error("a zero Declaration with no environment is accepted")
		}
		if _, err := NewAuthMiddleware(Declaration{}); err == nil {
			t.Error("the middleware of a zero Declaration with no environment is accepted")
		}
		if v, err := NewJWKSVerifier(context.Background(), JWKSConfig{}); err == nil {
			v.Stop()
			t.Error("a zero JWKSConfig is accepted")
		}
		raw := signed(t, validClaims(), jwt.SigningMethodRS256, key, nil)
		for name, verifier := range map[string]*Verifier{"nil": nil, "zero": {}} {
			if id, err := verifier.Verify(raw); err == nil || id.UserID != "" {
				t.Errorf("a %s Verifier verifies a token", name)
			}
			request := httptest.NewRequest(http.MethodGet, "/orders", nil)
			request.Header.Set("Authorization", "Bearer "+raw)
			response := httptest.NewRecorder()
			verifier.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("a %s Verifier let a request through", name) })).ServeHTTP(response, request)
			var body map[string]any
			if response.Code != http.StatusUnauthorized || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["type"] != "about:blank" || body["detail"] != "invalid authentication token" {
				t.Errorf("a %s Verifier answers %d %s", name, response.Code, response.Body)
			}
		}
	})
	t.Run("ST-SUP-RC21-OC09-T04 A zero SSOConfig is refused at startup and lets no path through", func(t *testing.T) {
		for _, name := range []string{"STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE", "JWK_CERT_URL", "JWK_CERT_FILE", "JWK_CA_FILE", "AUTH_ENABLED"} {
			t.Setenv(name, "")
		}
		if h, err := NewJWTHandler(context.Background(), SSOConfig{}); err == nil {
			h.Stop()
			t.Error("a zero SSOConfig is accepted")
		}
		// With trust and keys from the environment, a zero SSOConfig starts with no public path.
		ssoFixture(t)
		h, err := NewJWTHandler(context.Background(), SSOConfig{})
		if err != nil {
			t.Fatal(err)
		}
		defer h.Stop()
		for _, path := range []string{"/healthcheck", "/metrics", "/openapi", "/"} {
			response := httptest.NewRecorder()
			h.Build()(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Errorf("%s passed with no token", path) })).ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusUnauthorized {
				t.Errorf("%s: status %d", path, response.Code)
			}
		}
	})
}

func TestConfiguredAnswer(t *testing.T) {
	key := keyForTest(t)
	raw := signed(t, validClaims(), jwt.SigningMethodRS256, key, nil)
	newVerifier := func(t *testing.T, config Config) *Verifier {
		t.Helper()
		config.Issuer, config.Audience, config.PublicKey = "https://issuer.example", "example-api", &key.PublicKey
		verifier, err := NewVerifier(config)
		if err != nil {
			t.Fatal(err)
		}
		return verifier
	}
	serve := func(verifier *Verifier, header, value string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodGet, "/orders", nil)
		if value != "" {
			request.Header.Set(header, value)
		}
		response := httptest.NewRecorder()
		verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })).ServeHTTP(response, request)
		return response
	}
	t.Run("ST-SUP-RC11-OC06-T03 The header of Config is Authorization when empty, takes a bare token only when it is another header, and is refused when it is not a header name", func(t *testing.T) {
		plain := newVerifier(t, Config{})
		if serve(plain, "Authorization", "Bearer "+raw).Code != http.StatusNoContent || serve(plain, "Authorization", raw).Code != http.StatusUnauthorized ||
			serve(plain, "X-Internal-Token", "Bearer "+raw).Code != http.StatusUnauthorized {
			t.Error("the empty header is not Authorization with the Bearer scheme only")
		}
		for _, header := range []string{"X-Internal-Token", "x-internal-token"} {
			custom := newVerifier(t, Config{Header: header})
			if serve(custom, "X-Internal-Token", "Bearer "+raw).Code != http.StatusNoContent || serve(custom, "X-Internal-Token", raw).Code != http.StatusNoContent ||
				serve(custom, "X-Internal-Token", "Basic "+raw).Code != http.StatusUnauthorized || serve(custom, "Authorization", "Bearer "+raw).Code != http.StatusUnauthorized {
				t.Errorf("the header %s does not take the Bearer scheme and a bare token, and only in that header", header)
			}
		}
		explicit := newVerifier(t, Config{Header: "authorization"})
		if serve(explicit, "Authorization", raw).Code != http.StatusUnauthorized {
			t.Error("the header authorization takes a bare token")
		}
		for _, header := range []string{"Bad Header", "Authorization\nInjected: yes", "Bad:Header", "Ünicode", "Bad\x00Header", " Authorization"} {
			if _, err := NewVerifier(Config{Issuer: "https://issuer.example", Audience: "example-api", PublicKey: &key.PublicKey, Header: header}); err == nil {
				t.Errorf("the header %q is accepted", header)
			}
			if h, err := NewJWTHandler(context.Background(), SSOConfig{Header: header}); err == nil {
				h.Stop()
				t.Errorf("the SSO header %q is accepted", header)
			}
		}
	})
	t.Run("ST-SUP-RC11-OC07-T03 The problem document of a refusal takes the type and code of Config, and about:blank for an empty type", func(t *testing.T) {
		for _, test := range []struct {
			config             Config
			wantType, wantCode string
		}{
			{Config{}, "about:blank", ""},
			{Config{ErrorType: "https://errors.example/unauthorized", ErrorCode: "ORDERS-AUT-001"}, "https://errors.example/unauthorized", "ORDERS-AUT-001"},
		} {
			response := serve(newVerifier(t, test.config), "Authorization", "")
			var body map[string]any
			if response.Code != http.StatusUnauthorized || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["type"] != test.wantType || body["code"] != test.wantCode || body["detail"] != "missing authentication token" {
				t.Errorf("%+v: the answer is %d %s", test.config, response.Code, response.Body)
			}
		}
	})
	t.Run("ST-SUP-RC11-OC04-T05 The Declaration wins over the environment for issuer, audience and key ID, and gives the defaults of the key file and the role claim", func(t *testing.T) {
		file := writeKey(t, &key.PublicKey)
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", "")
		t.Setenv("STEGO_AUTH_ROLES_CLAIM", "")
		t.Setenv("STEGO_AUTH_ISSUER", "https://other.example")
		t.Setenv("STEGO_AUTH_AUDIENCE", "")
		declared := Declaration{Issuer: "https://issuer.example", Audience: "example-api", PublicKeyFile: file, RolesClaim: "realm_access.roles", KeyID: "k7"}
		if _, err := NewVerifierFromEnvironment(declared); err == nil || strings.Contains(err.Error(), "other.example") {
			t.Errorf("an issuer variable that differs from the declared issuer gives %v", err)
		}
		t.Setenv("STEGO_AUTH_ISSUER", "")
		verifier, err := NewVerifierFromEnvironment(declared)
		if err != nil {
			t.Fatal(err)
		}
		claims := validClaims()
		claims["realm_access"] = map[string]any{"roles": []string{"viewer"}}
		id, err := verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, map[string]any{"kid": "k7"}))
		if err != nil || len(id.Roles) != 1 || id.Roles[0] != "viewer" {
			t.Errorf("the declared role claim and key ID: %+v, %v", id, err)
		}
		if _, err := verifier.Verify(signed(t, claims, jwt.SigningMethodRS256, key, map[string]any{"kid": "k8"})); err != ErrKeyID {
			t.Errorf("a token of another kid gives %v, want ErrKeyID", err)
		}
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", filepath.Join(t.TempDir(), "missing.pem"))
		if _, err := NewVerifierFromEnvironment(declared); err == nil {
			t.Error("the key file variable does not win over the declared default")
		}
	})
}

// writeKey writes the PEM file of a public key and gives its path.
func writeKey(t *testing.T, key *rsa.PublicKey) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "public.pem")
	der, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
		t.Fatal(err)
	}
	return file
}
