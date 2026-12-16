package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/jwtauth"
	"github.com/golang-jwt/jwt/v5"
)

// TestGeneratedDeclaration runs in the module of a service whose declaration of jwt-auth states the issuer
// https://issuer.example, the audience example-api, the key ID k7, the role claim realm_access.roles and the header
// x-api-token, for the service orders-api with the problem type base https://errors.example/.
func TestGeneratedDeclaration(t *testing.T) {
	t.Run("ST-SUP-RC11-OC04-T03 The emitted package gives the runtime verifier the declared issuer, audience, key ID, role claim, header and problem document", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		if err != nil {
			t.Fatal(err)
		}
		file := filepath.Join(t.TempDir(), "public.pem")
		if err := os.WriteFile(file, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0600); err != nil {
			t.Fatal(err)
		}
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", "")
		t.Setenv("STEGO_AUTH_ROLES_CLAIM", "")
		t.Setenv("STEGO_AUTH_AUDIENCE", "")
		if _, err := NewAuthMiddleware(); err == nil {
			t.Fatal("startup with no key file is accepted")
		}
		t.Setenv("STEGO_AUTH_PUBLIC_KEY_FILE", file)
		for _, name := range []string{"STEGO_AUTH_ISSUER", "STEGO_AUTH_AUDIENCE"} {
			t.Setenv(name, "https://other.example")
			if _, err := NewVerifierFromEnvironment(); err == nil {
				t.Errorf("%s set to another value than the declared one is accepted", name)
			}
			t.Setenv(name, "")
		}
		middleware, err := NewAuthMiddleware()
		if err != nil {
			t.Fatal(err)
		}
		claims := jwt.MapClaims{"iss": "https://issuer.example", "aud": "example-api", "sub": "alice", "iat": time.Now().Add(-time.Minute).Unix(),
			"exp": time.Now().Add(time.Hour).Unix(), "realm_access": map[string]any{"roles": []string{"viewer"}}}
		sign := func(kid string) string {
			token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
			token.Header["kid"] = kid
			raw, err := token.SignedString(key)
			if err != nil {
				t.Fatal(err)
			}
			return raw
		}
		serve := func(header, value string) (*httptest.ResponseRecorder, jwtauth.Identity) {
			var id jwtauth.Identity
			request := httptest.NewRequest(http.MethodGet, "/orders", nil)
			if value != "" {
				request.Header.Set(header, value)
			}
			response := httptest.NewRecorder()
			middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				id = jwtauth.IdentityFromContext(r.Context())
				w.WriteHeader(http.StatusNoContent)
			})).ServeHTTP(response, request)
			return response, id
		}
		response, id := serve("X-Api-Token", sign("k7"))
		if response.Code != http.StatusNoContent || id.UserID != "alice" || !slices.Equal(id.Roles, []string{"viewer"}) {
			t.Errorf("a bare token in the declared header gives %d %+v", response.Code, id)
		}
		if response, _ := serve("Authorization", "Bearer "+sign("k7")); response.Code != http.StatusUnauthorized {
			t.Errorf("a token in another header gives %d", response.Code)
		}
		if response, _ := serve("X-Api-Token", "Bearer "+sign("k8")); response.Code != http.StatusUnauthorized || response.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token", error_description="the key ID of the token is not the declared key ID"` {
			t.Errorf("a token of another kid gives %d %v", response.Code, response.Header())
		}
		response, _ = serve("X-Api-Token", "")
		var body map[string]any
		if response.Code != http.StatusUnauthorized || json.Unmarshal(response.Body.Bytes(), &body) != nil || body["type"] != "https://errors.example/unauthorized" || body["code"] != "ORDERSAPI-AUT-001" || body["detail"] != "missing authentication token" {
			t.Errorf("a request with no token gives %d %s", response.Code, response.Body)
		}
	})
}
