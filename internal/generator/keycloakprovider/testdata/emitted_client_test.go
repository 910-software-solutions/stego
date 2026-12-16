package keycloak

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	keycloak "github.com/910-software-solutions/stego/registry/runtime/keycloak"
)

// This file is a test of the generated keycloak package of the module, not of the copy of the runtime package: it
// proves that the client.go that keycloak-provider emits gives the runtime provider the HTTPS client and the JWT
// verifier of the service.

func emittedOptions(t *testing.T, handler http.HandlerFunc) Options {
	t.Helper()
	server := httptest.NewTLSServer(handler)
	t.Cleanup(server.Close)
	dir := t.TempDir()
	ca, secret := filepath.Join(dir, "ca.pem"), filepath.Join(dir, "secret")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte("private-admin-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	return Options{ServerURL: server.URL, Realm: "tenant", ClientID: "operator", SecretFile: secret, CAFile: ca}
}

func TestEmittedClient(t *testing.T) {
	t.Run("ST-SUP-RC13-OC11-T02 The emitted New opens the runtime provider over the generated HTTPS client of the service", func(t *testing.T) {
		options := emittedOptions(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if r.URL.Path == "/realms/tenant/protocol/openid-connect/token" {
				_, _ = w.Write([]byte(`{"access_token":"admin-token","expires_in":300,"token_type":"Bearer"}`))
				return
			}
			if r.URL.Path != "/admin/realms/tenant/clients/stego-catalog" || r.Header.Get("Authorization") != "Bearer admin-token" {
				http.Error(w, "unexpected request", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"id":"stego-catalog","clientId":"catalog"}`))
		})
		c, err := New(options)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		value, err := c.GetClient(ctx, "stego-catalog")
		if err != nil || value.ClientID != "catalog" {
			t.Fatal("the emitted provider did not read through the generated HTTPS client", err)
		}
		plaintext := options
		plaintext.ServerURL = "http://127.0.0.1:1"
		if _, err := New(plaintext); err == nil {
			t.Fatal("the emitted provider accepted a plaintext server URL")
		}
		public := options
		public.SecretFile = filepath.Join(t.TempDir(), "public-secret")
		if err := os.WriteFile(public.SecretFile, []byte("private-admin-secret"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := New(public); err == nil {
			t.Fatal("the emitted provider read a credential file that others can read")
		}
	})
	t.Run("ST-SUP-RC13-OC01-T02 The emitted platform checks a token with the verifier of the auth component", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		document, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kid": "proof-key", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
		issuer := "https://issuer.invalid/realms/tenant"
		sign := func(signer *rsa.PrivateKey, issuer, audience string) string {
			now := time.Now().Unix()
			body, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "saved-subject", "aud": audience, "iat": now, "exp": now + 300})
			input := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT","kid":"proof-key"}`)) + "." + base64.RawURLEncoding.EncodeToString(body)
			digest := sha256.Sum256([]byte(input))
			signature, err := rsa.SignPKCS1v15(rand.Reader, signer, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			return input + "." + base64.RawURLEncoding.EncodeToString(signature)
		}
		var verifier keycloak.Platform = platform{}
		if err := verifier.VerifyToken(issuer, "catalog", sign(key, issuer, "catalog"), document); err != nil {
			t.Fatal("the emitted platform refused a valid token", err)
		}
		for name, token := range map[string]string{
			"another signing key": sign(other, issuer, "catalog"),
			"another issuer":      sign(key, "https://other.invalid/realms/tenant", "catalog"),
			"another audience":    sign(key, issuer, "other"),
		} {
			if err := verifier.VerifyToken(issuer, "catalog", token, document); err == nil {
				t.Errorf("the emitted platform accepted a token with %s", name)
			}
		}
		if err := verifier.VerifyToken(issuer, "catalog", sign(key, issuer, "catalog"), []byte(`{"keys":[]}`)); err == nil {
			t.Error("the emitted platform accepted a token with no issuer key")
		}
	})
}
