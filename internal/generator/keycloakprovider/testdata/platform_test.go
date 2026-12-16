package keycloak

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// This file is a test of HTTPSPlatform, the platform of a service, in the copy of the runtime package: the platform
// that the client.go of keycloak-provider gave before 2.0.0, which moved into the runtime library (01a27760-0b69).

func platformOptions(t *testing.T, handler http.HandlerFunc) Options {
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
	return Options{ServerURL: server.URL, Realm: "tenant", ClientID: "operator", SecretFile: secret, CAFile: ca, Platform: HTTPSPlatform{}}
}

func TestPlatformClient(t *testing.T) {
	t.Run("ST-SUP-RC13-OC11-T02 New opens the runtime provider over the HTTPS client of HTTPSPlatform", func(t *testing.T) {
		options := platformOptions(t, func(w http.ResponseWriter, r *http.Request) {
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
			t.Fatal("the provider did not read through the HTTPS client of the platform", err)
		}
		plaintext := options
		plaintext.ServerURL = "http://127.0.0.1:1"
		if _, err := New(plaintext); err == nil {
			t.Fatal("the provider accepted a plaintext server URL")
		}
		public := options
		public.SecretFile = filepath.Join(t.TempDir(), "public-secret")
		if err := os.WriteFile(public.SecretFile, []byte("private-admin-secret"), 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := New(public); err == nil {
			t.Fatal("the provider read a credential file that others can read")
		}
	})
	t.Run("ST-SUP-RC13-OC01-T02 HTTPSPlatform checks a token with the JWT verifier of the runtime library", func(t *testing.T) {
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
		var verifier Platform = HTTPSPlatform{}
		if err := verifier.VerifyToken(issuer, "catalog", sign(key, issuer, "catalog"), document); err != nil {
			t.Fatal("the platform refused a valid token", err)
		}
		for name, token := range map[string]string{
			"another signing key": sign(other, issuer, "catalog"),
			"another issuer":      sign(key, "https://other.invalid/realms/tenant", "catalog"),
			"another audience":    sign(key, issuer, "other"),
		} {
			if err := verifier.VerifyToken(issuer, "catalog", token, document); err == nil {
				t.Errorf("the platform accepted a token with %s", name)
			}
		}
		if err := verifier.VerifyToken(issuer, "catalog", sign(key, issuer, "catalog"), []byte(`{"keys":[]}`)); err == nil {
			t.Error("the platform accepted a token with no issuer key")
		}
	})
}

// TestPlatformPinnedBeforeTheMove pins the defaults and refusals of the platform of client.go that no other test
// pinned before its move into the runtime library (01a27760-0b69): each case passed on the emitted code first
// (ce704a799), and passes on HTTPSPlatform.
func TestPlatformPinnedBeforeTheMove(t *testing.T) {
	var p Platform = HTTPSPlatform{}
	t.Run("ST-SUP-RC13-OC11-T03 HTTPSPlatform connects only over verified HTTPS to the CA of its file, follows no redirect, refuses the Idempotency-Key header, and reads only a private regular credential file, through a symbolic link too", func(t *testing.T) {
		var redirected bool
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/elsewhere" {
				redirected = true
			}
			if r.URL.Path == "/redirect" {
				http.Redirect(w, r, "/elsewhere", http.StatusFound)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		defer server.Close()
		// Each httptest server has the same certificate, so the other server gets one of its own.
		otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		otherDER, err := x509.CreateCertificate(rand.Reader, template, template, &otherKey.PublicKey, otherKey)
		if err != nil {
			t.Fatal(err)
		}
		other := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		other.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{otherDER}, PrivateKey: otherKey}}}
		other.StartTLS()
		defer other.Close()
		dir := t.TempDir()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		transport, err := p.Connect(server.URL, ca)
		if err != nil {
			t.Fatal(err)
		}
		defer transport.Close()
		if response, err := transport.Do(ctx, http.MethodGet, "/ok", nil, nil); err != nil || response.StatusCode != http.StatusNoContent {
			t.Fatalf("a request to the trusted server gives %d, %v", response.StatusCode, err)
		}
		if _, err := transport.Do(ctx, http.MethodGet, "/redirect", nil, nil); err == nil || redirected {
			t.Errorf("a redirect is followed or accepted (%v, followed %t)", err, redirected)
		}
		if _, err := transport.Do(ctx, http.MethodPost, "/ok", http.Header{"Idempotency-Key": {"k1"}}, nil); err == nil {
			t.Error("the Idempotency-Key header is sent")
		}
		for name, server := range map[string][2]string{
			"a plaintext URL":                   {"http://127.0.0.1:1", ca},
			"a URL with a query":                {server.URL + "/?a=1", ca},
			"a server that the CA did not sign": {other.URL, ca},
		} {
			connected, err := p.Connect(server[0], server[1])
			if err == nil {
				_, err = connected.Do(ctx, http.MethodGet, "/ok", nil, nil)
				connected.Close()
			}
			if err == nil {
				t.Errorf("%s is accepted", name)
			}
		}
		secret := filepath.Join(dir, "secret")
		if err := os.WriteFile(secret, []byte("private-admin-secret"), 0600); err != nil {
			t.Fatal(err)
		}
		link := filepath.Join(dir, "link")
		if err := os.Symlink(secret, link); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{secret, link} {
			if data, err := p.ReadPrivateFile(name); err != nil || string(data) != "private-admin-secret" {
				t.Errorf("the private file %s gives %q, %v", filepath.Base(name), data, err)
			}
		}
		// The rule: no execute, no group write and no access of other users; group read stays allowed.
		files := map[string]string{"a folder": dir, "a missing file": filepath.Join(dir, "missing")}
		for name, mode := range map[string]os.FileMode{"an other-readable file": 0604, "a group-writable file": 0620, "an executable file": 0700} {
			path := filepath.Join(dir, strings.ReplaceAll(name, " ", "-"))
			if err := os.WriteFile(path, []byte("private-admin-secret"), mode); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			files[name] = path
		}
		for name, path := range files {
			if _, err := p.ReadPrivateFile(path); err == nil {
				t.Errorf("%s is read", name)
			}
		}
	})
	t.Run("ST-SUP-RC13-OC01-T03 HTTPSPlatform refuses an expired or unsigned token and an empty or plaintext issuer or audience", func(t *testing.T) {
		key, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		document, _ := json.Marshal(map[string]any{"keys": []any{map[string]string{"kid": "proof-key", "kty": "RSA", "alg": "RS256", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
		issuer := "https://issuer.invalid/realms/tenant"
		token := func(header string, exp int64, sign bool) string {
			now := time.Now().Unix()
			body, _ := json.Marshal(map[string]any{"iss": issuer, "sub": "saved-subject", "aud": "catalog", "iat": now - 60, "exp": exp})
			input := base64.RawURLEncoding.EncodeToString([]byte(header)) + "." + base64.RawURLEncoding.EncodeToString(body)
			if !sign {
				return input + "."
			}
			digest := sha256.Sum256([]byte(input))
			signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			return input + "." + base64.RawURLEncoding.EncodeToString(signature)
		}
		header := `{"alg":"RS256","typ":"JWT","kid":"proof-key"}`
		valid := token(header, time.Now().Unix()+300, true)
		if err := p.VerifyToken(issuer, "catalog", valid, document); err != nil {
			t.Fatal("the platform refused a valid token", err)
		}
		for name, c := range map[string][3]string{
			"an expired token":   {issuer, "catalog", token(header, time.Now().Unix()-1, true)},
			"alg none":           {issuer, "catalog", token(`{"alg":"none","typ":"JWT","kid":"proof-key"}`, time.Now().Unix()+300, false)},
			"an empty issuer":    {"", "catalog", valid},
			"a plaintext issuer": {"http://issuer.invalid/realms/tenant", "catalog", valid},
			"an empty audience":  {issuer, "", valid},
		} {
			if err := p.VerifyToken(c[0], c[1], c[2], document); err == nil {
				t.Errorf("the platform accepted %s", name)
			}
		}
	})
}
