// Package keyscheck runs the two generated services of TestJWTKeySources, which sign in with jwt-auth on the runtime
// data path, as an operator runs them: the migration job and then the service binary in the api mode, against a
// local PostgreSQL server (STEGO_TEST_POSTGRES_DSN) and a local SpiceDB container (STEGO_TEST_SPICEDB). One service
// states a key file in its declaration; the other gets the key URL of the local key server of the check
// (ST-STD-LOCAL). The declared issuer of both is on the address where the check listens, so a discovery request of
// either service would reach the check (ST-SUP-RC11-OC32).
package keyscheck

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/shop/out/internal/stegoruntime"
	"example.com/shop/out/internal/tenancy"
)

const (
	audience = "wiring-shop"
	password = "keys-check"
	keyID    = "k1"
	org      = "org-keys"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func execAll(t *testing.T, db *sql.DB, statements ...string) {
	t.Helper()
	for _, statement := range statements {
		if _, err := db.Exec(statement); err != nil {
			t.Fatalf("%.100s: %v", statement, err)
		}
	}
}

func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func writeFile(t *testing.T, name string, data []byte) string {
	file := filepath.Join(t.TempDir(), name)
	must(t, os.WriteFile(file, data, 0o600))
	return file
}

func freePort(t *testing.T) string {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	defer listener.Close()
	return fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
}

// signingKey reads the private key of the test, whose public key the key file service declares.
func signingKey(t *testing.T) *rsa.PrivateKey {
	data, err := os.ReadFile(os.Getenv("STEGO_KEYS_SIGNING_KEY"))
	must(t, err)
	block, _ := pem.Decode(data)
	if block == nil {
		t.Fatal("the signing key file holds no PEM block")
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	must(t, err)
	private, ok := key.(*rsa.PrivateKey)
	if !ok {
		t.Fatalf("the signing key is a %T, want RSA", key)
	}
	return private
}

// counter listens on the address of the declared issuer with no TLS and counts each connection that reaches it: a
// discovery request, or any other request, of the key file service.
type counter struct {
	listener net.Listener
	count    atomic.Int64
}

func listen(t *testing.T, address string) *counter {
	listener, err := net.Listen("tcp", address)
	must(t, err)
	c := &counter{listener: listener}
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			c.count.Add(1)
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() { _ = listener.Close() })
	return c
}

// service is one running service.
type service struct {
	t    *testing.T
	base string
	log  *strings.Builder
	// admin is the database of the service as the administrator.
	admin *sql.DB
}

// start makes a database of its own with the roles of the tenancy component, runs the migration job of the binary,
// provisions the tenant of the tokens, and starts the binary in the api mode with the environment extra, until it
// answers /readyz. It stops the service and drops the database and the roles when the test ends.
func start(t *testing.T, binary string, extra ...string) *service {
	dsn, endpoint, key := os.Getenv("STEGO_TEST_POSTGRES_DSN"), os.Getenv("STEGO_TEST_SPICEDB"), os.Getenv("STEGO_TEST_SPICEDB_KEY")
	root, err := sql.Open("pgx", dsn)
	must(t, err)
	t.Cleanup(func() { root.Close() })
	t.Cleanup(func() {
		for _, role := range []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole} {
			if _, err := root.Exec("DROP ROLE IF EXISTS " + quote(role)); err != nil {
				t.Errorf("drop the role %s: %v", role, err)
			}
		}
	})
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	name := "keys_" + hex.EncodeToString(suffix)
	execAll(t, root, "CREATE DATABASE "+name)
	t.Cleanup(func() {
		if _, err := root.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)"); err != nil {
			t.Errorf("drop the database %s: %v", name, err)
		}
	})
	server, err := url.Parse(dsn)
	must(t, err)
	server.Path = "/" + name
	admin, err := sql.Open("pgx", server.String())
	must(t, err)
	t.Cleanup(func() { admin.Close() })
	execAll(t, admin, tenancy.Roles)
	for _, role := range []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole} {
		execAll(t, admin, "ALTER ROLE "+quote(role)+" LOGIN PASSWORD '"+password+"'")
	}
	as := func(role string) string {
		u := *server
		u.User = url.UserPassword(role, password)
		q := u.Query()
		q.Set("sslmode", "disable")
		u.RawQuery = q.Encode()
		return u.String()
	}
	common := []string{"STEGO_SPICEDB_ENDPOINT=" + endpoint, "STEGO_SPICEDB_KEY_FILE=" + writeFile(t, "spicedb.key", []byte(key)),
		"STEGO_SPICEDB_INSECURE_LOOPBACK=1", "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1"}
	if output, err := run(binary, append(common, "STEGO_MIGRATION_DATABASE_URL="+as(stegoruntime.OwnerRole)), "migrate"); err != nil {
		t.Fatalf("the migration job failed: %v\n%s", err, output)
	}
	// The tenant of the tokens is provisioned, so the tenant check of the service lets their requests through
	// (ST-SUP-RC27-OC11); the check proves the verifier, so it adds the tenant as the administrator.
	execAll(t, admin, `INSERT INTO stego.stego_tenants (tenant_id) VALUES ('`+org+`') ON CONFLICT DO NOTHING`)
	s := &service{t: t, log: &strings.Builder{}, admin: admin}
	cursor, ring := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(cursor)
	_, _ = rand.Read(ring)
	env := append(common, "DATABASE_URL="+as(stegoruntime.RuntimeRole), "STEGO_MODE=api",
		"STEGO_QUERY_CURSOR_KEY_FILE="+writeFile(t, "cursor.key", cursor), "STEGO_SERVICE_VERSION=1.0.0",
		"STEGO_SECRET_KEY_RING_FILE="+writeFile(t, "key-ring", []byte("1 "+base64.StdEncoding.EncodeToString(ring)+"\n")))
	port := freePort(t)
	s.base = "http://127.0.0.1:" + port
	process := exec.Command(binary)
	// The environment of the check names no key source: only the declaration and extra give one.
	var inherited []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "STEGO_AUTH") {
			inherited = append(inherited, entry)
		}
	}
	process.Env = append(append(append(inherited, env...), extra...), "PORT="+port)
	process.Stdout, process.Stderr = s.log, s.log
	must(t, process.Start())
	exited := make(chan struct{})
	go func() { _ = process.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = process.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = process.Process.Kill()
		}
		if t.Failed() {
			t.Logf("service log:\n%s", s.log)
		}
	})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if response, err := http.Get(s.base + "/readyz"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return s
			}
		}
		select {
		case <-exited:
			t.Fatalf("the service stopped before it answered /readyz:\n%s", s.log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service does not answer /readyz:\n%s", s.log)
		}
	}
}

func run(binary string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// token mints an RS256 token of the declared issuer and audience for a subject of the provisioned tenant, with the
// key ID kid, or with no key ID when kid is empty: a key file holds one key with no ID, so the verifier takes only a
// token with no key ID from it (ST-SUP-RP13-LC19).
func token(t *testing.T, issuer, kid string, key *rsa.PrivateKey) string {
	claims := authntest.Claims(issuer, audience, "user-1", time.Now())
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	return authntest.Mint(t, header, claims, key)
}

// status is the status of a read of an order that does not exist with the bearer token: 404 when the service took
// the token and the read reached the handler, 401 when it refused the token.
func (s *service) status(bearer string) int {
	t := s.t
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, s.base+"/api/shop/v1/orders/00000000-0000-4000-8000-000000000000", nil)
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+bearer)
	request.Header.Set(tenant.Header, org)
	s.join(bearer)
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	body, _ := io.ReadAll(response.Body)
	if response.StatusCode != http.StatusNotFound && response.StatusCode != http.StatusUnauthorized {
		t.Fatalf("the read gave %d %s, want 404 or 401", response.StatusCode, body)
	}
	return response.StatusCode
}

// join makes the person whom the bearer token names a member of the provisioned tenant, as the administrator: the check
// proves the verifier, and a token that it refuses reaches no tenant check.
func (s *service) join(bearer string) {
	s.t.Helper()
	parts := strings.Split(bearer, ".")
	if len(parts) != 3 {
		return
	}
	text, err := base64.RawURLEncoding.DecodeString(parts[1])
	must(s.t, err)
	var claims struct{ Iss, Sub string }
	must(s.t, json.Unmarshal(text, &claims))
	for _, statement := range []string{`INSERT INTO stego.stego_accounts (account_id) VALUES ($1) ON CONFLICT DO NOTHING`,
		`INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:' || $1, '` + org + `') ON CONFLICT DO NOTHING`} {
		_, err = s.admin.Exec(statement, accounttest.ID(claims.Iss, claims.Sub))
		must(s.t, err)
	}
	_, err = s.admin.Exec(`INSERT INTO stego.stego_sign_ins (issuer, subject, account_id) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`, claims.Iss, claims.Sub, accounttest.ID(claims.Iss, claims.Sub))
	must(s.t, err)
}

// keysPath is the path of the key URL on the key server of the check.
const keysPath = "/realms/r1/keys"

// keyServer is the key server of the check: an HTTPS server on the address of the declared issuer with a test
// certificate, which serves one key document at keysPath and records the path of every request.
type keyServer struct {
	url, caFile string
	mu          sync.Mutex
	paths       []string
}

func (k *keyServer) requested() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]string(nil), k.paths...)
}

func serveKeys(t *testing.T, address string, document []byte) *keyServer {
	listener, err := net.Listen("tcp", address)
	must(t, err)
	k := &keyServer{}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		k.mu.Lock()
		k.paths = append(k.paths, r.URL.Path)
		k.mu.Unlock()
		if r.Method != http.MethodGet || r.URL.Path != keysPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(document)
	}))
	_ = server.Listener.Close()
	server.Listener = listener
	server.StartTLS()
	t.Cleanup(server.Close)
	k.url = server.URL + keysPath
	k.caFile = writeFile(t, "keys-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}))
	return k
}

// mint makes a token of the declared issuer and audience for a subject of the provisioned tenant with the header
// alg and kid (no kid when kid is empty), signed with signer by authntest: an RSA or an EC private key, a secret for
// HS256, nil for an unsigned none.
func mint(t *testing.T, issuer, alg, kid string, signer any) string {
	claims := authntest.Claims(issuer, audience, "user-1", time.Now())
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	header := map[string]any{"alg": alg, "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	return authntest.Mint(t, header, claims, signer)
}

// noneOverRS256 is a token whose header says alg none and whose signature is a valid RS256 signature of the key over
// that header and the claims: only the check of the algorithm refuses it.
func noneOverRS256(t *testing.T, issuer, kid string, key *rsa.PrivateKey) string {
	unsigned := mint(t, issuer, "none", kid, nil)
	input := unsigned[:strings.LastIndex(unsigned, ".")]
	digest := sha256.Sum256([]byte(input))
	signature, err := rsa.SignPKCS1v15(nil, key, crypto.SHA256, digest[:])
	must(t, err)
	return input + "." + base64.RawURLEncoding.EncodeToString(signature)
}

func TestKeys(t *testing.T) {
	fileBinary, urlBinary, address := os.Getenv("STEGO_KEYS_FILE_BINARY"), os.Getenv("STEGO_KEYS_URL_BINARY"), os.Getenv("STEGO_KEYS_ADDRESS")
	mixedBinary := os.Getenv("STEGO_KEYS_MIXED_BINARY")
	if os.Getenv("STEGO_TEST_POSTGRES_DSN") == "" || os.Getenv("STEGO_TEST_SPICEDB") == "" || fileBinary == "" || urlBinary == "" || address == "" ||
		mixedBinary == "" || os.Getenv("STEGO_KEYS_SIGNING_KEY") == "" {
		t.Fatal("the check needs STEGO_TEST_POSTGRES_DSN, STEGO_TEST_SPICEDB, STEGO_KEYS_FILE_BINARY, STEGO_KEYS_URL_BINARY, STEGO_KEYS_MIXED_BINARY, STEGO_KEYS_ADDRESS and STEGO_KEYS_SIGNING_KEY: a missing result is not a pass")
	}
	key := signingKey(t)
	other := authntest.NewKey(t, keyID)
	issuer := "https://" + address + "/realms/r1"

	t.Run("ST-SUP-RC11-OC32-T01 jwt-auth verifies with a fixed key file or key URL and fetches no discovery document", func(t *testing.T) {
		t.Run("key file", func(t *testing.T) {
			// The key file service gets no key setting from its environment: the declared key file is its only key.
			issuerHost := listen(t, address)
			s := start(t, fileBinary)
			if got := s.status(token(t, issuer, "", key)); got != http.StatusNotFound {
				t.Errorf("the key file service gave %d to a token signed with the declared key, want 404 (accepted)", got)
			}
			if got := s.status(token(t, issuer, "", other.Private)); got != http.StatusUnauthorized {
				t.Errorf("the key file service gave %d to a token signed with another key, want 401", got)
			}
			if n := issuerHost.count.Load(); n != 0 {
				t.Errorf("the key file service made %d connections to the address of its issuer, want none: no discovery", n)
			}
		})
		t.Run("key URL", func(t *testing.T) {
			// The key server of the check listens at the address of the declared issuer over TLS and records the path
			// of every request: it serves the key document at its key URL only, so a request for a discovery or any
			// other metadata document of the issuer host is seen (security review sec-86 N4).
			keys := serveKeys(t, address, authntest.Document(authntest.RSAJWK(keyID, &key.PublicKey)))
			s := start(t, urlBinary, "STEGO_AUTHN_KEYS_URL="+keys.url, "STEGO_AUTHN_CA_FILE="+keys.caFile)
			if got := s.status(token(t, issuer, keyID, key)); got != http.StatusNotFound {
				t.Errorf("the key URL service gave %d to a token signed with the published key, want 404 (accepted)", got)
			}
			if got := s.status(token(t, issuer, keyID, other.Private)); got != http.StatusUnauthorized {
				t.Errorf("the key URL service gave %d to a token signed with another key, want 401", got)
			}
			paths := keys.requested()
			if len(paths) == 0 {
				t.Error("the key URL service did not fetch its key URL")
			}
			for _, path := range paths {
				if path != keysPath {
					t.Errorf("the key URL service requested %s from the issuer host, want only its key URL %s (requests: %v)", path, keysPath, paths)
				}
			}
		})
	})

	// A mixed key set: the RSA key k1 and the P-256 key e1. The service that states algorithms [RS256, ES256] takes a
	// token only when its alg is in the list and is the one algorithm of the key that its kid selects; the key URL
	// service, which states no algorithms, takes RS256 alone (ST-SUP-RC11-OC34, ST-SUP-RP13-LC03).
	t.Run("ST-SUP-RC11-OC34-T02 A jwt-auth service with algorithms RS256 and ES256 takes each token only with its own key of a mixed key set, and the default service RS256 alone", func(t *testing.T) {
		ec := authntest.NewECKey(t, "e1")
		// A P-256 key that is not published, with the kid of the published one, and the PEM of the RSA public key.
		unpublished := authntest.NewECKey(t, "e1")
		publicDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
		must(t, err)
		publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
		keys := serveKeys(t, address, authntest.Document(authntest.RSAJWK(keyID, &key.PublicKey), ec.JWK()))
		source := []string{"STEGO_AUTHN_KEYS_URL=" + keys.url, "STEGO_AUTHN_CA_FILE=" + keys.caFile}
		t.Run("RS256 and ES256", func(t *testing.T) {
			s := start(t, mixedBinary, source...)
			for name, bearer := range map[string]string{
				"RS256 of the RSA key k1":   mint(t, issuer, "RS256", keyID, key),
				"ES256 of the P-256 key e1": mint(t, issuer, "ES256", "e1", ec),
			} {
				if got := s.status(bearer); got != http.StatusNotFound {
					t.Errorf("the service gave %d to %s, want 404 (accepted)", got, name)
				}
			}
			for name, bearer := range map[string]string{
				"ES256 that names the RSA key k1":                 mint(t, issuer, "ES256", keyID, ec),
				"RS256 that names the P-256 key e1":               mint(t, issuer, "RS256", "e1", key),
				"alg none with no signature":                      mint(t, issuer, "none", keyID, nil),
				"alg none over a valid RS256 signature":           noneOverRS256(t, issuer, keyID, key),
				"HS256 with the RSA public key as the secret":     mint(t, issuer, "HS256", keyID, publicPEM),
				"PS256 of the RSA key k1":                         mint(t, issuer, "PS256", keyID, key),
				"ES256 of an unpublished key with the kid e1":     mint(t, issuer, "ES256", "e1", unpublished),
				"ES256 of an unpublished key with an unknown kid": mint(t, issuer, "ES256", "e9", unpublished),
				"ES256 of the P-256 key with no kid":              mint(t, issuer, "ES256", "", ec),
				"ES256 of the P-256 key e1 for another issuer":    mint(t, "https://"+address+"/realms/other", "ES256", "e1", ec),
			} {
				if got := s.status(bearer); got != http.StatusUnauthorized {
					t.Errorf("the service gave %d to %s, want 401", got, name)
				}
			}
		})
		t.Run("the default, RS256 alone", func(t *testing.T) {
			s := start(t, urlBinary, source...)
			if got := s.status(mint(t, issuer, "RS256", keyID, key)); got != http.StatusNotFound {
				t.Errorf("the default service gave %d to RS256 of the RSA key k1, want 404 (accepted)", got)
			}
			if got := s.status(mint(t, issuer, "ES256", "e1", ec)); got != http.StatusUnauthorized {
				t.Errorf("the default service gave %d to ES256 of the published P-256 key e1, want 401", got)
			}
		})
	})
}
