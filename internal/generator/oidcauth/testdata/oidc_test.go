// Package check runs a generated service of the runtime data path that signs in with oidc-auth or with rh-sso-auth,
// as an operator runs it: the migration job and then the service binary in the api mode, against a local
// PostgreSQL server (STEGO_TEST_POSTGRES_DSN), a local SpiceDB container (STEGO_TEST_SPICEDB) and a local OpenID
// Connect provider: the key server of authntest, which serves the discovery document and the key document of the
// issuer over TLS on 127.0.0.1 with its own certificate authority (ST-STD-LOCAL). It sends tokens of that provider
// over HTTP.
package check

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/shop/out/internal/stegoruntime"
	"example.com/shop/out/internal/tenancy"
)

const (
	audience = "orders-api"
	password = "oidc-check"
	// deploymentForm is the form of oidc-auth whose declaration states no issuer and no audience.
	deploymentForm = "oidc-auth-deployment"
	// moveForm is deploymentForm with the subject as the tenant, for a service whose provider gets a new address.
	moveForm = "oidc-auth-move"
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

// bearer sends the preshared key of the local SpiceDB server on each call.
type bearer string

func (b bearer) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(b)}, nil
}
func (bearer) RequireTransportSecurity() bool { return false }

// service is the running service, its provider and the keys of the provider.
type service struct {
	t        *testing.T
	provider *authntest.Server
	issuer   string
	rsa, ec  *authntest.Key
	es       *authntest.ECKey
	spice    *grpc.ClientConn
	admin    *sql.DB
	base     string
	env      []string
	binary   string
	log      *strings.Builder
	// stop stops the running service and waits for its end.
	stop func()
}

// start makes a database of its own with the roles of the tenancy component, runs the migration job, and starts the
// service in the api mode with the CA file of the provider, until it answers /livez. The declaration, or the
// deployment in the form that states no issuer, names the issuer on the address of STEGO_OIDC_ADDRESS, where the provider listens.
func start(t *testing.T) *service {
	dsn, endpoint, key := os.Getenv("STEGO_TEST_POSTGRES_DSN"), os.Getenv("STEGO_TEST_SPICEDB"), os.Getenv("STEGO_TEST_SPICEDB_KEY")
	binary, address, issuerPath := os.Getenv("STEGO_OIDC_BINARY"), os.Getenv("STEGO_OIDC_ADDRESS"), os.Getenv("STEGO_OIDC_ISSUER_PATH")
	if dsn == "" || endpoint == "" || binary == "" || address == "" || issuerPath == "" {
		t.Fatal("the check needs STEGO_TEST_POSTGRES_DSN, STEGO_TEST_SPICEDB, STEGO_OIDC_BINARY, STEGO_OIDC_ADDRESS and STEGO_OIDC_ISSUER_PATH: a missing result is not a pass")
	}
	s := &service{t: t, provider: authntest.NewServerAt(t, address), binary: binary, log: &strings.Builder{}}
	s.issuer = s.provider.Issuer(issuerPath)
	s.rsa, s.es = authntest.NewKey(t, "r1"), authntest.NewECKey(t, "e1")
	s.provider.Publish(s.rsa, s.es)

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
	name := "oidc_" + hex.EncodeToString(suffix)
	execAll(t, root, "CREATE DATABASE "+name)
	t.Cleanup(func() { _, _ = root.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)") })
	server, err := url.Parse(dsn)
	must(t, err)
	server.Path = "/" + name
	admin, err := sql.Open("pgx", server.String())
	must(t, err)
	t.Cleanup(func() { admin.Close() })
	s.admin = admin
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
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithPerRPCCredentials(bearer(key)))
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	s.spice = conn
	// The database is a loopback server with no TLS, which the adapter takes only in its loopback test mode.
	common := []string{"STEGO_SPICEDB_ENDPOINT=" + endpoint, "STEGO_SPICEDB_KEY_FILE=" + writeFile(t, "spicedb.key", []byte(key)),
		"STEGO_SPICEDB_INSECURE_LOOPBACK=1", "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1"}
	if r := run(binary, append(common, "STEGO_MIGRATION_DATABASE_URL="+as(stegoruntime.OwnerRole)), "migrate"); r.err != nil {
		t.Fatalf("the migration job failed: %v\n%s", r.err, r.output)
	}
	// The tenants of the tokens of the check are provisioned, so the tenant check of the generated service lets their
	// requests through (ST-SUP-RC27-OC11); this check proves the verifier, so the fixture adds them to the tenant list as
	// the administrator, not through Provision.
	execAll(t, admin, `INSERT INTO stego_tenants (tenant_id) VALUES ('org-1'), ('org-2'), ('u1'), ('u2') ON CONFLICT DO NOTHING`)
	cursor := make([]byte, 32)
	_, _ = rand.Read(cursor)
	s.env = append(common, "DATABASE_URL="+as(stegoruntime.RuntimeRole), "STEGO_MODE=api",
		"STEGO_AUTHN_CA_FILE="+s.provider.CAFile(t), "STEGO_QUERY_CURSOR_KEY_FILE="+writeFile(t, "cursor.key", cursor),
		"STEGO_SERVICE_VERSION=1.0.0", "STEGO_SECRET_KEY_RING_FILE="+writeFile(t, "key-ring", throwawayRing(t)))
	// The declaration of this form states no issuer and no audience, so the deployment gives both (ST-SUP-RC37-OC01).
	if form := os.Getenv("STEGO_OIDC_FORM"); form == deploymentForm || form == moveForm {
		s.env = append(s.env, "STEGO_AUTHN_ISSUER="+s.issuer, "STEGO_AUTHN_AUDIENCE="+audience)
	}
	s.serve()
	return s
}

// serve starts the service in the api mode with the settings given after those of the service, so a later value of a
// name wins, until it answers /livez.
func (s *service) serve(settings ...string) {
	t := s.t
	t.Helper()
	port := freePort(t)
	s.base = "http://127.0.0.1:" + port
	process := exec.Command(s.binary)
	process.Env = append(append(append(os.Environ(), s.env...), "PORT="+port), settings...)
	process.Stdout, process.Stderr = s.log, s.log
	must(t, process.Start())
	exited := make(chan struct{})
	go func() { _ = process.Wait(); close(exited) }()
	s.stop = func() {
		_ = process.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = process.Process.Kill()
			<-exited
		}
	}
	t.Cleanup(func() {
		s.stop()
		if t.Failed() {
			t.Logf("service log:\n%s", s.log)
		}
	})
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if response, err := http.Get(s.base + "/livez"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return
			}
		}
		select {
		case <-exited:
			t.Fatalf("the service stopped before it answered /livez:\n%s", s.log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("the service does not answer /livez:\n%s", s.log)
		}
	}
}

// runResult is the outcome of one run of the binary.
type runResult struct {
	err    error
	output string
}

func run(binary string, env []string, args ...string) runResult {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.CombinedOutput()
	return runResult{err: err, output: string(output)}
}

// claims are valid claims of the provider for the subject in the organization org, in the claim org_id.
func (s *service) claims(subject, org string) map[string]any {
	c := authntest.Claims(s.issuer, audience, subject, time.Now())
	c["exp"] = time.Now().Add(time.Hour).Unix()
	c["org_id"] = org
	c["preferred_username"] = "user-" + subject
	c["email"] = subject + "@example.com"
	return c
}

// token mints a token with the algorithm and the key ID, signed with the key.
func (s *service) token(alg, kid string, claims map[string]any, key any) string {
	return authntest.Mint(s.t, authntest.HeaderOf(alg, kid), claims, key)
}

// reply is one answer of the service.
type reply struct {
	status int
	body   []byte
}

// send sends one request with the bearer token, when it is not empty.
func (s *service) send(token, method, path, body string) reply {
	t := s.t
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, s.base+"/api/shop/v1"+path, reader)
	must(t, err)
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
		key := make([]byte, 16)
		_, _ = rand.Read(key)
		request.Header.Set("Idempotency-Key", `"`+hex.EncodeToString(key)+`"`)
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	return reply{status: response.StatusCode, body: data}
}

// accepted reports that the service took the token: a read of an order that does not exist reaches the handler and
// is answered 404, where a refused token is answered 401.
func (s *service) accepted(token string) bool {
	s.t.Helper()
	r := s.send(token, http.MethodGet, "/orders/00000000-0000-4000-8000-000000000000", "")
	if r.status != http.StatusNotFound && r.status != http.StatusUnauthorized {
		s.t.Fatalf("the read gave %d %s, want 404 or 401", r.status, r.body)
	}
	return r.status == http.StatusNotFound
}

// identity creates an order with the token, makes the subject of the token its owner in SpiceDB in the tenant of
// org, and reads it with the token and with the tokens of another tenant and another subject: only the first sees
// the order, so the verified identity holds the subject and the tenant of the token's claims.
func (s *service) identity(org, own, otherTenant, otherSubject string) {
	t := s.t
	t.Helper()
	created := s.send(own, http.MethodPost, "/orders", `{"sku":"a-1","qty":1}`)
	if created.status != http.StatusCreated {
		t.Fatalf("the create gave %d %s, want 201", created.status, created.body)
	}
	var order map[string]any
	must(t, json.Unmarshal(created.body, &order))
	id, _ := order["id"].(string)
	if id == "" {
		t.Fatalf("the create gave no id: %s", created.body)
	}
	tn, subject := s.principal(own)
	if tn.ID() != org {
		t.Fatalf("the token's tenant is %s, want %s", tn.ID(), org)
	}
	s.own(tn, id, subject, own)
	for name, token := range map[string]string{"another tenant": otherTenant, "another subject": otherSubject} {
		if r := s.send(token, http.MethodGet, "/orders/"+id, ""); r.status != http.StatusNotFound {
			t.Errorf("the read with the token of %s gave %d %s, want 404", name, r.status, r.body)
		}
	}
}

// own makes the subject the owner of the order id of the tenant in SpiceDB, and reads the order with the token until
// SpiceDB serves the grant.
func (s *service) own(tn tenant.Tenant, id, subject, token string) {
	t := s.t
	t.Helper()
	resourceID, err := authz.ResourceID(tn, id)
	must(t, err)
	_, err = v1.NewPermissionsServiceClient(s.spice).WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{
		Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
		Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "order", ObjectId: resourceID}, Relation: "owner",
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: subject}}}}}})
	must(t, err)
	var got reply
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if got = s.send(token, http.MethodGet, "/orders/"+id, ""); got.status == http.StatusOK {
			return
		}
	}
	t.Fatalf("the owner's read gave %d %s, want 200", got.status, got.body)
}

// principal is the tenant and the SpiceDB subject of the verified identity of the token, as the tenant and the
// authorization runtimes map it: the identity that a verifier of the same issuer and the provider's keys gives.
func (s *service) principal(token string) (tenant.Tenant, string) {
	t := s.t
	t.Helper()
	keys, err := authn.ParseKeys(authntest.Document(s.rsa.JWK(), s.es.JWK()))
	must(t, err)
	// The opt-in to an ID token changes no access token, so it maps the ID tokens of ST-SUP-RC37-OC02-T04 too.
	claim := "org_id"
	if os.Getenv("STEGO_OIDC_FORM") == moveForm {
		claim = "sub"
	}
	verifier, err := authn.New(authn.Settings{Issuer: s.issuer, Audience: audience, TenantClaim: claim, ProblemCode: "CHECK",
		Algorithms: []string{authn.AlgorithmRS256, authn.AlgorithmES256}, AcceptIDToken: true, Keys: keys})
	must(t, err)
	defer verifier.Stop()
	id, err := verifier.Verify(context.Background(), token)
	must(t, err)
	tn, err := tenant.New(tenant.Claim(id))
	must(t, err)
	principal, err := authz.Person("user", id)
	must(t, err)
	return tn, principal.Subject().ID
}

// idToken mints an ID token of the shape of tsidp for the subject in the organization org: RS256, the header typ JWT,
// aud an array of the one audience, the nonce of a sign-in and a tailnet claim, and no at_hash or c_hash
// (ST-SUP-Q218).
func (s *service) idToken(subject, org string) string {
	c := s.claims(subject, org)
	c["aud"], c["nonce"], c["tailnet"] = []string{audience}, "n-"+subject, "example.ts.net"
	return s.token("RS256", "r1", c, s.rsa)
}

// startFails runs the binary with the provider's discovery document set to the document, and gives the output of
// the failed start.
func (s *service) startFails(document []byte) runResult {
	s.provider.SetDiscovery(document)
	defer s.provider.SetDiscovery(nil)
	r := run(s.binary, append(append([]string{}, s.env...), "PORT="+freePort(s.t)))
	return r
}

// settingFails runs the binary with the settings given after those of the service, so a later value of a name wins,
// and fails the test unless the start is refused at the stage of the setting variable of oidc-auth with no value of a
// setting in the output.
func (s *service) settingFails(name, variable string, settings ...string) {
	s.t.Helper()
	r := run(s.binary, append(append(append([]string{}, s.env...), "PORT="+freePort(s.t)), settings...))
	if r.err == nil || !strings.Contains(r.output, `"stego.stage":"service.start.setting.oidc-auth.`+variable+`"`) ||
		strings.Contains(r.output, s.provider.Addr()) || strings.Contains(r.output, audience) || strings.Contains(r.output, "other.example.com") {
		s.t.Errorf("the start with %s gave %v, want a refusal at the stage of %s with no value:\n%s", name, r.err, variable, r.output)
	}
}

// refusals checks what every configuration of oidc-auth refuses: a token of another issuer, an expired token, a
// token of an unknown key, a token for another audience, PS256 and alg none; that a rotated key of the provider is
// taken after the cooldown of the key set with no second discovery fetch; and that a start with a discovery document
// of another issuer or with an http key set URL is refused at the stage service.start.authn.discovery, with no
// address in the failure record.
func (s *service) refusals(good map[string]any) {
	t := s.t
	t.Helper()
	other := s.claims("u1", "org-1")
	other["iss"] = "https://127.0.0.1:1/realms/shop"
	expired := s.claims("u1", "org-1")
	expired["iat"], expired["exp"] = time.Now().Add(-2*time.Hour).Unix(), time.Now().Add(-time.Hour).Unix()
	foreign := s.claims("u1", "org-1")
	foreign["aud"] = "billing-api"
	unknown := authntest.NewKey(t, "k9")
	if s.accepted(s.token("RS256", "k9", good, unknown)) {
		t.Error("a token of an unknown key was accepted")
	}
	// A token of an unknown key loads the key document again and starts the cooldown of the key set. The cooldown
	// thus starts before this time, and not at the start of the service, which is earlier (followup of PR #4).
	cooldown := time.Now()
	for name, token := range map[string]string{
		"a token of another issuer":    s.token("RS256", "r1", other, s.rsa),
		"an expired token":             s.token("RS256", "r1", expired, s.rsa),
		"a token for another audience": s.token("RS256", "r1", foreign, s.rsa),
		"a PS256 token":                s.token("PS256", "r1", good, s.rsa),
		"an alg none token":            s.token("none", "r1", good, nil),
	} {
		if s.accepted(token) {
			t.Errorf("%s was accepted", name)
		}
	}
	// Key rotation: the provider publishes the new key r2; after the cooldown of the key set, a token of r2 loads the
	// key document again, and not the discovery document.
	rotated := authntest.NewKey(t, "r2")
	s.provider.Publish(s.rsa, s.es, rotated)
	time.Sleep(time.Until(cooldown.Add(31 * time.Second)))
	if !s.accepted(s.token("RS256", "r2", good, rotated)) || s.provider.Discoveries() != 1 {
		t.Errorf("the token of the rotated key was refused, or the discovery document was read again (%d fetches)", s.provider.Discoveries())
	}
	for name, document := range map[string][]byte{
		"another issuer":      authntest.Discovery("https://127.0.0.1:1/realms/shop", s.provider.URL()),
		"an http key set URL": authntest.Discovery(s.issuer, strings.Replace(s.provider.URL(), "https:", "http:", 1)),
	} {
		r := s.startFails(document)
		if r.err == nil || !strings.Contains(r.output, `"stego.stage":"service.start.authn.discovery"`) || strings.Contains(r.output, s.provider.Addr()) {
			t.Errorf("the start with a discovery document of %s gave %v, want a refusal at the stage service.start.authn.discovery with no address:\n%s", name, r.err, r.output)
		}
	}
}

// move creates an order as the person u1 at the first address of the provider, moves the service to a second address,
// and sends the requests of u1 with tokens of that address: u1 has the same tenant, the same grants and the same actor
// of the audit record.
func (s *service) move() {
	t := s.t
	t.Helper()
	first, second, third := s.issuer, s.provider.Issuer("/realms/shop-2"), s.provider.Issuer("/realms/shop-3")
	token := func(issuer, subject string) string {
		c := s.claims(subject, "")
		c["iss"] = issuer
		delete(c, "org_id")
		return s.token("RS256", "r1", c, s.rsa)
	}
	created := s.send(token(first, "u1"), http.MethodPost, "/orders", `{"sku":"a-1","qty":1}`)
	if created.status != http.StatusCreated {
		t.Fatalf("the create at the first address gave %d %s, want 201", created.status, created.body)
	}
	var order struct{ ID string }
	must(t, json.Unmarshal(created.body, &order))
	// The grant of the owner, as the service of the first address gives it: the ID holds the first issuer.
	tn, subject := s.principal(token(first, "u1"))
	if named, err := authz.PersonSubject("user", first, "u1"); err != nil || subject != named.ID || tn.ID() != "u1" {
		t.Fatalf("the person u1 is %s in the tenant %s, %v, want %s in u1", subject, tn.ID(), err, named.ID)
	}
	s.own(tn, order.ID, subject, token(first, "u1"))
	s.stop()

	// A new address that nobody stated, and a third one under the statement for the second, start no service.
	pair := []string{"STEGO_AUTHN_ISSUER=" + second, "STEGO_AUTHN_KNOWN_AS=" + first, "STEGO_AUTHN_KNOWN_AS_FOR=" + second}
	s.settingFails("a new address that nobody stated", "STEGO_AUTHN_ISSUER", pair[0])
	s.settingFails("a third address under the statement for the second", "STEGO_AUTHN_KNOWN_AS_FOR", "STEGO_AUTHN_ISSUER="+third, pair[1], pair[2])

	s.serve(pair...)
	owner := token(second, "u1")
	if r := s.send(owner, http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusOK || !strings.Contains(string(r.body), order.ID) {
		t.Fatalf("the owner read the order at the second address with %d %s, want 200", r.status, r.body)
	}
	if r := s.send(owner, http.MethodPatch, "/orders/"+order.ID, `{"qty":7}`); r.status != http.StatusOK || !strings.Contains(string(r.body), `"qty":7`) {
		t.Errorf("the owner changed the order at the second address with %d %s, want 200 and qty 7", r.status, r.body)
	}
	if r := s.send(owner, http.MethodGet, "/orders", ""); r.status != http.StatusOK || !strings.Contains(string(r.body), order.ID) {
		t.Errorf("the list of the owner at the second address gave %d %s, want the order", r.status, r.body)
	}
	if r := s.send(token(second, "u2"), http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusNotFound {
		t.Errorf("a stranger read the order at the second address with %d %s, want 404", r.status, r.body)
	}
	for name, issuer := range map[string]string{"the first address": first, "a third address": third} {
		if r := s.send(token(issuer, "u1"), http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusUnauthorized {
			t.Errorf("a token of %s gave %d %s, want 401", name, r.status, r.body)
		}
	}
	var actors, rows int
	must(t, s.admin.QueryRow(`SELECT count(DISTINCT actor_id), count(*) FROM audit_event WHERE tenant_id = 'u1' AND outcome = 'ok'`).Scan(&actors, &rows))
	if actors != 1 || rows < 2 {
		t.Errorf("the audit record holds %d rows of %d actors for u1, want the create and the change of one actor", rows, actors)
	}
}

// signIn reads the public document that names the provider with no token: 404 with no public URL, and the document at
// its one path with one; the 401 of a request with no token is the same in both cases.
func (s *service) signIn() {
	t := s.t
	t.Helper()
	const public = "https://api.example.com/api/shop/v1"
	get := func(path string) (int, http.Header, string) {
		request, err := http.NewRequest(http.MethodGet, s.base+path, nil)
		must(t, err)
		request.Host = "evil.example"
		response, err := http.DefaultClient.Do(request)
		must(t, err)
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		must(t, err)
		return response.StatusCode, response.Header, string(body)
	}
	const well = "/.well-known/oauth-protected-resource"
	if status, _, body := get(well + "/api/shop/v1"); status != http.StatusNotFound || strings.Contains(body, s.issuer) {
		t.Errorf("the document with no public URL gave %d %s, want 404", status, body)
	}
	before, header, problem := get("/api/shop/v1/orders")
	s.settingFails("a public URL with a slash at its end", "STEGO_PUBLIC_URL", "STEGO_PUBLIC_URL="+public+"/")
	s.stop()

	s.serve("STEGO_PUBLIC_URL=" + public)
	status, headers, body := get(well + "/api/shop/v1")
	if want := `{"resource":"` + public + `","authorization_servers":["` + s.issuer + `"],"bearer_methods_supported":["header"]}`; status != http.StatusOK || body != want ||
		headers.Get("Access-Control-Allow-Origin") != "*" || headers.Get("Cache-Control") != "public, max-age=300" {
		t.Errorf("the document gave %d %v %s, want %s", status, headers, body, want)
	}
	if status, _, body := get(well); status != http.StatusNotFound {
		t.Errorf("the name with no path gave %d %s, want 404", status, body)
	}
	after, now, text := get("/api/shop/v1/orders")
	// The time of the answer is the one part of the problem that differs.
	stamp := regexp.MustCompile(`"timestamp":"[^"]*"`)
	if before != http.StatusUnauthorized || after != before || now.Get("WWW-Authenticate") != header.Get("WWW-Authenticate") ||
		len(stamp.FindAllString(text, -1)) != 1 || stamp.ReplaceAllString(text, "") != stamp.ReplaceAllString(problem, "") {
		t.Errorf("a request with no token gave %d %q %s, want %d %q %s", after, now.Get("WWW-Authenticate"), text, before, header.Get("WWW-Authenticate"), problem)
	}
}

// change runs the service in the days after a move, with the first address of the provider as the former issuer for a
// short time: a person reads their order with a token of each address, and from the end time on the same running
// service refuses the token of the first one.
func (s *service) change() {
	t := s.t
	t.Helper()
	first, second := s.issuer, s.provider.Issuer("/realms/shop-2")
	token := func(issuer, subject string) string {
		c := s.claims(subject, "")
		c["iss"] = issuer
		delete(c, "org_id")
		return s.token("RS256", "r1", c, s.rsa)
	}
	s.stop()
	moved := []string{"STEGO_AUTHN_ISSUER=" + second, "STEGO_AUTHN_KNOWN_AS=" + first, "STEGO_AUTHN_KNOWN_AS_FOR=" + second}
	s.settingFails("a former issuer for 91 days", "STEGO_AUTHN_FORMER_UNTIL", append(moved, "STEGO_AUTHN_FORMER_ISSUER="+first,
		"STEGO_AUTHN_FORMER_UNTIL="+time.Now().Add(91*24*time.Hour).UTC().Format(time.RFC3339))...)
	until := time.Now().Add(20 * time.Second).Truncate(time.Second)
	s.serve(append(moved, "STEGO_AUTHN_FORMER_ISSUER="+first, "STEGO_AUTHN_FORMER_UNTIL="+until.UTC().Format(time.RFC3339))...)

	before, now := token(first, "u1"), token(second, "u1")
	created := s.send(before, http.MethodPost, "/orders", `{"sku":"a-2","qty":1}`)
	if created.status != http.StatusCreated {
		t.Fatalf("the create with a token of the former address gave %d %s, want 201", created.status, created.body)
	}
	var order struct{ ID string }
	must(t, json.Unmarshal(created.body, &order))
	tn, subject := s.principal(before)
	s.own(tn, order.ID, subject, before)
	for name, token := range map[string]string{"former": before, "present": now} {
		if r := s.send(token, http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusOK || !strings.Contains(string(r.body), order.ID) {
			t.Errorf("the owner read the order with a token of the %s address with %d %s, want 200", name, r.status, r.body)
		}
	}
	if r := s.send(token(first, "u2"), http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusNotFound {
		t.Errorf("a stranger of the former address read the order with %d %s, want 404", r.status, r.body)
	}
	if time.Now().After(until) {
		t.Fatal("the check took longer than the time of the former issuer")
	}
	time.Sleep(time.Until(until) + 100*time.Millisecond)
	if r := s.send(before, http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusUnauthorized {
		t.Errorf("after the end time a token of the former address gave %d %s, want 401", r.status, r.body)
	}
	if r := s.send(now, http.MethodGet, "/orders/"+order.ID, ""); r.status != http.StatusOK {
		t.Errorf("after the end time a token of the present address gave %d %s, want 200", r.status, r.body)
	}
}

func TestOIDC(t *testing.T) {
	s := start(t)
	form := os.Getenv("STEGO_OIDC_FORM")
	t.Logf("the provider %s serves the form %s", s.issuer, form)
	good := s.claims("u1", "org-1")
	switch form {
	case "oidc-auth":
		t.Run("ST-SUP-RC37-OC01-T01 A provider is found through its discovery document, and a mismatched document is refused", func(t *testing.T) {
			s.t = t
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) || s.provider.Discoveries() != 1 {
				t.Fatalf("the token was not accepted after one discovery fetch (%d fetches)", s.provider.Discoveries())
			}
			s.refusals(good)
		})
		t.Run("ST-SUP-RC37-OC02-T01 A token for another audience or with another algorithm is refused", func(t *testing.T) {
			s.t = t
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) || !s.accepted(s.token("ES256", "e1", good, s.es)) {
				t.Fatal("an RS256 or ES256 token for orders-api was refused")
			}
			foreign := s.claims("u1", "org-1")
			foreign["aud"] = "billing-api"
			if s.accepted(s.token("RS256", "r1", foreign, s.rsa)) || s.accepted(s.token("PS256", "r1", good, s.rsa)) ||
				s.accepted(s.token("none", "r1", good, nil)) {
				t.Error("a token for another audience, with PS256 or with alg none was accepted")
			}
		})
		t.Run("ST-SUP-RC37-OC03-T01 The subject and the tenant come only from the declared claims", func(t *testing.T) {
			s.t = t
			missing := s.claims("u1", "org-1")
			delete(missing, "org_id")
			elsewhere := s.claims("u1", "org-1")
			delete(elsewhere, "org_id")
			elsewhere["tenant"] = "org-1"
			for name, token := range map[string]string{"no org_id": s.token("RS256", "r1", missing, s.rsa),
				"the tenant in another claim": s.token("RS256", "r1", elsewhere, s.rsa)} {
				if r := s.send(token, http.MethodGet, "/orders/00000000-0000-4000-8000-000000000000", ""); r.status != http.StatusUnauthorized {
					t.Errorf("the token with %s gave %d, want 401", name, r.status)
				}
			}
			s.identity("org-1", s.token("ES256", "e1", good, s.es), s.token("RS256", "r1", s.claims("u1", "org-2"), s.rsa),
				s.token("RS256", "r1", s.claims("u2", "org-1"), s.rsa))
		})
		t.Run("ST-SUP-RC37-OC02-T04 An ID token is refused with 401 when the declaration does not opt in", func(t *testing.T) {
			s.t = t
			if r := s.send(s.idToken("u1", "org-1"), http.MethodGet, "/orders/00000000-0000-4000-8000-000000000000", ""); r.status != http.StatusUnauthorized {
				t.Fatalf("the ID token gave %d %s, want 401", r.status, r.body)
			}
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) {
				t.Fatal("the access token was refused")
			}
		})
		t.Run("ST-SUP-RC37-OC01-T04 A setting that differs from a stated issuer or audience refuses the start", func(t *testing.T) {
			s.t = t
			s.settingFails("another issuer", "STEGO_AUTHN_ISSUER", "STEGO_AUTHN_ISSUER=https://other.example.com/realms/shop")
			s.settingFails("another audience", "STEGO_AUTHN_AUDIENCE", "STEGO_AUTHN_AUDIENCE=other.example.com")
		})
	case deploymentForm:
		t.Run("ST-SUP-RC37-OC01-T03 The service finds the provider that the deployment names, and refuses to start without the setting", func(t *testing.T) {
			s.t = t
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) || !s.accepted(s.token("ES256", "e1", good, s.es)) || s.provider.Discoveries() != 1 {
				t.Fatalf("a token of the provider of the setting was not accepted after one discovery fetch (%d fetches)", s.provider.Discoveries())
			}
			s.settingFails("no issuer", "STEGO_AUTHN_ISSUER", "STEGO_AUTHN_ISSUER=")
			s.settingFails("no audience", "STEGO_AUTHN_AUDIENCE", "STEGO_AUTHN_AUDIENCE=")
			s.refusals(good)
		})
		t.Run("ST-SUP-RP14-LC16-T06 An app with no token finds the provider of the service, and the 401 stays as it is", func(t *testing.T) {
			s.t = t
			s.signIn()
		})
	case moveForm:
		t.Run("ST-SUP-RP13-LC25-T06 A person whose provider moved reads and changes their own rows as before, and a stranger does not", func(t *testing.T) {
			s.t = t
			s.move()
		})
		t.Run("ST-SUP-RP13-LC26-T08 In the days of a move a person reads their rows with a token of each address, and the running service refuses the former one at its end time", func(t *testing.T) {
			s.t = t
			s.change()
		})
	case "oidc-auth-id-token":
		t.Run("ST-SUP-RC37-OC02-T04 An ID token with a nonce passes with 200 when the declaration states accept_id_token, and an ID token of two audiences is refused with 401", func(t *testing.T) {
			s.t = t
			// The owner creates and reads an order with an ID token: 201, then 200 (identity checks the tenant and
			// the subject of the token as well).
			s.identity("org-1", s.idToken("u1", "org-1"), s.idToken("u1", "org-2"), s.idToken("u2", "org-1"))
			two := s.claims("u1", "org-1")
			two["aud"], two["nonce"] = []string{audience, "billing-api"}, "n-u1"
			other := s.claims("u1", "org-1")
			other["azp"], other["nonce"] = "billing-web", "n-u1"
			logout := s.claims("u1", "org-1")
			logout["events"] = map[string]any{"http://schemas.openid.net/event/backchannel-logout": map[string]any{}}
			for name, claims := range map[string]map[string]any{"two audiences": two, "an azp of another client": other, "a logout token": logout} {
				if r := s.send(s.token("RS256", "r1", claims, s.rsa), http.MethodGet, "/orders/00000000-0000-4000-8000-000000000000", ""); r.status != http.StatusUnauthorized {
					t.Errorf("the ID token with %s gave %d %s, want 401", name, r.status, r.body)
				}
			}
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) {
				t.Error("the access token was refused under the opt-in")
			}
		})
	case "rh-sso-auth":
		t.Run("ST-SUP-RC21-OC15-T01 A service with rh-sso-auth on the runtime data path gets the oidc-auth verifier with the Red Hat SSO settings", func(t *testing.T) {
			s.t = t
			if !strings.HasSuffix(s.issuer, "/auth/realms/redhat-external") {
				t.Fatalf("the issuer %s is not of the Red Hat SSO form", s.issuer)
			}
			if !s.accepted(s.token("RS256", "r1", good, s.rsa)) || s.provider.Discoveries() != 1 {
				t.Fatalf("the Red Hat SSO token was not accepted after one discovery fetch (%d fetches)", s.provider.Discoveries())
			}
			missing := s.claims("u1", "org-1")
			delete(missing, "org_id")
			for name, token := range map[string]string{"ES256, which Red Hat SSO does not sign with": s.token("ES256", "e1", good, s.es),
				"no org_id": s.token("RS256", "r1", missing, s.rsa)} {
				if s.accepted(token) {
					t.Errorf("the token with %s was accepted", name)
				}
			}
			s.identity("org-1", s.token("RS256", "r1", good, s.rsa), s.token("RS256", "r1", s.claims("u1", "org-2"), s.rsa),
				s.token("RS256", "r1", s.claims("u2", "org-1"), s.rsa))
			s.refusals(good)
		})
	default:
		t.Fatalf("STEGO_OIDC_FORM is %q, want oidc-auth, oidc-auth-deployment, oidc-auth-move, oidc-auth-id-token or rh-sso-auth", form)
	}
}

// throwawayRing gives a key ring of one new random key: the Order of the fixture has secret fields, whose key ring
// the service reads at start (ST-SUP-RP14-LC12). The key lives in a file of the test folder that the test removes.
func throwawayRing(t *testing.T) []byte {
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	return []byte("1 " + base64.StdEncoding.EncodeToString(key) + "\n")
}
