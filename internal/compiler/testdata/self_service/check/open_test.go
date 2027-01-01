// Package opencheck runs two replicas of the generated service of TestSelfServiceWiring, which signs in with jwt-auth
// and whose people open their own tenants (ST-SUP-RC27-OC19), as an operator runs them: the migration job and then the
// service binary in every mode, against a local PostgreSQL server (STEGO_TEST_POSTGRES_DSN) and a local SpiceDB
// container (STEGO_TEST_SPICEDB). The issuer and the URL of its keys come from the deployment alone.
package opencheck

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"

	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"

	"example.com/shop/out/internal/stegoruntime"
	"example.com/shop/out/internal/tenancy"
)

const (
	audience = "notes"
	password = "open-check"
	basePath = "/api/notes/v1"
	// unqualified is the service-level resource of the whole service.
	unqualified = "notes"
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

func run(binary string, env []string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, binary, args...)
	cmd.Env = append(os.Environ(), env...)
	output, err := cmd.CombinedOutput()
	return string(output), err
}

// fixture is the database of the check and two running replicas on it.
type fixture struct {
	t      *testing.T
	ctx    context.Context
	admin  *sql.DB
	spice  v1.PermissionsServiceClient
	key    *authntest.Key
	issuer string
	a, b   string
	// claims changes the claims of the token of each request, when it is not nil.
	claims func(sub string, claims map[string]any)
	// migrate runs the migration job with more settings, and restart starts one more replica.
	migrate func(settings ...string) (string, error)
	restart func() string
	// mine is the last tenant that each person opened.
	mine map[string]string
}

// start makes a database with the roles of the tenancy component, runs the migration job of the binary and starts two
// replicas in every mode, until both answer /readyz.
func start(t *testing.T) *fixture {
	dsn, endpoint, spiceKey, binary := os.Getenv("STEGO_TEST_POSTGRES_DSN"), os.Getenv("STEGO_TEST_SPICEDB"), os.Getenv("STEGO_TEST_SPICEDB_KEY"), os.Getenv("STEGO_OPEN_BINARY")
	if dsn == "" || endpoint == "" || binary == "" {
		t.Fatal("the check needs STEGO_TEST_POSTGRES_DSN, STEGO_TEST_SPICEDB and STEGO_OPEN_BINARY: a missing result is not a pass")
	}
	root, err := sql.Open("pgx", dsn)
	must(t, err)
	t.Cleanup(func() { root.Close() })
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	name := "open_" + hex.EncodeToString(suffix)
	execAll(t, root, "CREATE DATABASE "+name)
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
	common := []string{"STEGO_SPICEDB_ENDPOINT=" + endpoint, "STEGO_SPICEDB_KEY_FILE=" + writeFile(t, "spicedb.key", []byte(spiceKey)),
		"STEGO_SPICEDB_INSECURE_LOOPBACK=1", "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1"}
	f := &fixture{t: t, ctx: context.Background(), admin: admin, key: authntest.NewKey(t, "k1"), mine: map[string]string{}}
	f.migrate = func(settings ...string) (string, error) {
		return run(binary, append(append(slices.Clone(common), "STEGO_MIGRATION_DATABASE_URL="+as(stegoruntime.OwnerRole)), settings...), "migrate")
	}
	if output, err := f.migrate(); err != nil {
		t.Fatalf("the migration job failed: %v\n%s", err, output)
	}
	keys := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(authntest.Document(f.key.JWK()))
	}))
	t.Cleanup(keys.Close)
	f.issuer = keys.URL + "/oauth2/openid/notes"
	ca := writeFile(t, "keys-ca.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: keys.Certificate().Raw}))
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()))
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	f.spice = v1.NewPermissionsServiceClient(conn)
	f.ctx = metadata.AppendToOutgoingContext(f.ctx, "authorization", "Bearer "+spiceKey)
	cursor, ring := make([]byte, 32), make([]byte, 32)
	_, _ = rand.Read(cursor)
	_, _ = rand.Read(ring)
	env := append(common, "DATABASE_URL="+as(stegoruntime.RuntimeRole), "STEGO_WORKER_DATABASE_URL="+as(stegoruntime.WorkerRole),
		"STEGO_RELAY_DATABASE_URL="+as(stegoruntime.RelayRole), "STEGO_QUERY_CURSOR_KEY_FILE="+writeFile(t, "cursor.key", cursor), "STEGO_SERVICE_VERSION=1.0.0",
		"STEGO_SECRET_KEY_RING_FILE="+writeFile(t, "key-ring", []byte("1 "+base64.StdEncoding.EncodeToString(ring)+"\n")),
		"STEGO_AUTHN_ISSUER="+f.issuer, "STEGO_AUTHN_AUDIENCE="+audience, "STEGO_AUTHN_KEYS_URL="+keys.URL+"/keys", "STEGO_AUTHN_CA_FILE="+ca,
		"STEGO_AUTHN_COMPANY_DOMAIN=email=email,verified=email_verified")
	f.a, f.b = replica(t, binary, env, firstModes...), replica(t, binary, env, firstModes...)
	f.restart = func() string { return replica(t, binary, env) }
	return f
}

// firstModes are the mode options of the two processes that start starts, or none for every mode.
var firstModes []string

// replica starts the binary with the options, in every mode when they name none, and gives its address.
func replica(t *testing.T, binary string, env []string, options ...string) string {
	t.Helper()
	port, log := freePort(t), &strings.Builder{}
	process := exec.Command(binary, options...)
	process.Env = append(append(os.Environ(), env...), "PORT="+port)
	process.Stdout, process.Stderr = log, log
	must(t, process.Start())
	exited := make(chan struct{})
	go func() { _ = process.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = process.Process.Signal(os.Interrupt)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			_ = process.Process.Kill()
			<-exited
		}
		if t.Failed() {
			t.Logf("service log:\n%s", log)
		}
	})
	base := "http://127.0.0.1:" + port
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		if response, err := http.Get(base + "/readyz"); err == nil {
			response.Body.Close()
			if response.StatusCode == http.StatusOK {
				return base
			}
		}
		select {
		case <-exited:
			t.Fatalf("the service stopped before it answered /readyz:\n%s", log)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the service does not answer /readyz")
		}
	}
}

// answer is the answer of the service: its status, its headers and the members of its body that the check reads.
type answer struct {
	status int
	header http.Header
	body   struct {
		Code     string            `json:"code"`
		TenantID string            `json:"tenant_id"`
		ID       string            `json:"id"`
		Text     string            `json:"text"`
		Items    []json.RawMessage `json:"items"`
	}
	text string
}

// token gives a token of the sign-in sub, which the person made now.
func (f *fixture) token(sub string) string {
	claims := authntest.Claims(f.issuer, audience, sub, time.Now())
	claims["auth_time"] = time.Now().Unix()
	if f.claims != nil {
		f.claims(sub, claims)
	}
	return authntest.Mint(f.t, authntest.Header("k1"), claims, f.key)
}

// send sends a request of the person sub to the replica base.
func (f *fixture) send(base, sub, method, path, body string, headers ...string) answer {
	f.t.Helper()
	request, err := http.NewRequest(method, base+basePath+path, strings.NewReader(body))
	must(f.t, err)
	request.Header.Set("Authorization", "Bearer "+f.token(sub))
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPost {
		key := make([]byte, 8)
		_, _ = rand.Read(key)
		request.Header.Set("Idempotency-Key", `"k-`+hex.EncodeToString(key)+`"`)
	}
	if method == http.MethodPut || method == http.MethodDelete {
		request.Header.Set("If-Match", `"1"`) // No check changes a row twice.
	}
	for _, h := range headers {
		name, value, _ := strings.Cut(h, ": ")
		request.Header.Set(name, value)
	}
	if request.Header.Get("If-None-Match") != "" {
		request.Header.Del("If-Match") // The first save of an upsert names no version.
	}
	response, err := http.DefaultClient.Do(request)
	must(f.t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(f.t, err)
	a := answer{status: response.StatusCode, header: response.Header, text: string(data)}
	_ = json.Unmarshal(data, &a.body)
	return a
}

func (f *fixture) open(base, sub string, headers ...string) answer {
	f.t.Helper()
	a := f.send(base, sub, http.MethodPost, "/stego/my-tenants", "", headers...)
	if a.status == http.StatusCreated {
		f.mine[sub] = a.body.TenantID
	}
	return a
}

// tenantOf gives the header that selects the tenant id.
func tenantOf(id string) string { return "Stego-Tenant: " + id }

// own sends a request of the person sub in the tenant that they opened.
func (f *fixture) own(base, sub, method, path, body string, headers ...string) answer {
	f.t.Helper()
	return f.send(base, sub, method, path, body, append(headers, tenantOf(f.mine[sub]))...)
}

// write touches or deletes a tuple of the unqualified service-level resource, as an operator does with zed, and gives
// the token of the write.
func (f *fixture) write(operation v1.RelationshipUpdate_Operation, relation, subject string) string {
	f.t.Helper()
	written, err := f.spice.WriteRelationships(f.ctx, &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{Operation: operation,
		Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "service", ObjectId: unqualified}, Relation: relation,
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: subject}}}}}})
	must(f.t, err)
	return written.GetWrittenAt().GetToken()
}

// settle is write that raises the revocation floor to the write, as raised does.
func (f *fixture) settle(operation v1.RelationshipUpdate_Operation, relation, subject string) {
	f.t.Helper()
	f.raised(func() string { return f.write(operation, relation, subject) })
}

// relate touches the relations and raises the revocation floor to them, as raised does.
func (f *fixture) relate(updates ...*v1.RelationshipUpdate) {
	f.t.Helper()
	f.raised(func() string {
		written, err := f.spice.WriteRelationships(f.ctx, &v1.WriteRelationshipsRequest{Updates: updates})
		must(f.t, err)
		return written.GetWrittenAt().GetToken()
	})
}

// raised runs a write at SpiceDB, which gives its token, and raises the revocation floor to it, both under the lock of
// the floor, as the relay does. SpiceDB may answer two checks at the same floor from two states, so without it a check
// may not see the write, also after one that saw it.
func (f *fixture) raised(write func() string) {
	f.t.Helper()
	tx, err := f.admin.Begin()
	must(f.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec("SELECT token FROM stego.authz_floor WHERE only_row FOR UPDATE")
	must(f.t, err)
	token, err := authz.NewToken(write())
	must(f.t, err)
	_, err = tx.Exec("UPDATE stego.authz_floor SET token = $1, sequence = sequence + 1 WHERE only_row", token.Text())
	must(f.t, err)
	must(f.t, tx.Commit())
}

// subject is the subject ID of the person sub: their account, which it makes when no act made it before.
func (f *fixture) subject(sub string) (account string) {
	f.t.Helper()
	must(f.t, f.admin.QueryRow("SELECT stego.stego_ensure_account($1, $2)", f.issuer, sub).Scan(&account))
	return account
}

// tuples gives each tuple of the type service, as id#relation@subject.
func (f *fixture) tuples() []string {
	f.t.Helper()
	stream, err := f.spice.ReadRelationships(f.ctx, &v1.ReadRelationshipsRequest{
		Consistency:        &v1.Consistency{Requirement: &v1.Consistency_FullyConsistent{FullyConsistent: true}},
		RelationshipFilter: &v1.RelationshipFilter{ResourceType: "service"}})
	must(f.t, err)
	var out []string
	for {
		r, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			slices.Sort(out)
			return out
		}
		must(f.t, err)
		out = append(out, r.Relationship.Resource.ObjectId+"#"+r.Relationship.Relation+"@"+r.Relationship.Subject.Object.ObjectId)
	}
}

// eventually waits until ok holds, for at most 30 s: a decision at the floor can be some seconds behind a tuple that
// zed wrote.
func (f *fixture) eventually(what string, ok func() bool) {
	f.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); !ok(); time.Sleep(200 * time.Millisecond) {
		if time.Now().After(deadline) {
			f.t.Fatalf("not within 30 s: %s", what)
		}
	}
}

// listed counts the active tenants of the person sub.
func (f *fixture) listed(sub string) (n int) {
	f.t.Helper()
	must(f.t, f.admin.QueryRow(`SELECT count(*) FROM stego.stego_members m JOIN stego.stego_tenants t USING (tenant_id)
 JOIN stego.stego_sign_ins s ON m.person = 'user:' || s.account_id WHERE s.issuer = $1 AND s.subject = $2 AND t.retired_at IS NULL`, f.issuer, sub).Scan(&n))
	return n
}

// tenants counts the tenants of the list.
func (f *fixture) tenants() (n int) {
	f.t.Helper()
	must(f.t, f.admin.QueryRow("SELECT count(*) FROM stego.stego_tenants").Scan(&n))
	return n
}

func TestOpen(t *testing.T) {
	f := start(t)
	const touch, remove = v1.RelationshipUpdate_OPERATION_TOUCH, v1.RelationshipUpdate_OPERATION_DELETE
	closed := t.Run("ST-SUP-RC27-OC19-T09 With no tuple of the opening relation nobody opens a tenant, and a deleted tuple stops new openings", func(t *testing.T) {
		if a := f.open(f.a, "ann"); a.status != http.StatusNotFound || f.listed("ann") != 0 {
			t.Fatalf("with no tuple the opening answered %d %s and left %d tenants, want 404 and none", a.status, a.text, f.listed("ann"))
		}
		f.write(touch, "opener", "*")
		f.eventually("the opening of zoe after the tuple opener@user:*", func() bool { return f.open(f.a, "zoe").status == http.StatusCreated })
		f.write(remove, "opener", "*")
		// Each try is a new person, so an opening that a decision before the delete allowed does not end the wait.
		n := 0
		f.eventually("a refused opening after the tuple is deleted", func() bool {
			n++
			return f.open(f.a, fmt.Sprintf("late-%d", n)).status != http.StatusCreated
		})
		f.settle(remove, "opener", "*")
		if a := f.open(f.b, "ann"); a.status != http.StatusNotFound || f.listed("ann") != 0 {
			t.Fatalf("after the tuple is deleted the opening answered %d %s, want 404", a.status, a.text)
		}
		// The tenants that are open stay open.
		if a := f.own(f.b, "zoe", http.MethodGet, "/notes", ""); a.status != http.StatusOK {
			t.Fatalf("the open tenant of zoe answered %d %s, want 200", a.status, a.text)
		}
		// Only the openings of the checks below count in the hour.
		execAll(t, f.admin, "UPDATE stego.stego_tenants SET provisioned_at = now() - interval '2 hours'")
		f.write(touch, "opener", "*")
		f.eventually("the grant to open a tenant", func() bool { return f.open(f.b, "yan").status == http.StatusCreated })
		f.settle(touch, "opener", "*")
	})
	if !closed {
		return
	}

	var note string
	t.Run("ST-SUP-RC27-OC19-T07 A person opens a tenant, creates a row in it and reads it, and a second person reads nothing of it", func(t *testing.T) {
		// The other replica refuses ann before the opening, and must admit them at once after it (ST-SUP-RC27-OC11).
		if a := f.send(f.b, "ann", http.MethodGet, "/notes", "", tenantOf(f.mine["yan"])); a.status != http.StatusForbidden || a.body.Code != "tenant.not_provisioned" {
			t.Fatalf("before the opening the other replica answered %d %s, want 403 tenant.not_provisioned", a.status, a.text)
		}
		opened := f.open(f.a, "ann", "Prefer: wait=20")
		if opened.status != http.StatusCreated || len(opened.body.TenantID) != 36 || strings.Contains(opened.body.TenantID, "ann") || opened.header.Get("Preference-Applied") == "" {
			t.Fatalf("the opening answered %d %s %v, want 201 with a random tenant ID after the wait for the grant", opened.status, opened.text, opened.header)
		}
		created := f.own(f.b, "ann", http.MethodPost, "/notes", `{"text":"mine"}`)
		if created.status != http.StatusCreated || created.body.ID == "" {
			t.Fatalf("right after the opening the create on the other replica answered %d %s, want 201", created.status, created.text)
		}
		note = created.body.ID
		if a := f.own(f.a, "ann", http.MethodGet, "/notes/"+note, "", "Authz-Revocation-After: "+created.header.Get("Authz-Revocation-Location")); a.status != http.StatusOK || a.body.Text != "mine" {
			t.Fatalf("ann reads their note: %d %s, want 200", a.status, a.text)
		}
		if a := f.open(f.b, "bob", "Prefer: wait=20"); a.status != http.StatusCreated || a.body.TenantID == opened.body.TenantID {
			t.Fatalf("the opening of bob answered %d %s", a.status, a.text)
		}
		if a := f.own(f.b, "bob", http.MethodGet, "/notes/"+note, ""); a.status != http.StatusNotFound || strings.Contains(a.text, "mine") {
			t.Fatalf("bob reads the note of ann: %d %s, want 404", a.status, a.text)
		}
		// The ID of the tenant of ann gives bob nothing.
		if a := f.send(f.b, "bob", http.MethodGet, "/notes/"+note, "", tenantOf(f.mine["ann"])); a.status != http.StatusForbidden || a.body.Code != "tenant.not_provisioned" {
			t.Fatalf("bob names the tenant of ann: %d %s, want 403 tenant.not_provisioned", a.status, a.text)
		}
		if a := f.own(f.b, "bob", http.MethodDelete, "/notes/"+note, ""); a.status != http.StatusNotFound {
			t.Fatalf("bob deletes the note of ann: %d %s, want 404", a.status, a.text)
		}
		if a := f.own(f.a, "bob", http.MethodGet, "/notes", ""); a.status != http.StatusOK || len(a.body.Items) != 0 {
			t.Fatalf("the list of bob is %d %s, want no note", a.status, a.text)
		}
		if a := f.own(f.a, "ann", http.MethodGet, "/notes", ""); a.status != http.StatusOK || len(a.body.Items) != 1 {
			t.Fatalf("the list of ann is %d %s, want their note", a.status, a.text)
		}
		if a := f.open(f.a, "ann"); a.status != http.StatusConflict || a.body.Code != "tenant.limit" {
			t.Fatalf("a second opening of ann answered %d %s, want 409 tenant.limit", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T08 A person who may open a tenant cannot provision, retire or list tenants of the generated service", func(t *testing.T) {
		before := f.tenants()
		for _, c := range []struct{ method, path, body string }{
			{http.MethodPost, "/stego/tenants", `{"tenant_id":"eve","admins":[{"subject":"ann"}]}`},
			{http.MethodPost, "/stego/tenants/" + f.mine["bob"] + "/retire", ""}, {http.MethodPost, "/stego/tenants/" + f.mine["ann"] + "/retire", ""}, {http.MethodGet, "/stego/tenants", ""}} {
			if a := f.send(f.a, "ann", c.method, c.path, c.body); a.status != http.StatusNotFound {
				t.Errorf("%s %s of ann answered %d %s, want 404", c.method, c.path, a.status, a.text)
			}
		}
		if f.tenants() != before || f.listed("ann") != 1 || f.listed("bob") != 1 {
			t.Error("the refused calls changed the tenant list")
		}
		// The openings gave each person the admin relation of their own tenant, and nothing on the whole service.
		tuples := f.tuples()
		for _, tuple := range tuples {
			id, rest, _ := strings.Cut(tuple, "#")
			if id == unqualified && tuple != unqualified+"#opener@*" {
				t.Errorf("an opening gave %s on the service-level resource of the whole service", tuple)
			}
			for _, sub := range []string{"ann", "bob"} {
				if own := base64.RawURLEncoding.EncodeToString([]byte(f.mine[sub])) + "/"; strings.HasPrefix(id, own) && rest != "admin@"+f.subject(sub) {
					t.Errorf("the tenant of %s has the tuple %s", sub, tuple)
				}
			}
			if strings.HasSuffix(rest, "@"+f.subject("ann")) && !strings.HasPrefix(id, base64.RawURLEncoding.EncodeToString([]byte(f.mine["ann"]))+"/") {
				t.Errorf("ann holds %s outside their tenant", tuple)
			}
		}
		if n := len(tuples); n < 3 {
			t.Errorf("SpiceDB holds the tuples %v, want the opener and one administrator of each tenant", tuples)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T10 A body of the opening with a member is refused by the generated service", func(t *testing.T) {
		for _, body := range []string{`{"tenant_id":"bob"}`, `{"tenant_id":"eve"}`, `{"admins":[{"subject":"ann"}]}`} {
			if a := f.send(f.a, "eve", http.MethodPost, "/stego/my-tenants", body); a.status != http.StatusBadRequest || f.listed("eve") != 0 {
				t.Errorf("the body %s answered %d %s and left %d tenants, want 400 and none", body, a.status, a.text, f.listed("eve"))
			}
		}
		// yan, ann and bob opened a tenant in this hour, and per_hour is 4: eve is the last, and mallory waits.
		if a := f.send(f.a, "eve", http.MethodPost, "/stego/my-tenants", "{}"); a.status != http.StatusCreated || len(a.body.TenantID) != 36 {
			t.Errorf("the body {} answered %d %s, want 201", a.status, a.text)
		}
		if a := f.open(f.b, "mallory"); a.status != http.StatusServiceUnavailable || a.body.Code != "tenant.open_busy" || a.header.Get("Retry-After") == "" || f.listed("mallory") != 0 {
			t.Errorf("the opening over the limit answered %d %s %v, want 503 tenant.open_busy with Retry-After", a.status, a.text, a.header)
		}
	})

	t.Run("ST-SUP-RP14-LC15-T05 A service starts with openers and no operator, and the operator that the deployment names then retires a tenant", func(t *testing.T) {
		f.write(remove, "opener", "*")
		f.eventually("a refused opening after the tuple is deleted", func() bool { return f.open(f.a, "nils").status == http.StatusNotFound })
		// A list that names no issuer needs the issuer of the service, which this job does not get.
		if output, err := f.migrate(`STEGO_PROVISIONING_OPERATORS=[{"subject":"op"}]`); err == nil || !strings.Contains(output, "STEGO_AUTHN_ISSUER") {
			t.Fatalf("the job with no issuer gave %v, want a refusal that names STEGO_AUTHN_ISSUER:\n%s", err, output)
		}
		if output, err := f.migrate("STEGO_PROVISIONING_OPENERS=everyone"); err != nil {
			t.Fatalf("the job with openers and no operator: %v\n%s", err, output)
		}
		whole := func() []string {
			return slices.DeleteFunc(f.tuples(), func(s string) bool { return !strings.HasPrefix(s, unqualified+"#") })
		}
		if got := whole(); !slices.Equal(got, []string{unqualified + "#opener@*"}) {
			t.Fatalf("the service-level resource has the tuples %v, want the openers and no operator", got)
		}
		execAll(t, f.admin, "UPDATE stego.stego_tenants SET provisioned_at = now() - interval '2 hours'")
		c := f.restart()
		f.eventually("the opening of nils on a service with no operator", func() bool { return f.open(c, "nils").status == http.StatusCreated })
		if a := f.send(c, "op", http.MethodPost, "/stego/tenants/"+f.mine["nils"]+"/retire", ""); a.status != http.StatusNotFound {
			t.Fatalf("with no operator, a retire answered %d %s, want 404", a.status, a.text)
		}
		if output, err := f.migrate(`STEGO_PROVISIONING_OPERATORS=[{"subject":"op"}]`, "STEGO_AUTHN_ISSUER="+f.issuer); err != nil || strings.Contains(output, f.subject("op")) {
			t.Fatalf("the job with the first operator: %v\n%s", err, output)
		}
		if got := whole(); !slices.Equal(got, []string{unqualified + "#opener@*", unqualified + "#operator@" + f.subject("op")}) {
			t.Fatalf("the service-level resource has the tuples %v, want the openers and the operator", got)
		}
		f.eventually("the retire of the operator", func() bool {
			return f.send(c, "op", http.MethodPost, "/stego/tenants/"+f.mine["nils"]+"/retire", "").status == http.StatusOK
		})
		retired := f.mine["nils"]
		f.eventually("the refusal of a request in the retired tenant", func() bool {
			return f.own(c, "nils", http.MethodGet, "/notes", "").status == http.StatusForbidden
		})
		if a := f.open(c, "nils"); a.status != http.StatusCreated || a.body.TenantID == retired {
			t.Fatalf("a new opening after the retire answered %d %s, want 201 with another tenant", a.status, a.text)
		}
	})
}
