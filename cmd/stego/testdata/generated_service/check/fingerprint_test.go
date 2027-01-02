// Package servicecheck runs a service that stego generates from ST-DECL-TD02, changed for each check, as an operator
// runs it: the migration job and then the service binary, against a local PostgreSQL server (STEGO_TEST_POSTGRES_DSN)
// and a local SpiceDB server (STEGO_TEST_SPICEDB), and calls its collections over HTTP.
package servicecheck

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"

	"example.com/fills/out/internal/stegoruntime"
	"example.com/fills/out/internal/tenancy"
)

const (
	issuer   = "https://issuer.example.test/realms/todo"
	audience = "todo-svc"
	password = "service-check"
	base     = "/api/todo/v1"
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func writeFile(t *testing.T, name string, data []byte) string {
	file := filepath.Join(t.TempDir(), name)
	must(t, os.WriteFile(file, data, 0o600))
	return file
}

// lockedBuffer is the log of the service binary, which its two output streams write at once.
type lockedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// service is the running generated service: its database, its token key and its address. login opens a new
// connection to its database as one of its roles.
type service struct {
	t     *testing.T
	admin *sql.DB
	spice *grpc.ClientConn
	key   *authntest.Key
	base  string
	log   *lockedBuffer
	login func(role string) error
	// run starts the binary with the arguments beside the running one, such as its controller, until the check ends.
	run func(args ...string)
}

// start makes a database of its own with the roles of the tenancy component, runs the migration job of the binary on
// it, and starts the binary until it answers /readyz. The database and SpiceDB are on the loopback address, which the
// loopback test modes of the adapters take with no TLS.
func start(t *testing.T) *service {
	return startWith(t, os.Getenv("STEGO_TEST_SPICEDB"))
}

// beforeMigration, when a check sets it, runs before the first migration job of startWith, with the job to run.
var beforeMigration func(s *service, migrate func() ([]byte, error))

// serveModes, when a check sets it, is the arguments of the binary that startWith starts, which runs every mode without them.
var serveModes []string

// startWith is start with the service and the check reaching SpiceDB at endpoint, such as a proxy in front of the
// server of STEGO_TEST_SPICEDB.
func startWith(t *testing.T, endpoint string) *service {
	dsn, binary := os.Getenv("STEGO_TEST_POSTGRES_DSN"), os.Getenv("STEGO_SERVICE_BINARY")
	if dsn == "" || endpoint == "" || binary == "" {
		t.Fatal("the check needs STEGO_TEST_POSTGRES_DSN, STEGO_TEST_SPICEDB and STEGO_SERVICE_BINARY: a missing result is not a pass")
	}
	server, err := url.Parse(dsn)
	must(t, err)
	named := *server
	q := named.Query()
	q.Set("application_name", checkName(t))
	named.RawQuery = q.Encode()
	root, err := sql.Open("pgx", named.String())
	must(t, err)
	t.Cleanup(func() { root.Close() })
	roles := []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole}
	// The roles belong to the whole server, and the role migration makes each one NOLOGIN. A check of a service with the
	// same name that runs at the same time would thus take the login of this check away, so one check at a time holds
	// the roles. The lock ends with its connection, after the cleanup below drops the roles.
	lock, err := root.Conn(context.Background())
	must(t, err)
	t.Cleanup(func() { _ = lock.Close() })
	_, err = lock.ExecContext(context.Background(), "SELECT pg_advisory_lock(hashtextextended($1, 0))", stegoruntime.OwnerRole)
	must(t, err)
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	name := "service_" + hex.EncodeToString(suffix)
	if _, err := root.Exec("CREATE DATABASE " + name); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := root.Exec("DROP DATABASE IF EXISTS " + name + " WITH (FORCE)"); err != nil {
			t.Errorf("drop the database %s: %v", name, err)
		}
		for _, role := range roles {
			_, _ = root.Exec("DROP ROLE IF EXISTS " + quote(role))
		}
	})
	u := *server
	u.Path = "/" + name
	s := &service{t: t, log: &lockedBuffer{}, key: authntest.NewKey(t, "k1")}
	s.admin, err = sql.Open("pgx", u.String())
	must(t, err)
	t.Cleanup(func() { s.admin.Close() })
	if _, err := s.admin.Exec(tenancy.Roles); err != nil {
		t.Fatalf("the roles of the tenancy component: %v", err)
	}
	for _, role := range roles {
		if _, err := s.admin.Exec("ALTER ROLE " + quote(role) + " LOGIN PASSWORD '" + password + "'"); err != nil {
			t.Fatal(err)
		}
	}
	as := func(role string) string {
		v := u
		v.User = url.UserPassword(role, password)
		q := v.Query()
		q.Set("sslmode", "disable")
		v.RawQuery = q.Encode()
		return v.String()
	}
	s.login = func(role string) error {
		db, err := sql.Open("pgx", as(role))
		if err != nil {
			return err
		}
		defer db.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return db.PingContext(ctx)
	}
	spiceKey := os.Getenv("STEGO_TEST_SPICEDB_KEY")
	s.spice, err = grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithPerRPCCredentials(bearer(spiceKey)))
	must(t, err)
	t.Cleanup(func() { s.spice.Close() })
	env := append(serviceEnviron(), "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1", "STEGO_SPICEDB_ENDPOINT="+endpoint,
		"STEGO_SPICEDB_KEY_FILE="+writeFile(t, "spicedb.key", []byte(spiceKey)), "STEGO_SPICEDB_INSECURE_LOOPBACK=1")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	migrate := func() ([]byte, error) {
		job := exec.CommandContext(ctx, binary, "migrate")
		job.Env = append(env, "STEGO_MIGRATION_DATABASE_URL="+as(stegoruntime.OwnerRole))
		return job.CombinedOutput()
	}
	if beforeMigration != nil {
		beforeMigration(s, migrate)
	}
	if output, err := migrate(); err != nil {
		t.Fatalf("the migration job failed: %v\n%s", err, output)
	}
	cursor := make([]byte, 32)
	_, _ = rand.Read(cursor)
	port := freePort(t)
	s.base = "http://127.0.0.1:" + port
	ring := make([]byte, 32)
	_, err = rand.Read(ring)
	must(t, err)
	env = append(env, "STEGO_SECRET_KEY_RING_FILE="+writeFile(t, "ring", []byte("1 "+base64.StdEncoding.EncodeToString(ring))), "DATABASE_URL="+as(stegoruntime.RuntimeRole),
		"STEGO_WORKER_DATABASE_URL="+as(stegoruntime.WorkerRole), "STEGO_RELAY_DATABASE_URL="+as(stegoruntime.RelayRole),
		"STEGO_AUTHN_KEYS_FILE="+writeFile(t, "keys.json", authntest.Document(s.key.JWK())),
		"STEGO_AUTHN_ISSUER="+issuer, "STEGO_AUTHN_AUDIENCE="+audience,
		"STEGO_QUERY_CURSOR_KEY_FILE="+writeFile(t, "cursor.key", cursor), "STEGO_SERVICE_VERSION=1.0.0")
	begin := func(port string, args ...string) <-chan struct{} {
		process := exec.Command(binary, args...)
		process.Env = append(slices.Clone(env), "PORT="+port)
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
		return exited
	}
	s.run = func(args ...string) { begin(freePort(t), args...) }
	exited := begin(port, serveModes...)
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		response, err := http.Get(s.base + "/readyz")
		if err == nil {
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
			t.Fatalf("the service does not answer /readyz: %v\n%s", err, s.log)
		}
	}
}

// serviceEnviron is the environment of the test without the variables that the environment guard of the service
// refuses (the TLS trust of the Go standard library, the pgx and the grpc-go variables), which the machine of the
// test can set for tools of its own. The service gets only the settings that an operator gives it.
func serviceEnviron() []string {
	var env []string
	for _, entry := range os.Environ() {
		name, _, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(name, "SSL_CERT_") || strings.HasPrefix(name, "PG") || strings.HasPrefix(name, "GRPC_") {
			continue
		}
		env = append(env, entry)
	}
	return env
}

// freePort gives a free port of the loopback address.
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

// caller is one caller of a tenant: its token, its tenant and its subject in SpiceDB.
type caller struct {
	token   string
	tenant  tenant.Tenant
	subject string
}

// as mints a token for subject in tenantID, and adds the tenant to the tenant list as the administrator, so the
// tenant check of the service lets its requests through. The checks of this file prove the fingerprint, not the
// provisioning.
func (s *service) as(subject, tenantID string) caller {
	t := s.t
	if _, err := s.admin.Exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING`, tenantID); err != nil {
		t.Fatalf("provision the tenant %s of the check: %v", tenantID, err)
	}
	claims := authntest.Claims(issuer, audience, subject, time.Now())
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	c := caller{token: authntest.Mint(t, authntest.Header("k1"), claims, s.key)}
	keys, err := authn.ParseKeys(authntest.Document(s.key.JWK()))
	must(t, err)
	verifier, err := authn.New(authn.Settings{Issuer: issuer, Audience: audience, ProblemCode: "CHECK", Keys: keys, Accounts: accounttest.Source(t)})
	must(t, err)
	defer verifier.Stop()
	id, err := accounttest.Verified(t, verifier, c.token)
	must(t, err)
	accounttest.Give(t, s.admin, "stego", id)
	c.tenant = tenanttest.Tenant(t, tenantID)
	principal, err := authz.Person("user", id)
	must(t, err)
	c.subject = principal.Subject().ID
	if _, err := s.admin.Exec(`INSERT INTO stego.stego_members (person, tenant_id) VALUES ($1, $2) ON CONFLICT DO NOTHING`, "user:"+c.subject, tenantID); err != nil {
		t.Fatalf("add %s to the tenant %s of the check: %v", subject, tenantID, err)
	}
	return c
}

// writeRelation writes one relation in SpiceDB and raises the revocation floor to that write, both under the lock of the
// floor, as the relay of the service does. The service checks at least as fresh as the floor. So without the second
// step, a check after an earlier round of the relay may read a state from before the relation.
func (s *service) writeRelation(update *v1.RelationshipUpdate) {
	s.t.Helper()
	tx, err := s.admin.Begin()
	must(s.t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec("SELECT token FROM stego.authz_floor WHERE only_row FOR UPDATE")
	must(s.t, err)
	written, err := v1.NewPermissionsServiceClient(s.spice).WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{update}})
	must(s.t, err)
	token, err := authz.NewToken(written.GetWrittenAt().GetToken())
	must(s.t, err)
	_, err = tx.Exec("UPDATE stego.authz_floor SET token = $1, sequence = sequence + 1 WHERE only_row", token.Text())
	must(s.t, err)
	must(s.t, tx.Commit())
}

// relate writes the relation of a resource of the caller's tenant in SpiceDB to the caller.
func (s *service) relate(c caller, resourceType, id, relation string) {
	resourceID, err := authz.ResourceID(c.tenant, id)
	must(s.t, err)
	s.writeRelation(&v1.RelationshipUpdate{
		Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
		Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: resourceType, ObjectId: resourceID}, Relation: relation,
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: c.subject}}}})
}

// reply is one answer of the service.
type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) String() string { return fmt.Sprintf("%d %v %s", r.status, r.header, r.body) }

// send sends one request with the token in the header that TD02 declares, and with an Idempotency-Key when key is
// not empty. The change of a stored row names its version (ST-SUP-RC20-OC14).
func (s *service) send(c caller, method, path, key, body string, version ...int64) reply {
	t := s.t
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, s.base+base+path, reader)
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set(tenant.Header, c.tenant.ID())
	if key != "" {
		request.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	for _, v := range version {
		request.Header.Set("If-Match", fmt.Sprintf(`"%d"`, v))
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	return reply{status: response.StatusCode, header: response.Header, body: data}
}

// todos counts the stored Todo rows of the tenant with the title.
func (s *service) todos(tenantID, title string) int {
	s.t.Helper()
	var n int
	if err := s.admin.QueryRow(`SELECT count(*) FROM todos WHERE tenant_id = $1 AND title = $2`, tenantID, title).Scan(&n); err != nil {
		s.t.Fatalf("count the Todo rows: %v", err)
	}
	return n
}

// replayed tells whether the answer is a stored answer given again: the same status and body, byte for byte, as the
// first answer, and the mark of a replay.
func replayed(first, again reply) bool {
	return again.status == first.status && bytes.Equal(again.body, first.body) && again.header.Get("Idempotent-Replayed") == "true"
}

// transportHeaders are the headers that each answer sets of its own, which the service does not store with a
// response.
var transportHeaders = map[string]bool{"Date": true, "Content-Length": true, "Idempotent-Replayed": true}

func TestFingerprint(t *testing.T) {
	s := start(t)
	u1 := s.as("u1", "tenant-fingerprint")
	t.Run("ST-DECL-UC07-R04-T01 A replay with the same key, method, path and body gets the stored response byte for byte", func(t *testing.T) {
		body := `{"title":"replay me","done":false}`
		first := s.send(u1, http.MethodPost, "/todos", "K1", body)
		if first.status != http.StatusCreated {
			t.Fatalf("the first create gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/todos", "K1", body)
		if again.status != first.status || !bytes.Equal(again.body, first.body) {
			t.Fatalf("the replay gave %s, want the stored answer %s byte for byte", again, first)
		}
		if again.header.Get("Idempotent-Replayed") != "true" {
			t.Errorf("the replay has no Idempotent-Replayed: true: %v", again.header)
		}
		for name, values := range first.header {
			if transportHeaders[name] {
				continue
			}
			if got := again.header.Values(name); strings.Join(got, "\n") != strings.Join(values, "\n") {
				t.Errorf("the replay has the header %s %q, want the stored %q", name, got, values)
			}
		}
		if n := s.todos("tenant-fingerprint", "replay me"); n != 1 {
			t.Errorf("%d Todo rows are stored after the replay, want 1", n)
		}
	})
	t.Run("ST-DECL-UC07-R04-T02 The same key with another body is not a replay", func(t *testing.T) {
		first := s.send(u1, http.MethodPost, "/todos", "K2", `{"title":"a"}`)
		if first.status != http.StatusCreated {
			t.Fatalf("the first create gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/todos", "K2", `{"title":"b"}`)
		if replayed(first, again) || bytes.Equal(again.body, first.body) {
			t.Fatalf("the request with another body got the stored answer of the first: %s", again)
		}
		if n := s.todos("tenant-fingerprint", "a"); n != 1 {
			t.Errorf("%d Todo rows with the title a are stored, want 1", n)
		}
	})
	t.Run("ST-DECL-UC07-R04-T03 The same key on another path is not a replay", func(t *testing.T) {
		body := `{"title":"one path"}`
		first := s.send(u1, http.MethodPost, "/todos", "K3", body)
		if first.status != http.StatusCreated {
			t.Fatalf("the create on todos gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/archive", "K3", body)
		if replayed(first, again) || bytes.Equal(again.body, first.body) {
			t.Fatalf("the create on archive got the stored answer of todos: %s", again)
		}
	})
	t.Run("ST-DECL-UC07-R04-T04 The same key with another method is not a replay", func(t *testing.T) {
		created := s.send(u1, http.MethodPost, "/todos", "K4-create", `{"title":"to patch"}`)
		if created.status != http.StatusCreated {
			t.Fatalf("the create gave %s, want 201", created)
		}
		var todo struct {
			ID      string `json:"id"`
			Version int64  `json:"version"`
		}
		if err := json.Unmarshal(created.body, &todo); err != nil || todo.ID == "" {
			t.Fatalf("the create gave no id: %v %s", err, created.body)
		}
		// u1 owns the Todo, so the PATCH and the command touch-todo pass their edit check.
		s.relate(u1, "todo", todo.ID, "owner")
		body := `{"title":"to patch","done":true}`
		patched := s.send(u1, http.MethodPatch, "/todos/"+todo.ID, "K4", body, todo.Version)
		if patched.status != http.StatusOK {
			t.Fatalf("the patch gave %s, want 200", patched)
		}
		// The POST has the same key, path and body: only the method differs. The command touch-todo serves it, so the
		// request reaches the idempotency check and is not refused by routing.
		posted := s.send(u1, http.MethodPost, "/todos/"+todo.ID, "K4", body)
		if posted.status == http.StatusMethodNotAllowed || posted.status == http.StatusNotFound {
			t.Fatalf("the POST on the Todo's path did not reach the command touch-todo: %s", posted)
		}
		if replayed(patched, posted) || bytes.Equal(posted.body, patched.body) {
			t.Fatalf("the POST on the Todo's path got the stored answer of the PATCH: %s", posted)
		}
		t.Logf("the POST with the key of the PATCH gave %s", posted)
	})
}

// checkName is the application name of the connections of the check of t to the PostgreSQL server, which tells its
// backends from those of other checks in pg_stat_activity: a hash of the name of the test, as the server keeps 63
// bytes of an application name only. It has no space, which the query of a URL would encode as a plus sign that pgx
// does not decode.
func checkName(t *testing.T) string {
	sum := sha256.Sum256([]byte(t.Name()))
	return "servicecheck-" + hex.EncodeToString(sum[:8])
}

// TestRoles starts two checks of this service on one PostgreSQL server, as TestList and TestFingerprint of two
// services named todo-svc do. The second begins its start when the first has started its service and so holds the
// roles. While the first holds them, the backend of the second must wait on the advisory lock of the roles: pg_locks
// has an advisory row of the key of the owner role for it that is not granted. Then the first ends, and the second must
// carry on: its start returns only after the first saw it wait, and each of its roles logs in. With no lock, the start
// of the second returns while the first holds the roles, and both fail.
func TestRoles(t *testing.T) {
	t.Run("ST-STD-LOCAL-R01-T05 A check of a service of the same name waits for the roles while another check holds them, and then carries on", func(t *testing.T) {
		roles := []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole}
		// holding: the first check holds the roles. waiting: the first saw the backend of the second wait on the lock.
		// started: the start of the second returned, or the second ended.
		holding, waiting, started := make(chan struct{}), make(chan struct{}), make(chan struct{})
		second := make(chan string, 1)
		t.Run("first", func(t *testing.T) {
			t.Parallel()
			defer func() {
				select {
				case <-holding:
				default:
					close(holding)
				}
			}()
			s := start(t)
			close(holding)
			name := <-second
			for tick := time.NewTicker(50 * time.Millisecond); ; {
				var waits bool
				must(t, s.admin.QueryRow(`SELECT EXISTS (SELECT FROM pg_catalog.pg_locks AS l
					JOIN pg_catalog.pg_stat_activity AS a ON a.pid = l.pid
					WHERE l.locktype = 'advisory' AND NOT l.granted AND l.objsubid = 1
					AND ((l.classid::int8 << 32) | l.objid::int8) = hashtextextended($1, 0) AND a.application_name = $2)`,
					stegoruntime.OwnerRole, name).Scan(&waits))
				if waits {
					tick.Stop()
					close(waiting)
					return
				}
				select {
				case <-started:
					tick.Stop()
					t.Fatal("the second check started its service while this check holds the roles; it did not wait on the advisory lock of the roles")
				case <-tick.C:
				}
			}
		})
		t.Run("second", func(t *testing.T) {
			t.Parallel()
			defer func() {
				select {
				case <-started:
				default:
					close(started)
				}
			}()
			second <- checkName(t)
			<-holding
			s := start(t)
			close(started)
			select {
			case <-waiting:
			default:
				t.Fatal("the start of this check returned while the other check holds the roles: it did not wait on the advisory lock of the roles")
			}
			for _, role := range roles {
				if err := s.login(role); err != nil {
					t.Fatalf("the role %s of this check cannot log in after the other check ended: %v", role, err)
				}
			}
		})
	})
}
