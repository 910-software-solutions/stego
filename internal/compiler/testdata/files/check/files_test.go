// Package filescheck runs the migration job and the binary of the generated example service with files against a local
// PostgreSQL server and a local SpiceDB, and uses its files over HTTP as a client does.
package filescheck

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
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"example.com/shop/out/internal/stegoruntime"
	"example.com/shop/out/internal/tenancy"
)

const (
	issuer   = "https://issuer.files.test/realms/r1"
	audience = "files-example"
	password = "files-check"
	base     = "/api/files/v1"
	// space is the most bytes of the files of a tenant that the deployment of the check sets.
	space = 12 << 20
)

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// log keeps the lines of the service.
type log struct {
	mu   sync.Mutex
	text bytes.Buffer
}

func (l *log) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.Write(p)
}

func (l *log) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.text.String()
}

// service is the running service and what the check reads beside it.
type service struct {
	admin   *sql.DB
	key     *authntest.Key
	base    string
	log     *log
	ring    string
	env     func(extra ...string) []string
	migrate func(t *testing.T) string
	// next runs the migration job of another release and gives its output and its error, and stop ends the service.
	next func(binary string) (string, error)
	// binary is the release that restart starts.
	binary   string
	stop     func()
	restart  func(t *testing.T, extra ...string)
	refused  func(t *testing.T, extra ...string) string
	operator caller
}

// caller is one person with a token, who uses one tenant.
type caller struct{ token, subject, tenant string }

type bearer string

func (b bearer) GetRequestMetadata(context.Context, ...string) (map[string]string, error) {
	return map[string]string{"authorization": "Bearer " + string(b)}, nil
}
func (bearer) RequireTransportSecurity() bool { return false }

func ringKey(t *testing.T) string {
	key := make([]byte, 32)
	_, err := rand.Read(key)
	must(t, err)
	return base64.StdEncoding.EncodeToString(key)
}

// start migrates a database of its own and starts the service with the settings of the check and the ones given.
func start(t *testing.T, extra ...string) *service {
	dsn, endpoint, binary := os.Getenv("STEGO_TEST_POSTGRES_DSN"), os.Getenv("STEGO_TEST_SPICEDB"), os.Getenv("STEGO_FILES_BINARY")
	if dsn == "" || endpoint == "" || binary == "" {
		t.Fatal("the check needs STEGO_TEST_POSTGRES_DSN, STEGO_TEST_SPICEDB and STEGO_FILES_BINARY: a missing result is not a pass")
	}
	server, err := url.Parse(dsn)
	must(t, err)
	root, err := sql.Open("pgx", dsn)
	must(t, err)
	t.Cleanup(func() { root.Close() })
	name := "files_" + strings.ReplaceAll(uuid.NewString(), "-", "")
	_, err = root.Exec("CREATE DATABASE " + name)
	must(t, err)
	// The roles belong to the server, which other tests of the binary use too.
	t.Cleanup(func() {
		if _, err := root.Exec("DROP DATABASE " + name + " WITH (FORCE)"); err != nil {
			t.Error(err)
		}
		for _, role := range []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole} {
			if _, err := root.Exec("DROP ROLE IF EXISTS " + quote(role)); err != nil {
				t.Errorf("drop the role %s: %v", role, err)
			}
		}
	})
	server.Path = "/" + name
	s := &service{log: &log{}, key: authntest.NewKey(t, "k1")}
	s.admin, err = sql.Open("pgx", server.String())
	must(t, err)
	t.Cleanup(func() { s.admin.Close() })
	_, err = s.admin.Exec(tenancy.Roles)
	must(t, err)
	for _, role := range []string{stegoruntime.RuntimeRole, stegoruntime.WorkerRole, stegoruntime.RelayRole, stegoruntime.OwnerRole} {
		_, err := s.admin.Exec("ALTER ROLE " + quote(role) + " LOGIN PASSWORD '" + password + "'")
		must(t, err)
	}
	as := func(role string) string {
		u := *server
		u.User = url.UserPassword(role, password)
		return u.String()
	}
	dir := t.TempDir()
	file := func(name, text string) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, []byte(text), 0o600))
		return path
	}
	spiceKey := os.Getenv("STEGO_TEST_SPICEDB_KEY")
	cursor := make([]byte, 32)
	_, _ = rand.Read(cursor)
	s.ring = file("ring", "1 "+ringKey(t)+"\n")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	port := fmt.Sprint(listener.Addr().(*net.TCPAddr).Port)
	listener.Close()
	s.base = "http://127.0.0.1:" + port + base
	// The process takes no setting of the machine that runs the check, such as its own certificates.
	common := append([]string{"PATH=" + os.Getenv("PATH"), "HOME=" + dir}, "STEGO_DATABASE_ALLOW_INSECURE_LOOPBACK=1", "STEGO_SPICEDB_ENDPOINT="+endpoint,
		"STEGO_SPICEDB_KEY_FILE="+file("spicedb.key", spiceKey), "STEGO_SPICEDB_INSECURE_LOOPBACK=1")
	serving := append(append([]string{}, common...), "PORT="+port, "DATABASE_URL="+as(stegoruntime.RuntimeRole),
		"STEGO_WORKER_DATABASE_URL="+as(stegoruntime.WorkerRole), "STEGO_RELAY_DATABASE_URL="+as(stegoruntime.RelayRole),
		"STEGO_AUTHN_ISSUER="+issuer, "STEGO_AUTHN_AUDIENCE="+audience, "STEGO_AUTHN_KEYS_FILE="+file("keys.json", string(authntest.Document(s.key.JWK()))),
		"STEGO_QUERY_CURSOR_KEY_FILE="+file("cursor.key", string(cursor)), "STEGO_SECRET_KEY_RING_FILE="+s.ring,
		"STEGO_FILES_TENANT_BYTES="+fmt.Sprint(space), "STEGO_FILES_ROW_GONE_WAIT=0s")
	serving = append(serving, extra...)
	runBinary := func(binary string, env []string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, binary, args...)
		cmd.Env = env
		output, err := cmd.CombinedOutput()
		return string(output), err
	}
	run := func(env []string, args ...string) (string, error) { return runBinary(binary, env, args...) }
	migration := append(append([]string{}, common...), "STEGO_MIGRATION_DATABASE_URL="+as(stegoruntime.OwnerRole))
	s.binary = binary
	s.next = func(binary string) (string, error) { return runBinary(binary, migration, "migrate") }
	s.migrate = func(t *testing.T) string {
		t.Helper()
		output, err := run(migration, "migrate")
		if err != nil {
			t.Fatalf("the migration job: %v\n%s", err, output)
		}
		return output
	}
	s.refused = func(t *testing.T, extra ...string) string {
		t.Helper()
		// The service of the check runs beside this one, so this start gets a port of its own: a start opens its port first.
		own, err := net.Listen("tcp", "127.0.0.1:0")
		must(t, err)
		free := fmt.Sprint(own.Addr().(*net.TCPAddr).Port)
		own.Close()
		output, err := run(append(append([]string{}, serving...), append([]string{"PORT=" + free}, extra...)...))
		if err == nil {
			t.Fatalf("the service started with %q", extra)
		}
		return output
	}
	s.migrate(t)
	// The migration job runs again on its own database.
	s.migrate(t)
	var stop func()
	begin := func(t *testing.T, extra ...string) {
		t.Helper()
		process := exec.Command(s.binary)
		process.Env = append(append([]string{}, serving...), extra...)
		process.Stdout, process.Stderr = s.log, s.log
		must(t, process.Start())
		exited := make(chan struct{})
		go func() { _ = process.Wait(); close(exited) }()
		stop = func() {
			_ = process.Process.Signal(os.Interrupt)
			select {
			case <-exited:
			case <-time.After(40 * time.Second):
				_ = process.Process.Kill()
				<-exited
			}
		}
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			if response, err := http.Get("http://127.0.0.1:" + port + "/readyz"); err == nil {
				response.Body.Close()
				if response.StatusCode == http.StatusOK {
					return
				}
			}
			select {
			case <-exited:
				t.Fatalf("the service stopped before it answered:\n%s", s.log)
			default:
			}
			if time.Now().After(deadline) {
				t.Fatalf("the service does not answer:\n%s", s.log)
			}
		}
	}
	begin(t)
	t.Cleanup(func() {
		stop()
		if t.Failed() {
			t.Logf("service log:\n%s", s.log)
		}
	})
	s.stop = func() { stop() }
	s.restart = func(t *testing.T, extra ...string) {
		t.Helper()
		stop()
		begin(t, extra...)
	}
	conn, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithPerRPCCredentials(bearer(spiceKey)))
	must(t, err)
	t.Cleanup(func() { conn.Close() })
	s.operator = s.as(t, "operator", "")
	// The floor is raised to the relation under its lock, as the relay of the service does, so each check sees it.
	tx, err := s.admin.Begin()
	must(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.Exec("SELECT token FROM stego.authz_floor WHERE only_row FOR UPDATE")
	must(t, err)
	written, err := v1.NewPermissionsServiceClient(conn).WriteRelationships(context.Background(), &v1.WriteRelationshipsRequest{Updates: []*v1.RelationshipUpdate{{
		Operation: v1.RelationshipUpdate_OPERATION_TOUCH,
		Relationship: &v1.Relationship{Resource: &v1.ObjectReference{ObjectType: "service", ObjectId: strings.ReplaceAll(strings.TrimSuffix(stegoruntime.RuntimeRole, "_runtime"), "_", "-")}, Relation: "operator",
			Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: s.operator.subject}}}}}})
	must(t, err)
	token, err := authz.NewToken(written.GetWrittenAt().GetToken())
	must(t, err)
	_, err = tx.Exec("UPDATE stego.authz_floor SET token = $1, sequence = sequence + 1 WHERE only_row", token.Text())
	must(t, err)
	must(t, tx.Commit())
	return s
}

// as gives a person with a token and an account, who uses a tenant.
func (s *service) as(t *testing.T, subject, tenantID string) caller {
	t.Helper()
	claims := authntest.Claims(issuer, audience, subject, time.Now())
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	token := authntest.Mint(t, authntest.Header("k1"), claims, s.key)
	keys, err := authn.ParseKeys(authntest.Document(s.key.JWK()))
	must(t, err)
	verifier, err := authn.New(authn.Settings{Issuer: issuer, Audience: audience, ProblemCode: "CHECK", Keys: keys, Accounts: accounttest.Source(t)})
	must(t, err)
	defer verifier.Stop()
	id, err := accounttest.Verified(t, verifier, token)
	must(t, err)
	accounttest.Give(t, s.admin, "stego", id)
	principal, err := authz.Person("user", id)
	must(t, err)
	return caller{token: token, subject: principal.Subject().ID, tenant: tenantID}
}

// provisioned provisions the tenant of the people as the operator and makes them members of it. The check proves no
// contract of the members, so it writes their rows as the administrator.
func (s *service) provisioned(t *testing.T, id string, people ...caller) {
	t.Helper()
	s.post(t, s.operator, "/stego/tenants", `{"tenant_id":"`+id+`","admins":[{"subject":"admin-of-`+id+`"}]}`).want(t, "the provisioning of "+id, http.StatusCreated)
	for _, c := range people {
		_, err := s.admin.Exec("INSERT INTO stego.stego_members (person, tenant_id) VALUES ($1, $2)", "user:"+c.subject, id)
		must(t, err)
	}
}

// reply is one answer of the service.
type reply struct {
	status int
	header http.Header
	body   []byte
}

func (r reply) want(t *testing.T, what string, status int) reply {
	t.Helper()
	if r.status != status {
		t.Fatalf("%s answered %d %.600s, want %d", what, r.status, r.body, status)
	}
	return r
}

func (r reply) json(t *testing.T) map[string]any {
	t.Helper()
	var document map[string]any
	if err := json.Unmarshal(r.body, &document); err != nil {
		t.Fatalf("the answer %.300s is no JSON object: %v", r.body, err)
	}
	return document
}

func (r reply) text(t *testing.T, name string) string {
	t.Helper()
	value, _ := r.json(t)[name].(string)
	return value
}

// send sends one request with the headers given, as name and value.
func (s *service) send(t *testing.T, c caller, method, path string, body io.Reader, headers ...string) reply {
	t.Helper()
	request, err := http.NewRequest(method, s.base+path, body)
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set(tenant.Header, c.tenant)
	for i := 0; i < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}
	// A patch and a delete of a row name its version, as a client that read it does. The part of an upload names none.
	if row := request.Header; (method == http.MethodDelete || method == http.MethodPatch && row.Get("Upload-Offset") == "") && row.Get("If-Match") == "" {
		row.Set("If-Match", `"1"`)
		if tag := s.get(t, c, path).header.Get("ETag"); tag != "" {
			row.Set("If-Match", tag)
		}
	}
	if request.Header.Get("Content-Length") == "none" {
		request.Header.Del("Content-Length")
		request.ContentLength = -1
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	return reply{status: response.StatusCode, header: response.Header, body: data}
}

func (s *service) post(t *testing.T, c caller, path, body string) reply {
	t.Helper()
	return s.send(t, c, http.MethodPost, path, strings.NewReader(body), "Content-Type", "application/json", "Idempotency-Key", `"`+uuid.NewString()+`"`)
}

func (s *service) put(t *testing.T, c caller, path, mediaType string, data []byte) reply {
	t.Helper()
	return s.send(t, c, http.MethodPut, path, bytes.NewReader(data), "Content-Type", mediaType)
}

func (s *service) get(t *testing.T, c caller, path string, headers ...string) reply {
	t.Helper()
	return s.send(t, c, http.MethodGet, path, nil, headers...)
}

func (s *service) count(t *testing.T, query string, args ...any) int64 {
	t.Helper()
	var n int64
	if err := s.admin.QueryRow(query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

// queue tells what the relay and the other workers still have to do. TestFiles sets it.
var queue = func() string { return "" }

// eventually waits until ok holds. Its failure names the step and the messages that wait.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); !ok(); time.Sleep(100 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after 2 minutes: %s; the messages that wait: %s", what, queue())
		}
	}
}

// flac gives a file of n bytes that starts as a FLAC file does.
func flac(n int) []byte {
	data := make([]byte, n)
	_, _ = rand.Read(data)
	copy(data, "fLaC")
	return data
}

func sum(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// part is one part of a multipart request.
type part struct {
	name, mediaType string
	data            []byte
}

func form(t *testing.T, parts ...part) (string, []byte) {
	t.Helper()
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for _, p := range parts {
		header := textproto.MIMEHeader{}
		header.Set("Content-Disposition", fmt.Sprintf(`form-data; name=%q; filename=%q`, p.name, p.name))
		header.Set("Content-Type", p.mediaType)
		if p.name == "request" {
			header.Set("Content-Disposition", `form-data; name="request"`)
		}
		target, err := w.CreatePart(header)
		must(t, err)
		_, err = target.Write(p.data)
		must(t, err)
	}
	must(t, w.Close())
	return w.FormDataContentType(), body.Bytes()
}

// clips gives the parts of an add-clips request with n sounds of size bytes.
func clips(t *testing.T, n, size int) []part {
	t.Helper()
	type clip struct {
		Name    string `json:"name"`
		Seconds int    `json:"seconds"`
		Sound   string `json:"sound"`
	}
	var request struct {
		Clips []clip `json:"clips"`
	}
	parts := []part{{}}
	for i := range n {
		name := fmt.Sprintf("s%d", i)
		request.Clips = append(request.Clips, clip{Name: fmt.Sprintf("take %d.flac", i), Seconds: i % 60, Sound: name})
		parts = append(parts, part{name: name, mediaType: "audio/flac", data: flac(size)})
	}
	text, err := json.Marshal(request)
	must(t, err)
	parts[0] = part{name: "request", mediaType: "application/json", data: text}
	return parts
}

func (s *service) add(t *testing.T, c caller, album, key string, parts ...part) reply {
	t.Helper()
	mediaType, body := form(t, parts...)
	return s.send(t, c, http.MethodPost, "/albums/"+album+"/clips:add", bytes.NewReader(body), "Content-Type", mediaType, "Idempotency-Key", `"`+key+`"`)
}

func TestFiles(t *testing.T) {
	s := start(t)
	owner, stranger, foreign := s.as(t, "anna", "t1"), s.as(t, "ben", "t1"), s.as(t, "cleo", "t2")
	s.provisioned(t, "t1", owner, stranger)
	s.provisioned(t, "t2", foreign)
	// create makes a row and waits until its relations are in SpiceDB, which the relay writes after the commit.
	queue = func() string {
		var waiting string
		if err := s.admin.QueryRow(`SELECT coalesce(string_agg(format('%s %s of %s, the oldest %s s', n, kind, destination, age), '; '), 'none')
			FROM (SELECT count(*) AS n, kind, destination, round(extract(epoch FROM now() - min(created_at))) AS age FROM stego_outbox.messages
			WHERE state NOT IN ('done', 'discarded') GROUP BY kind, destination) AS q`).Scan(&waiting); err != nil {
			return err.Error()
		}
		return waiting
	}
	create := func(t *testing.T, path, body string) string {
		t.Helper()
		id := s.post(t, owner, path, body).want(t, "a create at "+path, http.StatusCreated).text(t, "id")
		eventually(t, "the owner cannot read the new row", func() bool { return s.get(t, owner, path+"/"+id).status == http.StatusOK })
		return id
	}
	album := func(t *testing.T, title string) string {
		t.Helper()
		return create(t, "/albums", `{"title":"`+title+`"}`)
	}
	first := album(t, "First")
	clip := create(t, "/albums/"+first+"/clips", `{"name":"träck \"1\".flac"}`)
	path := "/albums/" + first + "/clips/" + clip
	sound := flac(3<<20 + 17)

	t.Run("ST-SUP-RC20-OC63-T13 A generated service takes a file at its route and shows only its state, size, type and hash in the row", func(t *testing.T) {
		if got := s.get(t, owner, path).want(t, "the read of the clip", http.StatusOK).json(t)["sound"].(map[string]any); got["state"] != "empty" || len(got) != 1 {
			t.Errorf("a clip with no sound shows %v, want the state empty alone", got)
		}
		s.get(t, owner, path+"/sound").want(t, "the download of no file", http.StatusNotFound)
		answer := s.put(t, owner, path+"/sound", "audio/flac", sound).want(t, "the upload", http.StatusCreated)
		got := answer.json(t)
		if got["state"] != "ready" || got["bytes"] != float64(len(sound)) || got["media_type"] != "audio/flac" || got["sha256"] != sum(sound) || len(got) != 4 {
			t.Errorf("the upload answered the file %v", got)
		}
		read := s.get(t, owner, path+"/sound").want(t, "the download", http.StatusOK)
		if !bytes.Equal(read.body, sound) {
			t.Error("the download gave other bytes than the upload")
		}
		for name, want := range map[string]string{"Content-Type": "audio/flac", "X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox",
			"Etag": `"` + sum(sound) + `"`} {
			if read.header.Get(name) != want {
				t.Errorf("the download has %s: %q, want %q", name, read.header.Get(name), want)
			}
		}
		if d := read.header.Get("Content-Disposition"); !strings.HasPrefix(d, "attachment;") || !strings.Contains(d, "filename*=utf-8''tr%C3%A4ck") {
			t.Errorf("the download is named %q", d)
		}
		s.get(t, owner, path+"/sound", "If-None-Match", read.header.Get("Etag")).want(t, "the download of a file that the client has", http.StatusNotModified)
	})

	t.Run("ST-SUP-RC20-OC64-T07 A stranger, a person of another tenant and a path of another parent get 404 for the upload and the download", func(t *testing.T) {
		other := album(t, "Other")
		wrong := "/albums/" + other + "/clips/" + clip + "/sound"
		for _, c := range []struct {
			what   string
			caller caller
			path   string
		}{{"a stranger of the tenant", stranger, path + "/sound"}, {"a person of another tenant", foreign, path + "/sound"}, {"the owner through another album", owner, wrong}} {
			s.get(t, c.caller, c.path).want(t, "the download by "+c.what, http.StatusNotFound)
			for _, size := range []int{1000, 2 << 20} {
				s.put(t, c.caller, c.path, "audio/flac", flac(size)).want(t, "the upload by "+c.what, http.StatusNotFound)
			}
		}
		if got := s.get(t, owner, path+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("a refused upload changed the file")
		}
	})

	t.Run("ST-SUP-RC20-OC63-T14 An upload of another type, with no length or over the size, and a patch of the file, leave nothing", func(t *testing.T) {
		path := "/albums/" + first + "/clips/" + create(t, "/albums/"+first+"/clips", `{"name":"wrong.flac"}`)
		s.put(t, owner, path+"/sound", "image/png", sound).want(t, "an upload of another type", http.StatusUnsupportedMediaType)
		for _, size := range []int{1000, 2 << 20} {
			s.put(t, owner, path+"/sound", "audio/wav", flac(size)).want(t, "an upload whose bytes show another type", http.StatusUnsupportedMediaType)
		}
		s.put(t, owner, path+"/sound", "audio/flac", []byte("<html>")).want(t, "an upload whose bytes show no sound", http.StatusUnsupportedMediaType)
		s.send(t, owner, http.MethodPut, path+"/sound", io.MultiReader(bytes.NewReader(sound)), "Content-Type", "audio/flac").want(t, "an upload with no length", http.StatusLengthRequired)
		s.put(t, owner, path+"/sound", "audio/flac", flac(25<<20+1)).want(t, "an upload over max_bytes", http.StatusRequestEntityTooLarge)
		s.send(t, owner, http.MethodPatch, path, strings.NewReader(`{"sound":{"state":"empty"}}`), "Content-Type", "application/merge-patch+json", "Idempotency-Key", `"`+uuid.NewString()+`"`).
			want(t, "a patch of the file", http.StatusBadRequest)
		if n := s.count(t, "SELECT count(*) FROM stego_files.files"); n != 1 {
			t.Errorf("the refused uploads left %d records, want the one file", n)
		}
		if got := s.get(t, owner, path).want(t, "the read of the clip", http.StatusOK).json(t)["sound"].(map[string]any); got["state"] != "empty" {
			t.Errorf("the refused uploads left the file %v", got)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T15 In a generated service the same bytes change nothing and other bytes give 409", func(t *testing.T) {
		rows := s.count(t, "SELECT count(*) FROM stego.audit_event WHERE operation <> 'download'")
		s.put(t, owner, path+"/sound", "audio/flac", sound).want(t, "the same upload again", http.StatusOK)
		s.put(t, owner, path+"/sound", "audio/flac", flac(len(sound))).want(t, "an upload of other bytes", http.StatusConflict)
		if got := s.get(t, owner, path+"/sound").want(t, "the download", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("a second upload changed the file")
		}
		if n, used := s.count(t, "SELECT count(*) FROM stego_files.files"), s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'"); n != 1 || used != int64(len(sound)) {
			t.Errorf("%d files with %d bytes stay, want the one with %d", n, used, len(sound))
		}
		if after := s.count(t, "SELECT count(*) FROM stego.audit_event WHERE operation <> 'download'"); after > rows+1 {
			t.Errorf("the second uploads wrote %d audit rows, want at most the one of the refusal", after-rows)
		}
	})

	big := album(t, "Thousands of takes")
	t.Run("ST-SUP-RC20-OC66-T05 A generated command takes 1,000 files in one request, and a replay gives the same answer", func(t *testing.T) {
		for range 3 {
			s.add(t, owner, big, uuid.NewString(), clips(t, 1000, 1000)...).want(t, "add-clips", http.StatusOK)
		}
		key, parts := uuid.NewString(), clips(t, 1000, 1000)
		added := s.add(t, owner, big, key, parts...).want(t, "add-clips", http.StatusOK)
		again := s.add(t, owner, big, key, parts...).want(t, "the replay of add-clips", http.StatusOK)
		if !bytes.Equal(added.body, again.body) {
			t.Error("the replay gave another answer")
		}
		var ids struct {
			ClipIDs []string `json:"clipIds"`
		}
		must(t, json.Unmarshal(added.body, &ids))
		if n := s.count(t, "SELECT count(*) FROM clips WHERE album_id = $1", big); n != 4000 || len(ids.ClipIDs) != 1000 {
			t.Fatalf("the album has %d clips and the last request made %d, want 4,000 and 1,000", n, len(ids.ClipIDs))
		}
		eventually(t, "the owner cannot read a clip of the last request", func() bool { return s.get(t, owner, "/albums/"+big+"/clips/"+ids.ClipIDs[17]).status == http.StatusOK })
		got := s.get(t, owner, "/albums/"+big+"/clips/"+ids.ClipIDs[17]+"/sound").want(t, "the download of one of them", http.StatusOK)
		if !bytes.Equal(got.body, parts[18].data) {
			t.Error("the clip has another sound than its part")
		}
	})

	t.Run("ST-SUP-RC20-OC66-T06 A generated command whose files do not fit its request adds nothing", func(t *testing.T) {
		before := s.count(t, "SELECT count(*) FROM clips")
		parts := clips(t, 3, 100)
		s.add(t, owner, big, uuid.NewString(), parts[:3]...).want(t, "a request with a missing part", http.StatusBadRequest)
		s.add(t, owner, big, uuid.NewString(), append(parts, part{name: "more", mediaType: "audio/flac", data: flac(10)})...).want(t, "a request with a part that it does not name", http.StatusBadRequest)
		wrong := clips(t, 2, 100)
		wrong[2].data = []byte("no sound")
		s.add(t, owner, big, uuid.NewString(), wrong...).want(t, "a request with a file that is no sound", http.StatusUnsupportedMediaType)
		s.post(t, owner, "/albums/"+big+"/clips:add", `{"clips":[]}`).want(t, "a request with JSON alone", http.StatusUnsupportedMediaType)
		s.add(t, stranger, big, uuid.NewString(), clips(t, 1, 100)...).want(t, "a request of a stranger", http.StatusNotFound)
		if after := s.count(t, "SELECT count(*) FROM clips"); after != before {
			t.Errorf("the refused requests added %d clips", after-before)
		}
	})

	t.Run("ST-SUP-RC20-OC64-T08 A command writes a file, and its download writes one audit row that names the field and the version", func(t *testing.T) {
		id := s.post(t, owner, "/albums/"+first+"/documents:cover-sheet", `{}`).want(t, "add-cover-sheet", http.StatusOK).text(t, "documentId")
		reads := func() int64 {
			return s.count(t, "SELECT count(*) FROM stego.audit_event WHERE resource_type = 'document' AND action = 'read' AND operation = 'download' AND jsonb_exists_all(after, ARRAY['field_id', 'version'])")
		}
		eventually(t, "the owner cannot read the cover sheet", func() bool { return s.get(t, owner, "/documents/"+id).status == http.StatusOK })
		before := reads()
		got := s.get(t, owner, "/documents/"+id+"/content").want(t, "the download of the cover sheet", http.StatusOK)
		if !bytes.HasPrefix(got.body, []byte("%PDF-")) || !strings.Contains(got.header.Get("Cache-Control"), "no-store") || !strings.Contains(got.header.Get("Content-Disposition"), "cover.pdf") {
			t.Errorf("the cover sheet came with %v", got.header)
		}
		if after := reads(); after != before+1 {
			t.Errorf("the download wrote %d audit rows of a download, want 1", after-before)
		}
		// The preview of an album counts as no view, and is no personal data.
		shown := album(t, "An album with a preview")
		picture := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 100)...)
		s.put(t, owner, "/albums/"+shown+"/preview", "image/png", picture).want(t, "the upload of the preview", http.StatusCreated)
		all := func() int64 { return s.count(t, "SELECT count(*) FROM stego.audit_event") }
		before = all()
		if got := s.get(t, owner, "/albums/"+shown+"/preview").want(t, "the download of the preview", http.StatusOK); !bytes.Equal(got.body, picture) {
			t.Error("the preview came with other bytes")
		}
		if after := all(); after != before {
			t.Errorf("the download of the preview wrote %d audit rows, want none", after-before)
		}
		s.send(t, owner, http.MethodDelete, "/albums/"+shown, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of the album with the preview", http.StatusNoContent)
	})

	t.Run("ST-SUP-RC20-OC70-T22 A download of a file shows the person among the viewers of its row with the time of the download, and one of a preview does not", func(t *testing.T) {
		shown := album(t, "An album with viewers")
		s.put(t, owner, "/albums/"+shown+"/preview", "image/png", append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 100)...)).want(t, "the upload of the preview", http.StatusCreated)
		id := s.post(t, owner, "/albums/"+shown+"/documents:cover-sheet", `{}`).want(t, "add-cover-sheet", http.StatusOK).text(t, "documentId")
		eventually(t, "the owner cannot see the cover sheet", func() bool {
			return s.send(t, owner, http.MethodHead, "/documents/"+id+"/content", nil).status == http.StatusOK
		})
		viewers := func(path string) []any {
			return s.get(t, owner, path+"/viewers").want(t, "the viewers of "+path, http.StatusOK).json(t)["items"].([]any)
		}
		if got := viewers("/documents/" + id); len(got) != 0 {
			t.Errorf("before the download the viewers are %v, want none", got)
		}
		// The preview comes first, so its request is over when the download after it shows.
		s.get(t, owner, "/albums/"+shown+"/preview").want(t, "the download of the preview", http.StatusOK)
		s.get(t, owner, "/documents/"+id+"/content").want(t, "the download of the cover sheet", http.StatusOK)
		eventually(t, "the download does not show among the viewers", func() bool { return len(viewers("/documents/"+id)) == 1 })
		if entry := viewers("/documents/" + id)[0].(map[string]any); entry["last_downloaded"] == nil || entry["last_downloaded"] != entry["last_viewed"] {
			t.Errorf("the entry of the download is %v, want the time of the download as the last view", entry)
		}
		// The owner read the album when it was made, and downloaded only its preview.
		if got := viewers("/albums/" + shown); len(got) != 1 || got[0].(map[string]any)["last_downloaded"] != nil {
			t.Errorf("the viewers of the album are %v, want one with no download", got)
		}
		for _, path := range []string{"/documents/" + id, "/albums/" + shown} {
			s.send(t, owner, http.MethodDelete, path, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of "+path, http.StatusNoContent)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T03 A parent with 4,000 files goes in steps of 1,000, and no file stays", func(t *testing.T) {
		s.send(t, owner, http.MethodDelete, "/albums/"+big, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`)
		s.get(t, owner, "/albums/"+big).want(t, "the read of the album after a delete that its clips refuse", http.StatusOK)
		calls := 0
		for more := true; more; calls++ {
			if calls > 5 {
				t.Fatal("empty-album does not end")
			}
			more, _ = s.post(t, owner, "/albums/"+big+"/clips:empty", `{"most":1000}`).want(t, "empty-album", http.StatusOK).json(t)["more"].(bool)
		}
		s.send(t, owner, http.MethodDelete, "/albums/"+big, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of the empty album", http.StatusNoContent)
		if n := s.count(t, "SELECT count(*) FROM stego_files.files AS f JOIN clips AS c ON c.id::text = f.row_id"); n != 1 {
			t.Errorf("%d sounds stay after the album is gone, want the one of the first album", n)
		}
		t.Logf("empty-album took %d calls", calls)
	})

	t.Run("ST-SUP-RC20-OC65-T09 The number of the deployment bounds the files of a tenant, and a delete gives the space back", func(t *testing.T) {
		ids := []string{}
		var last reply
		for range 4 {
			id := create(t, "/albums/"+first+"/clips", `{"name":"big.flac"}`)
			ids = append(ids, id)
			if last = s.put(t, owner, "/albums/"+first+"/clips/"+id+"/sound", "audio/flac", flac(3<<20)); last.status != http.StatusCreated {
				break
			}
		}
		if last.status != http.StatusRequestEntityTooLarge || !strings.Contains(string(last.body), fmt.Sprint(space)) || len(ids) != 3 {
			t.Fatalf("the upload %d answered %d %s, want the refusal of the third, which names the limit", len(ids), last.status, last.body)
		}
		for _, id := range ids {
			s.send(t, owner, http.MethodDelete, "/albums/"+first+"/clips/"+id, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of a clip", http.StatusNoContent)
		}
		id := create(t, "/albums/"+first+"/clips", `{"name":"big.flac"}`)
		s.put(t, owner, "/albums/"+first+"/clips/"+id+"/sound", "audio/flac", flac(3<<20)).want(t, "an upload after the space is free again", http.StatusCreated)
	})

	t.Run("ST-SUP-RP31-LC02-T10 The controller removes an old upload, and moves each file key to the new key of the ring", func(t *testing.T) {
		_, err := s.admin.Exec(`INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, file_key, piece_bytes, touched_at)
			SELECT 't1', gen_random_uuid(), entity_id, $1, field_id, 9, 'staged', 'database', 0, 'audio/flac', file_key, 262144, now() - interval '2 hours' FROM stego_files.files LIMIT 1`, clip)
		must(t, err)
		s.restart(t)
		eventually(t, "the old upload is still there", func() bool { return s.count(t, "SELECT count(*) FROM stego_files.files WHERE state = 'staged'") == 0 })
		old, err := os.ReadFile(s.ring)
		must(t, err)
		must(t, os.WriteFile(s.ring, []byte("2 "+ringKey(t)+"\n"+string(old)), 0o600))
		s.restart(t)
		eventually(t, "a file key is still sealed with the old key", func() bool {
			return s.count(t, `SELECT count(DISTINCT substring(file_key from 1 for 5)) FROM stego_files.files`) == 1 &&
				s.count(t, `SELECT count(*) FROM stego_files.files WHERE substring(file_key from 2 for 4) = '\x00000002'`) > 0
		})
		ring, err := os.ReadFile(s.ring)
		must(t, err)
		must(t, os.WriteFile(s.ring, ring[:bytes.IndexByte(ring, '\n')+1], 0o600))
		s.restart(t)
		if got := s.get(t, owner, path+"/sound").want(t, "the download with the new key alone", http.StatusOK); !bytes.Equal(got.body, sound) {
			t.Error("the download with the new key gave other bytes")
		}
	})

	t.Run("ST-SUP-RP31-LC02-T16 The controller removes the file of a row that a release with no file field deleted, and gives its space back", func(t *testing.T) {
		id := create(t, "/albums/"+first+"/clips", `{"name":"old.flac"}`)
		s.put(t, owner, "/albums/"+first+"/clips/"+id+"/sound", "audio/flac", flac(1000)).want(t, "the upload", http.StatusCreated)
		all, used := s.count(t, "SELECT count(*) FROM stego_files.files"), s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'")
		// The statement of a pod that does not know the field: it deletes the row alone.
		_, err := s.admin.Exec("DELETE FROM clips WHERE id = $1", id)
		must(t, err)
		s.restart(t)
		eventually(t, "the file is still there", func() bool { return s.count(t, "SELECT count(*) FROM stego_files.files WHERE row_id = $1", id) == 0 })
		if n, bytes := s.count(t, "SELECT count(*) FROM stego_files.files"), s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'"); n != all-1 || bytes != used-1000 {
			t.Errorf("%d files with %d bytes are left, want %d with %d", n, bytes, all-1, used-1000)
		}
	})

	// mismatches is how often the start tells that the database is not as the schema states.
	mismatches := func() int { return strings.Count(s.log.String(), "schema.manifest.mismatch") }
	hidden := 0
	t.Run("ST-SUP-RP31-LC02-T21 In a generated service a policy that hides the rows of an entity costs no file, and the log tells why the cleaning stopped", func(t *testing.T) {
		all := s.count(t, "SELECT count(*) FROM stego_files.files")
		var name, using, check string
		must(t, s.admin.QueryRow("SELECT policyname, qual, coalesce(with_check, qual) FROM pg_policies WHERE schemaname = 'public' AND tablename = 'clips' AND permissive = 'PERMISSIVE' ORDER BY policyname LIMIT 1").Scan(&name, &using, &check))
		_, err := s.admin.Exec("ALTER POLICY " + quote(name) + " ON clips USING (false)")
		must(t, err)
		s.restart(t)
		eventually(t, "the cleaning did not stop", func() bool { return strings.Contains(s.log.String(), "files.removal.stopped") })
		if n := s.count(t, "SELECT count(*) FROM stego_files.files"); n != all {
			t.Errorf("%d files of %d are left", n, all)
		}
		hidden = mismatches()
		_, err = s.admin.Exec("ALTER POLICY " + quote(name) + " ON clips USING (" + using + ") WITH CHECK (" + check + ")")
		must(t, err)
		s.restart(t)
		eventually(t, "files still wait for their removal", func() bool {
			return s.count(t, "SELECT count(*) FROM stego_files.files WHERE row_gone_at IS NOT NULL") == 0
		})
		if n := s.count(t, "SELECT count(*) FROM stego_files.files"); n != all {
			t.Errorf("%d files of %d are left after the policy is back", n, all)
		}
	})

	t.Run("ST-SUP-RC20-OC65-T10 A setting of the files that is no number, or that the memory cannot hold, stops the start at its stage", func(t *testing.T) {
		for _, c := range []struct{ setting, stage string }{
			{"STEGO_FILES_TENANT_BYTES=0", "service.start.setting.command.STEGO_FILES_TENANT_BYTES"},
			{"STEGO_FILES_TRANSFERS=300", "service.start.setting.command.STEGO_FILES_TRANSFERS"},
			{"STEGO_FILES_TRANSFERS_PER_PRINCIPAL=many", "service.start.setting.command.STEGO_FILES_TRANSFERS_PER_PRINCIPAL"},
			{"STEGO_FILES_ROW_GONE_WAIT=721h", "service.start.setting.command.STEGO_FILES_ROW_GONE_WAIT"},
			{"STEGO_SECRET_KEY_RING_FILE=", "service.start.setting.command.STEGO_SECRET_KEY_RING_FILE"},
		} {
			if output := s.refused(t, c.setting); !strings.Contains(output, c.stage) {
				t.Errorf("the start with %s does not name its stage:\n%s", c.setting, output)
			}
		}
		if output := s.refused(t, "STEGO_FILES_TRANSFERS=256", "GOMEMLIMIT=384MiB"); !strings.Contains(output, "service.start.setting.command.STEGO_FILES_TRANSFERS") {
			t.Errorf("the start with more transfers than the memory holds:\n%s", output)
		}
	})

	// cover is a document with a file, the only one that stays for the drop.
	var cover string
	t.Run("ST-SUP-RP31-LC02-T13 The record of each file holds the ID of its entity and of its field, and no other name", func(t *testing.T) {
		pdf := append([]byte("%PDF-1.7\n"), bytes.Repeat([]byte("x"), 300_000)...)
		cover = create(t, "/documents", `{"album_id":"`+first+`","name":"plan.pdf"}`)
		s.put(t, owner, "/documents/"+cover+"/content", "application/pdf", pdf).want(t, "the upload", http.StatusCreated)
		for _, c := range []struct{ entity, field, table string }{{"Document", "content", "documents"}, {"Clip", "sound", "clips"}} {
			held := s.count(t, "SELECT count(*) FROM stego_files.files AS f JOIN "+c.table+" AS r ON r.id::text = f.row_id AND r."+c.field+"->>'id' = f.id::text")
			if n := s.count(t, "SELECT count(*) FROM stego_files.files WHERE entity_id = $1 AND field_id = $2 AND version = 1", c.entity, c.field); n != held || n == 0 {
				t.Errorf("%d files name %s.%s, want the %d of its rows", n, c.entity, c.field, held)
			}
		}
		if n := s.count(t, "SELECT count(DISTINCT (entity_id, field_id)) FROM stego_files.files"); n != 2 {
			t.Errorf("the files name %d fields, want the 2 of the service", n)
		}
		for _, item := range s.get(t, owner, "/documents").want(t, "the list of the documents", http.StatusOK).json(t)["items"].([]any) {
			if id := item.(map[string]any)["id"].(string); id != cover {
				s.send(t, owner, http.MethodDelete, "/documents/"+id, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of another document", http.StatusNoContent)
			}
		}
	})

	t.Run("ST-SUP-RC01-OC47-T03 A drop of a file field waits while a file of it is left, and then leaves no file and no used space", func(t *testing.T) {
		expand, contract := os.Getenv("STEGO_FILES_DROP_BINARY"), os.Getenv("STEGO_FILES_DROPPED_BINARY")
		documents := func() int64 {
			return s.count(t, "SELECT count(*) FROM stego_files.files WHERE entity_id = 'Document' AND field_id = 'content'")
		}
		if n := documents(); n != 1 {
			t.Fatalf("%d documents have a file, want one", n)
		}
		refused := func(what, binary string) {
			t.Helper()
			output, err := s.next(binary)
			if err == nil || !strings.Contains(output, `"stego.stage":"migrate.tables"`) || !strings.Contains(output, `"stego.sqlstate":"23001"`) {
				t.Fatalf("%s: the migration job gave %v, want a refusal of the step tables with SQLSTATE 23001:\n%s", what, err, output)
			}
		}
		refused("a file is left at expand", expand)
		id := cover
		s.get(t, owner, "/documents/"+id+"/content").want(t, "the download after the refused step", http.StatusOK)
		s.send(t, owner, http.MethodDelete, "/documents/"+id, nil, "Idempotency-Key", `"`+uuid.NewString()+`"`).want(t, "the delete of the document", http.StatusNoContent)
		if output, err := s.next(expand); err != nil {
			t.Fatalf("the migration job of the expand with no file left: %v\n%s", err, output)
		}
		s.stop()
		// A pod of the release before can end an upload while the expand runs: such a file has a row or, when the new
		// release deleted the row, none.
		used := s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'")
		row := uuid.NewString()
		_, err := s.admin.Exec(`INSERT INTO documents (tenant_id, id, album_id, name) VALUES ('t1', $1, $2, 'late.pdf')`, row, first)
		must(t, err)
		_, err = s.admin.Exec(`INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, sha256, file_key, piece_bytes)
			SELECT 't1', gen_random_uuid(), 'Document', v.row_id, 'content', 1, v.state, 'database', 100, 'application/pdf', '00', '\x00', 262144
			FROM (VALUES ($1, 'ready'), ('01a2b7de-0000-7000-8000-000000000000', 'ready'), ('01a2b7de-0000-7000-8000-000000000001', 'staged')) AS v(row_id, state)`, row)
		must(t, err)
		_, err = s.admin.Exec(`UPDATE stego_files.usage SET bytes = bytes + 300 WHERE tenant_id = 't1'`)
		must(t, err)
		refused("a row has a file at contract", contract)
		_, err = s.admin.Exec(`DELETE FROM documents WHERE id = $1`, row)
		must(t, err)
		if output, err := s.next(contract); err != nil {
			t.Fatalf("the migration job of the contract with no file left: %v\n%s", err, output)
		}
		if n, now := documents(), s.count(t, "SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'"); n != 0 || now != used {
			t.Errorf("after the drop %d files of the documents and %d used bytes stay, want none and %d", n, now, used)
		}
	})

	t.Run("ST-SUP-RP31-LC02-T14 A new file field with the name of a field of before sees no file of it", func(t *testing.T) {
		again := os.Getenv("STEGO_FILES_AGAIN_BINARY")
		if output, err := s.next(again); err != nil {
			t.Fatalf("the migration job of the new field: %v\n%s", err, output)
		}
		s.binary = again
		s.restart(t)
		id := create(t, "/documents", `{"album_id":"`+first+`","name":"new.pdf"}`)
		if file, _ := s.get(t, owner, "/documents/"+id).want(t, "the read of the new document", http.StatusOK).json(t)["content"].(map[string]any); file["state"] != "empty" {
			t.Errorf("the new field shows %v, want no file", file)
		}
		s.get(t, owner, "/documents/"+id+"/content").want(t, "the download before the upload", http.StatusNotFound)
		pdf := []byte("%PDF-1.7\nnew")
		s.put(t, owner, "/documents/"+id+"/content", "application/pdf", pdf).want(t, "the upload into the new field", http.StatusCreated)
		if got := s.get(t, owner, "/documents/"+id+"/content").want(t, "the download of the new field", http.StatusOK); !bytes.Equal(got.body, pdf) {
			t.Errorf("the new field gives %d other bytes", len(got.body))
		}
		if n := s.count(t, "SELECT count(*) FROM stego_files.files WHERE entity_id = 'Document' AND field_id = 'content'"); n != 1 {
			t.Errorf("%d files name the new field, want the one of its row", n)
		}
	})

	if n := mismatches(); n != hidden {
		t.Errorf("the database does not satisfy the schema manifest at %d starts, want %d:\n%s", n, hidden, s.log)
	}
}
