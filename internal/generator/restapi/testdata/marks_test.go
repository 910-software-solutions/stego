// Package check runs the generated handlers of the trash and the archive over HTTP on the command and the query runtime
// (ST-SUP-RC20-OC75), against a local PostgreSQL server (STEGO_TEST_POSTGRES_DSN). A decision provider of the check lets
// editor do everything, reader only view, and anybody else nothing.
package check

import (
	"context"
	"crypto/rand"
	"database/sql"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"

	"example.com/crud/out/api"
	"example.com/crud/out/slots"
)

//go:embed tables.sql
var tablesSQL string

const (
	issuer   = "https://issuer.authn.test/realms/r1"
	audience = "marks"
	password = "marks-check"
	tenantID = "t-marks"
)

var tables = []string{"spaces", "nodes", "notes", "labels"}

// people is the decision provider: the name of each subject by its ID.
type people map[string]string

func (p people) allowed(r authz.EvaluationRequest) bool {
	switch p[r.Subject.ID] {
	case "editor":
		return true
	case "reader":
		return r.Action.Name == "view"
	}
	return false
}

func (p people) Evaluate(_ context.Context, r authz.EvaluationRequest) (authz.EvaluationResult, error) {
	return authz.EvaluationResult{Allowed: p.allowed(r)}, nil
}

func (p people) EvaluateBatch(_ context.Context, r authz.BatchRequest) ([]authz.EvaluationResult, error) {
	out := make([]authz.EvaluationResult, len(r.Evaluations))
	for i, one := range r.Evaluations {
		out[i].Allowed = p.allowed(one)
	}
	return out, nil
}

func (people) Search(context.Context, authz.SearchRequest) (authz.SearchResult, error) {
	return authz.SearchResult{}, authz.ErrNoSearch
}

func (people) Searches() bool { return false }

type auditOutbox struct{ q *outbox.Queue }

func (o auditOutbox) Enqueue(ctx context.Context, tx audit.Tx, _, destination, key string, payload []byte) error {
	sqlTx, ok := tx.(*sql.Tx)
	if !ok {
		return errors.New("the audit outbox needs a *sql.Tx")
	}
	return o.q.Enqueue(ctx, sqlTx, outbox.Message{ID: uuid.New(), Destination: destination, ResourceKey: key,
		Kind: "audit.event", Payload: payload, Idempotent: true, MustLand: true})
}

// numberGate refuses the number refused.
type numberGate struct{}

func (numberGate) Evaluate(_ context.Context, req *slots.ValidateRequest) (*slots.SlotResult, error) {
	if req.Input.Fields["number"] == "refused" {
		return &slots.SlotResult{Ok: false, StatusCode: 422, ErrorMessage: "the number is not allowed"}, nil
	}
	return &slots.SlotResult{Ok: true}, nil
}

type env struct {
	t      *testing.T
	ctx    context.Context
	admin  *sql.DB
	server *httptest.Server
	key    *authntest.Key
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func start(t *testing.T) *env {
	e := &env{t: t, ctx: context.Background()}
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	root, err := sql.Open("pgx", dsn)
	must(t, err)
	suffix := make([]byte, 6)
	_, _ = rand.Read(suffix)
	tag := hex.EncodeToString(suffix)
	name := "marks_" + tag
	roles := [3]string{"marks_rt_" + tag, "marks_worker_" + tag, "marks_relay_" + tag}
	_, err = root.ExecContext(e.ctx, "CREATE DATABASE "+name)
	must(t, err)
	for _, role := range roles {
		_, err := root.ExecContext(e.ctx, "CREATE ROLE "+role+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+password+"'")
		must(t, err)
	}
	u, err := url.Parse(dsn)
	must(t, err)
	u.Path = "/" + name
	e.admin, err = sql.Open("pgx", u.String())
	must(t, err)
	queueDDL, err := outbox.Migration("marks_check"+outbox.RelaySuffix, roles[0], roles[1])
	must(t, err)
	authzDDL, err := authz.Migration("authz", roles[0], roles[2], "marks_check"+outbox.RelaySuffix, roles[1])
	must(t, err)
	auditDDL, err := audit.DDL(audit.Config{RuntimeRole: roles[0], AnchorPeriod: time.Hour, RetentionMonths: 12})
	must(t, err)
	keysDDL, err := idempotency.Migration(idempotency.KeySchema, "marks_check_idempotency_purge", roles[0])
	must(t, err)
	setup := []string{queueDDL, "CREATE SCHEMA stego; GRANT USAGE ON SCHEMA stego TO " + roles[0] + ", " + roles[1] + ", " + roles[2], "CREATE SCHEMA authz", "GRANT USAGE ON SCHEMA authz TO " + strings.Join(roles[:], ", "), authzDDL, auditDDL, keysDDL,
		"GRANT SELECT, INSERT, UPDATE ON stego.idempotency_keys TO " + roles[0], tablesSQL,
		"GRANT SELECT, INSERT, UPDATE, DELETE ON " + strings.Join(tables, ", ") + " TO " + roles[0]}
	for _, table := range tables {
		setup = append(setup, "ALTER TABLE "+table+" ENABLE ROW LEVEL SECURITY", "ALTER TABLE "+table+" FORCE ROW LEVEL SECURITY",
			"CREATE POLICY "+table+"_tenant ON "+table+" USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))")
	}
	for _, statement := range setup {
		if _, err := e.admin.ExecContext(e.ctx, statement); err != nil {
			t.Fatalf("%.80s: %v", statement, err)
		}
	}
	u.User = url.UserPassword(roles[0], password)
	pool, err := pgconn.Open(e.ctx, pgconn.Config{InsecureLoopback: true, DSN: u.String()})
	must(t, err)
	auditDB, err := pgconn.Open(e.ctx, pgconn.Config{InsecureLoopback: true, DSN: u.String()})
	must(t, err)
	for more := true; more; {
		tx, err := pool.BeginTx(e.ctx, nil)
		must(t, err)
		must(t, tx.QueryRowContext(e.ctx, `SELECT step_left FROM `+audit.RecordSchema+"."+audit.MaintainFunction+`()`).Scan(&more))
		must(t, tx.Commit())
	}
	queue, err := outbox.New(pool, outbox.Options{PayloadLimits: map[string]int{audit.SinkDestination: audit.MaxSinkMessage}})
	must(t, err)
	writer, err := audit.NewWriter(auditOutbox{q: queue}, nil)
	must(t, err)
	decide := people{}
	az, err := authz.New(authz.Config{Provider: decide, DB: pool, Schema: "authz", Outbox: queue})
	must(t, err)
	settings := audit.Settings{Level: audit.LevelChange, PII: audit.PIIKeep}
	probes := probe.NewRecorder(nil)
	commands, err := command.New(e.ctx, command.Config{DB: pool, AuditDB: auditDB, Outbox: queue, Authz: az, Audit: writer, AuditSettings: settings,
		Service: "crud", ServiceVersion: "1.0.0", DeclarationVersion: "d1", Entities: api.Entities(), Probes: probes, ProblemBase: "https://errors.example.com/crud/"})
	must(t, err)
	cursorKey := make([]byte, query.MinCursorKey)
	_, _ = rand.Read(cursorKey)
	queries, err := query.New(query.Config{DB: pool, AuditDB: auditDB, Audit: writer, AuditSettings: settings, Authz: az, Service: "crud", CursorKey: cursorKey})
	must(t, err)
	rt := &api.Runtime{Commands: commands, Queries: queries, Probes: probes}

	e.key = authntest.NewKey(t, "k1")
	keys, err := authn.ParseKeys(authntest.Document(e.key.JWK()))
	must(t, err)
	verifier, err := authn.New(authn.Settings{Issuer: issuer, Audience: audience, ProblemCode: "CRUD", Keys: keys, Accounts: accounttest.Source(t)})
	must(t, err)

	for _, name := range []string{"editor", "reader", "nobody"} {
		id, err := accounttest.Verified(t, verifier, e.token(name))
		must(t, err)
		person, err := authz.Person("user", id)
		must(t, err)
		decide[person.Subject().ID] = name
	}

	spaces, nodes, all := api.NewSpacesHandler(rt, nil), api.NewSpaceNodesHandler(rt, slots.NewValidateGate(numberGate{})), api.NewAllNodesHandler(rt)
	mux := http.NewServeMux()
	route := func(pattern string, serve http.HandlerFunc) {
		mux.HandleFunc(strings.Replace(pattern, " /", " /api/v1/", 1), serve)
	}
	route("POST /spaces", spaces.Create)
	route("GET /spaces/{id}", spaces.Read)
	route("DELETE /spaces/{id}", spaces.Delete)
	route("POST /spaces/{id}/trash", spaces.Trash)
	route("POST /spaces/{id}/restore", spaces.Restore)
	route("GET /spaces/trash", spaces.ListTrash)
	in := "/spaces/{space_id}/nodes"
	route("POST "+in, nodes.Create)
	route("GET "+in, nodes.List)
	route("GET "+in+"/{id}", nodes.Read)
	route("PUT "+in+"/{id}", nodes.Update)
	route("PATCH "+in+"/{id}", nodes.Patch)
	route("DELETE "+in+"/{id}", nodes.Delete)
	route("GET "+in+"/{id}/children", nodes.Children)
	route("GET "+in+"/{id}/path", nodes.Path)
	route("GET "+in+"/{id}/size", nodes.Size)
	route("POST "+in+"/{id}/trash", nodes.Trash)
	route("POST "+in+"/{id}/restore", nodes.Restore)
	route("POST "+in+"/{id}/archive", nodes.Archive)
	route("POST "+in+"/{id}/unarchive", nodes.Unarchive)
	route("GET "+in+"/trash", nodes.ListTrash)
	route("GET "+in+"/archive", nodes.ListArchive)
	labels := api.NewLabelsHandler(rt)
	route("PUT /labels", labels.Upsert)
	route("GET /labels", labels.List)
	route("GET /labels/{id}", labels.Read)
	route("POST /labels/{id}/trash", labels.Trash)
	route("POST /labels/{id}/archive", labels.Archive)
	route("POST /labels/{id}/unarchive", labels.Unarchive)
	route("DELETE /all-nodes/{id}", all.Delete)
	route("POST /all-nodes/{id}/trash", all.Trash)
	route("POST /all-nodes/{id}/restore", all.Restore)
	route("GET /all-nodes/trash", all.ListTrash)
	e.server = httptest.NewServer(verifier.Middleware(tenanttest.Handler(t, "user", tenantID, mux)))
	t.Cleanup(e.server.Close)
	return e
}

type reply struct {
	t      *testing.T
	what   string
	status int
	header http.Header
	body   map[string]any
}

func (e *env) token(subject string) string {
	claims := authntest.Claims(issuer, audience, subject, time.Now())
	claims["exp"] = time.Now().Add(time.Hour).Unix()
	return authntest.Mint(e.t, authntest.Header("k1"), claims, e.key)
}

// send sends a request of subject. tag is the version for If-Match, or empty for none.
func (e *env) send(subject, method, path, tag, body string, headers ...string) reply {
	t := e.t
	t.Helper()
	request, err := http.NewRequest(method, e.server.URL+"/api/v1"+path, strings.NewReader(body))
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+e.token(subject))
	if method == http.MethodPost || method == http.MethodPatch {
		request.Header.Set("Idempotency-Key", `"`+uuid.NewString()+`"`)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if tag != "" {
		request.Header.Set("If-Match", tag)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		request.Header.Set(headers[i], headers[i+1])
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	r := reply{t: t, what: fmt.Sprintf("%s %s by %s (%d: %s)", method, path, subject, response.StatusCode, data), status: response.StatusCode, header: response.Header}
	_ = json.Unmarshal(data, &r.body)
	return r
}

// is fails the check unless the answer has the status and, when it is not empty, the problem code.
func (r reply) is(status int, code string) reply {
	r.t.Helper()
	if r.status != status || (code != "" && r.body["code"] != code) {
		r.t.Errorf("%s: want %d %s", r.what, status, code)
	}
	return r
}

func (r reply) tag() string { return r.header.Get("ETag") }

// ids gives the members name of the items of a page.
func (r reply) ids(name string) string {
	r.t.Helper()
	items, ok := r.body["items"].([]any)
	if !ok {
		r.t.Fatalf("%s: no items", r.what)
	}
	var out []string
	for _, item := range items {
		out = append(out, fmt.Sprint(item.(map[string]any)[name]))
	}
	return strings.Join(out, " ")
}

func (e *env) node(space, parent, name, number string) (string, string) {
	e.t.Helper()
	body := map[string]any{"variant": "folder", "name": name}
	if parent != "" {
		body["parent_id"] = parent
	}
	if number != "" {
		body["number"] = number
	}
	text, _ := json.Marshal(body)
	r := e.send("editor", "POST", "/spaces/"+space+"/nodes", "", string(text)).is(201, "")
	id, _ := r.body["id"].(string)
	return "/spaces/" + space + "/nodes/" + id, id
}

func TestMarks(t *testing.T) {
	e := start(t)
	space := func(title string) string {
		id, _ := e.send("editor", "POST", "/spaces", "", `{"title":"`+title+`"}`).is(201, "").body["id"].(string)
		return id
	}
	s := space("one")
	base := "/spaces/" + s + "/nodes"
	t.Run("ST-SUP-RC20-OC75-T40 A trash and a restore name the version, answer the row, and the row is not there in between", func(t *testing.T) {
		e.t = t
		path, id := e.node(s, "", "a", "A-1")
		read := e.send("editor", "GET", path, "", "").is(200, "")
		e.send("editor", "POST", path+"/trash", "", "").is(428, "row.version_required")
		e.send("editor", "POST", path+"/trash", `"99"`, "").is(412, "row.version_changed")
		e.send("reader", "POST", path+"/trash", read.tag(), "").is(404, "")
		e.send("editor", "POST", path+"/trash", read.tag(), `{"name":"x"}`).is(400, "")
		e.send("editor", "POST", path+"/restore", read.tag(), "").is(409, "row.not_in_trash")
		trashed := e.send("editor", "POST", path+"/trash", read.tag(), "").is(200, "")
		if trashed.body["trash_time"] == nil || trashed.body["purge_time"] == nil || trashed.tag() == read.tag() || trashed.body["id"] != id {
			t.Errorf("%s: want the row with trash_time and purge_time and its new version", trashed.what)
		}
		e.send("editor", "GET", path, "", "").is(404, "")
		e.send("editor", "PATCH", path, trashed.tag(), `{"name":"x"}`).is(404, "")
		e.send("editor", "POST", path+"/trash", trashed.tag(), "").is(404, "")
		e.send("editor", "POST", path+"/archive", trashed.tag(), "").is(404, "")
		e.send("editor", "GET", path+"/path", "", "").is(404, "")
		if got := e.send("editor", "GET", base, "", "").ids("id"); strings.Contains(got, id) {
			t.Errorf("the list holds the row in the trash: %s", got)
		}
		e.send("nobody", "POST", path+"/restore", trashed.tag(), "").is(404, "")
		e.send("editor", "POST", path+"/restore", read.tag(), "").is(412, "row.version_changed")
		e.send("editor", "POST", path+"/restore", "", "").is(428, "row.version_required")
		restored := e.send("editor", "POST", path+"/restore", trashed.tag(), "").is(200, "")
		if restored.body["trash_time"] != nil || restored.body["number"] != "A-1" {
			t.Errorf("%s: want the row with no trash_time", restored.what)
		}
		if again := e.send("editor", "GET", path, "", "").is(200, ""); again.tag() != restored.tag() {
			t.Errorf("the read after the restore has the version %s, and the restore answered %s", again.tag(), restored.tag())
		}
	})
	t.Run("ST-SUP-RC20-OC75-T41 A retry of a trash with the same key gets the first answer, and a delete takes a row in the trash", func(t *testing.T) {
		e.t = t
		path, _ := e.node(s, "", "b", "B-1")
		first := e.send("editor", "POST", path+"/trash", `"1"`, "", "Idempotency-Key", `"retry-b"`).is(200, "")
		again := e.send("editor", "POST", path+"/trash", `"1"`, "", "Idempotency-Key", `"retry-b"`).is(200, "")
		if first.body["trash_time"] != again.body["trash_time"] || first.tag() != again.tag() {
			t.Errorf("the retry answered %s, and the first request %s", again.what, first.what)
		}
		e.send("reader", "DELETE", path, first.tag(), "").is(404, "")
		e.send("editor", "DELETE", path, `"1"`, "").is(412, "row.version_changed")
		e.send("editor", "DELETE", path, first.tag(), "").is(204, "")
		e.send("editor", "POST", path+"/restore", first.tag(), "").is(404, "")
		other, id := e.node(s, "", "b2", "")
		_ = other
		tag := e.send("editor", "POST", "/all-nodes/"+id+"/trash", `"1"`, "").is(200, "").tag()
		e.send("editor", "DELETE", "/all-nodes/"+id, tag, "").is(204, "")
	})
	t.Run("ST-SUP-RC20-OC75-T42 A restore of a taken value is refused with the field, and takes a new value that the slot allows", func(t *testing.T) {
		e.t = t
		path, _ := e.node(s, "", "c", "C-1")
		tag := e.send("editor", "POST", path+"/trash", `"1"`, "").is(200, "").tag()
		e.node(s, "", "c2", "C-1")
		taken := e.send("editor", "POST", path+"/restore", tag, "").is(409, "")
		if !strings.Contains(fmt.Sprint(taken.body["detail"]), "number") {
			t.Errorf("%s: want the field number", taken.what)
		}
		e.send("editor", "POST", path+"/restore", tag, `{"name":"other"}`).is(400, "")
		e.send("editor", "POST", path+"/restore", tag, `{"number":"C-2","number":"C-3"}`).is(400, "")
		e.send("editor", "POST", path+"/restore", tag, `{"number":"refused"}`).is(422, "")
		if r := e.send("editor", "POST", path+"/restore", tag, `{"number":"C-2"}`).is(200, ""); r.body["number"] != "C-2" || r.body["name"] != "c" {
			t.Errorf("%s: want the number C-2 and the name c", r.what)
		}
		path, _ = e.node(s, "", "c3", "C-3")
		tag = e.send("editor", "POST", path+"/trash", `"1"`, "").is(200, "").tag()
		if r := e.send("editor", "POST", path+"/restore", tag, `{"number":null}`).is(200, ""); r.body["number"] != nil {
			t.Errorf("%s: want no number", r.what)
		}
	})
	t.Run("ST-SUP-RC20-OC75-T43 A folder goes with all in it, and its restore names each taken row and takes new values for them", func(t *testing.T) {
		e.t = t
		folder, folderID := e.node(s, "", "d", "")
		child, childID := e.node(s, folderID, "d1", "D-1")
		tag := e.send("editor", "POST", folder+"/trash", `"1"`, "").is(200, "").tag()
		e.send("editor", "GET", child, "", "").is(404, "")
		e.send("editor", "POST", child+"/restore", `"1"`, "").is(404, "")
		e.send("editor", "POST", base, "", `{"variant":"leaf","name":"late","parent_id":"`+folderID+`"}`).is(404, "")
		e.node(s, "", "d2", "D-1")
		taken := e.send("editor", "POST", folder+"/restore", tag, "").is(409, "row.taken")
		if text, _ := json.Marshal(taken.body["rows"]); string(text) != `[{"field":"number","id":"`+childID+`"}]` {
			t.Errorf("%s: the rows are %s", taken.what, text)
		}
		e.send("editor", "GET", folder, "", "").is(404, "")
		for _, bad := range []string{`{"rows":{}}`, `{"rows":[{"number":"x"}]}`, `{"rows":[{"id":"` + childID + `","name":"x"}]}`, `{"rows":[{"id":"` + childID + `"},{"id":"` + childID + `"}]}`} {
			e.send("editor", "POST", folder+"/restore", tag, bad).is(400, "")
		}
		e.send("editor", "POST", folder+"/restore", tag, `{"rows":[{"id":"`+childID+`","number":"refused"}]}`).is(422, "")
		e.send("editor", "POST", folder+"/restore", tag, `{"rows":[{"id":"`+uuid.NewString()+`","number":"D-2"}]}`).is(404, "")
		e.send("editor", "POST", folder+"/restore", tag, `{"rows":[{"id":"`+childID+`","number":"D-2"}]}`).is(200, "")
		if r := e.send("editor", "GET", child, "", "").is(200, ""); r.body["number"] != "D-2" {
			t.Errorf("%s: want the number D-2", r.what)
		}
	})
	t.Run("ST-SUP-RC20-OC75-T44 An archived row is read-only and out of the lists, and a row below it tells that it is inherited", func(t *testing.T) {
		e.t = t
		folder, folderID := e.node(s, "", "f", "F-1")
		child, childID := e.node(s, folderID, "f1", "")
		e.send("editor", "POST", folder+"/unarchive", `"1"`, "").is(409, "row.not_archived")
		e.send("reader", "POST", folder+"/archive", `"1"`, "").is(404, "")
		archived := e.send("editor", "POST", folder+"/archive", `"1"`, "").is(200, "")
		if archived.body["archive_time"] == nil || archived.body["archive_inherited"] != nil {
			t.Errorf("%s: want archive_time of the row itself", archived.what)
		}
		e.send("editor", "POST", folder+"/archive", archived.tag(), "").is(409, "row.archived")
		if r := e.send("reader", "GET", folder, "", "").is(200, ""); r.body["archive_time"] == nil || r.tag() != archived.tag() {
			t.Errorf("%s: want the row with archive_time", r.what)
		}
		below := e.send("reader", "GET", child, "", "").is(200, "")
		if below.body["archive_time"] == nil || below.body["archive_inherited"] != true {
			t.Errorf("%s: want archive_inherited", below.what)
		}
		e.send("editor", "PATCH", folder, archived.tag(), `{"name":"x"}`).is(409, "row.archived")
		e.send("editor", "PATCH", child, below.tag(), `{"name":"x"}`).is(409, "row.archived")
		e.send("editor", "POST", child+"/trash", below.tag(), "").is(409, "row.archived")
		e.send("editor", "POST", base, "", `{"variant":"leaf","name":"late","parent_id":"`+folderID+`"}`).is(409, "row.archived")
		if got := e.send("editor", "GET", base, "", "").ids("id"); strings.Contains(got, folderID) || strings.Contains(got, childID) {
			t.Errorf("the list holds an archived row: %s", got)
		}
		page := e.send("reader", "GET", folder+"/children?fields=name", "", "").is(200, "")
		if page.ids("name") != "f1" || page.ids("archive_inherited") != "true" {
			t.Errorf("%s: want the child with archive_inherited", page.what)
		}
		if got := e.send("reader", "GET", base+"/archive", "", "").is(200, ""); got.ids("id") != folderID || got.ids("archive_time") == "<nil>" {
			t.Errorf("%s: want only the folder, with archive_time", got.what)
		}
		tag := e.send("editor", "POST", folder+"/trash", archived.tag(), "").is(200, "").tag()
		back := e.send("editor", "POST", folder+"/restore", tag, "").is(200, "")
		if back.body["archive_time"] == nil {
			t.Errorf("%s: a restore brings the row back in the archive", back.what)
		}
		if r := e.send("editor", "POST", folder+"/unarchive", back.tag(), "").is(200, ""); r.body["archive_time"] != nil {
			t.Errorf("%s: want no archive_time", r.what)
		}
		e.send("editor", "PATCH", child, below.tag(), `{"name":"x"}`).is(200, "")
	})
	t.Run("ST-SUP-RC20-OC75-T45 The list of the trash gives the last row first, by pages, to who may restore, and takes no order", func(t *testing.T) {
		e.t = t
		other := space("two")
		nodes := "/spaces/" + other + "/nodes"
		var want []string
		for _, name := range []string{"p1", "p2", "p3"} {
			path, _ := e.node(other, "", name, "")
			e.send("editor", "POST", path+"/trash", `"1"`, "").is(200, "")
			want = append([]string{name}, want...)
		}
		if r := e.send("editor", "GET", nodes+"/trash", "", "").is(200, ""); r.ids("name") != strings.Join(want, " ") || strings.Contains(r.ids("trash_time")+r.ids("purge_time"), "nil") {
			t.Errorf("%s: want %v, each with trash_time and purge_time", r.what, want)
		}
		first := e.send("editor", "GET", nodes+"/trash?pageSize=2&fields=name", "", "").is(200, "")
		next, _ := first.body["next"].(string)
		second := e.send("editor", "GET", nodes+"/trash?pageSize=2&fields=name&cursor="+url.QueryEscape(next), "", "").is(200, "")
		if first.ids("name")+" "+second.ids("name") != strings.Join(want, " ") || second.body["next"] != nil {
			t.Errorf("the pages are %s and %s", first.what, second.what)
		}
		if r := e.send("reader", "GET", nodes+"/trash", "", "").is(200, ""); r.ids("id") != "" {
			t.Errorf("%s: a reader may restore no row", r.what)
		}
		e.send("nobody", "GET", nodes+"/trash", "", "").is(404, "")
		e.send("editor", "GET", nodes+"/trash?orderBy=name", "", "").is(400, "")
		e.send("editor", "GET", nodes+"/trash?cursor=x", "", "").is(400, "")
	})
	t.Run("ST-SUP-RC20-OC75-T46 A path through a parent in the trash is not there, and the parent comes back with its rows", func(t *testing.T) {
		e.t = t
		parent := space("three")
		path, _ := e.node(parent, "", "q", "")
		tag := e.send("editor", "POST", "/spaces/"+parent+"/trash", `"1"`, "").is(200, "")
		if tag.body["trash_time"] == nil || tag.body["purge_time"] != nil {
			t.Errorf("%s: a trash with no end has trash_time and no purge_time", tag.what)
		}
		e.send("editor", "GET", path, "", "").is(404, "")
		e.send("editor", "GET", "/spaces/"+parent+"/nodes", "", "").is(404, "")
		e.send("editor", "GET", "/spaces/"+parent+"/nodes/trash", "", "").is(404, "")
		e.send("editor", "PATCH", path, `"1"`, `{"name":"x"}`).is(404, "")
		e.send("editor", "DELETE", path, `"1"`, "").is(404, "")
		e.send("editor", "POST", path+"/trash", `"1"`, "").is(404, "")
		e.send("editor", "POST", "/spaces/"+parent+"/nodes", "", `{"variant":"leaf","name":"late"}`).is(404, "")
		space("three")
		e.send("editor", "POST", "/spaces/"+parent+"/restore", tag.tag(), "").is(409, "")
		e.send("editor", "POST", "/spaces/"+parent+"/restore", tag.tag(), `{"title":"three b"}`).is(200, "")
		e.send("editor", "GET", path, "", "").is(200, "")
	})

	t.Run("ST-SUP-RC20-OC75-T59 An upsert finds no row in the trash and makes a new one, and is refused by an archived row, as each change of it is", func(t *testing.T) {
		e.t = t
		put := func(tag, color string) reply {
			return e.send("editor", "PUT", "/labels", tag, `{"title":"urgent","color":"`+color+`"}`)
		}
		first := put("", "red").is(201, "")
		at := "/labels/" + first.body["id"].(string)
		second := put(first.tag(), "blue").is(200, "")
		archived := e.send("editor", "POST", at+"/archive", second.tag(), "").is(200, "")
		put(archived.tag(), "green").is(409, "row.archived")
		put("", "green").is(428, "row.version_required")
		if r := e.send("editor", "GET", at, "", "").is(200, ""); r.body["color"] != "blue" || r.tag() != archived.tag() {
			t.Errorf("%s: the archived row changed", r.what)
		}
		live := e.send("editor", "POST", at+"/unarchive", archived.tag(), "").is(200, "")
		put(e.send("editor", "POST", at+"/trash", live.tag(), "").is(200, "").tag(), "green").is(412, "row.version_changed")
		if again := put("", "green").is(201, ""); again.body["id"] == first.body["id"] {
			t.Errorf("%s: the upsert wrote the row in the trash", again.what)
		}
		if got := e.send("editor", "GET", "/labels", "", "").is(200, "").ids("color"); got != "green" {
			t.Errorf("the labels are %q, want green", got)
		}
	})
}
