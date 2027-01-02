package query

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// photo is an entity whose only pii field is its file.
type photo struct {
	ID, Name string
	Content  files.File
}

// downloads is a query runtime with a file store, the entity photo, and its download routes on a server behind the
// real verifier: content as a personal file, and open as one that is not.
type downloads struct {
	*env
	rt     *Runtime
	store  *files.Store
	photos *Entity[photo]
	mux    *http.ServeMux
	server *httptest.Server
	tokens map[string]string
	denied atomic.Pointer[string]
	// busy counts the requests that are served.
	busy atomic.Int64
}

func newDownloads(t *testing.T, places int) *downloads {
	t.Helper()
	d := &downloads{env: newEnv(t), tokens: map[string]string{}}
	ddl, err := files.Migration(d.runtime)
	if err != nil {
		t.Fatal(err)
	}
	for _, statement := range []string{ddl,
		"CREATE TABLE app.photos (tenant_id text NOT NULL, id text NOT NULL, name text NOT NULL, content jsonb, authz_token text NOT NULL DEFAULT '', PRIMARY KEY (tenant_id, id))",
		"ALTER TABLE app.photos ENABLE ROW LEVEL SECURITY", "ALTER TABLE app.photos FORCE ROW LEVEL SECURITY",
		"CREATE POLICY photos_tenant ON app.photos USING (tenant_id = current_setting('app.tenant', true)) WITH CHECK (tenant_id = current_setting('app.tenant', true))",
		"GRANT SELECT, INSERT ON app.photos TO " + d.runtime} {
		d.insert(t, statement)
	}
	random := make([]byte, 32)
	_, _ = rand.Read(random)
	ring, err := sealed.ParseRing([]byte("1 " + base64.StdEncoding.EncodeToString(random)))
	if err != nil {
		t.Fatal(err)
	}
	if d.store, err = files.NewStore(ring); err != nil {
		t.Fatal(err)
	}
	transfers, err := files.NewTransfers(places, places, false)
	if err != nil {
		t.Fatal(err)
	}
	az, err := authz.New(authz.Config{Provider: &fakeDecision{decide: func(r authz.EvaluationRequest) bool {
		no := d.denied.Load()
		return no == nil || !strings.HasSuffix(r.Resource.ID, "/"+base64.RawURLEncoding.EncodeToString([]byte(*no)))
	}}, DB: d.db, Schema: "authz", Outbox: d.queue})
	if err != nil {
		t.Fatal(err)
	}
	if d.rt, err = New(Config{DB: d.db, AuditDB: d.auditDB, Audit: d.writer, AuditSettings: audit.Settings{Level: audit.LevelChange},
		Authz: az, Service: "shop", CursorKey: testCursorKey, Files: d.store, Transfers: transfers}); err != nil {
		t.Fatal(err)
	}
	if d.photos, err = NewEntity(Spec{Name: "photo", Schema: "app", Table: "photos", Key: "id", Columns: []string{"id", "name", "content"},
		ResourceType: "photo", ReadPermission: "view", ListPermission: "view", Fields: audit.Fields{"content": audit.PII},
		Types: map[string]ColumnType{"id": ColumnText, "name": ColumnText, "content": ColumnFile}},
		func(r Row) (p photo, err error) {
			if p.ID, err = r.Text("id"); err != nil {
				return p, err
			}
			if p.Name, err = r.Text("name"); err != nil {
				return p, err
			}
			p.Content, err = r.File("content")
			return p, err
		}); err != nil {
		t.Fatal(err)
	}
	d.mux = http.NewServeMux()
	for path, spec := range map[string]DownloadSpec[photo]{"content": {Personal: true, Name: func(p photo) string { return p.Name }}, "open": {},
		"ranged":  {Personal: true, Ranges: true},
		"preview": {Preview: true}, "personal-preview": {Personal: true, Preview: true},
		"viewed": {Personal: true, Viewed: true}, "viewed-open": {Viewed: true}, "viewed-preview": {Personal: true, Preview: true, Viewed: true}} {
		d.mount(t, path, d.photos, spec)
	}
	key := authntest.NewKey(t, "k1")
	set, err := authn.ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "shop", ProblemCode: "SHOP", Keys: set, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	for _, tenantID := range []string{"t1", "t2"} {
		// Each token stands for the requests of one person in one tenant, whose membership is what the tenant check proves.
		claims := authntest.Claims("https://issuer.example", "shop", "u-7", time.Now())
		// The claim only makes the two tokens of the person differ.
		claims["tenant"] = tenantID
		d.tokens[tenantID] = authntest.Mint(t, authntest.Header("k1"), claims, key)
	}
	served := tenantInToken(t, verifier, d.mux)
	d.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.busy.Add(1)
		defer d.busy.Add(-1)
		served.ServeHTTP(w, r)
	}))
	t.Cleanup(d.server.Close)
	return d
}

// mount serves the routes of the file of a photo at path, as spec says, and those of its versions below it.
func (d *downloads) mount(t *testing.T, path string, photos *Entity[photo], spec DownloadSpec[photo]) {
	t.Helper()
	spec.Query, spec.Entity, spec.File = mustQuery(t, "download-"+path, photos), photos, func(p photo) files.File { return p.Content }
	spec.Probes, spec.SubjectType, spec.ID = probe.NewRecorder(nil), "user", func(r *http.Request) string { return r.PathValue("id") }
	h, err := ServeDownload(d.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	d.mux.Handle("/photos/{id}/"+path, h)
	// The field also keeps its versions: the same routes serve them below it.
	spec.Query = mustQuery(t, "download-"+path+"-version", photos)
	spec.Of, spec.Number = files.Owner{EntityID: "Doc", FieldID: "content"}, func(r *http.Request) string { return r.PathValue("version") }
	if h, err = ServeDownload(d.rt, spec); err != nil {
		t.Fatal(err)
	}
	d.mux.Handle("/photos/{id}/"+path+"/versions/{version}", h)
	spec.Query = mustQuery(t, "list-"+path+"-versions", photos)
	kind := map[string]string{"content": "FileVersionList"}[path]
	if h, err = ServeVersions(d.rt, spec, kind); err != nil {
		t.Fatal(err)
	}
	d.mux.Handle("/photos/{id}/"+path+"/versions", h)
}

// put stores the photo id of t1 with a file of data, as an upload does.
func (d *downloads) put(t *testing.T, id, name string, data []byte) files.File {
	t.Helper()
	return d.putVersion(t, id, name, 1, data)
}

// putVersion is put for the version number of the file of the photo; a number above 1 is of a photo that is there.
func (d *downloads) putVersion(t *testing.T, id, name string, number int, data []byte) files.File {
	t.Helper()
	ctx := context.Background()
	tx, err := tenant.Begin(ctx, d.db, mustTenant(t, "t1"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	u, err := d.store.Stage(ctx, tx, "t1", files.Owner{EntityID: "Doc", Row: id, FieldID: "content", Version: number}, files.Type(data[:min(len(data), files.SniffBytes)]), int64(len(data)), files.DefaultTenantBytes)
	if err != nil {
		t.Fatal(err)
	}
	for rest := data; ; {
		n := min(len(rest), files.PieceBytes)
		if err := u.Append(ctx, tx, rest[:n]); err != nil {
			t.Fatal(err)
		}
		if rest = rest[n:]; len(rest) == 0 {
			break
		}
	}
	f, err := u.Done()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.store.Put(ctx, tx, "t1", []files.New{{Owner: files.Owner{EntityID: "Doc", Row: id, FieldID: "content", Version: number}, File: f}}); err != nil {
		t.Fatal(err)
	}
	if number == 1 {
		if _, err := tx.ExecContext(ctx, `INSERT INTO app.photos (tenant_id, id, name, content) VALUES ('t1', $1, $2, $3)`, id, name, files.Column(f)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tenant.Commit(ctx, tx, mustTenant(t, "t1")); err != nil {
		t.Fatal(err)
	}
	if number > 1 {
		column, err := files.Column(f.OfVersion(number)).Value()
		if err != nil {
			t.Fatal(err)
		}
		d.insert(t, `UPDATE app.photos SET content = $1 WHERE tenant_id = 't1' AND id = $2`, column, id)
	}
	return f
}

// ask sends a request to the route path of the photo id, and gives the answer with its whole body.
func (d *downloads) ask(t *testing.T, method, tenantID, id, path string, header ...string) (*http.Response, []byte, error) {
	t.Helper()
	r, err := http.NewRequest(method, d.server.URL+"/photos/"+id+"/"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+d.tokens[tenantID])
	for i := 0; i+1 < len(header); i += 2 {
		r.Header.Set(header[i], header[i+1])
	}
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		return nil, nil, err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	return response, body, err
}

func (d *downloads) reads(t *testing.T, operation string) int {
	t.Helper()
	return d.count(t, `SELECT count(*) FROM stego.audit_event WHERE action = 'read' AND operation = $1`, operation)
}

// person is the principal of the tokens of the test.
func (d *downloads) person(t *testing.T) authz.Principal {
	t.Helper()
	subject, err := authz.AccountSubject("user", accounttest.ID("https://issuer.example", "u-7"))
	if err != nil {
		t.Fatal(err)
	}
	return mustPrincipal(t, subject.String())
}

// idle waits until no request is served: each connection of the server is idle or closed.
func (d *downloads) idle(t *testing.T) {
	t.Helper()
	for range 500 {
		if d.busy.Load() == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("a request is still served")
}

// closed fails the test when a reader of a file, or a connection of the pool, is still in use.
func (d *downloads) closed(t *testing.T, after string) {
	t.Helper()
	for range 200 {
		if d.store.Readers() == 0 && d.db.Stats().InUse == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Errorf("%s: %d readers and %d connections are in use", after, d.store.Readers(), d.db.Stats().InUse)
}

func TestDownload(t *testing.T) {
	jpeg := func(n int) []byte {
		return append([]byte("\xff\xd8\xff"), bytes.Repeat([]byte{1, 2, 3, 4, 5, 6, 7}, n/7)...)
	}

	t.Run("ST-SUP-RC20-OC64-T03 A download gives the bytes with the headers of a file that is no page, and HEAD gives them with no body", func(t *testing.T) {
		d := newDownloads(t, 4)
		large, small := jpeg(3*files.PieceBytes), []byte("<html><script>alert(1)</script>")
		f := d.put(t, "p1", `Plan "Süd"; a=b.jpg`, large)
		d.put(t, "p2", "../../etc/passwd", small)
		response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content")
		if err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(body, large) {
			t.Fatalf("the download gave %v, %v and %d bytes", response, err, len(body))
		}
		want := map[string]string{"Content-Type": "image/jpeg", "Content-Length": fmt.Sprint(len(large)), "X-Content-Type-Options": "nosniff",
			"Content-Security-Policy": "sandbox", "Cache-Control": "no-store", "Etag": `"` + f.SHA256() + `"`,
			"Content-Disposition": `attachment; filename*=utf-8''Plan%20%22S%C3%BCd%22%3B%20a%3Db.jpg`}
		for name, value := range want {
			if got := response.Header.Values(name); len(got) != 1 || got[0] != value {
				t.Errorf("%s is %q, want %q", name, got, value)
			}
		}
		head, body, err := d.ask(t, http.MethodHead, "t1", "p1", "content")
		if err != nil || head.StatusCode != http.StatusOK || len(body) != 0 {
			t.Errorf("HEAD gave %v, %v and %d bytes", head, err, len(body))
		}
		for name, value := range want {
			if got := head.Header.Get(name); got != value {
				t.Errorf("%s of HEAD is %q, want %q", name, got, value)
			}
		}
		// A page is neither shown nor named as one, and a name that is not safe is left out.
		response, body, err = d.ask(t, http.MethodGet, "t1", "p2", "content")
		if err != nil || !bytes.Equal(body, small) || response.Header.Get("Content-Type") != files.Binary || response.Header.Get("Content-Disposition") != "attachment" {
			t.Errorf("the page gave %v, %v, %q", response, err, body)
		}
		if n, checks := d.reads(t, OperationDownload), d.reads(t, OperationDownloadCheck); n != 2 || checks != 1 {
			t.Errorf("%d and %d read audit rows of two downloads and a HEAD", n, checks)
		}
		var state string
		if err := d.admin.QueryRow(`SELECT after::text FROM stego.audit_event WHERE operation = 'download' AND resource_id = 'p1' LIMIT 1`).Scan(&state); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(state, f.ID()) || strings.Contains(state, f.SHA256()) {
			t.Errorf("the audit row holds %s", state)
		}
		// The same file as one that is not personal: a client may keep it.
		response, _, err = d.ask(t, http.MethodGet, "t1", "p1", "open")
		if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "private, no-cache" || d.reads(t, OperationDownload) != 3 {
			t.Errorf("the open file gave %v, %v and %d audit rows", response, err, d.reads(t, OperationDownload))
		}
		d.closed(t, "after the downloads")
	})

	t.Run("ST-SUP-RC20-OC64-T04 A deny, a missing row, a row of another tenant, a row with no file, and a file that is checked or refused give the same 404, also with the hash of the file", func(t *testing.T) {
		d := newDownloads(t, 4)
		tag := `"` + d.put(t, "p1", "a.jpg", jpeg(100)).SHA256() + `"`
		d.put(t, "checked", "a.jpg", jpeg(100))
		d.put(t, "refused", "a.jpg", jpeg(100))
		d.insert(t, `INSERT INTO app.photos (tenant_id, id, name) VALUES ('t1', 'none', 'a.jpg')`)
		for _, state := range []string{files.Checking, files.Refused} {
			d.insert(t, `UPDATE app.photos SET content = jsonb_set(content, '{state}', to_jsonb($1::text)) WHERE id = $2`, state, map[string]string{files.Checking: "checked", files.Refused: "refused"}[state])
			d.insert(t, `UPDATE stego_files.files SET state = $1 WHERE row_id = $2`, state, map[string]string{files.Checking: "checked", files.Refused: "refused"}[state])
		}
		if response, _, err := d.ask(t, http.MethodGet, "t1", "p1", "content", "If-None-Match", `W/"x", `+tag); err != nil || response.StatusCode != http.StatusNotModified || response.Header.Get("Etag") != tag {
			t.Fatalf("the hash of the file gave %v, %v, want 304", response, err)
		}
		if n := d.reads(t, OperationDownloadCheck); n != 1 {
			t.Errorf("%d read audit rows of a 304, want 1", n)
		}
		denied := "p1"
		d.denied.Store(&denied)
		var first string
		for _, c := range [][2]string{{"t1", "p1"}, {"t1", "nowhere"}, {"t2", "checked"}, {"t1", "none"}, {"t1", "checked"}, {"t1", "refused"}} {
			for _, header := range [][]string{nil, {"If-None-Match", tag}, {"If-None-Match", "*"}} {
				for _, path := range []string{"content", "open"} {
					response, body, err := d.ask(t, http.MethodGet, c[0], c[1], path, header...)
					if err != nil || response.StatusCode != http.StatusNotFound || response.Header.Get("Etag") != "" {
						t.Fatalf("%v %v gave %v, %v", c, header, response, err)
					}
					if first == "" {
						first = string(body)
					}
					if string(body) != first {
						t.Errorf("%v gave %s, want %s", c, body, first)
					}
				}
			}
		}
		d.closed(t, "after the refusals")
	})

	t.Run("ST-SUP-RC20-OC64-T05 A slow client holds no connection of the pool, and a client that goes away or a piece that does not open ends the download with its reader closed", func(t *testing.T) {
		d := newDownloads(t, 4)
		large := jpeg(24 * files.PieceBytes)
		d.put(t, "p1", "a.jpg", large)
		conn, err := net.Dial("tcp", d.server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.(*net.TCPConn).SetReadBuffer(4096)
		fmt.Fprintf(conn, "GET /photos/p1/content HTTP/1.1\r\nHost: files\r\nAuthorization: Bearer %s\r\n\r\n", d.tokens["t1"])
		if _, err := io.ReadFull(conn, make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		time.Sleep(300 * time.Millisecond)
		if d.store.Readers() != 1 || d.db.Stats().InUse != 0 {
			t.Errorf("a client that does not read holds %d readers and %d connections, want 1 and 0", d.store.Readers(), d.db.Stats().InUse)
		}
		conn.Close()
		d.closed(t, "after the client went away")
		d.insert(t, `UPDATE stego_files.chunks SET sealed = set_byte(sealed, 100, get_byte(sealed, 100) # 1) WHERE number = 20`)
		if response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content"); err == nil || response.StatusCode != http.StatusOK || !bytes.Equal(body, large[:len(body)]) || len(body) >= len(large) {
			t.Errorf("a changed piece gave %v with %d bytes, want an answer that ends early", err, len(body))
		}
		d.closed(t, "after a piece that does not open")
		d.insert(t, `DELETE FROM stego_files.chunks WHERE number = 0`)
		if response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content"); err != nil || response.StatusCode != http.StatusNotFound || response.Header.Get("Etag") != "" {
			t.Errorf("a first piece that is not there gave %v, %v, %s", response, err, body)
		}
		d.insert(t, `UPDATE stego_files.files SET file_key = 'none'::bytea`)
		if response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content"); err != nil || response.StatusCode != http.StatusInternalServerError {
			t.Errorf("a key that does not open gave %v, %v, %s", response, err, body)
		}
		d.closed(t, "after the failures")
	})

	t.Run("ST-SUP-RC20-OC64-T06 A download with no free place gives 503 with Retry-After, one whose audit row is not written gives no byte, and one with no token 401", func(t *testing.T) {
		d := newDownloads(t, 1)
		d.put(t, "p1", "a.jpg", jpeg(100))
		release := d.rt.transfers.Take(t.Context(), "t1", "someone", 1)
		response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content")
		if err != nil || response.StatusCode != http.StatusServiceUnavailable || response.Header.Get("Retry-After") == "" || !strings.Contains(string(body), ErrorCodeFileBusy) {
			t.Errorf("no free place gave %v, %v, %s", response, err, body)
		}
		release()
		d.insert(t, "REVOKE INSERT ON "+audit.RecordSchema+"."+audit.EventsTable+" FROM "+d.runtime)
		response, body, err = d.ask(t, http.MethodGet, "t1", "p1", "content")
		if err != nil || response.StatusCode != http.StatusInternalServerError || bytes.Contains(body, []byte("\xff\xd8")) {
			t.Errorf("a refused audit row gave %v, %v, %q", response, err, body)
		}
		d.tokens["none"] = "x"
		if response, _, err = d.ask(t, http.MethodGet, "none", "p1", "content"); err != nil || response.StatusCode != http.StatusUnauthorized {
			t.Errorf("a wrong token gave %v, %v", response, err)
		}
		if response, _, err = d.ask(t, http.MethodPost, "t1", "p1", "content"); err != nil || response.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("a POST gave %v, %v", response, err)
		}
	})

	t.Run("ST-SUP-RC20-OC64-T10 A denied download and one that ends in 304 take no place: they get their answer while every place is taken", func(t *testing.T) {
		d := newDownloads(t, 1)
		tag := `"` + d.put(t, "p1", "a.jpg", jpeg(100)).SHA256() + `"`
		d.put(t, "p2", "b.jpg", jpeg(100))
		denied := "p2"
		d.denied.Store(&denied)
		release := d.rt.transfers.Take(t.Context(), "t1", "someone", 1)
		defer release()
		for id, want := range map[string]int{"p1": http.StatusNotModified, "p2": http.StatusNotFound, "nowhere": http.StatusNotFound} {
			if response, body, err := d.ask(t, http.MethodGet, "t1", id, "content", "If-None-Match", tag); err != nil || response.StatusCode != want {
				t.Errorf("%s gave %v, %v, %s, want %d", id, response, err, body, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC64-T12 Each request that sends a file, personal or not, writes one audit row with the operation download that names the field and the version, and no other request does", func(t *testing.T) {
		d := newDownloads(t, 1)
		tag := `"` + d.put(t, "p1", "a.jpg", jpeg(100)).SHA256() + `"`
		d.insert(t, `UPDATE stego_files.files SET version = 3`)
		rows := func(want map[string]int) {
			t.Helper()
			for operation, n := range want {
				if got := d.reads(t, operation); got != n {
					t.Errorf("%d audit rows with the operation %s, want %d", got, operation, n)
				}
			}
			if all := d.count(t, `SELECT count(*) FROM stego.audit_event`); all != want[OperationDownload]+want[OperationDownloadCheck] {
				t.Errorf("%d audit rows in all, want %d", all, want[OperationDownload]+want[OperationDownloadCheck])
			}
		}
		ask := func(method, id, path string, status int, header ...string) {
			t.Helper()
			if response, body, err := d.ask(t, method, "t1", id, path, header...); err != nil || response.StatusCode != status {
				t.Errorf("%s of %s of %s gave %v, %v, %s", method, path, id, response, err, body)
			}
		}
		ask(http.MethodGet, "p1", "content", http.StatusOK)
		ask(http.MethodGet, "p1", "open", http.StatusOK)
		rows(map[string]int{OperationDownload: 2, OperationDownloadCheck: 0})
		if n := d.count(t, `SELECT count(*) FROM stego.audit_event WHERE resource_type = 'photo' AND resource_id = 'p1' AND actor_id LIKE 'user:%' AND outcome = 'ok'
			AND after::text::jsonb = '{"field_id": "content", "version": 3}'`); n != 2 {
			t.Errorf("%d of the 2 rows name the person, the field and the version", n)
		}
		// A request that gets no byte is a check of a personal file, and nothing for another one.
		ask(http.MethodHead, "p1", "content", http.StatusOK)
		ask(http.MethodHead, "p1", "open", http.StatusOK)
		ask(http.MethodGet, "p1", "content", http.StatusNotModified, "If-None-Match", tag)
		ask(http.MethodGet, "p1", "open", http.StatusNotModified, "If-None-Match", tag)
		release := d.rt.transfers.Take(t.Context(), "t1", "someone", 1)
		ask(http.MethodGet, "p1", "content", http.StatusServiceUnavailable)
		ask(http.MethodGet, "p1", "open", http.StatusServiceUnavailable)
		release()
		ask(http.MethodGet, "nowhere", "open", http.StatusNotFound)
		rows(map[string]int{OperationDownload: 2, OperationDownloadCheck: 3})
		// With no row there is no byte, also of a file that is not personal.
		d.insert(t, "REVOKE INSERT ON "+audit.RecordSchema+"."+audit.EventsTable+" FROM "+d.runtime)
		for _, path := range []string{"content", "open"} {
			response, body, err := d.ask(t, http.MethodGet, "t1", "p1", path)
			if err != nil || response.StatusCode != http.StatusInternalServerError || bytes.Contains(body, []byte("\xff\xd8")) || response.Header.Get("Etag") != "" || response.Header.Get("Content-Disposition") != "" {
				t.Errorf("%s with a refused audit row gave %v, %v, %q", path, response, err, body)
			}
		}
		d.closed(t, "after the refusals")
	})

	t.Run("ST-SUP-RC20-OC64-T13 A download of a preview writes no audit row, and one of a preview that is personal data writes one", func(t *testing.T) {
		d := newDownloads(t, 1)
		data := jpeg(100)
		d.put(t, "p1", "a.jpg", data)
		for i, path := range []string{"preview", "personal-preview"} {
			if response, body, err := d.ask(t, http.MethodGet, "t1", "p1", path); err != nil || response.StatusCode != http.StatusOK || !bytes.Equal(body, data) {
				t.Errorf("%s gave %v, %v and %d bytes", path, response, err, len(body))
			}
			if n, all := d.reads(t, OperationDownload), d.count(t, `SELECT count(*) FROM stego.audit_event`); n != i || all != i {
				t.Errorf("after %s there are %d downloads in %d audit rows, want %d", path, n, all, i)
			}
		}
	})

	t.Run("ST-SUP-RP11-LC28-T16 A download that sends a file counts as a view and is kept as a download, also shortly after a view or beside one, and a preview, a HEAD, a 304 and a refused request do not", func(t *testing.T) {
		d := newDownloads(t, 1)
		text, err := ViewersMigration(d.runtime)
		if err != nil {
			t.Fatal(err)
		}
		d.insert(t, text)
		d.insert(t, "GRANT UPDATE ON app.photos TO "+d.runtime)
		t.Cleanup(func() { _, _ = d.admin.Exec("DROP SCHEMA IF EXISTS stego_viewers CASCADE") })
		data := append(jpeg(100), make([]byte, 2*files.PieceBytes)...)
		d.put(t, "p1", "a.jpg", data)
		tag := `"` + fmt.Sprintf("%x", sha256.Sum256(data)) + `"`
		tn := mustTenant(t, "t1")
		// viewers gives the entries of p1 in the list, or among the erased persons.
		viewers := func(erased bool) []Viewer {
			t.Helper()
			tx, err := tenant.Begin(context.Background(), d.db, tn, &sql.TxOptions{ReadOnly: true})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			read := Viewers
			if erased {
				read = ErasedViewers
			}
			got, _, err := read(context.Background(), tx, tn, "photo", "p1", time.Now().Add(-24*time.Hour), ViewerPosition{}, 10)
			if err != nil {
				t.Fatal(err)
			}
			return got
		}
		get := func(path string, status int, header ...string) {
			t.Helper()
			if response, body, err := d.ask(t, http.MethodGet, "t1", "p1", path, header...); err != nil || response.StatusCode != status || status == http.StatusOK && !bytes.Equal(body, data) {
				t.Fatalf("%s gave %v, %v and %d bytes", path, response, err, len(body))
			}
			// The view is written after the client has the file, so wait until the handler gave its connection back.
			d.server.Client().CloseIdleConnections()
			d.closed(t, path)
			d.idle(t)
		}
		for path, header := range map[string][]string{"viewed": {"If-None-Match", tag}, "viewed-open": {"If-None-Match", tag}} {
			get(path, http.StatusNotModified, header...)
		}
		if response, _, err := d.ask(t, http.MethodHead, "t1", "p1", "viewed"); err != nil || response.StatusCode != http.StatusOK {
			t.Fatalf("HEAD gave %v, %v", response, err)
		}
		no := "p1"
		d.denied.Store(&no)
		get("viewed", http.StatusNotFound)
		d.denied.Store(nil)
		for _, path := range []string{"viewed-preview", "content"} {
			get(path, http.StatusOK)
		}
		if got := viewers(false); len(got) != 0 {
			t.Fatalf("the requests that are no download of a counted field gave the viewers %+v", got)
		}
		// A person views the row, and downloads its file inside the 15 minutes.
		person := d.person(t)
		d.rt.RecordView(context.Background(), tn, person, d.photos, "p1")
		if got := viewers(false); len(got) != 1 || !got[0].LastDownloaded.IsZero() {
			t.Fatalf("after a view the viewers are %+v, want one with no download", got)
		}
		get("viewed-open", http.StatusOK)
		first := viewers(false)
		if len(first) != 1 || first[0].LastDownloaded.IsZero() || !first[0].LastDownloaded.Equal(first[0].LastViewed) || !first[0].FirstViewed.Before(first[0].LastViewed) {
			t.Fatalf("after the download the viewers are %+v, want the download as the last view", first)
		}
		get("viewed", http.StatusOK)
		d.rt.RecordView(context.Background(), tn, person, d.photos, "p1")
		if got := viewers(false); !slices.Equal(got, first) {
			t.Errorf("a second download and a view inside the 15 minutes changed %+v to %+v", first, got)
		}
		// A view later moves the last view only.
		d.insert(t, "UPDATE stego_viewers.entries SET first_viewed_at = first_viewed_at - interval '1 hour', last_viewed_at = last_viewed_at - interval '1 hour', last_downloaded_at = last_downloaded_at - interval '1 hour'")
		d.rt.RecordView(context.Background(), tn, person, d.photos, "p1")
		if got := viewers(false); len(got) != 1 || !got[0].LastDownloaded.Equal(first[0].LastDownloaded.Add(-time.Hour)) || !got[0].LastViewed.After(first[0].LastViewed) {
			t.Errorf("a later view gave %+v, want the download of before", got)
		}
		// The person is erased. The audit rows of the downloads stay, and bring nobody back.
		forget := func() {
			t.Helper()
			tx, err := tenant.Begin(context.Background(), d.db, tn, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = tx.Rollback() }()
			if err := ForgetViewer(context.Background(), tx, tn, person.Subject()); err != nil {
				t.Fatal(err)
			}
			if err := tenant.Commit(context.Background(), tx, tn); err != nil {
				t.Fatal(err)
			}
		}
		forget()
		rows := d.reads(t, OperationDownload)
		if got, kept := viewers(false), viewers(true); len(got) != 0 || len(kept) != 1 || kept[0].LastDownloaded.IsZero() || rows == 0 {
			t.Errorf("after the erasure the viewers are %+v, the erased ones %+v, and there are %d audit rows of a download", got, kept, rows)
		}
		get("viewed-preview", http.StatusOK)
		if got := viewers(false); len(got) != 0 || d.reads(t, OperationDownload) != rows+1 {
			t.Errorf("the audit row of a personal preview brought %+v back, or was not written", got)
		}
		// A view after the erasure shows no download from before it, and a download after it is written at once.
		d.rt.RecordView(context.Background(), tn, person, d.photos, "p1")
		if got := viewers(false); len(got) != 1 || !got[0].LastDownloaded.IsZero() {
			t.Errorf("a view after the erasure gave %+v, want no download from before it", got)
		}
		d.insert(t, "UPDATE stego_viewers.entries SET last_downloaded_at = f.forgotten_at - interval '1 second' FROM stego_viewers.forgotten f")
		get("viewed", http.StatusOK)
		if got := viewers(false); len(got) != 1 || got[0].LastDownloaded.IsZero() {
			t.Errorf("a download after the erasure gave %+v, want its time", got)
		}
		// A download beside a view of the same person waits for it, since the view does not tell of the download.
		d.insert(t, "DELETE FROM stego_viewers.entries")
		tx, err := d.admin.Begin()
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback() }()
		if _, err := tx.Exec("SELECT " + strings.NewReplacer("$1", "'t1'", "$2", "'photo'", "$3", "'p1'", "$4", "'"+person.Subject().String()+"'").Replace("pg_advisory_xact_lock("+viewLock+")")); err != nil {
			t.Fatal(err)
		}
		time.AfterFunc(20*time.Millisecond, func() { _ = tx.Rollback() })
		get("viewed", http.StatusOK)
		if got := viewers(false); len(got) != 1 || got[0].LastDownloaded.IsZero() {
			t.Errorf("a download beside a view gave %+v, want its time", got)
		}
	})

	t.Run("ST-SUP-RP11-LC08-T07 A read of rows whose only personal field is a file writes no read audit row, and gives what the row holds of the file", func(t *testing.T) {
		d := newDownloads(t, 4)
		f := d.put(t, "p1", "a.jpg", jpeg(100))
		q := mustListQuery(t, "photos", d.photos, "view")
		text, err := Run(context.Background(), d.rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
			func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (string, error) {
				repo, err := Repo(h, d.photos)
				if err != nil {
					return "", err
				}
				page, err := repo.List(ctx, ListRequest{Limit: 10})
				if err != nil || len(page.Items) != 1 {
					return "", fmt.Errorf("%d rows, %w", len(page.Items), err)
				}
				one, err := repo.Get(ctx, "p1")
				if err != nil {
					return "", err
				}
				text, err := json.Marshal(one.Value().Content)
				return string(text), err
			})
		if want := fmt.Sprintf(`{"state":"ready","bytes":%d,"media_type":"image/jpeg","sha256":"%s"}`, f.Bytes(), f.SHA256()); err != nil || text != want {
			t.Errorf("the row gives %s, %v, want %s", text, err, want)
		}
		if n := d.reads(t, "photos"); n != 0 {
			t.Errorf("%d read audit rows, want none", n)
		}
	})
}

func TestReadAuditPage(t *testing.T) {
	t.Run("ST-SUP-RP11-LC08-T08 The read audit rows of one page are written in one transaction, or none of them", func(t *testing.T) {
		e := newEnv(t)
		e.insert(t, `INSERT INTO app.people (tenant_id, id, email, roles) SELECT 't1', 'p-' || lpad(n::text, 4, '0'), 'x@x.example', '[]' FROM generate_series(1, 300) AS n`)
		rt := e.servedRuntime(t, &fakeDecision{decide: allowAll})
		people := personEntity(t, personTypes())
		q := mustListQuery(t, "people", people, "view")
		list := func(limit int) error {
			_, err := Run(context.Background(), rt, q, bound(t, "t1", "user:u-7", q.Name()), struct{}{},
				func(ctx context.Context, _ struct{}, h *Handle[noProbe]) (int, error) {
					repo, err := Repo(h, people)
					if err != nil {
						return 0, err
					}
					page, err := repo.List(ctx, ListRequest{Limit: limit})
					return len(page.Items), err
				})
			return err
		}
		if err := list(250); err != nil {
			t.Fatal(err)
		}
		const rows, groups = `SELECT count(*) FROM stego.audit_event WHERE operation = 'people'`, `SELECT count(DISTINCT xmin::text) FROM stego.audit_event WHERE operation = 'people'`
		if n, tx := e.count(t, rows), e.count(t, groups); n != 250 || tx != 1 {
			t.Errorf("a page of 250 wrote %d audit rows in %d transactions, want 250 in 1", n, tx)
		}
		// The insert of the 200th row fails: the page gives no result and leaves no row.
		e.insert(t, `CREATE FUNCTION app.stop() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.resource_id = 'p-0200' THEN RAISE EXCEPTION 'stop'; END IF; RETURN NEW; END $$`)
		e.insert(t, `CREATE TRIGGER stop BEFORE INSERT ON `+audit.RecordSchema+"."+audit.EventsTable+` FOR EACH ROW EXECUTE FUNCTION app.stop()`)
		if err := list(250); err == nil {
			t.Error("a page whose audit was not written gave a result")
		}
		if n := e.count(t, rows); n != 250 {
			t.Errorf("%d audit rows after a page that failed, want the 250 of the first one", n)
		}
	})
}

// bucket is a store outside the database in memory. A test sets its objects, and down makes it not answer.
type bucket struct {
	files.Outside
	mu      sync.Mutex
	objects map[string][]byte
	down    bool
	asked   []int64
}

func (b *bucket) Name() string { return "bucket" }

// bucketID is the ID in the mark of the bucket, which the records name.
const bucketID = "55555555-5555-5555-5555-555555555555"

func (b *bucket) ReadMark(context.Context, string) ([]byte, string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.down {
		return nil, "", errors.New("no answer")
	}
	return []byte(`{"store":"` + bucketID + `","installation":"66666666-6666-6666-6666-666666666666","beat":"77777777-7777-7777-7777-777777777777"}`), "t", nil
}

func (b *bucket) Get(_ context.Context, name string, offset, size int64) (io.ReadCloser, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.objects[name]
	switch {
	case b.down:
		return nil, errors.New("no answer")
	case !ok:
		return nil, files.ErrNoObject
	case int64(len(data)) != size:
		return nil, files.ErrObject
	}
	b.asked = append(b.asked, offset)
	return io.NopCloser(bytes.NewReader(data[offset:])), nil
}

// move puts the sealed pieces of the file into the bucket, as the job of the controller does.
func (d *downloads) move(t *testing.T, to *bucket, f files.File) {
	t.Helper()
	var object []byte
	if err := d.admin.QueryRow(`SELECT string_agg(sealed, ''::bytea ORDER BY number) FROM stego_files.chunks WHERE file_id = $1`, f.ID()).Scan(&object); err != nil {
		t.Fatal(err)
	}
	to.mu.Lock()
	to.objects["files/"+f.ID()] = object
	to.mu.Unlock()
	for _, text := range []string{`UPDATE stego_files.files SET store = '` + bucketID + `', object = 'files/' || id::text WHERE id = $1`, `DELETE FROM stego_files.chunks WHERE file_id = $1`} {
		if _, err := d.admin.Exec(text, f.ID()); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDownloadRange(t *testing.T) {
	d := newDownloads(t, 4)
	data := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 3*files.PieceBytes+100)...)
	_, _ = rand.Read(data[8:])
	f := d.put(t, "p1", "a.png", data)
	size := len(data)
	tag := `"` + f.SHA256() + `"`

	t.Run("ST-SUP-RC20-OC67-T08 A request gets one range of the file, across its pieces and in each store, and each such request is decided and writes its read audit row", func(t *testing.T) {
		outside := &bucket{objects: map[string][]byte{}}
		store, err := d.store.WithOutside(outside)
		if err != nil {
			t.Fatal(err)
		}
		d.rt.files = store
		defer func() { d.rt.files = d.store }()
		for _, where := range []string{"database", "bucket"} {
			if where == "bucket" {
				d.move(t, outside, f)
			}
			before := d.reads(t, OperationDownload)
			cases := []struct {
				value      string
				start, end int
			}{
				{"bytes=0-0", 0, 1}, {"bytes=10-99", 10, 100}, {fmt.Sprintf("bytes=%d-%d", files.PieceBytes-1, 2*files.PieceBytes), files.PieceBytes - 1, 2*files.PieceBytes + 1},
				{fmt.Sprintf("bytes=%d-", 3*files.PieceBytes+7), 3*files.PieceBytes + 7, size}, {"bytes=-5", size - 5, size}, {"Bytes=5-99999999999999999999", 5, size},
				{"bytes=-99999999999", 0, size}, {fmt.Sprintf("bytes=%d-%d", files.PieceBytes, 2*files.PieceBytes-1), files.PieceBytes, 2 * files.PieceBytes},
			}
			for _, c := range cases {
				a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged", "Range", c.value, "If-Range", tag)
				if err != nil || a.StatusCode != http.StatusPartialContent || !bytes.Equal(body, data[c.start:c.end]) || a.Header.Get("Etag") != tag || a.Header.Get("Accept-Ranges") != "bytes" ||
					a.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", c.start, c.end-1, size) || a.Header.Get("Content-Security-Policy") != "sandbox" {
					t.Errorf("%s: %s gave %d, %d bytes, %v, %v", where, c.value, a.StatusCode, len(body), a.Header, err)
				}
			}
			if n := d.reads(t, OperationDownload) - before; n != len(cases) {
				t.Errorf("%s: %d read audit rows of %d requests", where, n, len(cases))
			}
			for name, header := range map[string][]string{"another file": {"Range", "bytes=1-2", "If-Range", `"other"`}, "a weak tag": {"Range", "bytes=1-2", "If-Range", "W/" + tag},
				"a date": {"Range", "bytes=1-2", "If-Range", "Sun, 27 Dec 2026 10:00:00 GMT"}, "two ranges": {"Range", "bytes=1-2,5-6"}, "another unit": {"Range", "pieces=1-2"},
				"no order": {"Range", "bytes=5-2"}, "no number": {"Range", "bytes=a-2"}, "nothing": {"Range", "bytes=-"}} {
				if a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged", header...); err != nil || a.StatusCode != http.StatusOK || !bytes.Equal(body, data) {
					t.Errorf("%s: %s gave %d and %d bytes, %v", where, name, a.StatusCode, len(body), err)
				}
			}
			for _, value := range []string{fmt.Sprintf("bytes=%d-", size), "bytes=-0"} {
				if a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged", "Range", value); err != nil || a.StatusCode != http.StatusRequestedRangeNotSatisfiable ||
					a.Header.Get("Content-Range") != fmt.Sprintf("bytes */%d", size) || !bytes.Contains(body, []byte(ErrorCodeFileRange)) {
					t.Errorf("%s: %s gave %d %s, %v", where, value, a.StatusCode, body, err)
				}
			}
			if a, body, err := d.ask(t, http.MethodHead, "t1", "p1", "ranged", "Range", "bytes=1-2"); err != nil || a.StatusCode != http.StatusOK || len(body) != 0 || a.Header.Get("Accept-Ranges") != "bytes" {
				t.Errorf("%s: HEAD gave %d %v, %v", where, a.StatusCode, a.Header, err)
			}
			if a, _, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged", "Range", "bytes=1-2", "If-None-Match", tag); err != nil || a.StatusCode != http.StatusNotModified {
				t.Errorf("%s: a file that the client has gave %d, %v", where, a.StatusCode, err)
			}
			id := "p1"
			d.denied.Store(&id)
			if a, _, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged", "Range", "bytes=1-2", "If-Range", tag); err != nil || a.StatusCode != http.StatusNotFound || a.Header.Get("Content-Range") != "" {
				t.Errorf("%s: a denied range gave %d, %v", where, a.StatusCode, err)
			}
			d.denied.Store(nil)
		}
		outside.mu.Lock()
		if slices.Contains(outside.asked, int64(0)) == false || !slices.ContainsFunc(outside.asked, func(at int64) bool { return at > 3*files.PieceBytes }) {
			t.Errorf("the store was asked for the places %v", outside.asked)
		}
		outside.mu.Unlock()
		if a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content", "Range", "bytes=1-2"); err != nil || a.StatusCode != http.StatusOK || a.Header.Get("Accept-Ranges") != "" || !bytes.Equal(body, data) {
			t.Errorf("a route with no ranges gave %d %v, %v", a.StatusCode, a.Header, err)
		}
		d.closed(t, "the ranges")

		// The errors of a store outside the database.
		for name, c := range map[string]struct {
			change func()
			status int
			code   string
		}{
			"a store that is down":         {func() { outside.down = true }, http.StatusServiceUnavailable, ErrorCodeFileUnavailable},
			"an object that is gone":       {func() { outside.down = false; delete(outside.objects, "files/"+f.ID()) }, http.StatusGone, ErrorCodeFileGone},
			"a store that no one knows of": {func() { d.rt.files = d.store }, http.StatusServiceUnavailable, ErrorCodeFileUnavailable},
		} {
			outside.mu.Lock()
			kept := maps.Clone(outside.objects)
			c.change()
			outside.mu.Unlock()
			a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged")
			if err != nil || a.StatusCode != c.status || !bytes.Contains(body, []byte(c.code)) || a.Header.Get("Etag") != "" || a.Header.Get("Cache-Control") != "no-store" || (c.status == 503) != (a.Header.Get("Retry-After") != "") {
				t.Errorf("%s gave %d %s %v, %v", name, a.StatusCode, body, a.Header, err)
			}
			outside.mu.Lock()
			outside.objects, outside.down, d.rt.files = kept, false, store
			outside.mu.Unlock()
		}
		d.closed(t, "the errors")
		if n := store.Readers(); n != 0 {
			t.Errorf("%d readers are open", n)
		}
	})
}

// hanging is a bucket that takes a request for an object and gives no answer, until the caller goes away.
type hanging struct {
	*bucket
	reads chan struct{}
}

func (h hanging) Get(ctx context.Context, _ string, _, _ int64) (io.ReadCloser, error) {
	h.reads <- struct{}{}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestHangingStore(t *testing.T) {
	t.Run("ST-SUP-RC20-OC64-T11 While a store outside gives no answer, one more download from it gets 503 at once, and one from the database its bytes", func(t *testing.T) {
		d := newDownloads(t, 4)
		b := hanging{&bucket{objects: map[string][]byte{}}, make(chan struct{}, 4)}
		store, err := d.store.WithOutside(b)
		if err != nil {
			t.Fatal(err)
		}
		d.rt.files = store
		d.move(t, b.bucket, d.put(t, "p1", "a", bytes.Repeat([]byte("x"), files.PieceBytes+1)))
		d.put(t, "p2", "b", []byte("small"))
		ctx, cancel := context.WithCancel(context.Background())
		// A person asks again and again for the file that does not come. One request waits for the bucket, and the others
		// must not take the places of the person.
		answers := make(chan int, 3)
		for range 3 {
			go func() {
				r, _ := http.NewRequestWithContext(ctx, http.MethodGet, d.server.URL+"/photos/p1/open", nil)
				r.Header.Set("Authorization", "Bearer "+d.tokens["t1"])
				response, err := http.DefaultClient.Do(r)
				if err != nil {
					answers <- 0
					return
				}
				response.Body.Close()
				answers <- response.StatusCode
			}()
		}
		<-b.reads
		for range 2 {
			if status := <-answers; status != http.StatusServiceUnavailable {
				t.Errorf("one more download from the bucket gave %d", status)
			}
		}
		if r, body, err := d.ask(t, http.MethodGet, "t1", "p2", "open"); err != nil || r.StatusCode != http.StatusOK || string(body) != "small" {
			t.Errorf("the file in the database gave %v, %v, %s", r, err, body)
		}
		if r, _, err := d.ask(t, http.MethodHead, "t1", "p1", "open"); err != nil || r.StatusCode != http.StatusOK {
			t.Errorf("HEAD, which reads no byte of the bucket, gave %v, %v", r, err)
		}
		cancel()
		<-answers
		d.closed(t, "after the client went away")
	})
}

func TestLargeDownload(t *testing.T) {
	large, every := largeBytes, decideEvery
	largeBytes, decideEvery = files.PieceBytes, 50*time.Millisecond
	t.Cleanup(func() { largeBytes, decideEvery = large, every })
	d := newDownloads(t, 4)
	outside := &bucket{objects: map[string][]byte{}}
	store, err := d.store.WithOutside(outside)
	if err != nil {
		t.Fatal(err)
	}
	d.rt.files = store
	data := append([]byte("\x89PNG\r\n\x1a\n"), make([]byte, 40*files.PieceBytes)...)
	_, _ = rand.Read(data[8:])
	d.move(t, outside, d.put(t, "p1", "holiday.mp4.exe", data))
	d.put(t, "p2", "b", []byte("small"))

	t.Run("ST-SUP-RC20-OC65-T23 A large download takes a place of the large files alone, and a service with none answers 503", func(t *testing.T) {
		if r, body, err := d.ask(t, http.MethodGet, "t1", "p1", "open"); err != nil || r.StatusCode != http.StatusServiceUnavailable || !bytes.Contains(body, []byte(ErrorCodeFileBusy)) {
			t.Fatalf("a service with no place for a large file gave %v %s, %v", r, body, err)
		}
		if err := d.rt.transfers.AddLarge(1, 1); err != nil {
			t.Fatal(err)
		}
		for i := 0; d.rt.transfers.Take(t.Context(), fmt.Sprint("other-", i), "a", 0) != nil; i++ {
		}
		if r, body, err := d.ask(t, http.MethodGet, "t1", "p1", "open"); err != nil || r.StatusCode != http.StatusOK || !bytes.Equal(body, data) {
			t.Errorf("a large download beside the others gave %v, %d bytes, %v", r, len(body), err)
		}
		if r, _, err := d.ask(t, http.MethodGet, "t1", "p2", "open"); err != nil || r.StatusCode != http.StatusServiceUnavailable {
			t.Errorf("a small one with no free place gave %v, %v", r, err)
		}
		d.closed(t, "the large download")
	})

	t.Run("ST-SUP-RC20-OC64-T15 The name of a file that no provider checked ends in the ending of its type", func(t *testing.T) {
		d.insert(t, `UPDATE app.photos SET content = content || '{"media_type": "video/mp4", "scan": "too_large"}' WHERE id = 'p1'`)
		if r, _, err := d.ask(t, http.MethodHead, "t1", "p1", "content"); err != nil || r.Header.Get("Content-Disposition") != "attachment; filename=holiday.mp4" || r.Header.Get("Content-Type") != "video/mp4" {
			t.Errorf("the name of the download is wrong: %v, %v", r, err)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T12 A download that lasts decides its permission again, and its connection ends when it is gone", func(t *testing.T) {
		conn, err := net.Dial("tcp", d.server.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
		// The file must not fit in the buffers of the connection.
		_ = conn.(*net.TCPConn).SetReadBuffer(files.PieceBytes)
		fmt.Fprintf(conn, "GET /photos/p1/open HTTP/1.1\r\nHost: files\r\nAuthorization: Bearer %s\r\n\r\n", d.tokens["t1"])
		if _, err := io.ReadFull(conn, make([]byte, 1000)); err != nil {
			t.Fatal(err)
		}
		// The client stands still while its permission holds: the download stays.
		time.Sleep(4 * decideEvery)
		if d.store.Readers()+store.Readers() == 0 {
			t.Fatal("the download ended while its permission holds")
		}
		id := "p1"
		d.denied.Store(&id)
		time.Sleep(4 * decideEvery)
		if n, _ := io.Copy(io.Discard, conn); n >= int64(len(data))-1000 {
			t.Errorf("a client with no permission any more got %d bytes more", n)
		}
		d.denied.Store(nil)
		d.closed(t, "the download that was stopped")
		if release := d.rt.transfers.TakeLarge(t.Context(), "t1", "a"); release == nil {
			t.Error("the stopped download keeps its place")
		}
	})
}

// tenantInToken serves next behind verifier and the tenant check of a person who belongs to the tenant that the claim
// tenant of their token names, a claim that only this test reads.
func tenantInToken(tb testing.TB, verifier *authn.Verifier, next http.Handler) http.Handler {
	return verifier.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var claims struct {
			Tenant string `json:"tenant"`
		}
		parts := strings.Split(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "), ".")
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil || json.Unmarshal(payload, &claims) != nil {
			tb.Error("the token of the test has no claims")
			return
		}
		tenanttest.Handler(tb, "user", claims.Tenant, next).ServeHTTP(w, r)
	}))
}
