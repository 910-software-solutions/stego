package command

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// uploads is a filer with the upload routes of its two file fields on a server, behind the real verifier, and the
// pictures p1 to p9 with no file.
type uploads struct {
	*filer
	server *httptest.Server
	serve  func(h http.Handler) *httptest.Server
	// as gives the token of a subject of a tenant, and token is the one of u-7 of t1.
	as    func(tenant, subject string) string
	token string
}

func newUploads(t *testing.T, change func(*Config)) *uploads {
	t.Helper()
	return newUploadsOf(t, change, nil)
}

// newUploadsOf is newUploads with a change of the declaration of the entity picture.
func newUploadsOf(t *testing.T, change func(*Config), shape func(*EntitySpec[picture])) *uploads {
	t.Helper()
	u := &uploads{filer: newFilerOf(t, 10, change, shape)}
	for i := 1; i < 10; i++ {
		u.exec(fmt.Sprintf(`INSERT INTO pictures (tenant_id, id, order_id) VALUES ('t1', 'p%d', 'o1')`, i))
	}
	marks := ""
	if m := u.pictures.spec.Marks; m != nil {
		marks = m.Of
	}
	cmd, err := NewCommand(CommandSpec[struct{}]{Name: "upload", RetryOnConflict: UploadReruns, Writes: []Declared{u.pictures}, Probe: noProbe, Permission: "upload",
		Resource: &Resource{Type: "picture", Token: "SELECT authz_token FROM pictures WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: func(id string) bool { return id != "" }, Marks: marks}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, field := range []string{"content", "extra"} {
		h, err := ServeUpload(u.rt, UploadSpec[picture]{Command: cmd, Entity: u.pictures, Field: field, SubjectType: "user",
			ID: func(r *http.Request) string { return r.PathValue("id") }})
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle("/pictures/{id}/"+field, h)
	}
	key := authntest.NewKey(t, "k1")
	set, err := authn.ParseKeys(authntest.Document(key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS", Keys: set, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	// Each token stands for the requests of a person in one tenant, whose membership is what the tenant check proves.
	var memberOf sync.Map
	u.as = func(tenant, subject string) string {
		claims := authntest.Claims("https://issuer.example", "orders", subject, time.Now())
		// The claim only makes the two tokens of a person of two tenants differ.
		claims["tenant"] = tenant
		token := authntest.Mint(t, authntest.Header("k1"), claims, key)
		memberOf.Store("Bearer "+token, tenant)
		return token
	}
	u.token = u.as("t1", "u-7")
	u.serve = func(h http.Handler) *httptest.Server {
		server := httptest.NewServer(tenantInToken(t, verifier, h))
		t.Cleanup(server.Close)
		return server
	}
	u.server = u.serve(mux)
	return u
}

func noProbe(*probe.Probe) struct{} { return struct{}{} }

// fileAnswer is the status, the headers and the body of an answer.
type fileAnswer struct {
	status int
	header http.Header
	body   map[string]any
}

func (a fileAnswer) code() any { return a.body["code"] }

// put sends the file body to the field of the picture id with the media type mediaType.
func (u *uploads) put(id, field, mediaType string, body []byte, change func(*http.Request)) fileAnswer {
	u.t.Helper()
	r, err := http.NewRequest(http.MethodPut, u.server.URL+"/pictures/"+id+"/"+field, bytes.NewReader(body))
	if err != nil {
		u.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+u.token)
	r.Header.Set("Content-Type", mediaType)
	if change != nil {
		change(r)
	}
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		u.t.Error(err)
		return fileAnswer{}
	}
	return read(u.t, response)
}

func read(t *testing.T, response *http.Response) fileAnswer {
	t.Helper()
	defer response.Body.Close()
	a := fileAnswer{status: response.StatusCode, header: response.Header}
	if err := json.NewDecoder(response.Body).Decode(&a.body); err != nil {
		t.Errorf("the answer %d is no JSON: %v", response.StatusCode, err)
	}
	return a
}

// open starts an upload of size bytes on a connection of its own and sends no byte of the file yet.
func (u *uploads) open(id, field string, size int) net.Conn {
	u.t.Helper()
	conn, err := net.Dial("tcp", u.server.Listener.Addr().String())
	if err != nil {
		u.t.Fatal(err)
	}
	u.t.Cleanup(func() { conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(conn, "PUT /pictures/%s/%s HTTP/1.1\r\nHost: files\r\nAuthorization: Bearer %s\r\nContent-Type: image/png\r\nContent-Length: %d\r\n\r\n", id, field, u.token, size)
	return conn
}

func (u *uploads) answerOn(conn net.Conn) fileAnswer {
	u.t.Helper()
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		u.t.Fatal(err)
	}
	return read(u.t, response)
}

// waitFor waits until the query counts want.
func (u *uploads) waitFor(want int, query string) {
	u.t.Helper()
	for range 200 {
		if u.count(query) == want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	u.t.Fatalf("%s did not become %d", query, want)
}

const (
	allPieces  = `SELECT count(*) FROM stego_files.chunks`
	allRecords = `SELECT count(*) FROM stego_files.files`
)

func TestUpload(t *testing.T) {
	large := pictureOf(files.SmallBytes+files.PieceBytes+5, "large")

	t.Run("ST-SUP-RC20-OC63-T06 An upload gives 201, the same bytes again 200 and other bytes 409, and it writes one audit row that holds no byte", func(t *testing.T) {
		u := newUploads(t, nil)
		for id, c := range map[string]struct {
			field string
			data  []byte
		}{"p1": {"content", pictureOf(60, "small")}, "p2": {"extra", large}} {
			sum := sha256.Sum256(c.data)
			a := u.put(id, c.field, "image/png", c.data, func(r *http.Request) {
				r.Header.Set(ReprDigestHeader, "md5=:AAAA:, sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
			})
			want := map[string]any{"state": "ready", "bytes": float64(len(c.data)), "media_type": "image/png", "sha256": hex.EncodeToString(sum[:])}
			if a.status != http.StatusCreated || fmt.Sprint(a.body) != fmt.Sprint(want) || a.header.Get("Etag") != `"`+hex.EncodeToString(sum[:])+`"` || a.header.Get("Cache-Control") != "no-store" {
				t.Errorf("the upload of %s gave %d %v %v", id, a.status, a.body, a.header)
			}
			if a := u.put(id, c.field, "image/png", c.data, nil); a.status != http.StatusOK || fmt.Sprint(a.body) != fmt.Sprint(want) {
				t.Errorf("the same bytes gave %d %v", a.status, a.body)
			}
			other := bytes.Clone(c.data)
			other[len(other)-1]++
			if a := u.put(id, c.field, "image/png", other, nil); a.status != http.StatusConflict || a.code() != CodeFileExists {
				t.Errorf("other bytes gave %d %v", a.status, a.body)
			}
			if a := u.put(id, c.field, "image/png", append(other, 1), nil); a.status != http.StatusConflict && a.status != http.StatusRequestEntityTooLarge {
				t.Errorf("more bytes gave %d %v", a.status, a.body)
			}
			if n := u.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 't1' AND action = 'upload' AND outcome = 'ok' AND resource_id = $1`, id); n != 1 {
				t.Errorf("%d audit rows of the upload of %s, want 1", n, id)
			}
		}
		if got := u.stored(); got != [3]int{2, 7, 60 + len(large)} {
			t.Errorf("the store holds %v", got)
		}
		if n := u.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'upload' AND outcome = 'failed'`); n < 2 {
			t.Errorf("%d audit rows of refused uploads, want one for each", n)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T07 A request with no length, over the size, of another type, with other first bytes, a part or a wrong hash is refused with its code, and changes nothing", func(t *testing.T) {
		u := newUploads(t, nil)
		page := bytes.Repeat([]byte("<html>"), 200000)
		for name, c := range map[string]struct {
			field, mediaType string
			data             []byte
			change           func(*http.Request)
			status           int
			code             string
		}{
			"no length": {"content", "image/png", pictureOf(60, ""), func(r *http.Request) { r.ContentLength = -1; r.Body = io.NopCloser(bytes.NewReader(pictureOf(60, ""))) },
				http.StatusLengthRequired, CodeFileLength},
			"one byte too many":             {"content", "image/png", pictureOf(101, ""), nil, http.StatusRequestEntityTooLarge, CodeFileTooLarge},
			"one byte over the large field": {"extra", "image/png", make([]byte, 3*files.SmallBytes+1), nil, http.StatusRequestEntityTooLarge, CodeFileTooLarge},
			"another type":                  {"content", "image/svg+xml", pictureOf(60, ""), nil, http.StatusUnsupportedMediaType, CodeFileType},
			"no type":                       {"content", "", pictureOf(60, ""), nil, http.StatusUnsupportedMediaType, CodeFileType},
			"other first bytes":             {"content", "image/png", page[:60], nil, http.StatusUnsupportedMediaType, CodeFileType},
			"no byte":                       {"content", "image/png", nil, func(r *http.Request) { r.Header.Set("Content-Length", "0"); r.Body = http.NoBody }, http.StatusUnsupportedMediaType, CodeFileType},
			"a part":                        {"extra", "image/png", large, func(r *http.Request) { r.Header.Set("Content-Range", "bytes 0-9/100") }, http.StatusBadRequest, CodeFileCut},
			"a coding":                      {"extra", "image/png", large, func(r *http.Request) { r.Header.Set("Content-Encoding", "gzip") }, http.StatusBadRequest, CodeFileCut},
			"no hash":                       {"extra", "image/png", large, func(r *http.Request) { r.Header.Set(ReprDigestHeader, "sha-256=:AAAA:") }, http.StatusBadRequest, CodeFileDigest},
			"a wrong hash of a large file":  {"extra", "image/png", large, wrongHash, http.StatusBadRequest, CodeFileDigest},
			"a wrong hash of a small file":  {"content", "image/png", pictureOf(60, ""), wrongHash, http.StatusBadRequest, CodeFileDigest},
		} {
			a := u.put("p1", c.field, c.mediaType, c.data, c.change)
			if a.status != c.status || a.code() != c.code || a.body["field"] != c.field || a.body["detail"] == nil {
				t.Errorf("%s: got %d %v, want %d %s", name, a.status, a.body, c.status, c.code)
			}
			if got := u.stored(); got != [3]int{} {
				t.Errorf("%s: the store holds %v", name, got)
			}
		}
		// A field that takes any file stores a page under the neutral type, whatever the client states.
		if a := u.put("p1", "extra", "text/html", page, nil); a.status != http.StatusCreated || a.body["media_type"] != files.Binary {
			t.Errorf("a page gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T08 A denied and a missing row give the same 404 before the first byte of a large file is read", func(t *testing.T) {
		u := newUploads(t, nil)
		u.decision.setAllow(func(_, action, resource string) bool { return action != "upload" || resource != "picture:p1" })
		var bodies []string
		for _, id := range []string{"p1", "nowhere"} {
			for _, a := range []fileAnswer{u.answerOn(u.open(id, "extra", len(large))), u.put(id, "content", "image/png", pictureOf(60, ""), nil)} {
				if a.status != http.StatusNotFound {
					t.Errorf("%s gave %d %v", id, a.status, a.body)
				}
				bodies = append(bodies, fmt.Sprint(a.body))
			}
		}
		for _, body := range bodies {
			if body != bodies[0] {
				t.Errorf("the answers differ: %v", bodies)
			}
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("the store holds %v", got)
		}
		u.decision.setAllow(nil)
		response, err := http.Post(u.server.URL+"/pictures/p1/extra", "image/png", nil)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != http.StatusUnauthorized {
			t.Errorf("a request with no token gave %d", response.StatusCode)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T09 A slow upload holds no transaction and no connection of the pool, and one whose permission or row goes in the middle leaves nothing", func(t *testing.T) {
		u := newUploads(t, nil)
		for name, change := range map[string]func(id string){
			"the permission goes": func(id string) {
				u.decision.setAllow(func(_, action, resource string) bool { return action != "upload" || resource != "picture:"+id })
			},
			"the row goes": func(id string) { u.exec(`DELETE FROM pictures WHERE id = '` + id + `'`) },
		} {
			id := map[bool]string{true: "p1", false: "p2"}[name == "the row goes"]
			conn := u.open(id, "extra", len(large))
			if _, err := conn.Write(large[:2*files.PieceBytes+10]); err != nil {
				t.Fatal(err)
			}
			u.waitFor(2, allPieces)
			for range 50 {
				if u.rt.cfg.DB.Stats().InUse == 0 {
					break
				}
				time.Sleep(10 * time.Millisecond)
			}
			if n := u.rt.cfg.DB.Stats().InUse; n != 0 {
				t.Errorf("%s: an upload that waits for its client holds %d connections", name, n)
			}
			if n := u.count(`SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND state LIKE 'idle in transaction%'`); n != 0 {
				t.Errorf("%s: %d transactions are open", name, n)
			}
			if n := u.count(`SELECT count(*) FROM pictures WHERE extra IS NOT NULL`); n != 0 {
				t.Errorf("%s: a row shows a file that is not complete", name)
			}
			change(id)
			if _, err := conn.Write(large[2*files.PieceBytes+10:]); err != nil {
				t.Fatal(err)
			}
			if a := u.answerOn(conn); a.status != http.StatusNotFound {
				t.Errorf("%s: got %d %v, want 404", name, a.status, a.body)
			}
			if got := u.stored(); got != [3]int{} {
				t.Errorf("%s: the store holds %v", name, got)
			}
			u.decision.setAllow(nil)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T10 An upload whose client goes away leaves no record, no piece and no used space", func(t *testing.T) {
		u := newUploads(t, nil)
		conn := u.open("p1", "extra", len(large))
		if _, err := conn.Write(large[:3*files.PieceBytes]); err != nil {
			t.Fatal(err)
		}
		u.waitFor(3, allPieces)
		conn.Close()
		u.waitFor(0, allRecords)
		if got := u.stored(); got != [3]int{} {
			t.Errorf("the store holds %v", got)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T11 Of 20 uploads at one time one makes the file, the same bytes give 200, other bytes 409, and nothing else is left", func(t *testing.T) {
		u := newUploads(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(28, 20, false); err != nil {
				t.Fatal(err)
			}
		})
		var wg sync.WaitGroup
		var mu sync.Mutex
		got := map[int]int{}
		for i := range 20 {
			wg.Go(func() {
				data := bytes.Clone(large)
				data[len(data)-1] = byte(i % 2)
				a := u.put("p1", "extra", "image/png", data, nil)
				mu.Lock()
				defer mu.Unlock()
				got[a.status]++
			})
		}
		wg.Wait()
		if got[http.StatusCreated] != 1 || got[http.StatusOK] > 9 || got[http.StatusCreated]+got[http.StatusOK]+got[http.StatusConflict] != 20 {
			t.Errorf("the answers are %v", got)
		}
		if stored := u.stored(); stored != [3]int{1, 6, len(large)} {
			t.Errorf("the store holds %v", stored)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T19 Uploads to the two file fields of one row at one time both make their file, and none is stopped by the other", func(t *testing.T) {
		u := newUploads(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(28, 20, false); err != nil {
				t.Fatal(err)
			}
		})
		var wg sync.WaitGroup
		for i := 1; i < 10; i++ {
			for _, field := range []string{"content", "extra"} {
				wg.Go(func() {
					if a := u.put(fmt.Sprintf("p%d", i), field, "image/png", pictureOf(50, field), nil); a.status != http.StatusCreated {
						t.Errorf("the upload to %s of p%d gave %d, %v", field, i, a.status, a.code())
					}
				})
			}
		}
		wg.Wait()
		if stored := u.stored(); stored != [3]int{18, 18, 18 * 50} {
			t.Errorf("the store holds %v", stored)
		}
		if n := len(u.rt.uploads.rows); n != 0 {
			t.Errorf("%d rows have a turn after the uploads", n)
		}
	})

	t.Run("ST-SUP-RC20-OC65-T08 A pod with no free place answers 503 with Retry-After, and a tenant with no space 413 with the used bytes and the limit", func(t *testing.T) {
		u := newUploads(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(2, 1, false); err != nil {
				t.Fatal(err)
			}
			c.FileSpace = int64(len(large)) + 50
		})
		conn := u.open("p1", "extra", len(large))
		if _, err := conn.Write(large[:files.PieceBytes]); err != nil {
			t.Fatal(err)
		}
		u.waitFor(1, allPieces)
		if a := u.put("p2", "content", "image/png", pictureOf(60, ""), nil); a.status != http.StatusServiceUnavailable || a.code() != CodeFileBusy || a.header.Get("Retry-After") == "" {
			t.Errorf("a second transfer of the principal gave %d %v %v", a.status, a.body, a.header)
		}
		if _, err := conn.Write(large[files.PieceBytes:]); err != nil {
			t.Fatal(err)
		}
		if a := u.answerOn(conn); a.status != http.StatusCreated {
			t.Fatalf("the first transfer gave %d %v", a.status, a.body)
		}
		for field, data := range map[string][]byte{"content": pictureOf(60, ""), "extra": large} {
			a := u.put("p2", field, "image/png", data, nil)
			detail, _ := a.body["detail"].(string)
			if a.status != http.StatusRequestEntityTooLarge || a.code() != CodeFileSpace || !strings.Contains(detail, fmt.Sprintf("%d of %d bytes", len(large), len(large)+50)) {
				t.Errorf("%s over the space of the tenant gave %d %v", field, a.status, a.body)
			}
		}
		if got := u.stored(); got != [3]int{1, 6, len(large)} {
			t.Errorf("the store holds %v", got)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T12 A fill that reads the row gives its file, and an upload route needs its field, its permission and its entity", func(t *testing.T) {
		u := newUploads(t, nil)
		if a := u.put("p1", "content", "image/png", pictureOf(60, ""), nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %d %v", a.status, a.body)
		}
		if _, err := u.send(u.cmd, "", func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
			row, err := repo(t, h, u.pictures).Get(ctx, "p1")
			if err == nil && (row.Value().Content.Bytes() != 60 || row.Value().Content.State() != files.Ready || !row.Value().Extra.IsZero()) {
				t.Errorf("the fill reads %+v", row.Value())
			}
			return ok, err
		}); err != nil {
			t.Error(err)
		}
		none, err := NewCommand(CommandSpec[struct{}]{Name: "upload", Writes: []Declared{u.pictures}, Probe: noProbe})
		if err != nil {
			t.Fatal(err)
		}
		id := func(*http.Request) string { return "" }
		for name, spec := range map[string]UploadSpec[picture]{
			"no permission": {Command: none, Entity: u.pictures, Field: "content", SubjectType: "user", ID: id},
			"no command":    {Entity: u.pictures, Field: "content", SubjectType: "user", ID: id},
		} {
			if _, err := ServeUpload(u.rt, spec); err == nil {
				t.Errorf("a route with %s was made", name)
			}
		}
	})
}

func TestTakenUpload(t *testing.T) {
	t.Run("ST-SUP-RC20-OC63-T18 An upload that the cleaning took at its last step is refused with the name of the field, and leaves nothing", func(t *testing.T) {
		u := newUploads(t, nil)
		u.rt.step = func(name string, _ *sql.Tx) {
			if name == "store files" {
				u.exec(`DELETE FROM stego_files.chunks`, `DELETE FROM stego_files.files`)
			}
		}
		a := u.put("p1", "extra", "image/png", pictureOf(files.SmallBytes+1, "large"), nil)
		if a.status != http.StatusConflict || a.code() != CodeFileCut || a.body["field"] != "extra" {
			t.Errorf("got %d %v, want 409 %s of the field extra", a.status, a.body, CodeFileCut)
		}
		if n := u.count(`SELECT count(*) FROM pictures WHERE extra IS NOT NULL`); n != 0 {
			t.Error("the row shows a file that is not there")
		}
	})
}

func TestFairPlaces(t *testing.T) {
	large := pictureOf(files.SmallBytes+files.PieceBytes, "slow")
	start := func(t *testing.T) *uploads {
		u := newUploads(t, nil)
		u.exec(`INSERT INTO pictures (tenant_id, id, order_id) VALUES ('t2', 'q1', 'o1')`)
		return u
	}

	t.Run("ST-SUP-RC20-OC65-T12 Callers with no permission get their answer before a byte of the body and take no place, with an upload and with a command that takes files", func(t *testing.T) {
		u := start(t)
		u.decision.setAllow(func(subject, _, _ string) bool {
			return strings.HasSuffix(subject, accounttest.ID("https://issuer.example", "good"))
		})
		spec := u.addSpec(1000, MaxRequestFileBytes)
		spec.Command = u.command("add-pictures", func(s *CommandSpec[testProbe]) {
			s.Permission = "edit"
			s.Resource = &Resource{Type: "order", Token: "SELECT authz_token FROM orders WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: func(id string) bool { return id != "" }}
		}, u.pictures, u.orders)
		spec.Resource = func(*structpb.Struct) string { return "o1" }
		h, err := Serve(u.rt, spec)
		if err != nil {
			t.Fatal(err)
		}
		commands := u.serve(h)
		ask := func(subject string) net.Conn {
			conn, err := net.Dial("tcp", commands.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { conn.Close() })
			_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
			fmt.Fprintf(conn, "POST / HTTP/1.1\r\nHost: files\r\nAuthorization: Bearer %s\r\nContent-Type: multipart/form-data; boundary=x\r\nContent-Length: %d\r\n\r\n", u.as("t1", subject), MaxRequestFileBytes)
			return conn
		}
		const request = "--x\r\nContent-Disposition: form-data; name=\"request\"\r\n\r\n{\"pictures\":[{\"id\":\"m1\",\"file\":\"a\"}]}\r\n--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\n"
		var unsent []net.Conn
		for i := range 4 {
			// The four commands state 16 MiB and send no byte, which was the place of each transfer of the pod.
			unsent = append(unsent, ask(fmt.Sprintf("bad-%d", i)))
		}
		for i := range 4 {
			u.token = u.as("t1", fmt.Sprintf("bad-%d", i))
			for name, size := range map[string]int{"10 bytes": 10, "1 MiB": files.SmallBytes, "more": len(large)} {
				if a := u.answerOn(u.open("p1", "extra", size)); a.status != http.StatusNotFound {
					t.Errorf("an upload of %s with no permission gave %d %v", name, a.status, a.body)
				}
			}
		}
		u.token = u.as("t2", "good")
		if a := u.put("q1", "content", "image/png", pictureOf(60, ""), nil); a.status != http.StatusCreated {
			t.Errorf("a person of another tenant got %d %v", a.status, a.body)
		}
		for _, conn := range unsent {
			// The JSON part comes, and the first bytes of a file with no end.
			if _, err := io.WriteString(conn, request+"PNG"); err != nil {
				t.Fatal(err)
			}
			if a := u.answerOn(conn); a.status != http.StatusNotFound {
				t.Errorf("a command with no permission gave %d %v", a.status, a.body)
			}
		}
		if n := u.count(`SELECT count(*) FROM stego.audit_event WHERE outcome = 'denied'`); n != 4*3+4 {
			t.Errorf("%d audit rows of the refusals, want one for each of the 16", n)
		}
	})

	t.Run("ST-SUP-RC20-OC65-T13 Persons of one tenant whose uploads are slow leave a place for another person of the tenant and for another tenant", func(t *testing.T) {
		u := start(t)
		var held []net.Conn
		for i := range 4 {
			u.token = u.as("t1", fmt.Sprintf("slow-%d", i))
			for range files.DefaultTransfersEach {
				held = append(held, u.open("p1", "extra", len(large)))
			}
		}
		// The tenant is alone, so it may take 14 of the 16 places. 13 uploads hold one and wait for their first byte; the last
		// one of the tenant stays free, because each of the four persons holds a place.
		var busy atomic.Int32
		var wg sync.WaitGroup
		for _, conn := range held {
			wg.Go(func() {
				_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
				if response, err := http.ReadResponse(bufio.NewReader(conn), nil); err == nil {
					if a := read(t, response); a.status != http.StatusServiceUnavailable || a.code() != CodeFileBusy {
						t.Errorf("a slow upload gave %d %v", a.status, a.body)
					}
					busy.Add(1)
				}
			})
		}
		wg.Wait()
		if n := busy.Load(); n != 3 {
			t.Errorf("%d of 16 slow uploads found no place, want 3", n)
		}
		// In this order: once the other tenant is active, the first one holds more than its part and gets no place more.
		for _, c := range [][2]string{{"t1", "p1"}, {"t2", "q1"}} {
			tenant := c[0]
			u.token = u.as(tenant, "quick")
			if a := u.put(c[1], "content", "image/png", pictureOf(60, ""), nil); a.status != http.StatusCreated {
				t.Errorf("another person of %s got %d %v", tenant, a.status, a.body)
			}
		}
	})
}

func wrongHash(r *http.Request) {
	r.Header.Set(ReprDigestHeader, "sha-256=:"+base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))+":")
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
