package command

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// resumes is the upload env whose field extra takes uploads that continue.
type resumes struct{ *uploads }

func newResumes(t *testing.T, change func(*Config)) *resumes {
	t.Helper()
	u := &resumes{newUploads(t, change)}
	u.routes(t)
	return u
}

// routes makes the server with the upload routes of the two fields as the entity declares them now.
func (u *resumes) routes(t *testing.T) {
	t.Helper()
	cmd, err := NewCommand(CommandSpec[struct{}]{Name: "upload", RetryOnConflict: UploadReruns, Writes: []Declared{u.pictures}, Probe: noProbe, Permission: "upload",
		Resource: &Resource{Type: "picture", Token: "SELECT authz_token FROM pictures WHERE tenant_id = $1 AND id = $2 FOR SHARE", ValidID: func(id string) bool { return id != "" }}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	for _, field := range []string{"content", "extra"} {
		spec := UploadSpec[picture]{Command: cmd, Entity: u.pictures, Field: field, SubjectType: "user", ID: func(r *http.Request) string { return r.PathValue("id") }}
		put, address, err := ServeResumableUpload(u.rt, spec, func(r *http.Request) string { return r.PathValue("upload") })
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle("/pictures/{id}/"+field, put)
		mux.Handle("/pictures/{id}/"+field+"/uploads/{upload}", address)
		if _, _, err := ServeResumableUpload(u.rt, spec, nil); err == nil {
			t.Error("an address with no ID of the upload was made")
		}
	}
	u.server = u.serve(mux)
}

// call sends one request with the headers, given as name and value in turn, and a body of the stated length.
func (u *resumes) call(method, path string, body []byte, headers ...string) fileAnswer {
	u.t.Helper()
	r, err := http.NewRequest(method, u.server.URL+path, bytes.NewReader(body))
	if err != nil {
		u.t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+u.token)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	response, err := http.DefaultClient.Do(r)
	if err != nil {
		u.t.Error(err)
		return fileAnswer{}
	}
	defer response.Body.Close()
	a := fileAnswer{status: response.StatusCode, header: response.Header}
	if data, err := io.ReadAll(response.Body); err != nil {
		u.t.Error(err)
	} else if len(data) > 0 {
		if err := json.Unmarshal(data, &a.body); err != nil {
			u.t.Errorf("the answer %d is no JSON: %v", response.StatusCode, err)
		}
	}
	return a
}

// begin starts an upload of size bytes for the field extra of the picture id and gives its address.
func (u *resumes) begin(id string, size int, first []byte) string {
	u.t.Helper()
	a := u.call(http.MethodPut, "/pictures/"+id+"/extra", first, "Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(size))
	if a.status != http.StatusCreated || a.header.Get(UploadCompleteHeader) != "?0" || a.header.Get(UploadOffsetHeader) != strconv.Itoa(len(first)) ||
		a.header.Get(UploadLimitHeader) != fmt.Sprintf("max-size=%d, max-age=86400", 3*files.SmallBytes) || !strings.HasPrefix(a.header.Get("Location"), "extra/uploads/") {
		u.t.Fatalf("the start gave %d %v %v", a.status, a.header, a.body)
	}
	return "/pictures/" + id + "/" + a.header.Get("Location")
}

func (u *resumes) patch(address string, offset int, data []byte, complete bool, more ...string) fileAnswer {
	u.t.Helper()
	return u.call(http.MethodPatch, address, data, append([]string{"Content-Type", PartialUploadType, UploadOffsetHeader, strconv.Itoa(offset),
		UploadCompleteHeader, map[bool]string{true: "?1", false: "?0"}[complete]}, more...)...)
}

// cutAt sends a request that states all bytes, sends some of them and closes the connection.
func (u *resumes) cutAt(address string, offset int, stated int, sent []byte) {
	u.t.Helper()
	conn, err := net.Dial("tcp", u.server.Listener.Addr().String())
	if err != nil {
		u.t.Fatal(err)
	}
	defer conn.Close()
	w := bufio.NewWriter(conn)
	fmt.Fprintf(w, "PATCH %s HTTP/1.1\r\nHost: files\r\nAuthorization: Bearer %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n%s: %d\r\n%s: ?1\r\n\r\n",
		address, u.token, PartialUploadType, stated, UploadOffsetHeader, offset, UploadCompleteHeader)
	_, _ = w.Write(sent)
	if err := w.Flush(); err != nil {
		u.t.Fatal(err)
	}
}

func digestOf(data []byte) string {
	sum := sha256.Sum256(data)
	return "sha-256=:" + base64.StdEncoding.EncodeToString(sum[:]) + ":"
}

func TestResumableUpload(t *testing.T) {
	large := pictureOf(files.SmallBytes+files.PieceBytes+5, "large")

	t.Run("ST-SUP-RC20-OC67-T04 A connection that breaks at each piece and inside one loses no stored byte, and the file and its one audit row are those of an upload in one request", func(t *testing.T) {
		u := newResumes(t, nil)
		address := u.begin("p1", len(large), nil)
		at := 0
		for _, cut := range []int{files.PieceBytes, files.PieceBytes + 70, 2 * files.PieceBytes, 3*files.PieceBytes - 1, 5 * files.PieceBytes} {
			u.cutAt(address, at, len(large)-at, large[at:cut])
			u.waitFor(cut, `SELECT received::int FROM stego_files.files`)
			a := u.call(http.MethodHead, address, nil)
			if a.status != http.StatusNoContent || a.header.Get(UploadOffsetHeader) != strconv.Itoa(cut) || a.header.Get(UploadCompleteHeader) != "?0" ||
				a.header.Get(UploadLengthHeader) != strconv.Itoa(len(large)) || a.header.Get("Cache-Control") != "no-store" || a.header.Get(UploadLimitHeader) == "" {
				t.Fatalf("after a break at %d the upload tells %d %v", cut, a.status, a.header)
			}
			at = cut
		}
		if n := u.count(`SELECT count(*) FROM pictures WHERE extra IS NOT NULL`); n != 0 {
			t.Error("a row shows a file that is not complete")
		}
		a := u.patch(address, at, large[at:], true, ReprDigestHeader, digestOf(large))
		if a.status != http.StatusCreated || a.header.Get(UploadCompleteHeader) != "?1" || a.body["state"] != "ready" || a.body["media_type"] != "image/png" ||
			a.header.Get("Etag") != `"`+a.body["sha256"].(string)+`"` {
			t.Fatalf("the end gave %d %v %v", a.status, a.header, a.body)
		}
		// The answer was lost: the client asks where it is, and asks for the end again.
		if h := u.call(http.MethodHead, address, nil); h.status != http.StatusNoContent || h.header.Get(UploadCompleteHeader) != "?1" || h.header.Get(UploadOffsetHeader) != strconv.Itoa(len(large)) {
			t.Errorf("the ended upload tells %d %v", h.status, h.header)
		}
		if b := u.patch(address, len(large), nil, true); b.status != http.StatusOK || fmt.Sprint(b.body) != fmt.Sprint(a.body) || b.header.Get(UploadCompleteHeader) != "?1" {
			t.Errorf("the end again gave %d %v", b.status, b.body)
		}
		if b := u.call(http.MethodDelete, address, nil); b.status != http.StatusConflict || b.code() != CodeFileExists {
			t.Errorf("the cancel of an ended upload gave %d %v", b.status, b.body)
		}
		if n := u.count(`SELECT count(*) FROM audit_event WHERE tenant_id = 't1' AND action = 'upload' AND outcome = 'ok'`); n != 1 {
			t.Errorf("%d audit rows of the upload, want 1", n)
		}
		if got := u.stored(); got != [3]int{1, 6, len(large)} {
			t.Errorf("the store holds %v", got)
		}
		if a := u.call(http.MethodPut, "/pictures/p1/extra", nil, "Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, "9"); a.status != http.StatusConflict || a.code() != CodeFileExists {
			t.Errorf("a start on a row with a file gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T05 Other bytes for a piece after a break are refused by the hash, and the upload goes with its space", func(t *testing.T) {
		u := newResumes(t, nil)
		address := u.begin("p1", len(large), large[:files.PieceBytes+9])
		other := bytes.Clone(large)
		other[files.PieceBytes+20]++
		if a := u.patch(address, files.PieceBytes+9, other[files.PieceBytes+9:], true, ReprDigestHeader, digestOf(large)); a.status != http.StatusBadRequest || a.code() != CodeFileDigest {
			t.Errorf("other bytes gave %d %v", a.status, a.body)
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("the store holds %v", got)
		}
		if a := u.call(http.MethodHead, address, nil); a.status != http.StatusNotFound {
			t.Errorf("the refused upload tells %d", a.status)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T06 A request that does not fit the upload is refused with its code, and only a size that contradicts the stated one ends the upload", func(t *testing.T) {
		u := newResumes(t, nil)
		png := []string{"Content-Type", "image/png"}
		for name, c := range map[string]struct {
			field   string
			headers []string
			status  int
			code    string
		}{
			"no length of the upload": {"extra", append(png, UploadCompleteHeader, "?0"), 400, CodeFileUpload},
			"no boolean":              {"extra", append(png, UploadCompleteHeader, "no", UploadLengthHeader, "9"), 400, CodeFileUpload},
			"a length below zero":     {"extra", append(png, UploadCompleteHeader, "?0", UploadLengthHeader, "-9"), 400, CodeFileUpload},
			"two sizes of a whole":    {"extra", append(png, UploadCompleteHeader, "?1", UploadLengthHeader, "9"), 400, CodeFileUpload},
			"over the most":           {"content", append(png, UploadCompleteHeader, "?0", UploadLengthHeader, "101"), 413, CodeFileTooLarge},
			"another type":            {"content", []string{"Content-Type", "text/html", UploadCompleteHeader, "?0", UploadLengthHeader, "9"}, 415, CodeFileType},
		} {
			if a := u.call(http.MethodPut, "/pictures/p1/"+c.field, nil, c.headers...); a.status != c.status || a.code() != c.code || a.header.Get("Location") != "" {
				t.Errorf("a start with %s gave %d %v", name, a.status, a.body)
			}
		}
		if got := u.stored(); got != [3]int{} {
			t.Fatalf("the store holds %v", got)
		}
		address := u.begin("p1", 1000, large[:100])
		for name, c := range map[string]struct {
			headers []string
			status  int
			code    string
		}{
			"another place":   {[]string{"Content-Type", PartialUploadType, UploadOffsetHeader, "90", UploadCompleteHeader, "?0"}, 409, CodeFileOffset},
			"no place":        {[]string{"Content-Type", PartialUploadType, UploadCompleteHeader, "?0"}, 400, CodeFileUpload},
			"no end":          {[]string{"Content-Type", PartialUploadType, UploadOffsetHeader, "100"}, 400, CodeFileUpload},
			"another type":    {[]string{"Content-Type", "image/png", UploadOffsetHeader, "100", UploadCompleteHeader, "?0"}, 415, CodeFileUpload},
			"a coding":        {[]string{"Content-Type", PartialUploadType, UploadOffsetHeader, "100", UploadCompleteHeader, "?0", "Content-Encoding", "gzip"}, 400, CodeFileCut},
			"no hash as hash": {[]string{"Content-Type", PartialUploadType, UploadOffsetHeader, "100", UploadCompleteHeader, "?0", ReprDigestHeader, "sha-256=1"}, 400, CodeFileDigest},
		} {
			a := u.call(http.MethodPatch, address, large[100:200], c.headers...)
			if a.status != c.status || a.code() != c.code || a.header.Get(UploadCompleteHeader) != "?0" || c.status == 409 && a.header.Get(UploadOffsetHeader) != "100" {
				t.Errorf("bytes with %s gave %d %v %v", name, a.status, a.body, a.header)
			}
		}
		if a := u.call(http.MethodGet, address, nil); a.status != http.StatusMethodNotAllowed || a.header.Get("Allow") != "HEAD, PATCH, DELETE" {
			t.Errorf("GET gave %d", a.status)
		}
		if a := u.patch(address, 100, large[100:300], false); a.status != http.StatusNoContent || a.header.Get(UploadOffsetHeader) != "300" || a.header.Get(UploadCompleteHeader) != "?0" {
			t.Errorf("good bytes after the refused ones gave %d %v", a.status, a.header)
		}
		if a := u.patch(address, 300, large[300:400], true); a.status != http.StatusBadRequest || a.code() != CodeFileUpload {
			t.Errorf("an end before the last byte gave %d %v", a.status, a.body)
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("after an end with another size the store holds %v", got)
		}
		address = u.begin("p1", 1000, nil)
		if a := u.patch(address, 0, large[:1001], false); a.status != http.StatusBadRequest {
			t.Errorf("bytes over the size gave %d", a.status)
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("after bytes over the size the store holds %v", got)
		}
		// All bytes can come before the request that ends the upload, and one request can say that it is a whole upload.
		address = u.begin("p1", 1000, large[:1000])
		if a := u.patch(address, 1000, nil, true, ReprDigestHeader, digestOf(large[:1000])); a.status != http.StatusCreated {
			t.Errorf("an end with no byte gave %d %v", a.status, a.body)
		}
		if a := u.call(http.MethodPut, "/pictures/p2/extra", large[:70], append(png, UploadCompleteHeader, "?1")...); a.status != http.StatusCreated || a.header.Get(UploadCompleteHeader) != "?1" {
			t.Errorf("a whole upload gave %d %v", a.status, a.header)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T07 Each request of an upload decides the permission on the row, and an address of another row, field or upload is a 404", func(t *testing.T) {
		u := newResumes(t, nil)
		address := u.begin("p1", 1000, large[:100])
		id := address[strings.LastIndex(address, "/")+1:]
		for _, other := range []string{"/pictures/p2/extra/uploads/" + id, "/pictures/p1/content/uploads/" + id, "/pictures/p1/extra/uploads/x", "/pictures/p1/extra/uploads/" + NewID()} {
			for _, a := range []fileAnswer{u.call(http.MethodHead, other, nil), u.patch(other, 100, large[100:200], false), u.call(http.MethodDelete, other, nil)} {
				if a.status != http.StatusNotFound {
					t.Errorf("%s gave %d", other, a.status)
				}
			}
		}
		u.decision.setAllow(func(_, action, _ string) bool { return action != "upload" })
		for name, a := range map[string]fileAnswer{"HEAD": u.call(http.MethodHead, address, nil), "PATCH": u.patch(address, 100, large[100:1000], true),
			"DELETE": u.call(http.MethodDelete, address, nil), "PUT": u.call(http.MethodPut, "/pictures/p2/extra", nil, "Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, "9")} {
			if a.status != http.StatusNotFound {
				t.Errorf("%s with no permission gave %d", name, a.status)
			}
		}
		u.decision.setAllow(nil)
		if a := u.call(http.MethodHead, address, nil); a.header.Get(UploadOffsetHeader) != "100" {
			t.Errorf("the refused requests changed the upload: %v", a.header)
		}
		if a := u.call(http.MethodDelete, address, nil); a.status != http.StatusNoContent {
			t.Errorf("the cancel gave %d %v", a.status, a.body)
		}
		if got := u.stored(); got != [3]int{} {
			t.Errorf("after the cancel the store holds %v", got)
		}
	})

	t.Run("ST-SUP-RC20-OC67-T10 A request of an upload with no permission gets its answer while every place is taken, and one with it waits for a place", func(t *testing.T) {
		u := newResumes(t, nil)
		address := u.begin("p1", 1000, large[:100])
		for n := 0; ; n++ {
			release := u.rt.transfers.Take(t.Context(), fmt.Sprint("other-", n), "a", 0)
			if release == nil {
				break
			}
			defer release()
		}
		requests := func() map[string]fileAnswer {
			return map[string]fileAnswer{"the next bytes": u.patch(address, 100, large[100:200], false),
				"a start": u.call(http.MethodPut, "/pictures/p2/extra", large[:100], "Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, "1000")}
		}
		for name, a := range requests() {
			if a.status != http.StatusServiceUnavailable || a.code() != CodeFileBusy {
				t.Errorf("%s with no free place gave %d %v", name, a.status, a.body)
			}
		}
		u.decision.setAllow(func(_, action, _ string) bool { return action != "upload" })
		for name, a := range requests() {
			if a.status != http.StatusNotFound {
				t.Errorf("%s with no permission gave %d %v", name, a.status, a.body)
			}
		}
	})
}

func TestResumedVersion(t *testing.T) {
	t.Run("ST-SUP-RC20-OC74-T14 An upload in parts to a field that keeps versions names the version that it replaces at its start and at its end, and an end that names none keeps the stored bytes", func(t *testing.T) {
		u := &resumes{newUploadsOf(t, nil, keepsVersions)}
		u.routes(t)
		first, second, third := pictureOf(files.SmallBytes+9, "one"), pictureOf(files.SmallBytes+9, "two"), pictureOf(files.SmallBytes+9, "ten")
		tag := func(data []byte) string { return `"` + hexOf(data) + `"` }
		start := func(match ...string) fileAnswer {
			headers := []string{"Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(len(second))}
			for _, m := range match {
				headers = append(headers, "If-Match", m)
			}
			return u.call(http.MethodPut, "/pictures/p1/extra", nil, headers...)
		}
		// A row with no file names no version.
		if a := u.patch(u.begin("p1", len(first), first[:70]), 70, first[70:], true); a.status != http.StatusCreated || a.body["version"] != float64(1) {
			t.Fatalf("the first version gave %d %v", a.status, a.body)
		}
		if a := start(); a.status != http.StatusPreconditionRequired || a.code() != CodeFileUnnamed {
			t.Errorf("a start that names no version gave %d %v", a.status, a.body)
		}
		if a := start(tag(second)); a.status != http.StatusPreconditionFailed || a.code() != CodeFileChanged {
			t.Errorf("a start that names another version gave %d %v", a.status, a.body)
		}
		address := func(a fileAnswer) string {
			t.Helper()
			if a.status != http.StatusCreated {
				t.Fatalf("the start gave %d %v", a.status, a.body)
			}
			return "/pictures/p1/" + a.header.Get("Location")
		}
		at := address(start(tag(first)))
		if a := u.patch(at, 0, second, true); a.status != http.StatusPreconditionRequired || a.code() != CodeFileUnnamed {
			t.Errorf("an end that names no version gave %d %v", a.status, a.body)
		}
		a := u.patch(at, len(second), nil, true, "If-Match", tag(first))
		if a.status != http.StatusCreated || a.body["version"] != float64(2) || a.body["sha256"] != hexOf(second) {
			t.Fatalf("the end with the version gave %d %v", a.status, a.body)
		}
		// The answer was lost: the client asks for the end again, and the row has the file already.
		if b := u.patch(at, len(second), nil, true, "If-Match", tag(first)); b.status != http.StatusOK || b.body["version"] != float64(2) {
			t.Errorf("the end again gave %d %v", b.status, b.body)
		}
		// The next upload begins on the second version, and another one in one request replaces that version before its end.
		late := address(start(tag(second)))
		other := pictureOf(60, "other")
		if b := u.put("p1", "extra", "image/png", other, ifMatch(tag(second))); b.status != http.StatusCreated || b.body["version"] != float64(3) {
			t.Fatalf("the upload in one request gave %d %v", b.status, b.body)
		}
		if b := u.patch(late, 0, third, true, "If-Match", tag(second)); b.status != http.StatusPreconditionFailed || b.code() != CodeFileChanged {
			t.Errorf("an end on a version that went gave %d %v", b.status, b.body)
		}
		if b := u.call(http.MethodHead, late, nil); b.status != http.StatusNotFound {
			t.Errorf("the upload that was too late is still there: %d", b.status)
		}
		if got, want := u.numbers("p1", "extra"), "1:"+hexOf(first)[:8]+" 2:"+hexOf(second)[:8]+" 3:"+hexOf(other)[:8]; got != want {
			t.Errorf("the versions are %q, want %q", got, want)
		}
		if n := u.count(`SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'`); n != len(first)+len(second)+len(other) {
			t.Errorf("the tenant uses %d bytes, want those of three versions", n)
		}
	})
}
