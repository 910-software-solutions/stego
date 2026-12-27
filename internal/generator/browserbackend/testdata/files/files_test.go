package browser

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// fileAPI is an API with file routes: a stored file, and a gate that a test sets to hold or to watch a transfer.
type fileAPI struct {
	server   *httptest.Server
	requests atomic.Int64
	started  chan struct{}
	gate     atomic.Pointer[chan struct{}]
	received atomic.Int64
	headers  atomic.Pointer[http.Header]
}

func newFileAPI(t *testing.T) *fileAPI {
	api := &fileAPI{started: make(chan struct{}, 64)}
	api.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		api.requests.Add(1)
		headers := r.Header.Clone()
		api.headers.Store(&headers)
		answer := func(status int, kind, text string) {
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(status)
			io.WriteString(w, text)
		}
		id := strings.Split(strings.TrimPrefix(r.URL.Path, apiPrefix+"/records/"), "/")[0]
		switch {
		case r.Method == "PUT" && id == "refused":
			answer(413, "application/problem+json", `{"code":"file.space"}`)
		case r.Method == "PUT" && id == "unread":
			answer(429, "application/problem+json", `{"code":"rate_limited"}`)
		case r.Method == "PUT" && id == "expired":
			answer(401, "application/json", `{}`)
		case r.Method == "PUT", r.Method == "POST":
			first := make([]byte, 1<<20)
			n, err := io.ReadFull(r.Body, first)
			api.started <- struct{}{}
			if gate := api.gate.Load(); gate != nil {
				select {
				case <-*gate:
				case <-r.Context().Done():
					return
				}
			}
			if err != nil && err != io.ErrUnexpectedEOF && err != io.EOF {
				return
			}
			rest, err := io.Copy(io.Discard, r.Body)
			if err != nil {
				return
			}
			api.received.Store(int64(n) + rest)
			w.Header().Set("Set-Cookie", "upstream=secret")
			answer(201, "application/json", `{"state":"ready"}`)
		case r.Method == "GET":
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Disposition", `attachment; filename="scan.pdf"`)
			w.Header().Set("Content-Security-Policy", "sandbox")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("ETag", `"sha"`)
			w.Header().Set("X-Private", "private")
			size := 3 << 20
			switch id {
			case "public":
				w.Header().Set("Cache-Control", "private, no-cache")
			case "shared":
				w.Header().Set("Cache-Control", "public, max-age=60")
			case "page":
				w.Header().Set("Content-Type", "text/html")
			case "inline":
				w.Header().Set("Content-Disposition", "inline")
			case "large":
				size = 9 << 20
			case "missing":
				w.Header().Del("Content-Disposition")
				answer(404, "application/problem+json", `{"code":"not_found"}`)
				return
			}
			if id == "same" || r.Header.Get("If-None-Match") == `"sha"` {
				w.WriteHeader(304)
				return
			}
			if id != "unsized" {
				w.Header().Set("Content-Length", strconv.Itoa(size))
			}
			piece := bytes.Repeat([]byte("p"), 1<<20)
			if _, err := w.Write(piece); err != nil {
				return
			}
			w.(http.Flusher).Flush()
			if gate := api.gate.Load(); gate != nil && id == "gated" {
				<-*gate
			}
			if id == "cut" {
				panic(http.ErrAbortHandler)
			}
			for sent := len(piece); sent < size; sent += len(piece) {
				if _, err := w.Write(piece); err != nil {
					return
				}
			}
		}
	}))
	t.Cleanup(api.server.Close)
	return api
}

// unread is a body that no refused request may read.
type unreadBody struct{ t *testing.T }

func (u unreadBody) Read([]byte) (int, error) {
	u.t.Error("the body of a refused request was read")
	return 0, io.EOF
}

// zeros gives left bytes, and waits before the bytes after the first MiB until the API got that MiB.
type zeros struct {
	left  int
	sent  int
	after <-chan struct{}
}

func (z *zeros) Read(p []byte) (int, error) {
	if z.left == 0 {
		return 0, io.EOF
	}
	if z.after != nil && z.sent == 1<<20 {
		select {
		case <-z.after:
		case <-time.After(20 * time.Second):
			return 0, context.DeadlineExceeded
		}
		z.after = nil
	}
	n := min(len(p), z.left)
	if z.after != nil {
		n = min(n, 1<<20-z.sent)
	}
	clear(p[:n])
	z.left, z.sent = z.left-n, z.sent+n
	return n, nil
}

// notified is a recorder that tells of its first write.
type notified struct {
	*httptest.ResponseRecorder
	first chan struct{}
}

func (n *notified) Write(p []byte) (int, error) {
	if n.first != nil {
		close(n.first)
		n.first = nil
	}
	return n.ResponseRecorder.Write(p)
}

func TestFiles(t *testing.T) {
	f := setup(t)
	api := newFileAPI(t)
	f.options.Upstream, f.options.UpstreamCA = api.server.URL, trust(t, api.server)
	f.backend = f.start(t)
	active, csrf := login(t, f)
	const scan = "/scan"
	request := func(method, id string, body io.Reader, size int64, change func(http.Header)) *http.Request {
		target := apiPrefix + "/records/" + id + scan
		if method == "POST" {
			target = apiPrefix + "/records:" + id
		}
		r := httptest.NewRequest(method, origin+target, body)
		r.ContentLength = size
		r.AddCookie(active)
		if method != "GET" {
			r.Header.Set("Origin", origin)
			r.Header.Set(CSRFHeader, csrf)
			r.Header.Set("Content-Type", "application/pdf")
		}
		if change != nil {
			change(r.Header)
		}
		return r
	}
	serve := func(r *http.Request) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		f.backend.ServeHTTP(w, r)
		return w
	}

	t.Run("ST-SUP-RC02-OC61-T01 The backend passes an upload of the largest size on piece by piece, and nothing of a refused one is read", func(t *testing.T) {
		w := serve(request("PUT", "one", &zeros{left: 8 << 20, after: api.started}, 8<<20, func(h http.Header) {
			h.Set("Prefer", "wait=99")
			h.Set("Repr-Digest", "sha-256=:x:")
			h.Set("X-Other", "x")
		}))
		require(t, w.Code == 201 && w.Body.String() == `{"state":"ready"}` && api.received.Load() == 8<<20, "the upload did not pass: "+strconv.Itoa(w.Code)+" "+w.Body.String())
		require(t, w.Header().Get("Set-Cookie") == "", "a cookie of the API reached the browser")
		sent := *api.headers.Load()
		require(t, strings.HasPrefix(sent.Get("Authorization"), "Bearer ") && sent.Get("Content-Type") == "application/pdf" && sent.Get("Prefer") == "wait="+strconv.Itoa(maxWait), "the API got other headers")
		require(t, sent.Get("Cookie") == "" && sent.Get(CSRFHeader) == "" && sent.Get("X-Other") == "" && sent.Get("Repr-Digest") == "sha-256=:x:", "a header of the browser session reached the API")

		before := api.requests.Load()
		for _, c := range []struct {
			name   string
			status int
			r      *http.Request
		}{
			{"no CSRF value", 403, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Del(CSRFHeader) })},
			{"another CSRF value", 403, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Set(CSRFHeader, "x") })},
			{"no origin", 403, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Del("Origin") })},
			{"no session", 401, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Del("Cookie") })},
			{"a token of its own", 400, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Set("Authorization", "Bearer x") })},
			{"a part of a file", 400, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Set("Content-Range", "bytes 0-99/200") })},
			{"a coding", 400, request("PUT", "one", unreadBody{t}, 100, func(h http.Header) { h.Set("Content-Encoding", "gzip") })},
			{"no length", 411, request("PUT", "one", unreadBody{t}, -1, nil)},
			{"over the largest size", 413, request("PUT", "one", unreadBody{t}, 8<<20+1, nil)},
			{"a download with a body", 400, request("GET", "one", unreadBody{t}, 5, nil)},
		} {
			if w := serve(c.r); w.Code != c.status {
				t.Errorf("%s answers %d, want %d", c.name, w.Code, c.status)
			}
		}
		require(t, api.requests.Load() == before, "a refused request reached the API")
		// Another route takes at most 1 MiB, as before.
		other := httptest.NewRequest("PUT", origin+apiPrefix+"/records/one/scan/more", &zeros{left: 1<<20 + 1})
		other.ContentLength = 1<<20 + 1
		other.AddCookie(active)
		other.Header.Set("Origin", origin)
		other.Header.Set(CSRFHeader, csrf)
		require(t, serve(other).Code == 413, "a route that no document declares takes a large body")

		w = serve(request("PUT", "refused", &zeros{left: 100}, 100, nil))
		require(t, w.Code == 413 && strings.Contains(w.Body.String(), "file.space"), "the refusal of the API is lost")
		w = serve(request("PUT", "one", &zeros{left: 50}, 100, nil))
		require(t, w.Code == 502, "an upload that ends early did not fail")
	})

	t.Run("ST-SUP-RC02-OC61-T02 The backend passes a download on piece by piece with its headers, and never a page or a part of a file as a whole one", func(t *testing.T) {
		gate := make(chan struct{})
		api.gate.Store(&gate)
		w := &notified{ResponseRecorder: httptest.NewRecorder(), first: make(chan struct{})}
		first := w.first
		go func() {
			select {
			case <-first:
			case <-time.After(20 * time.Second):
				t.Error("the first piece did not pass before the last one")
			}
			close(gate)
		}()
		f.backend.ServeHTTP(w, request("GET", "gated", nil, 0, nil))
		require(t, w.Code == 200 && w.Body.Len() == 3<<20, "the download did not pass")
		for name, want := range map[string]string{"Content-Type": "application/pdf", "Content-Disposition": `attachment; filename="scan.pdf"`, "ETag": `"sha"`, "Cache-Control": "no-store",
			"X-Content-Type-Options": "nosniff", "Content-Security-Policy": "sandbox; default-src 'none'", "Content-Length": "3145728", "X-Private": ""} {
			if got := w.Header().Get(name); got != want {
				t.Errorf("the download has %s: %q, want %q", name, got, want)
			}
		}
		for id, want := range map[string]string{"public": "private, no-cache", "shared": "no-store"} {
			if w := serve(request("GET", id, nil, 0, nil)); w.Code != 200 || w.Header().Get("Cache-Control") != want {
				t.Errorf("%s has the status %d and Cache-Control %q, want %q", id, w.Code, w.Header().Get("Cache-Control"), want)
			}
		}
		same := serve(request("GET", "one", nil, 0, func(h http.Header) { h.Set("If-None-Match", `"sha"`) }))
		require(t, same.Code == 304 && same.Body.Len() == 0 && same.Header().Get("ETag") == `"sha"`, "the answer 304 is lost")
		missing := serve(request("GET", "missing", nil, 0, nil))
		require(t, missing.Code == 404 && strings.Contains(missing.Body.String(), "not_found"), "the answer 404 is lost")
		for _, id := range []string{"page", "inline", "large", "unsized"} {
			if w := serve(request("GET", id, nil, 0, nil)); w.Code != 502 || w.Body.Len() > 100 {
				t.Errorf("the answer %s gives %d with %d bytes, want 502", id, w.Code, w.Body.Len())
			}
		}

		// Over a real connection, a file that ends early is an error of the browser.
		server := httptest.NewTLSServer(f.backend)
		defer server.Close()
		client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, network, server.Listener.Addr().String())
		}}}
		r := request("GET", "cut", nil, 0, nil)
		r.RequestURI = ""
		answer, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		if n, err := io.Copy(io.Discard, answer.Body); err == nil {
			t.Errorf("a file that was cut after %d bytes is a whole one", n)
		}
	})

	t.Run("ST-SUP-RC02-OC61-T03 The backend passes a command with files on, and its JSON form stays an ordinary request", func(t *testing.T) {
		api.gate.Store(nil)
		var form bytes.Buffer
		parts := multipart.NewWriter(&form)
		part, _ := parts.CreateFormField("request")
		json.NewEncoder(part).Encode(map[string]any{"names": []string{"a"}})
		part, _ = parts.CreateFormFile("a", "a")
		part.Write(make([]byte, 2<<20))
		parts.Close()
		size := int64(form.Len())
		w := serve(request("POST", "addScans", &form, size, func(h http.Header) {
			h.Set("Content-Type", parts.FormDataContentType())
			h.Set("Idempotency-Key", "key-1")
		}))
		require(t, w.Code == 201 && api.received.Load() == size && (*api.headers.Load()).Get("Idempotency-Key") == "key-1", "the command with files did not pass")
		w = serve(request("POST", "addScans", unreadBody{t}, partsBytes+1, func(h http.Header) { h.Set("Content-Type", parts.FormDataContentType()) }))
		require(t, w.Code == 413, "a command over the largest size is taken")
		w = serve(request("POST", "addScans", &zeros{left: 1<<20 + 1}, 1<<20+1, func(h http.Header) { h.Set("Content-Type", "application/json") }))
		require(t, w.Code == 413, "the JSON form of a command takes more than 1 MiB")
	})

	t.Run("ST-SUP-RC02-OC61-T06 A command with files takes its place only after its JSON part, so one that sends nothing holds up no transfer", func(t *testing.T) {
		api.gate.Store(nil)
		ended := make(chan int, 8)
		var bodies []*io.PipeWriter
		for range 4 {
			body, sent := io.Pipe()
			bodies = append(bodies, sent)
			go func() {
				ended <- serve(request("POST", "addScans", body, 1000, func(h http.Header) { h.Set("Content-Type", "multipart/form-data; boundary=x") })).Code
			}()
			// The first byte is read, so the backend waits for the JSON part.
			io.WriteString(sent, "--x\r\n")
		}
		before := api.requests.Load()
		require(t, serve(request("PUT", "one", &zeros{left: 10}, 10, nil)).Code == 201, "commands that sent nothing hold each place of their session")
		require(t, api.requests.Load() == before+1, "a command with no JSON part reached the API")
		for i, sent := range bodies {
			part := "Content-Disposition: form-data; name=\"request\"\r\n\r\n{}\r\n--x--\r\n"
			if i == 0 {
				sent.Close()
				continue
			}
			io.WriteString(sent, part+strings.Repeat("\n", 1000-len("--x\r\n")-len(part)))
			sent.Close()
		}
		got := map[int]int{}
		for range 4 {
			got[<-ended]++
		}
		require(t, got[201] == 3 && got[400] == 1 && api.received.Load() == 1000, "the commands gave other answers")
		w := serve(request("POST", "addScans", io.MultiReader(strings.NewReader("--x\r\n\r\n"), &zeros{left: 1<<20 + 1}), 2<<20, func(h http.Header) { h.Set("Content-Type", "multipart/form-data; boundary=x") }))
		require(t, w.Code == 413, "a JSON part of more than 1 MiB is taken")
	})

	t.Run("ST-SUP-RC02-OC61-T08 A transfer that the API refuses before its body gives its place back at once, also when the body does not come", func(t *testing.T) {
		start := time.Now()
		for range 6 {
			body, sent := io.Pipe()
			w := serve(request("PUT", "unread", body, 10, nil))
			sent.Close()
			require(t, w.Code == 429 && strings.Contains(w.Body.String(), "rate_limited"), "the refusal of the API is lost: "+strconv.Itoa(w.Code))
		}
		require(t, time.Since(start) < 10*time.Second, "the refused transfers waited for their body: "+time.Since(start).String())
	})

	t.Run("ST-SUP-RC02-OC61-T07 A slow transfer that waited for a revocation gives its waiting place back after the longest wait of the API", func(t *testing.T) {
		gate := make(chan struct{})
		api.gate.Store(&gate)
		for len(api.started) > 0 {
			<-api.started
		}
		ended := make(chan int, 1)
		start := time.Now()
		go func() {
			ended <- serve(request("PUT", "held", &zeros{left: 10}, 10, func(h http.Header) { h.Set("Authz-Revocation-After", "0190b6f0-0000-7000-8000-000000000001") })).Code
		}()
		<-api.started
		require(t, len(f.backend.main.waits) == 1, "a transfer that waits holds no waiting place")
		for len(f.backend.main.waits) != 0 && time.Since(start) < time.Duration(maxWait+3)*time.Second {
			time.Sleep(50 * time.Millisecond)
		}
		held := time.Since(start)
		require(t, len(f.backend.main.waits) == 0 && held > time.Duration(maxWait)*time.Second, "the waiting place was held for "+held.String())
		close(gate)
		require(t, <-ended == 201 && len(f.backend.main.waits) == 0, "the slow transfer did not end")
	})

	t.Run("ST-SUP-RC02-OC61-T04 The transfers have 16 places of their own, 4 of one session, and take none of the other requests", func(t *testing.T) {
		gate := make(chan struct{})
		api.gate.Store(&gate)
		for len(api.started) > 0 {
			<-api.started
		}
		ended := make(chan int, 64)
		for range 4 {
			go func() { ended <- serve(request("PUT", "held", &zeros{left: 10}, 10, nil)).Code }()
		}
		for range 4 {
			<-api.started
		}
		w := serve(request("PUT", "held", unreadBody{t}, 10, nil))
		require(t, w.Code == 503 && w.Header().Get("Retry-After") == "1", "a fifth transfer of one session is taken")
		// The last free place goes only to a session that holds none.
		for _, c := range []struct {
			session string
			want    int
		}{{"other-1", 4}, {"other-2", 4}, {"other-3", 3}, {"more", 1}, {"late", 0}} {
			got := 0
			for release := f.backend.transfers.Try(c.session, 1); release != nil; release = f.backend.transfers.Try(c.session, 1) {
				defer release()
				got++
			}
			require(t, got == c.want, c.session+" got "+strconv.Itoa(got)+" places")
		}
		require(t, len(f.backend.permits) == 0 && len(f.backend.main.permits) == 0, "a transfer holds a permit of the other requests")
		require(t, send(f.backend, "GET", "/auth/session", "", []*http.Cookie{active}, nil).Code == 200, "the transfers stop the other requests")
		close(gate)
		for range 4 {
			require(t, <-ended == 201, "a held upload did not end")
		}
		// An answer 401 of the API ends the session, as on each other route.
		w = serve(request("PUT", "expired", &zeros{left: 10}, 10, nil))
		require(t, w.Code == 401 && strings.Contains(w.Body.String(), "reauth_required"), "the answer 401 is lost")
		w = send(f.backend, "GET", "/auth/session", "", []*http.Cookie{active}, nil)
		require(t, strings.Contains(w.Body.String(), `"authenticated":false`), "the session stays after an answer 401")
	})
}

// clipAPI is an API whose uploads continue: it keeps what each request sent and gives the answer that a test sets.
type clipAPI struct {
	server  *httptest.Server
	method  string
	path    string
	headers http.Header
	size    int64
	answer  func(http.ResponseWriter)
}

func TestUploads(t *testing.T) {
	const upload = "sound/uploads/01a2b796-e221-4824-8a7e-8796270eb8d1"
	f := setup(t)
	api := &clipAPI{}
	api.server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := io.Copy(io.Discard, r.Body)
		api.method, api.path, api.headers, api.size = r.Method, r.URL.Path, r.Header.Clone(), n
		api.answer(w)
	}))
	t.Cleanup(api.server.Close)
	f.options.Upstream, f.options.UpstreamCA = api.server.URL, trust(t, api.server)
	f.backend = f.start(t)
	active, csrf := login(t, f)
	serve := func(method, target string, size int64, headers map[string]string, answer func(http.ResponseWriter)) *httptest.ResponseRecorder {
		*api = clipAPI{server: api.server, answer: answer}
		var body io.Reader
		if size > 0 {
			body = &zeros{left: int(size)}
		}
		r := httptest.NewRequest(method, origin+apiPrefix+"/clips/one/"+target, body)
		r.ContentLength = size
		r.AddCookie(active)
		if method != "GET" && method != "HEAD" {
			r.Header.Set("Origin", origin)
			r.Header.Set(CSRFHeader, csrf)
		}
		for name, value := range headers {
			if value == "" {
				r.Header.Del(name)
				continue
			}
			r.Header.Set(name, value)
		}
		w := httptest.NewRecorder()
		f.backend.ServeHTTP(w, r)
		return w
	}
	with := func(status int, headers ...string) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			for i := 0; i < len(headers); i += 2 {
				w.Header().Set(headers[i], headers[i+1])
			}
			w.WriteHeader(status)
		}
	}
	want := func(t *testing.T, w *httptest.ResponseRecorder, status int, headers ...string) {
		t.Helper()
		if w.Code != status {
			t.Errorf("%s %s answers %d %s, want %d", api.method, api.path, w.Code, w.Body, status)
		}
		for i := 0; i < len(headers); i += 2 {
			if got := w.Header().Get(headers[i]); got != headers[i+1] {
				t.Errorf("%s %s answers %s %q, want %q", api.method, api.path, headers[i], got, headers[i+1])
			}
		}
	}

	t.Run("ST-SUP-RC02-OC66-T01 The backend passes the start of an upload, its parts, its state and its end on", func(t *testing.T) {
		w := serve("PUT", "sound", 5<<20, map[string]string{"Content-Type": "audio/mpeg", "Upload-Complete": "?0", "Upload-Length": "8388608", "Upload-Offset": "1", "Range": "bytes=0-1"},
			with(201, "Location", upload, "Upload-Offset", "5242880", "Upload-Limit", "max-size=8388608", "X-Private", "private"))
		want(t, w, 201, "Location", upload, "Upload-Offset", "5242880", "Upload-Limit", "max-size=8388608", "X-Private", "")
		require(t, api.size == 5<<20 && api.headers.Get("Upload-Complete") == "?0" && api.headers.Get("Upload-Length") == "8388608" && api.headers.Get("Upload-Offset") == "" && api.headers.Get("Range") == "", "the start of the upload is not as the browser sent it")

		w = serve("HEAD", upload, 0, nil, with(204, "Upload-Offset", "5242880", "Upload-Length", "8388608", "Upload-Complete", "?0"))
		want(t, w, 204, "Upload-Offset", "5242880", "Upload-Length", "8388608", "Upload-Complete", "?0")

		part := map[string]string{"Content-Type": "application/partial-upload", "Upload-Complete": "?1", "Upload-Offset": "5242880", "Upload-Length": "9"}
		w = serve("PATCH", upload, 3<<20, part, func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(201)
			io.WriteString(w, `{"state":"ready"}`)
		})
		want(t, w, 201)
		require(t, w.Body.String() == `{"state":"ready"}` && api.size == 3<<20 && api.headers.Get("Content-Type") == "application/partial-upload" && api.headers.Get("Upload-Complete") == "?1" && api.headers.Get("Upload-Offset") == "5242880" && api.headers.Get("Upload-Length") == "", "the last part of the upload is not as the browser sent it")
		require(t, strings.HasPrefix(api.headers.Get("Authorization"), "Bearer ") && api.headers.Get("Cookie") == "", "a part has not the credential of the session")
		// The last part can come again with no byte, when its answer was lost.
		want(t, serve("PATCH", upload, 0, part, with(200)), 200)
		w = serve("PATCH", upload, 10, part, func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.Header().Set("Upload-Offset", "7")
			w.WriteHeader(409)
			io.WriteString(w, `{"code":"file.offset"}`)
		})
		want(t, w, 409, "Upload-Offset", "7")
		require(t, strings.Contains(w.Body.String(), "file.offset"), "the code of the refusal is lost")
		want(t, serve("DELETE", upload, 0, nil, with(204)), 204)
		require(t, api.method == "DELETE" && api.path == apiPrefix+"/clips/one/"+upload, "the end of the upload did not reach the API")
	})

	t.Run("ST-SUP-RC02-OC66-T02 The backend refuses a part with no CSRF value, with no length or over the largest size, and an address of an upload in another form", func(t *testing.T) {
		part := map[string]string{"Content-Type": "application/partial-upload", "Upload-Complete": "?1", "Upload-Offset": "0"}
		bare := map[string]string{"Content-Type": "application/partial-upload", CSRFHeader: ""}
		none := with(204)
		want(t, serve("PATCH", upload, 10, bare, none), 403)
		want(t, serve("DELETE", upload, 0, map[string]string{CSRFHeader: ""}, none), 403)
		want(t, serve("PATCH", upload, -1, part, none), 411)
		want(t, serve("PATCH", upload, 8<<20+1, part, none), 413)
		require(t, api.method == "", "a refused part reached the API")
		r := httptest.NewRequest("PATCH", origin+apiPrefix+"/clips/one/"+upload, strings.NewReader("x"))
		r.AddCookie(active)
		r.Header.Set("Origin", origin)
		r.Header.Set(CSRFHeader, csrf)
		r.Header["Upload-Offset"] = []string{"0", "1"}
		w := httptest.NewRecorder()
		f.backend.ServeHTTP(w, r)
		require(t, w.Code == 400 && api.method == "", "a header that is there two times reached the API")
		for _, location := range []string{"https://other.example/x", "//other.example/x", "other/uploads/01a2b796-e221-4824-8a7e-8796270eb8d1", "sound/uploads/../../x", upload + "?a=b", upload + "/x"} {
			if w := serve("PUT", "sound", 10, map[string]string{"Content-Type": "audio/mpeg"}, with(201, "Location", location)); w.Code != 502 || w.Header().Get("Location") != "" {
				t.Errorf("the address %s gives %d and %q, want 502 and none", location, w.Code, w.Header().Get("Location"))
			}
		}
	})

	t.Run("ST-SUP-RC02-OC66-T03 The backend passes a part of a download on with its place, and never a part with no place or as a page", func(t *testing.T) {
		file := func(status int, more ...string) func(http.ResponseWriter) {
			return func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "audio/mpeg")
				w.Header().Set("Content-Disposition", `attachment; filename="a.mp3"`)
				w.Header().Set("Content-Length", "4")
				with(status, more...)(w)
				io.WriteString(w, "abcd")
			}
		}
		ask := map[string]string{"Range": "bytes=4-7", "If-Range": `"sha"`, "Upload-Offset": "3"}
		w := serve("GET", "sound", 0, ask, file(206, "Content-Range", "bytes 4-7/100", "ETag", `"sha"`))
		want(t, w, 206, "Content-Range", "bytes 4-7/100", "Content-Length", "4", "Accept-Ranges", "bytes", "Content-Security-Policy", "sandbox; default-src 'none'", "Content-Disposition", `attachment; filename="a.mp3"`)
		require(t, w.Body.String() == "abcd" && api.headers.Get("Range") == "bytes=4-7" && api.headers.Get("If-Range") == `"sha"` && api.headers.Get("Upload-Offset") == "", "the part is not the one that the browser asked for")
		want(t, serve("GET", "sound", 0, nil, file(200)), 200, "Accept-Ranges", "bytes", "Content-Range", "")
		want(t, serve("GET", "sound", 0, ask, with(416, "Content-Range", "bytes */100")), 416, "Content-Range", "bytes */100")
		for name, answer := range map[string]func(http.ResponseWriter){"no place": file(206), "another unit": file(206, "Content-Range", "rows 1-2/3"), "a page": file(206, "Content-Range", "bytes 4-7/100", "Content-Type", "text/html"), "inline": file(206, "Content-Range", "bytes 4-7/100", "Content-Disposition", "inline")} {
			if w := serve("GET", "sound", 0, ask, answer); w.Code != 502 {
				t.Errorf("a part with %s gives %d, want 502", name, w.Code)
			}
		}
	})

	large, every := longBytes, sessionEvery
	longBytes, sessionEvery = 100, 20*time.Millisecond
	defer func() { longBytes, sessionEvery = large, every }()
	sound := func(size int, write func(http.ResponseWriter)) func(http.ResponseWriter) {
		return func(w http.ResponseWriter) {
			with(200, "Content-Type", "audio/mpeg", "Content-Disposition", "attachment", "Content-Length", strconv.Itoa(size))(w)
			write(w)
		}
	}
	all := func(size int) func(http.ResponseWriter) {
		return sound(size, func(w http.ResponseWriter) { io.WriteString(w, strings.Repeat("a", size)) })
	}

	t.Run("ST-SUP-RC02-OC61-T09 Long transfers have places of their own, so slow ones stop no other file", func(t *testing.T) {
		var releases []func()
		for i := range files.DefaultLargeTransfers + 1 {
			if release := f.backend.longTransfers.Try("other-"+strconv.Itoa(i), 1); release != nil {
				releases = append(releases, release)
			}
		}
		require(t, len(releases) == files.DefaultLargeTransfers, "the long transfers have "+strconv.Itoa(len(releases))+" places")
		want(t, serve("GET", "sound", 0, nil, all(300)), 503, "Retry-After", "1", "Content-Range", "")
		want(t, serve("PUT", "sound", 300, map[string]string{"Content-Type": "audio/mpeg"}, with(201)), 503, "Retry-After", "1")
		want(t, serve("GET", "sound", 0, nil, all(90)), 200)
		want(t, serve("PUT", "sound", 90, map[string]string{"Content-Type": "audio/mpeg"}, with(201)), 201)
		for _, release := range releases {
			release()
		}
		// Each place comes back at the end, and an ordinary one is free while a long download runs.
		for range 2 * files.DefaultLargeTransfers {
			w := serve("GET", "sound", 0, nil, all(300))
			require(t, w.Code == 200 && w.Body.Len() == 300, "a long download with a free place gives "+strconv.Itoa(w.Code))
		}
	})

	t.Run("ST-SUP-RC02-OC61-T10 Each transfer ends soon after the sign-out, a small and a large one, a download and an upload", func(t *testing.T) {
		for _, c := range []struct {
			method string
			long   int64
		}{{"GET", 100}, {"PUT", 100}, {"GET", 6 << 30}, {"PUT", 6 << 30}} {
			method := c.method
			longBytes = c.long
			active, csrf = login(t, f)
			begun := make(chan struct{})
			ended := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				if method == "GET" {
					ended <- serve("GET", "sound", 0, nil, sound(5<<30, func(w http.ResponseWriter) {
						close(begun)
						for {
							if _, err := io.WriteString(w, "a"); err != nil {
								return
							}
							w.(http.Flusher).Flush()
							time.Sleep(time.Millisecond)
						}
					}))
					return
				}
				*api = clipAPI{server: api.server, answer: with(201)}
				r := httptest.NewRequest("PUT", origin+apiPrefix+"/clips/one/sound", &drops{begun: begun})
				r.ContentLength = 8 << 20
				r.AddCookie(active)
				r.Header.Set("Origin", origin)
				r.Header.Set(CSRFHeader, csrf)
				r.Header.Set("Content-Type", "audio/mpeg")
				w := httptest.NewRecorder()
				f.backend.ServeHTTP(w, r)
				ended <- w
			}()
			<-begun
			select {
			case <-ended:
				t.Fatal("the " + method + " ended while its session holds")
			case <-time.After(10 * sessionEvery):
			}
			require(t, f.backend.store.remove(t.Context(), active.Value) == nil, "the session stays")
			select {
			case w := <-ended:
				if method == "PUT" && w.Code != 401 {
					t.Errorf("the upload of a session that ended gives %d", w.Code)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the " + method + " goes on after the sign-out")
			}
		}
	})
}

// drops is the body of a slow client: one byte in each millisecond.
type drops struct{ begun chan struct{} }

func (d *drops) Read(p []byte) (int, error) {
	if d.begun != nil {
		close(d.begun)
		d.begun = nil
	}
	time.Sleep(time.Millisecond)
	p[0] = 'a'
	return 1, nil
}
