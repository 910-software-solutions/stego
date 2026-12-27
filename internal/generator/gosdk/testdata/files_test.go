package sdk

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// slowBody gives its bytes only when the test lets it.
type slowBody struct{ wait chan struct{} }

func (b slowBody) Read(p []byte) (int, error) { <-b.wait; return 0, io.EOF }

func TestFiles(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	stored := bytes.Repeat([]byte("scan "), 1<<20)
	held := make(chan struct{})
	var requests atomic.Int64
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if r.Header.Get("Authorization") != "Bearer private-token" {
			t.Error("the token is missing")
		}
		answer := func(status int, kind, text string) {
			w.Header().Set("Content-Type", kind)
			w.WriteHeader(status)
			io.WriteString(w, text)
		}
		switch r.Method + " " + r.URL.Path {
		case "PUT /base/scans/one":
			data, err := io.ReadAll(r.Body)
			if err != nil {
				return
			}
			if !bytes.Equal(data, stored) || r.ContentLength != int64(len(stored)) || r.Header.Get("Content-Type") != "application/pdf" || r.Header.Get("Prefer") != "wait" {
				t.Errorf("the upload has %d bytes, the length %d and the headers %v", len(data), r.ContentLength, r.Header)
			}
			answer(201, "application/json", `{"state":"ready"}`)
		case "PUT /base/scans/full":
			answer(413, "application/problem+json", `{"code":"file.space"}`)
		case "PUT /base/scans/held":
			<-held
			answer(201, "application/json", `{"state":"ready"}`)
		case "GET /base/scans/one":
			w.Header().Set("Content-Disposition", `attachment; filename="scan.pdf"; filename*=UTF-8''sk%C3%A5n.pdf`)
			answer(200, "application/pdf", string(stored))
		case "GET /base/scans/path":
			w.Header().Set("Content-Disposition", `attachment; filename="../../scan.pdf"`)
			answer(200, "application/pdf", "x")
		case "GET /base/scans/large":
			w.Header().Set("Content-Type", "application/pdf")
			for range 9 {
				if _, err := w.Write(make([]byte, 1<<20)); err != nil {
					return
				}
				w.(http.Flusher).Flush()
			}
		case "GET /base/scans/cut":
			w.Header().Set("Content-Type", "application/pdf")
			w.Header().Set("Content-Length", "100")
			w.Write([]byte("short"))
		case "GET /base/scans/none":
			answer(404, "application/problem+json", `{"code":"not_found"}`)
		case "GET /base/scans/moved":
			http.Redirect(w, r, "https://invalid.example", http.StatusFound)
		case "POST /base/scans:add", "POST /base/scans:import":
			kind, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
			if err != nil || kind != "multipart/form-data" {
				answer(400, "application/problem+json", `{"code":"no parts"}`)
				return
			}
			parts, names := multipart.NewReader(r.Body, params["boundary"]), ""
			for {
				part, err := parts.NextPart()
				if err != nil {
					break
				}
				data, _ := io.ReadAll(part)
				names += part.FormName() + "=" + string(data) + ";"
			}
			if r.URL.Path == "/base/scans:import" {
				if names != `request={"names":["a"]};` {
					t.Errorf("the command that takes only the form has the parts %s", names)
				}
			} else if names != `request={"names":["a","b"]};a=A;b=B;` || r.Header.Get("Idempotency-Key") != "key-1" {
				t.Errorf("the command has the parts %s and the headers %v", names, r.Header)
			}
			answer(200, "application/json", `{"state":"added"}`)
		default:
			t.Errorf("a request of %s %s", r.Method, r.URL.Path)
		}
	}))
	server.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	server.StartTLS()
	defer server.Close()
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	client, err := NewClient(Options{BaseURL: server.URL + "/base", CAFile: ca, Token: "private-token"})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, wait := context.Background(), "wait"
	scan := func(data []byte) FileUpload {
		return FileUpload{Body: bytes.NewReader(data), Bytes: int64(len(data)), MediaType: "application/pdf"}
	}

	t.Run("ST-SUP-RC06-OC13-T01 An upload of the emitted SDK client streams the bytes that the caller gives, and a file that does not fit makes no request", func(t *testing.T) {
		got, err := client.UploadScanWithResponse(ctx, "one", &UploadScanParams{Prefer: &wait}, scan(stored))
		if err != nil || got.StatusCode() != 201 || got.JSON201 == nil || got.JSON201.State != "ready" {
			t.Fatalf("the upload gives %+v, %v", got, err)
		}
		full, err := client.UploadScanWithResponse(ctx, "full", nil, scan(stored))
		if err != nil || full.StatusCode() != 413 || !strings.Contains(string(full.Body), "file.space") {
			t.Fatalf("a refused upload gives %+v, %v", full, err)
		}
		before := requests.Load()
		for name, file := range map[string]FileUpload{
			"another media type":    {Body: bytes.NewReader(nil), MediaType: "text/html"},
			"no body":               {Bytes: 1, MediaType: "application/pdf"},
			"a negative size":       {Body: bytes.NewReader(nil), Bytes: -1, MediaType: "application/pdf"},
			"more than the largest": {Body: bytes.NewReader(nil), Bytes: 8<<20 + 1, MediaType: "application/pdf"},
		} {
			if _, err := client.UploadScanWithResponse(ctx, "one", nil, file); err == nil {
				t.Errorf("%s is sent", name)
			}
		}
		if requests.Load() != before {
			t.Error("a file that does not fit made a request")
		}
		short := scan(stored[:100])
		short.Bytes = 200
		if _, err := client.UploadScanWithResponse(ctx, "one", nil, short); err == nil || strings.Contains(err.Error(), "private-token") {
			t.Errorf("a body that ends early gives %v", err)
		}
	})

	t.Run("ST-SUP-RC06-OC13-T02 A download of the emitted SDK client writes the bytes to the writer of the caller, and ends one that is too large or cut", func(t *testing.T) {
		var out bytes.Buffer
		got, err := client.DownloadScanWithResponse(ctx, "one", &out)
		if err != nil || got.StatusCode() != 200 || !bytes.Equal(out.Bytes(), stored) || len(got.Body) != 0 {
			t.Fatalf("the download gives %d bytes, %+v, %v", out.Len(), got, err)
		}
		if name, ok := DownloadName(got.HTTPResponse.Header); !ok || name != "skån.pdf" {
			t.Errorf("the name of the file is %q, %v", name, ok)
		}
		out.Reset()
		none, err := client.DownloadScanWithResponse(ctx, "none", &out)
		if err != nil || none.StatusCode() != 404 || out.Len() != 0 || !strings.Contains(string(none.Body), "not_found") {
			t.Errorf("a file that is not there gives %d bytes, %+v, %v", out.Len(), none, err)
		}
		if got, err := client.DownloadScanWithResponse(ctx, "path", &out); err != nil {
			t.Error(err)
		} else if name, ok := DownloadName(got.HTTPResponse.Header); ok {
			t.Errorf("the name %q with a path is given", name)
		}
		for _, id := range []string{"large", "cut", "moved"} {
			out.Reset()
			if _, err := client.DownloadScanWithResponse(ctx, id, &out); err == nil || out.Len() > 8<<20+1 {
				t.Errorf("the download %s gives %d bytes and %v", id, out.Len(), err)
			}
		}
	})

	t.Run("ST-SUP-RC06-OC13-T03 A command of the emitted SDK client sends its JSON first and each file under its name", func(t *testing.T) {
		params, body := &AddScansParams{IdempotencyKey: "key-1"}, AddScansJSONRequestBody{Names: []string{"a", "b"}}
		got, err := client.AddScansWithFiles(ctx, params, body, CommandFile{Name: "a", Data: []byte("A")}, CommandFile{Name: "b", Data: []byte("B")})
		if err != nil || got.JSON200 == nil || got.JSON200.State != "added" {
			t.Fatalf("the command gives %+v, %v", got, err)
		}
		// A command whose document has only the form has only this method, which sends the JSON in the form with no file too.
		var commands any = client
		if _, plain := commands.(interface {
			ImportScansWithResponse(context.Context, ImportScansJSONRequestBody) (*ImportScansResponse, error)
		}); plain {
			t.Error("the client has a method that sends the JSON alone")
		}
		if got, err := client.ImportScansWithFiles(ctx, ImportScansJSONRequestBody{Names: []string{"a"}}); err != nil || got.JSON200 == nil || got.JSON200.State != "added" {
			t.Fatalf("the command that takes only the form gives %+v, %v", got, err)
		}
		before := requests.Load()
		for name, files := range map[string][]CommandFile{
			"no name":          {{}},
			"the request":      {{Name: "request"}},
			"one name twice":   {{Name: "a"}, {Name: "a"}},
			"a quote":          {{Name: `a"b`}},
			"over 1 MiB":       {{Name: "a", Data: make([]byte, 1<<20+1)}},
			"over 1,000 files": make([]CommandFile, 1001),
		} {
			if _, err := client.AddScansWithFiles(ctx, params, body, files...); err == nil {
				t.Errorf("%s is sent", name)
			}
		}
		if requests.Load() != before {
			t.Error("a file that does not fit made a request")
		}
	})

	t.Run("ST-SUP-RC06-OC13-T04 The transfers of the emitted SDK client have 16 places of their own and end with the caller and with Close", func(t *testing.T) {
		canceled, cancel := context.WithCancel(ctx)
		ended := make(chan error, 16)
		for range 16 {
			go func() {
				_, err := client.UploadScanWithResponse(canceled, "held", nil, scan([]byte("x")))
				ended <- err
			}()
		}
		for deadline := time.Now().Add(10 * time.Second); len(client.places) != 16; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("16 uploads do not start")
			}
		}
		if _, err := client.UploadScanWithResponse(ctx, "one", nil, scan(stored)); err == nil {
			t.Error("a seventeenth transfer started")
		}
		if err := client.acquire(ctx); err != nil {
			t.Errorf("the transfers took the places of the other calls: %v", err)
		} else {
			client.release()
		}
		cancel()
		for range 16 {
			if err := <-ended; !errors.Is(err, context.Canceled) {
				t.Errorf("a canceled upload gives %v", err)
			}
		}
		go func() {
			_, err := client.UploadScanWithResponse(ctx, "held", nil, FileUpload{Body: slowBody{held}, Bytes: 1, MediaType: "application/pdf"})
			ended <- err
		}()
		for len(client.places) != 1 {
			time.Sleep(10 * time.Millisecond)
		}
		go func() { time.Sleep(200 * time.Millisecond); close(held) }()
		client.Close()
		if err := <-ended; err == nil {
			t.Error("an upload of a closed client succeeded")
		}
	})
}
