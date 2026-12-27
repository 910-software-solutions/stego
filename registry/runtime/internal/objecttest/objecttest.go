// Package objecttest is a stand-in of an S3-compatible object store in the process of a test (ST-STD-LOCAL). It is test
// support: only test files import it.
//
// It answers the calls of the package objectstore as the API of Amazon S3 states them, and it shows on demand what a
// real server does not: it is down, cuts an answer, or passes over a condition or a range. A test against a real server
// proves the form of the calls; this one proves what the service does about a fault.
package objecttest

import (
	"crypto/md5" // #nosec G501 -- the entity tag of S3 is an MD5; nothing here relies on it.
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// Bucket is the name of the bucket of each server, Region its region, and KeyID and Secret its one access key.
const (
	Bucket = "test-bucket"
	Region = "eu-test-1"
	KeyID  = "TESTKEY"
	Secret = "test-secret/with+signs"
)

// Object is one stored object.
type Object struct {
	Data    []byte
	Changed time.Time
}

// Server is one stand-in. A test sets the faults before it sends a request.
type Server struct {
	// URL is the address of the bucket, and CAFile and CredentialFile what a client needs to reach it.
	URL, CAFile, CredentialFile string

	mu      sync.Mutex
	objects map[string]Object
	// Settings holds the answer of each setting of the bucket by its name, such as versioning. A setting that is not
	// there is answered as S3 answers it for a bucket without one.
	Settings map[string]string
	// Status, when set, is the answer of each request, with the code Code.
	Status int
	Code   string
	// CutAfter ends an answer with an object after so many bytes, when it is above 0.
	CutAfter int
	// Hang makes the store hold each answer with an object, until the client goes away: before its first byte when
	// HangAfter is 0, and else after so many bytes of the object.
	Hang      bool
	HangAfter int
	// NoRange and NoConditions make the store pass over a range and a condition, as some do.
	NoRange, NoConditions bool
	// Requests are the method and the path of each request.
	Requests []string
}

// Start gives a running stand-in, which ends with the test.
func Start(t *testing.T) *Server {
	t.Helper()
	s := &Server{objects: map[string]Object{}, Settings: map[string]string{}}
	server := httptest.NewTLSServer(http.HandlerFunc(s.serve))
	t.Cleanup(server.Close)
	dir := t.TempDir()
	s.URL, s.CAFile, s.CredentialFile = server.URL+"/"+Bucket, filepath.Join(dir, "ca.pem"), filepath.Join(dir, "credential")
	if err := os.WriteFile(s.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.CredentialFile, []byte(KeyID+":"+Secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return s
}

// With runs change while no request runs.
func (s *Server) With(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// Put stores an object, and Objects gives a copy of the names in their order.
func (s *Server) Put(name string, o Object) { s.With(func() { s.objects[name] = o }) }

// Get gives an object.
func (s *Server) Get(name string) (o Object, ok bool) {
	s.With(func() { o, ok = s.objects[name] })
	return o, ok
}

// Names gives the names of the objects in their order.
func (s *Server) Names() (names []string) {
	s.With(func() {
		for name := range s.objects {
			names = append(names, name)
		}
	})
	slices.Sort(names)
	return names
}

func tag(data []byte) string {
	sum := md5.Sum(data) // #nosec G401 -- see the import.
	return `"` + hex.EncodeToString(sum[:]) + `"`
}

func refuse(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>text of the store</Message></Error>`, code)
}

// missing are the answers of S3 for a setting that a bucket does not have.
var missing = map[string]string{"object-lock": "ObjectLockConfigurationNotFoundError", "lifecycle": "NoSuchLifecycleConfiguration"}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Requests = append(s.Requests, r.Method+" "+r.URL.RequestURI())
	name, ok := strings.CutPrefix(r.URL.Path, "/"+Bucket+"/")
	switch authorization := r.Header.Get("Authorization"); {
	case s.Status != 0:
		refuse(w, s.Status, s.Code)
		return
	case !ok:
		refuse(w, http.StatusNotFound, "NoSuchBucket")
		return
	case !strings.HasPrefix(authorization, "AWS4-HMAC-SHA256 Credential="+KeyID+"/") || !strings.Contains(authorization, "/"+Region+"/s3/aws4_request,"):
		refuse(w, http.StatusForbidden, "SignatureDoesNotMatch")
		return
	}
	if name == "" {
		s.bucket(w, r)
		return
	}
	object, there := s.objects[name]
	switch r.Method {
	case http.MethodPut:
		match, none := r.Header.Get("If-Match"), r.Header.Get("If-None-Match")
		switch {
		case s.NoConditions:
		case match != "" && !there:
			refuse(w, http.StatusNotFound, "NoSuchKey")
			return
		case match != "" && match != tag(object.Data), none == "*" && there:
			refuse(w, http.StatusPreconditionFailed, "PreconditionFailed")
			return
		}
		s.objects[name] = Object{Data: body, Changed: time.Now()}
		w.Header().Set("ETag", tag(body))
	case http.MethodDelete:
		delete(s.objects, name)
		w.WriteHeader(http.StatusNoContent)
	case http.MethodGet:
		if !there {
			refuse(w, http.StatusNotFound, "NoSuchKey")
			return
		}
		s.give(w, r, object)
	default:
		refuse(w, http.StatusMethodNotAllowed, "MethodNotAllowed")
	}
}

func (s *Server) give(w http.ResponseWriter, r *http.Request, object Object) {
	data := object.Data
	w.Header().Set("ETag", tag(data))
	status := http.StatusOK
	if text, ok := strings.CutPrefix(r.Header.Get("Range"), "bytes="); ok && !s.NoRange {
		from, err := strconv.Atoi(strings.TrimSuffix(text, "-"))
		if err != nil || from >= len(data) {
			refuse(w, http.StatusRequestedRangeNotSatisfiable, "InvalidRange")
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, len(data)-1, len(data)))
		data, status = data[from:], http.StatusPartialContent
	}
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	if s.Hang {
		if s.HangAfter > 0 {
			w.WriteHeader(status)
			_, _ = w.Write(data[:min(s.HangAfter, len(data))])
			_ = http.NewResponseController(w).Flush()
		}
		s.mu.Unlock()
		defer s.mu.Lock()
		<-r.Context().Done()
		panic(http.ErrAbortHandler)
	}
	w.WriteHeader(status)
	if s.CutAfter > 0 && s.CutAfter < len(data) {
		_, _ = w.Write(data[:s.CutAfter])
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		panic(http.ErrAbortHandler)
	}
	_, _ = w.Write(data)
}

func (s *Server) bucket(w http.ResponseWriter, r *http.Request) {
	query := r.URL.Query()
	for _, name := range []string{"versioning", "lifecycle", "object-lock"} {
		if !query.Has(name) {
			continue
		}
		text, ok := s.Settings[name]
		if !ok && missing[name] != "" {
			refuse(w, http.StatusNotFound, missing[name])
			return
		}
		if !ok {
			text = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"/>`
		}
		if status, code, refused := strings.Cut(text, " refused "); refused {
			n, _ := strconv.Atoi(status)
			refuse(w, n, code)
			return
		}
		w.Header().Set("Content-Type", "application/xml")
		_, _ = io.WriteString(w, text)
		return
	}
	type content struct {
		Key          string
		LastModified string
		Size         int
	}
	var out struct {
		XMLName     xml.Name `xml:"http://s3.amazonaws.com/doc/2006-03-01/ ListBucketResult"`
		IsTruncated bool
		Contents    []content
	}
	most, err := strconv.Atoi(query.Get("max-keys"))
	if err != nil || query.Get("list-type") != "2" || most < 1 || most > 1000 {
		refuse(w, http.StatusBadRequest, "InvalidArgument")
		return
	}
	var names []string
	for name := range s.objects {
		if strings.HasPrefix(name, query.Get("prefix")) && name > query.Get("start-after") {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	if out.IsTruncated = len(names) > most; out.IsTruncated {
		names = names[:most]
	}
	for _, name := range names {
		o := s.objects[name]
		out.Contents = append(out.Contents, content{Key: name, LastModified: o.Changed.UTC().Format("2006-01-02T15:04:05.000Z"), Size: len(o.Data)})
	}
	w.Header().Set("Content-Type", "application/xml")
	_ = xml.NewEncoder(w).Encode(out)
}
