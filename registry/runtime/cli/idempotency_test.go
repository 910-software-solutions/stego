package cli

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// keyRequest is one request that the key test server got.
type keyRequest struct{ method, path, key, body string }

// keyFixture is a TLS server that answers each request with the next action of its script: "drop" closes the
// connection with no answer, a number is the status of the answer, and an empty script answers 201 to a POST, 204
// to a DELETE and 200 to the rest. A list, which the apply lookup reads, takes no action and has no items.
type keyFixture struct {
	mu        sync.Mutex
	script    []string
	requests  []keyRequest
	directory string
	// kept makes each answer to a POST or a PATCH with a key carry Idempotency-Kept: 1, as a service of this release
	// that keeps the key does (ST-SUP-RC04-OC34).
	kept bool
	// limit answers a request itself, as a rate limit of the service does, and then tells true. Nil answers none.
	limit func(http.ResponseWriter, *http.Request) bool
}

// keep sets whether each answer to a write with a key carries Idempotency-Kept: 1.
func (f *keyFixture) keep(kept bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.kept = kept
}

func (f *keyFixture) next(actions ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.script, f.requests = actions, nil
}

func (f *keyFixture) got() []keyRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]keyRequest(nil), f.requests...)
}

func keySetup(t *testing.T, app Application) *keyFixture {
	t.Helper()
	f := &keyFixture{directory: privateDir(t)}
	t.Setenv("TEST_CLI_CONFIG", filepath.Join(f.directory, "config.json"))
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if f.limit != nil && f.limit(w, r) {
			f.mu.Lock()
			f.requests = append(f.requests, keyRequest{r.Method, r.URL.Path, strings.Join(r.Header.Values("Idempotency-Key"), ","), string(body)})
			f.mu.Unlock()
			return
		}
		if r.Method == "GET" && r.URL.RawQuery != "" {
			// The apply lookup finds no resource.
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"items":[],"size":0}`))
			f.mu.Lock()
			f.requests = append(f.requests, keyRequest{r.Method, r.URL.Path, strings.Join(r.Header.Values("Idempotency-Key"), ","), ""})
			f.mu.Unlock()
			return
		}
		f.mu.Lock()
		f.requests = append(f.requests, keyRequest{r.Method, r.URL.Path, strings.Join(r.Header.Values("Idempotency-Key"), ","), string(body)})
		action := ""
		if len(f.script) > 0 {
			action, f.script = f.script[0], f.script[1:]
		}
		if f.kept && (r.Method == "POST" || r.Method == "PATCH") && r.Header.Get("Idempotency-Key") != "" {
			w.Header().Set("Idempotency-Kept", "1")
		}
		f.mu.Unlock()
		if action == "drop" {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case action == "big":
			// An answer body over the limit of the client.
			w.WriteHeader(201)
			w.Write(bytes.Repeat([]byte(" "), 4<<20+1))
			return
		case action == "302":
			w.Header().Set("Location", "/elsewhere")
			w.WriteHeader(302)
			return
		case action != "":
			w.WriteHeader(map[string]int{"400": 400, "409": 409, "500": 500, "503": 503}[action])
		case r.Method == "POST":
			w.WriteHeader(201)
		case r.Method == "DELETE":
			w.WriteHeader(204)
			return
		}
		name := "first"
		if _, rest, ok := strings.Cut(string(body), `"name":"`); ok {
			name, _, _ = strings.Cut(rest, `"`)
		}
		id := "one"
		if r.Method != "POST" {
			id = r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		}
		w.Write([]byte(`{"id":"` + id + `","name":"` + name + `"}`))
	}))
	t.Cleanup(server.Close)
	ca, token := filepath.Join(f.directory, "ca.pem"), filepath.Join(f.directory, "token")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(token, []byte("test-key-token"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Run(context.Background(), app, []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, io.Discard); err != nil {
		t.Fatal(err)
	}
	return f
}

// keyedDocument is an OpenAPI document whose create and patch of records carry the Idempotency-Key header parameter,
// the patch through a parameter of its path item, and whose patch of widgets does not.
const keyedDocument = `{"openapi":"3.0.3","paths":{
 "/records":{"get":{},"post":{"parameters":[{"name":"Idempotency-Key","in":"header"}]}},
 "/records/{recordId}":{"parameters":[{"name":"idempotency-key","in":"header"}],"get":{},"patch":{},"delete":{}},
 "/widgets":{"post":{"parameters":[{"name":"Idempotency-Key","in":"header"}]}},
 "/widgets/{id}":{"patch":{"parameters":[{"name":"Idempotency-Key","in":"query"}]}}}}`

// structuredKey is the form of the key that the CLI makes: a structured string that holds a random UUID.
var structuredKey = regexp.MustCompile(`^"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"$`)

func TestWriteIdempotencyKeys(t *testing.T) {
	t.Run("ST-SUP-RC04-OC31-T01 The runtime CLI sends a new key with each write and sends an uncertain write again one time with the same key", func(t *testing.T) {
		// The wait before a second request is 1 s; the test makes it short.
		previous := writeRetryWait
		writeRetryWait = time.Millisecond
		defer func() { writeRetryWait = previous }()
		app := applyDefinition()
		app.Commands = append(app.Commands, Command{Name: []string{"patch", "record"}, Method: "PATCH", Path: "/records/{id}", ID: true, Fields: []Field{{Flag: "name", Key: "name", Type: "string"}}, Success: []int{200}})
		f := keySetup(t, app)
		run := func(app Application, args ...string) error {
			t.Helper()
			var output bytes.Buffer
			return Run(context.Background(), app, args, &output)
		}
		// check runs one command under a script and expects its requests: their methods, and whether a key is on
		// each and the same on all of them.
		keys := map[string]bool{}
		check := func(name string, app Application, script []string, wantErr bool, methods string, keyed bool, args ...string) {
			t.Helper()
			f.next(script...)
			err := run(app, args...)
			if (err != nil) != wantErr {
				t.Errorf("%s: the command gave the error %v, want an error %t", name, err, wantErr)
			}
			got := f.got()
			var gotMethods []string
			for _, r := range got {
				gotMethods = append(gotMethods, r.method)
			}
			if strings.Join(gotMethods, " ") != methods {
				t.Errorf("%s: the server got %q, want %q", name, strings.Join(gotMethods, " "), methods)
				return
			}
			for i, r := range got {
				switch {
				case !keyed && r.key != "":
					t.Errorf("%s: a %s request carried the Idempotency-Key %s", name, r.method, r.key)
				case keyed && !structuredKey.MatchString(r.key):
					t.Errorf("%s: a %s request carried the Idempotency-Key %q, want one structured string of a random UUID", name, r.method, r.key)
				case i > 0 && (r.key != got[0].key || r.body != got[0].body || r.path != got[0].path):
					t.Errorf("%s: the second request differs from the first: %+v and %+v", name, got[0], r)
				}
			}
			if keyed && len(got) > 0 {
				if keys[got[0].key] {
					t.Errorf("%s: the key %s was sent for an earlier write too", name, got[0].key)
				}
				keys[got[0].key] = true
			}
		}
		// A service that does not keep the key: each write gets a new key, and nothing is sent again.
		check("create", app, nil, false, "POST", true, "create", "record", "--name", "first")
		check("create again", app, nil, false, "POST", true, "create", "record", "--name", "first")
		check("create with 500", app, []string{"500"}, true, "POST", true, "create", "record", "--name", "first")
		check("create with no answer", app, []string{"drop"}, true, "POST", true, "create", "record", "--name", "first")
		check("patch with 503", app, []string{"503"}, true, "PATCH", true, "patch", "record", "one", "--name", "first")
		// The key is kept per command and per apply resource, as the OpenAPI document of the service states it.
		keeps, err := IdempotentWritesFrom(app, []byte(keyedDocument))
		if err != nil {
			t.Fatal(err)
		}
		var keyedNames []string
		for _, c := range keeps.Commands {
			if c.IdempotentWrites {
				keyedNames = append(keyedNames, strings.Join(c.Name, " "))
			}
		}
		for _, r := range keeps.Resources {
			if r.IdempotentWrites {
				keyedNames = append(keyedNames, r.Kind)
			}
		}
		if strings.Join(keyedNames, ",") != "create record,patch record,Record" {
			t.Errorf("IdempotentWritesFrom states the key kept for %v, want the create and the patch of a record and the resource Record", keyedNames)
		}
		if _, err := IdempotentWritesFrom(app, []byte(`{"paths":`)); err == nil {
			t.Error("IdempotentWritesFrom read an invalid document")
		}
		wrong := keeps
		wrong.Commands = append([]Command(nil), keeps.Commands...)
		wrong.Commands[1].IdempotentWrites = true
		if err := run(wrong, "get", "record", "one"); err == nil || !strings.Contains(err.Error(), "idempotent write") {
			t.Errorf("a GET command with IdempotentWrites gave %v, want the definition refused", err)
		}
		// A service that keeps the key, and says so on each answer: an uncertain write is sent again one time with the
		// same key and body.
		f.keep(true)
		check("create with 500 and the header, without IdempotentWrites", app, []string{"500"}, true, "POST", true, "create", "record", "--name", "first")
		check("kept create with no answer", keeps, []string{"drop"}, false, "POST POST", true, "create", "record", "--name", "first")
		check("kept create with 500 two times", keeps, []string{"500", "500"}, true, "POST POST", true, "create", "record", "--name", "first")
		check("kept create with no answer two times", keeps, []string{"drop", "drop"}, true, "POST POST", true, "create", "record", "--name", "first")
		check("kept patch with 503", keeps, []string{"503"}, false, "PATCH PATCH", true, "patch", "record", "one", "--name", "first")
		// A second request that gets 409, as when the first one is still in its transaction, leaves the outcome
		// unknown: the first write can still commit.
		f.next("500", "409")
		if err := run(keeps, "create", "record", "--name", "first"); err == nil || !strings.Contains(err.Error(), "outcome is unknown") || len(f.got()) != 2 {
			t.Errorf("a create whose second request got 409 gave %v after %d requests, want the error that the outcome is unknown after 2", err, len(f.got()))
		}
		// A refused write, a read and a delete are never sent again, and a read and a delete carry no key.
		check("kept create with 400", keeps, []string{"400"}, true, "POST", true, "create", "record", "--name", "first")
		check("kept read with 500", keeps, []string{"500"}, true, "GET", false, "get", "record", "one")
		check("kept read with no answer", keeps, []string{"drop"}, true, "GET", false, "get", "record", "one")
		check("kept delete with 500", keeps, []string{"500"}, true, "DELETE", false, "delete", "record", "one", "--yes")
		// Only a transport failure, an expired request and a 5xx answer leave a write uncertain: a redirect and an
		// answer body over the limit are not sent again (security review of PR 447, I-2).
		check("kept create with a redirect", keeps, []string{"302"}, true, "POST", true, "create", "record", "--name", "first")
		check("kept create with a body over the limit", keeps, []string{"big"}, true, "POST", true, "create", "record", "--name", "first")
		// The apply command: a lookup is a GET with no key; each create and patch has a key of its own.
		input := applyFile(t, filepath.Join(f.directory, "input.yaml"), manifest("Record", "first", "{}")+"---\n"+manifest("Record", "second", "{}"))
		f.next("drop")
		results, output, err := runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		var writes []keyRequest
		for _, r := range f.got() {
			if r.method == "GET" && r.key != "" {
				t.Errorf("the apply lookup carried the Idempotency-Key %s", r.key)
			}
			if r.method != "GET" {
				writes = append(writes, r)
			}
		}
		if err != nil || len(results) != 2 || results[0].Status != "created" || results[1].Status != "created" {
			t.Errorf("the apply with one dropped write gave %s %v, want two created", output, err)
		}
		if len(writes) != 3 || writes[0].key != writes[1].key || writes[2].key == writes[0].key || !structuredKey.MatchString(writes[2].key) {
			t.Errorf("the apply writes were %+v, want the first create two times with one key and the second with a new key", writes)
		}
		f.next("drop", "409")
		results, _, err = runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		if err == nil || len(results) != 2 || results[0].Status != "unknown" || results[1].Status != "not_attempted" {
			t.Errorf("the apply with a write whose second request got 409 gave %v %v, want unknown and not_attempted", results, err)
		}
		f.next("503", "503")
		results, _, err = runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		if err == nil || len(results) != 2 || results[0].Status != "unknown" || results[1].Status != "not_attempted" {
			t.Errorf("the apply with a write that is uncertain two times gave %v %v, want unknown and not_attempted", results, err)
		}
		if got := f.got(); len(got) < 2 || got[len(got)-1].method != "POST" || got[len(got)-2].method != "POST" || got[len(got)-1].key != got[len(got)-2].key {
			t.Errorf("the apply with a write that is uncertain two times sent %+v, want one create two times with one key", got)
		}
		// A resource whose patch does not carry the key in the document is not kept: its create is sent one time.
		widgets := applyFile(t, filepath.Join(f.directory, "widgets.yaml"), manifest("Widget", "first", "{}"))
		f.next("drop")
		results, _, err = runApplyTest(t, keeps, "apply", "-f", widgets, "-o", "json")
		var widgetWrites int
		for _, r := range f.got() {
			if r.method == "POST" {
				widgetWrites++
			}
		}
		if err == nil || len(results) != 1 || results[0].Status != "unknown" || widgetWrites != 1 {
			t.Errorf("the apply of a widget with no answer gave %v %v after %d creates, want unknown after one", results, err, widgetWrites)
		}
	})
}

func TestSecretBodyFields(t *testing.T) {
	t.Run("ST-SUP-RC04-OC32-T03 A secret member has no flag, and --body FILE gives it", func(t *testing.T) {
		app := applyDefinition()
		app.Commands = append(app.Commands, Command{Name: []string{"issue", "key"}, Method: "POST", Path: "/keys", Fields: []Field{{Flag: "label", Key: "label", Type: "string"}},
			BodyFields: []Field{{Key: "pin", Type: "string", Required: true}}, Success: []int{201}})
		f := keySetup(t, app)
		run := func(args ...string) error {
			t.Helper()
			var output bytes.Buffer
			return Run(context.Background(), app, args, &output)
		}
		body := filepath.Join(f.directory, "body.json")
		if err := os.WriteFile(body, []byte(`{"label":"a","pin":"482913"}`), 0600); err != nil {
			t.Fatal(err)
		}
		f.next()
		if err := run("issue", "key", "--body", body); err != nil {
			t.Fatalf("the secret member in --body FILE gave %v", err)
		}
		if got := f.got(); len(got) != 1 || !strings.Contains(got[0].body, `"pin":"482913"`) || !strings.Contains(got[0].body, `"label":"a"`) {
			t.Errorf("the server got %+v, want one request with the pin of the body file and the label", got)
		}
		f.next()
		for _, args := range [][]string{{"issue", "key", "--pin", "482913"}, {"issue", "key", "--label", "a"}} {
			if err := run(args...); err == nil {
				t.Errorf("%q was accepted: a secret member has no flag and is required", args)
			}
		}
		if got := f.got(); len(got) != 0 {
			t.Errorf("a refused command reached the server: %+v", got)
		}
		bad := app
		bad.Commands = append([]Command(nil), app.Commands...)
		bad.Commands[len(bad.Commands)-1].BodyFields = []Field{{Flag: "pin", Key: "pin", Type: "string"}}
		if err := run2(bad, "issue", "key", "--body", body); err == nil || !strings.Contains(err.Error(), "invalid CLI body field") {
			t.Errorf("a body field with a flag gave %v, want the refusal of the definition", err)
		}
	})
}

func run2(app Application, args ...string) error {
	var output bytes.Buffer
	return Run(context.Background(), app, args, &output)
}

func TestPrivateSecretBodyFile(t *testing.T) {
	t.Run("ST-SUP-RC04-OC32-T04 A body file that holds a secret field and permits access by other users is refused", func(t *testing.T) {
		app := applyDefinition()
		app.Commands = append(app.Commands,
			Command{Name: []string{"issue", "key"}, Method: "POST", Path: "/keys", Fields: []Field{{Flag: "label", Key: "label", Type: "string"}},
				BodyFields: []Field{{Key: "pin", Type: "string"}}, Success: []int{201}},
			Command{Name: []string{"label", "key"}, Method: "POST", Path: "/labels", Fields: []Field{{Flag: "label", Key: "label", Type: "string"}}, Success: []int{201}})
		f := keySetup(t, app)
		write := func(name, data string, mode os.FileMode) string {
			t.Helper()
			path := filepath.Join(f.directory, name)
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			return path
		}
		for _, mode := range []os.FileMode{0640, 0604, 0660} {
			f.next()
			body := write("secret.json", `{"label":"a","pin":"482913"}`, mode)
			if err := run2(app, "issue", "key", "--body", body); err == nil || !strings.Contains(err.Error(), "must not permit access by other users") {
				t.Errorf("a body file of mode %o that holds the pin gave %v, want the refusal", mode, err)
			}
			if got := f.got(); len(got) != 0 {
				t.Errorf("a refused body file of mode %o reached the server: %+v", mode, got)
			}
			os.Remove(body)
		}
		f.next()
		if err := run2(app, "issue", "key", "--body", write("private.json", `{"label":"a","pin":"482913"}`, 0600)); err != nil {
			t.Errorf("a private body file that holds the pin gave %v", err)
		}
		if err := run2(app, "issue", "key", "--body", write("plain.json", `{"label":"a"}`, 0644)); err != nil {
			t.Errorf("a shared body file with no secret field gave %v", err)
		}
		if err := run2(app, "label", "key", "--body", write("label.json", `{"label":"a"}`, 0644)); err != nil {
			t.Errorf("a shared body file of a command with no secret field gave %v", err)
		}
		if got := f.got(); len(got) != 3 {
			t.Errorf("the server got %d requests, want 3", len(got))
		}
		// A command that is not Sensitive still writes its answer to stdout on an explicit selection.
		var output bytes.Buffer
		if err := Run(context.Background(), app, []string{"label", "key", "--label", "b", "--output-file", "-"}, &output); err != nil || !strings.Contains(output.String(), `"id"`) {
			t.Errorf("explicit stdout of a command that is not Sensitive gave %v and %q", err, output.String())
		}
	})
}

func TestWriteKeptHeader(t *testing.T) {
	t.Run("ST-SUP-RC04-OC34-T01 The runtime CLI sends a write again after a 5xx answer only with Idempotency-Kept, and warns when a 2xx answer has none", func(t *testing.T) {
		previous, previousWarnings := writeRetryWait, warnings
		writeRetryWait = time.Millisecond
		var warned bytes.Buffer
		warnings = &warned
		defer func() { writeRetryWait, warnings = previous, previousWarnings }()
		app := applyDefinition()
		app.Commands = append(app.Commands, Command{Name: []string{"patch", "record"}, Method: "PATCH", Path: "/records/{id}", ID: true, Fields: []Field{{Flag: "name", Key: "name", Type: "string"}}, Success: []int{200}})
		f := keySetup(t, app)
		keeps, err := IdempotentWritesFrom(app, []byte(keyedDocument))
		if err != nil {
			t.Fatal(err)
		}
		// run runs one command under a script, and gives its error, its output, the methods that the server got and
		// whether each request of the write had one key, and the warning.
		run := func(app Application, kept bool, script []string, args ...string) (error, string, string, string) {
			t.Helper()
			f.keep(kept)
			f.next(script...)
			warned.Reset()
			var output bytes.Buffer
			err := Run(context.Background(), app, args, &output)
			var methods []string
			for _, r := range f.got() {
				methods = append(methods, r.method)
				if r.key != f.got()[0].key {
					t.Errorf("%q: the requests carried the keys %q and %q, want one key", args, f.got()[0].key, r.key)
				}
			}
			return err, output.String(), strings.Join(methods, " "), warned.String()
		}
		create := []string{"create", "record", "--name", "first"}
		patch := []string{"patch", "record", "one", "--name", "first"}
		// A 5xx answer with the header is sent again one time; the second answer decides.
		if err, _, methods, warning := run(keeps, true, []string{"500"}, create...); err != nil || methods != "POST POST" || warning != "" {
			t.Errorf("a kept create answered 500 with the header gave %v after %q and the warning %q, want a success after two creates and no warning", err, methods, warning)
		}
		if err, _, methods, _ := run(keeps, true, []string{"503"}, patch...); err != nil || methods != "PATCH PATCH" {
			t.Errorf("a kept patch answered 503 with the header gave %v after %q, want a success after two patches", err, methods)
		}
		// A 5xx answer with no header, such as of a proxy or of a service of another release, is not sent again, and
		// the error says that the write can have been done.
		for _, code := range []string{"500", "503"} {
			for name, args := range map[string][]string{"create": create, "patch": patch} {
				err, _, methods, _ := run(keeps, false, []string{code}, args...)
				if err == nil || !strings.Contains(err.Error(), "not sent again") || !strings.Contains(err.Error(), "can have been done") || strings.Contains(methods, " ") {
					t.Errorf("a kept %s answered %s with no header gave %v after %q, want one request and the error that the write was not sent again and can have been done", name, code, err, methods)
				}
			}
		}
		// Without IdempotentWrites, a 5xx answer with the header is not sent again (ST-SUP-RC04-OC31).
		if err, _, methods, _ := run(app, true, []string{"500"}, create...); err == nil || !strings.Contains(err.Error(), "not sent again") || methods != "POST" {
			t.Errorf("a create without IdempotentWrites answered 500 with the header gave %v after %q, want one create and the error", err, methods)
		}
		// A transport failure gives no answer: the CLI follows its definition and sends the write again.
		if err, _, methods, _ := run(keeps, false, []string{"drop"}, create...); err != nil || methods != "POST POST" {
			t.Errorf("a kept create with no answer from a service with no header gave %v after %q, want a success after two creates", err, methods)
		}
		// A 2xx answer with no header, when the definition states that the service keeps the key, gives a warning on
		// standard error and keeps the answer and the success.
		err, output, methods, warning := run(keeps, false, nil, create...)
		if err != nil || methods != "POST" || !strings.Contains(output, `"id": "one"`) || !strings.HasPrefix(warning, "warning: ") || !strings.Contains(warning, "different releases") {
			t.Errorf("a kept create answered 201 with no header gave %v after %q, the output %q and the warning %q, want a success, the answer and a warning", err, methods, output, warning)
		}
		if strings.Contains(output, "warning") {
			t.Errorf("the warning went to the output: %q", output)
		}
		if _, _, _, warning := run(keeps, true, nil, create...); warning != "" {
			t.Errorf("a kept create answered 201 with the header gave the warning %q, want none", warning)
		}
		if _, _, _, warning := run(app, false, nil, create...); warning != "" {
			t.Errorf("a create without IdempotentWrites answered 201 with no header gave the warning %q, want none", warning)
		}
		// The apply command follows the same rules: a 503 with no header is one create and the status unknown; with
		// the header, two creates with one key; a created resource with no header warns.
		input := applyFile(t, filepath.Join(f.directory, "kept.yaml"), manifest("Record", "first", "{}"))
		creates := func() (n int) {
			for _, r := range f.got() {
				if r.method == "POST" {
					n++
				}
			}
			return n
		}
		f.keep(false)
		f.next("503")
		warned.Reset()
		results, _, err := runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		if err == nil || len(results) != 1 || results[0].Status != "unknown" || creates() != 1 {
			t.Errorf("an apply answered 503 with no header gave %v %v after %d creates, want unknown after one", results, err, creates())
		}
		f.keep(true)
		f.next("503")
		results, _, err = runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		if err != nil || len(results) != 1 || results[0].Status != "created" || creates() != 2 {
			t.Errorf("an apply answered 503 with the header gave %v %v after %d creates, want created after two", results, err, creates())
		}
		f.keep(false)
		f.next()
		warned.Reset()
		results, _, err = runApplyTest(t, keeps, "apply", "-f", input, "-o", "json")
		if err != nil || len(results) != 1 || results[0].Status != "created" || !strings.Contains(warned.String(), "different releases") {
			t.Errorf("an apply answered 201 with no header gave %v %v and the warning %q, want created and a warning", results, err, warned.String())
		}
	})
}

// asOtherUser makes the CLI see each file as the file of another user until the test ends.
func asOtherUser(t *testing.T) {
	t.Helper()
	previous := effectiveUser
	effectiveUser = func() int { return os.Geteuid() + 1 }
	t.Cleanup(func() { effectiveUser = previous })
}

func TestOwnedPrivateFiles(t *testing.T) {
	t.Run("ST-SUP-RC04-OC32-T05 A body file that holds a secret field and that another user owns is refused, also with the mode 0600", func(t *testing.T) {
		app := applyDefinition()
		app.Commands = append(app.Commands, Command{Name: []string{"issue", "key"}, Method: "POST", Path: "/keys", Fields: []Field{{Flag: "label", Key: "label", Type: "string"}},
			BodyFields: []Field{{Key: "pin", Type: "string"}}, Success: []int{201}})
		f := keySetup(t, app)
		secret := filepath.Join(f.directory, "secret.json")
		if err := os.WriteFile(secret, []byte(`{"label":"a","pin":"482913"}`), 0600); err != nil {
			t.Fatal(err)
		}
		f.next()
		if err := run2(app, "issue", "key", "--body", secret); err != nil {
			t.Fatalf("a private body file of the user that holds the pin gave %v", err)
		}
		asOtherUser(t)
		data, private, err := readBody(context.Background(), secret)
		if err != nil || private || len(data) == 0 {
			t.Errorf("readBody of a file of another user gave private %t and %v, want the file read and not private", private, err)
		}
		if err := run2(app, "issue", "key", "--body", secret); err == nil || !strings.Contains(err.Error(), "must be your own file") {
			t.Errorf("a body file of another user that holds the pin gave %v, want the refusal", err)
		}
		if got := f.got(); len(got) != 1 {
			t.Errorf("the server got %d requests, want only the first", len(got))
		}
	})

	t.Run("ST-SUP-RC04-OC09-T02 A token file and a configuration file that another user owns are refused, also with the mode 0600", func(t *testing.T) {
		app := applyDefinition()
		f := keySetup(t, app)
		token, config := filepath.Join(f.directory, "token"), filepath.Join(f.directory, "config.json")
		if _, err := readToken(token); err != nil {
			t.Fatalf("the token file of the user gave %v", err)
		}
		file, err := os.Open(config)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := readRegular(file, 65536, true); err != nil {
			t.Fatalf("the configuration file of the user gave %v", err)
		}
		file.Close()
		asOtherUser(t)
		if _, err := readToken(token); err == nil || !strings.Contains(err.Error(), "invalid token file") {
			t.Errorf("a token file of another user gave %v, want the refusal", err)
		}
		file, err = os.Open(config)
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		if _, err := readRegular(file, 65536, true); err == nil {
			t.Error("a configuration file of another user was read")
		}
		f.next()
		if err := run2(app, "get", "record", "one"); err == nil {
			t.Error("a command with a token file and a configuration file of another user ran")
		}
		if got := f.got(); len(got) != 0 {
			t.Errorf("a refused command reached the server: %+v", got)
		}
	})
}

func TestStandardInputBody(t *testing.T) {
	t.Run("ST-SUP-RC04-OC32-T08 --body - reads a secret member from standard input, and refuses a shared file that is redirected to it", func(t *testing.T) {
		app := applyDefinition()
		app.Commands = append(app.Commands, Command{Name: []string{"accept", "invitation"}, Method: "POST", Path: "/invitations/accept",
			BodyFields: []Field{{Key: "secret", Type: "string", Required: true}}, Success: []int{201}})
		f := keySetup(t, app)
		stdin := os.Stdin
		t.Cleanup(func() { os.Stdin = stdin })
		piped := func(text string) error {
			read, write, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer read.Close()
			go func() { _, _ = write.WriteString(text); _ = write.Close() }()
			os.Stdin = read
			return run2(app, "accept", "invitation", "--body", "-")
		}
		if err := piped(`{"secret":"stgi_x"}`); err != nil {
			t.Fatalf("a secret on standard input gave %v", err)
		}
		if got := f.got(); len(got) != 1 || !strings.Contains(got[0].body, "stgi_x") {
			t.Fatalf("the server got %+v, want the secret in the body", got)
		}
		f.next()
		for name, text := range map[string]string{"nothing": "", "no JSON": "stgi_x", "a body over the limit": `{"secret":"` + strings.Repeat("a", maxBodyFile) + `"}`} {
			if err := piped(text); err == nil || strings.Contains(err.Error(), "stgi_x") {
				t.Errorf("%s on standard input gave %v, want a refusal that does not hold it", name, err)
			}
		}
		for mode, taken := range map[os.FileMode]bool{0600: true, 0644: false} {
			path := filepath.Join(f.directory, "redirected.json")
			if err := os.WriteFile(path, []byte(`{"secret":"stgi_x"}`), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, mode); err != nil {
				t.Fatal(err)
			}
			file, err := os.Open(path)
			if err != nil {
				t.Fatal(err)
			}
			os.Stdin = file
			if err := run2(app, "accept", "invitation", "--body", "-"); (err == nil) != taken {
				t.Errorf("a file of mode %o as standard input gave %v", mode, err)
			}
			_ = file.Close()
		}
		if got := f.got(); len(got) != 1 {
			t.Errorf("the server got %d more requests, want the one of the private file", len(got))
		}
		if err := run2(app, "accept", "invitation", "--secret", "stgi_x"); err == nil {
			t.Error("the secret was taken from a flag")
		}
	})
}
