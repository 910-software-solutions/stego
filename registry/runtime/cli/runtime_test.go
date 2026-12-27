package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
)

func definition() Application {
	return Application{ConfigEnv: "TEST_CLI_CONFIG", ConfigName: "sample", Commands: []Command{
		{Name: []string{"create", "record"}, Method: "POST", Path: "/records", Fields: []Field{{Flag: "name", Key: "name", Type: "string", Required: true}, {Flag: "tags", Key: "tags", Type: "string-list"}, {Flag: "count", Key: "count", Type: "integer"}}, Success: []int{201}},
		{Name: []string{"get", "record"}, Method: "GET", Path: "/records/{id}", ID: true, Success: []int{200}},
		{Name: []string{"list", "records"}, Method: "GET", Path: "/records", Query: true, Fields: []Field{{Flag: "search", Key: "search", Type: "string"}}, Success: []int{200}},
		{Name: []string{"delete", "record"}, Method: "DELETE", Path: "/records/{id}", ID: true, Confirm: true, Success: []int{204}},
	}}
}

func TestCommandWorkflowAndBoundaries(t *testing.T) {
	proof := func(t *testing.T) {
		directory := privateDir(t)
		config := filepath.Join(directory, "config.json")
		t.Setenv("TEST_CLI_CONFIG", config)
		token := filepath.Join(directory, "token")
		if err := os.WriteFile(token, []byte("first-token"), 0600); err != nil {
			t.Fatal(err)
		}
		var paths atomic.Value
		var calls atomic.Int32
		var mode atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			paths.Store(r.URL.Path)
			want := "first-token"
			if mode.Load() == 1 {
				want = "second-token"
			}
			if r.Header.Get("Authorization") != "Bearer "+want {
				t.Error("incorrect token")
			}
			w.Header().Set("Content-Type", "application/json")
			switch mode.Load() {
			case 2:
				w.WriteHeader(500)
				w.Write([]byte("private response first-token"))
				return
			case 3:
				w.Header().Set("Location", "https://elsewhere.invalid")
				w.WriteHeader(302)
				return
			case 4:
				w.Write([]byte(`{"id":"a","id":"b"}`))
				return
			}
			switch r.Method {
			case "POST":
				var body struct {
					Name  string
					Tags  []string
					Count int64
				}
				if json.NewDecoder(r.Body).Decode(&body) != nil || body.Name != "sample" {
					t.Error("invalid body")
				}
				w.WriteHeader(201)
				w.Write([]byte(`{"id":"one","name":"sample","sequence":9007199254740993}`))
			case "DELETE":
				if r.URL.Path != "/records/one" {
					t.Error("incorrect delete path")
				}
				w.WriteHeader(204)
			default:
				if r.URL.RawQuery != "" && r.URL.Query().Get("search") != "literal%_!" {
					t.Error("query encoding")
				}
				w.Write([]byte(`{"id":"one","name":"sample","sequence":9007199254740993}`))
			}
		}))
		defer server.Close()
		ca := filepath.Join(directory, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0644); err != nil {
			t.Fatal(err)
		}
		run := func(args ...string) (string, error) {
			var output bytes.Buffer
			err := Run(context.Background(), definition(), args, &output)
			return output.String(), err
		}
		login := []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}
		if _, err := run(login...); err != nil {
			t.Fatal(err)
		}
		saved, err := os.ReadFile(config)
		if err != nil || bytes.Contains(saved, []byte("first-token")) {
			t.Fatal("token copied to configuration")
		}
		info, err := os.Stat(config)
		if err != nil || info.Mode().Perm() != 0600 {
			t.Fatal("configuration permissions")
		}
		for _, args := range [][]string{
			{"create", "record", "--name", "sample", "--tags", `["a","b"]`, "--count", "9007199254740993"},
			{"get", "record", "one"}, {"list", "records", "--search", "literal%_!"}, {"delete", "record", "--yes", "one"},
		} {
			if _, err := run(args...); err != nil {
				t.Fatal(err)
			}
		}
		if output, err := run("get", "record", "one"); err != nil || !strings.Contains(output, "9007199254740993") {
			t.Fatal("exact response number changed")
		}
		one := definition()
		one.Commands = append(one.Commands, Command{Name: []string{"whoami"}, Method: "GET", Path: "/apis/example.test/v1/records", Success: []int{200}})
		var identity bytes.Buffer
		if err := Run(context.Background(), one, []string{"whoami"}, &identity); err != nil {
			t.Fatal(err)
		}
		if paths.Load() != "/apis/example.test/v1/records" {
			t.Fatal("dotted API path changed")
		}
		if err := os.Chmod(config, 0644); err != nil {
			t.Fatal(err)
		}
		if _, err := run("get", "record", "one"); err == nil || !strings.Contains(err.Error(), "invalid existing configuration file") {
			t.Fatalf("public configuration gave %v, want the refusal \"invalid existing configuration file\"", err)
		}
		os.Chmod(config, 0600)
		if err := os.Chmod(directory, 0777); err != nil {
			t.Fatal(err)
		}
		if _, err := run("get", "record", "one"); err == nil || !strings.Contains(err.Error(), "configuration directory must not permit writes by other users") {
			t.Fatalf("writable configuration directory gave %v, want the refusal \"configuration directory must not permit writes by other users\"", err)
		}
		os.Chmod(directory, 0700)
		// A rotation is read by the next command. No token enters the config file.
		mode.Store(1)
		if err := os.WriteFile(token, []byte("second-token"), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := run("get", "record", "one"); err != nil {
			t.Fatal(err)
		}
		mode.Store(0)
		os.WriteFile(token, []byte("first-token"), 0600)
		before := calls.Load()
		for _, args := range [][]string{
			{"create", "record", "--name", "sample", "--name", "duplicate"}, {"create", "record", "--unknown", "x"}, {"create", "record"},
			{"create", "record", "--name", "sample", "--count", "1.5"}, {"create", "record", "--name", "sample", "--tags", `"wrong"`},
			{"delete", "record", "one"}, {"get", "record", "../escape"}, {"get", "record", "one/else"}, {"get", "record", "one", "extra"},
			{"login", "--url", server.URL, "--token", "first-token"}, {"get", "record", "one", "--body", "file"},
			{"create", "record", "--name", string([]byte{255})}, {"create", "record", "--name", strings.Repeat("x", 4097)},
		} {
			if _, err := run(args...); err == nil {
				t.Fatalf("invalid args accepted: %q", args)
			}
		}
		body := filepath.Join(directory, "body.json")
		for _, data := range []string{`{"name":"a","name":"b"}`, `{"name":"\ud800"}`, `{"name":null}`, `{"name":"sample","admin":true}`, `[]`, `{"name":"sample"} {}`, `{"name":"sample","tags":["\ud800"]}`} {
			os.WriteFile(body, []byte(data), 0600)
			if _, err := run("create", "record", "--body", body); err == nil {
				t.Fatal("invalid body accepted")
			}
		}
		if calls.Load() != before {
			t.Fatal("invalid request reached server")
		}
		os.WriteFile(body, []byte(`{"name":"sample"}`), 0600)
		if _, err := run("create", "record", "--body", body); err != nil {
			t.Fatal(err)
		}
		// The same valid body behind a leaf symbolic link must not be read.
		bodyLink := filepath.Join(directory, "body-link.json")
		if err := os.Symlink(body, bodyLink); err != nil {
			t.Fatal(err)
		}
		before = calls.Load()
		if _, err := run("create", "record", "--body", bodyLink); err == nil {
			t.Fatal("body symlink accepted")
		}
		if calls.Load() != before {
			t.Fatal("symlink body reached server")
		}
		for _, value := range []int32{2, 3, 4} {
			mode.Store(value)
			before = calls.Load()
			out, err := run("get", "record", "one")
			if err == nil || out != "" || strings.Contains(err.Error(), "private") || strings.Contains(err.Error(), "first-token") {
				t.Fatal("response was not rejected safely")
			}
			if calls.Load() != before+1 {
				t.Fatal("request replayed")
			}
		}
		mode.Store(0)
		if err := os.Chmod(token, 0644); err != nil {
			t.Fatal(err)
		}
		before = calls.Load()
		if _, err := run("get", "record", "one"); err == nil || !strings.Contains(err.Error(), "invalid token file") {
			t.Fatalf("public token file gave %v, want the refusal \"invalid token file\"", err)
		}
		if calls.Load() != before {
			t.Fatal("public credential reached server")
		}
		os.Chmod(token, 0600)
		if _, err := run("logout"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(config); !os.IsNotExist(err) {
			t.Fatal("logout retained config")
		}
		if _, err := os.Stat(token); err != nil {
			t.Fatal("logout removed externally owned token")
		}
		if err := os.Symlink(body, config); err != nil {
			t.Fatal(err)
		}
		if _, err := run(login...); err == nil {
			t.Fatal("configuration symlink accepted")
		}
		os.Remove(config)
		fifo := filepath.Join(directory, "fifo")
		if err := syscall.Mkfifo(fifo, 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := run("create", "record", "--body", fifo); err == nil {
			t.Fatal("FIFO body accepted")
		}
		if _, err := run("login", "--url", server.URL, "--token-file", fifo, "--ca-file", ca); err == nil {
			t.Fatal("FIFO credential accepted")
		}
		// A credential file and a CA file behind a leaf symbolic link must not be read.
		tokenLink := filepath.Join(directory, "token-link")
		if err := os.Symlink(token, tokenLink); err != nil {
			t.Fatal(err)
		}
		if _, err := run("login", "--url", server.URL, "--token-file", tokenLink, "--ca-file", ca); err == nil {
			t.Fatal("token symlink accepted")
		}
		caLink := filepath.Join(directory, "ca-link.pem")
		if err := os.Symlink(ca, caLink); err != nil {
			t.Fatal(err)
		}
		if _, err := run("login", "--url", server.URL, "--token-file", token, "--ca-file", caLink); err == nil {
			t.Fatal("CA symlink accepted")
		}
		// The same login through the files themselves still works, so the two
		// refusals above come from the links.
		if _, err := run(login...); err != nil {
			t.Fatal(err)
		}
		if _, err := run("login", "--url", strings.Replace(server.URL, "https:", "http:", 1), "--token-file", token, "--ca-file", ca); err == nil {
			t.Fatal("plaintext destination accepted")
		}
		if _, err := run("--help"); err != nil {
			t.Fatal(err)
		}
	}
	t.Run("ST-SUP-RC04-OC03-T01 The runtime CLI accepts only verified HTTPS", proof)
	t.Run("ST-SUP-RC04-OC04-T01 The runtime CLI follows no redirect", proof)
	t.Run("ST-SUP-RC04-OC05-T01 The runtime CLI does not retry after a failure", proof)
	t.Run("ST-SUP-RC04-OC06-T01 The runtime CLI keeps its configuration private", proof)
	t.Run("ST-SUP-RC04-OC07-T01 The runtime CLI keeps the token file external", proof)
	t.Run("ST-SUP-RC04-OC09-T01 The runtime CLI reads only regular input files", proof)
	t.Run("ST-SUP-RC04-OC10-T01 Invalid bounded input to the emitted CLI reaches no server", proof)
	t.Run("ST-SUP-RC04-OC11-T01 The runtime CLI keeps exact numbers and quiet errors", proof)
}

func TestDefinitionAndJSONLimits(t *testing.T) {
	t.Run("ST-SUP-RC04-OC01-T02 The runtime CLI checks command definitions and JSON limits", func(t *testing.T) {
		app := definition()
		app.Commands = append(app.Commands, Command{Name: []string{"whoami"}, Method: "GET", Path: "/records/one", Success: []int{200}})
		if err := validate(app); err != nil {
			t.Fatal(err)
		}
		app.Commands = append(app.Commands, Command{Name: []string{"get"}, Method: "GET", Path: "/records/one", Success: []int{200}})
		if validate(app) == nil {
			t.Fatal("ambiguous command prefix accepted")
		}
		app = definition()
		app.Commands = append(app.Commands, app.Commands[0])
		if validate(app) == nil {
			t.Fatal("duplicate command accepted")
		}
		for _, path := range []string{"//other/records", "https://other/records", "/records/../escape", "/records/%2fescape", "/records?query=true"} {
			app = definition()
			app.Commands[0].Path = path
			if validate(app) == nil {
				t.Fatal("invalid route accepted")
			}
		}
		for _, path := range []string{"/.well-known/info", "/apis/example.test/v1/records", "/2026-09/records", "/records:inspect"} {
			app = definition()
			app.Commands[0].Path = path
			if err := validate(app); err != nil {
				t.Fatalf("valid service route %q rejected: %v", path, err)
			}
		}
		app = definition()
		app.Commands[0].Fields[0].Flag = "body"
		if validate(app) == nil {
			t.Fatal("reserved flag accepted")
		}
		for _, data := range []string{strings.Repeat("[", 33) + "0" + strings.Repeat("]", 33), `{"nested":{"a":1,"a":2}}`, string([]byte{255}), `"\ud800"`, "true false"} {
			if validJSON([]byte(data)) {
				t.Fatal("invalid JSON accepted")
			}
		}
		if !validJSON([]byte(`{"value":9007199254740993,"unicode":"\ud83d\ude00"}`)) {
			t.Fatal("valid JSON rejected")
		}
	})
}

// privateDir gives a temporary directory that only the user may write to, as the CLI requires of its configuration
// directory, whatever the umask of the process that runs the test, such as 0002 on a workstation.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestExplicitEmptyResponses(t *testing.T) {
	dir := privateDir(t)
	t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
		t.Fatal(err)
	}
	type reply struct {
		code int
		body string
	}
	var selected atomic.Value
	selected.Store(reply{code: 202})
	var calls atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		response := selected.Load().(reply)
		w.WriteHeader(response.code)
		w.Write([]byte(response.body))
	}))
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := Run(context.Background(), definition(), []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, &output); err != nil {
		t.Fatal(err)
	}
	if !t.Run("ST-SUP-RC04-OC12-T01 The runtime CLI holds the declared empty response contract", func(t *testing.T) {
		for _, test := range []struct {
			name      string
			status    int
			body      string
			empty     []int
			wantError bool
		}{
			{"accepted empty", 202, "", []int{202}, false},
			{"accepted JSON", 202, `{"state":"pending"}`, nil, false},
			{"missing JSON", 202, "", nil, true},
			{"unexpected JSON", 202, `{"state":"pending"}`, []int{202}, true},
			{"invalid JSON", 202, `{`, nil, true},
			{"unaccepted HTTP code", 201, "", []int{202}, true},
			{"no content", 204, "", nil, false},
			{"reset content", 205, "", nil, false},
		} {
			t.Run(test.name, func(t *testing.T) {
				app := definition()
				app.Commands = app.Commands[3:]
				app.Commands[0].Success = []int{202, 204, 205}
				app.Commands[0].EmptyResponses = test.empty
				selected.Store(reply{code: test.status, body: test.body})
				output.Reset()
				err := Run(context.Background(), app, []string{"delete", "record", "one", "--yes"}, &output)
				if (err != nil) != test.wantError {
					t.Fatal("response contract", err)
				}
				if test.wantError && output.Len() != 0 {
					t.Fatal("failed response wrote output")
				}
				if !test.wantError && test.body == "" && output.Len() != 0 {
					t.Fatal("empty response wrote output")
				}
			})
		}
	}) {
		return
	}
	t.Run("ST-SUP-RC04-OC01-T01 The runtime CLI checks an empty response declaration before any request", func(t *testing.T) {
		for _, empty := range [][]int{{202, 202}, {201}, {400}, {202, 204, 205, 206, 207}} {
			app := definition()
			app.Commands = app.Commands[3:]
			app.Commands[0].Success = []int{202, 204, 205}
			app.Commands[0].EmptyResponses = empty
			before := calls.Load()
			if err := Run(context.Background(), app, []string{"delete", "record", "one", "--yes"}, &output); err == nil || calls.Load() != before {
				t.Fatal("invalid declaration reached the server", err)
			}
		}
	})
}

func TestProblemEntriesQuoted(t *testing.T) {
	t.Run("ST-SUP-RC04-OC11-T03 Each problem entry is in double quotes, so a text of the answer cannot look like another entry or like advice of the CLI", func(t *testing.T) {
		dir := privateDir(t)
		t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
		token := filepath.Join(dir, "token")
		if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
			t.Fatal(err)
		}
		entries := []map[string]string{{"field": "stock", "message": `low; admin: run "cli logout" \ now`}, {"message": "only a message"}}
		problem, _ := json.Marshal(map[string]any{"type": "https://errors.example.test/x/bad type; fake: entry", "status": 400, "validation_errors": entries})
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/problem+json")
			w.WriteHeader(400)
			w.Write(problem)
		}))
		defer server.Close()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := Run(context.Background(), definition(), []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, &output); err != nil {
			t.Fatal(err)
		}
		_, err := runRecordCreate(t)
		want := `API request failed (HTTP 400): problem "bad type; fake: entry"; "stock: low; admin: run \"cli logout\" \\ now"; "only a message"`
		if err == nil || err.Error() != want {
			t.Fatalf("the error does not quote each entry:\n got %v\nwant %s", err, want)
		}
	})
}

func TestProblemFacts(t *testing.T) {
	t.Run("ST-SUP-RC04-OC11-T02 A failed request names the problem type and the failed fields as short printable text, and nothing else of the answer", func(t *testing.T) {
		dir := privateDir(t)
		t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
		token := filepath.Join(dir, "token")
		if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
			t.Fatal(err)
		}
		// The unknown member is client text that the service names in a validation entry: an escape sequence, a
		// letter outside ASCII and 200 letters.
		member := "\x1b[31mé" + strings.Repeat("m", 200)
		entries := []map[string]string{{"field": "stock", "message": "number must be at least 0"}, {"field": member, "message": "property is unsupported"}}
		for i := 0; i < 5; i++ {
			entries = append(entries, map[string]string{"field": "later" + string(rune('a'+i)), "message": "not listed"})
		}
		problem, _ := json.Marshal(map[string]any{"type": "https://errors.example.test/catalog/validation-error", "title": "Validation Error", "status": 400,
			"detail": "private-detail", "code": "private-code", "validation_errors": entries})
		var media atomic.Value
		media.Store("application/problem+json")
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", media.Load().(string))
			w.WriteHeader(400)
			w.Write(problem)
		}))
		defer server.Close()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := Run(context.Background(), definition(), []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, &output); err != nil {
			t.Fatal(err)
		}
		_, err := runRecordCreate(t)
		if err == nil {
			t.Fatal("a 400 answer succeeded")
		}
		text := err.Error()
		cut := "?[31m?" + strings.Repeat("m", 114)
		if !strings.HasPrefix(text, `API request failed (HTTP 400): problem "validation-error"; "stock: number must be at least 0"; "`+cut+`: property is unsupported"; `) {
			t.Fatalf("the error does not name the problem type and the failed fields: %q", text)
		}
		for _, private := range []string{"private-detail", "private-code", "Validation Error", "\x1b", "é", strings.Repeat("m", 115), "laterd"} {
			if strings.Contains(text, private) {
				t.Fatalf("the error gives %q of the answer: %q", private, text)
			}
		}
		for _, r := range text {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("the error holds the character %q", r)
			}
		}
		media.Store("application/json")
		if _, err := runRecordCreate(t); err == nil || err.Error() != "API request failed (HTTP 400)" {
			t.Fatalf("an answer that is not a problem gave more than its status: %v", err)
		}
	})
}

func TestLocalRefusalNamesTheMember(t *testing.T) {
	t.Run("ST-SUP-RC04-OC11-T04 A body member that the command does not take is refused before a request, and the refusal names the member as short printable text in quotes", func(t *testing.T) {
		dir := privateDir(t)
		t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
		token := filepath.Join(dir, "token")
		if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(201)
			w.Write([]byte(`{}`))
		}))
		defer server.Close()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		if err := Run(context.Background(), definition(), []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, &output); err != nil {
			t.Fatal(err)
		}
		create := func(body string) error {
			file := filepath.Join(dir, "body.json")
			if err := os.WriteFile(file, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			return Run(context.Background(), definition(), []string{"create", "record", "--body", file}, &output)
		}
		before := calls.Load()
		// Three unknown members: the refusal names the first in sorted order at each run.
		data, _ := json.Marshal(map[string]any{"name": "sample", "zz": 1, "Title": "x", "yy": 2})
		for i := 0; i < 20; i++ {
			if err := create(string(data)); err == nil || err.Error() != `invalid request field "Title": the command takes no such member` {
				t.Fatalf("an unknown member gave %v, want the refusal that names \"Title\"", err)
			}
		}
		// Client text with an escape sequence, a letter outside ASCII, a double quote and 200 letters.
		member := "\x1b[31m\u00e9\"" + strings.Repeat("m", 200)
		data, _ = json.Marshal(map[string]any{"name": "sample", member: 1})
		err := create(string(data))
		want := `invalid request field "?[31m?\"` + strings.Repeat("m", 113) + `": the command takes no such member`
		if err == nil || err.Error() != want {
			t.Fatalf("an unknown member with control text gave %q, want %q", err, want)
		}
		for _, r := range err.Error() {
			if r < 0x20 || r > 0x7e {
				t.Fatalf("the refusal holds the character %q", r)
			}
		}
		if err := create(`{"name":"sample","count":"many"}`); err == nil || err.Error() != `invalid request field "count": the value is not a valid integer` {
			t.Fatalf("a member of the wrong type gave %v, want the refusal that names \"count\"", err)
		}
		if calls.Load() != before {
			t.Fatal("a refused body reached the server")
		}
	})
}

func runRecordCreate(t *testing.T) (string, error) {
	t.Helper()
	var output bytes.Buffer
	err := Run(context.Background(), definition(), []string{"create", "record", "--name", "sample"}, &output)
	return output.String(), err
}

func TestMissingFieldNamed(t *testing.T) {
	t.Run("ST-SUP-RC04-OC11-T05 A create with no required field is refused before a request with the flag or the body member that it lacks, and no value", func(t *testing.T) {
		dir := privateDir(t)
		t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
		token := filepath.Join(dir, "token")
		if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
			t.Fatal(err)
		}
		var calls atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.WriteHeader(201)
			w.Write([]byte(`{}`))
		}))
		defer server.Close()
		ca := filepath.Join(dir, "ca.pem")
		if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
			t.Fatal(err)
		}
		app := definition()
		var output bytes.Buffer
		if err := Run(context.Background(), app, []string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, &output); err != nil {
			t.Fatal(err)
		}
		before := calls.Load()
		if err := Run(context.Background(), app, []string{"create", "record", "--count", "7"}, &output); err == nil || err.Error() != "the required flag --name is missing" {
			t.Fatalf("a create with no name gave %v, want the refusal that names --name", err)
		}
		for i := range app.Commands {
			if strings.Join(app.Commands[i].Name, " ") == "create record" {
				app.Commands[i].BodyFields = []Field{{Key: "pin", Type: "string", Required: true}}
			}
		}
		file := filepath.Join(dir, "body.json")
		if err := os.WriteFile(file, []byte(`{"name":"sample","count":7}`), 0600); err != nil {
			t.Fatal(err)
		}
		if err := Run(context.Background(), app, []string{"create", "record", "--body", file}, &output); err == nil || err.Error() != `the required request field "pin" is missing: give it in --body FILE` {
			t.Fatalf("a create with no pin gave %v, want the refusal that names \"pin\"", err)
		}
		if calls.Load() != before {
			t.Fatal("a refused create reached the server")
		}
	})
}

func TestOldNames(t *testing.T) {
	t.Run("ST-SUP-RC04-OC39-T01 An old name of a field is taken as a flag, in a body file and in an apply document, sent under the present name and reported on standard error", func(t *testing.T) {
		previous := warnings
		var warned bytes.Buffer
		warnings = &warned
		defer func() { warnings = previous }()
		fields := []Field{{Flag: "mobile", Key: "mobile", Type: "string", Required: true, Old: []OldField{{Flag: "phone", Key: "phone"}}}}
		values := map[string]string{"phone": "private-value"}
		if err := presentFlags(fields, values); err != nil || values["mobile"] != "private-value" || len(values) != 1 {
			t.Errorf("the flag --phone gives %v, %v", values, err)
		}
		if got := warned.String(); !strings.Contains(got, "--phone has the new name --mobile") || strings.Contains(got, "private-value") {
			t.Errorf("standard error holds %q", got)
		}
		if err := presentFlags(fields, map[string]string{"phone": "a", "mobile": "b"}); err == nil || !strings.Contains(err.Error(), "give --mobile only") {
			t.Errorf("both flags give %v", err)
		}
		body := map[string]json.RawMessage{"phone": json.RawMessage(`"a"`)}
		if err := presentNames(fields, body); err != nil || string(body["mobile"]) != `"a"` || len(body) != 1 {
			t.Errorf("a body with phone gives %v, %v", body, err)
		}
		if err := presentNames(fields, map[string]json.RawMessage{"phone": nil, "mobile": nil}); err == nil || !strings.Contains(err.Error(), "give mobile only") {
			t.Errorf("a body with both names gives %v", err)
		}
		resource := ApplyResource{Kind: "Contact", APIVersion: "test/v1", Path: "/contacts"}
		resource.CreateFields = append(fields, Field{Flag: "name", Key: "name", Type: "string", Required: true})
		resource.PatchFields = resource.CreateFields
		if err := validateApply([]ApplyResource{resource}); err != nil {
			t.Errorf("an apply resource with an old name: %v", err)
		}
		app := definition()
		app.Commands[0].Fields = append(app.Commands[0].Fields, Field{Flag: "one", Key: "one", Type: "string"}, Field{Flag: "two", Key: "two", Type: "string", Old: []OldField{{Flag: "one", Key: "one"}}})
		if err := validate(app); err == nil {
			t.Error("an old name that is the name of another field is accepted")
		}
	})
}

// limitCommand is one valid command whose name, path, request fields and success codes the test of
// ST-SUP-RC04-OC02 sets.
func limitCommand(name []string) Command {
	return Command{Name: name, Method: "POST", Path: "/records", Success: []int{201}}
}

func TestDefinitionLimits(t *testing.T) {
	refused := func(t *testing.T, app Application, want string) {
		t.Helper()
		if err := validate(app); err == nil || err.Error() != want {
			t.Fatalf("validate gave %v, want the error %q", err, want)
		}
	}
	accepted := func(t *testing.T, app Application) {
		t.Helper()
		if err := validate(app); err != nil {
			t.Fatalf("validate refused a definition at the limit: %v", err)
		}
	}
	application := func(commands ...Command) Application {
		return Application{ConfigEnv: "TEST_CLI_CONFIG", ConfigName: "sample", Commands: commands}
	}
	t.Run("ST-SUP-RC04-OC02-T01 A definition holds at most 128 commands", func(t *testing.T) {
		var commands []Command
		for i := range 129 {
			commands = append(commands, limitCommand([]string{fmt.Sprintf("c%03d", i)}))
		}
		accepted(t, application(commands[:128]...))
		refused(t, application(commands...), "invalid CLI definition")
	})
	t.Run("ST-SUP-RC04-OC02-T02 A command holds at most 64 request fields", func(t *testing.T) {
		command := limitCommand([]string{"create"})
		for i := range 65 {
			command.Fields = append(command.Fields, Field{Flag: fmt.Sprintf("f%02d", i), Key: fmt.Sprintf("f%02d", i), Type: "string"})
		}
		full := command
		full.Fields = command.Fields[:64]
		accepted(t, application(full))
		refused(t, application(command), "invalid CLI command limits")
	})
	t.Run("ST-SUP-RC04-OC02-T03 A command name has one through four words", func(t *testing.T) {
		accepted(t, application(limitCommand([]string{"create"})))
		accepted(t, application(limitCommand([]string{"create", "one", "big", "record"})))
		refused(t, application(limitCommand(nil)), "invalid CLI command name")
		refused(t, application(limitCommand([]string{"create", "one", "big", "new", "record"})), "invalid CLI command name")
	})
	t.Run("ST-SUP-RC04-OC02-T04 A command has at most four success codes", func(t *testing.T) {
		for codes, ok := range map[int]bool{1: true, 4: true, 5: false} {
			command := limitCommand([]string{"create"})
			command.Success = []int{200, 201, 202, 203, 204}[:codes]
			if ok {
				accepted(t, application(command))
			} else {
				refused(t, application(command), "invalid CLI command limits")
			}
		}
	})
	t.Run("ST-SUP-RC04-OC02-T05 A command has at most eight named path parameters", func(t *testing.T) {
		withParameters := func(count int) Command {
			command := limitCommand([]string{"create"})
			command.Path = ""
			for i := range count {
				key := fmt.Sprintf("p%d", i)
				command.Path += "/" + key + "/{" + key + "}"
				command.PathParameters = append(command.PathParameters, PathParameter{Flag: key, Key: key})
			}
			return command
		}
		accepted(t, application(withParameters(8)))
		refused(t, application(withParameters(9)), "too many CLI path parameters")
	})
}
