package cli

import (
	"bytes"
	"context"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestRowVersion runs the commands that change a stored row against a server that keeps one row with a version.
func TestRowVersion(t *testing.T) {
	dir := privateDir(t)
	t.Setenv("TEST_CLI_CONFIG", filepath.Join(dir, "config.json"))
	token := filepath.Join(dir, "token")
	if err := os.WriteFile(token, []byte("private-token"), 0600); err != nil {
		t.Fatal(err)
	}
	var requests []string
	tag, moves := `"3"`, false
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests = append(requests, r.Method+" "+r.URL.Path+" "+r.Header.Get("If-Match"))
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == "/records/gone":
			w.WriteHeader(http.StatusNotFound)
		case r.Method == http.MethodGet:
			w.Header().Set("ETag", tag)
			if moves {
				tag = `"9"`
			}
			_, _ = w.Write([]byte(`{"id":"one"}`))
		case r.Header.Get("If-Match") == "":
			w.WriteHeader(http.StatusPreconditionRequired)
		case r.Header.Get("If-Match") != tag:
			w.WriteHeader(http.StatusPreconditionFailed)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer server.Close()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	app := definition()
	app.Commands = []Command{
		{Name: []string{"delete-record"}, Method: "DELETE", Path: "/records/{id}", ID: true, Confirm: true, RowVersion: true, RowRead: true, Success: []int{204}},
		{Name: []string{"upsert-record"}, Method: "PUT", Path: "/records", RowVersion: true, Success: []int{204}},
		{Name: []string{"read-record"}, Method: "GET", Path: "/records/{id}", ID: true, Success: []int{200}},
	}
	run := func(args ...string) (string, error) {
		var output bytes.Buffer
		requests = nil
		err := Run(context.Background(), app, args, &output)
		return output.String(), err
	}
	if _, err := run("login", "--url", server.URL, "--token-file", token, "--ca-file", ca); err != nil {
		t.Fatal(err)
	}
	t.Run("ST-SUP-RC04-OC42-T01 A command that changes a stored row reads it first and names its version, or names the one of --if-version", func(t *testing.T) {
		if _, err := run("delete-record", "one", "--yes"); err != nil || strings.Join(requests, "; ") != `GET /records/one ; DELETE /records/one "3"` {
			t.Fatalf("the delete sent %q: %v", requests, err)
		}
		if _, err := run("delete-record", "one", "--yes", "--if-version", "3"); err != nil || strings.Join(requests, "; ") != `DELETE /records/one "3"` {
			t.Fatalf("the delete with --if-version sent %q: %v", requests, err)
		}
		if _, err := run("delete-record", "one", "--yes", "--if-version", "2"); err == nil || !strings.Contains(err.Error(), "nothing changed: the resource has another version now") || len(requests) != 1 {
			t.Fatalf("a delete of an old version sent %q: %v", requests, err)
		}
		moves = true
		if _, err := run("delete-record", "one", "--yes"); err == nil || !strings.Contains(err.Error(), "(HTTP 412)") || len(requests) != 2 {
			t.Fatalf("a delete of a row that changed after the read sent %q: %v", requests, err)
		}
		if _, err := run("delete-record", "gone", "--yes"); err == nil || !strings.Contains(err.Error(), "the read of the resource before its change (HTTP 404)") || len(requests) != 1 {
			t.Fatalf("a delete of a row that is not there sent %q: %v", requests, err)
		}
		if _, err := run("upsert-record"); err == nil || !strings.Contains(err.Error(), "give the member version with --if-version (HTTP 428)") {
			t.Fatalf("an upsert of a stored row with no version: %v", err)
		}
		if _, err := run("upsert-record", "--if-version", "9"); err != nil {
			t.Fatalf("an upsert with the version: %v", err)
		}
		tag, moves = `W/"3"`, false
		if _, err := run("delete-record", "one", "--yes"); err == nil || !strings.Contains(err.Error(), "gives no version of the resource") || len(requests) != 1 {
			t.Fatalf("a delete of a row with a weak tag sent %q: %v", requests, err)
		}
	})
	t.Run("ST-SUP-RC04-OC42-T02 --if-version takes a version, only of a command that changes a stored row, and the help names it", func(t *testing.T) {
		for _, args := range [][]string{{"delete-record", "one", "--yes", "--if-version", "0"}, {"delete-record", "one", "--yes", "--if-version", "*"}, {"read-record", "one", "--if-version", "3"}} {
			if _, err := run(args...); err == nil || len(requests) != 0 {
				t.Errorf("%v sent %q: %v", args, requests, err)
			}
		}
		if help, err := run("delete-record", "--help"); err != nil || !strings.Contains(help, "--if-version VERSION") {
			t.Errorf("the help is %q: %v", help, err)
		}
		if help, err := run("read-record", "--help"); err != nil || strings.Contains(help, "--if-version") {
			t.Errorf("the help of a read is %q: %v", help, err)
		}
		for _, c := range []Command{{Name: []string{"a"}, Method: "GET", Path: "/records", RowVersion: true, Success: []int{200}}, {Name: []string{"a"}, Method: "DELETE", Path: "/records", RowRead: true, Success: []int{200}}} {
			if err := validate(Application{ConfigEnv: "A", ConfigName: "a", Commands: []Command{c}}); err == nil {
				t.Errorf("the definition %+v is accepted", c)
			}
		}
	})
}
