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
	"strings"
	"sync"
	"testing"
)

func TestTenant(t *testing.T) {
	app := Application{ConfigEnv: "TEST_CLI_CONFIG", ConfigName: "test",
		Commands: []Command{
			{Name: []string{"list-notes"}, Method: "GET", Path: "/notes", Tenant: true, Success: []int{200}},
			{Name: []string{"list-my-tenants"}, Method: "GET", Path: "/my-tenants", Success: []int{200}},
		},
		Resources: []ApplyResource{{Kind: "Note", APIVersion: "notes/v1", Path: "/notes", Tenant: true,
			CreateFields: []Field{{Flag: "name", Key: "name", Type: "string", Required: true}}, PatchFields: []Field{{Flag: "name", Key: "name", Type: "string"}}}},
	}
	directory := privateDir(t)
	t.Setenv("TEST_CLI_CONFIG", filepath.Join(directory, "config.json"))
	var mu sync.Mutex
	var sent []string
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		sent = append(sent, r.Method+" "+r.URL.Path+" "+strings.Join(r.Header.Values("Stego-Tenant"), "|"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.Method == "POST" {
			w.WriteHeader(201)
			_, _ = w.Write([]byte(`{"id":"one","name":"first"}`))
			return
		}
		_, _ = w.Write([]byte(`{"items":[],"size":0}`))
	}))
	t.Cleanup(server.Close)
	write := func(name, text string) string {
		file := filepath.Join(directory, name)
		if err := os.WriteFile(file, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return file
	}
	ca := write("ca.pem", string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: server.Certificate().Raw})))
	token, document := write("token", "token"), write("note.json", `{"kind":"Note","metadata":{"name":"first"},"spec":{}}`)
	// run gives the output, the requests that the service got, and the error.
	run := func(args ...string) (string, string, error) {
		mu.Lock()
		sent = nil
		mu.Unlock()
		var output bytes.Buffer
		err := Run(context.Background(), app, args, &output)
		mu.Lock()
		defer mu.Unlock()
		return output.String(), strings.Join(sent, ", "), err
	}
	login := func(more ...string) error {
		_, _, err := run(append([]string{"login", "--url", server.URL, "--token-file", token, "--ca-file", ca}, more...)...)
		return err
	}
	t.Run("ST-SUP-RC04-OC39-T01 A command sends the tenant of its flag, else the one that login kept, and with neither it sends nothing", func(t *testing.T) {
		if err := login(); err != nil {
			t.Fatal(err)
		}
		for _, args := range [][]string{{"list-notes"}, {"apply", "-f", document}} {
			if _, requests, err := run(args...); err == nil || !strings.Contains(err.Error(), "--tenant ID") || requests != "" {
				t.Errorf("%v with no tenant sent %q and gave %v, want a refusal that names --tenant and no request", args, requests, err)
			}
		}
		if _, requests, err := run("list-notes", "--tenant", "t1"); err != nil || requests != "GET /notes t1" {
			t.Errorf("--tenant t1 sent %q, %v", requests, err)
		}
		if err := login("--tenant", "t2"); err != nil {
			t.Fatal(err)
		}
		for want, args := range map[string][]string{
			"GET /notes t2":                 {"list-notes"},
			"GET /notes t3":                 {"list-notes", "--tenant=t3"},
			"GET /my-tenants ":              {"list-my-tenants"},
			"GET /notes t2, POST /notes t2": {"apply", "-f", document},
			"GET /notes t4, POST /notes t4": {"apply", "-f", document, "--tenant", "t4"},
		} {
			if _, requests, err := run(args...); err != nil || requests != want {
				t.Errorf("%v sent %q, %v, want %q", args, requests, err, want)
			}
		}
	})
	t.Run("ST-SUP-RC04-OC39-T02 A tenant that no header can carry is refused with no request, and an application with no tenant takes no flag", func(t *testing.T) {
		for _, id := range []string{"", "a b", "t\u00e9", "a\nb", strings.Repeat("t", 256)} {
			for _, args := range [][]string{{"list-notes", "--tenant=" + id}, {"apply", "-f", document, "--tenant=" + id}} {
				if _, requests, err := run(args...); err == nil || requests != "" || (id != "" && strings.Contains(err.Error(), id)) {
					t.Errorf("%q sent %q and gave %v", args, requests, err)
				}
			}
			if err := login("--tenant=" + id); err == nil {
				t.Errorf("login kept the tenant %q", id)
			}
		}
		if _, requests, err := run("apply", "-f", document, "--tenant", "t1", "--tenant", "t2"); err == nil || requests != "" {
			t.Errorf("two tenants sent %q", requests)
		}
		if _, _, err := run("list-my-tenants", "--tenant", "t1"); err == nil {
			t.Error("a command that takes no tenant took the flag")
		}
		if help, _, err := run("list-notes", "--help"); err != nil || !strings.Contains(help, "--tenant ID") {
			t.Errorf("the help of the command is %q, %v", help, err)
		}
		if help, _, err := run("--help"); err != nil || !strings.Contains(help, "--token-file FILE [--ca-file FILE] [--tenant ID]") {
			t.Errorf("the help is %q, %v", help, err)
		}
		app = Application{ConfigEnv: app.ConfigEnv, ConfigName: app.ConfigName, Commands: app.Commands[1:]}
		if err := login("--tenant", "t1"); err == nil {
			t.Error("an application with no tenant kept one")
		}
		if help, _, _ := run("--help"); strings.Contains(help, "tenant ID") {
			t.Errorf("the help of an application with no tenant is %q", help)
		}
		taken := Application{ConfigEnv: app.ConfigEnv, ConfigName: app.ConfigName, Commands: []Command{{Name: []string{"x"}, Method: "POST", Path: "/x", Tenant: true, Success: []int{201},
			Fields: []Field{{Flag: "tenant", Key: "tenant", Type: "string"}}}}}
		if validate(taken) == nil {
			t.Error("a member took the flag of the tenant")
		}
	})
	t.Run("ST-SUP-RC04-OC39-T04 The document of the service sets the tenant of the commands and the resources of a factory", func(t *testing.T) {
		factory := Application{Commands: []Command{{Method: "GET", Path: "/notes"}, {Method: "GET", Path: "/my-tenants"}}, Resources: []ApplyResource{{Path: "/notes"}}}
		got, err := IdempotentWritesFrom(factory, []byte(`{"paths":{"/notes":{"parameters":[{"name":"Stego-Tenant","in":"header"}],"get":{},"post":{}},"/my-tenants":{"get":{}}}}`))
		if err != nil || !got.Commands[0].Tenant || got.Commands[1].Tenant || !got.Resources[0].Tenant || factory.Commands[0].Tenant {
			t.Errorf("the application is %+v, %v", got, err)
		}
	})
}
