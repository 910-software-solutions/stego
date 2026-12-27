package restapi

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/generator/spicedbauthz"
	"github.com/910-software-solutions/stego/internal/generator/tenancy"
)

// revocationOperation is what the test reads of one operation of the OpenAPI document.
type revocationOperation struct {
	Parameters []struct {
		Name     string `json:"name"`
		In       string `json:"in"`
		Required bool   `json:"required"`
	} `json:"parameters"`
	Responses map[string]struct {
		Description string `json:"description"`
		Headers     map[string]struct {
			Schema struct {
				Enum []string `json:"enum"`
			} `json:"schema"`
		} `json:"headers"`
		Content map[string]struct {
			Schema struct {
				Required   []string                   `json:"required"`
				Properties map[string]json.RawMessage `json:"properties"`
			} `json:"schema"`
		} `json:"content"`
	} `json:"responses"`
}

// revocationDocument generates the rest-api component of the todo test declaration and gives its OpenAPI document
// as bytes and as the parts that ST-SUP-RC20-OC43 states.
func revocationDocument(t *testing.T) ([]byte, map[string]map[string]revocationOperation) {
	t.Helper()
	files, _, err := new(Generator).Generate(onRuntime(todoIdempotencyContext()))
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	for _, file := range files {
		if file.Path != "internal/api/openapi.json" {
			continue
		}
		var document struct {
			Paths map[string]map[string]revocationOperation `json:"paths"`
		}
		if err := json.Unmarshal(file.Bytes(), &document); err != nil {
			t.Fatalf("read openapi.json: %v", err)
		}
		return file.Bytes(), document.Paths
	}
	t.Fatal("the rest-api component emits no openapi.json")
	return nil, nil
}

func TestRevocationDocument(t *testing.T) {
	t.Run("ST-SUP-RC20-OC43-T01 The OpenAPI document describes the revocation headers of each operation and the status route", func(t *testing.T) {
		data, paths := revocationDocument(t)
		const collection, item = "/api/todo/v1/todos", "/api/todo/v1/todos/{id}"
		for _, read := range []struct{ path, name string }{{collection, "list"}, {item, "read"}} {
			op := paths[read.path]["get"]
			headers := map[string]bool{}
			for _, p := range op.Parameters {
				if p.In == "header" && !p.Required {
					headers[p.Name] = true
				}
			}
			if !headers["Authz-Revocation-After"] || !headers["Prefer"] {
				t.Errorf("the %s takes the optional headers %v, want Authz-Revocation-After and Prefer", read.name, headers)
			}
			if _, ok := op.Responses["400"]; !ok {
				t.Errorf("the %s has no 400 response for a bad Authz-Revocation-After", read.name)
			}
			state := op.Responses["200"].Headers["Authz-Revocation"]
			if strings.Join(state.Schema.Enum, ",") != "pending,complete,parked,failed,expired,unknown" {
				t.Errorf("the 200 of the %s answers Authz-Revocation with %v, want the states and unknown", read.name, state.Schema.Enum)
			}
		}
		for _, write := range []struct{ path, method, code string }{
			{collection, "post", "201"}, {item, "put", "200"}, {item, "patch", "200"}, {item, "delete", "204"},
		} {
			response := paths[write.path][write.method].Responses[write.code]
			if _, ok := response.Headers["Authz-Revocation-Location"]; !ok || strings.Join(response.Headers["Authz-Revocation"].Schema.Enum, ",") != "pending" {
				t.Errorf("the %s %s answers %s with the headers %v, want Authz-Revocation: pending and Authz-Revocation-Location", write.method, write.path, write.code, response.Headers)
			}
		}
		// The status route is the route that the spicedb-authz wiring registers.
		route := strings.TrimPrefix(spicedbauthz.RevocationRoute, "GET ")
		if route == spicedbauthz.RevocationRoute || revocationRoute != route {
			t.Errorf("the document names the status route %s, but spicedb-authz registers %s", revocationRoute, spicedbauthz.RevocationRoute)
		}
		status, ok := paths[route]["get"]
		if !ok {
			t.Fatalf("the document has no status route; its paths are %v", paths)
		}
		params := map[string]string{}
		for _, p := range status.Parameters {
			params[p.Name] = p.In
		}
		if params["id"] != "path" || params["Prefer"] != "header" {
			t.Errorf("the status route takes %v, want the path parameter id and the header Prefer", params)
		}
		ok200 := status.Responses["200"]
		body := ok200.Content["application/json"].Schema
		if _, ok := ok200.Headers["Authz-Revocation"]; !ok || strings.Join(body.Required, ",") != "id,state" || len(body.Properties) != 2 {
			t.Errorf("the 200 of the status route has the headers %v and the body %v, want Authz-Revocation and a body of id and state only", ok200.Headers, body)
		}
		// The status route answers each state that authz.Status gives, expired among them, and never unknown.
		states := "pending,complete,parked,failed,expired"
		if got := strings.Join(ok200.Headers["Authz-Revocation"].Schema.Enum, ","); got != states {
			t.Errorf("the 200 of the status route answers Authz-Revocation with %s, want %s", got, states)
		}
		var state struct {
			Enum []string `json:"enum"`
		}
		_ = json.Unmarshal(body.Properties["state"], &state)
		if got := strings.Join(state.Enum, ","); got != states {
			t.Errorf("the body of the status route has the states %s, want %s", got, states)
		}
		if _, ok := status.Responses["404"]; !ok {
			t.Error("the status route has no 404")
		}
		// The document is a valid OpenAPI 3.0 document.
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err != nil {
			t.Fatalf("load the document: %v", err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Errorf("the document is not valid: %v", err)
		}
	})
}

func TestRevocationDocumentWrites(t *testing.T) {
	t.Run("ST-SUP-RC20-OC49-T02 The OpenAPI document describes the revocation request headers of each write", func(t *testing.T) {
		_, paths := revocationDocument(t)
		const collection, item = "/api/todo/v1/todos", "/api/todo/v1/todos/{id}"
		for _, write := range []struct{ path, method string }{{collection, "post"}, {item, "put"}, {item, "patch"}, {item, "delete"}} {
			op := paths[write.path][write.method]
			headers := map[string]bool{}
			for _, p := range op.Parameters {
				if p.In == "header" && !p.Required {
					headers[p.Name] = true
				}
			}
			if !headers["Authz-Revocation-After"] || !headers["Prefer"] {
				t.Errorf("the %s %s takes the optional headers %v, want Authz-Revocation-After and Prefer", write.method, write.path, headers)
			}
			if _, ok := op.Responses["400"]; !ok {
				t.Errorf("the %s %s has no 400 response for a bad Authz-Revocation-After", write.method, write.path)
			}
		}
	})
}

func TestRevocationPendingDocument(t *testing.T) {
	t.Run("ST-SUP-RC20-OC43-T02 The OpenAPI document describes the answer 503 revocation_pending of each read, list and write, with its headers and the waiter limits", func(t *testing.T) {
		_, paths := revocationDocument(t)
		const collection, item = "/api/todo/v1/todos", "/api/todo/v1/todos/{id}"
		for _, op := range []struct{ path, method string }{{collection, "get"}, {item, "get"}, {collection, "post"},
			{item, "put"}, {item, "patch"}, {item, "delete"}} {
			response, ok := paths[op.path][op.method].Responses["503"]
			if !ok {
				t.Errorf("the %s %s has no 503 response", op.method, op.path)
				continue
			}
			for _, text := range []string{"revocation_pending", "Retry-After (1 second)", "100 waits in all, 10 of one tenant and 4 of one caller", "share one wait, at most 16 of them", "not final"} {
				if !strings.Contains(response.Description, text) {
					t.Errorf("the 503 of the %s %s says %q, want %q", op.method, op.path, response.Description, text)
				}
			}
			if _, ok := response.Headers["Retry-After"]; !ok || strings.Join(response.Headers["Authz-Revocation"].Schema.Enum, ",") != "pending,unknown" {
				t.Errorf("the 503 of the %s %s has the headers %v, want Retry-After and Authz-Revocation pending or unknown", op.method, op.path, response.Headers)
			}
		}
		// The limits that the document names are the defaults of the runtime, as its source declares them
		// (registry/runtime/authz/handle.go; security review of PR #63, I4).
		source, err := os.ReadFile(filepath.Join("..", "..", "..", "registry", "runtime", "authz", "handle.go"))
		if err != nil {
			t.Fatal(err)
		}
		for name, want := range map[string]int{"DefaultWaiters": defaultWaiters, "DefaultTenantWaiters": defaultTenantWaiters,
			"DefaultPrincipalWaiters": defaultPrincipalWaiters, "SharedWaitCallers": sharedWaitCallers} {
			match := regexp.MustCompile(`(?m)^const ` + name + ` = (\d+)$`).FindSubmatch(source)
			if match == nil || string(match[1]) != strconv.Itoa(want) {
				t.Errorf("the document names %s %d, and the runtime declares %q", name, want, match)
			}
		}
	})
}

func TestUpsertDocumentPending(t *testing.T) {
	t.Run("ST-SUP-RC20-OC13-T11 The OpenAPI document describes the 503 revocation_pending of an upsert that names no revocation, and of no other write", func(t *testing.T) {
		files, _, err := new(Generator).Generate(crudContext())
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		var document struct {
			Paths map[string]map[string]revocationOperation `json:"paths"`
		}
		for _, file := range files {
			if strings.HasSuffix(file.Path, "/openapi.json") {
				if err := json.Unmarshal(file.Bytes(), &document); err != nil {
					t.Fatalf("read openapi.json: %v", err)
				}
			}
		}
		upserts, others := 0, 0
		for path, operations := range document.Paths {
			if strings.HasSuffix(path, tenancy.MyAccountPath) || strings.Contains(path, tenancy.AddSignInPath) {
				// The account of the caller names no revocation: its 503 is a database that cannot serve (ST-SUP-RC27-OC34).
				continue
			}
			for method, op := range operations {
				pending, ok := op.Responses["503"]
				if !ok {
					continue
				}
				if !strings.Contains(pending.Description, revocationPendingDescription) {
					t.Errorf("the 503 of %s %s does not describe a request that names a revocation: %s", method, path, pending.Description)
				}
				// An upsert is the PUT of a collection, which has no row ID in its path.
				upsert := method == "put" && !strings.HasSuffix(path, "/{id}")
				if strings.Contains(pending.Description, upsertPendingDescription) != upsert {
					t.Errorf("the 503 of %s %s describes the wait of an upsert: %v, want %v", method, path, !upsert, upsert)
				}
				if upsert {
					upserts++
					if len(pending.Headers["Authz-Revocation"].Schema.Enum) != 2 || !strings.Contains(op.Responses["409"].Description, "holds the key") {
						t.Errorf("the 503 of the upsert %s has the headers %v, and its 409 is %q", path, pending.Headers, op.Responses["409"].Description)
					}
				} else {
					others++
				}
			}
		}
		if upserts == 0 || others == 0 {
			t.Fatalf("the document has %d upserts and %d other operations with a 503, so the check proves nothing", upserts, others)
		}
	})
}
