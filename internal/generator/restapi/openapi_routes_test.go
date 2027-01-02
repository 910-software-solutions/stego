package restapi

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
	"github.com/getkin/kin-openapi/openapi3"
	legacyrouter "github.com/getkin/kin-openapi/routers/legacy"
)

// routesProto holds the messages of the command close-todo: a path member, an int64, an enum, a list, a map and a
// nested message, so the document gives each in its protobuf JSON form.
const routesProto = `syntax = "proto3";
package todo.v1;
enum Reason {
  REASON_UNSPECIFIED = 0;
  REASON_DONE = 1;
}
message Note { string text = 1; }
message CloseTodoRequest {
  string todo_id = 1;
  Reason reason = 2;
  repeated string labels = 3;
  map<string, int32> counts = 4;
  Note note = 5;
}
message CloseTodoResponse {
  string todo_id = 1;
  int64 closed_count = 2;
}
`

// routesContext is the todo service with the command close-todo at POST /todos/{todo_id}/state:close with one refusal,
// the get query todo-summary at GET /todos/{todoId}/summary, and the list query open-todos at GET /todos/open.
func routesContext() gen.Context {
	ctx := todoIdempotencyContext()
	ctx.Idempotency = nil
	ctx.Conventions.RequestValidation = "openapi-schema"
	ctx.Commands = []gen.Command{{Command: types.Command{Name: "close-todo", Writes: []string{"Todo"}, ResourceType: "todo", Permission: "edit",
		ResourceMember: "todo_id", Route: "POST /todos/{todo_id}/state:close", Fill: types.FillNames{"close-todo"},
		Refusals: []types.Refusal{{Name: "closed", Status: 409, Code: "todo.closed"}}}}}
	ctx.Queries = []types.Query{
		{Name: "todo-summary", Reads: []string{"Todo"}, ResourceType: "todo", Permission: "view", ResourceMember: "todoId", Route: "GET /todos/{todoId}/summary", Fill: types.FillNames{"todo-summary"}},
		{Name: "open-todos", Reads: []string{"Todo"}, ResourceType: "todo", Permission: "view", Route: "GET /todos/open", Fill: types.FillNames{"open-todos"}},
	}
	ctx.ModuleName, ctx.OutDirName = "example.com/todo", "out"
	ctx.PeerNamespaces = map[string]string{"command": "commands"}
	ctx.PeerConfigs = map[string]map[string]any{"command": {"proto_files": []any{map[string]any{"path": "proto/todo.proto", "import_path": "todo/v1/todo.proto"}}}}
	ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte(routesProto)}
	return ctx
}

func TestCommandAndQueryRoutes(t *testing.T) {
	t.Run("ST-SUP-RC20-OC53-T01 The OpenAPI document describes each command and query route, and the request validation does not check a command body", func(t *testing.T) {
		files, _, err := new(Generator).Generate(onRuntime(routesContext()))
		if err != nil {
			t.Fatalf("generate: %v", err)
		}
		var document, validation []byte
		for _, f := range files {
			switch f.Path {
			case "internal/api/openapi.json":
				document = f.Bytes()
			case "internal/api/validation.go":
				validation = f.Bytes()
			}
		}
		doc, err := openapi3.NewLoader().LoadFromData(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Fatalf("the document is not valid OpenAPI: %v", err)
		}
		command := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close")
		if command == nil || command.Post == nil {
			t.Fatalf("the document has no operation of the command close-todo:\n%s", document)
		}
		op := command.Post
		if op.OperationID != "closeTodo" || op.Extensions[commandMarker] != true {
			t.Errorf("the command operation is %q with the marker %v, want closeTodo marked", op.OperationID, op.Extensions[commandMarker])
		}
		if key := op.Parameters.GetByInAndName("header", "Idempotency-Key"); key == nil || !key.Required {
			t.Errorf("the command does not require the Idempotency-Key header")
		}
		if path := op.Parameters.GetByInAndName("path", "todo_id"); path == nil || !path.Required {
			t.Errorf("the command has no required path parameter todo_id")
		}
		body := op.RequestBody.Value.Content.Get("application/json").Schema.Value
		if _, there := body.Properties["todoId"]; there {
			t.Errorf("the body holds the member that the path gives")
		}
		for name, want := range map[string]string{"reason": "string", "labels": "array", "counts": "object", "note": "object"} {
			if p := body.Properties[name]; p == nil || !p.Value.Type.Is(want) {
				t.Errorf("the body member %s is not of type %s", name, want)
			}
		}
		if enum := body.Properties["reason"].Value.Enum; len(enum) != 2 || enum[1] != "REASON_DONE" {
			t.Errorf("the enum member gives the values %v", enum)
		}
		if counts := body.Properties["counts"].Value.AdditionalProperties.Schema; counts == nil || !counts.Value.Type.Is("integer") {
			t.Errorf("the map member does not give its value schema")
		}
		response := op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
		if count := response.Properties["closedCount"]; count == nil || !count.Value.Type.Is("string") || count.Value.Format != "int64" {
			t.Errorf("the int64 member of the response is not a string of the format int64, as protojson writes it")
		}
		if conflict := op.Responses.Value("409"); conflict == nil || !strings.Contains(*conflict.Value.Description, "todo.closed") {
			t.Errorf("the 409 response does not name the refusal todo.closed")
		}
		get := doc.Paths.Value("/api/todo/v1/todos/{todoId}/summary")
		if get == nil || get.Get == nil || get.Get.OperationID != "todoSummary" || get.Get.Parameters.GetByInAndName("path", "todoId") == nil {
			t.Fatalf("the document has no operation of the get query todo-summary")
		}
		list := doc.Paths.Value("/api/todo/v1/todos/open")
		if list == nil || list.Get == nil || list.Get.Parameters.GetByInAndName("query", "cursor") == nil || list.Get.Parameters.GetByInAndName("query", "limit") == nil {
			t.Fatalf("the list query open-todos has no cursor and limit")
		}
		page := list.Get.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
		if page.Properties["items"] == nil || page.Properties["next"] == nil {
			t.Errorf("the page of the list query has no items and next")
		}
		// Only the marker true skips the check of the body; a marker false leaves it on (security review of PR #454,
		// INFO).
		if !strings.Contains(string(validation), `route.Operation.Extensions["x-stego-command"] == true`) ||
			strings.Contains(string(validation), `route.Operation.Extensions["x-stego-command"] != nil`) {
			t.Errorf("the request validation does not skip only a body of an operation with the marker true:\n%s", validation)
		}
		// OpenAPIDocument gives the same document, which the client components read.
		same, err := new(Generator).OpenAPIDocument(onRuntime(routesContext()))
		if err != nil || string(same) != string(document) {
			t.Errorf("OpenAPIDocument gives another document: %v", err)
		}
	})
}

func TestCommandVersionDocument(t *testing.T) {
	t.Run("ST-SUP-RC20-OC76-T03 The document of a command that writes its resource takes If-Match and gives ETag, 412 and 428, and that of a command that writes another entity does not", func(t *testing.T) {
		operation := func(change func(*types.Command)) *openapi3.Operation {
			t.Helper()
			ctx := onRuntime(routesContext())
			change(&ctx.Commands[0].Command)
			data, err := new(Generator).OpenAPIDocument(ctx)
			if err != nil {
				t.Fatal(err)
			}
			for _, item := range loadDocument(t, data).Paths.Map() {
				if item.Post != nil && item.Post.OperationID == "closeTodo" {
					return item.Post
				}
			}
			t.Fatal("the document has no operation of the command")
			return nil
		}
		for name, c := range map[string]struct {
			change          func(*types.Command)
			stated, require bool
		}{
			"on one row":                       {func(*types.Command) {}, true, true},
			"on a route that does not name it": {func(c *types.Command) { c.Route = "POST /todo-copies" }, true, false},
			"that does not write its resource": {func(c *types.Command) { c.Writes = nil }, false, false},
		} {
			op := operation(c.change)
			match := op.Parameters.GetByInAndName("header", "If-Match")
			if (match != nil) != c.stated || match != nil && (match.Required != c.require || match.Extensions["x-stego-row-version"] != true) {
				t.Errorf("a command %s has the parameter If-Match %+v, want it: %t, required: %t", name, match, c.stated, c.require)
			}
			if (op.Responses.Value("412") != nil) != c.stated || (op.Responses.Value("428") != nil) != c.stated {
				t.Errorf("a command %s has the answers %v, want 412 and 428: %t", name, op.Responses.Map(), c.stated)
			}
			for code, response := range op.Responses.Map() {
				if tagged := response.Value.Headers["ETag"] != nil; tagged != (c.stated && code[0] == '2') {
					t.Errorf("the answer %s of a command %s has an ETag: %t", code, name, tagged)
				}
			}
		}
	})
}

func TestCommandKeptHeaderDocument(t *testing.T) {
	t.Run("ST-SUP-RC32-OC27-T02 The OpenAPI document describes Idempotency-Kept on each response of a command, and on no response of a query", func(t *testing.T) {
		document, err := new(Generator).OpenAPIDocument(onRuntime(routesContext()))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Fatalf("the document is not valid OpenAPI: %v", err)
		}
		op := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close").Post
		if op.Responses.Len() < 6 {
			t.Fatalf("the command has %d responses, want its success, its problems and its refusal", op.Responses.Len())
		}
		for code, response := range op.Responses.Map() {
			header := response.Value.Headers["Idempotency-Kept"]
			if header == nil || len(header.Value.Schema.Value.Enum) != 1 || header.Value.Schema.Value.Enum[0] != "1" {
				t.Errorf("the response %s of the command does not describe Idempotency-Kept with the one value 1", code)
			}
		}
		for _, path := range []string{"/api/todo/v1/todos/{todoId}/summary", "/api/todo/v1/todos/open"} {
			for code, response := range doc.Paths.Value(path).Get.Responses.Map() {
				if response.Value.Headers["Idempotency-Kept"] != nil {
					t.Errorf("the response %s of the query %s describes Idempotency-Kept", code, path)
				}
			}
		}
	})
}

// secretProto is routesProto with members that the proto marks debug_redact: a request string, a request list, a
// member of a nested message, and a response string.
const secretProto = `syntax = "proto3";
package todo.v1;
message Note { string text = 1; string token = 2 [debug_redact = true]; }
message CloseTodoRequest {
  string todo_id = 1;
  string pin = 2 [debug_redact = true];
  repeated string codes = 3 [debug_redact = true];
  Note note = 4;
  string reason = 5;
}
message CloseTodoResponse {
  string todo_id = 1;
  string api_key = 2 [debug_redact = true];
}
`

func TestCommandSecretMembers(t *testing.T) {
	t.Run("ST-SUP-RC20-OC54-T01 A member that the proto marks debug_redact is x-sensitive, a password string, and writeOnly in a request body", func(t *testing.T) {
		ctx := routesContext()
		ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte(secretProto)}
		document, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(document)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Fatalf("the document is not valid OpenAPI: %v", err)
		}
		op := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close").Post
		body := op.RequestBody.Value.Content.Get("application/json").Schema.Value
		response := op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
		marks := func(s *openapi3.Schema) (bool, string, bool) {
			return s.Extensions["x-sensitive"] == true, s.Format, s.WriteOnly
		}
		for _, c := range []struct {
			name      string
			schema    *openapi3.Schema
			secret    bool
			format    string
			writeOnly bool
		}{
			{"the request member pin", body.Properties["pin"].Value, true, "password", true},
			{"the request list codes", body.Properties["codes"].Value, true, "", true},
			{"the member token of the nested message", body.Properties["note"].Value.Properties["token"].Value, true, "password", true},
			{"the response member apiKey", response.Properties["apiKey"].Value, true, "password", false},
			{"the request member reason", body.Properties["reason"].Value, false, "", false},
			{"the member text of the nested message", body.Properties["note"].Value.Properties["text"].Value, false, "", false},
			{"the response member todoId", response.Properties["todoId"].Value, false, "", false},
		} {
			secret, format, writeOnly := marks(c.schema)
			if secret != c.secret || format != c.format || writeOnly != c.writeOnly {
				t.Errorf("%s has x-sensitive %t, the format %q and writeOnly %t; want %t, %q and %t", c.name, secret, format, writeOnly, c.secret, c.format, c.writeOnly)
			}
		}
	})
}

// deepSecretProto is a response that holds a member marked debug_redact at depth 9, deeper than the schema follows.
const deepSecretProto = `syntax = "proto3";
package todo.v1;
message L9 { string api_key = 1 [debug_redact = true]; }
message L8 { L9 next = 1; }
message L7 { L8 next = 1; }
message L6 { L7 next = 1; }
message L5 { L6 next = 1; }
message L4 { L5 next = 1; }
message L3 { L4 next = 1; }
message L2 { L3 next = 1; }
message L1 { L2 next = 1; }
message CloseTodoRequest { string todo_id = 1; }
message CloseTodoResponse { string todo_id = 1; L1 next = 2; }
`

func TestCommandResponseSecretRoot(t *testing.T) {
	t.Run("ST-SUP-RC20-OC54-T02 A response that holds a debug_redact member deeper than the schema follows is x-sensitive at its root", func(t *testing.T) {
		root := func(proto string) *openapi3.Schema {
			t.Helper()
			ctx := routesContext()
			ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte(proto)}
			document, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
			if err != nil {
				t.Fatal(err)
			}
			doc, err := openapi3.NewLoader().LoadFromData(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := doc.Validate(context.Background()); err != nil {
				t.Fatalf("the document is not valid OpenAPI: %v", err)
			}
			op := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close").Post
			return op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
		}
		for _, c := range []struct {
			name   string
			proto  string
			secret bool
		}{{"a member at depth 9", deepSecretProto, true}, {"a member at depth 1", secretProto, true}, {"no marked member", routesProto, false}} {
			if got := root(c.proto).Extensions["x-sensitive"] == true; got != c.secret {
				t.Errorf("the response root of %s has x-sensitive %t, want %t", c.name, got, c.secret)
			}
		}
	})
}

// opaqueProto is routesProto whose response holds an opaque member as the test case gives it in place of the member
// detail.
func opaqueProto(detail string) string {
	return `syntax = "proto3";
package todo.v1;
import "google/protobuf/any.proto";
import "google/protobuf/struct.proto";
import "google/protobuf/timestamp.proto";
message Note { string text = 1; Inner inner = 2; }
message Inner { ` + detail + ` }
message CloseTodoRequest { string todo_id = 1; }
message CloseTodoResponse {
  string todo_id = 1;
  Note note = 2;
}
`
}

func TestCommandOpaqueResponse(t *testing.T) {
	t.Run("ST-SUP-RC20-OC54-T06 A response that holds google.protobuf.Any, Struct, Value or ListValue at any depth is x-stego-opaque at its root, and is not x-sensitive", func(t *testing.T) {
		for _, c := range []struct {
			name, detail string
			opaque       bool
		}{
			{"a Struct in a nested message", "google.protobuf.Struct data = 1;", true},
			{"a list of Any", "repeated google.protobuf.Any items = 1;", true},
			{"a map of Value", "map<string, google.protobuf.Value> values = 1;", true},
			{"a ListValue", "google.protobuf.ListValue list = 1;", true},
			{"a Timestamp only", "google.protobuf.Timestamp at = 1;", false},
			{"plain members only", "string text = 1;", false},
		} {
			ctx := routesContext()
			ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte(opaqueProto(c.detail))}
			document, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
			if err != nil {
				t.Fatalf("%s: %v", c.name, err)
			}
			doc, err := openapi3.NewLoader().LoadFromData(document)
			if err != nil {
				t.Fatal(err)
			}
			if err := doc.Validate(context.Background()); err != nil {
				t.Fatalf("%s: the document is not valid OpenAPI: %v", c.name, err)
			}
			op := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close").Post
			root := op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
			if got := root.Extensions["x-stego-opaque"] == true; got != c.opaque {
				t.Errorf("the response root of %s has x-stego-opaque %t, want %t", c.name, got, c.opaque)
			}
			if root.Extensions["x-sensitive"] != nil {
				t.Errorf("the response root of %s is x-sensitive; the opaque mark asks no key ring", c.name)
			}
		}
	})
}

func TestCommandSecretPathParameter(t *testing.T) {
	t.Run("ST-SUP-RC20-OC54-T03 A path parameter that the proto marks debug_redact is refused", func(t *testing.T) {
		for _, c := range []struct {
			name, member string
			refused      bool
		}{{"marked", "string todo_id = 1 [debug_redact = true];", true}, {"plain", "string todo_id = 1;", false}} {
			ctx := routesContext()
			ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte("syntax = \"proto3\";\npackage todo.v1;\nmessage CloseTodoRequest { " + c.member + " }\nmessage CloseTodoResponse {}\n")}
			_, err := new(Generator).OpenAPIDocument(onRuntime(ctx))
			if refused := err != nil && strings.Contains(err.Error(), "a secret member cannot be a path parameter"); refused != c.refused {
				t.Errorf("the %s path parameter todo_id gave %v, want refused %t", c.name, err, c.refused)
			}
		}
	})
}

func TestRouteDocument(t *testing.T) {
	t.Run("ST-SUP-RC32-OC29-T01 With no rest-api, the document of the command component holds each command and query route and no collection route", func(t *testing.T) {
		// The context of the command component of a service with no rest-api: its own settings and namespace, and
		// the entity Todo, which no collection serves.
		ctx := routesContext()
		ctx.ComponentConfig, ctx.OutputNamespace = ctx.PeerConfigs["command"], ctx.PeerNamespaces["command"]
		ctx.PeerConfigs, ctx.PeerNamespaces, ctx.Collections = nil, nil, nil
		data, err := new(Generator).RouteOpenAPIDocument(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err != nil {
			t.Fatalf("the route document does not load: %v", err)
		}
		want := map[string]string{"POST /api/todo/v1/todos/{todo_id}/state:close": "closeTodo", "GET /api/todo/v1/todos/{todoId}/summary": "todoSummary", "GET /api/todo/v1/todos/open": "openTodos"}
		got := map[string]string{}
		for route, item := range doc.Paths.Map() {
			for method, op := range item.Operations() {
				if !strings.HasPrefix(route, "/authz/") {
					got[method+" "+route] = op.OperationID
				}
			}
		}
		for route, id := range want {
			if got[route] != id {
				t.Errorf("the route document gives %s the operation %q, want %q", route, got[route], id)
			}
		}
		if len(got) != len(want) {
			t.Errorf("the route document has the operations %v, want only %v: no collection route", got, want)
		}
		command := doc.Paths.Find("/api/todo/v1/todos/{todo_id}/state:close").Post
		if command.Parameters.GetByInAndName("header", "Idempotency-Key") == nil || command.Extensions["x-stego-command"] != true {
			t.Errorf("the command has no Idempotency-Key or no x-stego-command mark: %+v", command)
		}
		for name := range doc.Components.Schemas {
			if strings.HasPrefix(name, "Todo") {
				t.Errorf("the route document has the collection schema %s", name)
			}
		}
		// A service that serves no command and no get or list query over HTTP has no route document.
		ctx.Commands, ctx.Queries = nil, nil
		if data, err := new(Generator).RouteOpenAPIDocument(ctx); err != nil || data != nil {
			t.Errorf("with no route the document is %d bytes, %v; want none", len(data), err)
		}
	})
}

func TestRouteDocumentSecretMembers(t *testing.T) {
	t.Run("ST-SUP-RC32-OC29-T03 With no rest-api, the route document marks a debug_redact request member and a response that holds one", func(t *testing.T) {
		// The context of the command component of a service with no rest-api, whose command messages have
		// debug_redact members (security review of PR #467, I2).
		ctx := routesContext()
		ctx.Inputs = map[string][]byte{"proto/todo.proto": []byte(secretProto)}
		ctx.ComponentConfig, ctx.OutputNamespace = ctx.PeerConfigs["command"], ctx.PeerNamespaces["command"]
		ctx.PeerConfigs, ctx.PeerNamespaces, ctx.Collections = nil, nil, nil
		data, err := new(Generator).RouteOpenAPIDocument(ctx)
		if err != nil {
			t.Fatal(err)
		}
		doc, err := openapi3.NewLoader().LoadFromData(data)
		if err != nil {
			t.Fatal(err)
		}
		if err := doc.Validate(context.Background()); err != nil {
			t.Fatalf("the route document is not valid OpenAPI: %v", err)
		}
		op := doc.Paths.Value("/api/todo/v1/todos/{todo_id}/state:close").Post
		pin := op.RequestBody.Value.Content.Get("application/json").Schema.Value.Properties["pin"].Value
		if pin.Extensions["x-sensitive"] != true || pin.Format != "password" || !pin.WriteOnly {
			t.Errorf("the request member pin has x-sensitive %v, the format %q and writeOnly %t; want true, password and true", pin.Extensions["x-sensitive"], pin.Format, pin.WriteOnly)
		}
		response := op.Responses.Value("200").Value.Content.Get("application/json").Schema.Value
		if response.Extensions["x-sensitive"] != true {
			t.Errorf("the response root of the command, which holds the secret apiKey, has x-sensitive %v; want true", response.Extensions["x-sensitive"])
		}
		reason := op.RequestBody.Value.Content.Get("application/json").Schema.Value.Properties["reason"].Value
		if reason.Extensions["x-sensitive"] != nil || reason.WriteOnly {
			t.Error("the request member reason, which is not debug_redact, is marked a secret")
		}
	})
}

func TestValidationDocument(t *testing.T) {
	g := &Generator{}
	ctx := basicContext()
	ctx.Conventions.RequestValidation = "openapi-schema"
	// A patch too, whose body the middleware checks (security review sec-100, G10).
	ctx.Collections[0].Operations = append(ctx.Collections[0].Operations, types.OpPatch)
	files, _, err := g.Generate(onRuntime(ctx))
	if err != nil {
		t.Fatal(err)
	}
	full := []byte(findFileContent(t, files, "internal/api/openapi.json"))
	if !strings.Contains(string(full), `"patch"`) {
		t.Fatal("the fixture has no patch operation")
	}
	reduced := []byte(findFileContent(t, files, "internal/api/validation.json"))

	t.Run("ST-SUP-RC20-OC21-T06 The middleware's document routes each request as openapi.json does and keeps each body that it checks", func(t *testing.T) {
		// An unused component and an unused response must go; a command operation keeps only its marker.
		var doc map[string]any
		if err := json.Unmarshal(full, &doc); err != nil {
			t.Fatal(err)
		}
		components, _ := doc["components"].(map[string]any)
		schemas, _ := components["schemas"].(map[string]any)
		if schemas == nil {
			schemas = map[string]any{}
			components["schemas"] = schemas
		}
		schemas["Unused"] = map[string]any{"type": "object"}
		paths := doc["paths"].(map[string]any)
		paths["/marked/{id}"] = map[string]any{"post": map[string]any{commandMarker: true, "parameters": []any{map[string]any{"name": "id", "in": "path", "required": true,
			"schema": map[string]any{"type": "string"}}}, "requestBody": map[string]any{"content": map[string]any{
			"application/json": map[string]any{"schema": map[string]any{"type": "object"}}}}, "responses": map[string]any{"200": map[string]any{"description": "ok"}}}}
		extended, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		reducedExtended, err := validationDocument(extended)
		if err != nil {
			t.Fatal(err)
		}
		for _, pair := range [][2][]byte{{full, reduced}, {extended, reducedExtended}} {
			before, after := loadDocument(t, pair[0]), loadDocument(t, pair[1])
			if len(after.Paths.Map()) != len(before.Paths.Map()) {
				t.Fatalf("the document of the middleware has %d paths, openapi.json %d", len(after.Paths.Map()), len(before.Paths.Map()))
			}
			for path, item := range before.Paths.Map() {
				kept := after.Paths.Value(path)
				if kept == nil {
					t.Fatalf("the document of the middleware has no path %s", path)
				}
				for method, op := range item.Operations() {
					keptOp := kept.GetOperation(method)
					if keptOp == nil {
						t.Fatalf("the document of the middleware has no %s %s", method, path)
					}
					if keptOp.Extensions[commandMarker] != op.Extensions[commandMarker] {
						t.Errorf("%s %s: the marker %v, want %v", method, path, keptOp.Extensions[commandMarker], op.Extensions[commandMarker])
					}
					checked := op.RequestBody != nil && op.Extensions[commandMarker] != true && (method == "POST" || method == "PUT" || method == "PATCH")
					if checked {
						want, _ := json.Marshal(op.RequestBody.Value)
						got, _ := json.Marshal(keptOp.RequestBody)
						if keptOp.RequestBody == nil || string(want) != string(mustJSON(t, keptOp.RequestBody.Value)) {
							t.Errorf("%s %s: the request body %s, want %s", method, path, got, want)
						}
					} else if keptOp.RequestBody != nil {
						t.Errorf("%s %s: the middleware does not check it, but its document keeps its body", method, path)
					}
					var wantParameters openapi3.Parameters
					for _, parameter := range op.Parameters {
						if parameter.Value.In == "path" || (parameter.Value.In == "header" && parameter.Value.Name == "Idempotency-Key") {
							wantParameters = append(wantParameters, parameter)
						}
					}
					if string(mustJSON(t, wantParameters)) != string(mustJSON(t, keptOp.Parameters)) {
						t.Errorf("%s %s: the parameters %s, want those of the path and Idempotency-Key %s", method, path, mustJSON(t, keptOp.Parameters), mustJSON(t, wantParameters))
					}
					if header := op.Parameters.GetByInAndName(openapi3.ParameterInHeader, "Idempotency-Key"); header != nil &&
						keptOp.Parameters.GetByInAndName(openapi3.ParameterInHeader, "Idempotency-Key") == nil {
						t.Errorf("%s %s: the document of the middleware drops the header Idempotency-Key", method, path)
					}
					if keptOp.Responses.Len() != 1 || keptOp.Responses.Default() == nil {
						t.Errorf("%s %s: the document keeps responses that the middleware does not read", method, path)
					}
				}
			}
			if after.Components != nil && after.Components.Schemas["Unused"] != nil {
				t.Error("the document of the middleware keeps a component that nothing names")
			}
			// Each request goes to the same route on both documents.
			for path, item := range before.Paths.Map() {
				for method := range item.Operations() {
					url := strings.NewReplacer("{", "", "}", "").Replace(path)
					a, b := findRoute(t, pair[0], method, url), findRoute(t, pair[1], method, url)
					if a != b {
						t.Errorf("%s %s routes to %s on openapi.json and to %s on the document of the middleware", method, url, a, b)
					}
				}
			}
		}
		if len(reduced) >= len(full) {
			t.Errorf("the document of the middleware has %d bytes, openapi.json %d", len(reduced), len(full))
		}
	})

	t.Run("ST-SUP-RC20-OC21-T08 The generation refuses a document of the middleware that does not load, validate or route", func(t *testing.T) {
		for name, spec := range map[string]string{
			"no version of the info":      `{"openapi":"3.0.3","info":{"title":"x"},"paths":{}}`,
			"an undefined path parameter": `{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{"/a/{id}":{"post":{"responses":{"default":{"description":"d"}}}}}}`,
			"a reference to no component": `{"openapi":"3.0.3","info":{"title":"x","version":"1"},"paths":{"/a":{"post":{"requestBody":{"content":{"application/json":{"schema":{"$ref":"#/components/schemas/Missing"}}}},"responses":{"default":{"description":"d"}}}}}}`,
		} {
			if _, err := validationDocument([]byte(spec)); err == nil || !strings.Contains(err.Error(), "the document of the validation middleware") {
				t.Errorf("%s: validationDocument gave %v, want the refusal of the document", name, err)
			}
		}
		if _, err := validationDocument(full); err != nil {
			t.Fatalf("the document of the fixture is refused: %v", err)
		}
	})

	t.Run("ST-SUP-RC20-OC21-T07 The middleware loads its document in a goroutine and panics before main listens when it does not load", func(t *testing.T) {
		source := findFileContent(t, files, "internal/api/validation.go")
		for _, want := range []string{"//go:embed validation.json", "go func() { loaded <- loadValidationRouter() }()",
			"result := <-loaded", "panic(result.failure)", "return validationHandler(result.router, next)"} {
			if !strings.Contains(source, want) {
				t.Errorf("validation.go does not hold %q", want)
			}
		}
		start := strings.Index(source, "func NewValidationMiddleware()")
		wait := strings.Index(source, "result := <-loaded")
		returned := strings.Index(source[start:], "return func(next http.Handler) http.Handler {")
		if start < 0 || returned < 0 || wait < start+returned {
			t.Error("NewValidationMiddleware waits for the load before it gives the middleware")
		}
	})
}

// loadDocument loads and validates an OpenAPI document as the middleware does.
func loadDocument(t *testing.T, data []byte) *openapi3.T {
	t.Helper()
	doc, err := openapi3.NewLoader().LoadFromData(data)
	if err != nil {
		t.Fatal(err)
	}
	doc.Servers = nil
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return doc
}

// findRoute gives the path and method of the route that the legacy router of the document finds for the request,
// or the error.
func findRoute(t *testing.T, data []byte, method, url string) string {
	t.Helper()
	router, err := legacyrouter.NewRouter(loadDocument(t, data))
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(method, url, nil)
	route, _, err := router.FindRoute(request)
	if err != nil {
		return "error: " + err.Error()
	}
	return route.Method + " " + route.Path
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestDocumentVersion(t *testing.T) {
	t.Run("ST-SUP-RC20-OC53-T02 Each OpenAPI document states the version that the declaration gives its API, or the first of its major version", func(t *testing.T) {
		for _, c := range []struct {
			base, stated string
			earlier      []types.EarlierVersion
			version      int
			want         string
		}{
			{base: "/api/v1", want: "1.0.0"},
			{base: "/api/v1", stated: "1.4.7", want: "1.4.7"},
			{base: "/api/v2", want: "2.0.0"},
			{base: "/api/v2", stated: "2.3.0", earlier: []types.EarlierVersion{{Version: 1, APIVersion: "1.4.7"}}, want: "2.3.0"},
			{base: "/api/v2", stated: "2.3.0", earlier: []types.EarlierVersion{{Version: 1, APIVersion: "1.4.7"}}, version: 1, want: "1.4.7"},
			{base: "/api/v2", stated: "2.3.0", earlier: []types.EarlierVersion{{Version: 1}}, version: 1, want: "1.0.0"},
		} {
			ctx := onRuntime(routesContext())
			ctx.BasePath, ctx.APIVersion, ctx.EarlierVersions = c.base, c.stated, c.earlier
			file, err := serviceOpenAPIFile(ctx, c.version)
			if err != nil {
				t.Fatal(err)
			}
			var document struct{ Info openAPIInfo }
			if err := json.Unmarshal(file.Bytes(), &document); err != nil {
				t.Fatal(err)
			}
			if document.Info.Version != c.want {
				t.Errorf("version %d of %s with api_version %q states %q, want %q", c.version, c.base, c.stated, document.Info.Version, c.want)
			}
		}
	})
}
