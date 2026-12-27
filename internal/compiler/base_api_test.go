package compiler

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/types"
)

// userManagementDocument gives the OpenAPI document of examples/user-management after edit changed it. edit gets the
// decoded document.
func userManagementDocument(t *testing.T, edit func(document map[string]any)) map[string][]byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "examples", "user-management", "out", "internal", "api", "openapi.json"))
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(document)
	}
	if data, err = json.Marshal(document); err != nil {
		t.Fatal(err)
	}
	return map[string][]byte{"internal/api/openapi.json": data}
}

// at gives the value at the keys of a decoded document.
func at(t *testing.T, value map[string]any, keys ...string) map[string]any {
	t.Helper()
	for _, key := range keys {
		next, there := value[key].(map[string]any)
		if !there {
			t.Fatalf("the document has no %s of %s", key, strings.Join(keys, " "))
		}
		value = next
	}
	return value
}

func TestAPIFaults(t *testing.T) {
	const (
		organizations = "/api/user-mgmt/v1/organizations"
		organization  = "/api/user-mgmt/v1/organizations/{id}"
		users         = "/api/user-mgmt/v1/organizations/{org_id}/users"
		user          = "/api/user-mgmt/v1/organizations/{org_id}/users/{id}"
	)
	schema := func(t *testing.T, d map[string]any, keys ...string) map[string]any {
		return at(t, d, append([]string{"components", "schemas"}, keys...)...)
	}
	withRequired := func(value map[string]any, edit func([]any) []any) {
		required, _ := value["required"].([]any)
		value["required"] = edit(required)
	}
	drop := func(name string) func([]any) []any {
		return func(values []any) []any {
			var out []any
			for _, value := range values {
				if value != name {
					out = append(out, value)
				}
			}
			return out
		}
	}
	// rename gives the member email of a schema the name mail, with email as an old name of it.
	rename := func(t *testing.T, d map[string]any, names ...string) {
		for _, name := range names {
			email := schema(t, d, name, "properties", "email")
			old := maps.Clone(email)
			old["deprecated"], old["x-stego-old-name-of"] = true, "mail"
			schema(t, d, name, "properties")["mail"], schema(t, d, name, "properties")["email"] = email, old
			withRequired(schema(t, d, name), func(required []any) []any { return append(drop("email")(required), "mail") })
		}
	}
	for _, c := range []struct {
		name string
		// base and head edit the document of each side; nil leaves it.
		base, head func(t *testing.T, d map[string]any)
		// want holds the texts that the faults must hold, one fault for each; none means that the head is accepted.
		want []string
	}{
		{name: "the same document"},
		{name: "a new text of each description, a new title and a new version of the document", head: func(t *testing.T, d map[string]any) {
			at(t, d, "info")["version"] = "9.9.9"
			at(t, d, "paths", organizations, "get")["summary"] = "Another summary"
			schema(t, d, "User", "properties", "email")["description"] = "Another text"
		}},
		{name: "a new operation, an optional parameter, a member of an answer and an optional member of a request", head: func(t *testing.T, d map[string]any) {
			at(t, d, "paths")["/api/user-mgmt/v1/teams"] = map[string]any{"get": map[string]any{"operationId": "listTeams", "responses": map[string]any{}}}
			list := at(t, d, "paths", organizations, "get")
			list["parameters"] = append(list["parameters"].([]any), map[string]any{"name": "color", "in": "query", "schema": map[string]any{"type": "string"}})
			schema(t, d, "User", "properties")["phone"] = map[string]any{"type": "string"}
			schema(t, d, "UserCreateRequest", "properties")["phone"] = map[string]any{"type": "string"}
		}},
		{name: "a member marked deprecated, a longer text, a new value of an enum and an error that is gone", head: func(t *testing.T, d map[string]any) {
			for _, name := range []string{"User", "UserCreateRequest"} {
				schema(t, d, name, "properties", "email")["deprecated"] = true
				schema(t, d, name, "properties", "email")["maxLength"] = 400
				role := schema(t, d, name, "properties", "role")
				role["enum"] = append(role["enum"].([]any), "owner")
			}
			delete(at(t, d, "paths", organization, "get", "responses"), "404")
		}},
		{name: "a member that a request may now leave out", head: func(t *testing.T, d map[string]any) {
			withRequired(schema(t, d, "UserCreateRequest"), drop("role"))
		}},
		{name: "another name of a path parameter", head: func(t *testing.T, d map[string]any) {
			paths := at(t, d, "paths")
			paths["/api/user-mgmt/v1/organizations/{organization}/users"] = paths[users]
			delete(paths, users)
			for _, method := range []string{"get", "post"} {
				for _, parameter := range at(t, d, "paths", "/api/user-mgmt/v1/organizations/{organization}/users", method)["parameters"].([]any) {
					if p := parameter.(map[string]any); p["name"] == "org_id" && p["in"] == "path" {
						p["name"] = "organization"
					}
				}
			}
		}},
		{name: "a second name of a required member, with one of the two required", head: func(t *testing.T, d map[string]any) {
			create := schema(t, d, "UserCreateRequest")
			create["properties"].(map[string]any)["mail"] = map[string]any{"type": "string"}
			withRequired(create, drop("email"))
			create["anyOf"] = []any{map[string]any{"required": []any{"email"}}, map[string]any{"required": []any{"mail"}}}
		}},
		{name: "a new major version in place of the old one", head: func(t *testing.T, d map[string]any) {
			paths := at(t, d, "paths")
			for path, item := range paths {
				if strings.Contains(path, "/v1/") {
					paths[strings.Replace(path, "/v1/", "/v2/", 1)] = item
					delete(paths, path)
				}
			}
		}, want: []string{"the API no longer serves an operation: DELETE /api/user-mgmt/v1/organizations/{id}"}},
		{name: "an operation that is gone", head: func(t *testing.T, d map[string]any) {
			delete(at(t, d, "paths", organization), "delete")
		}, want: []string{"the API no longer serves an operation: DELETE " + organization}},
		{name: "another operation ID", head: func(t *testing.T, d map[string]any) {
			at(t, d, "paths", organization, "get")["operationId"] = "readOrg"
		}, want: []string{`the operation ID readOrganizations, from which a generated client names its method, is now "readOrg": GET ` + organization}},
		{name: "a parameter that is gone, and a parameter that is new and required", head: func(t *testing.T, d map[string]any) {
			list := at(t, d, "paths", organizations, "get")
			for _, parameter := range list["parameters"].([]any) {
				if p := parameter.(map[string]any); p["name"] == "orderBy" {
					p["name"], p["required"] = "sort", true
				}
			}
		}, want: []string{"the new parameter sort is required", "the parameter orderBy is gone"}},
		{name: "a field that search no longer takes", base: func(t *testing.T, d map[string]any) {
			at(t, d, "paths", organizations, "get")["parameters"] = []any{map[string]any{"name": "search", "in": "query", "schema": map[string]any{"type": "string"}, "x-stego-fields": []any{"name", "description"}}}
		}, head: func(t *testing.T, d map[string]any) {
			at(t, d, "paths", organizations, "get")["parameters"] = []any{map[string]any{"name": "search", "in": "query", "schema": map[string]any{"type": "string"}, "x-stego-fields": []any{"name"}}}
		}, want: []string{"the parameter search no longer takes the field description"}},
		{name: "a member that is gone from each answer and each request", head: func(t *testing.T, d map[string]any) {
			for _, name := range []string{"Organization", "OrganizationCreateRequest"} {
				delete(schema(t, d, name, "properties"), "description")
			}
		}, want: []string{"a request no longer takes the member OrganizationCreateRequest.description", "an answer no longer gives the member Organization.description"}},
		{name: "a member that a patch no longer takes", head: func(t *testing.T, d map[string]any) {
			delete(schema(t, d, "OrgUsersPatchRequest", "properties"), "role")
		}, want: []string{"a request no longer takes the member OrgUsersPatchRequest.role: PATCH " + user}},
		{name: "a member that an answer no longer shows, as its field became a secret", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "User", "properties", "email")["writeOnly"] = true
		}, want: []string{"an answer no longer gives the member User.email"}},
		{name: "a member that an answer may leave out", head: func(t *testing.T, d map[string]any) {
			withRequired(schema(t, d, "User"), drop("email"))
		}, want: []string{"an answer no longer always gives the member User.email"}},
		{name: "a member that a request must now give, and a new one", head: func(t *testing.T, d map[string]any) {
			create := schema(t, d, "UserCreateRequest")
			create["properties"].(map[string]any)["phone"] = map[string]any{"type": "string"}
			withRequired(create, func(v []any) []any { return append(v, "phone", "metadata") })
		}, want: []string{"a request must now give the member UserCreateRequest.metadata", "a request must now give the new member phone of UserCreateRequest"}},
		{name: "another type", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "OrgSetting", "properties", "generation")["type"] = "string"
		}, want: []string{"the type of the member OrgSetting.generation changed from integer (int64) to string (int64)"}},
		{name: "a wider integer in an answer", base: func(t *testing.T, d map[string]any) {
			schema(t, d, "OrgSetting", "properties", "generation")["format"] = "int32"
		}, want: []string{"the type of the member OrgSetting.generation changed from integer (int32) to integer (int64)"}},
		{name: "a wider integer whose bounds are still those of int32", base: func(t *testing.T, d map[string]any) {
			for _, name := range []string{"OrgSetting", "OrgSettingCreateRequest"} {
				schema(t, d, name, "properties")["generation"] = map[string]any{"type": "integer", "format": "int32"}
			}
		}, head: func(t *testing.T, d map[string]any) {
			for _, name := range []string{"OrgSetting", "OrgSettingCreateRequest"} {
				schema(t, d, name, "properties")["generation"] = map[string]any{"type": "integer", "format": "int64", "minimum": -2147483648, "maximum": 2147483647}
			}
		}},
		{name: "a value of an enum that a request no longer takes", head: func(t *testing.T, d map[string]any) {
			role := schema(t, d, "UserCreateRequest", "properties", "role")
			role["enum"] = drop("viewer")(role["enum"].([]any))
		}, want: []string{"the member UserCreateRequest.role no longer takes the value viewer"}},
		{name: "narrower limits, a pattern and a default", base: func(t *testing.T, d map[string]any) {
			schema(t, d, "UserCreateRequest", "properties", "role")["default"] = "member"
		}, head: func(t *testing.T, d map[string]any) {
			create := schema(t, d, "UserCreateRequest", "properties")
			create["email"].(map[string]any)["maxLength"] = 100
			create["email"].(map[string]any)["pattern"] = "@"
			create["display_name"].(map[string]any)["minLength"] = 2
			create["role"].(map[string]any)["default"] = "viewer"
		}, want: []string{
			`the default of the member UserCreateRequest.role changed from "member" to "viewer"`,
			"the limit maxLength of the member UserCreateRequest.email is now narrower: 100",
			"the limit minLength of the member UserCreateRequest.display_name is now narrower: 2",
			"the member UserCreateRequest.email must now match another pattern",
		}},
		{name: "a member that a write can no longer change", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "OrgUsersPatchRequest", "properties", "role")["x-kept"] = true
		}, want: []string{"the member OrgUsersPatchRequest.role can no longer be changed"}},
		{name: "a member of an answer that can now be null", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "User", "properties", "email")["nullable"] = true
		}, want: []string{"the member User.email can now be null"}},
		{name: "another status of success", head: func(t *testing.T, d map[string]any) {
			responses := at(t, d, "paths", organizations, "post", "responses")
			responses["200"] = responses["201"]
			delete(responses, "201")
		}, want: []string{"the answer 201 is gone: POST " + organizations}},
		{name: "a header of an answer that is gone", head: func(t *testing.T, d map[string]any) {
			delete(at(t, d, "paths", organizations, "post", "responses", "201", "headers"), "Authz-Revocation")
		}, want: []string{"the answer 201 no longer has the header Authz-Revocation"}},
		{name: "a new name beside the old one", head: func(t *testing.T, d map[string]any) {
			rename(t, d, "User", "UserCreateRequest")
		}},
		{name: "a second new name", base: func(t *testing.T, d map[string]any) {
			rename(t, d, "User", "UserCreateRequest")
		}, head: func(t *testing.T, d map[string]any) {
			rename(t, d, "User", "UserCreateRequest")
			for _, name := range []string{"User", "UserCreateRequest"} {
				members := schema(t, d, name, "properties")
				members["address"] = maps.Clone(members["mail"].(map[string]any))
				members["mail"].(map[string]any)["x-stego-old-name-of"], members["email"].(map[string]any)["x-stego-old-name-of"] = "address", "address"
				withRequired(schema(t, d, name), func(required []any) []any { return append(drop("mail")(required), "address") })
			}
		}},
		{name: "a new name with no old one", head: func(t *testing.T, d map[string]any) {
			rename(t, d, "UserCreateRequest")
			delete(schema(t, d, "UserCreateRequest", "properties"), "email")
		}, want: []string{"a request must now give the new member mail of UserCreateRequest", "a request no longer takes the member UserCreateRequest.email"}},
		{name: "an old name that only an optional member had", base: func(t *testing.T, d map[string]any) {
			withRequired(schema(t, d, "UserCreateRequest"), drop("email"))
		}, head: func(t *testing.T, d map[string]any) {
			rename(t, d, "UserCreateRequest")
		}, want: []string{"a request must now give the new member mail of UserCreateRequest"}},
		{name: "a member that becomes a name of another one", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "User", "properties", "email")["x-stego-old-name-of"] = "role"
		}, want: []string{"the member User.email and the member User.role no longer hold what they held"}},
		{name: "a default that a member with two names keeps", base: func(t *testing.T, d map[string]any) {
			schema(t, d, "UserCreateRequest", "properties", "email")["default"] = "none"
		}, head: func(t *testing.T, d map[string]any) {
			schema(t, d, "UserCreateRequest", "properties", "email")["x-stego-default"] = "none"
		}},
		{name: "a default that a member with two names loses", base: func(t *testing.T, d map[string]any) {
			schema(t, d, "UserCreateRequest", "properties", "email")["default"] = "none"
		}, head: func(t *testing.T, d map[string]any) {
			schema(t, d, "UserCreateRequest", "properties", "email")["x-stego-default"] = "other"
		}, want: []string{"the default of the member UserCreateRequest.email changed"}},
		{name: "a key that stego does not know", head: func(t *testing.T, d map[string]any) {
			schema(t, d, "User", "properties", "email")["uniqueItems"] = true
		}, want: []string{"the key uniqueItems of the member User.email changed, and stego cannot tell that the change is safe"}},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			side := func(edit func(*testing.T, map[string]any)) *ServiceAPI {
				return &ServiceAPI{Documents: userManagementDocument(t, func(d map[string]any) {
					if edit != nil {
						edit(t, d)
					}
				})}
			}
			faults, _, err := APIFaults(side(c.base), side(c.head), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(faults) != len(c.want) {
				t.Fatalf("got %d faults, want %d: %+v", len(faults), len(c.want), faults)
			}
			for i, want := range c.want {
				if faults[i].Rule != BaseAPIRule || !strings.HasPrefix(faults[i].Message, want) || !strings.Contains(faults[i].Message, apiRemedy) {
					t.Errorf("fault %d is %s %q, want it to start with %q and to end with the remedy", i, faults[i].Rule, faults[i].Message, want)
				}
			}
		})
	}
}

func TestAPIBreaks(t *testing.T) {
	service := func(t *testing.T, breaks []types.APIBreak, edit func(d map[string]any)) *ServiceAPI {
		return newServiceAPI(&types.ServiceDeclaration{APIBreaks: breaks, Collections: []types.Collection{{Name: "org-users", Entity: "User"}, {Name: "all-users", Entity: "User"}, {Name: "organizations", Entity: "Organization"}}},
			userManagementDocument(t, edit), nil)
	}
	withoutRole := func(d map[string]any) {
		schemas := d["components"].(map[string]any)["schemas"].(map[string]any)
		for _, name := range []string{"User", "UserCreateRequest", "OrgUsersPatchRequest"} {
			delete(schemas[name].(map[string]any)["properties"].(map[string]any), "role")
		}
		delete(d["paths"].(map[string]any)["/api/user-mgmt/v1/organizations/{id}"].(map[string]any), "delete")
	}
	role := types.APIBreak{Field: "User.role", Reason: "it shows a private value"}
	remove := types.APIBreak{Operation: "DELETE /api/user-mgmt/v1/organizations/{id}", Reason: "it deletes the rows of others"}
	for _, c := range []struct {
		name       string
		base, head []types.APIBreak
		// faults are the subjects of the faults, and notes how many entries let a change pass.
		faults []string
		notes  int
	}{
		{"with no entry, the field and the operation are faults", nil, nil, []string{"User.role", "User.role", "User.role", "."}, 0},
		{"an entry lets its field go from each answer and each request, and nothing else", nil, []types.APIBreak{role}, []string{"."}, 1},
		{"an entry lets its operation go, and nothing else", nil, []types.APIBreak{remove}, []string{"User.role", "User.role", "User.role"}, 1},
		{"both entries", nil, []types.APIBreak{role, remove}, nil, 2},
		{"an entry that the base holds already lets nothing go", []types.APIBreak{role}, []types.APIBreak{role, remove}, []string{"User.role", "User.role", "User.role"}, 1},
		{"an entry that names no change is a fault", nil, []types.APIBreak{role, remove, {Field: "User.email", Reason: "a slip"}}, []string{"."}, 2},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			faults, notes, err := APIFaults(service(t, c.base, nil), service(t, c.head, withoutRole), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, fault := range faults {
				got = append(got, fault.Entity+"."+fault.Field)
			}
			slices.Sort(got)
			want := slices.Clone(c.faults)
			slices.Sort(want)
			if !slices.Equal(got, want) || len(notes) != c.notes {
				t.Fatalf("got the faults %+v and the notes %q, want faults of %v and %d notes", faults, notes, want, c.notes)
			}
		})
	}
}

// shopProto is the proto file of the gRPC tests.
const shopProto = `syntax = "proto3";
package shop.v1;
service Orders {
  rpc Close(CloseRequest) returns (CloseResponse);
  rpc Watch(CloseRequest) returns (stream CloseResponse);
}
message CloseRequest {
  string id = 1;
  int32 count = 2;
  oneof reason { string note = 3; Code code = 4; }
}
message CloseResponse { repeated Line lines = 1; map<string, Line> by_id = 2; }
message Line { string name = 1; Code code = 2; }
enum Code { CODE_UNSPECIFIED = 0; CODE_LATE = 1; }
`

func TestAPIBreaksOfAParameter(t *testing.T) {
	// Each operation of the head asks for the header, as each one of a service with tenants does, and one asks for more.
	head := func(d map[string]any) {
		for _, path := range d["paths"].(map[string]any) {
			for method, operation := range path.(map[string]any) {
				if operation, ok := operation.(map[string]any); ok && method != "parameters" {
					given, _ := operation["parameters"].([]any)
					operation["parameters"] = append(slices.Clone(given), map[string]any{"name": "Stego-Tenant", "in": "header", "required": true, "schema": map[string]any{"type": "string"}})
				}
			}
		}
		list := d["paths"].(map[string]any)["/api/user-mgmt/v1/organizations"].(map[string]any)["get"].(map[string]any)
		list["parameters"] = append(list["parameters"].([]any), map[string]any{"name": "sort", "in": "query", "required": true, "schema": map[string]any{"type": "string"}})
	}
	api := func(t *testing.T, breaks []types.APIBreak, edit func(d map[string]any)) *ServiceAPI {
		return newServiceAPI(&types.ServiceDeclaration{APIBreaks: breaks}, userManagementDocument(t, edit), nil)
	}
	entry := types.APIBreak{Parameter: "Stego-Tenant", Reason: "each request names its tenant from this release on"}
	for _, c := range []struct {
		name       string
		base, head []types.APIBreak
		faults     []string
		notes      int
	}{
		{"with no entry, each new parameter is one fault that gives the entry to write", nil, nil, []string{"the new parameter Stego-Tenant is required", "the new parameter sort is required"}, 0},
		{"an entry lets its parameter pass on each operation, and no other one", nil, []types.APIBreak{entry}, []string{"the new parameter sort is required"}, 1},
		{"an entry that the base holds already lets no parameter pass", []types.APIBreak{entry}, []types.APIBreak{entry}, []string{"the new parameter Stego-Tenant is required", "the new parameter sort is required"}, 0},
		{"an entry for a parameter that does not change is a fault", nil, []types.APIBreak{entry, {Parameter: "size", Reason: "a slip"}}, []string{"the entry of api_breaks for the parameter size names no change", "the new parameter sort is required"}, 1},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			faults, notes, err := APIFaults(api(t, c.base, nil), api(t, c.head, head), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(faults) != len(c.faults) || len(notes) != c.notes {
				t.Fatalf("got the faults %+v and the notes %q, want %q and %d notes", faults, notes, c.faults, c.notes)
			}
			for i, want := range c.faults {
				if !strings.HasPrefix(faults[i].Message, want) {
					t.Errorf("fault %d is %q, want %q", i, faults[i].Message, want)
				}
				if name, ok := strings.CutPrefix(want, "the new parameter "); ok && !strings.Contains(faults[i].Message, `api_breaks: [{parameter: "`+strings.TrimSuffix(name, " is required")+`", reason: `) {
					t.Errorf("fault %d gives no entry to write: %q", i, faults[i].Message)
				}
			}
			for _, note := range notes {
				if !strings.Contains(note, "the parameter Stego-Tenant") || !strings.Contains(note, entry.Reason) {
					t.Errorf("the note is %q", note)
				}
			}
		})
	}
}

func TestAPIFaultsGRPC(t *testing.T) {
	served := func(t *testing.T, component, source string, methods ...string) *ServiceAPI {
		t.Helper()
		service := &types.ServiceDeclaration{Overrides: map[string]any{component: map[string]any{
			"proto_files": []any{map[string]any{"path": "proto/shop.proto", "import_path": "shop/v1/shop.proto"}}}}}
		for _, method := range methods {
			service.Commands = append(service.Commands, types.Command{Name: method, Method: method})
		}
		got, err := serviceMethods(service, func(string) ([]byte, error) { return []byte(source), nil })
		if err != nil {
			t.Fatal(err)
		}
		return &ServiceAPI{Methods: got}
	}
	replaced := func(pairs ...string) string { return strings.NewReplacer(pairs...).Replace(shopProto) }
	for _, c := range []struct {
		name, head string
		want       []string
	}{
		{"the same file", shopProto, nil},
		{"a new method, field, message and value of an enum", replaced("service Orders {", "service Orders {\n rpc Open(CloseRequest) returns (New);", "message Line {", "message New {}\nmessage Line { bool new = 9;", "CODE_LATE = 1;", "CODE_LATE = 1; CODE_LOST = 2;"), nil},
		{"a method that is gone", replaced("  rpc Watch(CloseRequest) returns (stream CloseResponse);\n", ""), []string{"the API no longer serves a gRPC method: shop.v1.Orders/Watch"}},
		{"another package", replaced("package shop.v1;", "package shop.v2;"), []string{"the API no longer serves a gRPC method: shop.v1.Orders/Close, shop.v1.Orders/Watch"}},
		{"a stream that is one answer now", replaced("(stream CloseResponse)", "(CloseResponse)"), []string{"a gRPC method that was a stream of the server is now one request and one answer"}},
		{"a field that is gone, also with its number reserved", replaced("message Line { string name = 1;", "message Line { reserved 1;"), []string{"the field name (number 1) of the message shop.v1.Line is gone: shop.v1.Orders/Close, shop.v1.Orders/Watch"}},
		{"a field with a new name", replaced("string id = 1;", "string order_id = 1;"), []string{"the field id (number 1) of the message shop.v1.CloseRequest is now named order_id, in JSON orderId"}},
		{"a field of another type, also a wider one", replaced("int32 count = 2;", "int64 count = 2;"), []string{"the field count (number 2) of the message shop.v1.CloseRequest changed from int32 to int64"}},
		{"a list that is one value now", replaced("repeated Line lines", "Line lines"), []string{"the field lines (number 1) of the message shop.v1.CloseResponse changed from repeated shop.v1.Line to shop.v1.Line"}},
		{"a field out of its oneof", replaced("oneof reason { string note = 3; Code code = 4; }", "string note = 3; oneof reason { Code code = 4; }"), []string{"the field note (number 3) of the message shop.v1.CloseRequest moved from the oneof reason to no oneof"}},
		{"a value of an enum that is gone, and another number", replaced("CODE_LATE = 1;", "CODE_LATE = 2;"), []string{"the value CODE_LATE (number 1) of the enum shop.v1.Code now has the number 2"}},
		{"another message of the answer", replaced("rpc Close(CloseRequest) returns (CloseResponse);", "rpc Close(CloseRequest) returns (Line);"), []string{"the message of the answer changed from shop.v1.CloseResponse to shop.v1.Line: shop.v1.Orders/Close"}},
	} {
		t.Run("ST-GEN-INV46-T "+c.name, func(t *testing.T) {
			faults, _, err := APIFaults(served(t, grpcProcessComponent, shopProto), served(t, grpcProcessComponent, c.head), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if len(faults) != len(c.want) {
				t.Fatalf("got %d faults, want %d: %+v", len(faults), len(c.want), faults)
			}
			for i, want := range c.want {
				if faults[i].Rule != BaseAPIRule || !strings.HasPrefix(faults[i].Message, want) {
					t.Errorf("fault %d is %s %q, want it to start with %q", i, faults[i].Rule, faults[i].Message, want)
				}
			}
		})
	}
	t.Run("ST-GEN-INV46-T grpc-application serves the methods that a command or a query names, and no other", func(t *testing.T) {
		base := served(t, grpcComponent, shopProto, "shop.v1.Orders/Close")
		if len(base.Methods) != 1 || base.Methods[0].Name != "shop.v1.Orders/Close" {
			t.Fatalf("the API holds the methods %+v, want shop.v1.Orders/Close alone", base.Methods)
		}
		faults, _, err := APIFaults(base, served(t, grpcComponent, shopProto, "shop.v1.Orders/Watch"), time.Now())
		if err != nil || len(faults) != 1 || !strings.HasPrefix(faults[0].Message, "the API no longer serves a gRPC method: shop.v1.Orders/Close") {
			t.Fatalf("a command that is no longer served gave %+v, %v", faults, err)
		}
	})
}

func TestBaseReleaseOfAnEarlierStego(t *testing.T) {
	t.Run("ST-GEN-INV46-T The release at the base is read also with a setting that this STEGO no longer has", func(t *testing.T) {
		base := []byte("kind: service\nname: notes\narchetype: rest-crud\ntenancy:\n  claim: org_id\n  provisioning: {resource_type: service, provision: provision, retire: retire}\n")
		state, declared, err := baseRelease(BaseSource{Ref: "main", Commit: "c0ffee", Declaration: base, Record: recordFor(base)})
		if err != nil || state == nil || declared == nil || declared.Name != "notes" {
			t.Fatalf("the release gave %v, %v and %v", state, declared, err)
		}
	})
}
