package servicecheck

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// at sends one request to a path under /api/todo, so the caller of it gives the version.
func (s *service) at(c caller, method, path, key, body string) reply {
	s.t.Helper()
	request, err := http.NewRequest(method, s.base+"/api/todo"+path, strings.NewReader(body))
	must(s.t, err)
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	if !c.tenant.IsZero() {
		request.Header.Set(tenant.Header, c.tenant.ID())
	}
	if key != "" {
		request.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		// The change names the version that its caller reads. A row that the caller cannot read has the version 1 for it.
		version := `"1"`
		if read := s.at(c, http.MethodGet, path, "", ""); read.status == http.StatusOK {
			version = read.header.Get("ETag")
		}
		request.Header.Set("If-Match", version)
	}
	response, err := (&http.Client{Timeout: 30 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(request)
	must(s.t, err)
	defer response.Body.Close()
	r := reply{status: response.StatusCode, header: response.Header}
	var data json.RawMessage
	if err := json.NewDecoder(response.Body).Decode(&data); err == nil {
		r.body = data
	}
	return r
}

// members gives the JSON object of the answer.
func (r reply) members(t *testing.T) map[string]any {
	t.Helper()
	var members map[string]any
	if err := json.Unmarshal(r.body, &members); err != nil {
		t.Fatalf("the answer %s is no JSON object: %v", r, err)
	}
	return members
}

func TestAPIVersions(t *testing.T) {
	s := start(t)
	c := s.as("u1", "tenant-versions")
	want := func(t *testing.T, r reply, status int) reply {
		t.Helper()
		if r.status != status {
			t.Fatalf("the answer is %s, want %d", r, status)
		}
		return r
	}
	t.Run("ST-DECL-INV129-T One binary serves both versions, and each shows its own fields and operations", func(t *testing.T) {
		// Version 1 as before: each field, and links to version 1.
		created := want(t, s.at(c, "POST", "/v1/todos", "V1", `{"title":"old","done":true,"note":"kept","color":"red","label":"first"}`), 201)
		old := created.members(t)
		id, _ := old["id"].(string)
		if old["done"] != true || old["note"] != "kept" || old["label"] != "first" || old["tag"] != "first" || old["kind"] != "Todo" || old["href"] != "/api/todo/v1/todos/"+id {
			t.Fatalf("version 1 gave %s", created)
		}
		if created.header.Get("Deprecation") != "@1799539200" || created.header.Get("Sunset") != "Thu, 01 Jul 2027 00:00:00 GMT" || !strings.Contains(created.header.Get("Link"), "</api/todo/v1/openapi>") {
			t.Errorf("version 1 has the headers %v", created.header)
		}
		s.relate(c, "todo", id, "owner")
		// Version 2 shows the same row with no done and no note.
		read := want(t, s.at(c, "GET", "/v2/tasks/"+id, "", ""), 200)
		if m := read.members(t); m["done"] != nil || m["note"] != nil || m["title"] != "old" || m["color"] != "red" || m["tag"] != "first" || m["label"] != nil || m["kind"] != "Task" || m["href"] != "/api/todo/v2/tasks/"+id {
			t.Fatalf("version 2 gave %s", read)
		}
		if read.header.Get("Deprecation") != "" || read.header.Get("Sunset") != "" {
			t.Errorf("version 2 has the headers %v", read.header)
		}
		// Version 1 has the row at both addresses of its entity, and version 2 at the present one.
		if m := want(t, s.at(c, "GET", "/v1/tasks/"+id, "", ""), 200).members(t); m["kind"] != "Task" || m["note"] != "kept" || m["href"] != "/api/todo/v1/tasks/"+id {
			t.Errorf("version 1 gave at the present address %v", m)
		}
		if link := created.header.Values("Link"); !slices.Contains(link, "</api/todo/v1/tasks>; rel=\"successor-version\"") {
			t.Errorf("version 1 gave the links %q", link)
		}
		want(t, s.at(c, "GET", "/v2/todos/"+id, "", ""), 404)
		want(t, s.at(c, "POST", "/v2/todos", "V2o", `{"title":"new"}`), 404)
		// Version 2 refuses each of them, in the body and in a list.
		for _, r := range []reply{
			s.at(c, "POST", "/v2/tasks", "V2a", `{"title":"new","note":"x"}`),
			s.at(c, "POST", "/v2/tasks", "V2b", `{"title":"new","done":true}`),
			s.at(c, "PUT", "/v2/tasks/"+id, "", `{"title":"new","done":false}`),
			s.at(c, "PATCH", "/v2/tasks/"+id, "V2c", `{"note":"x"}`),
			s.at(c, "PATCH", "/v2/tasks/"+id, "V2d", `{"color":"blue"}`),
			s.at(c, "POST", "/v2/tasks", "V2l", `{"title":"new","label":"x"}`),
			s.at(c, "PUT", "/v2/tasks/"+id, "", `{"title":"new","label":"first","tag":"first"}`),
			s.at(c, "PATCH", "/v2/tasks/"+id, "V2m", `{"label":"x"}`),
			s.at(c, "GET", "/v2/tasks?fields=label", "", ""),
			s.at(c, "GET", "/v2/tasks?orderBy=label", "", ""),
			s.at(c, "GET", "/v2/tasks?search=label%3D%27first%27", "", ""),
			s.at(c, "GET", "/v2/tasks?fields=note", "", ""),
			s.at(c, "GET", "/v2/tasks?orderBy=note", "", ""),
			s.at(c, "GET", "/v2/tasks?search=done%3Dtrue", "", ""),
		} {
			if r.status != 400 && r.status != 422 {
				t.Errorf("version 2 took a field of version 1: %s", r)
			}
			if instance, _ := r.members(t)["instance"].(string); !strings.HasPrefix(instance, "/api/todo/v2/tasks") {
				t.Errorf("the problem names the instance %q", instance)
			}
		}
		if n := s.todos("tenant-versions", "new"); n != 0 {
			t.Errorf("a refused write of version 2 stored %d rows", n)
		}
		// A PUT of version 2 changes what it shows, and keeps what it does not.
		if m := want(t, s.at(c, "PUT", "/v2/tasks/"+id, "", `{"title":"changed"}`), 200).members(t); m["title"] != "changed" || m["done"] != nil || m["color"] != nil {
			t.Errorf("the PUT of version 2 gave %v", m)
		}
		if m := want(t, s.at(c, "GET", "/v1/todos/"+id, "", ""), 200).members(t); m["title"] != "changed" || m["done"] != true || m["note"] != "kept" {
			t.Errorf("after a PUT of version 2, version 1 shows %v", m)
		}
		// An old name of version 1 and the name of version 2 stand for one value.
		want(t, s.at(c, "PATCH", "/v2/tasks/"+id, "V2t", `{"tag":"second"}`), 200)
		if m := want(t, s.at(c, "PATCH", "/v1/todos/"+id, "V1t", `{"label":"third","tag":"second"}`), 200).members(t); m["label"] != "third" || m["tag"] != "third" {
			t.Errorf("a patch of version 1 under the old name gave %v", m)
		}
		if items, _ := want(t, s.at(c, "GET", "/v1/todos?search=label%3D%27third%27&orderBy=label", "", ""), 200).members(t)["items"].([]any); len(items) != 1 {
			t.Errorf("a search of version 1 under the old name gave %v", items)
		}
		// A PUT of version 1 with no note clears it, as it always did.
		if m := want(t, s.at(c, "PUT", "/v1/todos/"+id, "", `{"title":"changed","done":false}`), 200).members(t); m["note"] != nil || m["done"] != false {
			t.Errorf("the PUT of version 1 gave %v", m)
		}
		want(t, s.at(c, "PATCH", "/v1/todos/"+id, "V1p", `{"note":"again","color":"green","label":"last"}`), 200)
		want(t, s.at(c, "PATCH", "/v2/tasks/"+id, "V2p", `{"title":"both"}`), 200)
		// A create of version 2 gives version 1 the default.
		second := want(t, s.at(c, "POST", "/v2/tasks", "V2e", `{"title":"new"}`), 201).members(t)
		s.relate(c, "todo", second["id"].(string), "owner")
		if m := want(t, s.at(c, "GET", "/v1/todos/"+second["id"].(string), "", ""), 200).members(t); m["done"] != false || m["note"] != nil {
			t.Errorf("version 1 shows a row of version 2 as %v", m)
		}
		// The lists.
		for version, shown := range map[string][]string{"/v1/todos": {"color", "done", "href", "id", "kind", "label", "note", "tag", "title", "version"}, "/v2/tasks": {"color", "href", "id", "kind", "tag", "title", "version"}} {
			items, _ := want(t, s.at(c, "GET", version+"?search=color%3D%27green%27", "", ""), 200).members(t)["items"].([]any)
			if len(items) != 1 {
				t.Fatalf("the list of %s gave %v", version, items)
			}
			var names []string
			for name := range items[0].(map[string]any) {
				names = append(names, name)
			}
			slices.Sort(names)
			if !slices.Equal(names, shown) {
				t.Errorf("the list of %s shows %v, want %v", version, names, shown)
			}
		}
		// A stored answer belongs to its version and its path.
		if again := s.at(c, "POST", "/v1/todos", "V1", `{"title":"old","done":true,"note":"kept","color":"red","label":"first"}`); again.status != 201 || string(again.body) != string(created.body) || again.header.Get("Idempotent-Replayed") != "true" {
			t.Errorf("the replay of version 1 gave %s", again)
		}
		if other := s.at(c, "POST", "/v2/tasks", "V1", `{"title":"old"}`); other.status != 422 && other.status != 409 {
			t.Errorf("the key of version 1 in version 2 gave %s", other)
		}
		// The delete is of version 1 alone.
		want(t, s.at(c, "DELETE", "/v2/tasks/"+id, "", ""), 405)
		want(t, s.at(c, "DELETE", "/v1/todos/"+id, "", ""), 204)
		want(t, s.at(c, "GET", "/v2/tasks/"+id, "", ""), 404)
		// A refused caller learns of the end of the version too, and another spelling gives no more.
		for _, path := range []string{"/v1/todos", "/%761/todos"} {
			if r := want(t, s.at(caller{}, "GET", path, "", ""), 401); r.header.Get("Sunset") == "" {
				t.Errorf("GET %s with no token has the headers %v", path, r.header)
			}
		}
		want(t, s.at(caller{}, "DELETE", "/v1/todos/"+id, "", ""), 401)
		if r := want(t, s.at(caller{}, "DELETE", "/v1//todos/"+id, "", ""), 307); r.header.Get("Location") != "/api/todo/v1/todos/"+id {
			t.Errorf("a path that is not clean is sent to %v", r.header)
		}
		want(t, s.at(c, "GET", "/v3/todos", "", ""), 404)
		// Each version gives its own document.
		for version, deprecated := range map[string]bool{"/v1": true, "/v2": false} {
			paths, _ := want(t, s.at(caller{}, "GET", version+"/openapi", "", ""), 200).members(t)["paths"].(map[string]any)
			if (paths["/api/todo"+version+"/todos/{id}"] != nil) != deprecated {
				t.Errorf("the old address is in the document of %s: %t", version, !deprecated)
			}
			item, _ := paths["/api/todo"+version+"/tasks/{id}"].(map[string]any)
			get, _ := item["get"].(map[string]any)
			if (get["deprecated"] == true) != deprecated || (item["delete"] != nil) != deprecated {
				t.Errorf("the document of %s has the item %v", version, item)
			}
		}
	})
}
