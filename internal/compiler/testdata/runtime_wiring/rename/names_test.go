package check

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// versionOf is the If-Match of a change of the row that an answer gave.
func versionOf(row map[string]any) string { return fmt.Sprintf(`"%v"`, row["version"]) }

// TestNames sends requests under the present and the old names of the fields to the release that renamed them.
func TestNames(t *testing.T) {
	s := start(t)
	if s.nextRelease.err != nil {
		t.Fatalf("the migration job of the release with the new names: %v\n%s", s.nextRelease.err, s.nextRelease.output)
	}
	runBinary = os.Getenv("STEGO_WIRING_NEXT_BINARY")
	s.restart(t)
	owner := s.as("u-"+uuid.NewString()[:8], "t-"+uuid.NewString()[:8])
	s.provisioned(t, owner.tenant.ID())
	s.join(&owner)
	// match is the If-Match of the next request.
	match := ""
	// pairs are the names of each renamed field, the present one first.
	pairs := map[string]string{"article": "sku", "quantity": "qty", "deadline": "due", "details": "meta", "area": "region"}
	send := func(method, path, body string) (int, map[string]any, string) {
		t.Helper()
		request, err := http.NewRequest(method, s.base+"/api/shop/v1"+path, strings.NewReader(body))
		must(t, err)
		request.Header.Set("Authorization", "Bearer "+owner.token)
		request.Header.Set(tenant.Header, owner.tenant.ID())
		request.Header.Set("Content-Type", "application/json")
		if match != "" {
			request.Header.Set("If-Match", match)
		}
		if method != http.MethodGet {
			request.Header.Set("Idempotency-Key", `"k-`+uuid.NewString()+`"`)
		}
		response, err := http.DefaultClient.Do(request)
		must(t, err)
		defer response.Body.Close()
		data, err := io.ReadAll(response.Body)
		must(t, err)
		var document map[string]any
		_ = json.Unmarshal(data, &document)
		return response.StatusCode, document, string(data)
	}
	both := func(step string, row map[string]any) {
		t.Helper()
		for present, old := range pairs {
			if !reflect.DeepEqual(row[present], row[old]) {
				t.Errorf("%s: %s is %v and %s is %v", step, present, row[present], old, row[old])
			}
		}
	}
	create := func(body string) (string, map[string]any) {
		t.Helper()
		status, row, text := send(http.MethodPost, "/orders", body)
		if status != http.StatusCreated {
			t.Fatalf("create %s: %d %s", body, status, text)
		}
		id, _ := row["id"].(string)
		s.own(owner, id)
		s.canEdit(t, owner, id)
		both("create", row)
		return id, row
	}
	read := func(id string) map[string]any {
		t.Helper()
		status, row, text := send(http.MethodGet, "/orders/"+id, "")
		if status != http.StatusOK {
			t.Fatalf("read: %d %s", status, text)
		}
		both("read", row)
		return row
	}
	// write changes the row by an update, a patch and an upsert with the members of body, each from the values a.
	key := "s-" + uuid.NewString()[:8]
	id, _ := create(`{"article":"` + key + `","quantity":1,"region":"a"}`)
	write := func(op, members string) (int, map[string]any, string) {
		t.Helper()
		match = versionOf(read(id))
		defer func() { match = "" }()
		switch op {
		case "update":
			return send(http.MethodPut, "/orders/"+id, `{"article":"`+key+`","quantity":1`+members+`}`)
		case "patch":
			return send(http.MethodPatch, "/orders/"+id, `{`+strings.TrimPrefix(members, ",")+`}`)
		}
		return send(http.MethodPut, "/orders", `{"sku":"`+key+`","qty":1`+members+`}`)
	}
	reset := func() {
		t.Helper()
		if status, _, text := write("patch", `,"area":"a"`); status != http.StatusOK {
			t.Fatalf("reset: %d %s", status, text)
		}
	}
	ops := []string{"update", "patch", "upsert"}

	t.Run("ST-SUP-RC20-OC73-T01 A write under either name changes the one stored value, and each answer gives it under both names", func(t *testing.T) {
		old, _ := create(`{"sku":"s-` + uuid.NewString()[:8] + `","qty":3,"region":"b","due":"2026-03-01T10:00:00Z","meta":{"a":1}}`)
		if row := read(old); row["quantity"] != 3.0 || row["area"] != "b" || row["deadline"] != "2026-03-01T10:00:00Z" {
			t.Errorf("a create under the old names gives %v", row)
		}
		for _, op := range ops {
			for i, name := range []string{"area", "region"} {
				value := op + name
				status, row, text := write(op, `,"`+name+`":"`+value+`"`)
				if status != http.StatusOK {
					t.Fatalf("%s under %s: %d %s", op, name, status, text)
				}
				both(op, row)
				if got := read(id); got["area"] != value {
					t.Errorf("%s %d under %s stored %v", op, i, name, got["area"])
				}
			}
		}
		var stored string
		must(t, s.admin.QueryRow(`SELECT region FROM orders WHERE id = $1`, id).Scan(&stored))
		if stored != "upsertregion" {
			t.Errorf("the column holds %q", stored)
		}
		for _, query := range []string{
			"search=" + url.QueryEscape("region = 'upsertregion'"), "search=" + url.QueryEscape("area = 'upsertregion'"),
			"orderBy=" + url.QueryEscape("quantity desc"), "orderBy=" + url.QueryEscape("qty desc"),
		} {
			status, page, text := send(http.MethodGet, "/orders?"+query, "")
			items, _ := page["items"].([]any)
			if status != http.StatusOK || len(items) == 0 {
				t.Fatalf("the list with %s: %d %s", query, status, text)
			}
			for _, item := range items {
				both("list", item.(map[string]any))
			}
		}
		if _, page, text := send(http.MethodGet, "/orders?fields=region", ""); !strings.Contains(text, `"region"`) || strings.Contains(text, `"area"`) {
			t.Errorf("a selection of region gives %v", page)
		}
	})
	t.Run("ST-SUP-RC20-OC73-T02 A request with both names and one value is taken as a request with one name", func(t *testing.T) {
		create(`{"article":"` + key + `x","sku":"` + key + `x","quantity":2,"qty":2}`)
		for _, op := range ops {
			for _, c := range [][2]string{
				{`"area":"same","region":"same"`, "same"},
				{`"deadline":"2026-01-01T10:00:00+01:00","due":"2026-01-01T09:00:00Z"`, ""},
				{`"details":{"a":1,"b":2},"meta":{"b":2,"a":1}`, ""},
				{`"area":null,"region":null`, ""},
			} {
				if op != "patch" && strings.Contains(c[0], "null") {
					continue // only a patch takes null; an update clears a field that it leaves out
				}
				if status, row, text := write(op, ","+c[0]); status != http.StatusOK {
					t.Errorf("%s with %s: %d %s", op, c[0], status, text)
				} else if c[1] != "" && row["region"] != c[1] {
					t.Errorf("%s with %s gives %v", op, c[0], row["region"])
				}
			}
		}
		row := read(id)
		data, err := json.Marshal(row)
		must(t, err)
		match = versionOf(row)
		if status, _, text := send(http.MethodPut, "/orders/"+id, string(data)); status != http.StatusOK {
			t.Errorf("the row as it was read, sent back: %d %s", status, text)
		}
		match = ""
	})
	t.Run("ST-SUP-RC20-OC73-T03 A request with both names and different values takes the one that changed, and gets 400 with no change when both differ from the stored value", func(t *testing.T) {
		refused := func(step string, status int, body map[string]any, text string, names ...string) {
			t.Helper()
			entries, _ := body["validation_errors"].([]any)
			var got []string
			for _, entry := range entries {
				got = append(got, entry.(map[string]any)["field"].(string))
			}
			slices.Sort(got)
			slices.Sort(names)
			if status != http.StatusBadRequest || !slices.Equal(got, names) || strings.Contains(text, "marked") || !strings.Contains(text, "validation-error") {
				t.Errorf("%s: %d %s", step, status, text)
			}
		}
		for _, op := range ops {
			for _, c := range []struct {
				members string
				want    any
			}{
				{`"area":"b","region":"a"`, "b"}, {`"area":"a","region":"b"`, "b"},
				{`"area":null,"region":"a"`, nil}, {`"area":"a","region":null`, nil},
			} {
				if op != "patch" && c.want == nil {
					continue
				}
				reset()
				if status, _, text := write(op, ","+c.members); status != http.StatusOK {
					t.Errorf("%s with %s: %d %s", op, c.members, status, text)
				} else if got := read(id)["area"]; got != c.want {
					t.Errorf("%s with %s stored %v, want %v", op, c.members, got, c.want)
				}
			}
			reset()
			before := read(id)
			for _, members := range []string{`"area":"marked-b","region":"marked-c"`, `"area":"marked-c","region":"marked-b"`} {
				status, body, text := write(op, ","+members)
				refused(op, status, body, text, "area", "region")
			}
			if status, body, text := write(op, `,"partner_key":"marked-secret-1","api_token":"marked-secret-2"`); true {
				refused(op+" of a secret", status, body, text, "partner_key", "api_token")
			}
			// The version comes before the comparison of the two values.
			target := map[string]string{"update": "/orders/" + id, "patch": "/orders/" + id, "upsert": "/orders"}
			match = `"1"`
			method, two := http.MethodPut, `{"article":"`+key+`","quantity":1,"area":"marked-b","region":"marked-c"}`
			if op == "patch" {
				method, two = http.MethodPatch, `{"area":"marked-b","region":"marked-c"}`
			}
			if status, body, text := send(method, target[op], two); status != http.StatusPreconditionFailed || body["code"] != "row.version_changed" || strings.Contains(text, "marked") {
				t.Errorf("%s with an old version and two values: %d %s, want 412", op, status, text)
			}
			match = ""
			if after := read(id); !reflect.DeepEqual(before, after) {
				t.Errorf("%s refused, and the row went from %v to %v", op, before, after)
			}
		}
		orders := count(t, s.admin, `SELECT count(*) FROM orders`)
		status, body, text := send(http.MethodPost, "/orders", `{"article":"n","quantity":1,"area":"marked-a","region":"marked-b"}`)
		refused("create", status, body, text, "area", "region")
		status, body, text = send(http.MethodPut, "/orders", `{"article":"new-`+key+`","quantity":1,"area":"marked-a","region":"marked-b"}`)
		refused("upsert of a new key", status, body, text, "area", "region")
		status, body, text = send(http.MethodPost, "/orders", `{"article":"n"}`)
		refused("create with no quantity", status, body, text, "quantity")
		if got := count(t, s.admin, `SELECT count(*) FROM orders`); got != orders {
			t.Errorf("there are %d orders after the refusals, and %d before", got, orders)
		}
	})
	t.Run("ST-SUP-RC20-OC77-T01 The present and the old address of an entity with a new name serve the same rows, each with its own kind and links", func(t *testing.T) {
		for _, at := range []struct{ path, kind string }{{"/purchases", "Purchase"}, {"/orders", "Order"}} {
			status, row, text := send(http.MethodGet, at.path+"/"+id, "")
			if status != http.StatusOK || row["kind"] != at.kind || row["href"] != "/api/shop/v1"+at.path+"/"+id || row["id"] != id {
				t.Errorf("the read at %s: %d %s", at.path, status, text)
			}
			status, page, text := send(http.MethodGet, at.path, "")
			items, _ := page["items"].([]any)
			if status != http.StatusOK || page["kind"] != at.kind+"List" || len(items) == 0 || items[0].(map[string]any)["kind"] != at.kind {
				t.Errorf("the list at %s: %d %s", at.path, status, text)
			}
			for _, kind := range []string{"Purchase", "Order"} {
				match = versionOf(read(id))
				if status, row, text := send(http.MethodPatch, at.path+"/"+id, `{"kind":"`+kind+`","area":"`+at.kind+kind+`"}`); status != http.StatusOK || row["area"] != at.kind+kind || row["kind"] != at.kind {
					t.Errorf("a patch at %s with the kind %s: %d %s", at.path, kind, status, text)
				}
			}
			match = ""
			if status, body, text := send(http.MethodPatch, at.path+"/"+id, `{"kind":"Note"}`); status != http.StatusBadRequest || body["instance"] != "/api/shop/v1"+at.path+"/"+id {
				t.Errorf("a patch at %s with another kind: %d %s", at.path, status, text)
			}
			if status, _, text := send(http.MethodGet, at.path+"/"+uuid.NewString(), ""); status != http.StatusNotFound {
				t.Errorf("a row that is not there at %s: %d %s", at.path, status, text)
			}
			request, err := http.NewRequest(http.MethodGet, s.base+"/api/shop/v1"+at.path+"/"+id, nil)
			must(t, err)
			response, err := http.DefaultClient.Do(request)
			must(t, err)
			response.Body.Close()
			if response.StatusCode != http.StatusUnauthorized {
				t.Errorf("a read at %s with no token: %d", at.path, response.StatusCode)
			}
			if link := response.Header.Get("Link"); (link != "") != (at.kind == "Order") {
				t.Errorf("the Link header at %s is %q", at.path, link)
			}
		}
		// A create that the client sends again at the address that it knows is the same request.
		key := "k-" + uuid.NewString()
		body := `{"sku":"again-` + key + `","qty":1}`
		first, second := s.send(&owner, http.MethodPost, "/orders", key, body), s.send(&owner, http.MethodPost, "/orders", key, body)
		if first.status != http.StatusCreated || second.status != http.StatusCreated || first.member(t, "id") != second.member(t, "id") {
			t.Errorf("a create sent twice at the old address: %d %s, then %d %s", first.status, first.body, second.status, second.body)
		}
		// The delete of an order has a limit of its own, 3 at one time. The two addresses count as one route, so neither goes
		// round the limit of the other.
		match = `"1"`
		for i, want := range []int{http.StatusNotFound, http.StatusNotFound, http.StatusNotFound, http.StatusTooManyRequests, http.StatusTooManyRequests} {
			at := []string{"/purchases/", "/orders/"}[i%2]
			if status, _, text := send(http.MethodDelete, at+uuid.NewString(), ""); status != want {
				t.Errorf("delete %d, at %s: %d %s, want %d", i+1, at, status, text, want)
			}
		}
	})
}
