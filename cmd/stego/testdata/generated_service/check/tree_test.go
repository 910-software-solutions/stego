package servicecheck

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// tree calls the collection nodes of one space as one caller.
type tree struct {
	*service
	t     *testing.T
	who   caller
	space string
	// after is the revocation of the last write through the tree. Each request names it, so it sees the write.
	after *string
}

// as gives the tree for another caller, or for another space when space is not empty.
func (n tree) by(who caller) tree   { n.who = who; return n }
func (n tree) in(space string) tree { n.space = space; return n }

// call sends one request on the nodes of the space. path starts after /nodes.
func (n tree) call(method, path, body string) reply {
	t := n.t
	t.Helper()
	return n.request(method, "/spaces/"+n.space+"/nodes"+path, body)
}

func (n tree) request(method, path, body string) reply {
	t := n.t
	t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	request, err := http.NewRequest(method, n.base+base+path, reader)
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+n.who.token)
	request.Header.Set(tenant.Header, n.who.tenant.ID())
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if *n.after != "" {
		request.Header.Set("Authz-Revocation-After", *n.after)
	}
	if method == http.MethodPut || method == http.MethodPatch || method == http.MethodDelete {
		// The change names the version that its caller reads. A row that the caller cannot read has the version 1 for it.
		version := `"1"`
		if read := n.request(http.MethodGet, path, ""); read.status == http.StatusOK {
			version = read.header.Get("ETag")
		}
		request.Header.Set("If-Match", version)
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	must(t, err)
	if at := response.Header.Get("Authz-Revocation-Location"); at != "" {
		*n.after = at
	}
	return reply{status: response.StatusCode, header: response.Header, body: data}
}

// newSpace creates a space of the caller of n and gives its tree, which reports to t.
func (n tree) newSpace(t *testing.T, title string) tree {
	t.Helper()
	n.t = t
	r := n.request(http.MethodPost, "/spaces", `{"title":"`+title+`"}`)
	if r.status != http.StatusCreated {
		t.Fatalf("the create of a space gave %s", r)
	}
	n.space = r.member(t, "id")
	return n
}

// node is the body of a write of a node.
func node(parent, variant, name string) string {
	body := map[string]any{"variant": variant, "name": name}
	if parent != "" {
		body["parent_id"] = parent
	}
	data, _ := json.Marshal(body)
	return string(data)
}

// add creates a node below parent, or on the top level when parent is empty, and gives its ID.
func (n tree) add(parent, variant, name string) string {
	n.t.Helper()
	r := n.call(http.MethodPost, "", node(parent, variant, name))
	if r.status != http.StatusCreated {
		n.t.Fatalf("the create of %s gave %s, want 201", name, r)
	}
	return r.member(n.t, "id")
}

// items reads a page that must be there.
func (n tree) page(path string) page {
	n.t.Helper()
	r := n.call(http.MethodGet, path, "")
	if r.status != http.StatusOK {
		n.t.Fatalf("GET %s gave %s, want 200", path, r)
	}
	var p page
	must(n.t, json.Unmarshal(r.body, &p))
	return p
}

// names gives the names of the items in their order.
func names(p page) string {
	var out []string
	for _, item := range p.Items {
		name, _ := item["name"].(string)
		out = append(out, name)
	}
	return strings.Join(out, " ")
}

// wants expects a status and, when code is not empty, the code of the problem.
func (n tree) wants(what string, r reply, status int, code string) {
	n.t.Helper()
	if r.status != status || code != "" && r.member(n.t, "code") != code {
		n.t.Errorf("%s gave %s, want %d %s", what, r, status, code)
	}
}

// share gives the caller who the relation of a node past the service. A relation that the service did not write raises
// no revocation floor, so a decision could be some seconds behind it: the create of a space, whose relation the service
// writes later, raises the floor over both, and the next request waits for it.
func (n tree) share(who caller, id, relation string) {
	n.t.Helper()
	n.relate(who, "node", id, relation)
	n.newSpace(n.t, "after the share")
}

func text(v any) string { data, _ := json.Marshal(v); return string(data) }

const (
	noRow  = "01999999-0000-7000-8000-000000000000"
	secret = "secret-name"
)

func TestTree(t *testing.T) {
	s := start(t)
	owner, stranger, friend := s.as("owner", "tenant-tree"), s.as("stranger", "tenant-tree"), s.as("friend", "tenant-tree")
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC68-T01 A built service lists the rows with no parent of a space and the rows below a row, sorted and page by page, with no answer for a space or a row that the caller may not read", func(t *testing.T) {
		n := trees.newSpace(t, "levels")
		if p := n.page("/children"); len(p.Items) != 0 {
			t.Errorf("an empty space lists %s", text(p))
		}
		b := n.add("", "folder", "b")
		n.add("", "leaf", "A")
		n.add("", "leaf", "C")
		deep := n.add(b, "folder", "deep")
		n.add(b, "leaf", "below b")
		n.add(deep, "leaf", "deepest")
		other := trees.newSpace(t, "other")
		other.add("", "leaf", "of the other space")

		// The order by a text has no regard to case, and a page goes on where the one before ended.
		if got := names(n.page("/children?orderBy=name")); got != "A b C" {
			t.Errorf("the top level by name is %q, want A b C", got)
		}
		if got := names(n.page("/children?orderBy=" + url.QueryEscape("name desc"))); got != "C b A" {
			t.Errorf("the top level by name from the last is %q, want C b A", got)
		}
		if got := names(n.page("/children?orderBy=" + url.QueryEscape("variant,created_time desc"))); got != "b C A" {
			t.Errorf("the top level with the folders first and then the newest is %q, want b C A", got)
		}
		var walked []string
		next := "/children?orderBy=name&pageSize=1"
		for range 5 {
			p := n.page(next)
			walked = append(walked, names(p))
			if p.Next == "" { // As in each list, a full last page has a cursor to an empty one.
				break
			}
			next = "/children?orderBy=name&pageSize=1&cursor=" + url.QueryEscape(p.Next)
		}
		if got := strings.TrimSuffix(strings.Join(walked, ","), ","); got != "A,b,C" {
			t.Errorf("the pages of one row are %q, want A,b,C", got)
		}
		if got := names(n.page("/" + b + "/children?orderBy=name")); got != "below b deep" {
			t.Errorf("the level below b is %q", got)
		}
		if got := names(n.page("/children?search=" + url.QueryEscape("variant = 'leaf'") + "&orderBy=name")); got != "A C" {
			t.Errorf("the leaves of the top level are %q, want A C", got)
		}

		// An item holds the row, its times, what the caller may do and how many rows are below it.
		item := n.page("/children?orderBy=name").Items[1]
		if text(item["can"]) != `{"edit":true,"remove":true}` || text(item["children"]) != `{"by":{"folder":1,"leaf":1},"bytes":0,"count":2,"more":false}` {
			t.Errorf("the item of b is %s", text(item))
		}
		for _, name := range []string{"created_time", "updated_time"} {
			if at, err := time.Parse(time.RFC3339, fmt.Sprint(item[name])); err != nil || time.Since(at) > time.Hour {
				t.Errorf("the item gives %s %v", name, item[name])
			}
		}
		if item := n.page("/children?orderBy=name&fields=name").Items[1]; item["variant"] != nil || item["created_time"] != nil || item["name"] != "b" {
			t.Errorf("the item with only the name is %s", text(item))
		}

		// A row of another space, one that is not there and one that the caller may not read give the same 404.
		for what, r := range map[string]reply{
			"the top level for a stranger":         n.by(stranger).call(http.MethodGet, "/children", ""),
			"a level for a stranger":               n.by(stranger).call(http.MethodGet, "/"+b+"/children", ""),
			"a path for a stranger":                n.by(stranger).call(http.MethodGet, "/"+b+"/path", ""),
			"a size for a stranger":                n.by(stranger).call(http.MethodGet, "/"+b+"/size", ""),
			"the top level of no space":            n.in(noRow).call(http.MethodGet, "/children", ""),
			"the level below no row":               n.call(http.MethodGet, "/"+noRow+"/children", ""),
			"a level through another space":        n.in(other.space).call(http.MethodGet, "/"+b+"/children", ""),
			"a path through another space":         n.in(other.space).call(http.MethodGet, "/"+b+"/path", ""),
			"a size through another space":         n.in(other.space).call(http.MethodGet, "/"+b+"/size", ""),
			"the level below a text that is no ID": n.call(http.MethodGet, "/none/children", ""),
		} {
			n.wants(what, r, http.StatusNotFound, "")
		}
		n.wants("a cursor that is none", n.call(http.MethodGet, "/children?cursor=x", ""), http.StatusBadRequest, "")
		n.wants("an order by no field", n.call(http.MethodGet, "/children?orderBy=secret", ""), http.StatusBadRequest, "")
	})

	t.Run("ST-SUP-RC20-OC68-T02 A built service gives the path of a row down from the highest one that the caller may read, and the number of the rows below it", func(t *testing.T) {
		n := trees.newSpace(t, "paths")
		top := n.add("", "folder", secret)
		shared := n.add(top, "folder", "shared")
		low := n.add(shared, "folder", "low")
		leaf := n.add(low, "leaf", "leaf")
		if got := names(n.page("/" + leaf + "/path")); got != secret+" shared low leaf" {
			t.Errorf("the path for the owner is %q", got)
		}
		n.share(friend, shared, "viewer")
		f := n.by(friend)
		if got := names(f.page("/" + leaf + "/path")); got != "shared low leaf" {
			t.Errorf("the path for the friend is %q, want it to start at the shared folder", got)
		}
		f.wants("the folder above the shared one", f.call(http.MethodGet, "/"+top, ""), http.StatusNotFound, "")
		f.wants("the space of the shared folder", f.call(http.MethodGet, "/children", ""), http.StatusNotFound, "")
		if got := names(f.page("/" + shared + "/children")); got != "low" {
			t.Errorf("the level below the shared folder is %q for the friend", got)
		}
		if item := f.page("/" + shared + "/children").Items[0]; text(item["can"]) != `{"edit":false,"remove":false}` {
			t.Errorf("a viewer may %s", text(item["can"]))
		}
		size := func(id string) string {
			return strings.TrimSpace(string(n.call(http.MethodGet, "/"+id+"/size", "").body))
		}
		if got := size(top); got != `{"bytes":0,"count":3,"more":false}` {
			t.Errorf("the size of the top folder is %s, want 3 rows", got)
		}
		if got := size(leaf); got != `{"bytes":0,"count":0,"more":false}` {
			t.Errorf("the size of a leaf is %s", got)
		}
		for i := range 4 {
			n.add(low, "leaf", fmt.Sprint("more ", i))
		}
		if got := size(top); got != `{"bytes":0,"count":5,"more":true}` {
			t.Errorf("the size of a tree of 7 rows with a limit of 5 is %s", got)
		}
	})

	t.Run("ST-SUP-RC20-OC69-T01 A built service lists the rows that others gave to the caller, and tells nothing of a folder or a space that the caller may not read but the ID of the parent", func(t *testing.T) {
		n := trees.newSpace(t, "the space with a "+secret)
		top := n.add("", "folder", secret)
		first := n.add(top, "folder", "first")
		n.add(first, "leaf", "inside")
		second := n.add("", "leaf", "second")
		guest := s.as("guest", "tenant-tree")
		g := n.by(guest)
		if p := g.page("/shared"); len(p.Items) != 0 {
			t.Errorf("a caller with no share lists %s", text(p))
		}
		n.share(guest, first, "editor")
		n.share(guest, second, "viewer")
		r := g.call(http.MethodGet, "/shared", "")
		var p page
		must(t, json.Unmarshal(r.body, &p))
		if got := names(p); got != "second first" {
			t.Errorf("the shared rows are %q, want the newest first", got)
		}
		if strings.Contains(string(r.body), secret) {
			t.Errorf("the shared rows tell a name that the caller may not read: %s", r.body)
		}
		if len(p.Items) != 2 {
			t.FailNow()
		}
		if p.Items[1]["parent_id"] != top || text(p.Items[1]["can"]) != `{"edit":true,"remove":false}` || text(p.Items[1]["children"]) != `{"by":{"folder":0,"leaf":1},"bytes":0,"count":1,"more":false}` && text(p.Items[1]["children"]) != `{"by":{"leaf":1},"bytes":0,"count":1,"more":false}` {
			t.Errorf("the item of the shared folder is %s", text(p.Items[1]))
		}
		g.wants("the parent of the shared folder", g.call(http.MethodGet, "/"+top, ""), http.StatusNotFound, "")
		if got := names(n.page("/shared")); got != "" {
			t.Errorf("the owner, who holds no share of its own, lists %q", got)
		}
	})

	t.Run("ST-SUP-RC20-OC69-T02 A built service refuses a move that makes a circle, a level too many or a row in another space, and changes nothing", func(t *testing.T) {
		n := trees.newSpace(t, "moves")
		a := n.add("", "folder", "a")
		b := n.add(a, "folder", "b")
		c := n.add(b, "folder", "c")
		d := n.add(c, "leaf", "d")
		n.wants("a fifth level", n.call(http.MethodPost, "", node(d, "leaf", "e")), http.StatusConflict, "tree.depth")
		n.wants("a folder into itself", n.call(http.MethodPut, "/"+a, node(a, "folder", "a")), http.StatusConflict, "tree.circle")
		n.wants("a folder into one below it", n.call(http.MethodPut, "/"+a, node(c, "folder", "a")), http.StatusConflict, "tree.circle")
		x := n.add("", "folder", "x")
		n.wants("a folder whose rows would be on a fifth level", n.call(http.MethodPut, "/"+a, node(x, "folder", "a")), http.StatusConflict, "tree.depth")
		other := trees.newSpace(t, "elsewhere")
		foreign := other.add("", "folder", "foreign")
		if r := n.call(http.MethodPut, "/"+b, node(foreign, "folder", "b")); r.status < 400 || r.status >= 500 {
			t.Errorf("a move below a folder of another space gave %s, want a refusal", r)
		}
		if r := n.call(http.MethodPost, "", node(foreign, "leaf", "stray")); r.status < 400 || r.status >= 500 {
			t.Errorf("a create below a folder of another space gave %s, want a refusal", r)
		}
		if r := n.call(http.MethodPut, "/"+b, strings.Replace(node("", "folder", "b"), "{", `{"space_id":"`+other.space+`",`, 1)); r.status < 400 || r.status >= 500 {
			t.Errorf("a move of a row to another space gave %s, want a refusal", r)
		}
		n.wants("a move below no row", n.call(http.MethodPut, "/"+b, node(noRow, "folder", "b")), http.StatusNotFound, "")
		if got := names(n.page("/" + d + "/path")); got != "a b c d" {
			t.Errorf("after the refused moves the path is %q", got)
		}
		// A move that is right takes the rows below with it, and to the top level too.
		n.wants("a move of c to x", n.call(http.MethodPut, "/"+c, node(x, "folder", "c")), http.StatusOK, "")
		if got := names(n.page("/" + d + "/path")); got != "x c d" {
			t.Errorf("after the move the path is %q, want x c d", got)
		}
		n.wants("a move of c to the top", n.call(http.MethodPut, "/"+c, node("", "folder", "c")), http.StatusOK, "")
		if got := names(n.page("/" + d + "/path")); got != "c d" {
			t.Errorf("after the move to the top the path is %q, want c d", got)
		}
		var strays int
		must(t, s.admin.QueryRow(`SELECT count(*) FROM nodes c JOIN nodes p ON p.id = c.parent_id WHERE p.space_id <> c.space_id`).Scan(&strays))
		if strays != 0 {
			t.Errorf("%d rows have a parent of another space", strays)
		}
	})

	t.Run("ST-SUP-RC20-OC69-T03 A built service answers each request on a row below a deleted folder with 404 from the delete on, leaves it out of each list, and then removes the rows", func(t *testing.T) {
		n := trees.newSpace(t, "deletes")
		keep := n.add("", "folder", "keep")
		gone := n.add("", "folder", "gone")
		inner := n.add(gone, "folder", "inner")
		leaf := n.add(inner, "leaf", "leaf")
		for i := range 3 {
			n.add(inner, "leaf", fmt.Sprint("leaf ", i))
		}
		n.share(friend, inner, "viewer")
		// Who read the rows below is kept beside them, and the delete takes it with them too.
		for _, feed := range []string{"/activity", "/viewers"} {
			n.wants("the feed"+feed+" before the delete", n.call(http.MethodGet, "/"+leaf+feed, ""), http.StatusOK, "")
		}
		n.wants("the read before the delete", n.call(http.MethodGet, "/"+leaf, ""), http.StatusOK, "")
		viewed := func() (count int) {
			must(t, s.admin.QueryRow(`SELECT count(*) FROM stego_viewers.entries WHERE resource_type = 'node' AND resource_id = $1`, leaf).Scan(&count))
			return count
		}
		for deadline := time.Now().Add(10 * time.Second); viewed() != 1; time.Sleep(50 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("the read of the row below is not among its viewers after 10 seconds")
			}
		}
		// The delete commits while the worker cannot delete a row: the rows below are still stored.
		hold, err := s.admin.Begin()
		must(t, err)
		_, err = hold.Exec(`SELECT 1 FROM nodes WHERE id = $1 FOR UPDATE`, leaf)
		must(t, err)
		n.wants("the delete of the folder", n.call(http.MethodDelete, "/"+gone, ""), http.StatusNoContent, "")
		var stored int
		must(t, s.admin.QueryRow(`SELECT count(*) FROM nodes WHERE id = $1`, leaf).Scan(&stored))
		if stored != 1 {
			t.Fatalf("the check needs the row below the deleted folder to be stored still")
		}
		for what, r := range map[string]reply{
			"the read":                        n.call(http.MethodGet, "/"+leaf, ""),
			"the read of the folder":          n.call(http.MethodGet, "/"+gone, ""),
			"the level":                       n.call(http.MethodGet, "/"+inner+"/children", ""),
			"the path":                        n.call(http.MethodGet, "/"+leaf+"/path", ""),
			"the size":                        n.call(http.MethodGet, "/"+inner+"/size", ""),
			"the activity":                    n.call(http.MethodGet, "/"+leaf+"/activity", ""),
			"the viewers":                     n.call(http.MethodGet, "/"+leaf+"/viewers", ""),
			"the activity of the folder":      n.call(http.MethodGet, "/"+gone+"/activity", ""),
			"the activity for a viewer":       n.by(friend).call(http.MethodGet, "/"+leaf+"/activity", ""),
			"the viewers for a viewer":        n.by(friend).call(http.MethodGet, "/"+leaf+"/viewers", ""),
			"the patch":                       n.call(http.MethodPatch, "/"+inner, `{"name":"new"}`),
			"the update":                      n.call(http.MethodPut, "/"+inner, node(gone, "folder", "new")),
			"the move out":                    n.call(http.MethodPut, "/"+inner, node(keep, "folder", "inner")),
			"the delete":                      n.call(http.MethodDelete, "/"+inner, ""),
			"the second delete of the folder": n.call(http.MethodDelete, "/"+gone, ""),
			"a create in it":                  n.call(http.MethodPost, "", node(inner, "leaf", "late")),
			"a move into it":                  n.call(http.MethodPut, "/"+keep, node(inner, "folder", "keep")),
		} {
			n.wants(what+" below a deleted folder", r, http.StatusNotFound, "")
		}
		if got := names(n.page("?orderBy=name")); got != "keep" {
			t.Errorf("the flat list is %q, want only keep", got)
		}
		if got := names(n.page("?search=" + url.QueryEscape("name ^= 'leaf'"))); got != "" {
			t.Errorf("the search finds %q below the deleted folder", got)
		}
		if got := names(n.page("/children")); got != "keep" {
			t.Errorf("the top level is %q, want only keep", got)
		}
		if got := names(n.by(friend).page("/shared")); strings.Contains(got, "inner") {
			t.Errorf("the shared rows are %q, with a row below the deleted folder", got)
		}
		must(t, hold.Rollback())
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			must(t, s.admin.QueryRow(`SELECT count(*) FROM nodes WHERE space_id = $1`, n.space).Scan(&stored))
			if stored == 1 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d rows of the space are left 30 seconds after the delete, want keep alone", stored)
			}
		}
		if count := viewed(); count != 0 {
			t.Errorf("%d viewers of the removed row are still stored", count)
		}
	})

	t.Run("ST-SUP-RC20-OC69-T04 A built service stores the caller as the maker of a row, and no request changes it", func(t *testing.T) {
		n := trees.newSpace(t, "makers")
		// As for each field that the server sets, the value of the client has no effect (ST-SUP-RC20-OC17).
		forge := func(body string) string { return strings.Replace(body, "{", `{"made_by":"someone",`, 1) }
		if r := n.call(http.MethodPost, "", forge(node("", "leaf", "forged"))); r.status != http.StatusCreated || r.member(t, "made_by") != owner.subject {
			t.Errorf("a create that names another maker gave %s, want the maker %s", r, owner.subject)
		}
		id := n.add("", "leaf", "mine")
		n.share(friend, id, "editor")
		n.by(friend).wants("the rename by the friend", n.by(friend).call(http.MethodPatch, "/"+id, `{"name":"ours"}`), http.StatusOK, "")
		n.by(friend).wants("the update by the friend", n.by(friend).call(http.MethodPut, "/"+id, forge(node("", "leaf", "ours too"))), http.StatusOK, "")
		if r := n.call(http.MethodGet, "/"+id, ""); r.member(t, "made_by") != owner.subject || r.member(t, "name") != "ours too" {
			t.Errorf("the row is %s, want the maker %s", r, owner.subject)
		}
	})
}
