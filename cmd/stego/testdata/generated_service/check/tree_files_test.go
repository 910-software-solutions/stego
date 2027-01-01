package servicecheck

import (
	"bytes"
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

// put uploads the bytes data as the content of the node id. match is the ETag of the version that it replaces, or empty.
func (n tree) put(id, match string, data []byte) reply {
	return n.transfer(http.MethodPut, id, "/content", data, "If-Match", match)
}

func (n tree) transfer(method, id, path string, data []byte, header ...string) reply {
	t := n.t
	t.Helper()
	var body io.Reader
	if data != nil {
		body = bytes.NewReader(data)
	}
	request, err := http.NewRequest(method, n.base+base+"/spaces/"+n.space+"/nodes/"+id+path, body)
	must(t, err)
	request.Header.Set("Authorization", "Bearer "+n.who.token)
	request.Header.Set(tenant.Header, n.who.tenant.ID())
	if data != nil {
		request.Header.Set("Content-Type", "application/octet-stream")
	}
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] != "" {
			request.Header.Set(header[i], header[i+1])
		}
	}
	if *n.after != "" {
		request.Header.Set("Authz-Revocation-After", *n.after)
	}
	response, err := http.DefaultClient.Do(request)
	must(t, err)
	defer response.Body.Close()
	got, err := io.ReadAll(response.Body)
	must(t, err)
	return reply{status: response.StatusCode, header: response.Header, body: got}
}

func TestTreeFiles(t *testing.T) {
	s := start(t)
	owner, stranger, friend := s.as("owner", "tenant-files"), s.as("stranger", "tenant-files"), s.as("friend", "tenant-files")
	trees := tree{service: s, who: owner, after: new(string)}

	t.Run("ST-SUP-RC20-OC74-T10 A built service keeps each version of a file in a folder, refuses an upload that names another version or none, and serves an old version to who may read the row alone", func(t *testing.T) {
		n := trees.newSpace(t, "versions")
		folder := n.add("", "folder", "plans")
		plan := n.add(folder, "leaf", "plan.pdf")
		data := [][]byte{[]byte("%PDF-1.7 one"), []byte("%PDF-1.7 the second"), bytes.Repeat([]byte("large"), 1<<18), []byte("%PDF-1.7 four")}
		tag := ""
		for i := range 3 {
			r := n.put(plan, tag, data[i])
			if r.status != http.StatusCreated || !strings.Contains(string(r.body), fmt.Sprintf(`"version":%d`, i+1)) {
				t.Fatalf("the upload %d gave %s", i+1, r)
			}
			tag = r.header.Get("Etag")
		}
		first := n.transfer(http.MethodGet, plan, "/content/versions/1", nil)
		n.wants("an upload that names no version", n.put(plan, "", data[3]), http.StatusPreconditionRequired, "file.version_required")
		n.wants("an upload that names the first version", n.put(plan, first.header.Get("Etag"), data[3]), http.StatusPreconditionFailed, "file.version_changed")
		n.wants("the last upload again", n.put(plan, first.header.Get("Etag"), data[2]), http.StatusOK, "")

		n.share(friend, folder, "viewer")
		for who, c := range map[string]tree{"the owner": n, "a friend who may view the folder": n.by(friend)} {
			for i := range 3 {
				r := c.transfer(http.MethodGet, plan, fmt.Sprint("/content/versions/", i+1), nil)
				if r.status != http.StatusOK || !bytes.Equal(r.body, data[i]) || !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment") {
					t.Errorf("%s got %d and %d bytes for the version %d", who, r.status, len(r.body), i+1)
				}
			}
			if r := c.transfer(http.MethodGet, plan, "/content", nil); !bytes.Equal(r.body, data[2]) {
				t.Errorf("%s got %d and %d bytes for the file", who, r.status, len(r.body))
			}
			var list page
			must(t, json.Unmarshal(c.transfer(http.MethodGet, plan, "/content/versions?pageSize=2", nil).body, &list))
			if len(list.Items) != 2 || list.Items[0]["version"] != 3.0 || list.Items[1]["bytes"] != float64(len(data[1])) || list.Next != "2" {
				t.Errorf("%s got the versions %s", who, text(list))
			}
		}
		n.by(friend).wants("an upload by a friend who may only view", n.by(friend).put(plan, tag, data[3]), http.StatusNotFound, "")
		other := trees.newSpace(t, "another space")
		for what, c := range map[string]tree{"a stranger": n.by(stranger), "the path of another space": n.in(other.space)} {
			for _, path := range []string{"/content", "/content/versions", "/content/versions/1"} {
				c.wants(what+" at "+path, c.transfer(http.MethodGet, plan, path, nil), http.StatusNotFound, "")
			}
		}
		n.wants("a version that is not there", n.transfer(http.MethodGet, plan, "/content/versions/4", nil), http.StatusNotFound, "")
		// A move and a new name change no version.
		n.wants("the move", n.call(http.MethodPut, "/"+plan, node("", "leaf", "renamed.pdf")), http.StatusOK, "")
		if r := n.transfer(http.MethodGet, plan, "/content/versions/2", nil); !bytes.Equal(r.body, data[1]) || !strings.Contains(r.header.Get("Content-Disposition"), "renamed.pdf") {
			t.Errorf("after the move the version 2 is %d, %d bytes with %q", r.status, len(r.body), r.header.Get("Content-Disposition"))
		}
		if r := n.call(http.MethodGet, "/"+plan, ""); !strings.Contains(string(r.body), `"version":3`) {
			t.Errorf("the row is %s, want its version 3", r)
		}
	})

	t.Run("ST-SUP-RC33-OC02-T06 A built service with a tree, kept versions of a file and a query serves the query on a row of the tree to who may read the row, and on no row below a deleted folder", func(t *testing.T) {
		n := trees.newSpace(t, "queries")
		folder := n.add("", "folder", "plans")
		plan := n.add(folder, "leaf", "plan.pdf")
		tag := ""
		for _, data := range []string{"one", "the second"} {
			r := n.put(plan, tag, []byte(data))
			if r.status != http.StatusCreated {
				t.Fatalf("the upload of %q gave %s", data, r)
			}
			tag = r.header.Get("Etag")
		}
		n.share(friend, folder, "viewer")
		note := func(who caller) reply { return n.by(who).request(http.MethodGet, "/nodes/"+plan+"/note", "") }
		for who, c := range map[string]caller{"the owner": owner, "a friend who may view the folder": friend} {
			var got map[string]any
			r := note(c)
			if r.status != http.StatusOK || json.Unmarshal(r.body, &got) != nil || got["name"] != "plan.pdf" || got["bytes"] != float64(len("the second")) {
				t.Errorf("the query of %s gave %s, want the name and the 10 bytes of the last version", who, r)
			}
		}
		n.wants("the query of a stranger", note(stranger), http.StatusNotFound, "")
		if r := n.call(http.MethodDelete, "/"+folder, ""); r.status != http.StatusNoContent {
			t.Fatalf("the delete of the folder gave %s", r)
		}
		for who, c := range map[string]caller{"the owner": owner, "the friend": friend} {
			n.wants("the query of "+who+" below the deleted folder", note(c), http.StatusNotFound, "")
		}
	})

	t.Run("ST-SUP-RC20-OC68-T27 A built service gives the size of the files below each folder and orders a level by the size and the type of a file, and a delete of a folder takes the files with it", func(t *testing.T) {
		n := trees.newSpace(t, "sizes")
		folder := n.add("", "folder", "folder")
		inner := n.add(folder, "folder", "inner")
		png, pdf := []byte("\x89PNG\r\n\x1a\n and more bytes"), []byte("%PDF-1.7 x")
		upload := func(parent, name string, data []byte) string {
			id := n.add(parent, "leaf", name)
			n.wants("the upload of "+name, n.put(id, "", data), http.StatusCreated, "")
			return id
		}
		upload(folder, "a.png", png)
		upload(folder, "b.pdf", pdf)
		deep := upload(inner, "c.pdf", pdf)
		n.wants("the second version", n.put(deep, n.transfer(http.MethodGet, deep, "/content", nil).header.Get("Etag"), png), http.StatusCreated, "")

		for order, want := range map[string]string{"content.bytes": "b.pdf a.png inner", "content.bytes desc": "a.png b.pdf inner", "content.media_type,name": "b.pdf a.png inner"} {
			if got := names(n.page("/" + folder + "/children?orderBy=" + url.QueryEscape(order))); got != want {
				t.Errorf("the level by %s is %q, want %q", order, got, want)
			}
		}
		for _, bad := range []string{"content", "content.sha256", "name.bytes"} {
			n.wants("the order "+bad, n.call(http.MethodGet, "/children?orderBy="+bad, ""), http.StatusBadRequest, "")
		}
		var size struct{ Count, Bytes int }
		must(t, json.Unmarshal(n.call(http.MethodGet, "/"+folder+"/size", "").body, &size))
		if size.Count != 4 || size.Bytes != 2*len(png)+len(pdf) {
			t.Errorf("the size of the folder is %+v, want the last versions alone", size)
		}
		top := n.page("/children")
		if count, _ := top.Items[0]["children"].(map[string]any); count["bytes"] != float64(len(png)+len(pdf)) {
			t.Errorf("the count of the folder is %s", text(top))
		}
		used := func() (files, bytes int) {
			must(t, s.admin.QueryRow(`SELECT count(*), coalesce(sum(f.bytes), 0) FROM stego_files.files AS f JOIN nodes AS n ON n.id::text = f.row_id WHERE n.space_id = $1`, n.space).Scan(&files, &bytes))
			return files, bytes
		}
		if files, _ := used(); files != 4 {
			t.Fatalf("the store holds %d files, want 4 with the two versions", files)
		}
		var before, after int
		tenantBytes := `SELECT coalesce(sum(bytes), 0) FROM stego_files.usage`
		must(t, s.admin.QueryRow(tenantBytes).Scan(&before))
		n.wants("the delete of the folder", n.call(http.MethodDelete, "/"+folder, ""), http.StatusNoContent, "")
		n.wants("a file below the deleted folder", n.transfer(http.MethodGet, deep, "/content/versions/1", nil), http.StatusNotFound, "")
		n.wants("the versions below the deleted folder", n.transfer(http.MethodGet, deep, "/content/versions", nil), http.StatusNotFound, "")
		n.wants("an upload below the deleted folder", n.put(deep, "", pdf), http.StatusNotFound, "")
		for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(100 * time.Millisecond) {
			must(t, s.admin.QueryRow(tenantBytes).Scan(&after))
			if before-after == 2*len(png)+2*len(pdf) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("the delete gave %d bytes back, want each version of each file", before-after)
			}
		}
		if files, _ := used(); files != 0 {
			t.Errorf("%d files of the space are left", files)
		}
	})
}
