package query

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

func TestFileVersions(t *testing.T) {
	jpeg := func(mark string) []byte { return append([]byte("\xff\xd8\xff"), mark...) }
	// numbers reads the numbers of the versions of an answer, and the text of its next page.
	type page struct {
		Kind  string
		Size  int
		Next  string
		Items []struct {
			Version     int
			State       string
			Bytes       int64
			SHA256      string
			CreatedTime string `json:"created_time"`
		}
	}
	list := func(t *testing.T, d *downloads, query string) (page, string) {
		t.Helper()
		response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content/versions"+query)
		if err != nil || response.StatusCode != http.StatusOK || response.Header.Get("Cache-Control") != "no-store" {
			t.Fatalf("the list %q gave %v, %v", query, response, err)
		}
		var p page
		if err := json.Unmarshal(body, &p); err != nil {
			t.Fatal(err)
		}
		var numbers []string
		for _, item := range p.Items {
			numbers = append(numbers, fmt.Sprint(item.Version))
		}
		return p, strings.Join(numbers, " ")
	}

	t.Run("ST-SUP-RC20-OC74-T07 Each version of a file stays readable by its number, and the route of the file gives the last one", func(t *testing.T) {
		d := newDownloads(t, 4)
		var stored []files.File
		for i := range 3 {
			stored = append(stored, d.putVersion(t, "p1", "a.jpg", i+1, jpeg(fmt.Sprint("version ", i+1))))
		}
		for i, f := range stored {
			response, body, err := d.ask(t, http.MethodGet, "t1", "p1", fmt.Sprint("content/versions/", i+1))
			if err != nil || response.StatusCode != http.StatusOK || string(body) != string(jpeg(fmt.Sprint("version ", i+1))) || response.Header.Get("Etag") != `"`+f.SHA256()+`"` ||
				!strings.HasPrefix(response.Header.Get("Content-Disposition"), "attachment") || response.Header.Get("Content-Security-Policy") != "sandbox" {
				t.Errorf("the version %d gave %v %q, %v", i+1, response, body, err)
			}
		}
		if _, body, err := d.ask(t, http.MethodGet, "t1", "p1", "content"); err != nil || string(body) != string(jpeg("version 3")) {
			t.Errorf("the route of the file gave %q, %v", body, err)
		}
		if n := d.reads(t, OperationDownload); n != 4 {
			t.Errorf("%d read audit rows of 4 downloads", n)
		}
		if n := d.count(t, `SELECT count(DISTINCT after::text::jsonb->>'version') FROM stego.audit_event WHERE operation = 'download'`); n != 3 {
			t.Errorf("the audit rows name %d versions of 3", n)
		}
		tag := `"` + stored[0].SHA256() + `"`
		if response, _, err := d.ask(t, http.MethodGet, "t1", "p1", "open/versions/1", "If-None-Match", tag); err != nil || response.StatusCode != http.StatusNotModified {
			t.Errorf("the hash of the version 1 gave %v, %v, want 304", response, err)
		}
		d.closed(t, "after the downloads")
	})

	t.Run("ST-SUP-RC20-OC74-T18 An earlier version in object storage gives a range of its bytes, and the read audit row and the list name its number", func(t *testing.T) {
		d := newDownloads(t, 4)
		outside := &bucket{objects: map[string][]byte{}}
		store, err := d.store.WithOutside(outside)
		if err != nil {
			t.Fatal(err)
		}
		d.rt.files = store
		first := append(jpeg("one"), bytes.Repeat([]byte("0123456789"), files.PieceBytes/4)...)
		d.move(t, outside, d.putVersion(t, "p1", "a.jpg", 1, first))
		d.putVersion(t, "p1", "a.jpg", 2, jpeg("two"))
		from := files.PieceBytes - 3
		a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged/versions/1", "Range", fmt.Sprintf("bytes=%d-%d", from, from+9))
		if err != nil || a.StatusCode != http.StatusPartialContent || !bytes.Equal(body, first[from:from+10]) || a.Header.Get("Content-Range") != fmt.Sprintf("bytes %d-%d/%d", from, from+9, len(first)) {
			t.Errorf("the range gave %v %q, %v", a, body, err)
		}
		if a, body, err := d.ask(t, http.MethodGet, "t1", "p1", "ranged"); err != nil || a.StatusCode != http.StatusOK || !bytes.Equal(body, jpeg("two")) {
			t.Errorf("the last version gave %v %q, %v", a, body, err)
		}
		if n := d.count(t, `SELECT count(*) FROM stego.audit_event WHERE operation = 'download' AND after::text::jsonb->>'version' = '1' AND after::text::jsonb->>'field_id' = 'content'`); n != 1 {
			t.Errorf("%d read audit rows of the version 1", n)
		}
		if p, numbers := list(t, d, ""); numbers != "2 1" || p.Items[1].Bytes != int64(len(first)) {
			t.Errorf("the list is %+v", p)
		}
		d.closed(t, "after the downloads")
	})

	t.Run("ST-SUP-RC20-OC74-T08 The list of the versions gives the last one first in pages, with what the store holds of each and no byte of it", func(t *testing.T) {
		d := newDownloads(t, 4)
		var stored []files.File
		for i := range 5 {
			stored = append(stored, d.putVersion(t, "p1", "a.jpg", i+1, jpeg(strings.Repeat("x", i))))
		}
		all, numbers := list(t, d, "")
		if numbers != "5 4 3 2 1" || all.Next != "" || all.Size != 5 || all.Kind != "FileVersionList" {
			t.Fatalf("the list is %+v", all)
		}
		for i, item := range all.Items {
			f := stored[len(stored)-1-i]
			if item.State != files.Ready || item.Bytes != f.Bytes() || item.SHA256 != f.SHA256() || !strings.HasSuffix(item.CreatedTime, "Z") {
				t.Errorf("the item %d is %+v", i, item)
			}
		}
		walk, query := []string{}, "?pageSize=2"
		for {
			p, numbers := list(t, d, query)
			walk = append(walk, numbers)
			if p.Next == "" {
				break
			}
			query = "?pageSize=2&cursor=" + p.Next
		}
		if got := strings.Join(walk, "|"); got != "5 4|3 2|1" {
			t.Errorf("the pages are %q", got)
		}
		response, body, err := d.ask(t, http.MethodGet, "t1", "p1", "open/versions?pageSize=1")
		if err != nil || response.StatusCode != http.StatusOK || !strings.HasPrefix(string(body), `[{"state":"ready"`) {
			t.Errorf("the bare list gave %v %s, %v", response, body, err)
		}
		if n := d.reads(t, "list-content-versions"); n != 0 {
			t.Errorf("%d read audit rows of a list with no byte of a file", n)
		}
		for _, bad := range []string{"?pageSize=0", "?pageSize=x", "?cursor=0", "?cursor=-1", "?cursor=01", "?cursor=2&cursor=3", "?before=2", "?cursor=99999999999", "?%zz"} {
			if response, _, err := d.ask(t, http.MethodGet, "t1", "p1", "content/versions"+bad); err != nil || response.StatusCode != http.StatusBadRequest {
				t.Errorf("%s gave %v, %v, want 400", bad, response, err)
			}
		}
		if response, _, err := d.ask(t, http.MethodPost, "t1", "p1", "content/versions"); err != nil || response.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("a POST gave %v, %v", response, err)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T09 A deny, a missing row, a row of another tenant and a number that is no version give the same 404 with no Etag, and a version that is not ready is one of them", func(t *testing.T) {
		d := newDownloads(t, 4)
		tag := `"` + d.putVersion(t, "p1", "a.jpg", 1, jpeg("one")).SHA256() + `"`
		d.putVersion(t, "p1", "a.jpg", 2, jpeg("two"))
		d.putVersion(t, "p1", "a.jpg", 3, jpeg("three"))
		d.insert(t, `UPDATE stego_files.files SET state = 'refused' WHERE version = 2`)
		d.put(t, "p2", "a.jpg", jpeg("other"))
		d.insert(t, `INSERT INTO app.photos (tenant_id, id, name) VALUES ('t1', 'none', 'a.jpg')`)
		if p, numbers := list(t, d, ""); numbers != "3 2 1" || p.Items[1].State != files.Refused {
			t.Errorf("the list with a refused version is %+v", p)
		}
		var first string
		same := func(tenantID, id, path string, header ...string) {
			t.Helper()
			response, body, err := d.ask(t, http.MethodGet, tenantID, id, path, header...)
			if err != nil || response.StatusCode != http.StatusNotFound || response.Header.Get("Etag") != "" {
				t.Fatalf("%s %s %s gave %v, %v", tenantID, id, path, response, err)
			}
			if first == "" {
				first = string(body)
			}
			if string(body) != first {
				t.Errorf("%s %s %s gave %s, want %s", tenantID, id, path, body, first)
			}
		}
		for _, number := range []string{"0", "2", "4", "01", "-1", "+1", "x", "99999999999"} {
			same("t1", "p1", "content/versions/"+number, "If-None-Match", tag)
		}
		same("t1", "none", "content/versions/1")
		denied := "p1"
		d.denied.Store(&denied)
		for _, c := range [][2]string{{"t1", "p1"}, {"t2", "p1"}, {"t1", "nowhere"}} {
			same(c[0], c[1], "content/versions/1", "If-None-Match", tag)
			same(c[0], c[1], "open/versions/3")
			same(c[0], c[1], "content/versions")
		}
		if response, body, err := d.ask(t, http.MethodGet, "t1", "none", "content/versions"); err != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), `"items":[]`) {
			t.Errorf("the versions of a row with no file gave %v %s, %v", response, body, err)
		}
		d.closed(t, "after the refusals")
	})
}
