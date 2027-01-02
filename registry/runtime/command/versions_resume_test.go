package command

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// beginNext starts an upload of size bytes for the field extra of the picture id, which replaces the version of tag.
func (u *resumes) beginNext(id, tag string, size int, first []byte) fileAnswer {
	u.t.Helper()
	headers := []string{"Content-Type", "image/png", UploadCompleteHeader, "?0", UploadLengthHeader, strconv.Itoa(size)}
	if tag != "" {
		headers = append(headers, "If-Match", tag)
	}
	return u.call(http.MethodPut, "/pictures/"+id+"/extra", first, headers...)
}

func tagged(data []byte) string { return `"` + hexOf(data) + `"` }

func TestVersionsInParts(t *testing.T) {
	size := files.SmallBytes + files.PieceBytes + 5
	one, two, three := pictureOf(size, "one"), pictureOf(size, "two"), pictureOf(size, "three")
	const uploadRows = `SELECT count(*) FROM stego.audit_event WHERE action = 'upload' AND after IS NOT NULL`
	start := func(t *testing.T) *resumes {
		t.Helper()
		u := &resumes{newUploadsOf(t, nil, keepsVersions)}
		u.routes(t)
		if a := u.put("p1", "extra", "image/png", one, nil); a.status != http.StatusCreated {
			t.Fatalf("the first upload gave %d %v", a.status, a.body)
		}
		return u
	}

	t.Run("ST-SUP-RC20-OC74-T14 An upload in parts that names the version there becomes the next one when it ends, and a client that lost the last answer gets the same version again, also after a newer one", func(t *testing.T) {
		u := start(t)
		for name, c := range map[string]struct {
			tag    string
			status int
			code   string
		}{"no version": {"", http.StatusPreconditionRequired, CodeFileUnnamed}, "another version": {tagged(two), http.StatusPreconditionFailed, CodeFileChanged}} {
			if a := u.beginNext("p1", c.tag, size, nil); a.status != c.status || a.code() != c.code {
				t.Errorf("a start that names %s gave %d %v", name, a.status, a.body)
			}
		}
		a := u.beginNext("p1", tagged(one), size, two[:700])
		if a.status != http.StatusCreated || a.header.Get(UploadOffsetHeader) != "700" {
			t.Fatalf("the start gave %d %v %v", a.status, a.header, a.body)
		}
		address := "/pictures/p1/" + a.header.Get("Location")
		if got := u.numbers("p1", "extra"); got != "1:"+hexOf(one)[:8] {
			t.Errorf("an upload that did not end is a version: %q", got)
		}
		if a := u.patch(address, 700, two[700:], true); a.status != http.StatusCreated || a.body["version"] != float64(2) || a.header.Get("Etag") != tagged(two) {
			t.Fatalf("the end gave %d %v %v", a.status, a.header, a.body)
		}
		if a := u.put("p1", "extra", "image/png", three, ifMatch(tagged(two))); a.status != http.StatusCreated || a.body["version"] != float64(3) {
			t.Fatalf("the third version gave %d %v", a.status, a.body)
		}
		if a := u.patch(address, size, nil, true, ReprDigestHeader, digestOf(two)); a.status != http.StatusOK || a.body["version"] != float64(2) || a.body["sha256"] != hexOf(two) {
			t.Errorf("the end again gave %d %v", a.status, a.body)
		}
		if a := u.call(http.MethodHead, address, nil); a.status != http.StatusNoContent || a.header.Get(UploadCompleteHeader) != "?1" {
			t.Errorf("a look at the ended upload gave %d %v", a.status, a.header)
		}
		if a := u.call(http.MethodDelete, address, nil); a.status != http.StatusConflict {
			t.Errorf("a cancel of the ended upload gave %d %v", a.status, a.body)
		}
		if got, want := u.numbers("p1", "extra"), "1:"+hexOf(one)[:8]+" 2:"+hexOf(two)[:8]+" 3:"+hexOf(three)[:8]; got != want {
			t.Errorf("the versions are %q, want %q", got, want)
		}
		if n, used := u.count(uploadRows), u.count(`SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'`); n != 3 || used != 3*size {
			t.Errorf("%d audit rows and %d used bytes, want 3 and %d", n, used, 3*size)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T15 An upload in parts makes no version when its bytes are those of the last one or another version came first, and leaves nothing", func(t *testing.T) {
		u := start(t)
		stored := u.stored()
		same := u.beginNext("p1", tagged(one), size, nil)
		if a := u.patch("/pictures/p1/"+same.header.Get("Location"), 0, one, true); a.status != http.StatusOK || a.body["version"] != float64(1) {
			t.Errorf("the same bytes gave %d %v", a.status, a.body)
		}
		if got := u.stored(); got != stored || u.count(uploadRows) != 1 {
			t.Errorf("the same bytes left %v in the store, want %v", got, stored)
		}
		late := u.beginNext("p1", tagged(one), size, three[:900])
		if a := u.put("p1", "extra", "image/png", two, ifMatch(tagged(one))); a.status != http.StatusCreated {
			t.Fatalf("the version between gave %d %v", a.status, a.body)
		}
		stored = u.stored()
		if a := u.patch("/pictures/p1/"+late.header.Get("Location"), 900, three[900:], true); a.status != http.StatusPreconditionFailed || a.code() != CodeFileChanged {
			t.Errorf("the end after another version gave %d %v", a.status, a.body)
		}
		if got, n := u.numbers("p1", "extra"), u.count(allRecords); n != 2 || strings.Contains(got, "3:") {
			t.Errorf("%d records and the versions %q are left, want two", n, got)
		}
	})
}

// newKeptScans is the env of a service with object storage, whose field extra has a scan and keeps its versions.
func newKeptScans(t *testing.T) *scans {
	t.Helper()
	s := newLarges(t, false)
	s.pictures.spec.Files[1].Keep = true
	s.pictures.spec.Scan = func(row Scanner) (v picture, m Meta, err error) {
		err = row.Scan(&v.ID, &v.OrderID, files.Into(&v.Content), files.IntoScannedKept(&v.Extra), &m.Version, &m.Token)
		m.ID = v.ID
		return v, m, err
	}
	s.routes(t)
	return s
}

func TestVersionsOutside(t *testing.T) {
	shorten(t)
	const of = `SELECT coalesce(string_agg(version || ':' || state || ':' || coalesce(scan, '-') || ':' || (store <> 'database'), ' ' ORDER BY version), '') FROM stego_files.files WHERE row_id = 'p1'`
	records := func(s *scans) (out string) {
		s.t.Helper()
		if err := s.admin.QueryRowContext(s.ctx, of).Scan(&out); err != nil {
			s.t.Fatal(err)
		}
		return out
	}

	t.Run("ST-SUP-RC20-OC74-T16 Each version waits for its own scan and gets its answer, also after a newer version came, and a small and a large one go to the bucket", func(t *testing.T) {
		s := newKeptScans(t)
		small, bad, large := pictureOf(files.MoveAbove+700, "one"), pictureOf(700, "bad"), pictureOf(2*files.SmallBytes-5, "large")
		tag := ""
		for i, data := range [][]byte{small, bad, large} {
			var change func(*http.Request)
			if tag != "" {
				change = ifMatch(tag)
			}
			a := s.put("p1", "extra", "image/png", data, change)
			if a.status != http.StatusCreated || a.body["version"] != float64(i+1) || a.body["state"] != files.Checking {
				t.Fatalf("the version %d gave %d %v", i+1, a.status, a.body)
			}
			tag = a.header.Get("Etag")
		}
		if why := s.check(); why != "" {
			t.Fatal(why)
		}
		if why := s.move(); why != "" {
			t.Fatal(why)
		}
		if got := records(s); got != "1:ready:passed:true 2:refused:-:false 3:ready:passed:true" {
			t.Errorf("the versions are %q", got)
		}
		if n := s.count(`SELECT count(*) FROM pictures WHERE id = 'p1' AND extra->>'version' = '3' AND extra->>'state' = 'ready' AND extra->>'scan' = 'passed'`); n != 1 {
			t.Error("the row does not hold the answer of the last version")
		}
	})

	t.Run("ST-SUP-RC20-OC74-T17 A large file in one request and one in parts are the next versions, a large file that comes too late leaves no object, and a delete of the row takes the objects of each version", func(t *testing.T) {
		s := newKeptScans(t)
		one, two, late := pictureOf(2*files.SmallBytes-5, "one"), pictureOf(2*files.SmallBytes-5, "two"), pictureOf(2*files.SmallBytes-5, "late")
		if a := s.put("p1", "extra", "image/png", one, nil); a.status != http.StatusCreated || a.body["version"] != float64(1) {
			t.Fatalf("the first version gave %d %v", a.status, a.body)
		}
		begun := s.beginNext("p1", tagged(one), len(late), late[:files.SmallBytes])
		// The upload of another person for the same version ends the one of before, so this one is of another number.
		if begun.status != http.StatusCreated {
			t.Fatalf("the start gave %d %v", begun.status, begun.body)
		}
		if a := s.put("p1", "extra", "image/png", two, ifMatch(tagged(one))); a.status != http.StatusCreated || a.body["version"] != float64(2) {
			t.Fatalf("the second version gave %d %v", a.status, a.body)
		}
		address := "/pictures/p1/" + begun.header.Get("Location")
		if a := s.patch(address, files.SmallBytes, late[files.SmallBytes:], true); a.status != http.StatusPreconditionFailed && a.status != http.StatusNotFound {
			t.Errorf("the late end gave %d %v", a.status, a.body)
		}
		next := s.beginNext("p1", tagged(two), len(late), late[:files.SmallBytes])
		if a := s.patch("/pictures/p1/"+next.header.Get("Location"), files.SmallBytes, late[files.SmallBytes:], true); a.status != http.StatusCreated || a.body["version"] != float64(3) {
			t.Fatalf("the third version gave %d %v", a.status, a.body)
		}
		if got := records(s); got != "1:checking:-:true 2:checking:-:true 3:checking:-:true" {
			t.Errorf("the versions are %q", got)
		}
		if err := s.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			row, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, row)
		}); err != nil {
			t.Fatal(err)
		}
		if n := s.count(allRecords); n != 0 {
			t.Errorf("%d records are left", n)
		}
		s.deliver()
		s.waitFor(0, `SELECT count(*) FROM stego_files.objects`)
		if n := objectsOf(s.outsides); n != 0 {
			t.Errorf("%d objects of files are left in the bucket", n)
		}
	})
}

// objectsOf counts the objects of files in the bucket.
func objectsOf(o *outsides) (n int) {
	for _, name := range o.bucket.Names() {
		if strings.HasPrefix(name, "files/") {
			n++
		}
	}
	return n
}
