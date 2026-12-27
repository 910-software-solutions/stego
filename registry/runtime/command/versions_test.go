package command

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// keepsVersions makes both file fields of the picture keep their versions.
func keepsVersions(s *EntitySpec[picture]) {
	scan := s.Scan
	s.Scan = func(row Scanner) (picture, Meta, error) {
		return scan(keptScanner{row})
	}
	for i := range s.Files {
		s.Files[i].Keep = true
	}
}

// keptScanner scans each file as the generated code of a field that keeps its versions does.
type keptScanner struct{ Scanner }

func (k keptScanner) Scan(targets ...any) error {
	v := struct{ content, extra files.File }{}
	kept := append([]any{}, targets...)
	kept[2], kept[3] = files.IntoKept(&v.content), files.IntoKept(&v.extra)
	if err := k.Scanner.Scan(kept...); err != nil {
		return err
	}
	for i, f := range []files.File{v.content, v.extra} {
		value, err := files.Column(f).Value()
		if err != nil {
			return err
		}
		if err := targets[2+i].(interface{ Scan(any) error }).Scan(value); err != nil {
			return err
		}
	}
	return nil
}

// hexOf is the SHA-256 of data in hexadecimal, as the API gives it.
func hexOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func ifMatch(tag string) func(*http.Request) {
	return func(r *http.Request) { r.Header.Set("If-Match", tag) }
}

// numbers are the versions of the content of the picture id in the store, with the first 8 characters of their hashes.
func (u *uploads) numbers(id, field string) string {
	u.t.Helper()
	of := map[string]string{"content": "content", "extra": "extra-field"}[field]
	var out string
	if err := u.admin.QueryRowContext(u.ctx, `SELECT coalesce(string_agg(version || ':' || left(sha256, 8), ' ' ORDER BY version), '') FROM stego_files.files
 WHERE tenant_id = 't1' AND row_id = $1 AND field_id = $2 AND state <> 'staged'`, id, of).Scan(&out); err != nil {
		u.t.Fatal(err)
	}
	return out
}

func TestVersions(t *testing.T) {
	short := func(data []byte) string { return hexOf(data)[:8] }

	t.Run("ST-SUP-RC20-OC74-T01 An upload with other bytes that names the version there becomes the next one, and the versions before it keep their bytes and their numbers", func(t *testing.T) {
		u := newUploadsOf(t, nil, keepsVersions)
		large := func(mark string) []byte { return pictureOf(files.SmallBytes+files.PieceBytes+5, mark) }
		for id, c := range map[string]struct {
			field string
			data  [][]byte
		}{
			"p1": {"content", [][]byte{pictureOf(60, "one"), pictureOf(70, "two"), pictureOf(60, "one")}},
			"p2": {"extra", [][]byte{large("one"), large("two"), pictureOf(60, "three")}},
		} {
			tag, want := "", []string{}
			for i, data := range c.data {
				var change func(*http.Request)
				if tag != "" {
					change = ifMatch(tag)
				}
				a := u.put(id, c.field, "image/png", data, change)
				if a.status != http.StatusCreated || a.body["version"] != float64(i+1) || a.body["sha256"] != hexOf(data) {
					t.Fatalf("the upload %d to %s gave %d %v", i+1, id, a.status, a.body)
				}
				tag = a.header.Get("Etag")
				want = append(want, fmt.Sprintf("%d:%s", i+1, short(data)))
				if got := u.numbers(id, c.field); got != strings.Join(want, " ") {
					t.Fatalf("after the upload %d the versions of %s are %q, want %q", i+1, id, got, want)
				}
			}
			// The same bytes again are no version, with the hash that the client named before too.
			if a := u.put(id, c.field, "image/png", c.data[2], ifMatch(`"`+hexOf(c.data[1])+`"`)); a.status != http.StatusOK || a.body["version"] != float64(3) {
				t.Errorf("the same bytes to %s gave %d %v", id, a.status, a.body)
			}
		}
		if n := u.count(`SELECT count(*) FROM audit_event WHERE action = 'upload' AND after IS NOT NULL`); n != 6 {
			t.Errorf("%d audit rows of 6 new versions", n)
		}
		if n := u.count(`SELECT bytes FROM stego_files.usage WHERE tenant_id = 't1'`); n != 60+70+60+2*(files.SmallBytes+files.PieceBytes+5)+60 {
			t.Errorf("the tenant uses %d bytes, want those of each version", n)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T02 An upload that names no version gets 428, one that names another version 412, and neither changes anything", func(t *testing.T) {
		u := newUploadsOf(t, nil, keepsVersions)
		first, second := pictureOf(60, "one"), pictureOf(60, "two")
		tag := `"` + hexOf(first) + `"`
		if a := u.put("p1", "content", "image/png", first, ifMatch(tag)); a.status != http.StatusPreconditionFailed || a.code() != CodeFileChanged {
			t.Errorf("a named version of a row with no file gave %d %v", a.status, a.body)
		}
		if a := u.put("p1", "content", "image/png", first, nil); a.status != http.StatusCreated {
			t.Fatalf("the first upload gave %d %v", a.status, a.body)
		}
		if a := u.put("p1", "content", "image/png", second, ifMatch(tag)); a.status != http.StatusCreated {
			t.Fatalf("the second upload gave %d %v", a.status, a.body)
		}
		before, stored := u.numbers("p1", "content"), u.stored()
		for name, c := range map[string]struct {
			data   []byte
			change func(*http.Request)
			status int
			code   string
		}{
			"no If-Match":                {pictureOf(60, "new"), nil, http.StatusPreconditionRequired, CodeFileUnnamed},
			"no If-Match, another size":  {pictureOf(61, "new"), nil, http.StatusPreconditionRequired, CodeFileUnnamed},
			"the version before":         {pictureOf(60, "new"), ifMatch(tag), http.StatusPreconditionFailed, CodeFileChanged},
			"the bytes of the version 1": {first, ifMatch(tag), http.StatusPreconditionFailed, CodeFileChanged},
			"each version":               {pictureOf(60, "new"), ifMatch("*"), http.StatusPreconditionFailed, CodeFileChanged},
			"a weak tag":                 {pictureOf(60, "new"), ifMatch(`W/"` + hexOf(second) + `"`), http.StatusPreconditionFailed, CodeFileChanged},
			"two tags":                   {pictureOf(60, "new"), ifMatch(`"` + hexOf(second) + `", "x"`), http.StatusPreconditionFailed, CodeFileChanged},
			"an empty tag":               {pictureOf(60, "new"), ifMatch(""), http.StatusPreconditionFailed, CodeFileChanged},
		} {
			if a := u.put("p1", "content", "image/png", c.data, c.change); a.status != c.status || a.code() != c.code {
				t.Errorf("%s gave %d %v, want %d %s", name, a.status, a.body, c.status, c.code)
			}
		}
		if a := u.put("p1", "content", "image/png", second, nil); a.status != http.StatusOK {
			t.Errorf("the same bytes with no If-Match gave %d %v", a.status, a.body)
		}
		if u.numbers("p1", "content") != before || u.stored() != stored {
			t.Errorf("the versions are %q with %v in the store, want %q with %v", u.numbers("p1", "content"), u.stored(), before, stored)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T03 Of 20 uploads at one time that name one version one becomes the next, and the others get 412 and leave nothing", func(t *testing.T) {
		u := newUploadsOf(t, func(c *Config) {
			var err error
			if c.Transfers, err = files.NewTransfers(28, 20); err != nil {
				t.Fatal(err)
			}
		}, keepsVersions)
		size := files.SmallBytes + 5
		first := pictureOf(size, "one")
		if a := u.put("p1", "extra", "image/png", first, nil); a.status != http.StatusCreated {
			t.Fatalf("the first upload gave %d %v", a.status, a.body)
		}
		var mu sync.Mutex
		got := map[int]int{}
		var all sync.WaitGroup
		for i := range 20 {
			all.Go(func() {
				data := pictureOf(size, fmt.Sprint("next ", i))
				if i%2 == 0 {
					data = pictureOf(80, fmt.Sprint("next ", i))
				}
				a := u.put("p1", "extra", "image/png", data, ifMatch(`"`+hexOf(first)+`"`))
				mu.Lock()
				defer mu.Unlock()
				got[a.status]++
			})
		}
		all.Wait()
		if got[http.StatusCreated] != 1 || got[http.StatusPreconditionFailed] != 19 {
			t.Errorf("the uploads gave %v", got)
		}
		if n := u.count(allRecords); n != 2 {
			t.Errorf("%d records, want the two versions", n)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T04 A fill gives a field that keeps its versions a new file, and a delete of the row deletes each version with its bytes", func(t *testing.T) {
		f := newFilerOf(t, 10, nil, keepsVersions)
		f.add("p1")
		f.add("p2")
		change := func(data []byte) error {
			return f.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
				row, err := r.GetForUpdate(ctx, "p1")
				if err != nil {
					return err
				}
				file, err := h.NewFile("image/png", data)
				if err != nil {
					return err
				}
				v := row.Value()
				v.Content = file
				_, err = r.Update(ctx, row, v)
				return err
			})
		}
		for _, mark := range []string{"two", "three", "three"} {
			if err := change(pictureOf(50, mark)); err != nil {
				t.Fatal(err)
			}
		}
		if n := f.count(`SELECT max(version) FROM stego_files.files WHERE row_id = 'p1'`); n != 3 || f.stored() != [3]int{4, 4, 200} {
			t.Errorf("the last version is %d, and the store holds %v", n, f.stored())
		}
		if n := f.count(`SELECT (content->>'version')::int FROM pictures WHERE id = 'p1'`); n != 3 {
			t.Errorf("the row names the version %d", n)
		}
		if err := f.edit("", func(ctx context.Context, _ *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			row, err := r.GetForDelete(ctx, "p1")
			if err != nil {
				return err
			}
			return r.Delete(ctx, row)
		}); err != nil {
			t.Fatal(err)
		}
		if got := f.stored(); got != [3]int{1, 1, 50} {
			t.Errorf("after the delete the store holds %v, want the file of p2 alone", got)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T05 A file from before the field kept its versions is the version 1, and the number of the next one comes from the store", func(t *testing.T) {
		u := newUploadsOf(t, nil, keepsVersions)
		data := [][]byte{pictureOf(60, "one"), pictureOf(60, "two"), pictureOf(60, "three")}
		if a := u.put("p1", "content", "image/png", data[0], nil); a.status != http.StatusCreated {
			t.Fatalf("the first upload gave %d %v", a.status, a.body)
		}
		// A release that does not know the numbers wrote the row.
		forget := func() { u.exec(`UPDATE pictures SET content = content - 'version'`) }
		forget()
		if a := u.put("p1", "content", "image/png", data[0], nil); a.status != http.StatusOK || a.body["version"] != float64(1) {
			t.Errorf("the same bytes gave %d %v", a.status, a.body)
		}
		if a := u.put("p1", "content", "image/png", data[1], ifMatch(`"`+hexOf(data[0])+`"`)); a.status != http.StatusCreated || a.body["version"] != float64(2) {
			t.Fatalf("the second upload gave %d %v", a.status, a.body)
		}
		forget()
		if a := u.put("p1", "content", "image/png", data[2], ifMatch(`"`+hexOf(data[1])+`"`)); a.status != http.StatusCreated || a.body["version"] != float64(3) {
			t.Fatalf("the third upload gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RC20-OC74-T06 A field that does not keep its versions takes no other bytes, also with If-Match, and shows no number", func(t *testing.T) {
		u := newUploads(t, nil)
		first := pictureOf(60, "one")
		a := u.put("p1", "content", "image/png", first, nil)
		if _, shown := a.body["version"]; a.status != http.StatusCreated || shown {
			t.Fatalf("the first upload gave %d %v", a.status, a.body)
		}
		if a := u.put("p1", "content", "image/png", pictureOf(60, "two"), ifMatch(a.header.Get("Etag"))); a.status != http.StatusConflict || a.code() != CodeFileExists {
			t.Errorf("other bytes gave %d %v", a.status, a.body)
		}
		// The number of a version is of the runtime alone.
		if err := u.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			row, err := r.GetForUpdate(ctx, "p1")
			if err != nil {
				return err
			}
			v := row.Value()
			if v.Content.OfVersion(7) != v.Content {
				return errors.New("a file of a row took another number")
			}
			return nil
		}); err != nil {
			t.Error(err)
		}
	})

	t.Run("ST-SUP-RC20-OC63-T19 Uploads to two fields of one row at one time each become the file of their field", func(t *testing.T) {
		for name, change := range map[string]func(*EntitySpec[picture]){"written once": func(*EntitySpec[picture]) {}, "with versions": keepsVersions} {
			u := newUploadsOf(t, nil, change)
			for round := range 9 {
				id := fmt.Sprint("p", round+1)
				var all sync.WaitGroup
				for _, field := range []string{"content", "extra"} {
					all.Go(func() {
						if a := u.put(id, field, "image/png", pictureOf(60, field), nil); a.status != http.StatusCreated {
							t.Errorf("%s: the upload to %s of %s gave %d %v", name, field, id, a.status, a.body)
						}
					})
				}
				all.Wait()
			}
		}
	})
}
