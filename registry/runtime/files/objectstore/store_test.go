package objectstore

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/httpclient"
	"github.com/910-software-solutions/stego/registry/runtime/internal/objecttest"
)

func open(t *testing.T, s *objecttest.Server) *Store {
	t.Helper()
	store, err := New(Config{Name: "bucket", URL: s.URL, Region: objecttest.Region, CredentialFile: s.CredentialFile, CAFile: s.CAFile})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(store.Close)
	return store
}

func TestSignature(t *testing.T) {
	t.Run("ST-SUP-RP31-LC04-T07 A request has the signature that Amazon publishes for its examples", func(t *testing.T) {
		// The examples of "Signature Calculations for the Authorization Header" of the Amazon S3 API reference.
		key := credential{id: "AKIAIOSFODNN7EXAMPLE", secret: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"}
		at := time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC)
		const empty = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
		for _, c := range []struct {
			name, method, path string
			query              url.Values
			header             http.Header
			hash, want         string
		}{
			{"a range of an object", http.MethodGet, "/test.txt", nil, http.Header{"Range": {"bytes=0-9"}}, empty,
				"f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"},
			{"a new object", http.MethodPut, "/test%24file.text", nil, http.Header{"Date": {"Fri, 24 May 2013 00:00:00 GMT"}, "X-Amz-Storage-Class": {"REDUCED_REDUNDANCY"}},
				"44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072", "98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"},
			{"a setting of a bucket", http.MethodGet, "/", url.Values{"lifecycle": {""}}, http.Header{}, empty,
				"fea454ca298b7da1c68078a5d1bdbfbbe0d65c699e0f91ac7a200a0136783543"},
			{"a list", http.MethodGet, "/", url.Values{"max-keys": {"2"}, "prefix": {"J"}}, http.Header{}, empty,
				"34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"},
		} {
			key.sign(c.header, c.method, "examplebucket.s3.amazonaws.com", c.path, c.query, c.hash, "us-east-1", at)
			if got := c.header.Get("Authorization"); !strings.HasSuffix(got, ",Signature="+c.want) {
				t.Errorf("%s: %s, want the signature %s", c.name, got, c.want)
			}
		}
	})
}

func TestStore(t *testing.T) {
	ctx := context.Background()
	const name = files.ObjectPrefix + "0123456789abcdef0123456789abcdef"

	t.Run("ST-SUP-RP31-LC04-T08 An object goes into a bucket whole, reads from each offset, and goes", func(t *testing.T) {
		s := objecttest.Start(t)
		store := open(t, s)
		data := bytes.Repeat([]byte("0123456789"), 300_000)
		if err := store.Put(ctx, name, int64(len(data)), bytes.NewReader(data)); err != nil {
			t.Fatal(err)
		}
		if o, _ := s.Get(name); !bytes.Equal(o.Data, data) {
			t.Fatalf("the bucket holds %d of %d bytes", len(o.Data), len(data))
		}
		if err := store.Put(ctx, name+"-short", 11, strings.NewReader("ten bytes.")); err == nil {
			t.Error("an object that ends early was taken")
		}
		if _, ok := s.Get(name + "-short"); ok {
			t.Error("the bucket holds a part of an object")
		}
		for _, offset := range []int64{0, 1, 262_172, int64(len(data)) - 1} {
			body, err := store.Get(ctx, name, offset, int64(len(data)))
			if err != nil {
				t.Fatalf("from %d: %v", offset, err)
			}
			got, err := io.ReadAll(body)
			if body.Close(); err != nil || !bytes.Equal(got, data[offset:]) {
				t.Errorf("from %d the object gives %d bytes and %v", offset, len(got), err)
			}
		}
		if _, err := store.Get(ctx, name, 0, 5); !errors.Is(err, files.ErrObject) {
			t.Errorf("an object of another size gives %v", err)
		}
		for range 2 {
			if err := store.Remove(ctx, name); err != nil {
				t.Errorf("the removal gives %v", err)
			}
		}
		if _, err := store.Get(ctx, name, 0, 5); !errors.Is(err, files.ErrNoObject) {
			t.Errorf("a removed object gives %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T09 A store that is down, cuts an answer or passes over a range gives an error, and never a part for the whole", func(t *testing.T) {
		s := objecttest.Start(t)
		store := open(t, s)
		data := bytes.Repeat([]byte("x"), 100_000)
		s.Put(name, objecttest.Object{Data: data, Changed: time.Now()})
		s.With(func() { s.NoRange = true })
		if _, err := store.Get(ctx, name, 10, int64(len(data))); !errors.Is(err, files.ErrObject) {
			t.Errorf("a store with no ranges gives %v", err)
		}
		s.With(func() { s.NoRange, s.CutAfter = false, 50_000 })
		body, err := store.Get(ctx, name, 0, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(body); err == nil {
			t.Errorf("a cut answer gave %d bytes and no error", len(got))
		}
		body.Close()
		s.With(func() { s.CutAfter, s.Status, s.Code = 0, http.StatusServiceUnavailable, "SlowDown" })
		var refused *Error
		if err := store.Put(ctx, name, 1, strings.NewReader("y")); !errors.As(err, &refused) || refused.Status != 503 || refused.Code != "SlowDown" {
			t.Errorf("a store that is down gives %v", err)
		}
		// More failed requests than the client has places: each one gave its place back.
		for range 2 * httpclient.MaxStreamLimit {
			if _, err := store.Get(ctx, name, 0, int64(len(data))); !errors.As(err, &refused) {
				t.Fatalf("a request after many failed ones gives %v", err)
			}
		}
		if strings.Contains(fmt.Sprint(refused), "text of the store") || strings.Contains(fmt.Sprint(refused), name) {
			t.Errorf("the error holds the text of the store or a name: %v", refused)
		}
	})

	t.Run("ST-SUP-RP31-LC04-T22 A store that takes the request and gives no byte, or stops in the middle, ends the read soon, and a slow reader ends none", func(t *testing.T) {
		s := objecttest.Start(t)
		store := open(t, s)
		if store.silence != 10*time.Second {
			t.Errorf("a store may be silent for %v", store.silence)
		}
		store.silence = 300 * time.Millisecond
		data := bytes.Repeat([]byte("x"), 8<<20)
		s.Put(name, objecttest.Object{Data: data, Changed: time.Now()})
		s.With(func() { s.Hang = true })
		began := time.Now()
		if _, err := store.Get(ctx, name, 0, int64(len(data))); !errors.Is(err, errSilent) {
			t.Errorf("a store with no answer gives %v", err)
		}
		if _, _, err := store.ReadMark(ctx, name); err == nil {
			t.Error("a store with no answer gives a mark")
		}
		s.With(func() { s.HangAfter = 1 << 20 })
		body, err := store.Get(ctx, name, 0, int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := io.ReadAll(body); !errors.Is(err, errSilent) || len(got) != 1<<20 {
			t.Errorf("a store that stops gave %d bytes and %v", len(got), err)
		}
		body.Close()
		if took := time.Since(began); took > 10*time.Second {
			t.Errorf("the three reads took %v", took)
		}
		s.With(func() { s.Hang = false })
		if body, err = store.Get(ctx, name, 0, int64(len(data))); err != nil {
			t.Fatal(err)
		}
		defer body.Close()
		for n := range 3 {
			if _, err := io.CopyN(io.Discard, body, 2<<20); err != nil {
				t.Fatalf("the part %d for a slow reader: %v", n, err)
			}
			time.Sleep(2 * store.silence)
		}
		if n, err := io.Copy(io.Discard, body); err != nil || n != 2<<20 {
			t.Errorf("the end for a slow reader: %d bytes, %v", n, err)
		}
	})

	t.Run("ST-SUP-RP31-LC05-T06 The list gives each object one time over its pages, and a mark changes only from the one that was read", func(t *testing.T) {
		s := objecttest.Start(t)
		store := open(t, s)
		at := time.Now().Add(-time.Hour).Truncate(time.Millisecond)
		for n := range 2100 {
			s.Put(fmt.Sprintf("%s%032x", files.ObjectPrefix, n), objecttest.Object{Data: []byte("x"), Changed: at})
		}
		s.Put("other/object", objecttest.Object{Data: []byte("x"), Changed: at})
		pages, seen := 0, map[string]bool{}
		for after, more := "", true; more; pages++ {
			var page []files.Listed
			var err error
			if page, more, err = store.List(ctx, files.ObjectPrefix, after); err != nil {
				t.Fatal(err)
			}
			for _, o := range page {
				if seen[o.Name] || !o.Changed.Equal(at) {
					t.Fatalf("the list gives %v again or with another time", o)
				}
				seen[o.Name], after = true, o.Name
			}
		}
		if pages != 3 || len(seen) != 2100 {
			t.Errorf("the list gives %d objects in %d pages", len(seen), pages)
		}
		if _, _, err := store.ReadMark(ctx, files.MarkName); !errors.Is(err, files.ErrNoObject) {
			t.Errorf("no mark gives %v", err)
		}
		if err := store.WriteMark(ctx, files.MarkName, []byte("one"), ""); err != nil {
			t.Fatal(err)
		}
		if err := store.WriteMark(ctx, files.MarkName, []byte("two"), ""); !errors.Is(err, files.ErrChanged) {
			t.Errorf("a second new mark gives %v", err)
		}
		data, tag, err := store.ReadMark(ctx, files.MarkName)
		if err != nil || string(data) != "one" {
			t.Fatalf("the mark is %q, %v", data, err)
		}
		if err := store.WriteMark(ctx, files.MarkName, []byte("two"), tag); err != nil {
			t.Error(err)
		}
		if err := store.WriteMark(ctx, files.MarkName, []byte("three"), tag); !errors.Is(err, files.ErrChanged) {
			t.Errorf("a write over an old tag gives %v", err)
		}
		if err := store.Remove(ctx, files.MarkName); err != nil {
			t.Fatal(err)
		}
		if err := store.WriteMark(ctx, files.MarkName, []byte("three"), tag); !errors.Is(err, files.ErrChanged) {
			t.Errorf("a write over a mark that is gone gives %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T13 A bucket with object lock, with old versions that never end, or with a rule that ends its objects is refused, and one whose settings are not known is not", func(t *testing.T) {
		const on = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
		rule := func(text string) string {
			return `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ID>r</ID>` + text + `</Rule></LifecycleConfiguration>`
		}
		const ends = `<Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration>`
		const safe, unsafe, unknown = "safe", "unsafe", "unknown"
		for _, c := range []struct {
			name string
			with map[string]string
			want string
			days int
		}{
			{"no setting at all", nil, safe, 0},
			{"a store that knows no object lock", map[string]string{"object-lock": "501 refused NotImplemented"}, safe, 0},
			{"object lock", map[string]string{"object-lock": `<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>`}, unsafe, 0},
			{"old versions with no end", map[string]string{"versioning": on}, unsafe, 0},
			{"old versions that ended new ones only", map[string]string{"versioning": strings.Replace(on, "Enabled", "Suspended", 1)}, unsafe, 0},
			{"old versions that end", map[string]string{"versioning": on, "lifecycle": rule(`<Filter/>` + ends)}, safe, 30},
			{"old versions that end, in the old form", map[string]string{"versioning": on, "lifecycle": rule(`<Prefix></Prefix>` + ends)}, safe, 30},
			{"old versions that end for the files", map[string]string{"versioning": on, "lifecycle": rule(`<Filter><Prefix>files/</Prefix></Filter>` + ends)}, safe, 30},
			{"old versions that end for other objects", map[string]string{"versioning": on, "lifecycle": rule(`<Filter><Prefix>logs/</Prefix></Filter>` + ends)}, unsafe, 0},
			{"old versions that end for large objects", map[string]string{"versioning": on, "lifecycle": rule(`<Filter><ObjectSizeGreaterThan>9</ObjectSizeGreaterThan></Filter>` + ends)}, unsafe, 0},
			{"old versions that end by a rule that is off", map[string]string{"versioning": on, "lifecycle": rule(`<Filter/>` + strings.Replace(ends, "Enabled", "Disabled", 1))}, unsafe, 0},
			{"old versions that end but for the newest", map[string]string{"versioning": on, "lifecycle": rule(`<Filter/>` + strings.Replace(ends, "</NoncurrentDays>", "</NoncurrentDays><NewerNoncurrentVersions>3</NewerNoncurrentVersions>", 1))}, unsafe, 0},
			{"a rule that ends the files", map[string]string{"lifecycle": rule(`<Filter/><Status>Enabled</Status><Expiration><Days>90</Days></Expiration>`)}, unsafe, 0},
			{"a rule that ends other objects", map[string]string{"lifecycle": rule(`<Filter><Prefix>logs/</Prefix></Filter><Status>Enabled</Status><Expiration><Days>90</Days></Expiration>`)}, safe, 0},
			{"a rule that ends the markers of deletes", map[string]string{"lifecycle": rule(`<Filter/><Status>Enabled</Status><Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>`)}, safe, 0},
			{"a key that may not read a setting", map[string]string{"lifecycle": "403 refused AccessDenied"}, unknown, 0},
			{"a store that is down", map[string]string{"versioning": "503 refused SlowDown"}, unknown, 0},
		} {
			s := objecttest.Start(t)
			if c.with != nil {
				s.Settings = c.with
			}
			state, err := open(t, s).Check(ctx)
			var refused *files.UnsafeError
			got := safe
			if errors.As(err, &refused) {
				got = unsafe
			} else if err != nil {
				got = unknown
			}
			if got != c.want || state.OldVersionDays != c.days {
				t.Errorf("%s: %s after %d days (%v), want %s after %d", c.name, got, state.OldVersionDays, err, c.want, c.days)
			}
		}
	})

	t.Run("ST-SUP-RP31-LC04-T10 A bucket needs HTTPS, a private credential file and a name of its own, and a new key needs no restart", func(t *testing.T) {
		s := objecttest.Start(t)
		good := Config{Name: "bucket", URL: s.URL, Region: objecttest.Region, CredentialFile: s.CredentialFile, CAFile: s.CAFile}
		file := func(text string, mode os.FileMode) string {
			path := filepath.Join(t.TempDir(), "credential")
			if err := os.WriteFile(path, []byte(text), mode); err != nil {
				t.Fatal(err)
			}
			return path
		}
		for what, change := range map[string]func(c *Config){
			"no TLS":                        func(c *Config) { c.URL = strings.Replace(c.URL, "https:", "http:", 1) },
			"a user in the address":         func(c *Config) { c.URL = strings.Replace(c.URL, "https://", "https://a:b@", 1) },
			"a query in the address":        func(c *Config) { c.URL += "?x=1" },
			"two segments":                  func(c *Config) { c.URL += "/more" },
			"the name of the database":      func(c *Config) { c.Name = files.InDatabase },
			"no region":                     func(c *Config) { c.Region = "" },
			"no credential":                 func(c *Config) { c.CredentialFile = "" },
			"a credential that others read": func(c *Config) { c.CredentialFile = file("id:secret", 0o644) },
			"a credential with no secret":   func(c *Config) { c.CredentialFile = file("id", 0o600) },
			"a credential of two lines":     func(c *Config) { c.CredentialFile = file("id:secret\nid:secret", 0o600) },
		} {
			c := good
			change(&c)
			if _, err := New(c); err == nil {
				t.Errorf("%s was taken", what)
			} else if strings.Contains(err.Error(), "secret\n") {
				t.Errorf("%s: the error holds the credential", what)
			}
		}
		store := open(t, s)
		if err := os.WriteFile(s.CredentialFile, []byte("old-key:secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.Remove(ctx, name); err == nil {
			t.Error("a changed credential file is not read")
		}
		if err := os.WriteFile(s.CredentialFile, []byte(objecttest.KeyID+":"+objecttest.Secret), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := store.Remove(ctx, name); err != nil {
			t.Error(err)
		}
		if err := store.Remove(ctx, "files/../stego-owner"); err == nil {
			t.Error("a name of another form was sent")
		}
	})
}
