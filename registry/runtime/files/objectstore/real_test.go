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
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/objecttest"
	"github.com/910-software-solutions/stego/registry/runtime/internal/pgtest"
)

func TestMain(m *testing.M) { os.Exit(pgtest.Main(m)) }

// TestRealStore runs the calls of the package against a real S3-compatible server, which the service does not write.
func TestRealStore(t *testing.T) {
	ctx := context.Background()
	server := objecttest.StartReal(t)
	bucket := func(t *testing.T, name string, header http.Header, settings map[string]string) *Store {
		t.Helper()
		s, err := New(Config{Name: "bucket", URL: server.URL + "/" + name, Region: objecttest.Region, CredentialFile: server.CredentialFile, CAFile: server.CAFile})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		if _, _, err := s.done(ctx, request{method: http.MethodPut, header: header}); err != nil {
			t.Fatalf("make the bucket %s: %v", name, err)
		}
		for setting, text := range settings {
			if _, _, err := s.done(ctx, request{method: http.MethodPut, query: url.Values{setting: {""}}, data: []byte(text)}); err != nil {
				t.Fatalf("set %s of the bucket %s: %v", setting, name, err)
			}
		}
		return s
	}

	t.Run("ST-SUP-RP31-LC04-T11 A real S3-compatible server takes, lists, gives in parts and removes an object", func(t *testing.T) {
		s := bucket(t, "objects", nil, nil)
		data := bytes.Repeat([]byte("0123456789abcdef"), 1<<20/2)
		var names []string
		for n := range 3 {
			names = append(names, fmt.Sprintf("%s%032x", files.ObjectPrefix, n))
			if err := s.Put(ctx, names[n], int64(len(data)), bytes.NewReader(data)); err != nil {
				t.Fatal(err)
			}
		}
		for _, offset := range []int64{0, 262_172, int64(len(data)) - 1} {
			body, err := s.Get(ctx, names[0], offset, int64(len(data)))
			if err != nil {
				t.Fatalf("from %d: %v", offset, err)
			}
			got, err := io.ReadAll(body)
			if body.Close(); err != nil || !bytes.Equal(got, data[offset:]) {
				t.Errorf("from %d the object gives %d bytes and %v", offset, len(got), err)
			}
		}
		page, more, err := s.List(ctx, files.ObjectPrefix, names[0])
		if err != nil || more || len(page) != 2 || page[0].Name != names[1] || page[1].Name != names[2] || time.Since(page[0].Changed).Abs() > 5*time.Minute {
			t.Errorf("the list after the first object gives %v, %v, %v", page, more, err)
		}
		for range 2 {
			if err := s.Remove(ctx, names[0]); err != nil {
				t.Error(err)
			}
		}
		if _, err := s.Get(ctx, names[0], 0, int64(len(data))); !errors.Is(err, files.ErrNoObject) {
			t.Errorf("a removed object gives %v", err)
		}
		wrong := *s
		wrong.credentialFile = t.TempDir() + "/other"
		if err := os.WriteFile(wrong.credentialFile, []byte(objecttest.KeyID+":another-secret"), 0o600); err != nil {
			t.Fatal(err)
		}
		var refused *Error
		if _, err := wrong.Get(ctx, names[1], 0, int64(len(data))); !errors.As(err, &refused) || refused.Status != http.StatusForbidden {
			t.Errorf("a wrong secret gives %v", err)
		}
	})

	t.Run("ST-SUP-RP31-LC05-T07 A real S3-compatible server writes a mark only over the one that was read", func(t *testing.T) {
		s := bucket(t, "marks", nil, nil)
		if _, _, err := s.ReadMark(ctx, files.MarkName); !errors.Is(err, files.ErrNoObject) {
			t.Errorf("no mark gives %v", err)
		}
		if err := s.WriteMark(ctx, files.MarkName, []byte("one"), ""); err != nil {
			t.Fatal(err)
		}
		if err := s.WriteMark(ctx, files.MarkName, []byte("two"), ""); !errors.Is(err, files.ErrChanged) {
			t.Errorf("a second new mark gives %v", err)
		}
		_, tag, err := s.ReadMark(ctx, files.MarkName)
		if err != nil {
			t.Fatal(err)
		}
		if err := s.WriteMark(ctx, files.MarkName, []byte("two"), tag); err != nil {
			t.Error(err)
		}
		if err := s.WriteMark(ctx, files.MarkName, []byte("three"), tag); !errors.Is(err, files.ErrChanged) {
			t.Errorf("a write over an old tag gives %v", err)
		}
		if data, _, err := s.ReadMark(ctx, files.MarkName); err != nil || string(data) != "two" {
			t.Errorf("the mark is %q, %v", data, err)
		}
	})

	t.Run("ST-SUP-RP31-LC03-T14 The check reads the settings of the buckets of a real S3-compatible server", func(t *testing.T) {
		const on = `<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>Enabled</Status></VersioningConfiguration>`
		const ends = `<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Rule><ID>end</ID><Filter><Prefix></Prefix></Filter><Status>Enabled</Status><NoncurrentVersionExpiration><NoncurrentDays>30</NoncurrentDays></NoncurrentVersionExpiration></Rule></LifecycleConfiguration>`
		for _, c := range []struct {
			name     string
			header   http.Header
			settings map[string]string
			unsafe   bool
			want     files.BucketState
		}{
			{"plain", nil, nil, false, files.BucketState{}},
			{"versions", nil, map[string]string{"versioning": on}, true, files.BucketState{}},
			{"versions-end", nil, map[string]string{"versioning": on, "lifecycle": ends}, false, files.BucketState{Versions: true, OldVersionDays: 30}},
			{"lock", http.Header{"X-Amz-Bucket-Object-Lock-Enabled": {"true"}}, nil, true, files.BucketState{}},
		} {
			state, err := bucket(t, c.name, c.header, c.settings).Check(ctx)
			var refused *files.UnsafeError
			if errors.As(err, &refused) != c.unsafe || !c.unsafe && err != nil || state != c.want {
				t.Errorf("%s: %+v, %v", c.name, state, err)
			}
		}
	})
}
