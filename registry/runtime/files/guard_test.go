package files

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

func TestGuard(t *testing.T) {
	ctx := context.Background()
	photos := Entity{ID: "Photo", Table: "photos"}
	hidden := func(context.Context) error {
		return &manifest.Mismatch{Faults: []string{"the table public.photos has no policy wall"}}
	}

	t.Run("ST-SUP-RP31-LC02-T19 The cleaning removes no file of an entity whose rows seem to be gone when the database is not as the schema states, when too many files would go, or all of them", func(t *testing.T) {
		away := errors.New("no answer")
		for name, c := range map[string]struct {
			files, gone int
			guard       Guard
			went        int64
			reason      string
			err         error
		}{
			"a few of many":            {30, 3, Guard{}, 3, "", nil},
			"ten beside one":           {11, 10, Guard{}, 10, "", nil},
			"the only one":             {1, 1, Guard{}, 1, "", nil},
			"all of two":               {2, 2, Guard{}, 0, "2 of 2 files of Photo have no row, and one run may remove 10 percent", nil},
			"more than the share":      {30, 11, Guard{}, 0, "11 of 30 files", nil},
			"as many as the share":     {30, 15, Guard{Share: 50}, 15, "", nil},
			"all, and the share is so": {12, 12, Guard{Share: 100}, 12, "", nil},
			"a policy that is gone":    {30, 1, Guard{Share: 100, Check: hidden}, 0, "not as the schema states, so rows can be hidden", nil},
			"a check with no answer":   {30, 1, Guard{Check: func(context.Context) error { return away }}, 0, "", away},
			"nothing to remove":        {30, 0, Guard{Check: hidden}, 0, "", nil},
		} {
			t.Run(name, func(t *testing.T) {
				e := newEnv(t)
				e.photos(t)
				if _, err := e.admin.ExecContext(ctx, `INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, bytes, media_type, sha256, file_key, piece_bytes)
	SELECT CASE WHEN n % 2 = 0 THEN 'a' ELSE 'b' END, gen_random_uuid(), 'Photo', gen_random_uuid()::text, 'image', 1, 'ready', 'database', 0, 'image/png', '00', '\x00', 262144 FROM generate_series(1, $1) AS n`, c.files); err != nil {
					t.Fatal(err)
				}
				if _, err := e.admin.ExecContext(ctx, `INSERT INTO public.photos SELECT tenant_id, row_id::uuid FROM stego_files.files ORDER BY id OFFSET $1`, c.gone); err != nil {
					t.Fatal(err)
				}
				var reasons []string
				n, err := Clean(ctx, e.db, "public", Cleaning{Guard: c.guard, Stopped: func(s *StoppedError) { reasons = append(reasons, s.Reason) }}, photos)
				if left := e.count(t, `SELECT count(*) FROM stego_files.files`); n != c.went || left != int64(c.files)-c.went || !errors.Is(err, c.err) || c.err == nil && err != nil {
					t.Errorf("%d files went and %d are left, %v; want %d to go", n, left, err, c.went)
				}
				if got := strings.Join(reasons, ""); !strings.Contains(got, c.reason) || (c.reason == "") != (got == "") || strings.Contains(got, "wall") {
					t.Errorf("the reason is %q, want %q", got, c.reason)
				}
			})
		}
	})

	t.Run("ST-SUP-RP31-LC02-T20 The daily search removes no object when the database is not as the schema states or when too many would go, tells it in the health, and tries again after an hour", func(t *testing.T) {
		above := largeAbove
		largeAbove = 0
		defer func() { largeAbove = above }()
		b := newMemory("bucket")
		l := newLarges(t, "bucket", b)
		f := l.whole(t, "r1", largePicture(GroupBytes+9))
		// 1,100 more large files with one object each, in two pages, for two tenants.
		l.must(t, `WITH more AS (INSERT INTO stego_files.files (tenant_id, id, entity_id, row_id, field_id, version, state, store, parts, bytes, media_type, sha256, file_key, piece_bytes)
	SELECT CASE WHEN n % 11 = 0 THEN 'b' ELSE 'a' END, gen_random_uuid(), 'Photo', gen_random_uuid()::text, 'image', 1, 'ready', $1, ARRAY['files/more-' || n], 100, 'image/png', '00', '\x00', 262144 FROM generate_series(1, 1100) AS n RETURNING id, parts)
	INSERT INTO stego_files.objects (name, store, file_id) SELECT parts[1], $1, id FROM more`, b.id(t))
		now := time.Now()
		run := func(guard Guard, want string) {
			t.Helper()
			l.mover.now, l.mover.cfg.Guard = func() time.Time { return now }, guard
			l.must(t, `UPDATE stego_files.stores SET swept_at = pg_catalog.now() - interval '25 hours'`)
			if why := l.run(t, l.mover); !strings.Contains(why, want) || (want == "") != (why == "") {
				t.Errorf("the health tells %q, want %q", why, want)
			}
		}
		lost := func() int64 {
			return l.count(t, `SELECT count(*) FROM stego_files.objects WHERE lost_at IS NOT NULL OR dropped`)
		}
		run(Guard{Check: hidden}, "")
		if lost() != 0 {
			t.Errorf("%d objects of files that are there wait for their removal", lost())
		}
		// The records of 200 files are hidden, for which nothing says that they are gone.
		l.must(t, `CREATE TABLE public.away AS SELECT * FROM stego_files.files WHERE parts[1] LIKE 'files/more-%' ORDER BY id LIMIT 200`)
		l.must(t, `DELETE FROM stego_files.files WHERE id IN (SELECT id FROM public.away)`)
		run(Guard{}, "200 of 1101 files of more than 100 MiB have no record")
		run(Guard{Share: 100}, "200 of 1101 files")
		now = now.Add(61 * time.Minute)
		run(Guard{Share: 100, Check: hidden}, "not as the schema states")
		if lost() != 0 {
			t.Errorf("a search that stopped marked %d objects", lost())
		}
		now = now.Add(61 * time.Minute)
		run(Guard{Share: 100}, "")
		if lost() != 200 {
			t.Errorf("the search marked %d objects, want 200", lost())
		}
		l.must(t, `INSERT INTO stego_files.files SELECT * FROM public.away`)
		if run(Guard{}, ""); lost() != 0 {
			t.Errorf("%d objects of files that are there again wait", lost())
		}

		// Objects with no name: more of them than others in the bucket.
		var orphans []string
		for range 12 {
			orphans = append(orphans, newObject())
			b.set(orphans[len(orphans)-1], []byte("x"), now.Add(-49*time.Hour))
		}
		held := len(b.names(ObjectPrefix))
		run(Guard{}, "12 of 14 objects of the bucket have no name in the database")
		if n := len(b.names(ObjectPrefix)); n != held {
			t.Errorf("a search that stopped left %d objects of %d", n, held)
		}
		now = now.Add(61 * time.Minute)
		run(Guard{Share: 90}, "")
		for _, name := range b.names(ObjectPrefix) {
			if slices.Contains(orphans, name) {
				t.Errorf("the object %s with no name is left", name)
			}
		}
		if got, err := l.anywhere(t, "a", f.ID(), nil); err != nil || len(got) != GroupBytes+9 {
			t.Errorf("the file gave %d bytes, %v", len(got), err)
		}
	})
}
