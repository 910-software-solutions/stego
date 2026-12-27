package command

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// scanner is a provider in memory: it refuses a file that holds bad, and gives no answer while silent is set.
type scanner struct {
	mu     sync.Mutex
	silent error
	weak   error
	most   int64
	sizes  []int64
	during func()
}

func (s *scanner) Name() string    { return "stub" }
func (s *scanner) MaxBytes() int64 { return s.most }

func (s *scanner) Check(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.weak
}

func (s *scanner) Scan(_ context.Context, size int64, body io.Reader) (files.Verdict, error) {
	data, err := io.ReadAll(body)
	if err != nil {
		return files.Verdict{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.during != nil {
		s.during()
	}
	if int64(len(data)) != size {
		return files.Verdict{}, fmt.Errorf("%d bytes came of %d", len(data), size)
	}
	s.sizes = append(s.sizes, size)
	if s.silent != nil {
		return files.Verdict{}, s.silent
	}
	return files.Verdict{Refused: bytes.Contains(data, []byte("bad")), Name: "Test.Bad"}, nil
}

func (s *scanner) set(change func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	change()
}

// scans is the env of a service whose field extra declares a scan, with object storage.
type scans struct {
	*outsides
	scanner *scanner
	checks  *FileChecks
	now     time.Time
}

func newScans(t *testing.T) *scans {
	t.Helper()
	s := &scans{outsides: newOutsides(t), scanner: &scanner{most: files.MaxOutsideBytes}, now: time.Now()}
	s.pictures.spec.Files[1].Scan = true
	s.exec(files.ScanMigration(), files.ScanMigration())
	var err error
	if s.checks, err = NewFileChecks(s.rt, FileChecksConfig{Schema: "public", Scanners: []files.Scanner{s.scanner},
		Fields:       []CheckedField{{Entity: "Picture", Field: "extra", Provider: "stub", KeepRefused: 72 * time.Hour}},
		ChangeEvents: []ChangeEvents{{Entity: "Picture", Created: "picture-created", Updated: "picture-updated", Deleted: "picture-deleted"}}}); err != nil {
		t.Fatal(err)
	}
	s.checks.now = func() time.Time { return s.now }
	return s
}

// check runs the job once and gives what it cannot do.
func (s *scans) check() string {
	s.t.Helper()
	if err := s.checks.Run(context.Background()); err != nil {
		s.t.Fatal(err)
	}
	return s.checks.Degraded()
}

func (s *scans) inState(state string) int {
	return s.count(`SELECT count(*) FROM pictures AS p JOIN stego_files.files AS f ON f.id = (p.extra->>'id')::uuid WHERE p.extra->>'state' = $1 AND f.state = $1`, state)
}

func TestFileScan(t *testing.T) {
	clean, bad := pictureOf(files.SmallBytes+files.PieceBytes+5, "large"), pictureOf(files.SmallBytes+9, "bad")

	t.Run("ST-SUP-RP31-LC06-T01 A file of a field with a scan is checking on each way in, and becomes ready or refused only by the answer, with an audit row and a change event", func(t *testing.T) {
		s := newScans(t)
		for id, a := range map[string]answer{"p1": s.put("p1", "extra", "image/png", pictureOf(60, "small"), nil), "p2": s.put("p2", "extra", "image/png", clean, nil),
			"p3": s.patch(s.begin("p3", len(bad), bad[:70]), 70, bad[70:], true)} {
			if a.status != http.StatusCreated || a.body["state"] != files.Checking {
				t.Errorf("the upload of %s gave %d %v", id, a.status, a.body)
			}
		}
		if err := s.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			row, err := r.GetForUpdate(ctx, "p4")
			if err != nil {
				return err
			}
			value := row.Value()
			if value.Extra, err = h.NewFile("image/png", pictureOf(80, "made")); err != nil {
				return err
			}
			after, err := r.Update(ctx, row, value)
			if err == nil && after.Value().Extra.State() != files.Checking {
				t.Errorf("a file of a fill is %s", after.Value().Extra.State())
			}
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if a := s.put("p5", "content", "image/png", pictureOf(60, ""), nil); a.body["state"] != files.Ready {
			t.Errorf("a file of a field with no scan is %v", a.body)
		}
		if a := s.put("p2", "extra", "image/png", clean, nil); a.status != http.StatusOK || a.body["state"] != files.Checking {
			t.Errorf("the same bytes gave %d %v", a.status, a.body)
		}
		read := func(id string) error {
			return RunWorker(s.ctx, s.rt, s.worker("preview", "edit", nil, s.pictures), tick, mustTenant(t, "t1"), nil, func(ctx context.Context, _ time.Time, h *Handle[testProbe]) error {
				row, err := repo(t, h, s.pictures).Get(ctx, id)
				if err != nil {
					return err
				}
				return h.ReadFile(ctx, row.Value().Extra, io.Discard)
			})
		}
		if err := read("p2"); !errors.Is(err, ErrFileNotReady) {
			t.Errorf("a worker read a file that is checked: %v", err)
		}
		if n := s.inState(files.Checking); n != 4 {
			t.Fatalf("%d files wait", n)
		}
		if why := s.check(); why != "" {
			t.Errorf("the job says %q", why)
		}
		slices.Sort(s.scanner.sizes)
		if want := []int64{60, 80, int64(len(bad)), int64(len(clean))}; !slices.Equal(s.scanner.sizes, want) {
			t.Errorf("the scanner got files of %v bytes, want %v", s.scanner.sizes, want)
		}
		if ready, refused := s.inState(files.Ready), s.inState(files.Refused); ready != 3 || refused != 1 {
			t.Errorf("%d files are ready and %d refused", ready, refused)
		}
		if err := read("p2"); err != nil {
			t.Errorf("a clean file gave %v", err)
		}
		if err := read("p3"); !errors.Is(err, ErrFileNotReady) {
			t.Errorf("a refused file gave %v", err)
		}
		if n := s.count(`SELECT count(*) FROM audit_event WHERE action = 'file-checks' AND actor_id = 'service_account:file-checks' AND outcome = 'ok' AND resource_type = 'picture'`); n != 4 {
			t.Errorf("%d audit rows of the answers, want 4", n)
		}
		if n := s.count(`SELECT count(*) FROM stego_outbox.messages WHERE kind = 'picture-updated'`); n != 4 {
			t.Errorf("%d change events of the answers, want 4", n)
		}
		s.check()
		if n := len(s.scanner.sizes); n != 4 {
			t.Errorf("a second run scanned files again: %d", n)
		}
		if a := s.put("p3", "extra", "image/png", bad, nil); a.status != http.StatusOK || a.body["state"] != files.Refused {
			t.Errorf("the refused bytes again gave %d %v", a.status, a.body)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T02 With no answer, an error or a wrong read the file stays checking, the next try waits longer, and the health shows the scanner and a wait of more than 1 hour", func(t *testing.T) {
		s := newScans(t)
		s.put("p1", "extra", "image/png", clean, nil)
		s.scanner.set(func() { s.scanner.silent = fmt.Errorf("%w: it takes too long", files.ErrScanner) })
		s.check()
		if n := s.inState(files.Checking); n != 1 || len(s.scanner.sizes) != 1 {
			t.Errorf("%d files wait after %d scans", n, len(s.scanner.sizes))
		}
		s.check()
		if n := len(s.scanner.sizes); n != 1 {
			t.Errorf("the file was tried again at once: %d scans", n)
		}
		for i := range 2 {
			s.now = s.now.Add(checksRetryMin << i)
			s.check()
			if n := len(s.scanner.sizes); n != 2+i {
				t.Errorf("%d scans after wait %d", n, i+1)
			}
		}
		s.exec(`UPDATE stego_files.files SET touched_at = touched_at - interval '61 minutes'`)
		if why := s.check(); !strings.Contains(why, "more than 1 hour") {
			t.Errorf("a wait of more than an hour gives %q", why)
		}
		// Three files with no answer end the scans of a run, and a provider that is not there gets none.
		s.now = s.now.Add(time.Hour)
		for i := 2; i < 9; i++ {
			s.put(fmt.Sprintf("p%d", i), "extra", "image/png", pictureOf(60, "x"), nil)
		}
		s.scanner.sizes = nil
		if why := s.check(); !strings.Contains(why, "the scanner stub gives no answer") || len(s.scanner.sizes) > checksFaults+checksAtOnce {
			t.Errorf("the job says %q after %d scans", why, len(s.scanner.sizes))
		}
		s.scanner.set(func() {
			s.scanner.weak, s.scanner.sizes = fmt.Errorf("%w: it is not there", files.ErrScanner), nil
		})
		s.now = s.now.Add(2 * checksProvider)
		if why := s.check(); !strings.Contains(why, "not there") || len(s.scanner.sizes) != 0 {
			t.Errorf("the job says %q after %d scans", why, len(s.scanner.sizes))
		}
		s.scanner.set(func() { s.scanner.silent, s.scanner.weak = nil, errors.New("the signatures are old") })
		if why := s.check(); why != "a file waits for more than 1 hour for the answer of its scan" && !strings.Contains(why, "the signatures are old") {
			t.Errorf("weak answers give %q", why)
		}
		if n := s.inState(files.Ready); n != 8 {
			t.Errorf("%d files are ready after the scanner came back, want 8", n)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T03 The bytes of a refused file go after the declared time from each store, with their space, and the record and the row stay until their delete", func(t *testing.T) {
		s := newScans(t)
		s.put("p1", "extra", "image/png", bad, nil)
		s.put("p2", "extra", "image/png", append(bytes.Clone(bad), 1), nil)
		// The files move while they wait, and one of the objects is then the only copy.
		if why := s.move(); why != "" || len(s.bucket.Names()) != 3 {
			t.Fatalf("the move says %q", why)
		}
		s.check()
		if n := s.inState(files.Refused); n != 2 {
			t.Fatalf("%d files are refused", n)
		}
		s.exec(`UPDATE stego_files.files SET touched_at = touched_at - interval '71 hours'`)
		s.check()
		if got := s.stored(); got[0] != 2 || got[2] != 2*len(bad)+1 {
			t.Errorf("before the time the store holds %v", got)
		}
		s.exec(`UPDATE stego_files.files SET touched_at = touched_at - interval '1 hour' WHERE row_id = 'p1'`)
		s.deliver()
		s.check()
		if got := s.stored(); got[0] != 2 || got[2] != len(bad)+1 {
			t.Errorf("after the time the store holds %v", got)
		}
		s.waitFor(1, `SELECT count(*) FROM stego_files.objects`)
		if n := len(s.bucket.Names()); n != 2 {
			t.Errorf("%d objects are left with the mark, want 2", n)
		}
		if n := s.inState(files.Refused); n != 2 {
			t.Errorf("%d rows show the refused file", n)
		}
		if err := s.edit("", func(ctx context.Context, h *Handle[testProbe], r *Repository[picture], _ Loaded[order]) error {
			for _, id := range []string{"p1", "p2"} {
				row, err := r.GetForDelete(ctx, id)
				if err != nil {
					return err
				}
				if err := r.Delete(ctx, row); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		s.waitFor(0, `SELECT count(*) FROM stego_files.objects`)
		if got := s.stored(); got != [3]int{} {
			t.Errorf("after the delete the store holds %v", got)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T04 A file whose row goes, or that moves, during its scan gives no wrong state, and an answer that came first stays", func(t *testing.T) {
		s := newScans(t)
		s.put("p1", "extra", "image/png", clean, nil)
		s.put("p2", "extra", "image/png", append(bytes.Clone(clean), 1), nil)
		once := false
		s.scanner.during = func() {
			if once {
				return
			}
			once = true
			s.exec(`DELETE FROM pictures WHERE id = 'p1'`, `DELETE FROM stego_files.chunks WHERE file_id = (SELECT id FROM stego_files.files WHERE row_id = 'p1')`, `DELETE FROM stego_files.files WHERE row_id = 'p1'`)
			if why := s.move(); why != "" {
				t.Errorf("the move says %q", why)
			}
		}
		s.check()
		s.now = s.now.Add(time.Hour)
		s.check()
		if n := s.inState(files.Ready); n != 1 || s.count(allRecords) != 1 || s.count(`SELECT count(*) FROM stego_files.files WHERE store <> 'database'`) != 1 {
			t.Errorf("%d files are ready in the store outside", n)
		}
		s.scanner.during = nil
		s.put("p3", "extra", "image/png", bad, nil)
		s.scanner.during = func() {
			s.scanner.during = nil
			s.exec(`UPDATE stego_files.files SET state = 'refused' WHERE row_id = 'p3'`, `UPDATE pictures SET extra = jsonb_set(extra, '{state}', '"refused"'), version = version + 1 WHERE id = 'p3'`)
		}
		s.check()
		if n := s.count(`SELECT count(*) FROM audit_event WHERE action = 'file-checks' AND resource_id = 'p3'`); n != 0 || s.inState(files.Refused) != 1 {
			t.Errorf("a second answer wrote %d audit rows", n)
		}
	})

	t.Run("ST-SUP-RP31-LC06-T05 A scan of a field that declares none, by a provider that is not there, over what the provider takes, or that keeps refused bytes longer than 30 days is refused", func(t *testing.T) {
		s := newScans(t)
		good := CheckedField{Entity: "Picture", Field: "extra", Provider: "stub"}
		for name, change := range map[string]func(c *FileChecksConfig){
			"no field":             func(c *FileChecksConfig) { c.Fields = nil },
			"another entity":       func(c *FileChecksConfig) { c.Fields[0].Entity = "Photo" },
			"no scan":              func(c *FileChecksConfig) { c.Fields[0].Field = "content" },
			"no provider":          func(c *FileChecksConfig) { c.Fields[0].Provider = "other" },
			"31 days":              func(c *FileChecksConfig) { c.Fields[0].KeepRefused = 31 * 24 * time.Hour },
			"a small provider":     func(c *FileChecksConfig) { c.Scanners = []files.Scanner{&scanner{most: files.SmallBytes}} },
			"no name of its event": func(c *FileChecksConfig) { c.ChangeEvents = []ChangeEvents{{Entity: "Picture"}} },
			"no schema":            func(c *FileChecksConfig) { c.Schema = "" },
		} {
			cfg := FileChecksConfig{Schema: "public", Scanners: []files.Scanner{s.scanner}, Fields: []CheckedField{good}}
			if _, err := NewFileChecks(s.rt, cfg); err != nil {
				t.Fatal(err)
			}
			change(&cfg)
			if _, err := NewFileChecks(s.rt, cfg); err == nil {
				t.Errorf("%s: the job was made", name)
			}
		}
	})
}
