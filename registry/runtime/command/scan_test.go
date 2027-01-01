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
	// hold runs for each file while others can be scanned, and fault gives the error of a file.
	hold  func(size int64)
	fault func(size int64) error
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
	if s.hold != nil {
		s.hold(size)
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
	if s.fault != nil {
		if err := s.fault(size); err != nil {
			return files.Verdict{}, err
		}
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
	s.pictures.spec.Scan = func(row Scanner) (v picture, m Meta, err error) {
		err = row.Scan(&v.ID, &v.OrderID, files.Into(&v.Content), files.IntoScanned(&v.Extra), &m.Version, &m.Token)
		m.ID = v.ID
		return v, m, err
	}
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

// other gives the row id of the tenant of a file that waits for its scan. The list of the tenants has t2 after t1.
func (s *scans) other(of, id string, size int) {
	s.t.Helper()
	s.exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('` + of + `') ON CONFLICT DO NOTHING`)
	f, err := s.rt.files.Prepare(of, "image/png", pictureOf(size, id))
	if err != nil {
		s.t.Fatal(err)
	}
	f = f.ToCheck()
	field := s.pictures.spec.Files[1]
	if err := s.rt.inTenant(context.Background(), mustTenant(s.t, of), func(tx files.Tx) error {
		_, err := s.rt.files.Put(context.Background(), tx, of, []files.New{{Owner: files.Owner{EntityID: field.EntityID, FieldID: field.ID, Row: id, Version: 1}, File: f}})
		return err
	}); err != nil {
		s.t.Fatal(err)
	}
	if _, err := s.admin.Exec(`INSERT INTO pictures (tenant_id, id, order_id, extra) VALUES ($1, $2, 'o1', $3)`, of, id, files.Column(f)); err != nil {
		s.t.Fatal(err)
	}
}

const waitsFor = `SELECT count(*) FROM stego_files.files WHERE state = 'checking' AND tenant_id = $1`

func TestFairScans(t *testing.T) {
	t.Run("ST-SUP-RP31-LC06-T11 The files of one tenant that take long, and those that it adds while the job runs, keep no file of another tenant from its scan, also of one that comes later", func(t *testing.T) {
		s := newScans(t)
		s.exec(`INSERT INTO pictures (tenant_id, id, order_id) SELECT 't1', 'x' || n, 'o1' FROM generate_series(1, 9) AS n`)
		for i := range 9 {
			s.put(fmt.Sprintf("x%d", i+1), "extra", "image/png", pictureOf(60, "slow"), nil)
		}
		s.other("t2", "v1", 77)
		// Each file of t1 stays with the scanner until the end of the test.
		hold := make(chan struct{})
		s.scanner.hold = func(size int64) {
			if size == 60 {
				<-hold
			}
		}
		ended := make(chan error, 1)
		go func() { ended <- s.checks.Run(context.Background()) }()
		eventually := func(what string, holds func() bool) {
			t.Helper()
			for end := time.Now().Add(2 * FileChecksEvery); !holds(); time.Sleep(10 * time.Millisecond) {
				if time.Now().After(end) {
					t.Errorf("FAILED: %s", what)
					return
				}
			}
		}
		eventually("the file of t2 got its answer", func() bool { return s.count(waitsFor, "t2") == 0 })
		// The job runs still, and t3 comes with its first file.
		s.other("t3", "w1", 78)
		eventually("the file of a later tenant got its answer", func() bool { return s.count(waitsFor, "t3") == 0 })
		select {
		case err := <-ended:
			t.Errorf("the job ended while t1 waits: %v", err)
		default:
		}
		if n := s.count(waitsFor, "t1"); n != 9 {
			t.Errorf("%d files of t1 wait", n)
		}
		close(hold)
		if err := <-ended; err != nil || s.count(waitsFor, "t1") != 0 {
			t.Errorf("the job gave %v, and left %d files", err, s.count(waitsFor, "t1"))
		}
	})

	t.Run("ST-SUP-RP31-LC06-T12 Files of one tenant that get no answer stop no scan of another tenant, and a provider that does not answer its check gets no file until it does", func(t *testing.T) {
		s := newScans(t)
		for i := 1; i < 9; i++ {
			s.put(fmt.Sprintf("p%d", i), "extra", "image/png", pictureOf(60, "none"), nil)
		}
		s.other("t2", "v1", 77)
		s.scanner.fault = func(size int64) error {
			if size == 60 {
				return fmt.Errorf("%w: clamd says nothing", files.ErrScanner)
			}
			return nil
		}
		if why := s.check(); s.count(waitsFor, "t2") != 0 || !strings.Contains(why, "clamd says nothing") && s.count(waitsFor, "t1") != 8 {
			t.Errorf("%d files of t2 and %d of t1 wait, and the job says %q", s.count(waitsFor, "t2"), s.count(waitsFor, "t1"), why)
		}
		// The provider goes away during a scan: no more than the scans of that moment are lost.
		s.now = s.now.Add(checksRetryMax)
		s.scanner.set(func() {
			s.scanner.sizes, s.scanner.weak = nil, fmt.Errorf("%w: it went away", files.ErrScanner)
		})
		s.checks.checked["stub"] = s.now
		if why := s.check(); !strings.Contains(why, "it went away") || len(s.scanner.sizes) > checksAtOnce {
			t.Errorf("a provider that went away got %d files, and the job says %q", len(s.scanner.sizes), why)
		}
		s.scanner.set(func() { s.scanner.weak, s.scanner.fault = nil, nil })
		s.now = s.now.Add(checksRetryMax)
		if why := s.check(); why != "" || s.count(waitsFor, "t1") != 0 {
			t.Errorf("after the provider came back %d files wait, and the job says %q", s.count(waitsFor, "t1"), why)
		}
		// A file with no answer that its person deletes leaves nothing in the health.
		s.scanner.set(func() {
			s.scanner.fault = func(int64) error { return fmt.Errorf("%w: clamd says nothing", files.ErrScanner) }
		})
		s.other("t2", "v2", 77)
		if why := s.check(); !strings.Contains(why, "clamd says nothing") {
			t.Errorf("a file with no answer gives %q", why)
		}
		s.exec(`DELETE FROM stego_files.chunks WHERE file_id = (SELECT id FROM stego_files.files WHERE row_id = 'v2')`, `DELETE FROM stego_files.files WHERE row_id = 'v2'`)
		if why := s.check(); why != "" {
			t.Errorf("after the delete of the file the job says %q", why)
		}
	})
}

func TestFileScan(t *testing.T) {
	clean, bad := pictureOf(files.SmallBytes+files.PieceBytes+5, "large"), pictureOf(files.SmallBytes+9, "bad")

	t.Run("ST-SUP-RP31-LC06-T01 A file of a field with a scan is checking on each way in, and becomes ready or refused only by the answer, with an audit row and a change event", func(t *testing.T) {
		s := newScans(t)
		for id, a := range map[string]fileAnswer{"p1": s.put("p1", "extra", "image/png", pictureOf(60, "small"), nil), "p2": s.put("p2", "extra", "image/png", clean, nil),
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

	t.Run("ST-SUP-RP31-LC06-T14 The answer, the row, the audit record and the change event of a file say whether its scan passed, and a file from before the scan says none", func(t *testing.T) {
		s := newScans(t)
		for id, data := range map[string][]byte{"p1": clean, "p2": bad, "p3": pictureOf(60, "old")} {
			if a := s.put(id, "extra", "image/png", data, nil); a.status != http.StatusCreated || a.body["scan"] != files.ScanNone {
				t.Errorf("the upload of %s gave %d %v", id, a.status, a.body)
			}
		}
		if a := s.put("p5", "content", "image/png", pictureOf(60, ""), nil); a.status != http.StatusCreated || a.body["scan"] != nil {
			t.Errorf("a file of a field with no scan gave %d %v", a.status, a.body)
		}
		if why := s.check(); why != "" {
			t.Fatal(why)
		}
		s.exec(`UPDATE pictures SET extra = extra - 'scan' WHERE id = 'p3'`)
		for id, c := range map[string]struct {
			data []byte
			want string
		}{"p1": {clean, files.ScanPassed}, "p2": {bad, files.ScanNone}, "p3": {pictureOf(60, "old"), files.ScanNone}} {
			if a := s.put(id, "extra", "image/png", c.data, nil); a.status != http.StatusOK || a.body["scan"] != c.want {
				t.Errorf("the file of %s is %v, want the mark %s", id, a.body, c.want)
			}
		}
		for id, want := range map[string]string{"p1": files.ScanPassed, "p2": files.ScanNone} {
			if n := s.count(`SELECT count(*) FROM audit_event WHERE action = 'file-checks' AND resource_id = $1 AND before->'extra'->>'scan' = 'none' AND after->'extra'->>'scan' = $2`, id, want); n != 1 {
				t.Errorf("%d audit records of %s say %s", n, id, want)
			}
			if n := s.count(`SELECT count(*) FROM stego_outbox.messages WHERE kind = 'picture-updated' AND convert_from(payload, 'UTF8')::jsonb->>'id' = $1 AND convert_from(payload, 'UTF8')::jsonb->'scan' = jsonb_build_object('extra', $2::text)`, id, want); n != 1 {
				t.Errorf("%d change events of %s say %s", n, id, want)
			}
		}
		if text, err := changeEventPayload("Picture", ActionUpdated, "p1", s.pictures.eventData(picture{ID: "p1"})); err != nil || string(text) != `{"entity":"Picture","action":"updated","id":"p1"}` {
			t.Errorf("the event of a row with no file is %s, %v", text, err)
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
		// Files with no answer are told, each one is tried once, and a provider that is not there gets none.
		s.now = s.now.Add(time.Hour)
		for i := 2; i < 9; i++ {
			s.put(fmt.Sprintf("p%d", i), "extra", "image/png", pictureOf(60, "x"), nil)
		}
		s.scanner.sizes = nil
		if why := s.check(); !strings.Contains(why, "the scanner stub gives no answer") || len(s.scanner.sizes) != 8 {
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

func TestScanOfAnEarlierVersion(t *testing.T) {
	t.Run("ST-SUP-RC20-OC74-T15 The answer of a scan for a file that a newer version replaced goes to the record of that version alone, and the row keeps the file that it has", func(t *testing.T) {
		s := newScans(t)
		s.pictures.spec.Files[1].Keep = true
		s.pictures.spec.Scan = func(row Scanner) (v picture, m Meta, err error) {
			err = row.Scan(&v.ID, &v.OrderID, files.Into(&v.Content), files.IntoKept(&v.Extra, true), &m.Version, &m.Token)
			m.ID = v.ID
			return v, m, err
		}
		s.routes(t)
		clean, bad, last := pictureOf(60, "one"), pictureOf(61, "bad"), pictureOf(62, "last")
		var tag string
		for i, data := range [][]byte{clean, bad, last} {
			var change func(*http.Request)
			if tag != "" {
				change = ifMatch(tag)
			}
			a := s.put("p1", "extra", "image/png", data, change)
			if a.status != http.StatusCreated || a.body["version"] != float64(i+1) || a.body["state"] != files.Checking {
				t.Fatalf("the upload %d gave %d %v", i+1, a.status, a.body)
			}
			tag = a.header.Get("Etag")
		}
		if why := s.check(); why != "" {
			t.Fatal(why)
		}
		for version, want := range map[int]string{1: files.Ready, 2: files.Refused, 3: files.Ready} {
			if n := s.count(`SELECT count(*) FROM stego_files.files WHERE row_id = 'p1' AND version = $1 AND state = $2`, version, want); n != 1 {
				t.Errorf("the version %d is not %s", version, want)
			}
		}
		if n := s.count(`SELECT count(*) FROM pictures WHERE id = 'p1' AND extra->>'state' = 'ready' AND extra->>'sha256' = $1`, hexOf(last)); n != 1 {
			t.Error("the row does not hold the last version as ready")
		}
		s.check()
		if n := len(s.scanner.sizes); n != 3 {
			t.Errorf("the scanner got %d files, want each version one time", n)
		}
	})
}
