package command

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
)

// projectCounter counts the wrong checks of a field of a project.
var projectCounter = Must(NewCounter(CounterSpec{Entity: "Project", Field: "pin", Limit: 2, UnlockAfter: time.Hour}))

// markedPicture gives the pictures of the upload tests both marks.
func markedPicture(s *EntitySpec[picture]) {
	*s = withMarks(*s, markStatements("pictures", false))
	s.Scan = func(row Scanner) (picture, Meta, error) {
		var v picture
		var m Meta
		var trashed, archived sql.NullTime
		err := row.Scan(&v.ID, &v.OrderID, files.Into(&v.Content), files.Into(&v.Extra), &m.Version, &m.Token, &trashed, &archived)
		m.ID, m.Marks.Trashed, m.Marks.Archived = v.ID, trashed.Time, archived.Time
		return v, m, err
	}
	s.WithUnique = func(a, _ picture) picture { return a }
}

// readerFunc is a reader that runs a function.
type readerFunc func(p []byte) (int, error)

func (f readerFunc) Read(p []byte) (int, error) { return f(p) }

func TestMarksWithFiles(t *testing.T) {
	t.Run("ST-SUP-RP10-LC73-T03 An upload to an archived row is refused with row.archived before a byte is read, also with the same bytes, and one whose row is archived on its way too", func(t *testing.T) {
		u := newUploadsOf(t, nil, markedPicture)
		u.exec(`ALTER TABLE pictures ADD COLUMN trashed_at timestamptz, ADD COLUMN trashed_by text, ADD COLUMN archived_at timestamptz, ADD COLUMN archived_by text`)
		body := []byte("the text of a file")
		if a := u.put("p1", "extra", "text/plain", body, nil); a.status != http.StatusCreated {
			t.Fatalf("the upload gave %+v", a)
		}
		before := u.stored()
		u.exec(`UPDATE pictures SET archived_at = now(), archived_by = 'u-7', version = version + 1 WHERE id = 'p1'`)
		for name, bytes := range map[string][]byte{"the same bytes": body, "other bytes": []byte("other bytes")} {
			if a := u.put("p1", "extra", "text/plain", bytes, nil); a.status != http.StatusConflict || a.code() != "row.archived" {
				t.Errorf("an upload of %s gave %+v", name, a)
			}
		}
		// The row is archived after the first decision and before the first byte: the body waits for the decision, and the
		// update then for the end of the transaction that decided.
		decided := make(chan struct{})
		once := sync.OnceFunc(func() { close(decided) })
		u.decision.setAfter(func(d evaluation) {
			if d.Action == "upload" && d.Resource == "picture:p2" {
				once()
			}
		})
		defer u.decision.setAfter(nil)
		large := bytes.Repeat([]byte("x"), 2*files.SmallBytes)
		archive := sync.OnceFunc(func() {
			<-decided
			u.exec(`UPDATE pictures SET archived_at = now(), archived_by = 'u-7', version = version + 1 WHERE id = 'p2'`)
		})
		if a := u.put("p2", "extra", "text/plain", large, func(r *http.Request) {
			r.Body = io.NopCloser(io.MultiReader(readerFunc(func([]byte) (int, error) { archive(); return 0, io.EOF }), bytes.NewReader(large)))
		}); a.status != http.StatusConflict || a.code() != "row.archived" {
			t.Errorf("an upload to a row that is archived on its way gave %+v", a)
		}
		if got := u.stored(); got != before {
			t.Errorf("the refused uploads changed the stored files from %v to %v", before, got)
		}
	})

	t.Run("ST-SUP-RP10-LC73-T04 A reset of the attempts of an archived row is refused, and one of a row in the trash finds no row", func(t *testing.T) {
		e := newMarkEnv(t, nil)
		e.exec(`INSERT INTO mark_projects (tenant_id, id, name) VALUES ('t1', 'live', 'a'), ('t1', 'kept', 'b'), ('t1', 'gone', 'c')`,
			`UPDATE mark_projects SET archived_at = now() WHERE id = 'kept'`, `UPDATE mark_projects SET trashed_at = now() WHERE id = 'gone'`)
		cmd := e.command("unlock", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resets = "unlock", []string{"Project.pin"}
			s.Resource = &Resource{Type: "project", Token: "SELECT authz_token FROM mark_projects WHERE tenant_id = $1 AND id = $2 FOR SHARE",
				ValidID: func(id string) bool { return id != "" }, Marks: e.projects.spec.Marks.Of}
		}, e.projects)
		reset := func(id string, read bool) error {
			req := e.request("t1", u7(t), fmt.Sprintf("reset-%s-%t", id, read), `{}`)
			req.Resource = "live"
			_, err := e.run(cmd, req, func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				if !read {
					return ok, ResetAttemptsByID(ctx, h, projectCounter, id)
				}
				p, err := repo(t, h, e.projects).With(Trashed).Get(ctx, id)
				if err != nil {
					return ok, err
				}
				return ok, ResetAttempts(ctx, h, projectCounter, p)
			})
			return err
		}
		for _, read := range []bool{false, true} {
			for id, want := range map[string]error{"live": nil, "kept": ErrArchived, "gone": ErrNotFound} {
				if err := reset(id, read); !errors.Is(err, want) {
					t.Errorf("a reset of %s (read %t) gave %v, want %v", id, read, err, want)
				}
			}
		}
		if n := e.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'unlock' AND after::text LIKE '%attempts_reset%'`); n != 2 {
			t.Errorf("%d resets are audited, want the 2 of the live row", n)
		}
	})

	t.Run("ST-SUP-RP10-LC73-T05 The statements of an entity after the contract of a seal have no condition on a mark, and its lists have each", func(t *testing.T) {
		s := markNodeSpec()
		s.AfterSeal = &AfterSeal[markNode]{Table: "public.mark_nodes", Clear: []string{"x"}, Changes: []string{"c"}, Select: s.Select, SelectForUpdate: s.SelectForUpdate,
			SelectForDelete: s.SelectForDelete, Insert: s.Insert, Update: s.Update, Scan: s.Scan, Values: s.Values}
		sealed, err := NewEntity(s)
		if err != nil {
			t.Fatal(err)
		}
		read := "SELECT 1 FROM mark_nodes WHERE tenant_id = $1" + notTrashedBelow + notArchived
		if _, err := NewList(sealed, ListSpec{Name: "all", Read: read, ReadAfterSeal: read}); err != nil {
			t.Fatal(err)
		}
		if _, err := NewList(sealed, ListSpec{Name: "all", Read: read, ReadAfterSeal: strings.ReplaceAll(read, notArchived, "")}); err == nil {
			t.Error("a list after the seal with no condition on the archive is taken")
		}
		s.AfterSeal.Select += notArchived
		if _, err := NewEntity(s); err == nil {
			t.Error("a Select after the seal with a condition on the archive is taken")
		}
	})
}
