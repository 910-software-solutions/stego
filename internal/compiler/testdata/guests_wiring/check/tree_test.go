package opencheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// shelf is a service whose documents are a tree, with the tenant of ann, its administrator.
type shelf struct{ *wide }

func startShelf(t *testing.T) shelf {
	w := shelf{&wide{fixture: start(t)}}
	w.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	w.eventually("the tenant of ann", func() bool {
		a := w.open(w.a, "ann", "Prefer: wait=20")
		w.firm = a.body.TenantID
		return a.status == http.StatusCreated
	})
	w.eventually("the administrator creates", func() bool {
		return w.in(w.a, "ann", http.MethodPost, "/documents", `{"title":"first"}`).status == http.StatusCreated
	})
	return w
}

// invite gives the secret of an invitation to a row.
func (w shelf) invite(entity, id, as string) string {
	w.t.Helper()
	var made struct {
		Secret string `json:"secret"`
	}
	must(w.t, json.Unmarshal([]byte(w.ok("ann", http.MethodPost, "/stego/share-invitations", fmt.Sprintf(`{"entity":%q,"id":%q,"as":%q}`, entity, id, as)).text), &made))
	return made.Secret
}

func (w shelf) accept(sub, secret string) answer {
	return w.send(w.a, sub, http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, secret), "Prefer: wait=20")
}

func (w shelf) share(sub, entity, id, as string) {
	w.t.Helper()
	if a := w.accept(sub, w.invite(entity, id, as)); a.status != http.StatusOK {
		w.t.Fatalf("%s accepts: %d %s", sub, a.status, a.text)
	}
}

func (w shelf) note(document, text string) string {
	w.t.Helper()
	var id string
	w.eventually("the note "+text, func() bool {
		a := w.in(w.a, "ann", http.MethodPost, "/documents/"+document+"/notes", fmt.Sprintf(`{"text":%q}`, text))
		id = a.body.ID
		return a.status == http.StatusCreated
	})
	w.eventually("ann reads the note "+text, func() bool {
		return w.in(w.b, "ann", http.MethodGet, "/documents/"+document+"/notes/"+id, "").status == http.StatusOK
	})
	return id
}

// below makes a document below the document top.
func (w shelf) below(top string) string {
	w.t.Helper()
	id := w.ok("ann", http.MethodPost, "/documents", fmt.Sprintf(`{"title":"below","parent_id":%q}`, top)).body.ID
	w.eventually("ann reads the document below", func() bool { return w.in(w.b, "ann", http.MethodGet, "/documents/"+id, "").status == http.StatusOK })
	return id
}

// count gives how many rows of the statement name one of the rows ids.
func (w shelf) count(statement string, ids ...string) (n int) {
	w.t.Helper()
	must(w.t, w.admin.QueryRow(statement, ids).Scan(&n))
	return n
}

// gone waits until the rows are deleted, and checks that no share and no invitation is left of them.
func (w shelf) gone(t *testing.T, ids ...string) {
	t.Helper()
	w.eventually("the service deletes the rows", func() bool {
		return w.count("SELECT (SELECT count(*) FROM documents WHERE id::text = ANY ($1)) + (SELECT count(*) FROM notes WHERE id::text = ANY ($1))", ids...) == 0
	})
	if n := w.count("SELECT (SELECT count(*) FROM stego.stego_shares WHERE row_id = ANY ($1)) + (SELECT count(*) FROM stego.stego_share_invitations WHERE row_id = ANY ($1))", ids...); n != 0 {
		t.Errorf("%d shares and invitations of deleted rows are left", n)
	}
}

// TestTreeGuests deletes a document whose rows below it are shared with guests.
func TestTreeGuests(t *testing.T) {
	w := startShelf(t)

	t.Run("ST-SUP-RP04-LC23-T17 A delete of a document takes the shared document below it and its shared note with it, and ends their shares, their invitations and the stored answers of their guests", func(t *testing.T) {
		stays, top := w.document("stays"), w.document("top")
		below := w.below(top)
		of := w.note(below, "of ann")
		// gus keeps another share, so the tenant still admits them after the delete.
		w.share("gus", "Document", stays, "partner")
		w.share("gus", "Document", below, "partner")
		w.share("eve", "Note", of, "reader")
		open := w.invite("Note", of, "reader")
		const key = `Idempotency-Key: "of-gus"`
		written := w.ok("gus", http.MethodPost, "/documents/"+below+"/notes", `{"text":"of gus"}`, key)
		if again := w.ok("gus", http.MethodPost, "/documents/"+below+"/notes", `{"text":"of gus"}`, key); again.body.ID != written.body.ID {
			t.Fatalf("the same request answered %s and then %s", written.text, again.text)
		}
		w.eventually("eve reads the note", func() bool {
			return w.in(w.a, "eve", http.MethodGet, "/documents/"+below+"/notes/"+of, "").status == http.StatusOK
		})

		w.ok("ann", http.MethodDelete, "/documents/"+top, "")
		w.gone(t, top, below, of, written.body.ID)
		for _, base := range []string{w.a, w.b} {
			if a := w.in(base, "gus", http.MethodPost, "/documents/"+below+"/notes", `{"text":"of gus"}`, key); a.status < 400 || a.body.ID != "" {
				t.Errorf("the request of the guest again answered %d %s", a.status, a.text)
			}
			if a := w.in(base, "gus", http.MethodGet, "/documents/"+below, ""); a.status != http.StatusNotFound {
				t.Errorf("the guest reads the deleted document: %d %s", a.status, a.text)
			}
			if a := w.in(base, "gus", http.MethodGet, "/documents/"+stays, ""); a.status != http.StatusOK {
				t.Errorf("the guest reads the other document: %d %s", a.status, a.text)
			}
			if a := w.in(base, "eve", http.MethodGet, "/documents/"+below+"/notes/"+of, ""); a.status < 400 {
				t.Errorf("the guest reads the deleted note: %d %s", a.status, a.text)
			}
			w.eventually("the tenant admits the guest of the note no more", func() bool {
				return w.in(base, "eve", http.MethodGet, "/documents/"+stays, "").status == http.StatusForbidden
			})
		}
		if a := w.accept("zed", open); a.status < 400 {
			t.Errorf("an invitation to the deleted note answered %d %s", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T18 A delete of a document with no document below it takes its shared note with it and ends the share", func(t *testing.T) {
		document := w.document("alone")
		of := w.note(document, "alone")
		w.share("eve", "Note", of, "reader")
		w.eventually("eve reads the note", func() bool {
			return w.in(w.a, "eve", http.MethodGet, "/documents/"+document+"/notes/"+of, "").status == http.StatusOK
		})
		w.ok("ann", http.MethodDelete, "/documents/"+document, "")
		w.gone(t, document, of)
		w.eventually("the tenant admits the guest of the note no more", func() bool {
			return w.in(w.b, "eve", http.MethodGet, "/documents/"+document+"/notes/"+of, "").status == http.StatusForbidden
		})
	})
}

// TestTrashGuests ends the time in the trash of documents that are shared with guests. No controller runs at the start, so
// that the check can move a document past its end before the first run of the job.
func TestTrashGuests(t *testing.T) {
	firstModes = []string{"--mode", "api", "--mode", "worker"}
	defer func() { firstModes = nil }()
	w := startShelf(t)

	t.Run("ST-SUP-RP04-LC24-T05 In a service whose new tenants allow no guests and that has no members, a tenant starts with none, and who holds the admin relation allows them", func(t *testing.T) {
		body := fmt.Sprintf(`{"entity":"Document","id":%q,"as":"partner"}`, w.document("before"))
		if a := w.in(w.a, "ann", http.MethodPost, "/stego/share-invitations", body); a.status != http.StatusConflict || !strings.Contains(a.text, "share.guests_not_allowed") {
			t.Errorf("an invitation in a new tenant answered %d %s", a.status, a.text)
		}
		if a := w.ok("ann", http.MethodGet, "/stego/guest-sharing", ""); a.text != `{"allowed":false,"guests":0,"shares":0,"open_invitations":0}` {
			t.Errorf("the choice of a new tenant is %s", a.text)
		}
		if a := w.ok("ann", http.MethodPost, "/stego/guest-sharing", `{"allowed":true}`); !strings.Contains(a.text, `"allowed":true`) {
			t.Errorf("the change answered %s", a.text)
		}
		w.ok("ann", http.MethodPost, "/stego/share-invitations", body)
	})

	t.Run("ST-SUP-RP04-LC23-T19 The end of the time in the trash ends the shares, the invitations and the stored answers of the guests of the document, of the document below it and of the note that follows, and a document with time left keeps its share", func(t *testing.T) {
		stays, kept, top, alone := w.document("stays"), w.document("kept"), w.document("top"), w.document("alone")
		below := w.below(top)
		of := w.note(below, "of ann")
		// gus keeps another share, so the tenant still admits them after the end.
		for _, id := range []string{stays, kept, alone, below} {
			w.share("gus", "Document", id, "partner")
		}
		w.share("eve", "Note", of, "reader")
		open := []string{w.invite("Document", alone, "partner"), w.invite("Note", of, "reader")}
		paths, keys := []string{"/documents/" + alone + "/notes", "/documents/" + below + "/notes"}, []string{`Idempotency-Key: "alone"`, `Idempotency-Key: "below"`}
		gone := []string{top, alone, below, of}
		for i, path := range paths {
			written := w.ok("gus", http.MethodPost, path, `{"text":"of gus"}`, keys[i])
			if again := w.ok("gus", http.MethodPost, path, `{"text":"of gus"}`, keys[i]); again.body.ID != written.body.ID {
				t.Fatalf("the same request answered %s and then %s", written.text, again.text)
			}
			gone = append(gone, written.body.ID)
		}
		w.eventually("eve reads the note", func() bool {
			return w.in(w.a, "eve", http.MethodGet, "/documents/"+below+"/notes/"+of, "").status == http.StatusOK
		})

		for _, id := range []string{kept, top, alone} {
			w.ok("ann", http.MethodPost, "/documents/"+id+"/trash", "{}", `If-Match: "1"`)
		}
		for _, id := range []string{kept, alone, below} {
			if a := w.in(w.b, "gus", http.MethodGet, "/documents/"+id, ""); a.status != http.StatusNotFound {
				t.Errorf("the guest reads a document in the trash: %d %s", a.status, a.text)
			}
		}
		if n := w.count("SELECT count(*) FROM stego.stego_shares WHERE row_id = ANY ($1)", kept, alone, below, of); n != 4 {
			t.Errorf("%d of the 4 shares are there while the rows are in the trash", n)
		}
		execAll(t, w.admin, "UPDATE documents SET trashed_at = trashed_at - interval '31 days' WHERE id IN ('"+top+"', '"+alone+"')")
		w.restart()
		w.gone(t, gone...)
		for i, path := range paths {
			if a := w.in(w.b, "gus", http.MethodPost, path, `{"text":"of gus"}`, keys[i]); a.status < 400 || a.body.ID != "" {
				t.Errorf("the request of the guest again answered %d %s", a.status, a.text)
			}
		}
		for _, secret := range open {
			if a := w.accept("zed", secret); a.status < 400 {
				t.Errorf("an invitation to a deleted row answered %d %s", a.status, a.text)
			}
		}
		if a := w.in(w.b, "gus", http.MethodGet, "/documents/"+stays, ""); a.status != http.StatusOK {
			t.Errorf("the guest reads the other document: %d %s", a.status, a.text)
		}
		w.eventually("the tenant admits the guest of the note no more", func() bool {
			return w.in(w.b, "eve", http.MethodGet, "/documents/"+stays, "").status == http.StatusForbidden
		})
		w.ok("ann", http.MethodPost, "/documents/"+kept+"/restore", "{}", `If-Match: "2"`)
		w.eventually("the guest reads the document that came back", func() bool {
			return w.in(w.b, "gus", http.MethodGet, "/documents/"+kept, "").status == http.StatusOK
		})
	})
}
