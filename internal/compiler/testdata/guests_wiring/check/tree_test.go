package opencheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// TestTreeGuests deletes a document whose rows below it are shared with guests. ann is the administrator of the tenant.
func TestTreeGuests(t *testing.T) {
	w := &wide{fixture: start(t)}
	w.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	w.eventually("the tenant of ann", func() bool {
		a := w.open(w.a, "ann", "Prefer: wait=20")
		w.firm = a.body.TenantID
		return a.status == http.StatusCreated
	})
	w.eventually("the administrator creates", func() bool {
		return w.in(w.a, "ann", http.MethodPost, "/documents", `{"title":"first"}`).status == http.StatusCreated
	})
	invite := func(entity, id, as string) string {
		t.Helper()
		var made struct {
			Secret string `json:"secret"`
		}
		must(t, json.Unmarshal([]byte(w.ok("ann", http.MethodPost, "/stego/share-invitations", fmt.Sprintf(`{"entity":%q,"id":%q,"as":%q}`, entity, id, as)).text), &made))
		return made.Secret
	}
	accept := func(sub, secret string) answer {
		return w.send(w.a, sub, http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, secret), "Prefer: wait=20")
	}
	share := func(sub, entity, id, as string) {
		t.Helper()
		if a := accept(sub, invite(entity, id, as)); a.status != http.StatusOK {
			t.Fatalf("%s accepts: %d %s", sub, a.status, a.text)
		}
	}
	note := func(document, text string) string {
		t.Helper()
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
	// count gives how many rows of the statement name one of the rows ids.
	count := func(statement string, ids ...string) (n int) {
		t.Helper()
		must(t, w.admin.QueryRow(statement, ids).Scan(&n))
		return n
	}
	// gone waits until the worker deleted the rows, and checks that no share and no invitation is left of them.
	gone := func(t *testing.T, ids ...string) {
		t.Helper()
		w.eventually("the worker deletes the rows", func() bool {
			return count("SELECT (SELECT count(*) FROM documents WHERE id::text = ANY ($1)) + (SELECT count(*) FROM notes WHERE id::text = ANY ($1))", ids...) == 0
		})
		if n := count("SELECT (SELECT count(*) FROM stego_shares WHERE row_id = ANY ($1)) + (SELECT count(*) FROM stego_share_invitations WHERE row_id = ANY ($1))", ids...); n != 0 {
			t.Errorf("%d shares and invitations of deleted rows are left", n)
		}
	}

	t.Run("ST-SUP-RP04-LC23-T17 A delete of a document takes the shared document below it and its shared note with it, and ends their shares, their invitations and the stored answers of their guests", func(t *testing.T) {
		stays, top := w.document("stays"), w.document("top")
		below := w.ok("ann", http.MethodPost, "/documents", fmt.Sprintf(`{"title":"below","parent_id":%q}`, top)).body.ID
		w.eventually("ann reads the document below", func() bool { return w.in(w.b, "ann", http.MethodGet, "/documents/"+below, "").status == http.StatusOK })
		of := note(below, "of ann")
		// gus keeps another share, so the tenant still admits them after the delete.
		share("gus", "Document", stays, "partner")
		share("gus", "Document", below, "partner")
		share("eve", "Note", of, "reader")
		open := invite("Note", of, "reader")
		const key = `Idempotency-Key: "of-gus"`
		written := w.ok("gus", http.MethodPost, "/documents/"+below+"/notes", `{"text":"of gus"}`, key)
		if again := w.ok("gus", http.MethodPost, "/documents/"+below+"/notes", `{"text":"of gus"}`, key); again.body.ID != written.body.ID {
			t.Fatalf("the same request answered %s and then %s", written.text, again.text)
		}
		w.eventually("eve reads the note", func() bool {
			return w.in(w.a, "eve", http.MethodGet, "/documents/"+below+"/notes/"+of, "").status == http.StatusOK
		})

		w.ok("ann", http.MethodDelete, "/documents/"+top, "")
		gone(t, top, below, of, written.body.ID)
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
		if a := accept("zed", open); a.status < 400 {
			t.Errorf("an invitation to the deleted note answered %d %s", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RP04-LC23-T18 A delete of a document with no document below it takes its shared note with it and ends the share", func(t *testing.T) {
		document := w.document("alone")
		of := note(document, "alone")
		share("eve", "Note", of, "reader")
		w.eventually("eve reads the note", func() bool {
			return w.in(w.a, "eve", http.MethodGet, "/documents/"+document+"/notes/"+of, "").status == http.StatusOK
		})
		w.ok("ann", http.MethodDelete, "/documents/"+document, "")
		gone(t, document, of)
		w.eventually("the tenant admits the guest of the note no more", func() bool {
			return w.in(w.b, "eve", http.MethodGet, "/documents/"+document+"/notes/"+of, "").status == http.StatusForbidden
		})
	})
}
