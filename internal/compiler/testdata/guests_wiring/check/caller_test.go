package opencheck

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// callers are the fields of a row that say who made it and who wrote it last.
type callers struct {
	Created string `json:"created_by"`
	Updated string `json:"updated_by"`
}

// TestCallerGuests checks who made and who changed the rows of a service with guests, a trash and an archive.
func TestCallerGuests(t *testing.T) {
	w := startShelf(t)
	w.claims = func(sub string, claims map[string]any) {
		claims["email"], claims["email_verified"] = sub+"@example.com", true
	}
	ann, gus := w.subject("ann"), w.subject("gus")
	// expect reads the row at path as each person, and compares its callers with the ones given and with the audit.
	expect := func(t *testing.T, step, path, id, created, updated string, people ...string) {
		t.Helper()
		for _, sub := range people {
			a := w.in(w.b, sub, http.MethodGet, path, "")
			var row callers
			if a.status != http.StatusOK || json.Unmarshal([]byte(a.text), &row) != nil {
				t.Fatalf("%s: %s reads %d %s", step, sub, a.status, a.text)
			}
			if row.Created != created || row.Updated != updated || strings.Contains(a.text, "@") {
				t.Errorf("%s: %s reads %s, want made by %s and changed by %s", step, sub, a.text, created, updated)
			}
		}
		var actor string
		must(t, w.admin.QueryRow(`SELECT actor_id FROM stego.audit_event WHERE resource_id = $1 AND outcome = 'ok' AND after ? 'updated_by' ORDER BY recorded_at DESC, seq DESC LIMIT 1`, id).Scan(&actor))
		if _, subject, _ := strings.Cut(actor, ":"); subject != updated {
			t.Errorf("%s: the audit has the actor %s, and the row names %s", step, actor, updated)
		}
	}
	top := w.document("top")
	below := w.below(top)
	w.share("gus", "Document", top, "partner")
	w.eventually("gus reads the document", func() bool { return w.in(w.b, "gus", http.MethodGet, "/documents/"+top, "").status == http.StatusOK })

	t.Run("ST-SUP-RP10-LC70-T19 A guest and a member each leave their own ID in a row, a guest reads the ID of a member, and no answer holds an address", func(t *testing.T) {
		expect(t, "a document of a member", "/documents/"+top, top, ann, ann, "ann", "gus")
		note := w.ok("gus", http.MethodPost, "/documents/"+top+"/notes", `{"text":"of gus","created_by":"`+ann+`"}`).body.ID
		path := "/documents/" + top + "/notes/" + note
		w.eventually("both read the note", func() bool {
			return w.in(w.b, "ann", http.MethodGet, path, "").status == http.StatusOK && w.in(w.b, "gus", http.MethodGet, path, "").status == http.StatusOK
		})
		expect(t, "a note of a guest", path, note, gus, gus, "ann", "gus")
		w.ok("ann", http.MethodPut, path, `{"text":"of ann"}`, `If-Match: "1"`)
		expect(t, "the note changed by a member", path, note, gus, ann, "ann", "gus")
		w.ok("gus", http.MethodPut, path, `{"text":"of gus again"}`, `If-Match: "2"`)
		expect(t, "the note changed by the guest", path, note, gus, gus, "ann", "gus")
	})

	t.Run("ST-SUP-RP10-LC70-T20 An archive, an unarchive, a trash and a restore name who did them, as the audit does, and a row below that only goes along keeps its last person", func(t *testing.T) {
		for i, step := range []string{"archive", "unarchive", "trash", "restore"} {
			// Another person wrote both rows last.
			execAll(t, w.admin, "UPDATE documents SET updated_by = '"+gus+"' WHERE id IN ('"+top+"', '"+below+"')")
			w.ok("ann", http.MethodPost, "/documents/"+top+"/"+step, "{}", `If-Match: "`+string(rune('1'+i))+`"`)
			if step != "trash" {
				expect(t, step, "/documents/"+top, top, ann, ann, "ann")
			}
			var of, goes string
			must(t, w.admin.QueryRow("SELECT a.updated_by, b.updated_by FROM documents AS a, documents AS b WHERE a.id = $1 AND b.id = $2", top, below).Scan(&of, &goes))
			if of != ann || goes != gus {
				t.Errorf("after the %s the row names %s and the row below %s, want %s and %s", step, of, goes, ann, gus)
			}
		}
	})
}
