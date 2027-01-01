package servicecheck

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// TestDeleteInUse deletes a Folder of owner while a Document of author refers to it, which owner may not see.
func TestDeleteInUse(t *testing.T) {
	s := start(t)
	owner, author := s.as("owner", "tenant-in-use"), s.as("author", "tenant-in-use")
	// folder makes a Folder of owner with one Document, and gives the ID of each.
	folder := func(t *testing.T) (string, string) {
		id := s.create(owner, "/folders", "folder", `{"title":"t"}`)
		document := s.create(owner, "/documents", "document", `{"folder_id":"`+id+`","text":"a secret text"}`)
		s.relate(author, "document", document, "owner")
		return id, document
	}
	stored := func(t *testing.T, id string) int {
		t.Helper()
		var n int
		must(t, s.admin.QueryRow(`SELECT count(*) FROM folders WHERE id = $1`, id).Scan(&n))
		return n
	}
	check := func(t *testing.T, what string, status int, send func(id string) reply) {
		id, document := folder(t)
		r := send(id)
		var problem struct{ Type, Code, Detail string }
		must(t, json.Unmarshal(r.body, &problem))
		if r.status != http.StatusConflict || problem.Code != "reference.in_use" || problem.Type != "https://errors.example.com/reference-in-use" {
			t.Fatalf("%s with a Document under the Folder gave %s, want 409 reference.in_use", what, r)
		}
		for _, text := range []string{document, "ocument", "secret", "fkey"} {
			if strings.Contains(string(r.body), text) {
				t.Errorf("%s: the answer names the row that refers to the Folder: %s", what, r)
			}
		}
		if stored(t, id) != 1 {
			t.Errorf("%s: the refused delete removed the Folder", what)
		}
		if r := s.send(owner, http.MethodGet, "/folders/"+id, "", ""); r.status != http.StatusOK {
			t.Errorf("%s: a read of the Folder after the refused delete gave %s", what, r)
		}
		if r := s.send(author, http.MethodDelete, "/documents/"+document, "", "", 1); r.status != http.StatusNoContent {
			t.Fatalf("the delete of the Document gave %s", r)
		}
		if r := send(id); r.status != status || stored(t, id) != 0 {
			t.Errorf("%s of the empty Folder gave %s, want %d and no Folder", what, r, status)
		}
	}
	t.Run("ST-SUP-RC20-OC72-T01 A collection of a built service answers a delete of a row that another row refers to with 409 reference.in_use", func(t *testing.T) {
		check(t, "the delete", http.StatusNoContent, func(id string) reply {
			return s.send(owner, http.MethodDelete, "/folders/"+id, "", "", 1)
		})
	})
	t.Run("ST-SUP-RP10-LC69-T03 A command of a built service answers a delete of a row that another row refers to with 409 reference.in_use", func(t *testing.T) {
		check(t, "the command", http.StatusCreated, func(id string) reply {
			return s.send(owner, http.MethodPost, "/folders/"+id+"/remove", newKey(), `{}`, 1)
		})
	})
}
