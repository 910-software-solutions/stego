package servicecheck

import (
	"net/http"
	"testing"
)

// TestOneParent writes rows whose references folder_id and shelf_id name one Folder of boss. The editor may edit the
// Folder, which folder_id decides, and may not shelve in it, which shelf_id decides.
func TestOneParent(t *testing.T) {
	s := start(t)
	boss, editor := s.as("boss", "tenant-one-parent"), s.as("editor", "tenant-one-parent")
	folder := func(title string) string {
		id := s.created(t, boss, "/folders", `{"title":"`+title+`"}`)
		s.relate(boss, "folder", id, "owner")
		s.relate(editor, "folder", id, "editor")
		return id
	}
	one, first, second := folder("one"), folder("first"), folder("second")
	both := `{"folder_id":"` + one + `","shelf_id":"` + one + `","text":"t"}`
	// held tells that a row names the Folder one twice, past the service.
	held := func(t *testing.T, what, table, id string) {
		t.Helper()
		if f, shelf := s.parent(t, table, "folder_id", id), s.parent(t, table, "shelf_id", id); f != one || shelf != one {
			t.Errorf("%s: the row names the Folders %q and %q, want one in both", what, f, shelf)
		}
	}
	count := func(t *testing.T, table string) int {
		t.Helper()
		var n int
		must(t, s.admin.QueryRow(`SELECT count(*) FROM `+table).Scan(&n))
		return n
	}
	t.Run("ST-SUP-RP10-LC05-T34 A collection of a built service writes a row whose two references name one row, and decides each with its own permission", func(t *testing.T) {
		for _, c := range []struct{ name, path, single, both string }{
			{"a create", "/documents", `{"folder_id":"` + one + `","text":"t"}`, both},
			{"a create in a scoped collection", "/folders/" + one + "/documents", `{"text":"t"}`, `{"shelf_id":"` + one + `","text":"t"}`},
		} {
			// The editor may create a row in the Folder, so its 404 comes from the permission of the shelf alone.
			s.created(t, editor, c.path, c.single)
			before := count(t, "documents")
			if r := s.send(editor, http.MethodPost, c.path, newKey(), c.both); r.status != http.StatusNotFound || count(t, "documents") != before {
				t.Errorf("%s of the editor gave %s, want 404 and no row", c.name, r)
			}
			if r := s.send(boss, http.MethodPost, c.path, newKey(), c.both); r.status != http.StatusCreated {
				t.Errorf("%s of boss gave %s, want 201", c.name, r)
			} else {
				held(t, c.name, "documents", r.member(t, "id"))
			}
		}
		for _, c := range []struct{ name, method, prefix, start, body string }{
			{"an update of both references", http.MethodPut, "/documents/", `{"folder_id":"` + first + `","shelf_id":"` + second + `","text":"t"}`, both},
			{"an update in a scoped collection", http.MethodPut, "/folders/" + one + "/documents/", `{"folder_id":"` + one + `","text":"t"}`, `{"shelf_id":"` + one + `","text":"t"}`},
		} {
			id := s.created(t, boss, "/documents", c.start)
			s.relate(boss, "document", id, "owner")
			s.relate(editor, "document", id, "owner")
			from := s.parent(t, "documents", "shelf_id", id)
			if r := s.send(editor, c.method, c.prefix+id, "", c.body); r.status != http.StatusNotFound || s.parent(t, "documents", "shelf_id", id) != from {
				t.Errorf("%s of the editor gave %s, want 404 and the row as it was", c.name, r)
			}
			if r := s.send(boss, c.method, c.prefix+id, "", c.body); r.status != http.StatusOK {
				t.Errorf("%s of boss gave %s, want 200", c.name, r)
			} else {
				held(t, c.name, "documents", id)
			}
		}
		card := func(code, folders string) string { return `{` + folders + `,"code":"` + code + `","text":"t"}` }
		twice := `"folder_id":"` + one + `","shelf_id":"` + one + `"`
		if r := s.send(editor, http.MethodPut, "/cards", "", card("c-new", twice)); r.status != http.StatusNotFound || count(t, "cards") != 0 {
			t.Errorf("an upsert of a new row of the editor gave %s, want 404 and no row", r)
		}
		if r := s.send(boss, http.MethodPut, "/cards", "", card("c-new", twice)); r.status != http.StatusCreated {
			t.Errorf("an upsert of a new row of boss gave %s, want 201", r)
		} else {
			held(t, "an upsert of a new row", "cards", r.member(t, "id"))
		}
		r := s.send(boss, http.MethodPut, "/cards", "", card("c-old", `"folder_id":"`+first+`"`))
		if r.status != http.StatusCreated {
			t.Fatalf("the upsert of a card gave %s", r)
		}
		id := r.member(t, "id")
		s.relate(boss, "card", id, "owner")
		s.relate(editor, "card", id, "owner")
		if r := s.send(editor, http.MethodPut, "/cards", "", card("c-old", twice)); r.status != http.StatusNotFound || s.parent(t, "cards", "folder_id", id) != first {
			t.Errorf("an upsert of a stored row of the editor gave %s, want 404 and the row as it was", r)
		}
		if r := s.send(boss, http.MethodPut, "/cards", "", card("c-old", twice)); r.status != http.StatusOK {
			t.Errorf("an upsert of a stored row of boss gave %s, want 200", r)
		} else {
			held(t, "an upsert of a stored row", "cards", id)
		}
	})
}
