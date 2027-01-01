package servicecheck

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

// created sends a create and gives the ID of the row.
func (s *service) created(t *testing.T, c caller, path, body string) string {
	t.Helper()
	r := s.send(c, http.MethodPost, path, newKey(), body)
	var row struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &row); r.status != http.StatusCreated || err != nil || row.ID == "" {
		t.Fatalf("the create at %s gave %s", path, r)
	}
	return row.ID
}

// parent gives the stored value of a reference of a row, or empty when it is not set, past the service.
func (s *service) parent(t *testing.T, table, column, id string) string {
	t.Helper()
	var parent string
	must(t, s.admin.QueryRow(`SELECT coalesce(max(`+column+`::text), '') FROM `+table+` WHERE id = $1`, id).Scan(&parent))
	return parent
}

// eventually sends a request again until it answers the status, for a relation that the relay writes after the commit.
func eventually(t *testing.T, what string, status int, send func() reply) reply {
	t.Helper()
	for end := time.Now().Add(20 * time.Second); ; time.Sleep(100 * time.Millisecond) {
		r := send()
		if r.status == status {
			return r
		}
		if time.Now().After(end) {
			t.Fatalf("%s gave %s, want %d", what, r, status)
		}
	}
}

// TestMove moves rows out of the Folder ours of boss. The author owns each row, so it may edit it, owns the Folder
// theirs, and has no right on ours: it may not even read it.
func TestMove(t *testing.T) {
	s := start(t)
	boss, author := s.as("boss", "tenant-move"), s.as("author", "tenant-move")
	folder := func(c caller, title string) string {
		id := s.created(t, c, "/folders", `{"title":"`+title+`"}`)
		s.relate(c, "folder", id, "owner")
		return id
	}
	ours, shelf, theirs, second := folder(boss, "ours"), folder(boss, "shelf"), folder(author, "theirs"), folder(boss, "second")
	if r := s.send(author, http.MethodGet, "/folders/"+ours, "", ""); r.status != http.StatusNotFound {
		t.Fatalf("the author reads ours: %s", r)
	}
	document := func(t *testing.T) string {
		id := s.created(t, boss, "/documents", `{"folder_id":"`+ours+`","shelf_id":"`+shelf+`","text":"t"}`)
		s.relate(author, "document", id, "owner")
		return id
	}
	memo := func(t *testing.T) string {
		id := s.created(t, boss, "/memos", `{"folder_id":"`+ours+`","text":"t"}`)
		s.relate(author, "memo", id, "owner")
		return id
	}
	card := func(t *testing.T) string {
		r := s.send(boss, http.MethodPut, "/cards", "", `{"folder_id":"`+ours+`","code":"c-1","text":"t"}`)
		var row struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(r.body, &row); err != nil || row.ID == "" {
			t.Fatalf("the upsert of a card gave %s", r)
		}
		s.relate(author, "card", row.ID, "owner")
		return row.ID
	}
	type move struct {
		// from is the Folder that the row is made in through the reference column.
		name, table, column, from string
		row                       func(t *testing.T) string
		// send moves the row id to the Folder to, or to none when the move clears the reference.
		send func(c caller, id, to string) reply
		// keep writes the row with the Folder that it has; nil is send.
		keep   func(c caller, id, from string) reply
		clears bool
		status int
	}
	// version gives the stored version of the row, which each change of it names.
	version := func(table, id string) (v int64) {
		must(t, s.admin.QueryRow(`SELECT version FROM `+table+` WHERE id = $1`, id).Scan(&v))
		return v
	}
	put := func(table, path, body string) func(c caller, id, to string) reply {
		return func(c caller, id, to string) reply {
			reference := ""
			if to != "" {
				reference = body + `:"` + to + `",`
			}
			return s.send(c, http.MethodPut, path+"/"+id, "", `{`+reference+`"text":"t"}`, version(table, id))
		}
	}
	// check moves a row as the author, which must not work, and then as boss, who has the right on both Folders.
	check := func(t *testing.T, m move) {
		id := m.row(t)
		to := theirs
		if m.clears {
			to = ""
		}
		// The author may write the row: a write that keeps its references works, once the service sees the owner.
		keep := m.keep
		if keep == nil {
			keep = m.send
		}
		eventually(t, m.name+": a write of the author that keeps the references", http.StatusOK, func() reply { return keep(author, id, m.from) })
		if r := m.send(author, id, to); r.status != http.StatusNotFound || s.parent(t, m.table, m.column, id) != m.from {
			t.Errorf("%s: the move of the author gave %s, want 404 and the row still in its Folder", m.name, r)
		}
		if to != "" {
			to = second
		}
		eventually(t, m.name+": the move of boss, who may edit both", m.status, func() reply { return m.send(boss, id, to) })
		if got := s.parent(t, m.table, m.column, id); got != to {
			t.Errorf("%s: the row is in %q after the move of boss, want %q", m.name, got, to)
		}
	}
	update := func(c caller, id, to string) reply {
		return s.send(c, http.MethodPut, "/documents/"+id, "", `{"folder_id":"`+to+`","shelf_id":"`+shelf+`","text":"t"}`, version("documents", id))
	}
	t.Run("ST-SUP-RP10-LC05-T32 A collection of a built service moves a row only with the permission on the parent that it leaves", func(t *testing.T) {
		for _, m := range []move{
			{name: "an update", table: "documents", column: "folder_id", from: ours, row: document, send: update, status: http.StatusOK},
			{name: "an update of a second reference in a scoped collection", table: "documents", column: "shelf_id", from: shelf, row: document,
				send: put("documents", "/folders/"+ours+"/documents", `"shelf_id"`), status: http.StatusOK},
			{name: "an update of an optional reference", table: "memos", column: "folder_id", from: ours, row: memo, send: put("memos", "/memos", `"folder_id"`), status: http.StatusOK},
			{name: "an update that clears a reference", table: "memos", column: "folder_id", from: ours, row: memo, send: put("memos", "/memos", `"folder_id"`), clears: true, status: http.StatusOK},
			{name: "an upsert", table: "cards", column: "folder_id", from: ours, row: card, status: http.StatusOK,
				send: func(c caller, id, to string) reply {
					return s.send(c, http.MethodPut, "/cards", "", `{"folder_id":"`+to+`","code":"c-1","text":"t"}`, version("cards", id))
				}},
		} {
			check(t, m)
		}
	})
	t.Run("ST-SUP-RC32-OC06-T03 A command of a built service moves a row only with the permission on the parent that it leaves", func(t *testing.T) {
		command := func(c caller, id, to string) reply {
			return s.send(c, http.MethodPost, "/documents/"+id+"/move", newKey(), `{"to":"`+to+`"}`, version("documents", id))
		}
		check(t, move{name: "the command", table: "documents", column: "folder_id", from: ours, row: document, send: command, keep: update,
			status: http.StatusCreated})
		// The author gets no right that only the Folder gives: after its try it may still not delete the document.
		id := document(t)
		eventually(t, "a write of the author", http.StatusOK, func() reply { return update(author, id, ours) })
		if r := command(author, id, theirs); r.status != http.StatusNotFound {
			t.Errorf("the move of the author gave %s, want 404", r)
		}
		if r := s.send(author, http.MethodDelete, "/documents/"+id, "", "", version("documents", id)); r.status != http.StatusNotFound || s.parent(t, "documents", "folder_id", id) != ours {
			t.Errorf("the delete of the author gave %s, want 404 and the row still in ours", r)
		}
	})
}
