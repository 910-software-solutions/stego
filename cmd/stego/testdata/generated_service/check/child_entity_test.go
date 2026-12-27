package servicecheck

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// change is the answer of the command change-item.
type change struct {
	ItemID string `json:"itemId"`
	Text   string `json:"text"`
	Count  int    `json:"count"`
}

// changeItem calls the command change-item on the Todo as the caller, with a key of its own.
func (s *service) changeItem(t *testing.T, c caller, todo, item, action, text string) (reply, change) {
	t.Helper()
	body, err := json.Marshal(map[string]string{"item_id": item, "action": action, "text": text})
	must(t, err)
	r := s.send(c, http.MethodPost, "/todos/"+todo+"/items", newKey(), string(body))
	var got change
	if r.status == http.StatusOK || r.status == http.StatusCreated {
		must(t, json.Unmarshal(r.body, &got))
	}
	return r, got
}

// newKey gives an idempotency key of its own.
func newKey() string {
	raw := make([]byte, 12)
	_, _ = rand.Read(raw)
	return "child-" + hex.EncodeToString(raw)
}

// newTodo creates a Todo and makes the caller its owner in SpiceDB, so the check does not wait for the relay.
func (s *service) newTodo(t *testing.T, c caller, title string) string {
	t.Helper()
	r := s.send(c, http.MethodPost, "/todos", newKey(), `{"title":"`+title+`"}`)
	var todo struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(r.body, &todo); r.status != http.StatusCreated || err != nil || todo.ID == "" {
		t.Fatalf("the create of a Todo gave %s", r)
	}
	s.relate(c, "todo", todo.ID, "owner")
	return todo.ID
}

// item gives the text of a stored item, or empty when there is none, past the service.
func (s *service) item(t *testing.T, id string) string {
	t.Helper()
	var text string
	must(t, s.admin.QueryRow(`SELECT coalesce(max("text"), '') FROM items WHERE id = $1`, id).Scan(&text))
	return text
}

// items counts the stored items of a Todo, past the service.
func (s *service) items(t *testing.T, todo string) int {
	t.Helper()
	var n int
	must(t, s.admin.QueryRow(`SELECT count(*) FROM items WHERE todo_id = $1`, todo).Scan(&n))
	return n
}

// notFound tells that an answer is 404 and holds no data of the item.
func notFound(t *testing.T, what string, r reply, secret string) {
	t.Helper()
	if r.status != http.StatusNotFound || strings.Contains(string(r.body), secret) {
		t.Errorf("%s gave %s, want 404 with no data of the item", what, r)
	}
}

// TestChildEntity calls the commands of a service whose entity Item is a child of Todo. The Todo ours belongs to
// owner, who shares it with viewer, and theirs to stranger, who has no relation to ours. Each caller passes the
// permission view of the command on its own Todo, so each 404 for an item of ours comes from the decision on the row
// that the item refers to.
func TestChildEntity(t *testing.T) {
	s := start(t)
	owner, viewer, stranger := s.as("owner", "tenant-child"), s.as("viewer", "tenant-child"), s.as("stranger", "tenant-child")
	ours, theirs := s.newTodo(t, owner, "ours"), s.newTodo(t, stranger, "theirs")
	s.relate(viewer, "todo", ours, "viewer")
	const text = "secret-of-ours"
	r, first := s.changeItem(t, owner, ours, "", "add", text)
	if first.ItemID == "" {
		t.Fatalf("the owner's create of an item gave %s", r)
	}
	if r, _ := s.changeItem(t, stranger, theirs, "", "add", "of theirs"); r.status >= 300 {
		t.Fatalf("the stranger's create of an item of its own Todo gave %s", r)
	}
	missing := "01999999-0000-7000-8000-000000000000"
	t.Run("ST-SUP-RC32-OC16-T04 A built service lists the rows of a child entity under a parent that the caller may act on, and no other", func(t *testing.T) {
		if r, got := s.changeItem(t, owner, ours, "", "list", ""); r.status >= 300 || got.Count != 1 {
			t.Errorf("the owner's list gave %s, want its 1 item", r)
		}
		if r, got := s.changeItem(t, stranger, theirs, "", "list", ""); r.status >= 300 || got.Count != 1 {
			t.Errorf("the stranger's list of its own Todo gave %s, want its 1 item alone", r)
		}
		// The list of an entity that the command writes decides the permission of the reference, edit.
		r, _ := s.changeItem(t, viewer, ours, "", "list", "")
		notFound(t, "the viewer's list through the command that writes items", r, text)
		r, _ = s.changeItem(t, stranger, ours, "", "list", "")
		notFound(t, "the stranger's list of ours", r, text)
		// A command that only reads the child decides the read of the parent, as the caller.
		for _, c := range []struct {
			name string
			who  caller
			want int
		}{{"the owner", owner, http.StatusOK}, {"the viewer", viewer, http.StatusOK}, {"the stranger", stranger, http.StatusNotFound}} {
			r := s.send(c.who, http.MethodPost, "/todos/"+ours+"/count", newKey(), `{}`)
			if c.want == http.StatusNotFound {
				notFound(t, c.name+"'s count of ours", r, text)
			} else if r.status >= 300 || !strings.Contains(string(r.body), `"count":1`) {
				t.Errorf("%s's count of ours gave %s, want 1", c.name, r)
			}
		}
	})
	t.Run("ST-SUP-RC32-OC31-T07 A built service reads a row of a child entity only for a caller that may read its parent", func(t *testing.T) {
		for _, c := range []struct {
			name string
			who  caller
		}{{"owner", owner}, {"viewer", viewer}} {
			if r, got := s.changeItem(t, c.who, ours, first.ItemID, "get", ""); r.status >= 300 || got.Text != text {
				t.Errorf("the %s's read of the item gave %s, want its text", c.name, r)
			}
		}
		// The stranger acts on its own Todo and names an item of ours.
		denied, _ := s.changeItem(t, stranger, theirs, first.ItemID, "get", "")
		notFound(t, "the stranger's read of an item of ours", denied, text)
		absent, _ := s.changeItem(t, stranger, theirs, missing, "get", "")
		notFound(t, "the read of an item that does not exist", absent, text)
		notFound(t, "the stranger's read of an item of ours through the reader",
			s.send(stranger, http.MethodPost, "/todos/"+theirs+"/count", newKey(), `{"item_id":"`+first.ItemID+`"}`), text)
	})
	t.Run("ST-SUP-RC32-OC26-T02 A built service creates, updates and deletes a row of a child entity on the decision of its parent", func(t *testing.T) {
		for _, c := range []struct {
			name, todo string
			who        caller
		}{{"viewer", ours, viewer}, {"stranger", theirs, stranger}} {
			for _, action := range []string{"update", "delete"} {
				r, _ := s.changeItem(t, c.who, c.todo, first.ItemID, action, "taken")
				notFound(t, "the "+action+" of the "+c.name, r, text)
			}
			// A fill that gives the parent of the path for an item of another Todo gets no row either, and the answer
			// is that of an item that does not exist, so it does not tell that the ID exists.
			exists, _ := s.changeItem(t, c.who, c.todo, first.ItemID, "blind", "")
			notFound(t, "the locked read of the "+c.name, exists, text)
			absent, _ := s.changeItem(t, c.who, c.todo, missing, "blind", "")
			if exists.status != absent.status || string(exists.body) != string(absent.body) {
				t.Errorf("the locked read of the %s gave %s for an item that exists and %s for one that does not; want the same answer", c.name, exists, absent)
			}
		}
		// The owner names an item of the stranger under its own Todo.
		_, other := s.changeItem(t, stranger, theirs, "", "add", "second of theirs")
		exists, _ := s.changeItem(t, owner, ours, other.ItemID, "blind", "")
		absent, _ := s.changeItem(t, owner, ours, missing, "blind", "")
		if other.ItemID == "" || exists.status != http.StatusNotFound || exists.status != absent.status || string(exists.body) != string(absent.body) {
			t.Errorf("the owner's locked read of the item %q of another Todo gave %s, and of a missing one %s; want 404 and the same answer", other.ItemID, exists, absent)
		}
		r, _ := s.changeItem(t, viewer, ours, "", "add", "taken")
		notFound(t, "the create of the viewer under ours", r, text)
		r, _ = s.changeItem(t, stranger, ours, "", "add", "taken")
		notFound(t, "the create of the stranger under ours", r, text)
		if got, n := s.item(t, first.ItemID), s.items(t, ours); got != text || n != 1 {
			t.Fatalf("after the refused writes ours has %d items and the text %q, want 1 and %q", n, got, text)
		}
		if r, got := s.changeItem(t, owner, ours, first.ItemID, "update", "changed"); r.status >= 300 || got.Text != "changed" {
			t.Errorf("the owner's update gave %s", r)
		}
		if got := s.item(t, first.ItemID); got != "changed" {
			t.Errorf("after the owner's update the text is %q, want changed", got)
		}
		if r, _ := s.changeItem(t, owner, ours, first.ItemID, "delete", ""); r.status >= 300 || s.items(t, ours) != 0 {
			t.Errorf("the owner's delete gave %s and left %d items", r, s.items(t, ours))
		}
	})
}
