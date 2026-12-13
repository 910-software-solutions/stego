package servicecheck

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// replayed tells whether the answer is a stored answer given again: the same status and body, byte for byte, as the
// first answer, and the mark of a replay.
func replayed(first, again reply) bool {
	return again.status == first.status && bytes.Equal(again.body, first.body) && again.header.Get("Idempotent-Replayed") == "true"
}

// transportHeaders are the headers that each answer sets of its own, which the service does not store with a
// response.
var transportHeaders = map[string]bool{"Date": true, "Content-Length": true, "Idempotent-Replayed": true}

func TestFingerprint(t *testing.T) {
	s := start(t)
	u1 := s.as("u1", "tenant-fingerprint")
	t.Run("ST-DECL-UC07-R04-T01 A replay with the same key, method, path and body gets the stored response byte for byte", func(t *testing.T) {
		body := `{"title":"replay me","done":false}`
		first := s.send(u1, http.MethodPost, "/todos", "K1", body)
		if first.status != http.StatusCreated {
			t.Fatalf("the first create gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/todos", "K1", body)
		if again.status != first.status || !bytes.Equal(again.body, first.body) {
			t.Fatalf("the replay gave %s, want the stored answer %s byte for byte", again, first)
		}
		if again.header.Get("Idempotent-Replayed") != "true" {
			t.Errorf("the replay has no Idempotent-Replayed: true: %v", again.header)
		}
		for name, values := range first.header {
			if transportHeaders[name] {
				continue
			}
			if got := again.header.Values(name); strings.Join(got, "\n") != strings.Join(values, "\n") {
				t.Errorf("the replay has the header %s %q, want the stored %q", name, got, values)
			}
		}
		if n := s.todos("tenant-fingerprint", "replay me"); n != 1 {
			t.Errorf("%d Todo rows are stored after the replay, want 1", n)
		}
	})
	t.Run("ST-DECL-UC07-R04-T02 The same key with another body is not a replay", func(t *testing.T) {
		first := s.send(u1, http.MethodPost, "/todos", "K2", `{"title":"a"}`)
		if first.status != http.StatusCreated {
			t.Fatalf("the first create gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/todos", "K2", `{"title":"b"}`)
		if replayed(first, again) || bytes.Equal(again.body, first.body) {
			t.Fatalf("the request with another body got the stored answer of the first: %s", again)
		}
		if n := s.todos("tenant-fingerprint", "a"); n != 1 {
			t.Errorf("%d Todo rows with the title a are stored, want 1", n)
		}
	})
	t.Run("ST-DECL-UC07-R04-T03 The same key on another path is not a replay", func(t *testing.T) {
		body := `{"title":"one path"}`
		first := s.send(u1, http.MethodPost, "/todos", "K3", body)
		if first.status != http.StatusCreated {
			t.Fatalf("the create on todos gave %s, want 201", first)
		}
		again := s.send(u1, http.MethodPost, "/archive", "K3", body)
		if replayed(first, again) || bytes.Equal(again.body, first.body) {
			t.Fatalf("the create on archive got the stored answer of todos: %s", again)
		}
	})
	t.Run("ST-DECL-UC07-R04-T04 The same key with another method is not a replay", func(t *testing.T) {
		created := s.send(u1, http.MethodPost, "/todos", "K4-create", `{"title":"to patch"}`)
		if created.status != http.StatusCreated {
			t.Fatalf("the create gave %s, want 201", created)
		}
		var todo struct {
			ID string `json:"id"`
		}
		if err := json.Unmarshal(created.body, &todo); err != nil || todo.ID == "" {
			t.Fatalf("the create gave no id: %v %s", err, created.body)
		}
		// u1 owns the Todo, so the PATCH and the command touch-todo pass their edit check.
		s.relate(u1, "todo", todo.ID, "owner")
		body := `{"title":"to patch","done":true}`
		patched := s.send(u1, http.MethodPatch, "/todos/"+todo.ID, "K4", body)
		if patched.status != http.StatusOK {
			t.Fatalf("the patch gave %s, want 200", patched)
		}
		// The POST has the same key, path and body: only the method differs. The command touch-todo serves it, so the
		// request reaches the idempotency check and is not refused by routing.
		posted := s.send(u1, http.MethodPost, "/todos/"+todo.ID, "K4", body)
		if posted.status == http.StatusMethodNotAllowed || posted.status == http.StatusNotFound {
			t.Fatalf("the POST on the Todo's path did not reach the command touch-todo: %s", posted)
		}
		if replayed(patched, posted) || bytes.Equal(posted.body, patched.body) {
			t.Fatalf("the POST on the Todo's path got the stored answer of the PATCH: %s", posted)
		}
		t.Logf("the POST with the key of the PATCH gave %s", posted)
	})
}
