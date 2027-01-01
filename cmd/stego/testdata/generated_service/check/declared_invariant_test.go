package servicecheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// create posts the body to the collection and gives the answer with the ID of the new row.
func (s *service) create(t *testing.T, c caller, collection, body string) (reply, string) {
	t.Helper()
	r := s.send(c, http.MethodPost, "/"+collection, newKey(), body)
	var row struct {
		ID string `json:"id"`
	}
	if r.status == http.StatusCreated {
		must(t, json.Unmarshal(r.body, &row))
	}
	return r, row.ID
}

// owned creates a row and makes the caller its owner in SpiceDB, so the check does not wait for the relay.
func (s *service) owned(t *testing.T, c caller, collection, resourceType, body string) string {
	t.Helper()
	r, id := s.create(t, c, collection, body)
	if id == "" {
		t.Fatalf("the create in %s gave %s", collection, r)
	}
	s.relate(c, resourceType, id, "owner")
	return id
}

// TestDeclaredInvariant writes rows that hold and break the two declared invariants of the service over HTTP.
func TestDeclaredInvariant(t *testing.T) {
	s := start(t)
	c := s.as("owner", "tenant-invariant")
	// stored counts the rows of a table past the service.
	stored := func(t *testing.T, table string) (n int) {
		t.Helper()
		must(t, s.admin.QueryRow("SELECT count(*) FROM "+quote(table)).Scan(&n))
		return n
	}
	t.Run("ST-SUP-RC01-OC17-T05 A built service refuses a second row in the scope of a declared unique invariant only while its condition holds, and names its field", func(t *testing.T) {
		room, other := s.owned(t, c, "rooms", "room", `{"title":"one"}`), s.owned(t, c, "rooms", "room", `{"title":"two"}`)
		book := func(room, status string) reply {
			r, _ := s.create(t, c, "bookings", fmt.Sprintf(`{"room_id":%q,"status":%q}`, room, status))
			return r
		}
		for _, status := range []string{"active", "cancelled", "cancelled"} {
			if r := book(room, status); r.status != http.StatusCreated {
				t.Fatalf("a %s booking that the invariant allows gave %s", status, r)
			}
		}
		if r := book(room, "active"); r.status != http.StatusConflict || !strings.Contains(string(r.body), "room_id") {
			t.Errorf("a second active booking of the room gave %s, want 409 that names room_id", r)
		}
		if r := book(other, "active"); r.status != http.StatusCreated {
			t.Errorf("an active booking of another room gave %s", r)
		}
		if n := stored(t, "bookings"); n != 4 {
			t.Errorf("%d bookings are stored, want 4", n)
		}
	})
	t.Run("ST-SUP-RC01-OC19-T09 A built service refuses a child row that takes the sum over the limit of its parent, and names the field", func(t *testing.T) {
		budget := s.owned(t, c, "budgets", "budget", `{"limit":100}`)
		allocate := func(amount int) reply {
			r, _ := s.create(t, c, "allocations", fmt.Sprintf(`{"budget_id":%q,"amount":%d}`, budget, amount))
			return r
		}
		if r := allocate(60); r.status != http.StatusCreated {
			t.Fatalf("an allocation within the limit gave %s", r)
		}
		if r := allocate(41); r.status != http.StatusBadRequest || !strings.Contains(string(r.body), "amount") {
			t.Errorf("an allocation over the limit gave %s, want 400 that names amount", r)
		}
		if r := allocate(40); r.status != http.StatusCreated {
			t.Errorf("an allocation up to the limit gave %s", r)
		}
		if n := stored(t, "allocations"); n != 2 {
			t.Errorf("%d allocations are stored, want 2", n)
		}
	})
}
