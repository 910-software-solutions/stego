package opencheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// TestGuestsExample runs the example of docs/guests.md from its start to its end.
func TestGuestsExample(t *testing.T) {
	f := start(t)
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.eventually("the grant to open a tenant", func() bool { return f.open(f.b, "zoe").status == http.StatusCreated })
	t.Run("ST-SUP-RC27-OC39-T07 The example of the guide: a firm shares one engagement with a client who has no tenant, the client works in it, and the notes stay with the firm after the end", func(t *testing.T) {
		opened := f.open(f.a, "firm", "Prefer: wait=20")
		if opened.status != http.StatusCreated {
			t.Fatalf("the opening answered %d %s", opened.status, opened.text)
		}
		in := func(base, sub, method, path, body string) answer {
			t.Helper()
			return f.send(base, sub, method, path, body, tenantOf(opened.body.TenantID), "Prefer: wait=20")
		}
		engagement := func(title string) (id string) {
			t.Helper()
			f.eventually("the engagement "+title, func() bool {
				a := in(f.a, "firm", http.MethodPost, "/engagements", fmt.Sprintf(`{"title":%q}`, title))
				id = a.body.ID
				return a.status == http.StatusCreated
			})
			f.eventually("the firm reads "+title, func() bool { return in(f.b, "firm", http.MethodGet, "/engagements/"+id, "").status == http.StatusOK })
			return id
		}
		row, other := engagement("The move"), engagement("The salaries")

		// 1. The firm shares the engagement, and the answer has the secret.
		share := func(more string) string {
			return fmt.Sprintf(`{"entity":"Engagement","id":%q,"as":"partner"%s}`, row, more)
		}
		var made struct {
			Secret string `json:"secret"`
		}
		if a := in(f.a, "firm", http.MethodPost, "/stego/share-invitations", share("")); a.status != http.StatusCreated || json.Unmarshal([]byte(a.text), &made) != nil {
			t.Fatalf("the invitation answered %d %s", a.status, a.text)
		}
		// 2. The client signs in, and the page sends the secret.
		accepted := f.send(f.b, "client", http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, made.Secret), "Prefer: wait=20")
		if accepted.status != http.StatusOK || accepted.body.TenantID != opened.body.TenantID {
			t.Fatalf("the acceptance answered %d %s", accepted.status, accepted.text)
		}
		// 3. The client reads the engagement, writes a note under it, and finds no other one.
		if a := in(f.a, "client", http.MethodGet, "/engagements/"+row, ""); a.status != http.StatusOK || !strings.Contains(a.text, "The move") {
			t.Errorf("the engagement answered %d %s", a.status, a.text)
		}
		note := in(f.a, "client", http.MethodPost, "/engagements/"+row+"/notes", `{"text":"We moved on Friday."}`)
		if note.status != http.StatusCreated {
			t.Fatalf("the note of the client answered %d %s", note.status, note.text)
		}
		if a := in(f.b, "client", http.MethodGet, "/engagements/"+other, ""); a.status != http.StatusNotFound {
			t.Errorf("the other engagement answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "client", http.MethodGet, "/engagements", ""); a.status != http.StatusOK || len(a.body.Items) != 1 || strings.Contains(a.text, "salaries") {
			t.Errorf("the list answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "client", http.MethodGet, "/stego/members", ""); a.status != http.StatusNotFound {
			t.Errorf("the members of the firm answered %d %s", a.status, a.text)
		}
		// 4. The client comes back: no tenant, and one share.
		if a := f.send(f.a, "client", http.MethodGet, "/stego/my-tenants", ""); a.status != http.StatusOK || len(a.body.Items) != 0 {
			t.Errorf("the tenants of the client are %d %s", a.status, a.text)
		}
		if a := f.send(f.a, "client", http.MethodGet, "/stego/my-shares", ""); len(a.body.Items) != 1 || !strings.Contains(a.text, row) {
			t.Errorf("the shares of the client are %d %s", a.status, a.text)
		}
		// 5. The work is done. The notes stay with the firm.
		if a := in(f.a, "firm", http.MethodPost, "/stego/shares/end", share(fmt.Sprintf(`,"account":%q`, f.subject("client")))); a.status != http.StatusOK {
			t.Fatalf("the end answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			f.eventually("the end of the share", func() bool {
				return in(base, "client", http.MethodGet, "/engagements/"+row, "").status == http.StatusForbidden
			})
		}
		if a := in(f.b, "firm", http.MethodGet, "/engagements/"+row+"/notes", ""); a.status != http.StatusOK || len(a.body.Items) != 1 || !strings.Contains(a.text, note.body.ID) {
			t.Errorf("the notes of the firm are %d %s", a.status, a.text)
		}
	})
}
