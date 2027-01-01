package opencheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

func TestGuests(t *testing.T) {
	f := start(t)
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.eventually("the grant to open a tenant", func() bool { return f.open(f.b, "zoe").status == http.StatusCreated })
	openTenant := func(sub string) string {
		a := f.open(f.a, sub, "Prefer: wait=20")
		if a.status != http.StatusCreated {
			t.Fatalf("the opening of %s answered %d %s", sub, a.status, a.text)
		}
		return a.body.TenantID
	}
	firm, client := openTenant("ann"), openTenant("bob")
	in := func(base, sub, method, path, body string) answer {
		t.Helper()
		return f.send(base, sub, method, path, body, tenantOf(firm), "Prefer: wait=20")
	}
	document := func(title string) string {
		t.Helper()
		var a answer
		f.eventually("the create of "+title, func() bool {
			a = in(f.a, "ann", http.MethodPost, "/documents", fmt.Sprintf(`{"title":%q}`, title))
			return a.status == http.StatusCreated
		})
		f.eventually("ann reads "+title, func() bool {
			return in(f.b, "ann", http.MethodGet, "/documents/"+a.body.ID, "").status == http.StatusOK
		})
		return a.body.ID
	}
	shown, hidden := document("plan"), document("salaries")
	share := func(id, more string) string {
		return fmt.Sprintf(`{"entity":"Document","id":%q,"as":"reader"%s}`, id, more)
	}
	invite := func(base, sub, id string) (secret string, a answer) {
		t.Helper()
		a = in(base, sub, http.MethodPost, "/stego/share-invitations", share(id, ""))
		var made struct {
			Secret string `json:"secret"`
		}
		if a.status == http.StatusCreated {
			must(t, json.Unmarshal([]byte(a.text), &made))
		}
		return made.Secret, a
	}
	accept := func(base, sub, secret string) answer {
		t.Helper()
		return f.send(base, sub, http.MethodPost, "/stego/share-invitations/accept", fmt.Sprintf(`{"secret":%q}`, secret), "Prefer: wait=20")
	}

	t.Run("ST-SUP-RC27-OC39-T04 A person of another tenant accepts one row, reads it and nothing else on any route, and the end takes it away, with the relay and a real SpiceDB", func(t *testing.T) {
		secret, a := invite(f.a, "ann", shown)
		if a.status != http.StatusCreated || !strings.HasPrefix(secret, "stgs_") {
			t.Fatalf("the invitation answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "bob", http.MethodGet, "/documents/"+shown, ""); a.status != http.StatusForbidden {
			t.Errorf("before the acceptance bob reads the row: %d %s", a.status, a.text)
		}
		if a := accept(f.b, "bob", secret); a.status != http.StatusOK || a.body.TenantID != firm || !strings.Contains(a.text, shown) {
			t.Fatalf("the acceptance answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			if a := in(base, "bob", http.MethodGet, "/documents/"+shown, ""); a.status != http.StatusOK || !strings.Contains(a.text, "plan") {
				t.Errorf("the guest reads the row: %d %s", a.status, a.text)
			}
			if a := in(base, "bob", http.MethodGet, "/documents", ""); len(a.body.Items) != 1 || strings.Contains(a.text, "salaries") {
				t.Errorf("the guest lists %d %s", a.status, a.text)
			}
			for _, r := range []struct{ method, path, body string }{
				{http.MethodGet, "/documents/" + hidden, ""}, {http.MethodGet, "/documents/" + hidden + "/card", ""}, {http.MethodPost, "/documents", `{"title":"x"}`},
				{http.MethodPut, "/documents/" + shown, `{"title":"x"}`}, {http.MethodDelete, "/documents/" + shown, ""},
				{http.MethodPost, "/documents/" + shown + "/viewers", fmt.Sprintf(`{"user_id":%q}`, f.subject("eve"))},
				{http.MethodGet, "/stego/shares", ""}, {http.MethodGet, "/stego/shares?entity=Document&id=" + shown, ""},
				{http.MethodPost, "/stego/share-invitations", share(shown, "")}, {http.MethodPost, "/stego/shares/end", share(shown, fmt.Sprintf(`,"account":%q`, f.subject("bob")))},
			} {
				if a := in(base, "bob", r.method, r.path, r.body); a.status < 400 || a.status >= 500 {
					t.Errorf("the guest has %s %s: %d %s", r.method, r.path, a.status, a.text)
				}
			}
			// The share is of this tenant only, and the tenant of the guest stays their own.
			if a := f.send(base, "bob", http.MethodGet, "/documents/"+shown, "", tenantOf(client)); a.status != http.StatusNotFound {
				t.Errorf("in the other tenant the row answered %d %s", a.status, a.text)
			}
			if a := f.send(base, "bob", http.MethodGet, "/stego/my-shares", ""); len(a.body.Items) != 1 || !strings.Contains(a.text, firm) || strings.Contains(a.text, "plan") {
				t.Errorf("the own shares are %d %s", a.status, a.text)
			}
			if a := f.send(base, "bob", http.MethodGet, "/stego/my-tenants", ""); strings.Contains(a.text, firm) {
				t.Errorf("the tenants of the guest hold the one of the share: %s", a.text)
			}
		}
		if a := in(f.b, "ann", http.MethodGet, "/stego/shares?entity=Document&id="+shown, ""); len(a.body.Items) != 1 || !strings.Contains(a.text, `"guest":true`) || strings.Contains(a.text, "stgs_") {
			t.Errorf("the shares of the row are %d %s", a.status, a.text)
		}
		if a := in(f.a, "ann", http.MethodPost, "/stego/shares/end", share(shown, fmt.Sprintf(`,"account":%q`, f.subject("bob")))); a.status != http.StatusOK {
			t.Fatalf("the end answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			f.eventually("the refusal of the guest", func() bool {
				return in(base, "bob", http.MethodGet, "/documents/"+shown, "").status == http.StatusForbidden
			})
		}
		if a := accept(f.a, "bob", secret); a.status != http.StatusNotFound || a.body.Code != "invitation.not_valid" {
			t.Errorf("the used secret answered %d %s", a.status, a.text)
		}
	})

	t.Run("ST-SUP-RC27-OC40-T02 A delete of the row ends its shares and its open invitations, a caller guesses 10 secrets in a minute, and no row holds a secret", func(t *testing.T) {
		secret, _ := invite(f.a, "ann", hidden)
		open, _ := invite(f.a, "ann", hidden)
		if a := accept(f.a, "cid", secret); a.status != http.StatusOK {
			t.Fatalf("the acceptance answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "ann", http.MethodDelete, "/documents/"+hidden, ""); a.status >= 300 {
			t.Fatalf("the delete answered %d %s", a.status, a.text)
		}
		var left, secrets int
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM stego_shares WHERE row_id = $1) + (SELECT count(*) FROM stego_share_invitations WHERE row_id = $1 AND digest IS NOT NULL)", hidden).Scan(&left))
		if a := accept(f.a, "dan", open); a.status != http.StatusNotFound || left != 0 {
			t.Errorf("after the delete %d shares and invitations stay, and the open one answered %d %s", left, a.status, a.text)
		}
		limited := 0
		for range 12 {
			if a := accept(f.b, "eve", open); a.status == http.StatusTooManyRequests && a.body.Code == "rate.caller_limited" {
				limited++
			}
		}
		if limited != 2 {
			t.Errorf("%d of 12 guesses were limited, want 2", limited)
		}
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM audit_event WHERE audit_event::text LIKE '%stgs%') + (SELECT count(*) FROM idempotency_keys WHERE idempotency_keys::text LIKE '%stgs%') + (SELECT count(*) FROM stego_share_invitations i WHERE i::text LIKE '%stgs%')").Scan(&secrets))
		if secrets != 0 {
			t.Errorf("%d rows hold a secret", secrets)
		}
	})
}
