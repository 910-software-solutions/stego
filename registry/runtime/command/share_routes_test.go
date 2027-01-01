package command

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const (
	orderOne = "0190a0a0-0000-7000-8000-000000000001"
	orderTwo = "0190a0a0-0000-7000-8000-000000000002"
)

// shareFixture is a rolesFixture whose order rows can be shared as viewer: an editor of the team gives it on each order,
// but for the ones in kept, and a manager is the one who sees the guests.
type shareFixture struct {
	*rolesFixture
	kept map[string]bool
}

func newShareFixture(t *testing.T, change func(*ShareRoutesSpec)) *shareFixture {
	t.Helper()
	f := &shareFixture{rolesFixture: newRolesFixture(t, nil), kept: map[string]bool{}}
	members, err := tenant.NewMembersAndGuests(f.rt.cfg.DB, "public", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := query.New(query.Config{DB: f.rt.cfg.DB, Service: memberService, CursorKey: []byte(strings.Repeat("k", query.MinCursorKey))})
	if err != nil {
		t.Fatal(err)
	}
	shares := orderShares()
	order := shares.Entities["ent-order"]
	order.Name, order.GivenBy, order.LockRow = "Order", map[string]string{"viewer": "share_order"}, "SELECT 1 FROM orders WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE"
	shares.Entities["ent-order"] = order
	spec := ShareRoutesSpec{ResourceType: "service", SubjectType: "user", Permission: "see_guests", Shares: shares,
		Limits: tenant.ShareLimits{Guests: 2, RowPeople: 2, PersonShares: 2, Tenants: 5}, OpenInvitations: 4, Life: time.Hour,
		Recent: f.spec.Recent, Accounts: f.accounts, Members: members, Cursors: cursors}
	if change != nil {
		change(&spec)
	}
	routes, err := ServeShares(f.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	gated := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, _ := authn.FromContext(r.Context())
			person, err := authz.Person("user", identity)
			if err == nil {
				var membership tenant.Membership
				if membership, err = members.Select(r.Context(), person, team); err == nil {
					ctx, failed := tenant.WithMembership(r.Context(), membership)
					if err = failed; err == nil {
						next.ServeHTTP(w, r.WithContext(ctx))
						return
					}
				}
			}
			w.WriteHeader(http.StatusForbidden)
		})
	}
	mux := http.NewServeMux()
	for route, h := range map[string]http.Handler{"POST /stego/share-invitations": routes.Invite, "POST /stego/share-invitations/{id}/withdraw": routes.Withdraw,
		"GET /stego/shares": routes.List, "POST /stego/shares/end": routes.End, "POST /stego/shares/leave": routes.Leave} {
		mux.Handle(route, gated(h))
	}
	mux.Handle("POST /stego/share-invitations/accept", routes.Accept)
	mux.Handle("GET /stego/my-shares", routes.Mine)
	keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	others, served := f.handler, verifier.Middleware(mux)
	f.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "share") {
			served.ServeHTTP(w, r)
			return
		}
		others.ServeHTTP(w, r)
	})
	f.decision.setAllow(func(subject, action, resource string) bool {
		holds := func(relations ...string) bool {
			return slices.ContainsFunc(relations, func(relation string) bool { return f.holds(t, subject, relation) })
		}
		switch action {
		case "share_order":
			return holds("admin", "editor") && !f.kept[resource]
		case "see_guests":
			return holds("manager")
		case "manage_members", "manage_admins":
			return holds("admin")
		}
		return subject == memberSubject("op")
	})
	f.exec("INSERT INTO orders (tenant_id, id, status) VALUES ('team', '" + orderOne + "', 'open'), ('team', '" + orderTwo + "', 'open')")
	return f
}

func shareBody(row, more string) string {
	return `{"entity":"Order","id":"` + row + `","as":"viewer"` + more + `}`
}

func ofPerson(sub string) string { return `,"account":"` + accounttest.ID(memberIssuer, sub) + `"` }

// give makes an invitation of ann to row, and gives the body that accepts it.
func (f *shareFixture) give(t *testing.T, key, row string) (made madeInvitation, accept string) {
	t.Helper()
	body := f.must(t, http.StatusCreated, `"secret":"stgs_`, "ann", "POST /stego/share-invitations", key, shareBody(row, ""))
	if err := json.Unmarshal([]byte(body), &made); err != nil {
		t.Fatal(err)
	}
	return made, `{"secret":"` + made.Secret + `"}`
}

func TestShareRoutes(t *testing.T) {
	const accept, end, leave, invite = "POST /stego/share-invitations/accept", "POST /stego/shares/end", "POST /stego/shares/leave", "POST /stego/share-invitations"

	t.Run("a member shares a row, a person outside accepts as a guest, and the end takes the access", func(t *testing.T) {
		f := newShareFixture(t, nil)
		made, secret := f.give(t, "i-1", orderOne)
		if replay := f.must(t, http.StatusCreated, `"secret_shown":false`, "ann", invite, "i-1", shareBody(orderOne, "")); strings.Contains(replay, "stgs_") {
			t.Errorf("a replay shows the secret: %s", replay)
		}
		if w := f.do(t, "bob", "GET /stego/shares", "", ""); w.Code != http.StatusForbidden {
			t.Errorf("before the acceptance the tenant check answered %d", w.Code)
		}
		want := `{"tenant_id":"team","share":{"entity":"Order","id":"` + orderOne + `","as":"viewer"}}`
		f.must(t, http.StatusOK, want, "bob", accept, "", secret)
		f.must(t, http.StatusOK, want, "bob", accept, "", secret)
		if got := f.viewers(t, orderOne); got != "guest:bob" {
			t.Errorf("the viewers are %q", got)
		}
		if n := f.count("SELECT count(*) FROM stego_audit_log WHERE action = 'accept-share' AND resource_id = '" + orderOne + "'"); n != 1 {
			t.Errorf("%d audit rows of the acceptance, want 1", n)
		}
		f.must(t, http.StatusNotFound, "invitation.not_valid", "cid", accept, "", secret)
		f.must(t, http.StatusOK, `"guest":true,"invitation_id":"`+made.ID, "ann", "GET /stego/shares?entity=Order&id="+orderOne, "", "")
		f.must(t, http.StatusOK, `"tenant_id":"team"`, "bob", "GET /stego/my-shares", "", "")
		// A guest gives, lists and ends nothing of another person.
		f.decision.setAllow(func(string, string, string) bool { return true })
		for route, body := range map[string]string{invite: shareBody(orderOne, ""), end: shareBody(orderOne, ofPerson("bob")), "POST /stego/share-invitations/" + made.ID + "/withdraw": "",
			"GET /stego/shares": "", "GET /stego/shares?entity=Order&id=" + orderOne: ""} {
			f.must(t, http.StatusNotFound, "", "bob", route, "g-"+route[:8], body)
		}
		f.must(t, http.StatusOK, want, "ann", end, "e-1", shareBody(orderOne, ofPerson("bob")))
		if got := f.viewers(t, orderOne); got != "" {
			t.Errorf("after the end the viewers are %q", got)
		}
		if w := f.do(t, "bob", leave, "l-1", shareBody(orderOne, "")); w.Code != http.StatusForbidden {
			t.Errorf("after the end the tenant check answered %d", w.Code)
		}
		f.must(t, http.StatusNotFound, "", "ann", end, "e-2", shareBody(orderOne, ofPerson("bob")))
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", secret)
		f.must(t, http.StatusOK, `{"items":[]}`, "bob", "GET /stego/my-shares", "", "")
	})

	t.Run("only who may give the share on the row invites, with a recent sign-in, and a row that is not there is the same 404", func(t *testing.T) {
		f := newShareFixture(t, nil)
		f.join(t, "bob", `"manager"`)
		f.must(t, http.StatusNotFound, "", "bob", invite, "i-1", shareBody(orderOne, ""))
		f.must(t, http.StatusNotFound, "", "ann", invite, "i-2", shareBody("0190a0a0-0000-7000-8000-00000000000f", ""))
		for field, body := range map[string]string{"entity": strings.Replace(shareBody(orderOne, ""), "Order", "Ordre", 1), "id": shareBody("o1", ""), "as": strings.Replace(shareBody(orderOne, ""), "viewer", "owner", 1)} {
			f.must(t, http.StatusBadRequest, field, "ann", invite, "i-"+field, body)
		}
		f.signedIn.Store(3600)
		f.must(t, http.StatusUnauthorized, "sign_in_not_recent", "ann", invite, "i-3", shareBody(orderOne, ""))
		f.must(t, http.StatusUnauthorized, "sign_in_not_recent", "ann", end, "e-3", shareBody(orderOne, ofPerson("bob")))
		f.signedIn.Store(0)
		if n := f.count("SELECT count(*) FROM stego_share_invitations"); n != 0 {
			t.Errorf("%d invitations were made", n)
		}
	})

	t.Run("an acceptance needs that the giver may still give it, that the row is there, and that no limit is reached", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, one := f.give(t, "i-1", orderOne)
		_, two := f.give(t, "i-2", orderTwo)
		f.kept[f.order(t, orderOne)] = true
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", one)
		delete(f.kept, f.order(t, orderOne))
		f.exec("DELETE FROM orders WHERE id = '" + orderTwo + "'")
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", two)
		for _, secret := range []string{"", "stgs_", "stgs_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "stgi_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
			f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", `{"secret":"`+secret+`"}`)
		}
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		_, again := f.give(t, "i-3", orderOne)
		f.must(t, http.StatusConflict, "share.exists", "bob", accept, "", again)
		f.must(t, http.StatusOK, "", "cid", accept, "", again)
		_, over := f.give(t, "i-4", orderOne)
		f.must(t, http.StatusConflict, "share.limit", "dan", accept, "", over)
		f.must(t, http.StatusOK, "", "cid", leave, "l-1", shareBody(orderOne, ""))
		f.must(t, http.StatusOK, "", "dan", accept, "", over)
		if got := f.viewers(t, orderOne); got != "guest:bob guest:dan" {
			t.Errorf("the viewers are %q", got)
		}
	})

	t.Run("who sees the guests lists and ends each share of the tenant and withdraws each invitation", func(t *testing.T) {
		f := newShareFixture(t, nil)
		f.join(t, "cid", `"manager"`)
		_, one := f.give(t, "i-1", orderOne)
		_, two := f.give(t, "i-2", orderTwo)
		open, secret := f.give(t, "i-3", orderTwo)
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		f.must(t, http.StatusOK, "", "bob", accept, "", two)
		f.must(t, http.StatusNotFound, "", "ann", "GET /stego/shares", "", "")
		var page struct {
			Items       []sharedWith
			Invitations []shareInvitationItem
			NextCursor  string `json:"next_cursor"`
		}
		var rows []string
		for next := ""; ; next = "&cursor=" + page.NextCursor {
			page.NextCursor, page.Invitations = "", nil
			if err := json.Unmarshal([]byte(f.must(t, http.StatusOK, "items", "cid", "GET /stego/shares?limit=1"+next, "", "")), &page); err != nil {
				t.Fatal(err)
			}
			if (next == "") != (len(page.Invitations) == 1) {
				t.Errorf("the page after %q has %d invitations", next, len(page.Invitations))
			}
			rows = append(rows, page.Items[0].Share.ID)
			if page.NextCursor == "" {
				break
			}
		}
		if !slices.Equal(rows, []string{orderOne, orderTwo}) {
			t.Errorf("the pages gave %q", rows)
		}
		first := f.must(t, http.StatusOK, orderOne, "bob", "GET /stego/my-shares?limit=1", "", "")
		if err := json.Unmarshal([]byte(first), &page); err != nil {
			t.Fatal(err)
		}
		f.must(t, http.StatusOK, orderTwo, "bob", "GET /stego/my-shares?limit=1&cursor="+page.NextCursor, "", "")
		f.must(t, http.StatusBadRequest, "", "bob", "GET /stego/my-shares?cursor=x", "", "")
		f.must(t, http.StatusOK, open.ID, "cid", "POST /stego/share-invitations/"+open.ID+"/withdraw", "w-1", "")
		f.must(t, http.StatusNotFound, "", "cid", "POST /stego/share-invitations/"+open.ID+"/withdraw", "w-2", "")
		f.must(t, http.StatusNotFound, "invitation.not_valid", "dan", accept, "", secret)
		f.must(t, http.StatusOK, "", "cid", end, "e-1", shareBody(orderOne, ofPerson("bob")))
		f.must(t, http.StatusOK, "", "bob", leave, "l-1", shareBody(orderTwo, ""))
		if n := f.count("SELECT count(*) FROM stego_shares"); n != 0 {
			t.Errorf("%d shares stay", n)
		}
	})
}
