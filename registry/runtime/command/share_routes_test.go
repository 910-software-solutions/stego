package command

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account"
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
	members, err := tenant.NewMembersAndGuests(f.rt.cfg.DB, "stego", time.Second)
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := query.New(query.Config{DB: f.rt.cfg.DB, Service: memberService, CursorKey: []byte(strings.Repeat("k", query.MinCursorKey))})
	if err != nil {
		t.Fatal(err)
	}
	shares := orderShares()
	order := shares.Entities["ent-order"]
	order.GivenBy, order.LockRow = map[string]string{"viewer": "share_order"}, "SELECT 1 FROM orders WHERE tenant_id = $1 AND id = $2 FOR KEY SHARE"
	shares.Entities["ent-order"] = order
	spec := ShareRoutesSpec{ResourceType: "service", SubjectType: "user", Permission: "see_guests", Administrator: "manage_admins", Shares: shares,
		Limits: tenant.ShareLimits{Guests: 2, RowPeople: 2, PersonShares: 2, Tenants: 5}, OpenInvitations: 4, Life: time.Hour,
		Recent: f.spec.Recent, Accounts: f.accounts, Members: members, Cursors: cursors}
	if change != nil {
		change(&spec)
	}
	routes, err := ServeShares(f.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.rt.cfg.Authz.GuestsIn("stego"); err != nil {
		t.Fatal(err)
	}
	gated := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			identity, _ := authn.FromContext(r.Context())
			person, err := authz.Person("user", identity)
			if err == nil {
				var membership tenant.Membership
				if membership, err = members.Select(r.Context(), person, "", team); err == nil {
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
		"GET /stego/shares": routes.List, "POST /stego/shares/end": routes.End, "POST /stego/shares/leave": routes.Leave,
		"GET /stego/guest-sharing": routes.GuestSharing, "POST /stego/guest-sharing": routes.SetGuestSharing} {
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
		if strings.Contains(r.URL.Path, "shar") {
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
	return `{"entity":"ent-order","id":"` + row + `","as":"viewer"` + more + `}`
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

	t.Run("ST-SUP-RC27-OC39-T01 A member shares a row, a person outside accepts as a guest, and the end takes the access", func(t *testing.T) {
		f := newShareFixture(t, nil)
		made, secret := f.give(t, "i-1", orderOne)
		if replay := f.must(t, http.StatusCreated, `"secret_shown":false`, "ann", invite, "i-1", shareBody(orderOne, "")); strings.Contains(replay, "stgs_") {
			t.Errorf("a replay shows the secret: %s", replay)
		}
		if w := f.do(t, "bob", "GET /stego/shares", "", ""); w.Code != http.StatusForbidden {
			t.Errorf("before the acceptance the tenant check answered %d", w.Code)
		}
		want := `{"tenant_id":"team","share":{"entity":"ent-order","id":"` + orderOne + `","as":"viewer"}}`
		f.must(t, http.StatusOK, want, "bob", accept, "", secret)
		f.must(t, http.StatusOK, want, "bob", accept, "", secret)
		if got := f.viewers(t, orderOne); got != "guest:bob" {
			t.Errorf("the viewers are %q", got)
		}
		if n := f.count("SELECT count(*) FROM stego.audit_event WHERE action = 'accept-share' AND resource_id = '" + orderOne + "'"); n != 1 {
			t.Errorf("%d audit rows of the acceptance, want 1", n)
		}
		f.must(t, http.StatusNotFound, "invitation.not_valid", "cid", accept, "", secret)
		f.must(t, http.StatusOK, `"guest":true,"invitation_id":"`+made.ID, "ann", "GET /stego/shares?entity=ent-order&id="+orderOne, "", "")
		f.must(t, http.StatusOK, `"tenant_id":"team"`, "bob", "GET /stego/my-shares", "", "")
		// A guest gives, lists and ends nothing of another person.
		f.decision.setAllow(func(string, string, string) bool { return true })
		for route, body := range map[string]string{invite: shareBody(orderOne, ""), end: shareBody(orderOne, ofPerson("bob")), "POST /stego/share-invitations/" + made.ID + "/withdraw": "",
			"GET /stego/shares": "", "GET /stego/shares?entity=ent-order&id=" + orderOne: ""} {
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

	t.Run("ST-SUP-RC27-OC39-T02 Only who may give the share on the row invites, with a recent sign-in, and a row that is not there is the same 404", func(t *testing.T) {
		f := newShareFixture(t, nil)
		f.join(t, "bob", `"manager"`)
		f.must(t, http.StatusNotFound, "", "bob", invite, "i-1", shareBody(orderOne, ""))
		f.must(t, http.StatusNotFound, "", "ann", invite, "i-2", shareBody("0190a0a0-0000-7000-8000-00000000000f", ""))
		for field, body := range map[string]string{"entity": strings.Replace(shareBody(orderOne, ""), "ent-order", "ent-ordre", 1), "id": shareBody("o1", ""), "as": strings.Replace(shareBody(orderOne, ""), "viewer", "owner", 1)} {
			f.must(t, http.StatusBadRequest, field, "ann", invite, "i-"+field, body)
		}
		f.signedIn.Store(3600)
		f.must(t, http.StatusUnauthorized, "sign_in_not_recent", "ann", invite, "i-3", shareBody(orderOne, ""))
		f.must(t, http.StatusUnauthorized, "sign_in_not_recent", "ann", end, "e-3", shareBody(orderOne, ofPerson("bob")))
		f.signedIn.Store(0)
		if n := f.count("SELECT count(*) FROM stego.stego_share_invitations"); n != 0 {
			t.Errorf("%d invitations were made", n)
		}
	})

	t.Run("ST-SUP-RC27-OC39-T03 An acceptance needs that the giver may still give it, that the row is there, and that no limit is reached", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, one := f.give(t, "i-1", orderOne)
		_, two := f.give(t, "i-2", orderTwo)
		f.kept["order:"+orderOne] = true
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", one)
		delete(f.kept, "order:"+orderOne)
		f.exec("DELETE FROM orders WHERE id = '" + orderTwo + "'")
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", two)
		for _, secret := range []string{"", "stgs_", "stgs_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32)), "stgi_" + base64.RawURLEncoding.EncodeToString(make([]byte, 32))} {
			f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", `{"secret":"`+secret+`"}`)
		}
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		// The share stays while ann may not share the row, and only a repeated call then gives nothing.
		f.kept["order:"+orderOne] = true
		f.must(t, http.StatusOK, orderOne, "bob", "GET /stego/my-shares", "", "")
		f.must(t, http.StatusNotFound, "invitation.not_valid", "bob", accept, "", one)
		if got := f.viewers(t, orderOne); got != "guest:bob" {
			t.Errorf("after ann lost the permission the viewers are %q", got)
		}
		delete(f.kept, "order:"+orderOne)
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

	t.Run("ST-SUP-RC27-OC39-T20 A row in the trash gets no invitation and no share, as one that is not there, and an archived one neither, by its own mark or one above it, until it is back", func(t *testing.T) {
		f := newShareFixture(t, func(spec *ShareRoutesSpec) {
			order := spec.Shares.Entities["ent-order"]
			order.Marks = `WITH RECURSIVE up AS (SELECT * FROM order_marks WHERE tenant_id = $1 AND id = ANY($2::text[])
				UNION SELECT m.* FROM up JOIN order_marks m ON m.tenant_id = $1 AND m.id = up.above) SELECT id, above, false, trashed_at, archived_at FROM up`
			spec.Shares.Entities["ent-order"] = order
		})
		f.exec("CREATE TABLE order_marks (tenant_id text, id text, above text, trashed_at timestamptz, archived_at timestamptz)", "GRANT SELECT ON order_marks TO "+f.roles[0],
			"INSERT INTO order_marks VALUES ('team', '"+orderOne+"', '"+orderTwo+"'), ('team', '"+orderTwo+"', NULL)")
		_, secret := f.give(t, "i-0", orderOne)
		made := f.count("SELECT count(*) FROM stego.stego_share_invitations")
		for i, c := range []struct {
			row, column, invited, accepted string
			status                         int
		}{
			{orderOne, "trashed_at", "", "invitation.not_valid", http.StatusNotFound},
			{orderTwo, "trashed_at", "", "invitation.not_valid", http.StatusNotFound},
			{orderOne, "archived_at", "row.archived", "row.archived", http.StatusConflict},
			{orderTwo, "archived_at", "row.archived", "row.archived", http.StatusConflict},
		} {
			f.exec("UPDATE order_marks SET " + c.column + " = now() WHERE id = '" + c.row + "'")
			f.must(t, c.status, c.invited, "ann", invite, "i-"+strconv.Itoa(i+1), shareBody(orderOne, ""))
			f.must(t, c.status, c.accepted, "bob", accept, "", secret)
			f.exec("UPDATE order_marks SET " + c.column + " = NULL")
			if got, n := f.viewers(t, orderOne), f.count("SELECT count(*) FROM stego.stego_share_invitations"); got != "" || n != made {
				t.Errorf("with %s of %s the viewers are %q and there are %d invitations, want none and %d", c.column, c.row, got, n, made)
			}
		}
		f.must(t, http.StatusOK, "", "bob", accept, "", secret)
		// The end of a share takes access away only, so it runs in the archive and in the trash.
		f.exec("UPDATE order_marks SET trashed_at = now(), archived_at = now()")
		f.must(t, http.StatusOK, "", "ann", end, "e-1", shareBody(orderOne, ofPerson("bob")))
	})

	t.Run("ST-SUP-RC27-OC39-T06 An acceptance and a move of the sign-in of the person at one time leave a share that its person can open", func(t *testing.T) {
		for _, acceptsFirst := range []bool{true, false} {
			f := newShareFixture(t, nil)
			_, secret := f.give(t, "i-1", orderOne)
			keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(verifier.Stop)
			f.exec("SELECT stego.stego_ensure_account('" + memberIssuer + "', 'bob'), stego.stego_ensure_account('" + memberIssuer + "', 'eve')")
			signedIn := func(sub string) authn.Identity {
				identity, err := accounttest.Verified(t, verifier, authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "orders", sub, time.Now()), f.signing))
				if err != nil {
					t.Fatal(err)
				}
				return identity
			}
			bob, eve := signedIn("bob"), signedIn("eve")
			// The test holds the lock of bob, so both wait for it, in the order in which they came.
			held, err := f.env.admin.Conn(f.ctx)
			if err != nil {
				t.Fatal(err)
			}
			const lock = "(pg_catalog.hashtextextended('stego.member:' || $1, 0))"
			if _, err := held.ExecContext(f.ctx, "SELECT pg_advisory_lock"+lock, memberSubject("bob")); err != nil {
				t.Fatal(err)
			}
			accepted, moved := make(chan *httptest.ResponseRecorder, 1), make(chan error, 1)
			steps := []func(){func() { accepted <- f.do(t, "bob", accept, "", secret) }, func() {
				_, _, err := f.accounts.Attach(f.ctx, eve, bob, "user", func(context.Context, string) (bool, error) { return true, nil })
				moved <- err
			}}
			if !acceptsFirst {
				slices.Reverse(steps)
			}
			for i, step := range steps {
				go step()
				for start := time.Now(); f.count("SELECT count(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted AND database = (SELECT oid FROM pg_database WHERE datname = current_database())") <= i; time.Sleep(10 * time.Millisecond) {
					if time.Since(start) > 10*time.Second {
						t.Fatalf("call %d does not wait for the lock of the person", i+1)
					}
				}
			}
			if _, err := held.ExecContext(f.ctx, "SELECT pg_advisory_unlock"+lock, memberSubject("bob")); err != nil {
				t.Fatal(err)
			}
			_ = held.Close()
			w, err := <-accepted, <-moved
			if acceptsFirst {
				if w.Code != http.StatusOK || !errors.Is(err, account.ErrTaken) {
					t.Errorf("the acceptance, which came first, answered %d %s, and the move gave %v", w.Code, w.Body, err)
				}
			} else if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || err != nil || f.count("SELECT count(*) FROM stego.stego_shares") != 0 {
				t.Errorf("the move, which came first, gave %v, and the acceptance answered %d %s", err, w.Code, w.Body)
			} else {
				// The same request again opens the account that has the sign-in now.
				f.must(t, http.StatusOK, orderOne, "bob", accept, "", secret)
			}
			want := map[bool]string{true: "bob", false: "eve"}[acceptsFirst]
			if n := f.count("SELECT count(*) FROM stego.stego_shares WHERE person = $1", memberSubject(want)); n != 1 {
				t.Errorf("%s has %d shares, want 1", want, n)
			}
		}
	})

	t.Run("ST-SUP-RC27-OC40-T01 Who sees the guests lists and ends each share of the tenant and withdraws each invitation", func(t *testing.T) {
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
		if n := f.count("SELECT count(*) FROM stego.stego_shares"); n != 0 {
			t.Errorf("%d shares stay", n)
		}
	})

	t.Run("ST-SUP-RC27-OC41-T01 A person lists their own shares of each tenant in pages, by IDs only, and nobody else's", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, one := f.give(t, "i-1", orderOne)
		_, two := f.give(t, "i-2", orderTwo)
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		f.must(t, http.StatusOK, "", "bob", accept, "", two)
		item := func(row string) string {
			return `{"tenant_id":"team","share":{"entity":"ent-order","id":"` + row + `","as":"viewer"},"shared_at":"`
		}
		var page struct {
			NextCursor string `json:"next_cursor"`
		}
		first := f.must(t, http.StatusOK, `{"items":[`+item(orderOne), "bob", "GET /stego/my-shares?limit=1", "", "")
		if err := json.Unmarshal([]byte(first), &page); err != nil || page.NextCursor == "" {
			t.Fatalf("the first page is %s (%v)", first, err)
		}
		f.must(t, http.StatusOK, `{"items":[`+item(orderTwo), "bob", "GET /stego/my-shares?limit=1&cursor="+page.NextCursor, "", "")
		// A cursor names no person, so that of bob gives cid nothing of bob.
		for _, sub := range []string{"cid", "ann"} {
			f.must(t, http.StatusOK, `{"items":[]}`, sub, "GET /stego/my-shares", "", "")
			f.must(t, http.StatusOK, `{"items":[]}`, sub, "GET /stego/my-shares?cursor="+page.NextCursor, "", "")
		}
		if w := f.do(t, "bob", "GET /stego/my-shares", "", ""); w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("the headers are %v", w.Header())
		}
	})

	t.Run("ST-SUP-RC27-OC42-T01 Each change of a share writes one audit row on the row in the chain of its tenant, and a refusal changes nothing", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, one := f.give(t, "i-1", orderOne)
		two, _ := f.give(t, "i-2", orderOne)
		_, three := f.give(t, "i-3", orderTwo)
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		f.must(t, http.StatusOK, "", "bob", accept, "", three)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/share-invitations/"+two.ID+"/withdraw", "w-1", "")
		f.must(t, http.StatusOK, "", "bob", leave, "l-1", shareBody(orderOne, ""))
		f.must(t, http.StatusOK, "", "ann", end, "e-1", shareBody(orderTwo, ofPerson("bob")))
		f.must(t, http.StatusOK, "", "ann", end, "e-1", shareBody(orderTwo, ofPerson("bob")))
		rows, err := f.env.admin.QueryContext(f.ctx, `SELECT action || ' ' || split_part(actor_id, ':', 1) || ' ' || count(*) FROM stego.audit_event
			WHERE tenant_id = 'team' AND resource_type = 'order' AND resource_id = ANY($1) AND outcome = 'ok' GROUP BY action, split_part(actor_id, ':', 1) ORDER BY 1`, []string{orderOne, orderTwo})
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var text string
			if err := rows.Scan(&text); err != nil {
				t.Fatal(err)
			}
			got = append(got, text)
		}
		if want := []string{"accept-share guest 2", "end-share user 1", "leave-share guest 1", "share-row user 3", "withdraw-share user 1"}; !slices.Equal(got, want) {
			t.Errorf("the audit rows are %q, want %q", got, want)
		}
		if n := f.count("SELECT count(*) FROM stego.audit_event WHERE audit_event::text LIKE '%stgs%'"); n != 0 {
			t.Errorf("%d audit rows hold a secret", n)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T16 The end of a share closes each stored answer of the guest in the tenant, and no answer of another person or of a member", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, one := f.give(t, "i-1", orderOne)
		_, two := f.give(t, "i-2", orderTwo)
		f.must(t, http.StatusOK, "", "bob", accept, "", one)
		f.must(t, http.StatusOK, "", "bob", accept, "", two)
		f.must(t, http.StatusOK, "", "cid", accept, "", func() string { _, s := f.give(t, "i-3", orderTwo); return s }())
		bob, cid := accounttest.ID(memberIssuer, "bob"), accounttest.ID(memberIssuer, "cid")
		for _, principal := range []string{"guest:" + bob, "user:" + bob, "guest:" + cid} {
			f.exec("INSERT INTO stego.idempotency_keys (tenant_id, principal_id, key, fingerprint, status, response_code, response_headers, response_body, locked_at, expires_at) VALUES ('team', '" + principal +
				"', 'old', sha256('x'), 'completed', 201, '{}', 'a row', now(), now() + interval '1 hour')")
		}
		f.must(t, http.StatusOK, "", "ann", end, "e-1", shareBody(orderOne, ofPerson("bob")))
		for principal, want := range map[string]int{"guest:" + bob: 410, "user:" + bob: 201, "guest:" + cid: 201} {
			if got := f.count("SELECT response_code FROM stego.idempotency_keys WHERE key = 'old' AND principal_id = '" + principal + "'"); got != want {
				t.Errorf("the stored answer of %s is %d, want %d", principal, got, want)
			}
		}
		if n := f.count("SELECT count(*) FROM stego.idempotency_keys WHERE principal_id = 'guest:" + bob + "' AND response_body::text LIKE '%row%'"); n != 0 {
			t.Error("the closed answer holds the row")
		}
		// The guest keeps the other share, and their own change there stores its answer as before.
		f.must(t, http.StatusOK, "", "bob", leave, "l-1", shareBody(orderTwo, ""))
	})
}
