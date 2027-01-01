package command

import (
	"net/http"
	"strings"
	"testing"
)

func TestGuestSharingRoutes(t *testing.T) {
	const get, set, invite, accept = "GET /stego/guest-sharing", "POST /stego/guest-sharing", "POST /stego/share-invitations", "POST /stego/share-invitations/accept"
	const off, on = `{"allowed":false}`, `{"allowed":true}`

	t.Run("ST-SUP-RC27-OC43-T01 An administrator alone sees the numbers and changes the choice, with a recent sign-in, and a member only reads it", func(t *testing.T) {
		f := newShareFixture(t, nil)
		f.join(t, "bob", `"manager"`) // The manager has the permission of the guests.
		_, secret := f.give(t, "i-1", orderOne)
		f.must(t, http.StatusOK, "", "cid", accept, "", secret)
		f.give(t, "i-2", orderTwo)
		if got := f.must(t, http.StatusOK, "", "ann", get, "", ""); got != `{"allowed":true,"guests":1,"shares":1,"open_invitations":1}` {
			t.Errorf("the administrator reads %s", got)
		}
		if got := f.must(t, http.StatusOK, "", "bob", get, "", ""); got != on {
			t.Errorf("a member reads %s, want the choice alone", got)
		}
		f.must(t, http.StatusNotFound, "denied", "bob", set, "b-1", off)
		f.must(t, http.StatusNotFound, "denied", "cid", get, "", "")
		f.must(t, http.StatusNotFound, "denied", "cid", set, "c-1", off)
		f.must(t, http.StatusBadRequest, "allowed", "ann", set, "a-0", `{}`)
		f.must(t, http.StatusBadRequest, "", "ann", set, "a-1", `{"allowed":"no"}`)
		f.must(t, http.StatusBadRequest, "", "ann", set, "", off)
		f.signedIn.Store(3600)
		f.must(t, http.StatusUnauthorized, "sign_in_not_recent", "ann", set, "a-2", off)
		f.must(t, http.StatusOK, `"allowed":true`, "ann", get, "", "")
		f.signedIn.Store(0)
		// Also when the schema lets everybody, a guest changes nothing.
		f.decision.setAllow(func(string, string, string) bool { return true })
		f.must(t, http.StatusNotFound, "denied", "cid", set, "c-2", off)
		if n := f.count("SELECT count(*) FROM stego.stego_guest_choices WHERE NOT allowed OR changed_at IS NOT NULL"); n != 0 {
			t.Errorf("%d tenants have another choice", n)
		}
	})

	t.Run("ST-SUP-RC27-OC43-T02 While the tenant allows no guests a guest gets the answer of another tenant, a new invitation is 409 for who may make it and an older one is not valid, and all is back after", func(t *testing.T) {
		f := newShareFixture(t, nil)
		f.join(t, "bob", `"manager"`)
		f.join(t, "eve", `"editor"`)
		_, secret := f.give(t, "i-1", orderOne)
		f.must(t, http.StatusOK, "", "cid", accept, "", secret)
		_, ofMember := f.give(t, "i-2", orderTwo)
		f.must(t, http.StatusOK, "", "eve", accept, "", ofMember)
		_, older := f.give(t, "i-3", orderOne)
		f.must(t, http.StatusNotFound, "denied", "cid", get, "", "")

		changed := f.must(t, http.StatusOK, `{"allowed":false,"guests":1,"shares":1,"open_invitations":1,"changed_at":"`, "ann", set, "a-1", off)
		if again := f.must(t, http.StatusOK, "", "ann", set, "a-1", off); again != changed {
			t.Errorf("the same request answered %s and then %s", changed, again)
		}
		f.must(t, http.StatusOK, `"allowed":false`, "ann", set, "a-2", off)
		if w := f.do(t, "cid", get, "", ""); w.Code != http.StatusForbidden {
			t.Errorf("the guest gets %d, want the answer of the tenant check", w.Code)
		}
		f.must(t, http.StatusOK, `{"items":[]}`, "cid", "GET /stego/my-shares", "", "")
		f.must(t, http.StatusOK, orderTwo, "eve", "GET /stego/my-shares", "", "")
		f.must(t, http.StatusConflict, "share.guests_not_allowed", "ann", invite, "i-4", shareBody(orderOne, ""))
		f.must(t, http.StatusNotFound, "denied", "bob", invite, "i-5", shareBody(orderOne, ""))
		f.must(t, http.StatusNotFound, "invitation.not_valid", "dan", accept, "", older)
		f.must(t, http.StatusNotFound, "invitation.not_valid", "cid", accept, "", secret)
		if got := f.viewers(t, orderOne); got != "guest:cid" {
			t.Errorf("the change left the viewers %q, want the guest", got)
		}
		f.must(t, http.StatusOK, `"guest":true`, "bob", "GET /stego/shares", "", "")

		f.must(t, http.StatusOK, `{"allowed":true,"guests":1,`, "ann", set, "a-3", on)
		f.must(t, http.StatusOK, orderOne, "cid", "GET /stego/my-shares", "", "")
		f.must(t, http.StatusNotFound, "denied", "cid", get, "", "")
		f.must(t, http.StatusOK, "", "dan", accept, "", older)
	})

	t.Run("ST-SUP-RC27-OC42-T02 Each change of the choice writes one audit row on the tenant with the value before and after and the number of guests, and the same choice again writes none", func(t *testing.T) {
		f := newShareFixture(t, nil)
		_, secret := f.give(t, "i-1", orderOne)
		f.must(t, http.StatusOK, "", "cid", accept, "", secret)
		f.must(t, http.StatusOK, "", "ann", set, "a-1", on)
		f.must(t, http.StatusOK, "", "ann", set, "a-2", off)
		f.must(t, http.StatusOK, "", "ann", set, "a-3", off)
		f.must(t, http.StatusOK, "", "ann", set, "a-4", on)
		rows, err := f.env.admin.QueryContext(f.ctx, `SELECT resource_type || ' ' || resource_id || ' ' || before::text || ' ' || after::text FROM stego.audit_event
			WHERE action = 'set-guest-sharing' AND outcome = 'ok' ORDER BY occurred_at`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var got []string
		for rows.Next() {
			var row string
			if err := rows.Scan(&row); err != nil {
				t.Fatal(err)
			}
			got = append(got, strings.ReplaceAll(row, " ", ""))
		}
		want := []string{`guest-sharingteam{"guests":1,"allowed":true}{"guests":1,"allowed":false}`, `guest-sharingteam{"guests":1,"allowed":false}{"guests":1,"allowed":true}`}
		if strings.Join(got, "\n") != strings.Join(want, "\n") {
			t.Errorf("the audit rows are\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
		}
	})
}
