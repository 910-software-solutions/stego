package opencheck

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
)

// memberRow is one member of the list of members, and invitation the answer of an invitation.
type memberRow struct {
	Account string `json:"account"`
	Roles   []struct {
		Role  string `json:"role"`
		Label string `json:"label"`
	} `json:"roles"`
	Invitation string `json:"invitation_id"`
	Me         bool   `json:"me"`
}

type invitation struct {
	ID          string `json:"invitation_id"`
	Secret      string `json:"secret"`
	SecretShown bool   `json:"secret_shown"`
}

func TestRoles(t *testing.T) {
	f := start(t)
	// Each person has signed in now but those of stale, who did so an hour ago, and those of silent, whose token does not
	// tell the time.
	stale, silent := map[string]bool{}, map[string]bool{}
	f.claims = func(sub string, claims map[string]any) {
		switch {
		case stale[sub]:
			claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
		case silent[sub]:
			delete(claims, "auth_time")
		}
	}
	f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	f.eventually("the grant to open a tenant", func() bool { return f.open(f.b, "zoe").status == http.StatusCreated })
	opened := f.open(f.a, "ann", "Prefer: wait=20")
	if opened.status != http.StatusCreated {
		t.Fatalf("the opening answered %d %s", opened.status, opened.text)
	}
	crew := opened.body.TenantID
	in := func(base, sub, method, path, body string) answer {
		t.Helper()
		return f.send(base, sub, method, path, body, tenantOf(crew), "Prefer: wait=20")
	}
	invite := func(base, sub string, roles ...string) (invitation, answer) {
		t.Helper()
		body, _ := json.Marshal(map[string]any{"roles": roles})
		a := in(base, sub, http.MethodPost, "/stego/invitations", string(body))
		var made invitation
		if a.status == http.StatusCreated {
			must(t, json.Unmarshal([]byte(a.text), &made))
			if !made.SecretShown || !strings.HasPrefix(made.Secret, "stgi_") {
				t.Fatalf("the first answer of an invitation is %s, want its secret", a.text)
			}
		}
		return made, a
	}
	accept := func(base, sub, secret string) answer {
		t.Helper()
		return f.send(base, sub, http.MethodPost, "/stego/invitations/accept", fmt.Sprintf(`{"secret":%q}`, secret), "Prefer: wait=20")
	}
	change := func(base, by, sub string, roles ...string) answer {
		t.Helper()
		if len(roles) == 0 {
			return in(base, by, http.MethodPost, "/stego/members/remove", fmt.Sprintf(`{"account":%q}`, f.subject(sub)))
		}
		body, _ := json.Marshal(map[string]any{"account": f.subject(sub), "roles": roles})
		return in(base, by, http.MethodPost, "/stego/members/roles", string(body))
	}
	create := func(base, sub string) int {
		t.Helper()
		return in(base, sub, http.MethodPost, "/documents", `{"title":"plan"}`).status
	}
	members := func(base, sub string) map[string]memberRow {
		t.Helper()
		out := map[string]memberRow{}
		for _, item := range in(base, sub, http.MethodGet, "/stego/members", "").body.Items {
			var row memberRow
			must(t, json.Unmarshal(item, &row))
			out[row.Account] = row
		}
		return out
	}
	// grants gives the relations that sub has on the resource of the tenant in SpiceDB.
	grants := func(sub string) (out []string) {
		for _, tuple := range f.tuples() {
			resource, rest, _ := strings.Cut(tuple, "#")
			relation, subject, _ := strings.Cut(rest, "@")
			if subject == f.subject(sub) && strings.Contains(resource, "/") {
				out = append(out, relation)
			}
		}
		slices.Sort(out)
		return out
	}

	joined := t.Run("ST-SUP-RC27-OC23-T03 A person opens a tenant, invites another, who accepts, works in it and is removed, with the relay and a real SpiceDB", func(t *testing.T) {
		made, a := invite(f.b, "ann", "editor")
		if a.status != http.StatusCreated {
			t.Fatalf("the invitation answered %d %s", a.status, a.text)
		}
		// The secret alone opens nothing but the acceptance, and the ID opens nothing at all.
		for _, r := range []struct{ path, secret string }{{"/stego/invitations/accept", made.ID}, {"/stego/invitations/accept", made.Secret + "A"}} {
			if a := f.send(f.a, "bob", http.MethodPost, r.path, fmt.Sprintf(`{"secret":%q}`, r.secret)); a.status != http.StatusNotFound || a.body.Code != "invitation.not_valid" {
				t.Errorf("a wrong secret answered %d %s", a.status, a.text)
			}
		}
		if a := in(f.a, "bob", http.MethodGet, "/stego/members", ""); a.status != http.StatusForbidden || a.body.Code != "tenant.not_provisioned" {
			t.Errorf("before the acceptance the list of members answered bob %d %s", a.status, a.text)
		}
		if a := f.send(f.a, "bob", http.MethodPost, "/stego/invitations/accept", `{}`); a.status != http.StatusBadRequest {
			t.Errorf("an acceptance with no secret answered %d %s", a.status, a.text)
		}
		a = accept(f.a, "bob", made.Secret)
		if a.status != http.StatusOK || a.body.TenantID != crew {
			t.Fatalf("the acceptance answered %d %s, want the tenant", a.status, a.text)
		}
		// The answer comes when the grant is written, so bob works at once on both replicas.
		for _, base := range []string{f.a, f.b} {
			if got := create(base, "bob"); got != http.StatusCreated {
				t.Errorf("the first document of bob answered %d, want 201 with no wait after the acceptance", got)
			}
		}
		if a := accept(f.b, "bob", made.Secret); a.status != http.StatusOK || a.body.TenantID != crew {
			t.Errorf("the same acceptance again answered %d %s", a.status, a.text)
		}
		if a := accept(f.b, "eve", made.Secret); a.status != http.StatusNotFound || a.body.Code != "invitation.not_valid" {
			t.Errorf("the used secret answered eve %d %s", a.status, a.text)
		}
		limited := 0
		for range 12 {
			if a := accept(f.b, "moe", made.Secret); a.status == http.StatusTooManyRequests && a.body.Code == "rate.caller_limited" {
				limited++
			}
		}
		if limited != 2 {
			t.Errorf("%d of 12 guesses of moe were limited, want 2", limited)
		}
		rows := members(f.a, "bob")
		bob := rows[f.subject("bob")]
		if len(rows) != 2 || !bob.Me || bob.Invitation != made.ID || len(bob.Roles) != 1 || bob.Roles[0].Role != "editor" || bob.Roles[0].Label != "Can write" || rows[f.subject("ann")].Me {
			t.Errorf("bob lists the members %+v", rows)
		}
		if a := change(f.b, "ann", "bob"); a.status != http.StatusOK {
			t.Fatalf("the removal answered %d %s", a.status, a.text)
		}
		removed := time.Now()
		for _, base := range []string{f.a, f.b} {
			f.eventually("the refusal of bob", func() bool { return create(base, "bob") == http.StatusForbidden })
		}
		if d := time.Since(removed); d > 7*time.Second {
			t.Errorf("a replica admitted bob for %s after the removal, want at most the 5 s of the cache", d)
		}
		f.eventually("the delete of the grant", func() bool { return len(grants("bob")) == 0 })
		if a := accept(f.a, "bob", made.Secret); a.status != http.StatusNotFound {
			t.Errorf("the old secret of a removed person answered %d %s", a.status, a.text)
		}
		var secrets int
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM audit_event WHERE audit_event::text LIKE '%stgi%') + (SELECT count(*) FROM idempotency_keys WHERE idempotency_keys::text LIKE '%stgi%') + (SELECT count(*) FROM stego_invitations WHERE stego_invitations::text LIKE '%stgi%')").Scan(&secrets))
		if secrets != 0 {
			t.Errorf("%d rows hold a secret", secrets)
		}
	})
	if !joined {
		return
	}

	t.Run("ST-SUP-RC27-OC35-T04 An administrator gives a person their account back, and they work with the new sign-in on each replica while the old one ends", func(t *testing.T) {
		made, a := invite(f.a, "ann", "editor")
		if a.status != http.StatusCreated {
			t.Fatalf("the invitation answered %d %s", a.status, a.text)
		}
		if a := accept(f.b, "gus", made.Secret); a.status != http.StatusOK {
			t.Fatalf("gus accepts: %d %s", a.status, a.text)
		}
		// The account of gus, read now: after the recovery that sign-in opens it no more.
		gus := f.subject("gus")
		recover := func(base, by, account string) answer {
			t.Helper()
			return in(base, by, http.MethodPost, "/stego/members/recovery", fmt.Sprintf(`{"account":%q}`, account))
		}
		use := func(base, sub, secret string) answer {
			t.Helper()
			return f.send(base, sub, http.MethodPost, "/stego/my-account/recover", fmt.Sprintf(`{"secret":%q}`, secret))
		}
		if a := recover(f.a, "gus", f.subject("ann")); a.status != http.StatusNotFound {
			t.Errorf("an editor makes a recovery: %d %s", a.status, a.text)
		}
		f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "operator", gus)
		f.eventually("the refusal of a recovery for an operator", func() bool { return recover(f.a, "ann", gus).body.Code == "account.not_recoverable" })
		f.write(v1.RelationshipUpdate_OPERATION_DELETE, "operator", gus)
		var made2 struct {
			Secret  string
			ReadyAt time.Time `json:"ready_at"`
		}
		// waited ends at the time from which the recovery is good. The service declares a wait of 5 s.
		waited := func() {
			t.Helper()
			wait := time.Until(made2.ReadyAt)
			if wait < 2*time.Second || wait > 6*time.Second {
				t.Errorf("the recovery is good in %s, want the declared 5 s", wait)
			}
			time.Sleep(wait + 200*time.Millisecond)
		}
		f.eventually("the recovery", func() bool {
			a := recover(f.a, "ann", gus)
			must(t, json.Unmarshal([]byte(a.text), &made2))
			return a.status == http.StatusCreated && strings.HasPrefix(made2.Secret, "stgr_")
		})
		// gus sees the recovery in their account, and refuses it. The administrator makes another one.
		mine := func() string { return f.send(f.b, "gus", http.MethodGet, "/stego/my-account", "").text }
		if got := mine(); !strings.Contains(got, `"open_recovery":{"tenant_id":"`+crew+`","ready_at":"`) {
			t.Errorf("gus reads %s, want the open recovery", got)
		}
		if a := f.send(f.b, "gus", http.MethodPost, "/stego/my-account/recovery/refuse", ""); a.status != http.StatusOK {
			t.Errorf("gus refuses the recovery: %d %s", a.status, a.text)
		}
		if got := mine(); strings.Contains(got, "recovery") {
			t.Errorf("gus reads %s after the refusal", got)
		}
		if a := use(f.b, "gus-new", made2.Secret); a.status != http.StatusNotFound {
			t.Errorf("the refused recovery answered %d %s", a.status, a.text)
		}
		a = recover(f.a, "ann", gus)
		must(t, json.Unmarshal([]byte(a.text), &made2))
		if got := create(f.b, "gus-new"); got != http.StatusForbidden {
			t.Errorf("the new sign-in gets %d before the recovery, want 403", got)
		}
		stale["gus-new"] = true
		if a := use(f.b, "gus-new", made2.Secret); a.status != http.StatusUnauthorized || a.body.Code != "auth.sign_in_not_recent" {
			t.Errorf("the recovery with an old sign-in answered %d %s", a.status, a.text)
		}
		delete(stale, "gus-new")
		if a := use(f.b, "gus-new", made2.Secret); a.status != http.StatusConflict || a.body.Code != "recovery.waits" {
			t.Errorf("the recovery before the end of its wait answered %d %s", a.status, a.text)
		}
		if got := create(f.b, "gus"); got != http.StatusCreated {
			t.Errorf("gus gets %d while the recovery waits, want 201", got)
		}
		waited()
		if a := use(f.b, "gus-new", made2.Secret); a.status != http.StatusOK || !strings.Contains(a.text, gus) {
			t.Fatalf("the recovery answered %d %s", a.status, a.text)
		}
		if a := use(f.a, "eve", made2.Secret); a.status != http.StatusNotFound || a.body.Code != "recovery.not_valid" {
			t.Errorf("the second use answered %d %s", a.status, a.text)
		}
		for _, base := range []string{f.a, f.b} {
			f.eventually("the work of the new sign-in", func() bool { return create(base, "gus-new") == http.StatusCreated })
			f.eventually("the end of the old one", func() bool { return create(base, "gus") == http.StatusForbidden })
		}
		// An administrator who uses the secret themselves is alone in the account: gus is out, learns why, and the company
		// that gus opens then is not theirs.
		a = recover(f.a, "ann", gus)
		must(t, json.Unmarshal([]byte(a.text), &made2))
		waited()
		if a := use(f.b, "ann-private", made2.Secret); a.status != http.StatusOK {
			t.Fatalf("the recovery by the administrator answered %d %s", a.status, a.text)
		}
		f.eventually("the end of the sign-in of gus", func() bool {
			return create(f.a, "gus-new") == http.StatusForbidden && create(f.b, "gus-new") == http.StatusForbidden
		})
		if got := f.send(f.a, "gus-new", http.MethodGet, "/stego/my-account", "").text; !strings.Contains(got, `"account":null`) || !strings.Contains(got, `"recovery":{"at":"`) {
			t.Errorf("gus reads %s, want no account and the recovery that ended the sign-in", got)
		}
		own := f.open(f.a, "gus-new", "Prefer: wait=20")
		if own.status != http.StatusCreated {
			t.Fatalf("gus opens a company: %d %s", own.status, own.text)
		}
		f.eventually("the recovery in the new account of gus", func() bool {
			got := f.send(f.a, "gus-new", http.MethodGet, "/stego/my-account", "").text
			return !strings.Contains(got, `"account":null`) && strings.Contains(got, `"recovery":{"at":"`)
		})
		for _, base := range []string{f.a, f.b} {
			if a := f.send(base, "ann-private", http.MethodGet, "/documents", "", tenantOf(own.body.TenantID)); a.status != http.StatusForbidden {
				t.Errorf("the sign-in of the administrator in the company of gus: %d %s", a.status, a.text)
			}
		}
		var secrets int
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM audit_event WHERE audit_event::text LIKE '%stgr%') + (SELECT count(*) FROM idempotency_keys WHERE idempotency_keys::text LIKE '%stgr%') + (SELECT count(*) FROM stego_recoveries WHERE stego_recoveries::text LIKE '%stgr%')").Scan(&secrets))
		if secrets != 0 {
			t.Errorf("%d rows hold a secret", secrets)
		}
	})

	t.Run("ST-SUP-RC27-OC24-T07 Nobody gives or takes more than they have, on any replica, and the grant of a removed person ends", func(t *testing.T) {
		join := func(by, sub string, roles ...string) {
			t.Helper()
			made, a := invite(f.a, by, roles...)
			if a.status != http.StatusCreated {
				t.Fatalf("%s invites %s with %v: %d %s", by, sub, roles, a.status, a.text)
			}
			if a := accept(f.b, sub, made.Secret); a.status != http.StatusOK {
				t.Fatalf("%s accepts: %d %s", sub, a.status, a.text)
			}
		}
		join("ann", "max", "manager")
		join("max", "eda", "editor")
		for _, base := range []string{f.a, f.b} {
			for what, got := range map[string]answer{
				"a manager invites a manager":           second(invite(base, "max", "manager")),
				"a manager raises an editor":            change(base, "max", "eda", "editor", "manager"),
				"a manager raises themself":             change(base, "max", "max", "admin", "manager"),
				"a manager takes the role of the admin": change(base, "max", "ann", "editor"),
				"a manager removes the admin":           change(base, "max", "ann"),
				"an editor invites":                     second(invite(base, "eda", "editor")),
				"an editor removes a manager":           change(base, "eda", "max"),
				"an editor lists the invitations":       in(base, "eda", http.MethodGet, "/stego/invitations", ""),
			} {
				if got.status != http.StatusNotFound || got.body.Code != "denied" {
					t.Errorf("%s: %d %s, want 404", what, got.status, got.text)
				}
			}
			if _, a := invite(base, "ann", "admin"); a.status != http.StatusBadRequest && a.status != http.StatusUnprocessableEntity {
				t.Errorf("an invitation with the admin role answered %d %s", a.status, a.text)
			}
			if a := change(base, "ann", "ann", "manager"); a.status != http.StatusConflict || a.body.Code != "member.last_admin" {
				t.Errorf("the last administrator gives the role up: %d %s", a.status, a.text)
			}
			if a := in(base, "ann", http.MethodPost, "/stego/members/leave", ""); a.status != http.StatusConflict || a.body.Code != "member.last_admin" {
				t.Errorf("the last administrator leaves: %d %s", a.status, a.text)
			}
		}
		// An old sign-in, or one whose time the token does not tell, reads and works but manages nobody.
		for _, who := range []map[string]bool{stale, silent} {
			who["max"] = true
			for what, got := range map[string]answer{"invites": second(invite(f.a, "max", "editor")), "changes roles": change(f.a, "max", "eda", "editor", "editor"), "removes": change(f.a, "max", "eda")} {
				challenge := got.header.Get("WWW-Authenticate")
				if what == "changes roles" && got.status == http.StatusBadRequest {
					continue // A role given twice is a bad request before the sign-in is read.
				}
				if got.status != http.StatusUnauthorized || got.body.Code != "auth.sign_in_not_recent" || !strings.Contains(challenge, "insufficient_user_authentication") || !strings.Contains(challenge, `max_age="900"`) {
					t.Errorf("max %s with no recent sign-in: %d %q %s", what, got.status, challenge, got.text)
				}
			}
			if a := in(f.a, "max", http.MethodGet, "/stego/members", ""); a.status != http.StatusOK {
				t.Errorf("max reads the members: %d %s", a.status, a.text)
			}
			delete(who, "max")
		}
		// The administrator raises max, who may then do what was refused; the one before may leave.
		if a := change(f.b, "ann", "max", "admin", "manager"); a.status != http.StatusOK {
			t.Fatalf("ann raises max: %d %s", a.status, a.text)
		}
		if a := change(f.a, "max", "eda", "manager"); a.status != http.StatusOK {
			t.Errorf("max, now an administrator, raises eda: %d %s", a.status, a.text)
		}
		if a := in(f.a, "ann", http.MethodPost, "/stego/members/leave", ""); a.status != http.StatusOK {
			t.Errorf("ann leaves: %d %s", a.status, a.text)
		}
		f.eventually("the grants of the last changes", func() bool {
			return len(grants("ann")) == 0 && slices.Equal(grants("max"), []string{"admin", "manager"}) && slices.Equal(grants("eda"), []string{"manager"})
		})
		f.eventually("the refusal of ann", func() bool { return create(f.b, "ann") == http.StatusForbidden })
		// The limit of the open invitations, and the withdrawal, which makes room.
		var made invitation
		for range 3 {
			var a answer
			if made, a = invite(f.a, "max", "editor"); a.status != http.StatusCreated {
				t.Fatalf("an invitation answered %d %s", a.status, a.text)
			}
		}
		if _, a := invite(f.b, "max", "editor"); a.status != http.StatusConflict || a.body.Code != "invitation.limit" {
			t.Errorf("the fourth open invitation answered %d %s", a.status, a.text)
		}
		if a := in(f.b, "max", http.MethodPost, "/stego/invitations/"+made.ID+"/withdraw", ""); a.status != http.StatusOK || !strings.Contains(a.text, "withdrawn") {
			t.Errorf("the withdrawal answered %d %s", a.status, a.text)
		}
		if a := accept(f.a, "fay", made.Secret); a.status != http.StatusNotFound {
			t.Errorf("the withdrawn secret answered %d %s", a.status, a.text)
		}
		if a := in(f.a, "max", http.MethodGet, "/stego/invitations", ""); len(a.body.Items) != 2 || strings.Contains(a.text, "stgi_") {
			t.Errorf("the open invitations are %s", a.text)
		}
		// A retired tenant leaves no role of any member in the provider.
		left := func() int { return len(grants("ann")) + len(grants("max")) + len(grants("eda")) }
		if left() < 2 {
			t.Fatalf("before the retire the members hold %d roles", left())
		}
		f.write(v1.RelationshipUpdate_OPERATION_TOUCH, "operator", f.subject("op"))
		f.eventually("the retire", func() bool {
			return f.send(f.a, "op", http.MethodPost, "/stego/tenants/"+crew+"/retire", "").status == http.StatusOK
		})
		f.eventually("the delete of each role", func() bool { return left() == 0 })
	})
}

func second(_ invitation, a answer) answer { return a }
