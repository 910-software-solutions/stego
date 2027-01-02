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
	// The company of each person whose address the issuer verified.
	addresses := map[string]string{"jan": "corp.com", "ivy": "other.com"}
	f.claims = func(sub string, claims map[string]any) {
		switch {
		case stale[sub]:
			claims["auth_time"] = time.Now().Add(-time.Hour).Unix()
		case silent[sub]:
			delete(claims, "auth_time")
		}
		if company, ok := addresses[sub]; ok {
			claims["email"], claims["email_verified"] = sub+"@"+company, true
		}
	}
	f.settle(v1.RelationshipUpdate_OPERATION_TOUCH, "opener", "*")
	if a := f.open(f.b, "zoe"); a.status != http.StatusCreated {
		t.Fatalf("the opening of zoe answered %d %s", a.status, a.text)
	}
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
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM stego.audit_event WHERE audit_event::text LIKE '%stgi%') + (SELECT count(*) FROM stego.idempotency_keys WHERE idempotency_keys::text LIKE '%stgi%') + (SELECT count(*) FROM stego.stego_invitations WHERE stego_invitations::text LIKE '%stgi%')").Scan(&secrets))
		if secrets != 0 {
			t.Errorf("%d rows hold a secret", secrets)
		}
	})
	if !joined {
		return
	}

	t.Run("ST-SUP-RC27-OC31-T02 A person of a company joins by its proved domain, works, and does not come back after a removal, with the relay and a real SpiceDB", func(t *testing.T) {
		domains(t, f, crew, in, create, func(sub string) answer { return change(f.a, "ann", sub) })
	})
	t.Run("ST-SUP-RC27-OC36-T05 The directory of a company brings a person in with the role of their group, and takes them out at once, with the relay and a real SpiceDB", func(t *testing.T) {
		directories(t, f, crew, in, create, grants)
	})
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
		must(t, f.admin.QueryRow("SELECT (SELECT count(*) FROM stego.audit_event WHERE audit_event::text LIKE '%stgr%') + (SELECT count(*) FROM stego.idempotency_keys WHERE idempotency_keys::text LIKE '%stgr%') + (SELECT count(*) FROM stego.stego_recoveries WHERE stego_recoveries::text LIKE '%stgr%')").Scan(&secrets))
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
		f.settle(v1.RelationshipUpdate_OPERATION_TOUCH, "operator", f.subject("op"))
		f.eventually("the retire", func() bool {
			return f.send(f.a, "op", http.MethodPost, "/stego/tenants/"+crew+"/retire", "").status == http.StatusOK
		})
		f.eventually("the delete of each role", func() bool { return left() == 0 })
	})
}

// domains is the check of the join by a domain. DNS of the service is that of the host, so the test writes the sight of
// the record itself; the lookup has tests of its own.
func domains(t *testing.T, f *fixture, crew string, in func(base, sub, method, path, body string) answer, create func(base, sub string) int, remove func(sub string) answer) {
	a := in(f.a, "ann", http.MethodPost, "/stego/domains", `{"domain":"corp.com","role":"editor","title":"Corp"}`)
	if a.status != http.StatusCreated || !strings.Contains(a.text, "-challenge.corp.com") {
		t.Fatalf("the domain answered %d %s", a.status, a.text)
	}
	if a := f.send(f.b, "jan", http.MethodPost, "/stego/join", fmt.Sprintf(`{"tenant_id":%q}`, crew)); a.status != http.StatusNotFound || a.body.Code != "join.not_open" {
		t.Fatalf("a join before the proof answered %d %s", a.status, a.text)
	}
	if _, err := f.admin.Exec("UPDATE stego.stego_domains SET proved_at = now(), seen_at = now(), checked_at = now()"); err != nil {
		t.Fatal(err)
	}
	for sub, want := range map[string]int{"jan": 1, "ivy": 0, "dee": 0} {
		if a := f.send(f.a, sub, http.MethodGet, "/stego/joinable-tenants", ""); a.status != http.StatusOK || len(a.body.Items) != want {
			t.Errorf("%s may join %d %s, want %d tenants", sub, a.status, a.text, want)
		}
	}
	join := func(sub string) answer {
		return f.send(f.b, sub, http.MethodPost, "/stego/join", fmt.Sprintf(`{"tenant_id":%q}`, crew), "Prefer: wait=20")
	}
	if a := join("ivy"); a.status != http.StatusNotFound {
		t.Errorf("a person of another company joined: %d %s", a.status, a.text)
	}
	if a := join("jan"); a.status != http.StatusOK || a.body.TenantID != crew {
		t.Fatalf("the join answered %d %s", a.status, a.text)
	}
	for _, base := range []string{f.a, f.b} {
		if status := create(base, "jan"); status != http.StatusCreated {
			t.Errorf("the create of jan answered %d", status)
		}
	}
	if a := in(f.a, "jan", http.MethodGet, "/stego/domains", ""); a.status != http.StatusNotFound {
		t.Errorf("an editor read the domains: %d %s", a.status, a.text)
	}
	if a := remove("jan"); a.status != http.StatusOK {
		t.Fatalf("the removal answered %d %s", a.status, a.text)
	}
	if a := join("jan"); a.status != http.StatusNotFound {
		t.Errorf("a removed person joined again: %d %s", a.status, a.text)
	}
}

// directories is the check of a directory: it sends its people and groups as Microsoft Entra does, to an address that takes
// its secret and nothing else.
func directories(t *testing.T, f *fixture, crew string, in func(base, sub, method, path, body string) answer, create func(base, sub string) int, grants func(sub string) []string) {
	var connected struct {
		Address string `json:"address"`
		Issuer  string `json:"issuer"`
	}
	a := in(f.a, "ann", http.MethodPost, "/stego/directory", `{"default_role":"editor"}`)
	if a.status != http.StatusCreated || json.Unmarshal([]byte(a.text), &connected) != nil || connected.Address != basePath+"/stego/scim/v2" || connected.Issuer != f.issuer {
		t.Fatalf("the connection answered %d %s", a.status, a.text)
	}
	var secret struct {
		Secret string `json:"secret"`
	}
	if a := in(f.b, "ann", http.MethodPost, "/stego/directory/secrets", ""); a.status != http.StatusCreated || json.Unmarshal([]byte(a.text), &secret) != nil || !strings.HasPrefix(secret.Secret, "stgd_") {
		t.Fatalf("the secret answered %d %s", a.status, a.text)
	}
	push := func(base, method, path, body string) answer {
		return f.send(base, "nobody", method, "/stego/scim/v2"+path, body, "Authorization: Bearer "+secret.Secret, "Content-Type: application/scim+json")
	}
	// The secret opens the address of the directories and no route of the people, and a token of a person does not open it.
	if a := push(f.a, http.MethodGet, "/Users", ""); a.status != http.StatusOK || !strings.HasPrefix(a.header.Get("Content-Type"), "application/scim+json") {
		t.Fatalf("the directory reads its people: %d %s", a.status, a.text)
	}
	for _, path := range []string{"/stego/my-tenants", "/stego/directory", "/documents", "/stego/members"} {
		if a := f.send(f.a, "nobody", http.MethodGet, path, "", "Authorization: Bearer "+secret.Secret, tenantOf(crew)); a.status != http.StatusUnauthorized {
			t.Errorf("the secret of the directory at %s answered %d %s", path, a.status, a.text)
		}
	}
	for what, authorization := range map[string]string{"a token of the administrator": "", "no secret": "Authorization: ", "a wrong secret": "Authorization: Bearer " + secret.Secret + "A"} {
		headers := []string{tenantOf(crew)}
		if authorization != "" {
			headers = append(headers, authorization)
		}
		if a := f.send(f.a, "ann", http.MethodGet, "/stego/scim/v2/Users", "", headers...); a.status != http.StatusUnauthorized {
			t.Errorf("%s reads the people of the directory: %d %s", what, a.status, a.text)
		}
	}
	user := func(base, sub string) string {
		t.Helper()
		a := push(base, http.MethodPost, "/Users", fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":%q,"userName":"%s@corp.example","active":true,"displayName":"%s"}`, sub, sub, sub))
		if a.status != http.StatusCreated || a.body.ID == "" {
			t.Fatalf("the directory adds %s: %d %s", sub, a.status, a.text)
		}
		return a.body.ID
	}
	kim, lee := user(f.a, "kim"), user(f.b, "lee")
	a = push(f.a, http.MethodPost, "/Groups", fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Leads","members":[{"value":%q}]}`, kim))
	if a.status != http.StatusCreated {
		t.Fatalf("the directory adds a group: %d %s", a.status, a.text)
	}
	if a := in(f.a, "ann", http.MethodPost, "/stego/directory/groups/roles", fmt.Sprintf(`{"group_id":%q,"roles":["manager"]}`, a.body.ID)); a.status != http.StatusOK {
		t.Fatalf("ann gives the group a role: %d %s", a.status, a.text)
	}
	// A record makes no member: the person comes in with their own sign-in, and nobody else can with it.
	if n := f.listed("kim"); n != 0 {
		t.Fatalf("the record of the directory made kim a member of %d tenants", n)
	}
	join := func(base, sub string) answer {
		return f.send(base, sub, http.MethodPost, "/stego/join", fmt.Sprintf(`{"tenant_id":%q}`, crew), "Prefer: wait=20")
	}
	if a := join(f.a, "mia"); a.status != http.StatusNotFound || a.body.Code != "join.not_open" {
		t.Errorf("a person whom the directory does not know joined: %d %s", a.status, a.text)
	}
	if a := f.send(f.b, "kim", http.MethodGet, "/stego/joinable-tenants", ""); len(a.body.Items) != 1 || !strings.Contains(a.text, `"by":"directory"`) {
		t.Errorf("kim may join %s", a.text)
	}
	for _, sub := range []string{"kim", "lee"} {
		if a := join(f.b, sub); a.status != http.StatusOK || a.body.TenantID != crew {
			t.Fatalf("%s joins: %d %s", sub, a.status, a.text)
		}
	}
	f.eventually("the grants of the directory", func() bool {
		return slices.Equal(grants("kim"), []string{"editor", "manager"}) && slices.Equal(grants("lee"), []string{"editor"})
	})
	if a := in(f.a, "kim", http.MethodGet, "/stego/invitations", ""); a.status != http.StatusOK {
		t.Errorf("kim, a manager by their group, reads the invitations: %d %s", a.status, a.text)
	}
	if status := create(f.a, "lee"); status != http.StatusCreated {
		t.Errorf("the create of lee answered %d", status)
	}
	// The directory takes them out: one is disabled, as Microsoft Entra writes it, and one deleted.
	if a := push(f.a, http.MethodPatch, "/Users/"+kim, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[{"op":"Replace","path":"active","value":"False"}]}`); a.status != http.StatusOK && a.status != http.StatusNoContent {
		t.Fatalf("the directory disables kim: %d %s", a.status, a.text)
	}
	if a := push(f.b, http.MethodDelete, "/Users/"+lee, ""); a.status != http.StatusNoContent {
		t.Fatalf("the directory deletes lee: %d %s", a.status, a.text)
	}
	if status := create(f.a, "kim"); status != http.StatusForbidden {
		t.Errorf("right after the disable the create of kim answered %d", status)
	}
	f.eventually("the refusal of both on each replica", func() bool {
		return create(f.a, "lee") == http.StatusForbidden && create(f.b, "kim") == http.StatusForbidden && len(grants("kim"))+len(grants("lee")) == 0
	})
	for _, sub := range []string{"kim", "lee"} {
		if a := join(f.a, sub); a.status != http.StatusNotFound {
			t.Errorf("%s, whom the directory took out, joined again: %d %s", sub, a.status, a.text)
		}
	}
	if a := in(f.a, "ann", http.MethodPost, "/stego/directory/end", `{"members":"remove"}`); a.status != http.StatusOK {
		t.Fatalf("the end of the directory answered %d %s", a.status, a.text)
	}
	if a := push(f.b, http.MethodGet, "/Users", ""); a.status != http.StatusUnauthorized {
		t.Errorf("the secret of an ended directory answered %d %s", a.status, a.text)
	}
}

func second(_ invitation, a answer) answer { return a }
