package command

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// link gives the account of sub a second sign-in with the subject other, as the linking of the accounts does.
func (f *rolesFixture) link(t *testing.T, sub, other string) {
	t.Helper()
	f.exec(fmt.Sprintf("INSERT INTO stego.stego_sign_ins (sign_in_id, account_id, issuer, subject) SELECT '%s', account_id, issuer, '%s' FROM stego.stego_sign_ins WHERE subject = '%s'", uuid.NewString(), other, sub))
}

// ask asks for a proof of corp.com as sub, and sets its record.
func (d *directoryFixture) ask(t *testing.T, sub, kind string) (item proofItem) {
	t.Helper()
	if err := json.Unmarshal([]byte(d.must(t, http.StatusCreated, `"kind":"`+kind+`"`, sub, "POST /stego/company-proof", "", `{"tenant_id":"team","domain":"corp.com"}`)), &item); err != nil {
		t.Fatal(err)
	}
	return item
}

func (item proofItem) check() string { return "POST /stego/company-proof/" + item.ProofID + "/check" }

const askTeam = `{"tenant_id":"team","domain":"corp.com"}`

func TestCompanySignIn(t *testing.T) {
	t.Run("ST-SUP-RP04-LC19-T01 A place that the company gave opens with its sign-in only, and the switch lets each one of the account in", func(t *testing.T) {
		d := connected(t)
		d.joined(t, "bob")
		d.join(t, "cid", `"editor"`)
		d.link(t, "bob", "bobs-private")
		d.link(t, "cid", "cids-private")
		d.must(t, http.StatusOK, "", "bob", "GET /stego/members", "", "")
		d.must(t, http.StatusForbidden, tenant.ErrCompanySignInCode, "bobs-private", "GET /stego/members", "", "")
		d.must(t, http.StatusOK, `{"tenant_id":"team","open":false}`, "bobs-private", "GET /stego/my-tenants", "", "")
		if got := d.must(t, http.StatusOK, "team", "bob", "GET /stego/my-tenants", "", ""); strings.Contains(got, "open") {
			t.Errorf("the tenants of bob are %s", got)
		}
		// An invited person is not of the company, until the directory knows them.
		d.must(t, http.StatusOK, "", "cids-private", "GET /stego/members", "", "")
		d.add(t, "cid")
		d.members.Forget(memberSubject("cid"))
		d.must(t, http.StatusForbidden, tenant.ErrCompanySignInCode, "cids-private", "GET /stego/members", "", "")
		// Nobody else learns that the tenant is there.
		if got := d.do(t, "dan", "GET /stego/members", "", ""); got.Code != http.StatusForbidden || strings.Contains(got.Body.String(), tenant.ErrCompanySignInCode) {
			t.Errorf("a stranger got %d %s", got.Code, got.Body)
		}
		d.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "POST /stego/company-sign-in", "k1", `{"any_sign_in":true}`)
		d.must(t, http.StatusOK, `"any_sign_in":true`, "ann", "POST /stego/company-sign-in", "k2", `{"any_sign_in":true}`)
		d.must(t, http.StatusOK, "", "bobs-private", "GET /stego/members", "", "")
		// The way back needs a sign-in of the company, so nobody locks themselves out.
		d.link(t, "ann", "gus")
		d.must(t, http.StatusConflict, ErrorCodeCompanySignIn, "gus", "POST /stego/company-sign-in", "k3", `{"any_sign_in":false}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/company-sign-in", "k4", `{"any_sign_in":false}`)
		d.must(t, http.StatusForbidden, tenant.ErrCompanySignInCode, "bobs-private", "GET /stego/members", "", "")
		// Whom the directory ended is out with each sign-in, whatever the switch is.
		d.must(t, http.StatusOK, "", "ann", "POST /stego/company-sign-in", "k5", `{"any_sign_in":true}`)
		d.off(t, strings.Trim(d.userID(t, "bob"), `"`))
		for _, sub := range []string{"bob", "bobs-private"} {
			if got := d.do(t, sub, "GET /stego/members", "", ""); got.Code != http.StatusForbidden {
				t.Errorf("%s got %d after the end", sub, got.Code)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC38-T01 An administrator whose company sign-in is broken comes in by another one for a day, by the DNS of the company", func(t *testing.T) {
		d := connected(t)
		d.proved(t, d.zone, "domain")
		d.joined(t, "bob")
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "r", personBody("bob", `"admin"`))
		d.link(t, "bob", "bobs-private")
		d.join(t, "cid", `"editor"`)
		// A member who is no administrator, a stranger and another domain get one answer.
		for sub, body := range map[string]string{"cid": askTeam, "dan": askTeam, "bobs-private": `{"tenant_id":"team","domain":"evil.com"}`, "bob": `{"tenant_id":"other","domain":"corp.com"}`} {
			d.must(t, http.StatusNotFound, ErrorCodeNotOpen, sub, "POST /stego/company-proof", "", body)
		}
		item := d.ask(t, "bobs-private", tenant.ProofOfSignIn)
		if item.Record == nil || item.Record.Name != "_"+recordLabel(memberService)+"-admin-challenge.corp.com" {
			t.Fatalf("the proof is %+v", item)
		}
		join := d.zone.records()
		d.must(t, http.StatusOK, `"state":"asked"`, "bobs-private", item.check(), "", "")
		d.must(t, http.StatusForbidden, "", "bobs-private", "GET /stego/members", "", "")
		d.zone.set(false, append(join, *item.Record)...)
		// Another member cannot use the proof.
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "ann", item.check(), "", "")
		d.must(t, http.StatusOK, `"state":"done"`, "bobs-private", item.check(), "", "")
		d.must(t, http.StatusOK, "", "bobs-private", "GET /stego/members", "", "")
		d.must(t, http.StatusOK, "", "bobs-private", "POST /stego/company-sign-in", "k", `{"any_sign_in":true}`)
		d.must(t, http.StatusOK, `"notices":[{"event":"sign_in_proved","account":"`+strings.TrimPrefix(memberSubject("bob"), "user:")+`","domain":"corp.com"`, "ann", "GET /stego/company-sign-in", "", "")
		// Who loses the role in that day has no second sign-in any more.
		d.must(t, http.StatusOK, "", "ann", "POST /stego/company-sign-in", "k1", `{"any_sign_in":false}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "r2", personBody("bob", `"editor"`))
		d.must(t, http.StatusForbidden, tenant.ErrCompanySignInCode, "bobs-private", "GET /stego/members", "", "")
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "r3", personBody("bob", `"admin"`))
		// The day ends, and a second look at the same record does not make it longer.
		d.must(t, http.StatusOK, "", "ann", "POST /stego/company-sign-in", "k2", `{"any_sign_in":false}`)
		d.exec("UPDATE stego.stego_company_proofs SET open_until = now() - interval '1 second'")
		d.must(t, http.StatusOK, "", "bobs-private", item.check(), "", "")
		d.must(t, http.StatusForbidden, tenant.ErrCompanySignInCode, "bobs-private", "GET /stego/members", "", "")
		if got := d.events(t); got != "sign_in_proved one_administrator_left" {
			t.Errorf("the events are %q, want each one time", got)
		}
	})
}

// events gives the events of the tenant that wait for the relay, in order.
func (d *directoryFixture) events(t *testing.T) string {
	t.Helper()
	var got string
	if err := d.admin.QueryRow(`SELECT coalesce(string_agg(p->>'action', ' ' ORDER BY sequence), '') FROM stego_outbox.messages, LATERAL (SELECT convert_from(payload, 'UTF8')::jsonb AS p) AS x
 WHERE destination = 'kafka' AND tenant_id = 'team' AND kind = 'todo.tenant.' || (p->>'action') AND p->>'entity' = 'Tenant' AND p->>'id' = 'team'`).Scan(&got); err != nil {
		t.Fatal(err)
	}
	return got
}

func TestAdminClaim(t *testing.T) {
	// lost is a tenant whose directory ended its last administrator: bob came before that, and eva after it.
	lost := func(t *testing.T, wait time.Duration) *directoryFixture {
		t.Helper()
		d := connected(t)
		d.wait(wait)
		d.proved(t, d.zone, "domain")
		d.joined(t, "bob")
		d.off(t, d.add(t, "ann"))
		d.joined(t, "eva")
		return d
	}
	t.Run("ST-SUP-RP04-LC21-T01 A member from before the loss becomes the administrator by the DNS of the company, and nobody else", func(t *testing.T) {
		d := lost(t, 0)
		d.must(t, http.StatusOK, `"no_administrator"`, "bob", "GET /stego/members/backups", "", "")
		d.link(t, "bob", "bobs-private")
		// Who came after the loss, who left, and another sign-in than that of the company.
		for _, sub := range []string{"eva", "ann", "dan", "bobs-private"} {
			d.must(t, http.StatusNotFound, ErrorCodeNotOpen, sub, "POST /stego/company-proof", "", askTeam)
		}
		item := d.ask(t, "bob", tenant.ProofOfAdmin)
		d.must(t, http.StatusOK, `"claims":[{"claim_id":"`+item.ProofID+`"`, "eva", "GET /stego/members/backups", "", "")
		// The record of the join, which everybody can read in DNS, is not enough.
		d.must(t, http.StatusOK, `"state":"asked"`, "bob", item.check(), "", "")
		d.zone.set(false, append(d.zone.records(), *item.Record)...)
		d.must(t, http.StatusOK, `"state":"done"`, "bob", item.check(), "", "")
		if !d.holds(t, memberSubject("bob"), "admin") || d.auditRows(team, ClaimAdminCommand) != 1 {
			t.Error("bob is not the administrator, or there is no audit row")
		}
		// Each member learns of it, also when no claim is open any more, and so does whoever takes the events.
		d.must(t, http.StatusOK, `"notices":[{"event":"admin_claimed","account":"`+strings.TrimPrefix(memberSubject("bob"), "user:")+`","domain":"corp.com"`, "eva", "GET /stego/members/backups", "", "")
		if got := d.events(t); got != "no_administrator_left admin_claim_asked admin_claimed" {
			t.Errorf("the events are %q", got)
		}
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", item.check(), "", "")
	})
	t.Run("ST-SUP-RP04-LC21-T01 A domain that was proved after the loss, or that DNS lost, gives nobody the role", func(t *testing.T) {
		d := lost(t, 0)
		d.exec("UPDATE stego.stego_domains SET proved_at = now()")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", "POST /stego/company-proof", "", askTeam)
		d.exec("UPDATE stego.stego_domains SET proved_at = now() - interval '1 day', missing = true")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", "POST /stego/company-proof", "", askTeam)
		d.exec("UPDATE stego.stego_domains SET missing = false, seen_at = now() - interval '2 days'")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", "POST /stego/company-proof", "", askTeam)
	})
	t.Run("ST-SUP-RP04-LC21-T01 Only the company whose directory the tenant connected gets the role, by its own domain", func(t *testing.T) {
		d := connected(t)
		of := d.address
		d.address = func(sub string, claims map[string]any) {
			of(sub, claims)
			switch sub {
			case "pam":
				claims["email"] = "pam@partner.com" // Of a partner whose people the tenant lets in by their domain.
			case "joy":
				delete(claims, "email") // Of the company, at a provider that proves no domain.
			}
		}
		d.proved(t, d.zone, "domain")
		var partner domainItem
		if err := json.Unmarshal([]byte(d.must(t, http.StatusCreated, "", "ann", "POST /stego/domains", "p", `{"domain":"partner.com","role":"editor","title":"P"}`)), &partner); err != nil {
			t.Fatal(err)
		}
		d.zone.set(false, append(d.zone.records(), *partner.Record)...)
		d.must(t, http.StatusOK, `"state":"proved"`, "ann", "POST /stego/domains/"+partner.DomainID+"/check", "pc", "")
		d.must(t, http.StatusOK, "", "pam", joinRoute, "", joinTeam)
		d.must(t, http.StatusOK, "", "cid", joinRoute, "", joinTeam) // By the domain of the company, and not in its directory.
		d.joined(t, "bob")
		d.joined(t, "joy")
		d.off(t, d.add(t, "ann"))
		askPartner := `{"tenant_id":"team","domain":"partner.com"}`
		for _, c := range [][2]string{{"pam", askPartner}, {"pam", askTeam}, {"bob", askPartner}, {"cid", askTeam}, {"joy", askTeam}, {"joy", askPartner}} {
			d.must(t, http.StatusNotFound, ErrorCodeNotOpen, c[0], "POST /stego/company-proof", "", c[1])
		}
		d.ask(t, "bob", tenant.ProofOfAdmin)
		// With one proved domain, it is the domain of the company also when the sign-in proves none.
		d.exec("DELETE FROM stego.stego_domains WHERE domain = 'partner.com'")
		d.ask(t, "joy", tenant.ProofOfAdmin)
	})
	t.Run("ST-SUP-RP04-LC21-T02 A claim is of one loss: at the next one it is gone, and a new one waits", func(t *testing.T) {
		d := connected(t)
		d.wait(48 * time.Hour)
		d.proved(t, d.zone, "domain")
		d.joined(t, "bob")
		ann := d.add(t, "ann")
		d.off(t, ann)
		item := d.ask(t, "bob", tenant.ProofOfAdmin)
		d.zone.set(false, append(d.zone.records(), *item.Record)...)
		d.must(t, http.StatusOK, `"state":"waiting"`, "bob", item.check(), "", "")
		d.must(t, http.StatusOK, `"warnings":["no_administrator","no_backup","admin_claim"]`, "bob", "GET /stego/members/backups", "", "")
		d.exec("INSERT INTO stego.stego_member_roles (tenant_id, person, role) VALUES ('team', '" + memberSubject("bob") + "', 'admin')")
		if err := d.routes.CheckDirectories(t.Context()); err != nil {
			t.Fatal(err)
		}
		d.exec("DELETE FROM stego.stego_member_roles WHERE person = '" + memberSubject("bob") + "' AND role = 'admin'")
		if err := d.routes.CheckDirectories(t.Context()); err != nil {
			t.Fatal(err)
		}
		d.exec("UPDATE stego.stego_company_proofs SET seen_at = now() - interval '90 days'")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", item.check(), "", "")
		if got := d.must(t, http.StatusOK, "", "bob", "GET /stego/members/backups", "", ""); strings.Contains(got, "claim_id") {
			t.Errorf("the old claim is still open: %s", got)
		}
		item = d.ask(t, "bob", tenant.ProofOfAdmin)
		d.zone.set(false, append(d.zone.records(), *item.Record)...)
		d.must(t, http.StatusOK, `"state":"waiting"`, "bob", item.check(), "", "")
	})
	t.Run("ST-SUP-RP04-LC21-T02 With a wait the claim is due later, and a member from before the loss can refuse it for good", func(t *testing.T) {
		d := lost(t, 48*time.Hour)
		item := d.ask(t, "bob", tenant.ProofOfAdmin)
		d.zone.set(false, append(d.zone.records(), *item.Record)...)
		d.must(t, http.StatusOK, `"state":"waiting"`, "bob", item.check(), "", "")
		if d.holds(t, memberSubject("bob"), "admin") {
			t.Fatal("the claim did not wait")
		}
		refuse := "POST /stego/members/claims/" + item.ProofID + "/refuse"
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "eva", refuse, "r1", "")
		d.exec("UPDATE stego.stego_company_proofs SET seen_at = now() - interval '49 hours', asked_at = now() - interval '50 hours'")
		other := lost(t, 48*time.Hour)
		d.must(t, http.StatusOK, `"state":"done"`, "bob", item.check(), "", "")
		item = other.ask(t, "bob", tenant.ProofOfAdmin)
		other.must(t, http.StatusOK, "", "bob", "POST /stego/members/claims/"+item.ProofID+"/refuse", "r2", "")
		other.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", "POST /stego/company-proof", "", askTeam)
	})
}
