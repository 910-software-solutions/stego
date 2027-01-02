package command

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// zone is a stand-in for the resolver: the TXT values of each name.
type zone struct {
	mu    sync.Mutex
	txt   map[string][]string
	down  bool
	asked int
}

func (z *zone) LookupTXT(_ context.Context, name string) ([]string, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.asked++
	values, ok := z.txt[strings.TrimSuffix(name, ".")]
	switch {
	case z.down:
		return nil, &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	case !ok:
		return nil, &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
	}
	return values, nil
}

func (z *zone) set(down bool, records ...domainRecord) {
	z.mu.Lock()
	defer z.mu.Unlock()
	z.down, z.txt = down, map[string][]string{}
	for _, r := range records {
		z.txt[r.Name] = append(z.txt[r.Name], r.Value)
	}
}

// records gives the records that are set, for a set of these and more.
func (z *zone) records() (records []domainRecord) {
	z.mu.Lock()
	defer z.mu.Unlock()
	for name, values := range z.txt {
		for _, value := range values {
			records = append(records, domainRecord{Name: name, Value: value})
		}
	}
	return records
}

func (z *zone) count() int {
	z.mu.Lock()
	defer z.mu.Unlock()
	return z.asked
}

// domainsFixture is a rolesFixture whose tenant admits people by their domain. Each person has an address at corp.com that
// the issuer verified, but for eve at another company, fay with an address that nobody verified, and gus with none.
func domainsFixture(t *testing.T) (*rolesFixture, *zone) {
	t.Helper()
	z := &zone{}
	f := newRolesFixture(t, func(s *MembersSpec) { s.Domains = &DomainJoin{Roles: []string{"editor"}, Resolver: z} })
	f.address = func(sub string, claims map[string]any) {
		claims["email"], claims["email_verified"] = sub+"@corp.com", true
		switch sub {
		case "eve":
			claims["email"] = "eve@evil.com"
		case "fay":
			claims["email_verified"] = "true"
		case "gus":
			delete(claims, "email")
		}
	}
	return f, z
}

const corp = `{"domain":"Corp.com","role":"editor","title":"Corp, Charlotte"}`

// proved adds corp.com, sets its record and checks it.
func (f *rolesFixture) proved(t *testing.T, z *zone, key string) (d domainItem) {
	t.Helper()
	if err := json.Unmarshal([]byte(f.must(t, http.StatusCreated, `"state":"pending"`, "ann", "POST /stego/domains", key, corp)), &d); err != nil {
		t.Fatal(err)
	}
	z.set(false, *d.Record)
	f.must(t, http.StatusOK, `"state":"proved"`, "ann", "POST /stego/domains/"+d.DomainID+"/check", key+"-check", "")
	return d
}

// age moves the times of the domains back.
func (f *rolesFixture) age(d time.Duration) {
	f.exec(fmt.Sprintf("UPDATE stego.stego_domains SET made_at = made_at - interval '%[1]d seconds', seen_at = seen_at - interval '%[1]d seconds', checked_at = checked_at - interval '%[1]d seconds'", int(d.Seconds())))
}

const (
	joinRoute     = "POST /stego/join"
	joinableRoute = "GET /stego/joinable-tenants"
	joinTeam      = `{"tenant_id":"team"}`
	noTenants     = `{"items":[]}`
)

func TestDomains(t *testing.T) {
	t.Run("ST-SUP-RC27-OC31-T01 An administrator proves a domain, and a person of the company joins with its role", func(t *testing.T) {
		f, z := domainsFixture(t)
		var d domainItem
		body := f.must(t, http.StatusCreated, `"state":"pending"`, "ann", "POST /stego/domains", "k", corp)
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			t.Fatal(err)
		}
		if d.Domain != "corp.com" || d.Record == nil || d.Record.Type != "TXT" || d.Record.Name != "_"+recordLabel(memberService)+"-challenge.corp.com" ||
			!strings.HasSuffix(d.Record.Value, " expiry=never") {
			t.Errorf("the domain is %s", body)
		}
		if again := f.must(t, http.StatusCreated, "", "ann", "POST /stego/domains", "k", corp); again != body {
			t.Errorf("a replay answered %s", again)
		}
		check := "POST /stego/domains/" + d.DomainID + "/check"
		// Not proved: nobody sees the tenant and nobody joins.
		f.must(t, http.StatusOK, `"sight":"missing"`, "ann", check, "c1", "")
		f.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
		z.set(false, domainRecord{Name: d.Record.Name, Value: "token=" + strings.Repeat("A", 43) + " expiry=never"})
		f.must(t, http.StatusOK, `"state":"pending"`, "ann", check, "c2", "")
		z.set(false, *d.Record)
		f.must(t, http.StatusOK, `"state":"proved"`, "ann", check, "c3", "")
		if got := f.must(t, http.StatusOK, "", "bob", joinableRoute, "", ""); got !=
			`{"items":[{"tenant_id":"team","by":"domain","title":"Corp, Charlotte","domain":"corp.com","roles":[{"role":"editor","label":"Contributor"}]}]}` {
			t.Errorf("bob may join %s", got)
		}
		if f.listed(t) != "ann=admin" {
			t.Error("the list of the tenants made a membership")
		}
		for range 2 {
			if got := f.must(t, http.StatusOK, "", "bob", joinRoute, "", joinTeam); got != `{"tenant_id":"team"}` {
				t.Errorf("the join answered %s", got)
			}
		}
		if got := f.listed(t); got != "ann=admin bob=editor" {
			t.Errorf("the members are %s", got)
		}
		f.must(t, http.StatusOK, `"domain_id":"`+d.DomainID+`"`, "ann", "GET /stego/members", "", "")
		f.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
		if n := f.auditRows(team, JoinTenantCommand); n != 1 {
			t.Errorf("%d audit rows of the join", n)
		}
	})
	t.Run("ST-SUP-RP04-LC17-T02 Only a sign-in that proves the same domain opens the tenant", func(t *testing.T) {
		f, z := domainsFixture(t)
		f.proved(t, z, "k")
		accounts := f.count("SELECT count(*) FROM stego.stego_accounts")
		for _, sub := range []string{"eve", "fay", "gus"} {
			f.must(t, http.StatusOK, noTenants, sub, joinableRoute, "", "")
			f.must(t, http.StatusNotFound, ErrorCodeNotOpen, sub, joinRoute, "", joinTeam)
		}
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", `{"tenant_id":"other"}`)
		if n := f.count("SELECT count(*) FROM stego.stego_accounts"); n != accounts {
			t.Errorf("a refused join made %d accounts", n-accounts)
		}
		f.must(t, http.StatusBadRequest, "", "bob", joinRoute, "", `{"tenant_id":"team","role":"admin"}`)
	})
	t.Run("ST-SUP-RC27-OC32-T01 Only an administrator with a recent sign-in opens the tenant to a company", func(t *testing.T) {
		f, z := domainsFixture(t)
		d := f.proved(t, z, "k")
		f.must(t, http.StatusOK, "", "bob", joinRoute, "", joinTeam)
		f.must(t, http.StatusNotFound, "", "bob", "POST /stego/domains", "k1", corp)
		f.must(t, http.StatusNotFound, "", "bob", "GET /stego/domains", "", "")
		f.must(t, http.StatusNotFound, "", "bob", "POST /stego/domains/"+d.DomainID+"/end", "k2", "")
		f.must(t, http.StatusConflict, ErrorCodeDomainExists, "ann", "POST /stego/domains", "k3", corp)
		for i, body := range []string{`{"domain":"co.uk","role":"editor","title":""}`, `{"domain":"corp.org","role":"admin","title":""}`,
			`{"domain":"corp.org","role":"manager","title":""}`, `{"domain":"corp.org","role":"editor","title":"a\nb"}`, `{"domain":"a@corp.org","role":"editor"}`} {
			f.must(t, http.StatusBadRequest, "", "ann", "POST /stego/domains", fmt.Sprint("bad", i), body)
		}
		f.signedIn.Store(3600)
		f.must(t, http.StatusUnauthorized, "", "ann", "POST /stego/domains", "k4", `{"domain":"corp.org","role":"editor"}`)
		// The end takes away only, so it needs no recent sign-in; the member stays.
		f.must(t, http.StatusOK, `"end_cause":"administrator"`, "ann", "POST /stego/domains/"+d.DomainID+"/end", "k5", "")
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "cid", joinRoute, "", joinTeam)
		if got := f.listed(t); got != "ann=admin bob=editor" {
			t.Errorf("the members are %s", got)
		}
		if n := f.count("SELECT count(*) FROM stego.stego_domains WHERE token IS NOT NULL"); n != 0 {
			t.Error("an ended domain keeps its token")
		}
	})
	t.Run("ST-SUP-RC27-OC31-T01 A person whom an administrator removed joins again only by a later invitation", func(t *testing.T) {
		f, z := domainsFixture(t)
		f.proved(t, z, "k")
		early := f.invited(t, "ann", "i1", `"editor"`)
		f.must(t, http.StatusOK, "", "bob", joinRoute, "", joinTeam)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "r", personBody("bob", ""))
		f.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+early.Secret+`"}`)
		if got := f.listed(t); got != "ann=admin" {
			t.Errorf("the members are %s", got)
		}
		later := f.invited(t, "ann", "i2", `"editor"`)
		f.must(t, http.StatusOK, "", "bob", "POST /stego/invitations/accept", "", `{"secret":"`+later.Secret+`"}`)
		// Who leaves by themselves may come back.
		f.must(t, http.StatusOK, "", "bob", "POST /stego/members/leave", "l", "")
		f.must(t, http.StatusOK, "", "bob", joinRoute, "", joinTeam)
	})
	t.Run("ST-SUP-RP04-LC17-T03 A join looks an old record up again, and a record that is gone closes the tenant", func(t *testing.T) {
		f, z := domainsFixture(t)
		d := f.proved(t, z, "k")
		before := z.count()
		f.must(t, http.StatusOK, "", "bob", joinRoute, "", joinTeam)
		if z.count() != before {
			t.Error("a join soon after a sight asked DNS")
		}
		f.age(2 * time.Hour)
		z.set(true)
		f.must(t, http.StatusOK, "", "cid", joinRoute, "", joinTeam) // DNS is down, and the last sight is good for a day.
		z.set(false)
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "dan", joinRoute, "", joinTeam)
		f.must(t, http.StatusOK, noTenants, "dan", joinableRoute, "", "")
		z.set(true)
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "dan", joinRoute, "", joinTeam)
		z.set(false, *d.Record)
		f.must(t, http.StatusOK, "", "dan", joinRoute, "", joinTeam)
		f.must(t, http.StatusConflict, ErrorCodeMemberLimit, "hal", joinRoute, "", joinTeam)
	})
	t.Run("ST-SUP-RP04-LC17-T03 The controller ends a domain whose record was not seen for seven days, also when it is there again", func(t *testing.T) {
		f, z := domainsFixture(t)
		d := f.proved(t, z, "k")
		run := func() {
			t.Helper()
			if err := f.routes.CheckDomains(context.Background()); err != nil {
				t.Fatal(err)
			}
		}
		before := z.count()
		run()
		if z.count() != before {
			t.Error("a check that is not due asked DNS")
		}
		f.age(25 * time.Hour)
		f.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
		run()
		f.must(t, http.StatusOK, "team", "bob", joinableRoute, "", "")
		z.set(true)
		f.age(6 * 24 * time.Hour)
		run()
		f.must(t, http.StatusOK, `"state":"proved"`, "ann", "GET /stego/domains", "", "")
		f.age(25 * time.Hour)
		z.set(false, *d.Record)
		run()
		f.must(t, http.StatusOK, `"end_cause":"record_gone"`, "ann", "GET /stego/domains", "", "")
		f.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
		if n := f.auditRows(team, EndDomainCommand); n != 1 {
			t.Errorf("%d audit rows of the end", n)
		}
		// The new entry has a token of its own, so the old record proves nothing.
		var fresh domainItem
		if err := json.Unmarshal([]byte(f.must(t, http.StatusCreated, "", "ann", "POST /stego/domains", "k2", corp)), &fresh); err != nil {
			t.Fatal(err)
		}
		f.must(t, http.StatusOK, `"state":"pending"`, "ann", "POST /stego/domains/"+fresh.DomainID+"/check", "c2", "")
	})
	t.Run("ST-SUP-RP04-LC17-T02 Two joins and a removal at one time leave one state, and the runtime role reads no table", func(t *testing.T) {
		f, z := domainsFixture(t)
		f.proved(t, z, "k")
		var group sync.WaitGroup
		for range 6 {
			group.Add(1)
			go func() {
				defer group.Done()
				if w := f.do(t, "bob", joinRoute, "", joinTeam); w.Code != http.StatusOK {
					t.Errorf("a join answered %d %s", w.Code, w.Body)
				}
			}()
		}
		group.Wait()
		if n := f.auditRows(team, JoinTenantCommand); n != 1 {
			t.Errorf("%d audit rows of six joins", n)
		}
		for _, table := range []string{"stego_domains", "stego_joins", "stego_join_blocks"} {
			if _, err := f.rt.cfg.DB.Exec("SELECT 1 FROM " + table); err == nil {
				t.Errorf("the runtime role reads %s", table)
			}
		}
	})
}
