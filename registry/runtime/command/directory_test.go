package command

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/scim"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const scimPath = "/stego/scim/v2"

// directoryFixture is a tenant whose administrator ann connected the directory of their company, with its secret.
type directoryFixture struct {
	*rolesFixture
	zone   *zone
	domain *DomainJoin
	secret string
	client string
}

// unconnected is the fixture before the connection. The company of a sign-in is corp, but for eve, who is of evil at the
// same provider, and gus, who is of none.
func unconnected(t *testing.T) *directoryFixture {
	t.Helper()
	z := &zone{}
	var domains *DomainJoin
	f := newRolesFixture(t, func(s *MembersSpec) {
		domains = &DomainJoin{Roles: []string{"editor"}, Resolver: z}
		s.Domains = domains
		s.Directory = &DirectoryJoin{Roles: []string{"editor", "manager"}, Path: scimPath, Address: "https://todo.example" + scimPath}
		s.MaxMembers, s.Events = 20, "todo.tenant"
	})
	f.address = func(sub string, claims map[string]any) {
		claims["tid"], claims["email"], claims["email_verified"] = "corp", sub+"@corp.com", true
		switch sub {
		case "eve":
			claims["tid"] = "evil"
		case "gus":
			delete(claims, "tid")
		}
	}
	return &directoryFixture{rolesFixture: f, zone: z, domain: domains}
}

func connected(t *testing.T) *directoryFixture {
	t.Helper()
	d := unconnected(t)
	d.must(t, http.StatusCreated, `"waiting":0`, "ann", "POST /stego/directory", "connect", `{"default_role":"editor"}`)
	d.newSecret(t, "secret")
	return d
}

func (d *directoryFixture) newSecret(t *testing.T, key string) (id string) {
	t.Helper()
	var made struct {
		SecretID string `json:"secret_id"`
		ClientID string `json:"client_id"`
		Secret   string `json:"secret"`
	}
	if err := json.Unmarshal([]byte(d.must(t, http.StatusCreated, `"secret_shown":true`, "ann", "POST /stego/directory/secrets", key, "")), &made); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(made.Secret, DirectorySecretPrefix) || len(made.Secret) != len(DirectorySecretPrefix)+43 {
		t.Fatalf("the secret is %q", made.Secret)
	}
	d.secret, d.client = made.Secret, made.ClientID
	return made.SecretID
}

// scim sends a request of the directory and requires its status and a text of its answer.
func (d *directoryFixture) scim(t *testing.T, status int, text, route, body string, headers ...string) string {
	t.Helper()
	method, path, _ := strings.Cut(route, " ")
	r := httptest.NewRequest(method, scimPath+path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+d.secret)
	r.Header.Set("Content-Type", scim.ContentType)
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	d.handler.ServeHTTP(w, r)
	got := w.Body.String()
	if w.Code != status || !strings.Contains(got, text) {
		t.Fatalf("%s with %s answered %d %s, want %d with %q", route, body, w.Code, got, status, text)
	}
	if got != "" && w.Header().Get("Content-Type") != scim.ContentType {
		t.Errorf("%s answered the type %q", route, w.Header().Get("Content-Type"))
	}
	d.provider.land(t)
	return got
}

func idOf(t *testing.T, body string) string {
	t.Helper()
	var resource struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal([]byte(body), &resource); err != nil || resource.ID == "" {
		t.Fatalf("no ID in %s: %v", body, err)
	}
	return resource.ID
}

func scimUserBody(sub string) string {
	return fmt.Sprintf(`{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],"externalId":%q,"userName":"%s@corp.com","displayName":"The name of %s","active":true,
		"emails":[{"primary":true,"type":"work","value":"%s@corp.com"}],"password":"1mz050nq"}`, sub, sub, sub, sub)
}

const patchOp = `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],"Operations":[`

// add sends sub, and joined lets them come in too.
func (d *directoryFixture) add(t *testing.T, sub string) string {
	t.Helper()
	return idOf(t, d.scim(t, http.StatusCreated, `"active":true`, "POST /Users", scimUserBody(sub)))
}

func (d *directoryFixture) joined(t *testing.T, sub string) string {
	t.Helper()
	id := d.add(t, sub)
	d.must(t, http.StatusOK, "team", sub, joinRoute, "", joinTeam)
	return id
}

func (d *directoryFixture) off(t *testing.T, id string) {
	t.Helper()
	d.scim(t, http.StatusOK, `"active":false`, "PATCH /Users/"+id, patchOp+`{"op":"Replace","path":"active","value":"False"}]}`)
}

func (d *directoryFixture) on(t *testing.T, id string) {
	t.Helper()
	d.scim(t, http.StatusOK, `"active":true`, "PATCH /Users/"+id, patchOp+`{"op":"replace","value":{"active":true}}]}`)
}

func (d *directoryFixture) wantMembers(t *testing.T, want string) {
	t.Helper()
	if got := d.listed(t); got != want {
		t.Fatalf("the members are %q, want %q", got, want)
	}
}

func TestDirectory(t *testing.T) {
	t.Run("ST-SUP-RC27-OC37-T01 An administrator connects the directory of their own sign-in, and one with no company or no right does not", func(t *testing.T) {
		d := unconnected(t)
		d.join(t, "bob", `"editor"`)
		d.must(t, http.StatusNotFound, ErrorCodeNoDirectory, "ann", "GET /stego/directory", "", "")
		d.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "POST /stego/directory", "k1", `{}`)
		d.must(t, http.StatusBadRequest, "default_role", "ann", "POST /stego/directory", "k2", `{"default_role":"admin"}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k3", personBody("bob", `"admin"`))
		body := d.must(t, http.StatusCreated, `"domain_too":true,"gives_admin":false`, "ann", "POST /stego/directory", "k4", `{"default_role":"editor"}`)
		if !strings.Contains(body, `"issuer":"`+memberIssuer+`","company":"corp"`) || !strings.Contains(body, `"address":"https://todo.example/stego/scim/v2"`) {
			t.Errorf("the connection is %s", body)
		}
		d.must(t, http.StatusConflict, ErrorCodeDirectoryExists, "ann", "POST /stego/directory", "k5", `{}`)
		first := d.newSecret(t, "s1")
		if replay := d.must(t, http.StatusCreated, `"secret_shown":false`, "ann", "POST /stego/directory/secrets", "s1", ""); strings.Contains(replay, DirectorySecretPrefix) {
			t.Errorf("a replay gives the secret: %s", replay)
		}
		old := d.secret
		d.newSecret(t, "s2")
		d.must(t, http.StatusConflict, ErrorCodeDirectoryLimit, "ann", "POST /stego/directory/secrets", "s3", "")
		d.scim(t, http.StatusOK, "", "GET /Users", "")
		d.must(t, http.StatusOK, "", "ann", "POST /stego/directory/secrets/"+first+"/end", "s4", "")
		d.scim(t, http.StatusUnauthorized, "opens nothing", "GET /Users", "", "Authorization", "Bearer "+old)
		d.scim(t, http.StatusOK, "", "GET /Users", "")
		d.must(t, http.StatusNotFound, ErrorCodeNoDirectory, "ann", "POST /stego/directory/secrets/"+first+"/end", "s5", "")
	})
	t.Run("ST-SUP-RC27-OC37-T01 A private account at the provider of many companies connects nothing", func(t *testing.T) {
		d := unconnected(t)
		company := d.address
		d.address = func(sub string, claims map[string]any) { company(sub, claims); delete(claims, "tid") }
		d.must(t, http.StatusConflict, ErrorCodeDirectorySignIn, "ann", "POST /stego/directory", "k", `{"default_role":"editor"}`)
		// A person with no company joins no directory either, also one whose record has their subject.
		d.address = company
		d.must(t, http.StatusCreated, "", "ann", "POST /stego/directory", "k2", `{"default_role":"editor"}`)
		d.newSecret(t, "s")
		d.add(t, "gus")
		d.must(t, http.StatusOK, noTenants, "gus", joinableRoute, "", "")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "gus", joinRoute, "", joinTeam)
	})
	t.Run("ST-SUP-RC27-OC36-T01 A person waits until they come in by their own sign-in, and an address, another company and another tenant open nothing", func(t *testing.T) {
		d := connected(t)
		d.add(t, "bob")
		d.wantMembers(t, "ann=admin")
		d.must(t, http.StatusOK, `"state":"waiting"`, "ann", "GET /stego/directory/users", "", "")
		// eve has the subject of a record, at the same provider, and is of another company; dan has only the address of one.
		d.add(t, "eve")
		d.scim(t, http.StatusCreated, "", "POST /Users", strings.Replace(scimUserBody("dan"), `"externalId":"dan"`, `"externalId":"another"`, 1))
		for _, sub := range []string{"eve", "dan", "cid"} {
			d.must(t, http.StatusOK, noTenants, sub, joinableRoute, "", "")
			d.must(t, http.StatusNotFound, ErrorCodeNotOpen, sub, joinRoute, "", joinTeam)
		}
		if got := d.must(t, http.StatusOK, "", "bob", joinableRoute, "", ""); got != `{"items":[{"tenant_id":"team","by":"directory","roles":[{"role":"editor","label":"Contributor"}]}]}` {
			t.Errorf("bob may join %s", got)
		}
		for range 2 {
			d.must(t, http.StatusOK, "team", "bob", joinRoute, "", joinTeam)
		}
		d.wantMembers(t, "ann=admin bob=editor")
		d.must(t, http.StatusOK, `"by":"directory"`, "ann", "GET /stego/members", "", "")
		if n := d.auditRows(team, JoinTenantCommand); n != 1 {
			t.Errorf("%d audit rows of the join", n)
		}
	})
	t.Run("ST-SUP-RC27-OC36-T01 Each form of a disable takes the person out at once, and no other way lets them in until the directory does", func(t *testing.T) {
		d := connected(t)
		d.proved(t, d.zone, "domain")
		id := d.joined(t, "bob")
		put := strings.Replace(scimUserBody("bob"), `"active":true`, `"active":false`, 1)
		for i, off := range []func(){func() { d.off(t, id) }, func() {
			d.scim(t, http.StatusOK, `"active":false`, "PATCH /Users/"+id, patchOp+`{"op":"replace","value":{"active":false}}]}`)
		},
			func() { d.scim(t, http.StatusOK, `"active":false`, "PUT /Users/"+id, put) }} {
			off()
			d.wantMembers(t, "ann=admin")
			if d.holds(t, memberSubject("bob"), "editor") {
				t.Errorf("the form %d left the role at the provider", i)
			}
			d.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
			d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
			d.on(t, id)
			d.must(t, http.StatusOK, "team", "bob", joinRoute, "", joinTeam)
			d.wantMembers(t, "ann=admin bob=editor")
		}
		d.scim(t, http.StatusNoContent, "", "DELETE /Users/"+id, "")
		d.scim(t, http.StatusNotFound, "", "GET /Users/"+id, "")
		d.wantMembers(t, "ann=admin")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
		// A state that this service cannot read never leaves the person in with a success.
		id = d.joined(t, "cid")
		for _, value := range []string{`"no"`, `0`, `null`, `[false]`, `{}`} {
			d.scim(t, http.StatusBadRequest, "invalid", "PATCH /Users/"+id, patchOp+`{"op":"replace","path":"active","value":`+value+`}]}`)
		}
		if n := d.auditRows(team, DirectoryDisableCommand); n != 3 {
			t.Errorf("%d audit rows of a disable, want 3", n)
		}
	})
	t.Run("ST-SUP-RC27-OC36-T01 A member who came by an invitation follows the directory from the moment that it sends them", func(t *testing.T) {
		d := connected(t)
		d.join(t, "bob", `"manager"`)
		id := d.add(t, "bob")
		d.wantMembers(t, "ann=admin bob=editor+manager")
		d.off(t, id)
		d.wantMembers(t, "ann=admin")
		// An administrator invites them anew, and a directory that says the same again changes nothing.
		again := d.invited(t, "ann", "again", `"manager"`)
		d.must(t, http.StatusOK, "team", "bob", "POST /stego/invitations/accept", "", `{"secret":"`+again.Secret+`"}`)
		d.off(t, id)
		if err := d.routes.CheckDirectories(context.Background()); err != nil {
			t.Fatal(err)
		}
		d.wantMembers(t, "ann=admin bob=manager")
	})
	t.Run("ST-SUP-RC27-OC36-T01 A removal by an administrator holds against the directory", func(t *testing.T) {
		d := connected(t)
		id := d.joined(t, "bob")
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "r", personBody("bob", ""))
		d.off(t, id)
		d.on(t, id)
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
		d.join(t, "bob", `"editor"`)
		d.wantMembers(t, "ann=admin bob=editor")
	})
	t.Run("ST-SUP-RC27-OC37-T01 A group gives a role that an administrator mapped, and the admin role only with the switch", func(t *testing.T) {
		d := connected(t)
		bob, cid := d.joined(t, "bob"), d.joined(t, "cid")
		group := idOf(t, d.scim(t, http.StatusCreated, `"members":[]`, "POST /Groups", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:Group"],"displayName":"Crew","externalId":"g1"}`))
		d.scim(t, http.StatusNoContent, "", "PATCH /Groups/"+group, patchOp+`{"op":"Add","path":"members","value":[{"$ref":null,"value":"`+bob+`"},{"value":"`+cid+`"}]}]}`)
		d.wantMembers(t, "ann=admin bob=editor cid=editor")
		mapped := func(roles string) string { return `{"group_id":"` + group + `","roles":[` + roles + `]}` }
		d.must(t, http.StatusOK, `"people":2`, "ann", "POST /stego/directory/groups/roles", "m1", mapped(`"manager"`))
		d.wantMembers(t, "ann=admin bob=editor+manager cid=editor+manager")
		d.must(t, http.StatusConflict, ErrorCodeDirectoryAdmin, "ann", "POST /stego/directory/groups/roles", "m2", mapped(`"admin"`))
		d.must(t, http.StatusOK, `"gives_admin":true`, "ann", "POST /stego/directory/set", "m3", `{"gives_admin":true}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/directory/groups/roles", "m4", mapped(`"admin"`))
		d.wantMembers(t, "ann=admin bob=admin+editor cid=admin+editor")
		// Entra takes out with a list: the others stay.
		d.scim(t, http.StatusNoContent, "", "PATCH /Groups/"+group, patchOp+`{"op":"Remove","path":"members","value":[{"value":"`+bob+`"}]}]}`)
		d.wantMembers(t, "ann=admin bob=editor cid=admin+editor")
		d.must(t, http.StatusOK, "", "ann", "POST /stego/directory/set", "m5", `{"gives_admin":false}`)
		d.wantMembers(t, "ann=admin bob=editor cid=editor")
		if d.holds(t, memberSubject("cid"), "admin") {
			t.Error("the provider holds the admin role that the switch took back")
		}
		d.scim(t, http.StatusNoContent, "", "DELETE /Groups/"+group, "")
		d.scim(t, http.StatusOK, `"totalResults":0`, "GET /Groups", "")
	})
	t.Run("ST-SUP-RP04-LC20-T02 When the directory ends the last administrator the backup person takes over in the same change", func(t *testing.T) {
		d := connected(t)
		d.joined(t, "bob")
		d.must(t, http.StatusOK, `"warnings":["one_administrator","no_backup"]`, "bob", "GET /stego/members/backups", "", "")
		d.must(t, http.StatusNotFound, "", "ann", "POST /stego/members/backups", "b1", `{"accounts":["`+accounttest.ID(memberIssuer, "dan")+`"]}`)
		d.must(t, http.StatusOK, `"warnings":["one_administrator"]`, "ann", "POST /stego/members/backups", "b2", `{"accounts":["`+accounttest.ID(memberIssuer, "bob")+`"]}`)
		ann := d.add(t, "ann")
		d.wantMembers(t, "ann=admin+editor bob=editor")
		d.off(t, ann)
		if got := d.must(t, http.StatusOK, "", "bob", "GET /stego/members/backups", "", ""); !strings.HasPrefix(got, `{"administrators":1,"backups":[],"warnings":["one_administrator","no_backup"],"notices":[{"event":"backup_became_admin"`) {
			t.Errorf("the standing is %s", got)
		}
		if !d.holds(t, memberSubject("bob"), "admin") || d.holds(t, memberSubject("ann"), "admin") || d.auditRows(team, BackupBecameAdminCommand) != 1 {
			t.Error("the backup person is not the administrator, or there is no audit row of it")
		}
	})
	t.Run("ST-SUP-RC27-OC36-T01 Who came in by another way after the directory sent them goes with a delete too", func(t *testing.T) {
		d := connected(t)
		d.proved(t, d.zone, "domain")
		bob, cid := d.add(t, "bob"), d.add(t, "cid")
		d.join(t, "bob", `"manager"`)
		// The other sign-in of the account is the one that the directory has.
		d.join(t, "dan", `"editor"`)
		d.link(t, "dan", "dans-company")
		dan := d.add(t, "dans-company")
		d.exec("UPDATE stego.stego_directory_users SET person = NULL WHERE external_id = 'dans-company'")
		d.must(t, http.StatusOK, "team", "cid", joinRoute, "", joinTeam)
		for _, id := range []string{bob, cid, dan} {
			d.scim(t, http.StatusNoContent, "", "DELETE /Users/"+id, "")
		}
		d.wantMembers(t, "ann=admin")
		for _, sub := range []string{"bob", "cid", "dan"} {
			if d.holds(t, memberSubject(sub), "editor") || d.holds(t, memberSubject(sub), "manager") {
				t.Errorf("the provider keeps a role of %s", sub)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC36-T01 A disable and a join at the same time never leave the person in", func(t *testing.T) {
		d := connected(t)
		for i := range 6 {
			sub := fmt.Sprintf("racer-%d", i)
			id := d.add(t, sub)
			made := d.invited(t, "ann", "race-"+sub, `"editor"`)
			hold, err := d.rt.cfg.DB.Conn(d.ctx)
			if err != nil {
				t.Fatal(err)
			}
			// Both wait for the lock of the members, so the one that began first can be the second to have it.
			if _, err := hold.ExecContext(d.ctx, "SELECT pg_advisory_lock(hashtextextended('stego.members:team', 0))"); err != nil {
				t.Fatal(err)
			}
			steps := []func(){func() { d.do(t, sub, "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`) },
				func() {
					r := httptest.NewRequest(http.MethodPatch, scimPath+"/Users/"+id, strings.NewReader(patchOp+`{"op":"replace","path":"active","value":false}]}`))
					r.Header.Set("Authorization", "Bearer "+d.secret)
					d.handler.ServeHTTP(httptest.NewRecorder(), r)
				}}
			if i%2 == 1 {
				steps[0], steps[1] = steps[1], steps[0]
			}
			var both sync.WaitGroup
			for _, step := range steps {
				both.Go(step)
				time.Sleep(50 * time.Millisecond)
			}
			if _, err := hold.ExecContext(d.ctx, "SELECT pg_advisory_unlock_all()"); err != nil {
				t.Fatal(err)
			}
			_ = hold.Close()
			both.Wait()
			d.provider.land(t)
		}
		if err := d.routes.CheckDirectories(d.ctx); err != nil {
			t.Fatal(err)
		}
		d.wantMembers(t, "ann=admin")
	})
	t.Run("ST-SUP-RC27-OC37-T01 An administrator cannot take the last admin role by a switch or a group, and a backup person makes it possible", func(t *testing.T) {
		d := connected(t)
		bob := d.joined(t, "bob")
		d.joined(t, "cid")
		group := idOf(t, d.scim(t, http.StatusCreated, "", "POST /Groups", `{"displayName":"Admins","members":[{"value":"`+bob+`"}]}`))
		d.must(t, http.StatusOK, "", "ann", "POST /stego/directory/set", "a1", `{"gives_admin":true}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/directory/groups/roles", "a2", `{"group_id":"`+group+`","roles":["admin"]}`)
		d.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "a3", personBody("ann", `"editor"`))
		d.wantMembers(t, "ann=editor bob=admin+editor cid=editor")
		for i, change := range [][2]string{{"/stego/directory/set", `{"gives_admin":false}`}, {"/stego/directory/groups/roles", `{"group_id":"` + group + `","roles":[]}`}} {
			d.must(t, http.StatusConflict, ErrorCodeLastAdmin, "bob", "POST "+change[0], fmt.Sprintf("b%d", i), change[1])
			d.wantMembers(t, "ann=editor bob=admin+editor cid=editor")
		}
		d.must(t, http.StatusOK, "", "bob", "POST /stego/members/backups", "c1", `{"accounts":["`+accounttest.ID(memberIssuer, "cid")+`"]}`)
		d.must(t, http.StatusOK, "", "bob", "POST /stego/directory/set", "c2", `{"gives_admin":false}`)
		d.wantMembers(t, "ann=editor bob=editor cid=admin+editor")
	})
	t.Run("ST-SUP-RC27-OC36-T01 With the directory alone nobody comes in by the domain", func(t *testing.T) {
		d := connected(t)
		d.proved(t, d.zone, "domain")
		d.must(t, http.StatusOK, `"by":"domain"`, "bob", joinableRoute, "", "")
		d.must(t, http.StatusOK, `"domain_too":false`, "ann", "POST /stego/directory/set", "s", `{"domain_too":false}`)
		d.must(t, http.StatusOK, noTenants, "bob", joinableRoute, "", "")
		d.must(t, http.StatusNotFound, ErrorCodeNotOpen, "bob", joinRoute, "", joinTeam)
	})
	t.Run("ST-SUP-RC27-OC37-T01 The end of the connection takes a choice, deletes each name, and ends the secrets", func(t *testing.T) {
		for choice, want := range map[string]string{"keep": "ann=admin bob=editor cid=manager", "remove": "ann=admin cid=manager"} {
			d := connected(t)
			d.joined(t, "bob")
			d.join(t, "cid", `"manager"`)
			d.must(t, http.StatusBadRequest, "members", "ann", "POST /stego/directory/end", "e1", `{}`)
			d.must(t, http.StatusOK, choice, "ann", "POST /stego/directory/end", "e2", `{"members":"`+choice+`"}`)
			d.wantMembers(t, want)
			d.scim(t, http.StatusUnauthorized, "", "GET /Users", "")
			if n := d.count("SELECT (SELECT count(*) FROM stego.stego_directory_users) + (SELECT count(*) FROM stego.stego_directory_secrets)"); n != 0 {
				t.Errorf("%d rows stay", n)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC33-T01 No name, address or secret is in an audit row", func(t *testing.T) {
		d := connected(t)
		id := d.joined(t, "bob")
		d.scim(t, http.StatusOK, "", "PATCH /Users/"+id, patchOp+`{"op":"replace","path":"displayName","value":"Another name"}]}`)
		d.off(t, id)
		for _, text := range []string{"corp.com", "name of", "Another", DirectorySecretPrefix, "1mz050nq"} {
			if n := d.count("SELECT count(*) FROM stego.audit_event AS e WHERE row_to_json(e)::text LIKE '%" + text + "%'"); n != 0 {
				t.Errorf("%d audit rows hold %q", n, text)
			}
		}
		if n := d.count("SELECT count(*) FROM stego.audit_event WHERE actor_id = 'directory:" + d.client + "'"); n != 4 {
			t.Errorf("%d audit rows of the directory, want add, change, disable and the end of the member", n)
		}
	})
}

func TestSCIM(t *testing.T) {
	t.Run("ST-SUP-RC27-OC36-T02 The questions of Entra and Okta get their answers, and another question is refused", func(t *testing.T) {
		d := connected(t)
		bob := d.add(t, "Bob")
		d.add(t, "cid")
		empty := `"totalResults":0`
		for filter, want := range map[string]string{
			`userName eq "bOb@corp.com"`: bob, `externalId eq "Bob"`: bob, `externalId eq "bob"`: empty, `id eq "` + bob + `"`: bob, `id eq "x"`: empty,
			`emails[type eq "work"].value eq "BOB@corp.com"`: bob, `userName eq "bob@corp.com" and active eq true`: bob, `userName eq "bob@corp.com" and active eq false`: empty,
			`userName eq "141acc87-6a1d-4b5b-a2ce-ed6e8d6ec4a9"`: empty,
		} {
			if got := d.scim(t, http.StatusOK, want, "GET /Users?filter="+url.QueryEscape(filter), ""); want != empty && !strings.Contains(got, `"totalResults":1`) {
				t.Errorf("%s gave %s", filter, got)
			}
		}
		for _, filter := range []string{`userName co "bob"`, `userName eq "a" or id eq "b"`, `phoneNumbers eq "1"`, `displayName eq "x"`, `active eq "true"`, `emails.type eq "work"`,
			`emails[type eq "home"].value eq "a"`, `userName eq "a" and userName eq "b"`} {
			d.scim(t, http.StatusBadRequest, scim.InvalidFilter, "GET /Users?filter="+url.QueryEscape(filter), "")
		}
		if got := d.scim(t, http.StatusOK, `"totalResults":2`, "GET /Users?startIndex=2&count=1", ""); !strings.Contains(got, `"itemsPerPage":1`) || !strings.Contains(got, `"startIndex":2`) {
			t.Errorf("the page is %s", got)
		}
		d.scim(t, http.StatusOK, `"Resources":[]`, "GET /Users?count=0", "")
		if got := d.scim(t, http.StatusOK, bob, "GET /Users/"+bob, ""); strings.Contains(got, "password") || strings.Contains(got, "1mz050nq") || !strings.Contains(got, "https://todo.example/stego/scim/v2/Users/"+bob) {
			t.Errorf("the person is %s", got)
		}
		for route, text := range map[string]string{"GET /ServiceProviderConfig": `"patch"`, "GET /ResourceTypes": `"totalResults":2`, "GET /ResourceTypes/User": "/Users", "GET /Schemas": "userName",
			"GET /Schemas/" + scim.GroupSchema: "displayName"} {
			d.scim(t, http.StatusOK, text, route, "")
		}
	})
	t.Run("ST-SUP-RC27-OC36-T02 An address, a method, a body, a version and a person that are not good each get the answer of the standard", func(t *testing.T) {
		d := connected(t)
		bob := d.add(t, "bob")
		for route, status := range map[string]int{"GET /Users/x": 404, "GET /Users/": 404, "GET /Users/" + bob + "/x": 404, "GET /Me": 404, "POST /Bulk": 404, "DELETE /Users": 405, "POST /Users/" + bob: 405,
			"GET /Groups/" + bob: 404, "GET /Schemas/x": 404} {
			d.scim(t, status, scim.ErrorSchema, route, "")
		}
		d.scim(t, http.StatusConflict, scim.Uniqueness, "POST /Users", scimUserBody("bob"))
		d.scim(t, http.StatusBadRequest, scim.InvalidSyntax, "POST /Users", `[]`)
		d.scim(t, http.StatusRequestEntityTooLarge, scim.TooMany, "POST /Users", strings.Repeat(" ", scim.MaxBody+1))
		d.scim(t, http.StatusPreconditionFailed, "", "PUT /Users/"+bob, scimUserBody("bob"), "If-Match", `W/"7"`)
		d.scim(t, http.StatusOK, "", "PUT /Users/"+bob, scimUserBody("bob"), "If-Match", `W/"1"`)
		for _, member := range []string{"00000000-0000-4000-8000-000000000000", "x"} {
			d.scim(t, http.StatusBadRequest, scim.InvalidValue, "POST /Groups", `{"displayName":"G","members":[{"value":"`+member+`"}]}`)
		}
	})
	t.Run("ST-SUP-RC27-OC36-T02 A secret of another form, an unknown one and none open nothing, and a token is good for its connection", func(t *testing.T) {
		d := connected(t)
		unknown := DirectorySecretPrefix + strings.Repeat("A", 43)
		for _, header := range []string{"", "Bearer", "Bearer x", "Bearer " + unknown, "Basic " + d.secret, "Bearer " + strings.TrimPrefix(d.secret, DirectorySecretPrefix)} {
			d.scim(t, http.StatusUnauthorized, "opens nothing", "GET /Users", "", "Authorization", header)
		}
		ask := func(status int, text, client, secret, grant string) string {
			t.Helper()
			r := httptest.NewRequest(http.MethodPost, scimPath+"/token", strings.NewReader(url.Values{"grant_type": {grant}, "client_id": {client}, "client_secret": {secret}}.Encode()))
			w := httptest.NewRecorder()
			d.handler.ServeHTTP(w, r)
			if w.Code != status || !strings.Contains(w.Body.String(), text) || w.Header().Get("Cache-Control") != "no-store" {
				t.Fatalf("the token answered %d %s, want %d with %q", w.Code, w.Body, status, text)
			}
			return w.Body.String()
		}
		ask(http.StatusUnauthorized, "invalid_client", d.client, unknown, "client_credentials")
		ask(http.StatusUnauthorized, "invalid_client", "another", d.secret, "client_credentials")
		ask(http.StatusBadRequest, "unsupported_grant_type", d.client, d.secret, "password")
		var token struct {
			Token string `json:"access_token"`
		}
		if err := json.Unmarshal([]byte(ask(http.StatusOK, `"expires_in":3600`, d.client, d.secret, "client_credentials")), &token); err != nil {
			t.Fatal(err)
		}
		d.scim(t, http.StatusOK, "", "GET /Users", "", "Authorization", "Bearer "+token.Token)
		ask(http.StatusUnauthorized, "invalid_client", d.client, token.Token, "client_credentials")
		d.exec("UPDATE stego.stego_directory_secrets SET expires_at = now() - interval '1 second' WHERE of_secret IS NOT NULL")
		d.scim(t, http.StatusUnauthorized, "", "GET /Users", "", "Authorization", "Bearer "+token.Token)
	})
}

// wait sets how long a claim of the admin role waits.
func (d *directoryFixture) wait(wait time.Duration) { d.domain.AdminClaimWait = wait }

// userID gives the ID of the record of sub.
func (d *directoryFixture) userID(t *testing.T, sub string) string {
	t.Helper()
	var list struct {
		Resources []struct {
			ID string `json:"id"`
		}
	}
	if err := json.Unmarshal([]byte(d.scim(t, http.StatusOK, "", "GET /Users?filter="+url.QueryEscape(`externalId eq "`+sub+`"`), "")), &list); err != nil || len(list.Resources) != 1 {
		t.Fatalf("the records of %s are %v, %v", sub, list, err)
	}
	return list.Resources[0].ID
}

func TestDirectoryRate(t *testing.T) {
	t.Run("ST-SUP-RC27-OC36-T03 A connection above its rate gets 429 with Retry-After, and the people keep their own", func(t *testing.T) {
		d := connected(t)
		codes, retry := map[int]int{}, ""
		for range DirectoryBurst + 50 {
			r := httptest.NewRequest(http.MethodGet, scimPath+"/ServiceProviderConfig", nil)
			r.Header.Set("Authorization", "Bearer "+d.secret)
			w := httptest.NewRecorder()
			d.routes.SCIM.ServeHTTP(w, r)
			if codes[w.Code]++; w.Code == http.StatusTooManyRequests {
				retry = w.Header().Get("Retry-After")
				if !strings.Contains(w.Body.String(), "urn:ietf:params:scim:api:messages:2.0:Error") {
					t.Fatalf("the refusal is %s", w.Body)
				}
			}
		}
		if codes[http.StatusOK] < DirectoryBurst || codes[http.StatusTooManyRequests] == 0 || len(codes) != 2 || retry != "1" {
			t.Errorf("the answers were %v with Retry-After %q, want %d and then refusals", codes, retry, DirectoryBurst)
		}
		// A wrong secret takes nothing from the budget of the connection, and the people keep theirs.
		d.must(t, http.StatusOK, "", "ann", "GET /stego/directory", "", "")
	})
}

func TestForgetPerson(t *testing.T) {
	t.Run("ST-SUP-RP10-LC80-T01 An erasure deletes the record of a person, also of one who never came in, and refuses a member", func(t *testing.T) {
		d := connected(t)
		d.joined(t, "bob")
		d.add(t, "cat") // cat never comes in here, and has an account from elsewhere.
		cat, bob, bobID := memberSubject("cat"), memberSubject("bob"), d.userID(t, "bob")
		if _, err := d.admin.Exec("SELECT stego.stego_ensure_account($1, 'cat')", memberIssuer); err != nil {
			t.Fatal(err)
		}
		d.rt.cfg.DirectorySchema = "stego"
		cmd := d.command("forget-person", nil, d.orders)
		held := func() (n int) {
			t.Helper()
			if err := d.admin.QueryRow("SELECT count(*) FROM stego.stego_directory_users").Scan(&n); err != nil {
				t.Fatal(err)
			}
			return n
		}
		runs := 0
		forget := func(person string) error {
			t.Helper()
			runs++
			kind, id, _ := strings.Cut(person, ":")
			_, err := d.runOn(d.rt, cmd, d.env.request("team", u7(t), fmt.Sprintf("forget-%d", runs), `{}`), func(ctx context.Context, h *Handle[testProbe]) (idempotency.Response, error) {
				return ok, h.ForgetPerson(ctx, authz.Subject{Type: kind, ID: id})
			})
			return err
		}
		if err := forget(bob); !errors.Is(err, tenant.ErrStillMember) || held() != 2 {
			t.Fatalf("the erasure of a member gave %v and left %d records, want a refusal and 2", err, held())
		}
		d.off(t, bobID)
		for _, person := range []string{bob, cat, bob, "user:nobody"} {
			if err := forget(person); err != nil {
				t.Fatalf("the erasure of %s gave %v", person, err)
			}
		}
		if held() != 0 {
			t.Errorf("%d records are left, want none", held())
		}
		// The digest keeps them out, also by the domain, until the directory sends them again.
		d.must(t, http.StatusNotFound, "", "bob", joinRoute, "", joinTeam)
	})
}

func TestWrongDirectorySecrets(t *testing.T) {
	t.Run("ST-SUP-RC27-OC36-T04 Many wrong secrets cost a few reads and one line, and the directory is served meanwhile", func(t *testing.T) {
		d := connected(t)
		get := func(secret string) int {
			r := httptest.NewRequest(http.MethodGet, scimPath+"/ServiceProviderConfig", nil)
			r.Header.Set("Authorization", "Bearer "+secret)
			w := httptest.NewRecorder()
			d.handler.ServeHTTP(w, r)
			return w.Code
		}
		secrets := &d.spec.Directory.secrets
		before := secrets.reads
		var strangers sync.WaitGroup
		var wrong atomic.Int64
		for range 50 {
			strangers.Go(func() {
				for range 40 {
					random := make([]byte, invitationSecretSize)
					_, _ = rand.Read(random)
					if get(DirectorySecretPrefix+base64.RawURLEncoding.EncodeToString(random)) != http.StatusUnauthorized {
						wrong.Add(1)
					}
				}
			})
		}
		// The directory gets each answer while the strangers ask.
		for i := range 50 {
			if code := get(d.secret); code != http.StatusOK {
				t.Errorf("the request %d of the directory gave %d", i, code)
			}
		}
		strangers.Wait()
		if wrong.Load() != 0 {
			t.Errorf("%d wrong secrets gave another answer than 401", wrong.Load())
		}
		if reads := secrets.reads - before; reads >= 1000 {
			t.Errorf("2050 secrets took %d reads, want far fewer", reads)
		}
		// One line went out, and the rest is counted for the next.
		if held := d.spec.Directory.refused.held; held != 1999 {
			t.Errorf("%d lines are held back after 2000 wrong secrets, want 1999", held)
		}
		refused := &refusedSecrets{}
		now := time.Now()
		for i, want := range []bool{true, false, false} {
			if _, ok := refused.allow(now.Add(time.Duration(i) * time.Second)); ok != want {
				t.Errorf("the line %d is written: %t, want %t", i, ok, want)
			}
		}
		if held, ok := refused.allow(now.Add(refusedEvery)); !ok || held != 2 {
			t.Errorf("the line after a minute is written: %t, with %d held back, want 2", ok, held)
		}
	})
}
