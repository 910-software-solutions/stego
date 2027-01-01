package command

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// team is the one tenant of a rolesFixture, whose administrator is ann.
const team = "team"

// rolesFixture is a memberFixture of a service with the roles editor and manager. Each request names its tenant in the
// header, and the stand-in for the provider decides from the tuples that landed, by this schema:
//
//	permission manage_admins = admin
//	permission manage_members = admin + manager
//	permission see_members = admin + manager + editor
type rolesFixture struct {
	*memberFixture
	routes *MemberRoutes
	spec   MembersSpec
	// signedIn is the age of the active sign-in of each token; negative for a token with no auth_time.
	signedIn atomic.Int64
	// decided, when set, runs after each decision on the members.
	decided func(action string)
	// address gives the claims of the address of a person, or is nil.
	address func(sub string, claims map[string]any)
}

func newRolesFixture(t *testing.T, change func(*MembersSpec)) *rolesFixture {
	t.Helper()
	f := &rolesFixture{memberFixture: newMemberFixture(t, 5, 100, "editor", "manager")}
	roles, err := tenant.MemberRolesMigration("public", f.roles[0], "admin")
	if err != nil {
		t.Fatal(err)
	}
	f.exec(roles)
	recent, err := authn.NewRecentSignIn(15*time.Minute, "", "")
	if err != nil {
		t.Fatal(err)
	}
	cursors, err := query.New(query.Config{DB: f.rt.cfg.DB, Service: memberService, CursorKey: []byte(strings.Repeat("k", query.MinCursorKey))})
	if err != nil {
		t.Fatal(err)
	}
	spec := MembersSpec{ResourceType: "service", Schema: "public", SubjectType: "user", AdminRelation: "admin", Permission: "manage_members", View: "see_members",
		Roles: map[string]MemberRole{"admin": {GivenBy: "manage_admins", Givers: []string{"admin"}}, "manager": {GivenBy: "manage_admins", Givers: []string{"admin"}},
			"editor": {GivenBy: "manage_members", Givers: []string{"admin", "manager"}, Label: "Contributor"}},
		Recent: recent, Life: time.Hour, OpenInvitations: 3, MaxMembers: 4, Members: f.members, Accounts: f.accounts, Cursors: cursors, Shares: orderShares(),
		Free: func(context.Context, string) (bool, error) { return true, nil }}
	if change != nil {
		change(&spec)
	}
	if spec.Domains != nil {
		domains, err := tenant.DomainsMigration("public", f.roles[0], "admin")
		if err != nil {
			t.Fatal(err)
		}
		f.exec(domains)
	}
	if spec.Directory != nil {
		directory, err := tenant.DirectoryMigration("public", f.roles[0], "admin", spec.Domains != nil)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(directory)
	}
	if spec.Domains != nil || spec.Directory != nil {
		company, err := tenant.CompanyMigration("public", f.roles[0], "admin", spec.Directory != nil)
		if err != nil {
			t.Fatal(err)
		}
		f.exec(company)
	}
	f.release(t, spec)
	mux := http.NewServeMux()
	for route, h := range map[string]func() http.Handler{"POST /stego/invitations": func() http.Handler { return f.routes.Invite }, "GET /stego/invitations": func() http.Handler { return f.routes.Invitations },
		"POST /stego/invitations/{id}/withdraw": func() http.Handler { return f.routes.Withdraw }, "GET /stego/members": func() http.Handler { return f.routes.List },
		"POST /stego/members/roles": func() http.Handler { return f.routes.SetRoles }, "POST /stego/members/remove": func() http.Handler { return f.routes.Remove },
		"POST /stego/members/leave": func() http.Handler { return f.routes.Leave }, "POST /stego/members/recovery": func() http.Handler { return f.routes.MakeRecovery },
		"POST /stego/members/recovery/withdraw": func() http.Handler { return f.routes.WithdrawRecovery }} {
		mux.Handle(route, f.gated(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h().ServeHTTP(w, r) })))
	}
	mux.Handle("POST /stego/invitations/accept", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.routes.Accept.ServeHTTP(w, r) }))
	if spec.Domains != nil {
		for route, h := range map[string]http.Handler{"GET /stego/domains": f.routes.Domains, "POST /stego/domains": f.routes.AddDomain,
			"POST /stego/domains/{id}/check": f.routes.CheckDomain, "POST /stego/domains/{id}/set": f.routes.SetDomain, "POST /stego/domains/{id}/end": f.routes.EndDomain} {
			mux.Handle(route, f.gated(h))
		}
	}
	company := ""
	if spec.Directory != nil {
		company = "tid"
		for route, h := range map[string]http.Handler{"GET /stego/directory": f.routes.Directory, "POST /stego/directory": f.routes.ConnectDirectory,
			"POST /stego/directory/set": f.routes.SetDirectory, "POST /stego/directory/end": f.routes.EndDirectory, "POST /stego/directory/secrets": f.routes.AddDirectorySecret,
			"POST /stego/directory/secrets/{id}/end": f.routes.EndDirectorySecret, "GET /stego/directory/users": f.routes.DirectoryUsers,
			"GET /stego/directory/groups": f.routes.DirectoryGroups, "POST /stego/directory/groups/roles": f.routes.MapGroup,
			"GET /stego/members/backups": f.routes.Backups, "POST /stego/members/backups": f.routes.NameBackups} {
			mux.Handle(route, f.gated(h))
		}
	}
	if spec.Domains != nil || spec.Directory != nil {
		mux.Handle("GET /stego/joinable-tenants", f.routes.Joinable)
		mux.Handle("POST /stego/join", f.routes.Join)
		mine, err := ServeMyTenants(f.rt, MyTenantsSpec{SubjectType: "user", Members: f.members})
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle("GET /stego/my-tenants", mine)
		mux.Handle("GET /stego/company-sign-in", f.gated(f.routes.CompanySignIn))
		mux.Handle("POST /stego/company-sign-in", f.gated(f.routes.SetCompanySignIn))
		if spec.Domains != nil {
			mux.Handle("POST /stego/company-proof", f.routes.AskProof)
			mux.Handle("POST /stego/company-proof/{id}/check", f.routes.CheckProof)
			mux.Handle("POST /stego/members/claims/{id}/refuse", f.gated(f.routes.RefuseClaim))
		}
	}
	mux.Handle("POST /stego/my-account/recovery/refuse", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.routes.RefuseRecovery.ServeHTTP(w, r) }))
	mux.Handle("POST /stego/my-account/recover", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.routes.RecoverAccount.ServeHTTP(w, r) }))
	keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts,
		CompanyDomain: authn.CompanyDomain{Email: "email", Verified: "email_verified"}, Company: company})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	provisioning := f.handler
	members := verifier.Middleware(mux)
	f.handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if spec.Directory != nil && strings.HasPrefix(r.URL.Path, spec.Directory.Path+"/") {
			f.routes.SCIM.ServeHTTP(w, r)
			return
		}
		if !strings.HasPrefix(r.URL.Path, "/stego/tenants") && (company != "" || !strings.HasPrefix(r.URL.Path, "/stego/my-tenants")) {
			members.ServeHTTP(w, r)
			return
		}
		provisioning.ServeHTTP(w, r)
	})
	f.decision.setAllow(func(subject, action, resource string) bool {
		if resource != "service:"+memberService {
			return resource == "UNQUALIFIED service:"+memberService && (action == openPermission || subject == memberSubject("op"))
		}
		if f.decided != nil {
			defer f.decided(action)
		}
		reached := map[string][]string{"manage_admins": {"admin"}, "manage_members": {"admin", "manager"}, "see_members": {"admin", "manager", "editor"}}[action]
		return slices.ContainsFunc(reached, func(relation string) bool { return f.holds(t, subject, relation) })
	})
	f.want(t, http.StatusCreated, team, "op", "POST /stego/tenants", "k-0", adminsBody(team, "ann"))
	f.provider.land(t)
	return f
}

// release makes the routes serve spec from now on, as a new release of the service does.
func (f *rolesFixture) release(t *testing.T, spec MembersSpec) {
	t.Helper()
	routes, err := ServeMembers(f.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	f.spec, f.routes = spec, routes
}

// gated is the tenant check of the service in short.
func (f *rolesFixture) gated(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		identity, _ := authn.FromContext(r.Context())
		person, err := authz.Person("user", identity)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		signIn, _ := identity.SignIn()
		membership, err := f.members.Select(r.Context(), person, signIn, team)
		if errors.Is(err, tenant.ErrCompanySignIn) {
			http.Error(w, tenant.ErrCompanySignInCode, http.StatusForbidden)
			return
		}
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, err := tenant.WithMembership(r.Context(), membership)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// holds tells whether the provider holds the relation of the person in the tenant.
func (f *rolesFixture) holds(t *testing.T, person, relation string) bool {
	resource, err := authz.NewResource(mustTenant(t, team), "service", memberService)
	if err != nil {
		t.Error(err)
		return false
	}
	f.provider.mu.Lock()
	defer f.provider.mu.Unlock()
	return f.provider.tuples[resource.Type+":"+resource.ID+"#"+relation+"@"+person]
}

// do makes a request as sub, whose sign-in is f.signedIn old, and gives its answer.
func (f *rolesFixture) do(t *testing.T, sub, route, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	method, path, _ := strings.Cut(route, " ")
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	now := time.Now()
	claims := authntest.Claims(memberIssuer, "orders", sub, now)
	if age := f.signedIn.Load(); age >= 0 {
		claims["auth_time"] = now.Add(-time.Duration(age) * time.Second).Unix()
	}
	if f.address != nil {
		f.address(sub, claims)
	}
	r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), claims, f.signing))
	if key != "" {
		r.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// must requires the status of a request and that its body holds text, and lands the tuples of the change.
func (f *rolesFixture) must(t *testing.T, status int, text, sub, route, key, body string) string {
	t.Helper()
	w := f.do(t, sub, route, key, body)
	if got := w.Body.String(); w.Code != status || !strings.Contains(got, text) {
		t.Fatalf("%s by %s with %s answered %d %s, want %d with %q", route, sub, body, w.Code, got, status, text)
	}
	f.provider.land(t)
	return w.Body.String()
}

type madeInvitation struct {
	ID        string    `json:"invitation_id"`
	ExpiresAt time.Time `json:"expires_at"`
	Secret    string    `json:"secret"`
	Shown     bool      `json:"secret_shown"`
}

func (f *rolesFixture) invited(t *testing.T, sub, key, roles string) (made madeInvitation) {
	t.Helper()
	body := f.must(t, http.StatusCreated, "invitation_id", sub, "POST /stego/invitations", key, `{"roles":[`+roles+`]}`)
	if err := json.Unmarshal([]byte(body), &made); err != nil {
		t.Fatal(err)
	}
	return made
}

// join makes sub a member with roles, by an invitation of ann.
func (f *rolesFixture) join(t *testing.T, sub, roles string) {
	t.Helper()
	made := f.invited(t, "ann", "join-"+sub, roles)
	f.must(t, http.StatusOK, `{"tenant_id":"team"}`, sub, "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
}

// listed gives the members as sub=roles, by the list that ann reads.
func (f *rolesFixture) listed(t *testing.T) string {
	t.Helper()
	var page struct {
		Items []struct {
			Account string
			Roles   []struct{ Role string }
		}
	}
	if err := json.Unmarshal([]byte(f.must(t, http.StatusOK, "items", "ann", "GET /stego/members", "", "")), &page); err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, item := range page.Items {
		sub := item.Account
		for _, known := range []string{"ann", "bob", "cid", "dan", "eve"} {
			if accounttest.ID(memberIssuer, known) == sub {
				sub = known
			}
		}
		var roles []string
		for _, role := range item.Roles {
			roles = append(roles, role.Role)
			if !f.holds(t, "user:"+item.Account, role.Role) {
				t.Errorf("the list gives %s the role %s, which the provider does not hold", sub, role.Role)
			}
		}
		out = append(out, sub+"="+strings.Join(roles, "+"))
	}
	slices.Sort(out)
	return strings.Join(out, " ")
}

func personBody(sub, roles string) string {
	if roles == "" {
		return `{"account":"` + accounttest.ID(memberIssuer, sub) + `"}`
	}
	return `{"account":"` + accounttest.ID(memberIssuer, sub) + `","roles":[` + roles + `]}`
}

func TestInvitations(t *testing.T) {
	t.Run("ST-SUP-RC27-OC22-T01 A member invites with a role that they may give, and the secret is in the first answer only", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		first := f.invited(t, "ann", "k-1", `"editor"`)
		if !strings.HasPrefix(first.Secret, InvitationPrefix) || len(first.Secret) != len(InvitationPrefix)+43 || !first.Shown || time.Until(first.ExpiresAt) > time.Hour || time.Until(first.ExpiresAt) < 59*time.Minute {
			t.Fatalf("the invitation is %+v", first)
		}
		again := f.invited(t, "ann", "k-1", `"editor"`)
		if again.ID != first.ID || again.Secret != "" || again.Shown || !again.ExpiresAt.Equal(first.ExpiresAt) {
			t.Errorf("the replay is %+v, want the same invitation with no secret", again)
		}
		list := f.must(t, http.StatusOK, `"role":"editor","label":"Contributor"`, "ann", "GET /stego/invitations", "", "")
		if !strings.Contains(list, first.ID) || !strings.Contains(list, `"inviter":"`+accounttest.ID(memberIssuer, "ann")+`"`) || strings.Contains(list, "secret") || strings.Contains(list, "digest") {
			t.Errorf("the open invitations are %s", list)
		}
	})
	t.Run("ST-SUP-RC27-OC22-T02 Nobody gives the admin role, an unknown one, more than they may or more than the limit", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		f.join(t, "cid", `"manager"`)
		for _, roles := range []string{``, `"admin"`, `"editor","admin"`, `"operator"`, `"editor","editor"`, `"*"`} {
			f.must(t, http.StatusBadRequest, RolesField, "ann", "POST /stego/invitations", "bad", `{"roles":[`+roles+`]}`)
		}
		for _, body := range []string{``, `{}{}`, `{"roles":["editor"],"email":"a@example.com"}`, `[]`} {
			f.must(t, http.StatusBadRequest, "", "ann", "POST /stego/invitations", "bad", body)
		}
		f.must(t, http.StatusBadRequest, "", "ann", "POST /stego/invitations", "", `{"roles":["editor"]}`)
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "POST /stego/invitations", "k", `{"roles":["editor"]}`)
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", "POST /stego/invitations", "k", `{"roles":["manager"]}`)
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", "POST /stego/invitations", "k", `{"roles":["editor","manager"]}`)
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "GET /stego/invitations", "", "")
		for _, key := range []string{"m-1", "m-2", "m-3"} {
			f.invited(t, "cid", key, `"editor"`)
		}
		f.must(t, http.StatusConflict, ErrorCodeInvitationLimit, "cid", "POST /stego/invitations", "m-4", `{"roles":["editor"]}`)
		if n := f.auditRows(team, InviteCommand); n != 2+3+3+1 {
			t.Errorf("%d audit rows of invitations, want 5 of the good ones and 4 of the refused", n)
		}
	})
	t.Run("ST-SUP-RC27-OC22-T03 An invitation, a change of roles and a removal need a recent sign-in, and a withdrawal and the leaving do not", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		kept := f.invited(t, "ann", "kept", `"editor"`)
		for _, age := range []int64{16 * 60, -1} {
			f.signedIn.Store(age)
			for route, body := range map[string]string{"POST /stego/invitations": `{"roles":["editor"]}`, "POST /stego/members/roles": personBody("bob", `"manager"`),
				"POST /stego/members/remove": personBody("bob", "")} {
				w := f.do(t, "ann", route, "old", body)
				if w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), `error="insufficient_user_authentication", max_age="900"`) ||
					!strings.Contains(w.Body.String(), authn.ErrorCodeSignInNotRecent) {
					t.Errorf("%s with a sign-in of %d s answered %d %v %s", route, age, w.Code, w.Header(), w.Body)
				}
			}
			// A person with no right hears that, and is not sent to sign in.
			f.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "POST /stego/invitations", "old", `{"roles":["editor"]}`)
		}
		if got := f.listed(t); got != "ann=admin bob=editor" {
			t.Errorf("the refused changes left %q", got)
		}
		f.must(t, http.StatusOK, `"state":"withdrawn"`, "ann", "POST /stego/invitations/"+kept.ID+"/withdraw", "w", "")
		f.must(t, http.StatusOK, team, "bob", "POST /stego/members/leave", "l", "")
	})
	t.Run("ST-SUP-RC27-OC22-T04 A withdrawn invitation admits nobody, and only who may give its roles withdraws it", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "cid", `"manager"`)
		of := f.invited(t, "ann", "k-1", `"manager"`)
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", "POST /stego/invitations/"+of.ID+"/withdraw", "w-1", "")
		f.must(t, http.StatusOK, `"state":"withdrawn"`, "ann", "POST /stego/invitations/"+of.ID+"/withdraw", "w-2", "{}")
		f.must(t, http.StatusOK, `"state":"withdrawn"`, "ann", "POST /stego/invitations/"+of.ID+"/withdraw", "w-3", "")
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+of.Secret+`"}`)
		for _, id := range []string{"x", "00000000-0000-4000-8000-000000000000"} {
			f.must(t, http.StatusNotFound, ErrorCodeDenied, "ann", "POST /stego/invitations/"+id+"/withdraw", "w-4", "")
		}
		if list := f.must(t, http.StatusOK, `"items":[]`, "ann", "GET /stego/invitations", "", ""); strings.Contains(list, of.ID) {
			t.Errorf("the withdrawn invitation is in the list: %s", list)
		}
	})
}

func TestAcceptance(t *testing.T) {
	t.Run("ST-SUP-RC27-OC23-T01 A signed-in person with the secret joins with its roles, and each other secret gets one answer", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		made := f.invited(t, "ann", "k-1", `"editor","manager"`)
		f.signedIn.Store(-1) // The acceptance needs no recent sign-in.
		w := f.do(t, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		if w.Code != http.StatusOK || w.Body.String() != `{"tenant_id":"team"}` || w.Header().Get(authz.RevocationHeader) != string(authz.RevocationPending) || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("the acceptance answered %d %s with %v", w.Code, w.Body, w.Header())
		}
		f.provider.land(t)
		if got := f.listed(t); got != "ann=admin bob=editor+manager" {
			t.Fatalf("the members are %q", got)
		}
		f.must(t, http.StatusOK, `{"tenant_id":"team"}`, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		f.signedIn.Store(0)
		ended := f.invited(t, "ann", "k-2", `"editor"`)
		f.exec(`UPDATE public.stego_invitations SET expires_at = now() WHERE invitation_id = '` + ended.ID + `'`)
		answers := map[string]bool{}
		for _, secret := range []string{made.Secret, ended.Secret, "", "x", InvitationPrefix, strings.ToUpper(ended.Secret), InvitationPrefix + strings.Repeat("A", 43), made.Secret + "A"} {
			body := f.must(t, http.StatusNotFound, ErrorCodeInvitation, "cid", "POST /stego/invitations/accept", "", `{"secret":"`+secret+`"}`)
			var problem map[string]any
			if err := json.Unmarshal([]byte(body), &problem); err != nil {
				t.Fatal(err)
			}
			delete(problem, "timestamp")
			text, _ := json.Marshal(problem)
			answers[string(text)] = true
		}
		if len(answers) != 1 {
			t.Errorf("the causes have %d answers, want one: %v", len(answers), answers)
		}
		for _, body := range []string{``, `{"secret":1}`, `{"secret":"x","tenant_id":"team"}`} {
			f.must(t, http.StatusBadRequest, "", "cid", "POST /stego/invitations/accept", "", body)
		}
		open := f.invited(t, "ann", "k-3", `"editor"`)
		f.must(t, http.StatusConflict, ErrorCodeMemberExists, "ann", "POST /stego/invitations/accept", "", `{"secret":"`+open.Secret+`"}`)
		f.must(t, http.StatusOK, team, "cid", "POST /stego/invitations/accept", "", `{"secret":"`+open.Secret+`"}`)
	})
	t.Run("ST-SUP-RP04-LC22-T05 The act that admits a person makes their account, one audit row and the tuples, and a refused act leaves nothing", func(t *testing.T) {
		f := newRolesFixture(t, func(s *MembersSpec) { s.MaxMembers = 3 })
		const accept = "POST /stego/invitations/accept"
		secret := func(made madeInvitation) string { return `{"secret":"` + made.Secret + `"}` }
		known := func(sub string) int {
			return f.count(`SELECT count(*) FROM public.stego_sign_ins WHERE subject = $1`, sub)
		}
		rows := func(sub string) int {
			return f.count(`SELECT count(*) FROM audit_event WHERE action = 'accept-invitation' AND actor_id = $1 AND resource_id = $1`, memberSubject(sub))
		}
		first := f.invited(t, "ann", "k-1", `"editor"`)
		spare := f.invited(t, "ann", "k-2", `"manager"`)
		f.must(t, http.StatusOK, team, "bob", accept, "", secret(first))
		if known("bob") != 1 || rows("bob") != 1 || !f.holds(t, memberSubject("bob"), "editor") {
			t.Fatalf("bob has %d accounts and %d audit rows", known("bob"), rows("bob"))
		}
		f.must(t, http.StatusOK, team, "bob", accept, "", secret(first))
		if rows("bob") != 1 {
			t.Error("the same request again wrote an audit row")
		}
		f.must(t, http.StatusNotFound, "", "cid", accept, "", secret(first))
		if known("cid") != 0 {
			t.Error("a refused acceptance made an account")
		}
		// An invitation that was open when ann removed bob does not bring bob back; it stays open for another person, and a
		// later one does.
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "k-3", personBody("bob", ""))
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "bob", accept, "", secret(spare))
		f.must(t, http.StatusOK, team, "cid", accept, "", secret(spare))
		f.must(t, http.StatusOK, team, "bob", accept, "", secret(f.invited(t, "ann", "k-4", `"editor"`)))
		if got := f.listed(t); got != "ann=admin bob=editor cid=manager" {
			t.Errorf("the members are %q", got)
		}
		f.must(t, http.StatusConflict, ErrorCodeMemberLimit, "dan", accept, "", secret(f.invited(t, "ann", "k-5", `"editor"`)))
		if known("dan") != 0 {
			t.Error("a full tenant made an account")
		}
	})
	t.Run("ST-SUP-RC27-OC23-T02 The secret is in no table, no log line and no stored answer", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		made := f.invited(t, "ann", "k-1", `"editor"`)
		f.must(t, http.StatusOK, team, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		f.must(t, http.StatusNotFound, "", "cid", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		random := strings.TrimPrefix(made.Secret, InvitationPrefix)
		rows, err := f.admin.QueryContext(f.ctx, `SELECT format('%I.%I', schemaname, tablename) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')`)
		if err != nil {
			t.Fatal(err)
		}
		defer rows.Close()
		var tables []string
		for rows.Next() {
			var table string
			if err := rows.Scan(&table); err != nil {
				t.Fatal(err)
			}
			tables = append(tables, table)
		}
		for _, table := range tables {
			// The text of a row shows a bytea in hexadecimal digits, so both forms are looked for.
			if n := f.count(`SELECT count(*) FROM `+table+` AS r WHERE strpos(r::text, $1) > 0 OR strpos(r::text, encode(convert_to($1, 'UTF8'), 'hex')) > 0`, random); n != 0 {
				t.Errorf("the table %s holds the secret", table)
			}
		}
		if len(tables) < 8 {
			t.Errorf("only the tables %v were read", tables)
		}
		for _, record := range f.logs.all() {
			line, _ := json.Marshal(record)
			if strings.Contains(string(line), random) || strings.Contains(record.Body().String(), random) {
				t.Errorf("a log line holds the secret: %s", line)
			}
		}
		// A refused acceptance leaves one counted line, with no person.
		f.lines(t, [4]string{AcceptCommand, "denied", ErrorCodeInvitation, ""})
	})
	t.Run("ST-SUP-RC27-OC23-T04 A full tenant and a full person get 409, and the invitation stays open", func(t *testing.T) {
		f := newRolesFixture(t, func(s *MembersSpec) { s.MaxMembers = 1 })
		made := f.invited(t, "ann", "k-1", `"editor"`)
		f.must(t, http.StatusConflict, ErrorCodeMemberLimit, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		f.must(t, http.StatusOK, made.ID, "ann", "GET /stego/invitations", "", "")
	})
}

func TestMembers(t *testing.T) {
	t.Run("ST-SUP-RC27-OC24-T01 A removed member is out on this replica at once and on another one within the age of its cache", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		f.must(t, http.StatusOK, "", "bob", "GET /stego/members", "", "")
		other, err := tenant.NewMembers(f.pool, "public", 200*time.Millisecond)
		if err != nil {
			t.Fatal(err)
		}
		bob := person(t, memberSubject("bob"))
		if _, err := other.Select(f.ctx, bob, "", team); err != nil {
			t.Fatal(err)
		}
		f.must(t, http.StatusOK, `"roles":[]`, "ann", "POST /stego/members/remove", "r-1", personBody("bob", ""))
		if w := f.do(t, "bob", "GET /stego/members", "", ""); w.Code != http.StatusForbidden {
			t.Errorf("after the removal this replica answered bob %d", w.Code)
		}
		if f.holds(t, memberSubject("bob"), "editor") {
			t.Error("the provider still holds the role of bob")
		}
		time.Sleep(250 * time.Millisecond)
		if _, err := other.Select(f.ctx, bob, "", team); !errors.Is(err, tenant.ErrNotMember) {
			t.Errorf("after the age of the cache the other replica gave %v", err)
		}
		// The replay gives the same answer, and the next call finds nobody.
		f.must(t, http.StatusOK, `"roles":[]`, "ann", "POST /stego/members/remove", "r-1", personBody("bob", ""))
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "ann", "POST /stego/members/remove", "r-2", personBody("bob", ""))
	})
	t.Run("ST-SUP-RC27-OC24-T02 Nobody raises themselves or another person above what they may give", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		f.join(t, "cid", `"manager"`)
		for _, change := range [][3]string{{"bob", "bob", `"editor","manager"`}, {"bob", "bob", `"admin"`}, {"cid", "cid", `"admin","manager"`}, {"cid", "bob", `"admin"`},
			{"cid", "bob", `"editor","manager"`}, {"bob", "ann", `"editor"`}} {
			f.must(t, http.StatusNotFound, ErrorCodeDenied, change[0], "POST /stego/members/roles", "k", personBody(change[1], change[2]))
		}
		if got := f.listed(t); got != "ann=admin bob=editor cid=manager" {
			t.Errorf("the refused changes left %q", got)
		}
		f.must(t, http.StatusOK, `"role":"admin"`, "ann", "POST /stego/members/roles", "k", personBody("cid", `"admin"`))
		if got := f.listed(t); got != "ann=admin bob=editor cid=admin" || f.holds(t, memberSubject("cid"), "manager") {
			t.Errorf("after the change the members are %q", got)
		}
		f.must(t, http.StatusOK, "", "cid", "POST /stego/members/roles", "k-2", personBody("ann", `"editor"`))
		if got := f.must(t, http.StatusOK, "", "ann", "GET /stego/members", "", ""); !strings.Contains(got, `"me":true`) || strings.Count(got, `"me":true`) != 1 {
			t.Errorf("the list does not mark the caller: %s", got)
		}
	})
	t.Run("ST-SUP-RC27-OC24-T03 A manager neither takes the admin role nor removes who holds it", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "cid", `"manager"`)
		f.join(t, "bob", `"editor"`)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k-1", personBody("bob", `"admin","editor"`))
		for route, body := range map[string]string{"POST /stego/members/remove": personBody("bob", ""), "POST /stego/members/roles": personBody("bob", `"editor"`)} {
			f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", route, "k", body)
		}
		if got := f.listed(t); got != "ann=admin bob=admin+editor cid=manager" {
			t.Errorf("the refused changes left %q", got)
		}
	})
	t.Run("ST-SUP-RC27-OC24-T04 The last administrator stays, and a person who is no member and a bad request are refused", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		f.must(t, http.StatusConflict, ErrorCodeLastAdmin, "ann", "POST /stego/members/remove", "k", personBody("ann", ""))
		f.must(t, http.StatusConflict, ErrorCodeLastAdmin, "ann", "POST /stego/members/roles", "k", personBody("ann", `"editor"`))
		f.must(t, http.StatusConflict, ErrorCodeLastAdmin, "ann", "POST /stego/members/leave", "k", "")
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "ann", "POST /stego/members/roles", "k", personBody("eve", `"editor"`))
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "bob", "POST /stego/members/roles", "k", personBody("eve", `"editor"`))
		for _, person := range []string{"", "ann", memberSubject("bob"), strings.ToUpper(accounttest.ID(memberIssuer, "bob")), "{" + accounttest.ID(memberIssuer, "bob") + "}"} {
			f.must(t, http.StatusBadRequest, AccountField, "ann", "POST /stego/members/remove", "k", `{"account":"`+person+`"}`)
		}
		f.must(t, http.StatusBadRequest, RolesField, "ann", "POST /stego/members/roles", "k", personBody("bob", `"operator"`))
		f.must(t, http.StatusBadRequest, "", "ann", "POST /stego/members/remove", "k", `{"account":"x","tenant_id":"other"}`)
		if got := f.listed(t); got != "ann=admin bob=editor" {
			t.Errorf("the refused changes left %q", got)
		}
	})
	t.Run("ST-SUP-RC27-OC24-T05 The list comes in pages for who may see it, with a cursor of the caller only", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		var page struct {
			Items []struct {
				Person       string
				InvitationID string    `json:"invitation_id"`
				MemberSince  time.Time `json:"member_since"`
			}
			Next string
		}
		if err := json.Unmarshal([]byte(f.must(t, http.StatusOK, "", "bob", "GET /stego/members?limit=1", "", "")), &page); err != nil || len(page.Items) != 1 || page.Next == "" {
			t.Fatalf("the first page is %+v, %v", page, err)
		}
		next := page.Next
		page.Next = ""
		f.must(t, http.StatusBadRequest, ErrorCodeInvalid, "ann", "GET /stego/members?limit=1&cursor="+next, "", "")
		if err := json.Unmarshal([]byte(f.must(t, http.StatusOK, "", "bob", "GET /stego/members?limit=1&cursor="+next, "", "")), &page); err != nil || len(page.Items) != 1 || page.Next != "" || page.Items[0].MemberSince.IsZero() {
			t.Errorf("the second page is %+v, %v", page, err)
		}
		for _, limit := range []string{"0", "201", "x"} {
			f.must(t, http.StatusBadRequest, ErrorCodeInvalid, "ann", "GET /stego/members?limit="+limit, "", "")
		}
	})
	t.Run("ST-SUP-RC27-OC25-T01 A person leaves the tenant and loses each role, and a request that names a person is refused", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor","manager"`)
		of := f.invited(t, "bob", "k-1", `"editor"`)
		f.must(t, http.StatusBadRequest, "", "bob", "POST /stego/members/leave", "k-2", personBody("ann", ""))
		f.must(t, http.StatusOK, `{"tenant_id":"team"}`, "bob", "POST /stego/members/leave", "k-3", "")
		if got := f.listed(t); got != "ann=admin" || f.holds(t, memberSubject("bob"), "editor") || f.holds(t, memberSubject("bob"), "manager") {
			t.Errorf("after bob left the members are %q", got)
		}
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "cid", "POST /stego/invitations/accept", "", `{"secret":"`+of.Secret+`"}`)
	})
	t.Run("ST-SUP-RC27-OC26-T01 Each change writes one audit row of the tenant with the caller and the roles before and after", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		made := f.invited(t, "ann", "k-1", `"editor"`)
		f.must(t, http.StatusOK, team, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		f.must(t, http.StatusOK, team, "bob", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k-2", personBody("bob", `"manager"`))
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k-2", personBody("bob", `"manager"`))
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "k-3", personBody("bob", ""))
		withdrawn := f.invited(t, "ann", "k-4", `"editor"`)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/invitations/"+withdrawn.ID+"/withdraw", "k-5", "")
		f.join(t, "cid", `"editor"`)
		f.must(t, http.StatusOK, "", "cid", "POST /stego/members/leave", "k-6", "")
		for _, want := range []struct {
			action, actor, resource, before, after string
			rows                                   int
		}{
			{InviteCommand, "ann", "invitation:" + made.ID, "", `["editor"]`, 1},
			{AcceptCommand, "bob", "member:" + memberSubject("bob"), "", `["editor"]`, 1},
			{SetRolesCommand, "ann", "member:" + memberSubject("bob"), `["editor"]`, `["manager"]`, 1},
			{RemoveMemberCommand, "ann", "member:" + memberSubject("bob"), `["manager"]`, `[]`, 1},
			{WithdrawCommand, "ann", "invitation:" + withdrawn.ID, "", "", 1},
			{LeaveCommand, "cid", "member:" + memberSubject("cid"), `["editor"]`, `[]`, 1},
		} {
			if n := f.count(`SELECT count(*) FROM audit_event WHERE tenant_id = $1 AND action = $2 AND actor_id = $3 AND resource_type || ':' || resource_id = $4
				AND coalesce(replace(before ->> 'roles', ' ', ''), '') = $5 AND coalesce(replace(after ->> 'roles', ' ', ''), '') = $6 AND outcome = $7`,
				team, want.action, memberSubject(want.actor), want.resource, want.before, want.after, string(audit.OutcomeOK)); n != want.rows {
				t.Errorf("%d audit rows of %s with %q and %q, want %d", n, want.action, want.before, want.after, want.rows)
			}
		}
	})
}

func TestMemberRaces(t *testing.T) {
	t.Run("ST-SUP-RP04-LC15-T07 A caller who loses the role between the decision and the lock changes nothing", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "cid", `"editor","manager"`)
		f.join(t, "bob", `"editor"`)
		var once sync.Once
		take := func(string) {
			once.Do(func() {
				// The role goes from the list, and the delete of its tuple still waits for the relay.
				f.exec(`DELETE FROM public.stego_member_roles WHERE role = 'manager'`)
			})
		}
		for route, body := range map[string]string{"POST /stego/invitations": `{"roles":["editor"]}`, "POST /stego/members/remove": personBody("bob", "")} {
			once = sync.Once{}
			f.exec(`INSERT INTO public.stego_member_roles VALUES ('team', '` + memberSubject("cid") + `', 'manager') ON CONFLICT DO NOTHING`)
			f.decided = take
			f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", route, "k", body)
			f.decided = nil
		}
		if n := f.count(`SELECT count(*) FROM public.stego_invitations WHERE accepted_by IS NULL`); n != 0 {
			t.Errorf("%d invitations were made", n)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T08 A member who gets a stronger role between the decision and the lock is not removed by a weaker one", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "cid", `"manager"`)
		f.join(t, "bob", `"editor"`)
		var once sync.Once
		f.decided = func(string) {
			once.Do(func() {
				f.exec(`INSERT INTO public.stego_member_roles VALUES ('team', '` + memberSubject("bob") + `', 'admin')`)
			})
		}
		f.must(t, http.StatusNotFound, ErrorCodeDenied, "cid", "POST /stego/members/remove", "k", personBody("bob", ""))
		if n := f.count(`SELECT count(*) FROM public.stego_members WHERE person = $1`, memberSubject("bob")); n != 1 {
			t.Error("bob was removed")
		}
	})
	t.Run("ST-SUP-RC27-OC21-T09 The operator sets the administrators and keeps who has another role, and a Retire ends each role", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor"`)
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k-1", personBody("bob", `"admin","editor"`))
		of := f.invited(t, "bob", "k-2", `"editor"`)
		f.want(t, http.StatusOK, "", "op", "POST /stego/tenants/"+team+"/admins", "k-3", adminsBody("", "ann", "dan"))
		f.provider.land(t)
		if got := f.listed(t); got != "ann=admin bob=editor dan=admin" || f.holds(t, memberSubject("bob"), "admin") {
			t.Errorf("after the change of the operator the members are %q", got)
		}
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "cid", "POST /stego/invitations/accept", "", `{"secret":"`+of.Secret+`"}`)
		open := f.invited(t, "ann", "k-4", `"editor"`)
		f.want(t, http.StatusOK, "retired", "op", "POST /stego/tenants/"+team+"/retire", "k-5", "")
		f.provider.land(t)
		for sub, role := range map[string]string{"ann": "admin", "bob": "editor", "dan": "admin"} {
			if f.holds(t, memberSubject(sub), role) {
				t.Errorf("after the Retire %s still holds %s", sub, role)
			}
		}
		if n := f.count(`SELECT (SELECT count(*) FROM public.stego_member_roles) + (SELECT count(*) FROM public.stego_invitations WHERE accepted_by IS NULL)`); n != 0 {
			t.Errorf("after the Retire %d roles and open invitations are left", n)
		}
		f.must(t, http.StatusNotFound, ErrorCodeInvitation, "cid", "POST /stego/invitations/accept", "", `{"secret":"`+open.Secret+`"}`)
	})
	t.Run("ST-SUP-RP04-LC15-T09 A provider or a database that cannot answer gives 503 and changes nothing", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.decision.setFail(func(string) error { return context.DeadlineExceeded })
		f.must(t, http.StatusServiceUnavailable, "undecided", "ann", "POST /stego/invitations", "k-1", `{"roles":["editor"]}`)
		f.decision.setFail(nil)
		if n := f.count(`SELECT count(*) FROM public.stego_invitations`); n != 0 {
			t.Errorf("%d invitations were made", n)
		}
	})
	t.Run("ST-SUP-RC27-OC24-T08 After a removal whose COMMIT has an outcome that nobody knows, the replica reads the list again", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "eda", `"editor"`)
		if _, err := f.members.Select(f.ctx, f.principal(t, "eda"), "", team); err != nil {
			t.Fatal(err)
		}
		f.exec(`CREATE FUNCTION public.fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'broken'; END $$`,
			`CREATE CONSTRAINT TRIGGER fail_commit AFTER DELETE ON public.stego_members DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_commit()`)
		f.must(t, http.StatusInternalServerError, "", "ann", "POST /stego/members/remove", "k-9", personBody("eda", ""))
		// The delete stands for a server that kept the change.
		f.exec(`DROP TRIGGER fail_commit ON public.stego_members`, `DELETE FROM public.stego_members WHERE person = '`+memberSubject("eda")+`'`)
		if _, err := f.members.Select(f.ctx, f.principal(t, "eda"), "", team); !errors.Is(err, tenant.ErrNotMember) {
			t.Errorf("after the failed COMMIT the removed person got %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T11 A role that left the declaration ends at the provider when the list takes it from a person", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		f.join(t, "bob", `"editor","manager"`)
		f.join(t, "cid", `"editor","manager"`)
		// Another part of the service holds cid back, with a relation that no list of the members knows.
		f.provider.mu.Lock()
		for tuple := range maps.Clone(f.provider.tuples) {
			if before, ok := strings.CutSuffix(tuple, "#manager@"+memberSubject("cid")); ok {
				f.provider.tuples[before+"#suspended@"+memberSubject("cid")] = true
			}
		}
		f.provider.mu.Unlock()
		next := f.spec
		next.Roles = maps.Clone(next.Roles)
		delete(next.Roles, "manager")
		next.Former = []string{"manager", "suspended"}
		f.release(t, next)
		if got := f.listed(t); got != "ann=admin bob=editor+manager cid=editor+manager" || !f.holds(t, memberSubject("bob"), "manager") {
			t.Fatalf("after the release the members are %q", got)
		}
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/roles", "k-1", personBody("bob", `"editor"`))
		f.must(t, http.StatusOK, "", "ann", "POST /stego/members/remove", "k-2", personBody("cid", ""))
		if f.holds(t, memberSubject("bob"), "manager") || f.holds(t, memberSubject("cid"), "manager") || f.holds(t, memberSubject("cid"), "editor") {
			t.Error("a role of the release before is left at the provider")
		}
		if !f.holds(t, memberSubject("bob"), "editor") || !f.holds(t, memberSubject("cid"), "suspended") {
			t.Error("the change took a relation that it did not name")
		}
		made := f.invited(t, "ann", "k-3", `"editor"`)
		f.must(t, http.StatusOK, "", "cid", "POST /stego/invitations/accept", "", `{"secret":"`+made.Secret+`"}`)
		for _, sub := range []string{"bob", "cid"} {
			f.must(t, http.StatusNotFound, ErrorCodeDenied, sub, "POST /stego/invitations", "k-4", `{"roles":["editor"]}`)
		}
		if got := f.listed(t); got != "ann=admin bob=editor cid=editor" {
			t.Errorf("at the end the members are %q", got)
		}
	})
	t.Run("ST-SUP-RC27-OC24-T06 A spec that lacks a part serves nothing", func(t *testing.T) {
		f := newRolesFixture(t, nil)
		var good MembersSpec
		newRolesFixture(t, func(s *MembersSpec) { good = *s })
		for name, change := range map[string]func(*MembersSpec){
			"no accounts":        func(s *MembersSpec) { s.Accounts = nil },
			"no resource type":   func(s *MembersSpec) { s.ResourceType = "" },
			"no permission":      func(s *MembersSpec) { s.Permission = "" },
			"no view":            func(s *MembersSpec) { s.View = "" },
			"no recent sign-in":  func(s *MembersSpec) { s.Recent = nil },
			"no list":            func(s *MembersSpec) { s.Members = nil },
			"no cursors":         func(s *MembersSpec) { s.Cursors = nil },
			"a short life":       func(s *MembersSpec) { s.Life = time.Minute },
			"a long life":        func(s *MembersSpec) { s.Life = 8 * 24 * time.Hour },
			"no open invitation": func(s *MembersSpec) { s.OpenInvitations = 0 },
			"too many members":   func(s *MembersSpec) { s.MaxMembers = 10_001 },
			"no admin role":      func(s *MembersSpec) { s.AdminRelation = "" },
			"only the admin role": func(s *MembersSpec) {
				s.Roles = map[string]MemberRole{"admin": s.Roles["admin"]}
			},
			"a role with no giver": func(s *MembersSpec) { s.Roles = map[string]MemberRole{"admin": s.Roles["admin"], "editor": {}} },
			"a relation of the runtime": func(s *MembersSpec) {
				s.Roles = map[string]MemberRole{"admin": s.Roles["admin"], "worker_sync": {GivenBy: "manage_members"}}
			},
		} {
			spec := good
			change(&spec)
			if _, err := ServeMembers(f.rt, spec); err == nil {
				t.Errorf("a spec with %s was served", name)
			}
		}
	})
}
