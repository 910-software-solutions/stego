package service

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const memberIssuer = "https://issuer.example"

func memberSubject(sub string) string {
	encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	return "user:" + encode(memberIssuer) + "|" + encode(sub)
}

func memberProvisioning() *Provisioning {
	return &Provisioning{ResourceType: "service", Provision: "provision", Retire: "retire", AdminRelation: "admin",
		ProvisionRoute: "POST /api/v1/stego/tenants", RetireRoute: "POST /api/v1/stego/tenants/{tenantId}/retire",
		AdminsRoute: "POST /api/v1/stego/tenants/{tenantId}/admins", MyTenantsRoute: "GET /api/v1/stego/my-tenants",
		Open: "open_tenant", OpenRoute: "POST /api/v1/stego/my-tenants", OpenPerHour: 100, OpenPerPerson: 1}
}

// memberService is a service whose tenancy source is membership, on a database that its migration job made and a real
// SpiceDB.
type memberService struct {
	*Service
	db      *sql.DB
	signing *authntest.Key
	router  *http.ServeMux
	handler http.Handler
	served  int
}

func newMemberService(t *testing.T) *memberService {
	t.Helper()
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	job := f.migration(nil)
	job.Parts.TenantClaim, job.Parts.Membership, job.Parts.Provisioning = "", &Membership{}, memberProvisioning()
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, job); err != nil {
		t.Fatal(err)
	}
	s := &memberService{signing: authntest.NewKey(t, "k1"), router: http.NewServeMux()}
	calls := 0
	declared := parts(nil, &calls)
	declared.TenantClaim, declared.Membership, declared.Provisioning, declared.Workers.TenantSchema = "", &Membership{}, memberProvisioning(), "public"
	var err error
	if s.Service, err = New(context.Background(), Settings{DatabaseURL: f.runtimeURL(), Issuer: memberIssuer, Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(s.signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if s.db, err = sql.Open("pgx", f.database); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.db.Close() })
	provision, retire := s.TenantRoutes()
	p := memberProvisioning()
	s.router.Handle(p.ProvisionRoute, provision)
	s.router.Handle(p.RetireRoute, retire)
	s.router.Handle(p.AdminsRoute, s.TenantAdmins())
	s.router.Handle(p.MyTenantsRoute, s.MyTenants())
	s.router.Handle(p.OpenRoute, s.OpenTenant())
	// A tenant route answers the tenant that a command binds.
	s.router.HandleFunc("GET /api/v1/orders", func(w http.ResponseWriter, r *http.Request) {
		s.served++
		b, err := command.BindIdentity(r.Context(), "user")
		if err != nil {
			t.Errorf("a request behind the tenant check was not bound: %v", err)
		}
		_, _ = w.Write([]byte(b.Tenant.ID()))
	})
	s.handler = s.RoutedMiddleware(s.router, s.router)
	return s
}

// member makes sub a member of the tenant id, which it makes when the list does not hold it.
func (s *memberService) member(t *testing.T, id string, subs ...string) {
	t.Helper()
	if _, err := s.db.Exec("INSERT INTO stego_tenants (tenant_id) VALUES ($1) ON CONFLICT DO NOTHING", id); err != nil {
		t.Fatal(err)
	}
	for _, sub := range subs {
		if _, err := s.db.Exec("INSERT INTO stego_members (person, tenant_id) VALUES ($1, $2)", memberSubject(sub), id); err != nil {
			t.Fatal(err)
		}
	}
}

func (s *memberService) token(t *testing.T, sub string) string {
	t.Helper()
	return "Bearer " + authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "todo", sub, time.Now()), s.signing)
}

func (s *memberService) get(t *testing.T, sub, route string, tenants ...string) *httptest.ResponseRecorder {
	t.Helper()
	method, path, _ := strings.Cut(route, " ")
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("Authorization", s.token(t, sub))
	for _, id := range tenants {
		r.Header.Add(tenant.Header, id)
	}
	w := httptest.NewRecorder()
	s.handler.ServeHTTP(w, r)
	return w
}

func TestMemberGate(t *testing.T) {
	s := newMemberService(t)
	s.member(t, "t1", "ann", "bob")
	s.member(t, "t2", "bob")
	s.member(t, "gone", "ann")
	if _, err := s.db.Exec("UPDATE stego_tenants SET retired_at = now() WHERE tenant_id = 'gone'"); err != nil {
		t.Fatal(err)
	}
	const orders = "GET /api/v1/orders"
	refused := map[string]string{"the tenant of another person": "t2", "a tenant that does not exist": "t9", "a retired tenant": "gone",
		"another case": "T1", "the person": "ann", "SQL text": "t1'--", "two in one value": "t1,t2"}
	missing := map[string][]string{"no header": nil, "an empty one": {""}, "a space": {"t 1"}, "two tenants": {"t1", "t2"}, "the same twice": {"t1", "t1"},
		"no ASCII": {"t\u00e9"}, "256 bytes": {strings.Repeat("t", 256)}}
	t.Run("ST-SUP-RC27-OC11-T09 A tenant that is foreign, unknown, retired or forged gets one and the same answer, and reaches no handler", func(t *testing.T) {
		if w := s.get(t, "ann", orders, "t1"); w.Code != http.StatusOK || w.Body.String() != "t1" {
			t.Fatalf("the member got %d %s, want the tenant t1", w.Code, w.Body)
		}
		if w := s.get(t, "bob", orders, "t2"); w.Code != http.StatusOK || w.Body.String() != "t2" {
			t.Fatalf("the member of two tenants got %d %s, want the tenant t2", w.Code, w.Body)
		}
		served, first := s.served, ""
		for name, id := range refused {
			w := s.get(t, "ann", orders, id)
			if first == "" {
				first = w.Body.String()
			}
			if w.Code != http.StatusForbidden || w.Body.String() != first || !strings.Contains(first, `"code":"tenant.not_provisioned"`) || strings.Contains(first, id) {
				t.Errorf("%s got %d %s, want 403 as each other", name, w.Code, w.Body)
			}
		}
		if w := s.get(t, "stranger", orders, "t1"); w.Code != http.StatusForbidden || w.Body.String() != first {
			t.Errorf("a stranger got %d %s", w.Code, w.Body)
		}
		if s.served != served {
			t.Error("a refused request reached the handler")
		}
		if n := 0; s.db.QueryRow("SELECT count(*) FROM audit_event").Scan(&n) != nil || n != 0 {
			t.Errorf("the refused requests wrote %d audit rows", n)
		}
	})
	t.Run("ST-SUP-RC27-OC11-T10 A request that names no tenant, or not exactly one, is 400 and names the header, also for a person with one tenant", func(t *testing.T) {
		served := s.served
		for name, values := range missing {
			w := s.get(t, "ann", orders, values...)
			var problem struct{ Code, Detail, Type string }
			if err := json.Unmarshal(w.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if w.Code != http.StatusBadRequest || problem.Code != "tenant.required" || !strings.Contains(problem.Detail, "Stego-Tenant") ||
				!strings.HasSuffix(problem.Type, "tenant.required") && problem.Type != "about:blank" {
				t.Errorf("%s got %d %s, want 400 tenant.required with the header in its detail", name, w.Code, w.Body)
			}
		}
		if s.served != served {
			t.Error("a refused request reached the handler")
		}
	})
	t.Run("ST-SUP-RC27-OC11-T11 A gRPC call selects with stego-tenant and gets the same refusals", func(t *testing.T) {
		call := func(sub string, ids ...string) (context.Context, error) {
			md := metadata.MD{}
			md.Append(tenant.MetadataKey, ids...)
			return s.Authenticate(metadata.NewIncomingContext(context.Background(), md), s.token(t, sub))
		}
		ctx, err := call("ann", "t1")
		if err != nil {
			t.Fatal(err)
		}
		if b, err := command.BindIdentity(ctx, "user"); err != nil || b.Tenant.ID() != "t1" {
			t.Errorf("the call of the member is bound to %v, %v, want t1", b.Tenant, err)
		}
		for name, id := range refused {
			if _, err := call("ann", id); status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "tenant.not_provisioned" {
				t.Errorf("%s gave %v, want PERMISSION_DENIED", name, err)
			}
		}
		for name, values := range missing {
			_, err := call("ann", values...)
			if status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "tenant.required" || !strings.Contains(status.Convert(err).Proto().String(), "stego-tenant") {
				t.Errorf("%s gave %v, want INVALID_ARGUMENT with the key in its detail", name, err)
			}
		}
		if _, err := s.Authenticate(context.Background(), s.token(t, "ann")); status.Code(err) != codes.InvalidArgument {
			t.Errorf("a call with no metadata gave %v, want INVALID_ARGUMENT", err)
		}
	})
	t.Run("ST-SUP-RC27-OC11-T12 Each answer behind the tenant check carries Vary: Stego-Tenant, and an exempt route needs no header", func(t *testing.T) {
		for _, ids := range [][]string{{"t1"}, {"t2"}, nil} {
			if w := s.get(t, "ann", orders, ids...); w.Header().Get("Vary") != "Stego-Tenant" {
				t.Errorf("the answer %d for %v has the Vary %q", w.Code, ids, w.Header().Values("Vary"))
			}
		}
		for _, ids := range [][]string{nil, {"t2"}, {"a", "b"}} {
			if w := s.get(t, "ann", "GET /api/v1/stego/my-tenants", ids...); w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != `{"items":[{"tenant_id":"t1"}]}` {
				t.Errorf("the own tenants with the header %v are %d %s, want t1", ids, w.Code, w.Body)
			}
		}
		for _, route := range []string{"POST /api/v1/stego/tenants", "POST /api/v1/stego/tenants/t1/retire", "POST /api/v1/stego/tenants/t1/admins", "POST /api/v1/stego/my-tenants"} {
			// Each asks for its own Idempotency-Key, so the tenant check let the request through.
			if w := s.get(t, "ann", route); w.Code != http.StatusBadRequest || strings.Contains(w.Body.String(), "tenant.required") {
				t.Errorf("%s answered %d %s, want its own 400", route, w.Code, w.Body)
			}
		}
		s.router.HandleFunc("POST /api/v1/stego/{x}", func(http.ResponseWriter, *http.Request) { t.Error("another route under /stego/ is exempt") })
		for _, route := range []string{"POST /api/v1/stego/other", "GET /api/v1/orders"} {
			if w := s.get(t, "ann", route); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "tenant.required") {
				t.Errorf("%s answered %d %s, want tenant.required", route, w.Code, w.Body)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC11-T13 A list of members that cannot be read refuses each request, over HTTP and over gRPC", func(t *testing.T) {
		if _, err := s.db.Exec("ALTER FUNCTION stego_tenants_of(text) RENAME TO moved"); err != nil {
			t.Fatal(err)
		}
		served := s.served
		if w := s.get(t, "carl", orders, "t1"); w.Code != http.StatusInternalServerError || s.served != served {
			t.Errorf("the request answered %d %s, want 500 and no handler", w.Code, w.Body)
		}
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(tenant.MetadataKey, "t1"))
		if _, err := s.Authenticate(ctx, s.token(t, "dan")); status.Code(err) != codes.Internal {
			t.Errorf("the call gave %v, want INTERNAL", err)
		}
	})
}

func TestMembershipStart(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	signing := authntest.NewKey(t, "k1")
	start := func(t *testing.T, f *fixture, change func(*Parts)) error {
		t.Helper()
		calls := 0
		declared := parts(nil, &calls)
		declared.TenantClaim, declared.Membership, declared.Provisioning, declared.Workers.TenantSchema = "", &Membership{}, memberProvisioning(), "public"
		change(&declared)
		svc, err := New(context.Background(), Settings{DatabaseURL: f.runtimeURL(), Issuer: memberIssuer, Audience: "todo",
			KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
		if err == nil {
			_ = svc.Close()
		}
		return err
	}
	migrate := func(t *testing.T, f *fixture, issuer string, change func(*Parts)) (error, string) {
		t.Helper()
		job := f.migration(nil)
		change(job.Parts)
		var err error
		logs, _ := startCaptured(t, func() {
			err = Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice, MembersIssuer: PersonIssuer{person: issuer}}, job)
		})
		return err, logs
	}
	membership := func(fromSubject bool) func(*Parts) {
		return func(p *Parts) {
			p.TenantClaim, p.Membership, p.Provisioning = "", &Membership{FromSubject: fromSubject}, memberProvisioning()
		}
	}
	t.Run("ST-SUP-RP04-LC12-T11 A service with memberships does not start on a database without the list, and a service with a claim gets no such table", func(t *testing.T) {
		f := newFixture(t)
		if err, _ := migrate(t, f, "", func(*Parts) {}); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("pgx", f.database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var made int
		if err := db.QueryRow("SELECT (SELECT count(*) FROM pg_class WHERE relname IN ('stego_members', 'stego_openings')) + (SELECT count(*) FROM pg_proc WHERE proname IN" +
			" ('stego_tenants_of', 'stego_open_tenant', 'stego_set_admins', 'stego_end_members', 'stego_add_member', 'stego_member_room', 'stego_adopt_own'))").Scan(&made); err != nil || made != 0 {
			t.Errorf("the job of a service with a claim made %d objects of the list of members (%v)", made, err)
		}
		err = start(t, f, func(*Parts) {})
		if !errors.Is(err, ErrMigrationPending) || !strings.Contains(err.Error(), "stego_members") || StartStage(err) != "service.start.migration" {
			t.Fatalf("the start gave %v, want the refusal of a migration job that has not finished", err)
		}
		if err, _ := migrate(t, f, "", membership(false)); err != nil {
			t.Fatal(err)
		}
		if err := start(t, f, func(*Parts) {}); err != nil {
			t.Errorf("after the job the start gave %v", err)
		}
	})
	t.Run("ST-SUP-RP04-LC12-T12 The migration job of a service that fills the list from the subject claim gives each tenant its own person, and needs the issuer", func(t *testing.T) {
		f := newFixture(t)
		if err, _ := migrate(t, f, "", func(*Parts) {}); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("pgx", f.database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		if _, err := db.Exec("INSERT INTO stego_tenants (tenant_id) VALUES ('ann'), ('no header')"); err != nil {
			t.Fatal(err)
		}
		if err, _ := migrate(t, f, "", membership(true)); err == nil || !strings.Contains(err.Error(), "issuer") {
			t.Fatalf("a fill with no issuer gave %v", err)
		}
		err, logs := migrate(t, f, memberIssuer, membership(true))
		if err != nil {
			t.Fatal(err)
		}
		var person, id string
		if err := db.QueryRow("SELECT person, tenant_id FROM stego_members").Scan(&person, &id); err != nil || person != memberSubject("ann") || id != "ann" {
			t.Errorf("the one member is %q of %q (%v), want ann of ann", person, id, err)
		}
		if !strings.Contains(logs, MembersFilledEvent) || !strings.Contains(logs, `"filled":1`) || !strings.Contains(logs, `"left":1`) || strings.Contains(logs, "no header") {
			t.Errorf("the log of the fill is\n%s", logs)
		}
		if err := start(t, f, func(p *Parts) { p.Membership = &Membership{FromSubject: true} }); err != nil {
			t.Errorf("the start gave %v", err)
		}
		// The persons of the database have the IDs of another issuer, so the job writes no member (ST-SUP-RP14-LC18).
		if _, err := db.Exec("INSERT INTO " + tenant.PersonIssuerTable + " (issuer) VALUES ('https://idm.example/before') ON CONFLICT (only_row) DO UPDATE SET issuer = EXCLUDED.issuer"); err != nil {
			t.Fatal(err)
		}
		if err, _ := migrate(t, f, memberIssuer, membership(true)); err == nil || !strings.Contains(err.Error(), ReplacesSetting) {
			t.Errorf("a fill with the persons of another issuer gave %v, want a refusal that names %s", err, ReplacesSetting)
		}
		// After a move of the provider the persons keep the IDs of the first issuer (ST-SUP-RP13-LC25).
		moved := &Service{issuer: "https://idm.example/after", person: memberIssuer, parts: Parts{SubjectType: "user", Membership: &Membership{FromSubject: true}}}
		if id, ok := moved.ownTenant()(memberSubject("ann")); !ok || id != "ann" {
			t.Errorf("after a move of the provider the own tenant of ann is %q %t", id, ok)
		}
	})
	t.Run("ST-SUP-RP04-LC15-T10 A service with roles does not start on a database without them, and a service without them gets no such table", func(t *testing.T) {
		roles := func() *MemberRoles {
			return &MemberRoles{Permission: "manage_members", View: "see_members", Admin: "admin", Roles: map[string]command.MemberRole{
				"admin": {GivenBy: "manage_admins", Givers: []string{"admin"}}, "editor": {GivenBy: "manage_members", Givers: []string{"admin"}}},
				SignInWithin: 15 * time.Minute, SignInProof: authn.SignInByAuthTime, Life: time.Hour, OpenInvitations: 10, MaxMembers: 10}
		}
		with := func(change func(*MemberRoles)) func(*Parts) {
			return func(p *Parts) {
				membership(false)(p)
				p.Membership.Roles = roles()
				change(p.Membership.Roles)
			}
		}
		same := func(*MemberRoles) {}
		f := newFixture(t)
		if err, _ := migrate(t, f, "", membership(false)); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("pgx", f.database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		var made int
		if err := db.QueryRow("SELECT count(*) FROM pg_class WHERE relname IN ('stego_member_roles', 'stego_invitations')").Scan(&made); err != nil || made != 0 {
			t.Errorf("the job of a service with no roles made %d of their tables (%v)", made, err)
		}
		if err := start(t, f, with(same)); !errors.Is(err, ErrMigrationPending) || StartStage(err) != "service.start.migration" {
			t.Fatalf("the start gave %v, want the refusal of a migration job that has not finished", err)
		}
		if _, err := db.Exec("INSERT INTO stego_tenants (tenant_id) VALUES ('t1'); INSERT INTO stego_members (person, tenant_id) VALUES ('user:a', 't1')"); err != nil {
			t.Fatal(err)
		}
		if err, _ := migrate(t, f, "", with(same)); err != nil {
			t.Fatal(err)
		}
		var role string
		if err := db.QueryRow("SELECT string_agg(role, ' ') FROM stego_member_roles WHERE tenant_id = 't1' AND person = 'user:a'").Scan(&role); err != nil || role != "admin" {
			t.Errorf("the job gave the member of before the roles %q (%v), want admin", role, err)
		}
		// A pod of the release before, which has no roles, still starts on the new database.
		for name, change := range map[string]func(*Parts){"the roles": with(same), "no roles": membership(false)} {
			if err := start(t, f, change); err != nil {
				t.Errorf("after the job the start with %s gave %v", name, err)
			}
		}
		for name, change := range map[string]func(*MemberRoles){
			"another admin role":     func(m *MemberRoles) { m.Admin = "owner" },
			"no time of the sign-in": func(m *MemberRoles) { m.SignInWithin = 0 },
			"another proof":          func(m *MemberRoles) { m.SignInProof = "iat" },
			"no limit of the open":   func(m *MemberRoles) { m.OpenInvitations = 0 },
		} {
			if err := start(t, f, with(change)); err == nil {
				t.Errorf("roles with %s were served", name)
			}
		}
		if err := start(t, f, func(p *Parts) {
			with(same)(p)
			p.Provisioning.OpenerRelation = "editor"
		}); err == nil {
			t.Error("the relation that everyone may get was served as a role")
		}
	})
	t.Run("ST-SUP-RP04-LC12-T13 Parts state one tenancy source, and only a membership has its routes", func(t *testing.T) {
		f := newFixture(t)
		for name, change := range map[string]func(*Parts){
			"no source":                      func(p *Parts) { p.Membership = nil },
			"two sources":                    func(p *Parts) { p.TenantClaim = "org_id" },
			"no provisioning":                func(p *Parts) { p.Provisioning = nil },
			"a claim with the routes":        func(p *Parts) { p.Membership, p.TenantClaim = nil, "sub" },
			"no route of the administrators": func(p *Parts) { p.Provisioning.AdminsRoute = "" },
			"no route of the own tenants":    func(p *Parts) { p.Provisioning.MyTenantsRoute = "" },
			"another base path":              func(p *Parts) { p.Provisioning.MyTenantsRoute = "GET /stego/my-tenants" },
			"no admin relation":              func(p *Parts) { p.Provisioning.AdminRelation = "" },
			"no limit for a person":          func(p *Parts) { p.Provisioning.OpenPerPerson = 0 },
		} {
			calls := 0
			declared := parts(nil, &calls)
			membership(false)(&declared)
			change(&declared)
			err := declared.check()
			if err == nil && declared.Provisioning != nil {
				err = declared.Provisioning.check(declared.Membership != nil)
			}
			if name == "no limit for a person" {
				// The command runtime refuses it, once the service starts.
				if err != nil {
					t.Fatal(err)
				}
				if e, _ := migrate(t, f, "", membership(false)); e != nil {
					t.Fatal(e)
				}
				err = start(t, f, change)
			}
			if err == nil {
				t.Errorf("parts with %s were taken", name)
			}
		}
	})
	t.Run("ST-SUP-RP04-LC12-T07 The tenant of a person is their exact subject of the one issuer, and only when a header can carry it", func(t *testing.T) {
		own, person := ownTenantOf("user", memberIssuer), personOfTenant("user", memberIssuer)
		for _, id := range []string{"ann", "0b9d-1", "a|b"} {
			subject, err := person(id)
			if err != nil || subject != memberSubject(id) {
				t.Errorf("the person of %q is %q, %v", id, subject, err)
			}
			if back, ok := own(subject); !ok || back != id {
				t.Errorf("the tenant of %q is %q, %t", subject, back, ok)
			}
		}
		for _, id := range []string{"", "no header", "é", strings.Repeat("x", 256)} {
			if subject, err := person(id); err == nil {
				t.Errorf("the tenant %q has the person %q", id, subject)
			}
		}
		encode := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
		for _, subject := range []string{"", "user:ann", "group:" + strings.TrimPrefix(memberSubject("ann"), "user:"), "user:" + encode("https://other.example") + "|" + encode("ann"),
			memberSubject("ann") + "=", memberSubject("no header"), "user:" + encode(memberIssuer) + "|", strings.TrimSuffix(memberSubject("a"), "Q") + "R"} {
			if id, ok := own(subject); ok {
				t.Errorf("the subject %q has the tenant %q", subject, id)
			}
		}
	})
}
