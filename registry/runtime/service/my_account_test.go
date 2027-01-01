package service

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"google.golang.org/grpc/metadata"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestSignInDemand(t *testing.T) {
	t.Run("ST-SUP-RC27-OC34-T06 A change of the sign-ins needs the recent sign-in that the declaration demands for the members", func(t *testing.T) {
		if within, proof := signInDemand(nil); within != 15*time.Minute || proof != authn.SignInByAuthTime {
			t.Errorf("a service with no members demands %s by %s", within, proof)
		}
		if within, proof := signInDemand(&MemberRoles{SignInWithin: time.Hour, SignInProof: authn.SignInByIssueTime}); within != time.Hour || proof != authn.SignInByIssueTime {
			t.Errorf("a service with members demands %s by %s, want what it declares", within, proof)
		}
	})
}

func TestMyAccount(t *testing.T) {
	ctx := context.Background()
	endpoint, spiceKey := startSpiceDB(t)
	spice := SpiceDB{Endpoint: endpoint, Key: spiceKey, InsecureLoopback: true}
	f := newFixture(t)
	provisioning := &Provisioning{ResourceType: "service", Provision: "provision", Retire: "retire", AdminRelation: "admin",
		ProvisionRoute: "POST /api/v1/stego/tenants", RetireRoute: "POST /api/v1/stego/tenants/{tenantId}/retire",
		AdminsRoute: "POST /api/v1/stego/tenants/{tenantId}/admins", MyTenantsRoute: "GET /api/v1/stego/my-tenants"}
	job := f.migration(nil)
	job.Parts.Provisioning = provisioning
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, job); err != nil {
		t.Fatal(err)
	}
	microsoft, google := authntest.NewServer(t), authntest.NewServer(t)
	keys := map[string]*authntest.Key{"microsoft": authntest.NewKey(t, "k1"), "google": authntest.NewKey(t, "k1")}
	microsoft.Publish(keys["microsoft"])
	google.Publish(keys["google"])
	issuers := map[string]string{"microsoft": microsoft.Issuer("/m"), "google": google.Issuer("/g")}
	declared := parts(nil, new(int))
	declared.Provisioning, declared.Workers.TenantSchema = provisioning, "stego"
	svc, err := New(ctx, Settings{DatabaseURL: f.runtimeURL(), SpiceDB: spice, CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0",
		Providers: []SignInProvider{{Name: "microsoft", Issuer: issuers["microsoft"], Audience: "todo", CAFile: microsoft.CAFile(t)},
			{Name: "google", Issuer: issuers["google"], Audience: "todo", CAFile: google.CAFile(t)}}}, declared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	db, err := sql.Open("pgx", f.database)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	exec := func(t *testing.T, statement string, args ...any) {
		t.Helper()
		if _, err := db.ExecContext(ctx, statement, args...); err != nil {
			t.Fatal(err)
		}
	}
	exec(t, "INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')")

	router := http.NewServeMux()
	read, add, detach := svc.MyAccount()
	const base = "/api/v1/stego/my-account"
	router.Handle("GET "+base, read)
	router.Handle("POST "+base+"/sign-ins", add)
	router.Handle("POST "+base+"/sign-ins/{signInId}/detach", detach)
	// seen is the caller that a handler of the service has.
	var seen authn.Identity
	router.HandleFunc("GET /api/v1/orders", func(_ http.ResponseWriter, r *http.Request) { seen, _ = authn.FromContext(r.Context()) })
	served := svc.RoutedMiddleware(router, router)

	token := func(provider, subject string, age time.Duration, change ...func(map[string]any)) string {
		claims := authntest.Claims(issuers[provider], "todo", subject, time.Now())
		claims["email"], claims["email_verified"] = "ann@acme.example", true
		if age >= 0 {
			claims["auth_time"] = time.Now().Add(-age).Unix()
		}
		for _, c := range change {
			c(claims)
		}
		return authntest.Mint(t, authntest.Header("k1"), claims, keys[provider])
	}
	type signIn struct {
		ID, Issuer, Name string
		Works            bool
		ThisOne          bool `json:"this_one"`
	}
	type answer struct {
		Account *string
		SignIns []signIn   `json:"sign_ins"`
		Until   *time.Time `json:"change_until"`
		MaxAge  int        `json:"sign_in_max_age"`
		Code    string
	}
	send := func(t *testing.T, method, path, credential, body string) (int, answer, *httptest.ResponseRecorder) {
		t.Helper()
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+credential)
		w := httptest.NewRecorder()
		served.ServeHTTP(w, r)
		var a answer
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
			t.Fatalf("%s %s gave %d with no JSON: %s", method, path, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "ann") && w.Code < 300 {
			t.Errorf("the answer holds a claim of the person: %s", w.Body)
		}
		if w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s %s may be cached", method, path)
		}
		return w.Code, a, w
	}
	attach := func(t *testing.T, credential, added string) (int, answer) {
		t.Helper()
		body, _ := json.Marshal(map[string]string{"token": added})
		code, a, _ := send(t, http.MethodPost, base+"/sign-ins", credential, string(body))
		return code, a
	}
	person := func(t *testing.T, provider, subject string) string {
		t.Helper()
		tx, err := svc.pool.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		id, err := svc.Accounts().Ensure(ctx, tx, issuers[provider], subject)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		return id
	}
	// caller gives what a handler and a gRPC call of t1 see of the token, or the status of the refusal.
	caller := func(t *testing.T, credential string) (int, authn.Identity, string) {
		t.Helper()
		seen = authn.Identity{}
		r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
		r.Header.Set("Authorization", "Bearer "+credential)
		r.Header.Set(tenant.Header, "t1")
		w := httptest.NewRecorder()
		served.ServeHTTP(w, r)
		bound, err := svc.Authenticate(metadata.NewIncomingContext(ctx, metadata.Pairs(tenant.MetadataKey, "t1")), "Bearer "+credential)
		if err != nil {
			return w.Code, seen, ""
		}
		b, err := command.BindIdentity(bound, "user")
		if err != nil {
			t.Fatal(err)
		}
		return w.Code, seen, b.Principal.Subject().String()
	}

	t.Run("ST-SUP-RC27-OC34-T01 A person changes from one provider to another, and stays the same person with the same tenant", func(t *testing.T) {
		ann := person(t, "microsoft", "ann-m")
		exec(t, "INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:' || $1, 't1')", ann)
		of, at := token("microsoft", "ann-m", 0), token("google", "ann-g", 0)
		// The same address joins nothing: the sign-in at Google opens no account.
		if code, a, _ := send(t, http.MethodGet, base, at, ""); code != http.StatusOK || a.Account != nil || len(a.SignIns) != 0 {
			t.Fatalf("a sign-in with no account got %d %+v", code, a)
		}
		if code, _, _ := caller(t, at); code != http.StatusForbidden {
			t.Fatalf("a sign-in with no account reached the tenant: %d", code)
		}
		code, a := attach(t, of, at)
		if code != http.StatusCreated || a.Account == nil || *a.Account != ann || len(a.SignIns) != 2 || a.SignIns[0].Name != "microsoft" ||
			a.SignIns[1].Name != "google" || a.SignIns[1].Issuer != issuers["google"] || !a.SignIns[0].ThisOne || a.SignIns[1].ThisOne || !a.SignIns[1].Works {
			t.Fatalf("the addition gave %d %+v", code, a)
		}
		if code, again := attach(t, of, at); code != http.StatusOK || len(again.SignIns) != 2 {
			t.Errorf("the same addition again gave %d %+v", code, again)
		}
		first, second := a.SignIns[0].ID, a.SignIns[1].ID
		for credential, used := range map[string]string{of: first, at: second} {
			code, id, bound := caller(t, credential)
			got, _ := id.Account()
			with, _ := id.SignIn()
			if code != http.StatusOK || got != ann || with != used {
				t.Errorf("a handler sees %d, the account %q and the sign-in %q, want %s and %s", code, got, with, ann, used)
			}
			if bound != "user:"+ann {
				t.Errorf("a call is bound to %s, want the account %s", bound, ann)
			}
		}
		// Microsoft goes: with the sign-in at Google, which the person uses now.
		code, a, _ = send(t, http.MethodPost, base+"/sign-ins/"+first+"/detach", at, "")
		if code != http.StatusOK || len(a.SignIns) != 1 || a.SignIns[0].ID != second {
			t.Fatalf("the end of the first sign-in gave %d %+v", code, a)
		}
		if code, _, _ := caller(t, of); code != http.StatusForbidden {
			t.Errorf("the sign-in that was taken off got %d, want 403", code)
		}
		if code, id, _ := caller(t, at); code != http.StatusOK {
			t.Errorf("the other sign-in got %d with %v", code, id)
		}
		code, a, _ = send(t, http.MethodPost, base+"/sign-ins/"+second+"/detach", at, "")
		if code != http.StatusConflict || a.Code != ErrorCodeLastSignIn {
			t.Errorf("the end of the last sign-in gave %d %q", code, a.Code)
		}
	})
	t.Run("ST-SUP-RC27-OC34-T02 A sign-in is added only when both are good and recent", func(t *testing.T) {
		person(t, "microsoft", "bob")
		good, other := token("microsoft", "bob", 0), token("google", "bob-g", 0)
		old, none := 16*time.Minute, time.Duration(-1)
		foreign := authntest.Mint(t, authntest.Header("k1"), authntest.Claims(issuers["google"], "todo", "bob-g", time.Now()), keys["microsoft"])
		for name, c := range map[string]struct {
			by, added string
			status    int
			code      string
		}{
			"the first is old":                      {token("microsoft", "bob", old), other, http.StatusUnauthorized, authn.ErrorCodeSignInNotRecent},
			"the first does not say":                {token("microsoft", "bob", none), other, http.StatusUnauthorized, authn.ErrorCodeSignInNotRecent},
			"the first opens no account":            {token("microsoft", "nobody", 0), other, http.StatusConflict, ErrorCodeNoAccount},
			"the second is old":                     {good, token("google", "bob-g", old), http.StatusBadRequest, ErrorCodeSignInOld},
			"the second does not say":               {good, token("google", "bob-g", none), http.StatusBadRequest, ErrorCodeSignInOld},
			"the second has another key":            {good, foreign, http.StatusBadRequest, ErrorCodeSignInRefused},
			"the second is for another application": {good, token("google", "bob-g", 0, func(c map[string]any) { c["aud"] = "other" }), http.StatusBadRequest, ErrorCodeSignInRefused},
			"the second has another issuer":         {good, token("google", "bob-g", 0, func(c map[string]any) { c["iss"] = "https://other.example" }), http.StatusBadRequest, ErrorCodeSignInRefused},
			"the second is no token":                {good, "bob@acme.example", http.StatusBadRequest, ErrorCodeSignInRefused},
		} {
			if code, a := attach(t, c.by, c.added); code != c.status || a.Code != c.code {
				t.Errorf("%s: got %d %q, want %d %q", name, code, a.Code, c.status, c.code)
			}
		}
		for _, body := range []string{"", "{}", `{"token":""}`, `{"token":"x","account":"y"}`, `{"token":"x"} {}`, `{"token":"` + strings.Repeat("x", authn.MaxTokenBytes+2048) + `"}`} {
			if code, a, _ := send(t, http.MethodPost, base+"/sign-ins", good, body); code != http.StatusBadRequest || a.Code != "invalid" {
				t.Errorf("a body of %d bytes gave %d %q", len(body), code, a.Code)
			}
		}
		if _, a, _ := send(t, http.MethodGet, base, good, ""); len(a.SignIns) != 1 {
			t.Errorf("a refused addition left %+v", a.SignIns)
		}
	})
	t.Run("ST-SUP-RC27-OC34-T07 A person learns before a change whether they must sign in again", func(t *testing.T) {
		person(t, "microsoft", "dana")
		for name, c := range map[string]struct {
			by   string
			left time.Duration
		}{
			"a sign-in of 5 minutes ago":  {token("microsoft", "dana", 5*time.Minute), 10 * time.Minute},
			"a sign-in that is too old":   {token("microsoft", "dana", 16*time.Minute), 0},
			"a sign-in that does not say": {token("microsoft", "dana", -1), 0},
			"a sign-in with no account":   {token("microsoft", "not-dana", 0), 0},
		} {
			code, a, _ := send(t, http.MethodGet, base, c.by, "")
			if code != http.StatusOK || a.MaxAge != 900 || (a.Until == nil) != (c.left == 0) {
				t.Errorf("%s: got %d with %v and %d", name, code, a.Until, a.MaxAge)
				continue
			}
			if a.Until != nil && (time.Until(*a.Until)-c.left).Abs() > 30*time.Second {
				t.Errorf("%s: a change is possible until %v", name, a.Until)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC34-T03 The sign-in of another person in use is not taken, and nobody ends the sign-in of another", func(t *testing.T) {
		person(t, "microsoft", "carl")
		by := token("microsoft", "carl", 0)
		member, operator := person(t, "google", "member"), person(t, "google", "operator")
		empty := person(t, "google", "empty")
		exec(t, "INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:' || $1, 't1')", member)
		relations, err := svc.provider.RelationsOf(ctx, "service")
		if err != nil || len(relations) == 0 {
			t.Fatalf("the schema of the test has the relations %v, %v", relations, err)
		}
		conn, err := DialSpiceDB(spice)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		// The tests of the package share one SpiceDB, so the grant ends with this one.
		grant := func(operation v1.RelationshipUpdate_Operation) {
			if _, err := v1.NewPermissionsServiceClient(conn).WriteRelationships(ctx, &v1.WriteRelationshipsRequest{
				Updates: []*v1.RelationshipUpdate{{Operation: operation, Relationship: &v1.Relationship{
					Resource: &v1.ObjectReference{ObjectType: "service", ObjectId: declared.Service}, Relation: relations[len(relations)-1],
					Subject: &v1.SubjectReference{Object: &v1.ObjectReference{ObjectType: "user", ObjectId: operator}}}}}}); err != nil {
				t.Fatal(err)
			}
		}
		grant(v1.RelationshipUpdate_OPERATION_TOUCH)
		defer grant(v1.RelationshipUpdate_OPERATION_DELETE)
		for _, subject := range []string{"member", "operator"} {
			if code, a := attach(t, by, token("google", subject, 0)); code != http.StatusConflict || a.Code != ErrorCodeSignInTaken {
				t.Errorf("the sign-in of the %s gave %d %q", subject, code, a.Code)
			}
		}
		if code, a := attach(t, by, token("google", "empty", 0)); code != http.StatusCreated || len(a.SignIns) != 2 {
			t.Errorf("the sign-in of an account that nothing hangs on gave %d %+v", code, a)
		}
		if code, a, _ := send(t, http.MethodGet, base, token("google", "empty", 0), ""); code != http.StatusOK || a.Account == nil || *a.Account == empty {
			t.Errorf("the sign-in that moved opens %+v", a.Account)
		}
		_, a, _ := send(t, http.MethodGet, base, token("google", "member", 0), "")
		for name, id := range map[string]string{"of another person": a.SignIns[0].ID, "of nobody": "11111111-1111-4111-8111-111111111111", "that is no ID": "x"} {
			if code, _, _ := send(t, http.MethodPost, base+"/sign-ins/"+id+"/detach", by, ""); code != http.StatusNotFound {
				t.Errorf("the end of a sign-in %s gave %d, want 404", name, code)
			}
		}
		if code, a, _ := send(t, http.MethodPost, base+"/sign-ins/"+a.SignIns[0].ID+"/detach", token("google", "member", 16*time.Minute), ""); code != http.StatusUnauthorized || a.Code != authn.ErrorCodeSignInNotRecent {
			t.Errorf("an old sign-in ended one: %d %q", code, a.Code)
		}
	})
	t.Run("ST-SUP-RC27-OC34-T04 A change writes one line with the opaque IDs only, and a failed read is no refusal", func(t *testing.T) {
		person(t, "microsoft", "dora")
		var lines bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&lines, nil)))
		defer slog.SetDefault(previous)
		by := token("microsoft", "dora", 0)
		if code, a := attach(t, by, token("google", "dora-g", 0)); code != http.StatusCreated {
			t.Fatalf("the addition gave %d %q", code, a.Code)
		}
		if n := strings.Count(lines.String(), SignInChangedEvent); n != 1 || strings.Contains(lines.String(), "dora") || strings.Contains(lines.String(), "acme") {
			t.Errorf("the change wrote %d lines: %s", n, lines.String())
		}
		exec(t, "ALTER FUNCTION stego.stego_sign_ins_of(uuid) RENAME TO away")
		defer exec(t, "ALTER FUNCTION stego.away(uuid) RENAME TO stego_sign_ins_of")
		if code, a, w := send(t, http.MethodGet, base, by, ""); code != http.StatusInternalServerError || a.Code != "internal" || strings.Contains(w.Body.String(), "stego_") {
			t.Errorf("a failed read gave %d %s", code, w.Body)
		}
	})
}
