package service

import (
	"context"
	"database/sql"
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
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const twoProviders = `
- name: first
  issuer: https://first.example/realms/a
  audience: api://todo
  subject_claim: oid
  algorithms: [ES256]
  roles_claim: realm_access.roles
  ca_file: /etc/stego/ca.pem
  company: tid
  company_domain: {email: email, verified: xms_edov}
- name: second
  issuer: https://second.example
  audience: "1234"
  accept_id_token: true
  keys_url: https://second.example/keys
`

// providerSettings gives the environment of a service with a list of providers, with the file of the text.
func providerSettings(t *testing.T, text string) {
	t.Helper()
	for name, value := range map[string]string{DatabaseURLSetting: "postgres://rt@db/app", DatabaseURLFileSetting: "", AudienceSetting: "", IssuerSetting: "",
		KeysURLSetting: "", KeysFileSetting: "", CAFileSetting: "", SpiceDBEndpointSetting: "127.0.0.1:50051", PublicURLSetting: "https://todo.example",
		SpiceDBKeyFileSetting: writeFile(t, "spicedb.key", []byte("key")), SpiceDBInsecureLoopbackSetting: "", SpiceDBCAFileSetting: "", VersionSetting: "",
		CursorKeyFileSetting: writeFile(t, "cursor.key", []byte(strings.Repeat("k", 32))), ExtraCursorKeyFileSetting: "",
		ProvidersFileSetting: writeFile(t, "providers.yaml", []byte(text))} {
		t.Setenv(name, value)
	}
}

func TestProviderList(t *testing.T) {
	list := Auth{Discovery: true, ProviderList: true, Component: "oidc-auth", Header: "X-Token"}

	t.Run("ST-SUP-RP14-LC24-T01 The file gives each provider its own settings", func(t *testing.T) {
		providerSettings(t, twoProviders)
		s, err := ReadSettings(list)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.issuers(); len(got) != 2 || got[0] != "https://first.example/realms/a" || got[1] != "https://second.example" || s.Issuer != "" {
			t.Fatalf("the issuers are %q beside %q", got, s.Issuer)
		}
		a, b := s.Providers[0].KeySource(), s.Providers[1].KeySource()
		if a.Issuer != "https://first.example/realms/a" || a.CAFile != "/etc/stego/ca.pem" || !a.Late || b.Issuer != "" || b.URL != "https://second.example/keys" {
			t.Errorf("the key sources are %+v and %+v", a, b)
		}
		trust := verifierSettings(s, Parts{}, []*authn.KeySet{nil, nil})
		if p := trust.Providers; len(p) != 2 || p[0].SubjectClaim != "oid" || p[0].Algorithms[0] != "ES256" || p[0].RoleClaim != "realm_access.roles" || p[0].AcceptIDToken ||
			p[1].SubjectClaim != "" || p[1].Algorithms != nil || p[1].RoleClaim != "" || !p[1].AcceptIDToken || trust.Header != "X-Token" || trust.Issuer != "" {
			t.Errorf("the verifier gets %+v", trust)
		}
		if p := trust.Providers; p[0].Company != "tid" || p[0].CompanyDomain != (authn.CompanyDomain{Email: "email", Verified: "xms_edov"}) || p[1].Company != "" || p[1].CompanyDomain != (authn.CompanyDomain{}) {
			t.Errorf("the companies of the verifier are %+v", p)
		}
		document, err := newSignInDocument(s.PublicURL, s.issuers(), s.Header)
		if want := `{"resource":"https://todo.example","authorization_servers":["https://first.example/realms/a","https://second.example"]}`; err != nil || string(document.body) != want {
			t.Errorf("the public document is %s, %v, want %s", document.body, err, want)
		}
	})

	t.Run("ST-SUP-RP14-LC24-T02 A list that is wrong is refused with the place and no value", func(t *testing.T) {
		entry := func(name, issuer, more string) string {
			return "- name: " + name + "\n  issuer: " + issuer + "\n  audience: a-" + secretValue + "\n" + more
		}
		good := entry("one", "https://one.example", "")
		many := ""
		for i := range authn.MaxProviders + 1 {
			many += entry("p"+string(rune('a'+i)), "https://"+string(rune('a'+i))+".example", "")
		}
		for name, c := range map[string]struct{ text, want string }{
			"an empty file":                  {"", "0 providers"},
			"an empty list":                  {"[]", "0 providers"},
			"too many":                       {many, "11 providers"},
			"no list":                        {"name: one", "no YAML list"},
			"no YAML":                        {"- {" + secretValue, "no YAML list"},
			"an unknown field":               {good + "  client_secret: " + secretValue + "\n", "at line 4"},
			"a field twice":                  {good + "  name: two\n", "no YAML list"},
			"two documents":                  {good + "---\n" + good, "more than one YAML document"},
			"no name":                        {"- issuer: https://one.example\n  audience: a", "provider 1"},
			"a name for a path":              {entry("../"+secretValue, "https://one.example", ""), "provider 1"},
			"one name twice":                 {good + entry("one", "https://two.example", ""), "the name of an earlier provider at the provider 2"},
			"one issuer twice":               {good + entry("two", "https://one.example", ""), "the issuer of an earlier provider at the provider 2"},
			"an http issuer":                 {good + entry("two", "http://"+secretValue, ""), "provider 2 of the list: the issuer"},
			"no audience":                    {"- name: one\n  issuer: https://one.example", "provider 1 of the list: the audience"},
			"an email as the subject":        {entry("one", "https://one.example", "  subject_claim: email\n"), "provider 1 of the list: the subject claim"},
			"an algorithm with a shared key": {entry("one", "https://one.example", "  algorithms: [HS256]\n"), "provider 1 of the list: an algorithm"},
			"an address with no proof":       {entry("one", "https://one.example", "  company_domain: {email: email}\n"), "provider 1 of the list: the company domain"},
			"two forms of a company":         {entry("one", "https://one.example", "  company_domain: {claim: hd, only: corp.com}\n"), "provider 1 of the list: the company domain"},
			"an unknown part of a company":   {entry("one", "https://one.example", "  company_domain: {trusted: true}\n"), "at line"},
			"two key sources":                {entry("one", "https://one.example", "  keys_url: https://a\n  keys_file: /a\n"), "both keys_url and keys_file"},
			"a CA file for a key file":       {entry("one", "https://one.example", "  ca_file: /a\n  keys_file: /a\n"), "not for a keys_file"},
		} {
			providerSettings(t, c.text)
			_, err := ReadSettings(list)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), ProvidersFileSetting) || strings.Contains(err.Error(), secretValue) {
				t.Errorf("%s gave %v, want a refusal with %q and no value", name, err, c.want)
			}
			if stage := StartStage(err); stage != "service.start.setting.oidc-auth."+ProvidersFileSetting {
				t.Errorf("%s gave the stage %q", name, stage)
			}
		}
		for _, name := range []string{IssuerSetting, AudienceSetting, KeysURLSetting, KeysFileSetting, CAFileSetting} {
			providerSettings(t, good)
			t.Setenv(name, secretValue)
			if _, err := ReadSettings(list); err == nil || !strings.Contains(err.Error(), name) || strings.Contains(err.Error(), secretValue) {
				t.Errorf("%s beside the list gave %v, want a refusal that names it", name, err)
			}
		}
		providerSettings(t, good)
		t.Setenv(ProvidersFileSetting, "")
		if _, err := ReadSettings(list); err == nil || !strings.Contains(err.Error(), ProvidersFileSetting) {
			t.Errorf("no file gave %v", err)
		}
	})

	t.Run("ST-SUP-RP14-LC24-T03 A subject alone names a person only when there is one provider", func(t *testing.T) {
		providerSettings(t, twoProviders)
		if issuer, err := soleIssuer(list); !errors.Is(err, errManyIssuers) || issuer != "" {
			t.Errorf("two providers gave %q, %v", issuer, err)
		}
		if _, err := grantPersons(listText{setting: OperatorsSetting, text: `[{"subject":"ann"}]`}, list, false); err == nil || !strings.Contains(err.Error(), "name the issuer of each person") {
			t.Errorf("an operator with no issuer gave %v", err)
		}
		if persons, err := grantPersons(listText{setting: OperatorsSetting, text: `[{"subject":"ann","issuer":"https://second.example"}]`}, list, false); err != nil || len(persons) != 1 {
			t.Errorf("an operator with an issuer gave %v, %v", persons, err)
		}
		providerSettings(t, "- {name: one, issuer: 'https://one.example', audience: a}")
		if issuer, err := soleIssuer(list); err != nil || issuer != "https://one.example" {
			t.Errorf("one provider gave %q, %v", issuer, err)
		}
	})
}

func TestProviderListBrowser(t *testing.T) {
	t.Run("ST-SUP-RP14-LC24-T07 The API takes a list with browser clients, and refuses a client that cannot work", func(t *testing.T) {
		list := Auth{Discovery: true, ProviderList: true, Component: "oidc-auth"}
		read := func(more, client string) error {
			providerSettings(t, "- name: one\n  issuer: https://one.example\n  audience: "+secretValue+"\n"+more+"  browser: "+client+"\n")
			_, err := ReadSettings(list)
			return err
		}
		const good = "{client_id: web, client_secret_file: /none, scopes: [email, 'api://todo/.default']}"
		if err := read("", good); err != nil {
			t.Errorf("a good client, whose secret the API cannot read, gave %v", err)
		}
		if err := read("  accept_id_token: true\n", "{client_id: "+secretValue+", client_secret_file: /none}"); err != nil {
			t.Errorf("a client whose identity token the API takes gave %v", err)
		}
		for name, c := range map[string]struct{ more, client, want string }{
			"no client ID":           {"", "{client_secret_file: /none}", "client_id"},
			"a client ID of two":     {"", "{client_id: a " + secretValue + ", client_secret_file: /none}", "client_id"},
			"no secret":              {"", "{client_id: web}", "client_secret_file"},
			"a secret in the file":   {"", "{client_id: web, client_secret: " + secretValue + "}", "no provider has"},
			"no discovery document":  {"  keys_url: https://one.example/keys\n", good, "no discovery document"},
			"another client's token": {"  accept_id_token: true\n", good, "not the audience"},
			"openid twice":           {"", "{client_id: web, client_secret_file: /none, scopes: [openid]}", "scope"},
			"two scopes in one":      {"", "{client_id: web, client_secret_file: /none, scopes: ['a b']}", "scope"},
			"a scope twice":          {"", "{client_id: web, client_secret_file: /none, scopes: [a, a]}", "scope"},
			"too many scopes":        {"", "{client_id: web, client_secret_file: /none, scopes: [a, b, c, d, e, f, g, h]}", "scopes"},
		} {
			if err := read(c.more, c.client); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), secretValue) {
				t.Errorf("%s gave %v, want a refusal with %q and no value", name, err, c.want)
			}
		}
	})
}

func TestProviderListService(t *testing.T) {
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
	here, away := authntest.NewServer(t), authntest.NewServer(t)
	hereKey, awayKey := authntest.NewKey(t, "k1"), authntest.NewKey(t, "k1")
	here.Publish(hereKey)
	away.Fail(http.StatusServiceUnavailable)
	providers := []SignInProvider{{Name: "here", Issuer: here.Issuer("/here"), Audience: "todo", CAFile: here.CAFile(t)},
		{Name: "away", Issuer: away.Issuer("/away"), Audience: "todo", CAFile: away.CAFile(t)}}
	start := func(providers ...SignInProvider) (*Service, error) {
		declared := parts(nil, new(int))
		declared.Provisioning, declared.Workers.TenantSchema = provisioning, "stego"
		return New(ctx, Settings{DatabaseURL: f.runtimeURL(), Providers: providers, SpiceDB: spice,
			CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}, declared)
	}

	t.Run("ST-SUP-RP14-LC24-T04 A service starts with one provider away, and each person is known by their own provider", func(t *testing.T) {
		svc, err := start(providers...)
		if err != nil {
			t.Fatalf("a provider that is away stopped the start: %v", err)
		}
		t.Cleanup(func() { _ = svc.Close() })
		token := func(issuer string, key *authntest.Key) string {
			return "Bearer " + authntest.Mint(t, authntest.Header("k1"), authntest.Claims(issuer, "todo", "ann", time.Now()), key)
		}
		get := func(credential string) int {
			r := httptest.NewRequest(http.MethodGet, "/api/v1/orders", nil)
			r.Header.Set("Authorization", credential)
			r.Header.Set(tenant.Header, "t1")
			w := httptest.NewRecorder()
			svc.Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(w, r)
			return w.Code
		}
		call := func(credential string) codes.Code {
			_, err := svc.Authenticate(metadata.NewIncomingContext(ctx, metadata.Pairs(tenant.MetadataKey, "t1")), credential)
			return status.Code(err)
		}
		// Both providers name a person ann: they are two people, and each needs their own place in the tenant.
		tx, err := svc.pool.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback()
		first, err := svc.Accounts().Ensure(ctx, tx, providers[0].Issuer, "ann")
		if err != nil {
			t.Fatal(err)
		}
		second, err := svc.Accounts().Ensure(ctx, tx, providers[1].Issuer, "ann")
		if err != nil || first == second {
			t.Fatalf("the two people have the accounts %s and %s, %v", first, second, err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		db, err := sql.Open("pgx", f.database)
		if err != nil {
			t.Fatal(err)
		}
		defer db.Close()
		for _, statement := range []string{"INSERT INTO stego.stego_tenants (tenant_id) VALUES ('t1')", "INSERT INTO stego.stego_members (person, tenant_id) VALUES ('user:" + first + "', 't1')"} {
			if _, err := db.ExecContext(ctx, statement); err != nil {
				t.Fatal(err)
			}
		}
		ofHere, ofAway := token(providers[0].Issuer, hereKey), token(providers[1].Issuer, awayKey)
		if code := get(ofHere); code != http.StatusOK {
			t.Errorf("the member got %d while the other provider is away, want 200", code)
		}
		if code, rpc := get(ofAway), call(ofAway); code != http.StatusServiceUnavailable || rpc != codes.Unavailable {
			t.Errorf("a person of the provider that is away got %d and %v, want 503 and UNAVAILABLE", code, rpc)
		}
		if code := get(token(providers[0].Issuer, awayKey)); code != http.StatusUnauthorized {
			t.Errorf("a token of one provider that the key of the other signed got %d, want 401", code)
		}
	})
	t.Run("ST-SUP-RP14-LC24-T05 A service with no provider that works does not start", func(t *testing.T) {
		svc, err := start(providers[1])
		if err == nil {
			_ = svc.Close()
			t.Fatal("the service started")
		}
		if stage := StartStage(err); stage != "service.start.authn.discovery" && stage != "service.start.authn.keys" {
			t.Errorf("the refusal %v has the stage %q", err, stage)
		}
	})
}
