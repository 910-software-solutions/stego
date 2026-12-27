package command

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// openFixture is a command runtime with the opening of a tenant, the Provision and the Retire of an operator, and a
// verifier whose tenant claim is claim.
type openFixture struct {
	*env
	rt       *Runtime
	verifier *authn.Verifier
	handler  http.Handler
	signing  *authntest.Key
}

const openPermission, openService = "open_tenant", "UNQUALIFIED service:orders"

func newOpenFixture(t *testing.T, claim string, perHour int) *openFixture {
	t.Helper()
	e := newEnv(t)
	migration, err := tenant.Migration("public", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	e.exec(migration)
	rt := e.runtime(func(c *Config) { c.Entities = nil })
	gate, err := tenant.NewGate(e.pool, "public", tenant.MaxGateAge)
	if err != nil {
		t.Fatal(err)
	}
	gate.KeepNoAbsent()
	spec := TenantSpec{ResourceType: "service", Permission: openPermission, Schema: "public", SubjectType: "user",
		Changed: gate.Forget, Active: gate.Active, AdminRelation: "admin", TrustedIssuers: []string{"https://issuer.example"}}
	open, err := ServeOpenTenant(rt, OpenSpec{TenantSpec: spec, PerHour: perHour})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /stego/my-tenants", open)
	for route, action := range map[string]tenant.RequestAction{"POST /stego/tenants": tenant.ProvisionAction, "POST /stego/tenants/{tenantId}/retire": tenant.RetireAction} {
		s := spec
		s.Action, s.Permission = action, string(action)
		h, err := ServeTenant(rt, s)
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle(route, h)
	}
	signing := authntest.NewKey(t, "k1")
	keys, err := authn.ParseKeys(authntest.Document(signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS", Keys: keys, TenantClaim: claim})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	// Each person may open a tenant, as with service:orders#opener@user:*, and nobody holds another permission.
	e.decision.setAllow(func(_, action, resource string) bool { return action == openPermission && resource == openService })
	t.Cleanup(func() { e.decision.setAllow(nil) })
	return &openFixture{env: e, rt: rt, verifier: verifier, handler: verifier.Middleware(mux), signing: signing}
}

// send posts body to path as the person sub, whose token also holds the claim tenant, with the idempotency key key.
func (f *openFixture) send(t *testing.T, sub, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	claims := authntest.Claims("https://issuer.example", "orders", sub, time.Now())
	claims["tenant"] = "org-of-" + sub
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), claims, f.signing))
	if key != "" {
		r.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

func (f *openFixture) open(t *testing.T, sub, key string) *httptest.ResponseRecorder {
	t.Helper()
	return f.send(t, sub, "/stego/my-tenants", key, "")
}

// answer gives the status, the code and the tenant ID of an answer.
func answer(t *testing.T, w *httptest.ResponseRecorder) (int, string, string) {
	t.Helper()
	var body struct {
		Code     string `json:"code"`
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("the answer %d %q is no JSON: %v", w.Code, w.Body, err)
	}
	return w.Code, body.Code, body.TenantID
}

// left counts what the calls left of a tenant: its row in the tenant list, its audit rows, its keys and its tuples.
func (f *openFixture) left(sub string) [4]int {
	return [4]int{f.count(`SELECT count(*) FROM public.stego_tenants WHERE tenant_id = $1`, sub),
		f.count(`SELECT count(*) FROM audit_event WHERE tenant_id = $1`, sub),
		f.count(`SELECT count(*) FROM idempotency_keys WHERE tenant_id = $1`, sub),
		f.count(`SELECT count(*) FROM stego_outbox.messages WHERE tenant_id = $1 AND destination = 'authz'`, sub)}
}

func TestOpenTenant(t *testing.T) {
	encoded := func(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
	t.Run("ST-SUP-RC27-OC19-T02 Twenty calls of one person at one time open one tenant with that person as its one administrator", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		codes := make([]int, 20)
		var wg sync.WaitGroup
		for i := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				codes[i] = f.open(t, "ann", "k-"+strconv.Itoa(i)).Code
			}()
		}
		wg.Wait()
		slices.Sort(codes)
		if codes[0] != http.StatusCreated || codes[1] != http.StatusConflict || codes[19] != http.StatusConflict {
			t.Fatalf("the calls answered %v, want one 201 and 409 for each other", codes)
		}
		if n := f.count(`SELECT count(*) FROM public.stego_tenants`); n != 1 {
			t.Fatalf("the tenant list holds %d tenants, want one", n)
		}
		f2 := provisioningFixture{e: f.env}
		want := "touch service:" + encoded("ann") + "/" + encoded("orders") + "#admin@user:" + encoded("https://issuer.example") + "|" + encoded("ann")
		if got := f2.tuples(t, "ann"); !slices.Equal(got, []string{want}) {
			t.Fatalf("the opening staged %v, want only %s", got, want)
		}
		if n := f.count(`SELECT count(*) FROM audit_event WHERE tenant_id = 'ann' AND action = $1 AND outcome = 'ok' AND resource_id = 'ann' AND actor_id LIKE 'user:%|' || $2`, OpenTenantCommand, encoded("ann")); n != 1 {
			t.Fatalf("%d audit rows of the opening with the person as the actor, want one", n)
		}
		// A second person gets a tenant of their own, and no grant in the first.
		if status, _, id := answer(t, f.open(t, "bob", "k-0")); status != http.StatusCreated || id != "bob" {
			t.Fatalf("bob got %d with the tenant %q, want 201 with their own", status, id)
		}
		if got := f2.tuples(t, "ann"); len(got) != 1 {
			t.Fatalf("the opening of bob changed the tuples of ann: %v", got)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T03 A replay of the key gives the stored answer and makes nothing, and another key is 409", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 1)
		first := f.open(t, "ann", "k-1")
		if status, _, id := answer(t, first); status != http.StatusCreated || id != "ann" || first.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("the opening answered %d with the tenant %q and %v", status, id, first.Header())
		}
		before := f.left("ann")
		// The hour is full now: the owner of a listed tenant still gets the stored answer and the 409. An empty body and
		// {} are one request.
		again := f.send(t, "ann", "/stego/my-tenants", "k-1", " {} ")
		if again.Code != http.StatusCreated || again.Body.String() != first.Body.String() || again.Header().Get("Idempotent-Replayed") != "true" {
			t.Fatalf("the replay answered %d %s %v, want the stored answer", again.Code, again.Body, again.Header())
		}
		if f.left("ann") != before {
			t.Fatalf("the replay left %v, want %v", f.left("ann"), before)
		}
		if status, code, _ := answer(t, f.open(t, "ann", "k-2")); status != http.StatusConflict || code != ErrorCodeProvisioned {
			t.Fatalf("a second opening answered %d %s, want 409 %s", status, code, ErrorCodeProvisioned)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T04 A retired tenant stays closed, also for its own person", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the opening answered %d %s", w.Code, w.Body)
		}
		f.decision.setAllow(func(_, action, resource string) bool { return resource == openService })
		if w := f.send(t, "op", "/stego/tenants/ann/retire", "k-r", ""); w.Code != http.StatusOK {
			t.Fatalf("the Retire answered %d %s", w.Code, w.Body)
		}
		if status, code, _ := answer(t, f.open(t, "ann", "k-2")); status != http.StatusConflict || code != ErrorCodeRetired {
			t.Fatalf("the opening of a retired tenant answered %d %s, want 409 %s", status, code, ErrorCodeRetired)
		}
		if n := f.count(`SELECT count(*) FROM public.stego_tenants WHERE tenant_id = 'ann' AND retired_at IS NOT NULL`); n != 1 {
			t.Fatal("the retired tenant is open again")
		}
	})

	t.Run("ST-SUP-RC27-OC19-T05 A person whose tenant claim is not their subject opens nothing", func(t *testing.T) {
		f := newOpenFixture(t, "tenant", 100)
		w := f.open(t, "ann", "k-1")
		if status, code, _ := answer(t, w); status != http.StatusNotFound || code != ErrorCodeDenied {
			t.Fatalf("the opening of the tenant of an organization answered %d %s, want 404 %s", status, code, ErrorCodeDenied)
		}
		if n := f.count(`SELECT count(*) FROM public.stego_tenants`); n != 0 || f.left("org-of-ann") != [4]int{} || f.rt.UnlistedOutcomes() != 1 {
			t.Fatalf("the refused opening left %d tenants, %v and %d counted lines, want only one line", n, f.left("org-of-ann"), f.rt.UnlistedOutcomes())
		}
	})

	t.Run("ST-SUP-RC27-OC19-T06 A stop before the commit leaves no tenant, grant, key or audit row, and a retry opens the tenant", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		f.exec(`CREATE FUNCTION public.refuse_open() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the test refuses the commit of the opening'; END $$`,
			`CREATE CONSTRAINT TRIGGER refuse_open AFTER INSERT ON public.stego_tenants DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION public.refuse_open()`)
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusInternalServerError {
			t.Fatalf("the opening whose COMMIT fails answered %d, want 500", w.Code)
		}
		if f.left("ann") != [4]int{} {
			t.Fatalf("the failed opening left %v (tenants, audit rows, keys, tuples), want nothing", f.left("ann"))
		}
		f.exec("DROP TRIGGER refuse_open ON public.stego_tenants", "DROP FUNCTION public.refuse_open()")
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the retry answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T01 A full hour answers 503 tenant.open_busy with Retry-After and a warn line with no person", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 2)
		var logs bytes.Buffer
		previous := slog.Default()
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		defer slog.SetDefault(previous)
		for _, sub := range []string{"ann", "bob"} {
			if w := f.open(t, sub, "k-1"); w.Code != http.StatusCreated {
				t.Fatalf("the opening of %s answered %d %s", sub, w.Code, w.Body)
			}
		}
		f.exec(`UPDATE public.stego_tenants SET provisioned_at = now() - interval '45 minutes' WHERE tenant_id = 'ann'`)
		w := f.open(t, "mallory", "k-1")
		status, code, _ := answer(t, w)
		after, _ := strconv.Atoi(w.Header().Get("Retry-After"))
		if status != http.StatusServiceUnavailable || code != ErrorCodeOpenBusy || after < 14*60 || after > 15*60 {
			t.Fatalf("the third opening of the hour answered %d %s with Retry-After %d, want 503 %s and about 900", status, code, after, ErrorCodeOpenBusy)
		}
		if f.left("mallory") != [4]int{} {
			t.Fatalf("the held back opening left %v, want nothing", f.left("mallory"))
		}
		text := logs.String()
		if strings.Count(text, OpenBusyEvent) != 1 || !strings.Contains(text, `"per_hour":2`) || !strings.Contains(text, `"level":"WARN"`) ||
			strings.Contains(text, "mallory") || strings.Contains(text, encoded("mallory")) {
			t.Fatalf("the log of the held back opening is %s", text)
		}
		// The first tenant leaves the hour, and there is room again.
		f.exec(`UPDATE public.stego_tenants SET provisioned_at = now() - interval '61 minutes' WHERE tenant_id = 'ann'`)
		if w := f.open(t, "mallory", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the opening after the hour answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T08 The grant to open a tenant provisions and retires no tenant, and the opening decides no other permission", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the opening answered %d %s", w.Code, w.Body)
		}
		for path, body := range map[string]string{"/stego/tenants": `{"tenant_id":"bob","admins":[{"subject":"ann"}]}`, "/stego/tenants/ann/retire": ""} {
			if w := f.send(t, "ann", path, "k-2", body); w.Code != http.StatusNotFound {
				t.Errorf("%s by a person who may open a tenant answered %d %s, want 404", path, w.Code, w.Body)
			}
		}
		// An operator with no grant to open a tenant opens none.
		f.decision.setAllow(func(_, action, resource string) bool { return action != openPermission })
		if w := f.open(t, "op", "k-3"); w.Code != http.StatusNotFound {
			t.Errorf("the opening of an operator who may only provision answered %d %s, want 404", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T10 A body with a member is 400, whatever it names, and so is a call with no key", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		for _, body := range []string{`{"tenant_id":"bob"}`, `{"tenant_id":"ann"}`, `{"admins":[{"subject":"bob"}]}`, `{"x":null}`, `[]`, `null`, `"bob"`, `{} {}`, `{`} {
			if w := f.send(t, "ann", "/stego/my-tenants", "k-1", body); w.Code != http.StatusBadRequest {
				t.Errorf("the body %s answered %d %s, want 400", body, w.Code, w.Body)
			}
		}
		if w := f.open(t, "ann", ""); w.Code != http.StatusBadRequest {
			t.Errorf("a call with no Idempotency-Key answered %d, want 400", w.Code)
		}
		// A verified identity with no tenant claim names no tenant that can open, as on each other route.
		if w := newOpenFixture(t, "", 100).open(t, "ann", "k-1"); w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), ErrorCodeNotProvisioned) {
			t.Errorf("an identity with no tenant claim answered %d %s, want 403 %s", w.Code, w.Body, ErrorCodeNotProvisioned)
		}
		if n := f.count(`SELECT count(*) FROM public.stego_tenants`); n != 0 {
			t.Errorf("the refused calls left %d tenants, want none", n)
		}
		// The three names that a request can send select nothing.
		w := f.send(t, "ann", "/stego/my-tenants?tenant_id=bob&tenant=bob", "k-2", "{}")
		if status, _, id := answer(t, w); status != http.StatusCreated || id != "ann" {
			t.Errorf("a query parameter chose the tenant: %d %q", status, id)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T12 A lock wait that ends in the opening, after its first lock, answers so that a retry can pass and leaves nothing", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		// The key of the request is 409 as for each other command, whose wait for a key is a call that runs still.
		for table, want := range map[string]int{"idempotency_keys": http.StatusConflict, audit.RecordSchema + "." + audit.HeadsTable: http.StatusServiceUnavailable,
			"stego_outbox.messages": http.StatusServiceUnavailable} {
			tx, err := f.admin.Begin()
			if err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec("LOCK TABLE " + table + " IN EXCLUSIVE MODE"); err != nil {
				t.Fatal(err)
			}
			w := f.open(t, "ann", "k-1")
			if err := tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			if w.Code != want {
				t.Errorf("with %s locked, the opening answered %d %s, want %d", table, w.Code, w.Body, want)
			}
			if _, code, _ := answer(t, w); want == http.StatusServiceUnavailable && (code != ErrorCodeUnavailable || w.Header().Get("Retry-After") == "") {
				t.Errorf("with %s locked, the opening answered the code %q with Retry-After %q, want %s and a time", table, code, w.Header().Get("Retry-After"), ErrorCodeUnavailable)
			}
			if f.left("ann") != [4]int{} {
				t.Fatalf("with %s locked, the opening left %v (tenants, audit rows, keys, tuples), want nothing", table, f.left("ann"))
			}
		}
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the retry under the same key answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T05 A spec with no admin relation or no valid limit serves no opening", func(t *testing.T) {
		f := newOpenFixture(t, "sub", 100)
		good := TenantSpec{ResourceType: "service", Permission: openPermission, Schema: "public", SubjectType: "user", AdminRelation: "admin", TrustedIssuers: []string{"https://issuer.example"}}
		none := good
		none.AdminRelation = ""
		for name, spec := range map[string]OpenSpec{"no admin relation": {TenantSpec: none, PerHour: 1}, "no openings": {TenantSpec: good}, "too many openings": {TenantSpec: good, PerHour: MaxOpeningsPerHour + 1}} {
			if _, err := ServeOpenTenant(f.rt, spec); err == nil {
				t.Errorf("a spec with %s was taken", name)
			}
		}
	})
}
