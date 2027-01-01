package command

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	pgdriver "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/sealed"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestProvisioning(t *testing.T) {
	t.Run("ST-SUP-RC27-OC12-T07 A Retire deletes the counts of wrong attempts of the tenant in its transaction, and no count of another tenant", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.want(t, http.StatusCreated, "org-a", "op", "POST /stego/tenants", "k-1", adminsBody("org-a", "ann"))
		f.exec(`INSERT INTO stego.attempt_counts (tenant_id, counter, row_id, checks, failures) VALUES
  ('org-a', 'Wallet.pin', 'w1', 2, 3), ('org-a', 'Card.pin', 'c1', 1, 0), ('org-b', 'Wallet.pin', 'w1', 2, 3)`)
		counts := func(tenantID string) int {
			return f.count(`SELECT count(*) FROM stego.attempt_counts WHERE tenant_id = $1`, tenantID)
		}
		// A Retire whose COMMIT fails, after the hook ran the delete, rolls back with its delete: the counts stay with
		// the active tenant. A deferred constraint trigger on the tenant list refuses the retire of org-a at the
		// COMMIT (security review of PR #511, L2).
		f.exec(`CREATE FUNCTION public.refuse_retire() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the test refuses the commit of the retire'; END $$`,
			`CREATE CONSTRAINT TRIGGER refuse_retire AFTER UPDATE ON stego.stego_tenants DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW WHEN (NEW.tenant_id = 'org-a' AND NEW.retired_at IS NOT NULL) EXECUTE FUNCTION public.refuse_retire()`)
		if got, _ := f.send(t, "op", "POST /stego/tenants/org-a/retire", "k-2", ""); got < 500 || counts("org-a") != 2 {
			t.Fatalf("the Retire whose COMMIT fails answered %d and left %d counts of org-a, want 5xx and 2", got, counts("org-a"))
		}
		f.exec("DROP TRIGGER refuse_retire ON stego.stego_tenants", "DROP FUNCTION public.refuse_retire()")
		f.want(t, http.StatusOK, "retired", "op", "POST /stego/tenants/org-a/retire", "k-3", "")
		if counts("org-a") != 0 || counts("org-b") != 1 {
			t.Fatalf("after the retire org-a has %d counts and org-b %d, want 0 and 1", counts("org-a"), counts("org-b"))
		}
	})

	t.Run("ST-SUP-RC27-OC09-T06 A Provision, a Retire, a change of the administrators, an opening and a tenant list that the provider cannot decide now are 503 undecided with Retry-After", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('org-a')`)
		// The provider runs out of time on each decision, as for some seconds after a schema write.
		f.decision.setFail(func(string) error { return fmt.Errorf("the provider call: %w", context.DeadlineExceeded) })
		defer f.decision.setFail(nil)
		var lines [][4]string
		for _, c := range []struct{ route, body, command string }{{"POST /stego/tenants", adminsBody("org-x", "ann"), ProvisionCommand},
			{"POST /stego/tenants/org-a/retire", "", RetireCommand}, {"POST /stego/tenants/org-a/admins", adminsBody("", "ann"), SetAdminsCommand},
			{"POST /stego/my-tenants", "", OpenTenantCommand}, {"GET /stego/tenants", "", ListTenantsCommand}} {
			w := f.request(t, "op", c.route, "k-1", c.body)
			var body map[string]any
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if w.Code != http.StatusServiceUnavailable || body["code"] != audit.ErrorCodeUndecided || w.Header().Get("Retry-After") == "" {
				t.Fatalf("%s answered %d %v %v, want 503 undecided with Retry-After", c.route, w.Code, w.Header(), body)
			}
			lines = append(lines, [4]string{c.command, "failed", audit.ErrorCodeUndecided, memberSubject("op")})
		}
		if n := f.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id <> 'org-a' OR retired_at IS NOT NULL`); n != 0 {
			t.Fatalf("the undecided calls changed %d rows of the tenant list, want none", n)
		}
		f.lines(t, lines...)
		// A provider that refuses the call stays 500 internal.
		f.decision.setFail(func(string) error { return errors.New("the provider refused the call") })
		if w := f.request(t, "op", "POST /stego/tenants", "k-2", adminsBody("org-y", "ann")); w.Code != http.StatusInternalServerError || w.Header().Get("Retry-After") != "" {
			t.Fatalf("a refused provider call answered %d %v, want 500 with no Retry-After", w.Code, w.Header())
		}
	})

	t.Run("ST-SUP-RC27-OC16-T01 The operator lists the tenants in pages with a cursor, a deny is 404, and each call leaves a log line", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('ops'), ('org-a'), ('org-b'), ('org-c')`,
			`UPDATE stego.stego_tenants SET retired_at = now() WHERE tenant_id = 'org-b'`)
		get := func(subject, query string) (int, map[string]any) {
			status, text := f.send(t, subject, "GET /stego/tenants"+query, "", "")
			var body map[string]any
			_ = json.Unmarshal([]byte(text), &body)
			return status, body
		}
		ids := func(body map[string]any) []string {
			var out []string
			items, _ := body["items"].([]any)
			for _, item := range items {
				m := item.(map[string]any)
				out = append(out, fmt.Sprint(m["tenant_id"], " ", m["state"], " ", m["retired_at"] != nil, " ", m["provisioned_at"] != nil))
			}
			return out
		}
		status, first := get("op", "?limit=2")
		if status != http.StatusOK || !slices.Equal(ids(first), []string{"ops active false true", "org-a active false true"}) || first["next"] == nil {
			t.Fatalf("the first page is %d %v, want ops and org-a with a cursor", status, first)
		}
		status, second := get("op", "?limit=2&cursor="+first["next"].(string))
		if status != http.StatusOK || !slices.Equal(ids(second), []string{"org-b retired true true", "org-c active false true"}) || second["next"] != nil {
			t.Fatalf("the second page is %d %v, want org-b retired and org-c, with no cursor", status, second)
		}
		// The cursor of op does not open for another principal, and a bad limit is 400.
		if status, body := get("ann", "?cursor="+first["next"].(string)); status != http.StatusBadRequest || body["code"] != ErrorCodeInvalid {
			t.Fatalf("the cursor of another principal gave %d %v, want 400 invalid", status, body)
		}
		if status, _ := get("op", "?limit=0"); status != http.StatusBadRequest {
			t.Fatalf("limit 0 gave %d, want 400", status)
		}
		// A caller without list_tenants gets 404 denied, and reads no list.
		if status, body := get("ann", ""); status != http.StatusNotFound || body["code"] != ErrorCodeDenied || body["items"] != nil {
			t.Fatalf("a caller without list_tenants got %d %v, want 404 denied", status, body)
		}
		ok := [4]string{ListTenantsCommand, "ok", "", memberSubject("op")}
		f.lines(t, ok, ok, [4]string{ListTenantsCommand, "denied", ErrorCodeDenied, memberSubject("ann")})
		// A cursor that cannot be sealed after the allow is 500 internal, and logged as failed (security review of
		// PR #437, I6a).
		cursors, err := query.New(query.Config{DB: f.rt.cfg.DB, Service: memberService, CursorKey: bytes.Repeat([]byte{'k'}, query.MinCursorKey)})
		if err != nil {
			t.Fatal(err)
		}
		if f.list, err = ServeTenantList(f.rt, TenantListSpec{ResourceType: "service", Schema: "stego", SubjectType: "user", Cursors: sealFails{cursors}}); err != nil {
			t.Fatal(err)
		}
		if status, body := get("op", "?limit=1"); status != http.StatusInternalServerError || body["code"] != ErrorCodeInternal {
			t.Fatalf("a cursor that is not sealed gave %d %v, want 500 internal", status, body)
		}
		f.lines(t, ok, ok, [4]string{ListTenantsCommand, "denied", ErrorCodeDenied, memberSubject("ann")},
			[4]string{ListTenantsCommand, "failed", ErrorCodeInternal, memberSubject("op")})
	})

	t.Run("ST-SUP-RC27-OC15-T02 Retire stages the delete of the tuples of each tenant type of the retired tenant, and Provision stages none", func(t *testing.T) {
		e := newEnv(t)
		base := e.provisioning(t)
		rt := e.runtime(func(c *Config) { c.Entities = nil })
		mux := http.NewServeMux()
		for route, action := range map[string]tenant.RequestAction{"POST /stego/tenants": tenant.ProvisionAction,
			"POST /stego/tenants/{tenantId}/retire": tenant.RetireAction} {
			spec := base
			spec.Action, spec.Permission, spec.TenantTypes = action, string(action), []string{"order", "tenant"}
			h, err := ServeTenant(rt, spec)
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
		verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
			Keys: keys, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		claims := authntest.Claims("https://issuer.example", "orders", "op-1", time.Now())
		token := authntest.Mint(t, authntest.Header("k1"), claims, signing)
		e.decision.setAllow(func(_, _, resource string) bool { return resource == "UNQUALIFIED service:orders" })
		defer e.decision.setAllow(nil)
		send := func(path, key, body string) int {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Idempotency-Key", `"`+key+`"`)
			w := httptest.NewRecorder()
			verifier.Middleware(mux).ServeHTTP(w, r)
			return w.Code
		}
		staged := func(tenantID string) []string {
			rows, err := e.admin.QueryContext(e.ctx, `SELECT p->>'op' || ' ' || (p->'tuple'->>'resource_type') || ':' || (p->'tuple'->>'resource_id') || '#' ||
 (p->'tuple'->>'relation') || ' ' || resource_key FROM (SELECT convert_from(payload, 'UTF8')::jsonb AS p, resource_key, created_at, id
 FROM stego_outbox.messages WHERE tenant_id = $1 AND destination = 'authz') m WHERE p->'tuple'->>'relation' <> 'admin' ORDER BY created_at, id`, tenantID)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				out = append(out, line)
			}
			return out
		}
		if got := send("/stego/tenants", "k-org-x", adminsBody("org-x", "ann")); got != http.StatusCreated {
			t.Fatalf("the provision of org-x answered %d, want 201", got)
		}
		if got := staged("org-x"); len(got) != 0 {
			t.Fatalf("the provision staged %v, want no delete", got)
		}
		if got := send("/stego/tenants/org-x/retire", "k-retire-org-x", ""); got != http.StatusOK {
			t.Fatalf("the retire of org-x answered %d, want 200", got)
		}
		prefix := authz.TenantPrefix(mustTenant(t, "org-x"))
		want := []string{"delete_tenant order:" + prefix + "# order:", "delete_tenant tenant:" + prefix + "# tenant:"}
		if got := staged("org-x"); !slices.Equal(got, want) {
			t.Fatalf("the retire of org-x staged %v, want %v", got, want)
		}
		// The replay of the retire stages no second delete.
		if got := send("/stego/tenants/org-x/retire", "k-retire-org-x", ""); got != http.StatusOK || len(staged("org-x")) != 2 {
			t.Fatalf("the replay of the retire answered %d and staged %v", got, staged("org-x"))
		}
	})

	t.Run("ST-SUP-RC35-OC13-T03 Provision stages one tuple for each worker in its tenant, a replay stages none, and Retire deletes them", func(t *testing.T) {
		e := newEnv(t)
		base := e.provisioning(t)
		rt := e.runtime(func(c *Config) { c.Entities = nil })
		workers := []string{"sync-partner-orders", "apply-partner-replies"}
		mux := http.NewServeMux()
		for route, action := range map[string]tenant.RequestAction{"POST /stego/tenants": tenant.ProvisionAction,
			"POST /stego/tenants/{tenantId}/retire": tenant.RetireAction} {
			spec := base
			spec.Action, spec.Permission, spec.Workers = action, string(action), workers
			h, err := ServeTenant(rt, spec)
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
		verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
			Keys: keys, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		claims := authntest.Claims("https://issuer.example", "orders", "op-1", time.Now())
		token := authntest.Mint(t, authntest.Header("k1"), claims, signing)
		e.decision.setAllow(func(_, _, resource string) bool { return resource == "UNQUALIFIED service:orders" })
		defer e.decision.setAllow(nil)
		send := func(path, key, body string) int {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Idempotency-Key", `"`+key+`"`)
			w := httptest.NewRecorder()
			verifier.Middleware(mux).ServeHTTP(w, r)
			return w.Code
		}
		// tuples gives the staged tuple writes of the tenant but those of the admin relation, each with its resource ID as written.
		tuples := func(tenantID string) []string {
			rows, err := e.admin.QueryContext(e.ctx, `SELECT p->>'op' || ' ' || (p->'tuple'->>'resource_type') || ':' || (p->'tuple'->>'resource_id') || '#' ||
 (p->'tuple'->>'relation') || '@' || (p->'tuple'->>'subject_type') || ':' || (p->'tuple'->>'subject_id')
 FROM (SELECT convert_from(payload, 'UTF8')::jsonb AS p, created_at, id FROM stego_outbox.messages
 WHERE tenant_id = $1 AND destination = 'authz') m WHERE p->'tuple'->>'relation' <> 'admin' ORDER BY created_at, id`, tenantID)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				out = append(out, line)
			}
			return out
		}
		resourceOf := func(tenantID string) string {
			resource, err := authz.TenantResource(mustTenant(t, tenantID))
			if err != nil {
				t.Fatal(err)
			}
			return resource.Type + ":" + resource.ID
		}
		want := func(op, tenantID string) []string {
			return []string{op + " " + resourceOf(tenantID) + "#worker_sync_partner_orders@service_account:sync-partner-orders",
				op + " " + resourceOf(tenantID) + "#worker_apply_partner_replies@service_account:apply-partner-replies"}
		}
		for _, id := range []string{"org-a", "org-b"} {
			if got := send("/stego/tenants", "k-"+id, adminsBody(id, "ann")); got != http.StatusCreated {
				t.Fatalf("the provision of %s answered %d, want 201", id, got)
			}
			if got := tuples(id); !slices.Equal(got, want("touch", id)) {
				t.Fatalf("the provision of %s staged %v, want %v", id, got, want("touch", id))
			}
		}
		// The same request again replays its answer and stages no second tuple.
		if got := send("/stego/tenants", "k-org-a", adminsBody("org-a", "ann")); got != http.StatusCreated {
			t.Fatalf("the replay of the provision of org-a answered %d, want 201", got)
		}
		if got := tuples("org-a"); len(got) != 2 {
			t.Fatalf("the replay staged more tuples: %v", got)
		}
		// Retire deletes the tuples of the retired tenant only. It takes the lock of the worker tuples of org-b first,
		// which the reconcile takes too (ST-SUP-RC35-OC13): while a session of the check holds that lock, the retire
		// waits for it.
		hold, err := e.admin.BeginTx(e.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := hold.ExecContext(e.ctx, workerTuplesLock, "org-b"); err != nil {
			t.Fatal(err)
		}
		answered := make(chan int, 1)
		go func() { answered <- send("/stego/tenants/org-b/retire", "k-retire-org-b", "") }()
		for polls, waiting := 1, false; !waiting; polls++ {
			if polls%400 == 0 {
				t.Logf("after %d polls, no session waits for the lock of the worker tuples of org-b", polls)
			}
			select {
			case got := <-answered:
				_ = hold.Rollback()
				t.Fatalf("the retire of org-b answered %d while the lock of its worker tuples was held", got)
			default:
			}
			waiting = e.count(`SELECT count(*) FROM pg_catalog.pg_locks WHERE locktype = 'advisory' AND NOT granted
 AND database = (SELECT oid FROM pg_catalog.pg_database WHERE datname = pg_catalog.current_database())`) > 0
			if !waiting {
				time.Sleep(5 * time.Millisecond)
			}
		}
		if err := hold.Rollback(); err != nil {
			t.Fatal(err)
		}
		if got := <-answered; got != http.StatusOK {
			t.Fatalf("the retire of org-b answered %d, want 200", got)
		}
		if got := tuples("org-b"); !slices.Equal(got, append(want("touch", "org-b"), want("delete", "org-b")...)) {
			t.Fatalf("the retire of org-b staged %v", got)
		}
		if got := tuples("org-a"); len(got) != 2 {
			t.Fatalf("the retire of org-b staged tuples in org-a: %v", got)
		}
		// A provision of a retired ID is refused with its own code, and one of an active ID with tenant.provisioned
		// (walkthrough 8, K13).
		for _, c := range []struct{ id, code string }{{"org-b", ErrorCodeRetired}, {"org-a", ErrorCodeProvisioned}} {
			r := httptest.NewRequest(http.MethodPost, "/stego/tenants", strings.NewReader(adminsBody(c.id, "ann")))
			r.Header.Set("Authorization", "Bearer "+token)
			r.Header.Set("Idempotency-Key", `"k-again-`+c.id+`"`)
			w := httptest.NewRecorder()
			verifier.Middleware(mux).ServeHTTP(w, r)
			if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), `"code":"`+c.code+`"`) {
				t.Fatalf("a provision of %s again answered %d %s, want 409 with the code %s", c.id, w.Code, w.Body.String(), c.code)
			}
		}
		// Each tuple is joined to the revocation of its transaction, and none has a wildcard.
		if n := e.count(`SELECT count(*) FROM authz.authz_revocation_tuples WHERE tenant_id IN ('org-a', 'org-b')`); n != 9 {
			t.Fatalf("%d tuples of a revocation, want 9", n)
		}
		for _, line := range append(tuples("org-a"), tuples("org-b")...) {
			if strings.Contains(line, "*") {
				t.Fatalf("the tuple %s holds a wildcard", line)
			}
		}
		// When the second worker tuple cannot be staged, the change of the tenant list, its audit row and the first
		// tuple roll back together (security review of PR #376, L4).
		e.exec(`CREATE FUNCTION authz.refuse_second_tuple() RETURNS trigger LANGUAGE plpgsql AS $f$
BEGIN
  IF EXISTS (SELECT 1 FROM authz.authz_revocation_tuples WHERE revocation_id = NEW.revocation_id) THEN
    RAISE EXCEPTION 'the check refuses the second tuple';
  END IF;
  RETURN NEW;
END $f$`, `CREATE TRIGGER refuse_second_tuple BEFORE INSERT ON authz.authz_revocation_tuples FOR EACH ROW EXECUTE FUNCTION authz.refuse_second_tuple()`)
		if got := send("/stego/tenants", "k-org-r", adminsBody("org-r", "ann")); got != http.StatusInternalServerError {
			t.Fatalf("the provision whose second tuple fails answered %d, want 500", got)
		}
		e.exec(`DROP TRIGGER refuse_second_tuple ON authz.authz_revocation_tuples`, `DROP FUNCTION authz.refuse_second_tuple()`)
		if n := e.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id = 'org-r'`); n != 0 || len(tuples("org-r")) != 0 ||
			e.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 'org-r' AND outcome = 'ok'`) != 0 ||
			e.count(`SELECT count(*) FROM authz.authz_revocation_tuples WHERE tenant_id = 'org-r'`) != 0 {
			t.Fatal("the provision whose second tuple failed committed a part of its change")
		}
		withWorkers := func(names []string) (http.Handler, error) {
			spec := base
			spec.Action, spec.Permission, spec.Workers = tenant.ProvisionAction, "provision", names
			return ServeTenant(rt, spec)
		}
		// Two workers whose names give one relation, such as a-b and a_b, are refused: each would hold the other's
		// grant (security review of PR #376, L2).
		if _, err := withWorkers([]string{"a-b", "a_b"}); err == nil || !strings.Contains(err.Error(), "worker_a_b") {
			t.Errorf("the workers a-b and a_b gave %v, want a refusal that names the relation worker_a_b", err)
		}
		// A worker name that no tuple can hold is refused before any request.
		for _, name := range []string{"a/b", "*", ""} {
			_, err := withWorkers([]string{name})
			if err == nil || !strings.Contains(err.Error(), "worker") {
				t.Errorf("the worker name %q gave %v, want a refusal that names the worker", name, err)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC13-T02 Provision checks its admins, stages their grants in the new tenant only, and a replay with other admins is refused", func(t *testing.T) {
		e := newEnv(t)
		base := e.provisioning(t)
		rt := e.runtime(func(c *Config) { c.Entities = nil })
		mux := http.NewServeMux()
		for route, action := range map[string]tenant.RequestAction{"POST /stego/tenants": tenant.ProvisionAction,
			"POST /stego/tenants/{tenantId}/retire": tenant.RetireAction} {
			// The Retire has the admin relation too, as the service gives it: it takes no admins and deletes the
			// admin tuples of the tenant (security review of PR #414, L4).
			spec := base
			spec.Action, spec.Permission, spec.TrustedIssuers = action, string(action), []string{"https://issuer.example", "https://other.example"}
			h, err := ServeTenant(rt, spec)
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
		verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
			Keys: keys, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		mint := func(sub string) string {
			claims := authntest.Claims("https://issuer.example", "orders", sub, time.Now())
			return authntest.Mint(t, authntest.Header("k1"), claims, signing)
		}
		token, strangerToken := mint("op-1"), mint("stranger")
		stranger := "user:" + accounttest.ID("https://issuer.example", "stranger")
		e.decision.setAllow(func(subject, _, resource string) bool {
			return subject != stranger && resource == "UNQUALIFIED service:orders"
		})
		defer e.decision.setAllow(nil)
		type answer struct {
			status int
			body   string
		}
		sendAs := func(bearer, path, key, body string) answer {
			r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
			r.Header.Set("Authorization", "Bearer "+bearer)
			r.Header.Set("Idempotency-Key", `"`+key+`"`)
			w := httptest.NewRecorder()
			verifier.Middleware(mux).ServeHTTP(w, r)
			return answer{w.Code, w.Body.String()}
		}
		send := func(path, key, body string) answer { return sendAs(token, path, key, body) }
		tuples := func(tenantID string) []string {
			rows, err := e.admin.QueryContext(e.ctx, `SELECT p->>'op' || ' ' || (p->'tuple'->>'resource_type') || ':' || (p->'tuple'->>'resource_id') || '#' ||
 (p->'tuple'->>'relation') || '@' || (p->'tuple'->>'subject_type') || ':' || (p->'tuple'->>'subject_id')
 FROM (SELECT convert_from(payload, 'UTF8')::jsonb AS p, created_at, id FROM stego_outbox.messages
 WHERE tenant_id = $1 AND destination = 'authz') m ORDER BY created_at, id`, tenantID)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					t.Fatal(err)
				}
				out = append(out, line)
			}
			return out
		}
		person := func(issuer, sub string) string {
			return "user:" + accounttest.ID(issuer, sub)
		}
		// Each refused body is 400 with the field admins, before any decision, and changes nothing.
		long := strings.Repeat("x", 1025)
		many := make([]string, 11)
		for i := range many {
			many[i] = `{"subject":"u` + string(rune('a'+i)) + `","issuer":"https://issuer.example"}`
		}
		for name, c := range map[string]struct{ path, body string }{
			"no admins":           {"/stego/tenants", `{"tenant_id":"org-n"}`},
			"an empty list":       {"/stego/tenants", `{"tenant_id":"org-n","admins":[]}`},
			"eleven persons":      {"/stego/tenants", `{"tenant_id":"org-n","admins":[` + strings.Join(many, ",") + `]}`},
			"the same person":     {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"alice","issuer":"https://issuer.example"},{"subject":"alice","issuer":"https://issuer.example"}]}`},
			"an empty subject":    {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"","issuer":"https://issuer.example"}]}`},
			"a control character": {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"al\u0000ice","issuer":"https://issuer.example"}]}`},
			"a space at the end":  {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"alice ","issuer":"https://issuer.example"}]}`},
			"an invisible text":   {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"ali\u200bce","issuer":"https://issuer.example"}]}`},
			"a long subject":      {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"` + long + `","issuer":"https://issuer.example"}]}`},
			"a long issuer":       {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"alice","issuer":"` + long + `"}]}`},
			"an untrusted issuer": {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"alice","issuer":"https://evil.example"}]}`},
			"no issuer of two":    {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"subject":"alice"}]}`},
			"an unknown account":  {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"account":"` + accounttest.ID("https://issuer.example", "nobody") + `"}]}`},
			"no account ID":       {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"account":"alice"}]}`},
			"two names":           {"/stego/tenants", `{"tenant_id":"org-n","admins":[{"account":"` + accounttest.ID("https://issuer.example", "alice") + `","subject":"alice"}]}`},
			"admins on a retire":  {"/stego/tenants/org-n/retire", `{"tenant_id":"org-n","admins":[{"subject":"alice"}]}`},
		} {
			got := send(c.path, "k-"+NewID(), c.body)
			if got.status != http.StatusBadRequest || !strings.Contains(got.body, `"admins"`) {
				t.Errorf("%s: answered %d %s, want 400 with the field admins", name, got.status, got.body)
			}
		}
		if e.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id = 'org-n'`) != 0 || len(tuples("org-n")) != 0 {
			t.Fatal("a refused body changed the tenant list or staged a tuple")
		}
		if n := e.count(`SELECT count(*) FROM stego.stego_accounts`); n != 0 {
			t.Fatalf("the refused bodies made %d accounts", n)
		}
		// A caller who may not provision gets 404 before any check of the admins, so a refusal tells it nothing of
		// them (security review of PR #414, L3).
		for _, body := range []string{`{"tenant_id":"org-n","admins":[]}`, `{"tenant_id":"org-n","admins":[{"subject":"alice","issuer":"https://evil.example"}]}`, `{"tenant_id":"org-n"}`} {
			if got := sendAs(strangerToken, "/stego/tenants", "k-"+NewID(), body); got.status != http.StatusNotFound {
				t.Errorf("the provision of a denied caller with the body %s answered %d %s, want 404", body, got.status, got.body)
			}
		}
		// A body with an unknown member of an admin is refused as a bad request.
		if got := send("/stego/tenants", "k-"+NewID(), `{"tenant_id":"org-n","admins":[{"subject":"alice","issuer":"https://issuer.example","role":"owner"}]}`); got.status != http.StatusBadRequest {
			t.Errorf("an unknown member of an admin answered %d, want 400", got.status)
		}
		// Provision stages one touch for each admin on the tenant-qualified service-level resource of the new tenant.
		const body = `{"tenant_id":"org-a","admins":[{"subject":"alice","issuer":"https://issuer.example"},{"subject":"bob","issuer":"https://other.example"}]}`
		if got := send("/stego/tenants", "k-org-a", body); got.status != http.StatusCreated {
			t.Fatalf("the provision of org-a with admins answered %d %s, want 201", got.status, got.body)
		}
		resource, err := authz.NewResource(mustTenant(t, "org-a"), "service", "orders")
		if err != nil {
			t.Fatal(err)
		}
		want := []string{"touch service:" + resource.ID + "#admin@" + person("https://issuer.example", "alice"),
			"touch service:" + resource.ID + "#admin@" + person("https://other.example", "bob")}
		if got := tuples("org-a"); !slices.Equal(got, want) {
			t.Fatalf("the provision of org-a staged %v, want %v", got, want)
		}
		if !strings.Contains(resource.ID, "/") {
			t.Fatalf("the grant is on %s, which is not tenant-qualified", resource.ID)
		}
		// The audit row names the relation and the count, and no subject or issuer.
		var after string
		if err := e.admin.QueryRowContext(e.ctx, `SELECT coalesce(after::text, '') FROM stego.audit_event WHERE tenant_id = 'org-a' AND action = $1`, ProvisionCommand).Scan(&after); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(after, `"admin_relation": "admin"`) || !strings.Contains(after, `"admins": 2`) || strings.Contains(after, "alice") || strings.Contains(after, "issuer") {
			t.Fatalf("the audit row of the provision holds the after state %s, want the relation and the count only", after)
		}
		// The same key with the same body replays the answer and stages nothing again; with other admins it is refused.
		if got := send("/stego/tenants", "k-org-a", body); got.status != http.StatusCreated {
			t.Fatalf("the replay of the provision of org-a answered %d, want 201", got.status)
		}
		other := `{"tenant_id":"org-a","admins":[{"subject":"mallory","issuer":"https://issuer.example"}]}`
		if got := send("/stego/tenants", "k-org-a", other); got.status != http.StatusUnprocessableEntity {
			t.Fatalf("the replay of the key with other admins answered %d %s, want 422", got.status, got.body)
		}
		if got := send("/stego/tenants", "k-org-a-2", other); got.status != http.StatusConflict {
			t.Fatalf("a second provision of org-a with other admins answered %d %s, want 409", got.status, got.body)
		}
		if got := tuples("org-a"); !slices.Equal(got, want) {
			t.Fatalf("the replays staged more tuples: %v", got)
		}
		// A Retire of org-a deletes every tuple of the admin relation of org-a, whatever its subject, and of no other
		// tenant (security review of PR #414, L4).
		if got := send("/stego/tenants/org-a/retire", "k-org-a-retire", `{"tenant_id":"org-a"}`); got.status != http.StatusOK {
			t.Fatalf("the retire of org-a answered %d %s, want 200", got.status, got.body)
		}
		retired := append(slices.Clone(want), "delete_relation service:"+resource.ID+"#admin@:")
		if got := tuples("org-a"); !slices.Equal(got, retired) {
			t.Fatalf("the retire of org-a staged %v, want %v", got, retired)
		}
		// No admin relation, one that the runtime writes itself, or one that is no relation, is refused before any request.
		spec := base
		spec.Action, spec.Permission = tenant.ProvisionAction, "provision"
		for _, relation := range []string{"", "tenant", "worker_sync", "a b"} {
			spec.AdminRelation = relation
			if _, err := ServeTenant(rt, spec); err == nil {
				t.Errorf("the admin relation %q was accepted", relation)
			}
		}
		// An admin relation with no trusted issuer is refused before any request (L1).
		spec.AdminRelation, spec.TrustedIssuers = "admin", nil
		if _, err := ServeTenant(rt, spec); err == nil || !strings.Contains(err.Error(), "trusted issuers") {
			t.Errorf("an admin relation with no trusted issuer gave %v, want a refusal that names the trusted issuers", err)
		}
	})

}

// sealFails is a cursor sealer that opens as the query runtime does and seals no cursor.
type sealFails struct{ ServiceCursors }

func (sealFails) ServiceCursorText(*query.Query, authz.Principal, query.Cursor) (string, error) {
	return "", errors.New("query: the cursor was not sealed")
}

// provisioningFixture is a tenant runtime that serves Provision and Retire for an operator op-1, whom the decision fake allows on the unqualified service-level resource service:orders only.
type provisioningFixture struct {
	e      *env
	rt     *Runtime
	mux    *http.ServeMux
	verify *authn.Verifier
	token  string
}

// provisioning makes the tenant list and the list of members, and gives the parts that each TenantSpec of the tests has.
func (e *env) provisioning(t *testing.T) TenantSpec {
	t.Helper()
	list, err := tenant.Migration("stego", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	lists, err := tenant.MembersMigration("stego", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	e.exec(list, lists)
	members, err := tenant.NewMembers(e.pool, "stego", tenant.MaxMembersAge)
	if err != nil {
		t.Fatal(err)
	}
	return TenantSpec{ResourceType: "service", Schema: "stego", SubjectType: "user", AdminRelation: "admin",
		TrustedIssuers: []string{"https://issuer.example"}, Members: members, Accounts: e.accounts(t)}
}

// accounts makes the list of accounts, whose IDs are those of accounttest, and gives the accounts of the test issuers.
func (e *env) accounts(t *testing.T) *account.Accounts {
	t.Helper()
	text, err := account.Migration("stego", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	e.exec(text, accounttest.Fixed("stego"))
	accounts, err := account.New(e.pool, "stego", []string{"https://issuer.example", "https://other.example"})
	if err != nil {
		t.Fatal(err)
	}
	return accounts
}

func newProvisioningFixture(t *testing.T, change func(*Config), spec TenantSpec) *provisioningFixture {
	t.Helper()
	e := newEnv(t)
	base := e.provisioning(t)
	rt := e.runtime(func(c *Config) {
		c.Entities = nil
		if change != nil {
			change(c)
		}
	})
	mux := http.NewServeMux()
	for route, action := range map[string]tenant.RequestAction{"POST /stego/tenants": tenant.ProvisionAction,
		"POST /stego/tenants/{tenantId}/retire": tenant.RetireAction} {
		s := spec
		s.Action, s.Permission, s.ResourceType, s.Schema, s.SubjectType = action, string(action), base.ResourceType, base.Schema, base.SubjectType
		s.AdminRelation, s.TrustedIssuers, s.Members, s.Accounts = base.AdminRelation, base.TrustedIssuers, base.Members, base.Accounts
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
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS",
		Keys: keys, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	claims := authntest.Claims("https://issuer.example", "orders", "op-1", time.Now())
	e.decision.setAllow(func(_, _, resource string) bool { return resource == "UNQUALIFIED service:orders" })
	t.Cleanup(func() { e.decision.setAllow(nil) })
	return &provisioningFixture{e: e, rt: rt, mux: mux, verify: verifier, token: authntest.Mint(t, authntest.Header("k1"), claims, signing)}
}

// send posts body to path with the idempotency key key, and gives the status and the body of the answer.
func (f *provisioningFixture) send(path, key, body string) (int, string) {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+f.token)
	r.Header.Set("Idempotency-Key", `"`+key+`"`)
	w := httptest.NewRecorder()
	f.verify.Middleware(f.mux).ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

// tuples gives each tuple that the transactions of the tenant staged for the relay, as op type:id#relation@type:id.
func (f *provisioningFixture) tuples(t *testing.T, tenantID string) []string {
	t.Helper()
	rows, err := f.e.admin.QueryContext(f.e.ctx, `SELECT p->>'op' || ' ' || (p->'tuple'->>'resource_type') || ':' || (p->'tuple'->>'resource_id') || '#' ||
 (p->'tuple'->>'relation') || '@' || (p->'tuple'->>'subject_type') || ':' || (p->'tuple'->>'subject_id')
 FROM (SELECT convert_from(payload, 'UTF8')::jsonb AS p, created_at, id FROM stego_outbox.messages
 WHERE tenant_id = $1 AND destination = 'authz') m ORDER BY created_at, id`, tenantID)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		out = append(out, line)
	}
	return out
}

func TestProvisioningRelations(t *testing.T) {
	t.Run("ST-SUP-RP10-LC52-T01 A Provision with the service relation relates the tenant resource to the service-level resource of the tenant, and a Retire deletes it", func(t *testing.T) {
		f := newProvisioningFixture(t, nil, TenantSpec{ServiceRelation: true})
		org := mustTenant(t, "org-s")
		tenantResource, err := authz.TenantResource(org)
		if err != nil {
			t.Fatal(err)
		}
		serviceResource, err := authz.NewResource(org, "service", "orders")
		if err != nil {
			t.Fatal(err)
		}
		want := tenantResource.String() + "#service@" + serviceResource.String()
		if status, body := f.send("/stego/tenants", "k-s1", adminsBody("org-s", "ann")); status != http.StatusCreated {
			t.Fatalf("the Provision answered %d %s", status, body)
		}
		if got := f.tuples(t, "org-s"); !slices.Contains(got, "touch "+want) {
			t.Fatalf("the Provision staged %v, want the touch of %s", got, want)
		}
		if strings.Contains(want, "@service:orders") {
			t.Fatalf("the tuple %s names the unqualified service-level resource", want)
		}
		// A replay of the key stages nothing again.
		before := len(f.tuples(t, "org-s"))
		if status, _ := f.send("/stego/tenants", "k-s1", adminsBody("org-s", "ann")); status != http.StatusCreated || len(f.tuples(t, "org-s")) != before {
			t.Fatalf("the replay answered %d and staged %d tuples more", status, len(f.tuples(t, "org-s"))-before)
		}
		if status, body := f.send("/stego/tenants/org-s/retire", "k-s2", `{}`); status != http.StatusOK {
			t.Fatalf("the Retire answered %d %s", status, body)
		}
		if got := f.tuples(t, "org-s"); !slices.Contains(got, "delete "+want) {
			t.Fatalf("the Retire staged %v, want the delete of %s", got, want)
		}

		// A schema with no relation service of the type tenant gets no such tuple.
		plain := newProvisioningFixture(t, nil, TenantSpec{})
		if status, body := plain.send("/stego/tenants", "k-p1", adminsBody("org-p", "ann")); status != http.StatusCreated {
			t.Fatalf("the Provision answered %d %s", status, body)
		}
		for _, tuple := range plain.tuples(t, "org-p") {
			if strings.Contains(tuple, "#service@") {
				t.Fatalf("a Provision with no service relation staged %s", tuple)
			}
		}
	})

	t.Run("ST-SUP-RP16-LC05-T02 A Provision and a Retire of a runtime with a key ring store a keyed fingerprint and a sealed answer, and replay it", func(t *testing.T) {
		ring := vaultRing(t, "1 "+throwawayKey(t))
		f := newProvisioningFixture(t, func(c *Config) { c.Ring = ring }, TenantSpec{})
		status, first := f.send("/stego/tenants", "k-r1", adminsBody("org-k", "ann"))
		if status != http.StatusCreated || !strings.Contains(first, "org-k") {
			t.Fatalf("the Provision answered %d %s", status, first)
		}
		if status, body := f.send("/stego/tenants/org-k/retire", "k-r2", `{}`); status != http.StatusOK {
			t.Fatalf("the Retire answered %d %s", status, body)
		}
		rows, err := f.e.admin.QueryContext(f.e.ctx, `SELECT fingerprint, response_body FROM stego.idempotency_keys WHERE tenant_id = 'org-k'`)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for rows.Next() {
			var fingerprint string
			var body []byte
			if err := rows.Scan(&fingerprint, &body); err != nil {
				t.Fatal(err)
			}
			n++
			if !strings.HasPrefix(fingerprint, "s1:k1:") || !bytes.HasPrefix(body, sealed.Prefix(1)) || bytes.Contains(body, []byte("org-k")) {
				t.Fatalf("a key row of the tenant holds the fingerprint %q and the body % x, want a keyed fingerprint and a sealed body", fingerprint, body)
			}
		}
		if err := rows.Close(); err != nil || n != 2 {
			t.Fatalf("the tenant has %d key rows (%v), want 2", n, err)
		}
		// A replay of the Provision gives the same answer; another body under the same key is refused.
		if status, again := f.send("/stego/tenants", "k-r1", adminsBody("org-k", "ann")); status != http.StatusCreated || again != first {
			t.Fatalf("the replay answered %d %s, want %s", status, again, first)
		}
		if status, body := f.send("/stego/tenants", "k-r1", `{"tenant_id":"org-k","admins":[]}`); status != http.StatusUnprocessableEntity && status != http.StatusConflict && status != http.StatusBadRequest {
			t.Fatalf("another body under the key answered %d %s, want a refusal", status, body)
		}
	})
}

func TestProvisioningUnavailable(t *testing.T) {
	t.Run("ST-SUP-RC27-OC09-T07 A long run of one cause in the decisions of one tenant permission logs an error, and each service, step and permission has a run and a log limit of its own", func(t *testing.T) {
		now := time.Date(2026, 11, 18, 12, 0, 0, 0, time.UTC)
		var logs bytes.Buffer
		previous, heldLog, heldRuns := slog.Default(), decisionLog, tenantRuns
		slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
		decisionLog, tenantRuns = authz.NewCauseLog(func() time.Time { return now }), authz.NewCauseRuns(func() time.Time { return now })
		t.Cleanup(func() { slog.SetDefault(previous); decisionLog, tenantRuns = heldLog, heldRuns })
		f := newMemberFixture(t, 1, 100)
		down := fmt.Errorf("the provider at 127.0.0.1 is slow: %w", context.DeadlineExceeded)
		f.decision.setFail(func(string) error { return down })
		defer f.decision.setFail(nil)
		spec := f.specs[tenant.ProvisionAction]
		decide := func(service string, want ...string) {
			t.Helper()
			logs.Reset()
			rt := &Runtime{cfg: f.rt.cfg}
			rt.cfg.Service = service
			_, err := decideTenant(context.Background(), rt, spec, Request{Principal: f.principal(t, "op"), Resource: "org-x"})
			if o := tenantOutcome(err); !errors.Is(err, ErrUndecided) || o.Status != http.StatusServiceUnavailable || o.Code != audit.ErrorCodeUndecided {
				t.Fatalf("decideTenant gives %v and the answer %d %s, want ErrUndecided and 503 undecided", err, o.Status, o.Code)
			}
			for _, part := range append(want, "step=decide_tenant", "permission=provision", "transient=true") {
				if !strings.Contains(logs.String(), part) {
					t.Errorf("the log %q does not hold %s", logs.String(), part)
				}
			}
			if strings.Contains(logs.String(), "127.0.0.1") {
				t.Errorf("the log %q holds the text of the provider error", logs.String())
			}
		}
		decide(memberService, "level=WARN", "run_seconds=0")
		now = now.Add(LongUndecided)
		decide(memberService, "level=ERROR", "run_seconds=120")
		// The runtime of another service in the same process has its own run and its own log limit (security
		// review of PR #456, I2).
		decide("billing", "level=WARN", "run_seconds=0")
		// So has the tenant list, also for a TenantSpec permission named list_tenants.
		logs.Reset()
		logTenantDecision(context.Background(), tenantLogKey{service: memberService, step: "list_tenants", permission: "provision"}, down)
		if line := logs.String(); !strings.Contains(line, "level=WARN") || !strings.Contains(line, "step=list_tenants") || !strings.Contains(line, "run_seconds=0") {
			t.Errorf("the log of the tenant list is %q, want a warning of its own run", line)
		}
		// A decision that succeeds ends the run, so the next failure starts a new one.
		logTenantDecision(context.Background(), tenantLogKey{service: memberService, step: "decide_tenant", permission: "provision"}, nil)
		now = now.Add(authz.LogEvery)
		decide(memberService, "level=WARN", "run_seconds=0")
	})
}

// startingConnector is a connector of the pool of a test that gives each new connection, while starting is set, the
// error of a PostgreSQL server that is starting up (SQLSTATE 57P03), as a server in recovery gives it.
type startingConnector struct {
	base     driver.Connector
	starting *atomic.Bool
}

func (c startingConnector) Connect(ctx context.Context) (driver.Conn, error) {
	if c.starting.Load() {
		return nil, &pgdriver.PgError{Severity: "FATAL", Code: "57P03", Message: "the database system is starting up"}
	}
	return c.base.Connect(ctx)
}

func (c startingConnector) Driver() driver.Driver { return c.base.Driver() }

func TestProvisioningRecovery(t *testing.T) {
	t.Run("ST-SUP-RC27-OC09-T08 A Provision whose change of the tenant list meets a database that is starting up is 503 unavailable with Retry-After, and the same key provisions the tenant once the database serves", func(t *testing.T) {
		f := newProvisioningFixture(t, nil, TenantSpec{})
		conn, err := pgconn.Connection(pgconn.Config{InsecureLoopback: true, DSN: f.e.dsn(f.e.roles[0])})
		if err != nil {
			t.Fatal(err)
		}
		var starting atomic.Bool
		db := sql.OpenDB(startingConnector{base: stdlib.GetConnector(*conn), starting: &starting})
		t.Cleanup(func() { _ = db.Close() })
		// No connection stays idle, so the change of the tenant list opens a new connection after the decision.
		db.SetMaxIdleConns(0)
		f.rt.cfg.DB = db
		// The decision runs on a database that serves; the server goes into recovery once the permission is decided,
		// before the transaction of the change begins (walkthrough 24, D-k).
		f.e.decision.setAllow(func(_, _, resource string) bool {
			starting.Store(true)
			return resource == "UNQUALIFIED service:orders"
		})
		r := httptest.NewRequest(http.MethodPost, "/stego/tenants", strings.NewReader(adminsBody("org-d", "ann")))
		r.Header.Set("Authorization", "Bearer "+f.token)
		r.Header.Set("Idempotency-Key", `"k-d1"`)
		w := httptest.NewRecorder()
		f.verify.Middleware(f.mux).ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || !strings.Contains(w.Body.String(), `"code":"`+ErrorCodeUnavailable+`"`) {
			t.Fatalf("the Provision in recovery answered %d (Retry-After %q) %s, want 503 unavailable with Retry-After", w.Code, w.Header().Get("Retry-After"), w.Body.String())
		}
		if strings.Contains(w.Body.String(), "starting up") || strings.Contains(w.Body.String(), "57P03") {
			t.Fatalf("the answer %s holds the text of the database error", w.Body.String())
		}
		if n := f.e.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id = 'org-d'`); n != 0 {
			t.Fatalf("the tenant list holds org-d %d times after the failed change, want none", n)
		}
		// The mapping itself: an unavailable database is 503 unavailable, and a COMMIT whose outcome is not known
		// stays 500.
		if o := tenantOutcome(unavailablef("the tenant list was not changed")); o.Status != http.StatusServiceUnavailable || o.Code != ErrorCodeUnavailable || o.Audit != audit.OutcomeFailed {
			t.Fatalf("tenantOutcome of an unavailable database is %+v, want 503 unavailable, failed", o)
		}
		// The retry of the client under the same key, once the database serves again, provisions the tenant once.
		starting.Store(false)
		f.e.decision.setAllow(func(_, _, resource string) bool { return resource == "UNQUALIFIED service:orders" })
		if status, body := f.send("/stego/tenants", "k-d1", adminsBody("org-d", "ann")); status != http.StatusCreated {
			t.Fatalf("the retry answered %d %s, want 201", status, body)
		}
		if n := f.e.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id = 'org-d'`); n != 1 {
			t.Fatalf("the tenant list holds org-d %d times after the retry, want once", n)
		}
	})
}
