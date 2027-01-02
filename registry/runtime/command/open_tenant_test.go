package command

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const openPermission = "open_tenant"

func TestOpenByMovedAccount(t *testing.T) {
	t.Run("ST-SUP-RC27-OC19-T16 An opening by a person whose sign-in moved at that moment is 503, and makes no tenant", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		// The account of the token is read before the sign-in moves away from it.
		id := accounttest.ID(memberIssuer, "ann")
		f.exec(`INSERT INTO stego.stego_accounts (account_id) VALUES ('` + id + `') ON CONFLICT DO NOTHING`)
		f.exec(`INSERT INTO stego.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, from_account)
			VALUES ('moved', '` + id + `', gen_random_uuid(), 'x', sha256(''), '` + id + `')`)
		f.exec(`CREATE OR REPLACE FUNCTION stego.stego_ensure_account(p_issuer text, p_subject text) RETURNS uuid LANGUAGE sql AS $$ SELECT '` + id + `'::uuid $$`)
		f.exec(`CREATE OR REPLACE FUNCTION stego.stego_account_of(p_issuer text, p_subject text) RETURNS TABLE (o_account uuid, o_sign_in uuid) LANGUAGE sql AS $$
			SELECT '` + id + `'::uuid, '` + id + `'::uuid $$`)
		w := f.open(t, "ann", "k-1")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Errorf("the opening gave %d %s", w.Code, w.Body)
		}
		if n := f.count(`SELECT (SELECT count(*) FROM stego.stego_members) + (SELECT count(*) FROM stego.stego_tenants)`); n != 0 {
			t.Errorf("%d rows are left", n)
		}
	})
}

// open makes an opening as the person sub, whose token also holds claims that name a tenant, and gives the whole answer.
func (f *memberFixture) open(t *testing.T, sub, key string) *httptest.ResponseRecorder {
	t.Helper()
	claims := authntest.Claims(memberIssuer, "orders", sub, time.Now())
	claims["tenant"], claims["org_id"] = "org-of-"+sub, "org-of-"+sub
	r := httptest.NewRequest(http.MethodPost, "/stego/my-tenants", nil)
	r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), claims, f.signing))
	if key != "" {
		r.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// openAnswer gives the status, the code and the tenant ID of an answer.
func openAnswer(t *testing.T, w *httptest.ResponseRecorder) (int, string, string) {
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

// left counts what the calls left: the rows of the tenant list, of the openings and of the members, the audit rows, the
// keys and the tuples.
func (f *memberFixture) left() (n [6]int) {
	for i, table := range []string{"stego.stego_tenants", "stego.stego_openings", "stego.stego_members", "stego.audit_event", "stego.idempotency_keys",
		"stego_outbox.messages WHERE destination = 'authz'"} {
		n[i] = f.count(`SELECT count(*) FROM ` + table)
	}
	return n
}

func TestOpenTenant(t *testing.T) {
	t.Run("ST-SUP-RC27-OC19-T06 A stop before the commit leaves no tenant, grant, key or audit row, and a retry opens the tenant", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.exec(`CREATE FUNCTION public.refuse_open() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'the test refuses the commit of the opening'; END $$`,
			`CREATE CONSTRAINT TRIGGER refuse_open AFTER INSERT ON stego.stego_tenants DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION public.refuse_open()`)
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusInternalServerError {
			t.Fatalf("the opening whose COMMIT fails answered %d, want 500", w.Code)
		}
		if f.left() != [6]int{} {
			t.Fatalf("the failed opening left %v (tenants, openings, members, audit rows, keys, tuples), want nothing", f.left())
		}
		f.exec("DROP TRIGGER refuse_open ON stego.stego_tenants", "DROP FUNCTION public.refuse_open()")
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the retry answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T01 A full hour answers 503 tenant.open_busy with Retry-After and a warn line with no person", func(t *testing.T) {
		f := newMemberFixture(t, 1, 2)
		var logs bytes.Buffer
		previous, heldLog := slog.Default(), decisionLog
		slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, nil)))
		decisionLog = authz.NewCauseLog(nil)
		defer func() { slog.SetDefault(previous); decisionLog = heldLog }()
		first := f.opened(t, "ann", "k-1")
		f.opened(t, "bob", "k-1")
		before := f.left()
		f.exec(`UPDATE stego.stego_tenants SET provisioned_at = now() - interval '45 minutes' WHERE tenant_id = '` + first + `'`)
		w := f.open(t, "mallory", "k-1")
		status, code, _ := openAnswer(t, w)
		after, _ := strconv.Atoi(w.Header().Get("Retry-After"))
		if status != http.StatusServiceUnavailable || code != ErrorCodeOpenBusy || after < 14*60 || after > 15*60 {
			t.Fatalf("the third opening of the hour answered %d %s with Retry-After %d, want 503 %s and about 900", status, code, after, ErrorCodeOpenBusy)
		}
		if f.left() != before {
			t.Fatalf("the held back opening left %v, want %v as before", f.left(), before)
		}
		text := logs.String()
		if strings.Count(text, OpenBusyEvent) != 1 || !strings.Contains(text, `"per_hour":2`) || !strings.Contains(text, `"level":"WARN"`) ||
			strings.Contains(text, "mallory") || strings.Contains(text, memberSubject("mallory")) {
			t.Fatalf("the log of the held back opening is %s", text)
		}
		// The first tenant leaves the hour, and there is room again.
		f.exec(`UPDATE stego.stego_tenants SET provisioned_at = now() - interval '61 minutes' WHERE tenant_id = '` + first + `'`)
		if w := f.open(t, "mallory", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the opening after the hour answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T08 The grant to open a tenant provisions and retires no tenant, and the opening decides no other permission", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		id := f.opened(t, "ann", "k-1")
		for route, body := range map[string]string{"POST /stego/tenants": adminsBody("bob", "ann"), "POST /stego/tenants/" + id + "/retire": "",
			"POST /stego/tenants/" + id + "/admins": adminsBody("", "bob")} {
			f.want(t, http.StatusNotFound, ErrorCodeDenied, "ann", route, "k-2", body)
		}
		// An operator with no grant to open a tenant opens none.
		f.decision.setAllow(func(_, action, resource string) bool { return action != openPermission })
		if w := f.open(t, "op", "k-3"); w.Code != http.StatusNotFound {
			t.Errorf("the opening of an operator who may only provision answered %d %s, want 404", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T10 A body with a member is 400, whatever it names, and so is a call with no key", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		for _, body := range []string{`{"tenant_id":"bob"}`, `{"tenant_id":"ann"}`, `{"admins":[{"subject":"bob"}]}`, `{"x":null}`, `[]`, `null`, `"bob"`, `{} {}`, `{`} {
			if code, got := f.send(t, "ann", "POST /stego/my-tenants", "k-1", body); code != http.StatusBadRequest {
				t.Errorf("the body %s answered %d %s, want 400", body, code, got)
			}
		}
		if w := f.open(t, "ann", ""); w.Code != http.StatusBadRequest {
			t.Errorf("a call with no Idempotency-Key answered %d, want 400", w.Code)
		}
		if n := f.count(`SELECT count(*) FROM stego.stego_tenants`); n != 0 {
			t.Errorf("the refused calls left %d tenants, want none", n)
		}
		// The names that a request can send choose nothing.
		if got := f.want(t, http.StatusCreated, "tenant_id", "ann", "POST /stego/my-tenants?tenant_id=bob&tenant=bob", "k-2", "{}", tenant.Header, "bob"); strings.Contains(got, "bob") {
			t.Errorf("a part of the request chose the tenant: %s", got)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T12 A lock wait that ends in the opening, after its first lock, answers so that a retry can pass and leaves nothing", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		// The key of the request is 409 as for each other command, whose wait for a key is a call that runs still.
		for table, want := range map[string]int{"stego.idempotency_keys": http.StatusConflict, audit.RecordSchema + "." + audit.HeadsTable: http.StatusServiceUnavailable,
			"stego_outbox.messages": http.StatusServiceUnavailable} {
			tx, err := f.env.admin.Begin()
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
			if _, code, _ := openAnswer(t, w); want == http.StatusServiceUnavailable && (code != ErrorCodeUnavailable || w.Header().Get("Retry-After") == "") {
				t.Errorf("with %s locked, the opening answered the code %q with Retry-After %q, want %s and a time", table, code, w.Header().Get("Retry-After"), ErrorCodeUnavailable)
			}
			if f.left() != [6]int{} {
				t.Fatalf("with %s locked, the opening left %v (tenants, openings, members, audit rows, keys, tuples), want nothing", table, f.left())
			}
		}
		if w := f.open(t, "ann", "k-1"); w.Code != http.StatusCreated {
			t.Fatalf("the retry under the same key answered %d %s, want 201", w.Code, w.Body)
		}
	})

	t.Run("ST-SUP-RC27-OC19-T05 A spec with no admin relation or no valid limit serves no opening", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		good := f.specs[tenant.ProvisionAction]
		none := good
		none.AdminRelation = ""
		for name, spec := range map[string]OpenSpec{"no admin relation": {TenantSpec: none, PerHour: 1, PerPerson: 1}, "no openings": {TenantSpec: good, PerPerson: 1},
			"too many openings": {TenantSpec: good, PerHour: MaxOpeningsPerHour + 1, PerPerson: 1}} {
			if _, err := ServeOpenTenant(f.rt, spec); err == nil {
				t.Errorf("a spec with %s was taken", name)
			}
		}
	})
}
