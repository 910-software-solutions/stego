package service

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// newRetiringService is a service with tenant provisioning, whose job of the destination billing retires, that of
// orders still gets messages, and that of loose retires and need not land. user:ops is the operator of the service.
func newRetiringService(t *testing.T) *parkedService {
	t.Helper()
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	ctx := context.Background()
	if err := Migrate(ctx, MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1'), ('t2'), ('t3');
		INSERT INTO public.stego_tenants (tenant_id, retired_at) VALUES ('gone', now())`); err != nil {
		t.Fatal(err)
	}
	// The operator and the other person have an account, and belong to no tenant.
	fixAccounts(t, f.admin)
	newAccount(t, f.admin, "ops")
	newAccount(t, f.admin, "nobody")
	tx, err := f.admin.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec("SET LOCAL ROLE " + f.owner); err != nil {
		t.Fatal(err)
	}
	sends := map[string]string{"place-order": "create_order"}
	for _, senders := range []map[string]string{sends, nil} {
		if err := outbox.Record(ctx, tx, f.owner, f.outboxRelay, []outbox.Declared{{Destination: "orders", Worker: "orders", Senders: sends},
			{Destination: "billing", Worker: "bill", Senders: senders}, {Destination: "loose", Worker: "loose", Senders: senders}}); err != nil {
			t.Fatal(err)
		}
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	conn, err := DialSpiceDB(spice)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	provider, err := authz.NewSpiceDB(conn)
	if err != nil {
		t.Fatal(err)
	}
	_, sub, _ := strings.Cut(personOf(t, "ops"), ":")
	if _, err := provider.Touch(ctx, []authz.Tuple{{Resource: authz.Resource{Type: "service", ID: "todo-svc"}, Relation: "operator",
		Subject: authz.Subject{Type: "user", ID: sub}}}, nil); err != nil {
		t.Fatal(err)
	}
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice,
		CursorKey: []byte(strings.Repeat("k", 32)), ServiceVersion: "1.0.0"}
	declared := parts(nil, nil)
	declared.Workers.TenantSchema = "public"
	declared.Destinations = []outbox.Rules{{Name: "billing", MustLand: true, Idempotent: true}, {Name: "orders", MustLand: true, Idempotent: true}, {Name: "loose"}}
	route := "POST " + parkedBase + TenantsPath
	declared.Provisioning = &Provisioning{ResourceType: "service", Provision: "create_order", Retire: "create_order", AdminRelation: "admin", ProvisionRoute: route,
		AdminsRoute: route + "/{tenantId}/admins", MyTenantsRoute: "GET " + parkedBase + "/stego/my-tenants",
		RetireRoute: route + RetireTailPath, RetiringRoute: "POST " + parkedBase + RetiringPath}
	svc, err := New(ctx, settings, declared)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	router := http.NewServeMux()
	router.Handle(declared.Provisioning.RetiringRoute, svc.RetiringMessages())
	return &parkedService{f: f, svc: svc, handler: svc.RoutedMiddleware(router, router), signing: signing}
}

func TestRetiringMessages(t *testing.T) {
	s := newRetiringService(t)
	url := func(destination string) string { return parkedBase + "/stego/retiring/" + destination + ":resolve" }
	call := func(t *testing.T, subject, destination, body string, want int) map[string]any {
		t.Helper()
		status, text := s.call(t, "", subject, http.MethodPost, url(destination), body)
		if status != want {
			t.Fatalf("%s for %s gave %d %s, want %d", body, destination, status, text, want)
		}
		noLeak(t, text)
		for _, name := range []string{"t1", "t2", "t3", "gone"} {
			if strings.Contains(string(text), `"`+name+`"`) {
				t.Fatalf("the answer names the tenant %s: %s", name, text)
			}
		}
		var answer map[string]any
		if err := json.Unmarshal(text, &answer); err != nil {
			t.Fatal(err)
		}
		return answer
	}
	states := func(t *testing.T, destination string) string {
		t.Helper()
		var text sql.NullString
		if err := s.f.admin.QueryRow(`SELECT string_agg(tenant_id || ' ' || state || ' ' || n, ', ' ORDER BY tenant_id, state) FROM
			(SELECT tenant_id, state, count(*) AS n FROM stego_outbox.messages WHERE destination = $1 GROUP BY 1, 2) AS x`, destination).Scan(&text); err != nil {
			t.Fatal(err)
		}
		return text.String
	}
	park := func(t *testing.T, tenantID, destination string, n int) {
		t.Helper()
		for range n {
			s.parkRow(t, tenantID, destination, destination != "loose", destination != "loose")
		}
	}
	reset := func(t *testing.T) {
		t.Helper()
		if _, err := s.f.admin.Exec(`DELETE FROM stego_outbox.messages`); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("ST-SUP-RP14-LC23-T01 The operator drops or sends again every failed message of a job that retires, with an audit row in the tenant of each", func(t *testing.T) {
		park(t, "t1", "billing", 3)
		park(t, "t3", "billing", 2)
		park(t, "gone", "billing", 1)
		park(t, "t1", "orders", 1)
		// The count must be the one of now, and the answer gives it.
		if got := call(t, "ops", "billing", `{"resolution":"discarded","count":4}`, http.StatusConflict); got["failed"] != 5.0 || got["code"] != "conflict" {
			t.Fatalf("the conflict is %v", got)
		}
		if got := call(t, "ops", "billing", `{"resolution":"discarded","count":5}`, http.StatusOK); got["resolved"] != 5.0 || got["failed"] != 0.0 || got["next"] != nil {
			t.Fatalf("the answer is %v", got)
		}
		if got := states(t, "billing"); got != "gone parked 1, t1 discarded 3, t3 discarded 2" {
			t.Fatalf("the messages are %s", got)
		}
		var rows string
		if err := s.f.admin.QueryRow(`SELECT string_agg(tenant_id || ' ' || n, ', ' ORDER BY tenant_id) FROM (SELECT tenant_id, count(*) AS n FROM `+
			audit.RecordSchema+`.`+audit.EventsTable+` WHERE action = $1 AND actor_id = $2 GROUP BY 1) AS x`, ResolveAction, personOf(t, "ops")).Scan(&rows); err != nil || rows != "t1 3, t3 2" {
			t.Fatalf("the audit rows are %q, %v", rows, err)
		}
		// Sent again: they wait for the worker once more. A second call with nothing left changes nothing.
		reset(t)
		park(t, "t2", "billing", 2)
		call(t, "ops", "billing", `{"resolution":"not_acted","count":2}`, http.StatusOK)
		if got := states(t, "billing"); got != "t2 pending 2" {
			t.Fatalf("the messages are %s", got)
		}
		if got := call(t, "ops", "billing", `{"resolution":"not_acted","count":0}`, http.StatusOK); got["resolved"] != 0.0 {
			t.Fatalf("a call with nothing failed gave %v", got)
		}
	})

	t.Run("ST-SUP-RP14-LC23-T02 Only the holder of the Retire permission resolves them, only for a job that retires, and nothing changes else", func(t *testing.T) {
		reset(t)
		park(t, "t1", "billing", 1)
		park(t, "t1", "orders", 1)
		park(t, "t1", "loose", 1)
		before := states(t, "billing") + states(t, "orders") + states(t, "loose")
		for name, c := range map[string]struct {
			subject, destination, body string
			status                     int
		}{
			"a person with no permission":           {"nobody", "billing", `{"resolution":"discarded","count":1}`, http.StatusNotFound},
			"a sign-in with no account":             {"stranger", "billing", `{"resolution":"discarded","count":1}`, http.StatusNotFound},
			"no permission and an unknown job":      {"nobody", "none", `{"resolution":"discarded","count":1}`, http.StatusNotFound},
			"a job that still gets messages":        {"ops", "orders", `{"resolution":"discarded","count":1}`, http.StatusConflict},
			"a job that no release has":             {"ops", "none", `{"resolution":"discarded","count":0}`, http.StatusConflict},
			"the authorization relay":               {"ops", "authz", `{"resolution":"discarded","count":0}`, http.StatusConflict},
			"a drop of messages that need not land": {"ops", "loose", `{"resolution":"discarded","count":1}`, http.StatusConflict},
			"acted for every message":               {"ops", "billing", `{"resolution":"acted","count":1}`, http.StatusBadRequest},
			"a count and a next":                    {"ops", "billing", `{"resolution":"discarded","count":1,"next":"AAAA"}`, http.StatusBadRequest},
			"no count":                              {"ops", "billing", `{"resolution":"discarded"}`, http.StatusBadRequest},
			"a member that is not one of the body":  {"ops", "billing", `{"resolution":"discarded","count":1,"tenant":"t1"}`, http.StatusBadRequest},
			"a next that the service did not give":  {"ops", "billing", `{"resolution":"discarded","next":"AAAA"}`, http.StatusBadRequest},
		} {
			t.Run(name, func(t *testing.T) { call(t, c.subject, c.destination, c.body, c.status) })
		}
		if after := states(t, "billing") + states(t, "orders") + states(t, "loose"); after != before {
			t.Fatalf("the messages were %s and are %s", before, after)
		}
		// Its caller has no tenant whose chain could hold an audit row of a denied call, so none is written.
		var denied int
		if err := s.f.admin.QueryRow(`SELECT count(*) FROM `+audit.RecordSchema+`.`+audit.EventsTable+` WHERE action = $1 OR outcome = 'denied'`,
			RetiringAction).Scan(&denied); err != nil || denied != 0 {
			t.Fatalf("%d audit rows of the denied calls, %v", denied, err)
		}
	})

	t.Run("ST-SUP-RP14-LC23-T03 One call resolves at most its bound, and the next one goes on with the messages that the first one counted", func(t *testing.T) {
		reset(t)
		if _, err := s.f.admin.Exec(`INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload, outgoing_key, state,
			created_at, available_at, attempts, must_land, idempotent, failure_code, parked_from, parked_at)
			SELECT gen_random_uuid(), CASE WHEN n <= 300 THEN 't1' ELSE 't2' END, 'billing', 'k:' || n, 'invoice.sent', '{}'::bytea, 'o-' || n, 'parked',
			now(), now(), 1, true, true, 'refused', 'dispatching', now() FROM generate_series(1, $1) AS n`, RetiringLimit+20); err != nil {
			t.Fatal(err)
		}
		first := call(t, "ops", "billing", fmt.Sprintf(`{"resolution":"discarded","count":%d}`, RetiringLimit+20), http.StatusOK)
		next, _ := first["next"].(string)
		if first["resolved"] != float64(RetiringLimit) || first["failed"] != 20.0 || next == "" {
			t.Fatalf("the first call gave %v", first)
		}
		// Three more fail before the next call: one in a tenant that is done, one in the tenant that is not, and one in a
		// tenant that the call has not reached. The operator did not see them, so next never takes them.
		park(t, "t1", "billing", 1)
		park(t, "t2", "billing", 1)
		park(t, "t3", "billing", 1)
		// The next one is for this caller, this job and this resolution only.
		call(t, "ops", "billing", `{"resolution":"not_acted","next":"`+next+`"}`, http.StatusBadRequest)
		call(t, "ops", "loose", `{"resolution":"discarded","next":"`+next+`"}`, http.StatusBadRequest)
		if last := call(t, "ops", "billing", `{"resolution":"discarded","next":"`+next+`"}`, http.StatusOK); last["resolved"] != 20.0 || last["failed"] != 3.0 || last["next"] != nil {
			t.Fatalf("the last call gave %v", last)
		}
		// The same next once more finds nothing of its own.
		if again := call(t, "ops", "billing", `{"resolution":"discarded","next":"`+next+`"}`, http.StatusOK); again["resolved"] != 0.0 || again["failed"] != 3.0 {
			t.Fatalf("the repeated call gave %v", again)
		}
		if got := states(t, "billing"); got != "t1 discarded 300, t1 parked 1, t2 discarded 220, t2 parked 1, t3 parked 1" {
			t.Fatalf("the messages are %s", got)
		}
	})
}
