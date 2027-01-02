package command

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	otellog "go.opentelemetry.io/otel/log"
	sdklog "go.opentelemetry.io/otel/sdk/log"

	"github.com/910-software-solutions/stego/registry/runtime/account"
	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const memberIssuer = "https://issuer.example"

// memberService is a service of its own, so the log limits that a process keeps for a service are not those of the other
// tests.
const memberService = "members"

// memberSubject is the subject of the person sub of the issuer of the tests.
func memberSubject(sub string) string {
	return "user:" + accounttest.ID(memberIssuer, sub)
}

// landed is a stand-in for the provider: it holds the tuples of one relation of each resource. land delivers what the
// outbox holds, in its order, as the relay does; until then a change waits in the outbox.
type landed struct {
	e *env

	mu     sync.Mutex
	after  int
	tuples map[string]bool
	// read, when set, runs after each read and before its answer; partial makes the read say that it named not each holder.
	read    func()
	partial bool
	fail    error
}

func (l *landed) SubjectsOf(_ context.Context, resource authz.Resource, relation string, limit int) ([]authz.Subject, bool, error) {
	l.mu.Lock()
	var subjects []authz.Subject
	for tuple := range l.tuples {
		if subject, ok := strings.CutPrefix(tuple, resource.Type+":"+resource.ID+"#"+relation+"@"); ok {
			kind, id, _ := strings.Cut(subject, ":")
			subjects = append(subjects, authz.Subject{Type: kind, ID: id})
		}
	}
	read, partial, fail := l.read, l.partial, l.fail
	l.mu.Unlock()
	if read != nil {
		read()
	}
	return subjects, !partial && len(subjects) <= limit, fail
}

// staged gives the writes that wait in the outbox, in the order in which the relay lands them.
func (l *landed) staged(t *testing.T) (writes [][3]string, last int) {
	t.Helper()
	rows, err := l.e.admin.QueryContext(l.e.ctx, `SELECT sequence, convert_from(payload, 'UTF8') FROM stego_outbox.messages
 WHERE destination = 'authz' AND sequence > $1 ORDER BY sequence`, l.after)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	last = l.after
	for rows.Next() {
		var text string
		if err := rows.Scan(&last, &text); err != nil {
			t.Fatal(err)
		}
		var message struct {
			Op    string `json:"op"`
			Tuple struct {
				ResourceType string `json:"resource_type"`
				ResourceID   string `json:"resource_id"`
				Relation     string `json:"relation"`
				SubjectType  string `json:"subject_type"`
				SubjectID    string `json:"subject_id"`
			} `json:"tuple"`
		}
		if err := json.Unmarshal([]byte(text), &message); err != nil {
			t.Fatal(err)
		}
		m := message.Tuple
		writes = append(writes, [3]string{message.Op, m.ResourceType + ":" + m.ResourceID + "#" + m.Relation, m.SubjectType + ":" + m.SubjectID})
	}
	return writes, last
}

func (l *landed) land(t *testing.T) {
	t.Helper()
	writes, last := l.staged(t)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.after = last
	for _, write := range writes {
		switch write[0] {
		case "touch":
			l.tuples[write[1]+"@"+write[2]] = true
		case "delete":
			delete(l.tuples, write[1]+"@"+write[2])
		case "delete_relation":
			for tuple := range l.tuples {
				if strings.HasPrefix(tuple, write[1]+"@") {
					delete(l.tuples, tuple)
				}
			}
		case "delete_tenant":
		default:
			t.Fatalf("the relay got the operation %q", write[0])
		}
	}
}

// orderShares are the shares of a service whose orders can be shared for viewing.
func orderShares() *SharesSpec {
	return &SharesSpec{Schema: "stego", Entities: map[string]SharedEntity{"ent-order": {ResourceType: "order", Relations: []string{"viewer"}}}}
}

// memberFixture is a command runtime with each route of the tenant provisioning.
type memberFixture struct {
	*env
	rt       *Runtime
	members  *tenant.Members
	provider *landed
	logs     *logRecorder
	handler  http.Handler
	signing  *authntest.Key
	accounts *account.Accounts
	routes   http.Handler
	specs    map[tenant.RequestAction]TenantSpec
	// list is the handler of the tenant list, which a test can replace.
	list http.Handler
}

func newMemberFixture(t *testing.T, perPerson, perHour int, roles ...string) *memberFixture {
	t.Helper()
	e := newEnv(t)
	list, err := tenant.Migration("stego", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	members, err := tenant.MembersMigration("stego", e.roles[0])
	if err != nil {
		t.Fatal(err)
	}
	shares, err := tenant.SharesMigration("stego", e.roles[0], true)
	if err != nil {
		t.Fatal(err)
	}
	answers, err := idempotency.GuestAnswersMigration("stego", e.roles[0], e.roles[1], false)
	if err != nil {
		t.Fatal(err)
	}
	e.exec(list)
	e.exec(members, shares, answers)
	accounts := e.accounts(t)
	f := &memberFixture{env: e, logs: &logRecorder{}, provider: &landed{e: e, tuples: map[string]bool{}}, specs: map[tenant.RequestAction]TenantSpec{}}
	f.rt = e.runtime(func(c *Config) {
		c.Entities, c.Service, c.Logger = nil, memberService, sdklog.NewLoggerProvider(sdklog.WithProcessor(sdklog.NewSimpleProcessor(f.logs)))
	})
	if f.members, err = tenant.NewMembersAndGuests(e.pool, "stego", tenant.MaxMembersAge); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	handle := func(route string, h http.Handler, err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		mux.Handle(route, h)
	}
	base := TenantSpec{ResourceType: "service", Schema: "stego", SubjectType: "user", AdminRelation: "admin", TrustedIssuers: []string{memberIssuer},
		Members: f.members, Accounts: accounts, Holders: f.provider, Roles: roles, Shares: orderShares()}
	for route, c := range map[string]struct {
		action     tenant.RequestAction
		permission string
	}{"POST /stego/tenants": {tenant.ProvisionAction, "provision"}, "POST /stego/tenants/{tenantId}/retire": {tenant.RetireAction, "retire"},
		"POST /stego/tenants/{tenantId}/admins": {tenant.AdminsAction, "provision"}} {
		spec := base
		spec.Action, spec.Permission = c.action, c.permission
		f.specs[c.action] = spec
		h, err := ServeTenant(f.rt, spec)
		handle(route, h, err)
	}
	open := OpenSpec{TenantSpec: base, PerHour: perHour, PerPerson: perPerson}
	open.Permission = openPermission
	h, err := ServeOpenTenant(f.rt, open)
	handle("POST /stego/my-tenants", h, err)
	h, err = ServeMyTenants(f.rt, MyTenantsSpec{SubjectType: "user", Members: f.members})
	handle("GET /stego/my-tenants", h, err)
	cursors, err := query.New(query.Config{DB: f.rt.cfg.DB, Service: memberService, CursorKey: bytes.Repeat([]byte{'k'}, query.MinCursorKey)})
	if err != nil {
		t.Fatal(err)
	}
	h, err = ServeTenantList(f.rt, TenantListSpec{ResourceType: "service", Schema: "stego", SubjectType: "user", Cursors: cursors})
	f.list = h
	handle("GET /stego/tenants", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { f.list.ServeHTTP(w, r) }), err)
	f.signing = authntest.NewKey(t, "k1")
	keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	f.accounts, f.routes, f.handler = accounts, mux, verifier.Middleware(mux)
	// Each person may open a tenant, and only op holds the permissions of the operator.
	e.decision.setAllow(func(subject, action, resource string) bool {
		return resource == "UNQUALIFIED service:"+memberService && (action == openPermission || subject == memberSubject("op"))
	})
	t.Cleanup(func() { e.decision.setAllow(nil) })
	return f
}

// send makes a request as the person sub, and gives the status and the body.
func (f *memberFixture) send(t *testing.T, sub, route, key, body string, headers ...string) (int, string) {
	t.Helper()
	w := f.request(t, sub, route, key, body, headers...)
	return w.Code, w.Body.String()
}

// request makes a request as the person sub, and gives the whole answer.
func (f *memberFixture) request(t *testing.T, sub, route, key, body string, headers ...string) *httptest.ResponseRecorder {
	t.Helper()
	method, path, _ := strings.Cut(route, " ")
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "orders", sub, time.Now()), f.signing))
	if key != "" {
		r.Header.Set("Idempotency-Key", `"`+key+`"`)
	}
	for i := 0; i+1 < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	f.handler.ServeHTTP(w, r)
	return w
}

// want makes a request as send does, and requires its status and that its body holds text.
func (f *memberFixture) want(t *testing.T, status int, text, sub, route, key, body string, headers ...string) string {
	t.Helper()
	code, got := f.send(t, sub, route, key, body, headers...)
	if code != status || !strings.Contains(got, text) {
		t.Fatalf("%s by %s with %s answered %d %s, want %d with %q", route, sub, body, code, got, status, text)
	}
	return got
}

func (f *memberFixture) opened(t *testing.T, sub, key string) string {
	t.Helper()
	var body struct {
		TenantID string `json:"tenant_id"`
	}
	if err := json.Unmarshal([]byte(f.want(t, http.StatusCreated, "tenant_id", sub, "POST /stego/my-tenants", key, "")), &body); err != nil {
		t.Fatal(err)
	}
	return body.TenantID
}

// admins gives the persons whom the provider holds as administrators of the tenant id, and memberOf those of the list.
func (f *memberFixture) admins(t *testing.T, id string) []string {
	t.Helper()
	resource, err := authz.NewResource(mustTenant(t, id), "service", memberService)
	if err != nil {
		t.Fatal(err)
	}
	subjects, _, err := f.provider.SubjectsOf(f.ctx, resource, "admin", MaxHolders)
	if err != nil {
		t.Fatal(err)
	}
	persons := personsOf(subjects)
	slices.Sort(persons)
	return persons
}

func (f *memberFixture) memberOf(t *testing.T, id string) []string {
	t.Helper()
	rows, err := f.env.admin.QueryContext(f.ctx, `SELECT person FROM stego.stego_members WHERE tenant_id = $1`, id)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var persons []string
	for rows.Next() {
		var person string
		if err := rows.Scan(&person); err != nil {
			t.Fatal(err)
		}
		persons = append(persons, person)
	}
	slices.Sort(persons)
	return persons
}

func subjectsOf(subs ...string) []string {
	persons := make([]string, len(subs))
	for i, sub := range subs {
		persons[i] = memberSubject(sub)
	}
	slices.Sort(persons)
	return persons
}

// mine is the list of the tenants ids that the person sub gets.
func mine(sub string, ids ...string) string {
	items := make([]string, len(ids))
	for i, id := range ids {
		items[i] = `{"tenant_id":"` + id + `"}`
	}
	return `{"account":"` + accounttest.ID(memberIssuer, sub) + `","items":[` + strings.Join(items, ",") + `]}`
}

func adminsBody(id string, subs ...string) string {
	admins := make([]Admin, len(subs))
	for i, sub := range subs {
		admins[i] = Admin{Subject: sub}
	}
	document := map[string]any{"admins": admins}
	if id != "" {
		document["tenant_id"] = id
	}
	body, _ := json.Marshal(document)
	return string(body)
}

func TestMembershipOpening(t *testing.T) {
	t.Run("ST-SUP-RC27-OC19-T13 A person opens a new tenant with a random ID, is its one administrator, and finds it in their list", func(t *testing.T) {
		f := newMemberFixture(t, 2, 100)
		id := f.opened(t, "ann", "k-1")
		if id == "ann" || len(id) != 36 {
			t.Fatalf("the tenant ID is %q, want a UUID that the runtime made", id)
		}
		f.provider.land(t)
		if got := f.admins(t, id); !slices.Equal(got, subjectsOf("ann")) || !slices.Equal(f.memberOf(t, id), subjectsOf("ann")) {
			t.Errorf("the administrators are %v and the members %v, want ann alone", got, f.memberOf(t, id))
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = $1 AND action = 'open-tenant' AND actor_id = $2`, id, memberSubject("ann")); n != 1 {
			t.Errorf("%d audit rows of the opening, want 1", n)
		}
		f.want(t, http.StatusOK, mine("ann", id), "ann", "GET /stego/my-tenants", "", "")
		f.want(t, http.StatusOK, mine("bob"), "bob", "GET /stego/my-tenants", "", "")
		// A header that names the tenant of another person changes neither route.
		f.want(t, http.StatusOK, mine("bob"), "bob", "GET /stego/my-tenants", "", "", tenant.Header, id)
		if other := f.opened(t, "bob", "k-1"); other == id {
			t.Error("another person with the same key got the tenant of ann")
		}
		// The next key opens a second tenant, and the declared limit of two holds the third back.
		second := f.opened(t, "ann", "k-2")
		if second == id {
			t.Error("the second key gave the first tenant")
		}
		f.want(t, http.StatusConflict, ErrorCodeTenantLimit, "ann", "POST /stego/my-tenants", "k-3", "")
		f.want(t, http.StatusBadRequest, "", "ann", "POST /stego/my-tenants", "", "")
		f.want(t, http.StatusBadRequest, ErrorCodeInvalid, "ann", "POST /stego/my-tenants", "k-4", `{"tenant_id":"mine"}`)
	})
	t.Run("ST-SUP-RC27-OC20-T01 The list gives the active tenants of the caller only, with no-store, whatever the request names", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('b'), ('a'), ('other')`)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id, retired_at) VALUES ('gone', now())`)
		for _, id := range []string{"b", "a", "gone"} {
			f.exec(`INSERT INTO stego.stego_members (person, tenant_id) VALUES ('` + memberSubject("ann") + `', '` + id + `')`)
		}
		f.exec(`INSERT INTO stego.stego_members (person, tenant_id) VALUES ('` + memberSubject("bob") + `', 'other')`)
		for _, route := range []string{"GET /stego/my-tenants", "GET /stego/my-tenants?person=bob&tenant_id=other&limit=1"} {
			if got := f.want(t, http.StatusOK, "", "ann", route, "", "", tenant.Header, "other"); got != mine("ann", "a", "b") {
				t.Errorf("%s gave %s, want a and b", route, got)
			}
		}
		r := httptest.NewRequest(http.MethodGet, "/stego/my-tenants", nil)
		w := httptest.NewRecorder()
		if f.handler.ServeHTTP(w, r); w.Code != http.StatusUnauthorized {
			t.Errorf("a request with no token answered %d", w.Code)
		}
		r.Header.Set("Authorization", "Bearer "+authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "orders", "ann", time.Now()), f.signing))
		w = httptest.NewRecorder()
		if f.handler.ServeHTTP(w, r); w.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("the list has the Cache-Control %q", w.Header().Get("Cache-Control"))
		}
	})
	t.Run("ST-SUP-RC27-OC19-T13 A repeat with the same key gives the same tenant ID, also after the stored answer is purged, and a retired one stays closed", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		id := f.opened(t, "ann", "k-1")
		if again := f.opened(t, "ann", "k-1"); again != id {
			t.Errorf("the repeat gave %q, want %q", again, id)
		}
		f.exec(`DELETE FROM stego.idempotency_keys`)
		if again := f.opened(t, "ann", "k-1"); again != id {
			t.Errorf("the repeat after the purge gave %q, want %q", again, id)
		}
		if n := f.count(`SELECT count(*) FROM stego.stego_tenants`); n != 1 {
			t.Errorf("the list holds %d tenants, want 1", n)
		}
		f.want(t, http.StatusOK, "retired", "op", "POST /stego/tenants/"+id+"/retire", "k-r", "")
		f.want(t, http.StatusConflict, ErrorCodeRetired, "ann", "POST /stego/my-tenants", "k-1", "")
		if f.opened(t, "ann", "k-2") == id {
			t.Error("the retired tenant opened again")
		}
	})
	t.Run("ST-SUP-RC27-OC19-T13 Openings at one time with one key and with many keep to one tenant, and a full hour answers 503 with Retry-After", func(t *testing.T) {
		f := newMemberFixture(t, 1, 2)
		var wg sync.WaitGroup
		var mu sync.Mutex
		got := map[int]int{}
		for i := range 16 {
			wg.Go(func() {
				code, _ := f.send(t, "ann", "POST /stego/my-tenants", fmt.Sprintf("k-%d", i%4), "")
				mu.Lock()
				defer mu.Unlock()
				got[code]++
			})
		}
		wg.Wait()
		if got[http.StatusCreated] != 4 || got[http.StatusConflict] != 12 || f.count(`SELECT count(*) FROM stego.stego_tenants`) != 1 {
			t.Errorf("the calls answered %v, want 201 for the four with the key that opened the one tenant", got)
		}
		f.opened(t, "bob", "k-1")
		f.want(t, http.StatusServiceUnavailable, ErrorCodeOpenBusy, "cid", "POST /stego/my-tenants", "k-1", "")
	})
	t.Run("ST-SUP-RC27-OC19-T13 A person without the permission opens nothing, and the log line names the person", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.decision.setAllow(func(string, string, string) bool { return false })
		f.want(t, http.StatusNotFound, ErrorCodeDenied, "ann", "POST /stego/my-tenants", "k-1", "")
		if n := f.count(`SELECT count(*) FROM stego.stego_tenants`) + f.count(`SELECT count(*) FROM stego.audit_event`); n != 0 {
			t.Errorf("the refused opening left %d rows", n)
		}
		f.lines(t, [4]string{OpenTenantCommand, "denied", ErrorCodeDenied, memberSubject("ann")})
	})
}

// lines requires the counted log lines of refused provisioning calls: the command, the outcome, the code and the
// principal of each.
func (f *memberFixture) lines(t *testing.T, want ...[4]string) {
	t.Helper()
	var got [][4]string
	for _, record := range f.logs.all() {
		if record.EventName() != "command.tenant_outcome.unlisted" {
			continue
		}
		values := map[string]string{}
		record.WalkAttributes(func(kv attribute.KeyValue) bool {
			values[string(kv.Key)] = kv.Value.Emit()
			return true
		})
		line := [4]string{values["stego.action"], values["stego.outcome"], values["stego.error_code"], values["stego.principal"]}
		// A refused acceptance of an invitation names no person.
		attributes := 4
		if line[0] == AcceptCommand {
			attributes = 3
		}
		if len(values) != attributes || (record.Severity() == otellog.SeverityWarn) == (line[1] == "ok") {
			t.Errorf("the log line holds %v at severity %s", values, record.Severity())
		}
		got = append(got, line)
	}
	if !slices.Equal(got, want) || f.rt.UnlistedOutcomes() != int64(len(want)) {
		t.Errorf("the log lines are %v, counted %d, want %v", got, f.rt.UnlistedOutcomes(), want)
	}
}

func TestMembershipProvisioning(t *testing.T) {
	t.Run("ST-SUP-RC27-OC13-T04 A Provision makes the first administrators members, refuses one with 100 memberships and an ID that no header can carry", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.want(t, http.StatusCreated, "org-a", "op", "POST /stego/tenants", "k-1", adminsBody("org-a", "ann", "bob"))
		f.provider.land(t)
		if !slices.Equal(f.memberOf(t, "org-a"), subjectsOf("ann", "bob")) || !slices.Equal(f.admins(t, "org-a"), subjectsOf("ann", "bob")) {
			t.Errorf("the members are %v and the administrators %v, want ann and bob", f.memberOf(t, "org-a"), f.admins(t, "org-a"))
		}
		for _, id := range []string{"org b", "orgé", "org\u00a0c"} {
			f.want(t, http.StatusBadRequest, `"tenant_id"`, "op", "POST /stego/tenants", "k-2", adminsBody(id, "ann"))
		}
		f.want(t, http.StatusBadRequest, `"admins"`, "op", "POST /stego/tenants", "k-3", `{"tenant_id":"org-d"}`)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) SELECT 'm' || n FROM generate_series(1, 100) AS n`)
		f.exec(`INSERT INTO stego.stego_members (person, tenant_id) SELECT '` + memberSubject("full") + `', 'm' || n FROM generate_series(1, 100) AS n`)
		f.want(t, http.StatusConflict, ErrorCodeMemberLimit, "op", "POST /stego/tenants", "k-4", adminsBody("org-e", "bob", "full"))
		if n := f.count(`SELECT count(*) FROM stego.stego_tenants WHERE tenant_id = 'org-e'`); n != 0 {
			t.Error("the refused Provision left its tenant")
		}
	})
	t.Run("ST-SUP-RC27-OC12-T08 A Retire deletes the members and keeps the opening row", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		id := f.opened(t, "ann", "k-1")
		if _, err := f.members.Select(f.ctx, f.principal(t, "ann"), "", id); err != nil {
			t.Fatal(err)
		}
		f.want(t, http.StatusOK, "retired", "op", "POST /stego/tenants/"+id+"/retire", "k-2", "")
		if len(f.memberOf(t, id)) != 0 || f.count(`SELECT count(*) FROM stego.stego_openings WHERE tenant_id = $1`, id) != 1 {
			t.Error("the Retire did not delete the members alone")
		}
		if _, err := f.members.Select(f.ctx, f.principal(t, "ann"), "", id); !errors.Is(err, tenant.ErrNotMember) {
			t.Errorf("right after the Retire the member got %v", err)
		}
		f.want(t, http.StatusOK, mine("ann"), "ann", "GET /stego/my-tenants", "", "")
	})
	t.Run("ST-SUP-RC27-OC10-T03 A member of a tenant, and a caller who names one in a header, get nothing on a provisioning route from it, and each refused call leaves a log line with the principal", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		id := f.opened(t, "ann", "k-1")
		f.provider.land(t)
		var want [][4]string
		for _, c := range []struct{ route, body, command string }{
			{"POST /stego/tenants", adminsBody("org-x", "ann"), ProvisionCommand},
			{"POST /stego/tenants/" + id + "/retire", "", RetireCommand},
			{"POST /stego/tenants/" + id + "/admins", adminsBody("", "ann", "mal"), SetAdminsCommand},
			{"GET /stego/tenants", "", ListTenantsCommand},
		} {
			// ann administers the tenant and names it; mal names it and belongs to nothing.
			for _, sub := range []string{"ann", "mal"} {
				key := "k-2"
				if strings.HasPrefix(c.route, "GET") {
					key = ""
				}
				f.want(t, http.StatusNotFound, ErrorCodeDenied, sub, c.route, key, c.body, tenant.Header, id)
				want = append(want, [4]string{c.command, "denied", ErrorCodeDenied, memberSubject(sub)})
			}
		}
		f.lines(t, want...)
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE action <> 'open-tenant'`); n != 0 {
			t.Errorf("the refused calls wrote %d audit rows", n)
		}
		if !slices.Equal(f.memberOf(t, id), subjectsOf("ann")) || f.count(`SELECT count(*) FROM stego.stego_tenants WHERE retired_at IS NULL`) != 1 {
			t.Error("a refused call changed the list")
		}
		// The decision of each took the caller and the resource of the whole service, and no tenant.
		for _, call := range f.decision.taken() {
			if call.Resource != "UNQUALIFIED service:"+memberService {
				t.Errorf("a provisioning route was decided on %s", call.Resource)
			}
		}
	})
	t.Run("ST-SUP-RC27-OC16-T05 The operator with no tenant lists the tenants in pages, and the log line names the operator", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('a'), ('b'), ('c')`)
		first := f.want(t, http.StatusOK, `"next"`, "op", "GET /stego/tenants?limit=2", "", "")
		var page struct {
			Items []tenantItem `json:"items"`
			Next  string       `json:"next"`
		}
		if err := json.Unmarshal([]byte(first), &page); err != nil || len(page.Items) != 2 {
			t.Fatalf("the first page is %s (%v)", first, err)
		}
		f.want(t, http.StatusOK, `"tenant_id":"c"`, "op", "GET /stego/tenants?limit=2&cursor="+page.Next, "", "")
		// The cursor opens for no other person.
		f.want(t, http.StatusBadRequest, ErrorCodeInvalid, "ann", "GET /stego/tenants?limit=2&cursor="+page.Next, "", "")
		f.lines(t, [4]string{ListTenantsCommand, "ok", "", memberSubject("op")}, [4]string{ListTenantsCommand, "ok", "", memberSubject("op")})
		if n := f.count(`SELECT count(*) FROM stego.audit_event`); n != 0 {
			t.Errorf("the list wrote %d audit rows", n)
		}
	})
	t.Run("ST-SUP-RC27-OC21-T05 A spec that lacks the list of members, the reader or a limit serves nothing", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		change := func(of func(*TenantSpec)) TenantSpec {
			spec := f.specs[tenant.AdminsAction]
			of(&spec)
			return spec
		}
		for name, spec := range map[string]TenantSpec{
			"no list of members": change(func(s *TenantSpec) { s.Members = nil }),
			"no accounts":        change(func(s *TenantSpec) { s.Accounts = nil }),
			"no reader":          change(func(s *TenantSpec) { s.Holders = nil }),
			"no admin relation":  change(func(s *TenantSpec) { s.AdminRelation = "" }),
			"the action open":    change(func(s *TenantSpec) { s.Action = tenant.OpenAction }),
		} {
			if _, err := ServeTenant(f.rt, spec); err == nil {
				t.Errorf("a spec with %s was taken", name)
			}
		}
		open := OpenSpec{TenantSpec: f.specs[tenant.ProvisionAction], PerHour: 1}
		for _, perPerson := range []int{0, -1, tenant.MaxTenantsPerPerson + 1} {
			open.PerPerson = perPerson
			if _, err := ServeOpenTenant(f.rt, open); err == nil {
				t.Errorf("an opening with %d tenants for each person was taken", perPerson)
			}
		}
		open.PerPerson, open.Members = 1, nil
		if _, err := ServeOpenTenant(f.rt, open); err == nil {
			t.Error("an opening was served with no list of members")
		}
		if _, err := ServeMyTenants(f.rt, MyTenantsSpec{SubjectType: "user"}); err == nil {
			t.Error("the list of the caller's tenants was served with no list of members")
		}
	})
}

func (f *memberFixture) principal(t *testing.T, sub string) authz.Principal {
	t.Helper()
	verifier, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	v, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: verifier, Accounts: accounttest.Source(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(v.Stop)
	identity, err := accounttest.Verified(t, v, authntest.Mint(t, authntest.Header("k1"), authntest.Claims(memberIssuer, "orders", sub, time.Now()), f.signing))
	if err != nil {
		t.Fatal(err)
	}
	p, err := authz.Person("user", identity)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSetAdmins(t *testing.T) {
	const route = "POST /stego/tenants/org-a/admins"
	provisioned := func(t *testing.T, subs ...string) *memberFixture {
		t.Helper()
		f := newMemberFixture(t, 1, 100)
		f.want(t, http.StatusCreated, "org-a", "op", "POST /stego/tenants", "k-0", adminsBody("org-a", subs...))
		return f
	}
	t.Run("ST-SUP-RC27-OC21-T02 The change sets, adds and removes, touches before it deletes, and answers an inactive tenant with 409", func(t *testing.T) {
		f := provisioned(t, "ann", "bob")
		f.provider.land(t)
		if _, err := f.members.Select(f.ctx, f.principal(t, "ann"), "", "org-a"); err != nil {
			t.Fatal(err)
		}
		f.want(t, http.StatusOK, `"tenant_id":"org-a"`, "op", route, "k-1", adminsBody("", "bob", "cid"))
		writes, _ := f.provider.staged(t)
		var ops []string
		for _, write := range writes {
			ops = append(ops, write[0]+" "+write[2])
		}
		if want := []string{"touch " + memberSubject("bob"), "touch " + memberSubject("cid"), "delete " + memberSubject("ann")}; !slices.Equal(ops, want) {
			t.Errorf("the change staged %v, want %v", ops, want)
		}
		f.provider.land(t)
		if !slices.Equal(f.memberOf(t, "org-a"), subjectsOf("bob", "cid")) || !slices.Equal(f.admins(t, "org-a"), subjectsOf("bob", "cid")) {
			t.Errorf("the members are %v and the administrators %v, want bob and cid", f.memberOf(t, "org-a"), f.admins(t, "org-a"))
		}
		if _, err := f.members.Select(f.ctx, f.principal(t, "ann"), "", "org-a"); !errors.Is(err, tenant.ErrNotMember) {
			t.Errorf("right after the change the removed person got %v", err)
		}
		if n := f.count(`SELECT count(*) FROM stego.audit_event WHERE tenant_id = 'org-a' AND action = 'set-admins' AND after::text LIKE '%2%'`); n != 1 {
			t.Errorf("%d audit rows with the count of the administrators, want 1", n)
		}
		// A repeat of the key changes nothing, also after a later change.
		f.want(t, http.StatusOK, "org-a", "op", route, "k-2", adminsBody("", "dan"))
		f.want(t, http.StatusOK, "org-a", "op", route, "k-1", adminsBody("", "bob", "cid"))
		f.provider.land(t)
		if !slices.Equal(f.memberOf(t, "org-a"), subjectsOf("dan")) || !slices.Equal(f.admins(t, "org-a"), subjectsOf("dan")) {
			t.Error("the repeat of an earlier key changed the administrators back")
		}
		for _, body := range []string{"", `{"admins":[]}`, adminsBody("", "x", "x"), adminsBody("org-b", "x"), `{"admins":[{"subject":"x","issuer":"https://other.example"}]}`} {
			f.want(t, http.StatusBadRequest, "", "op", route, "k-3", body)
		}
		f.want(t, http.StatusConflict, ErrorCodeNotProvisioned, "op", "POST /stego/tenants/absent/admins", "k-4", adminsBody("", "x"))
		f.want(t, http.StatusOK, "retired", "op", "POST /stego/tenants/org-a/retire", "k-5", "")
		f.want(t, http.StatusConflict, ErrorCodeNotProvisioned, "op", route, "k-6", adminsBody("", "x"))
		if len(f.memberOf(t, "org-a"))+len(f.memberOf(t, "absent")) != 0 {
			t.Error("a refused change wrote a member")
		}
	})
	t.Run("ST-SUP-RC27-OC21-T07 After a COMMIT whose outcome nobody knows, the replica admits nobody from its cache", func(t *testing.T) {
		f := provisioned(t, "ann", "bob")
		f.provider.land(t)
		for _, sub := range []string{"ann", "bob"} {
			if _, err := f.members.Select(f.ctx, f.principal(t, sub), "", "org-a"); err != nil {
				t.Fatal(err)
			}
		}
		// A COMMIT that gives an error, as when the connection breaks at it. Here the server took nothing back or in; the
		// delete after it stands for the change that a server can have kept.
		f.exec(`CREATE FUNCTION public.fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'broken'; END $$`)
		f.exec(`CREATE CONSTRAINT TRIGGER fail_commit AFTER INSERT ON stego.stego_members DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.fail_commit()`)
		f.want(t, http.StatusInternalServerError, "", "op", route, "k-1", adminsBody("", "bob", "cid"))
		f.exec(`DELETE FROM stego.stego_members WHERE person = '` + memberSubject("ann") + `'`)
		if _, err := f.members.Select(f.ctx, f.principal(t, "ann"), "", "org-a"); !errors.Is(err, tenant.ErrNotMember) {
			t.Errorf("after the failed COMMIT the removed person got %v, want a new read of the list", err)
		}
		if _, err := f.members.Select(f.ctx, f.principal(t, "bob"), "", "org-a"); err != nil {
			t.Errorf("a person who stays got %v", err)
		}
	})
	t.Run("ST-SUP-RC27-OC21-T03 A change that comes while the grants of the one before wait in the outbox leaves only the persons that it names", func(t *testing.T) {
		f := provisioned(t, "ann")
		f.provider.land(t)
		f.want(t, http.StatusOK, "", "op", route, "k-1", adminsBody("", "bob", "cid"))
		// The provider still holds ann alone: the grants of bob and cid and the end of ann wait in the outbox.
		if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("ann")) {
			t.Fatalf("before the relay the provider holds %v", got)
		}
		f.want(t, http.StatusOK, "", "op", route, "k-2", adminsBody("", "dan"))
		f.provider.land(t)
		if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("dan")) || !slices.Equal(f.memberOf(t, "org-a"), got) {
			t.Errorf("the administrators are %v and the members %v, want dan alone", got, f.memberOf(t, "org-a"))
		}
	})
	t.Run("ST-SUP-RC27-OC21-T03 A change that commits, or commits and lands, between the read and the lock of another leaves only the persons of the last", func(t *testing.T) {
		for _, lands := range []bool{false, true} {
			f := provisioned(t, "ann")
			f.provider.land(t)
			f.provider.read = func() {
				f.provider.read = nil
				f.want(t, http.StatusOK, "", "op", route, "k-1", adminsBody("", "bob", "cid"))
				if lands {
					f.provider.land(t)
				}
			}
			f.want(t, http.StatusOK, "", "op", route, "k-2", adminsBody("", "dan"))
			f.provider.land(t)
			if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("dan")) || !slices.Equal(f.memberOf(t, "org-a"), got) {
				t.Errorf("with the first landed %t, the administrators are %v and the members %v, want dan alone", lands, got, f.memberOf(t, "org-a"))
			}
		}
	})
	t.Run("ST-SUP-RC27-OC21-T03 Changes at one time, with the relay beside them, leave the persons of one of them", func(t *testing.T) {
		f := provisioned(t, "ann")
		f.provider.land(t)
		for round := range 4 {
			var wg sync.WaitGroup
			for i := range 6 {
				body := adminsBody("", fmt.Sprintf("p%d", i), fmt.Sprintf("q%d", i), "stays")
				wg.Go(func() {
					if code, got := f.send(t, "op", route, fmt.Sprintf("k-%d-%d", round, i), body); code != http.StatusOK {
						t.Errorf("a change answered %d %s", code, got)
					}
				})
			}
			wg.Wait()
			f.provider.land(t)
			got := f.admins(t, "org-a")
			one := false
			for i := range 6 {
				one = one || slices.Equal(got, subjectsOf(fmt.Sprintf("p%d", i), fmt.Sprintf("q%d", i), "stays"))
			}
			if !one || !slices.Equal(got, f.memberOf(t, "org-a")) {
				t.Errorf("round %d: the administrators are %v and the members %v, want those of one call", round, got, f.memberOf(t, "org-a"))
			}
		}
	})
	t.Run("ST-SUP-RC27-OC21-T04 A grant that no row of the list knows ends too, a holder that no person names ends with the whole relation, and a failed read changes nothing", func(t *testing.T) {
		f := provisioned(t, "ann")
		f.provider.land(t)
		resource, err := authz.NewResource(mustTenant(t, "org-a"), "service", memberService)
		if err != nil {
			t.Fatal(err)
		}
		admin := resource.Type + ":" + resource.ID + "#admin@"
		f.provider.tuples[admin+memberSubject("written-by-hand")] = true
		f.want(t, http.StatusOK, "", "op", route, "k-1", adminsBody("", "bob"))
		f.provider.land(t)
		if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("bob")) {
			t.Errorf("the administrators are %v, want bob alone", got)
		}
		f.provider.tuples[admin+"group:staff#member"] = true
		f.provider.partial = true
		f.want(t, http.StatusOK, "", "op", route, "k-2", adminsBody("", "bob", "cid"))
		f.provider.partial = false
		f.provider.land(t)
		if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("bob", "cid")) {
			t.Errorf("the administrators are %v, want bob and cid", got)
		}
		f.provider.fail = errors.New("the provider fails")
		f.want(t, http.StatusInternalServerError, ErrorCodeInternal, "op", route, "k-3", adminsBody("", "dan"))
		if !slices.Equal(f.memberOf(t, "org-a"), subjectsOf("bob", "cid")) {
			t.Error("a change whose read failed wrote the members")
		}
		f.lines(t, [4]string{SetAdminsCommand, string(audit.OutcomeFailed), ErrorCodeInternal, memberSubject("op")})
	})
}

// realAccounts makes the verifier of the fixture give each caller the account in the database, so a person whom no act
// made an account for has none.
func (f *memberFixture) realAccounts(t *testing.T) {
	t.Helper()
	keys, err := authn.ParseKeys(authntest.Document(f.signing.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: memberIssuer, Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	f.handler = verifier.Middleware(f.routes)
}

func TestAccountsOfTenants(t *testing.T) {
	const nobody = `{"account":null,"items":[]}`
	known := func(f *memberFixture, sub string) int {
		return f.count(`SELECT count(*) FROM stego.stego_sign_ins WHERE subject = $1`, sub)
	}
	t.Run("ST-SUP-RC27-OC19-T14 The opening of a tenant makes the account of a person who has none, and a refused one makes none", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.realAccounts(t)
		f.want(t, http.StatusOK, nobody, "ann", "GET /stego/my-tenants", "", "")
		if known(f, "ann") != 0 {
			t.Fatal("a read of the list made an account")
		}
		id := f.opened(t, "ann", "k-1")
		f.want(t, http.StatusOK, mine("ann", id), "ann", "GET /stego/my-tenants", "", "")
		if !slices.Equal(f.memberOf(t, id), subjectsOf("ann")) || known(f, "ann") != 1 {
			t.Fatalf("the members are %v, with %d sign-ins of ann", f.memberOf(t, id), known(f, "ann"))
		}
		// The same request again gives the tenant that it made, and no second account.
		if again := f.opened(t, "ann", "k-1"); again != id || f.count(`SELECT count(*) FROM stego.stego_accounts`) != 1 {
			t.Fatalf("the request again gave %s, want %s", again, id)
		}
		// The decision refuses bob, and the limit of the hour refuses cid: neither gets an account.
		f.decision.setAllow(func(string, string, string) bool { return false })
		f.want(t, http.StatusNotFound, "", "bob", "POST /stego/my-tenants", "k-2", "")
		if known(f, "bob") != 0 {
			t.Error("a denied opening made an account")
		}
		full := newMemberFixture(t, 1, 1)
		full.realAccounts(t)
		full.opened(t, "ann", "k-1")
		full.want(t, http.StatusServiceUnavailable, "", "cid", "POST /stego/my-tenants", "k-2", "")
		if known(full, "cid") != 0 {
			t.Error("an opening past the limit made an account")
		}
	})
	t.Run("ST-SUP-RC27-OC19-T15 A person with no account gets 404 on each route of an operator, and changes nothing", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		f.realAccounts(t)
		// Also when the decision allows everyone: a person with no account holds no grant of an operator.
		f.decision.setAllow(func(string, string, string) bool { return true })
		f.exec(`INSERT INTO stego.stego_tenants (tenant_id) VALUES ('org-a')`)
		for route, body := range map[string]string{"POST /stego/tenants": adminsBody("org-n", "ann"), "POST /stego/tenants/org-a/retire": "",
			"POST /stego/tenants/org-a/admins": adminsBody("", "ann"), "GET /stego/tenants": ""} {
			key := "k-" + NewID()
			if strings.HasPrefix(route, "GET") {
				key = ""
			}
			f.want(t, http.StatusNotFound, "", "ann", route, key, body)
		}
		if f.count(`SELECT count(*) FROM stego.stego_accounts`) != 0 || f.count(`SELECT count(*) FROM stego.stego_tenants WHERE retired_at IS NULL`) != 1 {
			t.Error("a refused call made an account or changed the list")
		}
	})
	t.Run("ST-SUP-RC27-OC21-T08 An operator names an administrator by a sign-in, which makes the account, or by an account", func(t *testing.T) {
		f := newMemberFixture(t, 1, 100)
		if _, err := f.admin.Exec(`SELECT stego.stego_ensure_account($1, 'op')`, memberIssuer); err != nil {
			t.Fatal(err)
		}
		f.realAccounts(t)
		f.want(t, http.StatusCreated, "org-a", "op", "POST /stego/tenants", "k-1", adminsBody("org-a", "ann"))
		f.want(t, http.StatusOK, mine("ann", "org-a"), "ann", "GET /stego/my-tenants", "", "")
		f.provider.land(t)
		const route = "POST /stego/tenants/org-a/admins"
		// ann by the account and bob by a sign-in.
		f.want(t, http.StatusOK, "", "op", route, "k-2", `{"admins":[{"account":"`+accounttest.ID(memberIssuer, "ann")+`"},{"subject":"bob"}]}`)
		f.provider.land(t)
		if got := f.admins(t, "org-a"); !slices.Equal(got, subjectsOf("ann", "bob")) {
			t.Fatalf("the administrators are %v, want ann and bob", got)
		}
		for name, admins := range map[string]string{
			"one person by both names": `{"subject":"ann"},{"account":"` + accounttest.ID(memberIssuer, "ann") + `"}`,
			"an account of nobody":     `{"subject":"zoe"},{"account":"` + accounttest.ID(memberIssuer, "nobody") + `"}`,
		} {
			f.want(t, http.StatusBadRequest, AdminsField, "op", route, "k-"+NewID(), `{"admins":[`+admins+`]}`)
			if known(f, "zoe") != 0 || !slices.Equal(f.admins(t, "org-a"), subjectsOf("ann", "bob")) {
				t.Errorf("%s: the refused list made an account or changed the administrators", name)
			}
		}
	})
}
