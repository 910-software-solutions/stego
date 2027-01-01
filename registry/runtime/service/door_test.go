package service

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/command"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// doorAccounts gives each sign-in the account of its subject, or that of the person whom same names, and none to the sign-in none. It counts its reads.
type doorAccounts struct {
	same  map[string]string
	none  string
	known map[string]bool
	reads int
}

func (a *doorAccounts) With(_ context.Context, identity authn.Identity) (authn.Identity, error) {
	if a.known == nil {
		a.known = map[string]bool{}
	}
	a.reads, a.known[identity.UserID()] = a.reads+1, true
	with, _ := a.Cached(identity)
	return with, nil
}

func (a *doorAccounts) Cached(identity authn.Identity) (authn.Identity, bool) {
	issuer, subject := identity.Issuer(), identity.UserID()
	if !a.known[subject] {
		return identity, false
	}
	person := subject
	if of := a.same[subject]; of != "" {
		person = of
	}
	if subject == a.none {
		return identity, true
	}
	with, err := identity.WithAccount(seal.NewAccount(issuer, subject, accounttest.ID(issuer, person), accounttest.SignIn(issuer, subject)))
	return with, err == nil
}

// twoTenants is a database that answers the read of the tenants of a person: t1 and t2 for each person, and t2 only for eve.
type twoTenants struct{ next int }

func (twoTenants) Connect(context.Context) (driver.Conn, error) { return twoTenants{}, nil }
func (twoTenants) Driver() driver.Driver                        { return twoTenants{} }
func (twoTenants) Open(string) (driver.Conn, error)             { return twoTenants{}, nil }
func (twoTenants) Prepare(string) (driver.Stmt, error)          { return nil, errors.ErrUnsupported }
func (twoTenants) Close() error                                 { return nil }
func (twoTenants) Begin() (driver.Tx, error)                    { return nil, errors.ErrUnsupported }
func (twoTenants) Columns() []string                            { return []string{"tenant_id", "sign_ins", "guest"} }

func (twoTenants) QueryContext(_ context.Context, _ string, args []driver.NamedValue) (driver.Rows, error) {
	if len(args) == 1 && args[0].Value == "user:"+accounttest.ID("https://issuer.example", "eve") {
		return &twoTenants{next: 1}, nil
	}
	return &twoTenants{}, nil
}

func (r *twoTenants) Next(dest []driver.Value) error {
	if r.next++; r.next > 2 {
		return io.EOF
	}
	dest[0], dest[1], dest[2] = "t"+strconv.Itoa(r.next), "", false
	return nil
}

// doorFixture is a service with a verifier and a door, whose rates fill so slowly that no token comes back in a test.
type doorFixture struct {
	t        *testing.T
	svc      *Service
	key      *authntest.Key
	recorder *probe.Recorder
	router   *http.ServeMux
	served   map[string]int
	accounts *doorAccounts
	// selects is the tenant that the request with a token names.
	selects map[string]string
}

func newDoorFixture(t *testing.T, l Limits, setting *string) *doorFixture {
	t.Helper()
	applied, err := newLimits(l, false, setting)
	if err != nil {
		t.Fatal(err)
	}
	f := &doorFixture{t: t, key: authntest.NewKey(t, "k1"), recorder: probe.NewRecorder(nil), router: http.NewServeMux(), served: map[string]int{},
		accounts: &doorAccounts{}, selects: map[string]string{}}
	keys, err := authn.ParseKeys(authntest.Document(f.key.JWK()))
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := authn.New(authn.Settings{Issuer: "https://issuer.example", Audience: "orders", ProblemCode: "ORDERS", Keys: keys, Accounts: f.accounts})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(verifier.Stop)
	if err := applied.nameCallers("user", []string{"https://issuer.example"}); err != nil {
		t.Fatal(err)
	}
	f.svc = &Service{verifier: verifier, parts: Parts{SubjectType: "user"}, tenants: gateFixture(t), door: newDoor(applied, f.recorder, "user", "https://api.example/errors/", f.accounts)}
	db := sql.OpenDB(twoTenants{})
	t.Cleanup(func() { _ = db.Close() })
	if f.svc.tenants.members, err = tenant.NewMembers(db, "public", time.Second); err != nil {
		t.Fatal(err)
	}
	for _, pattern := range []string{"GET /api/v1/orders", "POST /api/v1/orders", "POST /api/v1/campaigns", "GET /api/v1/free", "POST /api/v1/stego/tenants"} {
		f.router.HandleFunc(pattern, func(http.ResponseWriter, *http.Request) { f.served[pattern]++ })
	}
	return f
}

func (f *doorFixture) token(subject, tenantID string) string {
	claims := authntest.Claims("https://issuer.example", "orders", subject, time.Now())
	claims["jti"] = tenantID
	token := authntest.Mint(f.t, authntest.Header("k1"), claims, f.key)
	f.selects[token] = tenantID
	return token
}

// call makes the check of a gRPC call.
func (f *doorFixture) call(method, bearer string) (context.Context, error) {
	ctx := grpc.NewContextWithServerTransportStream(context.Background(), methodStream(method))
	ctx = metadata.NewIncomingContext(ctx, metadata.Pairs(tenant.MetadataKey, f.selects[bearer]))
	return f.svc.Authenticate(ctx, "Bearer "+bearer)
}

func (f *doorFixture) send(method, path string, bearer string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("Authorization", "Bearer "+bearer)
	r.Header.Set(tenant.Header, f.selects[bearer])
	w := httptest.NewRecorder()
	f.svc.RoutedMiddleware(f.router, f.router).ServeHTTP(w, r)
	return w
}

// codes sends n requests and gives their problem codes, or their status for an answer with none.
func (f *doorFixture) codes(n int, method, path, bearer string) string {
	var out []string
	for range n {
		w := f.send(method, path, bearer)
		var problem struct {
			Code string `json:"code"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &problem)
		if problem.Code == "" {
			problem.Code = strconv.Itoa(w.Code)
		}
		out = append(out, strings.TrimSuffix(strings.TrimPrefix(problem.Code, "rate."), "_limited"))
	}
	return strings.Join(out, " ")
}

func (f *doorFixture) want(what, got, want string) {
	f.t.Helper()
	if got != want {
		f.t.Errorf("%s: the answers are %q, want %q", what, got, want)
	}
}

// slow is a budget of burst requests that gets no token back during a test.
func slow(burst int) Budget { return Budget{Rate: strconv.Itoa(burst) + "/h", Burst: burst} }

func TestDoor(t *testing.T) {
	t.Run("ST-SUP-RP14-LC19-T01 The caller counts after the verification and before the tenant check, and the tenant after it", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(2), Tenant: slow(3)}, nil)
		ann, ben := f.token("ann", "t1"), f.token("ben", "t1")
		// A token that does not verify takes no token of the subject that it names.
		f.want("a token with a wrong signature", f.codes(5, "GET", "/api/v1/orders", ann[:len(ann)-8]+"AAAAAAAA"), strings.TrimSpace(strings.Repeat("ORDERS-AUT-001 ", 5)))
		f.want("ann", f.codes(5, "GET", "/api/v1/orders", ann), "200 200 caller caller caller")
		// The three refused requests of ann took nothing from the budget of the tenant, which has one request left.
		f.want("ben", f.codes(3, "GET", "/api/v1/orders", ben), "200 tenant caller")

		// A refused caller reads no tenant list: the list is on a closed port, so a request that reaches it is 503.
		f = newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(1), Tenant: slow(5)}, nil)
		f.svc.tenants = gateFixture(t)
		f.want("a caller at a tenant list that does not answer", f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t1")), "unavailable caller caller")
		if n := f.svc.door.tenants.Keys(); n != 0 {
			t.Errorf("a tenant that the check did not prove has %d entries, want none", n)
		}
		// The provisioning route counts for the caller only.
		f.want("the provisioning route", f.codes(2, "POST", "/api/v1/stego/tenants", f.token("cat", "t1")), "200 caller")
		if n := f.svc.door.tenants.Keys(); n != 0 {
			t.Errorf("the provisioning route took from the budget of a tenant")
		}
	})

	t.Run("ST-SUP-RP14-LC19-T02 A person with two tenants has one budget, and two persons have two", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(3)}, nil)
		f.want("ann in t1", f.codes(2, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200")
		f.want("ann in t2", f.codes(2, "GET", "/api/v1/orders", f.token("ann", "t2")), "200 caller")
		f.want("ben", f.codes(1, "GET", "/api/v1/orders", f.token("ben", "t1")), "200")
	})

	t.Run("ST-SUP-RP14-LC19-T03 The limit of one tenant leaves another alone, and the answer names no number and no ID", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Tenant: Budget{Rate: "7/h", Burst: 7}}, nil)
		for i := range 7 {
			f.want("a caller of t1", f.codes(1, "GET", "/api/v1/orders", f.token(fmt.Sprint("p", i), "t1")), "200")
		}
		w := f.send("GET", "/api/v1/orders", f.token("ann", "t1"))
		retry, err := strconv.Atoi(w.Header().Get("Retry-After"))
		if w.Code != http.StatusTooManyRequests || err != nil || retry < 500 || retry > 515 || w.Header().Get("Cache-Control") != "no-store" ||
			w.Header().Get("Content-Type") != "application/problem+json" || w.Header().Get("Idempotency-Kept") != "" {
			t.Errorf("the answer is %d %v", w.Code, w.Header())
		}
		want := `{"type":"https://api.example/errors/rate-tenant-limited","title":"Too Many Requests","status":429,"code":"rate.tenant_limited"}`
		if w.Body.String() != want {
			t.Errorf("the body is %s, want %s", w.Body, want)
		}
		f.want("a caller of t2", f.codes(1, "GET", "/api/v1/orders", f.token("ann", "t2")), "200")
		// The wait is in whole seconds, rounded up, and at least one second.
		for wait, want := range map[time.Duration]int{1: 1, time.Second: 1, time.Second + 1: 2, time.Hour: 3600, 2 * time.Hour: 3600, 0: 1} {
			if got := (&refusal{wait: wait}).seconds(); got != want {
				t.Errorf("a wait of %v is Retry-After %d, want %d", wait, got, want)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC19-T04 The mode report serves and reports each request, and the mode none counts nothing", func(t *testing.T) {
		limits := Limits{Caller: slow(1), Tenant: slow(2)}
		f := newDoorFixture(t, limits, nil)
		f.want("the mode that the parts do not state", f.codes(4, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 200 200")
		var reported []string
		for _, e := range f.recorder.Emissions("request.limited") {
			reported = append(reported, e.Fields[0].Value+" "+e.Fields[1].Value+" "+e.Fields[2].Value)
		}
		one, two := "GET /api/v1/orders caller reported", "GET /api/v1/orders tenant reported"
		if got := strings.Join(reported, ", "); got != strings.Join([]string{one, one, two, one, two}, ", ") {
			t.Errorf("the counter holds %s", got)
		}
		if e := f.recorder.Emissions("request.over_limit"); len(e) != 2 || e[0].Tenant != "" || e[1].Tenant != "t1" || !strings.HasPrefix(e[0].Principal, "user:") || strings.Contains(e[0].Principal, "ann") {
			t.Errorf("the events are %+v, want one of the caller and one of the tenant with opaque IDs", e)
		}
		limits.Mode = LimitNone
		f = newDoorFixture(t, limits, nil)
		f.want("the mode none", f.codes(4, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 200 200")
		if len(f.recorder.All()) != 0 || f.svc.door.callers.Keys() != 0 {
			t.Errorf("the mode none counted: %+v", f.recorder.All())
		}
	})

	t.Run("ST-SUP-RP14-LC19-T07 A path that no route holds counts for the caller, and takes nothing from the tenant", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(3), Tenant: slow(1)}, nil)
		ann := f.token("ann", "t1")
		f.want("unknown paths", f.codes(2, "GET", "/api/v1/none", ann)+" "+f.codes(1, "DELETE", "/api/v1/orders", ann), "404 404 405")
		f.want("after them", f.codes(1, "GET", "/api/v1/orders", ann), "caller")
		if e := f.recorder.Emissions("request.limited"); len(e) != 1 {
			t.Errorf("the counter holds %+v", e)
		}
		f.want("another caller of the tenant", f.codes(1, "GET", "/api/v1/orders", f.token("ben", "t1")), "200")
		f.want("a path of a caller over its limit", f.codes(1, "GET", "/api/v1/secret-name", ann), "caller")
		e := f.recorder.Emissions("request.limited")
		if last := e[len(e)-1]; last.Fields[0].Value != probe.NoRoute {
			t.Errorf("the route of an unknown path is %q, want none and no part of the path", last.Fields[0].Value)
		}
	})

	t.Run("ST-SUP-RP14-LC19-T09 A route with a limit of its own has a bucket of its own, and takes from the service budget for the part that it does not state", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(1), Tenant: slow(3), Routes: []RouteLimit{
			{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns"}, Caller: slow(2)},
			{Name: "queries.free", Patterns: []string{"GET /api/v1/free"}, Unlimited: true},
			{Name: "collections.orders.create", Patterns: []string{"POST /api/v1/orders"}, Tenant: slow(1)},
		}}, nil)
		ann, ben, cat := f.token("ann", "t1"), f.token("ben", "t1"), f.token("cat", "t1")
		f.want("the service budget of ann", f.codes(2, "GET", "/api/v1/orders", ann), "200 caller")
		f.want("the route of its own", f.codes(3, "POST", "/api/v1/campaigns", ann), "200 200 caller")
		f.want("the budget of the tenant, which both used", f.codes(1, "GET", "/api/v1/orders", ben), "tenant")
		f.want("the bucket of the tenant for the create", f.codes(1, "POST", "/api/v1/orders", cat), "200")
		f.want("the same bucket for another caller", f.codes(1, "POST", "/api/v1/orders", f.token("dan", "t1")), "tenant")
		f.want("a route with no limit", f.codes(5, "GET", "/api/v1/free", ann), "200 200 200 200 200")
	})

	t.Run("ST-SUP-RP14-LC19-T10 A limit that the runtime fixes on a route of its own holds in each mode, and nothing changes it", func(t *testing.T) {
		for _, mode := range []LimitMode{LimitEnforce, LimitReport, LimitNone} {
			f := newDoorFixture(t, Limits{Mode: mode}, nil)
			rate, err := limit.ParseRate("2/h", 2)
			if err != nil {
				t.Fatal(err)
			}
			if err := f.svc.door.fixCaller("accept", rate, "POST /api/v1/orders"); err != nil {
				t.Fatal(err)
			}
			f.want("the fixed route in the mode "+string(mode), f.codes(4, "POST", "/api/v1/orders", f.token("ann", "t1")), "200 200 caller caller")
			f.want("another route", f.codes(4, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 200 200")
			f.want("another caller", f.codes(1, "POST", "/api/v1/orders", f.token("ben", "t1")), "200")
		}
		// The routes that accept an invitation by its secret have such a limit.
		accepts := newDoorFixture(t, Limits{Mode: LimitNone}, nil)
		if err := accepts.svc.door.fixAccept("accept-invitation", "POST /api/v1/orders"); err != nil {
			t.Fatal(err)
		}
		accepts.want("twelve secrets in a minute", accepts.codes(12, "POST", "/api/v1/orders", accepts.token("ann", "t1")), strings.Repeat("200 ", 10)+"caller caller")
		// A caller that a full table cannot count could guess with no limit, so the fixed route refuses it. A route with
		// another limit serves it.
		full := newDoorFixture(t, Limits{Mode: LimitEnforce, Routes: []RouteLimit{{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns"}, Caller: slow(1)}}}, nil)
		full.svc.door.routeCallers, full.svc.door.routePersons = limit.NewRates(1), limit.NewRates(1)
		guesses, err := limit.ParseRate("2/h", 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := full.svc.door.fixCaller("accept", guesses, "POST /api/v1/orders"); err != nil {
			t.Fatal(err)
		}
		full.want("the caller that fills the table", full.codes(1, "POST", "/api/v1/campaigns", full.token("ann", "t1")), "200")
		full.want("a new caller of the fixed route with a full table", full.codes(3, "POST", "/api/v1/orders", full.token("ben", "t1")), "caller caller caller")
		full.want("a new caller of another route with a full table", full.codes(3, "POST", "/api/v1/campaigns", full.token("ben", "t1")), "200 200 200")
		outcomes := map[string]int{}
		for _, e := range full.recorder.Emissions("request.limited") {
			outcomes[e.Fields[2].Value]++
		}
		if outcomes[probe.RequestRefused] != 3 || outcomes[probe.RequestUntracked] != 3 {
			t.Errorf("the counter holds the outcomes %v, want 3 refused and 3 untracked", outcomes)
		}
		// A declared limit of the same route is refused, so it cannot replace the fixed one.
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Routes: []RouteLimit{{Name: "x", Patterns: []string{"POST /api/v1/orders"}, Unlimited: true}}}, nil)
		rate, _ := limit.ParseRate("2/h", 2)
		if err := f.svc.door.fixCaller("accept", rate, "POST /api/v1/orders"); err == nil {
			t.Error("a declared limit and a fixed one stand on one route")
		}
	})

	t.Run("ST-SUP-RC07-OC22-T04 The service names the tenant of a verified call for the gRPC transport, and none for a service of one tenant", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitReport}, nil)
		name := f.svc.CallTenant()
		for _, want := range []string{"t1", "t2"} {
			verified, err := f.call("/orders.v1.Orders/Get", f.token("ann", want))
			if err != nil {
				t.Fatal(err)
			}
			if got := name(verified); got != want {
				t.Errorf("the tenant of a call is %q, want %q", got, want)
			}
		}
		if got := name(context.Background()); got != "" {
			t.Errorf("a call with no identity has the tenant %q", got)
		}
		// The metadata of a call alone names no tenant: only the membership that the tenant check proved does.
		ctx := metadata.NewIncomingContext(context.Background(), metadata.Pairs(tenant.MetadataKey, "t1"))
		verified, err := f.svc.verifier.Authenticate(ctx, "Bearer "+f.token("ann", "t1"))
		if err != nil {
			t.Fatal(err)
		}
		if got := name(verified); got != "" {
			t.Errorf("a call that passed no tenant check has the tenant %q", got)
		}
		if (&Service{single: true}).CallTenant() != nil {
			t.Error("a service of one tenant shares the places of the transport")
		}
	})

	t.Run("ST-SUP-RP14-LC19-T08 A gRPC call and a stream count one each, with the code and the time to wait", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(2), Tenant: slow(3), Routes: []RouteLimit{
			{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns", "/orders.v1.Orders/SendCampaign"}, Caller: slow(1)}}}, nil)
		call := func(method, bearer string) error {
			_, err := f.call(method, bearer)
			return err
		}
		ann := f.token("ann", "t1")
		if err := errors.Join(call("/orders.v1.Orders/Get", ann), call("/orders.v1.Orders/Watch", ann)); err != nil {
			t.Fatalf("a call and a stream within the burst gave %v", err)
		}
		err := call("/orders.v1.Orders/Get", ann)
		s := status.Convert(err)
		if s.Code() != codes.ResourceExhausted || s.Message() != CallerLimitedCode || len(s.Details()) != 1 {
			t.Fatalf("a call over the limit gave %v", err)
		}
		if retry, ok := s.Details()[0].(*errdetails.RetryInfo); !ok || retry.RetryDelay.AsDuration() < time.Minute || retry.RetryDelay.AsDuration() > time.Hour {
			t.Errorf("the detail is %v, want the time to wait", s.Details()[0])
		}
		// The two transports of one command share its bucket.
		f.want("the command over HTTP", f.codes(1, "POST", "/api/v1/campaigns", ann), "200")
		if err := call("/orders.v1.Orders/SendCampaign", ann); status.Convert(err).Message() != CallerLimitedCode {
			t.Errorf("the same command over gRPC gave %v, want its one bucket", err)
		}
		if err := call("/orders.v1.Orders/Get", f.token("ben", "t1")); status.Convert(err).Message() != TenantLimitedCode {
			t.Errorf("a call over the limit of the tenant gave %v", err)
		}
	})

	t.Run("ST-SUP-RP14-LC19-T14 A request that names the tenant of another person takes nothing from the budget of that tenant", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(20), Tenant: slow(2), Routes: []RouteLimit{
			{Name: "collections.orders.create", Patterns: []string{"POST /api/v1/orders", "/orders.v1.Orders/Create"}, Tenant: slow(2)}}}, nil)
		ann, eve := f.token("ann", "t1"), f.token("eve", "t1")
		refused := strings.TrimSpace(strings.Repeat("tenant.not_provisioned ", 4))
		f.want("the service budget over HTTP", f.codes(4, "GET", "/api/v1/orders", eve), refused)
		f.want("the budget of the route over HTTP", f.codes(4, "POST", "/api/v1/orders", eve), refused)
		for _, method := range []string{"/orders.v1.Orders/Get", "/orders.v1.Orders/Create"} {
			for range 4 {
				if _, err := f.call(method, eve); status.Code(err) != codes.PermissionDenied || status.Convert(err).Message() != "tenant.not_provisioned" {
					t.Errorf("%s gave %v, want PERMISSION_DENIED", method, err)
				}
			}
		}
		if n, own := f.svc.door.tenants.Keys(), f.svc.door.routeTenants.Keys(); n != 0 || own != 0 {
			t.Errorf("the refused requests made %d and %d entries of a tenant, want none", n, own)
		}
		// Each of the two budgets of the tenant is still full for its member.
		f.want("the service budget of the member", f.codes(1, "GET", "/api/v1/orders", ann), "200")
		if _, err := f.call("/orders.v1.Orders/Get", ann); err != nil {
			t.Errorf("the second request of the member gave %v", err)
		}
		f.want("the service budget after its burst", f.codes(1, "GET", "/api/v1/orders", ann), "tenant")
		f.want("the budget of the route for the member", f.codes(3, "POST", "/api/v1/orders", ann), "200 200 tenant")
	})
}

// methodStream is the transport stream of a gRPC call, which gives its method.
type methodStream string

func (m methodStream) Method() string             { return string(m) }
func (methodStream) SetHeader(metadata.MD) error  { return nil }
func (methodStream) SendHeader(metadata.MD) error { return nil }
func (methodStream) SetTrailer(metadata.MD) error { return nil }

func TestRateLimitsSetting(t *testing.T) {
	declared := Limits{Mode: LimitEnforce, Caller: slow(1), Tenant: slow(100), Routes: []RouteLimit{
		{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns"}, Caller: slow(1)},
		{Name: "queries.free", Patterns: []string{"GET /api/v1/free"}, Unlimited: true}}}

	t.Run("ST-SUP-RP14-LC20-T01 Another value stops the start, and the fault names the setting and never the value", func(t *testing.T) {
		big := `{"callers":{`
		for i := range 101 {
			big += fmt.Sprintf(`"s3cret-%d":{"rate":"1/s"},`, i)
		}
		big = strings.TrimSuffix(big, ",") + "}}"
		refused := func(l Limits, single bool, value string) {
			t.Helper()
			_, err := newLimits(l, single, &value)
			var setting *SettingError
			if !errors.As(err, &setting) || setting.Variable != RateLimitsSetting || setting.Component != "command" || strings.Contains(err.Error(), "s3cret") {
				t.Errorf("the value %.80q gave %v, want a fault of the setting without its value", value, err)
			}
		}
		for _, value := range []string{"", "null", "[]", "s3cret", `{"mode":"enforce"`, `{"mode":"enforce"} {}`, `{"mode":"enforce","mode":"report"}`,
			`{"mode":"none"}`, `{"mode":"off"}`, `{"mode":1}`, `{"Mode":"report"}`, `{"s3cret":1}`,
			`{"caller":null}`, `{"caller":{}}`, `{"caller":"20/s"}`, `{"caller":{"rate":"20/d"}}`, `{"caller":{"rate":"s3cret"}}`, `{"caller":{"rate":"20/s","burst":0}}`,
			`{"caller":{"rate":"20/s","burst":-1}}`, `{"caller":{"rate":"20/s","burst":1.5}}`, `{"caller":{"rate":"1/h","burst":2}}`, `{"caller":{"rate":"20/s","rate":"30/s"}}`,
			`{"caller":{"rate":"20/s","Burst":5}}`, `{"tenant":{"burst":5}}`,
			`{"routes":[]}`, `{"routes":{"s3cret":{"caller":{"rate":"1/s"}}}}`, `{"routes":{"commands.send-campaign":{}}}`,
			`{"routes":{"commands.send-campaign":{"tenant":{"rate":"1/s"}}}}`, `{"routes":{"commands.send-campaign":{"unlimited":true}}}`,
			`{"routes":{"queries.free":{"caller":{"rate":"1/s"}}}}`, `{"routes":{"commands.send-campaign":{"caller":{"rate":"0/s"}}}}`,
			`{"tenants":{"":{"rate":"1/s"}}}`, `{"tenants":{"s3cret":{"rate":"1/s"},"s3cret":{"rate":"2/s"}}}`, `{"callers":{"s3cret":1}}`, big,
			`{"mode":"enforce"` + strings.Repeat(" ", 64<<10) + `}`} {
			refused(declared, false, value)
		}
		refused(Limits{Mode: LimitNone}, false, `{}`)
		refused(Limits{}, true, `{"tenant":{"rate":"1/s"}}`)
		refused(Limits{}, true, `{"tenants":{"t1":{"rate":"1/s"}}}`)
		// A subject alone, an account with no subject type and an issuer that the service does not trust name no caller.
		issuers, account := []string{"https://a.example", "https://b.example"}, accounttest.ID("https://a.example", "s3cret")
		for name, ok := range map[string]bool{"user:" + account: true, "https://b.example s3cret": true, "https://b.example s3cret two": true,
			"s3cret": false, account: false, "user:s3cret": false, "service:" + account: false, "https://s3cret.example ann": false, "https://a.example ": false, " s3cret": false} {
			value := `{"callers":{"` + name + `":{"rate":"1/s"}}}`
			l, err := newLimits(declared, false, &value)
			if err != nil {
				t.Fatal(err)
			}
			err = l.nameCallers("user", issuers)
			var setting *SettingError
			if ok != (err == nil) || err != nil && (!errors.As(err, &setting) || setting.Variable != RateLimitsSetting || strings.Contains(err.Error(), "s3cret") || strings.Contains(err.Error(), account)) {
				t.Errorf("the name %q of a caller gave %v", name, err)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC20-T02 The deployment changes the mode and the numbers and cannot remove a limit, and the start tells what differs with no ID", func(t *testing.T) {
		report := `{"mode":"report"}`
		f := newDoorFixture(t, declared, &report)
		f.want("the mode report", f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 200")
		if len(f.recorder.Emissions("request.limited")) != 2 {
			t.Error("the mode report of the deployment stopped the count")
		}
		numbers := `{"caller":{"rate":"2/h"},"routes":{"commands.send-campaign":{"caller":{"rate":"3/h"}}},"tenants":{"s3cret":{"rate":"1/s"}}}`
		f = newDoorFixture(t, declared, &numbers)
		f.want("the service budget", f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 caller")
		f.want("the route", f.codes(4, "POST", "/api/v1/campaigns", f.token("ann", "t1")), "200 200 200 caller")
		was, err := newLimits(declared, false, nil)
		if err != nil {
			t.Fatal(err)
		}
		logs, _ := startCaptured(t, func() {
			f.svc.door.limits.log(context.Background(), was)
			was.log(context.Background(), was)
		})
		lines := strings.Split(strings.TrimSpace(logs), "\n")
		if len(lines) != 2 || !strings.Contains(lines[0], `"mode":"enforce","mode_changed":false,"limits_changed":3`) || !strings.Contains(lines[0], LimitsEvent) ||
			!strings.Contains(lines[1], `"limits_changed":0`) || strings.Contains(logs, "s3cret") {
			t.Errorf("the start logged %s", logs)
		}
	})

	t.Run("ST-SUP-RP14-LC20-T03 One tenant and one caller get a service budget of their own, and no limit of a route changes with it", func(t *testing.T) {
		value := `{"tenants":{"t2":{"rate":"1/h"}},"callers":{"https://issuer.example import":{"rate":"4/h"}}}`
		f := newDoorFixture(t, declared, &value)
		f.want("the caller with its own number", f.codes(5, "GET", "/api/v1/orders", f.token("import", "t1")), "200 200 200 200 caller")
		f.want("the same caller on the route", f.codes(2, "POST", "/api/v1/campaigns", f.token("import", "t1")), "200 caller")
		f.want("the tenant with its own number", f.codes(1, "GET", "/api/v1/orders", f.token("ann", "t2"))+" "+f.codes(1, "GET", "/api/v1/orders", f.token("ben", "t2")), "200 tenant")
		// An issuer that is not the declared one gets no token past the verifier, so its subject import gets no number.
		claims := authntest.Claims("https://other.example", "orders", "import", time.Now())
		f.want("a subject of another issuer", f.codes(1, "GET", "/api/v1/orders", authntest.Mint(t, authntest.Header("k1"), claims, f.key)), "ORDERS-AUT-001")
	})
}

func TestDoorWithDatabase(t *testing.T) {
	endpoint, key := startSpiceDB(t)
	f := newFixture(t)
	spice := SpiceDB{Endpoint: endpoint, Key: key, InsecureLoopback: true}
	if err := Migrate(context.Background(), MigrationSettings{DatabaseURL: f.database, SpiceDB: spice}, f.migration(nil)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin.Exec(`INSERT INTO public.stego_tenants (tenant_id) VALUES ('t1')`); err != nil {
		t.Fatal(err)
	}
	fixAccounts(t, f.admin)
	newAccount(t, f.admin, "u-7")
	if _, err := f.admin.Exec(`INSERT INTO public.stego_members (person, tenant_id) VALUES ($1, 't1')`, personOf(t, "u-7")); err != nil {
		t.Fatal(err)
	}
	relate(t, f, endpoint, key, "service", "todo-svc", "operator", personOf(t, "u-7"))
	signing := authntest.NewKey(t, "k1")
	settings := Settings{DatabaseURL: f.runtimeURL(), Issuer: "https://issuer.example", Audience: "todo",
		KeysFile: writeFile(t, "keys.json", authntest.Document(signing.JWK())), SpiceDB: spice, CursorKey: []byte(strings.Repeat("k", 32))}
	orders := orderEntity(t)
	p := parts([]command.Declared{orders}, nil)
	p.Limits = Limits{Mode: LimitEnforce, Caller: Budget{Rate: "2/s", Burst: 1}}
	svc, err := New(context.Background(), settings, p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	cmd, err := command.NewCommand(command.CommandSpec[struct{}]{Name: "create-order", Writes: []command.Declared{orders},
		Probe: func(*probe.Probe) struct{} { return struct{}{} }, Permission: "create_order", Resource: &command.Resource{Type: "service", Service: "todo-svc"}})
	if err != nil {
		t.Fatal(err)
	}
	runs := 0
	router := http.NewServeMux()
	router.HandleFunc("POST /orders", func(w http.ResponseWriter, r *http.Request) {
		fingerprint, err := idempotency.Fingerprint("POST", "/orders", []byte(`{}`))
		if err != nil {
			t.Error(err)
		}
		result, err := command.Run(r.Context(), svc.Commands(), cmd, command.Request{Tenant: mustTenant(t, "t1"), Principal: mustPrincipal(t, personOf(t, "u-7")),
			Key: r.Header.Get("Idempotency-Key"), Fingerprint: fingerprint, Body: []byte(`{}`)},
			func([]byte) (struct{}, error) { return struct{}{}, nil },
			func(ctx context.Context, _ struct{}, h *command.Handle[struct{}]) (idempotency.Response, error) {
				runs++
				repo, err := command.Repo(h, orders)
				if err != nil {
					return idempotency.Response{}, err
				}
				_, err = repo.Create(ctx, order{ID: "o-" + strconv.Itoa(runs), Status: "new"}, nil)
				return idempotency.Response{Status: 201, Body: []byte(`{"run":` + strconv.Itoa(runs) + `}`)}, err
			})
		if err != nil {
			t.Error(err)
		}
		w.WriteHeader(result.Response.Status)
		_, _ = w.Write(result.Response.Body)
	})
	server := httptest.NewServer(svc.RoutedMiddleware(router, router))
	t.Cleanup(server.Close)
	claims := authntest.Claims("https://issuer.example", "todo", "u-7", time.Now())
	token := authntest.Mint(t, authntest.Header("k1"), claims, signing)
	send := func(key string) (int, string) {
		r, err := http.NewRequest(http.MethodPost, server.URL+"/orders", strings.NewReader(`{}`))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Authorization", "Bearer "+token)
		r.Header.Set(tenant.Header, "t1")
		r.Header.Set("Idempotency-Key", key)
		answer, err := server.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer answer.Body.Close()
		body, _ := io.ReadAll(answer.Body)
		return answer.StatusCode, string(body)
	}
	rows := func() string {
		var keys, audits int
		if err := f.admin.QueryRow(`SELECT (SELECT count(*) FROM public.idempotency_keys), (SELECT count(*) FROM public.audit_event)`).Scan(&keys, &audits); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%d keys and %d audit rows", keys, audits)
	}
	if status, body := send("k-1"); status != 201 {
		t.Fatalf("the first request gave %d %s", status, body)
	}
	t.Run("ST-SUP-RP14-LC19-T05 A refused request reads and stores no key, writes no audit row and runs no fill", func(t *testing.T) {
		before := rows()
		if status, body := send("k-2"); status != 429 || !strings.Contains(body, CallerLimitedCode) || rows() != before || runs != 1 {
			t.Fatalf("the request over the limit gave %d %s with %s after %s, and the fill ran %d times", status, body, rows(), before, runs)
		}
	})
	t.Run("ST-SUP-RP14-LC19-T06 A retry with the key of a refused request runs one time, and one after the commit gets the stored answer", func(t *testing.T) {
		time.Sleep(600 * time.Millisecond)
		if status, body := send("k-2"); status != 201 || body != `{"run":2}` {
			t.Fatalf("the retry with the same key gave %d %s", status, body)
		}
		if status, _ := send("k-2"); status != 429 {
			t.Fatalf("a replay over the limit gave %d", status)
		}
		time.Sleep(600 * time.Millisecond)
		if status, body := send("k-2"); status != 201 || body != `{"run":2}` || runs != 2 {
			t.Fatalf("the replay after a 429 gave %d %s after %d runs, want the stored answer", status, body, runs)
		}
	})
}

func TestDoorAccessCode(t *testing.T) {
	t.Run("ST-SUP-RP14-LC19-T11 The access line of a refused request has the code of the limit", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(1)}, nil)
		ann := f.token("ann", "t1")
		f.want("the first request", f.codes(1, "GET", "/api/v1/orders", ann), "200")
		r := httptest.NewRequest("GET", "/api/v1/orders", nil)
		r.Header.Set("Authorization", "Bearer "+ann)
		r.Header.Set(tenant.Header, f.selects[ann])
		r = r.WithContext(otel.WithErrorCode(r.Context()))
		f.svc.RoutedMiddleware(f.router, f.router).ServeHTTP(httptest.NewRecorder(), r)
		if code, _ := otel.ErrorCode(r.Context()); code != CallerLimitedCode {
			t.Errorf("the code of the access line is %q", code)
		}
	})
}
