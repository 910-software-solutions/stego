package service

import (
	"strings"
	"testing"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
)

// twoSignIns makes ann2 a second sign-in of the account of ann.
func twoSignIns(f *doorFixture) *doorFixture {
	f.accounts.same = map[string]string{"ann2": "ann"}
	return f
}

func TestDoorPerson(t *testing.T) {
	t.Run("ST-SUP-RP14-LC25-T01 Two sign-ins of one account have one budget over HTTP and gRPC, for the service and for a route", func(t *testing.T) {
		f := twoSignIns(newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(3), Routes: []RouteLimit{
			{Name: "commands.send-campaign", Patterns: []string{"POST /api/v1/campaigns"}, Caller: slow(1)}}}, nil))
		first, second := f.token("ann", "t1"), f.token("ann2", "t2")
		f.want("the first sign-in", f.codes(2, "GET", "/api/v1/orders", first), "200 200")
		f.want("the second sign-in", f.codes(2, "GET", "/api/v1/orders", second), "200 caller")
		if _, err := f.call("/orders.v1.Orders/Get", first); status.Code(err) != codes.ResourceExhausted || status.Convert(err).Message() != CallerLimitedCode {
			t.Errorf("a call of the first sign-in gave %v, want the limit of the person", err)
		}
		f.want("the route", f.codes(1, "POST", "/api/v1/campaigns", first)+" "+f.codes(1, "POST", "/api/v1/campaigns", second), "200 caller")
		f.want("another person", f.codes(1, "GET", "/api/v1/orders", f.token("ben", "t1")), "200")

		// A limit that the runtime fixes holds for the person too, in each mode.
		f = twoSignIns(newDoorFixture(t, Limits{Mode: LimitNone}, nil))
		rate, err := limit.ParseRate("2/h", 2)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.svc.door.fixCaller("accept", rate, "POST /api/v1/orders"); err != nil {
			t.Fatal(err)
		}
		f.want("the fixed route", f.codes(2, "POST", "/api/v1/orders", f.token("ann", "t1"))+" "+f.codes(1, "POST", "/api/v1/orders", f.token("ann2", "t1")), "200 200 caller")
	})

	t.Run("ST-SUP-RP14-LC25-T02 A sign-in over its limit is refused with no read of its account, over HTTP and gRPC", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(1)}, nil)
		ann := f.token("ann", "t1")
		f.want("ann", f.codes(4, "GET", "/api/v1/orders", ann), "200 caller caller caller")
		if _, err := f.call("/orders.v1.Orders/Get", ann); status.Code(err) != codes.ResourceExhausted {
			t.Errorf("a call over the limit gave %v", err)
		}
		if f.accounts.reads != 1 {
			t.Errorf("five requests, four of them over the limit, caused %d reads of the account, want 1", f.accounts.reads)
		}
	})

	t.Run("ST-SUP-RP14-LC25-T03 The mode report counts a request over the limit one time, and names the person", func(t *testing.T) {
		f := twoSignIns(newDoorFixture(t, Limits{Mode: LimitReport, Caller: slow(1)}, nil))
		f.want("the first sign-in", f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t1")), "200 200 200")
		if n := len(f.recorder.Emissions("request.limited")); n != 2 {
			t.Errorf("two requests over the limit counted %d times", n)
		}
		f.want("the second sign-in", f.codes(1, "GET", "/api/v1/orders", f.token("ann2", "t1")), "200")
		if n := len(f.recorder.Emissions("request.limited")); n != 3 {
			t.Errorf("a request over the limit of the person alone gave the count %d, want 3", n)
		}
		want := "user:" + accounttest.ID("https://issuer.example", "ann")
		for _, e := range f.recorder.Emissions("request.over_limit") {
			if e.Principal != want {
				t.Errorf("an event names %q, want the account", e.Principal)
			}
		}
	})

	t.Run("ST-SUP-RP14-LC25-T04 A number for one account holds for each of its sign-ins, and a sign-in that no read has shown causes few reads", func(t *testing.T) {
		value := `{"callers":{"user:` + accounttest.ID("https://issuer.example", "ann") + `":{"rate":"4/h"}}}`
		f := twoSignIns(newDoorFixture(t, Limits{Mode: LimitEnforce, Caller: slow(1)}, &value))
		f.want("the two sign-ins of the account", f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t1"))+" "+f.codes(2, "GET", "/api/v1/orders", f.token("ann2", "t1")), "200 200 200 200 caller")
		ben := f.token("ben", "t1")
		f.want("another person", f.codes(3, "GET", "/api/v1/orders", ben), "200 caller caller")
		// A sign-in with no account is one that With never keeps, so each of its requests asks for a read.
		f.accounts.none = "cat"
		cat := f.token("cat", "t1")
		f.want("the tenant list for a sign-in with no account", f.codes(1, "GET", "/api/v1/orders", cat), "tenant.not_provisioned")
		for range 5 {
			delete(f.accounts.known, "cat")
			f.want("a sign-in with no account over the limit", f.codes(1, "GET", "/api/v1/orders", cat), "caller")
		}
		// The cache forgets ben each time, so only the bound of the reads stands in front of the database.
		before := f.accounts.reads
		for range 60 {
			delete(f.accounts.known, "ben")
			f.want("another person over the limit", f.codes(1, "GET", "/api/v1/orders", ben), "caller")
		}
		if n := f.accounts.reads - before; n < 1 || n > 25 {
			t.Errorf("60 requests over the limit caused %d reads of the account, want about 20", n)
		}
	})

	t.Run("ST-SUP-RP14-LC25-T05 A tenant ID in a header takes nothing from the budget of a tenant that the person is not in", func(t *testing.T) {
		f := newDoorFixture(t, Limits{Mode: LimitEnforce, Tenant: slow(1)}, nil)
		if got := f.codes(3, "GET", "/api/v1/orders", f.token("ann", "t3")); strings.Contains(got, "200") || f.svc.door.tenants.Keys() != 0 {
			t.Errorf("a foreign tenant gave %q and %d budgets of a tenant", got, f.svc.door.tenants.Keys())
		}
	})
}
