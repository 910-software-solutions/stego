package command

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/account/accounttest"
	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/authn/authntest"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant/tenanttest"
)

// ownServe gives the HTTP and the gRPC handler of the command amend of amendServe, declared with
// waits_for_own_writes (ST-SUP-RP10-LC60, decision ST-SUP-Q256 (a)).
func (r *revocationEnv) ownServe() (http.Handler, func(context.Context, *structpb.Struct) (*structpb.Struct, error)) {
	r.t.Helper()
	amend := r.command("amend", func(s *CommandSpec[testProbe]) {
		s.Permission, s.Resource = "amend", &Resource{Type: "order",
			Token:   `SELECT authz_token FROM placed_orders WHERE tenant_id = $1 AND id = $2 FOR SHARE`,
			ValidID: func(id string) bool { return id != "" }}
		s.WaitsForOwnWrites = true
	}, r.orders)
	spec := ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{
		Command: amend, ResourceType: "order", SubjectType: "user", Status: http.StatusOK,
		NewRequest:  func() *structpb.Struct { return &structpb.Struct{} },
		NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		Resource:    func(s *structpb.Struct) string { return s.GetFields()["order_id"].GetStringValue() },
		Fill: func(context.Context, *structpb.Struct, *Handle[testProbe]) (*structpb.Struct, error) {
			return structpb.NewStruct(map[string]any{"done": true})
		},
	}
	h, err := Serve(r.rt, spec)
	if err != nil {
		r.t.Fatal(err)
	}
	rpc, err := ServeRPC(r.rt, spec)
	if err != nil {
		r.t.Fatal(err)
	}
	return h, rpc
}

func TestAwaitOwnWrites(t *testing.T) {
	t.Run("ST-SUP-RP10-LC60-T01 A command that waits for its own writes sees the row that its caller just created with no revocation header, and one that does not is denied", func(t *testing.T) {
		r := newRevocationEnv(t, 5*time.Second, 0)
		plain, _ := r.amendServe()
		h, _ := r.ownServe()
		r.placed("u-7@t1", "ow1")
		// The command that does not declare it does not wait and decides before the relay ran: the gap of
		// erp-demo#126.
		start := time.Now()
		if answer := r.amendHTTP(r.identity["u-7@t1"], plain, "ow1"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend with no wait answered %d %s, want 404", answer.Code, answer.Body)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("the amend that does not declare the wait took %v: it waited", took)
		}
		// The relay starts before the subtest ends, also when it fails.
		rStarted := make(chan struct{})
		go func() { defer close(rStarted); time.Sleep(300 * time.Millisecond); r.startRelay() }()
		defer func() { <-rStarted }()
		start = time.Now()
		answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow1")
		if answer.Code != http.StatusOK {
			t.Fatalf("an amend that waits for its own writes answered %d %s, want 200", answer.Code, answer.Body)
		}
		if took := time.Since(start); took < 250*time.Millisecond {
			t.Fatalf("the amend answered after %v, before the relay started", took)
		}
		// The wait sets no revocation header: the command enqueued no tuple.
		if got := answer.Header().Get(authz.RevocationHeader); got != "" {
			t.Fatalf("the amend answered %s: %q, want none from the wait", authz.RevocationHeader, got)
		}
		// Over gRPC, in an env of its own, so its write is still pending when the call starts.
		g := newRevocationEnv(t, 5*time.Second, 0)
		_, rpc := g.ownServe()
		g.placed("u-7@t1", "ow2")
		gStarted := make(chan struct{})
		go func() { defer close(gStarted); time.Sleep(300 * time.Millisecond); g.startRelay() }()
		defer func() { <-gStarted }()
		ctx, stream := g.rpcCall(g.identity["u-7@t1"])
		if _, err := rpc(ctx, mustStruct(t, map[string]any{"order_id": "ow2"})); err != nil {
			t.Fatalf("a gRPC amend that waits for its own writes gave %v, want OK", err)
		}
		if got := stream.header(authz.RevocationMetadata); len(got) != 0 {
			t.Fatalf("the gRPC amend sent %s %v, want none from the wait", authz.RevocationMetadata, got)
		}
	})

	t.Run("ST-SUP-RP10-LC60-T02 A command waits for no write of another principal or tenant, and a write still pending at the end of the wait does not fail it", func(t *testing.T) {
		r := newRevocationEnv(t, 2*time.Second, 0)
		h, rpc := r.ownServe()
		r.placed("u-7@t1", "ow3")
		// No relay runs. u-8 of the same tenant and u-7 of another tenant have no pending write: they do not wait
		// for the write of u-7 in t1, and are denied at once.
		for _, who := range []string{"u-8@t1", "u-7@t2"} {
			start := time.Now()
			if answer := r.amendHTTP(r.identity[who], h, "ow3"); answer.Code != http.StatusNotFound {
				t.Fatalf("an amend of %s answered %d %s, want 404", who, answer.Code, answer.Body)
			}
			if took := time.Since(start); took > time.Second {
				t.Fatalf("the amend of %s took %v: it waited for a write of another principal", who, took)
			}
		}
		// u-7 waits for its two own writes up to the wait cap in all; still pending then, its command decides as with
		// no wait.
		r.placed("u-7@t1", "ow3b")
		start := time.Now()
		if answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow3"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend after a wait that ended with the write pending answered %d %s, want 404", answer.Code, answer.Body)
		}
		if took := time.Since(start); took < 1800*time.Millisecond || took > 3500*time.Millisecond {
			t.Fatalf("the amend of u-7 took %v, want one wait of the cap of 2s for its two pending writes", took)
		}
		// Those two writes are now older than the wait cap, so a command waits for them no more. With a new write and a
		// deadline of 1.6s, the wait is at most half of the deadline, and the command still answers.
		r.placed("u-7@t1", "ow3c")
		deadline, cancel := context.WithTimeout(r.identity["u-7@t1"], 1600*time.Millisecond)
		defer cancel()
		start = time.Now()
		if answer := r.amendHTTP(deadline, h, "ow3"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend with a deadline answered %d %s, want 404 after a wait of half the deadline", answer.Code, answer.Body)
		}
		if took := time.Since(start); took < 700*time.Millisecond || took > 1300*time.Millisecond {
			t.Fatalf("the amend with a deadline of 1.6s took %v, want a wait of about 0.8s", took)
		}
		ctx, _ := r.rpcCall(r.identity["u-7@t1"])
		if _, err := rpc(ctx, mustStruct(t, map[string]any{"order_id": "ow3"})); status.Code(err) != codes.NotFound {
			t.Fatalf("a gRPC amend after a wait that ended with the write pending gave %v, want NotFound", err)
		}
	})

	t.Run("ST-SUP-RP10-LC60-T03 A command over a waiter limit with its own write still pending answers 503 revocation_pending with Retry-After: 1 and does not run", func(t *testing.T) {
		// The waiter limit of a tenant is 1, and no relay runs: a status wait of u-7 for the first create holds the
		// one place of t1.
		r := newRevocationEnvOf(t, 2*time.Second, 0, 1)
		h, rpc := r.ownServe()
		held := r.placed("u-7@t1", "ow4")
		r.placed("u-7@t1", "ow5")
		hold := r.statusAsync("u-7@t1", held, "wait=5")
		time.Sleep(300 * time.Millisecond)
		answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow5")
		if answer.Code != http.StatusServiceUnavailable || answer.Header().Get("Retry-After") != "1" ||
			answer.Header().Get(authz.RevocationHeader) != "pending" || problemCode(t, answer.Body.Bytes()) != "revocation_pending" {
			t.Fatalf("an amend over the limit answered %d %v %s, want 503 revocation_pending with Retry-After: 1 and Authz-Revocation: pending", answer.Code, answer.Header(), answer.Body)
		}
		ctx, _ := r.rpcCall(r.identity["u-7@t1"])
		if _, err := rpc(ctx, mustStruct(t, map[string]any{"order_id": "ow5"})); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "revocation_pending" {
			t.Fatalf("a gRPC amend over the limit gave %v, want Unavailable revocation_pending", err)
		}
		if r.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'amend'`) != 0 {
			t.Fatal("an amend over the limit ran")
		}
		// u-8 of the tenant has no pending write: it waits for nothing, takes no place and is answered as before.
		if answer := r.amendHTTP(r.identity["u-8@t1"], h, "ow5"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend of u-8 answered %d %s, want 404", answer.Code, answer.Body)
		}
		<-hold
	})

	t.Run("ST-SUP-RP10-LC60-T04 A command that waits for its own writes holds no connection of the pool while it waits", func(t *testing.T) {
		// The pool of the runtime has one connection, and no relay runs: the wait polls the pending write until the
		// cap of 2 s, and a query of the pool during the wait gets the connection.
		r := newRevocationEnv(t, 2*time.Second, 0)
		h, _ := r.ownServe()
		r.placed("u-7@t1", "ow6")
		r.pool.SetMaxOpenConns(1)
		t.Cleanup(func() { r.pool.SetMaxOpenConns(0) })
		answers := make(chan int, 1)
		go func() { answers <- r.amendHTTP(r.identity["u-7@t1"], h, "ow6").Code }()
		time.Sleep(500 * time.Millisecond)
		select {
		case code := <-answers:
			t.Fatalf("the amend answered %d before its wait of 2s ended", code)
		default:
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		var one int
		if err := r.pool.QueryRowContext(ctx, "SELECT 1").Scan(&one); err != nil {
			t.Fatalf("a query of the one-connection pool during the wait gave %v, want the connection", err)
		}
		if code := <-answers; code != http.StatusNotFound {
			t.Fatalf("the amend after the wait answered %d, want 404", code)
		}
	})

	t.Run("ST-SUP-RP10-LC61-T01 After a unique violation, AwaitOwnWritesAfterConflict waits for the caller's own pending write and asks for one more run, and any other end of the command waits for nothing", func(t *testing.T) {
		r := newRevocationEnvOf(t, 2*time.Second, 0, 1)
		unique, other := &conflictError{text: "a unique violation", unique: true}, &conflictError{text: "a lock timeout"}
		// after gives the answer of the call for err as who, its headers and its time.
		after := func(who string, err error) (bool, error, http.Header, time.Duration) {
			ctx := r.identity[who]
			b, bindErr := BindIdentity(ctx, "user")
			if bindErr != nil {
				t.Fatal(bindErr)
			}
			w, request := httptest.NewRecorder(), httptest.NewRequest(http.MethodPut, "/orders", nil).WithContext(ctx)
			start := time.Now()
			again, waitErr := r.rt.AwaitOwnWritesAfterConflict(w, request, b.Tenant, b.Principal, err)
			return again, waitErr, w.Header(), time.Since(start)
		}
		held := r.placed("u-7@t1", "ow7")
		r.placed("u-7@t1", "ow7b")
		for name, err := range map[string]error{"success": nil, "another conflict": other, "a deny": ErrDenied, "an unknown commit": ErrCommitUnknown} {
			if again, waitErr, header, took := after("u-7@t1", err); again || waitErr != nil || len(header) != 0 || took > time.Second {
				t.Errorf("after %s: again %v, %v, %v after %v, want false at once with no header", name, again, waitErr, header, took)
			}
		}
		// Another caller of the tenant has no pending write: it waits for nothing, and its command may run once more, as
		// the relay can have written the relationships since the lookup.
		if again, waitErr, header, took := after("u-8@t1", unique); !again || waitErr != nil || len(header) != 0 || took > time.Second {
			t.Errorf("a caller with no pending write: again %v, %v, %v after %v, want true at once with no header", again, waitErr, header, took)
		}
		// The one place of t1 is held: the call does not wait and asks for no run.
		hold := r.statusAsync("u-7@t1", held, "wait=1")
		time.Sleep(300 * time.Millisecond)
		again, waitErr, header, took := after("u-7@t1", fmt.Errorf("the insert: %w", unique))
		if again || !errors.Is(waitErr, ErrRevocationPending) || header.Get("Retry-After") != "1" || header.Get(authz.RevocationHeader) != "pending" || took > 600*time.Millisecond {
			t.Errorf("over a waiter limit: again %v, %v, %v after %v, want ErrRevocationPending at once with Retry-After: 1 and Authz-Revocation: pending", again, waitErr, header, took)
		}
		<-hold
		// With no relay the write is still pending at the end of the wait: that is no error, and the command decides.
		r.placed("u-7@t1", "ow7c")
		if again, waitErr, header, took := after("u-7@t1", unique); !again || waitErr != nil || len(header) != 0 || took < 1800*time.Millisecond || took > 3500*time.Millisecond {
			t.Errorf("a write still pending at the end of the wait: again %v, %v, %v after %v, want true after the cap of 2s with no header", again, waitErr, header, took)
		}
		// A client that went away gets no second run.
		gone, cancel := context.WithCancel(r.identity["u-7@t1"])
		cancel()
		r.identity["gone"] = gone
		if again, waitErr, _, _ := after("gone", unique); again || waitErr == nil {
			t.Errorf("a client that went away: again %v, %v, want false with an error", again, waitErr)
		}
	})

	t.Run("ST-SUP-RP10-LC60-T05 A command whose read of the caller's pending writes fails does not run", func(t *testing.T) {
		r := newRevocationEnv(t, 2*time.Second, 0)
		ran := false
		amend := r.command("amend", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "amend", &Resource{Type: "service", Service: "orders"}
			s.WaitsForOwnWrites = true
		}, r.orders)
		spec := ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{
			Command: amend, ResourceType: "service", SubjectType: "user", Status: http.StatusOK,
			NewRequest:  func() *structpb.Struct { return &structpb.Struct{} },
			NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
			Resource:    func(*structpb.Struct) string { return "" },
			Fill: func(context.Context, *structpb.Struct, *Handle[testProbe]) (*structpb.Struct, error) {
				ran = true
				return structpb.NewStruct(map[string]any{"done": true})
			},
		}
		h, err := Serve(r.rt, spec)
		if err != nil {
			t.Fatal(err)
		}
		rpc, err := ServeRPC(r.rt, spec)
		if err != nil {
			t.Fatal(err)
		}
		// The command is allowed on the service with no wait; then the runtime role may no longer read the
		// revocation records, so the read of the pending writes fails.
		if answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow7"); answer.Code != http.StatusOK || !ran {
			t.Fatalf("the amend before the change answered %d (ran %v), want 200", answer.Code, ran)
		}
		ran = false
		before := r.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'amend'`)
		if _, err := r.admin.ExecContext(r.ctx, "REVOKE SELECT ON authz.authz_revocations FROM "+r.roles[0]); err != nil {
			t.Fatal(err)
		}
		answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow7")
		if answer.Code != http.StatusInternalServerError && answer.Code != http.StatusServiceUnavailable {
			t.Fatalf("an amend whose read of the pending writes failed answered %d %s, want 500 or 503", answer.Code, answer.Body)
		}
		ctx, _ := r.rpcCall(r.identity["u-7@t1"])
		if _, err := rpc(ctx, mustStruct(t, map[string]any{"order_id": "ow7"})); status.Code(err) != codes.Internal && status.Code(err) != codes.Unavailable {
			t.Fatalf("a gRPC amend whose read of the pending writes failed gave %v, want Internal or Unavailable", err)
		}
		if ran || r.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'amend'`) != before {
			t.Fatalf("the amend ran (%v) or wrote an audit row after its read of the pending writes failed", ran)
		}
	})

	t.Run("ST-SUP-RP10-LC60-T06 A caller with the same subject from another issuer does not wait for the writes of the first", func(t *testing.T) {
		r := newRevocationEnv(t, 2*time.Second, 0)
		h, _ := r.ownServe()
		r.placed("u-7@t1", "ow8")
		// u-7 of t1, verified by a second issuer: the same sub, another principal.
		key := authntest.NewKey(t, "k2")
		set, err := authn.ParseKeys(authntest.Document(key.JWK()))
		if err != nil {
			t.Fatal(err)
		}
		verifier, err := authn.New(authn.Settings{Issuer: "https://other.example", Audience: "orders", ProblemCode: "ORDERS",
			Keys: set, Accounts: accounttest.Source(t)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(verifier.Stop)
		claims := authntest.Claims("https://other.example", "orders", "u-7", time.Now())
		other, err := verifier.Authenticate(context.Background(), "Bearer "+authntest.Mint(t, authntest.Header("k2"), claims, key))
		if err != nil {
			t.Fatal(err)
		}
		other = tenanttest.Verified(t, other, "user", "t1")
		if b, err := BindIdentity(other, "user"); err != nil || b.Tenant.ID() != "t1" ||
			b.Principal.Subject().String() == r.bound("u-7@t1").Principal.Subject().String() {
			t.Fatalf("the identity of the second issuer binds %v %v, want tenant t1 and another principal", b.Principal.Subject(), err)
		}
		start := time.Now()
		if answer := r.amendHTTP(other, h, "ow8"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend of u-7 of the second issuer answered %d %s, want 404", answer.Code, answer.Body)
		}
		if took := time.Since(start); took > time.Second {
			t.Fatalf("the amend of u-7 of the second issuer took %v: it waited for the write of u-7 of the first issuer", took)
		}
		// The first issuer's u-7 waits for its own write.
		start = time.Now()
		if answer := r.amendHTTP(r.identity["u-7@t1"], h, "ow8"); answer.Code != http.StatusNotFound || time.Since(start) < 1800*time.Millisecond {
			t.Fatalf("the amend of u-7 of the first issuer answered %d after %v, want 404 after a wait of 2s", answer.Code, time.Since(start))
		}
	})
}
