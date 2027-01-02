package command

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/probe"
	"github.com/910-software-solutions/stego/registry/runtime/query"
)

// readOrder is one GET of the order id as who, with Authz-Revocation-After set to after, as the generated read
// handler runs it: AwaitWrite, then the query get_order. It gives the HTTP status that the handler answers (200, 404
// for a not found, 503 for ErrRevocationPending) and the response headers.
func (r *revocationEnv) readOrder(queries *query.Runtime, get *query.Query, entity *query.Entity[string], who, id, after string) (int, http.Header) {
	request := httptest.NewRequestWithContext(r.identity[who], http.MethodGet, "/orders/"+id, nil)
	request.Header.Set(authz.RevocationAfterHeader, after)
	w := httptest.NewRecorder()
	b := r.bound(who)
	if err := queries.AwaitWrite(w, request, b.Tenant, b.Principal); err != nil {
		if errors.Is(err, query.ErrRevocationPending) {
			return http.StatusServiceUnavailable, w.Header()
		}
		r.t.Error(err)
		return http.StatusInternalServerError, w.Header()
	}
	call := probe.NewRecorder(nil).Bind(context.Background(), b.Tenant.ID(), b.Principal.Subject().String(), "get_order")
	_, err := query.Run(request.Context(), queries, get, query.Bound[struct{}]{Tenant: b.Tenant, Principal: b.Principal,
		Call: call, Probe: func(*probe.Probe) struct{} { return struct{}{} }, RequestID: NewID()}, struct{}{},
		func(ctx context.Context, _ struct{}, h *query.Handle[struct{}]) (string, error) {
			repository, err := query.Repo(h, entity)
			if err != nil {
				return "", err
			}
			loaded, err := repository.Get(ctx, id)
			if err != nil {
				return "", err
			}
			return loaded.Value(), nil
		})
	switch {
	case errors.Is(err, query.ErrNotFound):
		return http.StatusNotFound, w.Header()
	case err != nil:
		r.t.Error(err)
		return http.StatusInternalServerError, w.Header()
	}
	return http.StatusOK, w.Header()
}

// orderQuery is the query get_order of the env's orders, with permission view.
func (r *revocationEnv) orderQuery() (*query.Query, *query.Entity[string]) {
	r.t.Helper()
	entity, err := query.NewEntity(query.Spec{Name: "order", Schema: "public", Table: "placed_orders", Key: "id",
		Columns: []string{"id"}, ResourceType: "order", ReadPermission: "view", ListPermission: "view"},
		func(row query.Row) (string, error) { return row.Text("id") })
	if err != nil {
		r.t.Fatal(err)
	}
	get, err := query.NewQuery("get_order", entity)
	if err != nil {
		r.t.Fatal(err)
	}
	return get, entity
}

func TestRevocationLimitAnswers(t *testing.T) {
	t.Run("ST-SUP-RP06-LC26-T05 Six concurrent reads of a new object by its maker, each after the create, all answer 200 after the relay", func(t *testing.T) {
		// The evidence of ST-SUP-Q238 (SUP-1 run 15): with the default principal limit of 4, reads 5 and 6 answered
		// 404 pending at once. The six reads now share one wait (decision ST-SUP-Q238 (c)).
		r := newRevocationEnv(t, 5*time.Second, 0)
		location := r.create("u-7@t1", "k-q238", "q238", nil).Response.Header.Get(authz.RevocationLocationHeader)
		if location == "" {
			t.Fatal("the create answered no revocation location")
		}
		queries := r.queries()
		get, entity := r.orderQuery()
		type answer struct {
			n, status int
			state     string
		}
		answers := make(chan answer, 6)
		var wg sync.WaitGroup
		read := func(n int) {
			defer wg.Done()
			status, header := r.readOrder(queries, get, entity, "u-7@t1", "q238", location)
			answers <- answer{n, status, header.Get(authz.RevocationHeader)}
		}
		// Reads 1 to 4 come first, and reads 5 and 6 while the four wait, as the six reads of a page.
		for n := 1; n <= 4; n++ {
			wg.Add(1)
			go read(n)
		}
		time.Sleep(300 * time.Millisecond)
		for n := 5; n <= 6; n++ {
			wg.Add(1)
			go read(n)
		}
		time.Sleep(300 * time.Millisecond)
		r.startRelay()
		wg.Wait()
		close(answers)
		for a := range answers {
			if a.status != http.StatusOK || a.state != "complete" {
				t.Errorf("read %d answered %d with Authz-Revocation %q, want 200 complete after the relay", a.n, a.status, a.state)
			}
		}
	})

	t.Run("ST-SUP-RP06-LC26-T04 A read or a write over a waiter limit whose revocation is still pending answers 503 with Retry-After: 1, Authz-Revocation and the code revocation_pending", func(t *testing.T) {
		// The waiter limit of a tenant is 1, and no relay runs: a status wait of u-7 for the first create holds the
		// one place of t1 for its cap of 2 s.
		r := newRevocationEnvOf(t, 2*time.Second, 0, 1)
		h, rpc := r.amendServe()
		held, pending := r.placed("u-7@t1", "lim1"), r.placed("u-7@t1", "lim2")
		hold := r.statusAsync("u-7@t1", held, "wait=5")
		time.Sleep(300 * time.Millisecond)
		queries := r.queries()
		get, entity := r.orderQuery()
		// A read of the new order lim2 by its maker: 503, never the 404 of a row that its grants do not yet show.
		code, header := r.readOrder(queries, get, entity, "u-7@t1", "lim2", pending)
		if code != http.StatusServiceUnavailable || header.Get("Retry-After") != "1" || header.Get(authz.RevocationHeader) != "pending" {
			t.Fatalf("a read over the limit answered %d %v, want 503 with Retry-After: 1 and Authz-Revocation: pending", code, header)
		}
		// The problem of the query runtime has the code and keeps Retry-After: 1.
		w := httptest.NewRecorder()
		queries.WriteProblem(w, http.StatusServiceUnavailable, query.ErrorCodeRevocationPending)
		if body := problemCode(t, w.Body.Bytes()); w.Code != http.StatusServiceUnavailable || body != "revocation_pending" || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("the query problem is %d %q %v, want 503 revocation_pending with Retry-After: 1", w.Code, body, w.Header())
		}
		// A command on lim2 that names the create: 503 with the same headers and the code, and the command does not run.
		answer := r.amendHTTP(r.identity["u-7@t1"], h, "lim2", pending)
		if answer.Code != http.StatusServiceUnavailable || answer.Header().Get("Retry-After") != "1" ||
			answer.Header().Get(authz.RevocationHeader) != "pending" || problemCode(t, answer.Body.Bytes()) != "revocation_pending" {
			t.Fatalf("an amend over the limit answered %d %v %s, want 503 revocation_pending with Retry-After: 1 and Authz-Revocation: pending", answer.Code, answer.Header(), answer.Body)
		}
		// AwaitRevocationOn, as a generated write handler calls it before it answers the error itself, sets the headers.
		request := httptest.NewRequestWithContext(r.identity["u-7@t1"], http.MethodPatch, "/orders/lim2", nil)
		request.Header.Set(authz.RevocationAfterHeader, pending)
		b := r.bound("u-7@t1")
		w = httptest.NewRecorder()
		if err := r.rt.AwaitRevocationOn(w, request, b.Tenant, b.Principal); !errors.Is(err, ErrRevocationPending) ||
			w.Header().Get("Retry-After") != "1" || w.Header().Get(authz.RevocationHeader) != "pending" {
			t.Fatalf("AwaitRevocationOn over the limit gave %v with %v, want ErrRevocationPending, Retry-After: 1 and Authz-Revocation: pending", err, w.Header())
		}
		// A second user of the tenant who holds the revocation gets the same answer with Authz-Revocation: unknown,
		// never the state of a revocation that is not its own (decision ST-SUP-Q206 (a)).
		answer = r.amendHTTP(r.identity["u-8@t1"], h, "lim2", pending)
		if answer.Code != http.StatusServiceUnavailable || answer.Header().Get(authz.RevocationHeader) != "unknown" || answer.Header().Get("Retry-After") != "1" {
			t.Fatalf("an amend of u-8 over the limit answered %d %v, want 503 with Authz-Revocation: unknown", answer.Code, answer.Header())
		}
		// A read of u-8 over the limit gets 503 with Authz-Revocation: unknown too (security review of PR #63, L4).
		if code, header := r.readOrder(queries, get, entity, "u-8@t1", "lim2", pending); code != http.StatusServiceUnavailable ||
			header.Get(authz.RevocationHeader) != "unknown" || header.Get("Retry-After") != "1" {
			t.Fatalf("a read of u-8 over the limit answered %d %v, want 503 with Retry-After: 1 and Authz-Revocation: unknown", code, header)
		}
		// A gRPC query over the limit answers Unavailable with the code, and its read does not run (security review of
		// PR #63, L4).
		read := false
		serve, err := query.ServeRPC(queries, query.RPC[*structpb.Struct, *structpb.Struct, struct{}, string, struct{}]{
			Query: get,
			Bind: func(ctx context.Context) (query.Bound[struct{}], error) {
				b := r.bound("u-7@t1")
				call := probe.NewRecorder(nil).Bind(context.Background(), b.Tenant.ID(), b.Principal.Subject().String(), "get_order")
				return query.Bound[struct{}]{Tenant: b.Tenant, Principal: b.Principal, Call: call,
					Probe: func(*probe.Probe) struct{} { return struct{}{} }, RequestID: NewID()}, nil
			},
			Decode: func(*structpb.Struct, query.Cursor) (struct{}, error) { return struct{}{}, nil },
			Fill: func(context.Context, struct{}, *query.Handle[struct{}]) (string, error) {
				read = true
				return "", nil
			},
			Encode:      func(string, string) ([]byte, error) { return []byte(`{}`), nil },
			NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		})
		if err != nil {
			t.Fatal(err)
		}
		ctx, _ := r.rpcCall(r.identity["u-7@t1"], authz.RevocationAfterMetadata, pending)
		if _, err := serve(ctx, &structpb.Struct{}); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "revocation_pending" || read {
			t.Fatalf("a gRPC query over the limit gave %v (read ran: %v), want Unavailable revocation_pending and no read", err, read)
		}
		// Over gRPC: Unavailable with the code.
		ctx, _ = r.rpcCall(r.identity["u-7@t1"], authz.RevocationAfterMetadata, pending)
		if _, err := rpc(ctx, mustStruct(t, map[string]any{"order_id": "lim2"})); status.Code(err) != codes.Unavailable || status.Convert(err).Message() != "revocation_pending" {
			t.Fatalf("a gRPC amend over the limit gave %v, want Unavailable revocation_pending", err)
		}
		if r.count(`SELECT count(*) FROM stego.audit_event WHERE action = 'amend'`) != 0 {
			t.Fatal("an amend over the limit ran")
		}
		// A call with no Authz-Revocation-After is no wait and is answered as before: the grants do not exist yet.
		if answer := r.amendHTTP(r.identity["u-7@t1"], h, "lim2"); answer.Code != http.StatusNotFound {
			t.Fatalf("an amend with no header answered %d, want 404", answer.Code)
		}
		<-hold
	})

	t.Run("ST-SUP-RP06-LC26-T06 The status route over a waiter limit with the revocation still pending answers 200 pending with Retry-After: 1", func(t *testing.T) {
		// The waiter limit of a tenant is 1, and no relay runs: a status wait of u-7 for the first create holds the
		// one place of t1 for its cap of 2 s.
		r := newRevocationEnvOf(t, 2*time.Second, 0, 1)
		held, pending := r.placed("u-7@t1", "st1"), r.placed("u-7@t1", "st2")
		hold := r.statusAsync("u-7@t1", held, "wait=5")
		time.Sleep(300 * time.Millisecond)
		// A status wait for the second create finds no place: it answers its one read at once, 200 pending, and
		// tells the client to ask again after 1 s (#63 Q238 q2).
		answer, body, took := r.status("u-7@t1", pending, "wait=5")
		if answer.Code != http.StatusOK || body["state"] != "pending" || answer.Header().Get("Retry-After") != "1" ||
			answer.Header().Get(authz.RevocationHeader) != "pending" || took > time.Second {
			t.Fatalf("a status read over the limit answered %d %v %v after %v, want 200 pending at once with Retry-After: 1", answer.Code, body, answer.Header(), took)
		}
		// While the limit is full, another user of t1 (over the limit too) and a user of t2 read the two revocations of
		// u-7: each is not found, with no Retry-After, as for any other id (security review sec-70, L1).
		for _, who := range []string{"u-8@t1", "u-7@t2"} {
			for _, path := range []string{held, pending} {
				answer, body, took := r.status(who, path, "wait=5")
				if answer.Code != http.StatusNotFound || answer.Header().Get("Retry-After") != "" || answer.Header().Get(authz.RevocationHeader) != "" || took > time.Second {
					t.Fatalf("%s read the status of a revocation of u-7 over the limit: %d %v %v after %v, want 404 at once with no Retry-After", who, answer.Code, body, answer.Header(), took)
				}
			}
		}
		if got := <-hold; got.code != http.StatusOK || got.state != "pending" {
			t.Fatalf("the held status read answered %+v, want 200 pending after the cap", got)
		}
		// A status wait that found a place and ended pending at its own wait has no Retry-After.
		answer, body, _ = r.status("u-7@t1", pending, "wait=1")
		if answer.Code != http.StatusOK || body["state"] != "pending" || answer.Header().Get("Retry-After") != "" {
			t.Fatalf("a status read in the limit answered %d %v %v, want 200 pending with no Retry-After", answer.Code, body, answer.Header())
		}
	})
}

// problemCode gives the code of a problem body.
func problemCode(t *testing.T, body []byte) string {
	t.Helper()
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(body, &problem); err != nil {
		t.Fatalf("the answer is not a problem: %v: %s", err, body)
	}
	return problem.Code
}
