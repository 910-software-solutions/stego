package query

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/structpb"
	"google.golang.org/protobuf/types/known/wrapperspb"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

func TestStatementTimeout(t *testing.T) {
	t.Run("ST-SUP-RP10-LC43-T08 A query statement that the database ends at its statement timeout is 503 unavailable with Retry-After and Unavailable over gRPC, with no query.fill.failed line, and a caller that went away still gets 499", func(t *testing.T) {
		e := newEnv(t)
		rt := e.servedRuntime(t, &fakeDecision{decide: allowAll})
		orders := orderEntity(t, false)
		e.insert(t, "INSERT INTO app.orders (tenant_id, id, total) VALUES ('t1', 'o1', 4711)")
		getOrder := mustQuery(t, "get-order", orders)
		// sleep runs in the transaction of the query: a statement timeout of 50 ms in place of StatementTimeout, so the
		// test does not wait 5 s, and a statement that runs longer. cancel, when it is set, runs while the statement
		// runs, as a caller that goes away.
		var cancel func()
		fill := func(ctx context.Context, id string, h *Handle[noProbe]) (Order, error) {
			if _, err := h.core.tx.ExecContext(ctx, "SET LOCAL statement_timeout = '50ms'"); err != nil {
				return Order{}, err
			}
			if cancel != nil {
				go func() { time.Sleep(20 * time.Millisecond); cancel() }()
			}
			if _, err := h.core.tx.ExecContext(ctx, "SELECT pg_catalog.pg_sleep(2)"); err != nil {
				return Order{}, fmt.Errorf("query: read %s: %w", id, err)
			}
			repo, err := Repo(h, orders)
			if err != nil {
				return Order{}, err
			}
			o, err := repo.Get(ctx, id)
			if err != nil {
				return Order{}, err
			}
			return o.Value(), nil
		}
		h, err := Serve(rt, HTTP[string, Order, noProbe]{
			Query:  getOrder,
			Bind:   headerBind(getOrder),
			Decode: func(*http.Request, Cursor) (string, error) { return "o1", nil },
			Fill:   fill,
			Encode: func(o Order, _ string) ([]byte, error) { return json.Marshal(map[string]any{"id": o.ID}) },
		})
		if err != nil {
			t.Fatal(err)
		}
		get, err := ServeRPC(rt, RPC[*wrapperspb.StringValue, *structpb.Struct, string, Order, noProbe]{
			Query:       getOrder,
			Bind:        metadataBind(getOrder),
			Decode:      func(in *wrapperspb.StringValue, _ Cursor) (string, error) { return in.GetValue(), nil },
			Fill:        fill,
			Encode:      func(o Order, _ string) ([]byte, error) { return json.Marshal(map[string]any{"id": o.ID}) },
			NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		})
		if err != nil {
			t.Fatal(err)
		}
		var logged bytes.Buffer
		saved, savedFill := slog.Default(), fillLog
		fillLog = authz.NewCauseLog(nil)
		slog.SetDefault(slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{Level: slog.LevelDebug})))
		t.Cleanup(func() { slog.SetDefault(saved); fillLog = savedFill })
		serve := func(ctx context.Context) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, "/order", nil).WithContext(ctx)
			r.Header.Set("X-Tenant", "t1")
			r.Header.Set("X-Subject", "user:u-7")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		}

		// The statement timeout while the caller waits: 503 unavailable with Retry-After, and no error line.
		w := serve(context.Background())
		var p map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &p); err != nil || w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" ||
			p["code"] != ErrorCodeUnavailable || strings.Contains(w.Body.String(), "statement timeout") {
			t.Fatalf("the statement timeout over HTTP gave %d, Retry-After %q and %s; want 503 unavailable with Retry-After and no database text",
				w.Code, w.Header().Get("Retry-After"), w.Body)
		}
		if text := logged.String(); strings.Contains(text, "query.fill.failed") || strings.Contains(text, "level=ERROR") {
			t.Fatalf("the statement timeout logged %q, want no query.fill.failed line", text)
		}
		_, err = get(caller("t1", "user:u-7"), wrapperspb.String("o1"))
		wantStatus(t, err, codes.Unavailable, ErrorCodeUnavailable, "statement timeout")
		if text := logged.String(); strings.Contains(text, "query.fill.failed") {
			t.Fatalf("the statement timeout over gRPC logged %q, want no query.fill.failed line", text)
		}

		// A caller that goes away while the statement runs keeps 499 and the debug line query.caller_gone.
		logged.Reset()
		ctx, stop := context.WithCancel(context.Background())
		cancel = stop
		w = serve(ctx)
		stop()
		cancel = nil
		if w.Code != StatusClientClosedRequest || w.Header().Get("Retry-After") != "" {
			t.Fatalf("a caller that went away gave %d with Retry-After %q, want 499 with none", w.Code, w.Header().Get("Retry-After"))
		}
		if text := logged.String(); !strings.Contains(text, CallerGoneEvent) || strings.Contains(text, "query.fill.failed") {
			t.Fatalf("a caller that went away logged %q, want only %s", text, CallerGoneEvent)
		}

		// A 57014 counts only while the context of the request is live: with the request cancelled it keeps the
		// answer of its error, 500 internal and the line query.fill.failed, and a failed read audit stays 500 too.
		timedOut := fmt.Errorf("query: read o1: %w", sqlState("57014"))
		gone, end := context.WithCancel(context.Background())
		end()
		if status, code := answerOf(gone, timedOutNow(gone, timedOut), nil); status != http.StatusInternalServerError || code != ErrorCodeInternal {
			t.Fatalf("a 57014 after the caller went away gave %d %q, want 500 internal", status, code)
		}
		if err := timedOutNow(context.Background(), fmt.Errorf("%w: %w", errAudit, sqlState("57014"))); Transient(err) {
			t.Fatalf("a read audit that timed out is transient: %v", err)
		}
		live := timedOutNow(context.Background(), timedOut)
		if status, code := answerOf(context.Background(), live, nil); status != http.StatusServiceUnavailable || code != ErrorCodeUnavailable ||
			!tenant.Unavailable(live) || !errors.Is(live, timedOut) || timedOutNow(context.Background(), live) != live {
			t.Fatalf("a 57014 with the caller there gave %d %q, want 503 unavailable that keeps its error", status, code)
		}
		// The 57014 of a read of the wait for a revocation is Unavailable over gRPC too.
		if err := awaitError(context.Background(), timedOutNow(context.Background(), timedOut)); !strings.Contains(err.Error(), ErrorCodeUnavailable) {
			t.Fatalf("a 57014 of the gRPC wait gave %v, want Unavailable", err)
		}
	})
}
