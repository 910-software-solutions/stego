package command

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/structpb"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
)

// versionedOrder is the resource of a command that writes the order itself.
func versionedOrder() *Resource {
	return &Resource{Type: "order", Entity: "PlacedOrder",
		Token:   `SELECT authz_token, version FROM placed_orders WHERE tenant_id = $1 AND id = $2 FOR SHARE`,
		ValidID: func(id string) bool { return id != "" }}
}

func TestResourceVersion(t *testing.T) {
	r := newRevocationEnv(t, 5*time.Second, 0)
	r.placed("u-7@t1", "rv1")
	location := r.placed("u-7@t1", "rv2")
	r.startRelay()
	// The fill does what action names on the order.
	action, calls := "", 0
	fill := func(ctx context.Context, request *structpb.Struct, h *Handle[testProbe]) (*structpb.Struct, error) {
		calls++
		id := request.GetFields()["order_id"].GetStringValue()
		orders := repo(t, h, r.orders)
		read := orders.GetForUpdate
		if action == "delete" {
			read = orders.GetForDelete
		}
		order, err := read(ctx, id)
		if err != nil {
			return nil, err
		}
		switch action {
		case "update twice":
			if order, err = orders.Update(ctx, order, order.Value()); err == nil {
				_, err = orders.Update(ctx, order, order.Value())
			}
		case "update and ignore the error":
			_, _ = orders.Update(ctx, order, order.Value())
		case "delete":
			err = orders.Delete(ctx, order)
		}
		if err != nil {
			return nil, err
		}
		return structpb.NewStruct(map[string]any{"done": true})
	}
	spec := ServeSpec[*structpb.Struct, *structpb.Struct, testProbe]{
		Command: r.command("amend", func(s *CommandSpec[testProbe]) {
			s.Permission, s.Resource = "amend", versionedOrder()
		}, r.orders),
		ResourceType: "order", SubjectType: "user", Status: http.StatusOK,
		NewRequest:  func() *structpb.Struct { return &structpb.Struct{} },
		NewResponse: func() *structpb.Struct { return &structpb.Struct{} },
		Resource:    func(s *structpb.Struct) string { return s.GetFields()["order_id"].GetStringValue() },
		Fill:        fill,
	}
	handler, err := Serve(r.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := ServeRPC(r.rt, spec)
	if err != nil {
		t.Fatal(err)
	}
	send := func(who, id, key, match string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequestWithContext(r.identity[who], http.MethodPost, "/orders/"+id, strings.NewReader(`{"order_id":"`+id+`"}`))
		request.Header.Set(authz.RevocationAfterHeader, location)
		if key != "" {
			request.Header.Set("Idempotency-Key", `"`+key+`"`)
		}
		if match != "" {
			request.Header.Set("If-Match", match)
		}
		answer := httptest.NewRecorder()
		handler.ServeHTTP(answer, request)
		return answer
	}
	// expect checks the status, the code and the ETag of an answer, and whether the fill ran.
	expect := func(t *testing.T, name string, answer *httptest.ResponseRecorder, code int, problem, tag string, ran bool) {
		t.Helper()
		if answer.Code != code || !strings.Contains(answer.Body.String(), problem) || answer.Header().Get("ETag") != tag || (calls > 0) != ran {
			t.Fatalf("%s answered %d %s with the ETag %s after %d calls of the fill, want %d %s with %s and the fill called: %t", name, answer.Code, answer.Body, answer.Header().Get("ETag"), calls, code, problem, tag, ran)
		}
		calls = 0
	}
	// stored gives the version of the stored order, or 0 for none.
	stored := func(id string) int {
		return r.count(`SELECT coalesce((SELECT version FROM placed_orders WHERE id = $1), 0)`, id)
	}

	t.Run("ST-SUP-RP10-LC77-T01 A command that changes its resource row needs the version of the row, refuses another one before the fill, and gives the new one", func(t *testing.T) {
		action = "update twice"
		expect(t, "an amend with no version", send("u-7@t1", "rv1", "", ""), http.StatusPreconditionRequired, "row.version_required", "", true)
		expect(t, "an amend with *", send("u-7@t1", "rv1", "", "*"), http.StatusPreconditionRequired, "row.version_required", "", true)
		expect(t, "an amend with another version", send("u-7@t1", "rv1", "", `"2"`), http.StatusPreconditionFailed, "row.version_changed", "", false)
		if v := stored("rv1"); v != 1 {
			t.Fatalf("a refused amend left the version %d, want 1", v)
		}
		expect(t, "an amend with the version", send("u-7@t1", "rv1", "rv-key", `"1"`), http.StatusOK, "", `"3"`, true)
		// The stored answer comes again, with its ETag, though the row has another version now.
		expect(t, "the same amend sent again", send("u-7@t1", "rv1", "rv-key", `"1"`), http.StatusOK, "", `"3"`, false)
		expect(t, "an amend with the old version", send("u-7@t1", "rv1", "", `"1"`), http.StatusPreconditionFailed, "row.version_changed", "", false)
	})
	t.Run("ST-SUP-RP10-LC77-T02 A command that leaves its resource row as it is needs no version, and one that ignores the refusal of its change commits nothing", func(t *testing.T) {
		action = "read"
		expect(t, "a command that only reads the row", send("u-7@t1", "rv1", "", ""), http.StatusOK, "", `"3"`, true)
		expect(t, "a command that only reads the row, with an old version", send("u-7@t1", "rv1", "", `"1"`), http.StatusPreconditionFailed, "row.version_changed", "", false)
		action = "update and ignore the error"
		expect(t, "a fill that ignores the refusal", send("u-7@t1", "rv1", "", ""), http.StatusPreconditionRequired, "row.version_required", "", true)
		if v := stored("rv1"); v != 3 {
			t.Fatalf("a refused amend left the version %d, want 3", v)
		}
	})
	t.Run("ST-SUP-RP10-LC77-T03 A caller of another tenant gets the same 404 with each version and with none, for a row that is there and one that is not", func(t *testing.T) {
		action = "update twice"
		for _, id := range []string{"rv1", "rv-none"} {
			for _, match := range []string{"", `"1"`, `"3"`} {
				expect(t, "an amend of "+id+" by another tenant with "+match, send("u-7@t2", id, "", match), http.StatusNotFound, "", "", false)
			}
		}
	})
	t.Run("ST-SUP-RP10-LC77-T04 Over gRPC the version comes in the metadata if-match and goes out in the metadata etag", func(t *testing.T) {
		action = "update twice"
		call := func(match string) (string, error) {
			t.Helper()
			stream := &headerStream{}
			ctx := grpc.NewContextWithServerTransportStream(r.identity["u-7@t1"], stream)
			if match != "" {
				ctx = metadata.NewIncomingContext(ctx, metadata.Pairs("if-match", match))
			}
			request, err := structpb.NewStruct(map[string]any{"order_id": "rv1"})
			if err != nil {
				t.Fatal(err)
			}
			_, err = rpc(ctx, request)
			return strings.Join(stream.md.Get("etag"), ","), err
		}
		if _, err := call(""); status.Code(err) != codes.InvalidArgument || status.Convert(err).Message() != "row.version_required" {
			t.Fatalf("a call with no version gave %v", err)
		}
		if _, err := call(`"1"`); status.Code(err) != codes.Aborted || status.Convert(err).Message() != "row.version_changed" {
			t.Fatalf("a call with an old version gave %v", err)
		}
		if tag, err := call(`"3"`); err != nil || tag != `"5"` {
			t.Fatalf("a call with the version gave %v and the tag %s, want no error and \"5\"", err, tag)
		}
		calls = 0
	})
	t.Run("ST-SUP-RP10-LC77-T05 A command that deletes its resource row needs the version and gives none", func(t *testing.T) {
		action = "delete"
		expect(t, "a delete with no version", send("u-7@t1", "rv2", "", ""), http.StatusPreconditionRequired, "row.version_required", "", true)
		expect(t, "a delete with the version", send("u-7@t1", "rv2", "", `"1"`), http.StatusOK, "", "", true)
		if v := stored("rv2"); v != 0 {
			t.Fatalf("the deleted order has the version %d", v)
		}
	})
	t.Run("ST-SUP-RP10-LC77-T06 A resource that names its entity and a token statement with no version, and the other way round, are refused", func(t *testing.T) {
		with, without := versionedOrder(), versionedOrder()
		with.Entity = ""
		without.Token = placedOrderResource().Token
		for name, resource := range map[string]*Resource{"a version with no entity": with, "an entity with no version": without} {
			if err := checkResource("amend", "amend", resource); err == nil || errors.Is(err, ErrInternal) {
				t.Errorf("%s gave %v, want a refusal", name, err)
			}
		}
	})
}
