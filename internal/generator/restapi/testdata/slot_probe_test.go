package check

import (
	"context"
	"encoding/base64"
	"net/http"
	"testing"

	"example.com/crud/out/probes"
	"example.com/crud/out/slots"
)

// TestSlotProbe runs on the generated test service with the domain-probe component, whose handler of orders binds
// the probe of orders.before_create in the context that it passes the fill (ST-SUP-RC20-OC36).
func TestSlotProbe(t *testing.T) {
	e := service(t)
	t.Run("ST-SUP-RC20-OC36-T01 A before_create fill reports through its binding's probe", func(t *testing.T) {
		e.t = t
		// The fill stock-guard emits stock_short(reason=short) through the accessor of its binding and refuses.
		e.mu.Lock()
		e.orderGateContext = func(ctx context.Context, req *slots.BeforeCreateRequest) *slots.SlotResult {
			if req.Input.Fields["sku"] != "stock-guard" {
				return nil
			}
			probes.OrdersBeforeCreateProbeFrom(ctx).StockShort(probes.StockShortReasonShort)
			// The probe of another binding, read in this context, emits nothing.
			probes.OrdersAfterCreateProbeFrom(ctx)
			return &slots.SlotResult{Ok: false, StatusCode: http.StatusConflict, ErrorMessage: "the stock is short"}
		}
		e.mu.Unlock()
		defer func() { e.mu.Lock(); e.orderGateContext = nil; e.mu.Unlock() }()
		before := len(e.probes.Emissions("stock_short"))
		u1 := e.as("u1", "t1")
		refused := e.send(u1, http.MethodPost, "/api/v1/orders", "stock-guard-"+newTenant(), `{"sku":"stock-guard","qty":1}`)
		if refused.status != http.StatusConflict {
			t.Fatalf("the refused create answered %d %s, want 409", refused.status, refused.body)
		}
		emitted := e.probes.Emissions("stock_short")[before:]
		if len(emitted) != 1 {
			t.Fatalf("the probe recorded %d stock_short, want one: %+v", len(emitted), emitted)
		}
		got := emitted[0]
		if len(got.Fields) != 1 || got.Fields[0].Name != "reason" || got.Fields[0].Value != "short" {
			t.Fatalf("stock_short has the fields %+v, want reason=short", got.Fields)
		}
		// The user ID holds both the issuer and the subject of the token (ST-SUP-RP06-LC07).
		principal := "user:" + base64.RawURLEncoding.EncodeToString([]byte(issuer)) + "|" + base64.RawURLEncoding.EncodeToString([]byte("u1"))
		if got.Tenant != "t1" || got.Principal != u1.principal.Subject().String() || got.Principal != principal || got.Operation != "orders.before_create" {
			t.Fatalf("stock_short is bound to tenant %q, principal %q and operation %q, want t1, %s and orders.before_create", got.Tenant, got.Principal, got.Operation, principal)
		}
		// The refusal rolls the command back, so the call ends rolled back.
		if got.Outcome != "rolled_back" {
			t.Fatalf("stock_short has the outcome %q, want rolled_back", got.Outcome)
		}
	})
}
