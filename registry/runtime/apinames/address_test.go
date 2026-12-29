package apinames

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDoor(t *testing.T) {
	t.Run("ST-SUP-RC20-OC77-T01 The present and the deprecated address of an entity serve the same rows, each with its own kind and links", func(t *testing.T) {
		routes := []Route{
			{Old: "GET /v1/orders/{id}", New: "/v1/purchases/{id}", Address: "/v1/orders"},
			{Old: "POST /v1/orders", New: "/v1/purchases", Address: "/v1/orders"},
			{Old: "GET /v1/orders/{order_id}/lines/{id}", New: "/v1/purchases/{order_id}/lines/{id}", Address: "/v1/orders/{order_id}/lines"},
		}
		inside := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Got", r.URL.EscapedPath()+" "+Address(r.Context())+" "+Path(r))
		})
		door := Door(routes, []string{"GET /v1/orders/stats", "POST /v1/orders/{orderId}/close"})(inside)
		for _, c := range []struct{ method, path, got, link string }{
			{"GET", "/v1/orders/7", "/v1/purchases/7 /v1/orders /v1/orders/7", `</v1/purchases/7>; rel="successor-version"`},
			{"HEAD", "/v1/orders/7", "/v1/purchases/7 /v1/orders /v1/orders/7", `</v1/purchases/7>; rel="successor-version"`},
			{"POST", "/v1/orders?x=1", "/v1/purchases /v1/orders /v1/orders", `</v1/purchases>; rel="successor-version"`},
			{"GET", "/v1/orders/7/lines/8", "/v1/purchases/7/lines/8 /v1/orders/{order_id}/lines /v1/orders/7/lines/8", `</v1/purchases/7/lines/8>; rel="successor-version"`},
			{"GET", "/v1/orders/a%2Fb", "/v1/purchases/a%2Fb /v1/orders /v1/orders/a/b", `</v1/purchases/a%2Fb>; rel="successor-version"`},
			{"GET", "/v1/orders/stats", "/v1/orders/stats  /v1/orders/stats", ""},
			{"POST", "/v1/orders/7/close", "/v1/orders/7/close  /v1/orders/7/close", ""},
			{"DELETE", "/v1/orders/7", "/v1/orders/7  /v1/orders/7", ""},
			{"GET", "/v1/purchases/7", "/v1/purchases/7  /v1/purchases/7", ""},
			{"GET", "/v1//orders/7", "/v1//orders/7  /v1//orders/7", ""},
		} {
			w := httptest.NewRecorder()
			door.ServeHTTP(w, httptest.NewRequest(c.method, c.path, nil))
			if got := w.Header().Get("Got"); got != c.got || w.Header().Get("Link") != c.link {
				t.Errorf("%s %s: got %q and the link %q", c.method, c.path, got, w.Header().Get("Link"))
			}
		}
	})
}
