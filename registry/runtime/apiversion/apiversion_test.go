package apiversion

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
)

func day(text string) time.Time {
	at, err := time.Parse("2006-01-02", text)
	if err != nil {
		panic(err)
	}
	return at
}

func config() Config {
	return Config{Prefix: "/api/shop", Current: 3, Document: true, Earlier: []Earlier{
		{Version: 1, Deprecated: day("2027-01-10"), End: day("2027-07-01")}, {Version: 2, Deprecated: day("2027-05-01"), End: day("2028-01-01")}},
		Kept: []string{"DELETE /api/shop/v1/orders/{id}", "POST /api/shop/v2/orders/{id}/close", "POST /api/shop/v1/orders/{id}/close"}}
}

// router is a main router as main.go makes it: each operation of the current version, and those that only an earlier
// one has at its base path. It answers the pattern, the version, the path as sent and the ID of the path.
func router() *http.ServeMux {
	mux := http.NewServeMux()
	for _, pattern := range append(config().Kept, "GET /api/shop/v3/orders/{id}", "GET /api/shop/v3/orders", "POST /api/shop/v3/orders/{id}/close", "GET /livez") {
		mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "%s|%d|%s|%s", r.Pattern, Of(r.Context()), Path(r), r.PathValue("id"))
		})
	}
	return mux
}

func TestDoor(t *testing.T) {
	t.Parallel()
	door, err := New(config())
	if err != nil {
		t.Fatal(err)
	}
	handler := door.Handler(router())
	send := func(method, target string) *httptest.ResponseRecorder {
		address, err := url.ParseRequestURI(target)
		if err != nil {
			t.Fatal(err)
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, &http.Request{Method: method, URL: address, Host: "shop.test", Header: http.Header{}, Body: http.NoBody, Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1})
		return w
	}
	t.Run("ST-SUP-RP34-LC01-T01 Each version reaches the one route of an operation, and the route of its last version when the current one has none", func(t *testing.T) {
		for _, c := range [][3]string{
			{"GET", "/api/shop/v3/orders/7", "GET /api/shop/v3/orders/{id}|3|/api/shop/v3/orders/7|7"},
			{"GET", "/api/shop/v1/orders/7", "GET /api/shop/v3/orders/{id}|1|/api/shop/v1/orders/7|7"},
			{"HEAD", "/api/shop/v2/orders/7", "GET /api/shop/v3/orders/{id}|2|/api/shop/v2/orders/7|7"},
			{"GET", "/api/shop/v1/orders?fields=a%2Cb", "GET /api/shop/v3/orders|1|/api/shop/v1/orders|"},
			{"DELETE", "/api/shop/v1/orders/7", "DELETE /api/shop/v1/orders/{id}|1|/api/shop/v1/orders/7|7"},
			{"POST", "/api/shop/v1/orders/7/close", "POST /api/shop/v1/orders/{id}/close|1|/api/shop/v1/orders/7/close|7"},
			{"POST", "/api/shop/v2/orders/7/close", "POST /api/shop/v2/orders/{id}/close|2|/api/shop/v2/orders/7/close|7"},
			{"POST", "/api/shop/v3/orders/7/close", "POST /api/shop/v3/orders/{id}/close|3|/api/shop/v3/orders/7/close|7"},
			{"GET", "/livez", "GET /livez|0|/livez|"},
		} {
			if w := send(c[0], c[1]); w.Code != http.StatusOK || w.Body.String() != c[2] {
				t.Errorf("%s %s gave %d %q, want %q", c[0], c[1], w.Code, w.Body, c[2])
			}
		}
		for _, c := range []struct {
			method, target string
			status         int
		}{
			{"DELETE", "/api/shop/v2/orders/7", 405}, {"DELETE", "/api/shop/v3/orders/7", 405}, {"PUT", "/api/shop/v1/orders/7", 405},
			{"GET", "/api/shop/v4/orders/7", 404}, {"GET", "/api/shop/v01/orders/7", 404}, {"GET", "/api/shop/v1", 404}, {"GET", "/api/shop/v1/", 404},
		} {
			if w := send(c.method, c.target); w.Code != c.status {
				t.Errorf("%s %s gave %d, want %d", c.method, c.target, w.Code, c.status)
			}
		}
	})
	t.Run("ST-SUP-RP34-LC01-T02 No spelling of a path reaches another operation than the clean one, or a route of an earlier version with no version", func(t *testing.T) {
		for _, c := range []struct {
			method, target string
			status         int
			want           string
		}{
			// An escaped slash stays inside its segment.
			{"GET", "/api/shop/v1/orders/a%2Fb", 200, "GET /api/shop/v3/orders/{id}|1|/api/shop/v1/orders/a/b|a/b"},
			{"GET", "/api/shop%2Fv1/orders/7", 404, ""},
			{"GET", "/api/shop/v1%2Forders/7", 404, ""},
			{"GET", "/api/shop/v1/orders/%2e%2e", 200, "GET /api/shop/v3/orders/{id}|1|/api/shop/v1/orders/..|.."},
			// The router reads an escaped letter as the letter, so the door does too.
			{"DELETE", "/api/shop/%761/orders/7", 200, "DELETE /api/shop/v1/orders/{id}|1|/api/shop/v1/orders/7|7"},
			{"GET", "/%61pi/shop/%76%31/orders/7", 200, "GET /api/shop/v3/orders/{id}|1|/api/shop/v1/orders/7|7"},
			{"DELETE", "/api/shop/%763/orders/7", 405, ""},
			// The case is a part of the name.
			{"DELETE", "/api/shop/V1/orders/7", 404, ""},
			{"DELETE", "/API/shop/v1/orders/7", 404, ""},
			// A path that is not clean is sent back to its own version.
			{"DELETE", "/api/shop/v1//orders/7", 307, "/api/shop/v1/orders/7"},
			{"DELETE", "/api//shop/v1/orders/7", 307, "/api/shop/v1/orders/7"},
			{"DELETE", "/api/shop/v3/../v1/orders/7", 307, "/api/shop/v1/orders/7"},
			{"DELETE", "/api/shop/v1/../v3/orders/7", 307, "/api/shop/v3/orders/7"},
			{"GET", "/api/shop/v1/./orders/7", 307, "/api/shop/v1/orders/7"},
		} {
			w := send(c.method, c.target)
			got := w.Body.String()
			if c.status == 307 {
				got = w.Header().Get("Location")
			}
			if w.Code != c.status || c.want != "" && got != c.want {
				t.Errorf("%s %s gave %d %q, want %d %q", c.method, c.target, w.Code, got, c.status, c.want)
			}
		}
	})
	t.Run("ST-SUP-RP34-LC02-T01 Each answer of an earlier version, a refusal too, says that it is deprecated and when it ends", func(t *testing.T) {
		for _, target := range []string{"/api/shop/v1/orders/7", "/api/shop/v1/nothing", "/api/shop/v1//orders/7"} {
			h := send("GET", target).Header()
			// 2027-01-10 is 1799539200, and the last day 2027-06-30 ends at the start of 2027-07-01.
			if h.Get("Deprecation") != "@1799539200" || h.Get("Sunset") != "Thu, 01 Jul 2027 00:00:00 GMT" || h.Get("Link") != `</api/shop/v1/openapi>; rel="deprecation"; type="application/json"` {
				t.Errorf("GET %s has the headers %v", target, h)
			}
		}
		if h := send("GET", "/api/shop/v3/orders/7").Header(); h.Get("Deprecation") != "" || h.Get("Sunset") != "" || h.Get("Link") != "" {
			t.Errorf("the current version has the headers %v", h)
		}
	})
}

func TestInItsVersion(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-RP34-LC01-T04 A handler behind the door reads the path as the client sent it, and gives the request its path in its version", func(t *testing.T) {
		door, err := New(config())
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest("GET", "/api/shop/v1/orders/a%2Fb?x=1", strings.NewReader("body"))
		door.Handler(http.HandlerFunc(func(_ http.ResponseWriter, inner *http.Request) {
			if inner.URL.EscapedPath() != "/api/shop/v3/orders/a%2Fb" || inner.URL.RawQuery != "x=1" {
				t.Errorf("behind the door the address is %s", inner.URL)
			}
			sent := InItsVersion(inner)
			if body, _ := io.ReadAll(sent.Body); sent.URL.String() != "/api/shop/v1/orders/a%2Fb?x=1" || string(body) != "body" {
				t.Errorf("InItsVersion gives %s and %q", sent.URL, body)
			}
			if Shows(inner.Context(), 0) || !Shows(inner.Context(), 1) || !Shows(inner.Context(), 2) {
				t.Error("version 1 has the things whose last version is 1 or 2")
			}
		})).ServeHTTP(httptest.NewRecorder(), r)
		if r.URL.Path != "/api/shop/v1/orders/a/b" {
			t.Errorf("the door changed the request of its caller: %s", r.URL)
		}
		if Shows(context.Background(), 1) || Of(context.Background()) != 0 || Path(r) != r.URL.Path || InItsVersion(r) != r {
			t.Error("a request with no door is one of the current version")
		}
		if With(context.Background(), 1); !Shows(With(context.Background(), 1), 1) || Shows(With(context.Background(), 2), 1) {
			t.Error("With gives another version")
		}
	})
}

func TestMeter(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-RP34-LC02-T03 The counter gives the version of each request and nothing about the caller", func(t *testing.T) {
		door, err := New(config())
		if err != nil {
			t.Fatal(err)
		}
		reader := sdkmetric.NewManualReader()
		if err := door.Meter(sdkmetric.NewMeterProvider(sdkmetric.WithReader(reader))); err != nil {
			t.Fatal(err)
		}
		for _, target := range []string{"/api/shop/v1/orders", "/api/shop/v1/orders", "/api/shop/v3/orders", "/livez"} {
			door.Handler(router()).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", target, nil))
		}
		var data metricdata.ResourceMetrics
		if err := reader.Collect(context.Background(), &data); err != nil {
			t.Fatal(err)
		}
		counts := map[int64]int64{}
		for _, point := range data.ScopeMetrics[0].Metrics[0].Data.(metricdata.Sum[int64]).DataPoints {
			version, _ := point.Attributes.Value("stego.api.version")
			counts[version.AsInt64()] = point.Value
			if point.Attributes.Len() != 1 {
				t.Errorf("the counter has the attributes %v, want the version alone", point.Attributes.ToSlice())
			}
		}
		if len(counts) != 2 || counts[1] != 2 || counts[3] != 1 {
			t.Errorf("the counter holds %v, want 2 requests of version 1 and 1 of version 3", counts)
		}
	})
}

func TestNewRefuses(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-RP34-LC01-T05 A config that no declaration gives is refused", func(t *testing.T) {
		for name, edit := range map[string]func(*Config){
			"no current version":          func(c *Config) { c.Current = 0 },
			"a prefix with no slash":      func(c *Config) { c.Prefix = "api" },
			"an earlier version above":    func(c *Config) { c.Earlier[0].Version = 3 },
			"a version twice":             func(c *Config) { c.Earlier[1].Version = 1 },
			"an end before the beginning": func(c *Config) { c.Earlier[0].End = day("2027-01-10") },
			"two routes that conflict":    func(c *Config) { c.Kept = append(c.Kept, c.Kept[0]) },
		} {
			c := config()
			edit(&c)
			if _, err := New(c); err == nil {
				t.Errorf("%s is not refused", name)
			}
		}
	})
}
