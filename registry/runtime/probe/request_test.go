package probe

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// byKey gives the attributes of a point or a log record by their keys.
func byKey(attrs []string) map[string]string {
	out := map[string]string{}
	for _, attr := range attrs {
		key, value, _ := strings.Cut(attr, "=")
		out[key] = value
	}
	return out
}

func TestOverLimit(t *testing.T) {
	t.Run("ST-SUP-RP12-LC24-T01 The counter names no tenant and no caller, and the event names both by their opaque IDs", func(t *testing.T) {
		c := startCollector(t)
		stdout := &lines{}
		r := newProbe(t, newTelemetry(t), "", stdout)
		over := OverLimit{Route: "GET /api/v1/orders", Limit: LimitCaller, Outcome: RequestRefused, Tenant: "tenant-7", Principal: "user:u-7"}
		r.OverLimit(context.Background(), over)
		r.OverLimit(context.Background(), over)
		over.Outcome = RequestUntracked
		r.OverLimit(context.Background(), over)
		for _, wrong := range []OverLimit{{Route: "", Limit: LimitCaller, Outcome: RequestRefused}, {Route: "x", Limit: "address", Outcome: RequestRefused}, {Route: "x", Limit: LimitTenant, Outcome: "lost"}} {
			r.OverLimit(context.Background(), wrong)
		}
		if err := r.Close(context.Background()); err != nil {
			t.Fatal(err)
		}
		metric := c.lastMetrics()["request.limited"]
		counted := map[string]int64{}
		for _, point := range metric.GetSum().GetDataPoints() {
			got := byKey(attributes(point.Attributes))
			if len(got) != 3 || got["route"] != "GET /api/v1/orders" || got["limit"] != "caller" {
				t.Errorf("a point of request.limited has the attributes %v, want the route, the limit and the outcome only", got)
			}
			counted[got["outcome"]] += point.GetAsInt()
		}
		if counted["refused"] != 2 || counted["untracked"] != 1 || len(counted) != 2 {
			t.Errorf("request.limited counts %v, want two refused and one untracked", counted)
		}
		records := c.logRecords()
		if len(records) != 1 || records[0].EventName != "request.over_limit" || records[0].SeverityText != "WARN" {
			t.Fatalf("the collector holds %v, want one request.over_limit", records)
		}
		if got := byKey(attributes(records[0].Attributes)); got["tenant"] != "tenant-7" || got["principal"] != "user:u-7" || got["route"] != "GET /api/v1/orders" ||
			got["limit"] != "caller" || got["outcome"] != "refused" {
			t.Errorf("the event has the attributes %v", got)
		}
		var line struct {
			Event      string         `json:"event.name"`
			Attributes map[string]any `json:"attributes"`
		}
		all := stdout.all()
		if len(all) != 1 {
			t.Fatalf("the console holds %q, want the line of the event only", all)
		}
		if err := json.Unmarshal([]byte(all[0]), &line); err != nil {
			t.Fatal(err)
		}
		if line.Event != "request.over_limit" || line.Attributes["stego.tenant"] != "tenant-7" || line.Attributes["stego.principal"] != "user:u-7" ||
			line.Attributes["stego.held_back"] != 0.0 {
			t.Errorf("the console line is %q", all[0])
		}
		for _, name := range []string{"request.limited", "request.over_limit"} {
			if _, err := Declare(Spec{Name: name, Kind: Event, Severity: Info, EmittedBy: []string{command}}); err == nil || !strings.Contains(err.Error(), "reserved") {
				t.Errorf("the declaration of %s gave %v, want a refusal", name, err)
			}
		}
	})

	t.Run("ST-SUP-RP12-LC24-T02 The event comes at most once a minute for a caller, a route and a limit, and 20 times a minute for a process", func(t *testing.T) {
		now := time.Unix(1_800_000_000, 0)
		r := NewRecorder(nil)
		r.core.overLimits.now = func() time.Time { return now }
		send := func(route, limit, principal, tenant string) {
			r.OverLimit(context.Background(), OverLimit{Route: route, Limit: limit, Outcome: RequestReported, Principal: principal, Tenant: tenant})
		}
		events := func() []Emission { return r.Emissions("request.over_limit") }
		held := func() string { e := events(); return e[len(e)-1].Fields[3].Value }
		for i := range 100 {
			// The tenant changes nothing: a caller with many tenants has one event.
			send("GET /a", LimitCaller, "user:u-1", fmt.Sprint("t", i))
		}
		send("GET /a", LimitTenant, "user:u-1", "t1")
		send("GET /b", LimitCaller, "user:u-1", "t1")
		if n := len(events()); n != 3 {
			t.Fatalf("100 requests of one caller, one of another limit and one of another route gave %d events, want 3", n)
		}
		now = now.Add(59 * time.Second)
		send("GET /a", LimitCaller, "user:u-1", "t1")
		if n := len(events()); n != 3 {
			t.Fatalf("an event came again after 59 s, %d in all", n)
		}
		now = now.Add(time.Second)
		send("GET /a", LimitCaller, "user:u-1", "t1")
		if n := len(events()); n != 4 || events()[1].Fields[3].Value != "99" || held() != "1" {
			t.Fatalf("after one minute there are %d events, and they count %s and %s held back, want 99 and 1", n, events()[1].Fields[3].Value, held())
		}
		now = now.Add(time.Hour)
		before := len(events())
		for i := range 5000 {
			send("GET /a", LimitCaller, fmt.Sprint("user:x-", i), "t1")
		}
		if n := len(events()) - before; n != 20 || len(r.core.overLimits.sent) != 20 {
			t.Errorf("5,000 callers in one moment gave %d events and %d entries, want 20", n, len(r.core.overLimits.sent))
		}
		// One caller on many routes gets 3 events, so the next caller is named too.
		now = now.Add(time.Hour)
		before = len(events())
		for i := range 40 {
			send(fmt.Sprint("GET /r", i), LimitCaller, "user:u-1", "t1")
		}
		send("GET /a", LimitCaller, "user:u-2", "t1")
		if n := len(events()) - before; n != 4 || held() != "37" {
			t.Errorf("a caller on 40 routes and another caller gave %d events, and the last counts %s held back, want 4 and 37", n, held())
		}
		if n := len(r.Emissions("request.limited")); n != 5145 {
			t.Errorf("the counter holds %d requests, want each of the 5145", n)
		}
	})
}
