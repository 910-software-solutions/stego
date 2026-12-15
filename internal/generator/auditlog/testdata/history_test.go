package auditlog

import (
	"database/sql"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
)

// changeAt writes one audited change of a Customer of the tenant id through the audit writer, with the emitted
// settings and fields of Customer, and with the occurred_at given.
func (f *fixture) changeAt(w *audit.Writer, id, resource string, occurred time.Time, before, after map[string]any) {
	f.t.Helper()
	e := audit.Event{ActorID: "u1", ActorKind: audit.ActorUser, ActorIP: audit.Untrusted("203.0.113.7"), Action: "update",
		ResourceType: "Customer", ResourceID: resource, Outcome: audit.OutcomeOK, Service: "customers", OccurredAt: occurred}
	if err := e.SetStates(Settings, CustomerFields, before, after); err != nil {
		f.t.Fatal(err)
	}
	if err := f.inTx(f.runtime, id, func(tx *sql.Tx) error {
		_, err := w.Record(f.ctx, tx, f.tn(id), []audit.Event{e})
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
}

// history reads the emitted entity history of the Customer resource of the tenant id.
func (f *fixture) history(id, resource string) []audit.Change {
	f.t.Helper()
	var changes []audit.Change
	if err := f.inTx(f.runtime, id, func(tx *sql.Tx) error {
		var err error
		changes, err = CustomerHistory(f.ctx, tx, f.tn(id), resource)
		return err
	}); err != nil {
		f.t.Fatalf("the history of %s in %s: %v", resource, id, err)
	}
	return changes
}

// plan gives the plan of the after state of a change.
func plan(t *testing.T, c audit.Change) string {
	t.Helper()
	var after map[string]any
	if err := json.Unmarshal(c.After, &after); err != nil {
		t.Fatalf("the after %s is not a JSON object: %v", c.After, err)
	}
	value, _ := after["plan"].(string)
	return value
}

func TestHistory(t *testing.T) {
	t.Run("ST-SUP-RC28-OC09-T01 The entity history query returns one resource's rows in occurred_at order", func(t *testing.T) {
		f := newFixture(t)
		w := f.writer()
		base := time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC)
		// The rows are written out of occurred_at order, so an order by insertion or by seq is caught, and the
		// other resource and the other tenant have rows at the same times.
		for _, step := range []struct {
			tenant, resource string
			minutes          int
			plan             string
		}{
			{"t1", "c1", 30, "p3"}, {"t1", "c2", 20, "x2"}, {"t1", "c1", 10, "p1"}, {"t2", "c1", 15, "y1"},
			{"t1", "c1", 20, "p2"}, {"t2", "c1", 25, "y2"}, {"t1", "c2", 5, "x1"},
		} {
			f.changeAt(w, step.tenant, step.resource, base.Add(time.Duration(step.minutes)*time.Minute),
				map[string]any{"name": "Ada", "plan": "free"}, map[string]any{"name": "Ada", "plan": step.plan})
		}
		var plans []string
		for _, c := range f.history("t1", "c1") {
			plans = append(plans, plan(t, c))
		}
		if want := []string{"p1", "p2", "p3"}; !reflect.DeepEqual(plans, want) {
			t.Fatalf("the history of c1 in t1 gives the plans %v, want %v", plans, want)
		}
		if n := len(f.history("t1", "c9")); n != 0 {
			t.Errorf("the history of a resource with no rows has %d changes, want none", n)
		}
	})
	t.Run("ST-SUP-RC28-OC09-T02 The entity history query returns only the redacted before, after and patch", func(t *testing.T) {
		f := newFixture(t)
		w := f.writer()
		f.changeAt(w, "t1", "c1", time.Date(2026, 3, 1, 10, 0, 0, 0, time.UTC),
			map[string]any{"name": "Ada", "plan": "free", "api_token": "s3cr3t"},
			map[string]any{"name": "Grace", "plan": "free", "api_token": "s3cr3t"})
		changes := f.history("t1", "c1")
		if len(changes) != 1 {
			t.Fatalf("the history has %d changes, want 1", len(changes))
		}
		c := changes[0]
		for part, data := range map[string]json.RawMessage{"before": c.Before, "after": c.After, "patch": c.Patch} {
			text := string(data)
			if !strings.Contains(text, audit.RedactionMarker) {
				t.Errorf("the %s %s holds no redaction marker for name", part, text)
			}
			for _, value := range []string{"Ada", "Grace", "s3cr3t", "203.0.113.7"} {
				if strings.Contains(text, value) {
					t.Errorf("the %s %s holds %q", part, text, value)
				}
			}
		}
		// The result holds the three states and no other audit column: a Change has no other field.
		if fields := reflect.TypeOf(audit.Change{}).NumField(); fields != 3 {
			t.Errorf("a change of the history has %d fields, want before, after and patch only", fields)
		}
	})
}
