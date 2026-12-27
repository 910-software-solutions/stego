package compiler

import (
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestOldCopyWarnings(t *testing.T) {
	field := func(name, sensitivity string) types.Field {
		return types.Field{Name: name, Type: types.FieldTypeString, Sensitivity: sensitivity}
	}
	service := func(fields ...types.Field) *types.ServiceDeclaration {
		return &types.ServiceDeclaration{Entities: []types.Entity{{Name: "Customer", Fields: fields, Events: &types.EntityEvents{Fields: []string{"name"}}}}}
	}
	t.Run("ST-GEN-UC14-R06-T02 Only a field that was public gets the warning, with the change events only when they carry it and the retention of both declarations", func(t *testing.T) {
		base := service(field("name", ""), field("phone", "public"), field("email", "pii"), field("pin", "secret"), field("plan", ""))
		head := service(field("name", "pii"), field("phone", "secret"), field("email", "secret"), field("pin", "pii"), field("plan", "public"), field("fresh", "pii"))
		head.Entities = append(head.Entities, types.Entity{Name: "Later", Fields: []types.Field{field("name", "pii")}})
		base.Overrides = map[string]any{"audit-log": map[string]any{"retention_months": 24}}
		head.Audit = &types.Audit{Retention: "6 months"}
		head.Idempotency = &types.Idempotency{Retention: "48h"}
		warnings := oldCopyWarnings(base, head)
		var names []string
		for _, w := range warnings {
			names = append(names, w.Entity+"."+w.Field)
		}
		if !slices.Equal(names, []string{"Customer.name", "Customer.phone"}) {
			t.Fatalf("the warnings are of %v, want the two fields that were public", names)
		}
		for i, events := range []bool{true, false} {
			got := map[string]string{}
			for _, s := range warnings[i].Stores {
				got[s.Store] = s.Retention
				if s.Retention == "" || !strings.Contains(warnings[i].Message, s.Store+": "+s.Retention) {
					t.Errorf("the message of %s does not name %s with its retention", names[i], s.Store)
				}
			}
			if _, ok := got["the change events that carry the field"]; ok != events || len(got) != 6+map[bool]int{true: 1}[events] {
				t.Errorf("the stores of %s are %v", names[i], got)
			}
			if got["the audit rows (audit_event)"] != "6 months (the base: 24 months)" || got["the stored answers (idempotency_keys)"] != "48h (the base: 24h)" {
				t.Errorf("the retentions of %s are %v", names[i], got)
			}
		}
		if w := oldCopyWarnings(base, base); len(w) != 0 {
			t.Errorf("an unchanged declaration gets %v", w)
		}
	})
}
