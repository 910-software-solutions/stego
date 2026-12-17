package compiler

import (
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

// TestTextCollationBase proves the part of ST-SUP-RC01-OC56 that the check against the base holds: the setting
// text_collation of the head must give the text columns the collation that the release of the base made them with.
func TestTextCollationBase(t *testing.T) {
	t.Run("ST-SUP-RC01-OC56-T02 The check against the base refuses a text collation other than the one the release of the base made the columns with", func(t *testing.T) {
		service := func(collation string) *types.ServiceDeclaration {
			s := &types.ServiceDeclaration{Overrides: map[string]any{"postgres-adapter": map[string]any{"schema_generation": "tables-v1"}}}
			if collation != "" {
				s.Overrides["postgres-adapter"].(map[string]any)["text_collation"] = collation
			}
			return s
		}
		applied := func(adapter string) *AppliedState {
			state := &AppliedState{Components: map[string]ComponentState{}}
			if adapter != "" {
				state.Components["postgres-adapter"] = ComponentState{Version: adapter}
			}
			return state
		}
		for _, c := range []struct {
			name, adapter, base, head, made string
		}{
			{"a release of 7.0.0 and a head with no setting", "7.0.0", "", "", "database"},
			{"a release of 6.40.0 and a head with C", "6.40.0", "", "C", "database"},
			{"a release of a version that does not parse", "next", "", "", "database"},
			{"a release of 7.1.0 with C and a head with database", "7.1.0", "", "database", "C"},
			{"a release of 7.1.0 with database and a head with no setting", "7.1.0", "database", "", "database"},
		} {
			faults := textCollationFaults(applied(c.adapter), service(c.base), service(c.head))
			if len(faults) != 1 || faults[0].Rule != "ST-GEN-INV38" {
				t.Fatalf("%s: %+v, want one ST-GEN-INV38 fault", c.name, faults)
			}
			for _, want := range []string{"made them with the collation " + c.made, "Set text_collation: " + c.made, "ST-SUP-RC01-OC56"} {
				if !strings.Contains(faults[0].Message, want) {
					t.Errorf("%s: the fault %q does not name %q", c.name, faults[0].Message, want)
				}
			}
		}
		for _, c := range []struct {
			name, adapter, base, head string
		}{
			{"a release of 7.0.0 and a head with database", "7.0.0", "", "database"},
			{"a release of 7.1.0 and a head with no setting", "7.1.0", "", ""},
			{"a release of 7.1.0 and a head with C", "7.1.0", "", "C"},
			{"a release of 7.2.0 with database and a head with database", "7.2.0", "database", "database"},
			{"a record with no postgres-adapter", "", "", ""},
		} {
			if faults := textCollationFaults(applied(c.adapter), service(c.base), service(c.head)); len(faults) != 0 {
				t.Errorf("%s: %+v, want no fault", c.name, faults)
			}
		}
	})
}
