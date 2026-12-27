package compiler

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/types"
)

func TestDeclaredInvariantRefused(t *testing.T) {
	t.Run("ST-STD-TXN-R17-T01 Generation refuses a declared invariant that no generator emits, naming it and its entity", func(t *testing.T) {
		// The components of the test project are stubs and hold no postgres-adapter, so no selected generator emits
		// the invariant.
		input := snapshotTestInput(t)
		path := filepath.Join(input.ProjectDir, "service.yaml")
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		writeFile(t, path, string(data)+"\ninvariants:\n  - {name: unique_label, kind: unique, on: Widget, by: [label]}\n")
		for name := range input.Generators {
			input.Generators[name] = rejectedInputGenerator{t}
		}
		// Checking accepts the invariant (ST-DECL-EN17); generation refuses it before any generator runs.
		if validation, err := Validate(input); err != nil || validation.HasErrors() {
			t.Fatalf("checking refused the invariant: %v %v", FormatValidation(validation), err)
		}
		plan, err := Reconcile(input)
		if plan != nil || err == nil || !strings.Contains(err.Error(), "unique_label (unique on Widget)") ||
			!strings.Contains(err.Error(), "ST-STD-TXN-R17") {
			t.Fatalf("Reconcile gave %v, %v; want the refusal that names the invariant unique_label on Widget", plan, err)
		}
		for _, name := range []string{"out", "go.mod", ".stego"} {
			if _, err := os.Stat(filepath.Join(input.ProjectDir, name)); !os.IsNotExist(err) {
				t.Fatal("the refused generation changed project files", name, err)
			}
		}
	})
	t.Run("ST-STD-TXN-R17-T02 Generation takes unique and sum_limit with postgres-adapter, and refuses no_overlap and an invariant with no postgres-adapter", func(t *testing.T) {
		unique := types.DeclaredInvariant{Name: "one_active", Kind: "unique", On: "Booking", By: []string{"room_id"}}
		limit := types.DeclaredInvariant{Name: "within_budget", Kind: "sum_limit", On: "Allocation.amount", Parent: "Budget.limit"}
		overlap := types.DeclaredInvariant{Name: "no_double_booking", Kind: "no_overlap", On: "Booking", By: []string{"room_id"}, Range: "starts_at, ends_at"}
		withAdapter := []string{"rest-api", "postgres-adapter"}
		if err := unemittedInvariants([]types.DeclaredInvariant{unique, limit}, withAdapter); err != nil {
			t.Errorf("postgres-adapter emits unique and sum_limit, and generation refused them: %v", err)
		}
		err := unemittedInvariants([]types.DeclaredInvariant{unique, overlap, limit}, withAdapter)
		if err == nil || !strings.Contains(err.Error(), "no_double_booking (no_overlap on Booking)") || strings.Contains(err.Error(), "one_active") ||
			strings.Contains(err.Error(), "within_budget") || !strings.Contains(err.Error(), "ST-STD-TXN-R17") {
			t.Errorf("no_overlap with postgres-adapter gave %v; want the refusal of no_double_booking only", err)
		}
		err = unemittedInvariants([]types.DeclaredInvariant{unique, limit}, []string{"rest-api", "stub-store"})
		if err == nil || !strings.Contains(err.Error(), "one_active (unique on Booking)") || !strings.Contains(err.Error(), "within_budget (sum_limit on Allocation.amount)") {
			t.Errorf("a service with no postgres-adapter gave %v; want the refusal of both invariants", err)
		}
	})
	t.Run("ST-STD-TXN-R17-T04 A run that writes is prepared as a run that writes, and Reconcile refuses to write from a check", func(t *testing.T) {
		// Reconcile generates from what validateSource prepares. A check leaves out the declared invariants, so a
		// plan that is written from one would lose them with no message.
		for _, check := range []bool{false, true} {
			input := snapshotTestInput(t)
			input.CheckOnly = check
			source, err := loadCompilationSource(input)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := validateSource(input, source); err != nil || result.HasErrors() {
				t.Fatalf("checking refused the service: %v %v", FormatValidation(result), err)
			}
			if source.Resolved.CheckOnly != check {
				t.Errorf("a run with CheckOnly %t is prepared with CheckOnly %t", check, source.Resolved.CheckOnly)
			}
		}
		input := snapshotTestInput(t)
		source, err := loadCompilationSource(input)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := validateSource(input, source); err != nil {
			t.Fatal(err)
		}
		source.Service.Invariants = []types.DeclaredInvariant{{Name: "one_active", Kind: "unique", On: "Widget", By: []string{"label"}}}
		for _, check := range []bool{false, true} {
			input.CheckOnly = check
			resolved, err := prepareComponents(input, source, source.Resolved.Names, source.Active)
			if err != nil {
				t.Fatal(err)
			}
			if len(resolved.Contexts) == 0 {
				t.Fatal("no generator got a context")
			}
			for name, ctx := range resolved.Contexts {
				if got := len(ctx.Invariants); got != map[bool]int{false: 1, true: 0}[check] {
					t.Errorf("with CheckOnly %t the generator of %s gets %d invariants", check, name, got)
				}
			}
		}
	})
}
