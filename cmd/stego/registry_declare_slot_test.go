package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The tests of stego registry declare-slot (ST-SUP-CLI16, ST-SUP-UC08) on the common registry of ST-SUP-TD01 and
// ST-SUP-TD05.

// afterCreateContract is a valid contract of the slot after_create.
const afterCreateContract = "syntax = \"proto3\";\n\npackage stego.components.api_a.slots;\n\nmessage AfterCreateRequest {\n  string entity = 1;\n}\n\n" +
	"message AfterCreateResponse {}\n\nservice AfterCreate {\n  rpc Handle(AfterCreateRequest) returns (AfterCreateResponse);\n}\n"

// apiAWithAfterCreate is the folder of api-a of ST-SUP-TD01 whose component.yaml states the slot after_create beside
// before_create, with the given template data.
func apiAWithAfterCreate(template string) map[string]string {
	declaration := commonRegistryFiles()["components/api-a/component.yaml"]
	entry := "  - name: after_create\n    phase: after_store\n    operations: [create]\n    proto: stego.components.api_a.slots.AfterCreate\n"
	at := strings.Index(declaration, "\narchitecture:")
	return map[string]string{
		"components/api-a/component.yaml":      declaration[:at+1] + entry + declaration[at+1:],
		"components/api-a/templates/a.go.tmpl": template,
	}
}

// declareSlot runs stego registry declare-slot in the checkout.
func (f *authoringFixture) declareSlot(t *testing.T, args ...string) composeRun {
	t.Helper()
	return f.runAuthoring(t, f.root, nil, append([]string{"registry", "declare-slot"}, args...)...)
}

func TestRegistryDeclareSlot(t *testing.T) {
	t.Parallel()
	t.Run("ST-SUP-UC08-R03-T01 A slot that no generator of its component invokes is refused, naming the slot and the component", func(t *testing.T) {
		f := newAuthoringFixture(t)
		contract := filepath.Join(t.TempDir(), "after_create.proto")
		if err := os.WriteFile(contract, []byte(afterCreateContract), 0o644); err != nil {
			t.Fatal(err)
		}
		// The generator of api-a names after_create only in a comment: that is not a call of the slot.
		f.putFiles(t, apiAWithAfterCreate(newATemplate+"// after_create is a slot of api-a; slot \"after_create\" is text here.\n"))
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.declareSlot(t, "api-a", "after_create", "--contract", contract)
		}, "after_create", "api-a", "never invokes")
		if _, err := os.Stat(filepath.Join(f.root, "components/api-a/slots/after_create.proto")); !os.IsNotExist(err) {
			t.Fatalf("the refused slot left its contract in the checkout: %v", err)
		}
		// A contract file that is missing, and one that holds no service, are refused, naming the slot.
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.declareSlot(t, "api-a", "after_create", "--contract", filepath.Join(t.TempDir(), "absent.proto"))
		}, "after_create", "absent.proto", "missing")
		messages := filepath.Join(t.TempDir(), "messages.proto")
		if err := os.WriteFile(messages, []byte(strings.Split(afterCreateContract, "service ")[0]), 0o644); err != nil {
			t.Fatal(err)
		}
		f.refusedUnchanged(t, true, nil, func() composeRun {
			return f.declareSlot(t, "api-a", "after_create", "--contract", messages)
		}, "after_create", "holds no service")
		// The generator of api-a invokes after_create: the slot is declared, with its contract at slots/after_create.proto.
		f.putFiles(t, apiAWithAfterCreate(newATemplate+"// Calls {{slot \"after_create\"}}.\n"))
		out := f.declareSlot(t, "api-a", "after_create", "--contract", contract).accepted(t)
		if !strings.Contains(out, "Declared the slot after_create of the component api-a") {
			t.Fatalf("the output does not print the declared slot:\n%s", out)
		}
		written, err := os.ReadFile(filepath.Join(f.root, "components/api-a/slots/after_create.proto"))
		if err != nil || string(written) != afterCreateContract {
			t.Fatalf("the contract in the checkout is not the declared contract: %v\n%s", err, written)
		}
	})
}
