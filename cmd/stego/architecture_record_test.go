package main

import (
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"slices"
	"strings"
	"testing"
)

// thirdEntityDeclaration adds a third entity, Label, with its collection, to the declaration with Tag.
var thirdEntityDeclaration = strings.Replace(secondEntityDeclaration, "collections:\n", "  - name: Label\n    resource_type: label\n    permissions: {create: public, read: view, list: view}\n    public_reasons: {create: a new label has no resource to decide on before it exists}\n    fields: [{name: text, type: string}]\ncollections:\n  labels: {entity: Label, operations: [create, read]}\n", 1)

// recordedArchitecture gives the hash that the record holds for each of the architecture view and model, by its path
// in the project, and fails the test when the record lists either of them nowhere.
func (s *smallService) recordedArchitecture(t *testing.T) map[string]string {
	t.Helper()
	applied, _ := s.record(t)["last_applied"].(map[string]any)
	listed, _ := applied["project_files"].(map[string]any)
	hashes := map[string]string{}
	for _, name := range architectureFiles {
		hash, _ := listed[name].(string)
		if hash == "" {
			t.Fatalf("the record lists no hash of %s in project_files", name)
		}
		hashes[name] = hash
	}
	return hashes
}

// architectureHashes gives the SHA-256 of each of the architecture view and model as the service folder holds them.
func (s *smallService) architectureHashes(t *testing.T) map[string]string {
	t.Helper()
	hashes := map[string]string{}
	for _, name := range architectureFiles {
		sum := sha256.Sum256([]byte(s.read(t, name)))
		hashes[name] = hex.EncodeToString(sum[:])
	}
	return hashes
}

// TestEveryCodeRunWritesTheArchitecture proves ST-GEN-INV12 through the stego binary: apply and recover, the runs
// that write generated code, write the architecture view and model with it and record their hashes, so a view that
// no longer matches is drift.
func TestEveryCodeRunWritesTheArchitecture(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-INV12-T Every run that writes code, apply and recover, writes the view and the model file, and the record holds their hashes", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		first := s.architectureHashes(t)
		if !maps.Equal(first, s.recordedArchitecture(t)) {
			t.Fatal("the record of the fixture does not hold the hashes of its view and model")
		}

		// The declaration gets an entity: apply plans, writes and records the view and the model with the code.
		s.write(t, "service.yaml", secondEntityDeclaration)
		planned := s.must(t, "plan")
		for _, name := range architectureFiles {
			if !strings.Contains(planned, name) {
				t.Errorf("the plan of the new entity does not name %s:\n%s", name, planned)
			}
		}
		s.must(t, "apply")
		second := s.architectureHashes(t)
		for _, name := range architectureFiles {
			if second[name] == first[name] {
				t.Errorf("apply of the new entity did not change %s", name)
			}
		}
		if !maps.Equal(second, s.recordedArchitecture(t)) {
			t.Fatal("after apply of the new entity, the record does not hold the hashes of the view and the model that apply wrote")
		}
		if !strings.Contains(s.read(t, architectureFiles[1]), "Tag") {
			t.Error("the model that apply wrote does not hold the new entity Tag")
		}

		// Apply again with no change changes nothing.
		// projectListing holds every entry, .git included, with its type and mode bits, so a mode, a folder or a hook
		// that apply touched is seen too.
		before := projectListing(t, s.parent)
		if stdout := s.must(t, "apply"); !strings.Contains(stdout, "No changes.") {
			t.Errorf("apply with no change did not say that nothing changed:\n%s", stdout)
		}
		if changed := changedEntries(before, projectListing(t, s.parent)); len(changed) > 0 {
			t.Fatalf("apply with no change changed the project:\n%s", strings.Join(changed, "\n"))
		}

		// One byte of the view changed is drift that names the view.
		original := s.editByte(t, architectureFiles[0])
		stdout, stderr, err := s.stego(t, "drift")
		if err == nil || !strings.Contains(stdout+stderr, architectureFiles[0]) {
			t.Fatalf("drift with one byte of the view changed: %v, want a failure that names %s\n%s%s", err, architectureFiles[0], stdout, stderr)
		}
		s.write(t, architectureFiles[0], original)

		// The declaration gets a second entity, apply stops after its journal is written, and recovery writes the
		// view and the model of that run with the code.
		s.write(t, "service.yaml", thirdEntityDeclaration)
		s.stopApply(t, "prepared")
		if journal := s.journal(t); !slices.Contains(journal, architectureFiles[0]) || !slices.Contains(journal, architectureFiles[1]) {
			t.Fatalf("the journal of the stopped apply does not name the view and the model: %v", s.journal(t))
		}
		if got := s.architectureHashes(t); !maps.Equal(got, second) {
			t.Fatal("apply wrote the view or the model before its stop after the journal")
		}
		s.must(t, "recover")
		third := s.architectureHashes(t)
		for _, name := range architectureFiles {
			if third[name] == second[name] {
				t.Errorf("recover did not write the %s of the run with the second entity", name)
			}
		}
		if !maps.Equal(third, s.recordedArchitecture(t)) {
			t.Fatal("after recover, the record does not hold the hashes of the view and the model that recover wrote")
		}
		if model := s.read(t, architectureFiles[1]); !strings.Contains(model, "Label") || !strings.Contains(model, "Tag") {
			t.Error("the model that recover wrote does not hold the entities Tag and Label")
		}
		s.matchesRecord(t)
		if stdout, stderr, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift after recover failed: %v\n%s%s", err, stdout, stderr)
		}
	})
}
