package main

import (
	"maps"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/compiler"
)

// These tests start from ST-GEN-TD03 and drive stego apply and stego drift through the binary, as a reviewer relies
// on the architecture view and model that apply wrote with the code (ST-GEN-UC09).

// architectureFiles are the view and the model that apply writes beside each other, which the record lists.
var architectureFiles = []string{compiler.ArchitectureViewFile, compiler.ArchitectureFile}

// editByte changes the last byte before the final line end of a file of the service.
func (s *smallService) editByte(t *testing.T, name string) string {
	t.Helper()
	original := s.read(t, name)
	text := strings.TrimRight(original, "\n")
	if text == "" {
		t.Fatalf("%s is empty", name)
	}
	last := text[len(text)-1]
	replacement := byte('x')
	if last == 'x' {
		replacement = 'y'
	}
	s.write(t, name, text[:len(text)-1]+string(replacement)+original[len(text):])
	return original
}

func TestArchitectureReview(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC09-R02-T01 Drift fails and names the architecture view or model when either is edited", func(t *testing.T) {
		s := newSmallService(t)
		if _, _, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift of the applied service failed: %v", err)
		}
		for i, edited := range architectureFiles {
			other := architectureFiles[1-i]
			original := s.editByte(t, edited)
			before := tree(t, s.parent)
			stdout, stderr, err := s.stego(t, "drift")
			output := stdout + stderr
			if err == nil {
				t.Fatalf("drift passed with one byte of %s changed:\n%s", edited, output)
			}
			if !strings.Contains(output, edited) || strings.Contains(output, other) {
				t.Fatalf("drift with %s edited does not name it alone:\n%s", edited, output)
			}
			if !maps.Equal(before, tree(t, s.parent)) {
				t.Fatal("drift changed a file")
			}
			s.write(t, edited, original)
		}
		if stdout, stderr, err := s.stego(t, "drift"); err != nil {
			t.Fatalf("drift after the files were restored failed: %v\n%s%s", err, stdout, stderr)
		}
	})

	t.Run("ST-GEN-UC09-R03-T01 A change that leaves every element as it was gives a byte-identical model file", func(t *testing.T) {
		s := newSmallService(t)
		model := s.read(t, compiler.ArchitectureFile)
		declaration := s.read(t, "service.yaml")
		audit, authorization := "audit: {level: change}\n", "authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}\n"
		if !strings.Contains(declaration, authorization+audit) {
			t.Fatalf("the declaration of the fixture does not state authorization before audit:\n%s", declaration)
		}
		changed := "# The notes service of the review test.\n" + strings.Replace(declaration, authorization+audit, audit+authorization, 1)
		s.write(t, "service.yaml", changed)
		s.must(t, "apply")
		if s.read(t, "service.yaml") != changed {
			t.Fatal("apply changed the declaration")
		}
		if got := s.read(t, compiler.ArchitectureFile); got != model {
			t.Fatalf("apply of a declaration with a comment and two keys moved changed the model file:\n%s", got)
		}
		if diff := git(t, s.service, "diff", "--", compiler.ArchitectureFile); diff != "" {
			t.Fatalf("git diff of the model file is not empty:\n%s", diff)
		}
	})

	t.Run("ST-GEN-UC09-R04-T01 Drift fails and names the record when the record cannot be read, and does not report the view as current", func(t *testing.T) {
		s := newSmallService(t)
		paths := append(s.generatedFiles(t), architectureFiles...)
		record := s.read(t, ".stego/state.yaml")
		s.write(t, ".stego/state.yaml", record[:len(record)/2])
		stdout, stderr, err := s.stego(t, "drift")
		output := stdout + stderr
		if err == nil {
			t.Fatalf("drift of a record cut in half passed:\n%s", output)
		}
		if !strings.Contains(output, ".stego/state.yaml") {
			t.Fatalf("drift of a record cut in half does not name the record:\n%s", output)
		}
		if reportsCurrent(output, paths) {
			t.Fatalf("drift of a record that cannot be read reports the view, the model or a generated file as current:\n%s", output)
		}
	})

	t.Run("ST-GEN-UC09-R04-T02 Drift fails and names the record when the record is broken, and does not report the view as current", func(t *testing.T) {
		s := newSmallService(t)
		paths := append(s.generatedFiles(t), architectureFiles...)
		s.breakRecord(t)
		stdout, stderr, err := s.stego(t, "drift")
		output := stdout + stderr
		if err == nil {
			t.Fatalf("drift of a broken record passed:\n%s", output)
		}
		if !strings.Contains(output, "broken") || !strings.Contains(output, "record") {
			t.Fatalf("drift does not name the record as broken:\n%s", output)
		}
		if reportsCurrent(output, paths) {
			t.Fatalf("drift of a broken record reports the view, the model or a generated file as current:\n%s", output)
		}
	})
}
