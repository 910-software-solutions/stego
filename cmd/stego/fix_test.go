package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/fleet"
)

// These tests drive validate, fix, plan, apply and fleet vex through the stego binary on the small service of
// ST-GEN-TD03. The registry copy of ST-GEN-TD03 gets a commit R3 whose policy file accepts declaration versions 2
// and 3, with a rewrite from 2 to 3 that renames one key, public_because, to public_reasons, and names two keys it
// cannot rewrite, legacy_index of an entity and paged of a collection. Each lifecycle date is relative to the day T
// the test runs.

// declarationPolicy is the part of the registry policy file that R3 adds.
const declarationPolicy = `
declaration_versions:
  accepted: ["2", "3"]
  rewrites:
    - from: "2"
      to: "3"
      renames:
        - {path: entities.*.public_because, to: public_reasons}
      unfixable:
        - {path: entities.*.legacy_index, reason: version 3 has no legacy_index; declare the index under indexes}
        - {path: collections.*.paged, reason: version 3 pages every list; remove paged}
`

// versionedRegistry commits R3 on the registry's main branch, which is also the head that STEGO reads the lifecycle
// records from, and pins the service to it.
func versionedRegistry(t *testing.T, s *smallService) {
	t.Helper()
	git(t, s.registry, "checkout", "-q", "main")
	policy := filepath.Join(s.registry, "policy.yaml")
	data, err := os.ReadFile(policy)
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, s.registry, "policy.yaml", string(data)+declarationPolicy, 0o644)
	git(t, s.registry, "commit", "-q", "-am", "R3")
	s.pin(t, git(t, s.registry, "rev-parse", "HEAD"))
}

// atVersion states the declaration version in the declaration, after kind.
func atVersion(declaration, version string) string {
	return strings.Replace(declaration, "kind: service\n", "kind: service\ndeclaration_version: \""+version+"\"\n", 1)
}

// oldKeys writes each public_reasons of the declaration as public_because, the key of version 2 that the rewrite
// renames.
func oldKeys(declaration string, count int) string {
	return strings.Replace(declaration, "    public_reasons:", "    public_because:", count)
}

// supersedeDeclaration writes an advisory at the registry's head that supersedes declaration version 2 by version
// 3, failing after T plus the days given.
func supersedeDeclaration(t *testing.T, s *smallService, days int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(s.registry, "lifecycle"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(s.registry, "lifecycle"), "STEGO-2026-0901.json", fmt.Sprintf(`{
  "schema_version": "1.6.0",
  "id": "STEGO-2026-0901",
  "modified": "2026-11-01T09:00:00Z",
  "published": "2026-11-01T09:00:00Z",
  "summary": "declaration version 3 renames public_because",
  "affected": [{"package": {"ecosystem": "STEGO-declaration", "name": "stego-declaration"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2"}, {"fixed": "3"}]}]}],
  "database_specific": {"stego": {"kind": "supersession", "fails_after": "%s",
    "needs_declaration_change": true, "needs_fill_change": false}}
}
`, lifecycleDay(days)), 0o644)
	commitHead(t, s, "supersede declaration version 2")
}

// changedFiles gives each file whose hash differs between two trees, or that only one of them holds, sorted.
func changedFiles(before, after map[string]string) []string {
	var changed []string
	for name, sum := range before {
		if after[name] != sum {
			changed = append(changed, name)
		}
	}
	for name := range after {
		if _, held := before[name]; !held {
			changed = append(changed, name)
		}
	}
	sort.Strings(changed)
	return changed
}

func TestMoveAServiceToANewDeclarationVersion(t *testing.T) {
	t.Parallel()
	t.Run("ST-GEN-UC10-R01-T01 Validate refuses a declaration version the registry does not accept, and names the versions it accepts", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		s.write(t, "service.yaml", atVersion(smallServiceDeclaration, "1"))
		stdout, stderr, err := s.stego(t, "validate")
		if err == nil {
			t.Fatalf("stego validate accepts declaration version 1, which the registry does not accept\n%s", stdout)
		}
		for _, want := range []string{"declaration version 1", "it accepts 2, 3"} {
			if !strings.Contains(stdout+stderr, want) {
				t.Errorf("stego validate does not name %q:\n%s%s", want, stdout, stderr)
			}
		}
		s.write(t, "service.yaml", atVersion(smallServiceDeclaration, "3"))
		s.must(t, "validate")
		// A declaration that states no version is at version 1, which this registry does not accept either.
		s.write(t, "service.yaml", smallServiceDeclaration)
		if stdout, _, err := s.stego(t, "validate"); err == nil {
			t.Fatalf("stego validate accepts a declaration that states no version, at version 1\n%s", stdout)
		}
	})

	t.Run("ST-GEN-UC10-R02-T01 The fixer rewrites each mechanical construct to the next accepted version", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		s.write(t, "service.yaml", oldKeys(atVersion(secondEntityDeclaration, "2"), 2))
		out := s.must(t, "fix")
		fixed := s.read(t, "service.yaml")
		if !strings.Contains(fixed, "declaration_version: \"3\"\n") || strings.Contains(fixed, "public_because") || strings.Count(fixed, "    public_reasons:") != 2 {
			t.Fatalf("stego fix did not state version 3 and rename both public_because keys:\n%s\n%s", out, fixed)
		}
		if want := oldKeys(atVersion(secondEntityDeclaration, "3"), 0); fixed != want {
			t.Errorf("stego fix changed more than the rewrite:\n%s\nwant\n%s", fixed, want)
		}
		for _, want := range []string{"entities[0].public_because: renamed to public_reasons", "entities[1].public_because: renamed to public_reasons"} {
			if !strings.Contains(out, want) {
				t.Errorf("stego fix does not print %q:\n%s", want, out)
			}
		}
		s.must(t, "validate")
	})

	t.Run("ST-GEN-UC10-R02-T02 The fixer names each construct it cannot rewrite, with its path", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		declaration := oldKeys(atVersion(secondEntityDeclaration, "2"), 1)
		declaration = strings.Replace(declaration, "  - name: Note\n", "  - name: Note\n    legacy_index: title\n", 1)
		declaration = strings.Replace(declaration, "  - name: Tag\n", "  - name: Tag\n    legacy_index: label\n", 1)
		s.write(t, "service.yaml", declaration)
		stdout, stderr, err := s.stego(t, "fix")
		if err == nil {
			t.Fatalf("stego fix exits 0 on two constructs it cannot rewrite\n%s", stdout)
		}
		for _, want := range []string{"cannot rewrite entities[0].legacy_index", "cannot rewrite entities[1].legacy_index", "version 3 has no legacy_index"} {
			if !strings.Contains(stdout+stderr, want) {
				t.Errorf("stego fix does not name %q:\n%s%s", want, stdout, stderr)
			}
		}
		if got := s.read(t, "service.yaml"); got != declaration {
			t.Errorf("stego fix changed service.yaml although it could not rewrite every construct")
		}
	})

	t.Run("ST-GEN-UC10-R02-T03 The fixer writes nothing when one rewrite fails", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		declaration := oldKeys(atVersion(secondEntityDeclaration, "2"), 2)
		declaration = strings.Replace(declaration, "  notes: {entity: Note, operations: [create, read, list]}\n", "  notes: {entity: Note, operations: [create, read, list], paged: true}\n", 1)
		if !strings.HasSuffix(declaration, "paged: true}\n") {
			t.Fatalf("the construct that fails is not the last in the file:\n%s", declaration)
		}
		s.write(t, "service.yaml", declaration)
		before := tree(t, s.service)
		stdout, stderr, err := s.stego(t, "fix")
		if err == nil {
			t.Fatalf("stego fix exits 0 on a construct it cannot rewrite\n%s", stdout)
		}
		if !strings.Contains(stdout+stderr, "cannot rewrite collections.notes.paged") {
			t.Errorf("stego fix does not name collections.notes.paged:\n%s%s", stdout, stderr)
		}
		if changed := changedFiles(before, tree(t, s.service)); len(changed) != 0 {
			t.Errorf("stego fix wrote %v although one rewrite failed", changed)
		}
	})

	t.Run("ST-GEN-UC10-R05-T01 The fixer changes the declaration file and no other file", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		s.write(t, "service.yaml", oldKeys(atVersion(secondEntityDeclaration, "2"), 2))
		before := tree(t, s.service)
		out := s.must(t, "fix", "--dry-run")
		if !strings.Contains(out, "renamed to public_reasons") || !strings.Contains(out, "declaration_version: from 2 to 3") {
			t.Errorf("stego fix --dry-run does not print the rewrite:\n%s", out)
		}
		if changed := changedFiles(before, tree(t, s.service)); len(changed) != 0 {
			t.Fatalf("stego fix --dry-run changed %v", changed)
		}
		s.must(t, "fix")
		changed := changedFiles(before, tree(t, s.service))
		if len(changed) != 1 || changed[0] != "service.yaml" {
			t.Fatalf("stego fix changed %v, want service.yaml alone", changed)
		}
		for _, kept := range []string{".stego/state.yaml", ".stego/config.yaml", "go.mod", "go.sum"} {
			if before[kept] == "" {
				t.Errorf("the service holds no %s to keep", kept)
			}
		}
	})

	t.Run("ST-GEN-UC10-R03-T01 Plan and apply refuse a declaration version past its fail date, and name the version, its successor and the date", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		s.write(t, "service.yaml", atVersion(smallServiceDeclaration, "2"))
		supersedeDeclaration(t, s, -30)
		wants := []string{"declaration version 2", "superseded by version 3", lifecycleDay(-30)}
		refusedIn(t, s, wants, "plan")
		refusedIn(t, s, wants, "apply")
		if _, err := os.Stat(filepath.Join(s.service, ".stego", "plan.yaml")); err == nil {
			t.Error("stego plan saved a plan for a declaration version past its fail date")
		}
		supersedeDeclaration(t, s, 90)
		if out := s.must(t, "plan"); !strings.Contains(out, "fails after "+lifecycleDay(90)) {
			t.Errorf("stego plan does not name the fail date of the superseded declaration version:\n%s", out)
		}
		s.must(t, "apply")
	})

	t.Run("ST-GEN-UC10-R04-T01 The record states the declaration version the service was built from", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		s.write(t, "service.yaml", atVersion(smallServiceDeclaration, "3"))
		s.must(t, "apply")
		applied, _ := s.record(t)["last_applied"].(map[string]any)
		if applied["declaration_version"] != "3" {
			t.Fatalf("the record states declaration version %v, want 3", applied["declaration_version"])
		}
	})

	t.Run("ST-GEN-UC10-R04-T02 The fleet sweep names each service on a superseded declaration version with its fail date", func(t *testing.T) {
		t.Parallel()
		s := newSmallService(t)
		versionedRegistry(t, s)
		// The second checkout is a copy of the service, renamed, built from declaration version 2.
		old := *s
		old.service = filepath.Join(s.parent, "notes-old")
		if output, err := exec.Command("cp", "-a", s.service, old.service).CombinedOutput(); err != nil {
			t.Fatalf("copy the service: %v\n%s", err, output)
		}
		old.write(t, "service.yaml", strings.Replace(atVersion(smallServiceDeclaration, "2"), "name: notes\n", "name: notes-old\n", 1))
		old.must(t, "apply")
		s.write(t, "service.yaml", atVersion(smallServiceDeclaration, "3"))
		s.must(t, "apply")
		supersedeDeclaration(t, s, 90)
		var document fleet.VEXDocument
		out := s.must(t, "fleet", "vex", "--registry", s.registry, old.service, s.service)
		if err := json.Unmarshal([]byte(out), &document); err != nil {
			t.Fatalf("stego fleet vex printed no document: %v\n%s", err, out)
		}
		statuses := map[string]fleet.VEXStatement{}
		for _, statement := range document.Statements {
			if statement.Vulnerability.Name == "STEGO-2026-0901" {
				statuses[statement.Products[0].ID] = statement
			}
		}
		affected := statuses[fleet.ServiceProduct("notes-old")]
		if affected.Status != fleet.StatusAffected || !strings.Contains(affected.ActionStatement, "declaration version 2") ||
			!strings.Contains(affected.ActionStatement, "version 3") || !strings.Contains(affected.ActionStatement, lifecycleDay(90)) {
			t.Errorf("the sweep does not name notes-old on declaration version 2 with the successor and the fail date: %+v", affected)
		}
		if current := statuses[fleet.ServiceProduct("notes")]; current.Status == fleet.StatusAffected || current.Status == "" {
			t.Errorf("the sweep gives notes, on declaration version 3, the status %q", current.Status)
		}
	})
}
