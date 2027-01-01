package compiler

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
	"golang.org/x/mod/semver"
	"gopkg.in/yaml.v3"
)

// moveAccessDeclaration is a service whose documents may move by an update with the permission on the document alone.
const moveAccessDeclaration = `kind: service
name: files
archetype: rest-crud
language: go
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
entities:
  - name: Folder
    resource_type: folder
    permissions: {read: view}
    fields: [{name: title, type: string}]
  - name: Document
    resource_type: document
    permissions: {read: edit, update: edit}
    references: {folder_id: {relation: folder, permission: view}}
    fields: [{name: folder_id, type: ref, to: Folder}]
collections:
  documents: {entity: Document, operations: [update]}
`

const moveAccessSchema = `definition user {}
definition folder {
	relation owner: user
	permission view = owner
}
definition document {
	relation folder: folder
	relation owner: user
	permission edit = owner
}
`

func TestMoveAccessPending(t *testing.T) {
	// project makes a project whose last apply is applied, or one with no apply.
	project := func(t *testing.T, applied *AppliedState) string {
		t.Helper()
		folder := t.TempDir()
		if err := os.MkdirAll(filepath.Join(folder, "authz"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(folder, "authz", "schema.zed"), moveAccessSchema)
		if applied != nil {
			completeApplied(applied)
			if err := SaveState(filepath.Join(folder, ".stego", "state.yaml"), &State{FormatVersion: StateFormatVersion, LastApplied: applied}); err != nil {
				t.Fatal(err)
			}
		}
		return folder
	}
	at := func(version string) *AppliedState {
		return &AppliedState{ServiceName: "files", Archetype: &ArchetypeState{Name: "rest-crud", Version: "3.1.0",
			Runtime: &registry.RuntimePin{Module: "github.com/910-software-solutions/stego/registry/runtime", Version: version}}}
	}
	unpinned := func() *AppliedState {
		return &AppliedState{ServiceName: "files", Archetype: &ArchetypeState{Name: "rest-crud", Version: "3.1.0"}}
	}
	t.Run("ST-DECL-INV85-T The warning move-access is given only while the last apply took a runtime library from before the check", func(t *testing.T) {
		for _, c := range []struct {
			name    string
			applied *AppliedState
			want    bool
		}{
			{"no apply", nil, false},
			{"an older runtime", at("v0.199.0"), true},
			{"the runtime with the check", at("v0.200.0"), false},
			{"a later runtime", at("v1.0.0"), false},
			{"a record with no runtime library", unpinned(), true},
		} {
			if got := moveAccessPending(project(t, c.applied), "v0.200.0"); got != c.want {
				t.Errorf("%s: the upgrade is pending: %v, want %v", c.name, got, c.want)
			}
		}
		// A record that cannot be read gives none: the command reports it itself.
		broken := project(t, nil)
		if err := os.MkdirAll(filepath.Join(broken, ".stego"), 0o755); err != nil {
			t.Fatal(err)
		}
		writeFile(t, filepath.Join(broken, ".stego", "state.yaml"), "last_applied: 1\n")
		if moveAccessPending(broken, "v0.200.0") {
			t.Error("a record that cannot be read is a pending upgrade")
		}

		var service types.ServiceDeclaration
		if err := yaml.Unmarshal([]byte(moveAccessDeclaration), &service); err != nil {
			t.Fatal(err)
		}
		// scopedAccessWarnings gives the warnings that stego validate and stego plan print.
		given := func(applied *AppliedState) int {
			n := 0
			for _, w := range scopedAccessWarnings(&service, project(t, applied)) {
				if w.Rule == "move-access" {
					n++
				}
			}
			return n
		}
		if old, none := given(unpinned()), given(nil); old != 1 || none != 0 {
			t.Errorf("the project of an older release has %d warnings and a new one %d, want 1 and 0", old, none)
		}
	})
}

// TestMoveAccessVersion fails until the bump that releases the check sets MoveAccessRuntimeVersion, and when the
// constant names another version than the one that brought the check: a wrong one would end the warning too early or
// never, with no sign.
func TestMoveAccessVersion(t *testing.T) {
	t.Run("ST-DECL-INV85-T The version that ends the warning move-access is the release that brought the check", func(t *testing.T) {
		first := "v" + MoveAccessRuntimeVersion
		if !semver.IsValid(first) || semver.Prerelease(first) != "" || first == "v0.0.0" {
			t.Fatalf("MoveAccessRuntimeVersion gives %s, a placeholder or no version: set it, in the bump that releases the check of a move, to the new version of the runtime library, with no v before it", first)
		}
		archetype, err := os.ReadFile(filepath.Join("..", "..", "registry", "archetypes", "rest-crud", "archetype.yaml"))
		if err != nil {
			t.Fatal(err)
		}
		pin := regexp.MustCompile(`(?m)^  version: (v\S+)$`).FindSubmatch(archetype)
		if pin == nil || semver.Compare(first, string(pin[1])) > 0 {
			t.Fatalf("MoveAccessRuntimeVersion gives %s, after the runtime library %q that the archetype pins", first, pin)
		}
		// The release note of that version, and of no other, tells of the check.
		guide, err := os.ReadFile(filepath.Join("..", "..", "docs", "upgrade.md"))
		if err != nil {
			t.Fatal(err)
		}
		var rows []string
		for _, line := range strings.Split(string(guide), "\n") {
			if strings.HasPrefix(line, "| ") && strings.Contains(line, "`move-access`") {
				rows = append(rows, line)
			}
		}
		if len(rows) != 1 || !strings.Contains(rows[0], "| Runtime "+first+" ") && !strings.Contains(rows[0], "| Runtime "+first+".") {
			t.Fatalf("docs/upgrade.md has %d release notes that name the warning `move-access`, want one, which starts with Runtime %s: %.200q", len(rows), first, rows)
		}
	})
}
