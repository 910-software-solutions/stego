package main

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// changedExample gives a copy of ST-GEN-TD01 (examples/user-management), the environment that stego runs it with
// (the registry of this commit and the pinned Go), and a check that stego plan accepts the copy as it is, so a
// refusal after an edit comes from the edit.
func changedExample(t *testing.T) (string, []string) {
	t.Helper()
	top, err := exec.Command("git", slices.Concat(noMaintenance, []string{"rev-parse", "--show-toplevel"})...).Output()
	if err != nil {
		t.Fatal(err)
	}
	root := strings.TrimSpace(string(top))
	env := []string{"STEGO_REGISTRY=" + filepath.Join(root, "registry"),
		"PATH=" + filepath.Dir(pinnedGo(t)) + string(os.PathListSeparator) + os.Getenv("PATH")}
	project := copyFolder(t, filepath.Join(root, "examples", "user-management"))
	// The copy is a repository of its own, so the listing of the project holds a .git folder that a refused run must
	// leave as it was, its hooks included.
	git(t, project, "init", "-q")
	git(t, project, "add", "-A")
	git(t, project, "commit", "-q", "-m", "ST-GEN-TD01")
	if run := stegoIn(t, project, env, "plan"); run.code != 0 {
		t.Fatalf("stego plan refuses the example as it is: exit %d\n%s%s", run.code, run.stdout, run.stderr)
	}
	return project, env
}

// editExample replaces old by new in the file name of the project, once, and fails when the file holds no old.
func editExample(t *testing.T, project, name, old, new string) {
	t.Helper()
	path := filepath.Join(project, name)
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), old) {
		t.Fatalf("%s holds no %q to edit", name, old)
	}
	if err := os.WriteFile(path, []byte(strings.Replace(string(data), old, new, 1)), 0o644); err != nil {
		t.Fatal(err)
	}
}

// expectStopped runs stego plan and then stego apply in the project, and expects each to exit non-zero and to name
// each text, and to leave every entry of the project as it was (listProject: each file, folder and symbolic link with
// its type and mode bits, .git included): no file under out, no record and no saved plan changes.
func expectStopped(t *testing.T, project string, env []string, texts ...string) {
	t.Helper()
	before := listProject(t, project)
	for _, command := range []string{"plan", "apply"} {
		run := stegoIn(t, project, env, command)
		if run.code == 0 {
			t.Fatalf("stego %s went on:\n%s%s", command, run.stdout, run.stderr)
		}
		for _, text := range texts {
			if !strings.Contains(run.stdout+run.stderr, text) {
				t.Errorf("stego %s does not name %q:\n%s%s", command, text, run.stdout, run.stderr)
			}
		}
		for _, change := range changedEntries(before, listProject(t, project)) {
			t.Errorf("stego %s changed the project: %s", command, change)
		}
	}
}

// A changed declaration: plan and apply stop while a fill that the declaration binds is not qualified, or does not
// fit its binding (ST-GEN-UC04-R05).
func TestChangedDeclarationFills(t *testing.T) {
	t.Parallel()
	// The new optional field of Organization in the changed declaration.
	newField := [2]string{"      - { name: description, type: string, optional: true, max_length: 1000 }\n",
		"      - { name: description, type: string, optional: true, max_length: 1000 }\n      - { name: website, type: string, optional: true, max_length: 255 }\n"}

	t.Run("ST-GEN-UC04-R05-T01 Plan and apply of a changed declaration stop while a bound fill is not qualified", func(t *testing.T) {
		t.Parallel()
		project, env := changedExample(t)
		// One line of the fill changes after its qualification, and the declaration gets a new optional field.
		editExample(t, project, "fills/org-name-validator/validator.go", `reserved := []string{"system", "internal", "admin", "root"}`,
			`reserved := []string{"system", "internal", "admin", "root", "stego"}`)
		editExample(t, project, "service.yaml", newField[0], newField[1])
		expectStopped(t, project, env, `fill "org-name-validator" is stale`)
	})

	t.Run("ST-GEN-UC04-R05-T02 Plan and apply of a changed declaration stop while a qualified fill does not fit its binding", func(t *testing.T) {
		t.Parallel()
		project, env := changedExample(t)
		// Every fill stays qualified; the changed declaration binds org-name-validator, a before_create fill, at the
		// before_delete gate of organizations, whose interface differs.
		editExample(t, project, "service.yaml", "    chain:\n      - org-name-validator\n      - org-provisioner\n", "    chain:\n      - org-provisioner\n")
		editExample(t, project, "service.yaml", "    gate:\n      - check-dependencies\n", "    gate:\n      - check-dependencies\n      - org-name-validator\n")
		editExample(t, project, "service.yaml", newField[0], newField[1])
		// The binding is the second fill of the gate of the fifth slot binding.
		expectStopped(t, project, env, `"org-name-validator"`, "does not fit its binding at slots[4].gate[1]", "rest-api.before_delete", "organizations")
	})
}

// listProject gives each entry of the project folder, .git included, with its type, its mode bits and, for a regular
// file, the digest of its content, and for a symbolic link its target. So a file or a folder written, changed, removed
// or made executable is seen, whether git tracks it or not, a hook planted in .git/hooks included. Only .git/index and
// .git/logs, which a git command may refresh, are left out. A test of a refused command compares the listing before and
// after the command (sec-94 D1; the listing of sec-92 B1, which pipeline_pins_test.go holds as projectListing, is the
// same, and the two become one when both are on main).
func listProject(t *testing.T, dir string) map[string]string {
	t.Helper()
	listing := map[string]string{}
	err := filepath.WalkDir(dir, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == ".git/index" {
			return nil
		}
		if rel == ".git/logs" {
			return filepath.SkipDir
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		described := info.Mode().String()
		switch {
		case info.Mode().IsRegular():
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			described += " " + hex.EncodeToString(sum[:])
		case info.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(path)
			if err != nil {
				return err
			}
			described += " -> " + target
		}
		listing[rel] = described
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return listing
}

// changedEntries names each entry of the listing after that differs from the listing before: written, changed,
// removed or added.
func changedEntries(before, after map[string]string) []string {
	var changed []string
	for name, described := range after {
		if was, found := before[name]; !found {
			changed = append(changed, "added "+name+" ("+described+")")
		} else if was != described {
			changed = append(changed, "changed "+name+" ("+was+" -> "+described+")")
		}
	}
	for name := range before {
		if _, found := after[name]; !found {
			changed = append(changed, "removed "+name)
		}
	}
	return changed
}
