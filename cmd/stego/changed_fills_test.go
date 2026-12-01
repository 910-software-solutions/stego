package main

import (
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
// each text, and to leave every file of the project as it was: no file under out, no record and no saved plan
// changes.
func expectStopped(t *testing.T, project string, env []string, texts ...string) {
	t.Helper()
	before := tree(t, project)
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
		after := tree(t, project)
		for name, digest := range after {
			if before[name] != digest {
				t.Errorf("stego %s wrote %s", command, name)
			}
		}
		for name := range before {
			if _, found := after[name]; !found {
				t.Errorf("stego %s removed %s", command, name)
			}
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
