package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// TestUngrantedPermissionWarning proves ST-DECL-UC06-R02-T06 on the shipped examples.
func TestUngrantedPermissionWarning(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC06-R02-T06 stego validate and stego plan warn of a permission that nobody can hold, exit 0, and give none when a relationship gives it", func(t *testing.T) {
		top, err := exec.Command("git", slices.Concat(noMaintenance, []string{"rev-parse", "--show-toplevel"})...).Output()
		if err != nil {
			t.Fatal(err)
		}
		root := strings.TrimSpace(string(top))
		env := []string{"STEGO_REGISTRY=" + filepath.Join(root, "registry"),
			"PATH=" + filepath.Dir(pinnedGo(t)) + string(os.PathListSeparator) + os.Getenv("PATH")}
		commands := [][]string{{"validate"}, {"validate", "--json"}, {"plan"}}
		output := func(project string, args []string) string {
			t.Helper()
			run := stegoIn(t, project, env, args...)
			if run.code != 0 {
				t.Fatalf("stego %s: exit %d, want 0\n%s%s", strings.Join(args, " "), run.code, run.stdout, run.stderr)
			}
			return run.stdout
		}
		for _, example := range []string{"user-management", "user-management-rhsso"} {
			project := copyFolder(t, filepath.Join(root, "examples", example))
			// The example declares no relationship, so nothing writes the owner or the viewer of an organization.
			for _, args := range commands {
				got := output(project, args)
				for _, want := range []string{"permission-ungranted", "entities[0].permissions.delete", "entities[0].permissions.list", "organization#owner"} {
					if !strings.Contains(got, want) {
						t.Errorf("stego %s of the example %s does not name %q:\n%s", strings.Join(args, " "), example, want, got)
					}
				}
			}
			// The caller of each create becomes the owner of the new row.
			path := filepath.Join(project, "service.yaml")
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			owned := string(data)
			for _, reason := range []string{"a new organization has no resource to decide on before it exists", "an activity entry of a caller has no resource to decide on before it exists"} {
				line := "    public_reasons: {create: " + reason + "}\n"
				owned = strings.Replace(owned, line, line+"    relationships:\n      - {relation: owner, subject_source: caller, subject_type: user}\n", 1)
			}
			if err := os.WriteFile(path, []byte(owned), 0o644); err != nil {
				t.Fatal(err)
			}
			for _, args := range commands {
				if got := output(project, args); strings.Contains(got, "permission-ungranted") {
					t.Errorf("stego %s of the example %s with an owner still warns:\n%s", strings.Join(args, " "), example, got)
				}
			}
		}
	})
}
