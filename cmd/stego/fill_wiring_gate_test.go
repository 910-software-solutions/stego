package main

import (
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

// inProcess runs one stego command of this package in process, in the project folder, with the environment of a
// run of the stego binary by the holder of no key (keyEnv), and gives what it printed and its error. It changes the
// working folder, the environment and the standard streams of the test process, so the test that calls it does not
// run in parallel.
func (p *fillProject) inProcess(t *testing.T, command func([]string) error, args ...string) (string, error) {
	t.Helper()
	home, ok := p.keys.homes["no-key"]
	if !ok {
		t.Fatal("no home for the holder of no key")
	}
	for _, entry := range keyEnv(p.keys, home) {
		name, value, _ := strings.Cut(entry, "=")
		t.Setenv(name, value)
	}
	t.Chdir(p.dir)
	output, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	defer output.Close()
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = output, output
	runErr := command(args)
	os.Stdout, os.Stderr = stdout, stderr
	if _, err := output.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	printed, err := io.ReadAll(output)
	if err != nil {
		t.Fatal(err)
	}
	return string(printed), runErr
}

// TestPlanAndApplyWireOnlyQualifiedFills proves ST-GEN-INV10: planning and apply read Extending's qualification of
// each bound fill with real files, in process, and stop at a fill that is not qualified or does not fit its binding.
func TestPlanAndApplyWireOnlyQualifiedFills(t *testing.T) {
	const id = "ST-GEN-INV10-T Plan and apply stop at a bound fill that is not qualified or does not fit its binding, and write nothing"
	// bound writes the declaration with three fills: two in the gate of before_create of org-users and one in the
	// gate of before_delete of org-users.
	bound := func(t *testing.T, p *fillProject, first, second, third, thirdSlot string) {
		t.Helper()
		p.write(t, "service.yaml", fillBaseService+"slots:\n"+
			fmt.Sprintf("  - {slot: before_create, collection: org-users, gate: [%s, %s]}\n", first, second)+
			fmt.Sprintf("  - {slot: %s, collection: org-users, gate: [%s]}\n", thirdSlot, third))
	}
	// qualified gives the fixture project with stale-fill qualified again: its code is the code that its evidence
	// and its sign-off name.
	qualified := func(t *testing.T) *fillProject {
		t.Helper()
		p := newFillProject(t)
		p.replace(t, "fills/stale-fill/policy.go", "// Policy allows each request, as before.", "// Policy allows each request.")
		return p
	}

	t.Run(id+": three qualified fills that fit", func(t *testing.T) {
		p := qualified(t)
		bound(t, p, "qualified-fill", "stale-fill", "other-slot-fill", "before_delete")
		record := string(p.read(t, ".stego/state.yaml"))
		if printed, err := p.inProcess(t, runPlan); err != nil {
			t.Fatalf("plan refused three qualified fills that fit: %v\n%s", err, printed)
		}
		if _, err := os.Stat(p.path(".stego/plan.yaml")); err != nil {
			t.Fatalf("plan saved no plan: %v", err)
		}
		if printed, err := p.inProcess(t, runApply); err != nil {
			t.Fatalf("apply refused three qualified fills that fit: %v\n%s", err, printed)
		}
		after := string(p.read(t, ".stego/state.yaml"))
		if after == record {
			t.Fatal("apply did not write a new record")
		}
		// The generated service imports each of the three fills: they are wired.
		main := string(p.read(t, "out/main.go"))
		for _, name := range []string{"qualified-fill", "stale-fill", "other-slot-fill"} {
			if !strings.Contains(main, `"example.com/fills/fills/`+name+`"`) {
				t.Errorf("the generated out/main.go does not import the bound fill %s", name)
			}
		}
	})

	for _, c := range []struct {
		name                     string
		first, second, third, at string
		// stale leaves stale-fill changed after its qualification, as the fixture holds it.
		stale bool
		texts []string
	}{
		{"one fill changed after its qualification", "qualified-fill", "stale-fill", "other-slot-fill", "before_delete", true,
			[]string{`fill "stale-fill" is stale`}},
		{"one fill never qualified", "qualified-fill", "untested-fill", "other-slot-fill", "before_delete", false,
			[]string{`fill "untested-fill" is untested`}},
		{"one qualified fill bound to a slot whose interface it does not implement", "qualified-fill", "stale-fill", "other-slot-fill", "before_create", false,
			[]string{"other-slot-fill", "rest-api.before_create", "rest-api.before_delete", "org-users"}},
	} {
		t.Run(id+": "+c.name, func(t *testing.T) {
			p := qualified(t)
			if c.stale {
				p.replace(t, "fills/stale-fill/policy.go", "// Policy allows each request.", "// Policy allows each request, as before.")
			}
			bound(t, p, c.first, c.second, c.third, c.at)
			before := p.tree(t, ".")
			for _, command := range []struct {
				name string
				run  func([]string) error
			}{{"plan", runPlan}, {"apply", runApply}} {
				printed, err := p.inProcess(t, command.run)
				if err == nil {
					t.Fatalf("%s went on:\n%s", command.name, printed)
				}
				for _, text := range c.texts {
					if !strings.Contains(printed+err.Error(), text) {
						t.Errorf("the refusal of %s does not name %q: %v", command.name, text, err)
					}
				}
				for _, file := range []string{".stego/plan.yaml", ".stego/transaction.yaml"} {
					if _, err := os.Stat(p.path(file)); !os.IsNotExist(err) {
						t.Errorf("after the refusal of %s, %s is there: %v", command.name, file, err)
					}
				}
				if after := p.tree(t, "."); fmt.Sprint(after) != fmt.Sprint(before) {
					t.Errorf("the refusal of %s changed the project:\n%s", command.name, treeChange(before, after))
				}
			}
		})
	}
}

// treeChange names each path of two trees whose hash differs or that only one of them holds.
func treeChange(before, after map[string]string) string {
	var changed []string
	for path, hash := range before {
		if after[path] != hash {
			changed = append(changed, path)
		}
	}
	for path := range after {
		if _, ok := before[path]; !ok {
			changed = append(changed, path+" (new)")
		}
	}
	return strings.Join(changed, "\n")
}
