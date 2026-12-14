package main

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
)

// These tests drive validate, plan, drift and apply through the stego binary on the small service of ST-GEN-TD03,
// with the runtime variant of ST-DIS-TD01 committed at the registry's head: the runtime library version V1 that the
// archetype pins, superseded by V2. The runtime library version is a third kind of pin, recorded and reported as a
// component digest is (ST-DIS-UC04-R05).

// runtimeV1 is the runtime library pin that the service's record holds: its module path and its version.
func runtimeV1(t *testing.T, s *smallService) (string, string) {
	t.Helper()
	applied, _ := s.record(t)["last_applied"].(map[string]any)
	archetype, _ := applied["archetype"].(map[string]any)
	pin, _ := archetype["runtime"].(map[string]any)
	module, _ := pin["module"].(string)
	version, _ := pin["version"].(string)
	if module == "" || version == "" {
		t.Fatalf("the record holds no runtime library pin: %v", archetype)
	}
	return module, version
}

// nextVersion gives the next minor version of a tagged version vX.Y.Z.
func nextVersion(t *testing.T, version string) string {
	t.Helper()
	var major, minor, patch int
	if _, err := fmt.Sscanf(version, "v%d.%d.%d", &major, &minor, &patch); err != nil {
		t.Fatalf("%q is not a tagged version: %v", version, err)
	}
	return fmt.Sprintf("v%d.%d.0", major, minor+1)
}

// supersedeAt writes a supersession advisory into the lifecycle folder at the registry's head, as stego lifecycle
// supersede writes one, for a component (ecosystem STEGO) or the runtime library (ecosystem Go), failing after T
// plus the days given, with no declaration change and no fill change.
func supersedeAt(t *testing.T, s *smallService, id, ecosystem, name, from, to string, days int) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(s.registry, "lifecycle"), 0o755); err != nil {
		t.Fatal(err)
	}
	writeFile(t, filepath.Join(s.registry, "lifecycle"), id+".json", fmt.Sprintf(`{
  "schema_version": "1.6.0",
  "id": "%s",
  "modified": "2026-11-01T09:00:00Z",
  "published": "2026-11-01T09:00:00Z",
  "summary": "the fix of %s",
  "affected": [{"package": {"ecosystem": "%s", "name": "%s"},
    "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "%s"}, {"fixed": "%s"}]}]}],
  "database_specific": {"stego": {"kind": "supersession", "fails_after": "%s",
    "needs_declaration_change": false, "needs_fill_change": false}}
}
`, id, name, ecosystem, name, from, to, lifecycleDay(days)), 0o644)
	commitHead(t, s, "supersede "+id)
}

// threeSupersededPins writes, at the registry's head, the standing variant of ST-DIS-TD01 (DA1 of component A by
// DA2), a second supersession of digest DC1 of a third component C by DC2, and the runtime variant (V1 by V2), each
// with its fail date ahead. It gives the three reports that validate and plan must show.
func threeSupersededPins(t *testing.T, s *smallService) []string {
	t.Helper()
	headRegistry(t, s)
	da1, da2 := pinnedDigest(t, s, componentA), digestAt(t, s, s.r2, componentA)
	c := otherComponent(t, s)
	dc1 := pinnedDigest(t, s, c)
	dc2 := strings.Repeat("c", 64)
	module, v1 := runtimeV1(t, s)
	v2 := nextVersion(t, v1)
	supersedeAt(t, s, "STEGO-2026-0001", "STEGO", componentA, da1, da2, 90)
	supersedeAt(t, s, "STEGO-2026-0002", "STEGO", c, dc1, dc2, 80)
	supersedeAt(t, s, "STEGO-2026-0003", "Go", module, v1, v2, 70)
	return []string{
		"superseded " + componentA + " " + da1 + " by " + da2 + ", fails after " + lifecycleDay(90),
		"superseded " + c + " " + dc1 + " by " + dc2 + ", fails after " + lifecycleDay(80),
		"superseded " + module + " " + v1 + " by " + v2 + ", fails after " + lifecycleDay(70),
	}
}

// supersededLines gives each line of a pin standing report that reports a superseded pin.
func supersededLines(out string) []string {
	var lines []string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "superseded") {
			lines = append(lines, strings.TrimSpace(line))
		}
	}
	return lines
}

func TestSupersededPinsAreReported(t *testing.T) {
	t.Parallel()
	t.Run("ST-DIS-UC05-R01-T01 Validate and plan report every superseded pin", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		wants := threeSupersededPins(t, s)
		for _, command := range []string{"validate", "plan"} {
			out := s.must(t, command)
			lines := supersededLines(out)
			if len(lines) != len(wants) {
				t.Errorf("stego %s reports %d superseded pins, want %d:\n%s", command, len(lines), len(wants), out)
			}
			for _, want := range wants {
				if !strings.Contains(out, want) {
					t.Errorf("stego %s does not report %q:\n%s", command, want, out)
				}
			}
		}
	})
	t.Run("ST-DIS-UC05-R01-T02 A superseded pin alone does not make validate or plan fail", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		threeSupersededPins(t, s)
		s.must(t, "validate")
		s.must(t, "plan")
		if _, err := os.Stat(filepath.Join(s.service, ".stego", "plan.yaml")); err != nil {
			t.Fatalf("stego plan saved no plan: %v", err)
		}
	})
	t.Run("ST-DIS-UC05-R02-T01 Each report of a superseded pin names its successor and its fail date", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		wants := threeSupersededPins(t, s)
		out := s.must(t, "validate")
		for _, want := range wants {
			// Each report names the successor in full and the fail date of its own supersession.
			if !strings.Contains(out, want) {
				t.Errorf("stego validate does not report %q:\n%s", want, out)
			}
		}
	})
}

// moveRuntimePin commits, at the registry's head, a new version V2 of the runtime library: a new file in the
// registry's runtime folder, and the archetype rest-crud at a new archetype version that pins V2 with the go.sum hash
// of the folder. It gives the commit, V2 and its hash.
func moveRuntimePin(t *testing.T, s *smallService, module, v1 string) (string, string, string) {
	t.Helper()
	v2 := nextVersion(t, v1)
	runtime := filepath.Join(s.registry, "runtime")
	// A file of the module that changes its contents, and so its go.sum hash, as a fix does.
	writeFile(t, runtime, "FIX.txt", "The runtime fix of "+v2+".\n", 0o644)
	sum, err := registry.RuntimeSum(runtime, module, v2, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	archetype := filepath.Join(s.registry, "archetypes", "rest-crud", "archetype.yaml")
	data, err := os.ReadFile(archetype)
	if err != nil {
		t.Fatal(err)
	}
	text := regexp.MustCompile(`(?m)^version: (\S+)$`).ReplaceAllStringFunc(string(data), func(line string) string {
		var major, minor, patch int
		fmt.Sscanf(strings.TrimPrefix(line, "version: "), "%d.%d.%d", &major, &minor, &patch)
		return fmt.Sprintf("version: %d.%d.%d", major, minor, patch+1)
	})
	text = regexp.MustCompile(`(?m)^  version: `+regexp.QuoteMeta(v1)+`$`).ReplaceAllString(text, "  version: "+v2)
	text = regexp.MustCompile(`(?m)^  sum: \S+$`).ReplaceAllString(text, "  sum: "+sum)
	if !strings.Contains(text, "  version: "+v2+"\n") || !strings.Contains(text, "  sum: "+sum+"\n") {
		t.Fatalf("the archetype rest-crud does not pin the runtime library as expected:\n%s", data)
	}
	writeFile(t, filepath.Dir(archetype), "archetype.yaml", text, 0o644)
	git(t, s.registry, "add", "-A")
	git(t, s.registry, "commit", "-q", "-m", "R2: the runtime library moves to "+v2)
	return git(t, s.registry, "rev-parse", "HEAD"), v2, sum
}

func TestARuntimeFixShipsAsAComponentFix(t *testing.T) {
	t.Parallel()
	t.Run("ST-DIS-UC04-R05-T01 A runtime library fix reaches a service by a registry pin bump and a new run", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		headRegistry(t, s)
		module, v1 := runtimeV1(t, s)
		r2, v2, sum := moveRuntimePin(t, s, module, v1)
		supersedeAt(t, s, "STEGO-2026-0003", "Go", module, v1, v2, 90)
		before := s.must(t, "validate")
		if want := "superseded " + module + " " + v1 + " by " + v2; !strings.Contains(before, want) {
			t.Fatalf("stego validate does not report %q before the pin bump:\n%s", want, before)
		}
		s.pin(t, r2)
		s.must(t, "apply")
		if gomod := s.read(t, "go.mod"); !strings.Contains(gomod, module+" "+v2) {
			t.Errorf("the generated go.mod does not require %s %s:\n%s", module, v2, gomod)
		}
		if gosum := s.read(t, "go.sum"); !strings.Contains(gosum, module+" "+v2+" "+sum) {
			t.Errorf("the generated go.sum does not hold the pinned hash %s of %s:\n%s", sum, v2, gosum)
		}
		after := s.must(t, "validate")
		if lines := supersededLines(after); len(lines) != 0 {
			t.Errorf("stego validate still reports a superseded pin after the pin bump:\n%s", after)
		}
	})
	t.Run("ST-DIS-UC04-R05-T02 A hand edit of the module requirements cannot take a runtime fix", func(t *testing.T) {
		s := newSmallService(t)
		s.unreleased(t)
		headRegistry(t, s)
		module, v1 := runtimeV1(t, s)
		v2 := nextVersion(t, v1)
		supersedeAt(t, s, "STEGO-2026-0003", "Go", module, v1, v2, 90)
		gomod := s.read(t, "go.mod")
		if !strings.Contains(gomod, module+" "+v1) {
			t.Fatalf("the generated go.mod does not require %s %s:\n%s", module, v1, gomod)
		}
		s.write(t, "go.mod", strings.Replace(gomod, module+" "+v1, module+" "+v2, 1))
		gosum := s.read(t, "go.sum")
		s.write(t, "go.sum", gosum+module+" "+v2+" h1:"+strings.Repeat("A", 43)+"=\n")
		refusedIn(t, s, []string{"go.mod"}, "drift")
		if out := s.must(t, "validate"); !strings.Contains(out, "superseded "+module+" "+v1+" by "+v2) {
			t.Errorf("stego validate does not still report %s %s as superseded:\n%s", module, v1, out)
		}
		stdout, stderr, err := s.stego(t, "apply")
		if err == nil {
			// apply goes on only by writing go.mod back with V1.
			if gomod := s.read(t, "go.mod"); !strings.Contains(gomod, module+" "+v1) || strings.Contains(gomod, module+" "+v2) {
				t.Errorf("stego apply went on and go.mod does not require %s %s alone:\n%s", module, v1, gomod)
			}
		}
		if _, v := runtimeV1(t, s); v == v2 {
			t.Errorf("the record names %s after stego apply:\n%s%s", v2, stdout, stderr)
		}
	})
}
