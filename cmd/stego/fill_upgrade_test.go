package main

import (
	"bytes"
	"maps"
	"os/exec"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/fill"
)

// oldFieldLines are the lines of the old fields of a fill manifest of an earlier STEGO.
const oldFieldLines = "qualified_by: tester\nqualified_at: 2026-04-01\n"

// withOldFields writes the manifest of the fill with the lines of the old fields after its first line and a comment
// line before them, and gives the manifest as it was and as it is now.
func withOldFields(t *testing.T, p *fillProject, name string) (before, after []byte) {
	t.Helper()
	path := "fills/" + name + "/fill.yaml"
	before = p.read(t, path)
	first, rest, ok := bytes.Cut(before, []byte("\n"))
	if !ok {
		t.Fatalf("the manifest of %s has one line:\n%s", name, before)
	}
	after = slices.Concat(first, []byte("\n# The fill of an earlier STEGO.\n"+oldFieldLines), rest)
	p.write(t, path, string(after))
	return before, after
}

// expectNoUpgrade runs stego fill upgrade, or the command given, and fails the test unless it exits non-zero, names
// the fill, and leaves the manifests and the files of the fill folders as they were.
func expectNoUpgrade(t *testing.T, p *fillProject, run func() (string, string, error), fillName string, fills ...string) string {
	t.Helper()
	manifests := map[string][]byte{}
	folders := map[string][]string{}
	for _, name := range fills {
		manifests[name] = p.read(t, "fills/"+name+"/fill.yaml")
		folders[name] = folderNames(t, p.path("fills/"+name))
	}
	stdout, stderr, err := run()
	if err == nil || !strings.Contains(stderr, `fill "`+fillName+`"`) {
		t.Fatalf("stego fill upgrade does not refuse and name %s: %v\n%s\n%s", fillName, err, stdout, stderr)
	}
	for _, name := range fills {
		if !bytes.Equal(manifests[name], p.read(t, "fills/"+name+"/fill.yaml")) {
			t.Errorf("stego fill upgrade changed the manifest of %s", name)
		}
		if got := folderNames(t, p.path("fills/"+name)); !slices.Equal(folders[name], got) {
			t.Errorf("stego fill upgrade left other files in the folder of %s: %v, before %v", name, got, folders[name])
		}
	}
	return stderr
}

func TestFillUpgrade(t *testing.T) {
	t.Run("ST-EXT-UC04-R04-T01 A manifest with the old fields loads with a warning and stays not qualified", func(t *testing.T) {
		p := newFillProject(t)
		withOldFields(t, p, "untested-fill")
		p.bind(t, slotBinding{"untested-fill", "before_create", "org-users"})
		stdout, stderr, err := p.stego(t, "no-key", "fill", "status")
		if err != nil {
			t.Fatalf("fill status refuses the manifest with the old fields: %v\n%s\n%s", err, stdout, stderr)
		}
		for _, text := range []string{`fill "untested-fill"`, "qualified_by", "qualified_at", "stego fill upgrade"} {
			if !strings.Contains(stderr, "warning: ") || !strings.Contains(stderr, text) {
				t.Fatalf("the warning of fill status does not name %q:\n%s", text, stderr)
			}
		}
		expectStanding(t, stdout, "untested-fill", fill.Untested)
		expectRefused(t, p, "untested-fill")
		p.replace(t, "fills/untested-fill/fill.yaml", oldFieldLines, oldFieldLines+"owner: x\n")
		stdout, stderr, err = p.stego(t, "no-key", "fill", "status")
		if err == nil || !strings.Contains(stdout+stderr, "owner") {
			t.Fatalf("fill status does not refuse the unknown field owner: %v\n%s\n%s", err, stdout, stderr)
		}
	})
	t.Run("ST-EXT-UC04-R05-T01 fill upgrade removes the old fields, keeps the rest and leaves an upgraded manifest as it was", func(t *testing.T) {
		p := newFillProject(t)
		before, _ := withOldFields(t, p, "untested-fill")
		qualified := p.read(t, "fills/qualified-fill/fill.yaml")
		p.bind(t, slotBinding{"untested-fill", "before_create", "org-users"}, slotBinding{"qualified-fill", "before_create", "org-users"})
		stdout := p.must(t, "no-key", "fill", "upgrade")
		for _, text := range []string{"untested-fill", "stego test", "stego fill sign"} {
			if !strings.Contains(stdout, text) {
				t.Fatalf("fill upgrade does not name %q:\n%s", text, stdout)
			}
		}
		if strings.Contains(stdout, "qualified-fill") {
			t.Fatalf("fill upgrade names qualified-fill, which holds no old field:\n%s", stdout)
		}
		first, rest, _ := bytes.Cut(before, []byte("\n"))
		want := slices.Concat(first, []byte("\n# The fill of an earlier STEGO.\n"), rest)
		if got := p.read(t, "fills/untested-fill/fill.yaml"); !bytes.Equal(got, want) {
			t.Fatalf("the upgraded manifest differs by more than the two lines of the old fields:\n%s\nwant:\n%s", got, want)
		}
		if !bytes.Equal(qualified, p.read(t, "fills/qualified-fill/fill.yaml")) {
			t.Fatal("fill upgrade changed the manifest of qualified-fill")
		}
		status, stderr, err := p.stego(t, "no-key", "fill", "status")
		if err != nil || strings.Contains(stderr, "warning") {
			t.Fatalf("fill status after the upgrade: %v\n%s\n%s", err, status, stderr)
		}
		expectStanding(t, status, "untested-fill", fill.Untested)
		expectStanding(t, status, "qualified-fill", fill.Qualified)
		upgraded := p.tree(t, "fills")
		stdout = p.must(t, "no-key", "fill", "upgrade")
		if !strings.Contains(stdout, "nothing changed") {
			t.Fatalf("the second fill upgrade does not say that nothing changed:\n%s", stdout)
		}
		if again := p.tree(t, "fills"); !maps.Equal(upgraded, again) {
			t.Fatal("the second fill upgrade changed a file")
		}
	})
	t.Run("ST-EXT-UC04-R05-T02 fill upgrade changes no manifest when one cannot be read", func(t *testing.T) {
		p := newFillProject(t)
		withOldFields(t, p, "untested-fill")
		_, broken := withOldFields(t, p, "untested-fill-2")
		p.write(t, "fills/untested-fill-2/fill.yaml", string(broken)+"collection: [org-groups\n")
		stderr := expectNoUpgrade(t, p, func() (string, string, error) { return p.stego(t, "no-key", "fill", "upgrade") },
			"untested-fill-2", "untested-fill", "untested-fill-2")
		if !strings.Contains(stderr, "yaml") {
			t.Fatalf("fill upgrade does not name the fault of untested-fill-2:\n%s", stderr)
		}
	})
	t.Run("ST-EXT-UC04-R05-T03 fill upgrade changes no manifest when a write fails", func(t *testing.T) {
		p := newFillProject(t)
		withOldFields(t, p, "untested-fill")
		withOldFields(t, p, "untested-fill-2")
		seam := "STEGO_TEST_FILL_UPGRADE_FAIL_WRITE=untested-fill-2"
		stderr := expectNoUpgrade(t, p, func() (string, string, error) {
			command := exec.Command(stegoHookBinary(t), "fill", "upgrade")
			command.Dir = p.dir
			command.Env = keyEnv(p.keys, p.keys.homes["no-key"], seam)
			var stdout, stderr bytes.Buffer
			command.Stdout, command.Stderr = &stdout, &stderr
			err := command.Run()
			return stdout.String(), stderr.String(), err
		}, "untested-fill-2", "untested-fill", "untested-fill-2")
		if !strings.Contains(stderr, "fails the write of the temporary file") {
			t.Fatalf("fill upgrade does not name the failed write:\n%s", stderr)
		}
		// The product build holds no seam: the same run upgrades both manifests.
		stdout, stderr2, err := p.stegoWith(t, "no-key", []string{seam}, "fill", "upgrade")
		if err != nil || !strings.Contains(stdout, "untested-fill-2") {
			t.Fatalf("the product build of stego fill upgrade took the seam of the test build: %v\n%s\n%s", err, stdout, stderr2)
		}
	})
}
