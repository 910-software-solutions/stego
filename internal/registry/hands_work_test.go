package registry_test

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/registry"
)

// handsWorkComponent is a component of the small fixture registry, with its version and the hands_work_to entries
// given as name version pairs.
func handsWorkComponent(name, version string, hands ...string) string {
	text := "kind: component\nenvironment: []\nname: " + name + "\nversion: " + version + "\nstage: ga\nconfig: {}\nrequires: []\nprovides: []\nslots: []\n" +
		"architecture:\n  layer: handler\n  flow: Serves the test.\n  ports: {}\n"
	return text + handsWorkBlock(hands...)
}

// handsWorkBlock gives the hands_work_to block of name version pairs, or nothing for no pair.
func handsWorkBlock(hands ...string) string {
	if len(hands) == 0 {
		return ""
	}
	block := "hands_work_to:\n"
	for _, hand := range hands {
		name, version, _ := strings.Cut(hand, " ")
		block += "  - {name: " + name + ", version: " + version + "}\n"
	}
	return block
}

func writeHandsWorkFile(t *testing.T, file, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
}

// wantRefused fails the test unless err is a refusal that names each of wants.
func wantRefused(t *testing.T, err error, wants ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("the registry loaded; want it refused naming %q", wants)
	}
	for _, want := range wants {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("refusal %q does not name %q", err, want)
		}
	}
}

func TestHandsWorkToFixture(t *testing.T) {
	load := func(t *testing.T, storeVersion string, hands ...string) error {
		t.Helper()
		dir := t.TempDir()
		writeHandsWorkFile(t, filepath.Join(dir, "components", "store-a", "component.yaml"), handsWorkComponent("store-a", storeVersion))
		writeHandsWorkFile(t, filepath.Join(dir, "components", "api-a", "component.yaml"), handsWorkComponent("api-a", "2.0.0", hands...))
		_, err := registry.Load(dir)
		return err
	}
	t.Run("ST-SUP-INV21-T api-a 2.0.0 handing work to store-a 1.0.0 loads with store-a 1.0.0 and 1.2.0", func(t *testing.T) {
		for _, held := range []string{"1.0.0", "1.2.0"} {
			if err := load(t, held, "store-a 1.0.0"); err != nil {
				t.Errorf("with store-a %s: %v", held, err)
			}
		}
	})
	t.Run("ST-SUP-INV21-T api-a 2.0.0 handing work to store-a 2.0.0, which the registry holds only at 1.0.0, is refused", func(t *testing.T) {
		wantRefused(t, load(t, "1.0.0", "store-a 2.0.0"), "api-a 2.0.0", "store-a 2.0.0", "the registry holds store-a 1.0.0")
	})
	t.Run("ST-SUP-INV21-T api-a 2.0.0 handing work to store-z 0.1.0, which the registry does not hold, is refused", func(t *testing.T) {
		wantRefused(t, load(t, "1.0.0", "store-a 1.0.0", "store-z 0.1.0"), "api-a 2.0.0", "store-z 0.1.0", "does not hold store-z")
	})
	t.Run("ST-SUP-INV21-T a hands_work_to entry with no name, its own name, a name twice or a bad version is refused", func(t *testing.T) {
		for _, tc := range []struct {
			hands []string
			want  string
		}{
			{[]string{" 1.0.0"}, "an entry with no name"},
			{[]string{"api-a 1.0.0"}, "names the component itself"},
			{[]string{"store-a 1.0.0", "store-a 1.0.0"}, "names store-a twice"},
			{[]string{"store-a v1.0.0"}, `version "v1.0.0"`},
			{[]string{"store-a 1.0.0-rc.1"}, `version "1.0.0-rc.1"`},
		} {
			wantRefused(t, load(t, "1.0.0", tc.hands...), "api-a 2.0.0", tc.want)
		}
	})
}

// copyShippedRegistry copies the shipped common registry into a new folder.
func copyShippedRegistry(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "registry")
	if err := os.CopyFS(dir, os.DirFS(filepath.Join("..", "..", "registry"))); err != nil {
		t.Fatal(err)
	}
	return dir
}

var (
	versionLine   = regexp.MustCompile(`(?m)^version: .*$`)
	handsWorkList = regexp.MustCompile(`(?m)^hands_work_to:\n(?:  - .*\n)*`)
)

// setShippedComponent sets the version and the hands_work_to entries of a shipped component in the copy dir.
func setShippedComponent(t *testing.T, dir, name, version string, hands ...string) {
	t.Helper()
	file := filepath.Join(dir, "components", name, "component.yaml")
	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	text := handsWorkList.ReplaceAllString(string(data), "")
	text = versionLine.ReplaceAllString(text, "version: "+version)
	writeHandsWorkFile(t, file, strings.TrimRight(text, "\n")+"\n"+handsWorkBlock(hands...))
}

func TestHandsWorkToShipped(t *testing.T) {
	two := []string{"command 0.1.0", "query 0.1.0"}
	four := []string{"command 0.1.0", "query 0.1.0", "worker 0.1.0", "domain-probe 0.1.0"}
	versions := []struct{ name, version string }{
		{"http-application", "2.0.0"}, {"http-application", "3.0.0"}, {"grpc-application", "2.0.0"}, {"grpc-processes", "2.0.0"},
	}
	t.Run("ST-SUP-INV21-T the shipped registry loads, and each shipped version that takes work from its factory names its successors", func(t *testing.T) {
		reg, err := registry.Load(filepath.Join("..", "..", "registry"))
		if err != nil {
			t.Fatalf("the shipped registry was refused: %v", err)
		}
		for name, want := range map[string]int{"http-application": 2, "grpc-application": 4} {
			if got := len(reg.Component(name).HandsWorkTo); got != want {
				t.Errorf("the shipped %s names %d components in hands_work_to; want %d", name, got, want)
			}
		}
	})
	t.Run("ST-SUP-INV21-T each version that takes work from its factory and names no successor is refused, naming each missing name", func(t *testing.T) {
		for _, v := range versions {
			dir := copyShippedRegistry(t)
			setShippedComponent(t, dir, v.name, v.version)
			_, err := registry.Load(dir)
			wants := []string{v.name + " " + v.version, "does not name: command, query"}
			if v.name != "http-application" || v.version == "3.0.0" {
				wants[1] = "does not name: command, query, worker, domain-probe"
			}
			wantRefused(t, err, wants...)
		}
	})
	t.Run("ST-SUP-INV21-T http-application 2.0.0 naming command and query loads", func(t *testing.T) {
		dir := copyShippedRegistry(t)
		setShippedComponent(t, dir, "http-application", "2.0.0", two...)
		if _, err := registry.Load(dir); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ST-SUP-INV21-T a version that must name four successors and names only command and query is refused, naming worker and domain-probe", func(t *testing.T) {
		for _, v := range versions[1:] {
			dir := copyShippedRegistry(t)
			setShippedComponent(t, dir, v.name, v.version, two...)
			_, err := registry.Load(dir)
			wantRefused(t, err, v.name+" "+v.version, "does not name: worker, domain-probe")
		}
	})
	t.Run("ST-SUP-INV21-T a successor named below 0.1.0 is a missing name", func(t *testing.T) {
		dir := copyShippedRegistry(t)
		setShippedComponent(t, dir, "http-application", "2.0.0", "command 0.0.1", "query 0.1.0")
		_, err := registry.Load(dir)
		wantRefused(t, err, "http-application 2.0.0", "does not name: command")
	})
	t.Run("ST-SUP-INV21-T grpc-application 2.0.0 and grpc-processes 2.0.0 naming all four load", func(t *testing.T) {
		dir := copyShippedRegistry(t)
		setShippedComponent(t, dir, "grpc-application", "2.0.0", four...)
		setShippedComponent(t, dir, "grpc-processes", "2.0.0", four...)
		if _, err := registry.Load(dir); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("ST-SUP-INV21-T each version naming all four is refused while the registry holds no command component", func(t *testing.T) {
		for _, v := range versions {
			dir := copyShippedRegistry(t)
			setShippedComponent(t, dir, v.name, v.version, four...)
			if err := os.RemoveAll(filepath.Join(dir, "components", "command")); err != nil {
				t.Fatal(err)
			}
			_, err := registry.Load(dir)
			wantRefused(t, err, v.name+" "+v.version, "command 0.1.0 (the registry does not hold command)")
		}
	})
}
