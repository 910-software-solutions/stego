package registry

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The unit tests of the release record and the bypass marks of the registry authoring commands (ST-SUP-UC01), for
// the cases of the review sec-78 that the tests through the stego binary do not reach.

func TestReleaseRecordVersionRule(t *testing.T) {
	t.Run("ST-SUP-UC01-R03-T07 A release record whose versions are not major.minor.patch, held twice or out of order is refused when it loads", func(t *testing.T) {
		record := func(versions ...string) string {
			text := "kind: releases\ncomponent: store-a\nreleases:\n"
			for _, version := range versions {
				text += "  - version: " + version + "\n    emitted:\n      first:internal/store/store.go: sha256:00\n"
			}
			return text
		}
		if parsed, err := parseReleaseRecord([]byte(record("1.0.0", "1.0.5", "1.1.0")), "releases.yaml", "store-a"); err != nil || len(parsed.Releases) != 3 {
			t.Fatalf("an ordered record is refused: %v", err)
		}
		for _, bad := range []struct {
			versions []string
			word     string
		}{
			{[]string{"1.0.0-rc1"}, "1.0.0-rc1"},
			{[]string{"1.0.0+b"}, "1.0.0+b"},
			{[]string{"1.0"}, "1.0"},
			{[]string{"01.0.0"}, "01.0.0"},
			{[]string{"1.0.0", "1.0.0"}, "1.0.0 after 1.0.0"},
			{[]string{"1.1.0", "1.0.5"}, "1.0.5 after 1.1.0"},
		} {
			_, err := parseReleaseRecord([]byte(record(bad.versions...)), "releases.yaml", "store-a")
			if err == nil || !strings.Contains(err.Error(), bad.word) {
				t.Fatalf("the record of %v is not refused naming %q: %v", bad.versions, bad.word, err)
			}
		}
		for _, version := range []string{"1.0.0-rc1", "1.0.0+b", "1.0", "v1.0.0"} {
			if ReleaseVersion(version) {
				t.Fatalf("the version rule takes %s", version)
			}
		}
	})
}

func TestBypassMarksOfContracts(t *testing.T) {
	t.Run("ST-SUP-UC01-R07-T04 The bypass mark of a slot input is found in each form of a contract, and a contract that does not parse is refused", func(t *testing.T) {
		long := "// " + strings.Repeat("x", 70*1024) + "\n"
		component := &Component{Name: "bypass-a", Slots: []SlotDefinition{{Name: "check"}}}
		for _, form := range []struct{ name, contract string }{
			{"an outer field after a nested message", "syntax = \"proto3\";\nmessage A {\n  message B {\n    int32 inner = 1;\n  }\n  bool skip_check = 2; // stego:bypass\n}\n"},
			{"a block comment", "syntax = \"proto3\";\nmessage A {\n  /* stego:bypass */\n  bool skip_check = 1;\n}\n"},
			{"a brace on the next line", "syntax = \"proto3\";\nmessage A\n{\n  bool skip_check = 1; // stego:bypass\n}\n"},
			{"a message on one line", "syntax = \"proto3\";\nmessage A { bool skip_check = 1; /* stego:bypass */ }\n"},
			{"a field after a line longer than 64 KiB", "syntax = \"proto3\";\n" + long + "message A {\n  bool skip_check = 1; // stego:bypass\n}\n"},
			{"a map field", "syntax = \"proto3\";\nmessage A {\n  // stego:bypass\n  map<string, bool> skip_check = 1;\n}\n"},
		} {
			marks, unread := BypassMarks(component, map[string][]byte{"check": []byte(form.contract)})
			if !slices.Equal(marks, []string{"the input skip_check of the slot check"}) || len(unread) != 0 {
				t.Fatalf("%s: marks %q, faults %q", form.name, marks, unread)
			}
		}
		marks, unread := BypassMarks(component, map[string][]byte{"check": []byte("syntax = \"proto3\";\nmessage A {\n  bool skip_check = 1;\n  string entity = 2;\n}\n")})
		if len(marks) != 0 || len(unread) != 0 {
			t.Fatalf("an unmarked contract gives marks %q, faults %q", marks, unread)
		}
		for _, contract := range []map[string][]byte{{"check": []byte("message A { bool = ; }\n")}, {}} {
			_, unread := BypassMarks(component, contract)
			if len(unread) != 1 || !strings.Contains(unread[0], "the slot check") {
				t.Fatalf("a contract that cannot be read gives no fault naming the slot: %q", unread)
			}
		}
	})
}

func TestWriteReleaseStaysInTheCheckout(t *testing.T) {
	t.Run("ST-SUP-UC01-R03-T08 The release record is written inside the component's folder of the checked snapshot, keeping the file mode", func(t *testing.T) {
		record := &ReleaseRecord{Kind: "releases", Component: "store-a", Releases: []Release{{Version: "1.0.0", Emitted: map[string]string{"first:internal/store/store.go": "sha256:00"}}}}
		root := writeRegistryFolder(t, inv01CommonFiles())
		reg, err := LoadDirectories(root)
		if err != nil {
			t.Fatal(err)
		}
		declaration := filepath.Join(root, "components", "store-a", "component.yaml")
		if err := os.Chmod(declaration, 0o640); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, root, record); err != nil {
			t.Fatal(err)
		}
		if info, err := os.Stat(declaration); err != nil || info.Mode().Perm() != 0o640 {
			t.Fatalf("the mode of component.yaml is not kept: %v %v", info.Mode(), err)
		}
		if _, err := os.Stat(filepath.Join(root, "components", "store-a", ReleaseFile)); err != nil {
			t.Fatalf("no release record written: %v", err)
		}
		// A component.yaml that changed after the check is refused, and nothing is written.
		changed := writeRegistryFolder(t, inv01CommonFiles())
		reg, err = LoadDirectories(changed)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(changed, "components", "store-a", "component.yaml"), []byte(inv01CommonFiles()["components/store-a/component.yaml"]+"# edited\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, changed, record); err == nil || !strings.Contains(err.Error(), "changed after it was checked") {
			t.Fatalf("a changed component.yaml is not refused: %v", err)
		}
		if _, err := os.Stat(filepath.Join(changed, "components", "store-a", ReleaseFile)); err == nil {
			t.Fatal("a release record is written for a changed component.yaml")
		}
		// A component folder that is a link out of the checkout is refused, and nothing is written outside.
		linked := writeRegistryFolder(t, inv01CommonFiles())
		reg, err = LoadDirectories(linked)
		if err != nil {
			t.Fatal(err)
		}
		outside := t.TempDir()
		if err := os.WriteFile(filepath.Join(outside, "component.yaml"), []byte(inv01CommonFiles()["components/store-a/component.yaml"]), 0o600); err != nil {
			t.Fatal(err)
		}
		folder := filepath.Join(linked, "components", "store-a")
		if err := os.RemoveAll(folder); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(outside, folder); err != nil {
			t.Fatal(err)
		}
		if err := WriteRelease(reg, linked, record); err == nil || !strings.Contains(err.Error(), "symbolic link") {
			t.Fatalf("a linked component folder is not refused: %v", err)
		}
		if entries, _ := os.ReadDir(outside); len(entries) != 1 {
			t.Fatalf("the refused write left files outside the checkout: %v", entries)
		}
	})
}
