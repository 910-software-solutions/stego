package registry

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// promoteTreeFiles lists every file and folder under a checkout, so a test can tell that a refused promotion left
// it as it was.
func promoteTreeFiles(t *testing.T, root string) []string {
	t.Helper()
	var names []string
	if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, _ := filepath.Rel(root, name)
		names = append(names, relative)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	slices.Sort(names)
	return names
}

// promoteFixtureCheckout writes a small common registry checkout with one component and gives its folder.
func promoteFixtureCheckout(t *testing.T, withComponents bool) string {
	t.Helper()
	root := t.TempDir()
	files := map[string]string{"common/types.proto": "syntax = \"proto3\";\n\npackage stego.common;\n"}
	if withComponents {
		files["components/store-a/component.yaml"] = "kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    store-port: inbound\nname: store-a\nversion: 1.0.0\nstage: ga\noutput_namespace: internal/store\nrequires: []\nprovides: [store-port]\nslots: []\n"
	}
	for name, data := range files {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// promotedLocalA is a promotion of local-a at alpha whose declaration is the given text.
func promotedLocalA(declaration string) *Promotion {
	return &Promotion{Component: "local-a", Sunset: "2099-01-01", Files: map[string][]byte{
		"components/local-a/component.yaml":          []byte(declaration),
		"components/local-a/templates/local.go.tmpl": []byte("package {{service}}\n"),
	}}
}

const promotedLocalADeclaration = "kind: component\nenvironment: []\narchitecture:\n  layer: handler\n  flow: Serves the test.\n  ports:\n    local-port: inbound\nname: local-a\nversion: 0.1.0\nstage: alpha\nsunset: 2099-01-01\noutput_namespace: internal/local\nconfig:\n  enabled:\n    type: bool\nrequires: []\nprovides: [local-port]\nslots: []\n"

func TestWritePromotionLeavesARefusedCheckout(t *testing.T) {
	t.Run("ST-SUP-UC06-R03-T02 A promotion that the checkout refuses leaves it as it was, with no new folder", func(t *testing.T) {
		digest := func(files map[string][]byte, name string) (string, error) { return "sha256:local", nil }
		for _, variant := range []struct {
			name       string
			components bool
			promotion  *Promotion
			digest     func(map[string][]byte, string) (string, error)
			naming     string
		}{
			{"the copy does not load", true, promotedLocalA(strings.Replace(promotedLocalADeclaration, "kind: component\n", "kind: componentx\n", 1)), digest, "does not load"},
			{"the copy overlaps a component of the checkout", true, promotedLocalA(strings.Replace(promotedLocalADeclaration, "internal/local", "internal/store", 1)), digest, "alternative_to"},
			{"the copy loads with another digest", true, promotedLocalA(promotedLocalADeclaration), func(map[string][]byte, string) (string, error) { return "sha256:moved", nil }, "not its digest sha256:local"},
			{"the checkout has no components folder", false, promotedLocalA(promotedLocalADeclaration), digest, "holds no components folder"},
		} {
			root := promoteFixtureCheckout(t, variant.components)
			before := promoteTreeFiles(t, root)
			err := WritePromotion(root, variant.promotion, variant.digest, "sha256:local")
			if err == nil || !strings.Contains(err.Error(), variant.naming) {
				t.Fatalf("%s: WritePromotion gave %v, want a refusal naming %q", variant.name, err, variant.naming)
			}
			if after := promoteTreeFiles(t, root); !slices.Equal(after, before) {
				t.Fatalf("%s: the refused promotion changed the checkout:\n%v\nwant:\n%v", variant.name, after, before)
			}
		}
		// The same promotion is written when the checkout loads it with its digest.
		root := promoteFixtureCheckout(t, true)
		if err := WritePromotion(root, promotedLocalA(promotedLocalADeclaration), digest, "sha256:local"); err != nil {
			t.Fatalf("WritePromotion refused a promotion that loads: %v", err)
		}
		if _, err := os.Stat(filepath.Join(root, "components", "local-a", "templates", "local.go.tmpl")); err != nil {
			t.Fatal(err)
		}
	})
}
