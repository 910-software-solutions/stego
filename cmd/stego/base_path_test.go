package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCommandsRejectAmbiguousBasePathsBeforeWriting(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC03-R01-T02 Checking a declaration whose base path is not literal writes nothing", func(t *testing.T) {
		for _, prefix := range []string{"/api/{id}/v1", "/api/../v1", "/api/%2f/v1", "/api?mode=x/v1", "/api\"x/v1", "/api\nx/v1", "/"} {
			t.Run(strconv.Quote(prefix), func(t *testing.T) {
				t.Parallel()
				assertCommandsRejectPathsBeforeWriting(t, "base_path: "+strconv.Quote(prefix)+"\n", "  widgets: {entity: Widget, operations: [read]}\n")
			})
		}
	})
}

func TestCommandsRejectCollectionRoutesBeforeWriting(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC03-R01-T03 Checking a declaration with an unsafe or conflicting collection route writes nothing", func(t *testing.T) {
		for _, prefix := range []string{"/items/{id}", "/items/%2f", "/items/../widgets", "/items\"next", "/items\nnext", "/openapi", "/{name}"} {
			t.Run(strconv.Quote(prefix), func(t *testing.T) {
				t.Parallel()
				assertCommandsRejectPathsBeforeWriting(t, "base_path: /api/v1\n", "  widgets: {entity: Widget, operations: [list], path_prefix: "+strconv.Quote(prefix)+"}\n")
			})
		}
		t.Run("wildcard conflict", func(t *testing.T) {
			t.Parallel()
			assertCommandsRejectPathsBeforeWriting(t, "base_path: /api/v1\n", "  first: {entity: Widget, operations: [list], path_prefix: '/owners/{left}/widgets'}\n  second: {entity: Widget, operations: [list], path_prefix: '/owners/{right}/widgets'}\n")
		})
	})
}

func TestCommandsRejectDiscoveryProbeCollisionsBeforeWriting(t *testing.T) {
	t.Parallel()
	t.Run("ST-DECL-UC03-R01-T04 Checking a declaration whose base path is a health probe route writes nothing", func(t *testing.T) {
		for _, prefix := range []string{"/livez", "/readyz"} {
			t.Run(prefix, func(t *testing.T) {
				t.Parallel()
				assertCommandsRejectPathsBeforeWriting(t, "base_path: "+prefix+"\n", "  widgets: {entity: Widget, operations: [read]}\n")
			})
		}
	})
}

// assertCommandsRejectPathsBeforeWriting runs validate, plan and apply with the stego binary in a new project
// folder with the settings of the project, so the tests that use it change neither the working directory nor the
// environment of the process and run in parallel. The error of each command is the text that stego prints after
// "error: " (pmRun).
func assertCommandsRejectPathsBeforeWriting(t *testing.T, base, collections string) {
	t.Helper()
	project := t.TempDir()
	env := []string{"STEGO_REGISTRY=" + shippedRegistry(t), "STEGO_MODULE=example.com/base-path", "STEGO_GO_VERSION=1.26.12"}
	files := map[string]string{
		"service.yaml": "kind: service\nname: base-path\narchetype: rest-crud\nlanguage: go\n" + base + "entities:\n  - name: Widget\n    fields:\n      - {name: label, type: string}\ncollections:\n" + collections,
		"out/main.go":  "existing output\n", ".stego/state.yaml": "last_applied: null\n",
		"go.mod": "module example.com/base-path\ngo 1.26.12\n", "go.sum": "",
	}
	for name, data := range files {
		if err := os.MkdirAll(filepath.Join(project, filepath.Dir(name)), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(project, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, command := range []string{"validate", "plan", "apply"} {
		if _, err := pmRun(t, project, env, command); err == nil || !strings.Contains(err.Error(), "validation failed") {
			t.Fatal(command, "accepted an invalid prefix", err)
		}
		for name, expected := range files {
			actual, err := os.ReadFile(filepath.Join(project, name))
			if err != nil || string(actual) != expected {
				t.Fatal(command, "changed project state", name, err)
			}
		}
	}
}
