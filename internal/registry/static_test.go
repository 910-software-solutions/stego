package registry

import "testing"

func TestEmittedFileIsStatic(t *testing.T) {
	t.Run("ST-SUP-SP06-T An emitted file is static only when two contrasting renders give the same bytes after the module path and the package name are normalised", func(t *testing.T) {
		modules := [2]string{"example.com/alpha/orders", "example.org/beta/tickets"}
		packages := [2]string{"orders", "tickets"}
		for _, pair := range []struct {
			name          string
			first, second string
			static        bool
		}{
			{"the same bytes", "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n", "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n", true},
			{"only the module path and the package name differ", "package orders\n\nimport \"example.com/alpha/orders/internal/store\"\n", "package tickets\n\nimport \"example.org/beta/tickets/internal/store\"\n", true},
			{"a line that a setting gives differs", "package orders\n\nconst retries = 3\n", "package tickets\n\nconst retries = 7\n", false},
			{"only a last newline differs", "package orders\n\nconst name = \"x\"\n", "package tickets\n\nconst name = \"x\"", false},
		} {
			if got := fileIsStatic([]byte(pair.first), []byte(pair.second), modules, packages); got != pair.static {
				t.Fatalf("%s: static %v, want %v", pair.name, got, pair.static)
			}
		}
	})

	// The package names normalised are those of the file's package clause in each render (renderPackages), not the
	// service name: a file whose package is fixed and that carries the declared service name varies (01a2797e,
	// otel-tracing's tracing/runtime.go), and a file whose package is the service is still static, as is a file with
	// a fixed package and fixed text.
	t.Run("ST-SUP-SP06-T The package name normalised is the package of the emitted file, not the service name", func(t *testing.T) {
		modules := [2]string{"example.com/alpha/orders", "example.org/beta/tickets"}
		for _, pair := range []struct {
			name, file    string
			first, second string
			static        bool
		}{
			{"a fixed package carries the service name", "tracing/runtime.go", "package tracing\n\nconst Service = \"orders\"\n", "package tracing\n\nconst Service = \"tickets\"\n", false},
			{"a table list from the entities", "internal/tenancy/isolation.go", "package tenancy\n\nvar Tables = []string{\"orders\"}\n", "package tenancy\n\nvar Tables = []string{\"tickets\"}\n", false},
			{"a file that is not Go carries the service name", "openapi.json", "{\"title\": \"orders ledger\"}\n", "{\"title\": \"tickets ledger\"}\n", false},
			{"the package is the service", "mod.go", "package orders\n\nimport _ \"example.com/alpha/orders/internal/store\"\n", "package tickets\n\nimport _ \"example.org/beta/tickets/internal/store\"\n", true},
			{"a fixed package and fixed text", "util.go", "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n", "package util\n\nfunc Max(a, b int) int { return max(a, b) }\n", true},
			{"a fixed file that is not Go", "package.json", "{\"name\": \"client\"}\n", "{\"name\": \"client\"}\n", true},
		} {
			renders := [2][]byte{[]byte(pair.first), []byte(pair.second)}
			if got := fileIsStatic(renders[0], renders[1], modules, renderPackages(pair.file, renders)); got != pair.static {
				t.Errorf("%s: static %v, want %v", pair.name, got, pair.static)
			}
		}
	})
}
