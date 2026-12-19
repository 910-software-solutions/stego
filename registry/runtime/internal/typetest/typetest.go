// Package typetest supplies dependency types to tests that check Go source with go/types.
package typetest

import (
	"fmt"
	"go/importer"
	"go/token"
	"go/types"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
)

// One test binary checks one package. Ask the Go tool for its current build and
// dependencies once. Include imports of the tests, since the outside callers can
// use those packages too. Share only the paths to the compiler's export data.
var exports = sync.OnceValues(func() (map[string]string, error) {
	cmd := exec.Command("go", "list", "-mod=readonly", "-test", "-export", "-deps", "-f", "{{.ImportPath}}={{.Export}}", ".")
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("go list -export: %w", err)
	}
	files := make(map[string]string)
	for line := range strings.Lines(string(out)) {
		path, file, found := strings.Cut(strings.TrimSuffix(line, "\n"), "=")
		if !found || path == "" {
			return nil, fmt.Errorf("invalid go list output %q", line)
		}
		files[path] = file
	}
	return files, nil
})

// Importer gives each check its own importer and file positions. The test still
// parses and checks its source or outside caller. A failure to load a dependency
// must fail the test even when the test expects the caller to have a type error.
func Importer(t testing.TB, fset *token.FileSet) types.Importer {
	t.Helper()
	files, err := exports()
	if err != nil {
		t.Fatal(err)
	}
	return importer.ForCompiler(fset, "gc", func(path string) (io.ReadCloser, error) {
		file, err := os.Open(files[path])
		if err != nil {
			t.Errorf("open export data of %q: %v", path, err)
		}
		return file, err
	})
}
