package registry

import (
	"bytes"
	"go/parser"
	"go/token"
	"path"
	"regexp"
)

// fileIsStatic evaluates ST-SUP-SP06 for one emitted file rendered for two
// declarations that differ in every input the component reads: the file is
// static when the two renders give the same bytes once the module path and
// the Go package name of each declaration are normalised. Normalising
// replaces only those two names, and nothing else, such as white space.
func fileIsStatic(first, second []byte, modules, packages [2]string) bool {
	return bytes.Equal(normaliseRender(first, modules[0], packages[0]), normaliseRender(second, modules[1], packages[1]))
}

// renderPackages gives the Go package name of one emitted file in each of its two renders, which fileIsStatic
// normalises: the name of the package clause of a Go file, and none for any other file or a Go file without one. The
// service name is not a package name: a file that differs only by the declared service name varies with the
// declaration and is not static, unless the service name is the file's package name.
func renderPackages(file string, renders [2][]byte) [2]string {
	var packages [2]string
	if path.Ext(file) != ".go" {
		return packages
	}
	for i, data := range renders {
		if parsed, err := parser.ParseFile(token.NewFileSet(), file, data, parser.PackageClauseOnly); err == nil {
			packages[i] = parsed.Name.Name
		}
	}
	return packages
}

// normaliseRender replaces the module path, then the package name as a whole
// identifier, with fixed markers.
func normaliseRender(data []byte, module, pkg string) []byte {
	if module != "" {
		data = bytes.ReplaceAll(data, []byte(module), []byte("\x00module\x00"))
	}
	if pkg != "" {
		data = regexp.MustCompile(`\b`+regexp.QuoteMeta(pkg)+`\b`).ReplaceAll(data, []byte("\x00package\x00"))
	}
	return data
}
