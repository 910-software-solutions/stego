package compiler

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// runtimeModule is the module of the runtime library, which a generated service imports at the archetype's pin.
const runtimeModule = "github.com/910-software-solutions/stego/registry/runtime"

// grpcLibraries are the outside modules that the emitted gRPC runtime and its generated protobuf code may import:
// the gRPC library and the protobuf runtime, which the generated protobuf code needs.
var grpcLibraries = []string{"google.golang.org/grpc", "google.golang.org/protobuf"}

// factoryHooks are the hooks of the registration factory of grpc-application 1.x (runtime.go.tmpl before the store
// path was removed), through which hand-written code prepared the registrar, set a cleanup callback and kept resource
// state. Since grpc-application 2.7.0 no file that grpc-application emits defines or calls them; since 3.0.0 the
// transport runtime is the runtime library's package registry/runtime/grpc/transport, which keeps them for the
// hand-written application of a grpc-processes process.
var factoryHooks = []string{"PrepareRegistrar", "OnClose", "SetCleanupObservations", "ResourceVersion", "SetResourceVersion",
	"RetainedResourceRead", "SetResourceState"}

// factoryTypes are the registrar types behind the hooks, which the emitted runtime of grpc-application has no more.
var factoryTypes = []string{"preparedRegistrar", "resourceRegistrar"}

// importAllowed tells whether the emitted runtime may import path: the standard library (no dot in the first
// element), the generated output of the service, the runtime library or the gRPC and protobuf libraries.
func importAllowed(path string) bool {
	if !strings.Contains(strings.SplitN(path, "/", 2)[0], ".") {
		return true
	}
	for _, prefix := range append([]string{wiringModule + "/out", runtimeModule}, grpcLibraries...) {
		if path == prefix || strings.HasPrefix(path, prefix+"/") {
			return true
		}
	}
	return false
}

func TestGRPCRuntimeImports(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the stego binary")
	}
	t.Parallel()
	p := newGRPCProject(t, stegoBinary(t))
	p.stego("apply")
	t.Run("ST-SUP-RC07-OC18-T01 The emitted gRPC runtime imports no author package and has no hand-written registrar", func(t *testing.T) {
		folder := filepath.Join(p.dir, "out", "grpcapi")
		var files []string
		err := filepath.WalkDir(folder, func(name string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(name, ".go") {
				files = append(files, name)
			}
			return err
		})
		if err != nil || len(files) == 0 {
			t.Fatalf("the service has no emitted gRPC runtime in out/grpcapi: %v", err)
		}
		// The generated protobuf code that the runtime imports from the output is read too: it is emitted with it.
		read := map[string]bool{}
		fset := token.NewFileSet()
		var parse func(name string)
		parse = func(name string) {
			if read[name] || strings.HasSuffix(name, "_test.go") {
				return
			}
			read[name] = true
			file, err := parser.ParseFile(fset, name, nil, parser.SkipObjectResolution)
			if err != nil {
				t.Fatalf("parse %s: %v", name, err)
			}
			rel, _ := filepath.Rel(p.dir, name)
			for _, spec := range file.Imports {
				path, _ := strconv.Unquote(spec.Path.Value)
				if !importAllowed(path) {
					t.Errorf("%s imports %s, a package outside the generated output, the runtime library, the protobuf code and the standard library", rel, path)
				}
				if inner, ok := strings.CutPrefix(path, wiringModule+"/"); ok && strings.HasPrefix(inner, "out/") && strings.Contains(inner, "pb") {
					more, _ := filepath.Glob(filepath.Join(p.dir, filepath.FromSlash(inner), "*.go"))
					for _, m := range more {
						parse(m)
					}
				}
			}
			// No emitted file defines a hook of the 1.x factory or a registrar type behind one (grpc-application 2.7.0).
			for _, decl := range file.Decls {
				switch d := decl.(type) {
				case *ast.FuncDecl:
					if d.Recv == nil && slices.Contains(factoryHooks, d.Name.Name) {
						t.Errorf("%s defines %s at %s, a hook of the registration factory", rel, d.Name.Name, fset.Position(d.Pos()))
					}
				case *ast.GenDecl:
					for _, spec := range d.Specs {
						if ts, ok := spec.(*ast.TypeSpec); ok && slices.Contains(factoryTypes, ts.Name.Name) {
							t.Errorf("%s defines the type %s at %s, a registrar of the registration factory", rel, ts.Name.Name, fset.Position(ts.Pos()))
						}
					}
				}
			}
			ast.Inspect(file, func(n ast.Node) bool {
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				name := ""
				switch fun := call.Fun.(type) {
				case *ast.Ident:
					name = fun.Name
				case *ast.SelectorExpr:
					name = fun.Sel.Name
				}
				for _, hook := range factoryHooks {
					if name == hook {
						t.Errorf("%s calls %s at %s, a hook of the registration factory", rel, name, fset.Position(call.Pos()))
					}
				}
				return true
			})
		}
		for _, name := range files {
			parse(name)
		}
		if len(read) == 0 {
			t.Fatal("no file of the emitted gRPC runtime was read")
		}
		// The fills of the project, which the author writes, reach the gRPC runtime only through the command and
		// query runtimes: no emitted file of the gRPC runtime names a fill package.
		fills, _ := os.ReadDir(filepath.Join(p.dir, "fills"))
		if len(fills) == 0 {
			t.Fatal("the fixture has no fills, so the check proves nothing")
		}
	})
}
