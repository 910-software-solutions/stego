package grpcapplication_test

import (
	"os"
	"path"
	"strconv"
	"strings"
	"testing"

	"go/parser"
	"go/token"

	"github.com/910-software-solutions/stego/internal/generator/grpcapplication"
	"github.com/910-software-solutions/stego/internal/localtest"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestGeneratedTimestampConversions(t *testing.T) {
	t.Run("ST-SUP-RC07-OC11-T05 The process generator emits no transport code of its own in each output namespace", func(t *testing.T) {
		for _, namespace := range []string{"grpcapi", "rpc/provider"} {
			t.Run(namespace, func(t *testing.T) {
				// The timestamp conversion, the transport runtime and the stream header check are the runtime library's
				// package registry/runtime/grpc/transport (ST-SUP-RP22), and the process boundary and its health
				// monitor are its package registry/runtime/grpc/process (ST-SUP-RP23): the checks of the conversion
				// run there, once for every service.
				ctx := processContext(t)
				ctx.OutputNamespace = namespace
				ctx.Inputs["factory/rpc.go"] = []byte(strings.ReplaceAll(string(ctx.Inputs["factory/rpc.go"]), "out/grpcapi/", "out/"+namespace+"/"))
				files, _, err := new(grpcapplication.ProcessGenerator).Generate(ctx)
				if err != nil {
					t.Fatal(err)
				}
				var process []byte
				for _, f := range files {
					switch {
					case strings.HasPrefix(f.Path, path.Join(namespace, "transport")+"/"), f.Path == path.Join(namespace, "client/stream_headers.go"), f.Path == path.Join(namespace, "process/health.go"):
						t.Errorf("the process generator emits %s, which is the runtime library's code", f.Path)
					case f.Path == path.Join(namespace, "process/runtime.go"):
						process = f.Bytes()
					}
				}
				file, err := parser.ParseFile(token.NewFileSet(), "runtime.go", process, parser.ImportsOnly)
				if err != nil {
					t.Fatalf("the emitted process package does not parse: %v", err)
				}
				imports := map[string]bool{}
				for _, spec := range file.Imports {
					value, _ := strconv.Unquote(spec.Path.Value)
					imports[value] = true
				}
				for _, want := range []string{grpcapplication.TransportRuntimePackage, grpcapplication.ProcessRuntimePackage} {
					if !imports[want] {
						t.Errorf("the emitted process package does not import %s; it imports %v", want, imports)
					}
				}
			})
		}
	})
}
