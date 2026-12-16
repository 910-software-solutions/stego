package postgresadapter

import (
	_ "embed"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

// privateChainTests are the helpers of ST-SUP-RC01-OC13-T01 for the module of the runtime data path: the search of an
// error chain for the marker, and stand-ins of a server that refuses or does not answer. The opener's own case of
// ST-SUP-RC01-OC13-T01 moved with the opener into registry/runtime/pgconn/pgadapter (01a27760-0cb1), with a copy of them.
//
//go:embed testdata/private_chain_test.go
var privateChainTests []byte

// privateRuntimeTests is the case of ST-SUP-RC01-OC13-T01 for the runtime library's connectors, which run in the
// module of TestGeneratedSchemaGeneration with TenantConfig (security review sec-46b, N1).
//
//go:embed testdata/private_runtime_test.go
var privateRuntimeTests []byte

func TestDatabasePeerValidation(t *testing.T) {
	ctx := basicContext()
	ctx.PeerNamespaces = map[string]string{"otel-tracing": "../invalid"}
	if err := new(Generator).ValidateContext(ctx); err == nil {
		t.Fatal("invalid telemetry namespace accepted")
	}
}

// Check the emitted source so new helper names also require validation.
func TestDatabaseReservedNames(t *testing.T) {
	ctx := basicContext()
	ctx.ModuleName = "example.com/dbprobe"
	ctx.PeerNamespaces = map[string]string{"otel-tracing": "tracing"}
	generated, err := generateDatabaseOpener(ctx)
	if err != nil {
		t.Fatal(err)
	}
	file, err := parser.ParseFile(token.NewFileSet(), generated.Path, generated.Bytes(), 0)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, declaration := range file.Decls {
		switch declaration := declaration.(type) {
		case *ast.FuncDecl:
			if declaration.Recv == nil {
				names = append(names, declaration.Name.Name)
			}
		case *ast.GenDecl:
			for _, spec := range declaration.Specs {
				switch spec := spec.(type) {
				case *ast.ImportSpec:
					name := ""
					if spec.Name != nil {
						name = spec.Name.Name
					} else {
						imported, err := strconv.Unquote(spec.Path.Value)
						if err != nil {
							t.Fatal(err)
						}
						name = path.Base(imported)
					}
					if name != "_" && name != "." {
						names = append(names, name)
					}
				case *ast.TypeSpec:
					names = append(names, spec.Name.Name)
				case *ast.ValueSpec:
					for _, name := range spec.Names {
						names = append(names, name.Name)
					}
				}
			}
		}
	}
	sort.Strings(names)
	if len(names) == 0 {
		t.Fatal("no database names found")
	}
	for _, name := range names {
		t.Run(name, func(t *testing.T) {
			candidate := ctx
			candidate.Entities = []types.Entity{{Name: name, Fields: []types.Field{{Name: "label", Type: types.FieldTypeString}}}}
			generator := new(Generator)
			if err := generator.ValidateContext(candidate); err == nil || !strings.Contains(err.Error(), "collides") {
				t.Fatalf("name %q must fail preflight: %v", name, err)
			}
			files, _, err := generator.Generate(candidate)
			if err == nil || !strings.Contains(err.Error(), "collides") || len(files) != 0 {
				t.Fatalf("name %q must fail before output: files=%d err=%v", name, len(files), err)
			}
		})
	}
}

func TestDatabasePoolWiring(t *testing.T) {
	t.Run("ST-SUP-RC01-OC41-T11 The adapter wiring names its own opener as the pool opener, and imports telemetry only with a tracing peer", func(t *testing.T) {
		for _, traced := range []bool{false, true} {
			ctx := basicContext()
			ctx.ModuleName = "example.com/pool"
			if traced {
				ctx.PeerNamespaces["otel-tracing"] = "tracing"
			}
			files, wiring, err := new(Generator).Generate(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if wiring.DatabaseOpener == nil || wiring.DatabaseOpener.Function != "OpenDatabase" || wiring.DatabaseOpener.Namespace != ctx.OutputNamespace {
				t.Fatal("pool factory missing from wiring")
			}
			source := string(findFile(t, files, ctx.OutputNamespace+"/database.go").Bytes())
			if strings.Contains(source, `"`+gen.TracingRuntimePackage+`"`) != traced {
				t.Fatal("optional telemetry import differs")
			}
			// The opener is the runtime library's, and it gets the database signal of the telemetry runtime only
			// with a tracing peer (01a27760-0cb1).
			want := "var databaseOptions = stegopgadapter.Options{}"
			if traced {
				want = "var databaseOptions = stegopgadapter.Options{Trace: telemetry.TraceDatabase}"
			}
			if !strings.Contains(source, want) || !strings.Contains(source, "return stegopgadapter.Open(dsn, databaseOptions)") {
				t.Fatalf("the opener does not give the runtime opener the options %q:\n%s", want, source)
			}
		}
	})
}
