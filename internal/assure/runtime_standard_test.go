package assure

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The tests of the rules of ST-STD-RUNTIME (the runtime library), of ST-STD-TRUST-R05 (delivery to a GitOps tool)
// and of ST-STD-TXN-R14 (rows are owned by the lock that claimed them). Each reads the Go files of the tree at HEAD
// that are not test files and not under a testdata folder, so run them with -count=1 after a commit.

// runtimeModule is the folder of the runtime library's Go module.
const runtimeModule = "registry/runtime"

// connectorPackage is the one package of the runtime module that may import a database driver (ST-STD-RUNTIME-R06).
const connectorPackage = runtimeModule + "/pgconn"

// sourceFile is a Go file that is not a test file, parsed.
type sourceFile struct {
	name string
	data []byte
	file *ast.File
}

// goSources parses each Go file of the tree under the folder that is not a test file and not under a testdata
// folder. A file that does not parse fails the test.
func goSources(t *testing.T, tree Tree, folder string) []sourceFile {
	t.Helper()
	var files []sourceFile
	for _, name := range tree.paths() {
		if !strings.HasPrefix(name, folder+"/") || path.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") || strings.Contains(name, "/testdata/") {
			continue
		}
		data, _ := tree.File(name)
		file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.ImportsOnly|parser.ParseComments)
		if err != nil {
			t.Fatalf("%s does not parse: %v", name, err)
		}
		full, err := parser.ParseFile(token.NewFileSet(), name, data, parser.SkipObjectResolution)
		if err == nil {
			file = full
		}
		files = append(files, sourceFile{name: name, data: data, file: file})
	}
	if len(files) == 0 {
		t.Fatalf("the tree holds no Go source file under %s", folder)
	}
	return files
}

// importsOf gives the import paths of the file.
func importsOf(file *ast.File) []string {
	var paths []string
	for _, spec := range file.Imports {
		if value, err := strconv.Unquote(spec.Path.Value); err == nil {
			paths = append(paths, value)
		}
	}
	return paths
}

// internalRegistration is the form of the one init that ST-STD-RUNTIME-R01 admits: a call of Register of an
// internal package of the runtime module, which gives that package a setter or an accessor of the registering
// package's own type, so a test of the module can reach a field that the code a service generates cannot set. It
// registers nothing by name, struct tag or a service's value.
func internalRegistration(function *ast.FuncDecl, imports map[string]string) bool {
	if function.Body == nil || len(function.Body.List) != 1 {
		return false
	}
	statement, ok := function.Body.List[0].(*ast.ExprStmt)
	if !ok {
		return false
	}
	call, ok := statement.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Register" {
		return false
	}
	pkg, ok := selector.X.(*ast.Ident)
	return ok && strings.HasPrefix(imports[pkg.Name], "github.com/910-software-solutions/stego/registry/runtime/internal/")
}

// tableFill is the other form of init that ST-STD-RUNTIME-R01 admits: one loop that fills a package-level map from
// a string constant of the file, such as the reserved words of PostgreSQL. It reads no name of a service.
func tableFill(function *ast.FuncDecl) bool {
	if function.Body == nil || len(function.Body.List) != 1 {
		return false
	}
	loop, ok := function.Body.List[0].(*ast.RangeStmt)
	if !ok {
		return false
	}
	call, ok := loop.X.(*ast.CallExpr)
	if !ok {
		return false
	}
	selector, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || selector.Sel.Name != "Fields" || len(call.Args) != 1 {
		return false
	}
	_, literal := call.Args[0].(*ast.BasicLit)
	return literal
}

// processGlobals are the registries and the settings of the whole process that a library must not use on its own:
// the default HTTP mux, client and transport, the default logger and its output, the local time zone, the database
// driver and gob registries, the global providers and logger of OpenTelemetry, the default resolver, the
// environment, the working folder, the file mode mask, the MIME types, the runtime's limits and signals (review of
// PR #504, M4 and N4). The flag package outside
// a FlagSet of its own is one too.
var processGlobals = map[string]bool{
	"net/http.Handle": true, "net/http.HandleFunc": true, "net/http.DefaultServeMux": true, "net/http.DefaultClient": true,
	"net/http.DefaultTransport": true, "net.DefaultResolver": true,
	"log/slog.SetDefault": true, "log/slog.Default": true, "log/slog.SetLogLoggerLevel": true, "log.SetOutput": true, "log.SetFlags": true,
	"log.SetPrefix": true, "log.Default": true, "time.Local": true,
	"database/sql.Register": true, "encoding/gob.Register": true, "encoding/gob.RegisterName": true,
	"go.opentelemetry.io/otel.SetTracerProvider": true, "go.opentelemetry.io/otel.SetMeterProvider": true,
	"go.opentelemetry.io/otel.SetTextMapPropagator": true, "go.opentelemetry.io/otel.SetErrorHandler": true,
	"go.opentelemetry.io/otel.SetLogger": true, "go.opentelemetry.io/otel/log/global.SetLoggerProvider": true,
	"os.Setenv": true, "os.Unsetenv": true, "os.Clearenv": true, "os.Chdir": true, "os.Umask": true, "mime.AddExtensionType": true, "os/signal.Notify": true,
	"os/signal.Ignore": true, "os/signal.Reset": true, "expvar.Publish": true, "runtime.GOMAXPROCS": true,
	"runtime/debug.SetGCPercent": true, "runtime/debug.SetMemoryLimit": true, "runtime/debug.SetMaxThreads": true,
	"runtime/debug.SetMaxStack": true, "runtime/debug.SetPanicOnFault": true, "runtime/debug.SetTraceback": true,
}

// admittedGlobals are the uses of a setting of the whole process that ST-STD-RUNTIME-R01 admits, by file and name,
// each for its reason. A new use fails the test.
//   - service.UseJSONLog sets the default logger when the generated NewService and Migrate call it, and reads it.
//   - sealed reads GOMAXPROCS(0), which changes nothing, to size its pool of hash slots. Only a call with the
//     literal 0 is admitted: another argument changes the process (review of PR #504, N2).
//   - kafkaoutbox reads the default resolver to look up a broker's addresses, and changes nothing.
var admittedGlobals = map[string][]string{
	runtimeModule + "/service/service.go":                {"log/slog.SetDefault", "log/slog.Default"},
	runtimeModule + "/sealed/compare.go":                 {"runtime.GOMAXPROCS"},
	runtimeModule + "/outbox/kafkaoutbox/destination.go": {"net.DefaultResolver"},
}

// admittedGlobal tells if the use is one of admittedGlobals. A use of runtime.GOMAXPROCS is admitted only as a call
// whose one argument is the literal 0, which reads the setting and changes nothing.
func admittedGlobal(source sourceFile, name string, call *ast.CallExpr) bool {
	if name == "runtime.GOMAXPROCS" {
		if call == nil || len(call.Args) != 1 {
			return false
		}
		literal, ok := call.Args[0].(*ast.BasicLit)
		if !ok || literal.Kind != token.INT || literal.Value != "0" {
			return false
		}
	}
	return slices.Contains(admittedGlobals[source.name], name)
}

// assignedSelectors gives each selector pkg.Name of an imported package on the left side of an assignment or an
// increment in the file, and each such selector that a field or an index of the left side starts from: a library
// that writes a variable of another package changes it for the whole process (review of PR #504, M4).
func assignedSelectors(file *ast.File, imports map[string]string) []string {
	var names []string
	var root func(expr ast.Expr) *ast.SelectorExpr
	root = func(expr ast.Expr) *ast.SelectorExpr {
		switch e := expr.(type) {
		case *ast.SelectorExpr:
			if pkg, ok := e.X.(*ast.Ident); ok && imports[pkg.Name] != "" {
				return e
			}
			return root(e.X)
		case *ast.IndexExpr:
			return root(e.X)
		case *ast.StarExpr:
			return root(e.X)
		case *ast.ParenExpr:
			return root(e.X)
		case *ast.TypeAssertExpr:
			return root(e.X)
		case *ast.CallExpr:
			return root(e.Fun)
		}
		return nil
	}
	add := func(expr ast.Expr) {
		if selector := root(expr); selector != nil {
			names = append(names, imports[selector.X.(*ast.Ident).Name]+"."+selector.Sel.Name)
		}
	}
	ast.Inspect(file, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.AssignStmt:
			if n.Tok != token.DEFINE {
				for _, left := range n.Lhs {
					add(left)
				}
			}
		case *ast.IncDecStmt:
			add(n.X)
		}
		return true
	})
	return names
}

// frameworkFaults gives each fault of ST-STD-RUNTIME-R01 in the runtime module: an init that is not one of the two
// admitted forms, a dot import, which hides what the file uses, a read of a struct tag, a lookup of a type or a
// function by name (plugin, reflect), a use of a registry or a setting of the whole process, and an assignment to a
// variable of another package (review of PR #504, M4).
func frameworkFaults(files []sourceFile) []string {
	var faults []string
	for _, source := range files {
		imports := map[string]string{}
		for _, spec := range source.file.Imports {
			value, _ := strconv.Unquote(spec.Path.Value)
			name := path.Base(value)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			if name == "." {
				faults = append(faults, fmt.Sprintf("%s imports %s with a dot, so the test cannot see what it uses", source.name, value))
				continue
			}
			imports[name] = value
		}
		for _, value := range importsOf(source.file) {
			if value == "plugin" || value == "expvar" {
				faults = append(faults, fmt.Sprintf("%s imports %s, which registers or discovers by name", source.name, value))
			}
		}
		for _, name := range assignedSelectors(source.file, imports) {
			faults = append(faults, fmt.Sprintf("%s assigns to %s, a variable of another package, which changes it for the whole process", source.name, name))
		}
		// calls maps each selector that is the function of a call to that call, so the admitted list can read its
		// arguments.
		calls := map[*ast.SelectorExpr]*ast.CallExpr{}
		ast.Inspect(source.file, func(node ast.Node) bool {
			if call, ok := node.(*ast.CallExpr); ok {
				if selector, ok := call.Fun.(*ast.SelectorExpr); ok {
					calls[selector] = call
				}
			}
			return true
		})
		ast.Inspect(source.file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.FuncDecl:
				if n.Recv == nil && n.Name.Name == "init" && !internalRegistration(n, imports) && !tableFill(n) {
					faults = append(faults, fmt.Sprintf("%s has an init that registers or discovers something", source.name))
				}
			case *ast.SelectorExpr:
				if pkg, ok := n.X.(*ast.Ident); ok {
					imported := imports[pkg.Name]
					name := imported + "." + n.Sel.Name
					if processGlobals[name] || imported == "flag" && !slices.Contains([]string{"NewFlagSet", "ContinueOnError", "ExitOnError", "PanicOnError", "FlagSet", "ErrHelp", "Value", "Flag"}, n.Sel.Name) {
						if !admittedGlobal(source, name, calls[n]) {
							faults = append(faults, fmt.Sprintf("%s uses %s, a registry or a setting of the whole process", source.name, name))
						}
					}
				}
				if n.Sel.Name == "Tag" || n.Sel.Name == "Lookup" && strings.Contains(fmt.Sprint(n.X), "Tag") {
					faults = append(faults, fmt.Sprintf("%s reads a struct tag", source.name))
				}
			}
			return true
		})
	}
	return faults
}

// driverImport tells if an import path is a database driver or its connection package.
var driverImport = regexp.MustCompile(`^(github\.com/jackc/pgx(/v[0-9]+)?(/|$)|github\.com/lib/pq$|github\.com/go-sql-driver/|github\.com/mattn/go-sqlite3$|modernc\.org/sqlite$)`)

// A store transaction that a function of the runtime module takes: a parameter whose type names Tx, other than
// *sql.Tx, an interface that the package declares, or a type of the module's own packages.
func foreignTransactions(files []sourceFile) []string {
	var faults []string
	for _, source := range files {
		imports := map[string]string{}
		for _, spec := range source.file.Imports {
			value, _ := strconv.Unquote(spec.Path.Value)
			name := path.Base(value)
			if spec.Name != nil {
				name = spec.Name.Name
			}
			imports[name] = value
		}
		for _, decl := range source.file.Decls {
			function, ok := decl.(*ast.FuncDecl)
			if !ok || !function.Name.IsExported() || function.Type.Params == nil {
				continue
			}
			for _, field := range function.Type.Params.List {
				expr := field.Type
				if star, ok := expr.(*ast.StarExpr); ok {
					expr = star.X
				}
				selector, ok := expr.(*ast.SelectorExpr)
				if !ok {
					continue
				}
				pkg, ok := selector.X.(*ast.Ident)
				if ok && strings.HasSuffix(selector.Sel.Name, "Tx") && driverImport.MatchString(imports[pkg.Name]) {
					faults = append(faults, fmt.Sprintf("%s: %s takes the transaction %s.%s of a driver, not *sql.Tx", source.name, function.Name.Name, pkg.Name, selector.Sel.Name))
				}
			}
		}
	}
	return faults
}

// driverFaults gives each fault of ST-STD-RUNTIME-R06 in the runtime module: a file outside the connector package
// that imports a database driver, and an exported function that takes the transaction type of a driver.
func driverFaults(files []sourceFile, admitted func(name, imported string) bool) []string {
	var faults []string
	for _, source := range files {
		for _, imported := range importsOf(source.file) {
			if driverImport.MatchString(imported) && !admitted(source.name, imported) {
				faults = append(faults, fmt.Sprintf("%s imports the database driver package %s outside %s", source.name, imported, connectorPackage))
			}
		}
	}
	return append(faults, foreignTransactions(files)...)
}

// libraryFiles gives the Go source files of the runtime library: those of the runtime module, apart from its test
// harnesses pgtest and kafkatest, which are tooling (ST-SUP-TOOL14, ST-SUP-TOOL15) that only tests import.
func libraryFiles(t *testing.T, tree Tree) []sourceFile {
	t.Helper()
	return slices.DeleteFunc(goSources(t, tree, runtimeModule), func(source sourceFile) bool {
		return strings.HasPrefix(source.name, runtimeModule+"/internal/pgtest/") || strings.HasPrefix(source.name, runtimeModule+"/kafkatest/")
	})
}

func TestRuntimeLibraryStandard(t *testing.T) {
	_, tree := readHead(t)
	files := libraryFiles(t, tree)

	t.Run("ST-STD-RUNTIME-R01-T01 The runtime library registers and discovers nothing by name, struct tag or init", func(t *testing.T) {
		report(t, "ST-STD-RUNTIME-R01", frameworkFaults(files))
	})

	t.Run("ST-STD-RUNTIME-R02-T01 No file of the runtime library imports reflect or unsafe", func(t *testing.T) {
		var faults []string
		for _, source := range files {
			for _, imported := range importsOf(source.file) {
				if imported == "reflect" || imported == "unsafe" {
					faults = append(faults, fmt.Sprintf("%s imports %s", source.name, imported))
				}
			}
		}
		report(t, "ST-STD-RUNTIME-R02", faults)
	})

	t.Run("ST-STD-RUNTIME-R06-T01 Only the connector package of the runtime library imports a database driver", func(t *testing.T) {
		report(t, "ST-STD-RUNTIME-R06", driverFaults(files, func(name, _ string) bool {
			return path.Dir(name) == connectorPackage || strings.HasPrefix(path.Dir(name), connectorPackage+"/")
		}))
	})
}

// importNames gives the name by which the file refers to each import path: its alias, or its last element.
func importNames(file *ast.File) map[string]string {
	names := map[string]string{}
	for _, spec := range file.Imports {
		value, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(value)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		names[name] = value
	}
	return names
}

// gitopsImports are the imports that a file of the delivery package may have: the standard library's text,
// encoding, data and error packages, the YAML package, and the application build. Each other import fails the test,
// so a network, process, gRPC, Kubernetes, Argo CD or TLS client is never in the package (review of PR #504, M2).
// net/url parses addresses. net and appbuild can also reach the network, so only the names of gitopsNames are
// admitted from them.
var gitopsImports = map[string]bool{
	"bytes": true, "errors": true, "fmt": true, "io": true, "maps": true, "math": true, "net": true, "net/url": true,
	"path": true, "regexp": true, "slices": true, "sort": true, "strconv": true, "strings": true, "time": true,
	"unicode": true, "unicode/utf8": true, "gopkg.in/yaml.v3": true, "github.com/910-software-solutions/stego/internal/appbuild": true,
}

// gitopsNames are the only names that a file of the delivery package may use from an admitted import that can
// also reach the network or run a command: from net, the parse of a host and a port; from appbuild, the pins of the
// application build. Each other name of these packages fails the test, such as net.Dial, net.ListenTCP or
// appbuild.Download (review of PR #504, M2 and N1).
var gitopsNames = map[string][]string{
	"net": {"SplitHostPort"},
	"github.com/910-software-solutions/stego/internal/appbuild": {"GoVersion", "BuildFlags", "BuildEnvironment"},
}

// gitopsReads are the functions of package os and io/ioutil that read the environment or a file. A file of the
// delivery package must not refer to one, as a call or as a value (os.Expand(text, os.Getenv)).
var gitopsReads = map[string]bool{"os.Getenv": true, "os.LookupEnv": true, "os.Environ": true, "os.ExpandEnv": true,
	"os.Expand": true, "os.ReadFile": true, "os.Open": true, "os.OpenFile": true, "os.ReadDir": true, "os.DirFS": true,
	"os.UserHomeDir": true, "os.UserConfigDir": true, "io/ioutil.ReadFile": true, "io/ioutil.ReadDir": true}

// gitopsFaults gives each fault of ST-STD-TRUST-R05 in a file of the package that delivers to a GitOps tool: an
// import that gitopsImports does not admit, a dot import, a name of net or appbuild that gitopsNames does not admit,
// and a reference to a function that reads the environment or a file, where a credential of the tool would be
// (review of PR #504, L6, M2 and N1). The adapter writes its files; the caller reads the declaration and passes its values.
func gitopsFaults(source sourceFile) []string {
	var faults []string
	for _, spec := range source.file.Imports {
		imported, _ := strconv.Unquote(spec.Path.Value)
		if spec.Name != nil && spec.Name.Name == "." {
			faults = append(faults, fmt.Sprintf("%s imports %s with a dot, so the test cannot see what it calls", source.name, imported))
		}
		if !gitopsImports[imported] {
			faults = append(faults, fmt.Sprintf("%s imports %s, which the delivery package may not import: it can call the tool or the cluster, or read a credential", source.name, imported))
		}
	}
	names := importNames(source.file)
	ast.Inspect(source.file, func(node ast.Node) bool {
		selector, ok := node.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		if pkg, ok := selector.X.(*ast.Ident); ok {
			name := names[pkg.Name] + "." + selector.Sel.Name
			if gitopsReads[name] {
				faults = append(faults, fmt.Sprintf("%s refers to %s, which reads the environment or a file where a credential of the tool would be", source.name, name))
			}
			if admitted, held := gitopsNames[names[pkg.Name]]; held && !slices.Contains(admitted, selector.Sel.Name) {
				faults = append(faults, fmt.Sprintf("%s refers to %s, which the delivery package may not use: only %s of that package is admitted", source.name, name, strings.Join(admitted, ", ")))
			}
		}
		return true
	})
	return faults
}

// gitopsAdapter is the technical record of the adapter that delivers to Argo CD (ST-INT03).
const gitopsAdapter = "ST-INT03-AD"

func TestGitOpsDeliveryWritesFilesOnly(t *testing.T) {
	spec, tree := readHead(t)
	var adapter string
	for _, record := range spec.Technical {
		if record.ID == gitopsAdapter {
			adapter = record.File
		}
	}
	if adapter == "" {
		t.Fatalf("the spec at HEAD has no adapter %s with a file", gitopsAdapter)
	}
	t.Run("ST-STD-TRUST-R05-T01 The Argo CD adapter writes files and calls no API, runs no command and reads no credential", func(t *testing.T) {
		// The adapter's file can call each function of its package, so the test reads each Go file of the package
		// that is not a test file (review of PR #504, M2).
		var faults []string
		if _, held := tree.File(adapter); !held {
			faults = append(faults, adapter+" is not in the tree")
		}
		read := 0
		for _, source := range goSources(t, tree, path.Dir(adapter)) {
			if path.Dir(source.name) != path.Dir(adapter) {
				continue
			}
			read++
			faults = append(faults, gitopsFaults(source)...)
		}
		if read < 2 {
			faults = append(faults, fmt.Sprintf("the test reads %d file of the package of %s, so it does not read the whole package", read, adapter))
		}
		report(t, "ST-STD-TRUST-R05", faults)
	})
}

// consoleSink is the variable that turns the console sink of the domain probes on (ST-SUP-RP12-LC16).
const consoleSink = "STEGO_PROBE_CONSOLE"

// deliveryStanzaFor is a delivery stanza for Argo CD that the test adds to the declaration of an example, so that
// stego apply writes the GitOps object as well as the Kubernetes base.
func deliveryStanzaFor(service string) string {
	return "\ndelivery:\n  argocd:\n    project: " + service + "\n" +
		"    source: {repo: https://git.example/" + service + ".git, path: deploy/base}\n" +
		"    environments: {repo: https://git.example/platform.git, revision: main, path: environments/" + service + "/*.yaml}\n"
}

// runIn runs the program in the folder with the environment added, and fails the test when it fails.
func runIn(t *testing.T, dir string, env []string, program string, args ...string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, program, args...)
	command.Dir = dir
	command.Env = append(os.Environ(), env...)
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("%s %s in %s: %v\n%s", program, strings.Join(args, " "), dir, err, output)
	}
}

// generatedDeployFiles writes the tree at HEAD to a temporary folder, builds stego from it, and runs stego apply on
// a copy of each example with a delivery stanza for Argo CD. It gives each file that apply writes under deploy/base,
// deploy/components and deploy/argocd, whatever its extension, by its path under examples (review of PR #504, M3).
func generatedDeployFiles(t *testing.T) map[string][]byte {
	t.Helper()
	root, err := RepositoryRoot(".")
	if err != nil {
		t.Fatal(err)
	}
	source := filepath.Join(t.TempDir(), "stego")
	if err := os.Mkdir(source, 0o700); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(t.TempDir(), "head.tar")
	runIn(t, root, nil, "git", "archive", "--output", archive, "HEAD")
	runIn(t, source, nil, "tar", "-xf", archive)
	stego := filepath.Join(t.TempDir(), "stego")
	runIn(t, source, []string{"GOWORK=off", "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local"}, "go", "build", "-trimpath", "-o", stego, "./cmd/stego")
	entries, err := os.ReadDir(filepath.Join(source, "examples"))
	if err != nil {
		t.Fatal(err)
	}
	identity := []string{"GIT_AUTHOR_NAME=assure", "GIT_AUTHOR_EMAIL=assure@invalid", "GIT_COMMITTER_NAME=assure", "GIT_COMMITTER_EMAIL=assure@invalid"}
	files := map[string][]byte{}
	for _, entry := range entries {
		example := filepath.Join(source, "examples", entry.Name())
		declaration, err := os.ReadFile(filepath.Join(example, "service.yaml"))
		if !entry.IsDir() || err != nil {
			continue
		}
		// apply checks the declaration against the version on main, so the example as committed is that version.
		runIn(t, example, identity, "git", "init", "-q", "-b", "main")
		runIn(t, example, identity, "git", "add", "-A")
		runIn(t, example, identity, "git", "commit", "-q", "-m", "the example at HEAD")
		if !strings.Contains(string(declaration), "\ndelivery:") {
			if err := os.WriteFile(filepath.Join(example, "service.yaml"), append(declaration, deliveryStanzaFor(entry.Name())...), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		runIn(t, example, []string{"STEGO_REGISTRY=" + filepath.Join(source, "registry"), "GOWORK=off", "GOTOOLCHAIN=local"}, stego, "apply")
		for _, folder := range []string{"base", "components", "argocd"} {
			err := filepath.WalkDir(filepath.Join(example, "deploy", folder), func(name string, d fs.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return err
				}
				data, err := os.ReadFile(name)
				if err != nil {
					return err
				}
				relative, _ := filepath.Rel(filepath.Join(source, "examples"), name)
				files[filepath.ToSlash(relative)] = data
				return nil
			})
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				t.Fatal(err)
			}
		}
	}
	return files
}

// consoleSinkFaults gives each file that names the console sink, and a fault when no file of the base or no file of
// the GitOps object was read, so that the test never passes on nothing.
func consoleSinkFaults(origin string, files map[string][]byte) []string {
	var faults []string
	base, gitops := 0, 0
	for name, data := range files {
		parts := strings.Split(name, "/")
		if len(parts) < 3 || parts[1] != "deploy" {
			continue
		}
		switch parts[2] {
		case "base", "components":
			base++
		case "argocd":
			gitops++
		default:
			continue
		}
		if strings.Contains(string(data), consoleSink) {
			faults = append(faults, fmt.Sprintf("%s %s names %s", origin, name, consoleSink))
		}
	}
	if base == 0 {
		faults = append(faults, origin+": no file of deploy/base or deploy/components was read, so the test reads nothing of the base")
	}
	if gitops == 0 {
		faults = append(faults, origin+": no file of deploy/argocd was read, so the test reads nothing of the GitOps object")
	}
	return faults
}

func TestDeploymentLeavesTheConsoleSinkOff(t *testing.T) {
	_, tree := readHead(t)
	t.Run("ST-STD-OBS-R03-T01 No Kubernetes base or GitOps object that stego apply writes for an example sets the console sink", func(t *testing.T) {
		// The committed deploy files of the examples, each file whatever its extension (a configMapGenerator can load
		// a .env file). No example states a delivery stanza, so these hold no GitOps object.
		committed := map[string][]byte{}
		for _, name := range tree.paths() {
			parts := strings.Split(name, "/")
			if len(parts) < 4 || parts[0] != "examples" || parts[2] != "deploy" || parts[3] != "base" && parts[3] != "components" && parts[3] != "argocd" {
				continue
			}
			committed[strings.TrimPrefix(name, "examples/")], _ = tree.File(name)
		}
		// The committed files are reported first, so a fault in them is named even when apply refuses the example.
		report(t, "ST-STD-OBS-R03", slices.DeleteFunc(consoleSinkFaults("committed", committed), func(fault string) bool {
			return strings.Contains(fault, "nothing of the GitOps object")
		}))
		// A fresh generation of each example with a delivery stanza: the base and the ApplicationSet that the
		// stego of HEAD writes (review of PR #504, M3).
		report(t, "ST-STD-OBS-R03", consoleSinkFaults("generated", generatedDeployFiles(t)))
	})
}

// runtimeWorkflow is the workflow that checks the runtime library (ST-SUP-TOOL13), and runtimeAPIDiff the script
// that its step "Compare the API with the last tag" runs (ST-STD-RUNTIME-R03).
const (
	runtimeWorkflow = ".github/workflows/runtime-library.yml"
	runtimeAPIDiff  = "scripts/runtime-apidiff.sh"
)

// apidiffWorkflowFaults gives each fault of the workflow and the script of ST-STD-RUNTIME-R03: the workflow must run
// on each pull request and each push to main, fetch the tags, pin apidiff to a version and run the script in a step
// that can fail the job; the script must install that pinned apidiff and fail on an incompatible change.
func apidiffWorkflowFaults(workflow, script string) []string {
	var faults []string
	need := func(text, what string, pattern string) {
		if !regexp.MustCompile(pattern).MatchString(text) {
			faults = append(faults, what)
		}
	}
	need(workflow, runtimeWorkflow+" does not run on pull requests", `(?m)^on:\n(?:[ #].*\n|\n)*?  pull_request:`)
	need(workflow, runtimeWorkflow+" does not run on each push to main", `(?m)^  push:\n    branches: \[main\]$`)
	need(workflow, runtimeWorkflow+" does not fetch the whole history with the tags (fetch-depth: 0)", `(?m)^ +fetch-depth: 0$`)
	need(workflow, runtimeWorkflow+" does not pin apidiff to a version (APIDIFF_VERSION)", `(?m)^  APIDIFF_VERSION: v\d+\.\d+\.\d+(?:-\d{14}-[0-9a-f]{12})?$`)
	need(workflow, runtimeWorkflow+" has no step \"Compare the API with the last tag\" that runs "+runtimeAPIDiff, `(?m)^      - name: Compare the API with the last tag\n        run: scripts/runtime-apidiff\.sh "\$RUNNER_TEMP"$`)
	if strings.Contains(workflow, "continue-on-error") {
		faults = append(faults, runtimeWorkflow+" lets a step or a job fail with continue-on-error")
	}
	need(script, runtimeAPIDiff+" does not install the pinned apidiff", `(?m)^GOBIN="\$scratch/bin" go install "golang\.org/x/exp/cmd/apidiff@\$APIDIFF_VERSION"$`)
	need(script, runtimeAPIDiff+" does not compare with apidiff -incompatible", `apidiff" -m -incompatible `)
	need(script, runtimeAPIDiff+" does not stop on the first fault (set -e)", `(?m)^set -e`)
	need(script, runtimeAPIDiff+" does not fail on an incompatible change", `(?m)^if \[ -n "\$incompatible" \]; then\n(?:  .*\n)*?  exit 1\nfi$`)
	return faults
}

// apidiffFixture is a git repository in a temporary folder that holds a runtime module at registry/runtime, and a go
// command on PATH that installs a stand-in apidiff (installs logs each install). The stand-in reads the API of a
// module folder from its file api.txt, one name in each line: -w writes it to the export file, -incompatible names
// each name of the export file that api.txt no longer holds, and with no flag it lists both, as apidiff does, under
// "Incompatible changes:" and "Compatible changes:" (each name that api.txt adds).
type apidiffFixture struct {
	t        *testing.T
	dir      string
	env      []string
	installs string
	report   string
}

const apidiffStandIn = `#!/bin/sh
set -e
case "$2" in
-w) cp api.txt "$3" ;;
-incompatible) while IFS= read -r name; do grep -qxF "$name" api.txt || echo "removed $name"; done < "$3" ;;
*) if [ "$#" -ne 3 ] || [ "$1" != -m ]; then echo "unexpected arguments: $*" >&2; exit 2; fi
   gone="$(while IFS= read -r name; do grep -qxF "$name" api.txt || echo "- $name: removed"; done < "$2")"
   added="$(while IFS= read -r name; do grep -qxF "$name" "$2" || echo "- $name: added"; done < api.txt)"
   if [ -n "$gone" ]; then printf 'Incompatible changes:\n%s\n' "$gone"; fi
   if [ -n "$added" ]; then printf 'Compatible changes:\n%s\n' "$added"; fi ;;
esac
`

func newAPIDiffFixture(t *testing.T, script []byte) *apidiffFixture {
	t.Helper()
	goCommand, err := exec.LookPath("go")
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	fixture := &apidiffFixture{t: t, dir: filepath.Join(root, "repo"), installs: filepath.Join(root, "installs"),
		report: filepath.Join(root, "report.json")}
	bin := filepath.Join(root, "fakebin")
	for name, data := range map[string]string{
		filepath.Join(bin, "go"): "#!/bin/sh\nif [ \"$1\" = install ]; then\n  echo \"$2\" >> " + strconv.Quote(fixture.installs) +
			"\n  mkdir -p \"$GOBIN\"\n  cp " + strconv.Quote(filepath.Join(root, "apidiff")) + " \"$GOBIN/apidiff\"\n  exit 0\nfi\nexec " + strconv.Quote(goCommand) + " \"$@\"\n",
		filepath.Join(root, "apidiff"):                       apidiffStandIn,
		filepath.Join(fixture.dir, runtimeAPIDiff):           string(script),
		filepath.Join(fixture.dir, runtimeModule, "go.mod"):  "",
		filepath.Join(fixture.dir, runtimeModule, "api.txt"): "",
	} {
		if err := os.MkdirAll(filepath.Dir(name), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(data), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	fixture.env = []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "APIDIFF_VERSION=v0.0.0-20251023183803-a4bb9ffd2546",
		"GOWORK=off", "GOTOOLCHAIN=local", "GOFLAGS=-mod=mod", "GOPROXY=off", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull,
		"GIT_AUTHOR_NAME=t", "GIT_AUTHOR_EMAIL=t@example.com", "GIT_COMMITTER_NAME=t", "GIT_COMMITTER_EMAIL=t@example.com",
		"RUNTIME_APIDIFF_REPORT=" + fixture.report}
	runIn(t, fixture.dir, fixture.env, "git", "init", "--quiet")
	return fixture
}

// commit commits the runtime module with the module path and the API names, and tags the commit with each tag.
func (f *apidiffFixture) commit(module string, names []string, tags ...string) {
	f.t.Helper()
	files := map[string]string{"go.mod": "module " + module + "\n\ngo 1.26\n", "api.txt": strings.Join(names, "\n") + "\n"}
	for name, data := range files {
		if err := os.WriteFile(filepath.Join(f.dir, runtimeModule, name), []byte(data), 0o644); err != nil {
			f.t.Fatal(err)
		}
	}
	runIn(f.t, f.dir, f.env, "git", "add", "-A")
	runIn(f.t, f.dir, f.env, "git", "commit", "--quiet", "--allow-empty", "-m", module)
	for _, tag := range tags {
		runIn(f.t, f.dir, f.env, "git", "tag", "registry/runtime/"+tag)
	}
}

// run runs the script of the fixture and gives its output and its exit code.
func (f *apidiffFixture) run() (string, int) {
	f.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, "bash", runtimeAPIDiff, f.t.TempDir())
	command.Dir = f.dir
	command.Env = append(os.Environ(), f.env...)
	output, err := command.CombinedOutput()
	var exit *exec.ExitError
	switch {
	case err == nil:
		return string(output), 0
	case errors.As(err, &exit):
		return string(output), exit.ExitCode()
	}
	f.t.Fatalf("%s: %v\n%s", runtimeAPIDiff, err, output)
	return "", 0
}

func TestRuntimeAPICompatibility(t *testing.T) {
	_, tree := readHead(t)
	workflow, _ := tree.File(runtimeWorkflow)
	script, ok := tree.File(runtimeAPIDiff)

	t.Run("ST-STD-RUNTIME-R03-T01 The runtime library's workflow runs the pinned apidiff against the last tag on each change and fails on an incompatible one", func(t *testing.T) {
		if !ok {
			t.Fatalf("ST-STD-RUNTIME-R03: the tree at HEAD holds no %s", runtimeAPIDiff)
		}
		report(t, "ST-STD-RUNTIME-R03", apidiffWorkflowFaults(string(workflow), string(script)))
	})

	t.Run("ST-STD-RUNTIME-R03-T02 The API comparison fails on an incompatible change within a major version from v1, allows it as a minor version within v0, and compares a new major module path only with its own tags", func(t *testing.T) {
		if !ok {
			t.Fatalf("ST-STD-RUNTIME-R03: the tree at HEAD holds no %s", runtimeAPIDiff)
		}
		const v0, v2 = "github.com/910-software-solutions/stego/registry/runtime", "github.com/910-software-solutions/stego/registry/runtime/v2"
		type step struct {
			module string
			names  []string
			tags   []string
		}
		for _, check := range []struct {
			name     string
			steps    []step
			exit     int
			output   []string
			installs bool
			report   string
		}{
			{"no tag", []step{{v0, []string{"A"}, nil}}, 0, []string{"No tag matches registry/runtime/v[01].* yet"}, false,
				`{"base":null,"incompatible":[],"compatible":[]}`},
			{"compatible", []step{{v0, []string{"A", "B"}, []string{"v0.1.0"}}, {v0, []string{"A", "B", "C"}, nil}}, 0,
				[]string{"Comparing " + v0 + " with registry/runtime/v0.1.0.", "The API is compatible with registry/runtime/v0.1.0."}, true,
				`{"base":"registry/runtime/v0.1.0","incompatible":[],"compatible":["C: added"]}`},
			{"incompatible within v0 is a minor version", []step{{v0, []string{"A", "B"}, []string{"v0.1.0"}}, {v0, []string{"A", "B", "C"}, []string{"v0.2.0"}}, {v0, []string{"A", "C"}, nil}}, 0,
				[]string{"Comparing " + v0 + " with registry/runtime/v0.2.0.", "The API is not compatible with registry/runtime/v0.2.0. While the major version is 0, that is allowed: the next runtime version is a minor one (ST-STD-RUNTIME-R03).", "removed B"}, true, `{"base":"registry/runtime/v0.2.0","incompatible":["removed B"],"compatible":[]}`},
			{"incompatible within v1", []step{{v0, []string{"A", "B"}, []string{"v1.0.0"}}, {v0, []string{"A", "C"}, nil}}, 1,
				[]string{"Comparing " + v0 + " with registry/runtime/v1.0.0.", "The API is not compatible with registry/runtime/v1.0.0 (ST-STD-RUNTIME-R03)", "removed B"}, true, ""},
			{"new major path with no tag of its own", []step{{v0, []string{"A", "B"}, []string{"v0.1.0"}}, {v2, []string{"A"}, nil}}, 0,
				[]string{"No tag matches registry/runtime/v2.* yet"}, false, ""},
			{"new major path against its own tag", []step{{v0, []string{"A", "B"}, []string{"v0.1.0"}}, {v2, []string{"A", "X"}, []string{"v2.0.0"}}, {v0, []string{"A", "B"}, []string{"v0.2.0"}}, {v2, []string{"X"}, nil}}, 1,
				[]string{"Comparing " + v2 + " with registry/runtime/v2.0.0.", "removed A"}, true, ""},
			{"tag of the major with another module path", []step{{v0, []string{"A", "B"}, []string{"v2.0.0"}}, {v2, []string{"A"}, nil}}, 0,
				[]string{"The module path differs at registry/runtime/v2.0.0: a new major module path has no base, so the check is skipped."}, false, ""},
		} {
			t.Run(check.name, func(t *testing.T) {
				fixture := newAPIDiffFixture(t, script)
				for _, s := range check.steps {
					fixture.commit(s.module, s.names, s.tags...)
				}
				output, exit := fixture.run()
				if exit != check.exit {
					t.Errorf("ST-STD-RUNTIME-R03: exit %d, want %d\n%s", exit, check.exit, output)
				}
				for _, want := range check.output {
					if !strings.Contains(output, want) {
						t.Errorf("ST-STD-RUNTIME-R03: the output does not hold %q\n%s", want, output)
					}
				}
				if check.report != "" {
					data, err := os.ReadFile(fixture.report)
					if err != nil || strings.TrimSpace(string(data)) != check.report {
						t.Errorf("ST-STD-RUNTIME-R03: the report is %q (%v), want %s", data, err, check.report)
					}
				}
				installs, err := os.ReadFile(fixture.installs)
				switch {
				case check.installs && string(installs) != "golang.org/x/exp/cmd/apidiff@v0.0.0-20251023183803-a4bb9ffd2546\n":
					t.Errorf("ST-STD-RUNTIME-R03: installs %q (%v), want the pinned apidiff once", installs, err)
				case !check.installs && err == nil:
					t.Errorf("ST-STD-RUNTIME-R03: installs %q, want none", installs)
				}
			})
		}
	})
}
