package delivery

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/mod/modfile"
)

// MigrationIdentityForm names the form of the migration identity. The digest holds it, so a change of the form
// changes the identity of every release, and two identities of different forms never compare equal.
const MigrationIdentityForm = "stego-migration-identity/1"

// RuntimeModule is the module of the runtime library, whose code holds the steps of the migration job and the
// migration texts of the outbox, audit, idempotency, tenant and authorization tables.
const RuntimeModule = "github.com/910-software-solutions/stego/registry/runtime"

// The paths, in the project, of the generated output, of the package of the runtime wiring (compiler
// RuntimeWiringNamespace in the output), and of the go.mod and go.sum of the service module.
const (
	identityOutput = "out"
	identityWiring = "out/internal/stegoruntime"
)

// partsNotRead are the fields of service.Parts that the migration job (service.Migrate, runtime library) does not
// read: the job reads only Release and WorkerNames (the release identity row), Schema, the roles, AuthzSchema,
// Grants and Workers (the joined schema manifest, the tenant keys, the grants of the worker role). The value of a
// field of this list, in the Parts literal of the wiring, is not part of the identity. Every other field is,
// so a field that a later runtime adds is part of the identity until it is classified.
var partsNotRead = []string{
	"Service", "DeclarationVersion", "Instance", "SchemaSteps", "Migrations", "EarlierMigrations",
	"SubjectType", "TenantClaim", "ProblemType", "ProblemCode", "TenantConfig", "NewQueue", "AuditQueue", "NewAuthz",
	"AuditSettings", "Commands", "Collections", "WorkerEntities", "Definitions", "Relations", "Destinations",
	"Reseal", "Seal", "Relate", "KeyRing", "Provisioning", "SchemaText",
}

// workerPartsNotRead are the fields of service.WorkerParts that the migration job does not read: it reads only
// AnchorPeriod and RetentionMonths (the manifest of the audit record), TenantSchema (the manifest of the release
// identity row), and Consumers, ConsumerTables and ConsumerReadTables (the grants of the worker role).
var workerPartsNotRead = []string{"NewWorker", "NewRelay", "WatchInterval", "AuditJobs", "Tickers", "Inboxes", "Inbox"}

// mainStops are the declarations of the generated main package that the migrate mode does not reach: run starts
// the other modes, and main returns after Migrate in the mode migrate.
var mainStops = []string{"run"}

// MigrationPart is one part of the migration identity: its name and the lower-case hex SHA-256 of its content.
type MigrationPart struct {
	Name, Digest string
}

// MigrationIdentity is the migration identity of a release: the lower-case hex SHA-256 over MigrationIdentityForm
// and its parts, in byte order of their names.
type MigrationIdentity struct {
	Digest string
	Parts  []MigrationPart
}

// ComputeMigrationIdentity computes the migration identity of the release of a service project from its files
// alone (ST-DLV-DS03): the digest of all that the migration job of the release (the mode migrate of its binary)
// does. Its parts are the runtime library that go.mod requires, with its go.sum hash; each declaration of the
// generated main and runtime wiring packages that the mode migrate reaches from main and Migrate, printed with no
// comment, with the fields of service.Parts and service.WorkerParts that the job does not read left out; and each
// file of every generated package that those declarations name, and of every generated package that one of those
// imports, with each CR LF as LF. Hand-written code (fills, domain packages), the generated packages of the routes,
// and the settings of the environment (STEGO_SERVICE_VERSION among them) are not parts. It refuses a project with no
// runtime wiring, a runtime library that go.mod replaces or that go.sum does not hash, a generated file that does not
// parse, and a file that is not a regular file.
func ComputeMigrationIdentity(project fs.FS) (MigrationIdentity, error) {
	module, runtime, err := identityModule(project)
	if err != nil {
		return MigrationIdentity{}, err
	}
	b := &identityBuilder{project: project, module: module, parts: map[string][]byte{}, packages: map[string]bool{}}
	b.parts["runtime "+RuntimeModule] = []byte(runtime)
	mainPkg, err := b.parse(identityOutput)
	if err != nil {
		return MigrationIdentity{}, err
	}
	if mainPkg.decls["main"] == nil {
		return MigrationIdentity{}, fmt.Errorf("the generated output %s has no func main", identityOutput)
	}
	wiring, err := b.parse(identityWiring)
	if err != nil {
		return MigrationIdentity{}, err
	}
	if wiring.decls["Migrate"] == nil {
		return MigrationIdentity{}, fmt.Errorf("the runtime wiring %s has no func Migrate, so it has no migration job", identityWiring)
	}
	b.packages[identityOutput], b.packages[identityWiring] = true, true
	if err := b.reach(mainPkg, "main", mainStops); err != nil {
		return MigrationIdentity{}, err
	}
	if err := b.reach(wiring, "Migrate", nil); err != nil {
		return MigrationIdentity{}, err
	}
	for len(b.queue) > 0 {
		dir := b.queue[0]
		b.queue = b.queue[1:]
		if err := b.whole(dir); err != nil {
			return MigrationIdentity{}, err
		}
	}
	return identityOf(b.parts), nil
}

// identityOf gives the identity of the parts.
func identityOf(parts map[string][]byte) MigrationIdentity {
	id := MigrationIdentity{}
	total := sha256.New()
	total.Write([]byte(MigrationIdentityForm + "\n"))
	for _, name := range slices.Sorted(maps.Keys(parts)) {
		sum := sha256.Sum256(parts[name])
		part := MigrationPart{Name: name, Digest: hex.EncodeToString(sum[:])}
		id.Parts = append(id.Parts, part)
		fmt.Fprintf(total, "%d:%s\n%s\n", len(name), name, part.Digest)
	}
	id.Digest = hex.EncodeToString(total.Sum(nil))
	return id
}

// identityModule reads the module path of the service from go.mod and the runtime library that it requires, as the
// text "<version> <go.sum hash of the module>". It refuses a replaced runtime library, which has no fixed identity.
func identityModule(project fs.FS) (module, runtime string, err error) {
	data, err := fs.ReadFile(project, "go.mod")
	if err != nil {
		return "", "", fmt.Errorf("reading go.mod of the project: %w", err)
	}
	file, err := modfile.Parse("go.mod", data, nil)
	if err != nil {
		return "", "", err
	}
	if file.Module == nil || file.Module.Mod.Path == "" {
		return "", "", errors.New("go.mod of the project names no module")
	}
	for _, r := range file.Replace {
		if r.Old.Path == RuntimeModule {
			return "", "", fmt.Errorf("go.mod replaces the runtime library %s, which then has no fixed identity: require a released version", RuntimeModule)
		}
	}
	version := ""
	for _, r := range file.Require {
		if r.Mod.Path == RuntimeModule {
			version = r.Mod.Version
		}
	}
	if version == "" {
		return "", "", fmt.Errorf("go.mod of the project does not require the runtime library %s", RuntimeModule)
	}
	sums, err := fs.ReadFile(project, "go.sum")
	if err != nil {
		return "", "", fmt.Errorf("reading go.sum of the project: %w", err)
	}
	for _, line := range strings.Split(strings.ReplaceAll(string(sums), "\r\n", "\n"), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 3 && fields[0] == RuntimeModule && fields[1] == version {
			return file.Module.Mod.Path, version + " " + fields[2], nil
		}
	}
	return "", "", fmt.Errorf("go.sum of the project has no hash of the runtime library %s %s", RuntimeModule, version)
}

// identityBuilder collects the parts of one identity.
type identityBuilder struct {
	project fs.FS
	module  string
	parts   map[string][]byte
	// packages are the folders of the generated packages that are parts or that are queued, and queue the folders
	// whose files are still to add whole.
	packages map[string]bool
	queue    []string
}

// goPackage is one generated package, parsed with no comment: its top-level declarations by name, and the file of
// each, whose imports name the packages that it uses.
type goPackage struct {
	dir   string
	decls map[string][]declaration
	// methods are the methods of each type name.
	methods map[string][]declaration
	// roots are the declarations that run whatever the package does: func init and the var specs of the blank name.
	roots []declaration
	// imports are the folders of the generated packages that a file of the package imports, and initialized those
	// that a file imports with the blank or the dot name, whose func init runs whatever the package uses.
	imports, initialized []string
}

// declaration is one top-level declaration: a func, or one spec of a const, var or type declaration.
type declaration struct {
	node    ast.Node
	tok     token.Token
	imports map[string]string
	name    string
}

// parse parses the Go files of the folder dir of the project (no test file).
func (b *identityBuilder) parse(dir string) (*goPackage, error) {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return nil, fmt.Errorf("reading the generated package %s: %w", dir, err)
	}
	pkg := &goPackage{dir: dir, decls: map[string][]declaration{}, methods: map[string][]declaration{}}
	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		if !entry.Type().IsRegular() {
			return nil, fmt.Errorf("%s is not a regular file", path.Join(dir, name))
		}
		data, err := fs.ReadFile(b.project, path.Join(dir, name))
		if err != nil {
			return nil, err
		}
		file, err := parser.ParseFile(fset, path.Join(dir, name), data, parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parsing the generated file: %w", err)
		}
		imports, err := b.importsOf(file)
		if err != nil {
			return nil, err
		}
		for name, dir := range imports {
			pkg.imports = append(pkg.imports, dir)
			if strings.HasPrefix(name, "_ ") || strings.HasPrefix(name, ". ") {
				pkg.initialized = append(pkg.initialized, dir)
			}
		}
		pkg.add(file, imports)
	}
	return pkg, nil
}

// importsOf gives the generated packages that file imports, by the name that the file uses for each.
func (b *identityBuilder) importsOf(file *ast.File) (map[string]string, error) {
	imports := map[string]string{}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return nil, err
		}
		dir, ok := b.generatedDir(importPath)
		if !ok {
			continue
		}
		name := ""
		if spec.Name != nil {
			name = spec.Name.Name
		} else if name, err = b.packageName(dir); err != nil {
			return nil, err
		}
		if name == "_" || name == "." {
			// More than one file or import may use the blank or the dot name: each keeps its own key.
			name += " " + dir
		}
		imports[name] = dir
	}
	return imports, nil
}

// generatedDir gives the folder, in the project, of an import path of the generated output.
func (b *identityBuilder) generatedDir(importPath string) (string, bool) {
	rest, ok := strings.CutPrefix(importPath, b.module+"/")
	if !ok || (rest != identityOutput && !strings.HasPrefix(rest, identityOutput+"/")) {
		return "", false
	}
	return rest, true
}

// packageName reads the package clause of the first Go file of dir.
func (b *identityBuilder) packageName(dir string) (string, error) {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return "", fmt.Errorf("reading the generated package %s: %w", dir, err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".go") && !strings.HasSuffix(entry.Name(), "_test.go") {
			data, err := fs.ReadFile(b.project, path.Join(dir, entry.Name()))
			if err != nil {
				return "", err
			}
			file, err := parser.ParseFile(token.NewFileSet(), entry.Name(), data, parser.PackageClauseOnly)
			if err != nil {
				return "", fmt.Errorf("parsing the generated file: %w", err)
			}
			return file.Name.Name, nil
		}
	}
	return "", fmt.Errorf("the generated package %s has no Go file", dir)
}

// add adds the top-level declarations of file to the package.
func (p *goPackage) add(file *ast.File, imports map[string]string) {
	for _, d := range file.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			decl := declaration{node: d, imports: imports, name: d.Name.Name}
			if d.Recv != nil && len(d.Recv.List) > 0 {
				decl.name = receiverName(d.Recv.List[0].Type) + "." + d.Name.Name
				p.methods[receiverName(d.Recv.List[0].Type)] = append(p.methods[receiverName(d.Recv.List[0].Type)], decl)
				continue
			}
			if d.Name.Name == "init" {
				p.roots = append(p.roots, decl)
				continue
			}
			p.decls[d.Name.Name] = append(p.decls[d.Name.Name], decl)
		case *ast.GenDecl:
			p.addGen(d, imports)
		}
	}
}

// addGen adds the specs of a const, var or type declaration. A const spec with no value repeats the one before it
// (iota), so each name of such a declaration stands for the whole declaration.
func (p *goPackage) addGen(d *ast.GenDecl, imports map[string]string) {
	whole := false
	for _, spec := range d.Specs {
		if v, ok := spec.(*ast.ValueSpec); ok && len(v.Values) == 0 && d.Tok == token.CONST {
			whole = true
		}
	}
	for _, spec := range d.Specs {
		node := ast.Node(&ast.GenDecl{Tok: d.Tok, Specs: []ast.Spec{spec}})
		if whole {
			node = d
		}
		switch s := spec.(type) {
		case *ast.TypeSpec:
			p.decls[s.Name.Name] = append(p.decls[s.Name.Name], declaration{node: node, tok: d.Tok, imports: imports, name: s.Name.Name})
		case *ast.ValueSpec:
			for _, n := range s.Names {
				decl := declaration{node: node, tok: d.Tok, imports: imports, name: n.Name}
				if n.Name == "_" {
					p.roots = append(p.roots, decl)
					continue
				}
				p.decls[n.Name] = append(p.decls[n.Name], decl)
			}
		}
	}
}

// receiverName gives the type name of a receiver.
func receiverName(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.StarExpr:
		return receiverName(e.X)
	case *ast.IndexExpr:
		return receiverName(e.X)
	case *ast.IndexListExpr:
		return receiverName(e.X)
	case *ast.Ident:
		return e.Name
	}
	return ""
}

// reach adds the declarations of pkg that root reaches, and its roots, as parts, and queues each generated package
// that they name. It does not follow a name of stops.
func (b *identityBuilder) reach(pkg *goPackage, root string, stops []string) error {
	seen := map[string]bool{}
	var queue []declaration
	queue = append(queue, pkg.roots...)
	queue = append(queue, pkg.decls[root]...)
	seen[root] = true
	for _, dir := range pkg.initialized {
		b.enqueue(dir)
	}
	for _, s := range stops {
		seen[s] = true
	}
	for i := 0; i < len(queue); i++ {
		decl := queue[i]
		filterParts(decl.node, decl.imports)
		text, err := printNode(decl.node)
		if err != nil {
			return err
		}
		key := "decl " + pkg.dir + " " + decl.name
		for b.parts[key] != nil && !bytes.Equal(b.parts[key], text) {
			key += "'"
		}
		b.parts[key] = text
		for _, name := range namesOf(decl.node, decl.imports, b.enqueue) {
			if seen[name] {
				continue
			}
			seen[name] = true
			queue = append(queue, pkg.decls[name]...)
			for _, m := range pkg.methods[name] {
				queue = append(queue, m)
			}
		}
	}
	return nil
}

// enqueue queues the generated package of the folder dir, to add its files whole.
func (b *identityBuilder) enqueue(dir string) {
	if !b.packages[dir] {
		b.packages[dir] = true
		b.queue = append(b.queue, dir)
	}
}

// filterParts leaves out of each service.Parts and service.WorkerParts literal in node the fields that the migration
// job does not read.
func filterParts(node ast.Node, imports map[string]string) {
	ast.Inspect(node, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		sel, ok := lit.Type.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		x, ok := sel.X.(*ast.Ident)
		if !ok || x.Name != runtimeServiceName(imports) {
			return true
		}
		var drop []string
		switch sel.Sel.Name {
		case "Parts":
			drop = partsNotRead
		case "WorkerParts":
			drop = workerPartsNotRead
		default:
			return true
		}
		lit.Elts = slices.DeleteFunc(lit.Elts, func(e ast.Expr) bool {
			kv, ok := e.(*ast.KeyValueExpr)
			if !ok {
				return false
			}
			key, ok := kv.Key.(*ast.Ident)
			return ok && slices.Contains(drop, key.Name)
		})
		return true
	})
}

// runtimeServiceName is the name under which a file imports the service package of the runtime library: service,
// as the generated wiring imports it. The imports of a declaration hold generated packages only, so a generated
// package of the name service hides it.
func runtimeServiceName(imports map[string]string) string {
	if _, ok := imports["service"]; ok {
		return ""
	}
	return "service"
}

// namesOf gives the identifiers that node names, and calls generated for the folder of each generated package that
// it names by a selector out of a func signature. A type of a generated package in the parameters or results of a
// func runs no code of that package: a value of it comes from the caller, whose expression names the package, or is
// nil, as the parameter of the route package in the parts func of the wiring is in the mode migrate.
func namesOf(node ast.Node, imports map[string]string, generated func(dir string)) []string {
	var names []string
	var walk func(n ast.Node, signature bool) bool
	walk = func(n ast.Node, signature bool) bool {
		switch n := n.(type) {
		case *ast.FuncType:
			if !signature {
				ast.Inspect(n, func(m ast.Node) bool { return walk(m, true) })
				return false
			}
		case *ast.SelectorExpr:
			if x, ok := n.X.(*ast.Ident); ok {
				if dir, ok := imports[x.Name]; ok {
					if !signature {
						generated(dir)
					}
					return false
				}
			}
		case *ast.Ident:
			names = append(names, n.Name)
		}
		return true
	}
	ast.Inspect(node, func(n ast.Node) bool { return walk(n, false) })
	return names
}

// printNode prints node in the gofmt form, with no comment.
func printNode(node ast.Node) ([]byte, error) {
	var out bytes.Buffer
	config := printer.Config{Mode: printer.UseSpaces | printer.TabIndent, Tabwidth: 8}
	if err := config.Fprint(&out, token.NewFileSet(), node); err != nil {
		return nil, fmt.Errorf("printing a generated declaration: %w", err)
	}
	return out.Bytes(), nil
}

// whole adds each file of the generated package of the folder dir, and of its folders that hold no Go file (such as
// migrations), as a part, with each CR LF as LF, and queues each generated package that a Go file of it imports.
func (b *identityBuilder) whole(dir string) error {
	pkg, err := b.parse(dir)
	if err != nil {
		return err
	}
	for _, imported := range pkg.imports {
		b.enqueue(imported)
	}
	return b.files(dir, true)
}

// files adds the files of dir and of each sub-folder that holds no Go file.
func (b *identityBuilder) files(dir string, top bool) error {
	entries, err := fs.ReadDir(b.project, dir)
	if err != nil {
		return err
	}
	if !top && slices.ContainsFunc(entries, func(e fs.DirEntry) bool { return !e.IsDir() && strings.HasSuffix(e.Name(), ".go") }) {
		return nil
	}
	for _, entry := range entries {
		name := path.Join(dir, entry.Name())
		switch {
		case entry.IsDir():
			if err := b.files(name, false); err != nil {
				return err
			}
		case !entry.Type().IsRegular():
			return fmt.Errorf("%s is not a regular file", name)
		case strings.HasSuffix(name, "_test.go"):
		default:
			data, err := fs.ReadFile(b.project, name)
			if err != nil {
				return err
			}
			b.parts["file "+name] = bytes.ReplaceAll(data, []byte("\r\n"), []byte("\n"))
		}
	}
	return nil
}
