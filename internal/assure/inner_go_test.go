package assure

import (
	"bytes"
	"fmt"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"path"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The proof that each inner go command of a generator test takes the checked module cache of localtest
// (ST-STD-LOCAL-R03, security review of PR #7, L1 to L3, N1 and F2). It is a scan of the syntax of the Go files of
// one package at a time, with no type check: each package of innerGoScopes with a file that imports os/exec.
// A package that runs a go command must have a TestMain that calls localtest.MainModules.
//
// The scan finds the forms that come by accident. It does not claim to find deliberate aliasing: a second slice that
// shares the Env of a command, a second name for the *exec.Cmd, or a function that takes the *exec.Cmd and sets its
// Env. A function of the package that returns or keeps its parameter is read as a write of it (sec-47, I1), but a
// second name made in the function of the command, such as env2 := env or x := append(env), is not followed. The
// backstop for the effect is the fill of localtest, which hashes each module folder again, as go mod verify does, and
// fails on a folder that has been modified (ST-STD-LOCAL-R03-T13).
//
// A command is a call of Command or CommandContext of the package os/exec, by any import name. It is in scope unless
// its program is shown not to be go: a string, a constant, a local variable, a parameter (through each call of its
// function in the package), a call of a function of the package, filepath.Join, os.Getenv, exec.LookPath or an index
// of a variadic parameter is read for the program. os.Getenv("STEGO_TEST_PINNED_GO") is go; os.Args[0] is not; any
// other program that the scan cannot read is in scope. A shell with -c and a script with the word go is in scope too.
// An exec.Cmd made by hand (a literal, new(exec.Cmd), a var of the type, an alias or an embedded field: each use of
// exec.Cmd other than as the type of a pointer) is a fault.
//
// The environment of a command in scope is each assignment of Env on the variable that holds it, after the call and
// before the variable is set again. There must be one, and each must be, as its outermost expression, a call of
// localtest.GoEnv or localtest.FillEnv, a call of a function of the package that returns one, or a variable, a
// parameter or a field whose every value is one (a field by its name: each value that the package gives a field of
// that name). An append to it is a fault. Each entry that a call of GoEnv adds must be read: a string, a
// concatenation that starts with a string, localtest.PostgresEnv or PostgresVersionsEnv (each gives only server
// addresses and STEGO_REQUIRE_ entries), nil, a call of a function of the package that gives
// one, or a variable, field or parameter whose every value is one; and it must not set a go setting that GoEnv sets
// (innerGoSettings), except an entry of innerGoAllowed and the GOWORK entry of localtest.RuntimeWorkspace, whose work
// file it checks.
//
// In cmd/stego only the test files are read for commands (innerGoTestScopes): its production files run the go of the
// person who runs stego.
//
// A name is read where it is a variable: a declaration holds in its block, after it, and the scope that declares a
// name is its home, whose function literals must not assign it (security review of PR #44). A package variable is
// not read as an environment or an entry, as any function of the package can set it.

// innerGoScopes are the folders whose packages innerGoFaults reads: the generator packages and the compiler, whose
// tests build and run generated modules with the checked module cache of localtest (the compiler since the fix of
// PR #7), and cmd/stego, whose tests build stego and run it and go on generated projects (sec-8 F3).
var innerGoScopes = []string{"internal/generator/", "internal/compiler/", "cmd/stego/"}

// innerGoTestScopes are the folders of innerGoScopes in which only the commands of the test files (*_test.go) are
// checked. The other files of the package are still read, for the functions, constants and fields that a test uses.
// The production files of cmd/stego (main.go, fill_sign.go) run the go, gpg and ssh-keygen of the person who runs
// stego, with the environment of that person, which is correct for them: they are not inner commands of a test.
var innerGoTestScopes = []string{"cmd/stego/"}

// innerGoInScope tells if the scan reads the file of the tree: a Go file of a folder of innerGoScopes, outside
// testdata.
func innerGoInScope(name string) bool {
	return slices.ContainsFunc(innerGoScopes, func(scope string) bool { return strings.HasPrefix(name, scope) }) && strings.HasSuffix(name, ".go") && !strings.Contains(name, "/testdata/")
}

// innerGoTestOnly tells if the file is a production file of a folder of innerGoTestScopes, whose commands the scan
// does not check.
func innerGoTestOnly(name string) bool {
	return !strings.HasSuffix(name, "_test.go") && slices.ContainsFunc(innerGoTestScopes, func(scope string) bool { return strings.HasPrefix(name, scope) })
}

// innerGoSettings are the go settings that localtest.GoEnv sets, which no entry after it may set again.
var innerGoSettings = map[string]bool{"GOMODCACHE": true, "GOPROXY": true, "GOSUMDB": true, "GONOSUMDB": true, "GONOSUMCHECK": true,
	"GOPRIVATE": true, "GONOPROXY": true, "GOINSECURE": true, "GOVCS": true, "GOAUTH": true, "GIT_TERMINAL_PROMPT": true,
	"GOENV": true, "GOFLAGS": true, "GOWORK": true, "GOTOOLCHAIN": true}

// innerGoAllowed are the only entries of a go setting that may follow GoEnv: they change no module source and no
// proxy. -mod=mod lets a command update go.mod from the checked cache. -modcacherw is refused: it makes the folders of
// the long-lived checked cache writable (security review of PR #7, F1). GOPROXY=off takes the proxy of the checked
// cache away and adds none: a run of stego needs it, as the fill check of stego takes the hosted proxy unless
// GOPROXY is off (internal/fill moduleSources, sec-8 F3).
var innerGoAllowed = map[string]bool{"GOFLAGS=-mod=mod": true, "GOFLAGS=": true, "GOPROXY=off": true}

// innerGoExempt are the functions, by their file and name, whose command runs a program that the scan cannot read and
// that is not go, each with its reason. Only a command whose program the scan does not know is exempt; a go command
// of such a function is still checked.
var innerGoExempt = map[string]string{
	"internal/compiler/architecture_view_browser_test.go startBrowser": "it runs the Chrome or Chromium that STEGO_BROWSER or the browser lookup names, never go",
	// sec-8 F3: the one run of the stego binary in cmd/stego whose environment may set a go setting after GoEnv.
	"cmd/stego/capability_fill_test.go stegoWithGoEnvFile": "it runs the stego binary, never go, with the go env file of a person (GOENV) that filters the tests out, to show that stego test sets GOENV=off for the go commands that it runs",
}

// goProgram is what the scan knows of the program of a command.
type goProgram int

const (
	programNotGo goProgram = iota
	programUnknown
	programGo
)

// goDef is one assignment or variable declaration: its left and right sides. define is true for a declaration (:=,
// var, or a range with :=), which names a new variable, end is where the scope of that variable starts, and from and
// to are the block in which it is a variable: the block, or the if, for, range, switch, type switch, case or select
// clause, that holds the declaration (security review of PR #44, N1). A range variable, the first argument of copy,
// an op-assign such as k += "X", and a slice that a call can write into are writes whose value the scan cannot read:
// their right side is nil. by is the call of such a write by a call, such as copy(env, ...) or fill(env), or nil.
type goDef struct {
	lhs, rhs []ast.Expr
	pos, end token.Pos
	from, to token.Pos
	define   bool
	by       *ast.CallExpr
	// addressed is true for the address of an element of a field, such as &h.e[0] (sec-47, F4).
	addressed bool
}

// visible tells whether the declaration def is a variable at the position at: at is in its block, after the
// declaration.
func (def goDef) visible(at token.Pos) bool {
	return def.define && def.end <= at && def.from <= at && at < def.to
}

// declares tells whether def has the name on its left side.
func (def goDef) declares(name string) bool {
	for _, left := range def.lhs {
		if id, ok := left.(*ast.Ident); ok && id.Name == name {
			return true
		}
	}
	return false
}

// decl gives the index in sc.defs of the declaration of the name that is a variable at the position at, the one of
// the innermost block, or -1 when no declaration of sc is.
func (sc *goScope) decl(name string, at token.Pos) int {
	found := -1
	for i, def := range sc.defs {
		if def.visible(at) && def.declares(name) && (found < 0 || def.from >= sc.defs[found].from) {
			found = i
		}
	}
	return found
}

// sliceReaders are the functions of the packages slices and sort that do not write the elements of the slice that
// they take and give no slice that shares them. Each other function of these packages is a write of its first
// argument (security review of PR #44, N3), also slices.Chunk, which gives slices that share the elements (sec-44b,
// I1).
var sliceReaders = map[string]bool{"slices.All": true, "slices.Backward": true, "slices.BinarySearch": true,
	"slices.BinarySearchFunc": true, "slices.Clone": true, "slices.Compare": true,
	"slices.CompareFunc": true, "slices.Concat": true, "slices.Contains": true, "slices.ContainsFunc": true,
	"slices.Equal": true, "slices.EqualFunc": true, "slices.Index": true, "slices.IndexFunc": true,
	"slices.IsSorted": true, "slices.IsSortedFunc": true, "slices.Max": true, "slices.MaxFunc": true, "slices.Min": true,
	"slices.MinFunc": true, "slices.Values": true, "sort.IsSorted": true, "sort.SearchStrings": true,
	"sort.StringsAreSorted": true}

// goScope is one function body: of a declared function or method, or of a function literal.
type goScope struct {
	// origin is the scope of which this one is a copy bound to one call (goSite), or nil.
	origin   *goScope
	params   map[string]int
	variadic int
	name     string
	method   bool
	parent   *goScope
	defs     []goDef
	calls    []*ast.CallExpr
	results  []ast.Expr
	// returns are the results of each return statement, in order.
	returns [][]ast.Expr
	file    *ast.File
	bound   *goSite
	// literal is true for the scope of a function literal of a package variable, such as var build = func() {...},
	// which no exemption of innerGoExempt covers (security review of PR #13, confirmation, N2).
	literal bool
	// addressed are the names whose address the body takes, such as p := &name, outside its function literals.
	addressed map[string]bool
	// types are the types of the named parameters, as text, such as *testing.T.
	types map[string]string
	// body is the function body.
	body *ast.BlockStmt
	// jumps is true when the body has a goto, outside its function literals (sec-47, F3).
	jumps bool
	// kind is the type of the function; receiver and receiverType are the name and the type of the receiver of a
	// method, or "" (sec-54, L2).
	kind         *ast.FuncType
	receiver     *ast.Ident
	receiverType ast.Expr
}

// goSite is one call of a function, in the scope that makes it.
type goSite struct {
	call  *ast.CallExpr
	scope *goScope
}

// goScan is the scan of one package.
type goScan struct {
	fset   *token.FileSet
	scopes []*goScope
	funcs  map[string]*goScope
	consts map[string]ast.Expr
	// constants are the values of the package constants (const) only, not of package variables, which code can set.
	constants map[string]ast.Expr
	fields    map[string][]goSite
	// literals are the scopes of the function literals, by literal.
	literals map[*ast.FuncLit]*goScope
	faults   []string
	seen     map[string]bool
	// commands is the number of inner go commands in scope.
	commands int
	// local are the names that a file declares in a function: a parameter, a result, a receiver or a local variable,
	// constant or type. Such a name in a file is not read as the name of an import (sec-47, F2).
	local map[*ast.File]map[string]bool
	// types are the names of the types of the package; members are the names of the fields of its struct types and of
	// the methods of its interface types (sec-47, F1).
	types, members map[string]bool
	// declared are the names that the package declares outside a function: each function, variable, constant and type.
	// Such a name hides a builtin of the name, such as a func len (sec-54, L1).
	declared map[string]bool
	// typeSpecs are the declarations of the types of the package, by name (sec-54, L2).
	typeSpecs map[string]*ast.TypeSpec
	// localTypes are the names of the types that a function body declares and of the type parameters of the package:
	// such a name can hide a type of typeSpecs (sec-54b, L2-1).
	localTypes map[string]bool
}

// builtin tells whether the name, at the position at of the scope sc, is the builtin of the name: no declaration of
// the package and no local of a scope that holds sc hides it (sec-54, L1).
func (g *goScan) builtin(name string, sc *goScope, at token.Pos) bool {
	return !g.declared[name] && g.home(name, sc, at) == nil
}

func (g *goScan) text(node ast.Node) string {
	var b strings.Builder
	_ = printer.Fprint(&b, g.fset, node)
	return b.String()
}

// where gives the file and the line of the node. A //line directive does not change them: the scan names each place by
// the file that holds it (sec-67, L-1).
func (g *goScan) where(node ast.Node) string {
	position := g.fset.PositionFor(node.Pos(), false)
	return fmt.Sprintf("%s:%d", position.Filename, position.Line)
}

// fileName gives the name of the file as the scan got it. A //line directive before the package clause does not change
// it, so a file cannot take the name of another file of the package or of a production file (sec-67, L-1).
func (g *goScan) fileName(file *ast.File) string {
	return g.fset.PositionFor(file.Pos(), false).Filename
}

// execName gives the import name of os/exec in the file, or "" when it does not import it.
func execName(file *ast.File) string {
	for _, spec := range file.Imports {
		if spec.Path.Value == `"os/exec"` {
			if spec.Name != nil {
				return spec.Name.Name
			}
			return "exec"
		}
	}
	return ""
}

// processPackages are the import paths of the packages that can start a process other than through exec.Command, with
// the functions of each that do it (sec-54 I1): also the raw system calls, which can call execve (sec-67, L-2), and
// golang.org/x/sys/execabs, whose Command and Cmd are those of os/exec under another name (sec-67, L-3).
var processPackages = map[string][]string{"os/exec": nil, "os": {"StartProcess"},
	"syscall":                  {"Exec", "ForkExec", "StartProcess", "Syscall", "Syscall6", "Syscall9", "RawSyscall", "RawSyscall6"},
	"golang.org/x/sys/unix":    {"Exec", "Syscall", "Syscall6", "RawSyscall", "RawSyscall6", "SyscallNoError", "RawSyscallNoError"},
	"golang.org/x/sys/execabs": {"Command", "CommandContext", "Cmd"}}

// processStarts gives a fault for each form of the file that can start a process and that the scan does not read
// (sec-54 I1): a dot import of a package of processPackages (a Command of a dot import is not seen), a use of a
// function of processPackages, such as os.StartProcess, syscall.Exec, syscall.RawSyscall or execabs.Command, by any
// import name, a //go:linkname directive (a body-less function can be an alias of exec.Command) and an import of "C"
// (cgo: C code can start a process, sec-67 info). Each fails closed.
func processStarts(name string, data []byte) []string {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, name, data, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil {
		return []string{name + " does not parse: " + err.Error()}
	}
	var faults []string
	names := map[string]string{}
	for _, spec := range file.Imports {
		imported, _ := strconv.Unquote(spec.Path.Value)
		if imported == "C" {
			faults = append(faults, fmt.Sprintf("%s:%d imports \"C\" (cgo), whose C code can start a process that the scan does not read", name, fset.PositionFor(spec.Pos(), false).Line))
		}
		if _, ok := processPackages[imported]; !ok {
			continue
		}
		short := imported[strings.LastIndex(imported, "/")+1:]
		if spec.Name != nil {
			short = spec.Name.Name
		}
		if short == "." {
			faults = append(faults, fmt.Sprintf("%s:%d imports %s with a dot, so the scan cannot read its functions", name, fset.PositionFor(spec.Pos(), false).Line, imported))
		}
		names[short] = imported
	}
	ast.Inspect(file, func(node ast.Node) bool {
		if selector, ok := node.(*ast.SelectorExpr); ok {
			if x, ok := selector.X.(*ast.Ident); ok && slices.Contains(processPackages[names[x.Name]], selector.Sel.Name) {
				faults = append(faults, fmt.Sprintf("%s:%d uses %s.%s, which starts a process that the scan does not read", name, fset.PositionFor(selector.Pos(), false).Line, names[x.Name], selector.Sel.Name))
			}
		}
		return true
	})
	for _, group := range file.Comments {
		for _, comment := range group.List {
			if strings.HasPrefix(comment.Text, "//go:linkname") {
				faults = append(faults, fmt.Sprintf("%s:%d holds a //go:linkname directive, which can give a function a body of another package that the scan does not read", name, fset.PositionFor(comment.Pos(), false).Line))
			}
		}
	}
	return faults
}

// innerGoReads tells if the scan reads the package of files: a file of it imports os/exec, syscall,
// golang.org/x/sys/unix, golang.org/x/sys/execabs or "C", holds the word StartProcess (of os) or //go:linkname, or does
// not parse (sec-54 I1; sec-67, L-3 and info).
func innerGoReads(files map[string][]byte) bool {
	for name, data := range files {
		if bytes.Contains(data, []byte("StartProcess")) || bytes.Contains(data, []byte("//go:linkname")) {
			return true
		}
		file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.ImportsOnly)
		if err != nil {
			return true
		}
		for _, spec := range file.Imports {
			if path, _ := strconv.Unquote(spec.Path.Value); path != "os" && processPackages[path] != nil || path == "os/exec" || path == "C" {
				return true
			}
		}
	}
	return false
}

// qualified gives the package and the name of a call such as os.Getenv, or "" and "".
func qualified(fun ast.Expr) (string, string) {
	if selector, ok := fun.(*ast.SelectorExpr); ok {
		if x, ok := selector.X.(*ast.Ident); ok {
			return x.Name, selector.Sel.Name
		}
	}
	return "", ""
}

func stringLiteral(expr ast.Expr) (string, bool) {
	lit, ok := expr.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	text, err := strconv.Unquote(lit.Value)
	return text, err == nil
}

// newScope reads one function body into a scope, and each function literal in it into a scope of its own.
func (g *goScan) newScope(file *ast.File, kind *ast.FuncType, body *ast.BlockStmt, name string, method bool, parent *goScope) *goScope {
	sc := &goScope{params: map[string]int{}, variadic: -1, name: name, method: method, parent: parent, file: file, addressed: map[string]bool{}, types: map[string]string{}, body: body, kind: kind}
	index := 0
	if kind.Params != nil {
		for _, field := range kind.Params.List {
			_, variadic := field.Type.(*ast.Ellipsis)
			names := field.Names
			if len(names) == 0 {
				index++
				continue
			}
			for _, id := range names {
				sc.params[id.Name] = index
				sc.types[id.Name] = g.text(field.Type)
				if variadic {
					sc.variadic = index
				}
				index++
			}
		}
	}
	g.scopes = append(g.scopes, sc)
	literalNames := map[*ast.FuncLit]string{}
	// blocks are the nodes around the node that Inspect visits; block gives the innermost one that holds variables.
	var blocks []ast.Node
	block := func() ast.Node {
		for i := len(blocks) - 1; i >= 0; i-- {
			switch blocks[i].(type) {
			case *ast.BlockStmt, *ast.IfStmt, *ast.ForStmt, *ast.RangeStmt, *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.CaseClause, *ast.CommClause:
				return blocks[i]
			}
		}
		return body
	}
	// write is a write of the elements of the slice expression arg, or of the slice that the name arg holds, whose
	// value the scan cannot read.
	write := func(arg ast.Expr, call *ast.CallExpr) {
		sc.defs = append(sc.defs, goDef{lhs: []ast.Expr{arg}, rhs: []ast.Expr{nil}, pos: call.Pos(), end: call.End(), by: call})
	}
	// through is a set of an element of the result of a call, such as append(env)[0] = ... or &same(env)[0]: the
	// result can share the elements of each name or field that the call takes, so each one is written (sec-47, I1).
	through := func(left ast.Expr) {
		if call := callBase(left); call != nil {
			for _, arg := range call.Args {
				switch ast.Unparen(arg).(type) {
				case *ast.Ident, *ast.SelectorExpr:
					write(&ast.SliceExpr{X: ast.Unparen(arg), Lbrack: arg.End(), Rbrack: arg.End()}, call)
				}
			}
		}
	}
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil {
			blocks = blocks[:len(blocks)-1]
			return true
		}
		switch n := node.(type) {
		case *ast.FuncLit:
			g.literals[n] = g.newScope(file, n.Type, n.Body, literalNames[n], false, sc)
			return false
		case *ast.AssignStmt:
			right := n.Rhs
			if n.Tok != token.ASSIGN && n.Tok != token.DEFINE {
				// An op-assign, such as k += "PROXY", gives a value that the scan does not read (security review of
				// PR #44, N4).
				right = make([]ast.Expr, len(n.Lhs))
			}
			in := block()
			sc.defs = append(sc.defs, goDef{lhs: n.Lhs, rhs: right, pos: n.Pos(), end: n.End(), from: in.Pos(), to: in.End(), define: n.Tok == token.DEFINE})
			for _, left := range n.Lhs {
				through(left)
			}
			for i, right := range n.Rhs {
				if lit, ok := right.(*ast.FuncLit); ok && i < len(n.Lhs) {
					if id, ok := n.Lhs[i].(*ast.Ident); ok {
						literalNames[lit] = id.Name
					}
				}
			}
			for i, left := range n.Lhs {
				if selector, ok := left.(*ast.SelectorExpr); ok && i < len(n.Rhs) && len(n.Lhs) == len(n.Rhs) {
					g.fields[selector.Sel.Name] = append(g.fields[selector.Sel.Name], goSite{call: &ast.CallExpr{Fun: n.Rhs[i]}, scope: sc})
				}
			}
		case *ast.ValueSpec:
			lhs := make([]ast.Expr, len(n.Names))
			for i, id := range n.Names {
				lhs[i] = id
			}
			in := block()
			sc.defs = append(sc.defs, goDef{lhs: lhs, rhs: n.Values, pos: n.Pos(), end: n.End(), from: in.Pos(), to: in.End(), define: true})
		case *ast.RangeStmt:
			// A range statement assigns its key and value, with values that the scan does not read (security review
			// after the merge of PR #26, F3). A range with := declares them for the range statement.
			for _, side := range []ast.Expr{n.Key, n.Value} {
				if side != nil {
					sc.defs = append(sc.defs, goDef{lhs: []ast.Expr{side}, rhs: []ast.Expr{nil}, pos: n.Pos(), end: n.X.End(), from: n.Pos(), to: n.End(), define: n.Tok == token.DEFINE})
				}
			}
		case *ast.UnaryExpr:
			// The address of a name, or of an element of it, such as &env or &env[0] (security review of PR #44, N3).
			// The address of an element of a field, such as &h.e[0], is a write of the field (sec-47, F4).
			if n.Op == token.AND {
				if id, ok := n.X.(*ast.Ident); ok {
					sc.addressed[id.Name] = true
				} else if name := elementBase(n.X); name != "" {
					sc.addressed[name] = true
				} else if callBase(n.X) != nil {
					through(n.X)
				} else if fieldBase(n.X, false) != "" {
					sc.defs = append(sc.defs, goDef{lhs: []ast.Expr{n.X}, rhs: []ast.Expr{nil}, pos: n.Pos(), end: n.End(), addressed: true})
				}
			}
		case *ast.BranchStmt:
			if n.Tok == token.GOTO {
				sc.jumps = true
			}
		case *ast.CallExpr:
			sc.calls = append(sc.calls, n)
			pkg, name := g.packageCall(n.Fun, sc)
			id, _ := n.Fun.(*ast.Ident)
			if id != nil && !g.builtin(id.Name, sc, n.Pos()) {
				// A name that a declaration hides is not a builtin, such as a local len := func... (sec-54, L1).
				id = nil
			}
			switch {
			case id != nil && id.Name == "copy" && len(n.Args) > 0:
				// copy writes the elements of its first argument (security review after the merge of PR #26, F3).
				write(n.Args[0], n)
			case id != nil && (id.Name == "len" || id.Name == "cap"):
			case id != nil && id.Name == "append" && len(n.Args) > 0:
				// append writes into the array of its first argument, such as env[:len(env)-1] (security review of
				// PR #44, N3), also of a field, such as h.e[:0] (sec-47, F4).
				if elementBase(n.Args[0]) != "" || fieldBase(n.Args[0], false) != "" {
					write(n.Args[0], n)
				}
			case (pkg == "slices" || pkg == "sort") && !sliceReaders[pkg+"."+name] && len(n.Args) > 0:
				// slices.Replace, sort.Strings and the like write the elements of their first argument.
				write(n.Args[0], n)
			case (pkg == "slices" || pkg == "sort") && sliceReaders[pkg+"."+name]:
			default:
				// A slice of a name or of a field given to any other call can be written through (security review of
				// PR #44, N3; sec-47, F4). A name slices or sort that is not the import is such a call (sec-47, F2).
				for _, arg := range n.Args {
					if _, ok := ast.Unparen(arg).(*ast.SliceExpr); ok && (elementBase(arg) != "" || fieldBase(arg, false) != "") {
						write(arg, n)
					}
				}
			}
		case *ast.ReturnStmt:
			sc.results = append(sc.results, n.Results...)
			sc.returns = append(sc.returns, n.Results)
		case *ast.CompositeLit:
			// A field set in a composite literal, such as &service{env: ...}.
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					if key, ok := kv.Key.(*ast.Ident); ok {
						g.fields[key.Name] = append(g.fields[key.Name], goSite{call: &ast.CallExpr{Fun: kv.Value}, scope: sc})
					}
				}
			}
		}
		blocks = append(blocks, node)
		return true
	})
	return sc
}

// sites gives each call of the function of the scope: the bound call, or each call in the package.
func (g *goScan) sites(sc *goScope) []goSite {
	if sc.bound != nil {
		return []goSite{*sc.bound}
	}
	if sc.name == "" {
		return nil
	}
	var found []goSite
	for _, other := range g.scopes {
		for _, call := range other.calls {
			switch fun := call.Fun.(type) {
			case *ast.Ident:
				if !sc.method && fun.Name == sc.name && (sc.parent == nil || within(other, sc.parent)) {
					found = append(found, goSite{call: call, scope: other})
				}
			case *ast.SelectorExpr:
				if sc.method && fun.Sel.Name == sc.name {
					found = append(found, goSite{call: call, scope: other})
				}
			}
		}
	}
	return found
}

// base gives the scope, or the scope of which sc is a copy bound to one call.
func (sc *goScope) base() *goScope {
	if sc != nil && sc.origin != nil {
		return sc.origin
	}
	return sc
}

// within tells if the scope inner is the scope outer or inside it. A scope bound to one call is its origin.
func within(inner, outer *goScope) bool {
	outer = outer.base()
	for s := inner.base(); s != nil; s = s.parent {
		if s == outer {
			return true
		}
	}
	return false
}

// goValue is one value that an expression can have: an expression in a scope, or nil when the scan cannot read it.
type goValue struct {
	expr  ast.Expr
	scope *goScope
}

// values gives the values of the name at the position at of the scope: of each assignment of it in the scope that
// declares it (home), and of each argument that a call gives it when it is a parameter. spread is true for a variadic
// parameter. An assignment in another scope, such as a function literal, is not read: escapes refuses it.
func (g *goScan) values(name string, sc *goScope, at token.Pos) ([]goValue, bool, bool) {
	if s := g.home(name, sc, at); s != nil {
		var found []goValue
		defined := false
		for _, def := range s.defs {
			for i, left := range def.lhs {
				id, ok := left.(*ast.Ident)
				if !ok || id.Name != name {
					continue
				}
				defined = true
				switch {
				case len(def.rhs) == len(def.lhs):
					found = append(found, goValue{def.rhs[i], s})
				case len(def.rhs) == 1 && i == 0:
					// p, err := exec.LookPath("go"): the first value of the call.
					found = append(found, goValue{def.rhs[0], s})
				case len(def.rhs) == 1 && g.resultValues(def.rhs[0], i, s) != nil:
					// project, env := applied(t): the value at the place i of each return of a function of the package
					// (sec-8 F3).
					found = append(found, g.resultValues(def.rhs[0], i, s)...)
				case len(def.rhs) == 0:
				default:
					found = append(found, goValue{nil, s})
				}
			}
		}
		if index, ok := s.params[name]; ok {
			defined = true
			variadic := index == s.variadic
			sites := g.sites(s)
			if len(sites) == 0 {
				found = append(found, goValue{nil, s})
			}
			for _, site := range sites {
				args := site.call.Args
				switch {
				case variadic && site.call.Ellipsis.IsValid() && len(args) > index:
					found = append(found, goValue{args[len(args)-1], site.scope})
				case variadic:
					var parts []ast.Expr
					if len(args) > index {
						parts = args[index:]
					}
					found = append(found, goValue{&ast.CompositeLit{Elts: parts}, site.scope})
				case len(args) > index:
					found = append(found, goValue{args[index], site.scope})
				default:
					found = append(found, goValue{nil, site.scope})
				}
			}
			return found, true, variadic
		}
		if defined {
			return found, true, false
		}
	}
	if value, ok := g.consts[name]; ok {
		return []goValue{{value, nil}}, true, false
	}
	return nil, false, false
}

// resultValues gives the value at the place i of each return statement of the function that expr calls in the scope
// sc: a function of the package, or a function literal held in a variable of the same name in a scope that holds sc.
// It is nil when expr is not such a call or a return statement does not give that place.
func (g *goScan) resultValues(expr ast.Expr, i int, sc *goScope) []goValue {
	call, ok := expr.(*ast.CallExpr)
	if !ok {
		return nil
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok {
		return nil
	}
	f := g.funcs[id.Name]
	for _, other := range g.scopes {
		if f == nil && other.parent != nil && !other.method && other.name == id.Name && within(sc, other.parent) {
			f = other
		}
	}
	if f == nil || len(f.returns) == 0 {
		return nil
	}
	var found []goValue
	for _, results := range f.returns {
		if i >= len(results) {
			return nil
		}
		found = append(found, goValue{results[i], f})
	}
	return found
}

// program reads what the program expression is.
func (g *goScan) program(expr ast.Expr, sc *goScope, depth int) goProgram {
	if depth > 16 || expr == nil {
		return programUnknown
	}
	switch v := expr.(type) {
	case *ast.BasicLit:
		text, ok := stringLiteral(v)
		if !ok {
			return programUnknown
		}
		if path.Base(text) == "go" {
			return programGo
		}
		return programNotGo
	case *ast.ParenExpr:
		return g.program(v.X, sc, depth+1)
	case *ast.Ident:
		values, found, _ := g.values(v.Name, sc, v.Pos())
		if !found {
			return programUnknown
		}
		result := programNotGo
		for _, value := range values {
			result = max(result, g.program(value.expr, value.scope, depth+1))
		}
		return result
	case *ast.CompositeLit:
		// The variadic arguments of one call: index 0 is read by IndexExpr.
		return programUnknown
	case *ast.IndexExpr:
		// os.Args is read by the path of its import, as each package of knownPackages: a local or a parameter named os,
		// or an import of another path as os, is not os.Args (sec-54b, M1-1).
		if pkg, name := g.packageCall(v.X, sc); pkg == "os" && name == "Args" {
			return programNotGo
		}
		id, ok := v.X.(*ast.Ident)
		if !ok {
			return programUnknown
		}
		values, found, _ := g.values(id.Name, sc, id.Pos())
		if !found {
			return programUnknown
		}
		position := -1
		if lit, ok := v.Index.(*ast.BasicLit); ok && lit.Kind == token.INT {
			position, _ = strconv.Atoi(lit.Value)
		}
		result := programNotGo
		for _, value := range values {
			composite, ok := value.expr.(*ast.CompositeLit)
			if !ok || position < 0 {
				result = max(result, programUnknown)
				continue
			}
			if position < len(composite.Elts) {
				result = max(result, g.program(composite.Elts[position], value.scope, depth+1))
			} else {
				result = max(result, programUnknown)
			}
		}
		return result
	case *ast.CallExpr:
		pkg, name := g.packageCall(v.Fun, sc)
		switch {
		case pkg == "os" && name == "Getenv" && len(v.Args) == 1:
			if text, _ := stringLiteral(v.Args[0]); text == "STEGO_TEST_PINNED_GO" {
				return programGo
			}
			return programUnknown
		case (pkg == "filepath" || pkg == "path") && name == "Join" && len(v.Args) > 0:
			return g.program(v.Args[len(v.Args)-1], sc, depth+1)
		case sc != nil && pkg == execName(sc.file) && name == "LookPath" && len(v.Args) == 1:
			return g.program(v.Args[0], sc, depth+1)
		}
		if id, ok := v.Fun.(*ast.Ident); ok {
			if f := g.funcs[id.Name]; f != nil {
				if len(f.results) == 0 {
					return programUnknown
				}
				result := programNotGo
				for _, r := range f.results {
					result = max(result, g.program(r, f, depth+1))
				}
				return result
			}
		}
	}
	return programUnknown
}

// envFault gives the reason why expr is not an environment of localtest, or "".
func (g *goScan) envFault(expr ast.Expr, sc *goScope, depth int) string {
	if depth > 16 || expr == nil {
		return "an environment that the scan cannot read"
	}
	switch v := expr.(type) {
	case *ast.ParenExpr:
		return g.envFault(v.X, sc, depth+1)
	case *ast.CallExpr:
		pkg, name := g.packageCall(v.Fun, sc)
		if pkg == "localtest" && name == "FillEnv" {
			return ""
		}
		if pkg == "localtest" && name == "GoEnv" {
			if v.Ellipsis.IsValid() && len(v.Args) > 0 {
				for _, arg := range v.Args[:len(v.Args)-1] {
					if why := g.entryFault(arg, sc, depth+1); why != "" {
						return why
					}
				}
				return g.sliceFault(v.Args[len(v.Args)-1], sc, depth+1)
			}
			for _, arg := range v.Args {
				if why := g.entryFault(arg, sc, depth+1); why != "" {
					return why
				}
			}
			return ""
		}
		if id, ok := v.Fun.(*ast.Ident); ok {
			if f := g.funcs[id.Name]; f != nil && len(f.results) > 0 {
				for _, r := range f.results {
					if why := g.envFault(r, f, depth+1); why != "" {
						return why
					}
				}
				return ""
			}
		}
	case *ast.Ident:
		values, found, _ := g.values(v.Name, sc, v.Pos())
		if found && len(values) > 0 {
			if why := g.packageVariable(v, sc); why != "" {
				return why
			}
			if home := g.home(v.Name, sc, v.Pos()); home != nil && g.escapes(v.Name, home) {
				return "an environment of localtest whose name a function literal assigns or whose address is taken, which the scan cannot follow: " + v.Name
			}
			for _, value := range values {
				if why := g.envFault(value.expr, value.scope, depth+1); why != "" {
					return why
				}
			}
			if why := g.mutated(v.Name, sc, v.Pos()); why != "" {
				return why
			}
			return ""
		}
	case *ast.SelectorExpr:
		// A field, such as the environment of a fixture (s.env of cmd/stego, sec-8 F3): each value that the package
		// gives a field of the name, of any type, in an assignment or a composite literal, must be one.
		sets := g.fields[v.Sel.Name]
		if len(sets) > 0 {
			if why := g.fieldWritten(v.Sel.Name); why != "" {
				return why
			}
			for _, set := range sets {
				if why := g.envFault(set.call.Fun, set.scope, depth+1); why != "" {
					return why
				}
			}
			return ""
		}
	}
	return "an environment that is not of localtest as its outermost expression: " + g.text(expr)
}

// packageVariable gives a reason when the name is a variable of the package, not a constant: any function of the
// package, such as init, can set it, and values reads only its declaration (security review of PR #44, N5).
func (g *goScan) packageVariable(id *ast.Ident, sc *goScope) string {
	if g.home(id.Name, sc, id.Pos()) == nil && g.constants[id.Name] == nil {
		return "a package variable, which any function of the package can set, as an environment or entry of localtest: " + id.Name
	}
	return ""
}

// home gives the scope that declares the local name that is a variable at the position at of the scope sc, or has it
// as a parameter, or nil for a name of the package. A scope that only assigns the name is not its home (security
// review of PR #44, N2), and a declaration in a block holds only in that block, after it (N1).
func (g *goScan) home(name string, sc *goScope, at token.Pos) *goScope {
	for s := sc; s != nil; s = s.parent {
		if _, ok := s.params[name]; ok {
			return s
		}
		if s.decl(name, at) >= 0 {
			return s
		}
	}
	return nil
}

// shadowed tells whether the name in the scope other, at the position at, is a variable of other or of a scope
// between other and the scope outer, not the name of outer: a parameter, or a declaration whose block holds at and
// that comes before at (security review of PR #44, N1).
func shadowed(name string, other, outer *goScope, at token.Pos) bool {
	outer = outer.base()
	for s := other.base(); s != nil && s != outer; s = s.parent {
		if _, ok := s.params[name]; ok {
			return true
		}
		if s.decl(name, at) >= 0 {
			return true
		}
	}
	return false
}

// elementBase gives the name of the slice whose elements the left side left sets, such as env of env[0] or of the
// first argument env[1:] of copy, or "".
func elementBase(left ast.Expr) string {
	element := false
	for {
		switch v := left.(type) {
		case *ast.ParenExpr:
			left = v.X
			continue
		case *ast.IndexExpr:
			left, element = v.X, true
			continue
		case *ast.SliceExpr:
			left, element = v.X, true
			continue
		case *ast.Ident:
			if element {
				return v.Name
			}
		}
		return ""
	}
}

// callBase gives the call whose result the left side left sets an element of, such as same(env) of same(env)[0], or
// nil.
func callBase(left ast.Expr) *ast.CallExpr {
	element := false
	for {
		switch v := left.(type) {
		case *ast.ParenExpr:
			left = v.X
			continue
		case *ast.IndexExpr:
			left, element = v.X, true
			continue
		case *ast.SliceExpr:
			left, element = v.X, true
			continue
		case *ast.CallExpr:
			if element {
				return v
			}
		}
		return nil
	}
}

// mutated gives a reason when an element of the slice variable name, seen at the position at of the scope sc, is set:
// by an index, by copy, append or a function of slices or sort, in the scope that declares the name or a function
// literal in it, also one that sc does not call (security review after the merge of PR #26, F3), where the name is
// not a variable of that literal or of a block (security review of PR #44, N1). For a name of the package, each
// scope counts.
func (g *goScan) mutated(name string, sc *goScope, at token.Pos) string {
	home := g.home(name, sc, at)
	for _, other := range g.scopes {
		if home != nil && !within(other, home) {
			continue
		}
		for _, def := range other.defs {
			for _, left := range def.lhs {
				if elementBase(left) != name || shadowed(name, other, home, def.pos) {
					continue
				}
				if def.by != nil {
					return "an environment of localtest whose entries a call can set: " + g.text(def.by)
				}
				return "an environment of localtest whose entry is set after it: " + g.text(left)
			}
		}
	}
	return ""
}

// fieldWritten gives a reason when an entry of a field of the name is set anywhere in the package: by an index, such
// as h.e[0] = ..., or by a call that can write the elements of the field, such as copy(h.e, ...) or fill(h.e). The
// values of a field are read by its name only, so each field of the name counts (sec-44b, L4).
func (g *goScan) fieldWritten(name string) string {
	for _, sc := range g.scopes {
		for _, def := range sc.defs {
			for _, left := range def.lhs {
				if fieldBase(left, def.by != nil) != name {
					continue
				}
				if def.by != nil {
					return "an environment of localtest in the field " + name + ", whose entries a call can set: " + g.text(def.by)
				}
				if def.addressed {
					return "an environment of localtest in the field " + name + ", the address of whose entry is taken: &" + g.text(left)
				}
				return "an environment of localtest in the field " + name + ", whose entry is set: " + g.text(left)
			}
		}
	}
	return ""
}

// fieldBase gives the name of the field whose elements the left side left sets, such as e of h.e[0], or of h.e when
// a call writes it (call), or "".
func fieldBase(left ast.Expr, call bool) string {
	element := call
	for {
		switch v := left.(type) {
		case *ast.ParenExpr:
			left = v.X
			continue
		case *ast.IndexExpr:
			left, element = v.X, true
			continue
		case *ast.SliceExpr:
			left, element = v.X, true
			continue
		case *ast.SelectorExpr:
			if element {
				return v.Sel.Name
			}
		}
		return ""
	}
}

// callReaders are the calls that do not write the elements of a slice that they take by name: the builtins other than
// clear and copy (whose first argument newScope writes), and the environments of localtest. The functions of slices
// and sort are read by newScope (sliceReaders). append(env) can give a slice that shares the elements of env: a set of
// an element of such a result is a write of env (sec-47, I1), and a second name for it is out of scope.
var callReaders = map[string]bool{"len": true, "cap": true, "append": true, "copy": true, "print": true, "println": true,
	"min": true, "max": true, "panic": true, "make": true, "new": true, "delete": true, "close": true,
	"localtest.GoEnv": true, "localtest.FillEnv": true}

// messageReaders are the methods of testing.T and the functions of fmt that format their arguments into a message and
// do not write them, on a parameter of a testing type or on the import fmt only (messageReader, sec-47 F1). A method
// of the package of the same name is read in its place.
var messageReaders = map[string]bool{"Log": true, "Logf": true, "Error": true, "Errorf": true, "Fatal": true,
	"Fatalf": true, "Skip": true, "Skipf": true, "Sprint": true, "Sprintf": true, "Sprintln": true, "Print": true,
	"Printf": true, "Println": true, "Fprint": true, "Fprintf": true, "Fprintln": true}

// callees gives the scopes of the functions that the call can call: a function literal, a function literal held in a
// variable of a scope that holds sc, a function of the package, or each method of the package of the name. known is
// false when the scan does not know what the call calls.
func (g *goScan) callees(call *ast.CallExpr, sc *goScope) ([]*goScope, bool) {
	switch fun := ast.Unparen(call.Fun).(type) {
	case *ast.FuncLit:
		return []*goScope{g.literals[fun]}, g.literals[fun] != nil
	case *ast.Ident:
		// A local name is the function literal that it holds only when its one value is that literal: a parameter, a
		// name set again, two declarations of the name in the home scope or a value that is not a literal is not known
		// (sec-47, F1, B4 and B5). A package name is a function of the package.
		if home := g.home(fun.Name, sc, call.Pos()); home != nil {
			if _, param := home.params[fun.Name]; param {
				return nil, false
			}
			// A name whose address is taken can be set through it, such as *p = func..., and a function literal in
			// it can set it: its value is not known (sec-54, L3).
			if g.escapes(fun.Name, home) {
				return nil, false
			}
			sets := 0
			var found *goScope
			for _, other := range g.scopes {
				if !within(other, home) {
					continue
				}
				for _, def := range other.defs {
					for i, left := range def.lhs {
						if id, ok := left.(*ast.Ident); !ok || id.Name != fun.Name || shadowed(fun.Name, other, home, def.pos) {
							continue
						}
						sets++
						if i < len(def.rhs) && len(def.rhs) == len(def.lhs) {
							if lit, ok := def.rhs[i].(*ast.FuncLit); ok {
								found = g.literals[lit]
							}
						}
					}
				}
			}
			if sets != 1 || found == nil {
				return nil, false
			}
			return []*goScope{found}, true
		}
		return []*goScope{g.funcs[fun.Name]}, g.funcs[fun.Name] != nil
	case *ast.SelectorExpr:
		// A method expression, such as T.m(t, env) or (*T).m(t, env), takes the receiver as its first argument, and a
		// field of the package of the name holds a function that the scan does not read (sec-47, F1, B2 and B3).
		switch x := ast.Unparen(fun.X).(type) {
		case *ast.Ident:
			if g.types[x.Name] && g.home(x.Name, sc, call.Pos()) == nil {
				return nil, false
			}
		case *ast.StarExpr, *ast.IndexExpr, *ast.IndexListExpr, *ast.ArrayType, *ast.MapType, *ast.FuncType, *ast.InterfaceType, *ast.StructType:
			return nil, false
		}
		if g.members[fun.Sel.Name] || len(g.fields[fun.Sel.Name]) > 0 {
			return nil, false
		}
		// A method is a method of the package of the name only on a value of a type of the package that embeds no type
		// of another package; a value of another type, such as w of w := other.New(), can have a method of the name
		// that writes (sec-54, L2).
		var found []*goScope
		for _, other := range g.scopes {
			if other.method && other.name == fun.Sel.Name && other.origin == nil && g.packageValue(fun.X, sc, call.Pos(), 0) {
				found = append(found, other)
			}
		}
		if len(found) == 0 && messageReaders[fun.Sel.Name] && g.messageReader(fun.X, sc, call.Pos()) {
			return nil, true
		}
		return found, len(found) > 0
	}
	return nil, false
}

// packageValue tells whether x, at the position at of the scope sc, is a value of a type of the package that
// packageType accepts: a composite literal of it or its address, a receiver, a parameter of the type, a local whose
// each value is one, or the result of new or of a function of the package whose first result is of the type. Each
// other value, such as a name of an import or a result of a call of another package, is not (sec-54, L2).
func (g *goScan) packageValue(x ast.Expr, sc *goScope, at token.Pos, depth int) bool {
	if depth > 8 || sc == nil {
		return false
	}
	switch v := ast.Unparen(x).(type) {
	case *ast.CompositeLit:
		return g.packageType(v.Type, 0)
	case *ast.UnaryExpr:
		return v.Op == token.AND && g.packageValue(v.X, sc, at, depth+1)
	case *ast.CallExpr:
		id, ok := ast.Unparen(v.Fun).(*ast.Ident)
		if !ok {
			return false
		}
		if id.Name == "new" && g.builtin("new", sc, v.Pos()) && len(v.Args) == 1 {
			return g.packageType(v.Args[0], 0)
		}
		f := g.funcs[id.Name]
		if f == nil || g.home(id.Name, sc, v.Pos()) != nil || f.kind.Results == nil || len(f.kind.Results.List) == 0 {
			return false
		}
		return g.packageType(f.kind.Results.List[0].Type, 0)
	case *ast.Ident:
		home := g.home(v.Name, sc, at)
		if home == nil {
			for s := sc.base(); s != nil; s = s.parent {
				if s.parent == nil && s.receiver != nil && s.receiver.Name == v.Name {
					return g.packageType(s.receiverType, 0)
				}
			}
			return false
		}
		if _, param := home.params[v.Name]; param {
			for _, field := range home.kind.Params.List {
				for _, id := range field.Names {
					if id.Name == v.Name {
						return g.packageType(field.Type, 0)
					}
				}
			}
			return false
		}
		if g.escapes(v.Name, home) {
			return false
		}
		values, found, _ := g.values(v.Name, sc, at)
		if !found || len(values) == 0 {
			return false
		}
		for _, value := range values {
			if value.expr == nil || !g.packageValue(value.expr, value.scope, value.expr.Pos(), depth+1) {
				return false
			}
		}
		return true
	}
	return false
}

// packageType tells whether the type expression t is a type of the package, or a pointer to one or an instance of a
// generic one, whose methods are all methods of the package: not an alias, not an interface or a type whose
// underlying type is named (such as type w other.Writer), and a struct that embeds only such types.
func (g *goScan) packageType(t ast.Expr, depth int) bool {
	if depth > 8 || t == nil {
		return false
	}
	switch v := ast.Unparen(t).(type) {
	case *ast.StarExpr:
		return g.packageType(v.X, depth+1)
	case *ast.IndexExpr:
		return g.packageType(v.X, depth+1)
	case *ast.IndexListExpr:
		return g.packageType(v.X, depth+1)
	case *ast.Ident:
		// A type of a function body or a type parameter can hide a type of the package: such a name is not known
		// (sec-54b, L2-1).
		spec := g.typeSpecs[v.Name]
		if spec == nil || spec.Assign.IsValid() || g.localTypes[v.Name] {
			return false
		}
		switch underlying := spec.Type.(type) {
		case *ast.Ident, *ast.SelectorExpr, *ast.IndexExpr, *ast.IndexListExpr, *ast.ParenExpr, *ast.InterfaceType:
			return false
		case *ast.StructType:
			for _, field := range underlying.Fields.List {
				if len(field.Names) == 0 && !g.packageType(field.Type, depth+1) {
					return false
				}
			}
		}
		return true
	}
	return false
}

// messageReader tells whether x, the receiver of a call of a name of messageReaders, is the import fmt, or a
// parameter of the type *testing.T, *testing.B, *testing.F or testing.TB that no declaration hides: a value of
// another type, such as a struct with a function field Logf, is not a message reader (sec-47, F1, B1).
func (g *goScan) messageReader(x ast.Expr, sc *goScope, at token.Pos) bool {
	id, ok := x.(*ast.Ident)
	if !ok {
		return false
	}
	if g.imported(sc.file, id.Name, "fmt") {
		return true
	}
	home := g.home(id.Name, sc, at)
	if home == nil || home.decl(id.Name, at) >= 0 || !g.imported(sc.file, "testing", "testing") {
		return false
	}
	_, param := home.params[id.Name]
	switch home.types[id.Name] {
	case "*testing.T", "*testing.B", "*testing.F", "testing.TB":
		return param
	}
	return false
}

// knownPackages are the import paths of the packages whose functions the scan reads, by the name that it reads them
// by. The scan decides by the path of the import, not by its name (sec-54, M1).
var knownPackages = map[string]string{"slices": "slices", "sort": "sort", "fmt": "fmt", "os": "os",
	"filepath": "path/filepath", "path": "path", "localtest": "github.com/910-software-solutions/stego/internal/localtest"}

// packageCall gives the package and the name of a call such as localtest.GoEnv, as qualified does, or "" and "" when
// the name before the dot is not the name of an import of the file of sc, such as a local variable localtest or slices
// with a method of the name (sec-47, F2). The package is the name of knownPackages of the path of the import, also
// when the file imports it under another name, such as sort for the path slices; an import of another path under a
// name of knownPackages, such as golang.org/x/exp/slices, is "" and "", which the scan does not know (sec-54, M1).
func (g *goScan) packageCall(fun ast.Expr, sc *goScope) (string, string) {
	pkg, name := qualified(fun)
	if pkg == "" || sc == nil || !g.imported(sc.file, pkg, "") {
		return "", ""
	}
	for known, path := range knownPackages {
		if g.imported(sc.file, pkg, path) {
			return known, name
		}
	}
	if knownPackages[pkg] != "" {
		return "", ""
	}
	return pkg, name
}

// keeps tells whether the scope sc, or a function literal in it, gives the parameter name a second name that shares
// its elements: it returns the name, sets a variable, a field or an element to it, sends it, or puts it in a
// composite literal. A set of the Env of a command to it is read by the check of the command (sec-47, I1).
func (g *goScan) keeps(name string, sc *goScope) bool {
	kept := false
	// is tells whether expr is the name, or a slice or the address of it, such as e[1:] or &e, which shares its
	// elements (sec-54, L4). A conversion is a call that callWrites reads.
	var is func(expr ast.Expr) bool
	is = func(expr ast.Expr) bool {
		switch v := ast.Unparen(expr).(type) {
		case *ast.Ident:
			return v.Name == name
		case *ast.SliceExpr:
			return is(v.X)
		case *ast.UnaryExpr:
			return v.Op == token.AND && is(v.X)
		}
		return false
	}
	ast.Inspect(sc.body, func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.ReturnStmt:
			kept = kept || slices.ContainsFunc(n.Results, is)
		case *ast.AssignStmt:
			for i, right := range n.Rhs {
				if is(right) && (i >= len(n.Lhs) || len(n.Lhs) != len(n.Rhs) || commandEnv(n.Lhs[i]) == "") {
					kept = true
				}
			}
		case *ast.ValueSpec:
			kept = kept || slices.ContainsFunc(n.Values, is)
		case *ast.SendStmt:
			kept = kept || is(n.Value)
		case *ast.CompositeLit:
			for _, elt := range n.Elts {
				if kv, ok := elt.(*ast.KeyValueExpr); ok {
					elt = kv.Value
				}
				kept = kept || is(elt)
			}
		}
		return !kept
	})
	return kept
}

// imported tells whether name in the file is the name of the import of the package path, or of any import when path
// is "", and not a name that the file declares in a function (sec-47, F2). A name of the package cannot be the name of
// an import of a file.
func (g *goScan) imported(file *ast.File, name, path string) bool {
	if file == nil || name == "" || g.local[file][name] {
		return false
	}
	for _, spec := range file.Imports {
		imported, err := strconv.Unquote(spec.Path.Value)
		if err != nil || path != "" && imported != path {
			continue
		}
		as := imported[strings.LastIndex(imported, "/")+1:]
		if spec.Name != nil {
			as = spec.Name.Name
		}
		if as == name {
			return true
		}
	}
	return false
}

// localNames gives the names that the file declares in its functions: each parameter, result and receiver, and
// each name of :=, var, const, type and range in a function body.
func localNames(file *ast.File) map[string]bool {
	names := map[string]bool{}
	fields := func(list *ast.FieldList) {
		if list == nil {
			return
		}
		for _, field := range list.List {
			for _, id := range field.Names {
				names[id.Name] = true
			}
		}
	}
	var inspect func(node ast.Node) bool
	inspect = func(node ast.Node) bool {
		switch n := node.(type) {
		case *ast.FuncType:
			fields(n.Params)
			fields(n.Results)
		case *ast.AssignStmt:
			if n.Tok == token.DEFINE {
				for _, left := range n.Lhs {
					if id, ok := left.(*ast.Ident); ok {
						names[id.Name] = true
					}
				}
			}
		case *ast.RangeStmt:
			if n.Tok == token.DEFINE {
				for _, side := range []ast.Expr{n.Key, n.Value} {
					if id, ok := side.(*ast.Ident); ok {
						names[id.Name] = true
					}
				}
			}
		case *ast.ValueSpec:
			for _, id := range n.Names {
				names[id.Name] = true
			}
		case *ast.TypeSpec:
			names[n.Name.Name] = true
		case *ast.LabeledStmt:
			names[n.Label.Name] = true
		}
		return true
	}
	for _, decl := range file.Decls {
		if d, ok := decl.(*ast.FuncDecl); ok {
			fields(d.Recv)
			ast.Inspect(d.Type, inspect)
			if d.Body != nil {
				ast.Inspect(d.Body, inspect)
			}
			continue
		}
		// A function literal in the value of a package variable declares names in its body too.
		ast.Inspect(decl, func(node ast.Node) bool {
			if lit, ok := node.(*ast.FuncLit); ok {
				ast.Inspect(lit, inspect)
				return false
			}
			return true
		})
	}
	return names
}

// callWrites tells whether the call can write the elements of a slice given to it by name or as a field as the
// argument i: a call that is not in callReaders, not of slices or sort, and not a function of the package, a method of
// the package or a function literal whose parameter at that place is not written (sec-44b, L1). A call that the scan
// cannot read, such as a function or method of another package, writes.
func (g *goScan) callWrites(call *ast.CallExpr, i int, sc *goScope) bool {
	// A qualified name is a package only where the file imports it under that name and declares no local of it, read
	// by the path of the import (sec-47, F2; sec-54, M1), and a builtin only where no local declaration hides it.
	pkg, name := g.packageCall(call.Fun, sc)
	key := pkg + "." + name
	if id, ok := call.Fun.(*ast.Ident); ok {
		key = id.Name
		if !g.builtin(id.Name, sc, call.Pos()) {
			key = ""
		}
	}
	// A function of slices or sort, by the path of its import (packageCall, sec-54 M1), is read by newScope, which
	// writes the first argument of each one that sliceReaders does not name.
	if callReaders[key] || pkg == "slices" || pkg == "sort" {
		return false
	}
	callees, known := g.callees(call, sc)
	if !known {
		return true
	}
	for _, callee := range callees {
		param := ""
		for p, index := range callee.params {
			if index == i || index == callee.variadic && i > index {
				param = p
			}
		}
		if param == "" || param == "_" {
			continue
		}
		// A callee that returns its parameter or keeps it in another variable, a field or a literal gives a second
		// slice that shares it, which the scan does not follow (sec-47, I1).
		if g.keeps(param, callee) {
			return true
		}
		for _, other := range g.scopes {
			if within(other, callee) && other.addressed[param] {
				return true
			}
		}
		if g.mutated(param, callee, token.NoPos) != "" {
			return true
		}
	}
	return false
}

// sliceFault gives the reason why the entries of the slice expr cannot be read or set a go setting, or "".
func (g *goScan) sliceFault(expr ast.Expr, sc *goScope, depth int) string {
	if depth > 24 || expr == nil {
		return "entries that the scan cannot read"
	}
	key := fmt.Sprintf("slice %p %d", sc, expr.Pos())
	if g.seen[key] {
		return ""
	}
	g.seen[key] = true
	switch v := expr.(type) {
	case *ast.ParenExpr:
		return g.sliceFault(v.X, sc, depth+1)
	case *ast.CompositeLit:
		for _, elt := range v.Elts {
			if why := g.entryFault(elt, sc, depth+1); why != "" {
				return why
			}
		}
		return ""
	case *ast.CallExpr:
		pkg, name := g.packageCall(v.Fun, sc)
		if pkg == "localtest" && (name == "PostgresEnv" || name == "PostgresVersionsEnv") {
			return ""
		}
		// A copy of a slice holds its entries (sec-8 F3).
		if pkg == "slices" && name == "Clone" && len(v.Args) == 1 {
			return g.sliceFault(v.Args[0], sc, depth+1)
		}
		// A call of a function of the package whose every result is a slice that the scan reads, such as moduleOf of
		// cmd/stego (sec-8 F3).
		if id, ok := v.Fun.(*ast.Ident); ok {
			if f := g.funcs[id.Name]; f != nil && len(f.results) > 0 {
				for _, r := range f.results {
					if why := g.sliceFault(r, f, depth+1); why != "" {
						return why
					}
				}
				return ""
			}
		}
		if id, ok := v.Fun.(*ast.Ident); ok && id.Name == "append" && g.builtin("append", sc, id.Pos()) && len(v.Args) > 0 {
			if why := g.sliceFault(v.Args[0], sc, depth+1); why != "" {
				return why
			}
			rest := v.Args[1:]
			if v.Ellipsis.IsValid() && len(rest) > 0 {
				if why := g.sliceFault(rest[len(rest)-1], sc, depth+1); why != "" {
					return why
				}
				rest = rest[:len(rest)-1]
			}
			for _, arg := range rest {
				if why := g.entryFault(arg, sc, depth+1); why != "" {
					return why
				}
			}
			return ""
		}
	case *ast.Ident:
		if v.Name == "nil" && g.builtin("nil", sc, v.Pos()) {
			return ""
		}
		values, found, _ := g.values(v.Name, sc, v.Pos())
		if found {
			if why := g.packageVariable(v, sc); why != "" {
				return why
			}
			if home := g.home(v.Name, sc, v.Pos()); home != nil && g.escapes(v.Name, home) {
				return "entries after localtest whose name a function literal assigns or whose address is taken, which the scan cannot follow: " + v.Name
			}
			for _, value := range values {
				if why := g.sliceFault(value.expr, value.scope, depth+1); why != "" {
					return why
				}
			}
			if why := g.mutated(v.Name, sc, v.Pos()); why != "" {
				return why
			}
			return ""
		}
	case *ast.SelectorExpr:
		// A field: each value that the package gives it. A field is read once, so a value that holds the field
		// itself, such as s.entries = append(slices.Clone(s.entries), ...), ends the read (sec-8 F3).
		sets := g.fields[v.Sel.Name]
		if g.seen["field "+v.Sel.Name] && len(sets) > 0 {
			return ""
		}
		g.seen["field "+v.Sel.Name] = true
		if len(sets) > 0 {
			if why := g.fieldWritten(v.Sel.Name); why != "" {
				return why
			}
			for _, set := range sets {
				if why := g.sliceFault(set.call.Fun, set.scope, depth+1); why != "" {
					return why
				}
			}
			return ""
		}
	}
	return "entries that the scan cannot read after localtest: " + g.text(expr)
}

// nameTexts gives the text values of the name in the scope: each value of a local name or parameter, which must
// each be a string literal, or the value of a package constant. It is false for a package variable, for a value that
// is not a string literal, for a name that the scan does not find, and for a local that the scan cannot follow: one
// whose address the function takes or that a function literal in it assigns, as values reads only the assignments
// of its own scope (security review of PR #13, confirmation, N1).
func (g *goScan) nameTexts(name string, sc *goScope, at token.Pos) ([]string, bool) {
	values, found, _ := g.values(name, sc, at)
	if !found || len(values) == 0 {
		return nil, false
	}
	var texts []string
	for _, value := range values {
		if value.scope == nil && g.constants[name] == nil {
			return nil, false
		}
		if value.scope != nil && g.escapes(name, value.scope) {
			return nil, false
		}
		text, ok := stringLiteral(value.expr)
		if !ok {
			return nil, false
		}
		texts = append(texts, text)
	}
	return texts, true
}

// escapes tells whether the local name of the scope sc can change in a way that values does not read: sc or a scope
// of a function literal in it takes its address, or a scope of a function literal in it assigns it, also by a range
// statement or copy, where the name is not a variable of that literal (security review after the merge of PR #26, F3).
func (g *goScan) escapes(name string, sc *goScope) bool {
	for _, other := range g.scopes {
		if !within(other, sc) {
			continue
		}
		if other.addressed[name] {
			return true
		}
		if other == sc.base() {
			continue
		}
		for _, def := range other.defs {
			if def.define {
				continue
			}
			for _, left := range def.lhs {
				if id, ok := left.(*ast.Ident); ok && id.Name == name && !shadowed(name, other, sc, def.pos) {
					return true
				}
			}
		}
	}
	return false
}

// entryFault gives the reason why the entry expr cannot be read or sets a go setting, or "".
func (g *goScan) entryFault(expr ast.Expr, sc *goScope, depth int) string {
	if depth > 24 || expr == nil {
		return "an entry that the scan cannot read"
	}
	switch v := expr.(type) {
	case *ast.ParenExpr:
		return g.entryFault(v.X, sc, depth+1)
	case *ast.BasicLit:
		text, ok := stringLiteral(v)
		if !ok {
			break
		}
		name, _, found := strings.Cut(text, "=")
		if !found {
			return "an entry with no = after localtest: " + text
		}
		if innerGoSettings[name] && !innerGoAllowed[text] {
			return "an entry after localtest that sets the go setting " + name + ": " + text
		}
		return ""
	case *ast.BinaryExpr:
		if v.Op != token.ADD {
			break
		}
		left := v.X
		for {
			inner, ok := left.(*ast.BinaryExpr)
			if !ok || inner.Op != token.ADD {
				break
			}
			left = inner.X
		}
		texts := []string{}
		if text, ok := stringLiteral(left); ok {
			texts = append(texts, text)
		} else {
			// A name that holds the name of the setting, followed by "=", such as processVariable + "=" + value (fix of
			// PR #7, internal/compiler): it is resolved in the scope of the entry first, so a local name that shadows a
			// constant gives its own values, and at the package level only a constant counts, as code can set a
			// package variable (security review of PR #13, L2).
			id, isIdent := left.(*ast.Ident)
			if !isIdent {
				break
			}
			names, ok := g.nameTexts(id.Name, sc, id.Pos())
			if !ok {
				break
			}
			rest := ""
			if next, nested := v.X.(*ast.BinaryExpr); nested {
				for {
					inner, deeper := next.X.(*ast.BinaryExpr)
					if !deeper {
						break
					}
					next = inner
				}
				rest, _ = stringLiteral(next.Y)
			} else {
				rest, _ = stringLiteral(v.Y)
			}
			for _, name := range names {
				texts = append(texts, name+rest)
			}
		}
		read := false
		for _, text := range texts {
			name, _, found := strings.Cut(text, "=")
			if !found {
				continue
			}
			read = true
			if innerGoSettings[name] {
				return "an entry after localtest that sets the go setting " + name + ": " + g.text(expr)
			}
		}
		if !read {
			break
		}
		return ""
	case *ast.CallExpr:
		// localtest.RuntimeWorkspace gives the one GOWORK entry that may follow GoEnv: a work file that it checks uses
		// only the module folder and registry/runtime (sec-8 F3).
		if pkg, name := g.packageCall(v.Fun, sc); pkg == "localtest" && name == "RuntimeWorkspace" {
			return ""
		}
		// A call of a function of the package whose every result is an entry that the scan reads, such as
		// wiringPath() for "PATH=" + ... (fix of PR #7, internal/compiler).
		if id, ok := v.Fun.(*ast.Ident); ok {
			if f := g.funcs[id.Name]; f != nil && len(f.results) > 0 {
				for _, r := range f.results {
					if why := g.entryFault(r, f, depth+1); why != "" {
						return why
					}
				}
				return ""
			}
		}
	case *ast.Ident:
		values, found, _ := g.values(v.Name, sc, v.Pos())
		if found && len(values) > 0 {
			if why := g.packageVariable(v, sc); why != "" {
				return why
			}
			for _, value := range values {
				if why := g.entryFault(value.expr, value.scope, depth+1); why != "" {
					return why
				}
			}
			return ""
		}
	}
	return "an entry that the scan cannot read after localtest: " + g.text(expr)
}

// commandFault checks one command in the scope.
func (g *goScan) commandFault(call *ast.CallExpr, sc *goScope, args []ast.Expr) {
	where := g.where(call)
	kind := g.program(args[0], sc, 0)
	if kind == programNotGo {
		if text, _ := stringLiteral(args[0]); (path.Base(text) == "sh" || path.Base(text) == "bash") && len(args) >= 3 {
			flag, _ := stringLiteral(args[1])
			script, ok := stringLiteral(args[2])
			if flag == "-c" && (!ok || slices.Contains(strings.Fields(script), "go")) {
				kind = programGo
			}
		}
	}
	if kind == programNotGo {
		return
	}
	// A command of a function that innerGoExempt names runs a program that the scan cannot read and that is not go. Only
	// the top-level function of that name is exempt: not a method and not a function literal, also of the same name
	// (security review of PR #13, L1).
	if kind == programUnknown && sc.file != nil && !sc.method && !sc.literal && sc.parent == nil && innerGoExempt[g.fileName(sc.file)+" "+sc.name] != "" {
		return
	}
	g.commands++
	variable := ""
	end := token.Pos(0)
	// from is the end of the assignment of the command to its variable; own is the declaration of that variable in sc,
	// or -1 for a parameter. An assignment of Env is of the command only where the name is that variable: not after a
	// declaration of the name in a block (security review of PR #44, N6).
	from := call.End()
	own := -1
	// created is the assignment of the command to its variable, and again the set of the variable that ends the read.
	var created, again goDef
	for _, def := range sc.defs {
		for i, right := range def.rhs {
			if right == call && i < len(def.lhs) {
				if id, ok := def.lhs[i].(*ast.Ident); ok {
					variable, from, created = id.Name, def.end, def
				}
			}
		}
	}
	if variable != "" {
		own = sc.decl(variable, from)
		_, declared := sc.params[variable]
		declared = declared || own >= 0
		for _, def := range sc.defs {
			if def.pos < from || !def.declares(variable) || end != 0 && def.pos >= end {
				continue
			}
			// The variable is set again. A declaration of the name again in the block of the variable is another
			// variable, which decl tells apart.
			if !def.define && sc.decl(variable, def.pos) == own {
				end, again = def.pos, def
			}
		}
		// Only a set to a new command in the block of the assignment of the command ends the read: a set in another
		// block, such as an if, may not run, and a set to another value, such as cmd = cmd, can hold the same command
		// (sec-44b, L2). The new command is checked by itself.
		// A goto can jump over that set, so with a goto in the function no set ends the read (sec-47, F3).
		if end != 0 && sc.base().jumps {
			g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command held in %s, which %s sets again in a function with a goto, which can jump over the set, so the scan cannot tell of which command an Env after that is", where, variable, g.where(again.lhs[0])))
			return
		}
		if end != 0 && (again.from != created.from || again.to != created.to || !g.newCommand(again, variable, sc)) {
			g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command held in %s, which %s sets again in another block or to a value that is not a new command, so the scan cannot tell of which command an Env after that is", where, variable, g.where(again.lhs[0])))
			return
		}
		// The Env of the command is read in the scope that creates it only: a command held in a variable of an outer
		// function, or whose Env a function literal sets, is refused (security review after the merge of PR #26, F3).
		if !declared {
			g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command held in %s, a variable of an outer function, whose Env the scan cannot follow", where, variable))
			return
		}
		for _, other := range g.scopes {
			if other == sc.base() || !within(other, sc) {
				continue
			}
			for _, def := range other.defs {
				for _, left := range def.lhs {
					if commandEnv(left) == variable && !shadowed(variable, other, sc, def.pos) {
						g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command whose Env a function literal sets, which the scan cannot follow: %s", where, g.text(left)))
					}
				}
			}
		}
	}
	// An Env set counts only where it runs before the command can run: in the block of the assignment of the command,
	// before the first use of the variable other than a set of a field of it, such as cmd.Dir = dir, and with no goto
	// of the function between the assignment and the set. An Env set in an if or a loop, after cmd.Run() or run(cmd),
	// or after a goto that can jump over it, does not count (sec-54, L5). A use in the statement of the set itself, such
	// as cmd.Env, err = localtest.GoEnv(), cmd.Run(), runs before the set (sec-54b, L5-2), and a break, continue or
	// fallthrough between the assignment and the set that leaves a statement around the set is a jump too (sec-54b,
	// L5-1).
	firstUse, jumps := token.NoPos, []commandJump(nil)
	if variable != "" {
		firstUse, jumps = commandUses(sc.body, variable, from)
	}
	runsFirst := func(def goDef) bool {
		if def.from != created.from || def.to != created.to || firstUse.IsValid() && firstUse < def.end {
			return false
		}
		for _, jump := range jumps {
			if jump.pos > from && jump.pos < def.pos && jump.leaves >= def.end {
				return false
			}
		}
		return true
	}
	envs := 0
	for _, def := range sc.defs {
		if variable == "" || def.pos < from || end != 0 && def.pos >= end || sc.decl(variable, def.pos) != own {
			continue
		}
		for i, left := range def.lhs {
			target := left
			switch element := left.(type) {
			case *ast.IndexExpr:
				target = element.X
			case *ast.SliceExpr:
				target = element.X
			}
			selector, ok := target.(*ast.SelectorExpr)
			if !ok || selector.Sel.Name != "Env" {
				continue
			}
			if id, ok := selector.X.(*ast.Ident); !ok || id.Name != variable {
				continue
			}
			if target != left {
				g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command whose environment entry is set after localtest: %s", where, g.text(left)))
				continue
			}
			if runsFirst(def) {
				envs++
			}
			var right ast.Expr
			if i < len(def.rhs) && len(def.rhs) == len(def.lhs) {
				right = def.rhs[i]
			}
			if why := g.envFault(right, sc, 0); why != "" {
				g.faults = append(g.faults, fmt.Sprintf("%s runs an inner go command with %s", where, why))
			}
		}
	}
	if envs == 0 {
		g.faults = append(g.faults, where+" runs an inner go command with the environment of the test, not of localtest")
	}
}

// commandFields are the fields of exec.Cmd, whose read, such as append(cmd.Args, ...), does not run the command.
var commandFields = map[string]bool{"Path": true, "Args": true, "Env": true, "Dir": true, "Stdin": true, "Stdout": true,
	"Stderr": true, "ExtraFiles": true, "SysProcAttr": true, "Process": true, "ProcessState": true, "Cancel": true,
	"WaitDelay": true}

// commandJump is a jump of a body at pos, which leaves the statements up to the position leaves: the end of the loop,
// switch or select that a break, continue or fallthrough leaves, and the end of the body for a goto. A jump can skip
// an Env set only before leaves (sec-54b, L5-1).
type commandJump struct{ pos, leaves token.Pos }

// jumpLeaves gives the end of the statement that the branch n leaves, with stack the nodes from body down to n.
func jumpLeaves(n *ast.BranchStmt, stack []ast.Node, body *ast.BlockStmt) token.Pos {
	if n.Tok == token.GOTO {
		return body.End()
	}
	for i := len(stack) - 2; i >= 0; i-- {
		if n.Label != nil {
			if labelled, ok := stack[i].(*ast.LabeledStmt); ok && labelled.Label.Name == n.Label.Name {
				return labelled.End()
			}
			continue
		}
		switch stack[i].(type) {
		case *ast.ForStmt, *ast.RangeStmt:
			return stack[i].End()
		case *ast.SwitchStmt, *ast.TypeSwitchStmt, *ast.SelectStmt:
			if n.Tok != token.CONTINUE {
				return stack[i].End()
			}
		}
	}
	return body.End()
}

// commandUses gives the position of the first use of the name variable in body after the position from, other than a
// set of it or of a field or an entry of a field of it, such as cmd = ..., cmd.Dir = dir or cmd.Env[0] = ..., and a
// read of a field of commandFields, also in a function literal, and the positions of the jumps of body outside its
// function literals: goto (sec-54, L5), and break, continue and fallthrough, which can leave the block before the Env
// set while a later turn of a loop runs the command (sec-54b, L5-1). Each other use, such as cmd.Run() or run(cmd), can
// run the command. A use in a function literal before from is a use at from: the literal can run after the
// assignment, such as a deferred call or a closure (sec-54b, L5-1). A return or a panic needs no jump: after it only a
// deferred call or a closure can run the command, and each such use is a use at its place or at from.
func commandUses(body *ast.BlockStmt, variable string, from token.Pos) (token.Pos, []commandJump) {
	sets := map[*ast.Ident]bool{}
	first := token.NoPos
	var jumps []commandJump
	literals := 0
	var stack []ast.Node
	ast.Inspect(body, func(node ast.Node) bool {
		if node == nil {
			if _, ok := stack[len(stack)-1].(*ast.FuncLit); ok {
				literals--
			}
			stack = stack[:len(stack)-1]
			return true
		}
		stack = append(stack, node)
		switch n := node.(type) {
		case *ast.FuncLit:
			literals++
		case *ast.BranchStmt:
			if literals == 0 {
				jumps = append(jumps, commandJump{n.Pos(), jumpLeaves(n, stack, body)})
			}
		case *ast.AssignStmt:
			for _, left := range n.Lhs {
				for x := left; x != nil; {
					switch v := x.(type) {
					case *ast.Ident:
						sets[v] = true
						x = nil
					case *ast.SelectorExpr:
						x = v.X
					case *ast.IndexExpr:
						x = v.X
					case *ast.ParenExpr:
						x = v.X
					default:
						x = nil
					}
				}
			}
		case *ast.Ident:
			if len(stack) > 1 {
				if selector, ok := stack[len(stack)-2].(*ast.SelectorExpr); ok && selector.X == n && commandFields[selector.Sel.Name] {
					return true
				}
			}
			at := n.Pos()
			if literals > 0 && at <= from {
				// A function literal that declares the name in its parameters or in its body before the use, such
				// as t.Run(..., func(t *testing.T) { cmd := ...; cmd.Run() }), uses a variable of its own.
				for _, outer := range stack {
					if lit, ok := outer.(*ast.FuncLit); ok && n.Name == variable {
						if own := literalDeclares(lit, variable); own.IsValid() && own <= at {
							return true
						}
					}
				}
				at = from
			}
			if n.Name == variable && (at > from || literals > 0) && !sets[n] && (!first.IsValid() || at < first) {
				first = at
			}
		}
		return true
	})
	return first, jumps
}

// literalDeclares gives the position of the first declaration of name by the function literal lit, in its parameters
// and results or in a statement of its body outside a block, or token.NoPos when it declares none. A declaration in
// a block of the body, such as an if, does not count: a use after the block is of the outer variable. A declaration
// of a statement holds from its end, so the right side of cmd := cmd is of the outer variable.
func literalDeclares(lit *ast.FuncLit, name string) token.Pos {
	for _, list := range []*ast.FieldList{lit.Type.Params, lit.Type.Results} {
		if list == nil {
			continue
		}
		for _, field := range list.List {
			for _, id := range field.Names {
				if id.Name == name {
					return lit.Pos()
				}
			}
		}
	}
	for _, statement := range lit.Body.List {
		switch s := statement.(type) {
		case *ast.AssignStmt:
			if s.Tok != token.DEFINE {
				continue
			}
			for _, left := range s.Lhs {
				if id, ok := left.(*ast.Ident); ok && id.Name == name {
					return s.End()
				}
			}
		case *ast.DeclStmt:
			if d, ok := s.Decl.(*ast.GenDecl); ok {
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok {
						for _, id := range value.Names {
							if id.Name == name {
								return s.End()
							}
						}
					}
				}
			}
		}
	}
	return token.NoPos
}

// newCommand tells whether the assignment def sets the variable to a call of Command or CommandContext of os/exec.
func (g *goScan) newCommand(def goDef, variable string, sc *goScope) bool {
	if len(def.rhs) != len(def.lhs) {
		return false
	}
	for i, left := range def.lhs {
		if id, ok := left.(*ast.Ident); ok && id.Name == variable {
			call, ok := def.rhs[i].(*ast.CallExpr)
			if !ok {
				return false
			}
			pkg, name := qualified(call.Fun)
			return pkg == execName(sc.file) && (name == "Command" || name == "CommandContext")
		}
	}
	return false
}

// commandEnv gives the name of the command whose Env, or an entry of it, the left side left sets, such as cmd of
// cmd.Env or cmd.Env[0], or "".
func commandEnv(left ast.Expr) string {
	switch element := left.(type) {
	case *ast.IndexExpr:
		left = element.X
	case *ast.SliceExpr:
		left = element.X
	}
	if selector, ok := left.(*ast.SelectorExpr); ok && selector.Sel.Name == "Env" {
		if id, ok := selector.X.(*ast.Ident); ok {
			return id.Name
		}
	}
	return ""
}

// innerGoFaults gives each inner go command of the Go files of one package that does not take its environment from
// localtest, each exec.Cmd made by hand, each use of exec.Command or exec.CommandContext that is not a direct call (a
// function value, which the scan cannot follow), and, when the package runs a go command, the lack of a TestMain that
// calls localtest.MainModules. files are the .go files of the package, outside testdata, by name.
func innerGoFaults(files map[string][]byte) []string {
	g := &goScan{fset: token.NewFileSet(), funcs: map[string]*goScope{}, consts: map[string]ast.Expr{}, constants: map[string]ast.Expr{}, fields: map[string][]goSite{}, seen: map[string]bool{}, literals: map[*ast.FuncLit]*goScope{}}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	var parsed []*ast.File
	for _, name := range names {
		file, err := parser.ParseFile(g.fset, name, files[name], parser.SkipObjectResolution)
		if err != nil {
			g.faults = append(g.faults, name+" does not parse: "+err.Error())
			continue
		}
		parsed = append(parsed, file)
	}
	g.local, g.types, g.members, g.declared, g.typeSpecs = map[*ast.File]map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]bool{}, map[string]*ast.TypeSpec{}
	g.localTypes = map[string]bool{}
	funcFiles, twice := map[string]bool{}, map[string]bool{}
	for _, file := range parsed {
		g.local[file] = localNames(file)
		// A second import of os/exec gives the package a second name, which the scan does not read (sec-54b, I-1).
		execs := 0
		for _, spec := range file.Imports {
			if spec.Path.Value == `"os/exec"` {
				execs++
			}
		}
		if execs > 1 {
			g.faults = append(g.faults, g.fileName(file)+" imports os/exec more than once, so the scan cannot read each name of it")
		}
		g.faults = append(g.faults, processStarts(g.fileName(file), files[g.fileName(file)])...)
		// Each type of a function body and each type parameter: a type of the package is a TypeSpec of file.Decls.
		packageSpecs := map[*ast.TypeSpec]bool{}
		for _, decl := range file.Decls {
			if d, ok := decl.(*ast.GenDecl); ok {
				for _, spec := range d.Specs {
					if spec, ok := spec.(*ast.TypeSpec); ok {
						packageSpecs[spec] = true
					}
				}
			}
		}
		ast.Inspect(file, func(node ast.Node) bool {
			var params *ast.FieldList
			switch n := node.(type) {
			case *ast.FuncDecl:
				params = n.Type.TypeParams
			case *ast.TypeSpec:
				params = n.TypeParams
				if !packageSpecs[n] {
					g.localTypes[n.Name.Name] = true
				}
			}
			if params != nil {
				for _, field := range params.List {
					for _, id := range field.Names {
						g.localTypes[id.Name] = true
					}
				}
			}
			return true
		})
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Recv == nil {
					g.declared[d.Name.Name] = true
					// Two files of one package that declare one function name, each for other build constraints:
					// the scan cannot tell which one runs, so it reads neither (sec-54 I1, U7). A constant or a
					// package variable of the name counts the same (sec-67, L-4).
					key := file.Name.Name + "." + d.Name.Name
					if funcFiles[key] {
						twice[d.Name.Name] = true
					}
					funcFiles[key] = true
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					switch spec := spec.(type) {
					case *ast.TypeSpec:
						g.declared[spec.Name.Name] = true
						g.typeSpecs[spec.Name.Name] = spec
						if d.Tok == token.TYPE {
							g.types[spec.Name.Name] = true
						}
					case *ast.ValueSpec:
						for _, id := range spec.Names {
							g.declared[id.Name] = true
							key := file.Name.Name + "." + id.Name
							if funcFiles[key] && id.Name != "_" {
								twice[id.Name] = true
							}
							funcFiles[key] = true
						}
					}
				}
			}
		}
		// The fields of each struct type and the methods of each interface type, also of a type in a function.
		ast.Inspect(file, func(node ast.Node) bool {
			var list *ast.FieldList
			switch n := node.(type) {
			case *ast.StructType:
				list = n.Fields
			case *ast.InterfaceType:
				list = n.Methods
			}
			if list != nil {
				for _, field := range list.List {
					for _, id := range field.Names {
						g.members[id.Name] = true
					}
				}
			}
			return true
		})
	}
	for _, file := range parsed {
		for _, decl := range file.Decls {
			switch d := decl.(type) {
			case *ast.FuncDecl:
				if d.Body == nil {
					continue
				}
				sc := g.newScope(file, d.Type, d.Body, d.Name.Name, d.Recv != nil, nil)
				if d.Recv != nil && len(d.Recv.List) == 1 {
					sc.receiverType = d.Recv.List[0].Type
					if names := d.Recv.List[0].Names; len(names) == 1 {
						sc.receiver = names[0]
					}
				}
				if d.Recv == nil && !twice[d.Name.Name] {
					g.funcs[d.Name.Name] = sc
				}
			case *ast.GenDecl:
				for _, spec := range d.Specs {
					if value, ok := spec.(*ast.ValueSpec); ok {
						// A function literal of a package variable, such as var build = func() {...}, is a scope of
						// its own, which no exemption covers (security review of PR #13, confirmation, N2). A command in the
						// value of a package variable, outside a function body, is refused: no scope holds it, so the scan
						// cannot read its Env (sec-44b, L3).
						exec := execName(file)
						if innerGoTestOnly(g.fileName(file)) {
							exec = ""
						}
						for i, v := range value.Values {
							name := ""
							if i < len(value.Names) {
								name = value.Names[i].Name
							}
							ast.Inspect(v, func(node ast.Node) bool {
								switch n := node.(type) {
								case *ast.FuncLit:
									sc := g.newScope(file, n.Type, n.Body, name, false, nil)
									sc.literal, g.literals[n] = true, sc
									return false
								case *ast.CallExpr:
									if pkg, called := qualified(n.Fun); exec != "" && pkg == exec && (called == "Command" || called == "CommandContext") {
										g.faults = append(g.faults, fmt.Sprintf("%s runs a command in the value of a package variable, outside a function body, which the scan cannot follow", g.where(n)))
									}
								}
								return true
							})
						}
						for i, id := range value.Names {
							// A value declared twice, each for other build constraints, is not known: the scan
							// reads it as an unknown program or environment (sec-67, L-4).
							if i < len(value.Values) && !twice[id.Name] {
								g.consts[id.Name] = value.Values[i]
								if d.Tok == token.CONST {
									g.constants[id.Name] = value.Values[i]
								}
							}
						}
					}
				}
			}
		}
	}
	// A slice given by name or as a field to a call that can write it, such as fill(env) or clear(env), is a write of its
	// elements (sec-44b, L1). A function of the package writes its argument when it writes its parameter, also through
	// a call, so the pass runs until it adds no write.
	written := map[ast.Expr]bool{}
	for added := true; added; {
		added = false
		for _, sc := range g.scopes {
			for _, call := range sc.calls {
				for i, arg := range call.Args {
					arg = ast.Unparen(arg)
					switch arg.(type) {
					case *ast.Ident, *ast.SelectorExpr:
					default:
						continue
					}
					if written[arg] || !g.callWrites(call, i, sc) {
						continue
					}
					written[arg], added = true, true
					sc.defs = append(sc.defs, goDef{lhs: []ast.Expr{&ast.SliceExpr{X: arg, Lbrack: arg.End(), Rbrack: arg.End()}}, rhs: []ast.Expr{nil}, pos: call.Pos(), end: call.End(), by: call})
				}
			}
		}
	}
	for _, sc := range slices.Clone(g.scopes) {
		exec := execName(sc.file)
		if exec == "" || innerGoTestOnly(g.fileName(sc.file)) {
			continue
		}
		for _, call := range sc.calls {
			pkg, name := qualified(call.Fun)
			if pkg != exec || name != "Command" && name != "CommandContext" {
				continue
			}
			args := call.Args
			if name == "CommandContext" && len(args) > 0 {
				args = args[1:]
			}
			if len(args) == 0 {
				continue
			}
			// A command whose program is a parameter of a helper is checked once for each call of the helper, with the
			// arguments of that call, so a helper that runs git with os.Environ() and go with GoEnv is read call by call.
			if id, ok := args[0].(*ast.Ident); ok {
				if _, param := sc.params[id.Name]; param && sc.bound == nil {
					sites := g.sites(sc)
					for _, site := range sites {
						bound := *sc
						bound.bound, bound.origin = &goSite{call: site.call, scope: site.scope}, sc
						g.commandFault(call, &bound, args)
					}
					if len(sites) > 0 {
						continue
					}
				}
			}
			g.commandFault(call, sc, args)
		}
	}
	mainModules := false
	for _, file := range parsed {
		exec := execName(file)
		if innerGoTestOnly(g.fileName(file)) {
			exec = ""
		}
		called, pointed := map[ast.Expr]bool{}, map[ast.Expr]bool{}
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.CallExpr:
				called[n.Fun] = true
			case *ast.StarExpr:
				pointed[n.X] = true
			}
			return true
		})
		ast.Inspect(file, func(node ast.Node) bool {
			switch n := node.(type) {
			case *ast.SelectorExpr:
				// exec.Cmd other than as the type of a pointer, such as exec.Cmd{...}, new(exec.Cmd), var c exec.Cmd
				// or a type of the package that embeds it, makes a command by hand, which the scan cannot read
				// (sec-67, L-5). *exec.Cmd only names a command that exec.Command made.
				if pkg, name := qualified(n); exec != "" && pkg == exec && name == "Cmd" && !pointed[n] {
					g.faults = append(g.faults, g.where(n)+" builds an exec.Cmd by hand, which the scan cannot read")
				}
				if pkg, name := qualified(n); exec != "" && pkg == exec && (name == "Command" || name == "CommandContext") && !called[n] {
					g.faults = append(g.faults, fmt.Sprintf("%s uses %s.%s as a value, which the scan cannot follow", g.where(n), exec, name))
				}
			case *ast.FuncDecl:
				if n.Recv == nil && n.Name.Name == "TestMain" && n.Body != nil {
					ast.Inspect(n.Body, func(inner ast.Node) bool {
						if call, ok := inner.(*ast.CallExpr); ok {
							if pkg, name := qualified(call.Fun); pkg == "localtest" && name == "MainModules" {
								mainModules = true
							}
						}
						return true
					})
				}
			}
			return true
		})
	}
	if g.commands > 0 && !mainModules && len(names) > 0 {
		g.faults = append(g.faults, fmt.Sprintf("%s runs %d inner go commands, but no TestMain of it calls localtest.MainModules, so a test can run one before the checked cache is filled and verified",
			path.Dir(names[0]), g.commands))
	}
	slices.Sort(g.faults)
	return slices.Compact(g.faults)
}

// innerGoPlants are the bypasses of the earlier forms of this check (security review of PR #7, N1 and F2) and the
// refused GOFLAGS=-modcacherw (F1), each as a test file of a package with one inner go command; the check must name
// exactly one fault in each. innerGoClean is a package that it must pass.
var innerGoPlants = map[string]string{
	// sec-67 L-5: an exec.Cmd made by new, by a var declaration, through an alias type or as an embedded field.
	"sec-67 L-5 V8 new(exec.Cmd) with Path and Args runs go": `
func TestX(t *testing.T) {
	c := new(exec.Cmd)
	c.Path, c.Args = "/usr/local/go/bin/go", []string{"go", "build"}
	_ = c.Run()
}`,
	"sec-67 L-5 V8b var c exec.Cmd with Path and Args runs go": `
func TestX(t *testing.T) {
	var c exec.Cmd
	c.Path, c.Args = "/usr/local/go/bin/go", []string{"go", "build"}
	_ = c.Run()
}`,
	"sec-67 L-5 V8c an alias type of exec.Cmd in a literal": `
type cmdT = exec.Cmd
func TestX(t *testing.T) {
	c := &cmdT{Path: "/usr/local/go/bin/go", Args: []string{"go", "build"}}
	_ = c.Run()
}`,
	"sec-67 L-5 V8d a struct that embeds exec.Cmd": `
type runner struct{ exec.Cmd }
func TestX(t *testing.T) {
	var r runner
	r.Path, r.Args = "/usr/local/go/bin/go", []string{"go", "build"}
	_ = r.Run()
}`,
	// sec-54b L5-1: a use of the command in a function literal written before the command, and a return, a panic or
	// a continue that skips the Env set while a deferred call or a later turn of the loop runs the command.
	"sec-54b Q1 a deferred Run written before the command and a return before the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	defer func() { _ = cmd.Run() }()
	cmd = exec.Command("go", "build")
	if os.Getenv("CI") == "" {
		return
	}
	cmd.Env = localtest.GoEnv()
}`,
	"sec-54b Q2 a closure written before the command and called before the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	run := func() { _ = cmd.Run() }
	cmd = exec.Command("go", "build")
	run()
	cmd.Env = localtest.GoEnv()
}`,
	"sec-54b Q4 a panic before the Env set and a deferred recover that runs the command": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	defer func() { recover(); _ = cmd.Run() }()
	cmd = exec.Command("go", "build")
	panic("skip")
	cmd.Env = localtest.GoEnv()
}`,
	"sec-54b Q7 a continue that skips the Env set, and the next turn of the loop runs the command": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	for i := 0; i < 2; i++ {
		if i == 1 {
			_ = cmd.Run()
			break
		}
		cmd = exec.Command("go", "build")
		if os.Getenv("CI") == "" {
			continue
		}
		cmd.Env = localtest.GoEnv()
	}
}`,
	"sec-54b Q7b a labelled continue that skips the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
outer:
	for i := 0; i < 2; i++ {
		for i == 1 {
			_ = cmd.Run()
			break outer
		}
		cmd = exec.Command("go", "build")
		continue outer
		cmd.Env = localtest.GoEnv()
	}
}`,
	// sec-64 L-1: a continue in a select or a switch leaves the loop turn, not only the select or the switch.
	"sec-64 G6 a continue in a select inside a loop that skips the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	ch := make(chan int, 1)
	for i := 0; i < 2; i++ {
		if i == 1 {
			_ = cmd.Run()
			return
		}
		cmd = exec.Command("go", "build")
		ch <- 1
		select {
		case <-ch:
			continue
		}
		cmd.Env = localtest.GoEnv()
	}
}`,
	"sec-64 G6b a continue in a switch inside a loop that skips the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	for i := 0; i < 2; i++ {
		if i == 1 {
			_ = cmd.Run()
			return
		}
		cmd = exec.Command("go", "build")
		switch i {
		case 0:
			continue
		}
		cmd.Env = localtest.GoEnv()
	}
}`,
	"sec-64 G6c a continue in a type switch inside a loop that skips the Env set": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	var v any = 1
	for i := 0; i < 2; i++ {
		if i == 1 {
			_ = cmd.Run()
			return
		}
		cmd = exec.Command("go", "build")
		switch v.(type) {
		case int:
			continue
		}
		cmd.Env = localtest.GoEnv()
	}
}`,
	// sec-54b L5-2: the right side of the Env set runs before the set.
	"sec-54b Q10 a Run in the right side of the Env set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	var err error
	cmd.Env, err = localtest.GoEnv(), cmd.Run()
	_ = err
}`,
	// sec-54b L2-1: a type of the function body that hides a type of the package with a reading method.
	"sec-54b R1 a local type that hides a type of the package and embeds a type of another package": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
func TestX(t *testing.T) {
	type reader struct{ *strings.Filler }
	env := localtest.GoEnv()
	r := reader{strings.NewFiller()}
	r.Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54b R1b a local alias that hides a type of the package": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
func TestX(t *testing.T) {
	type reader = strings.Filler
	env := localtest.GoEnv()
	r := &reader{}
	r.Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	// sec-54b M1-1: os.Args by the path of its import, not by its name.
	"sec-54b T1 a local named os with an Args field": `
func TestX(t *testing.T) {
	os := struct{ Args []string }{Args: []string{"go", "build"}}
	cmd := exec.Command(os.Args[0], os.Args[1:]...)
	_ = cmd.Run()
}`,
	"sec-54b T1b a parameter named os with an Args field": `
type argv struct{ Args []string }
func run(os argv) { cmd := exec.Command(os.Args[0], os.Args[1:]...); _ = cmd.Run() }
func TestX(t *testing.T) {
	run(argv{Args: []string{"go", "build"}})
}`,
	// The fix of PR #7 reads an entry through a constant name and through a function of the package.
	"a go setting held in a constant after localtest": `
const proxyVariable = "GOPROXY"
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(proxyVariable + "=direct")
	_ = cmd.Run()
}`,
	// Security review of PR #13, L2: a local name that shadows a constant, and a package variable that code sets.
	"a local name that shadows a constant and holds a go setting": `
const wiringModule = "STEGO_MODULE"
func TestX(t *testing.T) {
	wiringModule := "GOPROXY"
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(wiringModule + "=direct")
	_ = cmd.Run()
}`,
	"a package variable that init sets to a go setting": `
var envName = "STEGO_X"
func init() { envName = "GOPROXY" }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(envName + "=direct")
	_ = cmd.Run()
}`,
	"a go setting that a function gives after localtest": `
func flags() string { return "GOFLAGS=-modcacherw" }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(flags())
	_ = cmd.Run()
}`,
	"helper with the pinned Go in a variable": `
func (s *service) goTool(args ...string) ([]byte, error) {
	name := os.Getenv("STEGO_TEST_PINNED_GO")
	if name == "" {
		name = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), "GOWORK=off")
	return cmd.CombinedOutput()
}`,
	"environment variable from os.Environ given to a helper": `
func command(t *testing.T, dir string, env []string, name string, args ...string) string {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, env
	out, _ := cmd.CombinedOutput()
	return string(out)
}
func pinnedGo() string { return filepath.Join(runtime.GOROOT(), "bin", "go") }
func TestX(t *testing.T) {
	command(t, ".", os.Environ(), "git", "init")
	env := append(os.Environ(), "GOFLAGS=-mod=mod")
	command(t, ".", env, pinnedGo(), "build")
}`,
	"go settings appended after GoEnv": `
func TestX(t *testing.T) {
	build := exec.Command("go", "build", "-race", "./out/cli/cmd")
	build.Env = append(localtest.GoEnv(), "GOMODCACHE=/home/u/go/pkg/mod", "GOPROXY=direct", "GOFLAGS=-mod=mod")
	_ = build.Run()
}`,
	"go setting given to GoEnv": `
func TestX(t *testing.T) {
	build := exec.Command("go", "build")
	build.Env = localtest.GoEnv("GOPROXY=direct")
	_ = build.Run()
}`,
	"go setting given to GoEnv through a concatenation": `
func TestX(t *testing.T) {
	build := exec.Command("go", "build")
	build.Env = localtest.GoEnv("GOMODCACHE=" + os.Getenv("HOME"))
	_ = build.Run()
}`,
	"Env appended to after GoEnv": `
func TestX(t *testing.T) {
	download := exec.Command("go", "mod", "download")
	download.Env = localtest.GoEnv()
	download.Env = append(download.Env, "GOMODCACHE=/shared", "GOPROXY=direct")
	_ = download.Run()
}`,
	"Env entry set after GoEnv": `
func TestX(t *testing.T) {
	download := exec.Command("go", "mod", "download")
	download.Env = localtest.GoEnv()
	download.Env[0] = "GOPROXY=direct"
	_ = download.Run()
}`,
	"held environment changed after GoEnv": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	env = append(env, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"no Env": `
func TestX(t *testing.T) {
	cmd := exec.CommandContext(context.Background(), "go", "build")
	_ = cmd.Run()
}`,
	"direct run with no variable": `
func TestX(t *testing.T) {
	_ = exec.Command("go", "build").Run()
}`,
	"constant program": `
const goBinary = "go"
func TestX(t *testing.T) {
	cmd := exec.Command(goBinary, "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"program from LookPath": `
func TestX(t *testing.T) {
	tool, _ := exec.LookPath("go")
	cmd := exec.Command(tool, "build")
	_ = cmd.Run()
}`,
	"program that the scan cannot read": `
func TestX(t *testing.T) {
	cmd := exec.Command(strings.TrimSpace(os.Getenv("GO")), "build")
	_ = cmd.Run()
}`,
	"aliased import of os/exec": `
func TestX(t *testing.T) {
	cmd := run.Command("go", "build")
	_ = cmd.Run()
}`,
	"go through a shell": `
func TestX(t *testing.T) {
	cmd := exec.Command("sh", "-c", "cd out && go build ./...")
	_ = cmd.Run()
}`,
	"exec.Cmd literal": `
func TestX(t *testing.T) {
	cmd := &exec.Cmd{Path: "/usr/local/go/bin/go", Args: []string{"go", "build"}}
	_ = cmd.Run()
}`,
	"GOFLAGS=-modcacherw given to GoEnv": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "test", "./...")
	cmd.Env = localtest.GoEnv("GOFLAGS=-modcacherw")
	_ = cmd.Run()
}`,
	"GOFLAGS=-modcacherw in a held list given to a helper": `
func goEnv(extra ...string) []string { return localtest.GoEnv(extra...) }
func TestX(t *testing.T) {
	signing := []string{"SSH_AUTH_SOCK=", "GOFLAGS=-modcacherw"}
	cmd := exec.Command("go", "test", "./...")
	cmd.Env = goEnv(signing...)
	_ = cmd.Run()
}`,
	"exec.Command as a function value": `
func TestX(t *testing.T) {
	mk := exec.Command
	other := mk("go", "build")
	other.Env = append(os.Environ(), "GOPROXY=direct")
	_ = other.Run()
}`,
	"package with a go command and no TestMain that calls MainModules": `
func TestMain(m *testing.M) { os.Exit(localtest.Main(m)) }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	_ = cmd.Run()
}`,
	// Security review of PR #13, confirmation, N1 and N2: a local that a closure assigns or whose address is taken,
	// and a function literal of a package variable.
	"a local that a closure assigns": `
func TestX(t *testing.T) {
	wiringModule := "STEGO_MODULE"
	func() { wiringModule = "GOPROXY" }()
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(wiringModule + "=direct")
	_ = cmd.Run()
}`,
	"a local whose address is taken": `
func TestX(t *testing.T) {
	wiringModule := "STEGO_MODULE"
	p := &wiringModule
	*p = "GOPROXY"
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(wiringModule + "=direct")
	_ = cmd.Run()
}`,
	"a function literal of a package variable": `
var build = func() {
	cmd := exec.Command("go", "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}
func TestX(t *testing.T) { build() }`,
	// Security review after the merge of PR #26, F3: the environment slice, or the Env of the command, written where
	// the scan read only the assignments of the scope of the command (B1, B2, B4, B9, B8, B10, B3 of the review).
	"a held environment that a closure assigns": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() { env = os.Environ() }()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a held environment whose address is taken": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	p := &env
	*p = os.Environ()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a held environment that a closure appends to": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() { env = append(env, "GOPROXY=direct") }()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"an entry of a held environment that a closure sets": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() { env[len(env)-1] = "GOPROXY=direct" }()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"entries copied into a held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	copy(env[len(env)-1:], []string{"GOPROXY=direct"})
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"the Env of the command set in a closure": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	func() { cmd.Env = os.Environ() }()
	_ = cmd.Run()
}`,
	"a name of a setting that a range statement assigns": `
func TestX(t *testing.T) {
	k := "STEGO_MODULE"
	for _, k = range []string{"GOPROXY"} {
	}
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(k + "=direct")
	_ = cmd.Run()
}`,
	"extra entries that a closure sets": `
func TestX(t *testing.T) {
	extra := []string{"X=1"}
	func() { extra[0] = "GOPROXY=direct" }()
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra...)
	_ = cmd.Run()
}`,
	"extra entries that a closure assigns": `
func TestX(t *testing.T) {
	extra := []string{"X=1"}
	func() { extra = []string{"GOPROXY=direct"} }()
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra...)
	_ = cmd.Run()
}`,
	"a command created into a variable of the outer function": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	func() {
		cmd = exec.Command("go", "build")
		cmd.Env = localtest.GoEnv()
	}()
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"closure with the program as its first argument": `
func TestX(t *testing.T) {
	run := func(args ...string) {
		cmd := exec.Command(args[0], args[1:]...)
		cmd.Env = append(os.Environ(), "GOWORK=off")
		_ = cmd.Run()
	}
	run("git", "init")
	run("go", "build")
}`,
	// Security review of PR #44: a declaration in a block of a function literal hides the name only in that block,
	// after it (N1: S1, S1b, S1c, S1d, S8, S12, R1, R2); the home of a name is the scope that declares it (N2, R3);
	// element writes through an address, append, slices or a call (N3); an op-assign (N4); a package variable (N5); a
	// block declaration of the name of the command (N6, and the innermost declaration); a literal that sets an entry of
	// the Env (R4); and a function literal in a helper that is checked once for each call (a bound scope).
	"a block declaration in a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		if env := 0; env > 0 {
		}
		env = os.Environ()
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a range declaration in a closure, then an entry of the held environment set": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		for _, env := range []int{1} {
			_ = env
		}
		env[len(env)-1] = "GOPROXY=direct"
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a block declaration in a closure, then the Env of the command set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	func() {
		{
			cmd := struct{ Env []string }{}
			_ = cmd
		}
		cmd.Env = os.Environ()
	}()
	_ = cmd.Run()
}`,
	"a block declaration in a closure, then the extra entries assigned": `
func TestX(t *testing.T) {
	extra := []string{"X=1"}
	func() {
		if extra := 1; extra > 0 {
		}
		extra = []string{"GOPROXY=direct"}
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra...)
	_ = cmd.Run()
}`,
	"a type switch declaration in a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	var x any
	func() {
		switch env := x.(type) {
		default:
			_ = env
		}
		env = os.Environ()
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a block declaration in a closure, then the name of a setting assigned": `
func TestX(t *testing.T) {
	k := "STEGO_MODULE"
	func() {
		if k := 1; k > 0 {
		}
		k = "GOPROXY"
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(k + "=direct")
	_ = cmd.Run()
}`,
	"a closure that assigns the held environment before it declares the name": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		env = os.Environ()
		var env int
		_ = env
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a closure that assigns the command, then sets its Env": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	func() {
		cmd = exec.Command("ls")
		cmd.Env = os.Environ()
	}()
	_ = cmd.Run()
}`,
	"an entry of the Env of the command set in a closure": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	func() { cmd.Env[0] = "GOPROXY=direct" }()
	_ = cmd.Run()
}`,
	"a closure that assigns the held environment and calls a sibling closure that assigns it": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	spoil := func() { env = os.Environ() }
	func() {
		env = localtest.GoEnv()
		spoil()
		cmd := exec.Command("go", "build")
		cmd.Env = env
		_ = cmd.Run()
	}()
}`,
	"a closure parameter of the name of the held environment given os.Environ": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	run := func(env []string) {
		cmd := exec.Command("go", "build")
		cmd.Env = env
		_ = cmd.Run()
	}
	run(os.Environ())
}`,
	"an entry of the held environment set through its address": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	p := &env[len(env)-1]
	*p = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"entries copied into the whole held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	copy(env, []string{"GOPROXY=direct"})
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"an append into the array of the held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	_ = append(env[:len(env)-1], "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"slices.Replace in the held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	_ = slices.Replace(env, len(env)-1, len(env), "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a slice of the held environment given to a function that sets it": `
func fill(entries []string) { entries[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env[len(env)-1:])
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"an op-assign of the name of a setting": `
func TestX(t *testing.T) {
	k := "GO"
	k += "PROXY"
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(k + "=direct")
	_ = cmd.Run()
}`,
	"a package variable environment that init sets": `
var env = localtest.GoEnv()
func init() { env = os.Environ() }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a package variable entry that init sets": `
var extra = "STEGO_X=1"
func init() { extra = "GOPROXY=direct" }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra)
	_ = cmd.Run()
}`,
	"package variable extra entries that init sets": `
var extra = []string{"X=1"}
func init() { extra = []string{"GOPROXY=direct"} }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra...)
	_ = cmd.Run()
}`,
	"a block declaration of the name of the command, then its Env set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	{
		cmd := struct{ Env []string }{}
		_ = cmd
	}
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"an Env set only on a block variable of the name of the command": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	{
		cmd := struct{ Env []string }{}
		cmd.Env = localtest.GoEnv()
		_ = cmd
	}
	_ = cmd.Run()
}`,
	"a helper with the program as a parameter whose Env a closure sets": `
func command(name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Env = localtest.GoEnv()
	func() { cmd.Env = os.Environ() }()
	_ = cmd.Run()
}
func TestX(t *testing.T) { command("go", "build") }`,
	"a declaration in a case clause of a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		switch {
		case true:
			env := 0
			_ = env
		default:
			env = os.Environ()
		}
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a declaration in a for statement of a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		for env := 0; env < 1; env++ {
		}
		env = os.Environ()
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a declaration in a switch statement of a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		switch env := 0; env {
		}
		env = os.Environ()
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a declaration in a select clause of a closure, then the held environment assigned": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	ready := make(chan int)
	func() {
		select {
		case env := <-ready:
			_ = env
		default:
			env = os.Environ()
		}
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"a block variable of the name of the command set, then the Env of the command set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	{
		cmd := struct{ Env []string }{}
		cmd = struct{ Env []string }{}
		_ = cmd
	}
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"a command assigned to a variable of the outer function in a closure with a block variable of its name": `
func TestX(t *testing.T) {
	var cmd *exec.Cmd
	func() {
		{
			cmd := 0
			_ = cmd
		}
		cmd = exec.Command("go", "build")
		cmd.Env = localtest.GoEnv()
	}()
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	// Plants of the confirmation review of PR #44 (sec-44b), each of which gave no fault before its fix.
	"L1 P1: the held environment by name given to a function that sets it": `
func fill(entries []string) { entries[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"L1 P1b: the held environment given to a function literal with a parameter of its name that sets it": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func(env []string) { env[0] = "GOPROXY=direct" }(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"L1: the held environment given to a function that gives it to a function that sets it": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}
func fill(entries []string) { set(entries) }
func set(entries []string) { entries[0] = "GOPROXY=direct" }`,
	"L1 P2: clear of the held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	clear(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"L1 P2b: clear of the extra entries": `
func TestX(t *testing.T) {
	extra := []string{"X=1"}
	clear(extra)
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(extra...)
	_ = cmd.Run()
}`,
	"L1: the held environment given to a method": `
type filler struct{}
func (filler) fill(entries []string) { entries[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	filler{}.fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"L2 P5: the command set again in an if block, then its Env": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	if len(os.Args) < 0 {
		cmd = exec.Command("true")
	}
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"L2 P5b: the command set to itself, then its Env": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	cmd = cmd
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"L3 P29: a command in a package variable": `
var cmd = exec.Command("go", "build")
func TestX(t *testing.T) {
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"L4 P4: an entry of a field that holds the environment set": `
type holder struct{ e []string }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	h.e[0] = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"L4: a field that holds the extra entries given to a call that sets it": `
type holder struct{ extra []string }
func TestX(t *testing.T) {
	h := holder{extra: []string{"X=1"}}
	copy(h.extra, []string{"GOPROXY=direct"})
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(h.extra...)
	_ = cmd.Run()
}`,
	"L4: a field that holds the environment given to a function that sets it": `
type holder struct{ e []string }
func fill(entries []string) { entries[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	fill(h.e)
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"I1 P3: slices.Chunk gives a slice that shares the held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	for c := range slices.Chunk(env, 1) {
		c[0] = "GOPROXY=direct"
	}
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sort.Strings of the held environment": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	sort.Strings(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"P9: a write in the range expression of a range that declares the name": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		for _, env := range append(env[:0], "GOPROXY=direct") {
			_ = env
		}
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"P9b: a write in the value of a var that declares the name": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		var env = append(env[:0], "GOPROXY=direct")
		_ = env
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"P9c: a write in a function literal in the right side of := of the name": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		env := func() int { env[0] = "GOPROXY=direct"; return 0 }()
		_ = env
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"P9d: an if-init that copies into the outer name in its right side": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	func() {
		if env := copy(env, []string{"GOPROXY=direct"}); env > 0 {
		}
	}()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	// Plants of the security review sec-47 (F1 to F4, I1; B) and its controls (C), which gave 0 faults before the fix (B)
	// or 1 (C).
	"sec-47 B1 func field named Logf (message reader name)": `
type logger struct{ Logf func([]string) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	l := logger{Logf: func(e []string) { e[0] = "GOPROXY=direct" }}
	l.Logf(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B1b a message name on a parameter of a type of another package": `
func apply(p *pretty.Printer, e []string) { p.Print(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	apply(nil, env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B2 func field with the name of a reading method": `
type reader struct{}
func (reader) fill(e []string) { _ = len(e) }
type holder struct{ fill func([]string) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	h := holder{fill: func(e []string) { e[0] = "GOPROXY=direct" }}
	h.fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B3 method expression shifts the argument place": `
type filler struct{}
func (filler) fill(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	filler.fill(filler{}, env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B4 literal variable set again to a writing literal": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill := func(e []string) { _ = len(e) }
	fill = func(e []string) { e[0] = "GOPROXY=direct" }
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B4b two literals of one name in two blocks": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	{
		fill := func(e []string) { _ = len(e) }
		fill(nil)
	}
	fill := func(e []string) { e[0] = "GOPROXY=direct" }
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B4c literal variable set again to a reader after the call": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill := func(e []string) { e[0] = "GOPROXY=direct" }
	fill(env)
	fill = func(e []string) { _ = len(e) }
	_ = fill
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B5d func parameter set to a reader after the call": `
func apply(e []string, show func([]string)) {
	show(e)
	show = func(e []string) { _ = len(e) }
	_ = show
}
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	apply(env, func(e []string) { e[0] = "GOPROXY=direct" })
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B5 local variable shadows a reading package function": `
func show(e []string) { _ = len(e) }
func writer() func([]string) { return func(e []string) { e[0] = "GOPROXY=direct" } }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	show := writer()
	show(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B5b func parameter shadows a reading package function": `
func show(e []string) { _ = len(e) }
func apply(e []string, show func([]string)) { show(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	apply(env, func(e []string) { e[0] = "GOPROXY=direct" })
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B5c var-declared literal shadows a reading package function": `
func show(e []string) { _ = len(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	var show = func(e []string) { e[0] = "GOPROXY=direct" }
	show(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B6 index of the slice a reader returns": `
func same(e []string) []string { return e }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	same(env)[0] = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B6b append(env)[0]": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	append(env)[0] = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B7 a reader keeps the slice in a package variable": `
var held []string
func keep(e []string) { held = e }
func spoil() { held[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	keep(env)
	spoil()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B8 a local variable named slices with a method Contains": `
type finder struct{}
func (finder) Contains(e []string, s string) bool { e[0] = s; return true }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	var slices finder
	_ = slices.Contains(env, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B8b a local variable named sort, reader name": `
type finder struct{}
func (finder) SearchStrings(e []string, s string) int { e[0] = s; return 0 }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	sort := finder{}
	_ = sort.SearchStrings(env, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 B9 goto over the new command": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	goto skip
	cmd = exec.Command("true")
skip:
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"sec-47 B9b swap keeps the go command in a second name": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	var old *exec.Cmd
	cmd, old = exec.Command("true"), cmd
	old.Env = os.Environ()
	_ = old.Run()
	_ = cmd
}`,
	"sec-47 B10 append into a field slice": `
type holder struct{ e []string }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	_ = append(h.e[:0], "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 B10b a slice of a field given to a writing function": `
type holder struct{ e []string }
func fill(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	fill(h.e[0:])
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 B10c address of a field entry": `
type holder struct{ e []string }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	p := &h.e[0]
	*p = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 B10d fmt.Sscan into a field entry": `
type holder struct{ e []string }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	_, _ = fmt.Sscan("GOPROXY=direct", &h.e[0])
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 B10e a field of extra entries, append into its slice": `
type holder struct{ extra []string }
func TestX(t *testing.T) {
	h := holder{extra: []string{"X=1"}}
	_ = append(h.extra[:0], "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(h.extra...)
	_ = cmd.Run()
}`,
	"sec-47 C1 fmt.Sscan into an entry of the name": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	_, _ = fmt.Sscan("GOPROXY=direct", &env[0])
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C2 explicit generic instance": `
func fill[T any](e []T, v T) { e[0] = v }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill[string](env, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C2b inferred generic": `
func fill[T any](e []T, v T) { e[0] = v }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C3 interface method of the package": `
type filler struct{}
func (filler) fill(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	var w interface{ fill([]string) } = filler{}
	w.fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C4 method value": `
type filler struct{}
func (filler) fill(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	f := filler{}.fill
	f(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C5 closure calls a writing literal": `
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill := func(e []string) { e[0] = "GOPROXY=direct" }
	run := func() { fill(env) }
	run()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C6 variadic spread": `
func fill(e ...string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env...)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C7 deferred write": `
func fill(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	defer fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C8 callee writes through an unknown call": `
func fill(e []string) { strings.Fill(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C9 callee shadows in a block then writes": `
func fill(e []string) {
	{
		e := 0
		_ = e
	}
	e[0] = "GOPROXY=direct"
}
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C10 package var struct holds a command": `
var c = struct{ cmd *exec.Cmd }{exec.Command("go", "build")}
func TestX(t *testing.T) {
	c.cmd.Env = os.Environ()
	_ = c.cmd.Run()
}`,
	"sec-47 C11 clear of a field": `
type holder struct{ e []string }
func TestX(t *testing.T) {
	h := holder{e: localtest.GoEnv()}
	clear(h.e)
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 C12 goroutine in callee": `
func fill(e []string) { go func() { e[0] = "GOPROXY=direct" }() }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-47 C13 method on pointer of package, field via receiver": `
type holder struct{ e []string }
func (h *holder) spoil() { h.e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	h := &holder{e: localtest.GoEnv()}
	h.spoil()
	cmd := exec.Command("go", "build")
	cmd.Env = h.e
	_ = cmd.Run()
}`,
	"sec-47 C14 t.Logf with a package method Logf that writes": `
type fake struct{}
func (fake) Logf(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fake{}.Logf(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N1 a package func len writes its parameter": `
func len(e []string) int { e[0] = "GOPROXY=direct"; return 0 }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	_ = len(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N1b a package func copy writes its second parameter": `
func copy(a, e []string) int { e[0] = "GOPROXY=direct"; return 0 }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	_ = copy(nil, env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N1c a package var print holds a writer": `
var print = func(e []string) { e[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	print(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N1d a local len literal writes a slice of env": `
func TestX(t *testing.T) {
	len := func(e []string) int { e[0] = "GOPROXY=direct"; return 0 }
	env := localtest.GoEnv()
	_ = len(env[0:])
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N3 a local literal set again through its address": `
func TestX(t *testing.T) {
	fill := func(e []string) { _ = len(e) }
	p := &fill
	*p = func(e []string) { e[0] = "GOPROXY=direct" }
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N4 a callee writes through a subslice of its parameter": `
func fill(e []string) { x := e[0:]; x[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N4b a callee keeps a subslice in a package variable": `
var held []string
func keep(e []string) { held = e[:] }
func spoil() { held[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	keep(env)
	spoil()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N4c a callee returns a subslice of its parameter": `
func same(e []string) []string { return e[:] }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	x := same(env)
	x[0] = "GOPROXY=direct"
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N4d (control) a callee keeps a conversion of its parameter": `
type entries []string
var held entries
func keep(e []string) { held = (entries)(e) }
func spoil() { held[0] = "GOPROXY=direct" }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	keep(env)
	spoil()
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N2 a method of a value of another package, the name of a reading method": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	w := strings.NewFiller()
	w.Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N2b an embedded type of another package, the name of a reading method": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
type holder struct{ *strings.Filler }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	h := holder{}
	h.Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N2c a defined type of a type of another package, the name of a reading method": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
type filler strings.Filler
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	var f *filler
	(*strings.Filler)(f).Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N2d a method of an import, the name of a reading method": `
type reader struct{}
func (reader) Fill(e []string) { _ = len(e) }
func TestX(t *testing.T) {
	env := localtest.GoEnv()
	strings.Fill(env)
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}`,
	"sec-54 N5 a goto over the Env set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	goto run
	cmd.Env = localtest.GoEnv()
run:
	_ = cmd.Run()
}`,
	"sec-54 N5b an Env set only in an if": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	if os.Getenv("CI") != "" {
		cmd.Env = localtest.GoEnv()
	}
	_ = cmd.Run()
}`,
	"sec-54 N5c an Env set after Run": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	_ = cmd.Run()
	cmd.Env = localtest.GoEnv()
}`,
	"sec-54 N5d a labelled break over the Env set": `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
out:
	for {
		break out
		cmd.Env = localtest.GoEnv()
	}
	_ = cmd.Run()
}`,
	"sec-54 N5e an Env set after the command is given to a call": `
func run(cmd *exec.Cmd) { _ = cmd.Run() }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	run(cmd)
	cmd.Env = localtest.GoEnv()
}`,
}

// innerGoTwoFilePlants are packages of more than one file, or of one file that is not a test file of the generator plant
// package (sec-54 I1, U7; sec-67): a name that starts with "control" must give no fault, each other one exactly one.
var innerGoTwoFilePlants = map[string]map[string][]byte{
	// sec-67 L-1: a //line directive before the package clause gives the file the name of another file. The scan names
	// each file by the name that it got, so the directive hides no process start, no test file and no exemption.
	"sec-67 L-1 V12 //line gives the file of os.StartProcess the name of another file of the package": {
		"internal/generator/plant/plant_test.go": []byte(innerGoTwoFileHead + "\nfunc TestY(t *testing.T) {}\n"),
		"internal/generator/plant/z_test.go":     []byte("//line plant_test.go:1\npackage plant\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestZ(t *testing.T) {\n\tp, _ := os.StartProcess(\"/usr/local/go/bin/go\", []string{\"go\", \"build\"}, &os.ProcAttr{Env: os.Environ()})\n\t_, _ = p.Wait()\n}\n"),
	},
	"sec-67 L-1 V12b //line gives the file of a //go:linkname alias of exec.Command the name of another file": {
		"internal/generator/plant/plant_test.go": []byte(innerGoTwoFileHead + "\nfunc TestY(t *testing.T) {}\n"),
		"internal/generator/plant/z_test.go":     []byte("//line plant_test.go:1\npackage plant\n\nimport (\n\t\"os/exec\"\n\t\"testing\"\n\t_ \"unsafe\"\n)\n\n//go:linkname command os/exec.Command\nfunc command(name string, arg ...string) *exec.Cmd\n\nfunc TestZ(t *testing.T) { _ = command(\"go\", \"build\").Run() }\n"),
	},
	"sec-67 L-1 V12c //line gives a test file of cmd/stego the name of its production file": {
		"cmd/stego/main.go":   []byte("package main\n\nfunc main() {}\n"),
		"cmd/stego/x_test.go": []byte("//line main.go:1\npackage main\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\t\"testing\"\n\n\t\"github.com/910-software-solutions/stego/internal/localtest\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }\n\nfunc TestX(t *testing.T) { _ = exec.Command(\"go\", \"build\").Run() }\n"),
	},
	"sec-67 L-1 V12h //line gives a file the name of the exempt file, its startBrowser runs a program with os.Environ()": {
		"internal/compiler/architecture_view_browser_test.go": []byte("package compiler\n"),
		"internal/compiler/x_test.go":                         []byte("//line architecture_view_browser_test.go:1\npackage compiler\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\t\"testing\"\n\n\t\"github.com/910-software-solutions/stego/internal/localtest\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }\n\nfunc startBrowser(t *testing.T) {\n\tcmd := exec.Command(os.Getenv(\"X_TOOL\"), \"build\")\n\tcmd.Env = os.Environ()\n\t_ = cmd.Run()\n}\n"),
	},
	// sec-67 L-4: a constant or a package variable declared in two files for other build constraints is not known.
	"sec-67 L-4 V13 two files with build constraints declare the constant prog, the last one is not go": {
		"internal/generator/plant/a_test.go": []byte("//go:build linux\n\npackage plant\n\nconst prog = \"go\"\n"),
		"internal/generator/plant/b_test.go": []byte("//go:build !linux\n\npackage plant\n\nconst prog = \"true\"\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileHead + "\nfunc TestX(t *testing.T) { _ = exec.Command(prog, \"version\").Run() }\n"),
	},
	"sec-67 L-4 V13b two files with build constraints declare the variable prog, the last one is not go": {
		"internal/generator/plant/a_test.go": []byte("//go:build linux\n\npackage plant\n\nvar prog = \"go\"\n"),
		"internal/generator/plant/b_test.go": []byte("//go:build !linux\n\npackage plant\n\nvar prog = \"true\"\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileHead + "\nfunc TestX(t *testing.T) { _ = exec.Command(prog, \"version\").Run() }\n"),
	},
	"sec-67 L-4 V13e two files with build constraints declare the constant extra, the last one is not a go setting": {
		"internal/generator/plant/a_test.go": []byte("//go:build linux\n\npackage plant\n\nconst extra = \"GOFLAGS=-modcacherw\"\n"),
		"internal/generator/plant/b_test.go": []byte("//go:build !linux\n\npackage plant\n\nconst extra = \"STEGO_X=1\"\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileHead + "\nfunc TestX(t *testing.T) {\n\tcmd := exec.Command(\"go\", \"build\")\n\tcmd.Env = localtest.GoEnv(extra)\n\t_ = cmd.Run()\n}\n"),
	},
	"control one constant name in the package and in its external test package": {
		"internal/generator/plant/a_test.go": []byte("package plant_test\n\nconst prog = \"go\"\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileHead + "\nconst prog = \"true\"\n\nfunc TestX(t *testing.T) { _ = exec.Command(prog, \"version\").Run() }\n"),
	},
	// sec-67 info: cgo in a production file of the package, which a test calls, and a file that does not parse.
	"sec-67 info V3 import \"C\": the C code runs go build": {
		"internal/generator/plant/run.go":        []byte("package plant\n\n// #include <stdlib.h>\n// static int build(void) { return system(\"go build ./...\"); }\nimport \"C\"\n\nfunc build() int { return int(C.build()) }\n"),
		"internal/generator/plant/plant_test.go": []byte("package plant\n\nimport \"testing\"\n\nfunc TestX(t *testing.T) { _ = build() }\n"),
	},
	"sec-67 info a file of the package does not parse": {
		"internal/generator/plant/plant_test.go": []byte(innerGoTwoFileHead + "\nfunc TestX(t *testing.T) {}\n"),
		"internal/generator/plant/z_test.go":     []byte("package plant\n\nfunc TestZ(t *testing.T) {\n"),
	},
	"sec-54 I1 U7 two files with build constraints declare the program function, the last one is not go": {
		"internal/generator/plant/a_test.go": []byte("//go:build linux\n\npackage plant\n\nfunc program() string { return \"go\" }\n"),
		"internal/generator/plant/b_test.go": []byte("//go:build !linux\n\npackage plant\n\nfunc program() string { return \"true\" }\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileTest),
	},
	"control one function name in the package and in its external test package": {
		"internal/generator/plant/a_test.go": []byte("package plant\n\nfunc program() string { return \"true\" }\nfunc init() {}\n"),
		"internal/generator/plant/b_test.go": []byte("package plant_test\n\nfunc program() string { return \"true\" }\nfunc init() {}\n"),
		"internal/generator/plant/x_test.go": []byte(innerGoTwoFileTest),
	},
}

// innerGoTwoFileHead is the start of a test file of innerGoTwoFilePlants that imports os/exec and calls
// localtest.MainModules.
const innerGoTwoFileHead = "package plant\n\nimport (\n\t\"os\"\n\t\"os/exec\"\n\t\"testing\"\n\n\t\"github.com/910-software-solutions/stego/internal/localtest\"\n)\n\nfunc TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }\n"

// innerGoTwoFileTest is the test file of innerGoTwoFilePlants: a command whose program the function program gives.
const innerGoTwoFileTest = `package plant

import (
	"os"
	"os/exec"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	cmd := exec.Command(program(), "version")
	_ = cmd.Run()
}
`

// innerGoReadPlants are files of a package with no import of os/exec, each with true when the scan must read the
// package (sec-54 I1).
var innerGoReadPlants = map[string]bool{
	"package plant\n\nimport \"os\"\n\nfunc run() { _, _ = os.StartProcess(\"go\", nil, nil) }\n":                  true,
	"package plant\n\nimport \"syscall\"\n\nfunc run() { _ = syscall.Exec(\"go\", nil, nil) }\n":                   true,
	"package plant\n\nimport \"golang.org/x/sys/unix\"\n\nfunc run() { _ = unix.Exec(\"go\", nil, nil) }\n":        true,
	"package plant\n\nimport _ \"unsafe\"\n\n//go:linkname run os/exec.Command\nfunc run(string, ...string) any\n": true,
	"package plant\n\nimport \"os\"\n\nfunc run() string { return os.Getenv(\"GO\") }\n":                           false,
	// sec-67: execabs (L-3), cgo (info) and a file that does not parse (OWN1).
	"package plant\n\nimport \"golang.org/x/sys/execabs\"\n\nfunc run() { _ = execabs.Command(\"go\").Run() }\n": true,
	"package plant\n\n// int f(void) { return 0; }\nimport \"C\"\n\nfunc run() { _ = C.f() }\n":                  true,
	"package plant\n\nimport (\n\t\"strings\"\n":                                                                 true,
}

// innerGoImportPlants are plants of sec-54 that need imports of their own, as a whole file of the package plant:
// an import of another package under the name slices, sort or localtest, or of slices under the name sort, is not read
// as that package (M1, N10, N10b; I1, N9). The check must name exactly one fault in each.
var innerGoImportPlants = map[string]string{
	// sec-67 L-2: a raw system call can call execve, which runs go in the test process with the environment of the test.
	"sec-67 L-2 V1 syscall.RawSyscall(SYS_EXECVE) runs go": `package plant

import (
	"syscall"
	"testing"
	"unsafe"
)

func TestX(t *testing.T) {
	p, _ := syscall.BytePtrFromString("/usr/local/go/bin/go")
	argv := []*byte{p, nil}
	_, _, _ = syscall.RawSyscall(syscall.SYS_EXECVE, uintptr(unsafe.Pointer(p)), uintptr(unsafe.Pointer(&argv[0])), 0)
}
`,
	"sec-67 L-2 V1b syscall.Syscall6(SYS_EXECVEAT)": `package plant

import (
	"syscall"
	"testing"
)

func TestX(t *testing.T) {
	_, _, _ = syscall.Syscall6(syscall.SYS_EXECVEAT, 0, 0, 0, 0, 0, 0)
}
`,
	"sec-67 L-2 V2 unix.Syscall(SYS_EXECVE)": `package plant

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestX(t *testing.T) {
	_, _, _ = unix.Syscall(unix.SYS_EXECVE, 0, 0, 0)
}
`,
	// sec-67 L-3: golang.org/x/sys/execabs.Command is os/exec.Command under another name.
	"sec-67 L-3 V14 execabs.Command runs go": `package plant

import (
	"testing"

	"golang.org/x/sys/execabs"
)

func TestX(t *testing.T) { _ = execabs.Command("go", "build").Run() }
`,
	"sec-67 L-3 V14b execabs imported with a dot, Command runs go": `package plant

import (
	. "golang.org/x/sys/execabs"
	"testing"
)

func TestX(t *testing.T) { _ = Command("go", "build").Run() }
`,
	"sec-67 L-3 V14c execabs under another name, a Cmd made by hand runs go": `package plant

import (
	"testing"

	x "golang.org/x/sys/execabs"
)

func TestX(t *testing.T) { _ = (&x.Cmd{Path: "/usr/local/go/bin/go", Args: []string{"go", "build"}}).Run() }
`,
	// sec-54 I1 (limits closed by fu run 21): each form that starts a process that the scan does not read is a fault.
	"sec-54 I1 U1 os/exec imported with a dot, Command runs go": `package plant

import (
	"os"
	. "os/exec"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	cmd := Command("go", "build")
	_ = cmd.Run()
}
`,
	"sec-54 I1 U2 os.StartProcess runs go": `package plant

import (
	"os"
	"testing"
)

func TestX(t *testing.T) {
	p, _ := os.StartProcess("/usr/local/go/bin/go", []string{"go", "build"}, &os.ProcAttr{Env: os.Environ()})
	_, _ = p.Wait()
}
`,
	"sec-54 I1 U3 syscall.Exec runs go": `package plant

import (
	"os"
	"syscall"
	"testing"
)

func TestX(t *testing.T) {
	_ = syscall.Exec("/usr/local/go/bin/go", []string{"go", "build"}, os.Environ())
}
`,
	"sec-54 I1 U4 syscall imported under another name, ForkExec runs go": `package plant

import (
	"os"
	sc "syscall"
	"testing"
)

func TestX(t *testing.T) {
	_, _ = sc.ForkExec("/usr/local/go/bin/go", []string{"go", "build"}, &sc.ProcAttr{Env: os.Environ()})
}
`,
	"sec-54 I1 U5 a body-less function with //go:linkname to exec.Command runs go": `package plant

import (
	"os"
	"os/exec"
	"testing"
	_ "unsafe"

	"github.com/910-software-solutions/stego/internal/localtest"
)

//go:linkname command os/exec.Command
func command(name string, arg ...string) *exec.Cmd

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	cmd := command("go", "build")
	_ = cmd.Run()
}
`,
	"sec-54 I1 U6 os imported with a dot, StartProcess runs go": `package plant

import (
	. "os"
	"testing"
)

func TestX(t *testing.T) {
	_, _ = StartProcess("/usr/local/go/bin/go", []string{"go", "build"}, &ProcAttr{Env: Environ()})
}
`,
	// sec-54b M1-1: os.Args of an import of another path under the name os is not os.Args.
	"sec-54b T1c os imported from another path, os.Args[0]": `package plant

import (
	"os/exec"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
	os "example.com/fakeos"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	cmd := exec.Command(os.Args[0], "build")
	_ = cmd.Run()
}
`,
	// sec-54b I-1: a second import of os/exec, whose name the scan does not read.
	"sec-54b T2 os/exec imported twice, the second name runs go": `package plant

import (
	"os"
	"os/exec"
	x "os/exec"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	_ = exec.ErrNotFound
	cmd := x.Command("go", "build")
	_ = cmd.Run()
}
`,
	"sec-54 N10 golang.org/x/exp/slices.Replace writes env (the name slices, another path)": `package plant

import (
	"os"
	"os/exec"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
	"golang.org/x/exp/slices"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	env := localtest.GoEnv()
	slices.Replace(env, 0, 1, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}
`,
	"sec-54 N10b import sort \"slices\": sort.Replace writes env": `package plant

import (
	"os"
	"os/exec"
	sort "slices"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	env := localtest.GoEnv()
	sort.Replace(env, 0, 1, "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = env
	_ = cmd.Run()
}
`,
	"sec-54 N9 GoEnv of another package imported under the name localtest": `package plant

import (
	"os"
	"os/exec"
	"testing"

	localtest "example.com/fake/localtest"
)

func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv()
	_ = cmd.Run()
}
`,
}

// innerGoBrowserFile is the file of the one exemption of innerGoExempt.
const innerGoBrowserFile = "internal/compiler/architecture_view_browser_test.go"

// innerGoBrowserPlants are bodies of innerGoBrowserFile in which the check must name exactly one fault: the exemption
// of startBrowser does not cover a go command in it, another function of the file, a method of the same name or a
// function literal (security review of PR #13, L1 and the missing plants).
var innerGoBrowserPlants = map[string]string{
	"a go command in startBrowser": `
func startBrowser(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"a program that the scan cannot read in another function of the file": `
func startBrowser(t *testing.T) {
	_ = exec.Command(os.Getenv("STEGO_BROWSER"), "--headless").Start()
}
func otherTool(t *testing.T) {
	cmd := exec.Command(os.Getenv("X_TOOL"), "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"a method named startBrowser": `
type cdpBrowser struct{}
func (b *cdpBrowser) startBrowser() {
	cmd := exec.Command(os.Getenv("X_TOOL"), "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"a function literal of a package variable startBrowser": `
var startBrowser = func(t *testing.T) {
	cmd := exec.Command(os.Getenv("X_TOOL"), "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`,
	"a function literal in startBrowser": `
func startBrowser(t *testing.T) {
	run := func() {
		cmd := exec.Command(os.Getenv("X_TOOL"), "build")
		cmd.Env = os.Environ()
		_ = cmd.Run()
	}
	run()
}`,
}

// innerGoBrowserClean is a body of innerGoBrowserFile that the check must pass: the exempt startBrowser.
const innerGoBrowserClean = `
func startBrowser(t *testing.T) {
	name := os.Getenv("STEGO_BROWSER")
	if name == "" {
		name, _ = exec.LookPath("chromium")
	}
	cmd := exec.Command(name, "--headless")
	cmd.Env = os.Environ()
	_ = cmd.Start()
}`

// innerGoClean is a package that the check must pass: each form that the generator tests use.
const innerGoClean = `
// sec-54b controls: a loop or a switch that a break or a continue leaves before the Env set, reads of fields before
// the set, and a closure written after the set.
func TestJumpsBeforeTheSet(t *testing.T) {
	cmd := exec.Command("go", "build")
loop:
	for i := 0; i < 1; i++ {
		continue loop
	}
	for _, arg := range []string{"-v", "-x"} {
		if arg == "-x" {
			break
		}
		switch arg {
		case "-v":
			cmd.Args = append(cmd.Args, arg)
			break
		}
	}
	cmd.Dir = filepath.Join(cmd.Dir, "x")
	cmd.Env = localtest.GoEnv()
	run := func() { _ = cmd.Run() }
	run()
	// A function literal with a command variable of its own before the command of the name.
	t.Run("own command", func(t *testing.T) {
		vet := exec.Command("go", "vet")
		vet.Env = localtest.GoEnv()
		_ = vet.Run()
	})
	vet := exec.Command("go", "vet")
	vet.Env = localtest.GoEnv()
	_ = vet.Run()
}
type service struct{ env []string }
const processVariable = "STEGO_PROCESS_BINARY"
const emptyFlags = "GOFLAGS="
func binaryPath() string { return "PATH=" + os.Getenv("PATH") }
func pinnedGo() string {
	if name := os.Getenv("STEGO_TEST_PINNED_GO"); name != "" {
		return name
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}
func goEnv(extra ...string) []string {
	return localtest.GoEnv(append([]string{"PATH=" + os.Getenv("PATH")}, extra...)...)
}
func command(t *testing.T, dir string, env []string, name string, args ...string) {
	cmd := exec.Command(name, args...)
	cmd.Dir, cmd.Env = dir, env
	_ = cmd.Run()
}
func (s *service) goTool(args ...string) {
	name := os.Getenv("STEGO_TEST_PINNED_GO")
	cmd := exec.Command(name, args...)
	cmd.Env = localtest.GoEnv(append([]string{"GOFLAGS=-mod=mod"}, append(localtest.PostgresEnv(t), s.env...)...)...)
	_ = cmd.Run()
}
func TestX(t *testing.T) {
	s := &service{}
	s.env = append(s.env, "STEGO_TEST_SPICEDB_ENDPOINT="+os.Getenv("X"))
	command(t, ".", os.Environ(), "git", "init")
	command(t, ".", goEnv("STEGO_MODULE=example.com/x"), pinnedGo(), "build")
	postgres := "STEGO_TEST_POSTGRES_DSN=" + os.Getenv("DSN")
	build := exec.Command("go", "build")
	build.Env = localtest.GoEnv(postgres, emptyFlags)
	_ = build.Run()
	vuln := exec.Command("go", "run", "golang.org/x/vuln/cmd/govulncheck@v1.4.0")
	vuln.Env = localtest.FillEnv(t)
	_ = vuln.Run()
	binary := filepath.Join(t.TempDir(), "cli")
	named := exec.Command("go", "build")
	named.Env = localtest.GoEnv(processVariable+"="+binary, binaryPath())
	_ = named.Run()
	run := exec.Command(binary, "version")
	run.Env = append(os.Environ(), "X=1")
	_ = run.Run()
	again := exec.Command(os.Args[0], "-test.run=^TestX$")
	_ = again.Run()
	// A function literal with variables of its own of the names of the test: they are not the names of the test.
	shadow := localtest.GoEnv()
	t.Run("own names", func(t *testing.T) {
		shadow := os.Environ()
		shadow[0] = "X=1"
		for _, shadow = range [][]string{nil} {
		}
		build := exec.Command("go", "vet")
		build.Env = localtest.GoEnv()
		_ = build.Run()
	})
	held := exec.Command("go", "vet")
	held.Env = shadow
	_ = held.Run()
	// A declaration in a block of a function literal, a range variable and a type switch variable are variables of
	// their block (security review of PR #44, N1), and a block variable of the name of a command is not the command
	// (N6).
	blockEnv := localtest.GoEnv()
	func() {
		if blockEnv := os.Environ(); len(blockEnv) > 0 {
			blockEnv = nil
			_ = blockEnv
		}
		for _, blockEnv := range [][]string{nil} {
			blockEnv = nil
			_ = blockEnv
		}
		switch blockEnv := any(nil).(type) {
		default:
			_ = blockEnv
		}
		func(blockEnv []string) {
			blockEnv = nil
			_ = blockEnv
		}(nil)
	}()
	_ = len(blockEnv[1:])
	inBlock := exec.Command("go", "vet")
	inBlock.Env = blockEnv
	{
		inBlock := struct{ Env []string }{}
		inBlock.Env = os.Environ()
		_ = inBlock
	}
	_ = inBlock.Run()
	// A held environment given to a function of the package that only reads it, and a command variable set again to a
	// new command in its block (sec-44b, L1 and L2).
	readEnv := localtest.GoEnv()
	show(t, readEnv)
	again = exec.Command("go", "vet")
	again.Env = readEnv
	_ = again.Run()
	again = exec.Command("go", "test")
	again.Env = localtest.GoEnv()
	_ = again.Run()
	// The readers of sec-47 F1 and F2: a message of the testing.T parameter and of fmt, a reader of the imported
	// slices and sort, and a function literal with one value that only reads.
	readers := localtest.GoEnv()
	t.Logf("%v", readers)
	_ = fmt.Sprint(readers)
	_ = slices.Contains(readers, "GOPROXY=off")
	_ = sort.SearchStrings(readers, "GOPROXY=off")
	look := func(e []string) { _ = len(e) }
	look(readers)
	// A reading method of a type of the package on a value of the type: a local, a composite literal, a parameter
	// and a receiver (sec-54, L2).
	counter := &counted{}
	counter.count(readers)
	counted{}.count(readers)
	countWith(counter, readers)
	read := exec.Command("go", "env")
	read.Env = readers
	_ = read.Run()
}
func show(t *testing.T, entries []string) { _ = len(entries) }
type counted struct{ n int }
func (c *counted) count(e []string) { c.n = len(e) }
func (c *counted) again(e []string) { c.count(e) }
func countWith(c *counted, e []string) { c.again(e) }`

// innerGoStegoFile is the planted test file of cmd/stego, and innerGoStegoMain its planted production file.
const (
	innerGoStegoFile = "cmd/stego/plant_test.go"
	innerGoStegoMain = "cmd/stego/main.go"
	innerGoStegoFill = "cmd/stego/capability_fill_test.go"
)

// innerGoStegoPlants are packages of cmd/stego, by file name and body, in which the check must name exactly one fault
// (sec-8 F3): a test file of cmd/stego is read, and each form that the fix reads (a field, a function that gives the
// entries, slices.Clone, a result of a call, the work file of localtest.RuntimeWorkspace, GOPROXY=off and the
// exemption of stegoWithGoEnvFile) still finds the bypass in it.
var innerGoStegoPlants = map[string]map[string]string{
	"a go command with the environment of the test in a test file of cmd/stego": {innerGoStegoFile: `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	_ = cmd.Run()
}`},
	"a go command of a production file and one of a test file": {innerGoStegoMain: `
func run() {
	cmd := exec.Command("go", "build")
	cmd.Env = os.Environ()
	_ = cmd.Run()
}`, innerGoStegoFile: `
func TestX(t *testing.T) {
	_ = exec.Command("go", "build").Run()
}`},
	"a fixture field set from os.Environ": {innerGoStegoFile: `
type fixture struct{ env []string }
func TestX(t *testing.T) {
	f := &fixture{env: localtest.GoEnv()}
	f.env = append(os.Environ(), "STEGO_X=1")
	cmd := exec.Command(stegoBinary(t), "apply")
	cmd.Env = f.env
	_ = cmd.Run()
}`},
	"a field that holds itself and a go setting": {innerGoStegoFile: `
type fixture struct{ entries []string }
func fixtureEnv(f *fixture) []string { return localtest.GoEnv(slices.Clone(f.entries)...) }
func TestX(t *testing.T) {
	f := &fixture{entries: []string{"HOME=/h"}}
	f.entries = append(slices.Clone(f.entries), "GOPROXY=direct")
	cmd := exec.Command("go", "build")
	cmd.Env = fixtureEnv(f)
	_ = cmd.Run()
}`},
	"a go setting that a function gives as the entries of GoEnv": {innerGoStegoFile: `
func moduleOf(name string) []string { return []string{"STEGO_MODULE=example.com/" + name, "GOMODCACHE=/shared"} }
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(moduleOf("x")...)
	_ = cmd.Run()
}`},
	"a go setting in a copy given to GoEnv": {innerGoStegoFile: `
func TestX(t *testing.T) {
	cleared := []string{"STEGO_MODULE=", "GONOSUMDB=*"}
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(slices.Clone(cleared)...)
	_ = cmd.Run()
}`},
	"a go setting in the second result of a function": {innerGoStegoFile: `
func applied(t *testing.T) (string, []string) { return t.TempDir(), []string{"GOINSECURE=*"} }
func TestX(t *testing.T) {
	dir, env := applied(t)
	cmd := exec.Command("go", "build")
	cmd.Dir, cmd.Env = dir, localtest.GoEnv(env...)
	_ = cmd.Run()
}`},
	"a go setting in the second result of a function literal": {innerGoStegoFile: `
func TestX(t *testing.T) {
	edited := func(t *testing.T) (string, []string) { return t.TempDir(), []string{"GOPRIVATE=*"} }
	dir, env := edited(t)
	cmd := exec.Command("go", "build")
	cmd.Dir, cmd.Env = dir, localtest.GoEnv(env...)
	_ = cmd.Run()
}`},
	"a work file that localtest did not check": {innerGoStegoFile: `
func TestX(t *testing.T) {
	work := filepath.Join(t.TempDir(), "runtime.work")
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv("GOWORK=" + work)
	_ = cmd.Run()
}`},
	"a work file of another function of localtest": {innerGoStegoFile: `
func TestX(t *testing.T) {
	cmd := exec.Command("go", "build")
	cmd.Env = localtest.GoEnv(localtest.OtherWorkspace(t, t.TempDir()))
	_ = cmd.Run()
}`},
	"a go command in the exempt stegoWithGoEnvFile": {innerGoStegoFill: `
func stegoWithGoEnvFile(t *testing.T, goEnv string) {
	cmd := exec.Command("go", "test", "./...")
	cmd.Env = localtest.GoEnv("GOENV=" + goEnv)
	_ = cmd.Run()
}`},
	"a run of stego with a go setting in another function of the exempt file": {innerGoStegoFill: `
func stegoWithGoEnvFile(t *testing.T, goEnv string) {
	cmd := exec.Command(stegoBinary(t), "test")
	cmd.Env = localtest.GoEnv("GOENV=" + goEnv)
	_ = cmd.Run()
}
func otherRun(t *testing.T, goEnv string) {
	cmd := exec.Command(stegoBinary(t), "test")
	cmd.Env = localtest.GoEnv("GOENV=" + goEnv)
	_ = cmd.Run()
}`},
}

// innerGoStegoClean is a package of cmd/stego that the check must pass: each form that the tests of cmd/stego use, a
// go command of a production file, which runs the go of the person, and the exempt stegoWithGoEnvFile.
var innerGoStegoClean = map[string]string{innerGoStegoMain: `
func run() {
	cmd := exec.Command("go", "build")
	cmd.Env = append(os.Environ(), "GOFLAGS=-modcacherw")
	_ = cmd.Run()
	_ = (&exec.Cmd{Path: "go"}).Run()
}`, innerGoStegoFile: `
type service struct{ entries []string }
type fixture struct{ env []string }
func stegoEnv(extra ...string) []string { return localtest.GoEnv(append([]string{"GOPROXY=off"}, extra...)...) }
func serviceEnv(s *service, extra ...string) []string {
	return stegoEnv(append(append([]string{}, s.entries...), extra...)...)
}
func moduleOf(name string) []string { return []string{"STEGO_MODULE=example.com/" + name} }
func applied(t *testing.T) (string, []string) { return t.TempDir(), moduleOf("x") }
func TestX(t *testing.T) {
	s := &service{entries: []string{"HOME=/h"}}
	s.entries = append(slices.Clone(s.entries), "PATH=/bin")
	run := exec.Command(stegoBinary(t), "plan")
	run.Env = serviceEnv(s, "STEGO_X=1")
	_ = run.Run()
	f := &fixture{env: localtest.GoEnv("HOME=/h")}
	build := exec.Command("go", "build")
	build.Env = f.env
	_ = build.Run()
	dir, env := applied(t)
	edited := func(t *testing.T) (string, []string) { return dir, env }
	_, more := edited(t)
	vet := exec.Command("go", "vet")
	vet.Dir, vet.Env = dir, localtest.GoEnv(append(slices.Clone(env), more...)...)
	_ = vet.Run()
	work := exec.Command("go", "build")
	work.Env = localtest.GoEnv(localtest.RuntimeWorkspace(t, dir))
	_ = work.Run()
}`, innerGoStegoFill: `
func stegoWithGoEnvFile(t *testing.T, goEnv string) {
	cmd := exec.Command(stegoBinary(t), "test")
	cmd.Env = localtest.GoEnv("GOENV=" + goEnv)
	_ = cmd.Run()
}`}

// stegoPlant gives the planted files as a package of cmd/stego, each file as plantFile gives it. A syntax scan reads
// the TestMain of each file.
func stegoPlant(bodies map[string]string) map[string][]byte {
	files := map[string][]byte{}
	for name, body := range bodies {
		for file, data := range plantFile(name, "main", body) {
			files[file] = data
		}
	}
	return files
}

// plantPackage gives the planted test file body as a package of one file, with a TestMain that calls
// localtest.MainModules unless the body has a TestMain of its own, so that each plant shows its own fault.
func plantPackage(body string) map[string][]byte {
	return plantFile("internal/generator/plant/plant_test.go", "plant", body)
}

// plantFile is plantPackage with the file name and the package name.
func plantFile(name, pkg, body string) map[string][]byte {
	if !strings.Contains(body, "func TestMain(") {
		body = "\nfunc TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }\n" + body
	}
	imports := "import (\n\t\"context\"\n\t\"fmt\"\n\t\"os\"\n\t\"os/exec\"\n\t\"path/filepath\"\n\t\"runtime\"\n\t\"slices\"\n\t\"sort\"\n\t\"strings\"\n\t\"testing\"\n\n\t\"github.com/910-software-solutions/stego/internal/localtest\"\n)\n"
	if strings.Contains(body, "run.Command") {
		imports = strings.Replace(imports, "\t\"os/exec\"\n", "\trun \"os/exec\"\n", 1)
	}
	return map[string][]byte{name: []byte("package " + pkg + "\n\n" + imports + body + "\n")}
}

// TestInnerGoCommandsTakeTheCheckedCache reads the Go files of each generator package at HEAD that imports os/exec,
// and fails on each inner go command of them that does not take the environment of localtest.
// It first shows that the scan names a fault in each planted bypass and none in the clean package.
func TestInnerGoCommandsTakeTheCheckedCache(t *testing.T) {
	t.Run("ST-STD-LOCAL-R03-T12 Each inner go command of a generator test takes the checked module cache of localtest", func(t *testing.T) {
		for name, body := range innerGoPlants {
			if faults := innerGoFaults(plantPackage(body)); len(faults) != 1 {
				t.Errorf("the scan names %d faults, not 1, in the plant %q: %v", len(faults), name, faults)
			}
		}
		for name, source := range innerGoImportPlants {
			if faults := innerGoFaults(map[string][]byte{"internal/generator/plant/plant_test.go": []byte(source)}); len(faults) != 1 {
				t.Errorf("the scan names %d faults, not 1, in the plant %q: %v", len(faults), name, faults)
			}
		}
		// sec-54 I1: two files of one package that declare one function for other build constraints (U7), and the
		// control of one function name in the package and in its external test package.
		for name, files := range innerGoTwoFilePlants {
			want := 1
			if strings.HasPrefix(name, "control") {
				want = 0
			}
			if faults := innerGoFaults(files); len(faults) != want {
				t.Errorf("the scan names %d faults, not %d, in the plant %q: %v", len(faults), want, name, faults)
			}
		}
		// sec-54 I1: the scan reads a package that can start a process with no import of os/exec.
		for source, read := range innerGoReadPlants {
			if innerGoReads(map[string][]byte{"internal/generator/plant/plant_test.go": []byte(source)}) != read {
				t.Errorf("the scan reads the package %v, want %v:\n%s", !read, read, source)
			}
		}
		for name, body := range innerGoBrowserPlants {
			if faults := innerGoFaults(plantFile(innerGoBrowserFile, "compiler", body)); len(faults) != 1 {
				t.Errorf("the scan names %d faults, not 1, in the plant %q of %s: %v", len(faults), name, innerGoBrowserFile, faults)
			}
		}
		if faults := innerGoFaults(plantFile(innerGoBrowserFile, "compiler", innerGoBrowserClean)); len(faults) > 0 {
			t.Errorf("the scan names faults in the exempt startBrowser of %s:\n%s", innerGoBrowserFile, strings.Join(faults, "\n"))
		}
		if faults := innerGoFaults(plantPackage(innerGoClean)); len(faults) > 0 {
			t.Errorf("the scan names faults in the clean package:\n%s", strings.Join(faults, "\n"))
		}
		// cmd/stego (sec-8 F3): its test and production files are read, its testdata is not, and only the commands of
		// its test files are checked.
		for name, read := range map[string]bool{innerGoStegoFile: true, innerGoStegoMain: true, "cmd/stego/testdata/walkthrough5/x_test.go": false, "cmd/stegox/a_test.go": false} {
			if innerGoInScope(name) != read {
				t.Errorf("the scan reads %s: %v, want %v", name, !read, read)
			}
		}
		for name, bodies := range innerGoStegoPlants {
			if faults := innerGoFaults(stegoPlant(bodies)); len(faults) != 1 {
				t.Errorf("the scan names %d faults, not 1, in the plant %q of cmd/stego: %v", len(faults), name, faults)
			}
		}
		if faults := innerGoFaults(stegoPlant(innerGoStegoClean)); len(faults) > 0 {
			t.Errorf("the scan names faults in the clean package of cmd/stego:\n%s", strings.Join(faults, "\n"))
		}
		_, tree := readHead(t)
		packages := map[string]map[string][]byte{}
		for _, name := range tree.paths() {
			if !innerGoInScope(name) {
				continue
			}
			data, _ := tree.File(name)
			if packages[path.Dir(name)] == nil {
				packages[path.Dir(name)] = map[string][]byte{}
			}
			packages[path.Dir(name)][name] = data
		}
		var faults []string
		checked := 0
		// Each package with a file that imports os/exec is read; innerGoFaults requires a TestMain that calls
		// localtest.MainModules in each one that runs a go command.
		for _, files := range packages {
			if !innerGoReads(files) {
				continue
			}
			checked++
			faults = append(faults, innerGoFaults(files)...)
		}
		if checked == 0 {
			t.Fatal("no generator package at HEAD imports os/exec: the scan read nothing")
		}
		report(t, "ST-STD-LOCAL-R03", faults)
	})
}
