package assure

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path"
	"slices"
	"strings"
	"testing"
)

// gitMaintenanceSettings are the git settings that each git command of a test gives, so that a commit starts no
// automatic maintenance in the background: such a maintenance makes and removes .git/objects/maintenance.lock while
// a test copies the repository (PR #27 run 46066145278), and it can outlive the test.
var gitMaintenanceSettings = []string{"maintenance.auto=false", "gc.auto=0"}

// gitMaintenanceInScope tells whether the scan reads the file: each test file of the tree, but not under testdata.
func gitMaintenanceInScope(name string) bool {
	return strings.HasSuffix(name, "_test.go") && !slices.Contains(strings.Split(path.Dir(name), "/"), "testdata")
}

// gitMaintenanceFaults reads the test files given, by name, and gives each git command (exec.Command or
// exec.CommandContext of the program git, by name or by path) whose arguments do not hold the variable noMaintenance,
// and each folder whose files use noMaintenance with no package-level definition of it that holds each of
// gitMaintenanceSettings.
func gitMaintenanceFaults(files map[string][]byte) []string {
	var faults []string
	uses := map[string]string{}
	defined := map[string]bool{}
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		set := token.NewFileSet()
		file, err := parser.ParseFile(set, name, files[name], 0)
		if err != nil {
			faults = append(faults, fmt.Sprintf("%s does not parse: %v", name, err))
			continue
		}
		dir := path.Dir(name)
		for _, decl := range file.Decls {
			gen, ok := decl.(*ast.GenDecl)
			if !ok || gen.Tok != token.VAR {
				continue
			}
			for _, spec := range gen.Specs {
				value := spec.(*ast.ValueSpec)
				for i, id := range value.Names {
					if id.Name == "noMaintenance" && i < len(value.Values) && holdsSettings(value.Values[i]) {
						defined[dir] = true
					}
				}
			}
		}
		execImport := execName(file)
		if execImport == "" {
			continue
		}
		ast.Inspect(file, func(node ast.Node) bool {
			call, ok := node.(*ast.CallExpr)
			if !ok {
				return true
			}
			pkg, fun := qualified(call.Fun)
			at := map[string]int{"Command": 0, "CommandContext": 1}[fun]
			if pkg != execImport || (fun != "Command" && fun != "CommandContext") || len(call.Args) <= at {
				return true
			}
			program, ok := stringLiteral(call.Args[at])
			if !ok || path.Base(program) != "git" {
				return true
			}
			where := fmt.Sprintf("%s:%d", name, set.Position(call.Pos()).Line)
			if !slices.ContainsFunc(call.Args[at+1:], mentionsNoMaintenance) {
				faults = append(faults, where+": a git command without noMaintenance")
				return true
			}
			if _, ok := uses[dir]; !ok {
				uses[dir] = where
			}
			return true
		})
	}
	for _, dir := range slices.Sorted(func(yield func(string) bool) {
		for dir := range uses {
			if !yield(dir) {
				return
			}
		}
	}) {
		if !defined[dir] {
			faults = append(faults, fmt.Sprintf("%s: the package of %s has no var noMaintenance that holds %s", uses[dir], dir, strings.Join(gitMaintenanceSettings, " and ")))
		}
	}
	return faults
}

// mentionsNoMaintenance tells whether the expression names the variable noMaintenance.
func mentionsNoMaintenance(expr ast.Expr) bool {
	found := false
	ast.Inspect(expr, func(node ast.Node) bool {
		if id, ok := node.(*ast.Ident); ok && id.Name == "noMaintenance" {
			found = true
		}
		return !found
	})
	return found
}

// holdsSettings tells whether a composite literal holds each of gitMaintenanceSettings as a string element.
func holdsSettings(expr ast.Expr) bool {
	literal, ok := expr.(*ast.CompositeLit)
	if !ok {
		return false
	}
	var elements []string
	for _, element := range literal.Elts {
		if text, ok := stringLiteral(element); ok {
			elements = append(elements, text)
		}
	}
	for _, setting := range gitMaintenanceSettings {
		if !slices.Contains(elements, setting) {
			return false
		}
	}
	return true
}

// gitMaintenancePlant is a test file of the package p in the folder p, with os/exec imported as exec, and body.
func gitMaintenancePlant(body string) map[string][]byte {
	return map[string][]byte{"p/p_test.go": []byte("package p\n\nimport (\n\t\"context\"\n\t\"os/exec\"\n\t\"slices\"\n)\n\nvar _ = context.Background\nvar _ = slices.Concat[[]string]\n\n" + body + "\n")}
}

const gitMaintenanceDefinition = `var noMaintenance = []string{"-c", "maintenance.auto=false", "-c", "gc.auto=0"}`

// TestGitCommandsTurnOffMaintenance reads each test file of the tree at HEAD, and fails on each git command that does
// not turn off the automatic maintenance of git (follow-ups of the infra review of #31 and sec-23-33). It first shows
// that the scan names a fault in each plant and none in the clean ones.
func TestGitCommandsTurnOffMaintenance(t *testing.T) {
	t.Run("ST-STD-LOCAL-R05-T11 Each git command of a test turns off the automatic maintenance of git", func(t *testing.T) {
		plants := map[string]string{
			"a commit with no settings":               gitMaintenanceDefinition + "\nfunc f(dir string) { _ = exec.Command(\"git\", \"-C\", dir, \"commit\", \"-m\", \"x\").Run() }",
			"a context and a path to git":             gitMaintenanceDefinition + "\nfunc f(args []string) { _ = exec.CommandContext(context.Background(), \"/usr/bin/git\", args...).Run() }",
			"a helper with other settings":            gitMaintenanceDefinition + "\nfunc git(args ...string) { _ = exec.Command(\"git\", append([]string{\"-c\", \"user.name=x\"}, args...)...).Run() }",
			"no definition":                           "func git(args ...string) { _ = exec.Command(\"git\", slices.Concat(noMaintenance, args)...).Run() }",
			"a definition with gc.auto only":          "var noMaintenance = []string{\"-c\", \"gc.auto=0\"}\nfunc git(args ...string) { _ = exec.Command(\"git\", slices.Concat(noMaintenance, args)...).Run() }",
			"a definition with maintenance.auto only": "var noMaintenance = []string{\"-c\", \"maintenance.auto=false\"}\nfunc git(args ...string) { _ = exec.Command(\"git\", slices.Concat(noMaintenance, args)...).Run() }",
		}
		for name, body := range plants {
			if faults := gitMaintenanceFaults(gitMaintenancePlant(body)); len(faults) != 1 {
				t.Errorf("the scan names %d faults, not 1, in the plant %q: %v", len(faults), name, faults)
			}
		}
		// A file that does not parse can hold any git command, so the scan names it as a fault (security review sec-56,
		// L1).
		if faults := gitMaintenanceFaults(map[string][]byte{"p/bad_test.go": []byte("package p\nfunc (")}); len(faults) != 1 {
			t.Errorf("the scan names %d faults, not 1, in a file that does not parse: %v", len(faults), faults)
		}
		for name, body := range map[string]string{
			"a helper":             gitMaintenanceDefinition + "\nfunc git(args ...string) { _ = exec.Command(\"git\", slices.Concat(noMaintenance, args)...).Run() }",
			"a context and a path": gitMaintenanceDefinition + "\nfunc f(args []string) { _ = exec.CommandContext(context.Background(), \"/usr/bin/git\", slices.Concat(noMaintenance, args)...).Run() }",
			"another program":      "func f() { _ = exec.Command(\"go\", \"version\").Run() }",
			"a program named gitx": "func f() { _ = exec.Command(\"gitx\").Run() }",
		} {
			if faults := gitMaintenanceFaults(gitMaintenancePlant(body)); len(faults) != 0 {
				t.Errorf("the scan names faults in the clean plant %q: %v", name, faults)
			}
		}
		if gitMaintenanceInScope("internal/x/testdata/a_test.go") || !gitMaintenanceInScope("cmd/assure/gate_test.go") || gitMaintenanceInScope("internal/x/a.go") {
			t.Error("the scan reads a file of testdata or a file that is not a test, or does not read a test file")
		}
		_, tree := readHead(t)
		files := map[string][]byte{}
		for _, name := range tree.paths() {
			if gitMaintenanceInScope(name) {
				data, _ := tree.File(name)
				files[name] = data
			}
		}
		if len(files) < 100 {
			t.Fatalf("the scan reads %d test files, want the tree's", len(files))
		}
		if faults := gitMaintenanceFaults(files); len(faults) > 0 {
			t.Errorf("git commands of the tree's tests that do not turn off the automatic maintenance of git:\n%s", strings.Join(faults, "\n"))
		}
	})
}
