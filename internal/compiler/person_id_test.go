package compiler

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// readsOfAddresses gives each place of the Go file that reads the e-mail address of a caller: a call of the method Email
// or EmailVerified, which only the identity of a caller has, and the text email or email_verified as the key of an index,
// such as the one of a claim.
func readsOfAddresses(t *testing.T, name, source string) []string {
	t.Helper()
	files := token.NewFileSet()
	file, err := parser.ParseFile(files, name, source, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	fault := func(at ast.Node, what string) {
		found = append(found, fmt.Sprintf("%s reads %s: a person is the ID of the account, never an e-mail address (ST-STD-TXN-R20)", files.Position(at.Pos()), what))
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			if method, ok := n.Fun.(*ast.SelectorExpr); ok && len(n.Args) == 0 && (method.Sel.Name == "Email" || method.Sel.Name == "EmailVerified") {
				fault(n, "the address of a caller with "+method.Sel.Name+"()")
			}
		case *ast.IndexExpr:
			if key, ok := n.Index.(*ast.BasicLit); ok && (key.Value == `"email"` || key.Value == `"email_verified"`) {
				fault(n, "the claim "+key.Value)
			}
		}
		return true
	})
	return found
}

func TestNoEmailNamesAPerson(t *testing.T) {
	t.Parallel()
	goFiles := func(t *testing.T, root string, skip ...string) map[string]string {
		t.Helper()
		found := map[string]string{}
		if err := filepath.WalkDir(root, func(name string, entry fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			for _, s := range skip {
				if name == filepath.Join(root, s) {
					return fs.SkipDir
				}
			}
			if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
				return nil
			}
			data, err := os.ReadFile(name)
			found[name] = string(data)
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if len(found) < 20 {
			t.Fatalf("%s holds %d Go files", root, len(found))
		}
		return found
	}
	t.Run("ST-STD-TXN-R20-T02 No package of the runtime but authn, which reads the token, reads the e-mail address of a caller", func(t *testing.T) {
		for name, source := range goFiles(t, filepath.Join("..", "..", "registry", "runtime"), "authn") {
			for _, fault := range readsOfAddresses(t, name, source) {
				t.Error(fault)
			}
		}
	})
	t.Run("ST-STD-TXN-R20-T03 No generated file of the examples reads the e-mail address of a caller", func(t *testing.T) {
		for _, example := range []string{"user-management", "user-management-rhsso"} {
			for name, source := range goFiles(t, filepath.Join("..", "..", "examples", example, "out")) {
				for _, fault := range readsOfAddresses(t, name, source) {
					t.Error(fault)
				}
			}
		}
	})
	t.Run("ST-STD-TXN-R20-T04 A read of the address by its method or by its claim is found", func(t *testing.T) {
		for body, want := range map[string]int{
			`_ = id.Email()`: 1, `_ = id.EmailVerified()`: 1, `_ = claims["email"]`: 1, `_ = claims["email_verified"]`: 1,
			`_ = id.Email`: 0, `_ = u.Email(1)`: 0, `_ = claims["sub"]`: 0,
		} {
			if got := readsOfAddresses(t, "x.go", "package x\n\nfunc f() {\n\t"+body+"\n}\n"); len(got) != want {
				t.Errorf("%s: %d reads, want %d", body, len(got), want)
			}
		}
	})
}
