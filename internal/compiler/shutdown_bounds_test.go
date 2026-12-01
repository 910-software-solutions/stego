package compiler

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/types"
)

// emittedDuration evaluates a constant expression of the emitted code of the form N * time.Second or
// N * time.Millisecond.
func emittedDuration(t *testing.T, expr ast.Expr) time.Duration {
	t.Helper()
	product, ok := expr.(*ast.BinaryExpr)
	if !ok || product.Op != token.MUL {
		t.Fatalf("the constant is not a product: %#v", expr)
	}
	count, ok := product.X.(*ast.BasicLit)
	if !ok {
		t.Fatalf("the constant does not start with a number: %#v", product.X)
	}
	n, err := strconv.ParseInt(count.Value, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	unit, ok := product.Y.(*ast.SelectorExpr)
	if !ok {
		t.Fatalf("the constant has no unit of time: %#v", product.Y)
	}
	switch unit.Sel.Name {
	case "Second":
		return time.Duration(n) * time.Second
	case "Millisecond":
		return time.Duration(n) * time.Millisecond
	}
	t.Fatalf("the unit %s is not Second or Millisecond", unit.Sel.Name)
	return 0
}

// render gives the expression of a node as Go text, for the few shapes the test compares.
func render(expr ast.Expr) string {
	switch e := expr.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.SelectorExpr:
		return render(e.X) + "." + e.Sel.Name
	case *ast.BinaryExpr:
		return render(e.X) + " " + e.Op.String() + " " + render(e.Y)
	case *ast.CompositeLit:
		out := render(e.Type) + "{"
		for i, elt := range e.Elts {
			if i > 0 {
				out += ", "
			}
			out += render(elt)
		}
		return out + "}"
	case *ast.KeyValueExpr:
		return render(e.Key) + ": " + render(e.Value)
	}
	return "?"
}

func TestWorkerShutdownBounds(t *testing.T) {
	t.Run("ST-SUP-RC15-OC41-T04 The base takes the drain bound and the lease release that the start configuration of the runtime wiring gives", func(t *testing.T) {
		source, err := renderRuntimeWiring(runtimeWiringData{Service: "orders", ProblemCode: "orders", Modes: []string{"api", "worker", "controller"}})
		if err != nil {
			t.Fatal(err)
		}
		file, err := parser.ParseFile(token.NewFileSet(), "runtime.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		constants := map[string]ast.Expr{}
		var start *ast.CompositeLit
		ast.Inspect(file, func(n ast.Node) bool {
			switch node := n.(type) {
			case *ast.ValueSpec:
				for i, name := range node.Names {
					if i < len(node.Values) {
						constants[name.Name] = node.Values[i]
					}
				}
			case *ast.CompositeLit:
				if render(node.Type) == "service.StartConfig" {
					if start != nil {
						t.Error("the runtime wiring builds two start configurations")
					}
					start = node
				}
			}
			return true
		})
		for name, want := range map[string]time.Duration{"DrainBound": WorkerShutdownBounds.DrainBound, "LeaseRelease": WorkerShutdownBounds.LeaseRelease} {
			expr, ok := constants[name]
			if !ok {
				t.Fatalf("the runtime wiring states no constant %s", name)
			}
			if got := emittedDuration(t, expr); got != want {
				t.Errorf("the runtime wiring states %s = %s, but the base takes %s", name, got, want)
			}
		}
		if got := render(constants["ShutdownBound"]); got != "DrainBound + LeaseRelease" {
			t.Errorf("ShutdownBound is %s, want DrainBound + LeaseRelease", got)
		}
		if start == nil {
			t.Fatal("the runtime wiring builds no service.StartConfig")
		}
		fields := map[string]string{}
		for _, elt := range start.Elts {
			kv := elt.(*ast.KeyValueExpr)
			fields[render(kv.Key)] = render(kv.Value)
		}
		if fields["DrainBound"] != "DrainBound" {
			t.Errorf("the start configuration gives the drain bound %q, want DrainBound", fields["DrainBound"])
		}
		if fields["LeaseSettings"] != "lease.Settings{Renew: LeaseRelease}" {
			t.Errorf("the start configuration gives the lease settings %q, want lease.Settings{Renew: LeaseRelease}", fields["LeaseSettings"])
		}

		// The base input of a binary with modes carries the same bounds; a binary with no modes gets none.
		svc := &types.ServiceDeclaration{Name: "orders"}
		for _, tc := range []struct {
			modes []string
			want  ShutdownBounds
		}{
			{[]string{"api", "worker", "controller"}, WorkerShutdownBounds},
			{[]string{"controller"}, WorkerShutdownBounds},
			{nil, ShutdownBounds{}},
		} {
			var got *DeploymentInput
			write := func(input DeploymentInput) (DeploymentFiles, error) {
				got = &input
				return DeploymentFiles{}, nil
			}
			if _, _, err := deploymentFiles(write, svc, nil, nil, nil, nil, nil, "out", false, nil, "", tc.modes); err != nil {
				t.Fatal(err)
			}
			if got == nil || got.Shutdown != tc.want {
				t.Errorf("the modes %v: the base input has the bounds %+v, want %+v", tc.modes, got, tc.want)
			}
		}
	})
}
