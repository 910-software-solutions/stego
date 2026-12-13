package auditlog

import (
	_ "embed"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/registry"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestMain fills the checked module cache of localtest first and runs no test without it (ST-STD-LOCAL-R03), and
// removes the PostgreSQL container that localtest started for the tests of the package, if any (ST-STD-LOCAL-R04, R05).
func TestMain(m *testing.M) { os.Exit(localtest.MainModules(m)) }

// The tests of the generated module. They are copied into the generated package and run there with the pinned Go
// SDK against the runtime module of this repository.
var (
	//go:embed testdata/migration_test.go
	migrationTests string
	//go:embed testdata/redaction_test.go
	redactionTests string
	//go:embed testdata/history_test.go
	historyTests string
	//go:embed testdata/sink_test.go
	sinkTests string
)

const componentFile = "../../../registry/components/audit-log/component.yaml"

// component reads the audit-log component of the registry.
func component(t *testing.T) *registry.Component {
	t.Helper()
	c, err := registry.ParseComponent(componentFile)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// componentConfig gives the setting defaults of the component, as the compiler resolves them when the service
// declaration overrides none.
func componentConfig(c *registry.Component) map[string]any {
	config := map[string]any{}
	for name, field := range c.Config {
		if field.Default != nil {
			config[name] = field.Default
		}
	}
	return config
}

// customerContext is the declaration of the RC28 test records: a rest-crud service with the audit-log component,
// audit level change, the audit-sink port bound, and the owned entity Customer with the fields name (pii),
// api_token (secret) and plan (no sensitivity). The entity Vendor has a second pii field, contact, so that a
// redaction of the first pii field only is caught, and Plan has no sensitive field.
func customerContext(t *testing.T, audit *types.Audit) gen.Context {
	t.Helper()
	return gen.Context{
		ModuleName:      "example.com/customers",
		OutputNamespace: "internal/auditlog",
		ServiceName:     "customers",
		ComponentConfig: componentConfig(component(t)),
		Audit:           audit,
		PortBindings:    map[string]string{"audit-sink": "platform-audit-sink"},
		Entities: []types.Entity{
			{Name: "Customer", Fields: []types.Field{
				{Name: "name", Type: types.FieldTypeString, Sensitivity: "pii"},
				{Name: "api_token", Type: types.FieldTypeString, Sensitivity: "secret"},
				{Name: "plan", Type: types.FieldTypeString}}},
			{Name: "Vendor", Fields: []types.Field{
				{Name: "label", Type: types.FieldTypeString, Sensitivity: "public"},
				{Name: "contact", Type: types.FieldTypeString, Sensitivity: "pii"}}},
			{Name: "Plan", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString}}},
		},
	}
}

func generate(t *testing.T, ctx gen.Context) []gen.File {
	t.Helper()
	files, wiring, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if wiring == nil {
		t.Fatal("the generator gave no wiring")
	}
	return files
}

// emitted returns the source of the emitted audit wiring.
func emitted(t *testing.T, files []gen.File) string {
	t.Helper()
	for _, f := range files {
		if f.Path == "internal/auditlog/audit.go" {
			return string(f.Bytes())
		}
	}
	t.Fatal("the generator emitted no internal/auditlog/audit.go")
	return ""
}

func TestComponent(t *testing.T) {
	t.Run("ST-SUP-RC28-OC07-T02 The component requires the audit-sink port and provides no port", func(t *testing.T) {
		c := component(t)
		var requires, provides []string
		for _, p := range c.Requires {
			requires = append(requires, p.Name)
		}
		for _, p := range c.Provides {
			provides = append(provides, p.Name)
		}
		if !slices.Contains(requires, "audit-sink") {
			t.Fatalf("requires = %v, want audit-sink in it", requires)
		}
		if len(provides) != 0 {
			t.Fatalf("provides = %v, want none", provides)
		}
		// The platform binds audit-sink (ST-GEN-INV37): a service that binds no port generates.
		ctx := customerContext(t, nil)
		ctx.PortBindings = map[string]string{}
		if _, _, err := new(Generator).Generate(ctx); err != nil {
			t.Fatalf("Generate with audit-sink left to the platform: %v", err)
		}
		// An audit.sink that names a port the service does not bind is refused, naming the port.
		ctx.Audit = &types.Audit{Sink: "audit-archive"}
		if _, _, err := new(Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), "audit-archive") {
			t.Fatalf("Generate with audit.sink unbound: %v, want a refusal that names audit-archive", err)
		}
		if err := new(Generator).ValidateContext(ctx); err == nil || !strings.Contains(err.Error(), "audit-archive") {
			t.Fatalf("ValidateContext with audit.sink unbound: %v, want a refusal that names audit-archive", err)
		}
		// The declaration's audit.sink names a port binding in place of audit-sink.
		ctx.PortBindings = map[string]string{"audit-archive": "archive-sink"}
		if _, _, err := new(Generator).Generate(ctx); err != nil {
			t.Fatalf("Generate with audit.sink bound: %v", err)
		}
	})
}

// anchorRegistration reads the emitted job registration: the value of AnchorPeriod in seconds, and whether Jobs
// gives AnchorPeriod as the period of the anchor job.
func anchorRegistration(t *testing.T, source string) (int64, bool) {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), "audit.go", source, 0)
	if err != nil {
		t.Fatal(err)
	}
	seconds := int64(-1)
	registered := false
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			if len(n.Names) == 1 && n.Names[0].Name == "AnchorPeriod" && len(n.Values) == 1 {
				// AnchorPeriod = <n> * time.Second
				if b, ok := n.Values[0].(*ast.BinaryExpr); ok && b.Op == token.MUL {
					if lit, ok := b.X.(*ast.BasicLit); ok {
						seconds, _ = strconv.ParseInt(lit.Value, 10, 64)
					}
				}
			}
		case *ast.FuncDecl:
			if n.Name.Name != "Jobs" {
				return true
			}
			ast.Inspect(n.Body, func(m ast.Node) bool {
				call, ok := m.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); !ok || sel.Sel.Name != "NewAnchorer" {
					return true
				}
				for _, arg := range call.Args {
					lit, ok := arg.(*ast.CompositeLit)
					if !ok {
						continue
					}
					for _, elt := range lit.Elts {
						kv, ok := elt.(*ast.KeyValueExpr)
						if !ok {
							continue
						}
						key, _ := kv.Key.(*ast.Ident)
						value, _ := kv.Value.(*ast.Ident)
						if key != nil && value != nil && key.Name == "Period" && value.Name == "AnchorPeriod" {
							registered = true
						}
					}
				}
				return true
			})
		}
		return true
	})
	return seconds, registered
}

func TestAnchorPeriodBound(t *testing.T) {
	t.Run("ST-SUP-RC28-OC08-T03 An anchor period of more than 24h is refused at generation", func(t *testing.T) {
		for _, c := range []struct {
			setting string
			ok      bool
		}{{"1s", true}, {"24h", true}, {"86401s", false}, {"25h", false}, {"8760h", false}} {
			ctx := customerContext(t, nil)
			ctx.ComponentConfig["anchor_period"] = c.setting
			_, _, err := new(Generator).Generate(ctx)
			switch {
			case c.ok && err != nil:
				t.Errorf("%s: refused: %v", c.setting, err)
			case !c.ok && (err == nil || !strings.Contains(err.Error(), "24h") || !strings.Contains(err.Error(), c.setting)):
				t.Errorf("%s: %v, want a refusal that names the value and the bound", c.setting, err)
			}
		}
	})
}

func TestRetention(t *testing.T) {
	t.Run("ST-SUP-RC28-OC06-T05 A retention of more than 1200 months is refused at generation", func(t *testing.T) {
		for _, c := range []struct {
			name    string
			setting any
			audit   string
			ok      bool
		}{
			{"the setting 1200", 1200, "", true},
			{"the setting 1201", 1201, "", false},
			{"the setting 1e9", float64(1e9), "", false},
			{"the declaration 1200 months", nil, "1200 months", true},
			{"the declaration 9999 months", nil, "9999 months", false},
		} {
			ctx := customerContext(t, nil)
			if c.setting != nil {
				ctx.ComponentConfig["retention_months"] = c.setting
			}
			if c.audit != "" {
				ctx.Audit = &types.Audit{Retention: c.audit}
			}
			_, _, err := new(Generator).Generate(ctx)
			switch {
			case c.ok && err != nil:
				t.Errorf("%s: refused: %v", c.name, err)
			case !c.ok && (err == nil || !strings.Contains(err.Error(), "1200")):
				t.Errorf("%s: %v, want a refusal that names the bound", c.name, err)
			}
		}
	})
}

func TestJobs(t *testing.T) {
	t.Run("ST-SUP-RC28-OC08-T01 The emitted job schedule registers the anchor job at the anchor period of the audit-log component", func(t *testing.T) {
		c := component(t)
		seconds, registered := anchorRegistration(t, emitted(t, generate(t, customerContext(t, nil))))
		if !registered {
			t.Fatal("Jobs does not register the anchor job at AnchorPeriod")
		}
		if seconds != 3600 {
			t.Fatalf("AnchorPeriod = %d s, want the 1h that the component declaration sets", seconds)
		}
		// A copy of the registry whose component sets the anchor period 15m.
		dir := t.TempDir()
		text, err := os.ReadFile(componentFile)
		if err != nil {
			t.Fatal(err)
		}
		changed := strings.Replace(string(text), "default: 1h", "default: 15m", 1)
		if changed == string(text) {
			t.Fatal("the component declaration has no anchor_period default of 1h")
		}
		copied := filepath.Join(dir, "component.yaml")
		if err := os.WriteFile(copied, []byte(changed), 0o644); err != nil {
			t.Fatal(err)
		}
		c, err = registry.ParseComponent(copied)
		if err != nil {
			t.Fatal(err)
		}
		ctx := customerContext(t, nil)
		ctx.ComponentConfig = componentConfig(c)
		seconds, registered = anchorRegistration(t, emitted(t, generate(t, ctx)))
		if !registered || seconds != 900 {
			t.Fatalf("after the change: AnchorPeriod = %d s, registered %t; want one anchor job at 15m", seconds, registered)
		}
	})
}

func TestGrants(t *testing.T) {
	t.Run("ST-SUP-RC28-OC06-T02 The grants name audit_event with SELECT and INSERT only", func(t *testing.T) {
		_, wiring, err := new(Generator).Generate(customerContext(t, nil))
		if err != nil {
			t.Fatal(err)
		}
		var events []string
		for _, o := range wiring.DatabaseAccess {
			if slices.ContainsFunc(o.Privileges, func(p string) bool { return p == "DELETE" || p == "TRUNCATE" }) {
				t.Errorf("the grants give %v on %s", o.Privileges, o.Name)
			}
			if o.Name == "audit_event" {
				events = o.Privileges
			}
		}
		if !slices.Equal(events, []string{"INSERT", "SELECT"}) {
			t.Fatalf("the grants on audit_event are %v, want INSERT and SELECT only", events)
		}
	})
}

// service is a generated service module in a temporary folder, which builds against the runtime module of this
// repository.
type service struct {
	t   *testing.T
	dir string
}

// generateService generates ctx into a new module, with the tests of the generated module in its package.
func generateService(t *testing.T, ctx gen.Context) *service {
	t.Helper()
	runtimeDir, err := filepath.Abs(filepath.Join("..", "..", "..", "registry", "runtime"))
	if err != nil {
		t.Fatal(err)
	}
	s := &service{t: t, dir: t.TempDir()}
	s.write("go.mod", "module "+ctx.ModuleName+"\n\ngo 1.26.12\n\nrequire github.com/910-software-solutions/stego/registry/runtime v0.0.0\n\nreplace github.com/910-software-solutions/stego/registry/runtime => "+runtimeDir+"\n")
	sum, err := os.ReadFile(filepath.Join(runtimeDir, "go.sum"))
	if err != nil {
		t.Fatal(err)
	}
	s.write("go.sum", string(sum))
	for _, f := range generate(t, ctx) {
		s.write(f.Path, string(f.Bytes()))
	}
	for name, text := range map[string]string{"migration_test.go": migrationTests,
		"redaction_test.go": redactionTests, "sink_test.go": sinkTests, "history_test.go": historyTests} {
		s.write(filepath.Join(ctx.OutputNamespace, name), text)
	}
	return s
}

func (s *service) write(name, content string) {
	s.t.Helper()
	full := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		s.t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		s.t.Fatal(err)
	}
}

// goTool runs the pinned Go SDK, STEGO_TEST_PINNED_GO, else the SDK of the test, in the module.
func (s *service) goTool(args ...string) ([]byte, error) {
	name := os.Getenv("STEGO_TEST_PINNED_GO")
	if name == "" {
		name = filepath.Join(runtime.GOROOT(), "bin", "go")
	}
	cmd := exec.Command(name, args...)
	cmd.Dir = s.dir
	cmd.Env = localtest.GoEnv(append([]string{"GOFLAGS=-mod=mod"}, localtest.PostgresEnv(s.t)...)...)
	return cmd.CombinedOutput()
}

// run runs the test of the generated module whose subtest name starts with id, and fails when it fails, or when
// that subtest did not pass: a missing result is not a pass, and a skip is not a pass.
func (s *service) run(id string) {
	s.t.Helper()
	pattern := "^Test[A-Za-z]+$/^" + id + "(_|$)"
	out, err := s.goTool("test", "-count=1", "-timeout=120s", "-v", "-run", pattern, "./internal/auditlog")
	if err != nil {
		s.t.Fatalf("go test -run %s: %v\n%s", pattern, err, out)
	}
	text := string(out)
	passed := ownPass(text, `Test[A-Za-z]+`, id)
	if !passed {
		s.t.Fatalf("the generated test %s did not pass\n%s", id, out)
	}
	s.t.Log(text)
}

// TestGeneratedAuditWiring builds the generated audit wiring against the runtime module and runs the tests of the
// generated module. The PostgreSQL tests use the server that STEGO_TEST_POSTGRES_DSN names, a superuser URL.
func TestGeneratedAuditWiring(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated module")
	}
	s := generateService(t, customerContext(t, nil))
	if out, err := s.goTool("vet", "./..."); err != nil {
		t.Fatalf("go vet of the generated module: %v\n%s", err, out)
	}
	for _, id := range []string{"ST-SUP-RC28-OC06-T01", "ST-SUP-RC28-OC06-T02", "ST-SUP-RC28-OC06-T03",
		"ST-SUP-RC28-OC06-T04", "ST-SUP-RC28-OC01-T01", "ST-SUP-RC28-OC08-T02", "ST-SUP-RC28-OC09-T01", "ST-SUP-RC28-OC09-T02"} {
		t.Run(id, func(t *testing.T) {
			s.t = t
			s.run(id)
		})
	}
}

// ownPass tells whether output, the text of go test -v, holds the pass line of the subtest of id itself, directly
// under a test whose name matches parent, a regular expression. A subtest one level down has the same name prefix,
// but go test indents its line four more spaces, so its pass never counts as the pass of its parent
// (ST-STD-CODE-R07).
func ownPass(output, parent, id string) bool {
	return regexp.MustCompile(`(?m)^    --- PASS: ` + parent + `/` + regexp.QuoteMeta(id) + `_`).MatchString(output)
}

func TestOwnPass(t *testing.T) {
	t.Run("ST-STD-CODE-R07-T04 In the auditlog wrapper, a pass of a subtest under the subtest of a record is not its pass", func(t *testing.T) {
		output := "=== RUN   TestAudit/ST-X-T01_a\n        --- PASS: TestAudit/ST-X-T01_a/child (0.00s)\n    --- FAIL: TestAudit/ST-X-T01_a (0.00s)\n" +
			"    --- PASS: TestAudit/ST-X-T02_b (0.00s)\n        --- FAIL: TestAudit/ST-X-T02_b/child (0.00s)\n    --- PASS: TestAudit/ST-X-T03_c/d (0.00s)\n"
		if ownPass(output, "Test[A-Za-z]+", "ST-X-T01") {
			t.Fatal("a failed subtest counts as passed because a subtest under it passed")
		}
		if !ownPass(output, "Test[A-Za-z]+", "ST-X-T02") || !ownPass(output, "Test[A-Za-z]+", "ST-X-T03") {
			t.Fatal("a passed subtest, also one whose title holds a slash, does not count as passed")
		}
	})
}
