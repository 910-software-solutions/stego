package ledger

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	declparser "github.com/910-software-solutions/stego/internal/parser"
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
	//go:embed testdata/posting_test.go
	postingTests string
	//go:embed testdata/api_test.go
	apiTests string
	//go:embed testdata/jobs_test.go
	jobsTests string
)

const componentFile = "../../../registry/components/ledger/component.yaml"

func yes() *bool { t := true; return &t }

func every(n int64) *int64 { return &n }

// walletContext is the declaration of the RC31 test records: a transactional service with the ledger entity Wallet
// (currency EUR, transfer codes topup and purchase, two phase, pending timeout 15m, snapshot every 3, and the
// accounts customer_wallet (normal credit, minimum balance 0), settlement (normal debit, hot) and fees (normal
// credit, no minimum)), the resource type wallet with the permissions of ST-DECL-TD04 (create public, post, void and
// reverse on edit, read and list on view), customer_wallet owned by customer, and the collection wallets over it
// with create, post and read. A second ledger entity,
// Loyalty in USD with the transfer code earn, is the second ledger of ST-SUP-RC31-OC01-T01, so the tables shared by
// two ledgers are seen. The data entity Customer holds a money field, credit, as type money in EUR.
func walletContext(t *testing.T) gen.Context {
	t.Helper()
	c, err := registry.ParseComponent(componentFile)
	if err != nil {
		t.Fatal(err)
	}
	return gen.Context{
		ModuleName:      "example.com/wallets",
		OutputNamespace: c.OutputNamespace,
		ServiceName:     "wallets",
		ComponentConfig: map[string]any{},
		Entities: []types.Entity{
			{Name: "Wallet", Kind: types.EntityKindLedger, EntityAuthorization: walletAuthorization(), Ledger: &types.Ledger{
				Currency: types.Currencies{"EUR"}, TransferCodes: []string{"topup", "purchase"}, TwoPhase: yes(),
				PendingTimeout: "15m", SnapshotEvery: every(3),
				Accounts: []types.LedgerAccount{
					{Name: "customer_wallet", Normal: "credit", Owner: "customer", MinBalance: &types.Money{Amount: types.MinorUnits{Text: "0", Whole: true}, Currency: "EUR"}},
					{Name: "settlement", Normal: "debit", Hot: true},
					{Name: "fees", Normal: "credit"},
				}}},
			{Name: "Loyalty", Kind: types.EntityKindLedger, Ledger: &types.Ledger{
				Currency: types.Currencies{"USD"}, TransferCodes: []string{"earn"}, TwoPhase: yes(), PendingTimeout: "1h",
				Accounts: []types.LedgerAccount{
					{Name: "points", Normal: "credit"},
					{Name: "issued", Normal: "debit", Hot: true},
				}}},
			{Name: "Customer", Fields: []types.Field{
				{Name: "name", Type: types.FieldTypeString},
				{Name: "credit", Type: types.FieldTypeMoney, Currency: "EUR"}}},
		},
		Collections: []types.Collection{
			{Name: "wallets", Entity: "Wallet", Operations: []types.Operation{types.OpCreate, types.OpPost, types.OpRead}},
			{Name: "customers", Entity: "Customer", Operations: []types.Operation{types.OpCreate, types.OpRead, types.OpUpdate, types.OpDelete}},
		},
	}
}

// walletAuthorization is the resource type and the permissions of the ledger entity Wallet of ST-DECL-TD04.
func walletAuthorization() types.EntityAuthorization {
	return types.EntityAuthorization{ResourceType: "wallet", Permissions: map[types.Operation]string{
		types.OpCreate: types.PermissionPublic, types.OpPost: "edit", types.OpVoid: "edit", types.OpReverse: "edit",
		types.OpRead: "view", types.OpList: "view"},
		PublicReasons: map[types.Operation]string{types.OpCreate: "a new transfer has no resource to decide on before it exists"}}
}

func generate(t *testing.T, ctx gen.Context) ([]gen.File, *gen.Wiring) {
	t.Helper()
	files, wiring, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if wiring == nil {
		t.Fatal("the generator gave no wiring")
	}
	return files, wiring
}

// emitted returns the content of the emitted file name of the package.
func emitted(t *testing.T, files []gen.File, name string) string {
	t.Helper()
	for _, f := range files {
		if f.Path == "internal/ledger/"+name {
			return string(f.Bytes())
		}
	}
	t.Fatalf("the generator emitted no internal/ledger/%s", name)
	return ""
}

// refused generates ctx and expects a refusal at generation and at checking whose text holds each of names.
func refused(t *testing.T, ctx gen.Context, names ...string) {
	t.Helper()
	files, _, err := new(Generator).Generate(ctx)
	if err == nil {
		t.Fatalf("Generate accepted the declaration and wrote %d files", len(files))
	}
	for _, name := range names {
		if !strings.Contains(err.Error(), name) {
			t.Fatalf("Generate: %v, want a refusal that names %s", err, name)
		}
	}
	if verr := new(Generator).ValidateContext(ctx); verr == nil || verr.Error() != err.Error() {
		t.Fatalf("ValidateContext: %v, want the refusal of Generate: %v", verr, err)
	}
}

func TestGenerator(t *testing.T) {
	t.Run("ST-SUP-RC31-OC02-T03 A float money field is refused at generation", func(t *testing.T) {
		for _, typ := range []types.FieldType{types.FieldTypeFloat, types.FieldTypeDouble, "decimal"} {
			ctx := walletContext(t)
			ctx.Entities[2].Fields = append(ctx.Entities[2].Fields, types.Field{Name: "balance_due", Type: typ, Currency: "EUR"})
			refused(t, ctx, "balance_due", "Customer", string(typ))
		}
		// The declaration as given generates: its money field is type money.
		generate(t, walletContext(t))
	})

	t.Run("ST-SUP-RC31-OC04-T04 No emitted statement changes a transfer's amount or entries in place", func(t *testing.T) {
		files, _ := generate(t, walletContext(t))
		change := regexp.MustCompile(`(?is)\b(UPDATE|DELETE\s+FROM|TRUNCATE|MERGE\s+INTO|INSERT\s+INTO)\b[^;` + "`" + `]*\b(transfers|entries)\b`)
		write := regexp.MustCompile(`(?i)\b(UPDATE|DELETE\s+FROM|TRUNCATE|INSERT\s+INTO|MERGE\s+INTO)\b`)
		for _, f := range files {
			text := string(f.Bytes())
			if m := change.FindString(text); m != "" {
				t.Fatalf("%s holds a statement that changes the transfers or the entries: %q", f.Path, m)
			}
			if strings.HasSuffix(f.Path, ".go") {
				// The Go source writes the ledger only through the runtime ledger: no statement of its own writes.
				for _, lit := range stringLiterals(t, f) {
					if m := write.FindString(lit); m != "" {
						t.Fatalf("%s holds an SQL write %q in %q", f.Path, m, lit)
					}
				}
			}
		}
	})

	t.Run("ST-SUP-RC31-OC01-T04 Two long account codes with one long common prefix get two constraint names of at most 63 bytes", func(t *testing.T) {
		ctx := walletContext(t)
		prefix := "customer_wallet_ledger_account_with_a_rather_long_common_prefix"
		minimum := &types.Money{Amount: types.MinorUnits{Text: "0", Whole: true}, Currency: "EUR"}
		ctx.Entities[0].Ledger.Accounts = append(ctx.Entities[0].Ledger.Accounts,
			types.LedgerAccount{Name: prefix[:61] + "_a", Normal: "credit", MinBalance: minimum},
			types.LedgerAccount{Name: prefix[:61] + "_b", Normal: "credit", MinBalance: minimum})
		files, _ := generate(t, ctx)
		names := regexp.MustCompile(`ADD CONSTRAINT (\S+) CHECK`).FindAllStringSubmatch(emitted(t, files, "ledger.go"), -1)
		if len(names) != 4 {
			t.Fatalf("the migration adds %d constraints, want 4: the codes, customer_wallet and the two long codes", len(names))
		}
		seen := map[string]bool{}
		for _, m := range names {
			name := m[1]
			if len(name) > 63 {
				t.Fatalf("the constraint name %s has %d bytes; PostgreSQL cuts a name after 63", name, len(name))
			}
			if seen[name] {
				t.Fatalf("two constraints have the name %s, so the migration fails with 42710", name)
			}
			seen[name] = true
		}
		// A short name stays the readable one.
		if !seen["accounts_wallet_customer_wallet_min_balance"] {
			t.Fatalf("the constraint names %v do not hold accounts_wallet_customer_wallet_min_balance", seen)
		}
	})

	t.Run("ST-SUP-RC31-OC09-T04 A path prefix that is not plain path segments is refused at generation", func(t *testing.T) {
		for _, prefix := range []string{"/{id}", "/api/{version}", "/api v1", "/api/../admin", "/api//v1", "/API", "/api/v1/*", "GET /x"} {
			ctx := walletContext(t)
			ctx.Collections[0].PathPrefix = prefix
			refused(t, ctx, "wallets", prefix)
		}
		ctx := walletContext(t)
		ctx.Collections[0].PathPrefix = "/api/v1/"
		files, _ := generate(t, ctx)
		if text := emitted(t, files, "http.go"); !strings.Contains(text, `"POST /api/v1/wallets"`) {
			t.Fatal("the prefix /api/v1/ does not give the pattern POST /api/v1/wallets")
		}
	})

	t.Run("ST-SUP-RC31-OC13-T03 A ledger operation whose permission the entity does not state is refused at generation", func(t *testing.T) {
		ctx := walletContext(t)
		delete(ctx.Entities[0].Permissions, types.OpPost)
		refused(t, ctx, "wallets", "post", "Wallet", "permission")
		ctx = walletContext(t)
		ctx.Entities[0].Permissions[types.OpRead] = "view or edit"
		refused(t, ctx, "Wallet", `"view or edit"`)
		// Each endpoint names its rule: the permission of its operation, or none for the public create.
		files, _ := generate(t, walletContext(t))
		text := emitted(t, files, "http.go")
		for _, want := range []string{
			`mux.HandleFunc("POST /wallets", createHandler(db, auth, WalletLedger, rule{public: true}))`,
			`mux.HandleFunc("POST /wallets/{id}/post", postHandler(db, auth, WalletLedger, rule{resourceType: "wallet", permission: "edit"}))`,
			`mux.HandleFunc("GET /wallets/{id}", readHandler(db, auth, WalletLedger, rule{resourceType: "wallet", permission: "view"}))`,
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("http.go does not register %s", want)
			}
		}
	})

	t.Run("ST-SUP-RC31-OC09-T02 Update or delete on a ledger collection is refused at generation", func(t *testing.T) {
		for _, op := range []types.Operation{types.OpUpdate, types.OpDelete, "patch"} {
			ctx := walletContext(t)
			ctx.Collections[0].Operations = append(ctx.Collections[0].Operations, op)
			refused(t, ctx, "wallets", string(op))
		}
	})

	t.Run("ST-SUP-RC31-OC10-T01 The OpenAPI schema types amount as integer and currency as string", func(t *testing.T) {
		ctx := walletContext(t)
		ctx.Collections[0].Operations = types.LedgerOperations
		files, _ := generate(t, ctx)
		var document map[string]any
		if err := json.Unmarshal([]byte(emitted(t, files, "openapi.json")), &document); err != nil {
			t.Fatal(err)
		}
		amounts, currencies := 0, 0
		var walk func(at string, v any)
		walk = func(at string, v any) {
			switch v := v.(type) {
			case map[string]any:
				if v["type"] == "number" {
					t.Errorf("%s has the type number", at)
				}
				if properties, ok := v["properties"].(map[string]any); ok {
					if a, ok := properties["amount"].(map[string]any); ok {
						amounts++
						if a["type"] != "integer" || a["format"] != "int64" {
							t.Errorf("%s/amount = %v, want type integer, format int64", at, a)
						}
					}
					if c, ok := properties["currency"].(map[string]any); ok {
						currencies++
						if c["type"] != "string" {
							t.Errorf("%s/currency = %v, want type string", at, c)
						}
					}
				}
				for k, child := range v {
					walk(at+"/"+k, child)
				}
			case []any:
				for _, child := range v {
					walk(at+"/[]", child)
				}
			}
		}
		walk("", document)
		// Entry, Settle and Transfer each hold an amount and a currency.
		if amounts < 3 || currencies < 3 {
			t.Fatalf("the document holds %d amount and %d currency properties, want at least 3 of each", amounts, currencies)
		}
		paths, _ := document["paths"].(map[string]any)
		for _, p := range []string{"/wallets", "/wallets/{id}", "/wallets/{id}/post", "/wallets/{id}/void", "/wallets/{id}/reverse"} {
			if paths[p] == nil {
				t.Fatalf("the document has no path %s: %v", p, keys(paths))
			}
		}
	})

	t.Run("ST-SUP-RC31-OC11-T01 The ledger port offers exactly seven operations", func(t *testing.T) {
		files, _ := generate(t, walletContext(t))
		port := interfaceOf(t, parse(t, files, "ledger.go"), "Port")
		var methods []string
		for _, m := range port.Methods.List {
			if len(m.Names) == 0 {
				t.Fatalf("Port embeds %s; it holds only its own seven methods", types2String(m.Type))
			}
			for _, n := range m.Names {
				methods = append(methods, n.Name)
			}
		}
		slices.Sort(methods)
		want := []string{"Balance", "BalanceAt", "Pend", "Post", "PostPending", "Reverse", "Void"}
		if !slices.Equal(methods, want) {
			t.Fatalf("the methods of Port are %v, want %v", methods, want)
		}
	})

	t.Run("ST-SUP-RC31-OC11-T02 A slot fill posts only through the ledger port", func(t *testing.T) {
		files, _ := generate(t, walletContext(t))
		ledgerFile := parse(t, files, "ledger.go")
		// The fill contract: Ports, one Port for each ledger, and the methods of Port, none of which takes or gives a
		// store, an SQL handle or a transaction.
		ports := structOf(t, ledgerFile, "Ports")
		if len(ports.Fields.List) != 2 {
			t.Fatalf("Ports has %d fields, want one for each of the two ledgers", len(ports.Fields.List))
		}
		for _, f := range ports.Fields.List {
			if types2String(f.Type) != "Port" {
				t.Fatalf("the field %s of Ports is %s, want Port", f.Names[0].Name, types2String(f.Type))
			}
		}
		handle := regexp.MustCompile(`\b(sql\.|rtledger\.Tx\b|rtledger\.Ledger\b|pgx|Store\b|Conn\b)`)
		for _, m := range interfaceOf(t, ledgerFile, "Port").Methods.List {
			if sig := types2String(m.Type); handle.MatchString(sig) {
				t.Fatalf("the method %s of Port has the signature %s, which gives a fill a store, an SQL handle or a transaction", m.Names[0].Name, sig)
			}
		}
		// The only posting path: each call of a posting method of the runtime ledger is in a method of the port.
		posting := []string{"Post", "Pend", "PostPending", "Void", "Reverse", "Open"}
		for _, name := range []string{"ledger.go", "http.go"} {
			file := parse(t, files, name)
			for _, decl := range file.Decls {
				fn, ok := decl.(*ast.FuncDecl)
				if !ok || fn.Body == nil {
					continue
				}
				inPort := fn.Recv != nil && types2String(fn.Recv.List[0].Type) == "*bound"
				ast.Inspect(fn.Body, func(n ast.Node) bool {
					call, ok := n.(*ast.CallExpr)
					if !ok {
						return true
					}
					sel, ok := call.Fun.(*ast.SelectorExpr)
					if !ok || !slices.Contains(posting, sel.Sel.Name) {
						return true
					}
					if x := types2String(sel.X); !inPort && x != "p" && x != "port" {
						t.Fatalf("%s: %s calls %s.%s outside the ledger port", name, fn.Name.Name, x, sel.Sel.Name)
					}
					if inPort && types2String(sel.X) != "b.l" {
						t.Fatalf("%s: the port method %s posts through %s, not the runtime ledger", name, fn.Name.Name, types2String(sel.X))
					}
					return true
				})
			}
		}
	})
}

func keys(m map[string]any) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

func parse(t *testing.T, files []gen.File, name string) *ast.File {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), name, emitted(t, files, name), parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	return file
}

func typeSpec(t *testing.T, file *ast.File, name string) ast.Expr {
	t.Helper()
	for _, decl := range file.Decls {
		g, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range g.Specs {
			if s, ok := spec.(*ast.TypeSpec); ok && s.Name.Name == name {
				return s.Type
			}
		}
	}
	t.Fatalf("the emitted package declares no type %s", name)
	return nil
}

func interfaceOf(t *testing.T, file *ast.File, name string) *ast.InterfaceType {
	t.Helper()
	i, ok := typeSpec(t, file, name).(*ast.InterfaceType)
	if !ok {
		t.Fatalf("%s is not an interface", name)
	}
	return i
}

func structOf(t *testing.T, file *ast.File, name string) *ast.StructType {
	t.Helper()
	s, ok := typeSpec(t, file, name).(*ast.StructType)
	if !ok {
		t.Fatalf("%s is not a struct", name)
	}
	return s
}

// types2String writes an expression of a type or a selector as its source text.
func types2String(e ast.Expr) string {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name
	case *ast.StarExpr:
		return "*" + types2String(e.X)
	case *ast.SelectorExpr:
		return types2String(e.X) + "." + e.Sel.Name
	case *ast.ArrayType:
		return "[]" + types2String(e.Elt)
	case *ast.FuncType:
		var parts []string
		for _, list := range []*ast.FieldList{e.Params, e.Results} {
			if list == nil {
				continue
			}
			for _, f := range list.List {
				parts = append(parts, types2String(f.Type))
			}
		}
		return "func(" + strings.Join(parts, ", ") + ")"
	case *ast.MapType:
		return "map[" + types2String(e.Key) + "]" + types2String(e.Value)
	case *ast.InterfaceType:
		return "interface"
	}
	return "?"
}

// stringLiterals gives the text of each string literal of the Go file f.
func stringLiterals(t *testing.T, f gen.File) []string {
	t.Helper()
	file, err := parser.ParseFile(token.NewFileSet(), f.Path, f.Bytes(), parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	ast.Inspect(file, func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok && lit.Kind == token.STRING {
			out = append(out, lit.Value)
		}
		return true
	})
	return out
}

// service is the generated module of a test.
type service struct {
	t   *testing.T
	dir string
}

// generateService writes the generated ledger package, the tests of the generated module and a go.mod that builds
// against the runtime module of this repository.
func generateService(t *testing.T, ctx gen.Context) *service {
	t.Helper()
	runtimeDir, err := filepath.Abs("../../../registry/runtime")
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
	files, _ := generate(t, ctx)
	for _, f := range files {
		s.write(f.Path, string(f.Bytes()))
	}
	for name, text := range map[string]string{"migration_test.go": migrationTests,
		"posting_test.go": postingTests, "api_test.go": apiTests, "jobs_test.go": jobsTests} {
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
	out, err := s.goTool("test", "-count=1", "-timeout=240s", "-v", "-run", pattern, "./internal/ledger")
	if err != nil {
		s.t.Fatalf("go test -run %s: %v\n%s", pattern, err, out)
	}
	text := string(out)
	if !ownPass(text, `Test[A-Za-z]+`, id) {
		s.t.Fatalf("the generated test %s did not pass\n%s", id, out)
	}
	s.t.Log(text)
}

// generatedTests are the tests of the generated module, by record ID.
var generatedTests = []string{
	"ST-SUP-RC31-OC01-T01", "ST-SUP-RC31-OC01-T02", "ST-SUP-RC31-OC01-T03", "ST-SUP-RC31-OC02-T01",
	"ST-SUP-RC31-OC02-T02", "ST-SUP-RC31-OC03-T01", "ST-SUP-RC31-OC03-T02", "ST-SUP-RC31-OC03-T03",
	"ST-SUP-RC31-OC04-T01", "ST-SUP-RC31-OC04-T02", "ST-SUP-RC31-OC04-T03", "ST-SUP-RC31-OC05-T01",
	"ST-SUP-RC31-OC05-T02", "ST-SUP-RC31-OC06-T01", "ST-SUP-RC31-OC06-T02", "ST-SUP-RC31-OC07-T01",
	"ST-SUP-RC31-OC07-T02", "ST-SUP-RC31-OC07-T03", "ST-SUP-RC31-OC07-T04", "ST-SUP-RC31-OC08-T01",
	"ST-SUP-RC31-OC08-T02", "ST-SUP-RC31-OC08-T03", "ST-SUP-RC31-OC09-T01", "ST-SUP-RC31-OC09-T03",
	"ST-SUP-RC31-OC12-T01", "ST-SUP-RC31-OC12-T02", "ST-SUP-RC31-OC13-T01", "ST-SUP-RC31-OC13-T02",
	"ST-STD-TXN-R13-T01",
}

// TestGeneratedLedger builds the generated ledger package against the runtime module and runs the tests of the
// generated module. The PostgreSQL tests use the server that STEGO_TEST_POSTGRES_DSN names, a superuser URL, or the
// local container of localtest.
func TestGeneratedLedger(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated module")
	}
	s := generateService(t, walletContext(t))
	if out, err := s.goTool("vet", "./..."); err != nil {
		t.Fatalf("go vet of the generated module: %v\n%s", err, out)
	}
	for _, id := range generatedTests {
		t.Run(id, func(t *testing.T) {
			s.t = t
			s.run(id)
		})
	}
}

// ownPass tells whether output, the text of go test -v, holds the pass line of the subtest of id itself, directly
// under a test whose name matches parent, a regular expression. A subtest one level down has the same name prefix,
// but go test indents its line four more spaces, so its pass never counts as the pass of its parent
// (ST-STD-CODE-R07), as the auditlog wrapper reads it (ST-STD-CODE-R07-T04).
func ownPass(output, parent, id string) bool {
	return regexp.MustCompile(`(?m)^    --- PASS: ` + parent + `/` + regexp.QuoteMeta(id) + `_`).MatchString(output)
}

// moneyConstraint is the test of ST-VO61-C01 that the generated module holds (testdata/api_test.go): the value
// type, money.Money of the runtime, and the emitted endpoints. TestMoneyConstraint runs it after the part that
// only checking can show: the minimum balance 10.5 of customer_wallet in ST-DECL-TD04 is refused, with a fault that
// names the field.
const moneyConstraint = "ST-VO61-C01-T"

// td04Ledger is the ledger entity Wallet of ST-DECL-TD04 in a declaration that checking reads, with %s for the
// amount of the minimum balance of customer_wallet.
const td04Ledger = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
entities:
  - name: Todo
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
  - name: Wallet
    kind: ledger
    fields: []
    ledger:
      currency: EUR
      transfer_codes: [topup, purchase, refund]
      two_phase: true
      pending_timeout: 15m
      snapshot_every: 3
      accounts:
        - {name: customer_wallet, normal: credit, min_balance: {amount: %s, currency: EUR}, owner: customer, hot: false}
        - {name: settlement, normal: debit, hot: true}
collections:
  todos:
    entity: Todo
    operations: [create, read, update, delete, list]
`

// minimumFaults gives the faults of checking at the minimum balance amount of customer_wallet when the declaration
// writes it as amount.
func minimumFaults(t *testing.T, amount string) []declaration.ValidationError {
	t.Helper()
	service, undeclared, err := declparser.ReadServiceDeclaration([]byte(fmt.Sprintf(td04Ledger, amount)), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	var faults []declaration.ValidationError
	for _, fault := range declaration.Validate(service).All() {
		if fault.Path == "entities[1].ledger.accounts[0].min_balance.amount" {
			faults = append(faults, fault)
		}
	}
	return faults
}

func TestMoneyConstraint(t *testing.T) {
	if testing.Short() {
		t.Skip("builds a generated module")
	}
	t.Run(moneyConstraint, func(t *testing.T) {
		faults := minimumFaults(t, "10.5")
		if len(faults) != 1 || !strings.Contains(faults[0].Message, `"customer_wallet"`) || !strings.Contains(faults[0].Message, `"10.5"`) {
			t.Fatalf("checking gave the faults %+v at the minimum balance 10.5, want one that names customer_wallet and 10.5", faults)
		}
		if faults := minimumFaults(t, "0"); len(faults) != 0 {
			t.Fatalf("checking refused the minimum balance 0 EUR: %+v", faults)
		}
		s := generateService(t, walletContext(t))
		s.run(moneyConstraint)
	})
}
