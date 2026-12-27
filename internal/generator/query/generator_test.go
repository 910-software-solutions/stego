package query

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	parse "github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// shopModule is the module of the test service of testdata/service.yaml.
const shopModule = "example.com/shop"

// shopDeclaration reads testdata/service.yaml: the pooled service shop with the protected entities Order (status,
// total; read view, list browse) and Charge (order_id, card_last4 as pii, amount), the get query get-order with the
// refusal order_unknown, the list queries list-orders and list-charges and the query watch-orders.
func shopDeclaration(t *testing.T) *types.ServiceDeclaration {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "service.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var decl types.ServiceDeclaration
	if err := parse.DecodeStrict(data, "service.yaml", &decl); err != nil {
		t.Fatal(err)
	}
	return &decl
}

// shopContext is the context of the query component for the test service, as the compiler gives it: the fills of
// testdata/fills each implement the query slot, and watch-orders is a server stream.
func shopContext(t *testing.T) gen.Context {
	t.Helper()
	decl := shopDeclaration(t)
	fills := map[string]string{}
	var emitters []gen.Emitter
	for _, q := range decl.Queries {
		fills[q.Fill[0]] = Slot
		emitters = append(emitters, gen.Emitter{Name: q.Name, Kind: gen.EmitterQuery})
	}
	return gen.Context{
		OutputNamespace: "queries", ModuleName: shopModule, OutDirName: "out", ServiceName: decl.Name,
		BasePath: decl.BasePath, Entities: decl.Entities, Queries: decl.Queries, Emitters: emitters,
		Tenancy:        &gen.Tenancy{Key: "tenant_id"},
		PeerNamespaces: map[string]string{"query": "queries", probeComponent: "probes"},
		FillSlots:      fills, QueryStreams: map[string]bool{"watch-orders": true},
		Authorization: decl.Authorization,
	}
}

// generated runs the generator on ctx and gives its files by path.
func generated(t *testing.T, ctx gen.Context) map[string][]byte {
	t.Helper()
	files, _, err := new(Generator).Generate(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range files {
		out[f.Path] = f.Bytes()
	}
	return out
}

func TestGenerator(t *testing.T) {
	t.Run("ST-SUP-RC33-OC02-T01 One handler is emitted per query, bound to its fill", func(t *testing.T) {
		files := generated(t, shopContext(t))
		source := files["queries/serve/serve.go"]
		fset := token.NewFileSet()
		file, err := parser.ParseFile(fset, "serve.go", source, 0)
		if err != nil {
			t.Fatal(err)
		}
		// The import alias of each fill package, by the fill's folder.
		aliases := map[string]string{}
		for _, spec := range file.Imports {
			p, _ := strconv.Unquote(spec.Path.Value)
			if rest, ok := strings.CutPrefix(p, shopModule+"/fills/"); ok && spec.Name != nil {
				aliases[rest] = spec.Name.Name
			}
		}
		if len(aliases) != 5 {
			t.Fatalf("serve.go imports the fills %v, want the five fills of the five queries", aliases)
		}
		// Each fill alias is used in the function bodies by exactly the code of its own query.
		uses := map[string]map[string]bool{}
		routes := map[string]int{}
		ast.Inspect(file, func(n ast.Node) bool {
			if fn, ok := n.(*ast.FuncDecl); ok {
				ast.Inspect(fn, func(n ast.Node) bool {
					if sel, ok := n.(*ast.SelectorExpr); ok {
						if id, ok := sel.X.(*ast.Ident); ok && sel.Sel.Name == "Fill" {
							if uses[id.Name] == nil {
								uses[id.Name] = map[string]bool{}
							}
							uses[id.Name][fn.Name.Name] = true
						}
					}
					if call, ok := n.(*ast.CallExpr); ok && fn.Name.Name == "Routes" {
						if sel, ok := call.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "Handle" {
							route, _ := strconv.Unquote(call.Args[0].(*ast.BasicLit).Value)
							routes[route]++
						}
					}
					return true
				})
			}
			return true
		})
		want := map[string]string{"get-order": "decidedGetOrder", "get-order-total": "decidedGetOrderTotal", "list-orders": "New",
			"list-charges": "New", "watch-orders": "StreamWatchOrders"}
		for fill, function := range want {
			used := uses[aliases[fill]]
			if len(used) != 1 || !used[function] {
				t.Errorf("the fill %s is called from %v, want from %s only", fill, used, function)
			}
		}
		if strings.Count(string(source), "query.Serve(") != 4 {
			t.Errorf("serve.go has %d query.Serve calls, want one for each of the four get and list queries", strings.Count(string(source), "query.Serve("))
		}
		for _, route := range []string{"GET /api/shop/v1/orders/{orderId}", "GET /api/shop/v1/orders/{orderId}/total", "GET /api/shop/v1/orders", "GET /api/shop/v1/charges"} {
			if routes[route] != 1 {
				t.Errorf("Routes mounts %s %d times, want once", route, routes[route])
			}
		}
		if len(routes) != 4 {
			t.Errorf("Routes mounts %v, want the four routes of the get and list queries", routes)
		}
	})

	t.Run("ST-SUP-RC33-OC02-T02 A query bound to a fill of another slot is refused", func(t *testing.T) {
		ctx := shopContext(t)
		ctx.FillSlots["get-order"] = "command.command"
		files, wiring, err := new(Generator).Generate(ctx)
		if err == nil || !strings.Contains(err.Error(), "get-order") || !strings.Contains(err.Error(), "fill get-order") ||
			!strings.Contains(err.Error(), "command.command") {
			t.Fatalf("Generate with the fill of another slot: %v, want a fault that names the query get-order and its fill", err)
		}
		if len(files) != 0 || wiring != nil {
			t.Fatalf("Generate gave %d files and a wiring with its fault, want none", len(files))
		}
		if err := new(Generator).ValidateContext(ctx); err == nil {
			t.Fatal("ValidateContext accepts the fill of another slot")
		}
		delete(ctx.FillSlots, "get-order")
		if _, _, err := new(Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), "fills/get-order/fill.yaml") {
			t.Fatalf("Generate with a fill the project does not hold: %v, want a fault that names its fill.yaml", err)
		}
	})

	t.Run("ST-SUP-RC33-OC02-T05 A service that declares no query gets no query output", func(t *testing.T) {
		// The archetypes hold the query component (ST-SUP-RC20-OC39), so a service with collections only has it.
		ctx := shopContext(t)
		ctx.Queries, ctx.Emitters, ctx.FillSlots, ctx.QueryStreams = nil, nil, nil, nil
		ctx.Tenancy, ctx.Authorization = nil, nil
		delete(ctx.PeerNamespaces, probeComponent)
		if err := new(Generator).ValidateContext(ctx); err != nil {
			t.Fatalf("ValidateContext refuses a service with no query: %v", err)
		}
		files, wiring, err := new(Generator).Generate(ctx)
		if err != nil || len(files) != 0 || wiring == nil {
			t.Fatalf("Generate with no query gave %d files, wiring %v and %v; want no file, an empty wiring and no fault", len(files), wiring, err)
		}
		models, err := new(Generator).GoModels(ctx)
		if err != nil || len(models) != 0 {
			t.Fatalf("GoModels with no query gave %d models and %v; want none", len(models), err)
		}
	})

	t.Run("ST-SUP-RC33-OC02-T03 A query that the query runtime cannot serve is refused at generation", func(t *testing.T) {
		index := func(ctx gen.Context, name string) int {
			for i, q := range ctx.Queries {
				if q.Name == name {
					return i
				}
			}
			t.Fatalf("no query %s", name)
			return -1
		}
		cases := map[string]struct {
			change func(*gen.Context)
			want   []string
		}{
			"a route that net/http refuses": {func(c *gen.Context) { c.Queries[index(*c, "get-order")].Route = "GET /orders/{" },
				[]string{"get-order", "net/http"}},
			"two routes that conflict": {func(c *gen.Context) {
				c.Queries[index(*c, "get-order-total")].Route = "GET /orders/{id}"
				c.Queries[index(*c, "get-order-total")].ResourceMember = "id"
			}, []string{"get-order", "net/http"}},
			"a stream that does not declare the read permission": {func(c *gen.Context) { c.Queries[index(*c, "watch-orders")].Permission = "browse" },
				[]string{"watch-orders", "browse", "view"}},
			// A stream query is served over gRPC only and declares no route (ST-DECL-INV73, walkthrough 12, W12-B2).
			"a stream query with a route": {func(c *gen.Context) { c.Queries[index(*c, "watch-orders")].Route = "GET /orders/watch" },
				[]string{"watch-orders", "GET /orders/watch", "served over gRPC only"}},
			// A list query takes no path parameter, and the fault says so (walkthrough 5, U12).
			"a list query with a path parameter": {func(c *gen.Context) { c.Queries[index(*c, "list-charges")].Route = "GET /shops/{shopId}/charges" },
				[]string{"list-charges", "{shopId}", "names no resource member, so it is a list query, which takes no path parameter"}},
			"a get query whose path parameter is not its resource member": {func(c *gen.Context) {
				c.Queries[index(*c, "get-order")].Route = "GET /orders/{order_id}"
			}, []string{"get-order", "{order_id}", "is not its resource member orderId", "{orderId}"}},
			"an entity with no resource type while authorization is bound": {func(c *gen.Context) {
				c.Entities[1].ResourceType = ""
			}, []string{"list-charges", "Charge", "ST-STD-TXN-R18"}},
		}
		for name, c := range cases {
			ctx := shopContext(t)
			c.change(&ctx)
			files, wiring, err := new(Generator).Generate(ctx)
			if err == nil || len(files) != 0 || wiring != nil {
				t.Errorf("%s: Generate gave %d files and the error %v, want a refusal and no file", name, len(files), err)
				continue
			}
			for _, want := range c.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("%s: the fault %q does not name %s", name, err, want)
				}
			}
		}
	})
}

func TestTenantOfWait(t *testing.T) {
	t.Run("ST-SUP-RC33-OC10-T02 The wait of a query takes the tenant that the tenant check proved in a service with memberships, and the claim in each other", func(t *testing.T) {
		ctx := shopContext(t)
		claim := generated(t, ctx)
		ctx.Tenancy = &gen.Tenancy{Key: "tenant_id", Membership: true}
		member := generated(t, ctx)
		changed := 0
		for name, text := range claim {
			if string(member[name]) == string(text) {
				continue
			}
			changed++
			if !strings.Contains(string(text), "tenant.New(tenant.Claim(id))") || strings.Contains(string(text), "OfRequest") {
				t.Errorf("%s of a service with a claim does not take the tenant of the claim", name)
			}
			if strings.Contains(string(member[name]), "tenant.Claim") || !strings.Contains(string(member[name]), "tenant.OfRequest(r.Context(), id, p)") {
				t.Errorf("%s of a service with memberships does not take the proved tenant", name)
			}
		}
		if changed != 1 || len(claim) != len(member) {
			t.Errorf("the source membership changes %d files of %d and %d, want one", changed, len(claim), len(member))
		}
	})
}

func TestExpectedCardinality(t *testing.T) {
	t.Run("ST-SUP-RC33-OC09-T01 An entity of small expected cardinality is declared with Search, and another cardinality is refused", func(t *testing.T) {
		spec := func(t *testing.T, cardinality string) (string, error) {
			t.Helper()
			ctx := shopContext(t)
			for i := range ctx.Entities {
				if ctx.Entities[i].Name == "Order" {
					ctx.Entities[i].ExpectedCardinality = cardinality
				}
			}
			files, _, err := new(Generator).Generate(ctx)
			if err != nil {
				return "", err
			}
			for _, f := range files {
				source := string(f.Bytes())
				if i := strings.Index(source, `query.Spec{Name: "Order",`); i >= 0 {
					return source[i : i+strings.Index(source[i:], "}, ")], nil
				}
			}
			t.Fatal("no file declares the query entity of Order")
			return "", nil
		}
		small, err := spec(t, "small")
		if err != nil || !strings.Contains(small, "Search: true,") {
			t.Errorf("the entity of small expected cardinality is declared as %q (%v), want Search: true", small, err)
		}
		for _, cardinality := range []string{"", "large"} {
			if got, err := spec(t, cardinality); err != nil || strings.Contains(got, "Search") {
				t.Errorf("the entity of expected cardinality %q is declared as %q (%v), want no Search", cardinality, got, err)
			}
		}
		if _, err := spec(t, "tiny"); err == nil || !strings.Contains(err.Error(), "small or large") {
			t.Errorf("the expected cardinality tiny gave %v, want a refusal that names small or large", err)
		}
		ctx := shopContext(t)
		for i := range ctx.Entities {
			if ctx.Entities[i].Name == "Charge" {
				ctx.Entities[i].ExpectedCardinality = "small"
				ctx.Entities[i].ResourceType = ""
			}
		}
		if _, _, err := new(Generator).Generate(ctx); err == nil || !strings.Contains(err.Error(), "small but it has no resource type") {
			t.Errorf("an entity of small expected cardinality with no resource type gave %v, want a refusal that says so", err)
		}
	})
}

func TestContractRuntimeImports(t *testing.T) {
	t.Run("ST-SUP-RC33-OC03-T02 The query contract imports exactly the runtime packages that the generator gives the fill check, for each declaration", func(t *testing.T) {
		// The test service shop has the pii field card_last4; the second case takes the pii away.
		for _, c := range []struct {
			name string
			pii  bool
			want int
		}{{"a read entity with a pii field", true, 2}, {"no pii field", false, 1}} {
			ctx := shopContext(t)
			if !c.pii {
				for i := range ctx.Entities {
					for j := range ctx.Entities[i].Fields {
						if ctx.Entities[i].Fields[j].Sensitivity == "pii" {
							ctx.Entities[i].Fields[j].Sensitivity = ""
						}
					}
				}
			}
			found := map[string]bool{}
			for name, data := range generated(t, ctx) {
				if filepath.Dir(name) != "queries" || !strings.HasSuffix(name, ".go") {
					continue
				}
				file, err := parser.ParseFile(token.NewFileSet(), name, data, parser.ImportsOnly)
				if err != nil {
					t.Fatal(err)
				}
				for _, spec := range file.Imports {
					if path, _ := strconv.Unquote(spec.Path.Value); strings.HasPrefix(path, "github.com/910-software-solutions/stego/registry/runtime/") {
						found[path] = true
					}
				}
			}
			listed := ContractRuntimeImports(ctx.Entities, ctx.Queries)
			if len(listed) != c.want {
				t.Errorf("%s: ContractRuntimeImports gives %v, want %d packages", c.name, listed, c.want)
			}
			for _, path := range listed {
				if !found[path] {
					t.Errorf("%s: ContractRuntimeImports gives %s, which the contract does not import, so the fill check admits more than the contract reaches", c.name, path)
				}
			}
			for path := range found {
				if !slices.Contains(listed, path) {
					t.Errorf("%s: the contract imports %s, which ContractRuntimeImports does not give, so the fill check refuses a fill that imports it", c.name, path)
				}
			}
		}
	})
}

func TestStreamRuntime(t *testing.T) {
	t.Run("ST-SUP-RC33-OC11-T01 The stream handler gives the query runtime to ServeStream, and each entity checks the form of its key", func(t *testing.T) {
		files := generated(t, shopContext(t))
		source := strings.Join(strings.Fields(string(files["queries/serve/serve.go"])), " ")
		var all strings.Builder
		for _, text := range files {
			all.Write(text)
		}
		if !strings.Contains(source, "return query.ServeStream(query.StreamRPC[") || !strings.Contains(source, "Runtime: h.cfg.Runtime, })") {
			t.Fatalf("the stream handler does not give the runtime to ServeStream:\n%s", source)
		}
		if !strings.Contains(strings.Join(strings.Fields(all.String()), " "), "ValidID: query.ValidUUID,") {
			t.Fatal("the entity declarations do not check the form of the key")
		}
	})
}

func TestRepositoryPlural(t *testing.T) {
	t.Run("ST-SUP-RC33-OC01-T03 The repository of an entity in the query contract has the plural of the table names, and the old name stays as deprecated", func(t *testing.T) {
		for word, want := range map[string]string{"Order": "Orders", "Entry": "Entries", "Batch": "Batches", "Box": "Boxes", "Key": "Keys"} {
			if got := postgresadapter.Plural(word); got != want {
				t.Errorf("the plural of %s is %s, want %s", word, got, want)
			}
		}
		ctx := shopContext(t)
		for i := range ctx.Entities {
			if ctx.Entities[i].Name == "Charge" {
				ctx.Entities[i].Name = "Entry"
			}
		}
		for i := range ctx.Queries {
			for j, name := range ctx.Queries[i].Reads {
				if name == "Charge" {
					ctx.Queries[i].Reads[j] = "Entry"
				}
			}
		}
		files, _, err := new(Generator).Generate(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var contract string
		for _, f := range files {
			if strings.HasSuffix(f.Path, "queries/queries.go") {
				contract = string(f.Bytes())
			}
		}
		for _, want := range []string{
			"func ListChargesEntries(h *ListChargesHandle) (*Repository[Entry], error)",
			"// ListChargesEntrys is ListChargesEntries.\n//\n// Deprecated: use ListChargesEntries",
			"func ListChargesEntrys(h *ListChargesHandle) (*Repository[Entry], error)",
			"return ListChargesEntries(h)",
			"func ListOrdersOrders(h *ListOrdersHandle) (*Repository[Order], error)",
		} {
			if !strings.Contains(contract, want) {
				t.Errorf("the query contract does not hold %q", want)
			}
		}
		// A regular plural gives no deprecated name.
		if strings.Contains(contract, "ListOrdersOrderss") || strings.Count(contract, "Deprecated:") != strings.Count(contract, "Entrys is") {
			t.Error("the query contract gives a deprecated name for a regular plural")
		}
	})
}

func TestCodePointSpec(t *testing.T) {
	t.Run("ST-SUP-RC33-OC15-T03 The query entity of a listed entity names the C collation of its search indexes, and of no other entity", func(t *testing.T) {
		spec := func(source, name string) string {
			source = strings.Join(strings.Fields(source), " ")
			i := strings.Index(source, `query.Spec{Name: "`+name+`",`)
			if i < 0 {
				return ""
			}
			// The Spec up to its Types, which every entity declares last.
			return source[i : i+strings.Index(source[i:], "Types: map")]
		}
		// With no collection, no table has a search index, so no Spec names the code-point order.
		plain := string(generated(t, shopContext(t))["queries/queries.go"])
		if strings.Contains(plain, "CodePoint:") || strings.Contains(plain, "Collated:") {
			t.Errorf("queries.go names the code-point order with no search index:\n%s", plain)
		}
		// A collection lists Order and Charge: the search indexes of the tenant column and of each searched field are in
		// the C collation (text order is code-point order, decision of the Product owner, 2026-12-17). status is text;
		// total is a number, order_id a uuid ref with no searchable setting, card_last4 pii and api_token secret, so
		// none of them is collated. A ref is a uuid and takes no collation.
		ctx := shopContext(t)
		ctx.Collections = []types.Collection{
			{Name: "orders", Entity: "Order", Operations: []types.Operation{types.OpRead, types.OpList}},
			{Name: "charges", Entity: "Charge", Operations: []types.Operation{types.OpRead, types.OpList}},
		}
		listed := string(generated(t, ctx)["queries/queries.go"])
		if got, want := spec(listed, "Order"), `CodePoint: true, Collated: []string{"status"},`; !strings.Contains(got, want) {
			t.Errorf("the query entity of Order is %q, want %s", got, want)
		}
		if got := spec(listed, "Charge"); !strings.Contains(got, "CodePoint: true,") || strings.Contains(got, "Collated:") {
			t.Errorf("the query entity of Charge is %q, want CodePoint and no Collated", got)
		}
		// The view file of the rest-api generator names what its search function gives, and nothing with none.
		search := func(e types.Entity) (bool, []string) {
			return postgresadapter.CodePointSearch(e, ctx.Collections, "tenant_id")
		}
		view, err := ViewFile("data", []string{"Order"}, ctx.Entities, nil, nil, search)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := spec(string(view), "Order"), `CodePoint: true, Collated: []string{"status"},`; !strings.Contains(got, want) {
			t.Errorf("the view entity of Order is %q, want %s", got, want)
		}
		none, err := ViewFile("data", []string{"Order"}, ctx.Entities, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := spec(string(none), "Order"); got == "" || strings.Contains(got, "CodePoint") || strings.Contains(got, "Collated") {
			t.Errorf("the view entity of Order with no search function is %q, want no CodePoint and no Collated", got)
		}
		// A table with no tenant column has no tenant key in its search index: CodePoint is false, the text columns
		// are still collated.
		if codePoint, collated := postgresadapter.CodePointSearch(ctx.Entities[0], ctx.Collections, ""); codePoint || !slices.Equal(collated, []string{"status"}) {
			t.Errorf("CodePointSearch with no tenant column gave %t and %v, want false and [status]", codePoint, collated)
		}
	})
}

func TestUnsearchedSpec(t *testing.T) {
	t.Run("ST-SUP-RC33-OC15-T01 The query entity of an entity carries the columns of its fields out of the search, but the fields that a list filters on by itself", func(t *testing.T) {
		long, short, off, on := 600, 500, false, true
		ctx := shopContext(t)
		for i := range ctx.Entities {
			if ctx.Entities[i].Name == "Order" {
				ctx.Entities[i].Fields = append(ctx.Entities[i].Fields,
					types.Field{Name: "note", Type: types.FieldTypeString, MaxLength: &long},
					types.Field{Name: "label", Type: types.FieldTypeString, MaxLength: &short},
					types.Field{Name: "tag", Type: types.FieldTypeString, Searchable: &off},
					types.Field{Name: "title", Type: types.FieldTypeString, MaxLength: &long, Searchable: &on},
					types.Field{Name: "remark", Type: types.FieldTypeString, MaxLength: &long, Sensitivity: "pii"},
					types.Field{Name: "body", Type: types.FieldTypeString, MaxLength: &long, Column: "body_text"})
			}
		}
		spec := func(source string) string {
			i := strings.Index(source, `query.Spec{Name: "Order",`)
			if i < 0 {
				return ""
			}
			return source[i : i+strings.Index(source[i:], "}, ")]
		}
		var contract string
		for _, content := range generated(t, ctx) {
			if s := spec(string(content)); s != "" {
				contract = s
			}
		}
		// note is long text and tag sets searchable: false; label is short, title sets searchable: true, and the pii
		// field remark is refused by its sensitivity already. body is long text stored in the column body_text, and the
		// runtime knows only columns (security review sec-41, L2).
		if want := `Unsearched: []string{"note", "tag", "body_text"},`; !strings.Contains(contract, want) {
			t.Errorf("the query entity of Order is %q, want %s", contract, want)
		}
		view, err := ViewFile("data", []string{"Order"}, ctx.Entities, map[string]map[string]bool{"Order": {"tag": true}}, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got, want := spec(string(view)), `Unsearched: []string{"note", "body_text"},`; !strings.Contains(got, want) {
			t.Errorf("the view entity of Order with tag implicit is %q, want %s", got, want)
		}
		plain, err := ViewFile("data", []string{"Order"}, shopContext(t).Entities, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := spec(string(plain)); got == "" || strings.Contains(got, "Unsearched") {
			t.Errorf("the view entity of Order with no field out of the search is %q, want no Unsearched", got)
		}
	})
}
