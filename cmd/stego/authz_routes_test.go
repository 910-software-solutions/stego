package main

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
)

// routeDeclaration is the service of ST-SUP-RC29-OC15-T03: rest-crud with authorization by SpiceDB (the
// spicedb-authz component, whose relay is a destination of the durable-events outbox), the runtime verifier of the
// identity (auth-provider), the tenant provisioning on the resource type service, and the owned entity Document of the
// resource type document. On the runtime data path the create of a top-level row is public and its owner is the
// caller (ST-SUP-RC29-OC01, ST-SUP-Q118).
const routeDeclaration = `kind: service
name: documents
archetype: rest-crud
language: go
base_path: /api/v1
tenancy: {kind: pooled, key: tenant_id, provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
audit: {level: change}
overrides:
  postgres-adapter: {schema_generation: tables-v1}
entities:
  - name: Document
    resource_type: document
    permissions: {create: public, read: view, list: view, update: edit, delete: edit}
    public_reasons: {create: a new document has no resource to decide on before it exists}
    fields:
      - {name: title, type: string, max_length: 200}
      - {name: owner_id, type: string, max_length: 200}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
collections:
  documents: {entity: Document, operations: [create, read, update, delete, list]}
`

// routeSchema is the schema authz/schema.zed of ST-SUP-RC29-OC15-T03; listTenants is the permission line that
// declares the tenant list of the operator (ST-SUP-RC27-OC16).
func routeSchema(listTenants string) string {
	return `definition user {}
definition service_account {}

definition document {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
` + listTenants + `}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`
}

// routeService applies routeDeclaration with schema in a new project, as a service author does, and gives the
// folder of the generated code.
func routeService(t *testing.T, schema string) string {
	t.Helper()
	return routeServiceOf(t, routeDeclaration, schema)
}

// routeServiceOf is routeService with the declaration given.
func routeServiceOf(t *testing.T, declaration, schema string) string {
	t.Helper()
	generatingProject(t, declaration)
	writeProjectFile(t, "authz/schema.zed", schema)
	t.Setenv("GOWORK", "off")
	t.Setenv("GOTOOLCHAIN", "local")
	offlineModules(t)
	mustRun(t, runApply)
	out, err := filepath.Abs("out")
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// muxRoute is one route registration of the emitted code: the receiver of the Handle or HandleFunc call, the
// pattern (the literal text, or the source of a pattern that is not a literal), and the source of the handler.
type muxRoute struct{ mux, pattern, handler string }

// sourceRoutes gives every Handle and HandleFunc call of the Go file path, every call of RegisterParked, and every
// name that holds NotFound.
func sourceRoutes(t *testing.T, path string) (routes []muxRoute, parked int, notFound []string) {
	t.Helper()
	src, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	text := func(n ast.Node) string {
		return string(src[fset.Position(n.Pos()).Offset:fset.Position(n.End()).Offset])
	}
	ast.Inspect(file, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.CallExpr:
			sel, ok := n.Fun.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if sel.Sel.Name == "RegisterParked" {
				parked++
			}
			if (sel.Sel.Name != "Handle" && sel.Sel.Name != "HandleFunc") || len(n.Args) != 2 {
				return true
			}
			pattern := text(n.Args[0])
			if lit, ok := n.Args[0].(*ast.BasicLit); ok && lit.Kind == token.STRING {
				pattern, _ = strconv.Unquote(lit.Value)
			}
			routes = append(routes, muxRoute{text(sel.X), pattern, text(n.Args[1])})
		case *ast.Ident:
			if strings.Contains(n.Name, "NotFound") {
				notFound = append(notFound, n.Name)
			}
		}
		return true
	})
	return routes, parked, notFound
}

// operationEntries reads the entries of Operations in the emitted internal/authz/authz.go as maps of field to the
// text of its string value.
func operationEntries(t *testing.T, out string) []map[string]string {
	t.Helper()
	path := filepath.Join(out, "internal", "authz", "authz.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
	if err != nil {
		t.Fatal(err)
	}
	var entries []map[string]string
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok || len(spec.Names) != 1 || spec.Names[0].Name != "Operations" || len(spec.Values) != 1 {
			return true
		}
		for _, elt := range spec.Values[0].(*ast.CompositeLit).Elts {
			entry := map[string]string{}
			for _, kv := range elt.(*ast.CompositeLit).Elts {
				kv := kv.(*ast.KeyValueExpr)
				if lit, ok := kv.Value.(*ast.BasicLit); ok && lit.Kind == token.STRING {
					entry[kv.Key.(*ast.Ident).Name], _ = strconv.Unquote(lit.Value)
				}
			}
			entries = append(entries, entry)
		}
		return false
	})
	if len(entries) == 0 {
		t.Fatalf("%s holds no entry of Operations", path)
	}
	return entries
}

// collectionPaths are the routes of the collection operations, with %s for the collection, as the REST API
// registers them under the base path of routeDeclaration.
var collectionPaths = map[string]string{"create": "POST /api/v1/%s", "read": "GET /api/v1/%s/{id}", "update": "PUT /api/v1/%s/{id}",
	"delete": "DELETE /api/v1/%s/{id}", "list": "GET /api/v1/%s"}

// parkedPatterns are the parked-message list and resolve of ST-SUP-RP14-LC09 and LC10 under the base path,
// which decide resolve on outbox_destination:<destination> themselves.
var parkedPatterns = []string{"GET /api/v1/stego/outbox/{destination}/parked", "POST /api/v1/stego/outbox/{destination}/parked/{action}"}

// topPatterns are the fixed discovery and health routes of the top router, which reach no data.
var topPatterns = []string{"GET /api/v1/openapi", "GET /api/v1/openapi.html", "GET /api/v1", "GET /livez", "GET /readyz", "GET /readyz/modes",
	"GET /.well-known/oauth-protected-resource", "GET /.well-known/oauth-protected-resource/"}

// checkRouter checks the routes of the emitted service in out against the narrowed ST-SUP-RC29-OC15 (decision
// ST-SUP-Q234 (a)), and gives the table routes.
func checkRouter(t *testing.T, out string) []string {
	t.Helper()
	table := operationEntries(t, out)
	var want, tableRoutes []string
	for _, e := range table {
		if e["Collection"] != "" {
			path, ok := collectionPaths[e["Operation"]]
			if !ok {
				t.Fatalf("the table entry %v has an operation that is not a collection operation", e)
			}
			want = append(want, strings.ReplaceAll(path, "%s", e["Collection"]))
		}
		if e["Route"] != "" {
			want = append(want, e["Route"])
			tableRoutes = append(tableRoutes, e["Route"])
		}
	}
	want = append(want, parkedPatterns...)

	// main.go: the request router holds exactly the collection routes of the table's operations, the table routes
	// and the parked list and resolve; the top router holds only the fixed discovery and health routes and '/', the
	// one hand-off to the request router.
	routes, parked, notFound := sourceRoutes(t, filepath.Join(out, "main.go"))
	var got []string
	for _, r := range routes {
		switch {
		case r.mux == "mux":
			got = append(got, r.pattern)
		case r.mux == "topMux" && slices.Contains(topPatterns, r.pattern):
		case r.mux == "topMux" && r.pattern == "/" && strings.Contains(r.handler, "(mux,"):
		default:
			t.Errorf("main.go registers %q on %s -> %s, which is not a route of the request router, a fixed route of the top router or the hand-off", r.pattern, r.mux, r.handler)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(want, got) {
		t.Errorf("the request router of main.go:\n got  %q\n want %q", got, want)
	}
	if parked != 0 || len(notFound) != 0 {
		t.Errorf("main.go calls RegisterParked %d times and names NotFound %v; want none", parked, notFound)
	}

	// The runtime wiring registers on its routes only the routes of the table entries, o.Route in a loop over
	// Operations, and the parked list and resolve through the one call of RegisterParked.
	routes, parked, notFound = sourceRoutes(t, filepath.Join(out, "internal", "stegoruntime", "runtime.go"))
	for _, r := range routes {
		if r.mux != "rt.routes" || r.pattern != "o.Route" {
			t.Errorf("the runtime wiring registers %q on %s -> %s, which is not the route of a table entry", r.pattern, r.mux, r.handler)
		}
	}
	if parked != 1 || len(notFound) != 0 {
		t.Errorf("the runtime wiring calls RegisterParked %d times and names NotFound %v; want once and none", parked, notFound)
	}
	return tableRoutes
}

// TestEmittedRouterRoutes is the scan of the emitted router of ST-SUP-RC29-OC15-T03.
func TestEmittedRouterRoutes(t *testing.T) {
	t.Run("ST-SUP-RC29-OC15-T03 The emitted router holds no default or fallback route", func(t *testing.T) {
		const tenants = "GET /api/v1/stego/tenants"
		t.Run("no list_tenants", func(t *testing.T) {
			if routes := checkRouter(t, routeService(t, routeSchema(""))); slices.Contains(routes, tenants) {
				t.Errorf("the table holds %s with no list_tenants in the schema", tenants)
			}
		})
		t.Run("list_tenants", func(t *testing.T) {
			if routes := checkRouter(t, routeService(t, routeSchema("\tpermission list_tenants = operator\n"))); !slices.Contains(routes, tenants) {
				t.Errorf("the table lacks %s with list_tenants in the schema: %q", tenants, routes)
			}
		})
		t.Run("self-service", func(t *testing.T) {
			const open = "POST /api/v1/stego/my-tenants"
			schema := routeSchema("\trelation opener: user:*\n\trelation admin: user\n\tpermission open_tenant = opener\n")
			if routes := checkRouter(t, routeService(t, schema)); slices.Contains(routes, open) {
				t.Errorf("the table holds %s with no self-service in the declaration", open)
			}
			declared := strings.Replace(routeDeclaration, "retire: retire, admin: admin}", "retire: retire, admin: admin, self_service: {permission: open_tenant}}", 1)
			if routes := checkRouter(t, routeServiceOf(t, declared, schema)); !slices.Contains(routes, open) {
				t.Errorf("the table lacks %s with self-service in the declaration: %q", open, routes)
			}
		})
	})
}

// TestAuthorizationCoverageStandard is the proof at generation of ST-STD-TXN-R18: checking refuses an entity or an
// operation that authorization leaves out, naming each, and the emitted router registers its routes only from the
// operation-to-permission table, where the revocation status route is the one entry whose decision is the writer.
// ST-STD-TXN-R18-T02 holds that decision at runtime.
func TestAuthorizationCoverageStandard(t *testing.T) {
	t.Run("ST-STD-TXN-R18-T01 Checking refuses an entity or an operation left out of authorization, naming each, and the router registers only the routes of the permission table", func(t *testing.T) {
		schema := routeSchema("")
		for _, c := range []struct {
			name, old, new string
			names          []string
		}{
			{"an entity with no resource type", "    resource_type: document\n", "", []string{"Document", "resource type"}},
			{"an operation with no permission", ", update: edit,", ",", []string{"documents", "update", "names no permission"}},
			{"a public operation with no reason", "    public_reasons: {create: a new document has no resource to decide on before it exists}\n", "", []string{"documents", "create", "no reason"}},
		} {
			if !strings.Contains(routeDeclaration, c.old) {
				t.Fatalf("%s: the declaration does not hold %q", c.name, c.old)
			}
			generatingProject(t, strings.Replace(routeDeclaration, c.old, c.new, 1))
			writeProjectFile(t, "authz/schema.zed", schema)
			printed, err := capture(t, runValidate)
			if err == nil {
				t.Fatalf("%s: stego validate accepted it:\n%s", c.name, printed)
			}
			if !strings.Contains(printed, "authorization-coverage") {
				t.Errorf("%s: stego validate refused it with no authorization-coverage fault:\n%s", c.name, printed)
			}
			for _, name := range c.names {
				if !strings.Contains(printed, name) {
					t.Errorf("%s: the refusal does not name %q:\n%s", c.name, name, printed)
				}
			}
		}

		// The covered declaration: each operation of the collection has a table entry with a permission, or public
		// with its reason; the revocation status route is the one entry with the decision Writer, no permission and
		// not public; and the router registers exactly the routes of the table, with no default or fallback route.
		out := routeService(t, schema)
		var revocation []map[string]string
		operations := map[string]bool{}
		for _, e := range operationEntries(t, out) {
			switch {
			case e["Collection"] != "":
				operations[e["Operation"]] = true
				if e["Permission"] == "" && e["Reason"] == "" {
					t.Errorf("the table entry %v decides neither a permission nor public with a reason", e)
				}
			case e["Route"] == "GET /authz/revocations/{id}":
				revocation = append(revocation, e)
			}
		}
		for _, op := range []string{"create", "read", "update", "delete", "list"} {
			if !operations[op] {
				t.Errorf("the table has no entry of the operation %s of documents", op)
			}
		}
		if len(revocation) != 1 || revocation[0]["Permission"] != "" {
			t.Errorf("the table holds the revocation status entries %v, want one with no permission", revocation)
		}
		table, err := os.ReadFile(filepath.Join(out, "internal", "authz", "authz.go"))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(table), `{Operation: "revocation-status", Route: "GET /authz/revocations/{id}", Writer: true},`) {
			t.Errorf("the revocation status entry of the table does not carry the decision Writer:\n%s", table)
		}
		if routes := checkRouter(t, out); !slices.Contains(routes, "GET /authz/revocations/{id}") {
			t.Errorf("the router does not register the revocation status route from the table: %q", routes)
		}
	})
}
