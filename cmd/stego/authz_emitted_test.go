package main

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// documentDeclaration is the service of ST-SUP-RC29-OC08-T01: rest-crud with authorization by SpiceDB (the
// spicedb-authz component, whose relay is a destination of the durable-events outbox) and the runtime verifier of
// the identity (auth-provider), and the owned entity Document of the resource type document. On the runtime data
// path the create of a top-level row is public and its owner is the caller (ST-SUP-RC29-OC01, ST-SUP-Q118).
const documentDeclaration = `kind: service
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

// documentSchema is the schema authz/schema.zed of ST-SUP-RC29-OC08-T01.
const documentSchema = `definition user {}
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
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`

// runtimeAuthz is the import path of the authorization package of the runtime library, which holds the
// relationships port and its SpiceDB client.
const runtimeAuthz = "github.com/910-software-solutions/stego/registry/runtime/authz"

// providerNames are the names of the runtime authorization package that are, or make, a client of the provider
// that writes tuples: the relationships port, the SpiceDB client and the prefix deleter.
var providerNames = []string{"Relationships", "SpiceDB", "NewSpiceDB", "PrefixDeleter"}

// relayWiring is the one place where the emitted code may name the relationships port: the parameter of the
// NewRelay function of the emitted authz package, which gives the port to the relay of the runtime library, the
// outbox destination that writes every tuple (ST-SUP-RC29-OC08).
const relayWiring = "out/internal/authz/authz.go:NewRelay"

// schemaWiring is the one place where the emitted code may name a package of github.com/authzed: the WriteSchema
// function of the emitted authz package, which the migration job runs to write the schema, and which names only
// schemaNames.
const schemaWiring = "out/internal/authz/authz.go:WriteSchema"

// schemaNames are the names of the SpiceDB API that schemaWiring uses: the schema service, which writes no tuple.
var schemaNames = []string{"NewSchemaServiceClient", "WriteSchemaRequest"}

// portUse is one place in the emitted Go source that names a provider client or calls a method of the
// relationships port.
type portUse struct{ file, function, what string }

// relationshipsPortUses gives each place in the non-test Go source under root, the project with its generated code
// and its slot contracts, that names a client type of
// the provider (providerNames of the runtime authorization package, or a package of github.com/authzed), or calls
// Touch, Write, Delete or DeletePrefix on a value whose declared type is one of them, other than relayWiring.
func relationshipsPortUses(t *testing.T, root string) []portUse {
	t.Helper()
	var uses []portUse
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && path != root && strings.HasPrefix(entry.Name(), ".") {
			return filepath.SkipDir
		}
		if entry.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		relative, _ := filepath.Rel(root, path)
		relative = filepath.ToSlash(relative)
		file, err := parser.ParseFile(token.NewFileSet(), path, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		local, authzed := map[string]bool{}, map[string]bool{}
		for _, spec := range file.Imports {
			importPath, _ := strconv.Unquote(spec.Path.Value)
			name := importPath[strings.LastIndex(importPath, "/")+1:]
			if spec.Name != nil {
				name = spec.Name.Name
			}
			switch {
			case strings.HasPrefix(importPath, "github.com/authzed/"):
				authzed[name] = true
			case importPath == runtimeAuthz:
				local[name] = true
			}
		}
		provider := func(expression ast.Expr) string {
			found := ""
			if expression == nil {
				return found
			}
			ast.Inspect(expression, func(node ast.Node) bool {
				if selector, ok := node.(*ast.SelectorExpr); ok {
					if pkg, ok := selector.X.(*ast.Ident); ok && local[pkg.Name] && slices.Contains(providerNames, selector.Sel.Name) {
						found = pkg.Name + "." + selector.Sel.Name
					}
				}
				return found == ""
			})
			return found
		}
		// Each name of a package of github.com/authzed is a client of the provider, but for the schema write of the
		// migration job (schemaWiring).
		var authzedUses func(function string, node ast.Node)
		authzedUses = func(function string, node ast.Node) {
			ast.Inspect(node, func(n ast.Node) bool {
				if selector, ok := n.(*ast.SelectorExpr); ok {
					if pkg, ok := selector.X.(*ast.Ident); ok && authzed[pkg.Name] &&
						!(relative+":"+function == schemaWiring && slices.Contains(schemaNames, selector.Sel.Name)) {
						uses = append(uses, portUse{relative, function, "names " + pkg.Name + "." + selector.Sel.Name})
					}
				}
				return true
			})
		}
		walk := func(function string, node ast.Node) {
			authzedUses(function, node)
			// The values of the function whose declared type is a provider client: parameters, results, variables.
			clients := map[string]bool{}
			ast.Inspect(node, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.Field:
					if name := provider(n.Type); name != "" {
						if relative+":"+function != relayWiring || name != firstLocal(local)+".Relationships" {
							uses = append(uses, portUse{relative, function, "declares " + name})
						}
						for _, ident := range n.Names {
							clients[ident.Name] = true
						}
					}
				case *ast.ValueSpec:
					if n.Type != nil && provider(n.Type) != "" {
						uses = append(uses, portUse{relative, function, "declares " + provider(n.Type)})
						for _, ident := range n.Names {
							clients[ident.Name] = true
						}
					}
				case *ast.CallExpr:
					if name := provider(n.Fun); name != "" {
						uses = append(uses, portUse{relative, function, "calls " + name})
					}
					if selector, ok := n.Fun.(*ast.SelectorExpr); ok && slices.Contains([]string{"Touch", "Write", "Delete", "DeletePrefix"}, selector.Sel.Name) {
						if receiver, ok := selector.X.(*ast.Ident); ok && clients[receiver.Name] {
							uses = append(uses, portUse{relative, function, "calls " + receiver.Name + "." + selector.Sel.Name})
						}
					}
				case *ast.CompositeLit:
					if name := provider(n.Type); name != "" {
						uses = append(uses, portUse{relative, function, "makes " + name})
					}
				}
				return true
			})
		}
		for _, declaration := range file.Decls {
			switch d := declaration.(type) {
			case *ast.FuncDecl:
				walk(d.Name.Name, d)
			case *ast.GenDecl:
				walk("", d)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return uses
}

// firstLocal gives the local name of the runtime authorization package in a file, or "" when it has none.
func firstLocal(local map[string]bool) string {
	for name := range local {
		return name
	}
	return ""
}

// documentService applies documentDeclaration with documentSchema in a new project, as a service author does, and
// gives the folder of the generated code.
func documentService(t *testing.T) string {
	t.Helper()
	generatingProject(t, documentDeclaration)
	writeProjectFile(t, "authz/schema.zed", documentSchema)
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

func TestEmittedCodeWritesNoTuple(t *testing.T) {
	t.Run("ST-SUP-RC29-OC08-T01 No emitted handler or fill calls the relationships port", func(t *testing.T) {
		out := documentService(t)
		project := filepath.Dir(out)
		if uses := relationshipsPortUses(t, project); len(uses) != 0 {
			t.Fatalf("the emitted code names or calls a provider client outside the relay wiring: %+v", uses)
		}
		// The relay wiring is there, so the scan reads the files that it must read.
		wiring, err := os.ReadFile(filepath.Join(out, "internal", "authz", "authz.go"))
		if err != nil || !strings.Contains(string(wiring), "func NewRelay(") || !strings.Contains(string(wiring), ".Relationships") {
			t.Fatalf("the emitted relay wiring internal/authz/authz.go gives no relationships port to the relay: %v", err)
		}
		// A planted call in a handler of a copy, and a planted provider parameter in a slot type, are found, so the
		// scan can fail.
		handler := plantedFile(t, out, "internal/api", "_handler.go")
		data, err := os.ReadFile(handler)
		if err != nil {
			t.Fatal(err)
		}
		planted := strings.Replace(string(data), "\nimport (", "\nimport (\n\tplantedauthz \""+runtimeAuthz+"\"", 1) +
			"\nfunc plantedWrite(ctx context.Context, port plantedauthz.Relationships) {\n\t_, _ = port.Touch(ctx, nil, nil)\n}\n"
		if err := os.WriteFile(handler, []byte(planted), 0o644); err != nil {
			t.Fatal(err)
		}
		uses := relationshipsPortUses(t, project)
		if !slices.ContainsFunc(uses, func(u portUse) bool { return u.function == "plantedWrite" && u.what == "calls port.Touch" }) ||
			!slices.ContainsFunc(uses, func(u portUse) bool {
				return u.function == "plantedWrite" && u.what == "declares plantedauthz.Relationships"
			}) {
			t.Fatalf("the scan did not find the planted call in %s: %+v", handler, uses)
		}
		slot := filepath.Join(out, "internal", "slots", "planted.go")
		if err := os.MkdirAll(filepath.Dir(slot), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(slot, []byte("package slots\n\nimport v1 \"github.com/authzed/authzed-go/proto/authzed/api/v1\"\n\ntype PlantedRequest struct{ Client v1.PermissionsServiceClient }\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if uses := relationshipsPortUses(t, project); !slices.ContainsFunc(uses, func(u portUse) bool { return u.file == "out/internal/slots/planted.go" }) {
			t.Fatalf("the scan did not find the planted provider client of a slot type: %+v", uses)
		}
	})
}

// plantedFile gives the first emitted file in the folder dir of out whose name ends with suffix.
func plantedFile(t *testing.T, out, dir, suffix string) string {
	t.Helper()
	entries, err := os.ReadDir(filepath.Join(out, dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), suffix) {
			return filepath.Join(out, dir, entry.Name())
		}
	}
	t.Fatalf("no emitted file %s*%s", dir, suffix)
	return ""
}
