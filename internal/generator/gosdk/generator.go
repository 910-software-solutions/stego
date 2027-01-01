// Package gosdk generates typed JSON clients from captured OpenAPI contracts.
package gosdk

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/ast"
	"go/format"
	"go/parser"
	"go/token"
	"path"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/openapicontract"
)

type Generator struct{}

func (*Generator) MinimumGoVersion() string { return "1.25.0" }
func (*Generator) ValidateContext(ctx gen.Context) error {
	if gen.ValidateGoPackageNamespace(ctx.OutputNamespace) != nil || ctx.ModuleName == "" {
		return fmt.Errorf("go-sdk requires a Go namespace and module")
	}
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		if err := gen.ValidateGoPackageNamespace(peer); err != nil {
			return err
		}
		if err := gen.ValidateTracingService(ctx.ServiceName); err != nil {
			return err
		}
	}
	_, err := loadDocument(ctx)
	return err
}

//go:embed client.go.tmpl
var clientSource string

func (g *Generator) Generate(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	if err := g.ValidateContext(ctx); err != nil {
		return nil, nil, err
	}
	doc, err := loadDocument(ctx)
	if err != nil {
		return nil, nil, err
	}
	withFiles, err := fileOperations(doc)
	if err != nil {
		return nil, nil, err
	}
	source, err := openapicontract.GenerateGo(doc, "wire", openapicontract.GoClient)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot generate SDK: %w", err)
	}
	expected := 0
	for _, item := range doc.Paths.Map() {
		expected += len(item.Operations())
	}
	root, err := publicAPI(source, expected, path.Base(ctx.OutputNamespace), path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace, "internal/wire"), withFiles)
	if err != nil {
		return nil, nil, err
	}
	tracing := ""
	if peer := ctx.PeerNamespaces["otel-tracing"]; peer != "" {
		tracing = gen.TracingRuntimePackage
	}
	// Transport is the HTTPS client of the runtime library (ST-SUP-RP20), which client.go opens with the policy of the
	// SDK: the caller's Idempotency-Key only on a POST and a PATCH, and with otel-tracing the client signals.
	data := struct {
		Package, Wire, Transport, Tracing, Service string
		Files                                      bool
	}{path.Base(ctx.OutputNamespace), path.Join(ctx.ModuleName, ctx.OutDirName, ctx.OutputNamespace, "internal/wire"), "github.com/910-software-solutions/stego/registry/runtime/httpclient", tracing, ctx.ServiceName, len(withFiles) > 0}
	text := clientSource
	if data.Files {
		text += filesSource
	}
	tmpl, err := template.New("client").Parse(text)
	if err != nil {
		return nil, nil, err
	}
	var output bytes.Buffer
	if err = tmpl.Execute(&output, data); err != nil {
		return nil, nil, err
	}
	code, err := format.Source(output.Bytes())
	if err != nil {
		return nil, nil, fmt.Errorf("format SDK: %w", err)
	}
	// The bounded HTTPS transport is the runtime library's package registry/runtime/httpclient (ST-SUP-RP20,
	// ST-STD-RUNTIME-R05), which client.go opens with the policy of the SDK; the SDK runs inside someone else's
	// program, so it keeps the established link behavior.
	apiCode, err := format.Source([]byte(root))
	if err != nil {
		return nil, nil, fmt.Errorf("format SDK API: %w", err)
	}
	files := []gen.File{{Path: path.Join(ctx.OutputNamespace, "api.go"), Content: apiCode}, {Path: path.Join(ctx.OutputNamespace, "client.go"), Content: code}, {Path: path.Join(ctx.OutputNamespace, "internal/wire/api.go"), Content: []byte(source)}}
	redaction, err := redactionFile(source)
	if err != nil {
		return nil, nil, err
	}
	if redaction != nil {
		files = append(files, gen.File{Path: path.Join(ctx.OutputNamespace, "internal/wire/redact.go"), Content: redaction})
	}
	if err = gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	// A module is required only when a generated file imports it: go mod tidy, which stego deps runs, drops a
	// requirement that no package imports, such as nullable for a document with no nullable property.
	requires := map[string]string{}
	for module, version := range map[string]string{"github.com/oapi-codegen/runtime": "v1.7.0", "github.com/oapi-codegen/nullable": "v1.1.0", "github.com/google/uuid": "v1.6.0"} {
		for _, f := range files {
			if bytes.Contains(f.Content, []byte(`"`+module)) {
				requires[module] = version
			}
		}
	}
	return files, &gen.Wiring{GoModRequires: requires}, nil
}

// redactionFile gives the methods String, GoString and LogValue of each struct of the wire package that has a field
// of a secret member (secretTag): each prints the struct with [redacted] in place of the value of such a field, so a
// caller that prints or logs a request, such as a create with its PIN, shows no secret (security review of PR #467,
// L1). It gives nil when no struct has such a field. The public API aliases the wire types, so it has the methods.
func redactionFile(source string) ([]byte, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "wire.go", source, 0)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, decl := range file.Decls {
		d, ok := decl.(*ast.GenDecl)
		if !ok {
			continue
		}
		for _, spec := range d.Specs {
			s, ok := spec.(*ast.TypeSpec)
			if !ok || s.Assign != 0 || s.TypeParams != nil {
				continue
			}
			fields, ok := s.Type.(*ast.StructType)
			if !ok {
				continue
			}
			secret, clash := false, ""
			for _, field := range fields.Fields.List {
				if field.Tag != nil {
					tag, err := strconv.Unquote(field.Tag.Value)
					secret = secret || (err == nil && reflect.StructTag(tag).Get(secretTag) == "secret")
				}
				for _, name := range field.Names {
					if name.Name == "String" || name.Name == "GoString" || name.Name == "LogValue" {
						clash = name.Name
					}
				}
			}
			if secret && clash != "" {
				return nil, fmt.Errorf("SDK structure %s has a secret member and a field named %s, so it cannot redact the secret when it is printed", s.Name.Name, clash)
			}
			if secret {
				names = append(names, s.Name.Name)
			}
		}
	}
	if len(names) == 0 {
		return nil, nil
	}
	var out bytes.Buffer
	out.WriteString("// Code generated by STEGO. DO NOT EDIT.\n\npackage wire\n\nimport (\n\t\"fmt\"\n\t\"log/slog\"\n\t\"reflect\"\n\t\"strings\"\n)\n\n")
	out.WriteString("// redacted is the text that a printed secret member shows.\nconst redacted = \"[redacted]\"\n\n")
	out.WriteString(`// printRedacted prints the struct v as %+v does, or as %#v does with the type name typ, with [redacted] in place of
// the value of each field tagged ` + secretTag + `:"secret" that holds one.
func printRedacted(v reflect.Value, typ string) string {
	t := v.Type()
	parts := make([]string, 0, v.NumField())
	for i := 0; i < v.NumField(); i++ {
		f := v.Field(i)
		value := ""
		switch {
		case t.Field(i).Tag.Get("` + secretTag + `") == "secret" && !f.IsZero():
			value = redacted
		case typ != "":
			value = fmt.Sprintf("%#v", f.Interface())
		default:
			value = fmt.Sprintf("%+v", f.Interface())
		}
		parts = append(parts, t.Field(i).Name+":"+value)
	}
	if typ != "" {
		return typ + "{" + strings.Join(parts, ", ") + "}"
	}
	return "{" + strings.Join(parts, " ") + "}"
}
`)
	for _, name := range names {
		fmt.Fprintf(&out, "\n// String gives %[1]s with each secret member redacted.\nfunc (x %[1]s) String() string { return printRedacted(reflect.ValueOf(x), \"\") }\n", name)
		fmt.Fprintf(&out, "\n// GoString gives %[1]s with each secret member redacted.\nfunc (x %[1]s) GoString() string { return printRedacted(reflect.ValueOf(x), \"wire.%[1]s\") }\n", name)
		fmt.Fprintf(&out, "\n// LogValue gives %[1]s to log/slog with each secret member redacted.\nfunc (x %[1]s) LogValue() slog.Value { return slog.StringValue(x.String()) }\n", name)
	}
	return format.Source(out.Bytes())
}

func publicAPI(source string, expected int, pkg, wireImport string, withFiles map[string]fileOperation) (string, error) {
	file, err := parser.ParseFile(token.NewFileSet(), "wire.go", source, 0)
	if err != nil {
		return "", err
	}
	var structureError error
	ast.Inspect(file, func(node ast.Node) bool {
		if fields, ok := node.(*ast.StructType); ok {
			names := map[string]bool{}
			for _, field := range fields.Fields.List {
				for _, name := range field.Names {
					if names[name.Name] {
						structureError = fmt.Errorf("duplicate SDK structure field %q", name.Name)
					}
					names[name.Name] = true
				}
			}
		}
		return true
	})
	if structureError != nil {
		return "", structureError
	}
	reserved := map[string]bool{"Client": true, "ClientOption": true, "ClientInterface": true, "ClientWithResponses": true, "ClientWithResponsesInterface": true, "HttpRequestDoer": true, "RequestEditorFn": true}
	own := map[string]bool{"Client": true, "Options": true, "NewClient": true, "IfMatch": true, "VersionChanged": true, "RevocationPending": true, "RevocationPendingCode": true, "ReferenceInUse": true, "ReferenceInUseCode": true, "RateLimited": true}
	if len(withFiles) > 0 {
		own["FileUpload"], own["CommandFile"], own["DownloadName"] = true, true, true
	}
	seen := map[string]bool{}
	imports := map[string]string{"context": "context", "errors": "errors", "wire": wireImport}
	backendImports := map[string]string{}
	for _, spec := range file.Imports {
		importPath, err := strconv.Unquote(spec.Path.Value)
		if err != nil {
			return "", err
		}
		name := path.Base(importPath)
		if spec.Name != nil {
			name = spec.Name.Name
		}
		backendImports[name] = importPath
	}
	var out bytes.Buffer
	writeType := func(node ast.Node) string {
		ast.Inspect(node, func(n ast.Node) bool {
			if sel, ok := n.(*ast.SelectorExpr); ok {
				if id, ok := sel.X.(*ast.Ident); ok {
					if p, ok := backendImports[id.Name]; ok {
						imports[id.Name] = p
					}
				}
			}
			return true
		})
		var b bytes.Buffer
		format.Node(&b, token.NewFileSet(), node)
		return b.String()
	}
	methods := 0
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					name := s.Name.Name
					if seen[name] {
						return "", fmt.Errorf("duplicate generated SDK identifier %q", name)
					}
					seen[name] = true
					if !ast.IsExported(name) || reserved[name] {
						continue
					}
					if own[name] {
						return "", fmt.Errorf("SDK schema conflicts with public identifier %q", name)
					}
					fmt.Fprintf(&out, "type %s = wire.%s\n", name, name)
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if seen[n.Name] {
							return "", fmt.Errorf("duplicate SDK identifier")
						}
						seen[n.Name] = true
						if d.Tok == token.CONST && ast.IsExported(n.Name) {
							if own[n.Name] {
								return "", fmt.Errorf("SDK constant conflicts with public identifier")
							}
							fmt.Fprintf(&out, "const %s = wire.%s\n", n.Name, n.Name)
						}
					}
				}
			}
		case *ast.FuncDecl:
			if d.Recv == nil {
				if seen[d.Name.Name] {
					return "", fmt.Errorf("duplicate SDK function identifier")
				}
				seen[d.Name.Name] = true
				continue
			}
			recv, ok := d.Recv.List[0].Type.(*ast.StarExpr)
			if !ok {
				continue
			}
			id, ok := recv.X.(*ast.Ident)
			if !ok || id.Name != "ClientWithResponses" {
				continue
			}
			operation := withFiles[operationKey(strings.TrimSuffix(strings.TrimSuffix(d.Name.Name, "WithResponse"), "WithBody"))]
			rawBody := false
			for _, field := range d.Type.Params.List {
				if sel, ok := field.Type.(*ast.SelectorExpr); ok {
					if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "io" && sel.Sel.Name == "Reader" {
						rawBody = true
					}
				}
			}
			if rawBody {
				if !strings.HasSuffix(d.Name.Name, "WithBodyWithResponse") {
					return "", fmt.Errorf("unsupported raw SDK method")
				}
				if operation.upload == nil {
					continue
				}
				// The last two parameters are the media type and the raw body, which the FileUpload holds.
				d.Type.Params.List = withoutRawBody(d.Type.Params.List)
			}
			if !strings.HasSuffix(d.Name.Name, "WithResponse") {
				return "", fmt.Errorf("unsupported generated SDK method")
			}
			var params, args []string
			for _, field := range d.Type.Params.List {
				if rest, ok := field.Type.(*ast.Ellipsis); ok {
					if ident, ok := rest.Elt.(*ast.Ident); !ok || ident.Name != "RequestEditorFn" {
						return "", fmt.Errorf("unsupported SDK variadic parameter")
					}
					continue
				}
				for range field.Names {
					name := fmt.Sprintf("arg%d", len(args))
					if len(args) == 0 {
						name = "ctx"
					}
					params = append(params, name+" "+writeType(field.Type))
					args = append(args, name)
				}
			}
			if len(args) == 0 || args[0] != "ctx" || len(d.Type.Results.List) != 2 {
				return "", fmt.Errorf("unexpected SDK method contract")
			}
			result := writeType(d.Type.Results.List[0].Type)
			methods++
			name, last := strings.TrimSuffix(d.Name.Name, "WithResponse"), len(args)-1
			given := func(args []string) string { return strings.Join(append([]string{""}, args[1:]...), ",") }
			switch {
			case operation.upload != nil && rawBody:
				imports["http"] = "net/http"
				out.WriteString(uploadMethod(strings.TrimSuffix(name, "WithBody"), strings.Join(params, ","), given(args), result, operation.upload))
				continue
			case operation.download != nil:
				imports["http"], imports["io"] = "net/http", "io"
				out.WriteString(downloadMethod(name, strings.Join(params, ","), given(args), result, operation.download))
				continue
			case operation.parts:
				imports["http"], imports["bytes"] = "net/http", "bytes"
				out.WriteString(partsMethod(name, strings.Join(params, ","), given(args[:last]), args[last], result))
				if operation.formOnly {
					continue
				}
			}
			fmt.Fprintf(&out, `func(c *Client)%s(%s)(%s,error){
 if err:=c.acquire(ctx);err!=nil{return nil,err};defer c.release()
 ctx,cancel:=context.WithTimeout(ctx,c.timeout);defer cancel()
 c.bind(&ctx)
 response,err:=c.wire.%s(%s)
 if ctx.Err()!=nil{return nil,ctx.Err()}
 if err!=nil{return nil,errors.New("SDK request failed")}
 return response,nil
 }
`, d.Name.Name, strings.Join(params, ","), result, d.Name.Name, strings.Join(args, ","))
		}
	}
	if methods == 0 || methods != expected {
		return "", fmt.Errorf("OpenAPI contract did not produce one typed SDK method per operation")
	}
	var header bytes.Buffer
	fmt.Fprintf(&header, "// Code generated by stego. DO NOT EDIT.\npackage %s\nimport(\n", pkg)
	names := make([]string, 0, len(imports))
	for name := range imports {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Fprintf(&header, "%s %q\n", name, imports[name])
	}
	header.WriteString(")\n")
	header.Write(out.Bytes())
	return header.String(), nil
}
