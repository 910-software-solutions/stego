package restapi

// The address of a collection and the kind of its rows come from the name of the entity. While an entity has an old
// name in the API, the collection is served at its old address too, and answers there with the old kind and with links
// to that address (ST-SUP-RC20-OC77). The service has one route for each operation: apinames.Door passes a request to
// an old address on to the present one, before the check of the token.

import (
	"bytes"
	"fmt"
	"go/format"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/openapicontract"
	"github.com/910-software-solutions/stego/internal/types"
)

// collectionAddress is one address of a collection: its path below the base path, and the kind of its rows there.
type collectionAddress struct{ path, kind string }

// maxOldAddresses bounds the addresses of one collection: each entity of its path has several names, and an earlier
// release can have served each combination.
const maxOldAddresses = 32

// collectionAddresses gives the addresses of a collection in a major version of the API, the present one first. An
// address that does not hold the name of the entity, such as one of a path_prefix, is one address for all its names: it
// keeps the oldest kind, because the clients of that address know only this one.
func collectionAddresses(c types.Collection, collections map[string]types.Collection, entities map[string]types.Entity, version int) ([]collectionAddress, error) {
	levels := []string{c.Entity}
	for _, level := range types.ParentChain(c, collections) {
		levels = append(levels, level.Entity)
	}
	combinations := []map[string]string{{}}
	for _, entity := range levels {
		var next []map[string]string
		for _, member := range gen.EntityMembers(entities[entity], version) {
			for _, names := range combinations {
				with := maps.Clone(names)
				with[entity] = member.Name
				next = append(next, with)
			}
		}
		if combinations = next; len(combinations) > maxOldAddresses {
			return nil, fmt.Errorf("collection %s: the old names of the entities of its path give more than %d addresses; move the base path to the next major version", c.Name, maxOldAddresses)
		}
	}
	var out []collectionAddress
	for _, names := range combinations {
		at := maps.Clone(collections)
		for entity, name := range names {
			if held, ok := at[entity]; ok {
				held.EntityLabel = name
				at[entity] = held
			}
		}
		one := c
		one.EntityLabel = names[c.Entity]
		p, err := collectionBasePath(one, at)
		if err != nil {
			return nil, err
		}
		if i := slices.IndexFunc(out, func(a collectionAddress) bool { return a.path == p }); i >= 0 {
			out[i].kind = names[c.Entity]
			continue
		}
		out = append(out, collectionAddress{path: p, kind: names[c.Entity]})
	}
	return out, nil
}

// validateOldAddresses refuses an old address that another collection has, now or before.
func validateOldAddresses(ctx gen.Context, collections map[string]types.Collection, entities map[string]types.Entity) error {
	form := func(p string) string {
		segments := strings.Split(strings.ToLower(p), "/")
		for i, segment := range segments {
			if strings.HasPrefix(segment, "{") {
				segments[i] = "{}"
			}
		}
		return strings.Join(segments, "/")
	}
	owner := map[string]string{}
	for _, c := range ctx.Collections {
		addresses, err := collectionAddresses(c, collections, entities, apiVersion(ctx.BasePath))
		if err != nil {
			return err
		}
		for _, address := range addresses {
			key := form(address.path)
			if other, taken := owner[key]; taken && other != c.Name {
				return fmt.Errorf("collections %q and %q would both have the address %s, which an old name of an entity still serves; give one of them another path_prefix, or serve the old name only up to the last major version", other, c.Name, ctx.BasePath+address.path)
			}
			owner[key] = c.Name
		}
	}
	return nil
}

// oldRoutes gives the door of the service: a route for each operation at each old address.
func oldRoutes(ctx gen.Context, collections map[string]types.Collection, entities map[string]types.Entity) ([]string, error) {
	var lines []string
	for _, c := range ctx.Collections {
		addresses, err := collectionAddresses(c, collections, entities, apiVersion(ctx.BasePath))
		if err != nil {
			return nil, err
		}
		for _, old := range addresses[1:] {
			add := func(from, to httpRoute) {
				lines = append(lines, fmt.Sprintf("{Old: %q, New: %q, Address: %q}", from.pattern(), to.path, ctx.BasePath+old.path))
			}
			for _, op := range c.Operations {
				from, err := collectionHTTPRoutes(op, ctx.BasePath+old.path)
				if err != nil {
					return nil, err
				}
				to, err := collectionHTTPRoutes(op, ctx.BasePath+addresses[0].path)
				if err != nil {
					return nil, err
				}
				for i := range from {
					add(from[i], to[i])
				}
			}
			to := fileHTTPRoutes(c, entities[c.Entity], ctx.BasePath+addresses[0].path, apiVersion(ctx.BasePath))
			for i, from := range fileHTTPRoutes(c, entities[c.Entity], ctx.BasePath+old.path, apiVersion(ctx.BasePath)) {
				add(from, to[i])
			}
		}
	}
	return lines, nil
}

// generateDoor writes old_addresses.go, the middleware that serves the old addresses, or nothing when there is none.
func generateDoor(ctx gen.Context, collections map[string]types.Collection, entities map[string]types.Entity) (*gen.File, error) {
	routes, err := oldRoutes(ctx, collections, entities)
	if err != nil || len(routes) == 0 {
		return nil, err
	}
	operations, err := routeOperations(ctx)
	if err != nil {
		return nil, err
	}
	// Every other route of the service: one that is more exact than an old address keeps its requests.
	var other []string
	for p, methods := range operations {
		for method := range methods {
			other = append(other, fmt.Sprintf("%q", strings.ToUpper(method)+" "+p))
		}
	}
	present, err := new(Generator).HTTPRoutes(ctx)
	if err != nil {
		return nil, err
	}
	for _, route := range present {
		other = append(other, fmt.Sprintf("%q", route.Pattern))
	}
	slices.Sort(other)
	var b bytes.Buffer
	fmt.Fprintf(&b, "package %s\n\nimport (\n\t\"net/http\"\n\n\t\"github.com/910-software-solutions/stego/registry/runtime/apinames\"\n)\n\n", path.Base(ctx.OutputNamespace))
	b.WriteString("// NewOldAddresses serves the collections at the addresses of the old names of their entities too, until the next major\n// version of the API (ST-SUP-RC20-OC77).\nfunc NewOldAddresses() func(http.Handler) http.Handler {\n\treturn apinames.Door([]apinames.Route{\n")
	for _, route := range routes {
		fmt.Fprintf(&b, "\t\t%s,\n", route)
	}
	b.WriteString("\t}, []string{\n")
	for _, pattern := range slices.Compact(other) {
		fmt.Fprintf(&b, "\t\t%s,\n", pattern)
	}
	b.WriteString("\t})\n}\n")
	content, err := format.Source(b.Bytes())
	if err != nil {
		return nil, err
	}
	return &gen.File{Path: path.Join(ctx.OutputNamespace, "old_addresses.go"), Content: content}, nil
}

// addressed tells whether the kind and the links of an answer depend on the address of the request.
func (w *runtimeHandlerWriter) addressed() bool { return len(w.c.addresses) > 1 }

// addressHelpers writes the kind and the link of a row at the address that the client used.
func (w *runtimeHandlerWriter) addressHelpers() {
	if !w.addressed() || !w.envelope {
		return
	}
	c := w.c
	w.f("// %sKind gives the kind of a row of %s at the address of the request (ST-SUP-RC20-OC77).\nfunc %sKind(r *http.Request) string {\n\tswitch apinames.Address(r.Context()) {\n", c.camel, c.decl.Name, c.camel)
	for _, old := range c.addresses[1:] {
		if old.kind != c.addresses[0].kind {
			w.f("\tcase %q:\n\t\treturn %q\n", w.ctx.BasePath+old.path, old.kind)
		}
	}
	w.f("\t}\n\treturn %q\n}\n\n", c.addresses[0].kind)
	chain := ""
	if len(c.chain) > 1 {
		chain = fmt.Sprintf(", chain [%d]string", len(c.chain))
	}
	w.f("// %sHref gives the link of a row at the address of the request.\nfunc %sHref(r *http.Request, v %s%s) string {\n\tswitch apinames.Address(r.Context()) {\n", c.camel, c.camel, c.entity.Name, chain)
	for _, old := range c.addresses[1:] {
		w.f("\tcase %q:\n\t\treturn %s\n", w.ctx.BasePath+old.path, c.hrefAt(w.ctx.BasePath+old.path, "v"))
	}
	w.f("\t}\n\treturn %s\n}\n\n", c.hrefExpr("v"))
}

// kindExpr is the expression of the kind of a row in an answer.
func (w *runtimeHandlerWriter) kindExpr() string {
	if w.addressed() {
		return w.c.camel + "Kind(r)"
	}
	return fmt.Sprintf("%q", w.c.addresses[0].kind)
}

// listKind is the expression of the kind of a page of rows.
func (w *runtimeHandlerWriter) listKind() string {
	if w.addressed() {
		return w.kindExpr() + `+"List"`
	}
	return fmt.Sprintf("%q", w.c.addresses[0].kind+"List")
}

// kinds are the names of the entity that a request may give as its kind, the present one first.
func (w *runtimeHandlerWriter) kinds() []string {
	var out []string
	for _, member := range gen.EntityMembers(w.c.entity, w.version()) {
		out = append(out, member.Name)
	}
	return out
}

// checkKind writes the refusal of a member kind that is no name of the entity.
func (w *runtimeHandlerWriter) checkKind(zero string) {
	var differs []string
	for _, kind := range w.kinds() {
		differs = append(differs, fmt.Sprintf("kind != %q", kind))
	}
	condition := strings.Join(differs, " && ")
	if len(differs) > 1 {
		condition = "(" + condition + ")"
	}
	w.f("\tif kindRaw, ok := rawMap[\"kind\"]; ok {\n\t\tvar kind string\n\t\tif err := json.Unmarshal(kindRaw, &kind); err != nil || %s {\n\t\t\treturn %s{}, &invalidRequest{problem: BadRequest(\"kind must be %s\")}\n\t\t}\n\t}\n", condition, zero, w.kinds()[0])
}

// entityLabel gives the present name of an entity, by its ID.
func (w *runtimeHandlerWriter) entityLabel(id string) string {
	for _, e := range w.ctx.Entities {
		if e.Name == id {
			return e.WrittenName()
		}
	}
	return id
}

// requestPath is the expression of the path that the client sent, which the fingerprint of an idempotency key covers:
// a client sends a request again to the address that it knows, also after a release with a new address.
func (w *runtimeHandlerWriter) requestPath() string {
	if w.addressed() {
		return "apinames.Path(r)"
	}
	return "r.URL.Path"
}

// addOldAddresses writes the operations of a collection at its old addresses into the document, each deprecated and
// with the old kind in its schemas. The oldest address keeps the operation IDs, from which a client names its methods,
// and each later one has IDs with its own address. A client of STEGO leaves the old addresses out and has the first IDs
// (openapicontract.WithoutOldAddresses). below are the operations of the paths below a row, such as of its files and its
// activity, by the end of the path.
func addOldAddresses(spec *openAPISpec, base string, addresses []collectionAddress, collection, item map[string]openAPIOperation, beside, below map[string]map[string]openAPIOperation, entity, patch, treeItem string) {
	schemas := []string{entity, entity + "CreateRequest", entity + "UpdateRequest", patch}
	if len(addresses) == 1 {
		return
	}
	named := func(id string, i int) string {
		if i == len(addresses)-1 {
			return id
		}
		words := strings.FieldsFunc(addresses[i].path, func(r rune) bool { return r == '/' })
		words = slices.DeleteFunc(words, func(word string) bool { return strings.HasPrefix(word, "{") })
		return id + openapicontract.AtAddress + collectionToPascalCase(strings.Join(words, "-"))
	}
	for i, old := range addresses[1:] {
		refs := map[string]string{}
		if old.kind != addresses[0].kind {
			for _, name := range schemas {
				schema, ok := spec.Components.Schemas[name]
				if !ok {
					continue
				}
				// The schemas of the entity have the names that they had, which the CLI reads the kind of an apply
				// document from.
				schemaName := name + "Of" + old.kind
				if rest, own := strings.CutPrefix(name, entity); own && name != patch {
					schemaName = old.kind + rest
				}
				refs["#/components/schemas/"+name] = "#/components/schemas/" + schemaName
				schema.OldAddress = true
				schema.Properties = maps.Clone(schema.Properties)
				if kind, held := schema.Properties["kind"]; held && len(kind.Enum) > 0 {
					kind.Enum = []string{old.kind}
					schema.Properties["kind"] = kind
				}
				spec.Components.Schemas[schemaName] = schema
			}
			// The item of a tree refers to the row, so it has a schema for the old kind too.
			if schema, ok := spec.Components.Schemas[treeItem]; ok {
				name := treeItem + "Of" + old.kind
				schema = schemaAt(schema, refs)
				schema.OldAddress = true
				spec.Components.Schemas[name] = schema
				refs["#/components/schemas/"+treeItem] = "#/components/schemas/" + name
			}
		}
		at := func(operations map[string]openAPIOperation) map[string]openAPIOperation {
			out := map[string]openAPIOperation{}
			for method, op := range operations {
				op.OperationID = named(op.OperationID, i+1)
				op.Deprecated, op.OldAddress = true, true
				op.Description = joinDescription(op.Description, "An old address of "+base+addresses[0].path+", which serves the same rows. Use that address.")
				if op.RequestBody != nil {
					body := *op.RequestBody
					body.Content = contentAt(body.Content, refs)
					op.RequestBody = &body
				}
				op.Responses = maps.Clone(op.Responses)
				for code, response := range op.Responses {
					response.Content = contentAt(response.Content, refs)
					op.Responses[code] = response
				}
				out[method] = op
			}
			return out
		}
		if len(collection) > 0 {
			spec.Paths[base+old.path] = openAPIPathItem{Operations: at(collection)}
		}
		if len(item) > 0 {
			spec.Paths[base+old.path+"/{id}"] = openAPIPathItem{Operations: at(item)}
		}
		for end, operations := range below {
			spec.Paths[base+old.path+"/{id}"+end] = openAPIPathItem{Operations: at(operations)}
		}
		for end, operations := range beside {
			spec.Paths[base+old.path+end] = openAPIPathItem{Operations: at(operations)}
		}
	}
	for _, operations := range append(slices.AppendSeq(slices.Collect(maps.Values(below)), maps.Values(beside)), collection, item) {
		for method, op := range operations {
			op.OperationID = named(op.OperationID, 0)
			operations[method] = op
		}
	}
}

func contentAt(content map[string]openAPIMediaType, refs map[string]string) map[string]openAPIMediaType {
	out := maps.Clone(content)
	for name, media := range out {
		media.Schema = schemaAt(media.Schema, refs)
		out[name] = media
	}
	return out
}

func schemaAt(schema openAPISchema, refs map[string]string) openAPISchema {
	if ref, ok := refs[schema.Ref]; ok {
		schema.Ref = ref
	}
	schema.AllOf = slices.Clone(schema.AllOf)
	for i := range schema.AllOf {
		schema.AllOf[i] = schemaAt(schema.AllOf[i], refs)
	}
	schema.Properties = maps.Clone(schema.Properties)
	for name, property := range schema.Properties {
		schema.Properties[name] = schemaAt(property, refs)
	}
	if schema.Items != nil {
		items := schemaAt(*schema.Items, refs)
		schema.Items = &items
	}
	return schema
}

// presentKind is the kind of the rows of a collection at its present address.
func presentKind(c types.Collection, collections map[string]types.Collection, entities map[string]types.Entity, basePath string) string {
	addresses, err := collectionAddresses(c, collections, entities, apiVersion(basePath))
	if err != nil {
		return entities[c.Entity].WrittenName()
	}
	return addresses[0].kind
}

// oldKinds gives the names of each served entity that has more than one.
func oldKinds(ctx gen.Context) [][]string {
	var out [][]string
	for _, e := range ctx.Entities {
		var names []string
		for _, member := range gen.EntityMembers(e, apiVersion(ctx.BasePath)) {
			names = append(names, member.Name)
		}
		if len(names) > 1 && slices.ContainsFunc(ctx.Collections, func(c types.Collection) bool { return c.Entity == e.Name }) {
			out = append(out, names)
		}
	}
	return out
}

// takeOldKinds makes the document of the request check fit apinames.Door, which passes each request on to the present
// address: it holds no old address, and a body may give each name of the entity as its kind.
func takeOldKinds(paths, schemas map[string]any, kinds [][]string) {
	for p, value := range paths {
		item, _ := value.(map[string]any)
		for _, operation := range item {
			if operation, ok := operation.(map[string]any); ok && operation["x-stego-old-address"] == true {
				delete(paths, p)
				break
			}
		}
	}
	for _, value := range schemas {
		schema, _ := value.(map[string]any)
		properties, _ := schema["properties"].(map[string]any)
		kind, _ := properties["kind"].(map[string]any)
		held, _ := kind["enum"].([]any)
		if len(held) != 1 {
			continue
		}
		for _, names := range kinds {
			if name, _ := held[0].(string); slices.Contains(names, name) {
				all := make([]any, len(names))
				for i := range names {
					all[i] = names[i]
				}
				kind["enum"] = all
			}
		}
	}
}

// instanceAsSent makes errors.go name the path that the client sent as the instance of a problem, and not the present
// address that apinames.Door gave the request.
func instanceAsSent(source []byte) []byte {
	source = bytes.Replace(source, []byte("svcErr.Instance = r.URL.Path"), []byte("svcErr.Instance = apinames.Path(r)"), 1)
	return bytes.Replace(source, []byte("\n)\n"), []byte("\n\n\t\"github.com/910-software-solutions/stego/registry/runtime/apinames\"\n)\n"), 1)
}
