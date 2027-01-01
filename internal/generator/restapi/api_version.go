package restapi

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"go/format"
	"maps"
	"path"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// apiVersionImport is the import of the runtime library that knows the version of a request (ST-SUP-RP34).
const apiVersionImport = `"github.com/910-software-solutions/stego/registry/runtime/apiversion"`

// requestPath is the expression of the path as the client sent it. The door of a service with an earlier version
// changes the path of the request.
func requestPath(versioned bool) string {
	if versioned {
		return "apiversion.Path(r)"
	}
	return "r.URL.Path"
}

// earlierValidation is the name of the document of the request check of an earlier version.
func earlierValidation(version int) string { return fmt.Sprintf("validation.v%d.json", version) }

// discoveryMetadata gives the JSON of the service metadata: the name, the base path and the collections with no scope.
func discoveryMetadata(serviceName, basePath string, collections []types.Collection, collectionMap map[string]types.Collection) ([]byte, error) {
	// Identify top-level (unscoped) collections for the metadata endpoint.
	type collectionEntry struct {
		Name string
		Href string
	}
	var topLevelCollections []collectionEntry
	for _, eb := range collections {
		if len(eb.Scope) > 0 {
			continue // scoped collections are not listed at top level
		}
		collPath, err := collectionBasePath(eb, collectionMap)
		if err != nil {
			return nil, fmt.Errorf("resolving path for collection %s: %w", eb.Name, err)
		}
		href := basePath + collPath
		topLevelCollections = append(topLevelCollections, collectionEntry{
			Name: cmp.Or(eb.EntityLabel, eb.Entity),
			Href: href,
		})
	}

	type metadataCollection struct {
		Kind string `json:"kind"`
		Href string `json:"href"`
	}
	type metadataResponse struct {
		Kind        string               `json:"kind"`
		ID          string               `json:"id"`
		Href        string               `json:"href"`
		Collections []metadataCollection `json:"collections"`
	}
	meta := metadataResponse{
		Kind:        "API",
		ID:          serviceName,
		Href:        basePath,
		Collections: make([]metadataCollection, 0),
	}
	if meta.Href == "" {
		meta.Href = "/"
	}
	for _, tc := range topLevelCollections {
		meta.Collections = append(meta.Collections, metadataCollection{
			Kind: tc.Name + "List",
			Href: tc.Href,
		})
	}
	metaBytes, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshaling metadata: %w", err)
	}
	return metaBytes, nil
}

// generateEarlierDiscovery gives the handlers of the discovery endpoints of the earlier versions: the document and the
// metadata of each one.
func generateEarlierDiscovery(ctx gen.Context, versions []int) (gen.File, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "package %s\n\nimport (\n\t_ \"embed\"\n\t\"net/http\"\n)\n", path.Base(ctx.OutputNamespace))
	for _, version := range versions {
		view := gen.APIView(ctx, version)
		_, collections := collectionEntities(view)
		metadata, err := discoveryMetadata(ctx.ServiceName, view.BasePath, view.Collections, collections)
		if err != nil {
			return gen.File{}, err
		}
		fmt.Fprintf(&buf, "\n//go:embed %s\nvar discoveryOpenAPISpecV%d []byte\n\n", gen.EarlierDocument(version), version)
		fmt.Fprintf(&buf, "// ServeOpenAPIV%[1]d serves the OpenAPI document of version %[1]d of the API.\nfunc (h *DiscoveryHandler) ServeOpenAPIV%[1]d(w http.ResponseWriter, r *http.Request) {\n", version)
		fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"application/json\")\n\tw.Write(discoveryOpenAPISpecV%d)\n}\n\n", version)
		fmt.Fprintf(&buf, "// ServeMetadataV%[1]d serves the metadata of version %[1]d of the API.\nfunc (h *DiscoveryHandler) ServeMetadataV%[1]d(w http.ResponseWriter, r *http.Request) {\n", version)
		fmt.Fprintf(&buf, "\tw.Header().Set(\"Content-Type\", \"application/json\")\n\tw.Write([]byte(`%s`))\n}\n", metadata)
	}
	content, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, err
	}
	return gen.File{Path: path.Join(ctx.OutputNamespace, "discovery_versions.go"), Content: content}, nil
}

// writeEarlierValidation writes the documents of the request check of the earlier versions, and the middleware that
// checks each request against the document of the version of its path.
func writeEarlierValidation(buf *bytes.Buffer, versions []int) {
	for _, version := range versions {
		fmt.Fprintf(buf, "//go:embed %s\nvar openAPISpecV%d []byte\n\n", earlierValidation(version), version)
	}
	buf.WriteString("// NewValidationMiddleware validates each request body against the document of the API version that the path of the\n")
	buf.WriteString("// request names.\nfunc NewValidationMiddleware() func(http.Handler) http.Handler {\n\tcurrent := validationMiddleware(openAPISpec)\n")
	buf.WriteString("\tearlier := map[int]func(http.Handler) http.Handler{")
	for i, version := range versions {
		if i > 0 {
			buf.WriteString(", ")
		}
		fmt.Fprintf(buf, "%[1]d: validationMiddleware(openAPISpecV%[1]d)", version)
	}
	buf.WriteString("}\n\treturn func(next http.Handler) http.Handler {\n\t\thandler, handlers := current(next), map[int]http.Handler{}\n")
	buf.WriteString("\t\tfor version, middleware := range earlier {\n\t\t\thandlers[version] = middleware(next)\n\t\t}\n")
	buf.WriteString("\t\treturn http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {\n\t\t\tif of, ok := handlers[apiversion.Of(r.Context())]; ok {\n")
	buf.WriteString("\t\t\t\tof.ServeHTTP(w, r)\n\t\t\t\treturn\n\t\t\t}\n\t\t\thandler.ServeHTTP(w, r)\n\t\t})\n\t}\n}\n\n")
}

// versioned tells whether the service serves an earlier version of the API.
func (w *runtimeHandlerWriter) versioned() bool { return len(w.ctx.EarlierVersions) > 0 }

// hiddenNames sets the last version of each API name that the current version does not show: hidden for the fields of the
// entity, and hiddenPatch for those that a patch takes.
func (w *runtimeHandlerWriter) hiddenNames() {
	w.hidden, w.hiddenPatch = map[string]int{}, map[string]int{}
	if !w.versioned() {
		return
	}
	current, _ := gen.MajorVersion(w.ctx.BasePath)
	for _, f := range w.c.entity.Fields {
		maps.Copy(w.hidden, gen.MemberLastVersions(f, f.LastVersion, w.version(), current))
	}
	if w.c.ops[types.OpPatch] {
		for _, f := range w.c.patchFields() {
			maps.Copy(w.hiddenPatch, gen.MemberLastVersions(f, w.c.decl.PatchLastVersion(f), w.version(), current))
		}
	}
}

// lastVersions writes the last version of each name of a field, and of each patchable field, that the current version
// does not have (ST-DECL-INV129).
func (w *runtimeHandlerWriter) lastVersions() {
	c := w.c
	write := func(name, text string, last map[string]int) {
		if len(last) == 0 {
			return
		}
		w.f("// %s%s %s\nvar %s%s = map[string]int{", c.camel, name, text, c.camel, name)
		for _, member := range slices.Sorted(maps.Keys(last)) {
			w.f("%q: %d, ", member, last[member])
		}
		w.f("}\n\n")
	}
	write("LastVersions", "gives the last version of the API that shows each field of "+c.entity.Name+" which the current one does not show.", w.hidden)
	write("PatchLastVersions", "gives the last version of the API whose patch takes each field that the current one does not take.", w.hiddenPatch)
}

// refuseHidden writes the refusal of each member of the body that the version of the request does not have.
func (w *runtimeHandlerWriter) refuseHidden(op types.Operation) {
	last, name, message := w.hidden, "LastVersions", "the member is not a field of "+w.c.entity.Name
	if op == types.OpPatch {
		last, name, message = w.hiddenPatch, "PatchLastVersions", "the member is not a patchable field of "+w.c.decl.Name
	}
	if len(last) == 0 {
		return
	}
	w.f("\tif member := hiddenMember(r.Context(), %s, %s%s); member != \"\" {\n", w.sentBody(), w.c.camel, name)
	w.f("\t\thandleError(w, r, Validation([]ValidationError{{Field: member, Message: %q}}))\n\t\treturn\n\t}\n", message)
}

// shown gives the expression of the fields of the map fields that the version of the request has.
func (w *runtimeHandlerWriter) shown(fields string) string {
	if len(w.hidden) == 0 {
		return fields
	}
	return fmt.Sprintf("shownFields(r.Context(), %s, %sLastVersions)", fields, w.c.camel)
}

// hiddenUpdate writes, in the fill of an update, that a request of a version that does not show a field keeps its
// stored value: a client that cannot see a value does not clear it. The audit row has the value before and after. A
// field that no collection write changes and one that the server sets have their stored value already, and so has a
// secret (kept).
func (w *runtimeHandlerWriter) hiddenUpdate() {
	for _, f := range w.c.entity.HiddenFields() {
		if keptField(f) || isServerManaged(f) || f.Secret() {
			continue
		}
		name := toPascalCase(f.Name)
		w.f("\t\tif !apiversion.Shows(ctx, %d) {\n\t\t\t%s.%s = stored.%s\n\t\t}\n", f.LastVersion, w.c.lower, name, name)
	}
}

// hrefExpr gives the expression of the href of the API value v, in the version of the request.
func (w *runtimeHandlerWriter) hrefExpr(v string) string {
	return w.inVersion(w.c.hrefExpr(v))
}

// inVersion gives the expression of a link of the service with the base path of the version of the request.
func (w *runtimeHandlerWriter) inVersion(expression string) string {
	if !w.versioned() {
		return expression
	}
	return "apiBase(r.Context()) + \"" + strings.TrimPrefix(expression, "\""+w.ctx.BasePath)
}

// versionHelpers gives the file of the helpers that the handlers of a service with an earlier version share.
func versionHelpers(ctx gen.Context) (gen.File, error) {
	var buf bytes.Buffer
	fmt.Fprintf(&buf, "package %s\n\nimport (\n\t\"context\"\n\t\"encoding/json\"\n\t\"strings\"\n\n\t%s\n)\n\n", path.Base(ctx.OutputNamespace), apiVersionImport)
	buf.WriteString("// apiBase gives the base path of the API version of the request, for the links of an answer.\nfunc apiBase(ctx context.Context) string {\n\tswitch apiversion.Of(ctx) {\n")
	for _, version := range ctx.EarlierVersionNumbers() {
		fmt.Fprintf(&buf, "\tcase %d:\n\t\treturn %q\n", version, types.VersionBase(ctx.BasePath, version))
	}
	fmt.Fprintf(&buf, "\t}\n\treturn %q\n}\n", ctx.BasePath)
	buf.WriteString(`
// hideFields gives the presented value without the fields that the API version of the request does not show. last
// gives the last version of each field that a later version does not show.
func hideFields(ctx context.Context, value any, last map[string]int) any {
	members, ok := value.(map[string]any)
	if !ok {
		data, _ := json.Marshal(value)
		var raw map[string]json.RawMessage
		_ = json.Unmarshal(data, &raw)
		members = make(map[string]any, len(raw))
		for name, member := range raw {
			members[name] = member
		}
	}
	for name, version := range last {
		if !apiversion.Shows(ctx, version) {
			delete(members, name)
		}
	}
	return members
}

// shownFields gives the entries of fields that the API version of the request has.
func shownFields[V any](ctx context.Context, fields map[string]V, last map[string]int) map[string]V {
	shown := make(map[string]V, len(fields))
	for name, value := range fields {
		// The size of a file is name.bytes, which a version has when it has the file.
		member, _, _ := strings.Cut(name, ".")
		if version, old := last[member]; !old || apiversion.Shows(ctx, version) {
			shown[name] = value
		}
	}
	return shown
}

// hiddenMember gives the first member in byte order of a JSON object that the API version of the request does not
// have, or "" when there is none. The decode of the body refuses a body that is no object, and each member in another
// letter case.
func hiddenMember(ctx context.Context, body []byte, last map[string]int) string {
	var members map[string]json.RawMessage
	if json.Unmarshal(body, &members) != nil {
		return ""
	}
	found := ""
	for name, version := range last {
		if _, given := members[name]; given && !apiversion.Shows(ctx, version) && (found == "" || name < found) {
			found = name
		}
	}
	return found
}
`)
	content, err := format.Source(buf.Bytes())
	if err != nil {
		return gen.File{}, err
	}
	return gen.File{Path: path.Join(ctx.OutputNamespace, "versions.go"), Content: content}, nil
}
