package restapi

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/types"
)

// uploadMarker is the OpenAPI extension that marks an operation whose body is the bytes of a file. The emitted
// request validation does not read such a body: the upload route of the command runtime does (ST-SUP-RC20-OC63).
const uploadMarker = "x-stego-upload"

// fileValues gives the entities with each file field as a value (types.Entity.WithFileValues).
func fileValues(entities []types.Entity) []types.Entity {
	if !types.HasFiles(entities) {
		return entities
	}
	out := make([]types.Entity, len(entities))
	for i, e := range entities {
		out[i] = e.WithFileValues()
	}
	return out
}

// servesFiles tells whether the collection has the upload and the download route of each file field of its entity: one
// that serves read has them (ST-DECL-INV116).
func servesFiles(c types.Collection) bool { return slices.Contains(c.Operations, types.OpRead) }

// uploads tells whether a collection has an upload route.
func uploads(collections []types.Collection, entities []types.Entity) bool {
	return slices.ContainsFunc(collections, func(c types.Collection) bool {
		return slices.ContainsFunc(entities, func(e types.Entity) bool {
			return e.Name == c.Entity && len(fileHTTPRoutes(c, e, "")) > 0
		})
	})
}

// fileHTTPRoutes gives the download and the upload route of each file field of the entity of the collection c, whose
// path is base (ST-SUP-RC20-OC63, ST-SUP-RC20-OC64). The pattern of a download takes HEAD too.
func fileHTTPRoutes(c types.Collection, e types.Entity, base string) []httpRoute {
	if !servesFiles(c) {
		return nil
	}
	var out []httpRoute
	for _, f := range e.FileFields() {
		out = append(out, httpRoute{"GET", base + "/{id}/" + f.Name, "Download" + toPascalCase(f.Name)},
			httpRoute{"PUT", base + "/{id}/" + f.Name, "Upload" + toPascalCase(f.Name)})
	}
	return out
}

// files gives the file fields of the collection that have routes.
func (c *runtimeCollection) files() []types.Field {
	if !servesFiles(c.decl) {
		return nil
	}
	return c.entity.FileFields()
}

// fileDeclarations writes the query of the downloads and the command of the uploads of the collection. The download is
// decided on the read permission of the entity, and the upload on its permission upload, each on the row at the floor.
func (w *runtimeHandlerWriter) fileDeclarations() {
	c, e := w.c, w.c.entity
	if len(c.files()) == 0 {
		return
	}
	w.f("// %sDownloadQuery is the query of a download of a file of %s (ST-SUP-RC20-OC64).\n", c.camel, c.decl.Name)
	w.f("var %sDownloadQuery = mustQuery(query.NewQuery(\"download\", data.Entity%sView()%s))\n\n", c.camel, e.Name, w.ancestorViews(false))
	writes := []string{"data." + e.Name + "Entity"}
	for _, level := range c.chain {
		if name := "data." + level.linkType + "Entity"; !slices.Contains(writes, name) {
			writes = append(writes, name)
		}
	}
	names := make([]string, len(writes))
	for i, name := range writes {
		names[i] = strings.TrimSuffix(strings.TrimPrefix(name, "data."), "Entity")
	}
	w.f("// %sUploadCommand is the generated command of an upload of a file of %s (ST-SUP-RC20-OC63).\n", c.camel, c.decl.Name)
	w.f("var %sUploadCommand = mustCommand(command.NewCommand(command.CommandSpec[struct{}]{\n\tName: \"upload\",\n\tWrites: []command.Declared{%s},\n\tProbe: noProbe,\n", c.camel, strings.Join(writes, ", "))
	w.f("%s", command.ChangeEventsSpec(w.ctx, names))
	if command.ReadsPII(w.ctx.Entities, names) {
		w.f("\tAnswerHolds: %s,\n", writes[0])
	}
	token := fmt.Sprintf("SELECT authz_token FROM public.%s WHERE tenant_id = $1 AND id = $2::uuid FOR SHARE", commandTableName(e.Name))
	w.f("\tRetryOnConflict: command.UploadReruns,\n")
	w.f("\tPermission: %q,\n\tResource: &command.Resource{Type: %q, Token: %q, ValidID: command.ValidUUID},\n}))\n\n", e.Permissions[types.OpUpload], e.ResourceType, token)
}

// fileHandlerFields writes the members of the handler that hold its download and upload handlers.
func (w *runtimeHandlerWriter) fileHandlerFields() {
	for _, f := range w.c.files() {
		w.f("\tdownload%[1]s, upload%[1]s http.Handler\n", toPascalCase(f.Name))
	}
}

// fileHandlers writes, in the constructor of the handler, the download and the upload handler of each file field. The
// runtime refuses a wrong part at the start of the service.
func (w *runtimeHandlerWriter) fileHandlers() {
	c, e := w.c, w.c.entity
	for _, f := range c.files() {
		name := toPascalCase(f.Name)
		w.f("\th.download%s = command.Must(query.ServeDownload(rt.Queries, query.DownloadSpec[data.%sView]{\n", name, e.Name)
		w.f("\t\tQuery: %sDownloadQuery,\n\t\tEntity: data.Entity%sView(),\n\t\tFile: func(v data.%sView) files.File { return v.%s },\n", c.camel, e.Name, e.Name, name)
		if f.NameFrom != "" {
			w.f("\t\tName: func(v data.%sView) string { return %s },\n", e.Name, w.viewText(f.NameFrom))
		}
		w.f("\t\tPersonal: %t,\n\t\tProbes: rt.Probes,\n\t\tSubjectType: subjectType,\n", e.PersonalFile(f))
		if f.Preview() {
			w.f("\t\tPreview: true,\n")
		} else if w.viewed() {
			w.f("\t\tViewed: true,\n")
		}
		w.f("\t\tID: rowID,\n")
		if w.checksPath() {
			w.f("\t\tCheck: %sDownloadPath,\n", c.camel)
		}
		w.f("\t}))\n")
		w.f("\th.upload%s = command.Must(command.ServeUpload(rt.Commands, command.UploadSpec[data.%s]{\n", name, e.Name)
		w.f("\t\tCommand: %sUploadCommand,\n\t\tEntity: data.%sEntity,\n\t\tField: %q,\n\t\tSubjectType: subjectType,\n\t\tID: rowID,\n", c.camel, e.Name, f.Name)
		if w.checksPath() {
			w.f("\t\tCheck: %sUploadPath,\n", c.camel)
		}
		w.f("\t}))\n")
	}
}

// viewText gives the expression of the text of the string field name of the view v, the empty text for a NULL.
func (w *runtimeHandlerWriter) viewText(name string) string {
	for _, f := range w.c.entity.Fields {
		if f.Name == name && f.Optional {
			return "textOf(v." + toPascalCase(name) + ")"
		}
	}
	return "v." + toPascalCase(name)
}

// checksPath tells whether a row of the entity can be of another collection than the one of the path.
func (w *runtimeHandlerWriter) checksPath() bool { return w.c.scope != "" || len(w.c.implicit) > 0 }

// fileMethods writes the methods that the routes of the files call, and the checks that the row is of the parent, the
// ancestors and the collection that the path names, as a read and an update check them (ST-SUP-RC20-OC24).
func (w *runtimeHandlerWriter) fileMethods() {
	c, e := w.c, w.c.entity
	if len(c.files()) == 0 {
		return
	}
	for _, f := range c.files() {
		name := toPascalCase(f.Name)
		w.f("// Download%s gives the file %s of one row of %s (ST-SUP-RC20-OC64).\n", name, f.Name, c.decl.Name)
		w.f("func (h *%sHandler) Download%s(w http.ResponseWriter, r *http.Request) { h.download%s.ServeHTTP(w, r) }\n\n", c.pascal, name, name)
		w.f("// Upload%s takes the file %s of one row of %s (ST-SUP-RC20-OC63).\n", name, f.Name, c.decl.Name)
		w.f("func (h *%sHandler) Upload%s(w http.ResponseWriter, r *http.Request) { h.upload%s.ServeHTTP(w, r) }\n\n", c.pascal, name, name)
	}
	if !w.checksPath() {
		return
	}
	for _, inQuery := range []bool{true, false} {
		value, handle, notFound := "stored data."+e.Name, "ch *command.Handle[struct{}]", "command.ErrNotFound"
		name, checks := c.camel+"UploadPath", []string{}
		if inQuery {
			value, handle, notFound, name = "view data."+e.Name+"View", "qh *query.Handle[struct{}]", "query.ErrNotFound", c.camel+"DownloadPath"
		}
		row := strings.Fields(value)[0]
		w.f("// %s checks that the row, which is decided, is one of the collection of the path, and then its ancestors\n// (ST-SUP-RC20-OC23, ST-SUP-RC20-OC24).\n", name)
		w.f("func %s(ctx context.Context, r *http.Request, %s, %s) error {\n", name, handle, value)
		if c.scope != "" {
			w.f("\tscope := canonicalID(r.PathValue(%q))\n", c.scope)
			w.f("\tchain := [%d]string{scope", len(c.chain))
			for _, level := range c.chain[1:] {
				w.f(", canonicalID(r.PathValue(%q))", level.param)
			}
			w.f("}\n\tfor _, id := range chain {\n\t\tif !command.ValidUUID(id) {\n\t\t\treturn %s\n\t\t}\n\t}\n", notFound)
			checks = append(checks, fmt.Sprintf("%s.%s != scope", row, toPascalCase(c.scope)))
		}
		for _, kv := range c.implicit {
			if inQuery {
				checks = append(checks, w.viewDiffers(kv[0], kv[1]))
			} else {
				checks = append(checks, fmt.Sprintf("%s != %q", w.storedValue(kv[0]), kv[1]))
			}
		}
		w.f("\tif %s {\n\t\treturn %s\n\t}\n", strings.Join(checks, " || "), notFound)
		if len(c.chain) > 0 {
			w.f("\t_, err := func() (struct{}, error) {\n")
			w.ancestorLinks(inQuery, "struct{}{}", 0)
			w.f("\t\treturn struct{}{}, nil\n\t}()\n\treturn err\n}\n\n")
		} else {
			w.f("\treturn nil\n}\n\n")
		}
	}
}

// fileHelper reads the ID of the row of a file route, and the name of a file from an optional field.
const fileHelper = `
// rowID gives the ID of the row that the path of a file route names.
func rowID(r *http.Request) string { return canonicalID(r.PathValue("id")) }

// textOf gives the text of an optional field of a view, and the empty text for none.
func textOf(v *string) string {
	if v == nil {
		return ""
	}
	return *v
}
`

// fileSchema is the schema of a file member: what a read gives of the file of a row.
func fileSchema() openAPISchema {
	return openAPISchema{Type: "object", ReadOnly: true, Required: []string{"state"},
		Description: "The file of the row. An upload or a command sets it, and a download gives its bytes; a file goes with its row.",
		Properties: map[string]openAPISchema{
			"state": {Type: "string", Enum: []string{"empty", "checking", "ready", "refused"},
				Description: "empty: the row has no file. ready: a download gives it. checking: it is checked before anyone reads it. refused: the check refused it, and no one reads it."},
			"bytes":      {Type: "integer", Format: "int64", Description: "The size of the file; absent when the row has none"},
			"media_type": {Type: "string", Description: "The media type of the file, which its first bytes fit; absent when the row has none"},
			"sha256":     {Type: "string", Description: "The SHA-256 of the bytes, in hexadecimal; absent when the row has none"},
		}}
}

// binary is the body of a file of at most most bytes, which maxLength states for a generated client.
func binary(most int64) openAPISchema {
	n := int(most)
	return openAPISchema{Type: "string", Format: "binary", MaxLength: &n}
}

// fileContent gives the body of the file field f for each media type that it takes.
func fileContent(f types.Field) map[string]openAPIMediaType {
	out := map[string]openAPIMediaType{}
	binary := binary(f.FileBytes())
	if f.MediaTypes.Any() {
		out["*/*"] = openAPIMediaType{Schema: binary}
		return out
	}
	for _, name := range f.MediaTypes {
		out[name] = openAPIMediaType{Schema: binary}
	}
	return out
}

// fileOperations gives the download and the upload operation of the file field f in the collection c.
func fileOperations(c types.Collection, e types.Entity, f types.Field, parents []openAPIParam) map[string]openAPIOperation {
	pascal := collectionToPascalCase(c.Name) + toPascalCase(f.Name)
	params := func() []openAPIParam {
		return append(append([]openAPIParam{}, parents...), openAPIParam{Name: "id", In: "path", Required: true, Schema: openAPISchema{Type: "string"}})
	}
	etag := map[string]openAPIHeader{"ETag": {Description: "The SHA-256 of the bytes, in hexadecimal and double quotes", Schema: openAPISchema{Type: "string"}}}
	types := "a type of the list of the field"
	if f.MediaTypes.Any() {
		types = "any type; the service stores the type that the first bytes show, else application/octet-stream"
	}
	file := jsonContent(fileSchema())
	return map[string]openAPIOperation{
		"get": revocationHeaders("get", openAPIOperation{
			Summary:     "Download the " + f.Name + " of one " + e.Name + " via " + c.Name,
			OperationID: "download" + pascal,
			Tags:        []string{c.Name},
			Parameters: append(params(), openAPIParam{Name: "If-None-Match", In: "header", Schema: openAPISchema{Type: "string"},
				Description: "The ETag of a copy that the client has: a file with the same bytes answers 304"}),
			Responses: map[string]openAPIResponse{
				"200": {Description: "The bytes of the file, always as an attachment", Headers: etag, Content: fileContent(f)},
				"304": {Description: "The file is the one that the client has"},
				"404": {Description: "Not found: the row is not there, the caller may not read it, or it has no file to read"},
				"503": {Description: "Service unavailable. With the problem code file.busy: too many files are on their way now; try again after Retry-After"},
			},
		}),
		"put": revocationHeaders("put", openAPIOperation{
			Summary:     "Upload the " + f.Name + " of one " + e.Name + " via " + c.Name,
			OperationID: "upload" + pascal,
			Tags:        []string{c.Name},
			Upload:      true,
			Parameters: append(params(), openAPIParam{Name: "Repr-Digest", In: "header", Schema: openAPISchema{Type: "string"},
				Description: "sha-256=:<base64>:, the hash of the bytes (RFC 9530): a file with another hash answers 400"}),
			RequestBody: &openAPIRequestBody{Required: true, Content: fileContent(f)},
			Responses: map[string]openAPIResponse{
				"200": {Description: "The row has this file already, with the same bytes; nothing changed", Headers: etag, Content: file},
				"201": {Description: "The row has the file now", Headers: etag, Content: file},
				"400": {Description: "Bad request. With the problem code file.incomplete: the request ended before the last byte, or states a part or a coding of the file; with file.digest: the bytes do not have the hash of Repr-Digest"},
				"404": {Description: "Not found: the row is not there, or the caller may not upload its file"},
				"409": {Description: "Conflict. With the problem code file.exists: the row has another file already, and a file is written once"},
				"411": {Description: "Length required: the request states no Content-Length"},
				"413": {Description: fmt.Sprintf("Content too large. With the problem code file.too_large: the file has more than %d bytes; with file.space: the files of the tenant have no space for it", f.FileBytes())},
				"415": {Description: "Unsupported media type: the field takes " + types + ", and the first bytes of the file must fit the type that the request states"},
				"503": {Description: "Service unavailable. With the problem code file.busy: too many files are on their way now; try again after Retry-After"},
			},
		}),
	}
}

// commandBody gives the request body of the command c with the JSON schema body: a command that takes files takes only
// multipart/form-data, the JSON in the part request and each file in the part that the JSON names (ST-SUP-RC20-OC66).
func commandBody(c types.Command, body openAPISchema) *openAPIRequestBody {
	content := jsonContent(body)
	if c.Files != nil {
		file := binary(1 << 20)
		content = map[string]openAPIMediaType{"multipart/form-data": {Schema: openAPISchema{Type: "object", Required: []string{"request"},
			Description: fmt.Sprintf("The part request, first, holds the JSON of the request. Each file follows in one part, whose name is the text of the member %s that names it. At most %d files, and %d bytes of them together.",
				strings.Join(c.Files.Members, " or "), c.Files.Count(), c.Files.Bytes()),
			Properties:           map[string]openAPISchema{"request": body},
			AdditionalProperties: &file}}}
	}
	return &openAPIRequestBody{Required: true, Content: content}
}

// commandFileResponses adds the refusals of the files of a request to the responses of a command that takes files.
func commandFileResponses(c types.Command, responses map[string]openAPIResponse) {
	if c.Files == nil {
		return
	}
	bad := responses["400"]
	bad.Description += "; problem code file.parts: a file that the request names is not there, a part that it does not name is, or it names one file two times"
	responses["400"] = bad
	responses["411"] = openAPIResponse{Description: "Length required: a request with files states no Content-Length"}
	responses["413"] = openAPIResponse{Description: "Content too large: the files, one of them or the space of the tenant"}
	responses["415"] = openAPIResponse{Description: "Unsupported media type: the request is no multipart/form-data, a file is not of a type that its field takes, or its first bytes do not fit it"}
	responses["503"] = openAPIResponse{Description: "Service unavailable. With the problem code file.busy: too many files are on their way now; try again after Retry-After"}
}
