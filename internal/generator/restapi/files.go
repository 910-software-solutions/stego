package restapi

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/types"
)

// uploadMarker is the OpenAPI extension that marks an operation whose body is the bytes of a file. The emitted
// request validation does not read such a body: the upload route of the command runtime does (ST-SUP-RC20-OC63).
const uploadMarker = "x-stego-upload"

// uploadAddress is the end of the path of one upload that its client can continue, and uploadMethods are the methods
// there (ST-SUP-RC20-OC67).
const uploadAddress = "/uploads/{upload}"

var uploadMethods = []string{"HEAD", "PATCH", "DELETE"}

// resumes tells whether the uploads of a service can continue.
func resumes(collections []types.Collection, entities []types.Entity) bool {
	return uploads(collections, entities) && slices.ContainsFunc(entities, func(e types.Entity) bool {
		return slices.ContainsFunc(e.FileFields(), func(f types.Field) bool { return f.Outside })
	})
}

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
			return e.Name == c.Entity && servesFiles(c) && len(e.FileFields()) > 0
		})
	})
}

// fileHTTPRoutes gives the download and the upload route of each file field of the entity of the collection c, whose
// address is its path below the base path (ST-SUP-RC20-OC63, ST-SUP-RC20-OC64), for a field that keeps its versions the
// list of them and the download of one (ST-SUP-RC20-OC74), and with object storage those of one upload
// (ST-SUP-RC20-OC67). The pattern of a download takes HEAD too. Each name that a served version of the API shows for the
// field has the routes, with one handler for all of them (ST-SUP-RC20-OC73). A route that only earlier versions have
// stands at the base path of its last version.
func fileHTTPRoutes(ctx gen.Context, c types.Collection, e types.Entity, address string) []httpRoute {
	if !servesFiles(c) {
		return nil
	}
	var out []httpRoute
	for _, f := range e.FileFields() {
		handler := toPascalCase(f.Name)
		earliest := gen.EarliestVersion(ctx.BasePath, ctx.EarlierVersions)
		lasts := gen.MemberLastVersions(f, f.LastVersion, earliest, apiVersion(ctx.BasePath))
		for _, name := range apiNames(f, earliest) {
			last := types.EarlierLast(lasts[name], c.LastVersion)
			at := types.VersionBase(ctx.BasePath, last) + address + "/{id}/" + name
			out = append(out, httpRoute{"GET", at, "Download" + handler, last}, httpRoute{"PUT", at, "Upload" + handler, last})
			if f.KeepsVersions() {
				out = append(out, httpRoute{"GET", at + "/versions", "List" + handler + "Versions", last},
					httpRoute{"GET", at + "/versions/{version}", "Download" + handler + "Version", last})
			}
			if f.Outside {
				for _, method := range uploadMethods {
					out = append(out, httpRoute{method, at + uploadAddress, "Continue" + handler, last})
				}
			}
		}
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

// keepsVersions tells whether the collection has a file field with routes that keeps its versions.
func (c *runtimeCollection) keepsVersions() bool {
	return slices.ContainsFunc(c.files(), types.Field.KeepsVersions)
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
	if c.keepsVersions() {
		w.f("// %sVersionQuery is the query of a download of a version of a file of %s, and %sVersionsQuery the one of the list of its\n// versions (ST-SUP-RC20-OC74).\n", c.camel, c.decl.Name, c.camel)
		w.f("var (\n\t%sVersionQuery = mustQuery(query.NewQuery(\"download-version\", data.Entity%sView()%s))\n", c.camel, e.Name, w.ancestorViews(false))
		w.f("\t%sVersionsQuery = mustQuery(query.NewQuery(\"list-versions\", data.Entity%sView()%s))\n)\n\n", c.camel, e.Name, w.ancestorViews(false))
	}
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
	token := fmt.Sprintf("SELECT authz_token FROM public.%s WHERE tenant_id = $1 AND id = $2::uuid FOR NO KEY UPDATE", commandTableName(e.Name))
	w.f("\tRetryOnConflict: command.UploadReruns,\n")
	w.f("\tPermission: %q,\n\tResource: &command.Resource{Type: %q, Token: %q%s, %sValidID: command.ValidUUID},\n}))\n\n", e.Permissions[types.OpUpload], e.ResourceType, token, w.resourceMarks(), command.LiveSpec(w.ctx.Entities, e.Name, "tenant_id"))
}

// fileHandlerFields writes the members of the handler that hold its download and upload handlers.
func (w *runtimeHandlerWriter) fileHandlerFields() {
	for _, f := range w.c.files() {
		if f.Outside {
			w.f("\tdownload%[1]s, upload%[1]s, continue%[1]s http.Handler\n", toPascalCase(f.Name))
		} else {
			w.f("\tdownload%[1]s, upload%[1]s http.Handler\n", toPascalCase(f.Name))
		}
		if f.KeepsVersions() {
			w.f("\tdownload%[1]sVersion, list%[1]sVersions http.Handler\n", toPascalCase(f.Name))
		}
	}
}

// fileHandlers writes, in the constructor of the handler, the download and the upload handler of each file field. The
// runtime refuses a wrong part at the start of the service.
func (w *runtimeHandlerWriter) fileHandlers() {
	c, e := w.c, w.c.entity
	for _, f := range c.files() {
		name := toPascalCase(f.Name)
		// A field that keeps its versions has one declaration for its three reads, which differ in their query.
		spec, end := "command.Must(query.ServeDownload(rt.Queries, ", "))"
		if f.KeepsVersions() {
			spec, end = "", ""
			w.f("\tread%s := ", name)
		} else {
			w.f("\th.download%s = %s", name, spec)
		}
		w.f("query.DownloadSpec[data.%sView]{\n", e.Name)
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
		if f.Outside {
			w.f("\t\tRanges: true,\n")
		}
		if f.KeepsVersions() {
			w.f("\t\tOf: files.Owner{EntityID: %q, FieldID: %q},\n", e.Name, f.Name)
		}
		w.f("\t}%s\n", end)
		if f.KeepsVersions() {
			w.f("\th.download%[1]s = command.Must(query.ServeDownload(rt.Queries, read%[1]s))\n", name)
			w.f("\tread%[1]s.Query, read%[1]s.Number = %[2]sVersionQuery, func(r *http.Request) string { return r.PathValue(\"version\") }\n", name, c.camel)
			w.f("\th.download%[1]sVersion = command.Must(query.ServeDownload(rt.Queries, read%[1]s))\n", name)
			kind := ""
			if w.envelope {
				kind = versionList
			}
			w.f("\tread%[1]s.Query = %[2]sVersionsQuery\n\th.list%[1]sVersions = command.Must(query.ServeVersions(rt.Queries, read%[1]s, %[3]q))\n", name, c.camel, kind)
		}
		start, end := "h.upload"+name+" = command.Must(command.ServeUpload", "}))"
		if f.Outside {
			start, end = "h.upload"+name+", h.continue"+name+" = mustUpload(command.ServeResumableUpload", "}, uploadID))"
		}
		w.f("\t%s(rt.Commands, command.UploadSpec[data.%s]{\n", start, e.Name)
		w.f("\t\tCommand: %sUploadCommand,\n\t\tEntity: data.%sEntity,\n\t\tField: %q,\n\t\tSubjectType: subjectType,\n\t\tID: rowID,\n", c.camel, e.Name, f.Name)
		if gen.RenamedInAPI(f, w.version()) {
			w.f("\t\tNames: %#v,\n", apiNames(f, w.version()))
		}
		if w.checksPath() {
			w.f("\t\tCheck: %sUploadPath,\n", c.camel)
		}
		w.f("\t%s\n", end)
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
		if f.KeepsVersions() {
			w.f("// List%sVersions lists the versions of the file %s of one row of %s, and Download%sVersion gives one of them\n// (ST-SUP-RC20-OC74).\n", name, f.Name, c.decl.Name, name)
			w.f("func (h *%sHandler) List%sVersions(w http.ResponseWriter, r *http.Request) { h.list%sVersions.ServeHTTP(w, r) }\n\n", c.pascal, name, name)
			w.f("func (h *%sHandler) Download%sVersion(w http.ResponseWriter, r *http.Request) { h.download%sVersion.ServeHTTP(w, r) }\n\n", c.pascal, name, name)
		}
		if f.Outside {
			w.f("// Continue%s tells how much of an upload of the file %s is stored, takes the bytes after it, or ends it (ST-SUP-RC20-OC67).\n", name, f.Name)
			w.f("func (h *%sHandler) Continue%s(w http.ResponseWriter, r *http.Request) { h.continue%s.ServeHTTP(w, r) }\n\n", c.pascal, name, name)
		}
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

// versionList is the kind of a page of the versions of a file.
const versionList = "FileVersionList"

// resumeHelper gives the ID of an upload that its client continues, and the two handlers of its field.
const resumeHelper = `
// uploadID gives the ID of the upload that the path names.
func uploadID(r *http.Request) string { return canonicalID(r.PathValue("upload")) }

// mustUpload gives the handlers of a file field, and stops the start of the service for a wrong part.
func mustUpload(put, address http.Handler, err error) (http.Handler, http.Handler) {
	return command.Must(put, err), address
}
`

// fileSchema is the schema of a file member: what a read gives of the file of a row.
func fileSchema(f types.Field) openAPISchema {
	schema := fileMember(f)
	if f.KeepsVersions() {
		schema.Description = "The file of the row, the last one of its versions. An upload, a command or a worker gives the row the next version, and each version before it stays readable by its number; they go with the row."
		schema.Properties["version"] = openAPISchema{Type: "integer", Format: "int32", Description: "The number of the version, from 1; absent when the row has none"}
	}
	return schema
}

// fileMember is the schema of one file of the field f, with no word of its versions.
func fileMember(f types.Field) openAPISchema {
	s := openAPISchema{Type: "object", ReadOnly: true, Required: []string{"state"},
		Description: "The file of the row. An upload or a command sets it, and a download gives its bytes; a file goes with its row.",
		Properties: map[string]openAPISchema{
			"state": {Type: "string", Enum: []string{"empty", "checking", "ready", "refused"},
				Description: "empty: the row has no file. ready: a download gives it. checking: it is checked before anyone reads it. refused: the check refused it, and no one reads it."},
			"bytes":      {Type: "integer", Format: "int64", Description: "The size of the file; absent when the row has none"},
			"media_type": {Type: "string", Description: "The media type of the file, which its first bytes fit; absent when the row has none"},
			"sha256":     {Type: "string", Description: "The SHA-256 of the bytes, in hexadecimal; absent when the row has none"},
		}}
	if f.Scan != nil {
		// Each answer holds the mark, so that an application cannot miss it (ST-SUP-RP31-LC06).
		s.Required = append(s.Required, "scan")
		s.Properties["scan"] = openAPISchema{Type: "string", Enum: []string{"none", "passed", "too_large"},
			Description: "passed: the scanner checked the whole file and found nothing. too_large: the file is a video that is larger than the scanner takes, so nobody checked it; tell the reader. none: no scanner answered for it: the row has no file, the file waits or was refused, or it is from before the field had a scan."}
	}
	return s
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

// filePaths gives the operations of the file field f in the collection c by their path below the one of the row, for each
// name that the version of the API shows for the field. Those of an old name are deprecated (ST-SUP-RC20-OC73).
func filePaths(c types.Collection, e types.Entity, f types.Field, parents []openAPIParam, version int, envelope bool) map[string]map[string]openAPIOperation {
	out := map[string]map[string]openAPIOperation{}
	for _, member := range gen.APIMembers(f, version) {
		// The operations have the name of the path, and all of them reach the one field.
		named := f
		named.Name = member.Name
		at, paths := "/"+member.Name, map[string]map[string]openAPIOperation{}
		paths[at] = fileOperations(c, e, named, parents)
		if f.KeepsVersions() {
			for rest, op := range versionOperations(c, e, named, paths[at], parents, envelope) {
				paths[at+rest] = map[string]openAPIOperation{"get": op}
			}
		}
		if f.Outside {
			paths[at+uploadAddress] = resumeOperations(c, e, named, parents)
		}
		for path, operations := range paths {
			for method, op := range operations {
				if member.Old {
					// A client that is made now has the operations of the present name alone.
					op.Deprecated, op.OldNameOf = true, f.WrittenName()
				}
				operations[method] = op
			}
			out[path] = operations
		}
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
	taken := "a type of the list of the field"
	if f.MediaTypes.Any() {
		taken = "any type; the service stores the type that the first bytes show, else application/octet-stream"
	}
	file := jsonContent(fileSchema(f))
	operations := map[string]openAPIOperation{
		"get": revocationHeaders("get", openAPIOperation{
			Summary:     "Download the " + f.Name + " of one " + e.WrittenName() + " via " + c.Name,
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
			Summary:     "Upload the " + f.Name + " of one " + e.WrittenName() + " via " + c.Name,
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
				"415": {Description: "Unsupported media type: the field takes " + taken + ", and the first bytes of the file must fit the type that the request states"},
				"503": {Description: "Service unavailable. With the problem code file.busy: too many files are on their way now; try again after Retry-After"},
			},
		}),
	}
	if f.KeepsVersions() {
		put := operations["put"]
		put.Parameters = append(put.Parameters, openAPIParam{Name: "If-Match", In: "header", Schema: openAPISchema{Type: "string"},
			Description: "The ETag of the version that the upload replaces, as the upload or a download of it gave it: the SHA-256 of its bytes in double quotes. Required when the row has a file with other bytes"})
		put.Responses["200"] = openAPIResponse{Description: "The last version has the same bytes already; nothing changed", Headers: etag, Content: file}
		put.Responses["201"] = openAPIResponse{Description: "The file is the last version now", Headers: etag, Content: file}
		delete(put.Responses, "409")
		put.Responses["412"] = openAPIResponse{Description: "Precondition failed. With the problem code file.version_changed: the last version is not the one that If-Match names; read the row again"}
		put.Responses["428"] = openAPIResponse{Description: "Precondition required. With the problem code file.version_required: the row has a file with other bytes, and the request names no version in If-Match"}
		operations["put"] = put
	}
	if f.Outside {
		get, put := operations["get"], operations["put"]
		get.Parameters = append(get.Parameters,
			openAPIParam{Name: "Range", In: "header", Schema: openAPISchema{Type: "string"}, Description: "One range of bytes, such as bytes=0-1023: the answer is 206 with these bytes. More than one range, or another unit, answers the whole file"},
			openAPIParam{Name: "If-Range", In: "header", Schema: openAPISchema{Type: "string"}, Description: "The ETag of the part that the client has: a file with other bytes answers 200 with the whole file"})
		get.Responses["206"] = openAPIResponse{Description: "The bytes of the range", Content: fileContent(f), Headers: map[string]openAPIHeader{"ETag": etag["ETag"],
			"Content-Range": {Description: "The first and the last byte of the answer, and the size of the file", Schema: openAPISchema{Type: "string"}}}}
		get.Responses["410"] = openAPIResponse{Description: "Gone. With the problem code file.gone: the bytes of the file are lost"}
		get.Responses["416"] = openAPIResponse{Description: "Range not satisfiable. With the problem code file.range: the file ends before the range begins"}
		get.Responses["503"] = openAPIResponse{Description: "Service unavailable; try again after Retry-After. With the problem code file.busy: too many files are on their way now; with file.unavailable: the object storage does not answer"}
		put.Parameters = append(put.Parameters,
			openAPIParam{Name: "Upload-Complete", In: "header", Schema: openAPISchema{Type: "string", Enum: []string{"?0", "?1"}},
				Description: "?0 begins an upload that the client can continue at the address of the answer (draft-ietf-httpbis-resumable-upload-16); ?1, or no header, sends the whole file in this request"},
			openAPIParam{Name: "Upload-Length", In: "header", Schema: openAPISchema{Type: "integer", Format: "int64"}, Description: "The size of the whole file; required with Upload-Complete: ?0"})
		created := put.Responses["201"]
		created.Description += ". With Upload-Complete: ?0 in the request and in the answer: the upload began, and the client continues it at Location"
		headers := map[string]openAPIHeader{"Location": {Description: "The address of the upload, relative to the one of the request; only for an upload that began", Schema: openAPISchema{Type: "string"}}}
		for name, header := range created.Headers {
			headers[name] = header
		}
		for name, header := range uploadHeaders("Upload-Complete", "Upload-Offset", "Upload-Limit") {
			headers[name] = header
		}
		created.Headers = headers
		put.Responses["201"] = created
		bad := put.Responses["400"]
		bad.Description += "; with file.upload: the headers do not say what an upload in parts needs"
		put.Responses["400"] = bad
		put.Responses["503"] = openAPIResponse{Description: "Service unavailable; try again after Retry-After. With the problem code file.busy: too many files are on their way now; with file.waiting: too many files wait for the object storage" + unavailable(f)}
		if f.LargeVideo() {
			large := put.Responses["413"]
			large.Description += fmt.Sprintf("; with file.not_scannable: the file has more than %d bytes, the most that the scanner checks, and is not of the type %s. A video of such a type may be larger, and has the mark too_large, because nobody scanned it", int64(types.ScanFileBytes), strings.Join(f.LargeTypes(), " or "))
			put.Responses["413"] = large
		}
		operations["get"], operations["put"] = get, put
	}
	return operations
}

// versionOperations gives the operations below the path of the file field f that keeps its versions, by the rest of their
// path: the list of the versions and the download of one (ST-SUP-RC20-OC74). file are the operations of the field.
func versionOperations(c types.Collection, e types.Entity, f types.Field, file map[string]openAPIOperation, parents []openAPIParam, envelope bool) map[string]openAPIOperation {
	pascal := collectionToPascalCase(c.Name) + toPascalCase(f.Name)
	id := append(append([]openAPIParam{}, parents...), openAPIParam{Name: "id", In: "path", Required: true, Schema: openAPISchema{Type: "string"}})
	one := file["get"]
	one.Summary = "Download one version of the " + f.Name + " of one " + e.WrittenName() + " via " + c.Name
	one.OperationID = "download" + pascal + "Version"
	one.Parameters = append(append([]openAPIParam{}, id...), openAPIParam{Name: "version", In: "path", Required: true, Schema: openAPISchema{Type: "integer", Format: "int32"}, Description: "The number of the version"})
	one.Parameters = append(one.Parameters, file["get"].Parameters[len(id):]...)
	one.Responses = maps.Clone(one.Responses)
	one.Responses["404"] = openAPIResponse{Description: "Not found: the row is not there, the caller may not read it, or it has no such version to read"}
	item := fileMember(f)
	item.ReadOnly = false
	item.Description = "One version of the file, which never changes"
	item.Properties["version"] = openAPISchema{Type: "integer", Format: "int32", Description: "The number of the version, from 1"}
	item.Properties["created_time"] = openAPISchema{Type: "string", Format: "date-time", Description: "The time at which the version came"}
	item.Required = append(item.Required, "created_time", "version")
	page := openAPISchema{Type: "array", Items: &item}
	if envelope {
		page = openAPISchema{Type: "object", Properties: map[string]openAPISchema{"kind": {Type: "string"}, "size": {Type: "integer"}, "items": {Type: "array", Items: &item},
			"next": {Type: "string", Description: "The cursor of the next page; absent at the end"}}}
	}
	list := revocationHeaders("get", openAPIOperation{
		Summary:     "List the versions of the " + f.Name + " of one " + e.WrittenName() + " via " + c.Name,
		OperationID: "list" + pascal + "Versions",
		Tags:        []string{c.Name},
		Parameters: append(append([]openAPIParam{}, id...),
			openAPIParam{Name: "pageSize", In: "query", Schema: openAPISchema{Type: "integer"}, Description: "The most versions of the page: 100 when absent, and at most 1000"},
			openAPIParam{Name: "cursor", In: "query", Schema: openAPISchema{Type: "string"}, Description: "The number of the version that the page comes after, such as the next of the page before"}),
		Responses: map[string]openAPIResponse{
			"200": {Description: "The versions, the last one first, with no byte of them", Content: jsonContent(page)},
			"404": {Description: "Not found: the row is not there, or the caller may not read it"},
		},
	})
	return map[string]openAPIOperation{"/versions": list, "/versions/{version}": one}
}

// unavailable is the rest of the description of a 503 for a field whose largest files go straight to object storage
// (ST-SUP-RP31-LC07).
func unavailable(f types.Field) string {
	if f.FileBytes() <= types.LargeFileBytes {
		return ""
	}
	return "; with file.unavailable: the object storage does not take the file now, and an upload in parts goes on later from the bytes that are stored"
}

// uploadHeaders gives the named response headers of an upload that its client can continue.
func uploadHeaders(names ...string) map[string]openAPIHeader {
	text := openAPISchema{Type: "string"}
	all := map[string]openAPIHeader{
		"Upload-Complete": {Description: "?1 when the service has the whole file, else ?0", Schema: openAPISchema{Type: "string", Enum: []string{"?0", "?1"}}},
		"Upload-Offset":   {Description: "How many bytes of the file are stored: the next request begins there", Schema: openAPISchema{Type: "integer", Format: "int64"}},
		"Upload-Length":   {Description: "The size of the whole file", Schema: openAPISchema{Type: "integer", Format: "int64"}},
		"Upload-Limit":    {Description: "max-size, the most bytes of the file, and max-age, the seconds that the upload waits for its next bytes", Schema: text},
	}
	out := map[string]openAPIHeader{}
	for _, name := range names {
		out[name] = all[name]
	}
	return out
}

// partialUpload is the media type of the bytes that continue an upload.
const partialUpload = "application/partial-upload"

// resumeOperations gives the operations at the address of one upload of the file field f that its client can continue
// (ST-SUP-RC20-OC67).
func resumeOperations(c types.Collection, e types.Entity, f types.Field, parents []openAPIParam) map[string]openAPIOperation {
	pascal := collectionToPascalCase(c.Name) + toPascalCase(f.Name)
	params := func() []openAPIParam {
		path := func(name string) openAPIParam {
			return openAPIParam{Name: name, In: "path", Required: true, Schema: openAPISchema{Type: "string"}}
		}
		return append(append([]openAPIParam{}, parents...), path("id"), path("upload"))
	}
	none := openAPIResponse{Description: "Not found: the row or the upload is not there, or the caller may not upload the file of the row. An upload with no new bytes for 24 hours is gone"}
	whole := map[string]openAPIHeader{"ETag": {Description: "The SHA-256 of the bytes, in hexadecimal and double quotes", Schema: openAPISchema{Type: "string"}}}
	for name, header := range uploadHeaders("Upload-Complete") {
		whole[name] = header
	}
	about := " an upload of the " + f.Name + " of one " + e.WrittenName() + " via " + c.Name
	operations := map[string]openAPIOperation{
		"head": revocationHeaders("head", openAPIOperation{
			Summary:     "Read how much is stored of" + about,
			OperationID: "check" + pascal + "Upload",
			Tags:        []string{c.Name},
			Parameters:  params(),
			Responses: map[string]openAPIResponse{
				"204": {Description: "The upload is there", Headers: uploadHeaders("Upload-Complete", "Upload-Offset", "Upload-Length", "Upload-Limit")},
				"404": none,
			},
		}),
		"patch": revocationHeaders("patch", openAPIOperation{
			Summary:     "Continue" + about,
			OperationID: "continue" + pascal + "Upload",
			Tags:        []string{c.Name},
			Upload:      true,
			Parameters: append(params(),
				openAPIParam{Name: "Upload-Offset", In: "header", Required: true, Schema: openAPISchema{Type: "integer", Format: "int64"}, Description: "How many bytes of the file come before those of this request: the Upload-Offset of the last answer"},
				openAPIParam{Name: "Upload-Complete", In: "header", Required: true, Schema: openAPISchema{Type: "string", Enum: []string{"?0", "?1"}}, Description: "?1 when this request brings the last byte"},
				openAPIParam{Name: "Repr-Digest", In: "header", Schema: openAPISchema{Type: "string"}, Description: "sha-256=:<base64>:, the hash of the whole file (RFC 9530), in the request that ends the upload: a file with another hash answers 400"}),
			RequestBody: &openAPIRequestBody{Required: true, Content: map[string]openAPIMediaType{partialUpload: {Schema: binary(f.FileBytes())}}},
			Responses: map[string]openAPIResponse{
				"200": {Description: "The row has this file already, with the same bytes; nothing changed", Headers: whole, Content: jsonContent(fileSchema(f))},
				"201": {Description: "The upload is complete, and the row has the file now", Headers: whole, Content: jsonContent(fileSchema(f))},
				"204": {Description: "The bytes are stored, and the upload goes on", Headers: uploadHeaders("Upload-Complete", "Upload-Offset")},
				"400": {Description: "Bad request. With the problem code file.incomplete: the request ended before the last byte that it states, and what came is stored; with file.upload: the headers are not right, or the bytes do not fit the size of the file, which ends the upload; with file.digest: the bytes do not have the hash of Repr-Digest, which ends the upload"},
				"404": none,
				"409": {Description: "Conflict. With the problem code file.offset: the bytes do not begin where the stored ones end, which Upload-Offset tells; with file.exists: the row has another file already", Headers: uploadHeaders("Upload-Offset")},
				"411": {Description: "Length required: the request states no Content-Length"},
				"415": {Description: "Unsupported media type: the request is not " + partialUpload + ", or the first bytes of the file do not fit its type, which ends the upload"},
				"503": {Description: "Service unavailable. With the problem code file.busy: too many files are on their way now; try again after Retry-After" + unavailable(f)},
			},
		}),
		"delete": revocationHeaders("delete", openAPIOperation{
			Summary:     "End" + about + ", with the bytes that are stored",
			OperationID: "cancel" + pascal + "Upload",
			Tags:        []string{c.Name},
			Parameters:  params(),
			Responses: map[string]openAPIResponse{
				"204": {Description: "The upload is gone"},
				"404": none,
				"409": {Description: "Conflict. With the problem code file.exists: the upload is complete, and the row has the file"},
			},
		}),
	}
	if f.KeepsVersions() {
		patch := operations["patch"].Responses
		patch["200"] = openAPIResponse{Description: "The last version has the same bytes already; nothing changed", Headers: whole, Content: jsonContent(fileSchema(f))}
		patch["201"] = openAPIResponse{Description: "The upload is complete, and the file is the last version now", Headers: whole, Content: jsonContent(fileSchema(f))}
		patch["409"] = openAPIResponse{Description: "Conflict. With the problem code file.offset: the bytes do not begin where the stored ones end, which Upload-Offset tells", Headers: uploadHeaders("Upload-Offset")}
		patch["412"] = openAPIResponse{Description: "Precondition failed. With the problem code file.version_changed: another version came after the upload began, which ends the upload; read the row again"}
	}
	return operations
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
