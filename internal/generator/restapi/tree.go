package restapi

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The requests of a tree (ST-SUP-RC20-OC68, ST-SUP-RC20-OC69): children lists one level, path the rows above a row, size
// counts the rows below it, and shared lists the rows that others gave to the caller. A collection has each one only
// when it declares the operation, and a service with no tree gets none of this file.

// treeTimes are the members of an item of children and of shared for the times of the row, which their order and their
// field selection may name.
var treeTimes = []string{"created_time", "updated_time"}

// treeConflictPlace is the line of runtimeHelpers after which a service with a tree answers the refusals of a tree, and
// treeConflictAnswer that answer.
const treeConflictPlace = "\tcase http.StatusConflict:\n"

const treeConflictAnswer = `		if detail, ok := treeConflicts[o.Code]; ok {
			problem := Conflict(detail)
			problem.Code = o.Code
			handleError(w, r, problem)
			return
		}
`

// treeHelpers are the parts of runtime.go of a service with a tree.
const treeHelpers = `
// treeConflicts are the details of the 409 answers that a tree gives, by their code (ST-SUP-RC20-OC69).
var treeConflicts = map[string]string{
	command.ErrorCodeTreeCircle:   "the row would be below itself; move it to a place outside the rows below it",
	command.ErrorCodeTreeDepth:    "a row would be deeper than the tree may be; move it to a higher level",
	command.ErrorCodeTreeNotEmpty: "the row has rows below it; delete or move them first",
}

// treeItem gives an item of a page of a tree (ST-SUP-RC20-OC68): the members of the presented value v that the
// selection names, or all of them, the times of the row, the decisions can and the count of its children, which is nil
// when the service does not count them.
func treeItem(v any, selected map[string]bool, created, updated time.Time, can map[string]bool, children *query.Count) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var row map[string]json.RawMessage
	if err := json.Unmarshal(raw, &row); err != nil {
		return nil, err
	}
	item := make(map[string]any, len(row)+4)
	for name, value := range row {
		if selected == nil || selected[name] || name == "kind" || name == "href" {
			item[name] = value
		}
	}
	for name, at := range map[string]time.Time{"created_time": created, "updated_time": updated} {
		if selected == nil || selected[name] {
			item[name] = at.UTC()
		}
	}
	if len(can) > 0 {
		item["can"] = can
	}
	if children != nil {
		item["children"] = treeCount(*children)
	}
	return item, nil
}

// treeCount gives the answer form of a count: the number, whether there are more, and the number for each value of the
// field that the tree counts by.
func treeCount(c query.Count) map[string]any {
	count := map[string]any{"count": c.Rows, "more": c.More}
	if c.By != nil {
		count["by"] = c.By
	}
	if c.Bytes != nil {
		count["bytes"] = *c.Bytes
	}
	return count
}

// treePage is one page of the items of a tree, with the cursor of the next one when more is true.
type treePage struct {
	items []any
	next  query.Cursor
	more  bool
}

// answerTree answers an error of a request of a tree as answerRead does, a request that the query runtime refuses with
// 400, and a list of shared rows of a caller who holds more of them than the list reads with 422 and the code
// tree.too_many_shared.
func answerTree(w http.ResponseWriter, r *http.Request, kind, id string, err error) {
	switch {
	case isBadCursor(err):
		handleError(w, r, BadRequest("the cursor is not valid"))
	case errors.Is(err, query.ErrBadRequest):
		handleError(w, r, BadRequest("the list request is not valid"))
	case errors.Is(err, query.ErrTooManyKeys):
		problem := errorForStatus(http.StatusUnprocessableEntity, "more rows are shared with the caller than the list reads")
		problem.Code = "tree.too_many_shared"
		handleError(w, r, problem)
	default:
		answerRead(w, r, kind, id, err)
	}
}
`

// treeFileHelper reads the order of a level of a tree by a file.
const treeFileHelper = `
// fileOrder makes each name.bytes and name.media_type of the order, which the list allows only for a file field, the
// order by the size or the type of the file of the row (ST-SUP-RC20-OC68).
func fileOrder(order []query.OrderBy) {
	for i := range order {
		if name, part, ok := strings.Cut(order[i].Field, "."); ok {
			order[i].Field, order[i].Part = name, query.FilePart(part)
		}
	}
}
`

// readsRowLink tells whether a request of the collection names a row whose place in the scope a query checks through
// the link of the row: the children of a row and its size, of which the query reads no value.
func (c *runtimeCollection) readsRowLink() bool {
	return c.scope != "" && (c.ops[types.OpChildren] || c.ops[types.OpSize])
}

// treeQuery writes the query of an operation of a tree (ST-SUP-RP11-LC26). Each one decides the read permission of the
// entity. It reads the ancestors of the path too, but for shared, which gives only rows that the caller holds.
func (w *runtimeHandlerWriter) treeQuery(op types.Operation) {
	c, e := w.c, w.c.entity
	what := map[types.Operation]string{types.OpChildren: "the levels of the tree of", types.OpPath: "the rows above a row of",
		types.OpSize: "the number of the rows below a row of", types.OpShared: "the shared rows of"}[op]
	views := ""
	switch {
	case len(c.chain) == 0 || op == types.OpShared:
	case op == types.OpChildren:
		// The top level decides the parent of the path, and the children of a row check it through its link.
		views = ", data.Entity" + c.chain[0].entity + "View()" + w.ancestorViews(false) + ", data.Entity" + c.rowLink + "View()"
	case op == types.OpSize:
		views = w.ancestorViews(false) + ", data.Entity" + c.rowLink + "View()"
	default:
		views = w.ancestorViews(false)
	}
	w.f("// %s is the query of %s %s (ST-SUP-RP11-LC26).\nvar %s = mustQuery(query.NewQuery(%q, data.Entity%sView()%s))\n\n",
		w.commandVar(op), what, c.decl.Name, w.commandVar(op), string(op), e.Name, views)
}

// lockTree writes, in the fill of a write of a stored row of a tree, the lock of the tree before the lock of the row, so
// that two writes never wait for each other in a circle (ST-SUP-RP10-LC66): of a delete always, and of an update or an
// upsert that changes the parent. row is the expression of the ID of the row.
func (w *runtimeHandlerWriter) lockTree(op types.Operation, row string) {
	c := w.c
	if c.entity.Tree == nil {
		return
	}
	name := toPascalCase(c.entity.Tree.Parent)
	lock := "if err := repo.LockTree(ctx); err != nil {\n\t\t\treturn idempotency.Response{}, err\n\t\t}\n"
	switch op {
	case types.OpDelete, types.OpTrash, types.OpRestore, types.OpArchive, types.OpUnarchive:
		w.f("\t\t// The lock of the tree comes before the lock of the row (ST-SUP-RP10-LC66).\n\t\t%s", lock)
	case types.OpPatch:
		// No patch gives a reference, so a patch moves no row.
	default:
		if treeMoves(c.entity) {
			w.f("\t\t// A move takes the lock of the tree before the lock of the row (ST-SUP-RP10-LC66).\n\t\ttreeParent := \"\"\n\t\tif %s.%s != nil {\n\t\t\ttreeParent = *%s.%s\n\t\t}\n", c.lower, name, c.lower, name)
			w.f("\t\tif err := repo.LockTreeForMove(ctx, %s, treeParent); err != nil {\n\t\t\treturn idempotency.Response{}, err\n\t\t}\n", row)
		}
	}
}

// treeMoves tells whether an update of a row of the tree may give it another parent: a parent that a collection write
// keeps moves no row.
func treeMoves(e types.Entity) bool {
	return slices.ContainsFunc(e.Fields, func(f types.Field) bool { return f.Name == e.Tree.Parent && !keptField(f) })
}

// treeID writes the read of the row of the path of an operation that names one.
func (w *runtimeHandlerWriter) treeID() {
	w.f("\tif !command.ValidUUID(id) {\n\t\thandleError(w, r, NotFound(%q, id))\n\t\treturn\n\t}\n", w.c.entity.WrittenName())
}

// inScope writes the check that the row id, which the caller may read, is of the parent of the path, through its link,
// and then the check of the chain (ST-SUP-RC20-OC24). The query read no value of the row.
func (w *runtimeHandlerWriter) inScope(zero string) {
	if w.c.scope == "" {
		return
	}
	w.f("\t\t{\n\t\t\tlinks, err := query.Repo(qh, data.Entity%sView())\n\t\t\tif err != nil {\n\t\t\t\treturn %s, err\n\t\t\t}\n", w.c.rowLink, zero)
	w.f("\t\t\tlink, err := links.Get(ctx, id)\n\t\t\tif err != nil {\n\t\t\t\treturn %s, err\n\t\t\t}\n\t\t\tif link.Value().Link != scope {\n\t\t\t\treturn %s, query.ErrNotFound\n\t\t\t}\n\t\t}\n", zero, zero)
	w.ancestors(true, zero, false)
}

// treeRequest writes the start of children and of shared: the parameters of the list, whose order also takes the times
// and has no regard to case where the entity has a lower-case copy, and the request of the page.
func (w *runtimeHandlerWriter) treeRequest(op types.Operation, parent string) {
	c, e := w.c, w.c.entity
	w.listRequest(w.commandVar(op), true)
	var lowered []string
	for _, f := range e.Fields {
		if f.Type == types.FieldTypeString && f.Public() && !f.Unsearched() && w.ctx.PrefixIndexed(e.Name, f.Name) {
			lowered = append(lowered, fmt.Sprintf("%q: true", f.ColumnName()))
		}
	}
	if len(lowered) > 0 {
		w.f("\t// A text with a lower-case copy is ordered with no regard to case.\n\tlowered := map[string]bool{%s}\n\tfor i := range order {\n\t\torder[i].NoCase = lowered[order[i].Field]\n\t}\n", strings.Join(lowered, ", "))
	}
	if len(e.FileFields()) > 0 {
		w.f("\tfileOrder(order)\n")
		if w.renamed() {
			// The part comes after the name that the API shows for the file field.
			w.f("\tfor i := range order {\n\t\tif order[i].Part != \"\" {\n\t\t\torder[i].Field = %sNames.ID(order[i].Field)\n\t\t}\n\t}\n", c.camel)
		}
	}
	if op == types.OpShared {
		w.f("\tif parameters.Get(\"orderBy\") == \"\" {\n\t\t// The row that changed last comes first.\n\t\torder = nil\n\t}\n")
	}
	w.f("\trequest := query.TreeRequest{ListRequest: query.ListRequest{Limit: limit, After: after, Order: order, Where: where}%s", parent)
	if len(c.decl.Can) > 0 {
		w.f(", Can: []string{%s}", quoteAll(c.decl.Can))
	}
	w.f("}\n")
	w.awaitWrite()
}

// treePageOf writes the items of the page result of a tree inside its query, and the end of the query.
func (w *runtimeHandlerWriter) treePageOf() {
	c := w.c
	w.f("\t\tpage := treePage{items: make([]any, 0, len(result.Items)), next: result.Next, more: result.More}\n\t\tfor _, row := range result.Items {\n\t\t\tview := row.Value.Value()\n")
	w.f("\t\t\titem, err := treeItem(%sPresented(%s), fields, view.CreatedTime, view.UpdatedTime, row.Can, row.Children)\n", c.camel, w.presentedArgs(c.camel+"FromView(view)", "view.Version"))
	w.f("\t\t\tif err != nil {\n\t\t\t\treturn treePage{}, err\n\t\t\t}\n\t\t\tpage.items = append(page.items, %s)\n\t\t}\n\t\treturn page, nil\n\t})\n", w.withMarks("item", "row.Value.Marks()"))
}

// respondPage writes the answer of a page of a tree, in the form of a list.
func (w *runtimeHandlerWriter) respondPage(op types.Operation) {
	w.f("\tw.Header().Set(\"Content-Type\", \"application/json\")\n")
	if !w.envelope {
		w.f("\t_ = json.NewEncoder(w).Encode(page.items)\n}\n\n")
		return
	}
	w.f("\tresult := map[string]any{\"kind\": %s, \"size\": len(page.items), \"items\": page.items}\n", w.listKind())
	w.f("\tif page.more {\n\t\tnext, err := h.rt.Queries.CursorText(%s, b.Tenant, b.Principal, page.next)\n\t\tif err != nil {\n\t\t\thandleError(w, r, InternalError(\"internal error\"))\n\t\t\treturn\n\t\t}\n\t\tresult[\"next\"] = next\n\t}\n", w.commandVar(op))
	w.f("\t_ = json.NewEncoder(w).Encode(result)\n}\n\n")
}

// treeRun writes the call of the query of an operation of a tree with the request request, of the type in, whose fill
// gives out, and the repository of the entity.
func (w *runtimeHandlerWriter) treeRun(op types.Operation, result, request, in, out, zero string, before func()) {
	q := w.commandVar(op)
	w.f("\t%s, err := query.Run(r.Context(), h.rt.Queries, %s, h.rt.boundQuery(r.Context(), b, %s), %s, func(ctx context.Context, %s, qh *query.Handle[struct{}]) (%s, error) {\n", result, q, q, request, in, out)
	if before != nil {
		before()
	}
	w.f("\t\trepo, err := query.Repo(qh, data.Entity%sView())\n\t\tif err != nil {\n\t\t\treturn %s, err\n\t\t}\n", w.c.entity.Name, zero)
}

func (w *runtimeHandlerWriter) children() {
	c, e := w.c, w.c.entity
	w.f("// Children lists one level of the tree of %s through query.Run: the rows below the row of the path, or with no row the\n// rows with no parent (ST-SUP-RC20-OC68). A row that is not there and one that the caller may not read are both 404.\n", c.decl.Name)
	w.f("func (h *%sHandler) Children(w http.ResponseWriter, r *http.Request) {\n\tid := canonicalID(r.PathValue(\"id\"))\n", c.pascal)
	w.start(false)
	w.f("\tif id != \"\" && !command.ValidUUID(id) {\n\t\thandleError(w, r, NotFound(%q, id))\n\t\treturn\n\t}\n", e.WrittenName())
	w.treeRequest(types.OpChildren, ", Parent: id")
	w.treeRun(types.OpChildren, "page", "request", "request query.TreeRequest", "treePage", "treePage{}", func() {
		if len(c.chain) > 0 {
			w.f("\t\tif id == \"\" {\n")
			w.ancestors(true, "treePage{}", true)
			w.f("\t\t}\n")
		}
	})
	w.f("\t\tresult, err := repo.Children(ctx, request)\n\t\tif err != nil {\n\t\t\treturn treePage{}, err\n\t\t}\n")
	if c.scope != "" {
		w.f("\t\tif id != \"\" {\n")
		w.inScope("treePage{}")
		w.f("\t\t}\n")
	}
	w.treePageOf()
	w.f("\tif err != nil {\n")
	if c.scope != "" {
		w.f("\t\tif id == \"\" {\n\t\t\tanswerTree(w, r, %q, scope, err)\n\t\t\treturn\n\t\t}\n", w.entityLabel(c.decl.ParentEntity()))
	}
	w.f("\t\tanswerTree(w, r, %q, id, err)\n\t\treturn\n\t}\n", e.WrittenName())
	w.respondPage(types.OpChildren)
}

func (w *runtimeHandlerWriter) shared() {
	c, e := w.c, w.c.entity
	w.f("// Shared lists the rows of %s on which the caller itself holds a grant through %s, the row that changed last first\n// (ST-SUP-RC20-OC69). It decides no parent of the path: a caller with a grant on a row may have none on the parent.\n", c.decl.Name, strings.Join(c.decl.Shared, ", "))
	w.f("func (h *%sHandler) Shared(w http.ResponseWriter, r *http.Request) {\n", c.pascal)
	w.start(false)
	if c.scope != "" && len(c.chain) == 1 {
		w.f("\t_ = chain\n")
	}
	w.treeRequest(types.OpShared, "")
	w.treeRun(types.OpShared, "page", "request", "request query.TreeRequest", "treePage", "treePage{}", nil)
	w.f("\t\tresult, err := repo.Shared(ctx, request, []string{%s})\n\t\tif err != nil {\n\t\t\treturn treePage{}, err\n\t\t}\n", quoteAll(c.decl.Shared))
	w.treePageOf()
	w.f("\tif err != nil {\n\t\tanswerTree(w, r, %q, \"\", err)\n\t\treturn\n\t}\n", e.WrittenName())
	w.respondPage(types.OpShared)
}

func (w *runtimeHandlerWriter) path() {
	c, e := w.c, w.c.entity
	w.f("// Path gives the rows above a row of %s that the caller may read, the top one first and the row last, through query.Run\n// (ST-SUP-RC20-OC68). It ends below the first row that the caller may not read, and does not tell of it.\n", c.decl.Name)
	w.f("func (h *%sHandler) Path(w http.ResponseWriter, r *http.Request) {\n\tid := canonicalID(r.PathValue(\"id\"))\n", c.pascal)
	w.start(false)
	w.treeID()
	w.awaitWrite()
	w.treeRun(types.OpPath, "items", "id", "id string", "[]any", "nil", nil)
	w.f("\t\tpath, err := repo.Path(ctx, id)\n\t\tif err != nil {\n\t\t\treturn nil, err\n\t\t}\n")
	if c.scope != "" {
		w.f("\t\tif path[len(path)-1].Value().%s != scope {\n\t\t\treturn nil, query.ErrNotFound\n\t\t}\n", toPascalCase(c.scope))
		w.ancestors(true, "nil", false)
	}
	w.f("\t\titems := make([]any, 0, len(path))\n\t\tfor _, row := range path {\n\t\t\titems = append(items, %s)\n\t\t}\n\t\treturn items, nil\n\t})\n", w.presented(c.camel+"FromView(row.Value())", "row.Value().Version", "row.Marks()", ""))
	w.f("\tif err != nil {\n\t\tanswerTree(w, r, %q, id, err)\n\t\treturn\n\t}\n\tw.Header().Set(\"Content-Type\", \"application/json\")\n", e.WrittenName())
	if w.envelope {
		w.f("\t_ = json.NewEncoder(w).Encode(map[string]any{\"kind\": %s, \"size\": len(items), \"items\": items})\n}\n\n", w.listKind())
	} else {
		w.f("\t_ = json.NewEncoder(w).Encode(items)\n}\n\n")
	}
}

func (w *runtimeHandlerWriter) size() {
	c, e := w.c, w.c.entity
	w.f("// Size counts the rows on all levels below a row of %s, at most %d of them, through query.Run (ST-SUP-RC20-OC68).\n", c.decl.Name, e.Tree.Rows())
	w.f("func (h *%sHandler) Size(w http.ResponseWriter, r *http.Request) {\n\tid := canonicalID(r.PathValue(\"id\"))\n", c.pascal)
	w.start(false)
	w.treeID()
	w.awaitWrite()
	w.treeRun(types.OpSize, "count", "id", "id string", "query.Count", "query.Count{}", nil)
	w.f("\t\tcount, err := repo.Size(ctx, id)\n\t\tif err != nil {\n\t\t\treturn query.Count{}, err\n\t\t}\n")
	w.inScope("query.Count{}")
	w.f("\t\treturn count, nil\n\t})\n\tif err != nil {\n\t\tanswerTree(w, r, %q, id, err)\n\t\treturn\n\t}\n", e.WrittenName())
	w.f("\tw.Header().Set(\"Content-Type\", \"application/json\")\n\t_ = json.NewEncoder(w).Encode(treeCount(count))\n}\n\n")
}

// treeOperations gives the OpenAPI operations of a collection with a tree by their path (ST-SUP-RC20-OC68): list is the
// operation of a list of the collection, whose parameters children and shared take too, and parents are the parameters
// of the path.
func treeOperations(c types.Collection, e types.Entity, base, response string, parents, list []openAPIParam, counts bool) (map[string]openAPIOperation, openAPISchema) {
	out := map[string]openAPIOperation{}
	name := collectionToPascalCase(c.Name)
	ref := "#/components/schemas/" + e.WrittenName()
	id := openAPIParam{Name: "id", In: "path", Required: true, Schema: openAPISchema{Type: "string"}}
	missing := openAPIResponse{Description: "Not found: the row or a parent of the path is not there, or the caller may not read it"}
	row := openAPISchema{Ref: ref}
	if response == "envelope" {
		row = envelopeResourceSchema(ref)
	}
	pageOf := func(item openAPISchema, next bool) openAPISchema {
		if response != "envelope" {
			return openAPISchema{Type: "array", Items: &item}
		}
		page := openAPISchema{Type: "object", Properties: map[string]openAPISchema{"kind": {Type: "string"}, "size": {Type: "integer"}, "items": {Type: "array", Items: &item}}}
		if next {
			page.Properties["next"] = openAPISchema{Type: "string"}
		}
		return page
	}
	extra := map[string]openAPISchema{"created_time": {Type: "string", Format: "date-time"}, "updated_time": {Type: "string", Format: "date-time"}}
	if len(c.Can) > 0 {
		can := openAPISchema{Type: "object", Description: "The permissions of the caller on the row", Properties: map[string]openAPISchema{}, Required: slices.Clone(c.Can)}
		for _, permission := range c.Can {
			can.Properties[permission] = openAPISchema{Type: "boolean"}
		}
		extra["can"] = can
	}
	files := len(e.FileFields()) > 0
	if counts {
		count := treeCountSchema(files, fmt.Sprintf("The number of the rows directly below the row, at most %d; more tells that there are more", treeChildrenMost))
		if e.Tree.CountBy != "" {
			by := openAPISchema{Type: "object", Properties: map[string]openAPISchema{}}
			for _, f := range e.Fields {
				if f.Name == e.Tree.CountBy {
					by.Description = "The number of them for each " + f.WrittenName() + "; a value that is not there has none"
					for _, value := range f.Values {
						by.Properties[value] = openAPISchema{Type: "integer"}
					}
				}
			}
			count.Properties["by"] = by
		}
		extra["children"] = count
	}
	// The pages of children and of shared refer to one schema of their item, so a typed client has one type for them.
	full, item := openAPISchema{AllOf: append(slices.Clone(rowParts(row)), openAPISchema{Type: "object", Properties: extra})}, openAPISchema{Ref: "#/components/schemas/" + treeItemSchema(c)}
	operation := func(summary, operationID string, params []openAPIParam, description string, schema openAPISchema) openAPIOperation {
		return openAPIOperation{Summary: summary, OperationID: operationID, Tags: []string{c.Name}, Parameters: params,
			Responses: map[string]openAPIResponse{"200": {Description: description, Content: jsonContent(schema)}, "404": missing}}
	}
	params := func(more ...openAPIParam) []openAPIParam {
		return append(slices.Clone(parents), more...)
	}
	ordered := slices.Clone(list)
	for i, p := range ordered {
		if p.Name == "orderBy" {
			ordered[i].Description += ", also created_time and updated_time; a text field that a search takes by its start is ordered with no regard to case"
			for _, f := range e.FileFields() {
				ordered[i].Description += fmt.Sprintf("; %[1]s.bytes and %[1]s.media_type order by the size and the type of the file, a row with none last", f.WrittenName())
			}
		}
	}
	for _, op := range c.Operations {
		switch op {
		case types.OpChildren:
			top := operation("List the "+e.WrittenName()+" rows with no parent via "+c.Name, "listTop"+name, params(ordered...), "One page of the top level", pageOf(item, true))
			if len(parents) == 0 {
				delete(top.Responses, "404")
			}
			out[base+"/children"] = top
			out[base+"/{id}/children"] = operation("List the "+e.WrittenName()+" rows directly below a row via "+c.Name, "listChildren"+name, params(append([]openAPIParam{id}, ordered...)...), "One page of the level below the row", pageOf(item, true))
		case types.OpPath:
			out[base+"/{id}/path"] = operation("List the "+e.WrittenName()+" rows above a row via "+c.Name, "readPath"+name, params(id), "The rows from the highest one that the caller may read down to the row, with no gap", pageOf(row, false))
		case types.OpSize:
			out[base+"/{id}/size"] = operation("Count the "+e.WrittenName()+" rows below a row via "+c.Name, "readSize"+name, params(id), "The number of the rows on all levels below the row",
				treeCountSchema(files, fmt.Sprintf("At most %d rows are counted; more tells that there are more", e.Tree.Rows())))
		case types.OpShared:
			shared := operation("List the "+e.WrittenName()+" rows that are shared with the caller via "+c.Name, "listShared"+name, params(ordered...),
				"One page of the rows on which the caller itself holds "+strings.Join(c.Shared, " or "), pageOf(item, true))
			delete(shared.Responses, "404")
			shared.Responses["422"] = openAPIResponse{Description: "More rows are shared with the caller than the list reads; the code is tree.too_many_shared"}
			out[base+"/shared"] = shared
		}
	}
	if !slices.Contains(c.Operations, types.OpChildren) && !slices.Contains(c.Operations, types.OpShared) {
		full = openAPISchema{}
	}
	return out, full
}

// treeItemSchema is the name of the schema of an item of children and of shared: can is of the collection, so it is too.
func treeItemSchema(c types.Collection) string { return collectionToPascalCase(c.Name) + "TreeItem" }

// treeChildrenMost is the most rows that the count of the children of a row holds, query.MaxChildren of the runtime.
const treeChildrenMost = 1000

// rowParts gives the parts of the schema of a row for an allOf: its own when it is one.
func rowParts(row openAPISchema) []openAPISchema {
	if len(row.AllOf) > 0 {
		return row.AllOf
	}
	return []openAPISchema{row}
}

// treeCountSchema is the schema of a count of rows.
func treeCountSchema(files bool, description string) openAPISchema {
	s := openAPISchema{Type: "object", Description: description, Required: []string{"count", "more"},
		Properties: map[string]openAPISchema{"count": {Type: "integer"}, "more": {Type: "boolean"}}}
	if files {
		s.Required = []string{"bytes", "count", "more"}
		s.Properties["bytes"] = openAPISchema{Type: "integer", Format: "int64", Description: "The size of the files of the counted rows, of their last versions alone"}
	}
	return s
}

// treeConflictResponse gives the operation op of an entity with a tree its 409 (ST-SUP-RC20-OC69). A patch gives no
// reference, so it moves no row.
func treeConflictResponse(e types.Entity, operation types.Operation, op openAPIOperation) openAPIOperation {
	codes := "tree.circle when the row would be below itself, tree.depth when a row would be deeper than " + fmt.Sprint(e.Tree.Depth()) + " levels"
	switch operation {
	case types.OpPatch:
		return op
	case types.OpUpdate:
		if !treeMoves(e) {
			return op
		}
	case types.OpCreate:
		codes = "tree.depth when the row would be deeper than " + fmt.Sprint(e.Tree.Depth()) + " levels"
	case types.OpDelete:
		codes = "tree.not_empty when the row has rows below it and the service does not delete them with it"
	}
	op.Responses = maps.Clone(op.Responses)
	conflict := op.Responses["409"]
	if conflict.Description != "" {
		conflict.Description += "; "
	} else {
		conflict.Description = "Conflict: the row changed during the request, or, with the code "
	}
	conflict.Description += codes
	op.Responses["409"] = conflict
	return op
}
