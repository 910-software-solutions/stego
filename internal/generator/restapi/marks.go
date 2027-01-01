package restapi

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The requests of the trash and of the archive (ST-SUP-RC20-OC75): trash, restore, archive and unarchive are a POST on a
// row, and list_trash and list_archive a page of the marked rows. A collection has each one only when it declares the
// operation, and a service in which no entity has a mark gets none of this file.

// markMembers are the members that an answer adds to the fields of a row for its marks.
var markMembers = []string{"trash_time", "purge_time", "archive_time", "archive_inherited"}

// marked tells whether an entity of the service has a trash or an archive.
func marked(entities []types.Entity) bool { return slices.ContainsFunc(entities, types.Entity.Marked) }

// markedRow tells whether a mark can hold for a row of the entity: its own one, or the one of the row that a child
// entity, which has no resource type, refers to.
func markedRow(e types.Entity, entities []types.Entity) bool {
	if e.Marked() || e.ResourceType != "" {
		return e.Marked()
	}
	return slices.ContainsFunc(e.Fields, func(f types.Field) bool {
		return f.Type == types.FieldTypeRef && slices.ContainsFunc(entities, func(to types.Entity) bool { return to.Name == f.To && to.Marked() })
	})
}

// lists tells whether the collection gives pages of rows that a request may search: types.Collection.Lists, or a list of
// the trash or the archive.
func (c *runtimeCollection) lists() bool {
	return c.decl.Lists() || c.ops[types.OpListTrash] || c.ops[types.OpListArchive]
}

// markConflictAnswer is the answer of the refusals of the marks, in the place of treeConflictPlace.
const markConflictAnswer = `		if detail, ok := markConflicts[o.Code]; ok {
			problem := Conflict(detail)
			problem.Code = o.Code
			if o.Taken != nil {
				problem.Rows = o.Taken.Rows
			}
			handleError(w, r, problem)
			return
		}
`

// markHelpers are the parts of runtime.go of a service with a trash or an archive.
const markHelpers = `
// markConflicts are the details of the 409 answers for the marks of a row, by their code (ST-SUP-RC20-OC75).
var markConflicts = map[string]string{
	command.ErrorCodeArchived:     "the row, or a row above it, is in the archive, so it is read-only; take that row out of the archive first",
	command.ErrorCodeNotArchived:  "the row is not in the archive",
	command.ErrorCodeNotInTrash:   "the row is not in the trash",
	command.ErrorCodeTaken:        "values of rows below the row are taken now, so nothing came back: rows names each of them, at most 100; give new values for them in rows",
	command.ErrorCodeTreeTooLarge: "the row has too many rows below it to go to the trash at once; trash the rows below it first",
}

// presentMarks adds the marks m of a row to its presented value v (ST-SUP-RC20-OC75): trash_time with purge_time, the time
// from which the row is deleted for good, and archive_time, with archive_inherited for the archive of a row above it. A
// row with no mark stays as it is. The members are in each answer, also when a list selects fields.
func presentMarks(v any, m query.RowMarks, purge func(query.RowMarks) (time.Time, bool)) any {
	members := map[string]any{}
	if !m.Trashed.IsZero() {
		members["trash_time"] = m.Trashed.UTC()
		if at, ok := purge(m); ok {
			members["purge_time"] = at.UTC()
		}
	}
	if at, inherited := m.ArchiveTime(); !at.IsZero() {
		members["archive_time"] = at.UTC()
		if inherited {
			members["archive_inherited"] = true
		}
	}
	switch row := v.(type) {
	case map[string]any:
		for name, value := range members {
			row[name] = value
		}
	case map[string]json.RawMessage:
		for name, value := range members {
			if raw, err := json.Marshal(value); err == nil {
				row[name] = raw
			}
		}
	}
	return v
}

// noBody refuses the body of a request that takes none: it may be empty or an object with no member.
func noBody(body []byte) error {
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil || members == nil {
		return &invalidRequest{problem: BadRequest("the body is not a JSON object")}
	}
	for member := range members {
		return &invalidRequest{problem: Validation([]ValidationError{{Field: memberName(member), Message: "the request takes no body"}})}
	}
	return nil
}
`

// restoreHelpers are the parts of runtime.go of a service in which a restore takes new values.
const restoreHelpers = `
// restoredRow is an entry of rows in the body of a restore: the ID of a row below the restored one, and the JSON object
// of its new values.
type restoredRow struct {
	id   string
	body []byte
}

// restoreBody gives the members of the body of a restore without rows, and, with below, the entries of rows. An empty body
// gives no value.
func restoreBody(body []byte, below bool) ([]byte, []restoredRow, error) {
	if len(strings.TrimSpace(string(body))) == 0 {
		return []byte("{}"), nil, nil
	}
	var members map[string]json.RawMessage
	if err := json.Unmarshal(body, &members); err != nil || members == nil {
		return nil, nil, &invalidRequest{problem: BadRequest("the body is not a JSON object")}
	}
	if _, twice := duplicateMember(body); twice || !below || members["rows"] == nil {
		// The decode of the values refuses a member that the body gives twice.
		return body, nil, nil
	}
	refuse := func(field, message string) error {
		return &invalidRequest{problem: Validation([]ValidationError{{Field: field, Message: message}})}
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(members["rows"], &entries); err != nil {
		return nil, nil, refuse("rows", "rows is a list of objects, each with the id of a row below the restored one and its new values")
	}
	if len(entries) > command.MaxRenamed {
		return nil, nil, refuse("rows", "one restore gives new values to at most "+strconv.Itoa(command.MaxRenamed)+" rows")
	}
	seen := map[string]bool{}
	rows := make([]restoredRow, 0, len(entries))
	for i, entry := range entries {
		at := "rows[" + strconv.Itoa(i) + "]"
		var values map[string]json.RawMessage
		if err := json.Unmarshal(entry, &values); err != nil || values == nil {
			return nil, nil, refuse(at, "the entry is not a JSON object")
		}
		if member, twice := duplicateMember(entry); twice {
			return nil, nil, refuse(at+"."+memberName(member), "the entry gives this member more than once")
		}
		var id string
		if err := json.Unmarshal(values["id"], &id); err != nil || !command.ValidUUID(id) {
			return nil, nil, refuse(at+".id", "the entry needs the id of a row below the restored one")
		}
		if id = canonicalID(id); seen[id] {
			return nil, nil, refuse(at+".id", "another entry names the same row")
		}
		seen[id] = true
		delete(values, "id")
		text, err := json.Marshal(values)
		if err != nil {
			return nil, nil, err
		}
		rows = append(rows, restoredRow{id: id, body: text})
	}
	delete(members, "rows")
	text, err := json.Marshal(members)
	return text, rows, err
}
`

// presented gives the expression of the answer of one row: v is its API value, version its version and marks its marks. With
// fields, a list selects the members. The marks are only in the answers of an entity for whose rows one can hold.
func (w *runtimeHandlerWriter) presented(v, version, marks, fields string) string {
	text := fmt.Sprintf("%sPresented(%s)", w.c.camel, w.presentedArgs(v, version))
	if fields != "" {
		text = fmt.Sprintf("selectFields(%s, %s)", text, fields)
	}
	return w.withMarks(text, marks)
}

// withMarks gives the expression value with the marks of the row, where one can hold for it.
func (w *runtimeHandlerWriter) withMarks(value, marks string) string {
	if !markedRow(w.c.entity, w.ctx.Entities) {
		return value
	}
	return fmt.Sprintf("presentMarks(%s, %s, data.Entity%sView().PurgeTime)", value, marks, w.c.entity.Name)
}

// rowOf gives the literal of versioned for the loaded row of a query with the value view.
func (w *runtimeHandlerWriter) rowOf(view, loaded string) string {
	marks := ""
	if marked(w.ctx.Entities) {
		marks = ", " + loaded + ".Marks()"
	}
	return fmt.Sprintf("versioned[%s]{%sFromView(%s), %s.Version%s}", w.c.entity.Name, w.c.camel, view, view, marks)
}

// resourceMarks gives the Marks of the Resource of a command on a row of the entity, or empty.
func (w *runtimeHandlerWriter) resourceMarks() string {
	of := w.relations.MarksOf(w.c.entity.Name, w.ctx.Tenancy.Key)
	if of == "" {
		return ""
	}
	return fmt.Sprintf(", Marks: %q", of)
}

// inTrash tells whether the operation acts on a row that can be in the trash: a restore, and a delete, which an erasure
// needs at any time.
func (w *runtimeHandlerWriter) inTrash(op types.Operation) bool {
	return op == types.OpRestore || (op == types.OpDelete && w.c.entity.Trash != nil)
}

// markPast and markVerb are the word of each change of a mark in the generated comments, and the method of the command
// repository that does it.
var (
	markPast = map[types.Operation]string{types.OpTrash: "puts a row in the trash", types.OpRestore: "takes a row out of the trash",
		types.OpArchive: "puts a row in the archive", types.OpUnarchive: "takes a row out of the archive"}
	markVerb = map[types.Operation]string{types.OpTrash: "Trash", types.OpRestore: "Restore", types.OpArchive: "Archive", types.OpUnarchive: "Unarchive"}
)

// restoreType is the Go name of the collection for the new values of a restore.
func (c *runtimeCollection) restoreType() string { return c.pascal + "Restore" }

// restoreDecoder writes the type and the decoder of the new values of a restore, which have the form and the rules of a
// patch of the fields of the unique rules, and the decoder of its body.
func (w *runtimeHandlerWriter) restoreDecoder() {
	fields, below := w.relations.Renamable(w.c.entity.Name)
	if !w.c.ops[types.OpRestore] || len(fields) == 0 {
		return
	}
	c, e := *w.c, w.c.entity
	c.pascal, c.decl.Patchable = c.restoreType(), fields
	c.entity.Fields = slices.DeleteFunc(slices.Clone(e.Fields), func(f types.Field) bool { return !slices.Contains(fields, f.Name) })
	part := &runtimeHandlerWriter{c: &c, ctx: w.ctx, envelope: w.envelope, relations: w.relations, values: w.restoreMessage()}
	part.patchDecoder()
	w.Write(part.Bytes())
	name := w.c.camel + "RestoreRequest"
	w.f("// %s is the body of a restore of %s: the new values of the row, and those of rows below it by their ID.\ntype %s struct {\n\tvalues %sPatchRequest\n\trows []%sRow\n}\n\n", name, w.c.decl.Name, name, c.pascal, name)
	w.f("type %sRow struct {\n\tid string\n\tvalues %sPatchRequest\n}\n\n", name, c.pascal)
	w.f("func decode%s(body []byte) (%s, error) {\n\tvar request %s\n\tbody, rows, err := restoreBody(body, %t)\n\tif err != nil {\n\t\treturn request, err\n\t}\n", c.pascal, name, name, below)
	w.f("\tif request.values, err = decode%sPatch(body); err != nil {\n\t\treturn request, err\n\t}\n", c.pascal)
	w.f("\tfor _, row := range rows {\n")
	if w.renamed() {
		// Each entry names its fields as the row itself does, and no stored value settles two values of one field.
		w.f("\t\tnames := %sNames.Read(row.body)\n\t\tif names.Unknown != \"\" {\n\t\t\treturn request, &invalidRequest{problem: Validation([]ValidationError{{Field: names.Unknown, Message: %q}}), named: true}\n\t\t}\n", w.c.camel, w.restoreMessage())
		w.f("\t\tif refused := names.Disputed(); len(refused) > 0 {\n\t\t\treturn request, &invalidRequest{problem: twoValues(refused), named: true}\n\t\t}\n\t\trow.body = names.JSON\n")
	}
	w.f("\t\tvalues, err := decode%sPatch(row.body)\n\t\tif err != nil {\n\t\t\treturn request, err\n\t\t}\n\t\trequest.rows = append(request.rows, %sRow{row.id, values})\n\t}\n\treturn request, nil\n}\n\n", c.pascal, name)
	w.f("// %sRestored gives the stored value v with the new values of a restore. It sets no other field (ST-SUP-RP10-LC72).\nfunc %sRestored(v data.%s, patch %sPatchRequest) data.%s {\n", w.c.camel, w.c.camel, e.Name, c.pascal, e.Name)
	for _, f := range c.patchFields() {
		field := toPascalCase(f.Name)
		if f.Optional {
			w.f("\tif patch.%s != nil {\n\t\tv.%s = ptrOf(*patch.%s)\n\t} else if patch.cleared[%q] {\n\t\tv.%s = nil\n\t}\n", field, field, field, f.Name, field)
		} else {
			w.f("\tif patch.%s != nil {\n\t\tv.%s = *patch.%s\n\t}\n", field, field, field)
		}
	}
	w.f("\treturn v\n}\n\n")
}

// restoreMessage is the refusal of a member that a restore does not take.
func (w *runtimeHandlerWriter) restoreMessage() string {
	fields, _ := w.relations.Renamable(w.c.entity.Name)
	return "the member is not a field of a unique rule of " + w.c.decl.Name + "; a restore takes new values only for " + strings.Join(w.labels(fields), ", ")
}

// changeMark writes the handler of trash, restore, archive or unarchive (ST-SUP-RC20-OC75).
func (w *runtimeHandlerWriter) changeMark(op types.Operation) {
	c, e := w.c, w.c.entity
	verb := markVerb[op]
	w.f("// %s %s of %s through Run, for the version that the request names, and answers the row (ST-SUP-RC20-OC75).\n", verb, markPast[op], c.decl.Name)
	w.f("func (h *%sHandler) %s(w http.ResponseWriter, r *http.Request) {\n\tid := canonicalID(r.PathValue(\"id\"))\n", c.pascal, verb)
	w.keyedStart(op)
	if op == types.OpRestore {
		w.checkNames(op)
	}
	input, decode := "struct{}", "func(body []byte) (struct{}, error) { return struct{}{}, noBody(body) }"
	check := "\tif err := noBody(body); err != nil {\n"
	var fields []string
	if op == types.OpRestore {
		if fields, _ = w.relations.Renamable(e.Name); len(fields) > 0 {
			input, decode = c.camel+"RestoreRequest", "decode"+c.restoreType()
			check = "\tif _, err := " + decode + "(body); err != nil {\n"
		}
	}
	w.f("%s\t\th.rt.answerWrite(w, r, command.Request{}, %q, %q, %q, false, err)\n\t\treturn\n\t}\n", check, string(op), e.ResourceType, e.WrittenName())
	w.f("\tfingerprint, err := idempotency.Fingerprint(r.Method, %s, %s)\n\tif err != nil {\n\t\thandleError(w, r, BadRequest(\"the body is not a JSON object\"))\n\t\treturn\n\t}\n", w.requestPath(), w.sentBody())
	w.f("\treq := h.rt.commandRequest(r, b, key, fingerprint, requestID, body, id)\n")
	w.match(op)
	w.awaitRevocation()
	request := "_"
	if len(fields) > 0 {
		request = "request"
	}
	w.f("\tresult, err := command.Run(r.Context(), h.rt.Commands, %s, req, %s, func(ctx context.Context, %s %s, ch *command.Handle[struct{}]) (idempotency.Response, error) {\n", w.commandVar(op), decode, request, input)
	w.linkView = w.inTrash(op)
	w.ancestors(false, "idempotency.Response{}", false)
	w.linkView = false
	w.lockRow(op)
	switch {
	case len(fields) > 0:
		w.f("\t\tvalue := %sRestored(from.Value(), request.values)\n", c.camel)
		w.validateRestored()
		w.f("\t\tvar below []command.Renamed[data.%s]\n\t\tfor _, row := range request.rows {\n\t\t\tbelow = append(below, command.Renamed[data.%s]{ID: row.id, Change: func(v data.%s) data.%s { return %sRestored(v, row.values) }})\n\t\t}\n", e.Name, e.Name, e.Name, e.Name, c.camel)
		w.f("\t\tchanged, err := rows.Restore(ctx, from, value, below...)\n")
	case op == types.OpRestore:
		w.f("\t\tchanged, err := rows.Restore(ctx, from, from.Value())\n")
	default:
		w.f("\t\tchanged, err := repo.%s(ctx, from)\n", verb)
	}
	w.f("\t\tif err != nil {\n\t\t\treturn idempotency.Response{}, err\n\t\t}\n")
	w.respond("http.StatusOK", w.fromData("changed.Value()"), "changed")
	w.f("\t})\n")
	w.finish(op, "id")
	w.f("\twriteResult(w, result)\n}\n\n")
}

// validateRestored writes the calls of the bound validate slots for the new values of a restore: for the row, and for
// each row below it that gets one, before the first write, as an update does.
func (w *runtimeHandlerWriter) validateRestored() {
	before, _ := slotsForOp(types.OpUpdate, w.c.slots)
	before = slices.DeleteFunc(slices.Clone(before), func(sp collectionSlotParam) bool { return sp.SlotName != "validate" })
	if len(before) == 0 {
		return
	}
	w.f("\t\tnamed := []data.%s{value}\n\t\tfor _, row := range request.rows {\n\t\t\tloaded, err := rows.Get(ctx, row.id)\n\t\t\tif err != nil {\n\t\t\t\treturn idempotency.Response{}, err\n\t\t\t}\n\t\t\tnamed = append(named, %sRestored(loaded.Value(), row.values))\n\t\t}\n", w.c.entity.Name, w.c.camel)
	w.f("\t\tfor _, one := range named {\n\t\t\t%s := %s\n", w.c.lower, w.fromData("one"))
	for _, sp := range before {
		emitBeforeSlot(&w.Buffer, w.slotsAlias, sp, w.c.lower, w.c.entity, emitRuntimeSlotCheck)
	}
	w.f("\t\t}\n")
}

// markedList writes the handler of list_trash or list_archive (ST-SUP-RC20-OC75): one page of the marked rows, the last
// one first. It decides the parent of the path as a list does.
func (w *runtimeHandlerWriter) markedList(op types.Operation) {
	c, e := w.c, w.c.entity
	q, handler, method, mark := w.commandVar(op), "ListTrash", "Trashed", "trash"
	if op == types.OpListArchive {
		handler, method, mark = "ListArchive", "Archived", "archive"
	}
	w.f("// %s lists the rows of %s in the %s through query.Run, the last one first (ST-SUP-RC20-OC75).\n", handler, c.decl.Name, mark)
	w.f("func (h *%sHandler) %s(w http.ResponseWriter, r *http.Request) {\n", c.pascal, handler)
	w.start(false)
	w.listRequest(q, false)
	w.f("\tif parameters.Get(\"orderBy\") != \"\" {\n\t\thandleError(w, r, BadRequest(\"the list of the %s has one order, the last one first; leave orderBy out\"))\n\t\treturn\n\t}\n\torder = nil\n", mark)
	w.awaitWrite()
	w.treeRun(op, "page", "query.ListRequest{Limit: limit, After: after, Order: order, Where: where}", "request query.ListRequest", "markedPage", "markedPage{}", func() { w.ancestors(true, "markedPage{}", true) })
	w.f("\t\tresult, err := repo.%s(ctx, request)\n\t\tif err != nil {\n\t\t\treturn markedPage{}, err\n\t\t}\n", method)
	w.f("\t\tpage := markedPage{items: make([]any, 0, len(result.Items)), next: result.Next, more: result.More}\n\t\tfor _, row := range result.Items {\n\t\t\tview := row.Value()\n\t\t\tpage.items = append(page.items, %s)\n\t\t}\n\t\treturn page, nil\n\t})\n",
		w.presented(c.camel+"FromView(view)", "view.Version", "row.Marks()", "fields"))
	w.f("\tif isBadCursor(err) {\n\t\thandleError(w, r, BadRequest(\"the cursor is not valid\"))\n\t\treturn\n\t}\n\tif errors.Is(err, query.ErrBadRequest) {\n\t\thandleError(w, r, BadRequest(\"the list request is not valid\"))\n\t\treturn\n\t}\n")
	w.searchRefusals()
	parent, scope := strconv.Quote(e.WrittenName()), `""`
	if c.scope != "" {
		parent, scope = strconv.Quote(w.entityLabel(c.decl.ParentEntity())), "scope"
	}
	w.f("\tif err != nil {\n\t\tanswerRead(w, r, %s, %s, err)\n\t\treturn\n\t}\n", parent, scope)
	w.respondPage(op)
}

// markedPageType is the page of the rows of a list of the trash or the archive, a part of markHelpers.
const markedPageType = `
// markedPage is one page of the rows in the trash or in the archive, with the cursor of the next one when more is true.
type markedPage struct {
	items []any
	next  query.Cursor
	more  bool
}
`

// quotedMarks gives the names of the members of the marks as Go strings, for the decode of a body: a client sends back
// what it read, and the server sets them.
func (w *runtimeHandlerWriter) quotedMarks() []string {
	if !markedRow(w.c.entity, w.ctx.Entities) {
		return nil
	}
	return strings.Split(quoteAll(markMembers), ", ")
}
