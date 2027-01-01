package restapi

// The API shows a field under the name that the author wrote, and under each of its old names until the next major
// version, and all of them stand for one stored value (ST-SUP-RC20-OC73). Everything behind the edge of the handler,
// the entity type, the command, the events and the audit, names the field by its permanent ID. So the handler reads
// each body into one with the IDs (apinames.Fields.Read), and writes each answer with the names. A collection whose
// API names are the IDs gets none of this code.

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// apiVersion is the major version of the API that the context generates.
func apiVersion(basePath string) int {
	version, _ := gen.MajorVersion(basePath)
	return version
}

// renamedInAPI tells whether the API shows a field of the entity under another name than its ID.
func renamedInAPI(e types.Entity, version int) bool {
	return slices.ContainsFunc(e.Fields, func(f types.Field) bool { return gen.RenamedInAPI(f, version) })
}

// apiNames gives the names that the API shows for a field.
func apiNames(f types.Field, version int) []string {
	var names []string
	for _, member := range gen.APIMembers(f, version) {
		names = append(names, member.Name)
	}
	return names
}

// version is the earliest version of the API that the service serves: its names are those of each version, and the
// handler takes and shows only those of the version of the request (hiddenNames).
func (w *runtimeHandlerWriter) version() int {
	return gen.EarliestVersion(w.ctx.BasePath, w.ctx.EarlierVersions)
}

// renamed tells whether the handler reads and writes names that are not the IDs.
func (w *runtimeHandlerWriter) renamed() bool { return renamedInAPI(w.c.entity, w.version()) }

// label gives the present API name of the field with the ID.
func (w *runtimeHandlerWriter) label(id string) string {
	for _, f := range w.c.entity.Fields {
		if f.Name == id {
			return f.WrittenName()
		}
	}
	return id
}

func (w *runtimeHandlerWriter) labels(ids []string) []string {
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = w.label(id)
	}
	return out
}

// namesTable writes the names of each field of the collection's entity whose API names are not just its ID.
func (w *runtimeHandlerWriter) namesTable() {
	if !w.renamed() {
		return
	}
	c := w.c
	w.f("// %sNames are the fields of %s that the API shows under another name than the permanent ID, which names the\n// field everywhere else (ST-SUP-RC20-OC73).\nvar %sNames = apinames.Fields{\n", c.camel, c.entity.Name, c.camel)
	for _, f := range c.entity.Fields {
		if !gen.RenamedInAPI(f, w.version()) {
			continue
		}
		w.f("\t{ID: %q, Names: []string{%s}", f.Name, quoteAll(apiNames(f, w.version())))
		switch f.Type {
		case types.FieldTypeTimestamp:
			w.f(", Kind: apinames.Time")
		case types.FieldTypeRef:
			w.f(", Kind: apinames.Ref")
		case types.FieldTypeFloat:
			w.f(", Kind: apinames.Float32")
		}
		_, implicit := c.decl.Implicit[f.Name]
		switch {
		case isServerManaged(f):
			w.f(", Ignored: true")
		case f.Secret() || keptField(f) || implicit || f.Name == c.scope:
			w.f(", Fixed: true")
		}
		w.f("},\n")
	}
	w.f("}\n\n")
}

// readNames writes, after the read of the body as sent, the body with the IDs, and puts the names of the request in its
// context, which a problem uses.
func (w *runtimeHandlerWriter) readNames() {
	w.f("\tnames := %sNames.Read(sent)\n\tbody := names.JSON\n\tr = r.WithContext(apinames.With(r.Context(), names))\n", w.c.camel)
}

// checkNames writes the refusals that need no stored row: a name that the version of the request does not have, a name that the API does not show, a required field that the
// body leaves out under each of its names, which the document cannot say, and two values that no stored value settles.
// A create settles none, and an upsert none of its key.
func (w *runtimeHandlerWriter) checkNames(op types.Operation) {
	w.refuseHidden(op)
	if !w.renamed() {
		return
	}
	message := w.writeMessage()
	if op == types.OpPatch {
		message = w.patchMessage()
	}
	if op == types.OpRestore {
		message = w.restoreMessage()
	}
	w.f("\tif names.Unknown != \"\" {\n\t\thandleError(w, r, Validation([]ValidationError{{Field: names.Unknown, Message: %q}}))\n\t\treturn\n\t}\n", message)
	if required := w.requiredTwice(op); len(required) > 0 {
		w.f("\tif name := names.Missing(%s); name != \"\" {\n\t\thandleError(w, r, Validation([]ValidationError{{Field: name, Message: \"the field is required\"}}))\n\t\treturn\n\t}\n", quoteAll(required))
	}
	refused := "names.Refused()"
	switch op {
	case types.OpCreate, types.OpRestore:
		refused = "names.Disputed()"
	case types.OpUpsert:
		refused = "names.Refused(" + quoteAll(w.c.decl.UpsertLookup()) + ")"
	}
	w.f("\tif refused := %s; len(refused) > 0 {\n\t\thandleError(w, r, twoValues(refused))\n\t\treturn\n\t}\n", refused)
}

// requiredTwice gives the ID of each field with two or more names that the body of the operation must give under one of
// them. The sets of scope and implicit fields are those of the entity, as in the document (generateOpenAPISpec).
func (w *runtimeHandlerWriter) requiredTwice(op types.Operation) []string {
	if op == types.OpPatch || op == types.OpRestore {
		return nil
	}
	given := map[string]bool{}
	for _, c := range w.ctx.Collections {
		if c.Entity != w.c.entity.Name {
			continue
		}
		given[c.ScopeField()] = true
		for name := range c.Implicit {
			given[name] = true
		}
	}
	var ids []string
	for _, f := range w.c.entity.Fields {
		if len(apiNames(f, w.version())) < 2 || f.Optional || isServerManaged(f) || given[f.Name] || f.Writable == types.WritableNever {
			continue
		}
		if op == types.OpUpdate {
			if keptField(f) || f.Secret() {
				continue
			}
		} else if presetsDefault(f) {
			continue
		}
		ids = append(ids, f.Name)
	}
	return ids
}

// settle writes, in a fill after the read of stored and the checks of the permission and of If-Match, the choice
// between two values of one field: the one that is not the stored value is the change, and when both differ from it the
// write is refused (ST-SUP-RC20-OC73). again writes what the fill did with the decoded value before.
func (w *runtimeHandlerWriter) settle(v, decode string, again func()) {
	if !w.renamed() {
		return
	}
	if w.checksKept() {
		w.f("\t\tgiven := body\n")
	}
	w.f("\t\tif len(names.Disputed()) > 0 {\n\t\t\tsettled, refused, err := names.Settle(stored)\n\t\t\tif err != nil {\n\t\t\t\treturn idempotency.Response{}, err\n\t\t\t}\n")
	w.f("\t\t\tif len(refused) > 0 {\n\t\t\t\treturn idempotency.Response{}, &invalidRequest{problem: twoValues(refused), named: true}\n\t\t\t}\n")
	w.f("\t\t\tif %s, err = %s(settled); err != nil {\n\t\t\t\treturn idempotency.Response{}, err\n\t\t\t}\n", v, decode)
	if w.checksKept() {
		w.f("\t\t\tgiven = settled\n")
	}
	if again != nil {
		again()
	}
	w.f("\t\t}\n")
}

// givenBody is the body that the check of the kept fields reads in the fill of a write of a stored row.
func (w *runtimeHandlerWriter) givenBody() string {
	if w.renamed() {
		return "given"
	}
	return "body"
}

// sentBody is the body that the fingerprint of the idempotency key covers: the bytes that the client sent.
func (w *runtimeHandlerWriter) sentBody() string {
	if w.renamed() {
		return "sent"
	}
	return "body"
}

// twoValuesHelper is the problem of two different values of one field.
const twoValuesHelper = `// twoValues is the problem of a request that gives two different values for one field: one entry for each name, and no
// value (ST-SUP-RC20-OC73).
func twoValues(names []string) *ServiceError {
	refused := make([]ValidationError, len(names))
	for i, name := range names {
		refused[i] = ValidationError{Field: name, Message: apinames.Refusal}
	}
	return Validation(refused)
}
`

// renamedHelpers gives the helpers of runtime.go for a service whose API shows a field under another name than its ID:
// a problem then names the field as the request did.
func renamedHelpers(helpers string) string {
	for _, change := range [][2]string{
		{"type invalidRequest struct{ problem *ServiceError }", "type invalidRequest struct {\n\tproblem *ServiceError\n\t// named tells that the problem holds API names already, and not the IDs of the fields.\n\tnamed bool\n}"},
		{"\tcase errors.As(err, &invalid):\n", "\tcase errors.As(err, &invalid):\n\t\tfor i := range invalid.problem.ValidationErrors {\n\t\t\tif entry := &invalid.problem.ValidationErrors[i]; !invalid.named {\n\t\t\t\tentry.Field = apinames.Name(r.Context(), entry.Field)\n\t\t\t}\n\t\t}\n"},
		{"{{Field: o.Field, Message: o.Reason}}", "{{Field: apinames.Name(r.Context(), o.Field), Message: o.Reason}}"},
		{"\" has the same \"+o.Field+\",", "\" has the same \"+apinames.Name(r.Context(), o.Field)+\","},
	} {
		if strings.Count(helpers, change[0]) != 1 {
			panic(fmt.Sprintf("rest-api: the helpers hold %q %d times", change[0], strings.Count(helpers, change[0])))
		}
		helpers = strings.Replace(helpers, change[0], change[1], 1)
	}
	return helpers + twoValuesHelper
}

// nameMembers gives the schema the names of the API in place of the IDs. An old name is deprecated and says which name
// replaces it. An answer always gives each name of a required field, and a request gives one of them. A member with two names has no default, because the request check would write
// the default under the name that the body leaves out, beside the value under the other.
func nameMembers(schema *openAPISchema, e types.Entity, version int, request bool) {
	if !renamedInAPI(e, version) {
		return
	}
	held := map[string]openAPISchema{}
	for _, f := range e.Fields {
		if property, ok := schema.Properties[f.Name]; ok && gen.RenamedInAPI(f, version) {
			held[f.Name] = property
			delete(schema.Properties, f.Name)
		}
	}
	for _, f := range e.Fields {
		property, ok := held[f.Name]
		if !ok {
			continue
		}
		members := gen.APIMembers(f, version)
		if len(members) > 1 && property.Default != nil {
			property.Description = joinDescription(property.Description, fmt.Sprintf("The default is %v.", property.Default))
			property.Default, property.OtherDefault = nil, property.Default
		}
		if i := slices.Index(schema.Required, f.Name); i >= 0 {
			schema.Required = slices.Delete(slices.Clone(schema.Required), i, i+1)
			var oneOf []openAPISchema
			for _, member := range members {
				oneOf = append(oneOf, openAPISchema{Required: []string{member.Name}})
			}
			if request && len(members) > 1 {
				schema.AllOf = append(slices.Clone(schema.AllOf), openAPISchema{AnyOf: oneOf})
			} else {
				schema.Required = slices.Insert(schema.Required, i, apiNames(f, version)...)
			}
		}
		for _, member := range members {
			named := property
			if member.Old {
				named.Deprecated, named.OldNameOf = true, members[0].Name
				named.Description = joinDescription(property.Description, "An old name of "+members[0].Name+", which holds the same value. Use "+members[0].Name+".")
			}
			schema.Properties[member.Name] = named
		}
	}
}
