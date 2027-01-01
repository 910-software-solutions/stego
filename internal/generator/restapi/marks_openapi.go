package restapi

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/types"
)

// The trash and the archive in the OpenAPI document (ST-SUP-RC20-OC75).

// markProperties gives the members that an answer can add to the fields of a row of the entity for its marks.
func markProperties(e types.Entity, entities []types.Entity) map[string]openAPISchema {
	out := map[string]openAPISchema{}
	archive := e.Archive
	for _, f := range e.Fields {
		// A row of a child entity has only the archive of the row that it refers to: with that one in the trash it is not there.
		archive = archive || e.ResourceType == "" && f.Type == types.FieldTypeRef && slices.ContainsFunc(entities, func(to types.Entity) bool { return to.Name == f.To && to.Archive })
	}
	if e.Trash != nil {
		out["trash_time"] = openAPISchema{Type: "string", Format: "date-time", ReadOnly: true, Description: "The time at which the row went to the trash; only for a row in the trash"}
		if e.Trash.KeepFor != "" {
			out["purge_time"] = openAPISchema{Type: "string", Format: "date-time", ReadOnly: true, Description: "The time from which the row in the trash is deleted for good"}
		}
	}
	if archive {
		out["archive_time"] = openAPISchema{Type: "string", Format: "date-time", ReadOnly: true, Description: "The time at which the row was archived, which makes it read-only; only for an archived row"}
		out["archive_inherited"] = openAPISchema{Type: "boolean", ReadOnly: true, Description: "True when a row above this one was archived, and not this one: take that one out of the archive to change this one"}
	}
	return out
}

// restoreSchemaName is the name of the schema of the body of a restore of the collection.
func restoreSchemaName(c types.Collection) string {
	return collectionToPascalCase(c.Name) + "RestoreRequest"
}

// restoreSchema gives the schema of the body of a restore: a new value for each field of a unique rule, and for the
// rows below the row, or nil when the entity has no such field.
func restoreSchema(e types.Entity, relations command.Relations, kind string, version int) *openAPISchema {
	fields, below := relations.Renamable(e.Name)
	if len(fields) == 0 {
		return nil
	}
	values := func() map[string]openAPISchema {
		out := map[string]openAPISchema{}
		for _, f := range e.Fields {
			if slices.Contains(fields, f.Name) {
				property := fieldToOpenAPISchema(f)
				property.Nullable, property.Default = f.Optional, nil
				out[f.Name] = property
			}
		}
		return out
	}
	named := func(schema openAPISchema) openAPISchema {
		nameMembers(&schema, e, version, true)
		return schema
	}
	body := openAPISchema{Type: "object", Description: "New values for the fields of a unique rule, when another row has the old value now; a field that the body leaves out keeps its value", Properties: values(), Closed: true}
	body = named(body)
	if _, field := body.Properties["kind"]; !field {
		body.Properties["kind"] = openAPISchema{Type: "string", Enum: []string{kind}, Description: "The name of the entity; a body may leave it out."}
	}
	if below {
		row := named(openAPISchema{Type: "object", Properties: values(), Closed: true})
		row.Required = append([]string{"id"}, row.Required...)
		row.Properties["id"] = openAPISchema{Type: "string", Description: "The ID of a row below the restored one"}
		body.Properties["rows"] = openAPISchema{Type: "array", Items: &row, Description: fmt.Sprintf("New values for rows below the row, at most %d", maxRestoredRows)}
	}
	return &body
}

// maxRestoredRows is command.MaxRenamed of the runtime.
const maxRestoredRows = 1000

// markOperations gives the OpenAPI operations of the trash and the archive of a collection by their path, each with its
// method: parents are the parameters of the path, and list those of a list of the collection.
func markOperations(c types.Collection, e types.Entity, base, response string, parents, list []openAPIParam, restore *openAPISchema, keys *idempotencyHeader, entities []types.Entity, errorTypeBase string) map[string]map[string]openAPIOperation {
	out := map[string]map[string]openAPIOperation{}
	name, ref := collectionToPascalCase(c.Name), "#/components/schemas/"+e.WrittenName()
	row := rowSchema(ref)
	if response == "envelope" {
		row = envelopeResourceSchema(ref)
	}
	id := openAPIParam{Name: "id", In: "path", Required: true, Schema: openAPISchema{Type: "string"}}
	change := func(op types.Operation, verb, summary, description, conflict string) {
		operation := openAPIOperation{Summary: summary, OperationID: verb + name, Tags: []string{c.Name}, Parameters: append(slices.Clone(parents), id),
			Responses: map[string]openAPIResponse{"200": {Description: description, Content: jsonContent(row)},
				"404": {Description: "Not found: the row or a parent of the path is not there, or the caller may not do this to it"}}}
		if op == types.OpRestore && restore != nil {
			operation.RequestBody = &openAPIRequestBody{Content: jsonContent(openAPISchema{Ref: "#/components/schemas/" + restoreSchemaName(c)})}
		}
		operation = withVersion(operation, true, "The version of the row that the change was made on: the "+etagHeader+" of the last read or write of the row, such as \"7\".",
			"The version of the row, such as \"7\": the next change of the row sends it in "+ifMatchHeader)
		operation = erasable(keys.apply(revocationHeaders("post", operation), op), entities, []string{c.Entity}, errorTypeBase)
		taken := operation.Responses["409"]
		if taken.Description != "" {
			taken.Description += "; "
		}
		taken.Description += "Conflict, with the code " + conflict
		operation.Responses["409"] = taken
		out[base+"/{id}/"+string(op)] = map[string]openAPIOperation{"post": operation}
	}
	tree, above := "", ""
	if e.Tree != nil {
		tree, above = ", tree.not_empty when it has rows below it on which the service cannot tell the permission", " or a row above it"
	}
	page := func(op types.Operation, verb, mark, decided string) {
		params := slices.DeleteFunc(slices.Clone(list), func(p openAPIParam) bool { return p.Name == "orderBy" })
		answer := openAPISchema{Type: "array", Items: &row}
		if response == "envelope" {
			answer = openAPISchema{Type: "object", Properties: map[string]openAPISchema{"kind": {Type: "string"}, "size": {Type: "integer"}, "items": {Type: "array", Items: &row}, "next": {Type: "string"}}}
		}
		operation := openAPIOperation{Summary: "List the " + e.WrittenName() + " rows in the " + mark + " via " + c.Name, OperationID: verb + name, Tags: []string{c.Name},
			Parameters: append(slices.Clone(parents), params...),
			Responses:  map[string]openAPIResponse{"200": {Description: "One page of the rows that the caller may " + decided + ", the last one in the " + mark + " first", Content: jsonContent(answer)}}}
		if len(parents) > 0 {
			operation.Responses["404"] = openAPIResponse{Description: "Not found: a parent of the path is not there, or the caller may not read it"}
		}
		out[base+"/"+mark] = map[string]openAPIOperation{"get": revocationHeaders("get", operation)}
	}
	for _, op := range c.Operations {
		switch op {
		case types.OpTrash:
			large := ""
			if e.Tree != nil {
				large = ", tree.too_large when it has more rows below it than can go at once"
			}
			change(op, "trash", "Put a "+e.WrittenName()+" in the trash via "+c.Name, "The row, now in the trash: no other request finds it, or a row below it, until it is restored", "row.archived when a row above it is archived"+tree+large)
		case types.OpRestore:
			change(op, "restore", "Take a "+e.WrittenName()+" out of the trash via "+c.Name, "The row, as it was before the trash", "row.not_in_trash when it is not in the trash, row.archived when a row above it is archived, row.taken when rows below it have values that other rows have now, which the member rows of the problem names; or another row has a unique value of the row now, which the detail names")
		case types.OpArchive:
			change(op, "archive", "Put a "+e.WrittenName()+" in the archive via "+c.Name, "The row, now read-only and in no list that does not name it", "row.archived when it"+above+" is archived already"+tree)
		case types.OpUnarchive:
			change(op, "unarchive", "Take a "+e.WrittenName()+" out of the archive via "+c.Name, "The row, which can be changed again", "row.not_archived when it is not archived, row.archived when a row above it is")
		case types.OpListTrash:
			page(op, "listTrash", "trash", "restore")
		case types.OpListArchive:
			page(op, "listArchive", "archive", "list")
		}
	}
	return out
}

// meetsArchive tells whether a write of a row of the entity can meet an archived one: the row itself, or one that it
// refers to.
func meetsArchive(e types.Entity, entities []types.Entity) bool {
	return e.Archive || slices.ContainsFunc(e.Fields, func(f types.Field) bool {
		return f.Type == types.FieldTypeRef && slices.ContainsFunc(entities, func(to types.Entity) bool { return to.Name == f.To && to.Archive })
	})
}

// archivedConflict adds to a write of such an entity its 409 with the code row.archived. A delete takes an archived row.
func archivedConflict(method string, op openAPIOperation) openAPIOperation {
	text := "the code row.archived when the row, a row above it or one that it newly names is archived"
	if method == "delete" {
		text = "the code row.archived when a row above it is archived"
	}
	op.Responses = maps.Clone(op.Responses)
	conflict := op.Responses["409"]
	if conflict.Description == "" {
		conflict.Description = "Conflict: the row changed during the request, or, with " + text
	} else {
		conflict.Description = strings.TrimSuffix(conflict.Description, ".") + "; or, with " + text
	}
	op.Responses["409"] = conflict
	return op
}
