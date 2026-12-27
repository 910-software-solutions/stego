package restapi

import (
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// personalID is what the OpenAPI document says of the ID of each actor of a feed (ST-SUP-RC20-OC70).
const personalID = "The ID of the subject, as the authorization of the service has it. It is personal data: it names one person or one program, and it can hold the identifier that the sign-in provider gave them"

// feedOperation describes GET {collection}/{id}/activity or GET {collection}/{id}/viewers of the collection
// (ST-SUP-RC20-OC70). parents are the path parameters of the ancestors. The viewers of an entity with Viewers after
// erasure also give the erased persons, and those of one with a file field that is no preview the latest download.
func feedOperation(c types.Collection, e types.Entity, op types.Operation, tag, pascal string, parents []openAPIParam) openAPIOperation {
	summary, name, kind := "Who created, changed and deleted "+c.Entity+" via "+c.Name+", the latest first", "activityOf"+pascal, c.Entity+"ActivityList"
	item, since := activityItemSchema(), "The time from which changes are kept: an earlier change is not in the list"
	if op == types.OpViewers {
		summary, name, kind = "Who viewed "+c.Entity+" via "+c.Name+", the latest view first", "viewersOf"+pascal, c.Entity+"ViewerList"
		item, since = viewerItemSchema(), "The time from which views are kept: a person whose latest view is earlier is not in the list"
	}
	most, least := 100.0, 1.0
	missing := "Not found: the row does not exist, or the caller does not hold the permission " + string(op) + " on it"
	var also []openAPIParam
	if op == types.OpViewers && slices.ContainsFunc(e.FileFields(), func(f types.Field) bool { return !f.Preview() }) {
		item.Properties["last_downloaded"] = openAPISchema{Type: "string", Format: "date-time", Description: "The latest time when the person downloaded a file of the row, which is also a view; absent when they downloaded none"}
	}
	if op == types.OpViewers && e.ViewersAfterErasure != "" {
		item.Properties["erased"] = openAPISchema{Type: "string", Format: "date-time", Description: "The time when the person was erased; there only with erased=true"}
		also = []openAPIParam{{Name: "erased", In: "query", Description: "true gives, in place of the others, the persons who were erased after they viewed the row, by ID; it needs a permission of its own for the whole tenant", Schema: openAPISchema{Type: "boolean", Default: false}}}
		missing += "; with erased=true, the permission for the erased viewers of the tenant"
	}
	return openAPIOperation{
		Summary:     summary,
		OperationID: name,
		Tags:        []string{tag},
		Parameters: append(append(slices.Clone(parents),
			openAPIParam{Name: "id", In: "path", Required: true, Schema: openAPISchema{Type: "string"}},
			openAPIParam{Name: "pageSize", In: "query", Description: "The most entries of the page; a larger number than 100 gives 100", Schema: openAPISchema{Type: "integer", Default: 50, Minimum: &least}},
			openAPIParam{Name: "cursor", In: "query", Description: "The next value of the previous page", Schema: openAPISchema{Type: "string"}}), also...),
		Responses: map[string]openAPIResponse{
			"200": {Description: "Successful response", Content: jsonContent(openAPISchema{
				Type: "object",
				Properties: map[string]openAPISchema{
					"kind":  {Type: "string", Enum: []string{kind}},
					"size":  {Type: "integer", Maximum: &most},
					"since": {Type: "string", Format: "date-time", Description: since},
					"next":  {Type: "string", Description: "The cursor of the next page; absent on the last page"},
					"items": {Type: "array", Items: &item},
				},
				Required: []string{"kind", "size", "since", "items"},
			})},
			"404": {Description: missing},
		},
	}
}

// actorSchema describes the actor of an entry: its type and its ID, with no name.
func actorSchema(description string) openAPISchema {
	return openAPISchema{Type: "object", Description: description,
		Properties: map[string]openAPISchema{
			"type": {Type: "string", Description: "The type of the subject, such as user or service_account"},
			"id":   {Type: "string", Description: personalID},
		},
		Required: []string{"type", "id"}}
}

// activityItemSchema describes an entry of the activity of a row (ST-SUP-RP05-LC18).
func activityItemSchema() openAPISchema {
	return openAPISchema{Type: "object",
		Properties: map[string]openAPISchema{
			"id":           {Type: "string", Description: "The ID of the entry"},
			"time":         {Type: "string", Format: "date-time"},
			"action":       {Type: "string", Enum: []string{"created", "updated", "deleted"}},
			"operation":    {Type: "string", Description: "The name of the operation, the command or the worker that made the change"},
			"actor":        actorSchema("Who made the change"),
			"on_behalf_of": actorSchema("The person for whom a program made the change; absent when the actor acted for itself"),
			"fields": {Type: "array", Items: &openAPISchema{Type: "string"},
				Description: "The names of the changed fields of an update, with no value; a change of a secret field is not named"},
		},
		Required: []string{"id", "time", "action", "operation", "actor"}}
}

// viewerItemSchema describes an entry of the viewers of a row (ST-SUP-RP11-LC28).
func viewerItemSchema() openAPISchema {
	return openAPISchema{Type: "object",
		Properties: map[string]openAPISchema{
			"actor":        actorSchema("Who viewed the row"),
			"first_viewed": {Type: "string", Format: "date-time", Description: "The time of the first view of the person that is kept"},
			"last_viewed":  {Type: "string", Format: "date-time", Description: "The time of the latest view, which can be up to 15 minutes early"},
		},
		Required: []string{"actor", "first_viewed", "last_viewed"}}
}
