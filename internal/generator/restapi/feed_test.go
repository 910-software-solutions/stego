package restapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// TestFeedGeneration checks the generated routes of who changed and who viewed a row (ST-SUP-RC20-OC70).
func TestFeedGeneration(t *testing.T) {
	t.Run("ST-SUP-RC20-OC70-T12 The OpenAPI document describes both routes with their parameters and entries, and says that the ID of an actor is personal data", func(t *testing.T) {
		var document struct {
			Paths map[string]map[string]struct {
				OperationID string `json:"operationId"`
				Parameters  []struct {
					Name   string        `json:"name"`
					In     string        `json:"in"`
					Schema openAPISchema `json:"schema"`
				} `json:"parameters"`
				Responses map[string]struct {
					Content map[string]openAPIMediaType `json:"content"`
				} `json:"responses"`
			} `json:"paths"`
		}
		ctx := crudContext()
		if err := json.Unmarshal(crudFiles(t, ctx)["api/openapi.json"], &document); err != nil {
			t.Fatal(err)
		}
		base := "/api/v1/folders/{folder_id}/racks/{rack_id}/cards/{card_id}/marks/{id}"
		ids := map[string]bool{}
		for path, want := range map[string]struct {
			id, kind string
			members  []string
		}{
			base + "/activity": {"activityOfCardMarks", "MarkActivityList", []string{"action", "actor", "fields", "id", "on_behalf_of", "operation", "time"}},
			base + "/viewers":  {"viewersOfCardMarks", "MarkViewerList", []string{"actor", "first_viewed", "last_viewed"}},
		} {
			operation, ok := document.Paths[path]["get"]
			if !ok || len(document.Paths[path]) != 1 || operation.OperationID != want.id {
				t.Fatalf("the document describes %s as %+v, want one get %s", path, document.Paths[path], want.id)
			}
			var parents, query []string
			for _, p := range operation.Parameters {
				switch p.In {
				case "path":
					parents = append(parents, p.Name)
				case "query":
					query = append(query, p.Name)
				}
			}
			if !slices.Equal(parents, []string{"folder_id", "rack_id", "card_id", "id"}) || !slices.Equal(query, []string{"pageSize", "cursor"}) {
				t.Errorf("%s has the path parameters %v and the query parameters %v", path, parents, query)
			}
			for _, status := range []string{"200", "400", "404"} {
				if _, ok := operation.Responses[status]; !ok {
					t.Errorf("%s describes no answer %s", path, status)
				}
			}
			body := operation.Responses["200"].Content["application/json"].Schema
			if !slices.Equal(body.Properties["kind"].Enum, []string{want.kind}) || body.Properties["since"].Format != "date-time" || body.Properties["next"].Type != "string" || body.Properties["items"].Items == nil {
				t.Fatalf("%s answers %+v, want the envelope of %s", path, body, want.kind)
			}
			item := body.Properties["items"].Items
			var members []string
			for name := range item.Properties {
				members = append(members, name)
			}
			slices.Sort(members)
			if !slices.Equal(members, want.members) {
				t.Errorf("an entry of %s has the members %v, want %v", path, members, want.members)
			}
			if id := item.Properties["actor"].Properties["id"]; !strings.Contains(id.Description, "personal data") {
				t.Errorf("the ID of the actor of %s is described as %q, want that it is personal data", path, id.Description)
			}
		}
		for path, item := range document.Paths {
			for method, operation := range item {
				if ids[operation.OperationID] {
					t.Errorf("%s %s has the operation ID %s of another operation", method, path, operation.OperationID)
				}
				ids[operation.OperationID] = true
			}
		}
		// The viewers of an entity with viewers_after_erasure take one parameter more, and an entry can hold its time.
		erased := crudContext()
		afterDelete(&erased)
		if err := json.Unmarshal(crudFiles(t, erased)["api/openapi.json"], &document); err != nil {
			t.Fatal(err)
		}
		for path, want := range map[string]bool{base + "/viewers": true, base + "/activity": false} {
			operation := document.Paths[path]["get"]
			taken := slices.ContainsFunc(operation.Parameters, func(p struct {
				Name   string        `json:"name"`
				In     string        `json:"in"`
				Schema openAPISchema `json:"schema"`
			}) bool {
				return p.Name == "erased" && p.In == "query" && p.Schema.Type == "boolean"
			})
			_, member := operation.Responses["200"].Content["application/json"].Schema.Properties["items"].Items.Properties["erased"]
			if taken != want || member != want {
				t.Errorf("%s takes erased: %t, and an entry can hold it: %t, want both %t", path, taken, member, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T13 Generation refuses a feed with no permission or a public one, and the activity of a deleted row with no service-level resource", func(t *testing.T) {
		mark := func(c *gen.Context) *types.Entity {
			return &c.Entities[slices.IndexFunc(c.Entities, func(e types.Entity) bool { return e.Name == "Mark" })]
		}
		for name, refused := range map[string]struct {
			change func(*gen.Context)
			want   string
		}{
			"an activity with no permission": {func(c *gen.Context) { delete(mark(c).Permissions, types.OpActivity) }, "never public"},
			"a public activity":              {func(c *gen.Context) { mark(c).Permissions[types.OpActivity] = types.PermissionPublic }, "never public"},
			"viewers with no permission":     {func(c *gen.Context) { delete(mark(c).Permissions, types.OpViewers) }, "never public"},
			"public viewers":                 {func(c *gen.Context) { mark(c).Permissions[types.OpViewers] = types.PermissionPublic }, "never public"},

			"an activity of a deleted row with no tenant provisioning": {func(c *gen.Context) { mark(c).ActivityAfterDelete = "see_deleted" }, "ST-SUP-RC29-OC01"},
			"erased viewers with no tenant provisioning":               {func(c *gen.Context) { mark(c).ViewersAfterErasure = "see_erased" }, "ST-SUP-RC29-OC01"},
		} {
			c := crudContext()
			refused.change(&c)
			if files, _, err := new(Generator).Generate(c); err == nil || files != nil || !strings.Contains(err.Error(), refused.want) {
				t.Errorf("%s: generation gave %d files and %v, want a refusal with %q", name, len(files), err, refused.want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T25 An activity names no field that STEGO fills or filled: none with value_from, and none with the name or the permanent ID created_by or updated_by that keeps its old values", func(t *testing.T) {
		c := crudContext()
		mark := &c.Entities[slices.IndexFunc(c.Entities, func(e types.Entity) bool { return e.Name == "Mark" })]
		kept := func(name, label string) types.Field {
			return types.Field{Name: name, Label: label, Type: types.FieldTypeString, Default: "", Writable: types.WritableNever}
		}
		mark.Fields = append(mark.Fields, kept("created_by", ""), kept("updated_by", "editor"), kept("old_author", "created_by"),
			types.Field{Name: "created_by_id", Type: types.FieldTypeString, Optional: true, ValueFrom: types.ValueFromCallerID},
			types.Field{Name: "updated_by_id", Type: types.FieldTypeString, Optional: true, ValueFrom: types.ValueFromLastCallerID},
			types.Field{Name: "made_by", Type: types.FieldTypeString})
		var fields []string
		for _, content := range crudFiles(t, c) {
			_, feed, ok := strings.Cut(string(content), "query.NewFeed(data.EntityMarkView(), ")
			if !ok {
				continue
			}
			_, feed, _ = strings.Cut(feed, "[]query.FeedField{")
			line, _, _ := strings.Cut(feed, "\n")
			for _, part := range strings.Split(line, `Column: "`)[1:] {
				column, _, _ := strings.Cut(part, `"`)
				fields = append(fields, column)
			}
		}
		if want := []string{"card_id", "label", "note", "made_by"}; !slices.Equal(fields, want) {
			t.Errorf("the activity of a mark can name the fields %v, want %v", fields, want)
		}
	})

	t.Run("ST-SUP-RC20-OC70-T14 A service that declares neither operation gets no route, no feed and no record of a view", func(t *testing.T) {
		c := crudContext()
		for i := range c.Collections {
			c.Collections[i].Operations = slices.DeleteFunc(slices.Clone(c.Collections[i].Operations), func(op types.Operation) bool {
				return op == types.OpActivity || op == types.OpViewers
			})
		}
		for name, source := range crudFiles(t, c) {
			for _, held := range []string{"RecordView", "query.Feed", "mustFeed", "ReadActivity", "ReadViewers", "/activity", "/viewers"} {
				if strings.Contains(string(source), held) {
					t.Errorf("%s holds %s", name, held)
				}
			}
		}
		// With the viewers of Book served, each read of a Book records a view, also in the collection with no viewers,
		// and a read of another entity records none.
		files := crudFiles(t, crudContext())
		for name, want := range map[string]bool{"api/folder_books_handler.go": true, "api/books_handler.go": true, "api/orders_handler.go": false, "api/customers_handler.go": false} {
			if got := strings.Contains(string(files[name]), "RecordView"); got != want {
				t.Errorf("%s records a view: %t, want %t", name, got, want)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC70-T16 The generated code builds for a collection that serves only a read, only the activity or only the viewers", func(t *testing.T) {
		c := crudContext()
		c.SlotBindings = slices.DeleteFunc(c.SlotBindings, func(b types.SlotDeclaration) bool { return b.Collection != "orders" })
		only := map[string][]types.Operation{"books": {types.OpRead}, "folder-books": {types.OpViewers}, "red-events": {types.OpActivity, types.OpViewers},
			"folder-racks": {types.OpRead}, "rack-cards": {types.OpRead}, "card-marks": {types.OpActivity}, "folders": {types.OpRead}, "invoices": {types.OpList}, "orders": {types.OpCreate}}
		c.Collections = slices.DeleteFunc(c.Collections, func(collection types.Collection) bool { return only[collection.Name] == nil })
		for i := range c.Collections {
			c.Collections[i].Operations, c.Collections[i].Patchable, c.Collections[i].UpsertKey = only[c.Collections[i].Name], nil, nil
		}
		if len(c.Collections) != len(only) {
			t.Fatalf("the test service has %d collections, want %d", len(c.Collections), len(only))
		}
		p := newCrudProject(t, c, crudFiles(t, c))
		p.mustGo("vet", "-trimpath", "./out/...")
	})

	t.Run("ST-SUP-RC20-OC70-T17 Generation refuses a feed whose route another collection has too", func(t *testing.T) {
		for _, op := range []types.Operation{types.OpActivity, types.OpViewers} {
			c := crudContext()
			for i := range c.Entities {
				if c.Entities[i].Name == "Folder" {
					c.Entities[i].Permissions[op] = "see"
				}
			}
			for i := range c.Collections {
				if c.Collections[i].Name == "folders" {
					c.Collections[i].Operations = append(slices.Clone(c.Collections[i].Operations), op)
				}
			}
			if _, _, err := new(Generator).Generate(c); err != nil {
				t.Fatalf("the feed %s of the folders is refused: %v", op, err)
			}
			for i := range c.Collections {
				if c.Collections[i].Name == "folder-quotas" {
					c.Collections[i].PathPrefix = "/folders/{folder_id}/" + string(op)
				}
			}
			if files, _, err := new(Generator).Generate(c); err == nil || files != nil || !strings.Contains(err.Error(), "conflicting route") {
				t.Errorf("a list on the route of the feed %s gave %d files and %v, want a refusal of the route", op, len(files), err)
			}
		}
	})
}
