package restapi

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
	"github.com/910-software-solutions/stego/internal/openapicontract"
	"github.com/910-software-solutions/stego/internal/types"
)

// renamedContext is crudContext with a new name for a field of each kind that a handler treats in its own way. Each
// has its ID as its old name, except the summary of a Memo, whose API shows the new name only.
func renamedContext() gen.Context {
	ctx := crudContext()
	names := map[string]map[string]string{
		"Todo":    {"title": "subject", "meta": "details", "tally": "total"},
		"Ticket":  {"title": "subject", "sku": "article", "state": "phase", "meta": "details", "due_at": "deadline", "pin": "door_code"},
		"Meeting": {"starts_at": "begins_at", "ends_at": "finishes_at", "seats": "places", "noted_at": "written_at", "code": "number"},
		"Event":   {"source": "origin", "note": "remark"},
		"Book":    {"folder_id": "shelf_id"},
		"Setting": {"name": "label", "value": "content"},
		"Quota":   {"amount": "most"},
		"Memo":    {"body": "content", "summary": "abstract", "title": "heading"},
		"Invoice": {"folder_id": "account_id"},
		"Mark":    {"label": "caption"},
	}
	for i, e := range ctx.Entities {
		for j, f := range e.Fields {
			if label, ok := names[e.Name][f.Name]; ok {
				ctx.Entities[i].Fields[j].Label = label
				if f.Name != "summary" {
					ctx.Entities[i].Fields[j].OldNames = []types.OldName{{Name: f.Name, LastVersion: 1}}
				}
			}
		}
	}
	for i, e := range ctx.Entities {
		if label := map[string]string{"Rack": "Stand", "Mark": "Sign", "Event": "Entry"}[e.Name]; label != "" {
			ctx.Entities[i].Label, ctx.Entities[i].OldNames = label, []types.OldName{{Name: e.Name, LastVersion: 1}}
			for j, c := range ctx.Collections {
				if c.Entity == e.Name {
					ctx.Collections[j].EntityLabel = label
				}
			}
		}
	}
	return ctx
}

func TestOldNames(t *testing.T) {
	ctx := renamedContext()
	files := crudFiles(t, ctx)
	type schema struct {
		Required []string `json:"required"`
		AllOf    []struct {
			AnyOf []struct {
				Required []string `json:"required"`
			} `json:"anyOf"`
		} `json:"allOf"`
		Properties map[string]struct {
			Deprecated bool   `json:"deprecated"`
			OldNameOf  string `json:"x-stego-old-name-of"`
			Default    any    `json:"default"`
		} `json:"properties"`
	}
	read := func(t *testing.T, data []byte) map[string]schema {
		t.Helper()
		var document struct {
			Components struct {
				Schemas map[string]schema `json:"schemas"`
			} `json:"components"`
		}
		if err := json.Unmarshal(data, &document); err != nil {
			t.Fatal(err)
		}
		return document.Components.Schemas
	}
	t.Run("ST-SUP-RC20-OC73-T04 The document gives both names, marks the old one deprecated and asks a request for one of them, and the request check takes either", func(t *testing.T) {
		request, err := validationDocument(files["api/openapi.json"])
		if err != nil {
			t.Fatal(err)
		}
		schemas, checked := read(t, files["api/openapi.json"]), read(t, request)
		for _, name := range []string{"Todo", "TodoCreateRequest"} {
			s := schemas[name]
			if old := s.Properties["title"]; !old.Deprecated || old.OldNameOf != "subject" || s.Properties["subject"].Deprecated {
				t.Errorf("%s holds title as %+v and subject as %+v", name, old, s.Properties["subject"])
			}
			if answer := name == "Todo"; slices.Contains(s.Required, "subject") != answer || slices.Contains(s.Required, "title") != answer || (len(s.AllOf) == 1 && fmt.Sprint(s.AllOf[0].AnyOf) == "[{[subject]} {[title]}]") == answer {
				t.Errorf("%s requires %v and %+v: an answer gives both names, and a request one of them", name, s.Required, s.AllOf)
			}
			if c, ok := checked[name]; ok != (name != "Todo") || len(c.AllOf) != 0 {
				t.Errorf("the request check of %s requires %v, and the handler gives the better problem", name, c.AllOf)
			}
		}
		if s := schemas["Memo"]; s.Properties["abstract"].Deprecated {
			t.Error("a new name is deprecated")
		} else if _, shown := s.Properties["summary"]; shown {
			t.Error("the document holds an ID that is no name of the API")
		}
		if d := schemas["MeetingCreateRequest"].Properties; d["places"].Default != nil || d["seats"].Default != nil {
			t.Error("a member with two names has a default, which the request check writes beside the other name")
		}
	})
	t.Run("ST-SUP-RC20-OC76-T02 The document gives each address of a collection, the old ones deprecated, and an address with no name of the entity keeps the old kind", func(t *testing.T) {
		entities, collections := collectionEntities(ctx)
		for name, want := range map[string]string{
			"card-marks": "[{/folders/{folder_id}/stands/{rack_id}/cards/{card_id}/signs Sign} {/folders/{folder_id}/stands/{rack_id}/cards/{card_id}/marks Mark} {/folders/{folder_id}/racks/{rack_id}/cards/{card_id}/signs Sign} {/folders/{folder_id}/racks/{rack_id}/cards/{card_id}/marks Mark}]",
			"rack-cards": "[{/folders/{folder_id}/stands/{rack_id}/cards Card} {/folders/{folder_id}/racks/{rack_id}/cards Card}]",
		} {
			for _, c := range ctx.Collections {
				if c.Name != name {
					continue
				}
				got, err := collectionAddresses(c, collections, entities, 1)
				if err != nil || fmt.Sprint(got) != want {
					t.Errorf("the addresses of %s are %v, %v", name, got, err)
				}
			}
		}
		for _, c := range ctx.Collections {
			if c.Entity != "Event" {
				continue
			}
			if got, err := collectionAddresses(c, collections, entities, 1); err != nil || len(got) != 1 || got[0].kind != "Event" {
				t.Errorf("the addresses of %s, which has a path_prefix, are %v, %v", c.Name, got, err)
			}
		}
		var document struct {
			Paths map[string]map[string]struct {
				Deprecated bool `json:"deprecated"`
			} `json:"paths"`
		}
		if err := json.Unmarshal(files["api/openapi.json"], &document); err != nil {
			t.Fatal(err)
		}
		if old, now := document.Paths["/api/v1/folders/{folder_id}/racks"], document.Paths["/api/v1/folders/{folder_id}/stands"]; !old["get"].Deprecated || now["get"].Deprecated || len(old) != len(now) || len(now) == 0 {
			t.Errorf("the document holds the old address as %+v and the present one as %+v", old, now)
		}
		schemas := read(t, files["api/openapi.json"])
		if _, held := schemas["RackCreateRequest"]; !held {
			t.Error("the document has no schema of a create with the old kind")
		}
		clash := renamedContext()
		clash.Entities = append(clash.Entities, types.Entity{Name: "Blade", Fields: clash.Entities[0].Fields, EntityAuthorization: clash.Entities[0].EntityAuthorization})
		clash.Collections = append(clash.Collections, types.Collection{Name: "blades", Entity: "Blade", Operations: []types.Operation{types.OpRead}, PathPrefix: "/folders/{folder_id}/racks"})
		if _, _, err := new(Generator).Generate(clash); err == nil || !strings.Contains(err.Error(), "which an old name of an entity still serves") {
			t.Errorf("a collection at the old address of another one gives %v", err)
		}
	})
	t.Run("ST-SUP-RC20-OC73-T04 ST-SUP-RC20-OC76-T02 The next major version of the API holds the present name only", func(t *testing.T) {
		next := renamedContext()
		next.BasePath = "/api/v2"
		text := string(crudFiles(t, next)["api/openapi.json"])
		if strings.Contains(text, "x-stego-old-") || strings.Contains(text, "/racks") || !strings.Contains(text, `"subject"`) {
			t.Error("the document of the next major version holds an old name, or not the present one")
		}
	})
	t.Run("ST-SUP-RC20-OC73-T04 ST-SUP-RC20-OC76-T02 The Go and the TypeScript client take the document, with the present addresses and the first operation IDs", func(t *testing.T) {
		input := gen.Context{ModuleName: "example.com/sdk", OutDirName: "out", OutputNamespace: "sdk", ServiceName: "crud", ComponentConfig: map[string]any{}, ServiceOpenAPI: files["api/openapi.json"]}
		doc, err := openapicontract.Load(input)
		if err != nil {
			t.Fatal(err)
		}
		if doc.Paths.Value("/api/v1/folders/{folder_id}/racks") != nil || doc.Paths.Value("/api/v1/folders/{folder_id}/stands").Post.OperationID != "createFolderRacks" || !slices.Contains(doc.Components.Schemas["TodoCreateRequest"].Value.Required, "subject") {
			t.Error("a client gets an old address, another operation ID or no required present name")
		}
		if _, _, err := new(gosdk.Generator).Generate(input); err != nil {
			t.Errorf("the Go client: %v", err)
		}
		if _, _, err := new(typescriptsdk.Generator).Generate(input); err != nil {
			t.Errorf("the TypeScript client: %v", err)
		}
	})
	t.Run("ST-SUP-RC20-OC73-T01 The handlers of a service with a new name for a field of each kind compile, and a service with none gets no code for it", func(t *testing.T) {
		for name, data := range crudFiles(t, crudContext()) {
			if strings.HasSuffix(name, ".go") && strings.Contains(string(data), "apinames") {
				t.Errorf("%s of a service with no new name reads names", name)
			}
		}
		p := newCrudProject(t, ctx, files)
		p.mustGo("vet", "-trimpath", "./out/api/...")
	})
}
