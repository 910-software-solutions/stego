package restapi

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/gosdk"
	"github.com/910-software-solutions/stego/internal/generator/typescriptsdk"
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
	return ctx
}

func TestOldNames(t *testing.T) {
	ctx := renamedContext()
	files := crudFiles(t, ctx)
	type schema struct {
		Required   []string `json:"required"`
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
	t.Run("ST-SUP-RC20-OC73-T04 The document gives both names, marks the old one deprecated and requires the present one, and the request check takes either", func(t *testing.T) {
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
			if !slices.Contains(s.Required, "subject") || slices.Contains(s.Required, "title") {
				t.Errorf("%s requires %v", name, s.Required)
			}
			if c, ok := checked[name]; ok != (name != "Todo") || slices.Contains(c.Required, "subject") {
				t.Errorf("the request check of %s requires %v, so it refuses a body with the old name", name, c.Required)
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
	t.Run("ST-SUP-RC20-OC73-T04 The next major version of the API holds the present name only", func(t *testing.T) {
		next := renamedContext()
		next.BasePath = "/api/v2"
		text := string(crudFiles(t, next)["api/openapi.json"])
		if strings.Contains(text, "x-stego-old-name-of") || !strings.Contains(text, `"subject"`) {
			t.Error("the document of the next major version holds an old name, or not the present one")
		}
	})
	t.Run("ST-SUP-RC20-OC73-T04 The Go and the TypeScript client take the document", func(t *testing.T) {
		input := gen.Context{ModuleName: "example.com/sdk", OutDirName: "out", OutputNamespace: "sdk", ServiceName: "crud", ComponentConfig: map[string]any{}, ServiceOpenAPI: files["api/openapi.json"]}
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
