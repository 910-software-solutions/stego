package restapi

import (
	"context"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// fileDocument generates the rest-api component of the todo declaration with the fields and gives its files, and its
// checked OpenAPI document.
func fileDocument(t *testing.T, fields ...types.Field) (map[string]string, *openapi3.T) {
	t.Helper()
	ctx := todoIdempotencyContext()
	ctx.Entities[0].Fields = append(slices.Clone(ctx.Entities[0].Fields), fields...)
	ctx.Entities[0].Permissions = map[types.Operation]string{types.OpUpload: "attach"}
	return contextDocument(t, ctx)
}

// contextDocument is fileDocument for a context.
func contextDocument(t *testing.T, ctx gen.Context) (map[string]string, *openapi3.T) {
	t.Helper()
	files, _, err := new(Generator).Generate(onRuntime(ctx))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]string{}
	for _, f := range files {
		out[f.Path] = string(f.Bytes())
	}
	document, err := openapi3.NewLoader().LoadFromData([]byte(out["internal/api/openapi.json"]))
	if err != nil {
		t.Fatal(err)
	}
	if err := document.Validate(context.Background()); err != nil {
		t.Fatal(err)
	}
	return out, document
}

// entitySchema gives the schema of the entity in the schema of one row of an answer, which adds the version of the row.
func entitySchema(row *openapi3.Schema) *openapi3.Schema {
	if len(row.AllOf) == 2 {
		return row.AllOf[0].Value
	}
	return row
}

func TestFileDocument(t *testing.T) {
	size := types.ByteSize{Bytes: 5 << 20, Whole: true, Text: "5MiB"}
	photo := types.Field{Name: "photo", Type: types.FieldTypeFile, MaxBytes: &size, MediaTypes: types.MediaTypes{"image/jpeg", "image/png"}, NameFrom: "title", Sensitivity: "pii"}
	t.Run("ST-SUP-RC20-OC63-T16 The OpenAPI document states the routes of a file with its types, its largest size and each refusal, and a write of the row marks it as set by the server", func(t *testing.T) {
		_, document := fileDocument(t, photo)
		item := document.Paths.Value("/api/todo/v1/todos/{id}/photo")
		if item == nil || item.Get == nil || item.Put == nil || len(item.Operations()) != 2 {
			t.Fatalf("the path of the photo has other operations than get and put: %+v", item)
		}
		if item.Put.OperationID != "uploadTodosPhoto" || item.Get.OperationID != "downloadTodosPhoto" {
			t.Errorf("the operations are %s and %s", item.Put.OperationID, item.Get.OperationID)
		}
		for name, content := range map[string]openapi3.Content{"the upload": item.Put.RequestBody.Value.Content, "the download": item.Get.Responses.Status(200).Value.Content} {
			if len(content) != 2 || content["image/jpeg"] == nil || content["image/png"] == nil {
				t.Errorf("%s has other types than the two of the field: %v", name, content)
				continue
			}
			schema := content["image/png"].Schema.Value
			if schema.Format != "binary" || schema.MaxLength == nil || *schema.MaxLength != 5<<20 {
				t.Errorf("%s states the format %q and the size %v", name, schema.Format, schema.MaxLength)
			}
		}
		for _, status := range []int{200, 201, 400, 404, 409, 411, 413, 415, 503} {
			if item.Put.Responses.Status(status) == nil {
				t.Errorf("the upload states no answer %d", status)
			}
		}
		for _, status := range []int{200, 304, 404, 503} {
			if item.Get.Responses.Status(status) == nil {
				t.Errorf("the download states no answer %d", status)
			}
		}
		// The row shows the file, and the server ignores one in a request of the row, as each member that it sets.
		read := entitySchema(document.Paths.Value("/api/todo/v1/todos/{id}").Get.Responses.Status(200).Value.Content["application/json"].Schema.Value)
		if read.Properties["photo"] == nil || !read.Properties["photo"].Value.ReadOnly {
			t.Errorf("the row does not show its photo as a read-only member")
		}
		for path, item := range document.Paths.Map() {
			for method, op := range item.Operations() {
				if op.RequestBody == nil || strings.HasSuffix(path, "/photo") {
					continue
				}
				body := op.RequestBody.Value.Content["application/json"].Schema.Value
				if p := body.Properties["photo"]; p != nil && p.Value.Extensions["x-output-only"] != true {
					t.Errorf("%s %s takes a photo", method, path)
				}
			}
		}
		// With any, the document names no type.
		_, document = fileDocument(t, types.Field{Name: "photo", Type: types.FieldTypeFile, MediaTypes: types.MediaTypes{types.MediaTypeAny}})
		put := document.Paths.Value("/api/todo/v1/todos/{id}/photo").Put
		if content := put.RequestBody.Value.Content; len(content) != 1 || content["*/*"] == nil || *content["*/*"].Schema.Value.MaxLength != 10<<20 {
			t.Errorf("an upload of any type states %v", content)
		}
	})
	t.Run("ST-SUP-RC20-OC74-T13 The OpenAPI document states the routes of the versions, the header that names one and its two refusals, and a field that keeps none adds no word of them", func(t *testing.T) {
		kept := photo
		kept.Versions = types.VersionsKeep
		files, document := fileDocument(t, kept)
		const base = "/api/todo/v1/todos/{id}/photo"
		list, one, put := document.Paths.Value(base+"/versions"), document.Paths.Value(base+"/versions/{version}"), document.Paths.Value(base).Put
		if list == nil || one == nil || len(list.Operations()) != 1 || len(one.Operations()) != 1 || list.Get == nil || one.Get == nil {
			t.Fatalf("the paths of the versions are %+v and %+v", list, one)
		}
		if list.Get.OperationID != "listTodosPhotoVersions" || one.Get.OperationID != "downloadTodosPhotoVersion" {
			t.Errorf("the operations are %s and %s", list.Get.OperationID, one.Get.OperationID)
		}
		if h := put.Parameters.GetByInAndName("header", "If-Match"); h == nil || h.Required {
			t.Errorf("the upload states the header %+v, want an optional If-Match", h)
		}
		for status, op := range map[int]*openapi3.Operation{412: put, 428: put, 304: one.Get, 404: one.Get, 503: one.Get, 400: list.Get} {
			if op.Responses.Status(status) == nil {
				t.Errorf("%s states no answer %d", op.OperationID, status)
			}
		}
		row := entitySchema(document.Paths.Value("/api/todo/v1/todos/{id}").Get.Responses.Status(200).Value.Content["application/json"].Schema.Value)
		if row.Properties["photo"].Value.Properties["version"] == nil {
			t.Error("the row does not show the number of its version")
		}
		handler := strings.Join(strings.Fields(files["internal/api/todos_handler.go"]), " ")
		if n := strings.Count(handler, "query.ServeVersions("); n != 1 {
			t.Errorf("the handler serves %d lists of versions", n)
		}
		files, document = fileDocument(t, photo)
		if h := document.Paths.Value(base).Put.Parameters.GetByInAndName("header", "If-Match"); h != nil {
			t.Errorf("an upload to a field that keeps no versions takes %+v", h)
		}
		for path, text := range files {
			for _, word := range []string{"/versions", "ServeVersions", "KeptFile", "file.version_", "IntoKept"} {
				if strings.Contains(text, word) {
					t.Errorf("%s holds %q for a field that keeps no versions", path, word)
				}
			}
		}
	})
	t.Run("ST-SUP-RC20-OC70-T23 The download of each file field that is no preview counts as a view when a collection serves the viewers, and the API document gives the latest download only then", func(t *testing.T) {
		no := false
		preview := types.Field{Name: "small", Type: types.FieldTypeFile, Sensitivity: "public", CountsAsView: &no}
		for name, c := range map[string]struct {
			viewers bool
			fields  []types.Field
			counted int
		}{
			"a photo and its preview":          {true, []types.Field{photo, preview}, 1},
			"a preview alone":                  {true, []types.Field{preview}, 0},
			"no collection serves the viewers": {false, []types.Field{photo, preview}, 0},
		} {
			ctx := todoIdempotencyContext()
			ctx.Entities[0].Fields = append(slices.Clone(ctx.Entities[0].Fields), c.fields...)
			ctx.Entities[0].Permissions = map[types.Operation]string{types.OpUpload: "attach", types.OpViewers: "see_viewers"}
			if c.viewers {
				ctx.Collections[0].Operations = append(slices.Clone(ctx.Collections[0].Operations), types.OpViewers)
			}
			generated, _, err := new(Generator).Generate(onRuntime(ctx))
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			counted, stated := 0, false
			for _, f := range generated {
				text := string(f.Bytes())
				if strings.HasSuffix(f.Path, ".go") {
					counted += strings.Count(text, "Viewed: ")
				} else if f.Path == "internal/api/openapi.json" {
					stated = strings.Contains(text, `"last_downloaded"`)
				}
			}
			if counted != c.counted || stated != (c.counted > 0) {
				t.Errorf("%s: %d downloads count as a view and the document states the latest one: %t, want %d", name, counted, stated, c.counted)
			}
		}
	})

	t.Run("ST-SUP-RC20-OC64-T14 The download of a field with counts_as_view: false is the one of a preview, and no other one is", func(t *testing.T) {
		no, yes := false, true
		for _, counts := range []*bool{nil, &yes, &no} {
			field := photo
			field.CountsAsView = counts
			ctx := todoIdempotencyContext()
			ctx.Entities[0].Fields = append(slices.Clone(ctx.Entities[0].Fields), field)
			ctx.Entities[0].Permissions = map[types.Operation]string{types.OpUpload: "attach"}
			if got := strings.Contains(handlerSource(t, ctx), "Preview: true,"); got != (counts == &no) {
				t.Errorf("counts_as_view %v makes a preview: %v", counts, got)
			}
		}
	})
	t.Run("ST-SUP-RP31-LC06-T15 Each answer with a file of a field with a scan holds the mark of the scan as a required member, and one of a field with no scan has no such member", func(t *testing.T) {
		scanned := photo
		scanned.Name, scanned.Scan = "scanned", &types.FileScan{Provider: types.ScanClamAV}
		_, document := fileDocument(t, photo, scanned)
		row := entitySchema(document.Paths.Value("/api/todo/v1/todos/{id}").Get.Responses.Status(200).Value.Content["application/json"].Schema.Value)
		upload := func(name string) *openapi3.Schema {
			return document.Paths.Value("/api/todo/v1/todos/{id}/" + name).Put.Responses.Status(201).Value.Content["application/json"].Schema.Value
		}
		for where, s := range map[string]*openapi3.Schema{"the row": row.Properties["scanned"].Value, "the upload": upload("scanned")} {
			if !slices.Contains(s.Required, "scan") || s.Properties["scan"] == nil || !slices.Equal(s.Properties["scan"].Value.Enum, []any{"none", "passed", "too_large"}) {
				t.Errorf("%s has the members %v and requires %v", where, s.Properties, s.Required)
			}
		}
		for where, s := range map[string]*openapi3.Schema{"the row": row.Properties["photo"].Value, "the upload": upload("photo")} {
			if s.Properties["scan"] != nil {
				t.Errorf("%s of a field with no scan has a mark", where)
			}
		}
	})
	t.Run("ST-SUP-RC20-OC74-T19 A file field with a new name has each of its routes by both names, the old ones deprecated, and both reach the one field", func(t *testing.T) {
		renamed := photo
		renamed.Label, renamed.OldNames, renamed.Outside, renamed.Versions = "picture", []types.OldName{{Name: "photo", LastVersion: 1}}, true, types.VersionsKeep
		_, document := fileDocument(t, renamed)
		ids := map[string]string{}
		for path, item := range document.Paths.Map() {
			for method, operation := range item.Operations() {
				if other, taken := ids[operation.OperationID]; taken {
					t.Errorf("%s %s and %s have the operation %s", method, path, other, operation.OperationID)
				}
				ids[operation.OperationID] = method + " " + path
			}
		}
		// The routes of one name, with the method of the handler that serves each.
		entity := types.Entity{Name: "Todo", Fields: []types.Field{renamed}, EntityAuthorization: types.EntityAuthorization{Permissions: map[types.Operation]string{types.OpUpload: "attach"}}}
		collection := types.Collection{Name: "todos", Entity: "Todo", Operations: []types.Operation{types.OpRead}}
		served := func(name string) map[string]string {
			out := map[string]string{}
			for _, route := range fileHTTPRoutes(gen.Context{}, collection, entity, "/todos") {
				if method, end, ok := strings.Cut(route.pattern(), " /todos/{id}/"+name); ok {
					out[method+" "+end] = route.handler
				}
			}
			return out
		}
		current, old := served("picture"), served("photo")
		if len(current) < 7 || !maps.Equal(current, old) {
			t.Errorf("the new name has the routes %v and the old name %v", current, old)
		}
		// An old name that only the earlier version has stands at the base path of that version.
		both := gen.Context{BasePath: "/api/todo/v2", EarlierVersions: []types.EarlierVersion{{Version: 1}}}
		for _, route := range fileHTTPRoutes(both, collection, entity, "/todos") {
			if old := strings.Contains(route.path, "/photo"); old != strings.HasPrefix(route.path, "/api/todo/v1/") || old != (route.last == 1) {
				t.Errorf("the route %s has the last version %d", route.pattern(), route.last)
			}
		}
		for _, end := range []string{"", "/versions", "/versions/{version}", uploadAddress} {
			now, before := document.Paths.Value("/api/todo/v1/todos/{id}/picture"+end), document.Paths.Value("/api/todo/v1/todos/{id}/photo"+end)
			if now == nil || before == nil || len(now.Operations()) != len(before.Operations()) {
				t.Errorf("the document does not give %q by both names", end)
				continue
			}
			for method, operation := range before.Operations() {
				if !operation.Deprecated || now.Operations()[method].Deprecated {
					t.Errorf("%s %q: the old name is not the deprecated one", method, end)
				}
			}
		}
	})
	t.Run("ST-SUP-RC20-OC63-T21 The API document gives the most bytes that the scanner checks and the types that may be larger, and the refusals of the object storage for a field with large files only", func(t *testing.T) {
		large, small := photo, photo
		large.Name, large.Outside, large.MaxBytes, large.Scan = "large", true, &types.ByteSize{Text: "5GiB", Bytes: 5 << 30, Whole: true}, &types.FileScan{Provider: types.ScanClamAV, TooLarge: types.TooLargeVideo}
		large.MediaTypes = types.MediaTypes{"image/png", "video/mp4", "video/quicktime"}
		small.Name, small.Outside = "small", true
		_, document := fileDocument(t, large, small)
		text := func(field, address string, status int) string {
			operation := document.Paths.Value("/api/todo/v1/todos/{id}/" + field + address)
			if address != "" {
				return *operation.Patch.Responses.Status(status).Value.Description
			}
			return *operation.Put.Responses.Status(status).Value.Description
		}
		for _, word := range []string{"file.not_scannable", "2097152000 bytes", "video/mp4 or video/quicktime", "5368709120 bytes"} {
			if !strings.Contains(text("large", "", 413), word) {
				t.Errorf("the refusal of a large file does not say %s: %s", word, text("large", "", 413))
			}
		}
		if most := *document.Paths.Value("/api/todo/v1/todos/{id}/large").Put.RequestBody.Value.Content["video/mp4"].Schema.Value.MaxLength; most != 5<<30 {
			t.Errorf("an upload states %d bytes", most)
		}
		for _, address := range []string{"", uploadAddress} {
			if !strings.Contains(text("large", address, 503), "file.unavailable") || strings.Contains(text("small", address, 503), "file.unavailable") {
				t.Errorf("the answers 503 at %q are %q and %q", address, text("large", address, 503), text("small", address, 503))
			}
		}
		if strings.Contains(text("small", "", 413), "file.not_scannable") {
			t.Error("a field with no scan states a limit of a scanner")
		}
	})
	t.Run("ST-SUP-RC20-OC77-T03 The files and the activity of a row are served at the old address of its entity too, with the operations at the old one deprecated", func(t *testing.T) {
		ctx := todoIdempotencyContext()
		outside := photo
		outside.Outside = true
		e, c := &ctx.Entities[0], &ctx.Collections[0]
		e.Fields = append(slices.Clone(e.Fields), outside)
		e.Label, e.OldNames, c.EntityLabel = "Task", []types.OldName{{Name: e.Name, LastVersion: 1}}, "Task"
		e.Permissions = map[types.Operation]string{types.OpUpload: "attach", types.OpActivity: "audit"}
		c.Operations = append(slices.Clone(c.Operations), types.OpActivity)
		files, document := contextDocument(t, ctx)
		for end, methods := range map[string]string{"/photo": "GET PUT", "/photo/uploads/{upload}": "DELETE HEAD PATCH", "/activity": "GET"} {
			now, old := document.Paths.Value("/api/todo/v1/tasks/{id}"+end), document.Paths.Value("/api/todo/v1/todos/{id}"+end)
			if now == nil || old == nil {
				t.Errorf("%s is at the present address %v and at the old one %v", end, now != nil, old != nil)
				continue
			}
			for _, method := range strings.Fields(methods) {
				if a, b := now.GetOperation(method), old.GetOperation(method); a == nil || b == nil || a.Deprecated || !b.Deprecated || a.OperationID == b.OperationID {
					t.Errorf("%s %s is not one operation at each address, the old one deprecated", method, end)
				}
				if route := fmt.Sprintf("{Old: %q, New: %q,", method+" /api/todo/v1/todos/{id}"+end, "/api/todo/v1/tasks/{id}"+end); method != "HEAD" && !strings.Contains(files["internal/api/old_addresses.go"], route) {
					t.Errorf("the door has no route %s", route)
				}
			}
		}
	})

	t.Run("ST-SUP-RC20-OC63-T17 The handler decides an upload on the permission upload and a download on the permission read, and a personal file or a personal name makes the download personal", func(t *testing.T) {
		public := photo
		public.Sensitivity = "public"
		for _, c := range []struct {
			name     string
			field    types.Field
			title    string
			personal string
		}{
			{"a personal file", photo, "", "true"},
			{"a public file with a public name", public, "", "false"},
			{"a public file with a personal name", public, "pii", "true"},
		} {
			ctx := todoIdempotencyContext()
			ctx.Entities[0].Fields = append(slices.Clone(ctx.Entities[0].Fields), c.field)
			for i := range ctx.Entities[0].Fields {
				if ctx.Entities[0].Fields[i].Name == "title" {
					ctx.Entities[0].Fields[i].Sensitivity = c.title
				}
			}
			ctx.Entities[0].Permissions = map[types.Operation]string{types.OpUpload: "attach"}
			source := handlerSource(t, ctx)
			for _, want := range []string{`Permission: "attach",`, "Personal: " + c.personal + ","} {
				if !strings.Contains(source, want) {
					t.Errorf("%s: the handler holds no %s", c.name, want)
				}
			}
		}
	})
}

// handlerSource gives the generated handler of the todos with single spaces.
func handlerSource(t *testing.T, ctx gen.Context) string {
	t.Helper()
	files, _, err := new(Generator).Generate(onRuntime(ctx))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f.Path == "internal/api/todos_handler.go" {
			return strings.Join(strings.Fields(string(f.Bytes())), " ")
		}
	}
	t.Fatal("no handler of the todos")
	return ""
}
