package restapi

import (
	"context"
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
		read := document.Paths.Value("/api/todo/v1/todos/{id}").Get.Responses.Status(200).Value.Content["application/json"].Schema.Value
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
		row := document.Paths.Value("/api/todo/v1/todos/{id}").Get.Responses.Status(200).Value.Content["application/json"].Schema.Value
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
