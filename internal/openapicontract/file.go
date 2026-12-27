package openapicontract

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"

	"github.com/910-software-solutions/stego/internal/gen"
)

// File is what an operation says of the bytes of a file that its body or its answer is: the media types, in their order,
// and the most bytes (ST-SUP-RC24-OC18, ST-SUP-RC06-OC13).
type File struct {
	Types []string `json:"types"`
	Bytes int64    `json:"bytes"`
}

// maxFileBytes is the most bytes of a file that a client sends or takes.
const maxFileBytes = 5 << 30

// AnyMediaType is the one range that a file may have in place of its media types.
const AnyMediaType = "*/*"

// mediaType is a plain media type with no parameter.
var mediaType = regexp.MustCompile(`^[a-z0-9][a-z0-9!#$&^_.+-]{0,63}/[a-z0-9][a-z0-9!#$&^_.+-]{0,63}$`)

// Binary tells whether each media type of the content is the bytes of a file: a text of the format binary.
func Binary(content openapi3.Content) bool {
	for _, media := range content {
		if media == nil || media.Schema == nil || media.Schema.Value == nil || !media.Schema.Value.Type.Is("string") || media.Schema.Value.Format != "binary" {
			return false
		}
	}
	return len(content) > 0
}

// FileOf gives the file that a body or an answer of the content is, or nil for content that is no file. Each media type
// of a file must be a plain name, or the one range */*, and state its most bytes as maxLength.
func FileOf(content openapi3.Content) (*File, error) {
	if !Binary(content) {
		return nil, nil
	}
	out := &File{}
	for name, media := range content {
		most := media.Schema.Value.MaxLength
		if most == nil || *most < 1 || *most > maxFileBytes || out.Bytes != 0 && out.Bytes != int64(*most) || !mediaType.MatchString(name) && (name != AnyMediaType || len(content) != 1) {
			return nil, fmt.Errorf("the SDK takes a file only with plain media types, or */* alone, and one maxLength of at most %d bytes", int64(maxFileBytes))
		}
		out.Types, out.Bytes = append(out.Types, name), int64(*most)
	}
	slices.Sort(out.Types)
	return out, nil
}

// CommandBody gives the JSON body of an operation whose request body is content, and whether the operation takes that JSON
// only in the part request of multipart/form-data, as a command with files of a STEGO service does. It gives nil for a
// body with no JSON.
func CommandBody(content openapi3.Content) (body *openapi3.MediaType, formOnly bool) {
	if body = content["application/json"]; body != nil {
		return body, false
	}
	form := content["multipart/form-data"]
	if form == nil || form.Schema == nil || form.Schema.Value == nil || form.Schema.Value.Properties["request"] == nil {
		return nil, false
	}
	return &openapi3.MediaType{Schema: form.Schema.Value.Properties["request"]}, true
}

// FileRoute is one route of an API whose request body or answer is larger than JSON: an upload, a download, or a
// command that takes files with its JSON.
type FileRoute struct {
	Method, Path string
	// Parts tells that the route is a command with files, which takes multipart/form-data.
	Parts bool
	// Types and Bytes are the media types and the most bytes of the body of a PUT, or of the answer of a GET.
	Types []string
	Bytes int64
	// Uploads is, for a file whose upload can continue, the end of the address of an upload behind the path of the file;
	// the route of the PATCH of such an address has it empty.
	Uploads string `json:",omitempty"`
}

// FileRoutes gives the routes with files of the OpenAPI document data, which name names in a fault, by their path and
// their method.
func FileRoutes(name string, data []byte) ([]FileRoute, error) {
	doc, uploads, err := LoadUploads(gen.Context{ComponentConfig: map[string]any{"document": name}, Inputs: map[string][]byte{name: data}})
	if err != nil {
		return nil, err
	}
	var out []FileRoute
	for path, item := range doc.Paths.Map() {
		for method, op := range item.Operations() {
			if op.RequestBody != nil {
				if op.RequestBody.Value.Content["multipart/form-data"] != nil {
					out = append(out, FileRoute{Method: method, Path: path, Parts: true})
				}
				file, err := FileOf(op.RequestBody.Value.Content)
				if err != nil {
					return nil, err
				}
				if file != nil {
					out = append(out, FileRoute{Method: method, Path: path, Types: file.Types, Bytes: file.Bytes, Uploads: strings.TrimPrefix(uploads[path], path)})
					if address := uploads[path]; address != "" {
						out = append(out, FileRoute{Method: "PATCH", Path: address, Types: []string{PartialUpload}, Bytes: file.Bytes})
					}
				}
			}
			if ok := op.Responses.Value("200"); method == "GET" && ok != nil {
				file, err := FileOf(ok.Value.Content)
				if err != nil {
					return nil, err
				}
				if file != nil {
					out = append(out, FileRoute{Method: method, Path: path, Types: file.Types, Bytes: file.Bytes, Uploads: strings.TrimPrefix(uploads[path], path)})
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b FileRoute) int { return strings.Compare(a.Path+" "+a.Method, b.Path+" "+b.Method) })
	return out, nil
}
