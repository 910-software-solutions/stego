package openapicontract

import (
	"net/http"
	"slices"
	"strings"

	"github.com/getkin/kin-openapi/openapi3"
)

// PartialUpload is the media type of the bytes that continue an upload (ST-SUP-RC20-OC67).
const PartialUpload = "application/partial-upload"

// uploadAddress ends the path of an upload that can continue, behind the path of its file.
const uploadAddress = "/uploads/{upload}"

// versionAddress ends the path of one version of a file, behind the path of its file.
const versionAddress = "/versions/{version}"

// uploadHeaders are the header parameters of an upload that can continue and of a download of a part.
var uploadHeaders = []string{"Upload-Complete", "Upload-Length", "Upload-Offset", "Range", "If-Range"}

// takeUploads takes each upload that can continue out of the document, with the ranges of the downloads of its file, and
// gives the path of each such file with the path of its uploads: a generated client continues an upload itself, and
// offers each file as one upload and one download.
func takeUploads(doc *openapi3.T) map[string]string {
	var out map[string]string
	for path, item := range doc.Paths.Map() {
		file, ok := strings.CutSuffix(path, uploadAddress)
		if !ok || item.Patch == nil || item.Patch.RequestBody == nil || item.Patch.RequestBody.Value == nil || !Binary(item.Patch.RequestBody.Value.Content) || item.Patch.RequestBody.Value.Content[PartialUpload] == nil {
			continue
		}
		of := doc.Paths.Value(file)
		if of == nil || of.Put == nil {
			continue
		}
		if out == nil {
			out = map[string]string{}
		}
		out[file] = path
		doc.Paths.Delete(path)
		operations := []*openapi3.Operation{of.Put, of.Get}
		if version := doc.Paths.Value(file + versionAddress); version != nil {
			operations = append(operations, version.Get)
		}
		for _, op := range operations {
			if op == nil {
				continue
			}
			op.Parameters = slices.DeleteFunc(slices.Clone(op.Parameters), func(p *openapi3.ParameterRef) bool {
				return p.Value != nil && p.Value.In == "header" && slices.Contains(uploadHeaders, http.CanonicalHeaderKey(p.Value.Name))
			})
			op.Responses.Delete("206")
			op.Responses.Delete("416")
		}
	}
	return out
}
