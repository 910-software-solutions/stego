package openapicontract

import (
	"fmt"
	"regexp"
	"slices"

	"github.com/getkin/kin-openapi/openapi3"
)

// File is what an operation says of the bytes of a file that its body or its answer is: the media types, in their order,
// and the most bytes (ST-SUP-RC24-OC18, ST-SUP-RC06-OC13).
type File struct {
	Types []string `json:"types"`
	Bytes int64    `json:"bytes"`
}

// maxFileBytes is the most bytes of a file that a client sends or takes.
const maxFileBytes = 1 << 30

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
