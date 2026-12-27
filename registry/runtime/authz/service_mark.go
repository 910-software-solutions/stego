package authz

import (
	"context"
	"errors"
	"regexp"
	"strings"

	v1 "github.com/authzed/authzed-go/proto/authzed/api/v1"
	"github.com/authzed/spicedb/pkg/namespace"
	"github.com/authzed/spicedb/pkg/schemadsl/compiler"
	"github.com/authzed/spicedb/pkg/schemadsl/input"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The mark of a service (ST-SUP-RP14-LC21): the emitted schema of a service holds one empty definition with the type
// prefix ServiceMarkPrefix, which names the service by its permanent ID. WriteSchema of SpiceDB replaces the whole schema, so a job that
// writes to the SpiceDB of another service would remove the definitions of that service; by the mark the migration job
// knows whose SpiceDB it is before it writes.

// ServiceMarkPrefix is the type prefix of the definition that names the service of a schema.
const ServiceMarkPrefix = "stego_service/"

// markedID is the form of the ID of a service that a mark holds, with each hyphen as an underscore.
var markedID = regexp.MustCompile(`^[a-z][a-z0-9_]{0,61}[a-z0-9]$`)

// nameComment is the comment on a mark that gives the name of a service whose name is not its ID, for a person. It is
// text of another service, so nothing but the form of a service name is taken from it.
var nameComment = regexp.MustCompile(`^// Service name: ([a-z](?:[a-z0-9-]{0,61}[a-z0-9])?)$`)

// MarkedService gives the ID of the service that the mark names: stego_service/s<ID with _ for -> names a service whose
// ID has two characters or more, and stego_service/x_<letter> one whose ID is one letter. The ID of a service holds no
// underscore, so each mark has one ID. A mark of another form, such as one of a later STEGO, is its own ID, so it is
// never taken for the mark of a known service.
func MarkedService(mark string) string {
	form, ok := strings.CutPrefix(mark, ServiceMarkPrefix)
	if !ok {
		return mark
	}
	if letter, ok := strings.CutPrefix(form, "x_"); ok && len(letter) == 1 && letter[0] >= 'a' && letter[0] <= 'z' {
		return letter
	}
	if id, ok := strings.CutPrefix(form, "s"); ok && markedID.MatchString(id) {
		return strings.ReplaceAll(id, "_", "-")
	}
	return mark
}

// SchemaOwner tells whose schema a SpiceDB serves.
type SchemaOwner struct {
	// Empty tells that SpiceDB serves no schema, or one with no definition and no caveat.
	Empty bool
	// Marks are the definitions of the schema that name a service, in the order of the schema. A schema that a release
	// of STEGO wrote has one, and a schema from before the marks has none.
	Marks []ServiceMark
}

// ServiceMark is a definition of a served schema that names a service.
type ServiceMark struct {
	// Definition is the name of the definition, which alone tells whose schema it is (MarkedService).
	Definition string
	// Name is the name of the service that the comment on the definition gives a person, or empty when it gives none.
	// It decides nothing.
	Name string
}

// ErrServedSchema is the error of ReadSchemaOwner for a served schema that the schema compiler of this release does not
// read, so nobody can tell whose it is.
var ErrServedSchema = errors.New("authz: the schema that SpiceDB serves does not compile")

// ReadSchemaOwner reads the schema that SpiceDB serves on conn, with one ReadSchema call, and tells whose it is. Its
// error holds no provider text and no schema text.
func ReadSchemaOwner(ctx context.Context, conn grpc.ClientConnInterface) (SchemaOwner, error) {
	if conn == nil {
		return SchemaOwner{}, errors.New("authz: ReadSchemaOwner needs the SpiceDB connection")
	}
	response, err := v1.NewSchemaServiceClient(conn).ReadSchema(ctx, &v1.ReadSchemaRequest{})
	if status.Code(err) == codes.NotFound {
		return SchemaOwner{Empty: true}, nil
	}
	if err != nil {
		return SchemaOwner{}, spiceError("read the schema", err)
	}
	return schemaOwner(response.GetSchemaText())
}

// schemaOwner tells whose schema the text is, from its definitions and never from its comments, which give a name for a person
// only.
func schemaOwner(text string) (SchemaOwner, error) {
	if strings.TrimSpace(text) == "" {
		return SchemaOwner{Empty: true}, nil
	}
	compiled, err := compiler.Compile(compiler.InputSchema{Source: input.Source("schema"), SchemaString: text},
		compiler.AllowUnprefixedObjectType(), compiler.DisallowImportFlag())
	if err != nil {
		return SchemaOwner{}, ErrServedSchema
	}
	owner := SchemaOwner{Empty: len(compiled.ObjectDefinitions) == 0 && len(compiled.CaveatDefinitions) == 0}
	for _, definition := range compiled.ObjectDefinitions {
		if strings.HasPrefix(definition.GetName(), ServiceMarkPrefix) {
			mark := ServiceMark{Definition: definition.GetName()}
			// The last comment is the one on the line before the definition.
			if comments := namespace.GetComments(definition.GetMetadata()); len(comments) > 0 {
				if name := nameComment.FindStringSubmatch(comments[len(comments)-1]); name != nil {
					mark.Name = name[1]
				}
			}
			owner.Marks = append(owner.Marks, mark)
		}
	}
	return owner, nil
}
