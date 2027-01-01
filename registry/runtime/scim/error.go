package scim

import (
	"encoding/json"
	"net/http"
	"strconv"
)

// ContentType is the media type of each request and answer (RFC 7644, section 3.1).
const ContentType = "application/scim+json"

// The URNs of the messages and the schemas.
const (
	ErrorSchema  = "urn:ietf:params:scim:api:messages:2.0:Error"
	ListSchema   = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	PatchSchema  = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	UserSchema   = "urn:ietf:params:scim:schemas:core:2.0:User"
	GroupSchema  = "urn:ietf:params:scim:schemas:core:2.0:Group"
	configSchema = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	typeSchema   = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

// The values of scimType (RFC 7644, table 9) that this package gives, and Uniqueness and TooMany, which a caller gives.
const (
	InvalidFilter = "invalidFilter"
	InvalidPath   = "invalidPath"
	InvalidSyntax = "invalidSyntax"
	InvalidValue  = "invalidValue"
	NoTarget      = "noTarget"
	Mutability    = "mutability"
	Uniqueness    = "uniqueness"
	TooMany       = "tooMany"
)

// Error is a refusal of a request. Detail is for the administrator of the directory: it names an attribute and never a
// value of the request, which can be the name of a person.
type Error struct {
	Status   int
	ScimType string
	Detail   string
}

func (e *Error) Error() string { return "scim: " + e.Detail }

func refuse(scimType, detail string) error {
	return &Error{Status: http.StatusBadRequest, ScimType: scimType, Detail: detail}
}

// MarshalJSON gives the body of the answer. The status is a text there (RFC 7644, section 3.12).
func (e *Error) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		Schemas  []string `json:"schemas"`
		Status   string   `json:"status"`
		ScimType string   `json:"scimType,omitempty"`
		Detail   string   `json:"detail,omitempty"`
	}{[]string{ErrorSchema}, strconv.Itoa(e.Status), e.ScimType, e.Detail})
}
