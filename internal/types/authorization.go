package types

import (
	"fmt"
	"strings"
)

// Authorization is the authorization setting of a declaration (ST-DECL-EN11): the provider that supplies the decision
// and relationship ports, the path of the service's own .zed schema in its source, the subject type that a request's
// identity maps to, and the subject type that a system principal acts as.
type Authorization struct {
	// Provider names the provider of the decision and relationship ports, such as spicedb.
	Provider string `yaml:"provider,omitempty" json:",omitempty"`
	// SchemaPath is the path of the .zed schema in the project folder, such as authz/schema.zed.
	SchemaPath string `yaml:"schema_path,omitempty" json:",omitempty"`
	// SubjectFromIdentity is the subject type of the schema that a request's verified identity maps to, such as user.
	SubjectFromIdentity string `yaml:"subject_from_identity,omitempty" json:",omitempty"`
	// SystemSubjectType is the subject type of the schema that a system principal acts as, such as service_account.
	// A declaration needs it when a slot binding runs as system.
	SystemSubjectType string `yaml:"system_subject_type,omitempty" json:",omitempty"`
}

// ShareGivenByNobody is the GivenBy of a share relation that nobody gives any more: the first of the two releases that
// take a share relation away (ST-DECL-INV133).
const ShareGivenByNobody = "none"

// Share is one relation of a row that a person can give to another person (ST-DECL-EN32).
type Share struct {
	// GivenBy is the permission of the resource type that gives the relation, decided on the row, or
	// ShareGivenByNobody.
	GivenBy string `yaml:"given_by"`
}

// Relationship is one relationship tuple that the generated code writes for an entity on create and removes on
// delete, through the outbox (ST-DECL-EN12): the relation under the entity's resource type, where the subject comes
// from, and the subject's type in the schema.
type Relationship struct {
	// Relation is the relation of the schema, under the resource type of the entity, such as owner.
	Relation string `yaml:"relation,omitempty" json:",omitempty"`
	// SubjectSource is field or caller: where the subject identifier comes from.
	SubjectSource string `yaml:"subject_source,omitempty" json:",omitempty"`
	// SubjectField is the field of the entity that holds the subject identifier, when the source is field.
	SubjectField string `yaml:"subject_field,omitempty" json:",omitempty"`
	// SubjectType is the type of the subject in the schema, such as user.
	SubjectType string `yaml:"subject_type,omitempty" json:",omitempty"`
}

// Subject sources of a relationship.
const (
	SubjectSourceField  = "field"
	SubjectSourceCaller = "caller"
)

// PermissionPublic is the value of an operation in Permissions that declares the operation public. A public
// operation needs a reason in PublicReasons.
const PermissionPublic = "public"

// EntityAuthorization holds what an entity states for authorization (part of ST-DECL-EN02): its resource type in
// the schema, the permission checked per operation, the reason for each public operation, the request fields
// passed to caveats and the relationships its rows write. It is inline in Entity.
type EntityAuthorization struct {
	// ResourceType is the type of the entity in the schema, such as document.
	ResourceType string `yaml:"resource_type,omitempty" json:",omitempty"`
	// Permissions maps each operation to the permission of the resource type that it checks, or to public.
	Permissions map[Operation]string `yaml:"permissions,omitempty" json:",omitempty"`
	// PublicReasons gives the reason for each operation that Permissions declares public.
	PublicReasons map[Operation]string `yaml:"public_reasons,omitempty" json:",omitempty"`
	// ContextFields are the request fields passed to caveats, such as request.ip. The name after request. is a
	// caveat parameter of the schema.
	ContextFields []string `yaml:"context_fields,omitempty" json:",omitempty"`
	// ExpectedCardinality is small or large; empty is large. A list of an entity of small expected cardinality reads
	// the rows that the provider's resource search gives; a large one pages the table and decides each page with one
	// batch evaluation (ST-DECL-EN02, ST-SUP-RP11-LC20).
	ExpectedCardinality string `yaml:"expected_cardinality,omitempty" json:",omitempty"`
	// Relationships are the tuples the generated code writes for each row.
	Relationships []Relationship `yaml:"relationships,omitempty" json:",omitempty"`
	// Shares maps each relation of the resource type that a person can give to another person, also to one outside the
	// tenant, to the permission of the row that gives it (ST-DECL-EN32).
	Shares map[string]Share `yaml:"shares,omitempty" json:",omitempty"`
	// References maps each field that refers to an entity with a resource type to the relation of the service's
	// schema that the runtime writes from this row to the referenced row, and the permission that a create and a move
	// decide on the referenced row (ST-DECL-EN02, ST-DECL-INV85).
	References map[string]Reference `yaml:"references,omitempty" json:",omitempty"`
}

// Reference is the relation and the permission of one reference to an entity with a resource type, named as the
// service's own schema names them (ST-DECL-EN02).
type Reference struct {
	Relation   string `yaml:"relation"`
	Permission string `yaml:"permission"`
	// Within is the field that this row and the referenced row must have equal, such as project_id for the sprint
	// of a ticket, or WithinNone for a reference across that ancestor on purpose; empty states no choice
	// (ST-DECL-EN02, ST-DECL-INV93, ST-DECL-Q42).
	Within string `yaml:"within,omitempty" json:",omitempty"`
	// Follows says that the row goes with the referenced row: a delete of that row deletes it too, and it is in the
	// trash and in the archive while that row is (ST-DECL-INV130).
	Follows bool `yaml:"follows,omitempty" json:",omitempty"`
	// AtMost is the most rows of the entity that name one row through this reference, a whole number from 1 to
	// MaxAtMost, or nil for no limit. A write that would make more is refused with 409 and the code reference.full; rows
	// that are there stay (ST-DECL-EN02, ST-DECL-INV127).
	AtMost *int `yaml:"at_most,omitempty" json:",omitempty"`
}

// MaxAtMost is the largest at_most of a reference: the count of one write reads at most this many rows.
const MaxAtMost = 10000

// Most gives the at_most of the reference, or 0 for no limit.
func (r Reference) Most() int {
	if r.AtMost == nil {
		return 0
	}
	return *r.AtMost
}

// MaxFollows is the most references with Follows in a row from an entity upwards (ST-DECL-INV130), so a statement that
// looks at the rows above a row reads at most as many.
const MaxFollows = 3

// WithinNone is the within of a reference that crosses its ancestor on purpose (ST-DECL-INV93).
const WithinNone = "none"

// WithinField gives the field that the reference is held within, or empty for no within and for WithinNone.
func (r Reference) WithinField() string {
	if r.Within == WithinNone {
		return ""
	}
	return r.Within
}

// The expected cardinalities of an entity (ST-DECL-EN02).
const (
	CardinalitySmall = "small"
	CardinalityLarge = "large"
)

// Principals that the fills of a slot binding run as.
const (
	RunsAsTenant = "tenant"
	RunsAsSystem = "system"
)

// TenantSystem is the tenant of an entity that has no tenant and is never exposed through a tenant request.
const TenantSystem = "system"

// SystemSubjectType is the one subject type that a system principal acts as: the authorization runtime calls every
// system principal service_account:<name> (ST-SUP-RP06-LC07).
const SystemSubjectType = "service_account"

// FloorMarkerType is the definition of the floor marker that the authorization generator adds to the schema it
// writes to the provider (ST-SUP-RP06-LC13), so the service's own schema does not define it.
const FloorMarkerType = "stego_floor"

// ServiceMarkPrefix is the type prefix of the definition that names the service in the schema that the authorization
// generator writes to the provider (ServiceMark), so the service's own schema defines no type with it. The runtime
// reads the served schema by the same prefix (authz.ServiceMarkPrefix of the runtime library).
const ServiceMarkPrefix = "stego_service/"

// ServiceMark gives the name of the one empty definition that names the service in its emitted schema by its permanent ID
// (ST-DECL-INV125), by which the migration job knows the SpiceDB of its own service (ST-SUP-RP14-LC21). A new name of
// the service does not change it. An ID has the form of a service name (ServiceNameForm), which has no underscore, so
// two IDs never give one mark. SpiceDB takes a type name of 3 to 64 lower-case letters, digits and underscores, so the
// mark is stego_service/s<ID with _ for ->, and stego_service/x_<letter> for an ID of one letter. authz.MarkedService of
// the runtime library is its inverse.
func ServiceMark(id string) (string, error) {
	if !ServiceNameForm.MatchString(id) {
		return "", fmt.Errorf("the service ID %q does not match %s", id, ServiceNameForm)
	}
	if len(id) == 1 {
		return ServiceMarkPrefix + "x_" + id, nil
	}
	return ServiceMarkPrefix + "s" + strings.ReplaceAll(id, "-", "_"), nil
}

// SlotAuthorization holds what a slot binding states for authorization (part of ST-DECL-EN05): the relations, as
// resource_type#relation, that its fills may write. It is inline in SlotDeclaration.
type SlotAuthorization struct {
	// RelationshipsWritten are the relations that a fill bound to the slot may write, as resource_type#relation.
	RelationshipsWritten []string `yaml:"relationships_written,omitempty" json:",omitempty"`
}
