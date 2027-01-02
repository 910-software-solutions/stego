package types

import (
	"fmt"
	"maps"
	"slices"
	"sort"
	"time"

	"gopkg.in/yaml.v3"
)

// FieldType enumerates the primitive and stego-specific field types.
type FieldType string

const (
	FieldTypeString    FieldType = "string"
	FieldTypeInt32     FieldType = "int32"
	FieldTypeInt64     FieldType = "int64"
	FieldTypeFloat     FieldType = "float"
	FieldTypeDouble    FieldType = "double"
	FieldTypeBool      FieldType = "bool"
	FieldTypeBytes     FieldType = "bytes"
	FieldTypeTimestamp FieldType = "timestamp"
	FieldTypeEnum      FieldType = "enum"
	FieldTypeRef       FieldType = "ref"
	FieldTypeJsonb     FieldType = "jsonb"
	// FieldTypeMoney is an amount in integer minor units with the ISO 4217 currency that the field names
	// (ST-VO61, ST-DECL-INV26).
	FieldTypeMoney FieldType = "money"
	// FieldTypeFile is a binary content that has its own upload and download route and is never in a JSON body
	// (ST-DECL-EN03, ST-DECL-INV116).
	FieldTypeFile FieldType = "file"
)

// ValidFieldTypes is the set of all valid FieldType values.
var ValidFieldTypes = map[FieldType]bool{
	FieldTypeString:    true,
	FieldTypeInt32:     true,
	FieldTypeInt64:     true,
	FieldTypeFloat:     true,
	FieldTypeDouble:    true,
	FieldTypeBool:      true,
	FieldTypeBytes:     true,
	FieldTypeTimestamp: true,
	FieldTypeEnum:      true,
	FieldTypeRef:       true,
	FieldTypeJsonb:     true,
	FieldTypeMoney:     true,
	FieldTypeFile:      true,
}

// Operation enumerates the CRUD+ operations.
type Operation string

const (
	OpCreate Operation = "create"
	OpRead   Operation = "read"
	OpUpdate Operation = "update"
	OpDelete Operation = "delete"
	OpList   Operation = "list"
	OpUpsert Operation = "upsert"
	OpPatch  Operation = "patch"
	// The reads of a collection over an entity that declares a tree (TreeOperations, ST-DECL-INV118).
	OpChildren Operation = "children"
	OpPath     Operation = "path"
	OpSize     Operation = "size"
	OpShared   Operation = "shared"
	// The operations of a collection over an entity whose rows can go to the trash or the archive (MarkOperations,
	// ST-DECL-INV128).
	OpTrash       Operation = "trash"
	OpRestore     Operation = "restore"
	OpListTrash   Operation = "list_trash"
	OpArchive     Operation = "archive"
	OpUnarchive   Operation = "unarchive"
	OpListArchive Operation = "list_archive"
	// OpActivity serves who created, changed and deleted a row, and OpViewers who viewed it and when they last did
	// (ST-DECL-EN04, ST-SUP-RC20-OC70).
	OpActivity Operation = "activity"
	OpViewers  Operation = "viewers"
	// OpUpload is the operation of the upload routes of the file fields of an entity. It has a permission as each other
	// operation, and no collection lists it: a file field has its upload route by itself (ST-DECL-EN02).
	OpUpload Operation = "upload"
)

// ValidOperations is the set of all valid Operation values.
var ValidOperations = map[Operation]bool{
	OpCreate: true,
	OpRead:   true,
	OpUpdate: true,
	OpDelete: true,
	OpList:   true,
	OpUpsert: true,
	OpPatch:  true,

	OpChildren:    true,
	OpPath:        true,
	OpSize:        true,
	OpShared:      true,
	OpTrash:       true,
	OpRestore:     true,
	OpListTrash:   true,
	OpArchive:     true,
	OpUnarchive:   true,
	OpListArchive: true,
	OpActivity:    true,
	OpViewers:     true,
}

// OldName is an earlier name of a field in the API, and the last major version of the API that serves it.
type OldName struct {
	Name        string `yaml:"name"`
	LastVersion int    `yaml:"last_version"`
}

// Field represents a single field within an entity definition.
type Field struct {
	Name string `yaml:"name"`
	// ID is the permanent ID of the field as the author wrote it, or empty when it is the name. Reading puts the ID in
	// Name, and in Label the written name when it is another (ST-DECL-EN03, ST-DECL-INV125).
	ID    string `yaml:"id,omitempty" json:"-"`
	Label string `yaml:"-" json:"-"`
	// OldNames are the earlier names of the field that the API still serves, each up to and with its last major version
	// (ST-SUP-RC20-OC73). They change nothing that is stored.
	OldNames        []OldName `yaml:"old_names,omitempty" json:"-"`
	Type            FieldType `yaml:"type"`
	MinLength       *int      `yaml:"min_length,omitempty"`
	MaxLength       *int      `yaml:"max_length,omitempty"`
	Pattern         string    `yaml:"pattern,omitempty"`
	Min             *float64  `yaml:"min,omitempty"`
	Max             *float64  `yaml:"max,omitempty"`
	Unique          bool      `yaml:"unique,omitempty"`
	UniqueComposite []string  `yaml:"unique_composite,omitempty"`
	UniqueWhenLive  bool      `yaml:"unique_when_live,omitempty"`
	Optional        bool      `yaml:"optional,omitempty"`
	Default         any       `yaml:"default,omitempty"`
	Values          []string  `yaml:"values,omitempty"`
	Computed        bool      `yaml:"computed,omitempty"`
	FilledBy        string    `yaml:"filled_by,omitempty"`
	To              string    `yaml:"to,omitempty"` // for ref type
	Unobserved      *string   `yaml:"unobserved,omitempty"`
	Deleting        *string   `yaml:"deleting,omitempty" json:"Deleting,omitempty"`
	// Sensitivity is public, pii or secret (ST-DECL-EN03). Omitted means public.
	Sensitivity string `yaml:"sensitivity,omitempty" json:"Sensitivity,omitempty"`
	// CompareOnly marks a secret string field that the service only checks and never reads back, such as a PIN or a
	// recovery code: it is stored as an Argon2id hash. Omitted means readable: the field is sealed at rest
	// (ST-DECL-EN03 field Compare only, decision ST-DECL-Q44).
	CompareOnly bool `yaml:"compare_only,omitempty" json:"CompareOnly,omitempty"`
	// Currency is the ISO 4217 code of a field of type money (ST-DECL-INV26).
	Currency string `yaml:"currency,omitempty" json:"Currency,omitempty"`
	// ClientSet marks a timestamp field whose value the client sets, such as a due date: the server does not
	// manage it (ST-SUP-RC20-OC17), and the generated code checks that it is an RFC 3339 time and keeps it in UTC.
	// Omitted means server-managed. The Product owner decided ST-DECL-Q16 on 2026-11-14.
	ClientSet bool `yaml:"client_set,omitempty" json:"ClientSet,omitempty"`
	// Writable is always, create or never: which collection writes may set the field (ST-DECL-EN03, ST-DECL-Q45
	// (a)). create lets only a create set it; never lets no collection write set it, and a create stores its
	// default. Omitted means always. A command or a worker may change the field in each case.
	Writable string `yaml:"writable,omitempty" json:"Writable,omitempty"`
	// ValueFrom is, on a string field that holds the subject ID of a caller, caller_id for the caller of the create, which
	// no later write changes, or last_caller_id for the caller of the latest write. No client value sets it (ST-DECL-EN03,
	// ST-DECL-INV119). Empty means no such source.
	ValueFrom string `yaml:"value_from,omitempty" json:"ValueFrom,omitempty"`
	// Attempts limits the wrong checks of a compare-only secret field: the runtime counts each check of the field
	// before it verifies the value, and fails each check at the limit (ST-DECL-EN03, ST-DECL-INV104, decision
	// ST-SUP-Q185 (a), security review of PR #451, H1). Nil is no limit.
	Attempts *FieldAttempts `yaml:"attempts,omitempty" json:"Attempts,omitempty"`
	// Searchable tells, for a string field, whether a list searches and orders the field, so that its table has a
	// search index on it (ST-DECL-EN03, ST-DECL-INV109, decision ST-DECL-Q50). Nil is the default: a field whose
	// max_length can pass SearchIndexBytes in UTF-8 is not searchable, and every other string field is. The
	// declaration may set false on any string field, and true only on one whose max_length cannot pass the limit.
	// On a ref field, true puts the ref in the search of a list for equality, with a search index; nil and false
	// leave it out (SearchedRef, decision ST-SUP-Q242 (a)).
	// Generation also sets true on the field before a relax with the item searchable, whose step drops the search
	// index (types.SchemaChange.RelaxedFrom).
	Searchable *bool `yaml:"searchable,omitempty" json:"Searchable,omitempty"`
	// MaxBytes is, for a file field only, the most bytes of the file, 10 MiB when omitted, MediaTypes the media types that
	// an upload may have, or any alone, and NameFrom the string field of the entity that gives the file name of a
	// download (ST-DECL-EN03, ST-DECL-INV116).
	MaxBytes   *ByteSize  `yaml:"max_bytes,omitempty" json:"MaxBytes,omitempty"`
	MediaTypes MediaTypes `yaml:"media_types,omitempty" json:"MediaTypes,omitempty"`
	NameFrom   string     `yaml:"name_from,omitempty" json:"NameFrom,omitempty"`
	// Versions is, for a file field only, VersionsKeep for a field that keeps each version of its file, or empty for one
	// whose file is written once (ST-DECL-EN03).
	Versions string `yaml:"versions,omitempty" json:"Versions,omitempty"`
	// Scan is, for a file field only, the provider that checks each file before anyone reads it, or nil for none
	// (ST-DECL-EN03, ST-SUP-RP31-LC06).
	Scan *FileScan `yaml:"scan,omitempty" json:"Scan,omitempty"`
	// Outside tells that the service keeps its files in object storage (files.object_storage), so an upload of the file
	// can continue and a download can take a range (ST-SUP-RC20-OC67). The declaration states it for the service.
	Outside bool `yaml:"-" json:"-"`
	// CountsAsView is false for a file field that holds a preview, for a file field only: a download of it is no view of
	// the row, and is recorded only when the file is personal data. Nil means true (ST-DECL-INV116).
	CountsAsView *bool `yaml:"counts_as_view,omitempty" json:"CountsAsView,omitempty"`
	// Format is, for a string field only, file_name: the runtime refuses a value that is not a safe name of a file
	// (ST-DECL-EN03).
	Format string `yaml:"format,omitempty" json:"Format,omitempty"`
	// SensitivityOmitted tells that the declaration states no sensitivity of a file field, which then is pii.
	SensitivityOmitted bool `yaml:"-" json:"-"`
	// Column is the stored column of the field when it is not Name: the column of the type after the last retype of the
	// field (gen.RetypeColumn), or the sealed column after its seal (gen.SealColumn). The API keeps Name
	// (ST-GEN-UC12-R04). The declaration never sets it.
	Column string `yaml:"-" json:"Column,omitempty"`
	// SealedFrom is the clear column of a readable secret whose seal step is open: from its expand step to its
	// contract step the field is in two columns, the clear one, which a release before writes, and Column, its
	// sealed column <column>_sealed (ST-SUP-RC01-OC49). The declaration never sets it.
	// SealChange is the ID of the seal change of the field while SealedFrom is set: the runtime takes the clear column
	// again only while the checkpoint row of that change is there (ST-SUP-RP10-LC49; security review of PR #459, L1).
	SealChange string `yaml:"-" json:"SealChange,omitempty"`
	SealedFrom string `yaml:"-" json:"SealedFrom,omitempty"`
	// ClearStored marks a field of sensitivity secret that a generator before postgres-adapter 6.13.0 stored in
	// clear, in a column of its type with its CHECKs: the stored shape before a seal from secret (walkthrough 13,
	// W13-B1). The declaration never sets it.
	ClearStored bool `yaml:"-" json:"ClearStored,omitempty"`
	// HeldMin and HeldMax are the bounds of int32 that the API and the check of each command hold on an int64 field
	// that an open retype from int32 widens, where its own bounds are wider (gen.HeldBounds, ST-DECL-Q48): the column
	// of the release before cannot hold a wider value. The table does not read them. The declaration never sets them.
	HeldMin *float64 `yaml:"-" json:"HeldMin,omitempty"`
	HeldMax *float64 `yaml:"-" json:"HeldMax,omitempty"`
	// LastVersion is the last major version of the API that shows the field, and 0 for a field that the current version
	// shows (ST-DECL-INV129). The stored field stays, for that version, until a schema change drops it.
	LastVersion int `yaml:"last_version,omitempty" json:"LastVersion,omitempty"`
}

// FieldAttempts is the limit of wrong checks of a compare-only secret field (ST-DECL-EN03 Attempts), from 1 to 100
// (ST-DECL-INV104), and UnlockAfter, the window after the last charge in which a count decays, so a row at its limit
// opens again: a Go duration from 1m to 24h in whole seconds, or empty for no decay (decisions ST-SUP-Q205 (c) and
// ST-SUP-Q207 (a)).
type FieldAttempts struct {
	Limit       int    `yaml:"limit" json:"Limit"`
	UnlockAfter string `yaml:"unlock_after,omitempty" json:"UnlockAfter,omitempty"`
}

// UnlockAfterDuration gives the window of the decay: 0, no decay, when UnlockAfter is empty, and else its parsed value,
// or an error for a text that is not a Go duration.
func (a FieldAttempts) UnlockAfterDuration() (time.Duration, error) {
	if a.UnlockAfter == "" {
		return 0, nil
	}
	return time.ParseDuration(a.UnlockAfter)
}

// EntityEvents is the event fields of an entity (ST-DECL-EN02 Events, ST-DECL-INV105, decision ST-SUP-Q184 (c)): the
// fields that each change event of the entity carries, in order, the reason of each pii field among them, and the
// version, which is 1 when it is omitted.
type EntityEvents struct {
	Fields     []string          `yaml:"fields" json:"Fields"`
	Version    *int              `yaml:"version,omitempty" json:"Version,omitempty"`
	PIIReasons map[string]string `yaml:"pii_reasons,omitempty" json:"PIIReasons,omitempty"`
}

// EventVersion gives the version of the event fields: Version, or 1 when it is omitted.
func (e *EntityEvents) EventVersion() int {
	if e == nil || e.Version == nil {
		return 1
	}
	return *e.Version
}

// ServerTimestampNames are the timestamp field names that always hold a time the server sets: the time a row was
// created or last changed. A declaration cannot mark them client_set (ST-DECL-Q16).
var ServerTimestampNames = map[string]bool{"created_at": true, "updated_at": true, "created_time": true, "updated_time": true}

// ClientSetTime tells whether the field is a timestamp that the client sets (ST-DECL-Q16), not one that the server
// manages (ST-SUP-RC20-OC17).
func (f Field) ClientSetTime() bool {
	return f.ClientSet && f.Type == FieldTypeTimestamp && !f.Computed && !ServerTimestampNames[f.Name]
}

// The values of the writable setting of a field (ST-DECL-EN03).
const (
	WritableAlways = "always"
	WritableCreate = "create"
	WritableNever  = "never"
)

// WritableValues are the values of the writable setting of a field, in the order a fault lists them.
var WritableValues = []string{WritableAlways, WritableCreate, WritableNever}

// ValueFromCallerID is the value_from of a field that a create fills with the subject ID of the caller, and
// ValueFromLastCallerID that of a field that a create and each later write of the row fill with it
// (ST-DECL-INV119).
const (
	ValueFromCallerID     = "caller_id"
	ValueFromLastCallerID = "last_caller_id"
)

// ValueFromValues are the values of the value_from setting of a field.
var ValueFromValues = []string{ValueFromCallerID, ValueFromLastCallerID}

// FromCaller tells whether the field holds the subject ID of a caller: that of the create, or that of the latest write
// (ST-DECL-INV119).
func (f Field) FromCaller() bool { return f.ValueFrom == ValueFromCallerID || f.FromLastCaller() }

// FromLastCaller tells whether the field holds the subject ID of the caller of the latest write.
func (f Field) FromLastCaller() bool { return f.ValueFrom == ValueFromLastCallerID }

// Kept tells whether a collection write takes no value of a client for the field of a stored row: its writable setting is
// create or never, so an update, an upsert of a stored row and a patch refuse another value (ST-SUP-RC20-OC44 to
// ST-SUP-RC20-OC46), or it holds the subject ID of a caller, which only the runtime sets (ST-DECL-INV119).
func (f Field) Kept() bool {
	return f.Writable == WritableCreate || f.Writable == WritableNever || f.FromCaller()
}

// Public tells whether the field is of the sensitivity public: written public, or with no sensitivity, which means the
// same (ST-DECL-EN03, decision ST-DECL-Q46 (a)). A list searches and orders a public field, and its table has a search
// index on it.
func (f Field) Public() bool { return f.Sensitivity == "" || f.Sensitivity == "public" }

// SearchIndexBytes is the size in bytes of the longest value of a string field that a search index takes (decision
// ST-DECL-Q50): a PostgreSQL b-tree entry holds at most about 2700 bytes, so 2000 bytes leave room for the tenant
// column and the entry header. UTF8Bytes is the most bytes of one character in UTF-8.
const (
	SearchIndexBytes = 2000
	UTF8Bytes        = 4
)

// TenantKeyBytes is the most bytes of the tenant column of a pooled service: the runtime library refuses a tenant
// claim of more bytes (authn.MaxTenantBytes). The tenant column leads each unique index of an owned entity, so the
// check of the bytes of a key counts it (ST-DECL-INV112).
const TenantKeyBytes = 255

// LongText tells whether the field is a string with a max_length whose values can pass SearchIndexBytes in UTF-8:
// a max_length of more than 500 characters. A string with no max_length is not long text here: its search index
// stays as before (decision ST-DECL-Q50). The check divides the limit and does not multiply the max_length, so a very
// large max_length cannot overflow to a small number (security review of PR #22, I1).
func (f Field) LongText() bool {
	return f.Type == FieldTypeString && f.MaxLength != nil && *f.MaxLength > SearchIndexBytes/UTF8Bytes
}

// SearchedRef tells whether a ref field is in the search of a list: it sets searchable: true, so a list search
// may name it with equality and its table has a search index on it (decision ST-SUP-Q242 (a)). A ref with no
// searchable setting, or with searchable: false, stays out of the search.
func (f Field) SearchedRef() bool {
	return f.Type == FieldTypeRef && f.Searchable != nil && *f.Searchable
}

// Unsearched tells whether a string field is out of the search of a list, its order and its search index, whatever
// its sensitivity: it sets searchable: false, or it is long text with no searchable setting (decision ST-DECL-Q50).
func (f Field) Unsearched() bool {
	if f.Type != FieldTypeString {
		return false
	}
	if f.Searchable != nil {
		return !*f.Searchable
	}
	return f.LongText()
}

// UnsearchedFields gives the public fields of the entity that are out of the search (Field.Unsearched), in the
// entity's order, but the fields that implicit names: a list filters on those already. The generated list handler
// refuses a search and an order on each of them, and the entity declaration of the query runtime carries their
// columns, so the runtime refuses a filter and an order on them too (ST-SUP-RC20-OC57, ST-SUP-RP11-LC24).
func (e Entity) UnsearchedFields(implicit map[string]bool) []Field {
	var out []Field
	for _, f := range e.Fields {
		if f.Public() && f.Unsearched() && !implicit[f.Name] {
			out = append(out, f)
		}
	}
	return out
}

// Secret tells whether the field is of the sensitivity secret (ST-DECL-EN03).
func (f Field) Secret() bool { return f.Sensitivity == "secret" }

// Sealed tells whether the field is a readable secret, which the generated code seals at rest (decision ST-DECL-Q44).
func (f Field) Sealed() bool { return f.Secret() && !f.CompareOnly }

// ColumnName gives the stored column of the field: Column, else Name.
func (f Field) ColumnName() string {
	if f.Column != "" {
		return f.Column
	}
	return f.Name
}

// Entity represents a domain entity with its fields.
type Entity struct {
	Name string `yaml:"name"`
	// ID is the permanent ID of the entity as the author wrote it, or empty when it is the name. Reading puts the ID
	// in Name, and in Label the written name when it is another (ST-DECL-EN02, ST-DECL-INV125).
	ID    string `yaml:"id,omitempty" json:"-"`
	Label string `yaml:"-" json:"-"`
	// OldNames are the earlier names of the entity that the API still serves: the address of its collections and the
	// kind of its rows (ST-SUP-RC20-OC77).
	OldNames         []OldName           `yaml:"old_names,omitempty" json:"-"`
	Fields           []Field             `yaml:"fields"`
	Versioned        bool                `yaml:"versioned,omitempty"`
	GenerationFields []string            `yaml:"generation_fields,omitempty"`
	Observations     map[string][]string `yaml:"observations,omitempty"`
	Conditions       map[string][]string `yaml:"conditions,omitempty"`
	CleanupTargets   map[string]string   `yaml:"cleanup_targets,omitempty"`
	CleanupOwners    []string            `yaml:"cleanup_owners,omitempty"`
	// LockAtMost is the most rows that one locked list of the entity may lock, 1 to 1,000, or nil when the entity
	// declares none (ST-DECL-EN02, ST-DECL-INV81). It is read as a number, so checking refuses a value that is not
	// whole, such as 2.5, which YAML would cut to 2 for an int.
	LockAtMost *float64 `yaml:"lock_at_most,omitempty" json:"LockAtMost,omitempty"`
	// Tenant is owned, shared or system (ST-DECL-EN02). Omitted means owned.
	Tenant string `yaml:"tenant,omitempty" json:"Tenant,omitempty"`
	// Kind is data or ledger (ST-DECL-EN02). Omitted means data. A ledger entity selects the ledger component
	// (ST-GEN-INV37).
	Kind string `yaml:"kind,omitempty" json:"Kind,omitempty"`
	// Ledger holds the ledger settings and accounts of an entity of kind ledger (ST-DECL-EN14, ST-DECL-EN15).
	Ledger *Ledger `yaml:"ledger,omitempty" json:"Ledger,omitempty"`
	// EntityAuthorization holds the entity's resource type, permissions and relationships (ST-DECL-UC06).
	EntityAuthorization `yaml:",inline"`
	// DroppedBy is the ID of the schema change of kind drop with no field that removes the entity, or empty
	// (ST-DECL-EN02, ST-GEN-Q47). The entity stays declared as it was, with the collections over it, so that the
	// baseline and the contract come from the declaration alone; the declaration keeps it apart from Entities.
	DroppedBy string `yaml:"dropped_by,omitempty" json:"DroppedBy,omitempty"`
	// Events are the fields that each change event of the entity carries, or nil for an event with no field value
	// (ST-DECL-EN02, ST-DECL-INV105, decision ST-SUP-Q184 (c)).
	Events *EntityEvents `yaml:"events,omitempty" json:"Events,omitempty"`
	// Tree makes the rows of the entity a tree by an optional reference of the entity to itself, or nil for an
	// entity that is no tree (ST-DECL-EN02, ST-DECL-INV118).
	Tree *Tree `yaml:"tree,omitempty" json:"Tree,omitempty"`
	// Trash lets a row go to the trash and come back, or is nil, and Archive lets a row be archived: out of the lists
	// and read-only until it is unarchived (ST-DECL-EN02, ST-DECL-INV128). An entity may have both.
	Trash   *Trash `yaml:"trash,omitempty" json:"Trash,omitempty"`
	Archive bool   `yaml:"archive,omitempty" json:"Archive,omitempty"`
	// ActivityAfterDelete is the permission of the resource type of the tenant provisioning that a caller needs to
	// read the activity of a row that is gone, or empty when nobody can read it (ST-DECL-EN02, ST-DECL-INV123).
	ActivityAfterDelete string `yaml:"activity_after_delete,omitempty" json:"ActivityAfterDelete,omitempty"`
	// ViewersAfterErasure is the permission of the same resource type that a caller needs to read who viewed a row
	// among the persons who were erased since, or empty when nobody can read it (ST-DECL-EN02, ST-DECL-INV123).
	ViewersAfterErasure string `yaml:"viewers_after_erasure,omitempty" json:"ViewersAfterErasure,omitempty"`
}

// Convention captures the archetype's conventions.
type Convention struct {
	Layout            string `yaml:"layout"`
	ErrorHandling     string `yaml:"error_handling"`
	ResponseFormat    string `yaml:"response_format"`
	Logging           string `yaml:"logging"`
	TestPattern       string `yaml:"test_pattern"`
	RequestValidation string `yaml:"request_validation,omitempty"`
	CORS              string `yaml:"cors,omitempty"`
}

// ConfigFieldItems supports two YAML forms for a config field's items:
//   - A map of named sub-fields: items: { entity: {type: entity-ref}, ... }
//   - A single inline ConfigField: items: { enum: [create, read, ...] }
type ConfigFieldItems struct {
	// Fields holds named sub-fields when items is a map of ConfigField values.
	Fields map[string]ConfigField
	// Inline holds a single ConfigField when items is an inline object.
	Inline *ConfigField
}

// MarshalYAML produces output compatible with UnmarshalYAML: a map of named
// sub-fields when Fields is set, or a single inline ConfigField otherwise.
func (i ConfigFieldItems) MarshalYAML() (any, error) {
	if i.Fields != nil {
		return i.Fields, nil
	}
	if i.Inline != nil {
		return i.Inline, nil
	}
	return nil, nil
}

// UnmarshalYAML detects whether items is a map of named sub-fields or a single
// inline ConfigField, and deserializes accordingly.
func (i *ConfigFieldItems) UnmarshalYAML(unmarshal func(any) error) error {
	// Try map-of-named-fields first.
	var fields map[string]ConfigField
	if err := unmarshal(&fields); err == nil {
		// Disambiguate: if every value has a non-empty Type, treat as map of
		// named sub-fields. Otherwise it could be a single ConfigField that
		// has no Type (e.g. {enum: [...]}).
		allHaveType := len(fields) > 0
		for _, f := range fields {
			if f.Type == "" {
				allHaveType = false
				break
			}
		}
		if allHaveType {
			i.Fields = fields
			return nil
		}
	}
	// Fall back to single inline ConfigField.
	var single ConfigField
	if err := unmarshal(&single); err != nil {
		return err
	}
	i.Inline = &single
	return nil
}

// ConfigField represents a single field in a component's config schema.
// Items is recursive to support nested config structures.
type ConfigField struct {
	Type     string            `yaml:"type"`
	Default  any               `yaml:"default,omitempty"`
	Items    *ConfigFieldItems `yaml:"items,omitempty"`
	Optional bool              `yaml:"optional,omitempty"`
	Enum     []string          `yaml:"enum,omitempty"`
	// Secret marks a setting whose value is a secret: it has no default, and no name of a need or of an
	// environment variable may hold it (ST-SUP-EN09 field Config schema, ST-SUP-INV23).
	Secret bool `yaml:"secret,omitempty"`
	// Bypass marks a setting whose value turns off a check of the service. Checking refuses a declaration that gives
	// it a value (ST-SUP-EN09 field Config schema, ST-DECL-INV24, ST-DECL-SP07).
	Bypass bool `yaml:"bypass,omitempty"`
	// AuthorSupplied marks a setting that every declaration with the component must give. A setting that only the
	// running service gets, such as a connection string or an issuer, is not author supplied. An empty scaffold
	// names each one, and checking refuses a declaration that does not give one (ST-SUP-EN09 field Config schema,
	// ST-DECL-INV90).
	AuthorSupplied bool `yaml:"author_supplied,omitempty"`
}

// Collection is a scoped, operation-constrained access pattern over an entity.
// Multiple collections can reference the same entity. Each collection generates
// its own handler, routes, and wiring. The Name field is populated from the map
// key during parsing and is not serialized to YAML.
type Collection struct {
	// ID is the permanent ID of the collection, when it is not the name, and Label the name that the author wrote, when it
	// is not the ID (ST-DECL-INV125). After reading, Name is the ID.
	ID     string `yaml:"id,omitempty" json:"-"`
	Label  string `yaml:"-" json:"-"`
	Name   string `yaml:"-"`
	Entity string `yaml:"entity"`
	// EntityLabel is the written name of the entity, only when it is not its ID (Entity.Label).
	EntityLabel string            `yaml:"-" json:"-"`
	Operations  []Operation       `yaml:"operations"`
	Scope       map[string]string `yaml:"scope,omitempty"`
	Implicit    map[string]string `yaml:"implicit,omitempty"`
	PathPrefix  string            `yaml:"path_prefix,omitempty"`
	UpsertKey   []string          `yaml:"upsert_key,omitempty"`
	// Concurrency is a removed key: each change names the version of its row now (ST-SUP-RC20-OC76), and checking refuses
	// the key and tells so.
	Concurrency string   `yaml:"concurrency,omitempty"`
	Patchable   []string `yaml:"patchable,omitempty"`
	// Can are the permissions that each item of children and shared answers for the caller, and Shared the relations
	// whose direct grants to the caller the operation shared reads (ST-DECL-INV118). Their JSON leaves them out when
	// they are empty, so a digest of a collection with neither stays as it was.
	Can    []string `yaml:"can,omitempty" json:"Can,omitempty"`
	Shared []string `yaml:"shared,omitempty" json:"Shared,omitempty"`
	// LastVersion is the last major version of the API that has the collection, and 0 when the current one has it.
	// OldOperations and OldPatchable are the operations and the patchable fields that only earlier versions have; the
	// parser puts their names into Operations and Patchable too (ST-DECL-INV129).
	LastVersion   int             `yaml:"last_version,omitempty" json:"LastVersion,omitempty"`
	OldOperations []VersionedName `yaml:"old_operations,omitempty" json:"OldOperations,omitempty"`
	OldPatchable  []VersionedName `yaml:"old_patchable,omitempty" json:"OldPatchable,omitempty"`
	// RateLimits are the limits of the operations of the collection by operation name, and default for each operation
	// that it does not name (ST-DECL-EN04).
	RateLimits map[string]*RouteLimit `yaml:"rate_limits,omitempty"`
}

// ScopeField returns the scope field name (key) from the Scope map. For
// single-scope collections, this is the only key. Returns empty string if no
// scope is defined.
func (c Collection) ScopeField() string {
	for k := range c.Scope {
		return k
	}
	return ""
}

// UpsertLookup gives the fields that the upsert of the collection finds its stored row by, and that its unique
// index holds: the scope field, the implicit fields in name order, and then the upsert key, each once. So an upsert
// under one parent or implicit value never finds or moves the row of another (ST-SUP-RC20-OC13).
func (c Collection) UpsertLookup() []string {
	var fields []string
	add := func(name string) {
		if name != "" && !slices.Contains(fields, name) {
			fields = append(fields, name)
		}
	}
	add(c.ScopeField())
	for _, name := range slices.Sorted(maps.Keys(c.Implicit)) {
		add(name)
	}
	for _, name := range c.UpsertKey {
		add(name)
	}
	return fields
}

// ParentEntity returns the scope value (entity name) from the Scope map. For
// single-scope collections, this is the only value. Returns empty string if
// no scope is defined.
func (c Collection) ParentEntity() string {
	for _, v := range c.Scope {
		return v
	}
	return ""
}

// ScopeLevel is one ancestor of the parent chain of a scoped collection (ST-SUP-RC20-OC24): the entity of the row
// that the path parameter Param names, Link, the field of that row that names the next ancestor, or empty for the
// top ancestor, and By, the collection whose scope puts the ancestor in the path.
type ScopeLevel struct {
	Entity, Param, Link, By string
}

// FirstCollections gives the first declared collection of each entity, which the path of a child follows.
func FirstCollections(collections []Collection) map[string]Collection {
	first := map[string]Collection{}
	for _, c := range collections {
		if _, ok := first[c.Entity]; !ok {
			first[c.Entity] = c
		}
	}
	return first
}

// ParentChain gives the ancestors of the collection c, the parent first. Each ancestor follows the first collection
// of its entity (first, from FirstCollections), as the path does: its scope field links it to the ancestor above it.
// A chain that meets an entity again stops there. The handler of the collection checks each ancestor, and the
// architecture model states each check, from this one rule.
func ParentChain(c Collection, first map[string]Collection) []ScopeLevel {
	var chain []ScopeLevel
	seen := map[string]bool{c.Entity: true}
	param, entity, by := c.ScopeField(), c.ParentEntity(), c.Name
	for entity != "" && !seen[entity] {
		seen[entity] = true
		level := ScopeLevel{Entity: entity, Param: param, By: by}
		next, nextBy := "", ""
		if parent, ok := first[entity]; ok && len(parent.Scope) > 0 {
			level.Link, next, nextBy = parent.ScopeField(), parent.ParentEntity(), parent.Name
		}
		chain = append(chain, level)
		param, entity, by = level.Link, next, nextBy
	}
	return chain
}

// CreatesTopLevel tells whether a collection of collections serves the create of entity with no scope: the create
// of an entity with no parent. No row names it, so it is decided on the service-level resource of the tenant
// provisioning, <resource type>:<service name> (ST-SUP-RC29-OC01, ST-SUP-RC27-OC09).
func CreatesTopLevel(collections []Collection, entity string) bool {
	for _, c := range collections {
		if c.Entity == entity && len(c.Scope) == 0 && slices.Contains(c.Operations, OpCreate) {
			return true
		}
	}
	return false
}

// SlotDeclaration describes how a slot is bound in a service declaration.
type SlotDeclaration struct {
	Slot         string   `yaml:"slot"`
	Collection   string   `yaml:"collection,omitempty"`
	Gate         []string `yaml:"gate,omitempty"`
	Chain        []string `yaml:"chain,omitempty"`
	FanOut       []string `yaml:"fan-out,omitempty"`
	ShortCircuit bool     `yaml:"short_circuit,omitempty"`
	// RunsAs is tenant or system: the principal the fills run as (ST-DECL-EN05). Omitted means tenant.
	RunsAs string `yaml:"runs_as,omitempty"`
	// SlotAuthorization holds the relations its fills may write (ST-DECL-UC06).
	SlotAuthorization `yaml:",inline"`
	// AuditAnnotations is the string map the fills add to the audit record of the operation. Checking refuses
	// any other value, so it is read as any value.
	AuditAnnotations any `yaml:"audit_annotations,omitempty"`
}

// YAMLRenamedKeys marks SlotDeclaration as a parser.RenamedKeys: the strict
// decoder lets the renamed entity key through, so that UnmarshalYAML reports
// its rename.
func (SlotDeclaration) YAMLRenamedKeys() []string { return []string{"entity"} }

// UnmarshalYAML detects the deprecated `entity:` key (renamed to `collection:`
// in the Collection type system migration) and returns a migration error.
func (sd *SlotDeclaration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind == yaml.MappingNode {
		for i := 0; i < len(value.Content)-1; i += 2 {
			if value.Content[i].Value == "entity" {
				return fmt.Errorf("the 'entity' key in slot declarations has been renamed to 'collection' — please update your service.yaml")
			}
		}
	}
	type rawSD SlotDeclaration
	var raw rawSD
	if err := value.Decode(&raw); err != nil {
		return err
	}
	*sd = SlotDeclaration(raw)
	return nil
}

// ServiceDeclaration is the product team's service definition.
type ServiceDeclaration struct {
	ComponentNamespaces map[string]string `yaml:"component_namespaces,omitempty"`
	Kind                string            `yaml:"kind"`
	Name                string            `yaml:"name"`
	// ID is the permanent ID of the service when the author states one, and Label the name that the author wrote when
	// it is not the ID (ST-DECL-INV125). After reading, Name is the ID.
	ID        string `yaml:"id,omitempty" json:"-"`
	Label     string `yaml:"-" json:"-"`
	Archetype string `yaml:"archetype"`
	Language  string `yaml:"language"`
	// DeclarationVersion is the declaration version the file is written in (ST-DECL-EN01, Declaration version). A
	// declaration that states none is at version 1, the version of every declaration before the field
	// (ST-GEN-UC10, ST-GEN-Q56).
	DeclarationVersion string `yaml:"declaration_version,omitempty"`
	BasePath           string `yaml:"base_path,omitempty"`
	// APIVersion is the version of the API that the OpenAPI document of the current major version states, such as 2.3.0
	// (ST-SUP-RC20-OC53).
	APIVersion string `yaml:"api_version,omitempty" json:",omitempty"`
	// EarlierVersions are the earlier major versions of the API that the binary serves beside the one of BasePath
	// (ST-DECL-INV129).
	EarlierVersions []EarlierVersion `yaml:"earlier_versions,omitempty"`
	ErrorTypeBase   string           `yaml:"error_type_base,omitempty"`
	Entities        []Entity         `yaml:"entities"`
	Collections     []Collection     `yaml:"-"`
	// DroppedEntities are the declared entities with dropped_by, and DroppedCollections the collections over them
	// (ST-GEN-Q47): reading the declaration takes them out of Entities and Collections, so that only the code that
	// gives back the stored shape of an earlier step reads them. EntityOrder and CollectionOrder are the names of
	// all entities and of all collections in the order of the declaration.
	DroppedEntities    []Entity     `yaml:"-"`
	DroppedCollections []Collection `yaml:"-"`
	EntityOrder        []string     `yaml:"-"`
	CollectionOrder    []string     `yaml:"-"`
	// destinationLabels has the written name of each destination of a component's setting whose name is not its ID.
	destinationLabels map[string]string `yaml:"-"`
	Slots             []SlotDeclaration `yaml:"slots"`
	Mixins            []string          `yaml:"mixins,omitempty"`
	Overrides         map[string]any    `yaml:"overrides,omitempty"`
	FillModules       []FillModule      `yaml:"fill_modules,omitempty"`
	Idempotency       *Idempotency      `yaml:"idempotency,omitempty"`
	Tenancy           *Tenancy          `yaml:"tenancy,omitempty"`
	Audit             *Audit            `yaml:"audit,omitempty"`
	Controllers       []Controller      `yaml:"controllers,omitempty"`
	// Files are the settings of the files of the service, for one with a file field (ST-DECL-EN01).
	Files *ServiceFiles `yaml:"files,omitempty"`
	// Commands are the business commands that the service's own code carries out (ST-DECL-EN18).
	Commands []Command `yaml:"commands,omitempty"`
	// Queries are the reads that the service's own code carries out (ST-DECL-EN19).
	Queries []Query `yaml:"queries,omitempty"`
	// Observations are what the service's own code can observe and report (ST-DECL-EN20).
	Observations []Observation `yaml:"observations,omitempty"`
	// Modes are the modes the one binary runs: api, worker and controller; all three when it is empty
	// (ST-DECL-EN01).
	Modes []string `yaml:"modes,omitempty"`
	// Workers are the background work that the service's own code carries out (ST-DECL-EN25).
	Workers []Worker `yaml:"workers,omitempty"`
	// Subscriptions are the change events of other services that the service consumes (ST-DECL-EN28).
	Subscriptions []Subscription `yaml:"subscriptions,omitempty"`
	// Invariants are the rules across stored instances that the declaration states (ST-DECL-EN17).
	Invariants []DeclaredInvariant `yaml:"invariants,omitempty"`
	// SchemaChanges are the changes to the stored shape of the entities (ST-DECL-EN21), and SchemaHistory the
	// ordered steps that move them (ST-DECL-EN22).
	SchemaChanges []SchemaChange `yaml:"schema_changes,omitempty"`
	SchemaHistory []SchemaStep   `yaml:"schema_history,omitempty"`
	Authorization *Authorization `yaml:"authorization,omitempty"`
	// RateLimits are the rate limits of the service (ST-DECL-EN30). Nil reports a request over the default numbers.
	RateLimits *RateLimits `yaml:"rate_limits,omitempty"`
	// ExperimentalAcceptances are the components that are not ga that the service accepts (ST-DECL-EN07).
	ExperimentalAcceptances []ExperimentalAcceptance `yaml:"experimental_acceptances,omitempty"`
	// APIBreaks are the changes of the API that this release makes at once although they break a client
	// (ST-GEN-INV46).
	APIBreaks []APIBreak `yaml:"api_breaks,omitempty"`
	// Delivery is the delivery stanza: the CI provider and the Argo CD delivery of the service (ST-DECL-EN01 field
	// Delivery stanza, ST-DLV-Q12 (A)). It has no field for a cluster, a namespace, an overlay, a pipeline
	// reference or a signer, so the strict decoder refuses each of them with its path.
	Delivery *Delivery `yaml:"delivery,omitempty"`
	// IdentityFaults are the faults of the ids and the names that reading found (ST-DECL-INV126); checking gives them.
	IdentityFaults []IdentityFault `yaml:"-" json:"-"`
}

// Serves tells whether a collection of the declaration serves the operation.
func (s *ServiceDeclaration) Serves(operation Operation) bool {
	return slices.ContainsFunc(s.Collections, func(c Collection) bool { return slices.Contains(c.Operations, operation) })
}

// APIBreak is one field, one operation or one parameter that a release takes out of the API, or changes, at once and in
// each version that the service serves, such as a field that shows a private value: the field as <Entity>.<field>, the
// operation as the check against the base names it, such as DELETE /api/orders/v1/orders/{id}, or the parameter of the
// requests by its name, such as Stego-Tenant, on each operation that has it; and the reason.
type APIBreak struct {
	Field     string `yaml:"field,omitempty"`
	Operation string `yaml:"operation,omitempty"`
	Parameter string `yaml:"parameter,omitempty"`
	Reason    string `yaml:"reason"`
}

// Subject is what the entry names.
func (b APIBreak) Subject() string {
	switch {
	case b.Field != "":
		return b.Field
	case b.Parameter != "":
		return "the parameter " + b.Parameter
	}
	return b.Operation
}

// Delivery is the delivery stanza of a declaration. Without CI, apply writes no CI file; without ArgoCD, it writes
// no delivery object.
type Delivery struct {
	CI     string          `yaml:"ci,omitempty"`
	ArgoCD *ArgoCDDelivery `yaml:"argocd,omitempty"`
}

// ArgoCDDelivery is the Argo CD part of the delivery stanza: the project, where the Kubernetes base of the service
// is, and where the platform's environment files are.
type ArgoCDDelivery struct {
	Project      string               `yaml:"project"`
	Source       DeliverySource       `yaml:"source"`
	Environments DeliveryEnvironments `yaml:"environments"`
}

// DeliverySource is the address of the service's repository and the path of its Kubernetes base in it.
type DeliverySource struct {
	Repo string `yaml:"repo"`
	Path string `yaml:"path"`
}

// DeliveryEnvironments is the repository, the revision and the path pattern of the platform's environment files.
type DeliveryEnvironments struct {
	Repo     string `yaml:"repo"`
	Revision string `yaml:"revision"`
	Path     string `yaml:"path"`
}

// UnmarshalYAML implements custom YAML unmarshaling for ServiceDeclaration.
// It parses the `collections:` key as a named map (preserving insertion order)
// and rejects the legacy `expose:` key with a migration error.
func (sd *ServiceDeclaration) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.MappingNode {
		return fmt.Errorf("expected a mapping node for service declaration")
	}

	// First pass: check for legacy expose: key and extract collections.
	for i := 0; i < len(value.Content)-1; i += 2 {
		key := value.Content[i].Value
		if key == "expose" {
			return fmt.Errorf("'expose' is no longer supported; use 'collections' instead — see spec for the named-map format")
		}
	}

	// Decode all standard fields using an alias to avoid recursion.
	type rawSD ServiceDeclaration
	var raw rawSD
	if err := value.Decode(&raw); err != nil {
		return err
	}

	// Parse collections: as an ordered named map.
	for i := 0; i < len(value.Content)-1; i += 2 {
		keyNode := value.Content[i]
		valNode := value.Content[i+1]
		if keyNode.Value != "collections" {
			continue
		}
		if valNode.Kind != yaml.MappingNode {
			return fmt.Errorf("'collections' must be a mapping")
		}
		for j := 0; j < len(valNode.Content)-1; j += 2 {
			collName := valNode.Content[j].Value
			var coll Collection
			if err := valNode.Content[j+1].Decode(&coll); err != nil {
				return fmt.Errorf("parsing collection %q: %w", collName, err)
			}
			coll.Name = collName
			coll.joinOld()
			raw.Collections = append(raw.Collections, coll)
		}
		break
	}

	*sd = ServiceDeclaration(raw)
	sd.identify()
	sd.settleFiles()
	sd.splitDropped()
	return nil
}

// splitDropped takes each entity with dropped_by, and each collection over such an entity, out of Entities and
// Collections into DroppedEntities and DroppedCollections, and keeps the order of the declaration in EntityOrder and
// CollectionOrder (ST-GEN-Q47).
func (sd *ServiceDeclaration) splitDropped() {
	sd.EntityOrder, sd.CollectionOrder = nil, nil
	dropped := map[string]bool{}
	var live []Entity
	for _, entity := range sd.Entities {
		sd.EntityOrder = append(sd.EntityOrder, entity.Name)
		if entity.DroppedBy != "" {
			dropped[entity.Name] = true
			sd.DroppedEntities = append(sd.DroppedEntities, entity)
			continue
		}
		live = append(live, entity)
	}
	if len(dropped) == 0 {
		for _, collection := range sd.Collections {
			sd.CollectionOrder = append(sd.CollectionOrder, collection.Name)
		}
		return
	}
	sd.Entities = live
	var kept []Collection
	for _, collection := range sd.Collections {
		sd.CollectionOrder = append(sd.CollectionOrder, collection.Name)
		if dropped[collection.Entity] {
			sd.DroppedCollections = append(sd.DroppedCollections, collection)
			continue
		}
		kept = append(kept, collection)
	}
	sd.Collections = kept
}

// AllEntities gives every declared entity in the order of the declaration: the live ones and those with dropped_by.
func (sd *ServiceDeclaration) AllEntities() []Entity {
	return inOrder(sd.Entities, sd.DroppedEntities, sd.EntityOrder, func(e Entity) string { return e.Name })
}

// AllCollections gives every declared collection in the order of the declaration, with those over dropped entities.
func (sd *ServiceDeclaration) AllCollections() []Collection {
	return inOrder(sd.Collections, sd.DroppedCollections, sd.CollectionOrder, func(c Collection) string { return c.Name })
}

// inOrder joins live and dropped in the order of the names, with an item whose name order does not hold last.
func inOrder[T any](live, dropped []T, order []string, name func(T) string) []T {
	if len(dropped) == 0 {
		return live
	}
	all := append(append([]T(nil), live...), dropped...)
	rank := map[string]int{}
	for i, n := range order {
		rank[n] = i
	}
	at := func(item T) int {
		if i, ok := rank[name(item)]; ok {
			return i
		}
		return len(order)
	}
	sort.SliceStable(all, func(i, j int) bool { return at(all[i]) < at(all[j]) })
	return all
}

// MarshalYAML implements custom YAML marshaling for ServiceDeclaration.
// It serializes Collections as an ordered map under the `collections:` key, and each entity and field by the name that
// the author wrote, with its id.
func (sd ServiceDeclaration) MarshalYAML() (any, error) {
	sd = sd.asWritten()
	// Build an ordered map for collections.
	collMap := yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, c := range sd.AllCollections() {
		keyNode := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: c.Name}
		// Marshal the collection without the Name field.
		valNode := &yaml.Node{}
		valBytes, err := yaml.Marshal(c.withoutOld())
		if err != nil {
			return nil, fmt.Errorf("marshaling collection %q: %w", c.Name, err)
		}
		if err := yaml.Unmarshal(valBytes, valNode); err != nil {
			return nil, fmt.Errorf("re-encoding collection %q: %w", c.Name, err)
		}
		// valNode is a document node; get the inner mapping.
		if len(valNode.Content) > 0 {
			collMap.Content = append(collMap.Content, keyNode, valNode.Content[0])
		}
	}

	// Build a top-level ordered map preserving field order.
	m := yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}

	addField := func(key, value string) {
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key},
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: value},
		)
	}

	addField("kind", sd.Kind)
	addField("name", sd.Name)
	if sd.ID != "" {
		addField("id", sd.ID)
	}
	addField("archetype", sd.Archetype)
	addField("language", sd.Language)
	if sd.DeclarationVersion != "" {
		addField("declaration_version", sd.DeclarationVersion)
	}
	if sd.BasePath != "" {
		addField("base_path", sd.BasePath)
	}
	if sd.APIVersion != "" {
		addField("api_version", sd.APIVersion)
	}
	if len(sd.EarlierVersions) > 0 {
		node := &yaml.Node{}
		if err := node.Encode(sd.EarlierVersions); err != nil {
			return nil, err
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "earlier_versions"}, node)
	}
	if sd.ErrorTypeBase != "" {
		addField("error_type_base", sd.ErrorTypeBase)
	}

	if len(sd.ComponentNamespaces) > 0 {
		node := &yaml.Node{}
		if err := node.Encode(sd.ComponentNamespaces); err != nil {
			return nil, err
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "component_namespaces"}, node)
	}

	// Entities.
	if entities := sd.AllEntities(); len(entities) > 0 {
		entNode := &yaml.Node{}
		entBytes, err := yaml.Marshal(entities)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(entBytes, entNode); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "entities"},
			entNode.Content[0],
		)
	}

	// Collections.
	if len(collMap.Content) > 0 {
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "collections"},
			&collMap,
		)
	}

	// Slots.
	if len(sd.Slots) > 0 {
		sNode := &yaml.Node{}
		sBytes, err := yaml.Marshal(sd.Slots)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(sBytes, sNode); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "slots"},
			sNode.Content[0],
		)
	}

	// Fill modules.
	if len(sd.FillModules) > 0 {
		fNode := &yaml.Node{}
		if err := fNode.Encode(sd.FillModules); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "fill_modules"},
			fNode,
		)
	}

	// Idempotency.
	if sd.Idempotency != nil {
		iNode := &yaml.Node{}
		if err := iNode.Encode(sd.Idempotency); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "idempotency"},
			iNode,
		)
	}

	// Files.
	if sd.Files != nil {
		fNode := &yaml.Node{}
		if err := fNode.Encode(sd.Files); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "files"},
			fNode,
		)
	}

	// Mixins.
	if len(sd.Mixins) > 0 {
		mNode := &yaml.Node{}
		mBytes, err := yaml.Marshal(sd.Mixins)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(mBytes, mNode); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "mixins"},
			mNode.Content[0],
		)
	}

	// Overrides.
	if len(sd.Overrides) > 0 {
		keys := make([]string, 0, len(sd.Overrides))
		for k := range sd.Overrides {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		oNode := &yaml.Node{}
		oBytes, err := yaml.Marshal(sd.Overrides)
		if err != nil {
			return nil, err
		}
		if err := yaml.Unmarshal(oBytes, oNode); err != nil {
			return nil, err
		}
		m.Content = append(m.Content,
			&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "overrides"},
			oNode.Content[0],
		)
	}

	if sd.Authorization != nil {
		aNode := &yaml.Node{}
		if err := aNode.Encode(sd.Authorization); err != nil {
			return nil, err
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "authorization"}, aNode)
	}
	if sd.RateLimits != nil {
		rNode := &yaml.Node{}
		if err := rNode.Encode(sd.RateLimits); err != nil {
			return nil, err
		}
		m.Content = append(m.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "rate_limits"}, rNode)
	}

	return &m, nil
}
