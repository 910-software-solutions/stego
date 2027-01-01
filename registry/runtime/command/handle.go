package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/idempotency"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
	"github.com/910-software-solutions/stego/registry/runtime/internal/unavailable"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn"
	"github.com/910-software-solutions/stego/registry/runtime/query"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The errors of the handle. A fill tells them apart with errors.Is.
var (
	// ErrConflict is the error of a write whose loaded value carries a version that the row no longer has, and of a
	// statement that ends with the SQLSTATE 40001, 40P01 or 55P03 or with the deadline (ST-SUP-RP10-LC24,
	// ST-SUP-RP10-LC25, ST-SUP-RP10-LC28). Once a handle meets it, every later method returns it, and Run treats the
	// call as a conflict whatever the fill returns.
	ErrConflict = errors.New("command: conflict")
	// ErrNotFound is the error of a read of a row that the tenant does not hold, or that the principal may not read
	// (ST-SUP-RP10-LC13): the two cases give the same answer and no data of the row.
	ErrNotFound = errors.New("command: not found")
	// ErrRefused is the error of a worker handle's read or write that the decision port denies (ST-SUP-RP10-LC17).
	ErrRefused = errors.New("command: the decision port refused the resource")
	// ErrClosed is the error of every method of a handle after its fill returned or panicked (ST-SUP-RP10-LC10).
	ErrClosed = errors.New("command: the handle is not valid after its fill returns")
	// ErrInternal matches every internal error of the runtime: a fault of the fill or of the generated code that a
	// rerun cannot change, such as a loaded value of another attempt (ST-SUP-RP10-LC24). Once a handle meets one,
	// every later method returns it, and Run ends the call with it and runs the fill no more.
	ErrInternal = errors.New("command: internal error")
	// ErrInvalid matches every refusal of a value that the request gave for a field, such as a change of a field
	// that holds the subject of a declared relationship, which only a create sets, or a subject that no tuple can
	// hold (ST-SUP-RP10-LC05, ST-SUP-Q118). Once a handle meets one, every later method returns it, Run commits
	// nothing and runs the fill no more, and OutcomeOf answers it with 400 and the code invalid, naming the field.
	ErrInvalid = errors.New("command: invalid value")
	// ErrInUse is the error of a delete of a row that other rows refer to, which a foreign key of the database refuses
	// (ST-SUP-RP10-LC69). Once a handle meets it, every later method returns it, Run commits nothing and runs the fill
	// no more, and OutcomeOf answers it with 409 and the code ErrorCodeInUse. It names no row and no entity that
	// refers to the row, since the caller may not see them.
	ErrInUse = errors.New("command: other rows refer to the row")
	// ErrNoParent is the error of a worker's create of a row whose value sets a reference to an entity with a
	// resource type while the call gives no loaded parent to decide on (ST-SUP-RP10-LC17): the run log names its
	// cause create_without_parent and the entity. A create that sets no such reference is decided on the tenant
	// resource (ST-SUP-Q164 (b)).
	ErrNoParent = errors.New("command: a worker's create needs the parent resource to decide on")
	// ErrUnavailable matches every internal error of a database that cannot serve now, such as a refused or lost
	// connection or a server that shuts down (tenant.Unavailable), or a statement that the database ended with
	// SQLSTATE 57014, such as at a statement timeout, while the context of the call was still live. OutcomeOf
	// answers it with 503 and the code unavailable, with Retry-After, and Unavailable over gRPC, so the client tries
	// again later (walkthrough 10, B7).
	ErrUnavailable = errors.New("command: the database cannot serve now")
)

// invalidError is a refusal of a field's value: it matches ErrInvalid and names the declared field and a fixed
// reason, never the value.
type invalidError struct{ field, reason string }

func (e *invalidError) Error() string {
	return "command: invalid value of " + e.field + ": " + e.reason
}
func (e *invalidError) Is(target error) bool { return target == ErrInvalid }

// tooLargeError is a refusal of a value that makes the audit record of its change larger than audit.MaxSinkMessage.
// It matches ErrInvalid, so no attempt and no worker runs the fill again, and OutcomeOf answers it 413 with the limit.
// field is the declared field that takes the most of the record, or "" when only audit.Record found the size.
type tooLargeError struct{ field string }

func (e *tooLargeError) Error() string {
	return "command: invalid value of " + e.field + ": " + ReasonTooLarge
}
func (e *tooLargeError) Is(target error) bool { return target == ErrInvalid }

// The fixed reasons of an invalidError.
const (
	reasonCreateOnly = "the field holds the subject of a relationship, which only a create sets"
	reasonSubject    = "the field names no subject that a relationship can hold"
)

// internalError is an internal error: it matches ErrInternal and holds no field value and no database text.
// statement is true for a statement that the database failed, such as for an undefined column, a statement timeout
// or a lost connection, which the fill did not cause: a consumer does not count it for the poison bound
// (ST-SUP-RC35-OC06).
//
// data is true for a statement that fails on the values of the row, such as for a foreign key or a check (SQLSTATE
// classes 22 and 23): a consumer counts it for the poison bound with the cause class data.
//
// unavailable is true for a database that cannot serve now (tenant.Unavailable), or for a statement that the
// database ended with SQLSTATE 57014 while the context of the call was still live (statementUnavailable): it matches
// ErrUnavailable too.
type internalError struct {
	text        string
	statement   bool
	data        bool
	unavailable bool
}

func (e *internalError) Error() string { return "command: internal error: " + e.text }
func (e *internalError) Is(target error) bool {
	return target == ErrInternal || (e.unavailable && target == ErrUnavailable)
}

// unavailablef is the internal error of a step that failed because the database cannot serve now.
func unavailablef(format string, args ...any) error {
	return &internalError{text: fmt.Sprintf(format, args...), statement: true, unavailable: true}
}

func internalf(format string, args ...any) error {
	return &internalError{text: fmt.Sprintf(format, args...)}
}

// noParentError is ErrNoParent for the entity that it names, a declared name.
type noParentError struct{ entity string }

func (e *noParentError) Error() string        { return ErrNoParent.Error() + ": " + e.entity }
func (e *noParentError) Is(target error) bool { return target == ErrNoParent }

// NoParentEntity gives the entity of an ErrNoParent in err, and false when err is not one.
func NoParentEntity(err error) (string, bool) {
	var noParent *noParentError
	if errors.As(err, &noParent) {
		return noParent.entity, true
	}
	return "", false
}

// conflictError is a conflict: it matches ErrConflict and names the step and the SQLSTATE, never a database text.
type conflictError struct {
	text string
	// unique is true for a unique violation, which a consumer counts as an attempt (uniqueConflict).
	unique bool
	// sealSwitch is true for a statement that failed because the contract step of a seal dropped a clear column, after
	// which the entity takes its statements after the contract (ST-SUP-RP10-LC49).
	sealSwitch bool
	// stalePlan is true for a statement that the server refused because a change of its table made the prepared
	// statement of the connection stale (pgconn.StalePlan); the pools drop their prepared statements (ST-SUP-RP04-LC11).
	stalePlan bool
	// key is the declared fields of the unique key that a unique violation broke, or empty when the entity does not
	// declare the index (ST-SUP-RP10-LC48). It names no value.
	key string
}

func (e *conflictError) Error() string        { return "command: conflict: " + e.text }
func (e *conflictError) Is(target error) bool { return target == ErrConflict }

// deniedError is a worker handle's deny: it matches ErrRefused (ST-SUP-RP10-LC17) and, for a read, also ErrNotFound,
// so a locked read of a denied row is not found as ST-SUP-RP10-LC23 states.
type deniedError struct {
	entity string
	// id is the ID of the denied row, or empty for a create decided on its parent or the tenant.
	id   string
	read bool
	// staging is true when the staging principal of a consumer was denied, and its service account allowed.
	staging bool
}

func (e *deniedError) Error() string {
	return "command: the decision port refused the resource of " + e.entity
}

func (e *deniedError) Is(target error) bool {
	return target == ErrRefused || (e.read && target == ErrNotFound)
}

// conflictStates are the SQLSTATE values that are a conflict (ST-SUP-RP10-LC25): serialization failure, deadlock,
// lock not available, which a lock timeout raises, and unique violation, which a concurrent write of the same unique
// value raises: a rerun sees the other row.
var conflictStates = map[string]bool{"40001": true, "40P01": true, "55P03": true, "23505": true}

// uniqueConflict reports whether err is the conflict of a unique violation. A rerun of an HTTP command sees the other
// row, but a consumer that writes the same value again gets the same violation on each dispatch, so RunConsumer
// counts it as an attempt and not as a conflict (ST-SUP-RP10-LC25, ST-SUP-RP10-LC26).
func uniqueConflict(err error) bool {
	var c *conflictError
	return errors.As(err, &c) && c.unique
}

// sqlState returns the SQLSTATE of a database error, as the PostgreSQL drivers and the audit runtime give it.
func sqlState(err error) string {
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		return coded.SQLState()
	}
	return ""
}

// isConflict reports whether err of a statement before COMMIT is a conflict: a conflict SQLSTATE, or a cancel or
// another context error, also when the driver closed the connection on the cancel (ST-SUP-RP10-LC28).
func isConflict(ctx context.Context, err error) bool {
	return conflictStates[sqlState(err)] || ctx.Err() != nil || errors.Is(err, context.Canceled) ||
		errors.Is(err, context.DeadlineExceeded)
}

// Scanner reads the columns of one row. *sql.Row and *sql.Rows satisfy it.
type Scanner interface {
	Scan(dest ...any) error
}

// Meta is what the generated scan of an entity reads from a row besides its fields: the ID, the resource version
// (ST-SUP-RP10-LC24) and the text form of the authorization token, empty while the relay has written none.
type Meta struct {
	ID      string
	Version int64
	Token   string
	// Marks are the marks of the row, for an entity that declares Marks.
	Marks RowMarks
}

// EntitySpec is what the generated code declares of one entity that a command or a worker writes: its names, its
// permissions, the statements of its repository and the functions that read and write its values. The statements
// vary with the declaration, so they are generated (ST-STD-RUNTIME-R05); the runtime runs them in the order and
// with the checks that its contracts state, and never builds SQL text.
//
// Every statement takes the tenant of the transaction as $1, so its tenant predicate tenant_id = $1 and the
// row-level security policy both hold (ST-SUP-RP10-LC03):
//   - Select, SelectForUpdate and SelectForDelete read the row of ID $2, with no lock, with FOR NO KEY UPDATE and with
//     FOR UPDATE (ST-SUP-RP10-LC23);
//   - Insert writes a row from $2 on, the values that Values gives, and returns the row;
//   - Update writes the row of ID $2 only while its version is $3, from $4 on the values that Values gives, raises its
//     version by one and returns the row (ST-SUP-RP10-LC24);
//   - Delete removes the row of ID $2 only while its version is $3.
//
// Each statement that returns a row returns the columns that Scan reads.
type EntitySpec[T any] struct {
	// Name is the entity's name, such as Reservation. Errors name it.
	Name string
	// ResourceType is the authorization resource type of the entity, such as reservation, or empty for an entity
	// that has none: only an entity with a resource type is decided (ST-SUP-RP11-LC06). Its audit rows name it as
	// their resource type, and Name when it is empty.
	ResourceType string
	// ReadPermission and ListPermission are the permissions that the entity declares for read and for list.
	ReadPermission string
	ListPermission string
	// LockAtMost is the declared bound of a locked list, or zero when the entity declares none (ST-DECL-EN02).
	LockAtMost int
	// Fields are the sensitive fields of the entity, which its audit rows redact (ST-SUP-RP05-LC03).
	Fields audit.Fields
	// PII is true when the entity holds a pii field that is not a file: each read of one of its rows is audited, and a
	// file field alone does not make a read of its row a read of personal data (ST-SUP-RP11-LC08).
	PII bool
	// Files are the file fields of the entity (ST-SUP-Q320), which need the key ring of the runtime. A read-only
	// declaration gives them too, with their names alone.
	Files []FileField[T]
	// DeleteRows deletes the rows of the IDs $2, a text array, of the tenant $1, for DeleteAll (ST-SUP-RP10-LC64). An
	// entity that declares Lock at most has it.
	DeleteRows string
	// EndShares ends the shares and the open invitations of the rows of the IDs $2, a text array, of the tenant $1
	// (tenant.EndSharesOf). An entity whose rows can be shared has it, and each delete of a row runs it, so no share and
	// no guest outlives the row (ST-SUP-RP04-LC23).
	EndShares string

	Select, SelectForUpdate, SelectForDelete, Insert, Update, Delete string
	// Unchanged counts the rows of the IDs $2, a text array, that still have the versions $3, a bigint array of the same
	// length, in the tenant $1. An entity with a pii or a file field needs it: the runtime checks with it that no row that a
	// command read without a lock was erased before the command stores its answer (ST-SUP-RP07-LC14).
	Unchanged string

	// Scan reads one row of the statements' columns.
	Scan func(row Scanner) (T, Meta, error)
	// Values gives the column values of an insert or an update, in the order of the statement's parameters.
	Values func(value T) []any
	// State gives the entity state of a value for its audit row.
	State func(value T) map[string]any
	// KeyChanged reports whether an update from before to after changes a column of the primary key, of a unique
	// index or of a key that a foreign key references (ST-SUP-RP10-LC24).
	KeyChanged func(before, after T) bool
	// Clone gives a deep copy of a value, which a loaded value's Value returns (ST-SUP-RP10-LC15). The generator gives
	// one for every entity: a copy of the struct for one with no slice, map or pointer, and a deep copy otherwise.
	Clone func(value T) T
	// ValidID is the generated check of a key: it reports whether id has the form of the entity's key type, such as a
	// uuid, so a malformed key is not found after the same decision and never fails a statement.
	ValidID func(id string) bool
	// Check is the generated check of the declared constraints of the entity's fields: min_length, max_length,
	// pattern, min, max and the values of an enum, of an optional field only when it is set. It gives the declared
	// name of the first field whose value breaks one and a fixed reason, or ok. The reason never holds the value.
	// Create and Update call it before any decision and any statement, and refuse a value that breaks one with
	// ErrInvalid naming the field, which OutcomeOf answers 400 invalid, or InvalidArgument over gRPC (walkthrough 10,
	// B4). Nil checks nothing: the table still refuses the value, as Constraints states.
	Check func(value T) (field, reason string, ok bool)
	// Constraints gives the declared field of each CHECK and foreign key of the entity's table, by the name of the
	// constraint, and of each column, by the name of the column. A statement that a CHECK (SQLSTATE 23514), a NOT NULL
	// (23502) or a foreign key (23503) refuses is ErrInvalid naming that field, so a value that Check does not cover
	// is answered 400 and never 500 (walkthrough 10, B4).
	Constraints map[string]string
	// Unique gives the declared fields of the key of each unique index of the entity's table, by the name of the
	// index, joined by a comma and a space. A create or an update that a unique violation (SQLSTATE 23505) of one of
	// them ends is a conflict that names those fields, which OutcomeOf answers 409 with the field, never a value
	// (ST-SUP-RP10-LC48). Nil names no key.
	Unique map[string]string
	// Parent is the list of the references of a row to the rows of other entities, which the generated code reads
	// from a value, such as Order and value.OrderID, in the order that the declaration gives them; empty for an
	// entity that has none. A create, a move and the work on a child take the loaded value of each reference that
	// is set, and nothing else (ST-SUP-RP10-LC05).
	Parent []Reference[T]
	// Follows are the references by which a row follows another one: a delete of that row removes this one too
	// (ST-DECL-INV130). A create and a move of the reference are not found while that row is removed, or is below one that
	// is (ST-SUP-RP10-LC79).
	Follows []Follow[T]
	// Within reads each field of a value that a reference of this entity, or of another entity to this one, is held
	// within (Reference.Within), by its declared name, such as project_id and value.ProjectID; an empty string is a
	// field that is not set (ST-SUP-RP10-LC37).
	Within map[string]func(value T) string
	// Referrers are the composite keys of the references of other entities to this one that are held within a field
	// of this entity (ST-SUP-RP10-LC37).
	Referrers []Referrer
	// Relationships are the declared relationships of the entity (ST-DECL-UC06-R04), which the runtime writes as it
	// writes the relations of the references (ST-SUP-RP10-LC05, ST-SUP-Q118): a create touches the tuple of each one
	// whose subject is set, an update that changes a field subject deletes the old tuple and touches the new one,
	// and a delete deletes each field-sourced tuple. They need a resource type on the entity.
	Relationships []Relationship[T]
	// Relations are the relations that the schema declares on ResourceType, which the generator reads from the
	// service's schema: a delete of a row clears each of them on the row's resource, whatever wrote the tuple
	// (ST-SUP-Q118). The handle is bound with them, but a fill relates only its own relations.
	Relations []string
	// Cleanup is true when the schema proves that a relationship of a deleted row gives nobody a permission on a row
	// that is left: no resource names a row of the entity but by a reference, which holds the row. The relationships of
	// the rows of a DeleteAll and of a removal then go through authz.CleanupDestination, behind no grant and before
	// none (ST-SUP-RP06-LC29).
	Cleanup bool
	// Sealed is true when the entity has a readable secret field, which Values gives as SealAt and Scan reads into
	// OpenAt: a runtime with no key ring refuses the entity (ST-SUP-RP10-LC44).
	Sealed bool
	// ReadOnly marks the read-only declaration of an entity that a worker or a command reads (ST-SUP-RP10-LC53, decision
	// ST-SUP-Q186 (a)): it has only Select, Scan, Clone and ValidID, and for a tree the Above of Tree, its value holds no
	// secret field, and only ReadRepo reaches it, with Get and List.
	ReadOnly bool
	// EventData gives the declared event fields of a value by their declared names, and EventVersion their version
	// from 1: the change event of each write of the entity then holds them as data and data_version
	// (ST-SUP-RP10-LC55, decision ST-SUP-Q184 (c)). Nil is an event with no field value. EventPII names the members of
	// EventData that are pii, by the same declared names: the event of a delete holds null for each. Fields does not
	// name them, because it names columns, and the column of a field whose type changed has another name.
	EventData    func(value T) map[string]any
	EventVersion int
	EventPII     []string
	// AfterSeal is the entity after the contract step of each of its open seals, with the sealed column alone of each
	// readable secret whose seal step is open, or nil for an entity with no open seal: the runtime takes it when a
	// statement fails because the contract dropped the clear columns (ST-SUP-RP10-LC49).
	AfterSeal *AfterSeal[T]
	// Tenant is true when the schema gives ResourceType the relation tenant of the subject type tenant: a create then
	// touches the tuple <resource type>:<row>#tenant@tenant:<tenant resource ID> (authz.TenantResource), so a
	// permission such as sync = tenant->worker_<name> reaches the rows of that tenant only. Only the runtime writes
	// this relation, and a delete clears it (ST-SUP-RP10-LC05, ST-SUP-Q132). It needs a resource type on the entity.
	Tenant bool
	// Tree declares that the rows form a tree (ST-SUP-RP10-LC66, ST-SUP-RP10-LC67), or is nil.
	Tree *Tree
	// Removal declares that other rows follow the rows, or that the rows follow other ones, so a delete takes the rows
	// below a row with it (ST-SUP-RP10-LC79), or is nil.
	Removal *Removal
	// TrashAbove declares that the rows follow a row that can be in the trash, or is nil.
	TrashAbove *TrashAbove
	// Caller are the fields that hold the subject ID of the caller who created the row, or who wrote it last
	// (ST-SUP-RP10-LC70).
	Caller []CallerField[T]
	// Link is true for the link of an entity, which gives only the key of a row and of the row above it: a generated
	// handler checks the path of a row through it (ST-SUP-RC20-OC24). It has no resource type, and it is the one entity
	// with no resource type that a guest reads with no decision (ST-SUP-RP10-LC78).
	Link bool
	// Marks declares that the rows can go to the trash or the archive (ST-SUP-RP10-LC71), or is nil. WithUnique gives
	// before with the fields of after that are in a unique rule: a restore takes a change of no other field. It is set
	// exactly when Marks.Trash is, but for a read-only entity.
	Marks      *Marks
	WithUnique func(before, after T) T
}

// Relationship is one declared relationship of an entity: the relation of the entity's resource type, the subject
// type, and where the subject comes from.
type Relationship[T any] struct {
	// Relation is the relation, such as owner, and SubjectType the type of its subject, such as user.
	Relation, SubjectType string
	// Field reads the subject's ID from a value, such as value.OwnerID; an empty ID writes no tuple. Nil takes the
	// subject from the caller, the principal of the handle, which a create writes and an update never changes; a
	// caller of another subject type than SubjectType is refused, so a tuple that the schema refuses is never
	// enqueued. A field subject is set at create only: an update that changes it is refused with ErrInvalid, and a
	// command that declares no permission may not set it (ST-SUP-Q118).
	Field func(value T) string
	// FieldName is the declared name of the field that Field reads, such as owner_id, which a refusal names; it is
	// required with Field.
	FieldName string
	// Resource is true when SubjectType is a resource type of this service, so the subject's ID is tenant-qualified
	// as the ID of a referenced row is (ST-SUP-RP06-LC22).
	Resource bool
	// Guest is true when the relation admits a guest too (authz.GuestType). Only a relationship whose subject is the
	// caller takes it: the create of a guest then writes the tuple with the subject guest:<ID>. With false, the create
	// of a guest writes no tuple of the relationship (ST-SUP-RP10-LC05).
	Guest bool
}

// ofCaller reports whether a create writes the tuple of the relationship r for the principal p as its subject.
func (r Relationship[T]) ofCaller(p authz.Principal) bool {
	return r.Field == nil && (r.Guest || !p.IsGuest())
}

// Reference is one reference of a row of an entity to a row of another entity, as the declaration states it
// (ST-DECL-EN02): the referenced entity, the field that holds the referenced ID, the permission that a create decides
// on the referenced row, and a move on the row that it leaves and on the new one, and the relation that the runtime
// writes for the reference (ST-SUP-RP10-LC05).
type Reference[T any] struct {
	// Entity is the name of the referenced entity, such as Customer, and ResourceType its resource type, such as
	// customer, or empty for an entity with none.
	Entity, ResourceType string
	// ID reads the ID of the referenced row from a value, such as value.CustomerID. An empty ID is an optional
	// reference that is not set: it is not decided and has no relation.
	ID func(value T) string
	// Permission is the permission that the declaration names for the reference, such as place_order, which a
	// command decides on the referenced row when it creates the row, and on the old and the new referenced row when it
	// moves the reference. Empty is the command's own permission; a worker always decides its own permission
	// (ST-SUP-RP10-LC17).
	Permission string
	// ReadPermission is the read permission of the referenced entity, such as view, for a reference of a child entity
	// (no resource type of its own) to an entity with a resource type. A command decides it as the caller on the
	// referenced row when it reads a row of the child with no lock, as a read of the referenced row decides it
	// (ST-SUP-RP10-LC13; security review sec-104, I1). ReadPublic marks a referenced entity whose read is public: such
	// a read decides nothing. A command's read of a child whose reference to an entity with a resource type has
	// neither is an internal error, never a read with no decision (security review sec-105, L1).
	ReadPermission string
	ReadPublic     bool
	// Relation is the relation of the entity's resource type that names the referenced row, such as customer, in
	// the service's own schema: the runtime writes the tuple <resource type>:<row>#<Relation>@<referenced type>:<ID>
	// when the row is created or the reference moves, and deletes the old one on a move. Empty writes none. It
	// needs a resource type on the entity.
	Relation string
	// Field is the declared name of the reference, such as sprint_id, which a refusal names. Within is the declared
	// field that the row and the referenced row must have equal, such as project_id, or empty for a reference with no
	// within; both entities read it through their EntitySpec.Within. Key is the name of the composite foreign key
	// that holds the same rule in the database (ST-SUP-RP10-LC37, ST-SUP-RC01-OC46).
	Field, Within, Key string
	// AtMost is the most rows of the entity that name one referenced row through this reference, from 1 to MaxAtMost,
	// or 0 for no limit, and Count its statement, which counts them up to a bound: $1 is the tenant, $2 the ID of the
	// referenced row and $3 the bound. A create, and an update that moves the reference, over it is a *FullError
	// (ST-DECL-EN02). Rows that are there stay.
	AtMost int
	Count  string
	// Check is the name of the CHECK that holds the within field set while the reference is set, for a within field
	// that may be NULL (ST-SUP-RC01-OC46), or empty. A write that it refuses (SQLSTATE 23514) is ErrInvalid naming the
	// reference, as a write that Key refuses is.
	Check string
	// Required is true for a reference that the declaration requires. The generator gives it in a service that
	// declares creates_with_children: only a required reference can be the witness of a decision (ST-DECL-INV108,
	// ST-SUP-RP10-LC59), and a bind refuses a witness through a reference that is not marked required.
	Required bool
	// Marks is the statement Marks.Of of the referenced entity when its rows can go to the trash or the archive
	// (ST-SUP-RP10-LC72 to LC74), and empty otherwise and for the reference of the tree (Tree.Field). A create and a move
	// to a marked row are refused with it, and for a child entity the marks of the referenced row hold for its rows too. A
	// reference to a child entity of such an entity gives a statement in the same form that goes on from the row to its
	// parent: the parent's ID is the ID of the row above.
	Marks string
	// Rows is, for a reference of a child entity to an entity with a trash, the statement that reads the IDs of the rows
	// that name one referenced row: $1 is the tenant, $2 the ID of the referenced row and $3 the most IDs. The delete of a
	// row in the trash takes these rows with it (ST-SUP-RP10-LC76).
	Rows string
}

// Referrer is the composite foreign key of a reference of another entity to this one that is held within a field
// of this entity (ST-SUP-RP10-LC37): Key is the name of the key, Field the reference as Entity.field, such as
// Ticket.sprint_id, and Within the field of this entity, such as project_id. A write of this entity that the key
// refuses, such as an update that moves the row to another project while a ticket refers to it, is ErrInvalid.
type Referrer struct {
	Key, Field, Within string
}

// reference is one set reference of a value: the referenced entity and ID, and the declared permission and
// relation.
type reference struct {
	entity, resourceType, id, permission, relation string
	// readPermission and readPublic are the ReadPermission and ReadPublic of the declared reference.
	readPermission string
	readPublic     bool
	// field, within and key are the Field, Within and Key of the declared reference (ST-SUP-RP10-LC37).
	field, within, key string
	// marks is the Marks of the declared reference.
	marks string
	// atMost and count are the AtMost and Count of the declared reference.
	atMost int
	count  string
}

// references gives the set references of value, in the order of the declaration.
func (e *Entity[T]) references(value T) []reference {
	var refs []reference
	for _, r := range e.spec.Parent {
		if id := r.ID(value); id != "" {
			refs = append(refs, reference{entity: r.Entity, resourceType: r.ResourceType, id: id, permission: r.Permission,
				relation: r.Relation, readPermission: r.ReadPermission, readPublic: r.ReadPublic, field: r.Field, within: r.Within, key: r.Key, marks: r.Marks, atMost: r.AtMost, count: r.Count})
		}
	}
	return refs
}

// relations are the relations that the runtime writes or clears for the rows of the entity (relationNames), which the
// authorization handle of a command or a worker that writes it is bound with besides the fill's own.
func (e *Entity[T]) relations() []authz.Relation {
	if e.spec.ResourceType == "" {
		return nil
	}
	var out []authz.Relation
	for _, name := range e.relationNames() {
		out = append(out, authz.Relation{ResourceType: e.spec.ResourceType, Name: name})
	}
	return out
}

// runtimeRelations gives the relations that only the runtime writes for the rows of the entity: the relation of each
// declared relationship and of each parent reference (ST-SUP-Q118). A command that declares one of them gets no
// fill relation of it, so a fill cannot move an owner after create or relate a row to a parent with no permission
// on the parent.
func (e *Entity[T]) runtimeRelations() []authz.Relation {
	if e.spec.ResourceType == "" {
		return nil
	}
	var out []authz.Relation
	for _, rel := range e.spec.Relationships {
		out = append(out, authz.Relation{ResourceType: e.spec.ResourceType, Name: rel.Relation})
	}
	for _, ref := range e.spec.Parent {
		out = append(out, authz.Relation{ResourceType: e.spec.ResourceType, Name: ref.Relation})
	}
	if e.spec.Tenant {
		out = append(out, authz.Relation{ResourceType: e.spec.ResourceType, Name: authz.TenantRelation})
	}
	return out
}

// declaredTuple is the tuple of one declared relationship of a row before the row is written: its relation and its
// checked subject. The resource is the row's, whose key the row statement gives.
type declaredTuple struct {
	relation string
	subject  authz.Subject
}

// subjects builds and checks, before the row statement, the tuple of each declared relationship of value whose
// subject is set: for create, the caller's too; otherwise only the field-sourced ones, since the caller of an update
// or a delete is not the subject that the create wrote (ST-SUP-Q118). A refusal breaks the handle, so a fill that
// drops it commits nothing: a caller of another subject type and a create in a command that declares no permission
// that sets a field subject are internal errors, which the generators refuse; a field subject that no tuple can
// hold, such as *, a text with a character that a provider ID cannot hold or the resource ID of another tenant, is
// ErrInvalid naming the field.
func (r *Repository[T]) subjects(value T, create bool) ([]declaredTuple, error) {
	s, e := r.st, r.entity
	var tuples []declaredTuple
	for _, rel := range e.spec.Relationships {
		var subject authz.Subject
		switch {
		case rel.Field == nil && !create:
			continue
		case rel.Field == nil:
			if !rel.ofCaller(s.principal) {
				continue
			}
			subject = s.principal.Subject()
			if !s.principal.IsGuest() && subject.Type != rel.SubjectType {
				return nil, s.breakWith(internalf("the caller of the create of %s is a %s, and the relationship %s takes a %s", e.spec.Name, subject.Type, rel.Relation, rel.SubjectType))
			}
		default:
			subjectID := rel.Field(value)
			if subjectID == "" {
				continue
			}
			if create && s.mode == modeCommand && s.commandPermission == "" {
				return nil, s.breakWith(internalf("the command %s declares no permission and sets the subject of the relationship %s of %s, which the generators refuse", s.action, rel.Relation, e.spec.Name))
			}
			if rel.Resource {
				qualified, err := authz.ResourceID(s.tenant, subjectID)
				if err != nil {
					return nil, s.breakWith(&invalidError{field: rel.FieldName, reason: reasonSubject})
				}
				subjectID = qualified
			}
			subject = authz.Subject{Type: rel.SubjectType, ID: subjectID}
			if err := authz.CheckSubject(s.tenant, subject); err != nil {
				return nil, s.breakWith(&invalidError{field: rel.FieldName, reason: reasonSubject})
			}
		}
		tuples = append(tuples, declaredTuple{relation: rel.Relation, subject: subject})
	}
	// The row relates to its tenant at create, so a worker's tenant relation reaches it (ST-SUP-Q132).
	if create && e.spec.Tenant {
		resource, err := authz.TenantResource(s.tenant)
		if err != nil {
			return nil, s.breakWith(internalf("the tenant resource of a row of %s was not built", e.spec.Name))
		}
		tuples = append(tuples, declaredTuple{relation: authz.TenantRelation, subject: authz.Subject{Type: resource.Type, ID: resource.ID}})
	}
	return tuples, nil
}

// relateDeclared enqueues, through the authorization handle and after the row statement of the row id, op of each
// tuple of tuples: a touch on create and a delete on delete (ST-SUP-Q118). Each failure breaks the handle, so Run
// commits nothing, also when the fill drops the error.
func (r *Repository[T]) relateDeclared(ctx context.Context, id string, tuples []declaredTuple, op authz.Operation) error {
	s, e := r.st, r.entity
	if len(tuples) == 0 {
		return nil
	}
	resource, err := authz.NewResource(s.tenant, e.spec.ResourceType, id)
	if err != nil {
		return s.breakWith(internalf("the row of %s has a key that is not a resource key", e.spec.Name))
	}
	for _, t := range tuples {
		if err := s.writeTuple(ctx, authz.TupleWrite{Operation: op, Tuple: authz.Tuple{Resource: resource, Relation: t.relation, Subject: t.subject}}); err != nil {
			return err
		}
	}
	return nil
}

// writeTuple enqueues one tuple write through the authorization handle, after lock_timeout, or, in a CreateAll and a
// DeleteAll, keeps it for writeTuples. Each failure breaks the handle.
func (s *state) writeTuple(ctx context.Context, w authz.TupleWrite) error {
	if s.tuples != nil {
		*s.tuples = append(*s.tuples, w)
		return nil
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, "relate", err)
	}
	var err error
	switch {
	case w.Operation == authz.OperationTouch:
		_, err = s.az.Relate(ctx, w.Tuple)
	case w.Operation == authz.OperationDelete:
		_, err = s.az.Unrelate(ctx, w.Tuple)
	case w.Deleted:
		_, err = s.az.UnrelateDeleted(ctx, w.Tuple.Resource, w.Tuple.Relation)
	default:
		_, err = s.az.UnrelateAll(ctx, w.Tuple.Resource, w.Tuple.Relation)
	}
	if err != nil {
		return s.afterWrite(ctx, "relate", err)
	}
	return nil
}

// writeTuples enqueues the kept tuple writes of a call over many rows in one step, with the clean-up of the rows that
// it removed, after it ended the shares of the rows that the call deleted, and ends the keeping.
func (s *state) writeTuples(ctx context.Context) error {
	writes, removed, unshared := *s.tuples, s.removed, s.unshared
	s.tuples, s.removed, s.unshared = nil, nil, nil
	for _, statement := range slices.Sorted(maps.Keys(unshared)) {
		if err := s.endShares(ctx, statement, unshared[statement]...); err != nil {
			return err
		}
	}
	if len(writes) == 0 && len(removed) == 0 {
		return nil
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, "relate", err)
	}
	if _, err := s.az.WriteAll(ctx, writes); err != nil {
		return s.afterWrite(ctx, "relate", err)
	}
	for _, resourceType := range slices.Sorted(maps.Keys(removed)) {
		if err := s.az.RemoveRows(ctx, resourceType, removed[resourceType]); err != nil {
			return s.afterWrite(ctx, "clean up", err)
		}
	}
	return nil
}

// afterWrite maps an error of the authorization handle after the row statement of a write: a database error or a
// cancel is a statement failure, and every other error is an internal error. Both break the handle, so the row is
// never committed without its tuples and its audit row (ST-SUP-Q118).
func (s *state) afterWrite(ctx context.Context, step string, err error) error {
	if sqlState(err) != "" || ctx.Err() != nil {
		return s.fail(ctx, step, err)
	}
	return s.breakWith(internalf("the %s of a tuple of the written row was not enqueued", step))
}

// unrelateAll enqueues, through the authorization handle in the transaction of the delete of the row id, after the
// row statement, the filtered delete of every tuple of the row's resource in each relation of the entity's resource
// type, whatever its subject (ST-SUP-Q118, delete path 1, and M3 of the security review of PR #272): each relation
// that the schema declares on the type (EntitySpec.Relations), so also a tuple that a fill or an operator wrote, and
// each relation of a declared relationship and of a reference. Each filter names exactly the row's resource type,
// its tenant-qualified ID and the one relation, so the tuples of every other row stay. Each failure breaks the
// handle. gone tells that the transaction deletes the row, so the filtered deletes yield (ST-SUP-RP06-LC30); those of the
// root of a tree that only gets its mark do not, because the row stays until the worker deletes it.
func (r *Repository[T]) unrelateAll(ctx context.Context, id string, gone bool) error {
	s, e := r.st, r.entity
	if e.spec.ResourceType == "" {
		return nil
	}
	relations := e.relationNames()
	if len(relations) == 0 {
		return nil
	}
	if s.removed != nil && e.spec.Cleanup {
		s.removed[e.spec.ResourceType] = append(s.removed[e.spec.ResourceType], id)
		return nil
	}
	resource, err := authz.NewResource(s.tenant, e.spec.ResourceType, id)
	if err != nil {
		return s.breakWith(internalf("the row of %s has a key that is not a resource key", e.spec.Name))
	}
	for _, relation := range relations {
		if err := s.writeTuple(ctx, authz.TupleWrite{Operation: authz.OperationDeleteRelation, Tuple: authz.Tuple{Resource: resource, Relation: relation}, Deleted: gone}); err != nil {
			return err
		}
	}
	return nil
}

// clearRemoved deletes, before a new row is related, the relationships of a removed row whose ID the new row ids takes
// and which wait for the clean-up of the relay (ST-SUP-RP06-LC29): through the destination of the grants, so the deletes
// land before the grants of the new row. They do not yield (ST-SUP-RP06-LC30): the grants of the new row wait for them. A
// CreateAll asks once for all of its rows, at its end.
func (r *Repository[T]) clearRemoved(ctx context.Context, ids ...string) error {
	s, e := r.st, r.entity
	if !e.spec.Cleanup || s.tuples != nil {
		return nil
	}
	removed, err := s.az.Removed(ctx, e.spec.ResourceType, ids)
	if err != nil {
		return s.afterWrite(ctx, "clean up", err)
	}
	for _, id := range removed {
		if err := r.unrelateAll(ctx, id, false); err != nil {
			return err
		}
	}
	return nil
}

// relationNames gives, once each and in a fixed order, the relations of the entity's resource type that a delete
// of a row clears: the schema's, then those of the declared relationships and the references.
func (e *Entity[T]) relationNames() []string {
	var names []string
	add := func(name string) {
		if name != "" && !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	for _, name := range e.spec.Relations {
		add(name)
	}
	for _, rel := range e.spec.Relationships {
		add(rel.Relation)
	}
	for _, ref := range e.spec.Parent {
		add(ref.Relation)
	}
	if e.spec.Tenant {
		add(authz.TenantRelation)
	}
	return names
}

// Entity is the repository declaration of one entity, which NewEntity checks once.
type Entity[T any] struct {
	spec EntitySpec[T]
	// contracted is set once the contract step of the open seals of the entity dropped their clear columns: the
	// statements, the scan and the values of AfterSeal then run (ST-SUP-RP10-LC49).
	contracted atomic.Bool
	// switchedAt is the count of sealSwitches at the switch of the entity.
	switchedAt atomic.Int64
	// recheckAt is the time, in Unix nanoseconds, of the next catalog check of recheckSeal while contracted is set.
	recheckAt atomic.Int64
	// strayLogged is set once recheckSeal logged a clear column with no seal checkpoint.
	strayLogged atomic.Bool
	// uniqueNames holds the fields that uniqueFields gave for each table and index name, so the split of a name runs
	// once (security review of PR #490, I3). It holds at most maxUniqueNames names.
	uniqueNames sync.Map
	uniqueCount atomic.Int64
	// owner is the runtime that registered the entity in its Config.Entities; an entity registers with one runtime
	// only.
	owner *Runtime
}

// Declared is an entity that a command or a worker declares it writes: an *Entity of any type.
type Declared interface {
	entityName() string
	auditType() string
	readOnly() bool
	register(rt *Runtime) error
	relations() []authz.Relation
	runtimeRelations() []authz.Relation
	recheckSeal(ctx context.Context, db *sql.DB)
	witnessEntity() witnessEntity
}

func (e *Entity[T]) entityName() string { return e.spec.Name }

// resourceTypeName is the resource type of the entity, or empty for one that takes its authorization from a parent.
func (e *Entity[T]) resourceTypeName() string { return e.spec.ResourceType }

// registerMu guards the owner of every entity.
var registerMu sync.Mutex

// register makes rt the one runtime of the entity, and refuses an entity that another runtime registered.
func (e *Entity[T]) register(rt *Runtime) error {
	registerMu.Lock()
	defer registerMu.Unlock()
	if e.owner != nil && e.owner != rt {
		return fmt.Errorf("command: the entity %s is registered with another runtime", e.spec.Name)
	}
	e.owner = rt
	return nil
}

// Name is the entity's name.
func (e *Entity[T]) Name() string { return e.spec.Name }

// sealedEntity tells whether the entity has a readable secret field, or a file field that it writes, which needs the
// key ring.
func (e *Entity[T]) sealedEntity() bool {
	return e.spec.Sealed || (len(e.spec.Files) > 0 && !e.spec.ReadOnly)
}

// largestFile gives the most bytes of a file that the entity writes.
func (e *Entity[T]) largestFile() (most int64) {
	for _, f := range e.spec.Files {
		if !e.spec.ReadOnly {
			most = max(most, f.MaxBytes)
		}
	}
	return most
}

// NewEntity checks the declaration of one entity and makes its repository declaration. It refuses a missing name,
// statement or function, a statement that does not take the tenant as $1, a locked read without its lock clause,
// and a negative LockAtMost.
func NewEntity[T any](spec EntitySpec[T]) (_ *Entity[T], err error) {
	defer func() { err = fault.Refused("entity", spec.Name, err) }()
	if spec.Name == "" {
		return nil, errors.New("command: an entity needs a name")
	}
	// The resource type tenant is the tenant resource of the worker tuples: a row of it whose key is its tenant's ID
	// would be that resource, and its delete would clear the tuple of each worker (ST-SUP-RC35-OC13, ST-SUP-Q132).
	if spec.ResourceType == authz.TenantType {
		return nil, fmt.Errorf("command: the entity %s has the resource type %s, which is reserved for the tenant resource that holds the tuple of each worker; give it another resource type", spec.Name, authz.TenantType)
	}
	if err := checkUnchanged(spec.Name, spec.PII || len(spec.Files) > 0, spec.Unchanged); err != nil {
		return nil, err
	}
	if (spec.EventData == nil) != (spec.EventVersion == 0) || spec.EventVersion < 0 {
		return nil, fmt.Errorf("command: the entity %s needs EventData with an EventVersion from 1, or neither", spec.Name)
	}
	if spec.EventData == nil && len(spec.EventPII) > 0 {
		return nil, fmt.Errorf("command: the entity %s names pii event fields and has no EventData", spec.Name)
	}
	spec.EventPII = slices.Clone(spec.EventPII)
	if spec.ReadOnly {
		return newReadOnly(spec)
	}
	statements := map[string]string{"Select": spec.Select, "SelectForUpdate": spec.SelectForUpdate,
		"SelectForDelete": spec.SelectForDelete, "Insert": spec.Insert, "Update": spec.Update, "Delete": spec.Delete}
	for name, text := range statements {
		if !strings.Contains(text, "$1") {
			return nil, fmt.Errorf("command: the statement %s of %s does not take the tenant as $1", name, spec.Name)
		}
	}
	if !strings.Contains(strings.ToUpper(spec.SelectForUpdate), "FOR NO KEY UPDATE") {
		return nil, fmt.Errorf("command: the statement SelectForUpdate of %s does not lock FOR NO KEY UPDATE", spec.Name)
	}
	if err := spec.AfterSeal.check(spec.Name); err != nil {
		return nil, err
	}
	upper := strings.ToUpper(spec.SelectForDelete)
	if !strings.Contains(upper, "FOR UPDATE") || strings.Contains(upper, "NO KEY") {
		return nil, fmt.Errorf("command: the statement SelectForDelete of %s does not lock FOR UPDATE", spec.Name)
	}
	if spec.Scan == nil || spec.Values == nil || spec.State == nil || spec.KeyChanged == nil || spec.Clone == nil ||
		spec.ValidID == nil {
		return nil, fmt.Errorf("command: the entity %s needs Scan, Values, State, KeyChanged, Clone and ValidID", spec.Name)
	}
	if spec.LockAtMost < 0 {
		return nil, fmt.Errorf("command: the entity %s declares a negative Lock at most", spec.Name)
	}
	if err := checkFileFields(spec.Name, spec.Files); err != nil {
		return nil, err
	}
	spec.Files = slices.Clone(spec.Files)
	if err := checkRowsStatement(spec.Name, "DeleteRows", spec.DeleteRows); err != nil {
		return nil, err
	}
	if err := checkRowsStatement(spec.Name, "EndShares", spec.EndShares); err != nil {
		return nil, err
	}
	if spec.EndShares != "" && spec.ResourceType == "" {
		return nil, fmt.Errorf("command: the entity %s has shares and no resource type", spec.Name)
	}

	if spec.ResourceType != "" && spec.ReadPermission == "" {
		return nil, fmt.Errorf("command: the entity %s has a resource type and no read permission", spec.Name)
	}
	for i, r := range spec.Parent {
		if r.Entity == "" || r.ID == nil {
			return nil, fmt.Errorf("command: a reference of %s needs the referenced entity and the reader of its ID", spec.Name)
		}
		if err := checkAtMost(spec.Name, r); err != nil {
			return nil, err
		}
		// A reference held within a field names itself and its key, and the entity reads the field (ST-SUP-RP10-LC37).
		if r.Within != "" && (r.Field == "" || r.Key == "" || spec.Within[r.Within] == nil) {
			return nil, fmt.Errorf("command: the reference of %s to %s is held within %s, which needs its Field, its Key and a reader of %s in Within", spec.Name, r.Entity, r.Within, r.Within)
		}
		if r.Relation != "" {
			if spec.ResourceType == "" || r.ResourceType == "" {
				return nil, fmt.Errorf("command: the reference of %s to %s writes a relation, which needs a resource type on both", spec.Name, r.Entity)
			}
			if _, err := authz.ParseRelation(spec.ResourceType + "#" + r.Relation); err != nil {
				return nil, fmt.Errorf("command: the relation of the reference of %s to %s: %w", spec.Name, r.Entity, err)
			}
		}
		for _, other := range spec.Parent[:i] {
			if r.Relation != "" && other.Relation == r.Relation {
				return nil, fmt.Errorf("command: two references of %s write the relation %s", spec.Name, r.Relation)
			}
		}
	}
	for i, r := range spec.Relationships {
		if spec.ResourceType == "" || r.SubjectType == "" {
			return nil, fmt.Errorf("command: the relationship %s of %s needs a resource type on the entity and a subject type", r.Relation, spec.Name)
		}
		if _, err := authz.ParseRelation(spec.ResourceType + "#" + r.Relation); err != nil {
			return nil, fmt.Errorf("command: the relationship of %s: %w", spec.Name, err)
		}
		if r.Guest && r.Field != nil {
			return nil, fmt.Errorf("command: the relationship %s of %s takes its subject from a field, which never names a guest", r.Relation, spec.Name)
		}
		if (r.Field == nil) != (r.FieldName == "") {
			return nil, fmt.Errorf("command: the relationship %s of %s needs the field name with the field, and only then", r.Relation, spec.Name)
		}
		if (r.Field == nil && r.Resource) || slices.ContainsFunc(spec.Relationships[:i], func(o Relationship[T]) bool { return o.Relation == r.Relation }) ||
			slices.ContainsFunc(spec.Parent, func(o Reference[T]) bool { return o.Relation == r.Relation }) {
			return nil, fmt.Errorf("command: the relationship %s of %s is given twice, also writes a reference's relation, or takes a caller as a resource", r.Relation, spec.Name)
		}
	}
	if spec.Tenant && (spec.ResourceType == "" || slices.ContainsFunc(spec.Relationships, func(o Relationship[T]) bool { return o.Relation == authz.TenantRelation }) ||
		slices.ContainsFunc(spec.Parent, func(o Reference[T]) bool { return o.Relation == authz.TenantRelation })) {
		return nil, fmt.Errorf("command: the relation tenant of %s needs a resource type on the entity, and no relationship or reference may write it", spec.Name)
	}
	for _, name := range spec.Relations {
		if spec.ResourceType == "" {
			return nil, fmt.Errorf("command: the schema relations of %s need a resource type on the entity", spec.Name)
		}
		if _, err := authz.ParseRelation(spec.ResourceType + "#" + name); err != nil {
			return nil, fmt.Errorf("command: a schema relation of %s: %w", spec.Name, err)
		}
	}
	if err := checkFollows(spec.Name, spec.Follows); err != nil {
		return nil, err
	}
	spec.Follows = slices.Clone(spec.Follows)
	tree, err := checkTree(spec)
	if err != nil {
		return nil, err
	}
	spec.Tree = tree
	if spec.Marks, err = checkMarks(spec); err != nil {
		return nil, err
	}
	if spec.TrashAbove, err = checkTrashAbove(spec); err != nil {
		return nil, err
	}
	if spec.Removal, err = checkRemoval(spec); err != nil {
		return nil, err
	}
	if spec.Caller, err = checkCaller(spec); err != nil {
		return nil, err
	}
	// A link names its own row as a parent for the marks of the row, and decides nothing on it.
	if spec.Link && (spec.ResourceType != "" || slices.ContainsFunc(spec.Parent, func(p Reference[T]) bool { return !p.ReadPublic || p.Marks == "" })) {
		return nil, fmt.Errorf("command: the link %s has a resource type or a parent, and a link is read with no decision", spec.Name)
	}
	spec.Parent = slices.Clone(spec.Parent)
	spec.Relationships = slices.Clone(spec.Relationships)
	spec.Relations = slices.Clone(spec.Relations)
	return &Entity[T]{spec: spec}, nil
}

// newReadOnly checks the read-only declaration of an entity that a worker reads (ST-SUP-RP10-LC53): only Select, which
// takes the tenant as $1, and Scan, Clone and ValidID; no write statement, no write function, no secret, no relation
// and no lock.
func newReadOnly[T any](spec EntitySpec[T]) (*Entity[T], error) {
	if !strings.Contains(spec.Select, "$1") || spec.Scan == nil || spec.Clone == nil || spec.ValidID == nil {
		return nil, fmt.Errorf("command: the read-only entity %s needs a Select that takes the tenant as $1, Scan, Clone and ValidID", spec.Name)
	}
	if len(spec.Follows) > 0 {
		return nil, fmt.Errorf("command: the read-only entity %s has Follows, which only a write reads", spec.Name)
	}
	if spec.SelectForUpdate != "" || spec.SelectForDelete != "" || spec.Insert != "" || spec.Update != "" || spec.Delete != "" ||
		spec.Values != nil || spec.State != nil || spec.KeyChanged != nil || spec.Sealed || len(spec.Relationships) > 0 ||
		len(spec.Relations) > 0 || spec.Tenant || spec.Removal != nil || spec.Link || spec.LockAtMost != 0 || spec.EventData != nil {
		return nil, fmt.Errorf("command: the read-only entity %s has a statement other than Select, a write function, a sealed field, a relation, events, a Lock at most or the mark of a link", spec.Name)
	}
	if spec.ResourceType != "" && spec.ReadPermission == "" {
		return nil, fmt.Errorf("command: the entity %s has a resource type and no read permission", spec.Name)
	}
	for _, r := range spec.Parent {
		if r.Entity == "" || r.ID == nil {
			return nil, fmt.Errorf("command: a reference of %s needs the referenced entity and the reader of its ID", spec.Name)
		}
	}
	tree, err := checkTree(spec)
	if err != nil {
		return nil, err
	}
	if spec.Tree = tree; len(spec.Caller) > 0 {
		return nil, fmt.Errorf("command: the read-only entity %s fills no field with its caller", spec.Name)
	}
	if spec.TrashAbove, err = checkTrashAbove(spec); err != nil {
		return nil, err
	}
	if spec.Marks, err = checkMarks(spec); err != nil {
		return nil, err
	}
	spec.Parent = slices.Clone(spec.Parent)
	return &Entity[T]{spec: spec}, nil
}

// eventData gives the declared event fields of a value and their version (ST-SUP-RP10-LC55), and the mark of the scan of
// each file of a field that declares one (ST-SUP-RP31-LC06), or nil for an entity with none of them.
func (e *Entity[T]) eventData(value T) *eventData {
	var data *eventData
	if e.spec.EventData != nil {
		data = &eventData{declared: true, fields: e.spec.EventData(value), version: e.spec.EventVersion}
	}
	for _, f := range e.spec.Files {
		file := f.Get(value)
		if !f.Scan || file.IsZero() {
			continue
		}
		if data == nil {
			data = &eventData{}
		}
		if data.scans == nil {
			data.scans = map[string]string{}
		}
		data.scans[f.Name] = file.Scan()
	}
	return data
}

// deletedData is eventData for a delete of the row value: each declared field that is pii is null, so that an erasure
// sends no personal value (ST-SUP-RP10-LC55). Beside EventPII, a member with the name of a pii column is null too, so
// that a declaration with no EventPII sends no value of a field whose column has its name.
func (e *Entity[T]) deletedData(value T) *eventData {
	data := e.eventData(value)
	if data == nil {
		return nil
	}
	data.scans = nil
	for name := range data.fields {
		if slices.Contains(e.spec.EventPII, name) || e.spec.Fields[name] == audit.PII {
			data.fields[name] = nil
		}
	}
	return data
}

// readOnly tells whether the entity is the read-only declaration of an entity that a worker reads.
func (e *Entity[T]) readOnly() bool { return e.spec.ReadOnly }

// readPermission is the read permission of the entity, which a list of a read-only child of a command decides on its
// parent row (decideParentRead).
func (e *Entity[T]) readPermission() string { return e.spec.ReadPermission }

// resourceType is the audit resource type of the entity.
func (e *Entity[T]) auditType() string {
	if e.spec.ResourceType != "" {
		return e.spec.ResourceType
	}
	return e.spec.Name
}

// ListSpec is one generated list of an entity. Read reads the matching rows with no lock: $1 is the tenant, $2 the
// most rows to return, and the list's filter values follow from $3. Lock locks matching rows: $1 is the tenant, $2
// the IDs to lock as a text array, which the statement casts to the type of the key, such as $2::uuid[], and the same filter values follow from $3; it applies the filter again, orders by
// the primary key and locks FOR NO KEY UPDATE (ST-SUP-RP10-LC27). Both return the columns of the entity's Scan.
//
// The generator emits each list of a command's or a worker's declaration in its contract, with its statements built
// from the entity of the release and its Values (ST-SUP-RC35-OC15, ST-SUP-RC32-OC16), and the CommandSpec.Lists or
// WorkerSpec.Lists of the declaration names it; the generated upsert key of a collection is a list of its upsert
// command too. Since runtime v0.127.0 every handle takes only a list that its declaration declares, so no fill gives
// SQL text (ST-SUP-RP10-LC38): declare the list under lists: of the command or the worker.
type ListSpec struct {
	Name string
	Read string
	Lock string
	// ReadAfterSeal and LockAfterSeal are Read and Lock after the contract step of each open seal of the entity, with
	// the sealed column alone, which the runtime takes once the contract dropped the clear columns; empty for an
	// entity with no open seal (ST-SUP-RP10-LC49).
	ReadAfterSeal, LockAfterSeal string
	// Values are the declared values of the filter, for the parameters from $3 in their order: each a constant of
	// the field type, or the time of the run. A list with Values takes no filter values from the fill: the handle
	// binds them (ST-DECL-INV94, ST-SUP-RC35-OC15). DeclaredValues makes it; a pointer keeps ListSpec comparable.
	Values *ListValues
}

// ListValues are the declared values of the filter of a list, in the order of their parameters.
type ListValues struct{ values []ListValue }

// DeclaredValues gives the declared values of a list filter, for ListSpec.Values.
func DeclaredValues(values ...ListValue) *ListValues {
	return &ListValues{values: slices.Clone(values)}
}

// all gives the values; a nil ListValues has none.
func (v *ListValues) all() []ListValue {
	if v == nil {
		return nil
	}
	return v.values
}

// ListValue is one declared value of a list filter: Constant, the time of the run when RunTime is true, which is the
// due tick time of a worker run and the time at the start of a consumer run, or the parameter Param, which the fill
// gives at call time through the generated function of the list (List.With). The handle binds each value as a SQL
// parameter, never as text (ST-SUP-RP10-LC38).
type ListValue struct {
	Constant any
	RunTime  bool
	// Param is the declared name of a parameter, such as order_id; empty for a constant or the time of the run.
	Param string
	// Key tells that the parameter holds the key of a row, such as a reference: the handle checks it with the key
	// check of the entity and gives an empty list for a value that the check refuses (ST-SUP-RP10-LC38).
	Key bool
	// KeyOf is the kind of key of the entity whose key the parameter holds, such as the referenced entity of a
	// reference field: KeyUUID checks it with ValidUUID. Empty takes the key check of the listed entity, as code of a
	// runtime before v0.131.0 has it (security review of PR #416, sec-416b). It is a kind, not a function, so
	// ListValue stays comparable (ST-STD-RUNTIME-R03).
	KeyOf KeyKind
	// Parent is the entity of the parent row of a list over a child entity, such as Order: the fill gives that loaded
	// row through With, and the handle decides on it before it reads a row and binds its ID (ST-SUP-RP10-LC38).
	Parent string
}

// KeyKind is the kind of key of an entity, which a key parameter of a list is checked by.
type KeyKind string

// KeyUUID is the key of an entity whose keys are UUIDs, as every generated entity has: ValidUUID checks it.
const KeyUUID KeyKind = "uuid"

// List is one checked list of an entity, or that list with its parameters bound (With).
type List[T any] struct {
	entity *Entity[T]
	spec   ListSpec
	// binding is the binding that With made, or nil for the list that NewList made. A pointer keeps List comparable.
	binding *listBinding[T]
}

// listBinding is the binding of a list: the list that NewList made, the bound parameters, and why they do not fit
// the declared parameters.
type listBinding[T any] struct {
	declared *List[T]
	params   []any
	bad      string
}

// AnyList is a list of any entity, which CommandSpec.Lists and WorkerSpec.Lists hold. Only a *List made by NewList
// is one.
type AnyList interface {
	listEntity() Declared
	listName() string
	listBound() bool
	listNil() bool
	// listHeld gives the list that the handle looks up and the copy of its declaration that the handle holds it to.
	listHeld() (AnyList, listCopy)
}

// listCopy is a copy of the declaration of a list: its entity, its name, its statements and its values. The handle
// takes a declared list only while it still has this declaration, so a fill that overwrites the list through its
// pointer, such as *commands.PlaceOrderOfOrder = *command.Must(command.NewList(...)), gets a list that the handle
// refuses (security review of PR #421, L1).
type listCopy struct {
	entity                       Declared
	name, read, lock             string
	readAfterSeal, lockAfterSeal string
	values                       []ListValue
}

func (c listCopy) same(o listCopy) bool {
	return c.entity == o.entity && c.name == o.name && c.read == o.read && c.lock == o.lock &&
		c.readAfterSeal == o.readAfterSeal && c.lockAfterSeal == o.lockAfterSeal && slices.Equal(c.values, o.values)
}

func (l *List[T]) listCopy() listCopy {
	return listCopy{entity: l.entity, name: l.spec.Name, read: l.spec.Read, lock: l.spec.Lock, readAfterSeal: l.spec.ReadAfterSeal,
		lockAfterSeal: l.spec.LockAfterSeal, values: slices.Clone(l.spec.Values.all())}
}

func (l *List[T]) listHeld() (AnyList, listCopy) { return l, l.listCopy() }

// heldList is a declared list with the copy of its declaration that Snapshot took.
type heldList struct {
	AnyList
	held listCopy
}

func (h heldList) listHeld() (AnyList, listCopy) { return h.AnyList, h.held }

// Snapshot gives the declared lists for CommandSpec.Lists or WorkerSpec.Lists, each with a copy of its declaration
// taken now. The generated contract package calls it when it starts, before the init of any fill runs, so a fill
// that later overwrites a list through its pointer gets a list that the handle refuses (ST-SUP-RP10-LC38, security
// review of PR #421, L1). A nil list stays nil, and the spec refuses it.
func Snapshot(lists ...AnyList) []AnyList {
	out := make([]AnyList, len(lists))
	for i, l := range lists {
		if l == nil || l.listNil() {
			out[i] = l
			continue
		}
		list, held := l.listHeld()
		out[i] = heldList{AnyList: list, held: held}
	}
	return out
}

func (l *List[T]) listEntity() Declared { return l.entity }
func (l *List[T]) listName() string     { return l.spec.Name }
func (l *List[T]) listBound() bool      { return l.binding != nil }
func (l *List[T]) listNil() bool        { return l == nil }

// root gives the list that NewList made.
func (l *List[T]) root() *List[T] {
	if l.binding != nil {
		return l.binding.declared
	}
	return l
}

// With gives the list l with its parameters bound, in the order of the Param values of its Values. The generated
// function of a declared list with parameters calls it with typed Go values, such as the ID of a request or a field
// of a message (ST-SUP-RP10-LC38). The handle binds each one as a SQL parameter, never as text, and refuses, as an
// internal error, a binding whose count does not fit or whose value is not a bool, a string, an int32, an int64, a
// float32, a float64 or a time.Time, or a pointer to one, which is the Go value of an optional field and binds NULL
// when it is nil.
func (l *List[T]) With(params ...any) *List[T] {
	if l == nil {
		return nil
	}
	root := l.root()
	binding := &listBinding[T]{declared: root, params: slices.Clone(params)}
	bound := &List[T]{entity: root.entity, spec: root.spec, binding: binding}
	var slots []ListValue
	for _, v := range root.spec.Values.all() {
		if v.Param != "" || v.Parent != "" {
			slots = append(slots, v)
		}
	}
	if len(params) != len(slots) {
		binding.bad = fmt.Sprintf("it takes %d parameters and got %d", len(slots), len(params))
		return bound
	}
	for i, p := range params {
		if slots[i].Parent != "" {
			if ref, ok := p.(Ref); !ok || ref == nil || refOf(ref).entity != slots[i].Parent {
				binding.bad = fmt.Sprintf("its parameter %d is not a loaded row of %s", i+1, slots[i].Parent)
				return bound
			}
			continue
		}
		switch p.(type) {
		case bool, string, int32, int64, float32, float64, time.Time,
			*bool, *string, *int32, *int64, *float32, *float64, *time.Time:
		default:
			binding.bad = fmt.Sprintf("its parameter %d is not a bool, a string, an int32, an int64, a float32, a float64 or a time", i+1)
			return bound
		}
	}
	return bound
}

// NewList checks one list of e. It refuses a list whose statements do not take the tenant as $1 and whose Lock does
// not order by the key and lock FOR NO KEY UPDATE. A list with a Lock needs an entity that declares Lock at most.
//
// Every handle takes only a list that the generated CommandSpec.Lists or WorkerSpec.Lists of its declaration
// declares, so a list that a fill makes itself is refused at its use (ST-SUP-RP10-LC38). A value is at most one of a
// constant, the time of the run and a parameter, and each parameter name is given once. Each statement of a list of an
// entity with Marks holds the condition of each mark.
func NewList[T any](e *Entity[T], spec ListSpec) (_ *List[T], err error) {
	defer func() { err = fault.Refused("list", spec.Name, err) }()
	if e == nil || spec.Name == "" || !strings.Contains(spec.Read, "$1") {
		return nil, errors.New("command: a list needs its entity, a name and a Read statement that takes the tenant as $1")
	}
	// The statements after the seal contract come with an entity with an open seal, and in the same shape.
	if (spec.ReadAfterSeal != "") != (e.spec.AfterSeal != nil) || (spec.LockAfterSeal != "") != (spec.Lock != "" && e.spec.AfterSeal != nil) ||
		(spec.ReadAfterSeal != "" && !strings.Contains(spec.ReadAfterSeal, "$1")) {
		return nil, fmt.Errorf("command: the list %s gives its statements after the seal contract only for an entity with an open seal, and each takes the tenant as $1", spec.Name)
	}
	for _, lock := range []string{spec.Lock, spec.LockAfterSeal} {
		if lock == "" {
			continue
		}
		upper := strings.ToUpper(lock)
		if !strings.Contains(lock, "$1") || !strings.Contains(upper, "ORDER BY") ||
			!strings.Contains(upper, "FOR NO KEY UPDATE") {
			return nil, fmt.Errorf("command: the Lock of the list %s does not take the tenant as $1, order by the key and lock FOR NO KEY UPDATE", spec.Name)
		}
	}
	if spec.Lock != "" {
		if e.spec.LockAtMost == 0 || e.spec.ReadOnly {
			return nil, fmt.Errorf("command: the list %s locks rows of %s, which declares no Lock at most or is read-only", spec.Name, e.spec.Name)
		}
	}
	if err := e.checkListMarks(spec.Name, spec.Read, spec.Lock, spec.ReadAfterSeal, spec.LockAfterSeal); err != nil {
		return nil, err
	}
	params := map[string]bool{}
	for i, v := range spec.Values.all() {
		kinds := 0
		for _, set := range []bool{v.Constant != nil, v.RunTime, v.Param != "", v.Parent != ""} {
			if set {
				kinds++
			}
		}
		if kinds > 1 {
			return nil, fmt.Errorf("command: the value %d of the list %s is more than one of a constant, the time of the run, a parameter and a parent", i+1, spec.Name)
		}
		if v.Parent != "" && !e.isChild() {
			return nil, fmt.Errorf("command: the list %s takes a parent row, and %s is not a child entity", spec.Name, e.spec.Name)
		}
		if v.Param != "" {
			if params[v.Param] {
				return nil, fmt.Errorf("command: the list %s declares the parameter %s twice", spec.Name, v.Param)
			}
			params[v.Param] = true
		}
	}
	if spec.Values != nil {
		spec.Values = DeclaredValues(spec.Values.all()...)
	}
	return &List[T]{entity: e, spec: spec}, nil
}

// checkLists gives the lists that the command or worker owner declares, by list. It refuses a nil list, a list with
// bound parameters, which is not the declared list, and a list of an entity that the owner does not write.
func checkLists(owner string, lists []AnyList, writes ...map[Declared]bool) (map[AnyList]listCopy, error) {
	out := make(map[AnyList]listCopy, len(lists))
	for _, l := range lists {
		if l == nil || l.listNil() {
			return nil, fmt.Errorf("command: %s declares a nil list", owner)
		}
		if l.listBound() {
			return nil, fmt.Errorf("command: %s declares the list %s with bound parameters; declare the list itself", owner, l.listName())
		}
		declared := false
		for _, set := range writes {
			declared = declared || set[l.listEntity()]
		}
		if !declared {
			return nil, fmt.Errorf("command: %s declares the list %s of %s, which it does not write", owner, l.listName(), l.listEntity().entityName())
		}
		list, held := l.listHeld()
		out[list] = held
	}
	return out, nil
}

// lockMode is the lock that a loaded value's read took.
type lockMode uint8

const (
	lockNone lockMode = iota
	lockUpdate
	lockDelete
)

// Loaded is the loaded type of the entity T, such as LoadedReservation = command.Loaded[Reservation]: a pointer to a
// value that only a handle makes (ST-SUP-RP10-LC15). It has no exported field and no constructor, and no other type
// converts to it. The query handle gives the same type, from the internal package loaded, so a generated probe
// method takes the loaded value of either handle.
type Loaded[T any] = *loaded.Value[T]

// Ref is a loaded value of any entity, which an effect or a decision names (ST-SUP-RP10-LC08).
type Ref = loaded.Any

// rowRef is what a Ref gives the runtime: the row's resource, its token and the handle state that made it. The
// state of a value that another handle, such as a query handle, made is nil here.
type rowRef struct {
	st           *state
	entity       string
	entityRef    any
	resourceType string
	id           string
	token        string
	lock         lockMode
	version      int64
	// write is the write token of a value that a write of this handle returned, or zero (ST-SUP-RP10-LC59).
	write uint64
	// value is the loaded value itself, which a within check reads (ST-SUP-RP10-LC37).
	value Ref
}

func refOf(r Ref) rowRef {
	ref, ok := loaded.Of(r)
	if !ok {
		return rowRef{}
	}
	st, _ := ref.Owner.(*state)
	return rowRef{st: st, entity: ref.EntityName, entityRef: ref.Entity, resourceType: ref.ResourceType, id: ref.ID,
		token: ref.Token, lock: lockMode(ref.Lock), version: ref.Version, write: ref.Write, value: r}
}

// newLoaded makes the loaded value of one row that the handle state s read.
func newLoaded[T any](value T, meta Meta, e *Entity[T], s *state, lock lockMode) Loaded[T] {
	return newWritten(value, meta, e, s, lock, 0)
}

// newWritten makes the loaded value of one row that the write of the handle state s with the write token write
// wrote (ST-SUP-RP10-LC59).
func newWritten[T any](value T, meta Meta, e *Entity[T], s *state, lock lockMode, write uint64) Loaded[T] {
	return loaded.New(value, e.spec.Clone, loaded.Ref{Owner: s, Entity: e, EntityName: e.spec.Name, ResourceType: e.spec.ResourceType,
		ID: meta.ID, Version: meta.Version, Token: meta.Token, Lock: uint8(lock), Write: write, Marks: meta.Marks})
}

// isChild reports whether the entity is a child: it has a Parent and no resource type, so it takes its authorization
// from its parent (ST-SUP-RP10-LC05).
func (r *Repository[T]) isChild() bool { return r.entity.isChild() }

func (e *Entity[T]) isChild() bool { return len(e.spec.Parent) > 0 && e.spec.ResourceType == "" }

// parentsOf gives the set references of the loaded value ref, for a child entity, and false for any other entity or
// a value of another entity.
func (e *Entity[T]) parentsOf(ref Ref) ([]reference, bool) {
	l, ok := ref.(Loaded[T])
	if !ok || !e.isChild() {
		return nil, false
	}
	value, _, ok := loaded.Fields(l)
	if !ok {
		return nil, false
	}
	return e.references(value), true
}

// nonNil drops the nil values of parents, so Create(ctx, value, nil) gives no parent.
func nonNil(parents []Ref) []Ref {
	out := make([]Ref, 0, len(parents))
	for _, p := range parents {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}

// matchParents finds, for each of refs, the loaded value of this handle among parents that is the referenced row,
// the same entity and the same ID. It refuses, as an internal error, a reference with no loaded value and a loaded
// value of another handle; used marks each parent that a reference takes. Two references can name one row, for which
// a caller may give one loaded value or load the row for each reference: a reference takes a value of its row that no
// reference took yet, or else the first one, and each reference is decided for itself (decideReference).
func (s *state) matchParents(verb, entity string, refs []reference, parents []Ref, used []bool) ([]rowRef, error) {
	out := make([]rowRef, len(refs))
	for i, ref := range refs {
		found := -1
		for j, p := range parents {
			if pr := refOf(p); pr.st == s && pr.entity == ref.entity && pr.id == ref.id && pr.resourceType == ref.resourceType {
				if !used[j] {
					found = j
					break
				}
				if found < 0 {
					found = j
				}
			}
		}
		if found < 0 {
			for _, p := range parents {
				if refOf(p).st != s {
					return nil, s.breakWith(internalf("a parent of the %s of %s is a loaded value of another transaction", verb, entity))
				}
			}
			return nil, s.breakWith(internalf("the %s of %s needs the loaded value of each row that the row refers to", verb, entity))
		}
		used[found] = true
		out[i] = refOf(parents[found])
	}
	return out, nil
}

// allUsed refuses a parent that no reference took.
func (s *state) allUsed(verb, entity string, used []bool) error {
	for _, u := range used {
		if !u {
			return s.breakWith(internalf("the %s of %s takes a parent that the row does not refer to", verb, entity))
		}
	}
	return nil
}

// decideReference decides one set reference on its loaded referenced row p (ST-SUP-RP10-LC05): a command decides the
// permission that the declaration names for the reference, or its own permission when it names none; a worker
// decides its own permission (ST-SUP-RP10-LC17). A deny is not found.
func (s *state) decideReference(ctx context.Context, ref reference, p rowRef) error {
	if s.mode == modeCommand && ref.permission != "" {
		if p.resourceType == "" {
			return nil
		}
		ok, err := s.evaluate(ctx, s.az, ref.permission, p.resourceType, p.id, p.token, nil)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, p.entity)
		}
		return nil
	}
	return s.decideWrite(ctx, p.resourceType, p.entity, p.id, p.token)
}

// checkParents refuses, before a locked read of a child reads its row, parents that fit no row at all: none, one of
// another transaction, one of an entity that no reference names, and one given more often than the references that
// name its entity, since two references can name one row. The refusal is an internal error and depends only on what the
// fill gave, so it is the same whether the row exists or not. Each row of a child refers to at least one parent
// (ST-DECL-INV85), so a call with none fits no row.
func (r *Repository[T]) checkParents(parents []Ref) error {
	s, e := r.st, r.entity
	parents = nonNil(parents)
	if len(parents) == 0 {
		return s.breakWith(internalf("the locked read of %s needs the loaded value of each row that the row refers to", e.spec.Name))
	}
	for i, p := range parents {
		pr := refOf(p)
		if pr.st != s {
			return s.breakWith(internalf("a parent of the locked read of %s is a loaded value of another transaction", e.spec.Name))
		}
		references, given := 0, 0
		for _, ref := range e.spec.Parent {
			if ref.Entity == pr.entity && ref.ResourceType == pr.resourceType {
				references++
			}
		}
		if references == 0 {
			return s.breakWith(internalf("the locked read of %s takes a parent of %s, which no reference of it names", e.spec.Name, pr.entity))
		}
		for _, q := range parents[:i+1] {
			if o := refOf(q); o.entity == pr.entity && o.id == pr.id {
				given++
			}
		}
		if given > references {
			return s.breakWith(internalf("the locked read of %s takes the same parent more often than its references name one", e.spec.Name))
		}
	}
	return nil
}

// parentDecision names one decision on a parent of a locked read: the referenced row and the permission of the
// reference.
type parentDecision struct{ entity, resourceType, id, permission string }

// decideGiven decides, before a locked read of a child reads its row, each of parents with the permission of each
// reference that names its entity, once for each permission (decideReference), and gives the answers. It reads nothing
// of the row, so a row under these parents, a row under another parent and a missing row take the same decisions, and
// a deny or a provider that fails gives the same error for each (ST-SUP-RP10-LC05). A parent on which every decision
// is a deny ends the read, because it fits no row that the caller may act on.
func (r *Repository[T]) decideGiven(ctx context.Context, parents []Ref) (map[parentDecision]bool, error) {
	decided := map[parentDecision]bool{}
	for _, p := range nonNil(parents) {
		pr := refOf(p)
		allowed := false
		var denied error
		for _, ref := range r.entity.spec.Parent {
			key := parentDecision{entity: ref.Entity, resourceType: ref.ResourceType, id: pr.id, permission: ref.Permission}
			if ref.Entity != pr.entity || ref.ResourceType != pr.resourceType {
				continue
			}
			// A second loaded value of a row takes the answers of the first one.
			if given, done := decided[key]; done {
				allowed = allowed || given
				continue
			}
			err := r.st.decideReference(ctx, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: pr.id, permission: ref.Permission}, pr)
			if err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
			decided[key] = err == nil
			if err == nil {
				allowed = true
			} else {
				denied = err
			}
		}
		if !allowed {
			return nil, denied
		}
	}
	return decided, nil
}

// under tells whether parents are exactly the rows that value, a row of a child, refers to, each allowed in decided
// with the permission of its reference.
func (r *Repository[T]) under(value T, parents []Ref, decided map[parentDecision]bool) bool {
	refs := r.entity.references(value)
	for _, ref := range refs {
		if !decided[parentDecision{entity: ref.entity, resourceType: ref.resourceType, id: ref.id, permission: ref.permission}] {
			return false
		}
	}
	for _, p := range nonNil(parents) {
		pr := refOf(p)
		if !slices.ContainsFunc(refs, func(ref reference) bool {
			return pr.entity == ref.entity && pr.id == ref.id && pr.resourceType == ref.resourceType
		}) {
			return false
		}
	}
	return true
}

// decideParents decides, for a locked list, an update or a delete of a child, on each row that each of
// values refers to, as a create does (ST-SUP-RP10-LC05, ST-SUP-RP10-LC17): parents must hold the loaded value of each
// such row, and nothing else. Each row and permission is decided once. An entity that is not a child takes no
// parent. A deny is not found.
func (r *Repository[T]) decideParents(ctx context.Context, verb string, parents []Ref, values ...T) error {
	s, e := r.st, r.entity
	parents = nonNil(parents)
	if !r.isChild() {
		if len(parents) > 0 {
			return s.breakWith(internalf("the %s of %s takes no parent: it is not a child entity", verb, e.spec.Name))
		}
		return nil
	}
	used := make([]bool, len(parents))
	decided := map[reference]bool{}
	for _, value := range values {
		refs := e.references(value)
		rows, err := s.matchParents(verb, e.spec.Name, refs, parents, used)
		if err != nil {
			return err
		}
		for i, ref := range refs {
			if decided[ref] {
				continue
			}
			decided[ref] = true
			if err := s.decideReference(ctx, ref, rows[i]); err != nil {
				return err
			}
		}
	}
	return s.allUsed(verb, e.spec.Name, used)
}

// decideLeft decides a reference that a move changes or clears on the row that it leaves, as decideReference decides it
// on the new row (ST-SUP-RP10-LC05, ST-SUP-RP10-LC17). ref holds the ID of the stored row, and the move takes no loaded
// value of the row that it leaves. So its token is not known, and the decision is at the floor alone, or fresh while
// the floor is zero (ST-SUP-RP06-LC09).
func (s *state) decideLeft(ctx context.Context, ref reference) error {
	if s.mode != modeConsumer || ref.resourceType == "" {
		return s.decideReference(ctx, ref, rowRef{st: s, entity: ref.entity, resourceType: ref.resourceType, id: ref.id})
	}
	ok, staging, err := s.decideBoth(ctx, ref.resourceType, ref.id, "")
	if err != nil || ok {
		return err
	}
	// A deny in a consumer is undecided only when the row has no relations yet, which its own token tells
	// (notePending). A worker that names the entity in neither its writes nor its reads cannot read that token, so its
	// deny is a deny.
	for _, entities := range []map[Declared]bool{s.writes, s.reads} {
		for d := range entities {
			if row, ok := d.(tokenRow); ok && d.entityName() == ref.entity {
				token, found, err := row.rowToken(ctx, s, ref.id)
				if err != nil {
					return err
				}
				if found {
					s.notePending(ref.id, token)
				}
			}
		}
	}
	return &deniedError{entity: ref.entity, id: ref.id, staging: staging}
}

// tokenRow is a declared entity that reads the authorization token of one of its rows; every *Entity[T] is one.
type tokenRow interface {
	rowToken(ctx context.Context, s *state, id string) (token string, found bool, err error)
}

// rowToken reads the authorization token of the row id of an entity with a resource type, in the transaction of s, with
// no lock. The statement wraps the row read, so no other column comes back and no sealed value is opened.
func (e *Entity[T]) rowToken(ctx context.Context, s *state, id string) (token string, found bool, err error) {
	err = s.queryRow(ctx, "SELECT authz_token FROM ("+e.statements().selectRow+") AS stored", s.tenant.ID(), id).Scan(&token)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", false, nil
	case err != nil:
		return "", false, s.failOf(ctx, e, "read "+e.spec.Name, err)
	}
	return token, true, nil
}

// decideMove decides the references of an update. A child decides on each row it refers to before and after the
// update (decideParents). Any other entity with references, such as one with a resource type of its own, decides
// each reference that the update moves or clears on the row that it leaves, by the stored ID (decideLeft), and on the
// new referenced row: parents must hold the loaded value of the new row and nothing else; an update that moves no
// reference takes no parent (ST-SUP-RP10-LC05, ST-SUP-RP10-LC17). It gives the moved references and their new rows.
func (r *Repository[T]) decideMove(ctx context.Context, parents []Ref, from, value T) ([]moved, error) {
	s, e := r.st, r.entity
	if err := r.guestMove(from, value); err != nil {
		return nil, err
	}
	if r.isChild() || len(e.spec.Parent) == 0 {
		if err := r.decideParents(ctx, "update", parents, from, value); err != nil {
			return nil, err
		}
		// A child holds the loaded value of each row that it refers to, so each reference held within a field is
		// compared with its row (ST-SUP-RP10-LC37).
		refs := e.references(value)
		if len(refs) == 0 {
			return nil, nil
		}
		rows, err := s.matchParents("update", e.spec.Name, refs, nonNil(parents), make([]bool, len(nonNil(parents))))
		if err != nil {
			return nil, err
		}
		for i, ref := range refs {
			if err := r.checkWithin(value, ref, rows[i]); err != nil {
				return nil, err
			}
		}
		return nil, nil
	}
	parents = nonNil(parents)
	var moves []moved
	var left, refs, held []reference
	for _, ref := range e.spec.Parent {
		oldID, newID := ref.ID(from), ref.ID(value)
		if oldID == newID {
			// A reference that stays while the field that it is held within moves is compared with its row too, so
			// parents must hold that row (ST-SUP-RP10-LC37).
			if ref.Within != "" && newID != "" && e.withinMoved(ref.Within, from, value) {
				held = append(held, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: newID,
					permission: ref.Permission, relation: ref.Relation, field: ref.Field, within: ref.Within, key: ref.Key})
			}
			continue
		}
		m := moved{entity: ref.Entity, resourceType: ref.ResourceType, relation: ref.Relation, oldID: oldID, newID: newID}
		moves = append(moves, m)
		if oldID != "" {
			left = append(left, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: oldID, permission: ref.Permission})
		}
		if newID != "" {
			refs = append(refs, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: newID,
				permission: ref.Permission, relation: ref.Relation, field: ref.Field, within: ref.Within, key: ref.Key})
		}
	}
	if len(moves) == 0 && len(held) == 0 {
		if len(parents) > 0 {
			return nil, s.breakWith(internalf("an update of %s that keeps its references takes no parent", e.spec.Name))
		}
		return nil, nil
	}
	used := make([]bool, len(parents))
	rows, err := s.matchParents("move", e.spec.Name, refs, parents, used)
	if err != nil {
		return nil, err
	}
	heldRows, err := s.matchParents("move", e.spec.Name, held, parents, used)
	if err != nil {
		return nil, err
	}
	if err := s.allUsed("move", e.spec.Name, used); err != nil {
		return nil, err
	}
	for _, ref := range left {
		if err := s.decideLeft(ctx, ref); err != nil {
			return nil, err
		}
	}
	for i, ref := range refs {
		if err := s.decideReference(ctx, ref, rows[i]); err != nil {
			return nil, err
		}
	}
	// A held reference stays, so it is not decided again; it is only compared (ST-SUP-RP10-LC05, ST-SUP-RP10-LC37).
	checks, checked := slices.Concat(refs, held), slices.Concat(rows, heldRows)
	for i, ref := range checks {
		if err := r.checkWithin(value, ref, checked[i]); err != nil {
			return nil, err
		}
	}
	return moves, nil
}

// reasonWithin is the fixed reason of a refused reference held within a field (ST-SUP-RP10-LC37): it names the
// declared field and never a value.
func reasonWithin(within string) string {
	return "the referenced row has another " + within + "; the reference is held within " + within
}

// reasonReferred is the fixed reason of a refused write of a row that another entity's reference is held within
// (ST-SUP-RP10-LC37).
func reasonReferred(referrer string) string {
	return "a row refers to this row through " + referrer + ", which is held within this field"
}

// withinMoved tells whether an update from before to after changes the field within, or whether the entity cannot
// read it, which checkWithin refuses.
func (e *Entity[T]) withinMoved(within string, before, after T) bool {
	read := e.spec.Within[within]
	return read == nil || read(before) != read(after)
}

// withinReader is an entity that reads a within field of its own loaded values; every *Entity[T] is one.
type withinReader interface {
	withinOf(ref Ref, field string) (string, bool)
}

// withinOf reads the field of a loaded value of the entity through EntitySpec.Within.
func (e *Entity[T]) withinOf(ref Ref, field string) (string, bool) {
	l, ok := ref.(Loaded[T])
	if !ok {
		return "", false
	}
	value, _, ok := loaded.Fields(l)
	read := e.spec.Within[field]
	if !ok || read == nil {
		return "", false
	}
	return read(value), true
}

// checkWithin compares, for a reference held within a field, the field of value with the field of the loaded
// referenced row p, before the row statement (ST-SUP-RP10-LC37). A difference is ErrInvalid that names the
// reference and writes nothing; a field of value that is not set is not compared, as the composite key does not
// check it (MATCH SIMPLE). An entity that cannot read the field is a fault of the generated code, an internal error.
func (r *Repository[T]) checkWithin(value T, ref reference, p rowRef) error {
	if ref.within == "" {
		return nil
	}
	s, e := r.st, r.entity
	read := e.spec.Within[ref.within]
	if read == nil {
		return s.breakWith(internalf("the entity %s does not read the field %s that its reference %s is held within", e.spec.Name, ref.within, ref.field))
	}
	mine := read(value)
	if mine == "" {
		return nil
	}
	reader, ok := p.entityRef.(withinReader)
	if !ok {
		return s.breakWith(internalf("the row that %s.%s refers to is no loaded value of this handle", e.spec.Name, ref.field))
	}
	theirs, ok := reader.withinOf(p.value, ref.within)
	if !ok {
		return s.breakWith(internalf("the entity %s does not read the field %s that %s.%s is held within", p.entity, ref.within, e.spec.Name, ref.field))
	}
	if theirs != mine {
		return s.breakWith(&invalidError{field: ref.field, reason: reasonWithin(ref.within)})
	}
	return nil
}

// failDelete is fail for the statement that deletes rows of the entity: a foreign key of another row, or of a row of the
// same table, that holds one of them (foreign_key_violation, or restrict_violation for a key with ON DELETE RESTRICT) is
// ErrInUse, also one that another transaction wrote while the delete waited for its lock (ST-SUP-RP10-LC69).
func (r *Repository[T]) failDelete(ctx context.Context, step string, err error) error {
	if state := sqlState(err); state == "23503" || state == "23001" {
		return r.st.breakWith(fmt.Errorf("%w: %s", ErrInUse, r.entity.spec.Name))
	}
	return r.st.fail(ctx, step, err)
}

// failWrite is fail for the row statement of a create or an update of the entity: a foreign key violation (SQLSTATE
// 23503) of the composite key of a reference held within a field, from a race or from a write of the referenced
// row, and a violation (SQLSTATE 23514) of the CHECK of its within field, is ErrInvalid naming the reference, never an
// internal error and never a run again (ST-SUP-RP10-LC37). The
// key of a reference of this entity names the reference; the key of a reference of another entity to this one
// names the field of this entity that it is held within.
func (r *Repository[T]) failWrite(ctx context.Context, step string, err error) error {
	s, e := r.st, r.entity
	if refused := r.failConstraint(err); refused != nil && !r.withinConstraint(err) {
		return s.breakWith(refused)
	}
	pg, _ := pgconn.ViolationOf(err)
	// A CHECK of the within field (SQLSTATE 23514) refuses a set reference with no within field, as from a worker
	// that writes the row outside the collection of the scope (ST-SUP-RC01-OC46).
	if sqlState(err) == "23514" && pg.Constraint != "" {
		for _, ref := range e.spec.Parent {
			if ref.Within != "" && ref.Check == pg.Constraint {
				return s.breakWith(&invalidError{field: ref.Field, reason: reasonWithin(ref.Within)})
			}
		}
	}
	if sqlState(err) == foreignKeyState && pg.Constraint != "" {
		for _, ref := range e.spec.Parent {
			if ref.Key == pg.Constraint {
				return s.breakWith(&invalidError{field: ref.Field, reason: reasonWithin(ref.Within)})
			}
		}
		for _, k := range e.spec.Referrers {
			if k.Key == pg.Constraint {
				return s.breakWith(&invalidError{field: k.Within, reason: reasonReferred(k.Field)})
			}
		}
	}
	return r.failUnique(ctx, step, err)
}

// failUnique is fail for the row statement of a create or an update, which keeps the declared fields of the unique key
// that a unique violation (SQLSTATE 23505) broke in the conflict, when the entity declares the index in Unique
// (ST-SUP-RP10-LC48). The first conflict of the transaction is the one that Run returns, so only it takes the key.
func (r *Repository[T]) failUnique(ctx context.Context, step string, err error) error {
	failed := r.st.failOf(ctx, r.entity, step, err)
	var c *conflictError
	if pg, ok := pgconn.ViolationOf(err); ok && sqlState(err) == "23505" && errors.As(failed, &c) && c.unique && c.key == "" {
		var declared bool
		if c.key, declared = r.entity.spec.Unique[pg.Constraint]; !declared {
			c.key = r.entity.uniqueFields(pg.Table, pg.Constraint)
		}
	}
	return failed
}

// uniqueFields gives the declared fields of the key of a unique index of table that the entity does not declare in
// Unique, such as the index of a unique step of a newer release in a rolling release (walkthrough 23, D-g): from the
// name that the postgres adapter gives the unique key of columns, <table>_<columns>_key, where each part of <columns>
// is a column of the entity that Constraints names, in the order of the name. It gives empty for a name of another
// form, for a part that is not a column of the entity, and for a name of 63 bytes or more, which the adapter shortens
// with a hash. It reads names only, never a value of the row or the text of the database error.
func (e *Entity[T]) uniqueFields(table, index string) string {
	if table == "" || len(index) >= 63 {
		return ""
	}
	name := table + "\x00" + index
	if fields, ok := e.uniqueNames.Load(name); ok {
		return fields.(string)
	}
	fields := e.splitUnique(table, index)
	// The names come from the catalog of the database, so they are few; the bound keeps the memo small also when
	// they are not.
	if e.uniqueCount.Add(1) <= maxUniqueNames {
		e.uniqueNames.Store(name, fields)
	}
	return fields
}

// maxUniqueNames is the most index names that an entity keeps the fields of.
const maxUniqueNames = 256

// splitUnique is the split of uniqueFields, with no memo.
func (e *Entity[T]) splitUnique(table, index string) string {
	middle, ok := strings.CutPrefix(index, table+"_")
	if !ok {
		return ""
	}
	if middle, ok = strings.CutSuffix(middle, "_key"); !ok || middle == "" {
		return ""
	}
	parts := strings.Split(middle, "_")
	var fields []string
	// split takes the columns of parts from i on, the longest name of a column first, and backs off when the rest has
	// no split.
	var split func(i int) bool
	split = func(i int) bool {
		if i == len(parts) {
			return true
		}
		for j := len(parts); j > i; j-- {
			column := strings.Join(parts[i:j], "_")
			field, known := e.spec.Constraints[column]
			if !known || column == tenantColumnName || strings.HasPrefix(column, table+"_") {
				continue
			}
			fields = append(fields, field)
			if split(j) {
				return true
			}
			fields = fields[:len(fields)-1]
		}
		return false
	}
	if !split(0) {
		return ""
	}
	return strings.Join(fields, ", ")
}

// tenantColumnName is the tenant column of a table of the runtime data path, which leads each of its keys and is no
// field of the entity.
const tenantColumnName = "tenant_id"

// UniqueKey gives the declared fields of the unique key that the conflict err broke, or empty for any other error and
// for a unique violation of an index that the entity does not declare (ST-SUP-RP10-LC48).
func UniqueKey(err error) string {
	var c *conflictError
	if errors.As(err, &c) && c.unique {
		return c.key
	}
	return ""
}

// reasonConstraint is the fixed reason of a value that a CHECK, a NOT NULL or a foreign key of the entity's table
// refused: the value breaks a constraint that the declaration gives the field.
const reasonConstraint = "the value breaks a declared constraint of the field"

// checkFields runs the generated Check of the declared constraints of the fields on value, before any decision and
// any statement, and refuses a value that breaks one with ErrInvalid naming the field (walkthrough 10, B4).
func (r *Repository[T]) checkFields(value T) error {
	if r.entity.spec.Check == nil {
		return nil
	}
	field, reason, ok := r.entity.spec.Check(value)
	if ok {
		return nil
	}
	if reason == "" {
		reason = reasonConstraint
	}
	return r.st.breakWith(&invalidError{field: field, reason: reason})
}

// withinConstraint reports whether err is the violation of a key or a CHECK of a reference held within a field,
// which failWrite answers with its own reason (ST-SUP-RP10-LC37).
func (r *Repository[T]) withinConstraint(err error) bool {
	pg, ok := pgconn.ViolationOf(err)
	if !ok || pg.Constraint == "" {
		return false
	}
	for _, ref := range r.entity.spec.Parent {
		if ref.Within != "" && (ref.Check == pg.Constraint || ref.Key == pg.Constraint) {
			return true
		}
	}
	for _, k := range r.entity.spec.Referrers {
		if k.Key == pg.Constraint {
			return true
		}
	}
	return false
}

// failConstraint gives the ErrInvalid of a statement that a CHECK (SQLSTATE 23514), a NOT NULL (23502) or a foreign
// key (23503) of the entity's table refused, naming the declared field that Constraints gives for the constraint, or
// for the column of a NOT NULL; and nil for every other error and for a constraint that Constraints does not name. A unique violation (23505) stays a conflict. The log of the failed statement names its class, as fail
// does for every statement (walkthrough 10, B4).
func (r *Repository[T]) failConstraint(err error) error {
	code := sqlState(err)
	if code != "23514" && code != "23502" && code != foreignKeyState {
		return nil
	}
	pg, ok := pgconn.ViolationOf(err)
	if !ok {
		return nil
	}
	constraints := r.entity.spec.Constraints
	field := constraints[pg.Constraint]
	if field == "" && code == "23502" {
		field = constraints[pg.Column]
	}
	if field == "" {
		// A constraint that the declaration does not give a field, such as a key that a release added by hand,
		// stays an internal error that names no field (ST-SUP-RP10-LC37).
		return nil
	}
	if ok, held := statementLog.Allow(r.st.action + "/invalid/" + code[:2]); ok {
		slog.Warn("command: a statement refused a value of a field", otel.SlogEventKey, "command.statement.value_refused", "action", r.st.action, "entity", r.entity.spec.Name,
			"field", field, "cause", causeData, "sqlstate_class", code[:2], "held_back", held)
	}
	return &invalidError{field: field, reason: reasonConstraint}
}

// moved is one reference that an update moves: the referenced entity, its resource type, the relation, and the old
// and the new referenced ID.
type moved struct {
	entity, resourceType, relation, oldID, newID string
}

// checkCreate takes the loaded value of each set reference of a new row of entity from parents (ST-SUP-RP10-LC05). A
// command must give each one; a worker may give none, and then decides nothing on them, or each one. It refuses, as
// an internal error, a parent that the row does not refer to, a parent of another handle, and a parent for an entity
// that has no references.
func (r *Repository[T]) checkCreate(refs []reference, parents []Ref) ([]rowRef, error) {
	s, e := r.st, r.entity
	switch {
	case len(e.spec.Parent) == 0 && len(parents) > 0:
		return nil, s.breakWith(internalf("a create of %s takes no parent: the entity has none", e.spec.Name))
	case len(parents) == 0 && len(refs) > 0 && s.mode != modeCommand:
		return nil, nil
	}
	used := make([]bool, len(parents))
	rows, err := s.matchParents("create", e.spec.Name, refs, parents, used)
	if err != nil {
		return nil, err
	}
	return rows, s.allUsed("create", e.spec.Name, used)
}

// relate writes the relation of each reference of a row of the entity that has one (ST-SUP-RP10-LC05): a touch of
// <resource type>:<row>#<relation>@<referenced type>:<referenced ID> through the authorization handle, so the relay
// writes it after the commit; and, for a moved reference, the delete of the old tuple. A referenced row with no
// resource type has no relation.
func (r *Repository[T]) relate(ctx context.Context, id string, touch, drop []reference) error {
	s, e := r.st, r.entity
	if e.spec.ResourceType == "" {
		return nil
	}
	write := func(ref reference, op authz.Operation) error {
		if ref.relation == "" || ref.resourceType == "" {
			return nil
		}
		resource, err := authz.NewResource(s.tenant, e.spec.ResourceType, id)
		if err != nil {
			return s.breakWith(internalf("the row of %s has a key that is not a resource key", e.spec.Name))
		}
		subject, err := authz.ResourceID(s.tenant, ref.id)
		if err != nil {
			return s.breakWith(internalf("a reference of %s has a key that is not a resource key", e.spec.Name))
		}
		return s.writeTuple(ctx, authz.TupleWrite{Operation: op, Tuple: authz.Tuple{Resource: resource, Relation: ref.relation, Subject: authz.Subject{Type: ref.resourceType, ID: subject}}})
	}
	for _, ref := range drop {
		if err := write(ref, authz.OperationDelete); err != nil {
			return err
		}
	}
	for _, ref := range touch {
		if err := write(ref, authz.OperationTouch); err != nil {
			return err
		}
	}
	return nil
}

// view is a loaded value as this package reads it.
type view[T any] struct {
	value  T
	meta   Meta
	entity any
	st     *state
	lock   lockMode
	ok     bool
}

func viewOf[T any](l Loaded[T]) view[T] {
	value, ref, ok := loaded.Fields(l)
	st, _ := ref.Owner.(*state)
	return view[T]{value: value, meta: Meta{ID: ref.ID, Version: ref.Version, Token: ref.Token, Marks: ref.Marks}, entity: ref.Entity,
		st: st, lock: lockMode(ref.Lock), ok: ok}
}

// resourceKey is the outbox resource key of the row's messages: its resource type, or its entity name, and its ID.
func (r rowRef) resourceKey() string {
	kind := r.resourceType
	if kind == "" {
		kind = r.entity
	}
	return kind + ":" + r.id
}

// mode is the kind of run that a handle serves.
type mode uint8

const (
	modeCommand mode = iota + 1
	modeWorker
	modeConsumer
)

// rowKey names one row of one entity in the versions that a handle wrote.
type rowKey struct {
	entity string
	id     string
}

// state is the one state of an attempt that the handle and its parts share. Every method holds its lock for the whole
// call, so the end of the fill waits for a call that runs and every later call does nothing (ST-SUP-RP10-LC10).
type state struct {
	mu       sync.Mutex
	closed   bool
	conflict error
	broken   error
	// notGranted is set when a statement failed with SQLSTATE 42501: the role of the transaction lacks a privilege,
	// which a dispatch again does not change (decision on ST-SUP-Q141).
	notGranted bool
	// pendingRows are the IDs of the rows that a decision of a consumer denied while their authorization token was
	// still empty: the relay has not written the relations of the row yet, such as of a row that the run of the
	// message before made, so the deny can be a lag and not the decision of the row; pendingHidden is set when a list
	// left out such a row (ST-SUP-RP10-LC17; walkthrough 21).
	pendingRows   map[string]bool
	pendingHidden bool
	// sealSwitches is the count of the switches of entities to their statements after a seal contract when the
	// attempt began: a statement of an entity that switched later can still be one of the statements before the
	// contract (ST-SUP-RP10-LC49; security review of PR #452, L2).
	sealSwitches int64
	// logged is set when a log line of ST-SUP-RP10-LC39 named the cause of the call's failure: a failed statement, or
	// an internal error that breakWith logged. Run then writes no command.fill.failed line (ST-SUP-RP10-LC51).
	logged bool

	rt        *Runtime
	tx        *sql.Tx
	tenant    tenant.Tenant
	principal authz.Principal
	mode      mode
	// action is the name of the command or the worker: the action of its audit rows.
	action string
	// az decides as the principal; in a consumer, staging decides as the staging principal with stagingPermission.
	az                *authz.Handle
	staging           *authz.Handle
	stagingPermission string
	// onBehalfOf is the staging principal of a consumer, which its audit rows name (ST-SUP-RP10-LC16).
	onBehalfOf string
	// permission is a worker's declared permission (ST-SUP-RP10-LC17).
	permission string
	// commandPermission is the command's declared permission, which a command's locked read and write decide too
	// (ST-SUP-RP10-LC05); empty for a command without one and for a worker.
	commandPermission string
	// versioned is the entity of the resource row of a command that writes that entity, or empty, and resourceVersion
	// the version of the row when the command was decided (ST-SUP-RP10-LC77).
	versioned       string
	resourceVersion int64
	// storedPermission is the permission that the fill of an upsert decides on the stored row (CommandSpec.
	// StoredPermission), and storedRows holds each row on which the fill decided it with an allow. allows counts the
	// decisions of the attempt that allowed. They hold what a guest may do (ST-SUP-RP10-LC78).
	storedPermission string
	storedRows       map[rowKey]bool
	allows           int
	writes           map[Declared]bool
	// reads are the read-only entities that a worker or a command declares it reads (ST-SUP-RP10-LC53).
	reads map[Declared]bool
	// attempts are the counts that the call resets when it commits, by row, and chargeFailed is set when a charge of a
	// check of a counted value did not commit (ST-SUP-RP10-LC54).
	attempts     map[attemptKey]*attemptRow
	chargeFailed bool
	// purged holds the key of each count that a delete of this transaction deleted with its row: a stored counted
	// value bound to such a key is never written again, so a delete and a create of the same ID cannot carry an old
	// PIN to a count of 0 (decision ST-SUP-Q216 (a); security review of PR #511, L1).
	purged map[attemptKey]bool
	// resets are the counters, as <entity>.<field>, whose attempts the fill of the command may reset
	// (ST-DECL-INV104, decision ST-SUP-Q205 (c)).
	resets map[string]bool
	// resetGuards are the permissions that a caller of a reset may not hold on the row (CommandSpec.ResetGuards).
	resetGuards []string
	// decided holds each row, as <resource type> NUL <lower-case ID>, on which the command decided its own permission
	// in this attempt: a check of a counter with Reset runs only on such a row (decision ST-SUP-Q209 (d)).
	decided map[string]bool
	// serviceLevel is set for a command on the service-level resource, whose permission is no reset guard: it
	// records no row in decided, also for an effect or a write (security review of PR #491, L1).
	serviceLevel bool
	// checks count the checks of each stored value of a counted row in this attempt, and charges are the checks that
	// the attempts of the call charged, which a rerun does not charge again for the same stored value (security
	// review of PR #451, second review, I1; of PR #479, L2).
	checks       map[chargeKey]int
	charges      *charges
	destinations map[string]Destination
	// lists are the lists that the command or the worker declares, which its handle takes only (ST-SUP-RP10-LC38).
	lists map[AnyList]listCopy
	// runTime is the time of the run that a list value RunTime binds: the due tick of a worker run, the start of a
	// command attempt or the start of a consumer run.
	runTime time.Time
	// ownRelations are the relations that the fill may write itself; the handle is bound with the relations of the
	// references too, which only the runtime writes (ST-SUP-RP10-LC05).
	ownRelations map[authz.Relation]bool
	// inbound gives the inbound key of an effect for the entity ID (ST-SUP-RP10-LC08, ST-SUP-RP10-LC21).
	inbound func(id string) string
	staged  []outbox.Message
	stagedK map[string]bool
	// effects counts the effects that the fill staged, which a call holds at most outbox.MaxBatchSize of.
	effects int
	// changeEvents are the change events of the written entities by entity name, or nil when the declaration gives
	// none; changes counts the change events of one name for one row in the call (ST-SUP-RP10-LC36).
	changeEvents map[string]ChangeEvents
	changes      map[string]int
	events       []audit.Event
	// held are the rows of the entities with a pii field that the answer of the command can hold, by resource type, and
	// heldMoved is set when one of them changed after the attempt read it with no lock; answerHolds limits them to the
	// resource type of one entity (CommandSpec.AnswerHolds). erased are the rows whose personal values the attempt
	// erased, and answerClosed is set when its own answer is stored closed (ST-SUP-RP07-LC14).
	held        map[string]*heldRows
	heldMoved   bool
	answerHolds string
	erased      []idempotency.RowEntry
	// deleted are the resource keys of the rows with a pii field that the attempt deleted, whose private messages go
	// (ST-SUP-RP10-LC62).
	deleted      []string
	answerClosed bool
	// madeBytes counts the bytes of the files that the fill made, usedFiles holds the new files that a write took, and
	// fileBytes counts the bytes that the stored files of the attempt add, less those of the deleted ones.
	madeBytes, fileBytes int64
	usedFiles            map[string]bool
	// tuples, when it is not nil, collects the tuple writes of a CreateAll or a DeleteAll, which writes them in one
	// step at its end.
	tuples *[]authz.TupleWrite
	// unshared are the rows that such a call deleted, by the statement that ends their shares.
	unshared map[string][]string
	// unguested are the guests who lost a share with a row that the attempt deleted, whose stored answers it closes.
	unguested []string
	// removed, when it is not nil, collects by resource type the IDs of the rows with EntitySpec.Cleanup that a DeleteAll
	// or a removal deleted, whose relationships writeTuples hands to the clean-up of the relay (ST-SUP-RP06-LC29).
	removed map[string][]string
	// written holds the version of each row that a write of this attempt left; a deleted row holds -1.
	written map[rowKey]int64
	// heldRows are the rows that a write named and whose marks checkHeld read after it.
	heldRows map[rowKey]bool
	// witnesses is the frozen witness table of a command or a worker that declares creates_with_children, and nil
	// for one that does not (ST-SUP-RP10-LC59). writeSeq is the write token of the last write of the state; created
	// holds the created-by-Create record of each row that a Create of this attempt wrote, by entity and ID, and
	// createTokens the token of each of these creates. The records are not written and not decided.
	witnesses    witnessTable
	writeSeq     uint64
	created      map[rowKey]*createdRecord
	createTokens map[uint64]bool
	// trees holds the entity of each tree lock that the transaction holds, and whether it holds it alone
	// (ST-SUP-RP10-LC66).
	trees map[string]bool
	// remarked is set once the attempt changed a mark: a value that it read before then tells old marks of the rows above
	// its row (marksNow). hidden names the resource of the command while it is in the trash and the fill did not read it
	// through a view of the trash (hideResource).
	remarked bool
	hidden   string
	// purging is the ID of the row that PurgeTrash deletes, which stays when another one refers to it, or empty; inline is
	// set for its steps of a tenant that is not active, whose rows below a row no message deletes.
	purging string
	inline  bool
	// rooms counts, for each reference with AtMost that the attempt added a row to, the rows of the referenced row, whose
	// lock the transaction holds (makeRoom).
	rooms map[string]int

	deadline    time.Time
	lockTimeout time.Duration
	request     Request
	traceID     string
	spanID      string
}

// enter starts one method call: it takes the state's lock and fails when the handle is closed, met a conflict or met
// an internal error. The caller calls leave when enter returns nil.
func (s *state) enter() error {
	s.mu.Lock()
	switch {
	case s.closed:
		s.mu.Unlock()
		return ErrClosed
	case s.conflict != nil:
		err := s.conflict
		s.mu.Unlock()
		return err
	case s.broken != nil:
		err := s.broken
		s.mu.Unlock()
		return err
	}
	return nil
}

func (s *state) leave() { s.mu.Unlock() }

// close makes the handle invalid. It waits for a call that runs.
func (s *state) close() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// fail records the error of a statement: a conflict (ST-SUP-RP10-LC25) or an internal error, which the state keeps,
// so every later method and Run see it. It holds no database text.
func (s *state) fail(ctx context.Context, step string, err error) error {
	// A sealed value that does not open is an internal error of the runtime, not of a statement (ST-SUP-RP10-LC44).
	if sealedFault(err) {
		return s.breakWith(err)
	}
	code := sqlState(err)
	if pgconn.StalePlan(err) {
		pgconn.ResetStatements()
		if s.conflict == nil {
			s.conflict = &conflictError{text: step + " ran a prepared statement that a change of its table made stale", stalePlan: true}
		}
		return s.conflict
	}
	if isConflict(ctx, err) {
		if s.conflict == nil {
			s.conflict = &conflictError{text: fmt.Sprintf("%s ended with SQLSTATE %q or the deadline", step, code), unique: code == "23505"}
		}
		return s.conflict
	}
	if code == notGrantedState {
		s.notGranted = true
	}
	// A data exception (class 22) or an integrity constraint violation (class 23, but for 23505, which is a
	// conflict) comes from the values that the fill writes, so it comes again in each attempt; any other SQLSTATE,
	// such as of a connection (08), of the resources (53), of an operator intervention or a timeout (57) or of a
	// rolling schema change (42), and an error with no SQLSTATE, is a failed statement (decision of the orchestrator
	// on the re-review of PR #411).
	data := strings.HasPrefix(code, "22") || strings.HasPrefix(code, "23")
	// The log names the action, the step, the fixed cause class and the SQLSTATE class, and no value and no database
	// text, so a call that ends with 500 internal is never an error that no log explains (walkthrough 7, B1;
	// ST-SUP-RP10-LC39).
	cause, class := statementCause(err, code)
	s.logged = true
	if ok, held := statementLog.Allow(s.action + "/" + cause + "/" + class); ok {
		slog.ErrorContext(ctx, "command: a statement failed", otel.SlogEventKey, "command.statement.failed", "action", s.action, "step", step, "cause", cause,
			"sqlstate_class", class, "held_back", held)
	}
	return s.breakWith(&internalError{text: fmt.Sprintf("the statement %s failed with SQLSTATE %q", step, code), statement: !data, data: data,
		unavailable: !data && statementUnavailable(ctx, err)})
}

// statementUnavailable reports whether err of a statement is of a database that cannot serve now: tenant.Unavailable,
// or SQLSTATE 57014 (query_canceled), such as at a statement timeout, while ctx is still live. A 57014 of a call
// whose context ended is the cancel of that context, which isConflict reads first, so it keeps its answer.
func statementUnavailable(ctx context.Context, err error) bool {
	return tenant.Unavailable(err) || (ctx.Err() == nil && unavailable.QueryCanceled(err))
}

// statementLog holds back the log of a failed statement to one line for each action, cause class and SQLSTATE class
// in each authz.LogEvery.
var statementLog = authz.NewCauseLog(nil)

// The fixed cause classes of a failed statement in its log (ST-SUP-RP10-LC39): data for the values of the row
// (SQLSTATE classes 22 and 23), not_granted for a privilege that the role lacks (42501), schema for a statement that
// does not fit the database, such as an undefined column (the rest of class 42), statement for any other SQLSTATE,
// scan for a row whose columns do not fit the generated Scan of the entity, and other for an error with no SQLSTATE,
// such as a lost connection.
const (
	causeData       = "data"
	causeNotGranted = "not_granted"
	causeSchema     = "schema"
	causeStatement  = "statement"
	causeScan       = "scan"
	causeOther      = "other"
)

// statementCause gives the fixed cause class and the SQLSTATE class, the first two characters of code or none, of the
// error err of a statement.
func statementCause(err error, code string) (cause, class string) {
	if len(code) < 2 {
		var scan *scanError
		if errors.As(err, &scan) {
			return causeScan, "none"
		}
		return causeOther, "none"
	}
	class = code[:2]
	if strings.Trim(class, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ") != "" {
		class = "xx"
	}
	switch {
	case class == "22" || class == "23":
		return causeData, class
	case code == notGrantedState:
		return causeNotGranted, class
	case class == "42":
		return causeSchema, class
	}
	return causeStatement, class
}

// scanError is the error of a row that the generated Scan of an entity could not read, such as a row with another
// number of columns than the Scan reads. It has no SQLSTATE.
type scanError struct{ err error }

func (e *scanError) Error() string { return "command: the row does not fit the scan of the entity" }
func (e *scanError) Unwrap() error { return e.err }

// scanFailed marks err of a Scan of an entity, which is not sql.ErrNoRows, as a scanError when it has no SQLSTATE: an
// error of the statement itself, which a row read gives at its Scan, keeps its SQLSTATE.
func scanFailed(err error) error {
	if err == nil || sqlState(err) != "" || errors.Is(err, sql.ErrNoRows) || sealedFault(err) {
		return err
	}
	return &scanError{err: err}
}

// notGrantedState is the SQLSTATE insufficient_privilege.
const notGrantedState = "42501"

// breakWith records an internal error that a rerun cannot change. The first internal error of a call that is not a
// failed statement, which fail logs, writes one error log line with the action and its fixed text, which names only
// declared names, such as the list that the declaration does not declare, so a 500 internal of a fill that a release
// broke is diagnosable (walkthrough 7, B1; ST-SUP-RP10-LC39).
func (s *state) breakWith(err error) error {
	if s.broken == nil {
		s.broken = err
		var internal *internalError
		if errors.As(err, &internal) && !internal.statement && !internal.data {
			// A sealed value that does not open keeps its class: Run logs it as sealed (ST-SUP-RP10-LC51).
			s.logged = s.logged || !sealedFault(err)
			if ok, held := statementLog.Allow(s.action + "/internal/" + internal.text); ok {
				slog.Error("command: the call has an internal error", otel.SlogEventKey, "command.call.internal", "action", s.action, "cause", "internal",
					"reason", internal.text, "held_back", held)
			}
		}
	}
	return s.broken
}

// setLockTimeout sets lock_timeout in the transaction to the smaller of the declared lock timeout and the time left
// before the deadline less 50 ms, and to at least 1 ms (ST-SUP-RP10-LC28).
func (s *state) setLockTimeout(ctx context.Context) error {
	d := s.lockTimeout
	if !s.deadline.IsZero() {
		if left := s.deadline.Sub(s.rt.clock().Now()) - LockMargin; left < d {
			d = left
		}
	}
	if d < time.Millisecond {
		d = time.Millisecond
	}
	_, err := s.exec(ctx, setLockTimeout, fmt.Sprintf("%dms", d.Milliseconds()))
	return err
}

const setLockTimeout = `SELECT pg_catalog.set_config('lock_timeout', $1, true)`

// exec, queryRow and query run one statement in the bound transaction and tell the runtime's statement recorder,
// which only the tests of the package set.
func (s *state) exec(ctx context.Context, query string, args ...any) (sql.Result, error) {
	s.rt.record(query, args)
	return s.tx.ExecContext(ctx, query, args...)
}

// stepExec runs a statement of another package of the runtime in the transaction of the attempt.
type stepExec struct{ s *state }

func (e stepExec) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return e.s.exec(ctx, query, args...)
}

// stepQuery is stepExec for a function that reads too.
type stepQuery struct{ stepExec }

func (q stepQuery) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return q.s.query(ctx, query, args...)
}

func (q stepQuery) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return q.s.queryRow(ctx, query, args...)
}

func (s *state) queryRow(ctx context.Context, query string, args ...any) *sql.Row {
	s.rt.record(query, args)
	return s.tx.QueryRowContext(ctx, query, args...)
}

func (s *state) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	s.rt.record(query, args)
	return s.tx.QueryContext(ctx, query, args...)
}

// lockStatement runs a locking or writing statement: it sets lock_timeout first (ST-SUP-RP10-LC28).
func (s *state) lockedRow(ctx context.Context, step, query string, args ...any) (*sql.Row, error) {
	if err := s.setLockTimeout(ctx); err != nil {
		return nil, s.fail(ctx, step, err)
	}
	return s.queryRow(ctx, query, args...), nil
}

// Handle is the command handle that a fill gets: bound to one transaction, one tenant and one principal, which it
// reports and does not change (ST-SUP-RP10-LC01). It reaches storage only through the repositories of the entities
// that its command or worker declares it writes (ST-SUP-RP10-LC02), and it has no transaction control
// (ST-SUP-RP10-LC09). P is the typed probe that the generated code built for the command or the worker
// (ST-SUP-RP10-LC14). Once the fill returns or panics, every method fails and does nothing (ST-SUP-RP10-LC10).
type Handle[P any] struct {
	st    *state
	probe P
}

// Tenant returns the tenant of the handle.
func (h *Handle[P]) Tenant() tenant.Tenant { return h.st.tenant }

// Principal returns the principal of the handle: the command's principal, or a worker's service account.
func (h *Handle[P]) Principal() authz.Principal { return h.st.principal }

// Probe returns the fill's own probe, bound to the handle's span context, tenant, principal and command or worker
// name. It emits nothing once the fill returns or panics (ST-SUP-RP10-LC14).
func (h *Handle[P]) Probe() P { return h.probe }

// Authz returns the handle's authorization part (ST-SUP-RP10-LC04).
func (h *Handle[P]) Authz() *Authz { return &Authz{st: h.st} }

// Effects returns the handle's effect stager (ST-SUP-RP10-LC07).
func (h *Handle[P]) Effects() *Effects { return &Effects{st: h.st} }

// Repository is the tenant-scoped repository of one declared entity in one handle's transaction.
type Repository[T any] struct {
	st     *state
	entity *Entity[T]
	// view names the marked rows that the repository also reads (With).
	view View
}

// Repo returns the repository of e in h. It refuses, with an error that names the entity and with no statement, an
// entity that the handle's command or worker does not declare it writes (ST-SUP-RP10-LC02, ST-SUP-RP10-LC05).
func Repo[T, P any](h *Handle[P], e *Entity[T]) (*Repository[T], error) {
	if h == nil || h.st == nil {
		return nil, ErrClosed
	}
	if err := h.st.enter(); err != nil {
		return nil, err
	}
	defer h.st.leave()
	if e == nil || e.spec.ReadOnly || !h.st.writes[e] {
		name := "<nil>"
		if e != nil {
			name = e.spec.Name
		}
		return nil, fmt.Errorf("command: %s does not declare that it writes %s", h.st.action, name)
	}
	return &Repository[T]{st: h.st, entity: e}, nil
}

// Reader is the read-only repository of an entity that a worker or a command reads (ST-SUP-RP10-LC53, decisions
// ST-SUP-Q186 (a) and ST-SUP-Q257 (a)): it reads with no lock, and has no create, update, delete or locked read. Its
// value type holds no secret field. A command decides each row with the entity's read or list permission, as a query
// does (ST-SUP-RP10-LC13), and never its own permission, which only a locked read and a write decide.
type Reader[T any] struct {
	r *Repository[T]
}

// ReadRepo returns the read-only repository of e in h. It refuses, with an error that names the entity and with no
// statement, an entity that the handle's worker or command does not declare it reads.
func ReadRepo[T, P any](h *Handle[P], e *Entity[T]) (*Reader[T], error) {
	if h == nil || h.st == nil {
		return nil, ErrClosed
	}
	if err := h.st.enter(); err != nil {
		return nil, err
	}
	defer h.st.leave()
	if e == nil || !e.spec.ReadOnly || !h.st.reads[e] {
		name := "<nil>"
		if e != nil {
			name = e.spec.Name
		}
		return nil, fmt.Errorf("command: %s does not declare that it reads %s", h.st.action, name)
	}
	return &Reader[T]{r: &Repository[T]{st: h.st, entity: e}}, nil
}

// Get reads the row of id with no lock, as Repository.Get does: a row that the tenant does not hold or that the
// worker or the caller of the command may not read is not found, and a read of an entity with a pii field is audited.
func (r *Reader[T]) Get(ctx context.Context, id string) (Loaded[T], error) {
	if r == nil || r.r == nil {
		return nil, ErrClosed
	}
	return r.r.Get(ctx, id)
}

// List reads the allowed rows of the declared list l with the filter values args, at most limit of them, with no
// lock, as Repository.List does.
func (r *Reader[T]) List(ctx context.Context, l *List[T], limit int, args ...any) ([]Loaded[T], error) {
	if r == nil || r.r == nil {
		return nil, ErrClosed
	}
	return r.r.List(ctx, l, limit, args...)
}

// Get reads the row of id with no lock. It returns ErrNotFound with no data for a row that the tenant does not hold
// or that the principal may not read (ST-SUP-RP10-LC03, ST-SUP-RP10-LC13), and audits the read of an entity with a
// pii field (ST-SUP-RP11-LC08).
func (r *Repository[T]) Get(ctx context.Context, id string) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	return r.read(ctx, id, lockNone, nil)
}

// GetForUpdate reads the row of id, decides the read on it, and only then locks it with FOR NO KEY UPDATE until the
// transaction ends, so a concurrent insert of a child row does not wait (ST-SUP-RP10-LC23). A denied row is not
// locked and is not found. When the row's authorization token changed between the read and the lock, it decides
// again and releases the lock of a row that is now denied.
func (r *Repository[T]) GetForUpdate(ctx context.Context, id string, parent ...Ref) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	return r.read(ctx, id, lockUpdate, parent)
}

// GetForDelete is GetForUpdate with FOR UPDATE, for a fill that deletes the row or changes a column of one of its
// keys (ST-SUP-RP10-LC23, ST-SUP-RP10-LC24).
func (r *Repository[T]) GetForDelete(ctx context.Context, id string, parent ...Ref) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	return r.read(ctx, id, lockDelete, parent)
}

func (r *Repository[T]) read(ctx context.Context, id string, lock lockMode, parents []Ref) (Loaded[T], error) {
	s, e := r.st, r.entity
	allows := s.allows
	var decided map[parentDecision]bool
	if lock != lockNone && r.isChild() {
		if err := r.checkParents(parents); err != nil {
			return nil, err
		}
		var err error
		if decided, err = r.decideGiven(ctx, parents); err != nil {
			return nil, err
		}
	}
	var value T
	var meta Meta
	err := sql.ErrNoRows
	if e.spec.ValidID(id) {
		st := e.statements()
		value, meta, err = st.scan(s.opening(s.queryRow(ctx, r.viewText(st.selectRow), s.tenant.ID(), id)))
		err = scanFailed(err)
	}
	if err == nil && r.view.rule(meta.Marks, actRead) != nil {
		// A row in the trash takes the decisions and gives the answer of one that is not there (ST-SUP-RP10-LC72).
		err = sql.ErrNoRows
	}
	if errors.Is(err, sql.ErrNoRows) {
		// A row that does not exist is decided as one that exists, so a deny and a missing row give the same
		// answer, and a failed decision the same error.
		if err := s.decideRead(ctx, e.spec.ResourceType, e.spec.ReadPermission, e.spec.Name, Meta{ID: id}); err != nil &&
			!errors.Is(err, ErrNotFound) {
			return nil, err
		}
		if lock == lockNone {
			if err := r.decideChildRead(ctx, nil, id); err != nil && !errors.Is(err, ErrNotFound) {
				return nil, err
			}
		}
		return nil, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
	}
	if err != nil {
		return nil, s.failOf(ctx, e, "read "+e.spec.Name, err)
	}
	if err := s.decideRead(ctx, e.spec.ResourceType, e.spec.ReadPermission, e.spec.Name, meta); err != nil {
		return nil, err
	}
	if lock == lockNone {
		// A locked read of a child decided on its loaded parents (decideGiven above).
		if err := r.decideChildRead(ctx, &value, id); err != nil {
			return nil, err
		}
	}
	place, err := r.readPlace(ctx, value, meta)
	if err != nil {
		return nil, err
	}
	if lock != lockNone {
		if err := s.checkCommandOn(ctx, e.spec.ResourceType, e.spec.Name, meta.ID, meta.Token); err != nil {
			return nil, err
		}
		// A child row under another parent than the fill gave is a row that no decision covers. Any other answer than
		// that of a missing row would tell a caller of the given parent that the ID exists (ST-SUP-RP10-LC05,
		// ST-SUP-RP10-LC23).
		if r.isChild() && !r.under(value, parents, decided) {
			return nil, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
		}
		if !r.isChild() && len(nonNil(parents)) > 0 {
			return nil, s.breakWith(internalf("the locked read of %s takes no parent: it is not a child entity", e.spec.Name))
		}
		statement := e.statements().forUpdate
		if lock == lockDelete {
			statement = e.statements().forDelete
		}
		before := value
		value, meta, err = lockOne(ctx, r, r.viewText(statement), id, meta)
		if err != nil {
			return nil, err
		}
		if e.spec.Marks != nil && e.treeParent(before) != e.treeParent(value) {
			// Another transaction moved the row before its lock, so other rows are above it now.
			if place, err = r.readPlace(ctx, value, meta); err != nil {
				return nil, err
			}
		}
		// A child has no authorization token that tells of a change, and its decision is on the rows that it referred to
		// before the lock. A row that another transaction moved in between has a parent that no one decided on, so
		// the fill gets no row but a conflict (ST-SUP-RP10-LC05); a run again reads the row as it is now.
		if r.isChild() && !slices.Equal(e.references(before), e.references(value)) {
			if s.conflict == nil {
				s.conflict = &conflictError{text: "a row of " + e.spec.Name + " moved to another parent before its lock"}
			}
			return nil, s.conflict
		}
		// The lock holds, at a token that the command's permission allows: a check of this row may run (decision
		// ST-SUP-Q209 (d); security review of PR #491, L2).
		s.decide(e.spec.ResourceType, meta.ID)
	}
	if err := r.guestRead(allows); err != nil {
		return nil, err
	}
	if err := s.auditRead(ctx, e.spec.PII, e.auditType(), meta.ID); err != nil {
		return nil, err
	}
	e.hold(s, meta.ID, meta.Version, lock != lockNone)
	if meta.Marks = place.of(meta.Marks); meta.Marks.InTrash() {
		s.showResource(e.spec.ResourceType, meta.ID)
	}
	return newLoaded(value, meta, e, s, lock), nil
}

// decideChildRead decides, for a command's read of a row of a child entity with no lock, the read permission of each
// referenced entity (Reference.ReadPermission) on the row that value refers to, as the caller, so a command reads a
// child row only when the caller may read its parent, as a query and the REST list of a scoped collection decide it
// (ST-SUP-RP10-LC13, ST-SUP-RC20-OC24; security review sec-104, I1). A worker decides nothing here: its own
// permission is on the rows of the resource types it works on (ST-SUP-RP10-LC17). A row that does not exist (value
// nil) is decided as one that refers to the ID id with each reference, so a missing row and a denied one take the
// same decisions and give the same answer. A reference to an entity with no resource type, or to one whose read is
// public (Reference.ReadPublic), decides nothing; a reference to an entity with a resource type and neither a read
// permission nor ReadPublic is an internal error, as for the parent of a list (decideParentRead; security review
// sec-105, L1). A deny is not found, naming the child entity.
func (r *Repository[T]) decideChildRead(ctx context.Context, value *T, id string) error {
	s, e := r.st, r.entity
	if s.mode != modeCommand || !r.isChild() {
		return nil
	}
	var refs []reference
	if value != nil {
		refs = e.references(*value)
	} else {
		for _, ref := range e.spec.Parent {
			refs = append(refs, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: id, readPermission: ref.ReadPermission,
				readPublic: ref.ReadPublic})
		}
	}
	for _, ref := range refs {
		if ref.resourceType == "" || (ref.readPublic && ref.readPermission == "") {
			continue
		}
		if ref.readPermission == "" {
			return s.breakWith(internalf("the read of %s needs the read permission of %s, which its reference does not give", e.spec.Name, ref.entity))
		}
		ok, err := s.evaluate(ctx, s.az, ref.readPermission, ref.resourceType, ref.id, "", nil)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
		}
	}
	return nil
}

// lockOne locks the row of id inside a savepoint. When its token moved since the read of first, it decides again and
// rolls the savepoint back, which releases the lock, for a row that is now denied (ST-SUP-RP10-LC23), and for one that
// another transaction put in the trash meanwhile (ST-SUP-RP10-LC72).
func lockOne[T any](ctx context.Context, r *Repository[T], statement, id string, first Meta) (T, Meta, error) {
	s, e := r.st, r.entity
	var zero T
	step := "lock " + e.spec.Name
	if err := s.setLockTimeout(ctx); err != nil {
		return zero, Meta{}, s.fail(ctx, step, err)
	}
	if _, err := s.exec(ctx, "SAVEPOINT stego_command_lock"); err != nil {
		return zero, Meta{}, s.fail(ctx, step, err)
	}
	value, meta, err := e.statements().scan(s.opening(s.queryRow(ctx, statement, s.tenant.ID(), id)))
	err = scanFailed(err)
	if errors.Is(err, sql.ErrNoRows) {
		if err := s.release(ctx, step); err != nil {
			return zero, Meta{}, err
		}
		return zero, Meta{}, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
	}
	if err != nil {
		return zero, Meta{}, s.failOf(ctx, e, step, err)
	}
	hidden := s.refusal(r.view.rule(meta.Marks, actRead), e.spec.Name)
	if meta.Token != first.Token || hidden != nil {
		err := s.decideRead(ctx, e.spec.ResourceType, e.spec.ReadPermission, e.spec.Name, meta)
		if err == nil {
			err = s.checkCommandOn(ctx, e.spec.ResourceType, e.spec.Name, meta.ID, meta.Token)
		}
		if err == nil {
			err = hidden
		}
		if err != nil {
			if _, rbErr := s.exec(ctx, "ROLLBACK TO SAVEPOINT stego_command_lock"); rbErr != nil {
				return zero, Meta{}, s.fail(ctx, step, rbErr)
			}
			if err := s.release(ctx, step); err != nil {
				return zero, Meta{}, err
			}
			return zero, Meta{}, err
		}
	}
	if err := s.release(ctx, step); err != nil {
		return zero, Meta{}, err
	}
	return value, meta, nil
}

func (s *state) release(ctx context.Context, step string) error {
	if _, err := s.exec(ctx, "RELEASE SAVEPOINT stego_command_lock"); err != nil {
		return s.fail(ctx, step, err)
	}
	return nil
}

// List reads the rows of the list l with the filter values args, at most limit of them, and returns the allowed rows
// in the list's order (ST-SUP-RP10-LC13, ST-SUP-RP10-LC17). It locks nothing.
func (r *Repository[T]) List(ctx context.Context, l *List[T], limit int, args ...any) ([]Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	if l == nil || l.entity != r.entity || limit < 1 {
		return nil, fmt.Errorf("command: a list of %s needs its own list and a limit of at least 1", r.entity.spec.Name)
	}
	allows := r.st.allows
	args, bound, empty, err := r.listArgs(ctx, l, args)
	if err != nil || empty {
		return nil, err
	}
	// A child entity has no row decision of its own: its list reads only the rows of its decided parent
	// (ST-SUP-RP10-LC38, security review of PR #416, M1).
	if r.isChild() && bound == nil {
		return nil, r.st.breakWith(internalf("the list %s of the child entity %s takes its parent row, which decides it", l.spec.Name, r.entity.spec.Name))
	}
	// The parent of the list is decided by now, and the rows of an entity with no resource type take no other decision.
	if err := r.guestRead(allows); err != nil {
		return nil, err
	}
	rows, _, err := r.readLive(ctx, l, limit, args)
	if err != nil {
		return nil, err
	}
	allowed, err := r.allowedRows(ctx, rows, false)
	if err != nil {
		return nil, err
	}
	return r.loadAll(ctx, allowed, lockNone)
}

// ListForUpdate reads the rows of l with no lock and a limit of Lock at most plus one, fails with an internal error
// and locks nothing when more rows than Lock at most match, keeps the rows that the decision port allows, and locks
// only those with l's Lock statement, in primary key order. It decides again each locked row whose token moved and
// leaves out, and unlocks, a row that is now denied (ST-SUP-RP10-LC27). The locks stay until the transaction ends.
func (r *Repository[T]) ListForUpdate(ctx context.Context, l *List[T], parent Ref, args ...any) ([]Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	locked, _, err := r.lockList(ctx, l, parent, listBound{}, args)
	if err != nil || len(locked) == 0 {
		return nil, err
	}
	return r.loadAll(ctx, locked, lockUpdate)
}

// listBound says how lockList takes its rows: with whole, one denied row makes the call not found; with part above
// zero, it takes the first part rows of the list in the order of their keys.
type listBound struct {
	whole bool
	part  int
}

// lockList finds, decides and locks the rows of a locked list, for ListForUpdate, which leaves out a denied row, and
// for DeleteAll and DeleteSome, as bounds states. More rows than Lock at most are an internal error, but not for a part
// of the list, for which more tells that the list matches more rows.
func (r *Repository[T]) lockList(ctx context.Context, l *List[T], parent Ref, bounds listBound, args []any) (_ []scanned[T], more bool, _ error) {
	s, e := r.st, r.entity
	if l == nil || l.entity != e || l.spec.Lock == "" || e.spec.LockAtMost == 0 {
		return nil, false, fmt.Errorf("command: %s has no locked list of that name: the entity declares no Lock at most", e.spec.Name)
	}
	allows := s.allows
	args, bound, empty, err := r.listArgs(ctx, l, args)
	if err != nil || empty {
		return nil, false, err
	}
	if bound != nil {
		// The parent of the list is the parent of the call; a fill that gives another one breaks the call.
		if parent != nil && refOf(parent) != refOf(bound) {
			return nil, false, s.breakWith(internalf("the locked list %s of %s takes the parent of its binding", l.spec.Name, e.spec.Name))
		}
		parent = bound
	}
	most := e.spec.LockAtMost
	if bounds.part > 0 {
		most = min(most, bounds.part)
	}
	rows, places, err := r.readLive(ctx, l, most+1, args)
	if err != nil {
		return nil, false, err
	}
	if bounds.part > 0 && len(rows) > most {
		rows, more = rows[:most], true
	}
	if len(rows) > e.spec.LockAtMost {
		return nil, false, s.breakWith(internalf("the locked list %s of %s matches more than its Lock at most %d rows",
			l.spec.Name, e.spec.Name, e.spec.LockAtMost))
	}
	allowed, err := r.allowedRows(ctx, rows, true)
	if err != nil {
		return nil, false, err
	}
	if bounds.whole && len(allowed) != len(rows) {
		return nil, false, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
	}
	// A child entity takes its authorization from its parent: every row of the list must name parent, and the
	// call decides on parent once (ST-SUP-RP10-LC05).
	var parents []Ref
	if parent != nil {
		parents = []Ref{parent}
	}
	for _, row := range allowed {
		if err := r.decideParents(ctx, "locked list", parents, row.value); err != nil {
			return nil, false, err
		}
	}
	if len(allowed) == 0 && parent != nil && !r.isChild() {
		return nil, false, s.breakWith(internalf("a locked list of %s takes no parent", e.spec.Name))
	}
	// A child whose loaded parent has no row decided nothing, and has nothing to tell.
	if len(allowed) > 0 || parent == nil {
		if err := r.guestRead(allows); err != nil {
			return nil, false, err
		}
	}
	first := map[string]string{}
	for _, row := range allowed {
		first[row.meta.ID] = row.meta.Token
	}
	step := "lock the list " + l.spec.Name
	for {
		if len(allowed) == 0 {
			return nil, more, nil
		}
		if err := s.setLockTimeout(ctx); err != nil {
			return nil, false, s.fail(ctx, step, err)
		}
		ids := make([]string, len(allowed))
		for i, row := range allowed {
			ids[i] = row.meta.ID
		}
		if _, err := s.exec(ctx, "SAVEPOINT stego_command_lock"); err != nil {
			return nil, false, s.fail(ctx, step, err)
		}
		locked, err := r.scanAll(ctx, step, r.listText(l.lockStatement()), append([]any{s.tenant.ID(), ids}, args...))
		if err != nil {
			return nil, false, err
		}
		for i := range locked {
			locked[i].meta.Marks = places[locked[i].meta.ID].of(locked[i].meta.Marks)
		}
		var moved []scanned[T]
		for _, row := range locked {
			if row.meta.Token != first[row.meta.ID] {
				moved = append(moved, row)
			}
		}
		denied := map[string]bool{}
		if len(moved) > 0 {
			ok, err := r.decideRows(ctx, moved, true)
			if err != nil {
				return nil, false, err
			}
			for i, row := range moved {
				if !ok[i] {
					denied[row.meta.ID] = true
				}
			}
		}
		if len(denied) == 0 {
			if err := s.release(ctx, step); err != nil {
				return nil, false, err
			}
			// Each locked row is allowed at its token and its lock holds: a check of it may run (decision ST-SUP-Q209
			// (d)). A row that a second decision denied left the list before (security review of PR #491, L2).
			for _, row := range locked {
				s.decide(e.spec.ResourceType, row.meta.ID)
			}
			return locked, more, nil
		}
		// A row that is now denied leaves the list, and its lock goes with the savepoint; the other rows are locked
		// again, at their own tokens.
		if _, err := s.exec(ctx, "ROLLBACK TO SAVEPOINT stego_command_lock"); err != nil {
			return nil, false, s.fail(ctx, step, err)
		}
		if err := s.release(ctx, step); err != nil {
			return nil, false, err
		}
		if bounds.whole {
			return nil, false, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
		}
		allowed = allowed[:0]
		for _, row := range locked {
			if !denied[row.meta.ID] {
				first[row.meta.ID] = row.meta.Token
				allowed = append(allowed, row)
			}
		}
	}
}

// listArgs gives the filter values of the list l: its declared Values in their order, with the time of the run in
// place of each RunTime value, the bound parameters of With in place of each Param value and the ID of the bound
// parent row in place of a Parent value. Every handle refuses, as an internal error, a list that its CommandSpec.Lists
// or WorkerSpec.Lists does not declare, filter values from the fill, a list with parameters that With did not bind, a
// binding that does not fit and a parent row that this handle did not read (ST-SUP-RP10-LC38). It decides the
// permission of the reference on the parent row before any row is read, so a caller that may act on one parent never
// lists the rows of another; a deny is not found. empty is true when a key parameter fails the key check of the
// entity: the list then has no row and runs no statement. bound is the parent row, or nil.
func (r *Repository[T]) listArgs(ctx context.Context, l *List[T], args []any) (values []any, bound Ref, empty bool, err error) {
	s := r.st
	if held, ok := s.lists[AnyList(l.root())]; !ok || !held.same(l.root().listCopy()) {
		kind, place := "command", "command contract"
		if s.mode == modeWorker || s.mode == modeConsumer {
			kind, place = "worker", "worker contract"
		}
		return nil, nil, false, s.breakWith(internalf("the %s %s reads the list %s of %s, which its declaration does not declare: since runtime "+
			"v0.127.0 a fill gives no SQL text, so declare the list under lists: of the %s and use the generated "+
			"list of the %s (ST-SUP-RP10-LC38)", kind, s.action, l.spec.Name, r.entity.spec.Name, kind, place))
	}
	// A declared list takes no filter values from the fill, also when its filter has no value, such as a filter of
	// is_set terms only (security review of PR #411, L3): a value that the fill gives at call time is a declared
	// parameter, which With binds.
	if len(args) > 0 {
		return nil, nil, false, s.breakWith(internalf("the list %s of %s declares its filter values, so the fill gives none; a declared "+
			"parameter goes through the generated function of the list", l.spec.Name, r.entity.spec.Name))
	}
	declared := l.spec.Values.all()
	params := 0
	for _, v := range declared {
		if v.Param != "" || v.Parent != "" {
			params++
		}
	}
	switch {
	case params > 0 && l.binding == nil:
		return nil, nil, false, s.breakWith(internalf("the list %s of %s takes %d parameters: give them through the generated function "+
			"of the list, which binds them", l.spec.Name, r.entity.spec.Name, params))
	case l.binding != nil && l.binding.bad != "":
		return nil, nil, false, s.breakWith(internalf("the binding of the list %s of %s does not fit: %s", l.spec.Name, r.entity.spec.Name, l.binding.bad))
	}
	values = make([]any, len(declared))
	next := 0
	for i, v := range declared {
		switch {
		case v.RunTime:
			if s.runTime.IsZero() {
				return nil, nil, false, s.breakWith(internalf("the list %s of %s takes the time of the run, which this call does not have", l.spec.Name, r.entity.spec.Name))
			}
			values[i] = s.runTime
		case v.Parent != "":
			parent := l.binding.params[next].(Ref)
			next++
			if err := r.decideListParent(ctx, l, v.Parent, parent); err != nil {
				return nil, nil, false, err
			}
			bound, values[i] = parent, refOf(parent).id
		case v.Param != "":
			values[i] = l.binding.params[next]
			next++
			if v.Key && !r.validKey(v.KeyOf, values[i]) {
				empty = true
			}
		default:
			values[i] = v.Constant
		}
	}
	return values, bound, empty, nil
}

// decideListParent decides the permission of the reference of a child entity on its parent row p, a loaded row of
// the entity parent that this handle read, as a write of the child decides it (ST-SUP-RP10-LC05, ST-SUP-RP10-LC38).
func (r *Repository[T]) decideListParent(ctx context.Context, l *List[T], parent string, p Ref) error {
	s, e := r.st, r.entity
	pr := refOf(p)
	if pr.st != s || pr.entity != parent {
		return s.breakWith(internalf("the list %s of %s takes a loaded row of %s that this handle read", l.spec.Name, e.spec.Name, parent))
	}
	for _, ref := range e.spec.Parent {
		if ref.Entity != parent {
			continue
		}
		if s.mode == modeCommand && e.spec.ReadOnly {
			// A command that only reads the child reads its rows as the caller may read the parent: the read
			// permission of the parent entity, never the permission of the command or of the reference, which a
			// write decides (ST-SUP-RP10-LC13, ST-SUP-RP10-LC53; security review sec-104, E1).
			return s.decideParentRead(ctx, l.spec.Name, e.spec.Name, pr)
		}
		return s.decideReference(ctx, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: pr.id,
			permission: ref.Permission, relation: ref.Relation}, pr)
	}
	return s.breakWith(internalf("the list %s of %s takes a parent row of %s, which the entity does not refer to", l.spec.Name, e.spec.Name, parent))
}

// decideParentRead decides, for a list of a read-only child entity of a command, the read permission of the parent
// entity on the loaded parent row p as the caller. A parent with no resource type takes no decision, as for a
// reference (decideReference); a parent with one and no read permission is an internal error, which a generated
// declaration never gives (newReadOnly and NewEntity refuse it). A deny is not found.
func (s *state) decideParentRead(ctx context.Context, list, entity string, p rowRef) error {
	if p.resourceType == "" {
		return nil
	}
	reader, _ := p.entityRef.(interface{ readPermission() string })
	if reader == nil || reader.readPermission() == "" {
		return s.breakWith(internalf("the list %s of %s takes a parent row of %s, which has no read permission", list, entity, p.entity))
	}
	ok, err := s.evaluate(ctx, s.az, reader.readPermission(), p.resourceType, p.id, p.token, nil)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("%w: %s", ErrNotFound, p.entity)
	}
	return nil
}

// validKey checks a key parameter with the key check of the kind of key of the entity whose key it holds, or else
// the key check of the listed entity: a string, or a pointer to one that is set.
func (r *Repository[T]) validKey(kind KeyKind, value any) bool {
	valid := r.entity.spec.ValidID
	if kind == KeyUUID {
		valid = ValidUUID
	}
	if valid == nil {
		return true
	}
	switch v := value.(type) {
	case string:
		return valid(v)
	case *string:
		return v == nil || valid(*v)
	}
	return false
}

// scanned is one row that a list read.
type scanned[T any] struct {
	value T
	meta  Meta
}

func (r *Repository[T]) readList(ctx context.Context, l *List[T], limit int, args []any) ([]scanned[T], error) {
	return r.scanAll(ctx, "read the list "+l.spec.Name, r.listText(l.readStatement()), append([]any{r.st.tenant.ID(), limit}, args...))
}

// listEnd is the end of the Read of a generated list, whose rows are in the order of their keys.
const listEnd = ` ORDER BY "id" LIMIT $2`

// listPage is the least number of rows that readLive reads at once after the first page.
const listPage = 500

// readLive reads the first limit rows of the list l that liveRows keeps, and what is above each of them by its ID. A row
// below one in the trash or in the archive is in the table as each other row is, so a page can hold none that stays: the
// list reads on after the last key until it has limit rows or the table has no more (ST-SUP-RP10-LC74).
func (r *Repository[T]) readLive(ctx context.Context, l *List[T], limit int, args []any) ([]scanned[T], map[string]fate, error) {
	rows, err := r.readList(ctx, l, limit, args)
	if err != nil {
		return nil, nil, err
	}
	read := len(rows)
	last := ""
	if read > 0 {
		last = rows[read-1].meta.ID
	}
	live, places, err := r.liveRows(ctx, rows)
	if err != nil {
		return nil, nil, err
	}
	from, ordered := strings.CutSuffix(r.listText(l.readStatement()), listEnd)
	if !ordered {
		return live, places, nil
	}
	statement := fmt.Sprintf(`%s AND "id" > $%d%s`, from, len(args)+3, listEnd)
	for page := limit; read == page && len(live) < limit; {
		page = max(limit, listPage)
		next, err := r.scanAll(ctx, "read the list "+l.spec.Name, statement, append(append([]any{r.st.tenant.ID(), page}, args...), last))
		if err != nil {
			return nil, nil, err
		}
		if read = len(next); read == 0 {
			break
		}
		last = next[read-1].meta.ID
		kept, above, err := r.liveRows(ctx, next)
		if err != nil {
			return nil, nil, err
		}
		live = append(live, kept[:min(len(kept), limit-len(live))]...)
		for _, row := range kept {
			places[row.meta.ID] = above[row.meta.ID]
		}
	}
	return live, places, nil
}

func (r *Repository[T]) scanAll(ctx context.Context, step, statement string, args []any) ([]scanned[T], error) {
	s := r.st
	rows, err := s.query(ctx, statement, args...)
	if err != nil {
		return nil, s.failOf(ctx, r.entity, step, err)
	}
	defer rows.Close()
	var out []scanned[T]
	scan := r.entity.statements().scan
	for rows.Next() {
		value, meta, err := scan(s.opening(rows))
		if err != nil {
			return nil, s.failOf(ctx, r.entity, step, scanFailed(err))
		}
		out = append(out, scanned[T]{value: value, meta: meta})
	}
	if err := rows.Err(); err != nil {
		return nil, s.failOf(ctx, r.entity, step, err)
	}
	return out, nil
}

// allowedRows keeps the rows that the decision port allows, in their order.
func (r *Repository[T]) allowedRows(ctx context.Context, rows []scanned[T], locked bool) ([]scanned[T], error) {
	ok, err := r.decideRows(ctx, rows, locked)
	if err != nil {
		return nil, err
	}
	var allowed []scanned[T]
	for i, row := range rows {
		if ok[i] {
			allowed = append(allowed, row)
		}
	}
	return allowed, nil
}

// decideRows decides the rows of a list. A locked list of a command also decides the command's permission on each
// row that the list permission allows (ST-SUP-RP10-LC05).
func (r *Repository[T]) decideRows(ctx context.Context, rows []scanned[T], locked bool) ([]bool, error) {
	metas := make([]Meta, len(rows))
	for i, row := range rows {
		metas[i] = row.meta
	}
	permission := r.entity.spec.ListPermission
	if permission == "" {
		permission = r.entity.spec.ReadPermission
	}
	s := r.st
	allowed, err := s.decideList(ctx, r.entity.spec.ResourceType, permission, metas)
	if err != nil || !locked || s.mode != modeCommand || s.commandPermission == "" || r.entity.spec.ResourceType == "" {
		return allowed, err
	}
	return s.batch(ctx, s.az, s.commandPermission, r.entity.spec.ResourceType, metas, allowed, allowed)
}

// loadAll audits each read of an entity with a pii field and makes the loaded values.
func (r *Repository[T]) loadAll(ctx context.Context, rows []scanned[T], lock lockMode) ([]Loaded[T], error) {
	out := make([]Loaded[T], 0, len(rows))
	for _, row := range rows {
		if err := r.st.auditRead(ctx, r.entity.spec.PII, r.entity.auditType(), row.meta.ID); err != nil {
			return nil, err
		}
		r.entity.hold(r.st, row.meta.ID, row.meta.Version, lock != lockNone)
		if row.meta.Marks.InTrash() {
			r.st.showResource(r.entity.spec.ResourceType, row.meta.ID)
		}
		out = append(out, newLoaded(row.value, row.meta, r.entity, r.st, lock))
	}
	return out, nil
}

// Create inserts value and returns it as stored, with the version the insert gave it. The parent must be the
// loaded value of this handle that the entity's Parent reads from value, the same entity and the same ID, and a
// command must give it whenever the entity has a parent; an entity with no parent takes none. A command's create
// decides the command's permission on the parent, and one with no parent is covered by the decision before the fill
// (ST-SUP-RP10-LC05); a worker's create decides the worker's permission on parent, the loaded
// parent resource that the new row goes under, before the write (ST-SUP-RP10-LC17). The audit row of the write is
// buffered for Run (ST-SUP-RP10-LC06).
func (r *Repository[T]) Create(ctx context.Context, value T, parents ...Ref) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	value = r.byCaller(value)
	if err := r.checkFields(value); err != nil {
		return nil, err
	}
	refs := r.entity.references(value)
	rows, err := r.checkCreate(refs, nonNil(parents))
	if err != nil {
		return nil, err
	}
	out, stored, err := r.create(ctx, value, refs, rows, nil, nil)
	if err != nil {
		return nil, err
	}
	if err := r.storeFiles(ctx, stored); err != nil {
		return nil, err
	}
	return out, nil
}

// createDecision names one decision of a CreateAll: a reference and the write token of its loaded row, or neither for
// the decision of a worker on the tenant.
type createDecision struct {
	ref   reference
	write uint64
}

// create writes the one row value of a Create or a CreateAll, whose references refs name the loaded rows rows. It
// gives the new files of the row, which the caller stores. decided, for a CreateAll, holds the decisions that the
// call made before, so each referenced row is decided once, and named the rows whose marks it read before.
func (r *Repository[T]) create(ctx context.Context, value T, refs []reference, rows []rowRef, decided map[createDecision][]decisionAllow, named map[reference]bool) (Loaded[T], []files.New, error) {
	s, e := r.st, r.entity
	value, stored, err := r.newFiles(ctx, nil, "", value)
	if err != nil {
		return nil, nil, err
	}
	// The lock of the tree comes before each decision, so the place that is checked below is the one that commits
	// (ST-SUP-RP10-LC66).
	treeParent := e.treeParent(value)
	if treeParent != "" {
		if err := r.lockTree(ctx, true); err != nil {
			return nil, nil, err
		}
	}
	// records are the witness records of the create, for its created-by-Create record (ST-SUP-RP10-LC59).
	var records []witnessRecord
	if s.mode != modeCommand && e.spec.ResourceType != "" && len(rows) == 0 {
		// A value that sets a reference to an entity with a resource type has a parent, which must be given and
		// decided: a create with no loaded parent for it is refused, so no row is written under a parent that no
		// one decided on (ST-SUP-RP10-LC17; security review of PR #434, M1).
		for _, ref := range refs {
			if ref.resourceType != "" {
				if ok, held := statementLog.Allow(s.action + "/create_without_parent/" + e.spec.Name); ok {
					slog.WarnContext(ctx, "command: a worker's create sets a reference and gives no parent to decide on", otel.SlogEventKey, "command.worker.create_without_parent", "action", s.action,
						"entity", e.spec.Name, "cause", "create_without_parent", "held_back", held)
				}
				return nil, nil, &noParentError{entity: e.spec.Name}
			}
		}
		// A worker's create with no parent is decided on the tenant resource of the run, with the worker's permission
		// and, in a consumer, a second time with the staging principal (ST-SUP-RP10-LC17, ST-SUP-Q164 (b)).
		if _, done := decided[createDecision{}]; !done {
			if err := s.decideWrite(ctx, authz.TenantType, e.spec.Name, s.tenant.ID(), ""); err != nil {
				return nil, nil, err
			}
			if decided != nil {
				decided[createDecision{}] = nil
			}
		}
		for _, a := range s.allowsOf("", authz.TenantType) {
			records = append(records, witnessRecord{subject: a.subject, permission: a.permission, resourceType: authz.TenantType,
				resourceID: s.tenant.ID(), relation: authz.TenantRelation})
		}
	}
	// A create decides on each row that the new row refers to, and an optional reference that is not set is not
	// decided (ST-SUP-RP10-LC05, ST-SUP-RP10-LC17). A reference to a row that a Create of this attempt wrote is decided
	// by the record of that create when the declaration opts in and the schema proves it (ST-SUP-RP10-LC59).
	allowed := false
	for i, p := range rows {
		at := createDecision{ref: refs[i], write: p.write}
		allows, done := decided[at]
		if !done {
			if allows, err = s.decideCreateReference(ctx, e.spec.Name, refs[i], p); err != nil {
				return nil, nil, err
			}
			if decided != nil {
				decided[at] = allows
			}
		}
		allowed = allowed || len(allows) > 0 || s.wrote(p.entity, p.id)
		for _, a := range allows {
			records = append(records, witnessRecord{subject: a.subject, permission: a.permission, resourceType: p.resourceType,
				resourceID: p.id, field: refs[i].field, relation: refs[i].relation})
		}
	}
	// The create of a guest in a command that declares no permission goes under a row that was decided, or that this
	// attempt created (ST-SUP-RP10-LC78).
	if s.guest() && s.commandPermission == "" && !allowed {
		return nil, nil, fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
	}
	// A reference held within a field is compared with its loaded referenced row before the row statement
	// (ST-SUP-RP10-LC37). A worker's create that gives no parent is held by the composite key alone.
	for i, p := range rows {
		if err := r.checkWithin(value, refs[i], p); err != nil {
			return nil, nil, err
		}
	}
	if treeParent != "" {
		if err := r.checkTreePlace(ctx, treeParent, "", 0); err != nil {
			return nil, nil, err
		}
	}
	if err := r.checkNamed(ctx, refs, named); err != nil {
		return nil, nil, err
	}
	// Every declared tuple is built and checked before the row statement (ST-SUP-Q118).
	tuples, err := r.subjects(value, true)
	if err != nil {
		return nil, nil, err
	}
	st := e.statements()
	args := st.values(value)
	if err := r.checkAuditSize(args, nil, value); err != nil {
		return nil, nil, err
	}
	values, err := s.sealArgs(ctx, args)
	if err != nil {
		return nil, nil, s.breakWith(err)
	}
	if err := r.makeRoom(ctx, refs); err != nil {
		return nil, nil, err
	}
	row, err := s.lockedRow(ctx, "create "+e.spec.Name, st.insert, append([]any{s.tenant.ID()}, values...)...)
	if err != nil {
		return nil, nil, err
	}
	written, meta, err := st.scan(s.opening(row))
	if err != nil {
		return nil, nil, r.failWrite(ctx, "create "+e.spec.Name, scanFailed(err))
	}
	if err := r.checkHeld(ctx, refs); err != nil {
		return nil, nil, err
	}
	// A CreateAll looks at the rows that its new rows follow once, after the last one.
	if decided == nil {
		if err := r.checkFollowed(ctx, nil, written); err != nil {
			return nil, nil, err
		}
	}
	if err := r.clearRemoved(ctx, meta.ID); err != nil {
		return nil, nil, err
	}
	if len(rows) > 0 {
		if err := r.relate(ctx, meta.ID, refs, nil); err != nil {
			return nil, nil, err
		}
	}
	if err := r.relateDeclared(ctx, meta.ID, tuples, authz.OperationTouch); err != nil {
		return nil, nil, err
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, meta.ID, nil, e.spec.State(written)); err != nil {
		return nil, nil, err
	}
	if err := s.stageChange(e.spec.Name, e.spec.ResourceType, meta.ID, ActionCreated, e.eventData(written)); err != nil {
		return nil, nil, err
	}
	s.written[rowKey{e.spec.Name, meta.ID}] = meta.Version
	e.hold(s, meta.ID, meta.Version, true)
	token := s.nextWrite()
	if s.witnesses != nil {
		// Each caller relationship tuple that the create enqueued is a witness record of the row (ST-SUP-RP10-LC59).
		for _, rel := range e.spec.Relationships {
			if rel.ofCaller(s.principal) {
				records = append(records, witnessRecord{relationship: true, subject: s.principal.Subject().String(), relation: rel.Relation})
			}
		}
		s.recordCreated(e.spec.Name, meta.ID, token, refs, records)
	}
	// The row is new in this transaction, which holds it as strongly as a lock FOR UPDATE.
	return newWritten(written, meta, e, s, lockDelete, token), ownFiles(stored, meta.ID), nil
}

// Update writes value over the row of from, a loaded value of this handle, only while the row still has from's
// version, and returns the row with its new version (ST-SUP-RP10-LC24). A moved version writes nothing, writes no
// audit row and returns ErrConflict. A value of another transaction, a value of this transaction whose row a later
// write changed, and a change of a key column from a value that GetForDelete did not lock are internal errors.
func (r *Repository[T]) Update(ctx context.Context, from Loaded[T], value T, parents ...Ref) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	from2, err := r.check(from, "update")
	if err != nil {
		return nil, err
	}
	if err := s.changesResource(e.spec.Name, from2.meta.ID); err != nil {
		return nil, err
	}
	value = e.keepCaller(from2.value, value)
	if marks := from2.meta.Marks; s.remarked || marks.InTrash() || marks.InArchive() {
		if err := r.allow(ctx, "update", from2, parents, r.updateAct(from2.value, value), from2.value, value); err != nil {
			return nil, err
		}
	}
	if err := r.checkFields(value); err != nil {
		return nil, err
	}
	value, stores, err := r.newFiles(ctx, &from2.value, from2.meta.ID, value)
	if err != nil {
		return nil, err
	}
	if e.spec.KeyChanged(from2.value, value) && from2.lock != lockDelete {
		return nil, s.breakWith(internalf("an update of a key column of %s needs a value that GetForDelete locked", e.spec.Name))
	}
	if err := s.guestWrite(e.spec.Name, from2.meta.ID); err != nil {
		return nil, err
	}
	// An update that keeps the parent of a row of a tree changes no place in it and takes no lock of it. A move takes the
	// lock before each decision (ST-SUP-RP10-LC66).
	treeFrom, treeTo := e.treeParent(from2.value), e.treeParent(value)
	if treeFrom != treeTo {
		if err := r.lockTree(ctx, false); err != nil {
			return nil, err
		}
	}
	if err := s.decideWrite(ctx, e.spec.ResourceType, e.spec.Name, from2.meta.ID, from2.meta.Token); err != nil {
		return nil, err
	}
	// A child decides on its parent, and an update that moves a reference on the row that it leaves and the new one too.
	moves, err := r.decideMove(ctx, parents, from2.value, value)
	if err != nil {
		return nil, err
	}
	if treeFrom != treeTo {
		if err := r.decideTop(ctx, from2.value, value, treeFrom, treeTo); err != nil {
			return nil, err
		}
		if err := r.checkTreeMove(ctx, from2.meta.ID, treeFrom, treeTo); err != nil {
			return nil, err
		}
	}
	if err := r.checkNamed(ctx, e.newReferences(from2.value, value), nil); err != nil {
		return nil, err
	}
	// The subject of a field-sourced relationship is set at create and does not change (ST-SUP-Q118).
	for _, rel := range e.spec.Relationships {
		if rel.Field != nil && rel.Field(from2.value) != rel.Field(value) {
			return nil, s.breakWith(&invalidError{field: rel.FieldName, reason: reasonCreateOnly})
		}
	}
	// A row that moves to another referenced row is a new row there.
	added := e.references(value)
	for _, was := range e.references(from2.value) {
		added = slices.DeleteFunc(added, func(ref reference) bool { return ref.field == was.field && strings.EqualFold(ref.id, was.id) })
	}
	if err := r.makeRoom(ctx, added); err != nil {
		return nil, err
	}
	stored, meta, err := r.writeRow(ctx, from2, value)
	if err != nil {
		return nil, err
	}
	if err := r.checkHeld(ctx, e.newReferences(from2.value, value)); err != nil {
		return nil, err
	}
	if err := r.checkFollowed(ctx, &from2.value, stored); err != nil {
		return nil, err
	}
	// A moved reference moves its relation: the old tuple goes and the new one is written.
	var touch, drop []reference
	for _, m := range moves {
		if m.oldID != "" {
			drop = append(drop, reference{entity: m.entity, resourceType: m.resourceType, id: m.oldID, relation: m.relation})
		}
		if m.newID != "" {
			touch = append(touch, reference{entity: m.entity, resourceType: m.resourceType, id: m.newID, relation: m.relation})
		}
	}
	if err := r.relate(ctx, meta.ID, touch, drop); err != nil {
		return nil, err
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, meta.ID, e.spec.State(from2.value), e.spec.State(stored)); err != nil {
		return nil, err
	}
	if err := s.stageChange(e.spec.Name, e.spec.ResourceType, meta.ID, ActionUpdated, e.eventData(stored)); err != nil {
		return nil, err
	}
	s.written[rowKey{e.spec.Name, meta.ID}] = meta.Version
	// The update found the version of from2 and holds the lock of the row now. When it empties a pii field, the stored
	// answers with the old value close as for a delete (ST-SUP-RP07-LC14).
	e.hold(s, meta.ID, from2.meta.Version, true)
	e.hold(s, meta.ID, meta.Version, true)
	if e.emptiesPII(from2.value, stored) {
		e.erase(s, meta.ID)
	}
	// A later write of a created row closes its created-by-Create record (ST-SUP-RP10-LC59).
	s.closeCreated(e.spec.Name, meta.ID)
	if err := r.storeFiles(ctx, ownFiles(stores, meta.ID)); err != nil {
		return nil, err
	}
	return newWritten(stored, meta, e, s, max(from2.lock, lockUpdate), s.nextWrite()), nil
}

// writeRow writes value over the row of from2 only while it has the version of from2, and gives the row as stored, with the
// marks above it that from2 has.
func (r *Repository[T]) writeRow(ctx context.Context, from2 view[T], value T) (T, Meta, error) {
	s, e := r.st, r.entity
	var zero T
	step := "update " + e.spec.Name
	st := e.statements()
	value = e.lastCaller(s, value)
	args := st.values(value)
	if err := r.checkAuditSize(args, &from2, value); err != nil {
		return zero, Meta{}, err
	}
	values, err := s.sealArgs(ctx, args)
	if err != nil {
		return zero, Meta{}, s.breakWith(err)
	}
	row, err := s.lockedRow(ctx, step, st.update,
		append([]any{s.tenant.ID(), from2.meta.ID, from2.meta.Version}, values...)...)
	if err != nil {
		return zero, Meta{}, err
	}
	stored, meta, err := st.scan(s.opening(row))
	err = scanFailed(err)
	if errors.Is(err, sql.ErrNoRows) {
		return zero, Meta{}, r.versionMoved()
	}
	if err != nil {
		return zero, Meta{}, r.failWrite(ctx, step, err)
	}
	meta.Marks.TrashedAbove, meta.Marks.ArchivedAbove = from2.meta.Marks.TrashedAbove, from2.meta.Marks.ArchivedAbove
	return stored, meta, nil
}

// versionMoved records the conflict of a write whose row has another version than its loaded value.
func (r *Repository[T]) versionMoved() error {
	r.st.conflict = &conflictError{text: "the version of a row of " + r.entity.spec.Name + " moved"}
	return r.st.conflict
}

// Delete removes the row of from, a loaded value of this handle, only while the row still has from's version, as
// Update states (ST-SUP-RP10-LC24).
func (r *Repository[T]) Delete(ctx context.Context, from Loaded[T], parent ...Ref) error {
	if err := r.st.enter(); err != nil {
		return err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	from2, err := r.check(from, "delete")
	if err != nil {
		return err
	}
	if err := s.changesResource(e.spec.Name, from2.meta.ID); err != nil {
		return err
	}
	// A delete takes the strongest lock: a value that GetForUpdate locked would make it stronger later, so it is
	// refused as a key change is (ST-SUP-RP10-LC24).
	if from2.lock == lockUpdate {
		return s.breakWith(internalf("a delete of %s needs a value that GetForDelete locked, not GetForUpdate", e.spec.Name))
	}
	if err := s.guestWrite(e.spec.Name, from2.meta.ID); err != nil {
		return err
	}
	if e.spec.Tree != nil {
		if err := r.lockTree(ctx, false); err != nil {
			return err
		}
	}
	if err := s.decideWrite(ctx, e.spec.ResourceType, e.spec.Name, from2.meta.ID, from2.meta.Token); err != nil {
		return err
	}
	if err := r.decideParents(ctx, "delete", parent, from2.value); err != nil {
		return err
	}
	marks, err := r.marksNow(ctx, from2)
	if err != nil {
		return err
	}
	if err := s.refusal(r.view.rule(marks, actDelete), e.spec.Name); err != nil {
		return err
	}
	if done, err := r.deleteWithBelow(ctx, from2, marks); err != nil || done {
		return err
	}
	if marks.InTrash() {
		if _, err := r.removeChildren(ctx, from2.meta.ID, nil); err != nil {
			return err
		}
	}
	if err := r.changeOne(ctx, "delete "+e.spec.Name, e.spec.Delete, from2.meta); err != nil {
		return err
	}
	if err := r.deleteFiles(ctx, from2); err != nil {
		return err
	}
	return r.deleted(ctx, from2.value, from2.meta, true)
}

// changeOne runs a statement of the entity that changes the row of meta only while it has the version of meta, such as
// Delete (ST-SUP-RP10-LC24).
func (r *Repository[T]) changeOne(ctx context.Context, step, statement string, meta Meta) error {
	s := r.st
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	result, err := s.exec(ctx, statement, s.tenant.ID(), meta.ID, meta.Version)
	if s.purging != "" && sqlState(err) == foreignKeyState {
		return errReferred
	}
	if err != nil {
		return r.failDelete(ctx, step, err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return s.fail(ctx, step, err)
	}
	if n == 0 {
		return r.versionMoved()
	}
	return nil
}

// deleted does what each deleted row needs after its statement, for Delete and DeleteAll: its counts, its relations,
// its audit event, its change event, and the end of each copy that the runtime keeps of it. gone is false for the root of
// a tree that only gets its mark (deleteWithBelow).
func (r *Repository[T]) deleted(ctx context.Context, value T, meta Meta, gone bool) error {
	s, e := r.st, r.entity
	// The counts of wrong attempts of the row go with the row, in its transaction (decision ST-SUP-Q216 (a)).
	if counters := countersOf(e.spec.Name); len(counters) > 0 {
		if _, err := s.exec(ctx, purgeRowStatement, s.tenant.ID(), counters, strings.ToLower(meta.ID)); err != nil {
			return s.fail(ctx, "delete the attempts of "+e.spec.Name, err)
		}
		s.markPurged(e.spec.Name, meta.ID)
	}
	// Who viewed the row goes with the row, in its transaction: this one holds the row, so no view is written now, and
	// a view that committed before is in the snapshot of this statement (ST-SUP-RP11-LC28).
	if s.rt.cfg.Viewers && e.spec.ResourceType != "" {
		if err := query.ForgetViews(ctx, stepExec{s}, s.tenant, e.spec.ResourceType, meta.ID); err != nil {
			return s.fail(ctx, "delete the viewers of "+e.spec.Name, err)
		}
	}
	if err := s.endShares(ctx, e.spec.EndShares, meta.ID); err != nil {
		return err
	}
	if err := r.unrelateAll(ctx, meta.ID, gone); err != nil {
		return err
	}
	before := e.spec.State(value)
	if s.purging != "" && s.purging == meta.ID {
		// The row says until when it was there for its readers, and who put it in the trash (ST-SUP-RP10-LC76).
		before = e.markedState(value, meta.Marks, ActionTrashed, s.onBehalfOf)
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, meta.ID, before, nil); err != nil {
		return err
	}
	if err := s.stageChange(e.spec.Name, e.spec.ResourceType, meta.ID, ActionDeleted, e.deletedData(value)); err != nil {
		return err
	}
	s.written[rowKey{e.spec.Name, meta.ID}] = -1
	// The stored answers that can hold the row close and its private messages go before the commit, whatever the fill
	// does (ST-SUP-RP10-LC62).
	e.erase(s, meta.ID)
	if e.keepsValues() {
		s.deleted = append(s.deleted, rowRef{entity: e.spec.Name, resourceType: e.spec.ResourceType, id: meta.ID}.resourceKey())
	}
	s.closeCreated(e.spec.Name, meta.ID)
	s.nextWrite()
	return nil
}

// check refuses, as an internal error, a loaded value that this handle did not return and one whose row a later write
// of this transaction changed (ST-SUP-RP10-LC24).
func (r *Repository[T]) check(l Loaded[T], verb string) (view[T], error) {
	s, e := r.st, r.entity
	from := viewOf(l)
	if !from.ok || from.st != s || from.entity != any(e) {
		return from, s.breakWith(internalf("the %s of %s takes a loaded value of another transaction", verb, e.spec.Name))
	}
	if version, ok := s.written[rowKey{e.spec.Name, from.meta.ID}]; ok && version != from.meta.Version {
		return from, s.breakWith(internalf("the %s of %s takes a loaded value whose row a later write changed", verb, e.spec.Name))
	}
	return from, nil
}
