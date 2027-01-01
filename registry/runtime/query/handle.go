package query

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
	"github.com/910-software-solutions/stego/registry/runtime/internal/fault"
	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
	"github.com/910-software-solutions/stego/registry/runtime/limit"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"

	"go.opentelemetry.io/otel/metric"
)

// ErrClosed is the error of every method of a handle, of its repositories and of its authorization part after the
// fill returned or panicked (ST-SUP-RP11-LC09). Such a call reads nothing and decides nothing.
var ErrClosed = errors.New("query: the handle is used after its fill returned")

// ErrNotFound is the error of a read of a row that does not exist in the tenant, or that the principal may not
// read: a deny is not found, with no data from the row (ST-SUP-RP11-LC06).
var ErrNotFound = errors.New("query: not found")

// ErrUndecided is the error of a read whose permission the provider could not decide. It is the same whether or not
// the row exists, and it holds no cause, so it tells nothing about the row (ST-SUP-RP11-LC06).
var ErrUndecided = errors.New("query: the read could not be decided")

// ErrNotRead is the error of Repo for an entity that the query does not declare it reads (ST-SUP-RP11-LC02).
var ErrNotRead = errors.New("query: the query does not read this entity")

// TenantColumn is the tenant column of every tenant-owned table. Each read adds the tenant predicate on it
// (ST-STD-TXN-R01), in addition to the row-level security policy of the table.
const TenantColumn = "tenant_id"

// DefaultTokenColumn is the column of the authorization token of a protected row (ST-SUP-RP06-LC04).
const DefaultTokenColumn = "authz_token"

var plainName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Spec is the declaration of one entity as the generated code gives it to NewEntity: where its rows are, which
// columns its loaded value carries, how it is authorized and which of its fields are personal data.
type Spec struct {
	// Name is the entity name of the declaration, such as reservation. A query names the entities it reads by it.
	Name string
	// Schema and Table name the tenant-owned table of the entity. An empty schema is public.
	Schema string
	Table  string
	// Key is the column of the entity's ID, which is unique in the tenant. It is one of Columns.
	Key string
	// Columns are the stored columns that the loaded value carries, in the order the generated load reads them.
	Columns []string
	// ResourceType is the authorization resource type of the entity. Empty means the entity is not protected: a
	// declaration that binds an authorization provider gives every entity one (ST-STD-TXN-R18).
	ResourceType string
	// Link is true for the link of an entity, which gives only the key of a row and of the row above it: a generated
	// handler checks the path of a row through it (ST-SUP-RC20-OC24). It has no resource type, and it is the one entity
	// with no resource type that a guest reads (ST-SUP-RP11-LC31).
	Link bool
	// ReadPermission is the permission that the entity declares for read; ListPermission the one for list.
	ReadPermission string
	ListPermission string
	// TokenColumn is the column of the row's authorization token; empty is DefaultTokenColumn.
	TokenColumn string
	// Fields are the sensitivities of the entity's fields by column name. An entity with a pii field is audited on
	// each read (ST-SUP-RP11-LC08).
	Fields audit.Fields
	// Types are the declared types of the columns by column name. The read audit of an entity with a pii field
	// converts the value of each column by its declared type, so a jsonb column is a JSON value and a bytes column
	// its base64 text (ST-SUP-RP11-LC08). NewEntity refuses an entity with a pii field that does not declare the type
	// of each column, and a type that is not a ColumnType.
	Types map[string]ColumnType
	// Search is true for an entity with a small expected cardinality: its list filters with a resource search of
	// the provider. Otherwise a list pages the table and filters each page with one batch evaluation
	// (ST-SUP-RP11-LC07).
	Search bool
	// Unsearched are the columns of the fields out of the search: a string field that sets searchable: false, or
	// one of a max_length over 500 characters with no searchable setting. Such a column has no search index, so a
	// list refuses a filter and an order on it, as the generated list handler does, also for a hand-written query
	// fill (ST-SUP-RP11-LC24). NewEntity refuses a name that is not one of Columns.
	Unsearched []string
	// Prefixed are the columns of the string fields with a prefix index (ST-SUP-RC01-OC55): each keeps a lower-case
	// copy, the stored generated column LowerColumn(column) of the C collation, which the index orders after the
	// tenant column. A list takes a prefix condition only on such a column and reads it as a range of the copy
	// (ST-SUP-RP11-LC25; decision on the security review sec-73, M2). NewEntity refuses a name that is not one of
	// Columns, that Types does not declare ColumnText or that is out of the search.
	Prefixed []string
	// CodePoint is true when the search indexes of the entity's table are in the C collation, with the tenant column
	// first in that collation. Each list statement then holds the tenant predicate twice: tenant_id = $1, in the
	// default collation of the primary key and of the row-level security policy, and tenant_id COLLATE
	// pg_catalog."C" = $1, so that the planner can use a search index of the C collation. False keeps each statement
	// as it was before CodePoint.
	CodePoint bool
	// Collated are the text columns (text or character varying) whose comparisons in a list use the C collation:
	// the order of their text is the order of the code points, and a comparison costs the same for each text. An
	// equality filter, the order and each comparison of the cursor of such a column take COLLATE pg_catalog."C" on
	// the column. NewEntity refuses a name that is not one of Columns, the key, a column that Types declares with a
	// type that is not ColumnText, and Collated without CodePoint.
	Collated []string
	// ValidID is the generated check of the form of a key, such as ValidUUID. Get runs no statement for a key that
	// it refuses, decides it as a missing row, and answers ErrNotFound, so a malformed key never fails the read
	// statement with 500 (walkthrough 10, B4). Nil checks no form.
	ValidID func(id string) bool
	// Tree declares that the rows of the entity form a tree. Nil is an entity that is no tree: each of its statements
	// is as it was before trees, and Children, Path, Size and Shared refuse it.
	Tree *Tree
	// Marks declares that the rows can go to the trash or the archive, or is nil: then each statement is as it was before
	// marks. ParentMarks name the marked entities of which this one is a child.
	Marks       *Marks
	ParentMarks []ParentMark
	// Live is the generated condition, with AND before it, that a row of the entity is there (ST-SUP-RP10-LC79): it is not
	// removed, and no row that it follows is. It names the row {row}, for which each statement puts its table or its alias,
	// and $1 is the tenant. The mark of a tree is in Tree. Empty is an entity that follows no row and that no row follows:
	// each of its statements is as it was before Live.
	Live string
	// LiveInTrash is Live for a view that reads the trash (Trashed): a row in the trash does not take the rows that follow it
	// away there. Empty: both are one.
	LiveInTrash string
}

// ColumnType is the declared type of a column, by which the read audit converts its value (Spec.Types).
type ColumnType string

// The column types, one for each read of Row: a string, enum or ref field is text, an int32 or int64 field int, a
// float or double field float, a jsonb field json, and a file field file.
const (
	ColumnText  ColumnType = "text"
	ColumnInt   ColumnType = "int"
	ColumnFloat ColumnType = "float"
	ColumnBool  ColumnType = "bool"
	ColumnTime  ColumnType = "time"
	ColumnBytes ColumnType = "bytes"
	ColumnJSON  ColumnType = "json"
	ColumnFile  ColumnType = "file"
	// ColumnScannedFile is a file column of a field that declares a scan, whose files show the mark of their scan.
	ColumnScannedFile ColumnType = "scanned_file"
)

// known reports whether t is one of the column types.
func (t ColumnType) known() bool {
	switch t {
	case ColumnText, ColumnInt, ColumnFloat, ColumnBool, ColumnTime, ColumnBytes, ColumnJSON, ColumnFile, ColumnScannedFile:
		return true
	}
	return false
}

// auditValue converts the value v of the column, as the driver gives it, by the declared type t of the column, to
// a value that the audit runtime encodes (ST-SUP-RP11-LC08): a json column is its JSON value, which the audit
// runtime decodes and redacts at any depth; a bytes column is the standard base64 text of its bytes, the form that
// a response gives the field; NULL is nil. Only a json column takes bytes as JSON text, so a bytes column that
// holds JSON text stays its base64 text. A file column is the state, the size, the type and the hash of its file, and
// never its ID (files.File.Audited). A value that is not of the declared type, and a type that is not known,
// is an error that names the column and the type and never holds the value, so the read gives no result.
func auditValue(column string, t ColumnType, v any) (any, error) {
	if t == ColumnFile || t == ColumnScannedFile {
		into := files.Into
		if t == ColumnScannedFile {
			into = files.IntoScanned
		}
		var f files.File
		if err := into(&f).Scan(v); err != nil {
			return nil, fmt.Errorf("query: the column %s holds a value that is not of its declared type %s", column, t)
		}
		return f.Audited(), nil
	}
	if v == nil {
		return nil, nil
	}
	switch t {
	case ColumnText:
		if s, ok := v.(string); ok {
			return s, nil
		}
	case ColumnInt:
		switch v.(type) {
		case int64, int32, int16, int8, int, uint64, uint32, uint16, uint8, uint:
			return v, nil
		}
	case ColumnFloat:
		switch v.(type) {
		case float64, float32:
			return v, nil
		}
	case ColumnBool:
		if b, ok := v.(bool); ok {
			return b, nil
		}
	case ColumnTime:
		if tm, ok := v.(time.Time); ok {
			return tm, nil
		}
	case ColumnBytes:
		if b, ok := v.([]byte); ok {
			return base64.StdEncoding.EncodeToString(b), nil
		}
	case ColumnJSON:
		switch x := v.(type) {
		case []byte:
			return json.RawMessage(append([]byte(nil), x...)), nil
		case string:
			return json.RawMessage(x), nil
		}
	default:
		return nil, fmt.Errorf("query: the column %s has the type %q, which is not a column type", column, string(t))
	}
	return nil, fmt.Errorf("query: the column %s holds a value that is not of its declared type %s", column, t)
}

// ValidUUID reports whether id has the form of a UUID: 36 characters, hexadecimal digits in either case and four
// hyphens in their places. It is the ValidID of an entity whose key is a uuid.
func ValidUUID(id string) bool {
	if len(id) != 36 {
		return false
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case i == 8 || i == 13 || i == 18 || i == 23:
			if c != '-' {
				return false
			}
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// Row is one stored row as the generated load function reads it: the value of each column of the entity's Spec.
// Its values are those of the database/sql driver: string, int64, float64, bool, time.Time, []byte or nil.
type Row struct {
	columns []string
	values  []any
	// marks are no value of the row, so Value and the read audit do not know them.
	marks loaded.Marks
}

// Value returns the value of the column, and false when the entity's Spec does not name it.
func (r Row) Value(column string) (any, bool) {
	for i, name := range r.columns {
		if name == column {
			// A byte slice is copied, so a value that a load function builds never shares the stored bytes.
			if b, ok := r.values[i].([]byte); ok {
				return append([]byte(nil), b...), true
			}
			return r.values[i], true
		}
	}
	return nil, false
}

// Text returns the value of a text column; NULL is the empty text.
func (r Row) Text(column string) (string, error) {
	v, ok := r.Value(column)
	if !ok {
		return "", fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return "", nil
	case string:
		return x, nil
	case []byte:
		return string(x), nil
	default:
		return "", fmt.Errorf("query: the column %s is not text", column)
	}
}

// Int returns the value of an integer column; NULL is 0.
func (r Row) Int(column string) (int64, error) {
	v, ok := r.Value(column)
	if !ok {
		return 0, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return 0, nil
	case int64:
		return x, nil
	default:
		return 0, fmt.Errorf("query: the column %s is not an integer", column)
	}
}

// Int32 returns the value of an integer column that holds a 32-bit integer; NULL is 0. A value out of the int32
// range is an error.
func (r Row) Int32(column string) (int32, error) {
	v, err := r.Int(column)
	if err != nil {
		return 0, err
	}
	if v < math.MinInt32 || v > math.MaxInt32 {
		return 0, fmt.Errorf("query: the column %s holds a value out of the int32 range", column)
	}
	return int32(v), nil
}

// Float returns the value of a floating point column; NULL is 0.
func (r Row) Float(column string) (float64, error) {
	v, ok := r.Value(column)
	if !ok {
		return 0, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return 0, nil
	case float64:
		return x, nil
	case float32:
		return float64(x), nil
	default:
		return 0, fmt.Errorf("query: the column %s is not a number", column)
	}
}

// Bytes returns the value of a bytea column, a copy; NULL is nil.
func (r Row) Bytes(column string) ([]byte, error) {
	v, ok := r.Value(column)
	if !ok {
		return nil, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []byte:
		return x, nil
	default:
		return nil, fmt.Errorf("query: the column %s is not bytes", column)
	}
}

// JSON returns the value of a jsonb column, a copy; NULL is nil.
func (r Row) JSON(column string) (json.RawMessage, error) {
	v, ok := r.Value(column)
	if !ok {
		return nil, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return nil, nil
	case []byte:
		return json.RawMessage(x), nil
	case string:
		return json.RawMessage(x), nil
	default:
		return nil, fmt.Errorf("query: the column %s is not a document", column)
	}
}

// Bool returns the value of a bool column; NULL is false.
func (r Row) Bool(column string) (bool, error) {
	v, ok := r.Value(column)
	if !ok {
		return false, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return false, nil
	case bool:
		return x, nil
	default:
		return false, fmt.Errorf("query: the column %s is not a bool", column)
	}
}

// Time returns the value of a time column; NULL is the zero time.
func (r Row) Time(column string) (time.Time, error) {
	v, ok := r.Value(column)
	if !ok {
		return time.Time{}, fmt.Errorf("query: the row has no column %s", column)
	}
	switch x := v.(type) {
	case nil:
		return time.Time{}, nil
	case time.Time:
		return x, nil
	default:
		return time.Time{}, fmt.Errorf("query: the column %s is not a time", column)
	}
}

// File reads a file column: what the row holds of its file, and the zero file for a row with none.
func (r Row) File(column string) (files.File, error) { return r.file(column, files.Into) }

// ScannedFile is File for a field that declares a scan: the file shows the mark of its scan.
func (r Row) ScannedFile(column string) (files.File, error) { return r.file(column, files.IntoScanned) }

func (r Row) file(column string, into func(*files.File) sql.Scanner) (files.File, error) {
	v, ok := r.Value(column)
	if !ok {
		return files.File{}, fmt.Errorf("query: the row has no column %s", column)
	}
	var f files.File
	if err := into(&f).Scan(v); err != nil {
		return files.File{}, fmt.Errorf("query: the column %s: %w", column, err)
	}
	return f, nil
}

// KeptFile is File for a field that keeps its versions: its file always has the number of its version.
func (r Row) KeptFile(column string) (files.File, error) { return r.file(column, files.IntoKept) }

// ScannedKeptFile is File for a field that declares a scan and keeps its versions.
func (r Row) ScannedKeptFile(column string) (files.File, error) {
	return r.file(column, files.IntoScannedKept)
}

// auditState is the state of an entity for the audit row of a read: each column and its value, converted by the
// declared type of the column in types (auditValue). A column with no declared type is an error, so the read gives
// no result (ST-SUP-RP11-LC08).
func (r Row) auditState(types map[string]ColumnType) (map[string]any, error) {
	m := make(map[string]any, len(r.columns))
	for i, name := range r.columns {
		t, ok := types[name]
		if !ok {
			return nil, fmt.Errorf("query: the column %s has no declared type", name)
		}
		v, err := auditValue(name, t, r.values[i])
		if err != nil {
			return nil, err
		}
		m[name] = v
	}
	return m, nil
}

// entity is the part of an entity's declaration that does not depend on its Go type.
type entity struct {
	spec       Spec
	table      string // schema.table
	selectList string // the columns, then the token column of a protected entity, then the columns of its marks
	climbs     []climb
	// pii is true for an entity with a pii field that is no file: each read of it is one of personal data.
	pii bool
}

// Readable is an entity that a query can declare it reads: an *Entity of any type. Its method is unexported, so only
// NewEntity makes one.
type Readable interface {
	info() *entity
}

// Entity is the declaration of one entity of type T, which NewEntity makes once for the generated code. Its load
// function is the generated code's own, which builds a T from a stored row; the handle calls it only on a row that
// it read through its bound transaction.
type Entity[T any] struct {
	e    entity
	load func(Row) (T, error)
}

func (e *Entity[T]) info() *entity { return &e.e }

// NewEntity checks spec and makes the declaration of an entity of type T, whose rows load gives as values of T.
func NewEntity[T any](spec Spec, load func(Row) (T, error)) (_ *Entity[T], err error) {
	defer func() { err = fault.Refused("entity", spec.Name, err) }()
	if load == nil {
		return nil, errors.New("query: an entity needs its load function")
	}
	if spec.Name == "" {
		return nil, errors.New("query: an entity needs a name")
	}
	if spec.Schema == "" {
		spec.Schema = "public"
	}
	if spec.TokenColumn == "" {
		spec.TokenColumn = DefaultTokenColumn
	}
	for _, name := range []string{spec.Schema, spec.Table, spec.Key, spec.TokenColumn} {
		if !plainName.MatchString(name) {
			return nil, fmt.Errorf("query: the entity %s names %q, which is not a plain lower-case name", spec.Name, name)
		}
	}
	seen := map[string]bool{}
	for _, column := range spec.Columns {
		if !plainName.MatchString(column) || seen[column] || column == TenantColumn {
			return nil, fmt.Errorf("query: the entity %s has the column %q twice, as the tenant column or not as a plain lower-case name", spec.Name, column)
		}
		seen[column] = true
	}
	if !seen[spec.Key] {
		return nil, fmt.Errorf("query: the key of the entity %s is not one of its columns", spec.Name)
	}
	if spec.ResourceType != "" && (spec.ReadPermission == "" || spec.ListPermission == "") {
		return nil, fmt.Errorf("query: the protected entity %s needs a read and a list permission", spec.Name)
	}
	if spec.Link && spec.ResourceType != "" {
		return nil, fmt.Errorf("query: the link %s has a resource type, and a link is read with no decision", spec.Name)
	}
	selectList := strings.Join(spec.Columns, ", ")
	if spec.ResourceType != "" {
		selectList += ", " + spec.TokenColumn
	}
	pii, typed := false, false
	for column, s := range spec.Fields {
		if s == audit.PII {
			typed = true
			pii = pii || spec.Types[column] != ColumnFile && spec.Types[column] != ColumnScannedFile
		}
	}
	for column, t := range spec.Types {
		if !seen[column] {
			return nil, fmt.Errorf("query: the entity %s declares the type of %q, which is not one of its columns", spec.Name, column)
		}
		if !t.known() {
			return nil, fmt.Errorf("query: the entity %s declares the column %s with the type %q, which is not a column type", spec.Name, column, string(t))
		}
	}
	if typed {
		// The read audit converts each value by its declared type: an entity with a pii field declares the type of
		// each column, so no read of it fails on a value that the audit cannot encode (ST-SUP-RP11-LC08).
		for _, column := range spec.Columns {
			if _, ok := spec.Types[column]; !ok {
				return nil, fmt.Errorf("query: the entity %s has a pii field and declares no type of the column %s", spec.Name, column)
			}
		}
	}
	for _, column := range spec.Unsearched {
		if !seen[column] {
			return nil, fmt.Errorf("query: the entity %s declares %q out of the search, which is not one of its columns", spec.Name, column)
		}
	}
	for _, column := range spec.Prefixed {
		if !seen[column] || spec.Types[column] != ColumnText || slices.Contains(spec.Unsearched, column) {
			return nil, fmt.Errorf("query: the entity %s declares %q with a prefix index, which is not one of its text columns in the search", spec.Name, column)
		}
	}
	if len(spec.Collated) > 0 && !spec.CodePoint {
		return nil, fmt.Errorf("query: the entity %s declares collated columns and its search indexes are not in the C collation", spec.Name)
	}
	for _, column := range spec.Collated {
		if t, typed := spec.Types[column]; !seen[column] || column == spec.Key || (typed && t != ColumnText) {
			return nil, fmt.Errorf("query: the entity %s declares %q in the C collation, which is not one of its text columns other than the key", spec.Name, column)
		}
	}
	if spec.Live != "" && (!strings.HasPrefix(spec.Live, " AND ") || !strings.Contains(spec.Live, liveRow)) {
		return nil, fmt.Errorf("query: the entity %s declares Live, which is no condition over %s", spec.Name, liveRow)
	}
	if spec.LiveInTrash != "" && (spec.Live == "" || !strings.HasPrefix(spec.LiveInTrash, " AND ") || !strings.Contains(spec.LiveInTrash, liveRow)) {
		return nil, fmt.Errorf("query: the entity %s declares LiveInTrash, which is no condition over %s beside Live", spec.Name, liveRow)
	}
	if err := spec.checkTree(); err != nil {
		return nil, err
	}
	spec.cloneMarks()
	if err := spec.checkMarks(); err != nil {
		return nil, err
	}
	if spec.Marks != nil {
		// The times of the marks come after the columns and the token, so no load and no read audit finds them.
		for _, column := range []string{spec.Marks.Trashed, spec.Marks.Archived} {
			if column != "" {
				selectList += ", " + column
			}
		}
	}
	spec.Columns = append([]string(nil), spec.Columns...)
	spec.Collated = append([]string(nil), spec.Collated...)
	spec.Unsearched = append([]string(nil), spec.Unsearched...)
	spec.Prefixed = append([]string(nil), spec.Prefixed...)
	spec.Types = maps.Clone(spec.Types)
	spec.Tree = spec.Tree.clone()
	return &Entity[T]{e: entity{spec: spec, table: spec.Schema + "." + spec.Table, selectList: selectList, pii: pii, climbs: climbsOf(spec)},
		load: load}, nil
}

// Name is the entity name of the declaration.
func (e *Entity[T]) Name() string { return e.e.spec.Name }

// Loaded is the loaded type of the entity T, such as LoadedReservation = query.Loaded[Reservation]: a pointer to a
// value that only a handle makes (ST-SUP-RP11-LC12). It has no exported field and no constructor, and no other type
// converts to it. It is the same type that the command handle gives, from the internal package loaded, so a
// generated probe method takes the loaded value of either handle (ST-SUP-RC34-OC01). A value that this handle did
// not load, such as one that new makes, a copy of a loaded value or one that a command handle loaded, carries no
// state of this handle, and every operation of this handle that takes a loaded value refuses it.
type Loaded[T any] = *loaded.Value[T]

// LoadedValue is a loaded value of any entity type, as the authorization part takes it. Only a loaded value
// implements it.
type LoadedValue = loaded.Any

// newLoaded is the one constructor of a loaded value, for the reads of the handle. The value keeps the stored row,
// and each Value builds a new value from it with the generated load function, whose byte slices Row copies, so a
// change to a slice or a map that the fill got never changes what the handle later sends or decides on. The load
// function succeeded on this row when the handle read it, and it is a function of the row alone.
func newLoaded[T any](origin *core, e *entity, id string, token authz.Token, row Row, seen View, load func(Row) (T, error)) (Loaded[T], error) {
	value, err := load(row)
	if err != nil {
		return nil, err
	}
	reload := func(T) T {
		fresh, err := load(row)
		if err != nil {
			var zero T
			return zero
		}
		return fresh
	}
	issue := &issued{core: origin, seen: seen}
	l := loaded.New(value, reload, loaded.Ref{Owner: issue, Entity: e, EntityName: e.spec.Name,
		ResourceType: e.spec.ResourceType, ID: id, Token: token.Text(), Marks: row.marks})
	issue.value = l
	return l, nil
}

// issued is the owner of one loaded value: the handle that loaded it and the value itself. A copy of a loaded value,
// such as one that *l makes, carries the same owner but is not the value that the handle loaded, so rowOf refuses it.
type issued struct {
	core  *core
	value LoadedValue
	// seen is the view of the read that loaded the value.
	seen View
}

// rowOf returns what the authorization part needs of a loaded value: the handle that loaded it, its entity, its ID
// and its row token. A value that no query handle loaded gives a nil handle.
func rowOf(value LoadedValue) (*core, *entity, string, authz.Token) {
	ref, ok := loaded.Of(value)
	if !ok {
		return nil, nil, "", authz.Token{}
	}
	issue, _ := ref.Owner.(*issued)
	e, _ := ref.Entity.(*entity)
	if issue == nil || issue.core == nil || issue.value != value || e == nil {
		return nil, nil, "", authz.Token{}
	}
	token, err := authz.ParseToken(ref.Token)
	if err != nil {
		return nil, nil, "", authz.Token{}
	}
	return issue.core, e, ref.ID, token
}

// seenBy gives the view of the read that loaded value.
func seenBy(value LoadedValue) View {
	ref, _ := loaded.Of(value)
	if issue, ok := ref.Owner.(*issued); ok {
		return issue.seen
	}
	return 0
}

// life is the lifetime of one handle: open while the fill runs, then closed for good (ST-SUP-RP11-LC09). Each call
// of the handle holds the read lock for its whole run, so close waits for a call that runs and then refuses every
// later call.
type life struct {
	mu     sync.RWMutex
	closed bool
}

func (l *life) enter() error {
	l.mu.RLock()
	if l.closed {
		l.mu.RUnlock()
		return ErrClosed
	}
	return nil
}

func (l *life) leave() { l.mu.RUnlock() }

func (l *life) close() {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
}

// core is the part of a handle that does not depend on the probe type: the bound transaction, tenant and principal,
// the query, the authorization handle and the audit of the reads of personal data.
type core struct {
	life life
	// connection is the transaction of the handle; a call changes it only while it has the handle alone (pause).
	connection
	// reconnect gives the handle a new connection after a wait, and lost is the error of a wait that failed.
	reconnect func(context.Context) error
	lost      error
	tenant    tenant.Tenant
	principal authz.Principal
	query     *Query
	reads     map[*entity]bool
	authz     *authz.Handle
	audit     *auditor
	requestID string
	// decided tells that a decision gave a guest an answer (core.decide).
	decided atomic.Bool
	// download is the entity whose file a download route gives, or nil for each other call, and personalFile tells that
	// the file is personal data.
	download     *entity
	personalFile bool
	// overBound is the counter of lists over MaxSearchKeys of the runtime, or nil.
	overBound metric.Int64Counter
	// searchAbandoned is the counter of lists over MaxForeignResults of the runtime, or nil.
	searchAbandoned metric.Int64Counter
	// searches, longLists and searchBusy are those of the runtime.
	searches   *limit.Share
	longLists  *longLists
	searchBusy metric.Int64Counter
}

// Handle is the query handle that a query fill gets (ST-SUP-RP11-LC01): bound to one READ ONLY store transaction,
// one tenant and one principal, which it shows for reading only. It reaches storage only through the tenant-scoped
// repository reads of the entities its query declares it reads (Repo), decides only through its authorization part
// (Authz), gives the fill its query's typed probe (Probe), and writes nothing. It holds no exported field, and no
// method takes or returns a database value.
type Handle[P any] struct {
	core  *core
	probe P
	authz *Authz
}

// Tenant returns the tenant of the handle.
func (h *Handle[P]) Tenant() tenant.Tenant { return h.core.tenant }

// Principal returns the principal of the handle.
func (h *Handle[P]) Principal() authz.Principal { return h.core.principal }

// Probe returns the typed probe that the generated code built for the query and bound to the handle's span context,
// tenant, principal and query name (ST-SUP-RP11-LC11). It emits nothing once the fill returned.
func (h *Handle[P]) Probe() P { return h.probe }

// Authz returns the authorization part of the handle (ST-SUP-RP11-LC05).
func (h *Handle[P]) Authz() *Authz { return h.authz }

// bind makes the handle of tx, a READ ONLY transaction of tenant t that tenant.Begin opened, for principal p and the
// query q. It refuses a transaction that is not read only before the fill gets it (ST-SUP-RP11-LC04).
func bind[P any](ctx context.Context, rt *Runtime, tx *sql.Tx, t tenant.Tenant, p authz.Principal, q *Query, typed P) (*Handle[P], error) {
	switch {
	case tx == nil:
		return nil, errors.New("query: no transaction")
	case t.IsZero():
		return nil, tenant.ErrZero
	case p.IsZero():
		return nil, errors.New("query: no principal")
	case q == nil:
		return nil, errors.New("query: no query")
	}
	var readOnly string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('transaction_read_only')").Scan(&readOnly); err != nil {
		return nil, fmt.Errorf("query: read the access mode of the transaction: %w", err)
	}
	if readOnly != "on" {
		return nil, errors.New("query: the transaction of a query is not READ ONLY")
	}
	var isolation string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('transaction_isolation')").Scan(&isolation); err != nil {
		return nil, fmt.Errorf("query: read the isolation of the transaction: %w", err)
	}
	if isolation != "read committed" {
		return nil, errors.New("query: the transaction of a query is not READ COMMITTED")
	}
	c := &core{tenant: t, principal: p, query: q, reads: map[*entity]bool{}, overBound: rt.overBound, searchAbandoned: rt.searchAbandoned,
		searches: rt.searches, longLists: rt.longLists, searchBusy: rt.searchBusy}
	for _, r := range q.reads {
		e := r.info()
		c.reads[e] = true
		if e.spec.ResourceType != "" && rt.authz == nil {
			return nil, fmt.Errorf("query: the query %s reads the protected entity %s and the runtime has no authorization", q.name, e.spec.Name)
		}
		if e.pii && rt.audit == nil {
			return nil, fmt.Errorf("query: the query %s reads the entity %s, which holds pii, and the runtime has no audit", q.name, e.spec.Name)
		}
	}
	if err := c.bindTo(rt, connection{tx: tx, give: func() {}}); err != nil {
		return nil, err
	}
	c.reconnect = func(ctx context.Context) error {
		conn, err := rt.connect(ctx, t)
		if err != nil {
			return err
		}
		return c.bindTo(rt, conn)
	}
	if rt.audit != nil {
		c.audit = &auditor{rt: rt, done: map[string]bool{}}
	}
	return &Handle[P]{core: c, probe: typed, authz: &Authz{core: c}}, nil
}

// Repository is the tenant-scoped read of one entity through one handle. Its methods read only in the handle's
// bound transaction, with the tenant predicate, decide each row through the handle's authorization part and audit
// each read of personal data.
type Repository[T any] struct {
	core   *core
	entity *Entity[T]
	// view names the marked rows that the reads also give (With).
	view View
}

// Repo returns the repository of the entity e through the handle h. It refuses, with ErrNotRead and before any
// statement, an entity that the query does not declare it reads (ST-SUP-RP11-LC02).
func Repo[T, P any](h *Handle[P], e *Entity[T]) (*Repository[T], error) {
	if h == nil || h.core == nil || e == nil {
		return nil, errors.New("query: no handle or no entity")
	}
	if err := h.core.life.enter(); err != nil {
		return nil, err
	}
	defer h.core.life.leave()
	if !h.core.reads[&e.e] {
		return nil, fmt.Errorf("%w: %s", ErrNotRead, e.e.spec.Name)
	}
	return &Repository[T]{core: h.core, entity: e}, nil
}

// scanRow reads the current row of rows into a Row of the entity, with its marks, and the row token of a protected
// entity. above tells that the times of the marks above the row come last (marksAbove).
func scanRow(rows *sql.Rows, e *entity, above bool) (Row, authz.Token, error) {
	values := make([]any, len(e.spec.Columns))
	dest := make([]any, 0, len(values)+1)
	for i := range values {
		dest = append(dest, &values[i])
	}
	var token sql.NullString
	if e.spec.ResourceType != "" {
		dest = append(dest, &token)
	}
	var times [4]sql.NullTime
	if m := e.spec.Marks; m != nil {
		if m.Trashed != "" {
			dest = append(dest, &times[0])
		}
		if m.Archived != "" {
			dest = append(dest, &times[1])
		}
	}
	if above && e.marked() {
		dest = append(dest, &times[2], &times[3])
	}
	if err := rows.Scan(dest...); err != nil {
		return Row{}, authz.Token{}, fmt.Errorf("query: read a row of %s: %w", e.spec.Name, err)
	}
	for i, v := range values {
		if b, ok := v.([]byte); ok {
			values[i] = append([]byte(nil), b...)
		}
	}
	t, err := authz.ParseToken(token.String)
	if err != nil {
		return Row{}, authz.Token{}, fmt.Errorf("query: the token of a row of %s: %w", e.spec.Name, err)
	}
	marks := loaded.Marks{Trashed: times[0].Time.UTC(), Archived: times[1].Time.UTC(), TrashedAbove: times[2].Time.UTC(), ArchivedAbove: times[3].Time.UTC()}
	return Row{columns: e.spec.Columns, values: values, marks: marks}, t, nil
}

// load runs the generated load function on a row read through the handle and makes its loaded value.
func (r *Repository[T]) load(row Row, token authz.Token) (Loaded[T], error) {
	id, err := row.Text(r.entity.e.spec.Key)
	if err != nil {
		return nil, err
	}
	l, err := newLoaded(r.core, &r.entity.e, id, token, row, r.view, r.entity.load)
	if err != nil {
		return nil, fmt.Errorf("query: load a row of %s: %w", r.entity.e.spec.Name, err)
	}
	return l, nil
}

// Get reads the entity whose ID is id (ST-SUP-RP11-LC03, ST-SUP-RP11-LC06). It reads the row in the bound
// transaction with the tenant predicate, then, for a protected entity, decides the entity's read permission on it
// at the floor through the authorization handle; a row that is not there and a deny are both ErrNotFound, with no
// data from the row. A read of an entity with a pii field writes its audit row before Get returns the value
// (ST-SUP-RP11-LC08). A row of a tree that is marked, or that is below a marked row, is a missing row: it is not read,
// and it is decided as one (ST-SUP-RP11-LC26). So is a row in the trash, by itself, by a row above it in its tree or by
// the parent of a child row, unless the repository has the view of the trash (With). An archived row is given, and its
// value tells its marks (ST-SUP-RP10-LC72 to LC75).
func (r *Repository[T]) Get(ctx context.Context, id string) (Loaded[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return nil, err
	}
	defer c.life.leave()
	e := &r.entity.e
	var found bool
	var row Row
	var token authz.Token
	// A key that does not have the form of the entity's key is a missing row: no statement reads it, and it is decided
	// as a missing row is (walkthrough 10, B4).
	if e.spec.ValidID == nil || e.spec.ValidID(id) {
		statement, args := e.byID(e.selectList, id, r.view, true)
		rows, err := c.tx.QueryContext(ctx, statement, append([]any{c.tenant.ID()}, args...)...)
		if err != nil {
			return nil, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
		}
		if found, row, token, err = readOne(rows, e, len(e.climbs) > 0); err != nil {
			return nil, err
		}
	}
	// A missing row is decided too, on the key the fill gave and a zero row token, so a missing row and a denied
	// row cost the same calls; a row is decided on its stored key, not on the fill's form of it. A failure of the
	// provider gives ErrUndecided either way (ST-SUP-RP11-LC06).
	key := id
	var err error
	if found {
		if key, err = row.Text(e.spec.Key); err != nil {
			return nil, err
		}
	}
	allowed, err := c.allowRead(ctx, e, key, token)
	if err != nil {
		// The failed read of personal data has its audit row too, with the fixed code (ST-SUP-RP11-LC16).
		if auditErr := c.auditedFailure(ctx, e, audit.ErrorCodeUndecided, key); auditErr != nil {
			return nil, auditErr
		}
		return nil, undecided(ctx, e.spec.Name, err)
	}
	if !found || !allowed {
		return nil, ErrNotFound
	}
	loaded, err := r.load(row, token)
	if err != nil {
		return nil, err
	}
	if err := c.audited(ctx, e, readRow{loaded.ID(), row}); err != nil {
		return nil, err
	}
	return loaded, nil
}

// readOne reads the one row of rows, if there is one, and closes rows.
func readOne(rows *sql.Rows, e *entity, above bool) (bool, Row, authz.Token, error) {
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return false, Row{}, authz.Token{}, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
		}
		return false, Row{}, authz.Token{}, nil
	}
	row, token, err := scanRow(rows, e, above)
	if err != nil {
		return false, Row{}, authz.Token{}, err
	}
	if err := rows.Close(); err != nil {
		return false, Row{}, authz.Token{}, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
	}
	return true, row, token, nil
}

// readRows reads and closes rows.
func readRows(rows *sql.Rows, e *entity) ([]Row, []authz.Token, error) {
	defer rows.Close()
	var page []Row
	var tokens []authz.Token
	for rows.Next() {
		row, token, err := scanRow(rows, e, false)
		if err != nil {
			return nil, nil, err
		}
		page = append(page, row)
		tokens = append(tokens, token)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, fmt.Errorf("query: list %s: %w", e.spec.Name, err)
	}
	return page, tokens, nil
}
