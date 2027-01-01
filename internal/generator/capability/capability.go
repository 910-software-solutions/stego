// Package capability is the generator code that the capability generators of commands and queries share
// (ST-SUP-RC32, ST-SUP-RC33): the Go names of a declared name, the read-only value type of an entity on the runtime
// data path with its stored columns, the Go models that describe it, and the import of a fill package. It renders no
// file itself; each generator emits the code in its own namespace.
package capability

import (
	"fmt"
	"go/token"
	"regexp"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// MixedCase is the Go mixed case of a name in lower snake or kebab case, with dots as separators: id is ID. It is
// the rule of the domain-probe generator, so a probe type of an emitter has the name that the capability
// generators give it (ST-SUP-RC34-OC03).
func MixedCase(name string) string {
	var b strings.Builder
	for _, part := range strings.FieldsFunc(name, func(r rune) bool { return r == '_' || r == '-' || r == '.' }) {
		if part == "id" {
			b.WriteString("ID")
			continue
		}
		b.WriteString(strings.ToUpper(part[:1]) + part[1:])
	}
	return b.String()
}

// LowerFirst is a Go name with a lower-case first letter, for an unexported name.
func LowerFirst(name string) string {
	if strings.HasPrefix(name, "ID") {
		return "id" + name[2:]
	}
	if name == "" {
		return name
	}
	return strings.ToLower(name[:1]) + name[1:]
}

// Read kinds: how the generated load function reads a column from a stored row.
const (
	ReadText  = "text"
	ReadInt   = "int"
	ReadInt32 = "int32"
	ReadBool  = "bool"
	ReadTime  = "time"
	ReadFloat = "float"
	ReadBytes = "bytes"
	ReadJSON  = "json"
	// ReadFile reads a file column: what its row holds of its file (ST-SUP-RC20-OC63).
	ReadFile = "file"
	// ReadScannedFile reads the file column of a field that declares a scan (ST-SUP-RP31-LC06).
	ReadScannedFile = "scanned_file"
	columnName      = `^[a-z_][a-z0-9_]{0,62}$`
)

var plainColumn = regexp.MustCompile(columnName)

// Field is one stored column of an entity's read-only value: its column, its Go field and type, how a load reads it,
// the declared field type and its sensitivity (public, pii or secret).
type Field struct {
	Column      string
	GoName      string
	GoType      string
	Read        string
	Type        types.FieldType
	Sensitivity string
	// Pointer tells that the Go type is a pointer to the type that Read gives, nil for a NULL column. Only the
	// views of the rest-api handlers set it, for an optional field, and no fill reads them (ST-SUP-Q128 (B)); the
	// values that fills read keep the zero value for NULL.
	Pointer bool
	// Kept tells that the field holds a file whose versions stay, so the read always gives the number of the version.
	Kept bool
}

// Value is the read-only value type of one entity on the runtime data path: its Go type, its table and the columns
// it reads, the key id first, then each declared field that is not secret and the two time columns. A secret field
// is never read, so no value, response or audit row holds it (ST-DECL-EN03).
type Value struct {
	Entity types.Entity
	GoType string
	Table  string
	Fields []Field
}

// ValueOf gives the read-only value type of the entity. Its Go type is the entity name, as the PostgreSQL adapter's
// model names it, and its table the adapter's table. It refuses a field name that is not a plain lower-case column
// name, or that is a column the runtime keeps for itself, and a field type that has no read.
func ValueOf(entity types.Entity) (Value, error) {
	table := postgresadapter.TableName(entity.Name)
	if !token.IsIdentifier(entity.Name) || !token.IsExported(entity.Name) || !plainColumn.MatchString(table) {
		return Value{}, fmt.Errorf("the entity %s has a name that is no exported Go identifier or gives no plain table name", entity.Name)
	}
	v := Value{Entity: entity, GoType: entity.Name, Table: table}
	v.Fields = append(v.Fields, Field{Column: "id", GoName: "ID", GoType: "string", Read: ReadText, Type: types.FieldTypeString})
	reserved := map[string]bool{"id": true, "tenant_id": true, "authz_token": true, "version": true, "created_time": true,
		"updated_time": true}
	goNames := map[string]bool{"ID": true, "CreatedTime": true, "UpdatedTime": true, "Version": true}
	for _, f := range entity.Fields {
		if !plainColumn.MatchString(f.Name) || reserved[f.Name] || !plainColumn.MatchString(f.ColumnName()) || reserved[f.ColumnName()] {
			return Value{}, fmt.Errorf("the entity %s has the field %q, which is not a plain lower-case column name or is a column that the runtime keeps", entity.Name, f.Name)
		}
		if f.Sensitivity == "secret" {
			continue
		}
		goType, read, err := goTypeOf(f)
		if err != nil {
			return Value{}, fmt.Errorf("the entity %s: %w", entity.Name, err)
		}
		name := MixedCase(f.Name)
		if goNames[name] {
			return Value{}, fmt.Errorf("the entity %s has two fields with the Go name %s", entity.Name, name)
		}
		goNames[name] = true
		v.Fields = append(v.Fields, Field{Column: f.ColumnName(), GoName: name, GoType: goType, Read: read, Type: f.Type,
			Sensitivity: f.Sensitivity, Kept: f.KeepsVersions()})
	}
	v.Fields = append(v.Fields,
		Field{Column: "created_time", GoName: "CreatedTime", GoType: "time.Time", Read: ReadTime, Type: types.FieldTypeTimestamp},
		Field{Column: "updated_time", GoName: "UpdatedTime", GoType: "time.Time", Read: ReadTime, Type: types.FieldTypeTimestamp},
		// The version of the row, which the next change of it names (ST-SUP-RP35).
		Field{Column: "version", GoName: "Version", GoType: "int64", Read: ReadInt, Type: types.FieldTypeInt64})
	return v, nil
}

// goTypeOf gives the Go type of a declared field and its read kind. A NULL column reads as the zero value, so no
// field of the values that fills read is a pointer; the views of the rest-api handlers make an optional field one
// (Field.Pointer).
func goTypeOf(f types.Field) (string, string, error) {
	switch f.Type {
	case types.FieldTypeString, types.FieldTypeEnum, types.FieldTypeRef:
		return "string", ReadText, nil
	case types.FieldTypeInt64:
		return "int64", ReadInt, nil
	case types.FieldTypeInt32:
		return "int32", ReadInt32, nil
	case types.FieldTypeBool:
		return "bool", ReadBool, nil
	case types.FieldTypeTimestamp:
		return "time.Time", ReadTime, nil
	case types.FieldTypeFloat, types.FieldTypeDouble:
		return "float64", ReadFloat, nil
	case types.FieldTypeBytes:
		return "[]byte", ReadBytes, nil
	case types.FieldTypeJsonb:
		return "json.RawMessage", ReadJSON, nil
	case types.FieldTypeFile:
		if f.Scan != nil {
			return "files.File", ReadScannedFile, nil
		}
		return "files.File", ReadFile, nil
	}
	return "", "", fmt.Errorf("the field %s has the type %q, which has no Go type", f.Name, f.Type)
}

// GoModel is the Go model of the value type, for the domain-probe generator's loaded types (ST-SUP-RC34-OC01).
func (v Value) GoModel() gen.GoModel {
	model := gen.GoModel{Name: v.Entity.Name, GoType: v.GoType}
	for _, f := range v.Fields {
		model.Fields = append(model.Fields, gen.GoModelField{Name: f.Column, Selection: f.GoName, Type: f.Type})
	}
	return model
}

// fillName is the form of a fill name: a folder name under fills that a Go import path can hold.
var fillName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// FillImport gives the import path of the fill package fills/<fill> of the service's module and the Go name that
// generated code imports it as. It refuses a fill name that is not a folder name a Go import path can hold.
func FillImport(module, fill string) (string, string, error) {
	if !fillName.MatchString(fill) {
		return "", "", fmt.Errorf("the fill name %q is not a lower-case folder name", fill)
	}
	return strings.TrimSuffix(module, "/") + "/fills/" + fill, "fill" + MixedCase(fill), nil
}
