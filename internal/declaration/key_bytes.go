package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// OversizedKey is a unique index or an upsert key of an entity whose entry can pass types.SearchIndexBytes
// (ST-DECL-INV112): the entity and its index in the declaration, the fields of the key in their order, the index of
// the first one, what the key is, the sum of the worst-case bytes of its bounded columns with the tenant column, and
// the fields of the key of type bytes or jsonb, which have no bound.
type OversizedKey struct {
	Entity      string
	EntityIndex int
	Fields      []string
	FirstField  int
	Describe    string
	Bytes       int
	Unbounded   []string
}

// Message gives the text of the fault of the key: what the key is, and the field with no bound or the sum and the
// limit.
func (k OversizedKey) Message() string {
	if len(k.Unbounded) > 0 {
		return fmt.Sprintf("entity %q: %s holds %s, whose values have no bound, so the write of a long value would fail at the unique index; take the field out of the key",
			k.Entity, k.Describe, strings.Join(k.Unbounded, " and "))
	}
	return fmt.Sprintf("entity %q: %s can hold %d bytes (%d bytes a character of a string max_length, %d bytes of the tenant column on a pooled service), which is more than the %d bytes of an index entry, so the write of long values would fail at the unique index; give its string fields smaller max_length values, or take fields out of the key",
		k.Entity, k.Describe, k.Bytes, types.UTF8Bytes, types.TenantKeyBytes, types.SearchIndexBytes)
}

// validateKeyBytes refuses each unique index and each upsert key whose entry can pass types.SearchIndexBytes, or
// that holds a field of type bytes or jsonb (ST-DECL-INV112; decision ST-DECL-Q52 (a); security review sec-39-43 L1).
// Each key gets one fault, at the path of its first field, that names the key, its sum and the limit.
func validateKeyBytes(service *types.ServiceDeclaration) []ValidationError {
	var errs []ValidationError
	for _, key := range OversizedKeys(service) {
		found := fmt.Sprintf("%d", key.Bytes)
		if len(key.Unbounded) > 0 {
			found = strings.Join(key.Unbounded, ", ")
		}
		errs = append(errs, ValidationError{Category: "field-type", Rule: "key-bytes", Path: fieldPath(key.EntityIndex, key.FirstField), Found: found, Message: key.Message()})
	}
	return errs
}

// OversizedKeys gives each unique index and each upsert key of the declaration that ST-DECL-INV112 refuses, in the
// order of the entities and, in an entity, in the order of the unique indexes of the postgres adapter: each unique
// field, each unique_composite group once, and the upsert lookup of each collection over the entity
// (types.Collection.UpsertLookup) by the name of the collection. Two uses of the same columns are one index, so they
// give one key. On a pooled service the tenant column leads the index of an owned entity, and it counts as
// types.TenantKeyBytes; a declaration of tenancy kind single has no tenant column. The check against the base reads
// it too (ST-GEN-INV43).
func OversizedKeys(service *types.ServiceDeclaration) []OversizedKey {
	pooled := service.Tenancy == nil || service.Tenancy.Kind == "" || service.Tenancy.Kind == "pooled"
	collections := slices.SortedFunc(slices.Values(service.Collections), func(a, b types.Collection) int { return strings.Compare(a.Name, b.Name) })
	var out []OversizedKey
	for ei, e := range service.Entities {
		lead := 0
		if pooled && (e.Tenant == "" || e.Tenant == "owned") {
			lead = types.TenantKeyBytes
		}
		seen := map[string]bool{}
		check := func(names []string, describe string) {
			var fields []int
			for _, name := range names {
				at := slices.IndexFunc(e.Fields, func(f types.Field) bool { return f.Name == name || f.ColumnName() == name })
				if at < 0 {
					// Another check refuses a key of a field that the entity does not declare.
					return
				}
				fields = append(fields, at)
			}
			id := fmt.Sprint(fields)
			if len(fields) == 0 || seen[id] {
				return
			}
			seen[id] = true
			key := OversizedKey{Entity: e.Name, EntityIndex: ei, FirstField: fields[0], Describe: describe, Bytes: lead}
			for _, at := range fields {
				f := e.Fields[at]
				key.Fields = append(key.Fields, f.Name)
				bytes, bounded := keyColumnBytes(f)
				if !bounded {
					key.Unbounded = append(key.Unbounded, fmt.Sprintf("the field %q of type %s", f.Name, f.Type))
					continue
				}
				key.Bytes += bytes
			}
			if len(key.Unbounded) > 0 || key.Bytes > types.SearchIndexBytes {
				out = append(out, key)
			}
		}
		for _, f := range e.Fields {
			if f.Unique || f.UniqueWhenLive {
				check([]string{f.Name}, fmt.Sprintf("the unique field %q", f.Name))
			}
		}
		for _, f := range e.Fields {
			if len(f.UniqueComposite) > 0 {
				check(f.UniqueComposite, fmt.Sprintf("the unique_composite [%s]", strings.Join(f.UniqueComposite, ", ")))
			}
		}
		for _, c := range collections {
			if c.Entity == e.Name && len(c.UpsertKey) > 0 {
				lookup := c.UpsertLookup()
				check(lookup, fmt.Sprintf("the upsert key of the collection %s [%s]", c.Name, strings.Join(lookup, ", ")))
			}
		}
	}
	return out
}

// keyColumnBytes gives the most bytes of the column of a key field, and whether its values have a bound: 4 bytes a
// character of the max_length of a string, the longest value of an enum, the fixed size of a reference (uuid), an
// integer, a float, a boolean, a timestamp or an amount of money. A string with no max_length counts as 0 bytes: it
// keeps its index (decision ST-DECL-Q50). A bytes or a jsonb field, or a type that this check does not know, has no
// bound, so the check fails closed.
func keyColumnBytes(f types.Field) (int, bool) {
	switch f.Type {
	case types.FieldTypeString:
		if f.MaxLength == nil || *f.MaxLength <= 0 {
			return 0, true
		}
		if *f.MaxLength > types.SearchIndexBytes {
			// Cap the count before the multiplication, so a very large max_length cannot overflow to a small sum.
			return types.SearchIndexBytes + 1, true
		}
		return *f.MaxLength * types.UTF8Bytes, true
	case types.FieldTypeEnum:
		longest := 0
		for _, v := range f.Values {
			longest = max(longest, len(v))
		}
		return longest, true
	case types.FieldTypeRef:
		return 16, true
	case types.FieldTypeInt32, types.FieldTypeFloat:
		return 4, true
	case types.FieldTypeInt64, types.FieldTypeDouble, types.FieldTypeTimestamp, types.FieldTypeMoney:
		return 8, true
	case types.FieldTypeBool:
		return 1, true
	}
	return 0, false
}
