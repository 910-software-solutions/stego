package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateKeyLength refuses a long text field that is in a unique index or in the index of a list filter (security
// review of PR #22, sec-22 L1; decision of the orchestrator, 2026-11-28): a string field whose max_length can pass
// types.SearchIndexBytes in UTF-8 (types.Field.LongText, so more than 500 characters) MUST NOT be unique, in a
// unique_composite, the scope field of a collection, an implicit field of a collection or in the upsert key of a
// collection (ST-DECL-INV111). PostgreSQL holds a b-tree
// entry of at most 2704 bytes, so the write of a long multi-byte value would fail with a 500. A string with no
// max_length keeps its indexes (decision ST-DECL-Q50). Each field gets one fault, at the path of its max_length, that
// names the field, each index use and the limit. A dropped entity is not checked: no new index is built on it.
func validateKeyLength(service *types.ServiceDeclaration) []ValidationError {
	var errs []ValidationError
	for ei, e := range service.Entities {
		for fi, f := range e.Fields {
			uses := LongKeyUses(service, e, f)
			if len(uses) == 0 {
				continue
			}
			errs = append(errs, ValidationError{
				Category: "field-type", Rule: "key-length", Path: fieldPath(ei, fi) + ".max_length", Found: fmt.Sprintf("%d", *f.MaxLength),
				Message: fmt.Sprintf("entity %q field %q is %s, and its max_length %d can pass the %d bytes of an index entry in UTF-8 (%d bytes a character), so the write of a long value would fail; set a max_length of at most %d, or take the field out of the key",
					e.Name, f.Name, strings.Join(uses, " and "), *f.MaxLength, types.SearchIndexBytes, types.UTF8Bytes, types.SearchIndexBytes/types.UTF8Bytes),
			})
		}
	}
	return errs
}

// LongKeyUses gives, for a long text field f of the entity e (types.Field.LongText), each use of the declaration
// that puts the field in a b-tree index: unique, in the unique_composite of a field, the scope field of a collection,
// an implicit field of a collection, or in the upsert key of a collection, whose unique index holds it
// (types.Collection.UpsertLookup; decision ST-DECL-Q51 (b)). It gives nil for every other field. The check against the base reads it too,
// so that a base that runs such a field gets a fault (security review of PR #22, sec-22 L1).
func LongKeyUses(service *types.ServiceDeclaration, e types.Entity, f types.Field) []string {
	if !f.LongText() {
		return nil
	}
	var uses []string
	if f.Unique {
		uses = append(uses, "unique")
	}
	for _, other := range e.Fields {
		if slices.Contains(other.UniqueComposite, f.Name) || (f.ColumnName() != f.Name && slices.Contains(other.UniqueComposite, f.ColumnName())) {
			uses = append(uses, fmt.Sprintf("in the unique_composite [%s]", strings.Join(other.UniqueComposite, ", ")))
			break
		}
	}
	collections := slices.SortedFunc(slices.Values(service.Collections), func(a, b types.Collection) int { return strings.Compare(a.Name, b.Name) })
	for _, c := range collections {
		if c.Entity != e.Name {
			continue
		}
		if _, ok := c.Scope[f.Name]; ok {
			uses = append(uses, fmt.Sprintf("the scope field of the collection %s", c.Name))
		}
		if _, ok := c.Implicit[f.Name]; ok {
			uses = append(uses, fmt.Sprintf("an implicit field of the collection %s", c.Name))
		}
		if slices.Contains(c.UpsertKey, f.Name) {
			uses = append(uses, fmt.Sprintf("in the upsert key of the collection %s", c.Name))
		}
	}
	return uses
}
