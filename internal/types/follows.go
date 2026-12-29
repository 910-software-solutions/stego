package types

import "slices"

// RemovedColumn is the column that STEGO adds to the table of an entity that other rows follow (Reference.Follows) and
// that is no tree: the time at which the row and all rows that follow it were deleted, or NULL. A tree has
// TreeRemovedColumn for it.
const RemovedColumn = "removed_at"

// Followed tells whether a reference of another one of the entities says that its row follows a row of the entity name
// (ST-DECL-INV130).
func Followed(entities []Entity, name string) bool {
	return slices.ContainsFunc(entities, func(e Entity) bool {
		return e.Name != name && slices.ContainsFunc(e.Fields, func(f Field) bool {
			return f.Type == FieldTypeRef && f.To == name && e.References[f.Name].Follows
		})
	})
}

// RemovedColumnOf gives the column that marks a removed row of the entity with everything below it, or empty for an
// entity that is no tree and that no other row follows.
func RemovedColumnOf(entities []Entity, e Entity) string {
	switch {
	case e.Tree != nil:
		return TreeRemovedColumn
	case Followed(entities, e.Name):
		return RemovedColumn
	}
	return ""
}
