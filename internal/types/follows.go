package types

import (
	"maps"
	"slices"
)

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

// FollowsRow tells whether a reference of the entity says that its row follows another one (Reference.Follows).
func FollowsRow(e Entity) bool {
	return slices.ContainsFunc(e.Fields, func(f Field) bool { return f.Type == FieldTypeRef && e.References[f.Name].Follows })
}

// RemovedInSteps tells whether a delete can take rows of the entity with a row above them, so the worker that deletes
// them needs the entity: it is a tree, its rows follow other ones, or other ones follow its rows.
func RemovedInSteps(entities []Entity, e Entity) bool {
	return e.Tree != nil || FollowsRow(e) || Followed(entities, e.Name)
}

// A follows change puts Reference.Follows on a reference of a table with rows, and an unfollows change takes it off in
// two releases (ST-DECL-INV130, ST-SUP-RC01-OC61).
const (
	FollowsKind   = "follows"
	UnfollowsKind = "unfollows"
)

// FieldKey names a field of an entity.
type FieldKey struct{ Entity, Field string }

// EndingFollows gives the references whose unfollows change has its expand step and not yet its contract step. The
// declaration still gives them follows: true: the rows that a release before marked are still hidden, and are still
// deleted. A delete takes no more rows with it by such a reference.
func EndingFollows(changes []SchemaChange, history []SchemaStep) map[FieldKey]bool {
	last := map[string]string{}
	for _, step := range history {
		last[step.Change] = step.Phase
	}
	ending := map[FieldKey]bool{}
	for _, change := range changes {
		if change.Kind == UnfollowsKind && last[change.ID] == "expand" {
			ending[FieldKey{change.Entity, change.Field}] = true
		}
	}
	return ending
}

// WithoutFollows gives the entities with no follows: true on the references of ending, and leaves entities as it is.
func WithoutFollows(entities []Entity, ending map[FieldKey]bool) []Entity {
	out := slices.Clone(entities)
	for key := range ending {
		for i, e := range out {
			if ref, ok := e.References[key.Field]; ok && e.Name == key.Entity {
				out[i].References = maps.Clone(e.References)
				ref.Follows = false
				out[i].References[key.Field] = ref
			}
		}
	}
	return out
}

// KeepsFollowsIndex tells whether the table of the entity has the index of the reference field by which its rows follow,
// or followed until an unfollows change of changes (ST-SUP-RC01-OC61).
func KeepsFollowsIndex(changes []SchemaChange, e Entity, field string) bool {
	return e.References[field].Follows || slices.ContainsFunc(changes, func(c SchemaChange) bool {
		return c.Kind == UnfollowsKind && c.Entity == e.Name && c.Field == field
	})
}

// KeepsRemovedColumn tells whether the table of the entity name has the column of the mark of its removed rows: rows of
// another one of the entities follow its rows, or followed them until an unfollows change of changes. entities holds the
// dropped entities too.
func KeepsRemovedColumn(entities []Entity, changes []SchemaChange, name string) bool {
	return slices.ContainsFunc(entities, func(e Entity) bool {
		return e.Name != name && slices.ContainsFunc(e.Fields, func(f Field) bool {
			return f.Type == FieldTypeRef && f.To == name && KeepsFollowsIndex(changes, e, f.Name)
		})
	})
}
