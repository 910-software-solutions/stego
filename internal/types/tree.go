package types

import "slices"

// Tree makes the rows of an entity a tree (ST-DECL-EN02, ST-DECL-INV118): each row may name one row of the same
// entity as its parent, and a row with no parent is on level 1.
type Tree struct {
	// Parent is the field that names the parent of a row: an optional reference of the entity to itself.
	Parent string `yaml:"parent" json:"Parent"`
	// MaxDepth is the most levels of rows, 2 to 40, or nil for DefaultTreeDepth. It is read as a number, as
	// Entity.LockAtMost, so checking refuses a value that is not whole.
	MaxDepth *float64 `yaml:"max_depth,omitempty" json:"MaxDepth,omitempty"`
	// MaxRows is the most rows that the size of a row counts, 1 to 100,000, or nil for DefaultTreeRows.
	MaxRows *float64 `yaml:"max_rows,omitempty" json:"MaxRows,omitempty"`
	// CountBy is an enum field by whose values an item also counts its children, or empty.
	CountBy string `yaml:"count_by,omitempty" json:"CountBy,omitempty"`
}

// The limits of a tree and their defaults (ST-DECL-INV118).
const (
	MinTreeDepth     = 2
	MaxTreeDepth     = 40
	DefaultTreeDepth = 20
	MaxTreeRows      = 100000
	DefaultTreeRows  = 10000
)

// TreeRemovedColumn is the column that STEGO adds to the table of a tree: the time at which the row and all rows
// below it were deleted, or NULL.
const TreeRemovedColumn = "tree_removed_at"

// Depth gives the most levels of the tree: MaxDepth, or DefaultTreeDepth when it is omitted.
func (t *Tree) Depth() int { return wholeOr(t.MaxDepth, DefaultTreeDepth) }

// Rows gives the most rows that a size counts: MaxRows, or DefaultTreeRows when it is omitted.
func (t *Tree) Rows() int { return wholeOr(t.MaxRows, DefaultTreeRows) }

func wholeOr(value *float64, omitted int) int {
	if value == nil {
		return omitted
	}
	return int(*value)
}

// TreeOperations are the operations of a collection that only an entity with a tree has, each a read: children gives
// one level of the tree, path the ancestors of a row, size the number of rows below it, and shared the rows with a
// direct grant of the caller (ST-DECL-INV118).
var TreeOperations = []Operation{OpChildren, OpPath, OpSize, OpShared}

// OfTree tells whether the operation is one of TreeOperations.
func (o Operation) OfTree() bool { return slices.Contains(TreeOperations, o) }

// DecidedBy gives the operation whose entry in the permissions of the entity decides o: read for each of
// TreeOperations, which have no entry of their own (ST-DECL-INV118), restore for list_trash, list for list_archive
// (ST-DECL-INV128), and o itself for each other operation.
func (o Operation) DecidedBy() Operation {
	switch {
	case o.OfTree():
		return OpRead
	case o == OpListTrash:
		return OpRestore
	case o == OpListArchive:
		return OpList
	}
	return o
}

// Lists tells whether the collection gives pages of rows that a request may search and order: it has the operation
// list, children or shared. Only then does the table of its entity need the indexes of its searched fields.
func (c Collection) Lists() bool {
	return slices.ContainsFunc(c.Operations, func(o Operation) bool { return o == OpList || o == OpChildren || o == OpShared })
}

// HasTreeOperation tells whether the collection has an operation of TreeOperations.
func (c Collection) HasTreeOperation() bool {
	return slices.ContainsFunc(c.Operations, Operation.OfTree)
}
