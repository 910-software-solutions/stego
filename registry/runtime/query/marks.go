package query

import (
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
)

// RowMarks are the marks of a loaded row: the trash and the archive (ST-SUP-RP10-LC71).
type RowMarks = loaded.Marks

// Marks declares the marks of the rows of an entity (ST-DECL-INV128), each by the column of its time, or empty for a
// mark that the entity does not declare. The package reads the column beside Columns, and never as a field.
type Marks struct {
	// Trashed is the column of the time from which the row is in the trash: no read finds it or a row below it.
	Trashed string
	// Archived is the column of the time from which the row is archived: a read by ID gives it, and a list does not.
	Archived string
	// RestorePermission decides each row of the list of the trash.
	RestorePermission string
	// KeepFor is the time after which a row in the trash is deleted for good, or zero for never.
	KeepFor time.Duration
}

// ParentMark tells, for a row of a child entity, which has no resource type, where the marks of the row that it refers
// to are: the mark of the parent holds for the child too (ST-SUP-RP10-LC74).
type ParentMark struct {
	// Entity is the name of the parent entity, and Column the column of the reference to it.
	Entity, Column string
}
