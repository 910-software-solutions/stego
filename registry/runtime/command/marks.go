package command

import (
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
)

// RowMarks are the marks of a loaded row: the trash and the archive (ST-SUP-RP10-LC71).
type RowMarks = loaded.Marks

// Marks declares that the rows of an entity can go to the trash, to the archive, or to both, and back
// (ST-DECL-INV128, ST-SUP-RP10-LC71 to LC76). A mark is a time and the subject ID of who set it, in two columns of the
// row. It holds for each row below the row in its tree and for each row of a child entity of it.
//
// Each statement takes the tenant as $1 and the ID of a row as $2. Select, SelectForUpdate, SelectForDelete, Insert,
// Update and the statements of a list of an entity with Marks give after the authorization token one column for each
// mark that the entity declares, the time or NULL, the trash first, and Scan reads them into Meta.Marks. Select and the
// locked selects have no condition on a mark: the runtime decides what a mark means. Each read and lock statement of
// a list holds Not of each mark, which leaves the marked rows out.
type Marks struct {
	Trash   *Trash
	Archive *Archive
}

// Mark are the statements of one mark.
type Mark struct {
	// Set marks the row $2 with the time now() and the subject ID $4, only while its version is $3 and it does not have
	// the mark, raises the version by one, and gives the columns of Select. Clear takes the mark away in the same way,
	// without $4, only while the row has it.
	Set, Clear string
	// Not is the condition that the row does not have the mark, as each statement of a list holds it, such as
	// ` AND "trashed_at" IS NULL`.
	Not string
	// Proved is true when the schema proves that the permission of the operation that sets the mark holds for each row
	// below a row of the tree, and for an entity that is no tree. Without it a row with rows below it is refused with
	// ErrTreeNotEmpty.
	Proved bool
}

// Archive is the mark of the archive: a row that has it is read-only until it is unarchived (ST-SUP-RP10-LC73).
type Archive struct{ Mark }

// Trash is the mark of the trash: a row that has it is not there (ST-SUP-RP10-LC72).
type Trash struct {
	Mark
	// KeepFor is the time after which PurgeTrash deletes the row for good, or zero for never (ST-SUP-RP10-LC76).
	KeepFor time.Duration
	// Due reads at most $3 rows of the tenant $1 whose mark is not younger than the time $2, the oldest first: the ID
	// alone. It is set exactly when KeepFor is.
	Due string
	// Below are the statements of an entity with a tree and a unique rule or a sum rule that is wider than one parent, or
	// nil (ST-SUP-RP10-LC74).
	Below *TrashBelow
}

// MaxTrashBelow is the most rows below a row that Trash takes when the entity has a rule wider than one parent.
const MaxTrashBelow = 100000

// TrashBelow are the statements that free the values of the rows below a row in the trash. A row below that is in the
// trash itself keeps its own mark, and neither it nor a row below it is changed.
type TrashBelow struct {
	// Set writes $2 into trashed_under of each row below the row $2, and gives one number, how many rows it found, at
	// most $3. It changes nothing when it finds $3 rows.
	Set string
	// Taken reads at most $3 rows whose trashed_under is $2 and whose value of a unique rule a live row has, or another
	// one of them: the ID, and the declared fields of the rule, joined by a comma and a space.
	Taken string
	// Clear empties trashed_under of each row that holds $2.
	Clear string
}
