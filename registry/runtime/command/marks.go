package command

import (
	"bytes"
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
)

// RowMarks are the marks of a loaded row: the trash and the archive (ST-SUP-RP10-LC71).
type RowMarks = loaded.Marks

// Marks declares that the rows of an entity can go to the trash, to the archive, or to both, and back
// (ST-DECL-INV128, ST-SUP-RP10-LC71 to LC76). A mark is a time and the subject ID of who set it, in two columns of the
// row. It holds for each row below the row in its tree and for each row of a child entity of it.
//
// Each statement takes the tenant as $1. Select, SelectForUpdate, SelectForDelete, Insert, Update and the statements of a
// list of an entity with Marks give after the authorization token one column for each mark that the entity declares, the
// time or NULL, the trash first, and Scan reads them into Meta.Marks. Select and the locked selects have no condition on
// a mark: the runtime decides what a mark means. Each read and lock statement of a list holds Not of each mark, which
// leaves the marked rows out. A read-only entity (EntitySpec.ReadOnly) gives Not of each mark alone.
type Marks struct {
	Trash   *Trash
	Archive *Archive
	// Of reads the marks of rows: each row of the IDs $2, a text array, and in a tree each row above one of them, once
	// and in any order. It gives five columns: the ID, the ID of the row above or NULL, whether the row left its tree
	// (tree_removed_at), and the times of the marks of the trash and of the archive, NULL for one that the entity does not
	// declare. A marked row does not end the way up. Reference.Marks and Resource.Marks that name the entity are the same
	// statement.
	Of string
}

// Mark are the statements of one mark.
type Mark struct {
	// Set marks the row $2 with the time now() and the subject ID $4, only while its version is $3 and it does not have
	// the mark, and raises the version by one. Clear takes the mark away in the same way, without $4, only while the row
	// has it. For an entity with a field of the latest write (CallerField.Last) each also writes $4, the subject ID of who
	// changes the mark, into that field, so Clear has $4 too (ST-SUP-RP10-LC70). Each gives the new version and then the time of each mark that the entity declares, as Select gives them,
	// and no field.
	Set, Clear string
	// Not is the condition that the row does not have the mark, as each statement of a list holds it, such as
	// ` AND "trashed_at" IS NULL`. For an entity with TrashBelow the one of the trash leaves out the rows below a row in
	// the trash too: ` AND "trashed_at" IS NULL AND "trashed_under" IS NULL`. A handle that also reads the marked rows
	// (Repository.With) takes the text out of the statement, so it stands there exactly as here.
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
	// Due reads at most $3 rows of the tenant $1 whose mark is not younger than the time $2, the oldest first and then in
	// the order of the ID, after the row with the time $4 and the ID $5, or from the first one while $4 is NULL. It gives
	// the ID, the time and the subject ID of who set the mark. It gives a row that left its tree (tree_removed_at) too.
	// It is set exactly when KeepFor is.
	Due string
	// Below are the statements of an entity with a tree and a unique rule or a sum rule that is wider than one parent, or
	// nil (ST-SUP-RP10-LC74).
	Below *TrashBelow
}

// MaxTrashBelow is the most rows below a row that Trash takes when the entity has a rule wider than one parent.
const MaxTrashBelow = 100000

// TrashBelow are the statements that free the values of the rows below a row in the trash. A row below that is in the
// trash itself keeps its own mark, and neither it nor a row below it is changed. None changes the version of a row.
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

// The refusals of a write for the marks of a row (ST-SUP-RP10-LC71 to LC74). Once a handle meets one, every later method
// returns it, and Run commits nothing. OutcomeOf answers each one 409 with its fixed code, and over gRPC
// FailedPrecondition, because the same request gives the same answer until the mark changes.
var (
	// ErrArchived is the error of a write of a row in the archive, by its own mark or by one of a row above it, and of a
	// create or a move that names such a row.
	ErrArchived = errors.New("command: the row is in the archive")
	// ErrNotArchived is the error of an Unarchive of a row that is not in the archive.
	ErrNotArchived = errors.New("command: the row is not in the archive")
	// ErrNotInTrash is the error of a Restore of a row that is not in the trash.
	ErrNotInTrash = errors.New("command: the row is not in the trash")
	// ErrTreeTooLarge is the error of a Trash of a row with more than MaxTrashBelow rows below it, when the entity has a
	// rule that is wider than one parent.
	ErrTreeTooLarge = errors.New("command: the row has too many rows below it")
)

// The fixed codes of the refusals of the marks.
const (
	ErrorCodeArchived     = "row.archived"
	ErrorCodeNotArchived  = "row.not_archived"
	ErrorCodeNotInTrash   = "row.not_in_trash"
	ErrorCodeTaken        = "row.taken"
	ErrorCodeTreeTooLarge = "tree.too_large"
)

// MaxTaken is the most rows that a TakenError names, and MaxRenamed the most rows below a row that one Restore gives new
// values.
const (
	MaxTaken   = 100
	MaxRenamed = 1000
)

// TakenRow is a row below a restored one whose value another row has now: its ID, and the declared fields of the unique
// rule, joined by a comma and a space. It holds no value.
type TakenRow struct {
	ID     string `json:"id"`
	Fields string `json:"field"`
}

// TakenError is the refusal of a Restore of a row of a tree while values of rows below it are taken
// (ST-SUP-RP10-LC74): at most MaxTaken of these rows. Nothing changes. OutcomeOf answers it 409 with
// ErrorCodeTaken and the rows.
type TakenError struct{ Rows []TakenRow }

func (e *TakenError) Error() string {
	return fmt.Sprintf("command: the values of %d rows below the row are taken", len(e.Rows))
}

// markCodes are the codes and the HTTP statuses of the refusals that this file and version.go state.
var markCodes = []struct {
	err    error
	status int
	code   string
}{
	{ErrArchived, http.StatusConflict, ErrorCodeArchived},
	{ErrNotArchived, http.StatusConflict, ErrorCodeNotArchived},
	{ErrNotInTrash, http.StatusConflict, ErrorCodeNotInTrash},
	{ErrTreeTooLarge, http.StatusConflict, ErrorCodeTreeTooLarge},
}

// markOutcome gives the outcome of a refusal for the marks or the version of a row in err, and false for another error.
func markOutcome(err error) (Outcome, bool) {
	var taken *TakenError
	if errors.As(err, &taken) {
		return Outcome{Status: http.StatusConflict, Code: ErrorCodeTaken, Audit: audit.OutcomeFailed, Taken: taken}, true
	}
	for _, c := range markCodes {
		if errors.Is(err, c.err) {
			return Outcome{Status: c.status, Code: c.code, Audit: audit.OutcomeFailed}, true
		}
	}
	return Outcome{}, false
}

// View names the marked rows that a repository also reads (Repository.With).
type View uint8

const (
	// Trashed also reads the rows in the trash.
	Trashed View = 1 << iota
	// Archived also reads the rows in the archive in a list; a read by ID always gives them.
	Archived
)

func (v View) has(o View) bool { return v&o == o }

// act is what a method of the handle does with a row, for the one rule of the marks.
type act uint8

const (
	// actRead is a read by ID, and a list of the rows of a child entity, whose parent the call names. actList is any
	// other list.
	actRead act = iota
	actList
	// actName is a create or a move that names the row: as its parent, or in another reference.
	actName
	// actWrite is each write that is none of the next ones, such as an update, a new relationship and an archive.
	actWrite
	// actErase takes personal values or access away: an update that only empties pii fields, and the removal of a
	// relationship.
	actErase
	actDelete
	actTrash
	actRestore
	actUnarchive
)

// rule is the one place that says what a mark means (ST-SUP-RP10-LC72 to LC75): whether a repository with the view v may do
// a with a row that has the marks m. It gives nil, ErrNotFound for a row that is not there, or the refusal of the write.
//
//   - A row in the trash, by its own mark or by one above it, is not there. A view of the trash reads it, and then takes a
//     delete, an erase and, for the mark of the row itself, a restore.
//   - A row in the archive is read by its ID, and a list leaves it out but for a view of the archive. It takes an erase. It
//     takes a delete, a trash, a restore and an unarchive only when no row above it is in the archive, because each of
//     them would change what is in that one; a delete through a view of the archive is always taken.
func (v View) rule(m RowMarks, a act) error {
	if m.InTrash() {
		switch {
		case !v.has(Trashed):
			return ErrNotFound
		case a == actRead || a == actList || a == actErase || a == actDelete || (a == actRestore && m.TrashedAbove.IsZero()):
		default:
			return ErrNotFound
		}
	} else if a == actRestore {
		return ErrNotInTrash
	}
	if !m.InArchive() {
		if a == actUnarchive {
			return ErrNotArchived
		}
		return nil
	}
	switch a {
	case actRead, actErase:
		return nil
	case actList:
		if v.has(Archived) {
			return nil
		}
		return ErrNotFound
	case actDelete, actTrash, actRestore, actUnarchive:
		if m.ArchivedAbove.IsZero() || (a == actDelete && v.has(Archived)) {
			return nil
		}
	}
	return ErrArchived
}

// refusal gives the error of the rule for a row of entity: a row that is not there is not found, as a missing one, and a
// refused write breaks the call, so a fill that drops the error commits nothing.
func (s *state) refusal(err error, entity string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, ErrNotFound):
		return fmt.Errorf("%w: %s", ErrNotFound, entity)
	}
	return s.breakWith(fmt.Errorf("%w: %s", err, entity))
}

// With gives the repository that also reads the rows that v names (ST-SUP-RP10-LC75), such as for an erasure or an
// export: With(Trashed), With(Archived) or With(Trashed|Archived). Each row is decided on its permission as before, and
// each loaded value tells its marks (Loaded.Marks). Through it a marked row takes a delete and an update that only
// empties pii fields, and a row in the trash a Restore. Of an entity with no marks it reads what the repository reads.
func (r *Repository[T]) With(v View) *Repository[T] {
	if r == nil {
		return nil
	}
	return &Repository[T]{st: r.st, entity: r.entity, view: r.view | v}
}

// With is Repository.With for a read-only repository.
func (r *Reader[T]) With(v View) *Reader[T] {
	if r == nil {
		return nil
	}
	return &Reader[T]{r: r.r.With(v)}
}

// trash and archive give the marks of the entity, or nil.
func (e *Entity[T]) trash() *Trash {
	if e.spec.Marks == nil {
		return nil
	}
	return e.spec.Marks.Trash
}

func (e *Entity[T]) archive() *Archive {
	if e.spec.Marks == nil {
		return nil
	}
	return e.spec.Marks.Archive
}

// nots gives the conditions of a list on the marks of the entity.
func (m *Marks) nots() []string {
	var out []string
	if m != nil && m.Trash != nil {
		out = append(out, m.Trash.Not)
	}
	if m != nil && m.Archive != nil {
		out = append(out, m.Archive.Not)
	}
	return out
}

// listText gives the statement of a list as the view of the repository runs it: without the condition on each mark that
// the view reads.
func (r *Repository[T]) listText(statement string) string {
	if t := r.entity.trash(); t != nil && r.view.has(Trashed) {
		statement = strings.ReplaceAll(statement, t.Not, "")
	}
	if a := r.entity.archive(); a != nil && r.view.has(Archived) {
		statement = strings.ReplaceAll(statement, a.Not, "")
	}
	return r.viewText(statement)
}

// checkListMarks refuses a statement of a list of e that does not leave out the rows with each mark.
func (e *Entity[T]) checkListMarks(list string, statements ...string) error {
	for _, statement := range statements {
		for _, not := range e.spec.Marks.nots() {
			if statement != "" && !strings.Contains(statement, not) {
				return fmt.Errorf("command: a statement of the list %s of %s does not hold the condition%s, which leaves out the marked rows", list, e.spec.Name, not)
			}
		}
	}
	return nil
}

// params refuses a statement that does not take each parameter from $1 to $n.
func params(entity, name, statement string, n int) error {
	for i := 1; i <= n; i++ {
		if !strings.Contains(statement, fmt.Sprintf("$%d", i)) {
			return fmt.Errorf("command: the statement %s of the marks of %s does not take the parameter $%d", name, entity, i)
		}
	}
	return nil
}

// checkMarks checks EntitySpec.Marks and the marks of the references, and gives a copy, or nil for an entity with none.
func checkMarks[T any](spec EntitySpec[T]) (*Marks, error) {
	for _, r := range spec.Parent {
		if r.Marks != "" {
			if err := params(spec.Name, "of the reference to "+r.Entity, r.Marks, 2); err != nil {
				return nil, err
			}
		}
	}
	if spec.Marks == nil {
		if spec.WithUnique != nil {
			return nil, fmt.Errorf("command: the entity %s gives WithUnique and no trash", spec.Name)
		}
		return nil, nil
	}
	m := *spec.Marks
	if spec.ResourceType == "" || (m.Trash == nil && m.Archive == nil) {
		return nil, fmt.Errorf("command: the marks of %s need a resource type on the entity, and the trash, the archive or both", spec.Name)
	}
	type named struct {
		name string
		mark Mark
	}
	var marks []named
	// A change of a mark is a write of the row, so Clear also takes who does it when a field holds that.
	clearParams := 3
	if (&Entity[T]{spec: spec}).hasLast() {
		clearParams = 4
	}
	if m.Trash != nil {
		t := *m.Trash
		if t.Below != nil {
			below := *t.Below
			t.Below = &below
		}
		m.Trash = &t
		marks = append(marks, named{"Trash", t.Mark})
	}
	if m.Archive != nil {
		a := *m.Archive
		m.Archive = &a
		marks = append(marks, named{"Archive", a.Mark})
	}
	rows := []string{spec.Select, spec.SelectForUpdate, spec.SelectForDelete, spec.Update, spec.Delete}
	if a := spec.AfterSeal; a != nil {
		rows = append(rows, a.Select, a.SelectForUpdate, a.SelectForDelete, a.Update)
	}
	for i, one := range marks {
		if strings.TrimSpace(one.mark.Not) == "" || (i > 0 && one.mark.Not == marks[0].mark.Not) {
			return nil, fmt.Errorf("command: the mark %s of %s needs a condition Not of its own", one.name, spec.Name)
		}
		if slices.ContainsFunc(rows, func(text string) bool { return strings.Contains(text, one.mark.Not) }) {
			return nil, fmt.Errorf("command: a statement of a row of %s has a condition on the mark %s, which the runtime decides", spec.Name, one.name)
		}
		if spec.ReadOnly {
			if one.mark.Set != "" || one.mark.Clear != "" {
				return nil, fmt.Errorf("command: the read-only entity %s sets the mark %s", spec.Name, one.name)
			}
			continue
		}
		if err := params(spec.Name, one.name+".Set", one.mark.Set, 4); err != nil {
			return nil, err
		}
		if err := params(spec.Name, one.name+".Clear", one.mark.Clear, clearParams); err != nil {
			return nil, err
		}
	}
	t := m.Trash
	if spec.ReadOnly {
		if (t != nil && (t.KeepFor != 0 || t.Due != "" || t.Below != nil)) || spec.WithUnique != nil {
			return nil, fmt.Errorf("command: the marks of the read-only entity %s give more than their conditions", spec.Name)
		}
		return &m, nil
	}
	if err := params(spec.Name, "Of", m.Of, 2); err != nil {
		return nil, err
	}
	if (t != nil) != (spec.WithUnique != nil) {
		return nil, fmt.Errorf("command: the entity %s needs WithUnique with its trash, and only then", spec.Name)
	}
	if t == nil {
		return &m, nil
	}
	if t.KeepFor < 0 || (t.KeepFor > 0) != (t.Due != "") {
		return nil, fmt.Errorf("command: the trash of %s needs Due with a KeepFor above zero, and only then", spec.Name)
	}
	if t.Due != "" {
		if err := params(spec.Name, "Due", t.Due, 5); err != nil {
			return nil, err
		}
	}
	if t.Below == nil {
		return &m, nil
	}
	if spec.Tree == nil {
		return nil, fmt.Errorf("command: the trash of %s has statements for the rows below a row, and the entity is no tree", spec.Name)
	}
	for _, s := range []struct {
		name, text string
		n          int
	}{{"Below.Set", t.Below.Set, 3}, {"Below.Taken", t.Below.Taken, 3}, {"Below.Clear", t.Below.Clear, 2}} {
		if err := params(spec.Name, s.name, s.text, s.n); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

// markedType gives the resource type of an entity with marks, or empty.
func (e *Entity[T]) markedType() string {
	if e.spec.Marks == nil {
		return ""
	}
	return e.spec.ResourceType
}

// unmarkedReference gives the entity of a reference to one of the marked entities that lacks Reference.Marks, or empty.
// The reference of a tree has the statements of the tree, and a read-only entity needs one only as a child.
func (e *Entity[T]) unmarkedReference(marked map[string]bool) string {
	if e.spec.ReadOnly && !e.isChild() {
		return ""
	}
	for _, ref := range e.spec.Parent {
		if marked[ref.Entity] && ref.Marks == "" && !e.isTreeField(ref.Field) {
			return ref.Entity
		}
	}
	return ""
}

func (e *Entity[T]) isTreeField(field string) bool {
	return e.spec.Tree != nil && field == e.spec.Tree.Field
}

// marking is what the runtime and its checks read of the marks of an entity: every *Entity[T] is one.
type marking interface {
	entityName() string
	markedType() string
	unmarkedReference(marked map[string]bool) string
}

// checkMarked refuses a reference to an entity with marks that does not read them, because a create below a row in the
// trash and a read of a row of a child entity of it would then work.
func checkMarked(entities []Declared) error {
	marked := map[string]bool{}
	for _, d := range entities {
		if m, ok := d.(marking); ok && m.markedType() != "" {
			marked[d.entityName()] = true
		}
	}
	if len(marked) == 0 {
		return nil
	}
	for _, d := range entities {
		if m, ok := d.(marking); ok {
			if entity := m.unmarkedReference(marked); entity != "" {
				return fmt.Errorf("command: the reference of %s to %s needs Reference.Marks, because the rows of %s can go to the trash or the archive", d.entityName(), entity, entity)
			}
		}
	}
	return nil
}

// checkResourceMarks refuses a command whose resource is an entity with marks and does not read them.
func checkResourceMarks(owner string, r *Resource, entities ...[]Declared) error {
	if r == nil || r.Service != "" {
		return nil
	}
	if r.Marks != "" {
		return params(owner, "of its resource", r.Marks, 2)
	}
	for _, d := range slices.Concat(entities...) {
		if m, ok := d.(marking); ok && m.markedType() == r.Type {
			return fmt.Errorf("command: the resource of %s needs Resource.Marks, because the rows of %s can go to the trash or the archive", owner, m.entityName())
		}
	}
	return nil
}

// fate is what holds for each row directly below a row: the nearest mark of each kind, from the row upwards, and whether
// the row is gone, because it is not there or a row above it left the tree.
type fate struct {
	trashed, archived time.Time
	gone              bool
}

// of gives the marks own of a row that is directly below the rows of the fates.
func (f fate) of(own RowMarks) RowMarks {
	own.TrashedAbove, own.ArchivedAbove = f.trashed, f.archived
	return own
}

// under is the fate below a row with the marks trashed and archived whose own fate is f.
func (f fate) under(trashed, archived time.Time) fate {
	if !trashed.IsZero() {
		f.trashed = trashed
	}
	if !archived.IsZero() {
		f.archived = archived
	}
	return f
}

// markRow is one row of a walk upwards.
type markRow struct {
	above             string
	left              bool
	trashed, archived time.Time
}

// markRows are the rows of a walk upwards from many rows, and the fate below each one that a call asked for.
type markRows struct {
	rows  map[string]markRow
	known map[string]fate
}

func newMarkRows() *markRows {
	return &markRows{rows: map[string]markRow{}, known: map[string]fate{}}
}

// below gives the fate of the rows directly below the row id.
func (m *markRows) below(id string) fate {
	var way []string
	var f fate
	for id != "" {
		if known, ok := m.known[id]; ok {
			f = known
			break
		}
		row, there := m.rows[id]
		if !there {
			f = fate{gone: true}
			break
		}
		// Known holds no mark while the walk goes on, so a circle of old data ends it.
		m.known[id] = fate{}
		way = append(way, id)
		id = row.above
	}
	for _, id := range slices.Backward(way) {
		row := m.rows[id]
		f = f.under(row.trashed, row.archived)
		f.gone = f.gone || row.left
		m.known[id] = f
	}
	return f
}

// times are the targets of the columns of the times of the marks.
type times struct{ trashed, archived sql.NullTime }

// declared gives the targets of the marks that the entity declares, the trash first.
func (t *times) declared(m *Marks) []any {
	var out []any
	if m != nil && m.Trash != nil {
		out = append(out, &t.trashed)
	}
	if m != nil && m.Archive != nil {
		out = append(out, &t.archived)
	}
	return out
}

// MarkAt is the target of the column of the time of a mark in a generated Scan: NULL gives the zero time, a row without
// the mark.
func MarkAt(at *time.Time) sql.Scanner { return markAt{at} }

type markAt struct{ at *time.Time }

func (m markAt) Scan(src any) error {
	var value sql.NullTime
	if err := value.Scan(src); err != nil {
		return err
	}
	*m.at = value.Time
	return nil
}

// sameState tells whether two values of a field in EntitySpec.State, as the audit row stores them, are the same.
func sameState(a, b any) bool {
	x, err := json.Marshal(a)
	if err != nil {
		return false
	}
	y, err := json.Marshal(b)
	return err == nil && bytes.Equal(x, y)
}

// sameValues tells whether two lists of statement values, such as EntitySpec.Values gives, write the same.
func sameValues(a, b []any) bool { return slices.EqualFunc(a, b, sameValue) }

// sameValue tells whether two statement values write the same. Two that it cannot compare are different, and so are two
// compare-only secrets of which one is a new text, because it gets a hash of its own.
func sameValue(a, b any) bool {
	switch x := a.(type) {
	case sealArg:
		y, ok := b.(sealArg)
		return ok && x.at == y.at && x.value.IsSet() == y.value.IsSet() && x.value.Reveal() == y.value.Reveal()
	case hashArg:
		y, ok := b.(hashArg)
		return ok && x == y
	case countedHash:
		y, ok := b.(countedHash)
		return ok && x == y
	}
	x, err := driver.DefaultParameterConverter.ConvertValue(a)
	if err != nil {
		return false
	}
	y, err := driver.DefaultParameterConverter.ConvertValue(b)
	if err != nil {
		return false
	}
	switch x := x.(type) {
	case []byte:
		y, ok := y.([]byte)
		return ok && (x == nil) == (y == nil) && bytes.Equal(x, y)
	case time.Time:
		y, ok := y.(time.Time)
		return ok && x.Equal(y)
	}
	return x == y
}

// readMarks runs a statement in the form of Marks.Of for the rows ids.
func (s *state) readMarks(ctx context.Context, entity, statement string, ids []string) (*markRows, error) {
	step := "read the marks of " + entity
	rows, err := s.query(ctx, statement, s.tenant.ID(), ids)
	if err != nil {
		return nil, s.fail(ctx, step, err)
	}
	out, err := scanMarks(rows)
	if err != nil {
		return nil, s.fail(ctx, step, err)
	}
	return out, nil
}

// scanMarks reads the rows of a statement in the form of Marks.Of, and closes them.
func scanMarks(rows *sql.Rows) (*markRows, error) {
	defer rows.Close()
	out := newMarkRows()
	for rows.Next() {
		var id string
		var above sql.NullString
		var row markRow
		var at times
		if err := rows.Scan(&id, &above, &row.left, &at.trashed, &at.archived); err != nil {
			return nil, err
		}
		row.above, row.trashed, row.archived = above.String, at.trashed.Time, at.archived.Time
		out.rows[id] = row
	}
	return out, rows.Err()
}

// of gives the marks of the row id of the walk, and tells whether the row is there.
func (m *markRows) of(id string) (RowMarks, bool) {
	row, there := m.rows[id]
	if !there || m.below(id).gone {
		return RowMarks{}, false
	}
	own := RowMarks{Trashed: row.trashed, Archived: row.archived}
	if row.above == "" {
		return own, true
	}
	return m.below(row.above).of(own), true
}

// markedParents gives the references of a child entity to an entity with marks, whose marks hold for the row of the
// child, and nil for any other entity.
func (e *Entity[T]) markedParents() []Reference[T] {
	if !e.isChild() {
		return nil
	}
	var out []Reference[T]
	for _, ref := range e.spec.Parent {
		if ref.Marks != "" {
			out = append(out, ref)
		}
	}
	return out
}

// parentFates gives the fate of each of values of a child entity, by the marks of the rows that it refers to, in one
// statement. The IDs are unique among the entities, so with more than one marked parent the statements run as one.
func (r *Repository[T]) parentFates(ctx context.Context, values ...T) ([]fate, error) {
	refs := r.entity.markedParents()
	ids, texts := map[string]bool{}, []string{}
	for _, ref := range refs {
		if !slices.Contains(texts, ref.Marks) {
			texts = append(texts, ref.Marks)
		}
		for _, value := range values {
			if id := ref.ID(value); id != "" {
				ids[id] = true
			}
		}
	}
	out := make([]fate, len(values))
	if len(ids) == 0 {
		return out, nil
	}
	statement := texts[0]
	if len(texts) > 1 {
		statement = "(" + strings.Join(texts, ") UNION ALL (") + ")"
	}
	rows, err := r.st.readMarks(ctx, "the parent of "+r.entity.spec.Name, statement, slices.Sorted(maps.Keys(ids)))
	if err != nil {
		return nil, err
	}
	for i, value := range values {
		for _, ref := range refs {
			if id := ref.ID(value); id != "" {
				f := rows.below(id)
				out[i] = out[i].under(f.trashed, f.archived)
				out[i].gone = out[i].gone || f.gone
			}
		}
	}
	return out, nil
}

// placeOf gives the fate of the row id with value by the rows above it: its ancestors in a tree, the parent of a row of a
// child entity, and the rows that it follows. An entity with none of them, and a row on the top level, runs no statement.
func (r *Repository[T]) placeOf(ctx context.Context, id string, value T) (fate, error) {
	place, err := r.placeIn(ctx, value)
	if err != nil {
		return fate{}, err
	}
	above, err := r.trashAbove(ctx, id)
	if err != nil {
		return fate{}, err
	}
	return place.under(above[id], time.Time{}), nil
}

// placeIn is placeOf without the rows that the row follows.
func (r *Repository[T]) placeIn(ctx context.Context, value T) (fate, error) {
	if parent := r.entity.treeParent(value); parent != "" {
		path, err := r.above(ctx, parent)
		if err != nil {
			return fate{}, err
		}
		return path.fate, nil
	}
	if len(r.entity.markedParents()) == 0 {
		return fate{}, nil
	}
	fates, err := r.parentFates(ctx, value)
	if err != nil {
		return fate{}, err
	}
	return fates[0], nil
}

// marksNow gives the marks of a loaded row: those of its read, or, once this attempt changed a mark, those above it now.
func (r *Repository[T]) marksNow(ctx context.Context, from view[T]) (RowMarks, error) {
	if !r.st.remarked {
		return from.meta.Marks, nil
	}
	f, err := r.placeOf(ctx, from.meta.ID, from.value)
	return f.of(from.meta.Marks), err
}

// marksOfRef is marksNow for a loaded value of any entity, which can also be one from before this attempt marked its row.
func (e *Entity[T]) marksOfRef(ctx context.Context, s *state, ref Ref) (RowMarks, error) {
	l, _ := ref.(Loaded[T])
	from := viewOf(l)
	if !s.remarked || !from.ok {
		return from.meta.Marks, nil
	}
	r := &Repository[T]{st: s, entity: e}
	if e.spec.Marks != nil && e.spec.Marks.Of != "" {
		// A row that this attempt deleted has no marks to read, and is as before the marks.
		marks, _, err := s.marksOfRow(ctx, e.spec.Name, e.spec.Marks.Of, from.meta.ID)
		if err != nil {
			return marks, err
		}
		above, err := r.trashAbove(ctx, from.meta.ID)
		if at := above[from.meta.ID]; !at.IsZero() {
			marks.TrashedAbove = at
		}
		return marks, err
	}
	return r.marksNow(ctx, from)
}

// marksOfRow reads the marks of the row id with a statement in the form of Marks.Of, and tells whether the row is there.
func (s *state) marksOfRow(ctx context.Context, entity, statement, id string) (RowMarks, bool, error) {
	rows, err := s.readMarks(ctx, entity, statement, []string{id})
	if err != nil {
		return RowMarks{}, false, err
	}
	marks, there := rows.of(id)
	return marks, there, nil
}

// refuseMarked refuses the relationship of a loaded row whose marks do not take it, after the decision: a new one on an
// archived row, and none on a row that is not there. The removal of one is always taken, because it takes access away.
func (s *state) refuseMarked(ctx context.Context, on Ref, entity string, a act) error {
	ref, _ := loaded.Of(on)
	e, ok := ref.Entity.(interface {
		marksOfRef(ctx context.Context, s *state, ref Ref) (RowMarks, error)
	})
	if !ok {
		return nil
	}
	marks, err := e.marksOfRef(ctx, s, on)
	if err != nil {
		return err
	}
	return s.refusal((Trashed|Archived).rule(marks, a), entity)
}

// allow refuses the write a of a loaded row whose marks do not take it, after the decision of the write
// (ST-SUP-RP10-LC73). A child is decided on each row that values refer to. A row with no mark runs no statement and no
// decision here.
func (r *Repository[T]) allow(ctx context.Context, verb string, from view[T], parents []Ref, a act, values ...T) error {
	s, e := r.st, r.entity
	marks, err := r.marksNow(ctx, from)
	if err != nil || (!marks.InTrash() && !marks.InArchive()) {
		return err
	}
	if err := s.decideWrite(ctx, e.spec.ResourceType, e.spec.Name, from.meta.ID, from.meta.Token); err != nil {
		return err
	}
	if r.isChild() {
		if err := r.decideParents(ctx, verb, parents, values...); err != nil {
			return err
		}
	}
	return s.refusal(r.view.rule(marks, a), e.spec.Name)
}

// updateAct tells what an update from before to after does with a marked row: an erase when it empties at least one pii
// field and changes nothing else. A view also takes an update that changes nothing as one, so an erasure that runs again
// does not fail; without a view it is a write as any other.
func (r *Repository[T]) updateAct(before, after T) act {
	e := r.entity
	from, to := e.spec.State(before), e.spec.State(after)
	emptied := 0
	for name, was := range from {
		if sameState(was, to[name]) {
			continue
		}
		if e.spec.Fields[name] != audit.PII || !holdsNothing(to[name]) {
			return actWrite
		}
		emptied++
	}
	// The state can hide the value of a field, such as a secret, so the values that the update writes are compared too.
	values := e.statements().values
	a, b := values(before), values(after)
	if len(a) != len(b) || len(from) != len(to) {
		return actWrite
	}
	changed := 0
	for i := range a {
		if !sameValue(a[i], b[i]) {
			changed++
		}
	}
	if changed != emptied || (emptied == 0 && r.view == 0) {
		return actWrite
	}
	return actErase
}

// checkNamed refuses a create or a move that names a row in the trash, as one that names no row, or in the archive
// (ST-SUP-RP10-LC72, ST-SUP-RP10-LC73), after its decisions. It reads the marks as they are now, whatever the loaded value
// says, so a worker that gives no loaded value is refused too. The tree checks its own reference (checkTreePlace). A row
// that is not there is left to the foreign key. named holds the rows that the call read before, or is nil.
func (r *Repository[T]) checkNamed(ctx context.Context, refs []reference, named map[reference]bool) error {
	s := r.st
	for _, ref := range refs {
		if ref.marks == "" || r.entity.isTreeField(ref.field) || named[ref] {
			continue
		}
		rows, err := s.readMarks(ctx, ref.entity, ref.marks, []string{ref.id})
		if err != nil {
			return err
		}
		if _, there := rows.rows[ref.id]; there {
			f := rows.below(ref.id)
			err := View(0).rule(f.of(RowMarks{}), actName)
			if f.gone {
				err = ErrNotFound
			}
			if err := s.refusal(err, ref.entity); err != nil {
				return err
			}
		}
		if named != nil {
			named[ref] = true
		}
	}
	return nil
}

// checkHeld reads the marks of the rows that a write named once more, after its statement. A trash or an archive of such a
// row that was running held it, and the foreign key made the statement wait for its end, so the marks that checkNamed read
// can be the ones before (ST-SUP-RP10-LC72, ST-SUP-RP10-LC73). From the statement on the transaction holds the row against a
// mark, so one read for each row is enough. The row is written, so a refusal breaks the call, also one of a row in the
// trash.
func (r *Repository[T]) checkHeld(ctx context.Context, refs []reference) error {
	s := r.st
	var open []reference
	for _, ref := range refs {
		if ref.marks != "" && !r.entity.isTreeField(ref.field) && !s.heldRows[rowKey{ref.entity, ref.id}] {
			open = append(open, ref)
		}
	}
	if len(open) == 0 {
		return nil
	}
	if err := r.checkNamed(ctx, open, nil); err != nil {
		return s.breakWith(err)
	}
	if s.heldRows == nil {
		s.heldRows = map[rowKey]bool{}
	}
	for _, ref := range open {
		s.heldRows[rowKey{ref.entity, ref.id}] = true
	}
	return nil
}

// newReferences gives the references that an update from before to after sets or moves.
func (e *Entity[T]) newReferences(before, after T) []reference {
	var out []reference
	for _, ref := range e.spec.Parent {
		if id := ref.ID(after); ref.Marks != "" && id != "" && id != ref.ID(before) {
			out = append(out, reference{entity: ref.Entity, id: id, field: ref.Field, marks: ref.Marks})
		}
	}
	return out
}

// hideResource keeps that the resource of the command is in the trash (ST-SUP-RP10-LC72): unless the fill reads the row
// through a view of the trash, the call gets the answer of a resource that is not there (resourceHidden). It runs after
// the permission was decided, so a caller with none learns nothing.
func (s *state) hideResource(ctx context.Context, r *Resource, id string) error {
	if r.Marks == "" {
		return nil
	}
	marks, _, err := s.marksOfRow(ctx, r.Type, r.Marks, id)
	if err != nil {
		return err
	}
	if marks.InTrash() {
		s.hidden = r.Type + "\x00" + strings.ToLower(id)
	}
	return nil
}

// showResource tells that the fill read the row id of resourceType through a view of the trash.
func (s *state) showResource(resourceType, id string) {
	if s.hidden == resourceType+"\x00"+strings.ToLower(id) {
		s.hidden = ""
	}
}

// resourceHidden tells whether err, the result of the fill or nil, becomes the denial of a resource that is not there. A
// fault of the service keeps its own answer.
func (s *state) resourceHidden(err error) bool {
	return s.hidden != "" && !errors.Is(err, errDecided) && !errors.Is(err, ErrInternal) && !errors.Is(err, ErrConflict) &&
		(err == nil || !unavailableNow(err))
}
