package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"time"
)

// markChange is one of the four changes of a mark, for the one method that does them all (changeMark).
type markChange struct {
	verb, event string
	does        act
	set         bool
	mark        Mark
	declared    bool
}

// Trash puts the row of from, a value that GetForDelete locked, in the trash (ST-SUP-RP10-LC71, ST-SUP-RP10-LC72): from
// the commit it is not there for any caller, with each row below it and each row of a child entity of it. Its unique
// values and its amount in a sum rule are free, and its files and relationships stay. It decides the permission of the
// command on the row, as Delete does. A row with rows below it is ErrTreeNotEmpty when the schema does not prove the
// permission for them (Mark.Proved), and ErrTreeTooLarge when it must free the values of more than MaxTrashBelow of
// them. A row with a mark of the archive keeps it.
func (r *Repository[T]) Trash(ctx context.Context, from Loaded[T]) (Loaded[T], error) {
	t := r.entity.trash()
	c := markChange{verb: "trash", event: ActionTrashed, does: actTrash, set: true, declared: t != nil}
	if t != nil {
		c.mark = t.Mark
	}
	return r.changeMark(ctx, from, c, nil)
}

// Renamed gives new values to a row below a restored one: its ID, and the change of its value, which may set only
// fields of a unique rule.
type Renamed[T any] struct {
	ID     string
	Change func(value T) T
}

// Restore takes the row of from out of the trash (ST-SUP-RP10-LC71, ST-SUP-RP10-LC72). from is a value that GetForDelete of
// With(Trashed) locked, and value is its value, or one with new values for fields of a unique rule. It decides the
// permission of the command on the row. A value of the row that is taken now is the conflict of today, which names the
// fields (UniqueKey), and an amount over a sum rule is refused as for a create.
//
// The rows below come back with it. When the values of some of them are taken now, Restore is refused with a TakenError
// that names the rows, and changes nothing; below gives new values for them, at most MaxRenamed, each decided on the
// permission of the command. A row below another row in the trash is not found, and one below an archived row
// ErrArchived. A row that is not in the trash is ErrNotInTrash.
func (r *Repository[T]) Restore(ctx context.Context, from Loaded[T], value T, below ...Renamed[T]) (Loaded[T], error) {
	t := r.entity.trash()
	c := markChange{verb: "restore", event: ActionRestored, does: actRestore, declared: t != nil}
	if t != nil {
		c.mark = t.Mark
	}
	return r.changeMark(ctx, from, c, &restored[T]{value: value, below: below})
}

// Archive puts the row of from, a value that GetForDelete locked, in the archive (ST-SUP-RP10-LC71, ST-SUP-RP10-LC73): it
// is read-only from the commit, with each row below it and each row of a child entity of it. It decides the permission
// of the command on the row. A row with rows below it is ErrTreeNotEmpty when the schema does not prove the permission
// for them, and a row in the archive is ErrArchived.
func (r *Repository[T]) Archive(ctx context.Context, from Loaded[T]) (Loaded[T], error) {
	a := r.entity.archive()
	c := markChange{verb: "archive", event: ActionArchived, does: actWrite, set: true, declared: a != nil}
	if a != nil {
		c.mark = a.Mark
	}
	return r.changeMark(ctx, from, c, nil)
}

// Unarchive takes the row of from, a value that GetForDelete locked, out of the archive (ST-SUP-RP10-LC71). It decides the
// permission of the command on the row. A row that has no mark of its own is ErrNotArchived, and one below an archived
// row ErrArchived.
func (r *Repository[T]) Unarchive(ctx context.Context, from Loaded[T]) (Loaded[T], error) {
	a := r.entity.archive()
	c := markChange{verb: "unarchive", event: ActionUnarchived, does: actUnarchive, declared: a != nil}
	if a != nil {
		c.mark = a.Mark
	}
	return r.changeMark(ctx, from, c, nil)
}

// restored is what a Restore writes besides the mark.
type restored[T any] struct {
	value T
	below []Renamed[T]
}

// changeMark does each change of a mark (ST-SUP-RP10-LC71): the lock of the tree, the decision, the rule of the marks, the
// statement for the one version that the caller read, the audit row and the change event, all in the transaction of the
// command. It changes no relationship. back is what a Restore writes, and nil for the other changes.
func (r *Repository[T]) changeMark(ctx context.Context, from Loaded[T], c markChange, back *restored[T]) (Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	if !c.declared {
		return nil, s.breakWith(internalf("the %s of %s needs an entity that declares it", c.verb, e.spec.Name))
	}
	from2, err := r.check(from, c.verb)
	if err != nil {
		return nil, err
	}
	if from2.lock != lockDelete {
		return nil, s.breakWith(internalf("the %s of %s needs a value that GetForDelete locked", c.verb, e.spec.Name))
	}
	if err := s.changesResource(e.spec.Name, from2.meta.ID); err != nil {
		return nil, err
	}
	if err := s.guestWrite(e.spec.Name, from2.meta.ID); err != nil {
		return nil, err
	}
	if e.spec.Tree != nil {
		// As in Delete, the lock comes before the decision, so what is above the row and below it does not change any more.
		if err := r.lockTree(ctx, false); err != nil {
			return nil, err
		}
	}
	if err := s.decideWrite(ctx, e.spec.ResourceType, e.spec.Name, from2.meta.ID, from2.meta.Token); err != nil {
		return nil, err
	}
	place, err := r.placeOf(ctx, from2.meta.ID, from2.value)
	if err != nil {
		return nil, err
	}
	if place.gone {
		return nil, s.refusal(ErrNotFound, e.spec.Name)
	}
	from2.meta.Marks = place.of(from2.meta.Marks)
	if err := s.refusal(r.view.rule(from2.meta.Marks, c.does), e.spec.Name); err != nil {
		return nil, err
	}
	if c.set && e.spec.Tree != nil && !c.mark.Proved {
		var below bool
		if err := s.queryRow(ctx, e.spec.Tree.HasBelow, s.tenant.ID(), from2.meta.ID).Scan(&below); err != nil {
			return nil, s.fail(ctx, c.verb+" "+e.spec.Name, err)
		}
		if below {
			return nil, s.breakWith(fmt.Errorf("%w: %s", ErrTreeNotEmpty, e.spec.Name))
		}
	}
	now := from2
	if back != nil {
		if now, err = r.restoreValue(ctx, from2, back.value); err != nil {
			return nil, err
		}
	}
	if err := r.writeMark(ctx, c, &now.meta); err != nil {
		return nil, err
	}
	now.value = e.lastCaller(s, now.value)
	s.remarked = true
	by := ""
	if c.set {
		by = s.principal.Subject().ID
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, now.meta.ID, e.markedState(from2.value, from2.meta.Marks, "", ""),
		e.markedState(now.value, now.meta.Marks, c.event, by)); err != nil {
		return nil, err
	}
	data := e.eventData(now.value)
	if c.event == ActionTrashed {
		// The row is gone for each reader, so no personal value goes out with the news of it.
		data = e.deletedData(now.value)
	}
	if err := s.stageChange(e.spec.Name, e.spec.ResourceType, now.meta.ID, c.event, data); err != nil {
		return nil, err
	}
	s.written[rowKey{e.spec.Name, now.meta.ID}] = now.meta.Version
	e.hold(s, now.meta.ID, from2.meta.Version, true)
	e.hold(s, now.meta.ID, now.meta.Version, true)
	s.closeCreated(e.spec.Name, now.meta.ID)
	if below := e.belowTrash(); below != nil && c.event == ActionTrashed {
		err = r.freeBelow(ctx, below, now.meta.ID)
	} else if back != nil {
		err = r.restoreBelow(ctx, below, now.meta.ID, back.below)
	}
	if err != nil {
		// The row has changed already, so the call must not commit, whatever the fill does with the error.
		if s.conflict != nil {
			return nil, s.conflict
		}
		return nil, s.breakWith(err)
	}
	return newWritten(now.value, now.meta, e, s, lockDelete, s.nextWrite()), nil
}

// belowTrash gives the statements for the rows below a row in the trash, or nil for an entity that needs none.
func (e *Entity[T]) belowTrash() *TrashBelow {
	if t := e.trash(); t != nil {
		return t.Below
	}
	return nil
}

// writeMark runs the statement of c on the row of meta, and gives meta its new version and its own marks.
func (r *Repository[T]) writeMark(ctx context.Context, c markChange, meta *Meta) error {
	s, e := r.st, r.entity
	step := c.verb + " " + e.spec.Name
	statement, args := c.mark.Clear, []any{s.tenant.ID(), meta.ID, meta.Version}
	if c.set {
		statement = c.mark.Set
	}
	if c.set || e.hasLast() {
		args = append(args, s.principal.Subject().ID)
	}
	row, err := s.lockedRow(ctx, step, statement, args...)
	if err != nil {
		return err
	}
	var at times
	err = row.Scan(append([]any{&meta.Version}, at.declared(e.spec.Marks)...)...)
	if errors.Is(err, sql.ErrNoRows) {
		return r.versionMoved()
	}
	if err != nil {
		// A restore meets the unique rules and the sum rules as a create does.
		return r.failWrite(ctx, step, err)
	}
	meta.Marks.Trashed, meta.Marks.Archived = at.trashed.Time, at.archived.Time
	return nil
}

// markedState is the state of a row for its audit row, with the time of each mark that the row has itself. A change of a
// mark also names in it who set the mark: by, a subject ID.
func (e *Entity[T]) markedState(value T, marks RowMarks, event, by string) map[string]any {
	state := e.spec.State(value)
	for _, m := range []struct {
		at               time.Time
		event, name, who string
	}{{marks.Trashed, ActionTrashed, "trashed_at", "trashed_by"}, {marks.Archived, ActionArchived, "archived_at", "archived_by"}} {
		if m.at.IsZero() {
			continue
		}
		state[m.name] = m.at.UTC().Format(time.RFC3339Nano)
		if event == m.event && by != "" {
			state[m.who] = by
		}
	}
	return state
}

// reasonRestore and reasonRenamed are the fixed reasons of a refused value of a restore.
const (
	reasonRestore = "a restore takes new values only for the fields of a unique rule, and puts the row back in its place"
	reasonRenamed = "no value of a row below this row can be taken, or the request gives too many rows or one row two times"
)

// restoreValue writes the new values of the row of from2, which is still in the trash, so its unique rules meet them only
// when the mark goes. A value that changes nothing writes nothing.
func (r *Repository[T]) restoreValue(ctx context.Context, from2 view[T], value T) (view[T], error) {
	value, changed, err := r.checkRestored(from2.value, value)
	if err != nil || !changed {
		return from2, err
	}
	stored, meta, err := r.writeRow(ctx, from2, value)
	if err != nil {
		return from2, err
	}
	from2.value, from2.meta = stored, meta
	return from2, nil
}

// checkRestored checks the new values that a restore gives a row, and tells whether they change one. They change fields of
// a unique rule only, and no reference, because a restore does not move a row.
func (r *Repository[T]) checkRestored(before, value T) (T, bool, error) {
	s, e := r.st, r.entity
	value = e.keepCaller(before, value)
	values := e.statements().values
	if sameValues(values(before), values(value)) {
		return value, false, nil
	}
	for _, ref := range e.spec.Parent {
		if ref.ID(before) != ref.ID(value) {
			return value, false, s.breakWith(&invalidError{field: ref.Field, reason: reasonRestore})
		}
	}
	for _, rel := range e.spec.Relationships {
		if rel.Field != nil && rel.Field(before) != rel.Field(value) {
			return value, false, s.breakWith(&invalidError{field: rel.FieldName, reason: reasonCreateOnly})
		}
	}
	if !sameValues(values(e.spec.WithUnique(before, value)), values(value)) {
		return value, false, s.breakWith(internalf("a restore of %s changes a field that is in no unique rule", e.spec.Name))
	}
	return value, true, r.checkFields(value)
}

// freeBelow frees the unique values and the amounts of the rows below the row id, which is now in the trash.
func (r *Repository[T]) freeBelow(ctx context.Context, below *TrashBelow, id string) error {
	s := r.st
	step := "free the rows below " + r.entity.spec.Name
	row, err := s.lockedRow(ctx, step, below.Set, s.tenant.ID(), id, MaxTrashBelow+1)
	if err != nil {
		return err
	}
	var found int
	if err := row.Scan(&found); err != nil {
		return s.fail(ctx, step, err)
	}
	if found > MaxTrashBelow {
		return s.breakWith(fmt.Errorf("%w: %s", ErrTreeTooLarge, r.entity.spec.Name))
	}
	return nil
}

// restoreBelow brings the values of the rows below the row id back, which is in the trash no more: all of them or none
// (ST-SUP-RP10-LC74). It writes the new values of renamed first, while the rules do not count them yet, then looks for
// taken values, and only then lets the rules count each row again. A create that takes a value in between is a conflict.
func (r *Repository[T]) restoreBelow(ctx context.Context, below *TrashBelow, id string, renamed []Renamed[T]) error {
	s, e := r.st, r.entity
	twice := map[string]bool{}
	for _, one := range renamed {
		if one.Change == nil {
			return s.breakWith(internalf("a restore of %s gives a row below with no change", e.spec.Name))
		}
		if below == nil || len(renamed) > MaxRenamed || twice[one.ID] {
			return s.breakWith(&invalidError{field: "rows", reason: reasonRenamed})
		}
		twice[one.ID] = true
	}
	if below == nil {
		return nil
	}
	for _, one := range renamed {
		if err := r.rename(ctx, id, one); err != nil {
			return err
		}
	}
	step := "find the taken values below " + e.spec.Name
	rows, err := s.query(ctx, below.Taken, s.tenant.ID(), id, MaxTaken)
	if err != nil {
		return s.fail(ctx, step, err)
	}
	defer rows.Close()
	taken := &TakenError{}
	for rows.Next() {
		var row TakenRow
		if err := rows.Scan(&row.ID, &row.Fields); err != nil {
			return s.fail(ctx, step, err)
		}
		taken.Rows = append(taken.Rows, row)
	}
	if err := rows.Err(); err != nil {
		return s.fail(ctx, step, err)
	}
	if len(taken.Rows) > 0 {
		return s.breakWith(taken)
	}
	step = "restore the rows below " + e.spec.Name
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	if _, err := s.exec(ctx, below.Clear, s.tenant.ID(), id); err != nil {
		return r.failWrite(ctx, step, err)
	}
	return nil
}

// rename writes the new values of one row below the restored row root. The row must be below root and not in the trash by
// another mark; any other row, and one that the caller may not restore, is not found.
func (r *Repository[T]) rename(ctx context.Context, root string, one Renamed[T]) error {
	s, e := r.st, r.entity
	missing := fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
	if !e.spec.ValidID(one.ID) {
		return missing
	}
	if err := s.guestWrite(e.spec.Name, one.ID); err != nil {
		return err
	}
	step := "lock " + e.spec.Name
	st := e.statements()
	row, err := s.lockedRow(ctx, step, st.forDelete, s.tenant.ID(), one.ID)
	if err != nil {
		return err
	}
	value, meta, err := st.scan(s.opening(row))
	err = scanFailed(err)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return s.failOf(ctx, e, step, err)
	}
	there := err == nil
	if err := s.decideWrite(ctx, e.spec.ResourceType, e.spec.Name, one.ID, meta.Token); err != nil {
		return err
	}
	if !there || !meta.Marks.Trashed.IsZero() {
		return missing
	}
	path, err := r.above(ctx, one.ID)
	if err != nil {
		return err
	}
	if path.fate.gone || !path.fate.trashed.IsZero() || !slices.Contains(path.ids[1:], root) {
		return missing
	}
	from := view[T]{value: value, meta: meta, entity: e, st: s, lock: lockDelete, ok: true}
	after, changed, err := r.checkRestored(value, one.Change(e.spec.Clone(value)))
	if err != nil || !changed {
		return err
	}
	stored, now, err := r.writeRow(ctx, from, after)
	if err != nil {
		return err
	}
	if err := s.buffer(e.auditType(), e.spec.Fields, now.ID, e.spec.State(value), e.spec.State(stored)); err != nil {
		return err
	}
	if err := s.stageChange(e.spec.Name, e.spec.ResourceType, now.ID, ActionUpdated, e.eventData(stored)); err != nil {
		return err
	}
	s.written[rowKey{e.spec.Name, now.ID}] = now.Version
	e.hold(s, now.ID, meta.Version, true)
	e.hold(s, now.ID, now.Version, true)
	s.closeCreated(e.spec.Name, now.ID)
	s.nextWrite()
	return nil
}

// foreignKeyState is the SQLSTATE foreign_key_violation, and errReferred the error of a purge of a row that another one
// refers to.
const foreignKeyState = "23503"

var errReferred = errors.New("command: another row refers to the row")
