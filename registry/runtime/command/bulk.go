package command

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// CreateAll inserts each of values, at most MaxRows, and gives the rows as stored, in the same order
// (ST-SUP-RP10-LC64). Each row is checked, decided, audited and announced as Create states, with two differences:
// each distinct row that the values refer to is decided once for the call, and the relations and the files of all
// rows are written together. parents holds each referenced loaded row once, whatever the number of the rows that refer
// to it. No value is no statement.
func (r *Repository[T]) CreateAll(ctx context.Context, values []T, parents ...Ref) ([]Loaded[T], error) {
	if err := r.st.enter(); err != nil {
		return nil, err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	if len(values) > MaxRows {
		return nil, s.breakWith(internalf("a CreateAll of %s takes %d rows, and at most %d", e.spec.Name, len(values), MaxRows))
	}
	if len(e.spec.Caller) > 0 {
		values = slices.Clone(values)
		for i := range values {
			values[i] = r.byCaller(values[i])
		}
	}
	parents = nonNil(parents)
	refs, rows, err := r.checkCreateAll(values, parents)
	if err != nil {
		return nil, err
	}
	s.tuples = &[]authz.TupleWrite{}
	defer func() { s.tuples = nil }()
	decided, named := map[createDecision][]decisionAllow{}, map[reference]bool{}
	out := make([]Loaded[T], len(values))
	var stored []files.New
	for i, value := range values {
		var added []files.New
		if out[i], added, err = r.create(ctx, value, refs[i], rows[i], decided, named); err != nil {
			return nil, err
		}
		stored = append(stored, added...)
	}
	written := make([]T, len(out))
	for i, row := range out {
		written[i] = viewOf(row).value
	}
	if err := r.checkFollowed(ctx, nil, written...); err != nil {
		return nil, err
	}
	kept := s.tuples
	s.tuples = nil
	ids := make([]string, len(out))
	for i, row := range out {
		ids[i] = row.ID()
	}
	if err := r.clearRemoved(ctx, ids...); err != nil {
		return nil, err
	}
	s.tuples = kept
	if err := s.writeTuples(ctx); err != nil {
		return nil, err
	}
	if err := r.storeFiles(ctx, stored); err != nil {
		return nil, err
	}
	return out, nil
}

// checkCreateAll checks the fields of each value and takes the loaded value of each of its references from parents,
// as checkCreate does for one value.
func (r *Repository[T]) checkCreateAll(values []T, parents []Ref) ([][]reference, [][]rowRef, error) {
	s, e := r.st, r.entity
	if len(e.spec.Parent) == 0 && len(parents) > 0 {
		return nil, nil, s.breakWith(internalf("a create of %s takes no parent: the entity has none", e.spec.Name))
	}
	refs, rows := make([][]reference, len(values)), make([][]rowRef, len(values))
	used := make([]bool, len(parents))
	for i, value := range values {
		if err := r.checkFields(value); err != nil {
			return nil, nil, err
		}
		refs[i] = e.references(value)
		if len(parents) == 0 && s.mode != modeCommand {
			continue
		}
		var err error
		if rows[i], err = s.matchParents("create", e.spec.Name, refs[i], parents, used); err != nil {
			return nil, nil, err
		}
	}
	return refs, rows, s.allUsed("create", e.spec.Name, used)
}

// DeleteAll deletes each row of the declared list l, which has a Lock and at most Lock at most rows, and gives how many
// it deleted (ST-SUP-RP10-LC64). It finds, locks and decides the rows as ListForUpdate does, with two differences: one
// denied row makes the call not found, with nothing deleted, and the fill gets no value of a row, so the call writes
// no read audit row. The rows, their files, their relations and the copies that the runtime keeps of them go in the
// transaction of the call, and each row has its own audit event and change event, as of Delete. parent is the
// loaded parent row of the rows of a child entity, or nil.
func (r *Repository[T]) DeleteAll(ctx context.Context, l *List[T], parent Ref, args ...any) (int, error) {
	n, _, err := r.deleteList(ctx, l, parent, 0, args)
	return n, err
}

// DeleteSome is DeleteAll for at most limit rows of the list, the first ones in the order of their keys, and tells
// whether the list matches more rows. A worker deletes more rows than one call takes with it, each part in a run of
// its own.
func (r *Repository[T]) DeleteSome(ctx context.Context, l *List[T], limit int, parent Ref, args ...any) (deleted int, more bool, err error) {
	if limit < 1 {
		return 0, false, fmt.Errorf("command: a DeleteSome of %s needs a limit of at least 1", r.entity.spec.Name)
	}
	return r.deleteList(ctx, l, parent, limit, args)
}

func (r *Repository[T]) deleteList(ctx context.Context, l *List[T], parent Ref, part int, args []any) (int, bool, error) {
	if err := r.st.enter(); err != nil {
		return 0, false, err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	if e.spec.DeleteRows == "" || e.spec.LockAtMost > MaxRows {
		return 0, false, s.breakWith(internalf("a DeleteAll of %s needs an entity with the statement DeleteRows and a Lock at most of 1 to %d", e.spec.Name, MaxRows))
	}
	if e.spec.Tree != nil {
		// The lock of the tree comes before the locks of its rows, as in Delete (ST-SUP-RP10-LC66).
		if err := r.lockTree(ctx, false); err != nil {
			return 0, false, err
		}
	}
	rows, more, err := r.lockList(ctx, l, parent, listBound{whole: true, part: part}, args)
	if err != nil || len(rows) == 0 {
		return 0, false, err
	}
	all := len(rows)
	for _, row := range rows {
		if err := s.refusal(r.view.rule(row.meta.Marks, actDelete), e.spec.Name); err != nil {
			return 0, false, err
		}
		if row.meta.Marks.InTrash() {
			s.showResource(e.spec.ResourceType, row.meta.ID)
		}
	}
	if e.takesBelow() {
		// A row with rows below it goes with them, as in Delete, and the others in one statement (ST-SUP-RP10-LC67,
		// ST-SUP-RP10-LC79).
		single := rows[:0:0]
		for _, row := range rows {
			done, err := r.deleteWithBelow(ctx, view[T]{value: row.value, meta: row.meta}, row.meta.Marks)
			if err != nil {
				return 0, false, err
			}
			if !done {
				single = append(single, row)
			}
		}
		if rows = single; len(rows) == 0 {
			return all, more, nil
		}
	}
	values, ids := make([]view[T], len(rows)), make([]string, len(rows))
	for i, row := range rows {
		if err := s.guestWrite(e.spec.Name, row.meta.ID); err != nil {
			return 0, false, err
		}
		if row.meta.Marks.InTrash() {
			if _, err := r.removeChildren(ctx, row.meta.ID, nil); err != nil {
				return 0, false, err
			}
		}
		values[i], ids[i] = view[T]{value: row.value, meta: row.meta}, row.meta.ID
		if err := s.changesResource(e.spec.Name, row.meta.ID); err != nil {
			return 0, false, err
		}
	}
	step := "delete the rows of " + e.spec.Name
	if err := s.setLockTimeout(ctx); err != nil {
		return 0, false, s.fail(ctx, step, err)
	}
	result, err := s.exec(ctx, e.spec.DeleteRows, s.tenant.ID(), ids)
	if err != nil {
		return 0, false, r.failDelete(ctx, step, err)
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, false, s.fail(ctx, step, err)
	}
	if int(n) != len(rows) {
		// The call holds the lock of each row, so none can go in between.
		return 0, false, s.breakWith(internalf("the delete of the rows of %s deleted %d of %d rows", e.spec.Name, n, len(rows)))
	}
	if err := r.deleteFiles(ctx, values...); err != nil {
		return 0, false, err
	}
	s.tuples, s.removed = &[]authz.TupleWrite{}, map[string][]string{}
	defer func() { s.tuples, s.removed = nil, nil }()
	for _, row := range rows {
		if err := r.deleted(ctx, row.value, row.meta, true); err != nil {
			return 0, false, err
		}
	}
	if err := s.writeTuples(ctx); err != nil {
		return 0, false, err
	}
	return all, more, nil
}

// checkRowsStatement refuses the statement name of an entity that does not take the tenant and the IDs alone.
func checkRowsStatement(entity, name, statement string) error {
	if statement != "" && (!strings.Contains(statement, "$1") || !strings.Contains(statement, "$2") || strings.Contains(statement, "$3")) {
		return fmt.Errorf("command: the statement %s of %s does not take the tenant as $1 and the IDs as $2 alone", name, entity)
	}
	return nil
}
