package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

// Removal declares that the rows of an entity go with the rows that they follow, or that rows of other entities go with
// its rows (ST-DECL-INV130, ST-SUP-RP10-LC79). Each statement takes the tenant as $1 and the ID of a row as $2.
type Removal struct {
	// SelectRemoved is Select with no condition on a mark: a removal reads each row that it deletes, and these are below
	// a marked row.
	SelectRemoved string
	// Event is the name of the change event of a row that a removal deletes, or empty for a service with no such events.
	Event string
	// Below are the references by which rows of other entities follow a row of this one, or none.
	Below []Follower
	// Mark marks the row $2 only while its version is $3, and raises the version by one, and SelectMarked reads the
	// version of the row only while it is marked. Both are empty for an entity that no other one follows, and for a tree,
	// whose Tree has them.
	Mark, SelectMarked string
	// InUse are the references to the row that do not say that their rows follow it, one of its own entity too, but not the
	// parent of its tree.
	InUse []Use
}

// Use is a reference that keeps a row in its table: Has reads one boolean, whether a row refers to the row $2.
type Use struct {
	Has string
	// LeavesTrash tells that it is the one of a child entity whose rows go with a row that leaves the trash (Config.Children),
	// so it keeps only a row that is not in the trash (ST-SUP-RP10-LC76).
	LeavesTrash bool
	// Table is the table of an entity that the service drops, and empty for each other one. The table goes at the contract
	// step of the drop, which can run while this release does, so Has runs only while the table is there.
	Table string
}

// used tells whether a row refers to the row id, which has the marks, by a reference of Removal.InUse.
func (r *Repository[T]) used(ctx context.Context, step, id string, marks RowMarks) (used bool, err error) {
	s := r.st
	for _, use := range r.entity.spec.Removal.InUse {
		if use.LeavesTrash && marks.InTrash() {
			continue
		}
		if use.Table != "" {
			there := false
			if err := s.queryRow(ctx, "SELECT pg_catalog.to_regclass($1) IS NOT NULL", use.Table).Scan(&there); err != nil {
				return false, s.fail(ctx, step, err)
			}
			if !there {
				continue
			}
		}
		if err := s.queryRow(ctx, use.Has, s.tenant.ID(), id).Scan(&used); err != nil {
			return false, s.fail(ctx, step, err)
		}
		if used {
			return true, nil
		}
	}
	return false, nil
}

// TrashAbove is what a view of the trash needs of an entity whose rows follow a row that can be in the trash: that row takes
// them away with it, as a delete does, and a restore gives them back (ST-SUP-RP10-LC76). Each statement of the entity holds
// the condition Live, which hides them.
type TrashAbove struct {
	// Of reads, in the form of Marks.Of, the time of a row in the trash that each row of the IDs $2 follows, directly or
	// through others, or NULL.
	Of string
	// Live is the condition in the text of each statement, and InTrash the one that a view of the trash has in its place.
	Live, InTrash string
}

// checkTrashAbove checks EntitySpec.TrashAbove and gives a copy of it, or nil for an entity with none.
func checkTrashAbove[T any](spec EntitySpec[T]) (*TrashAbove, error) {
	if spec.TrashAbove == nil {
		return nil, nil
	}
	above := *spec.TrashAbove
	if err := params(spec.Name, "TrashAbove.Of", above.Of, 2); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(above.Live, " AND ") || !strings.HasPrefix(above.InTrash, " AND ") || !strings.Contains(spec.Select, above.Live) {
		return nil, fmt.Errorf("command: the TrashAbove of %s needs the two conditions, and Select holds the first one", spec.Name)
	}
	return &above, nil
}

// viewText gives a statement of the entity as the view of the repository runs it: a view of the trash also finds the rows
// that follow a row in the trash.
func (r *Repository[T]) viewText(statement string) string {
	if !r.view.has(Trashed) {
		return statement
	}
	return r.entity.trashText(statement)
}

// trashText gives a statement of the entity that also finds the rows that follow a row in the trash.
func (e *Entity[T]) trashText(statement string) string {
	if above := e.spec.TrashAbove; above != nil {
		return strings.ReplaceAll(statement, above.Live, above.InTrash)
	}
	return statement
}

// trashAbove gives the time of a row in the trash that each of the rows ids follows, for those that follow one. Only a view
// of the trash finds such a row, and a write after a trash in the same attempt.
func (r *Repository[T]) trashAbove(ctx context.Context, ids ...string) (map[string]time.Time, error) {
	above := r.entity.spec.TrashAbove
	if above == nil || len(ids) == 0 || !r.view.has(Trashed) && !r.st.remarked {
		return nil, nil
	}
	rows, err := r.st.readMarks(ctx, "the rows that "+r.entity.spec.Name+" follows", above.Of, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]time.Time{}
	for id, row := range rows.rows {
		if !row.trashed.IsZero() {
			out[id] = row.trashed
		}
	}
	return out, nil
}

// Follower is a reference of another entity by which its rows follow a row.
type Follower struct {
	// Entity is the name of that other entity.
	Entity string
	// Has reads one boolean, whether a row follows the row $2, and IDs the IDs of at most $3 such rows, in their order.
	// In a tree, IDs gives the rows with no parent only: the rows below one go with it.
	Has, IDs string
	// Ending tells that the service takes follows off the reference, and is in the first of the two releases that do
	// this (ST-SUP-RP10-LC81): a row that follows by it keeps the row, as one of Removal.InUse does, and the removal of a
	// row that a release before marked still deletes it.
	Ending bool
}

// checkRemoval checks EntitySpec.Removal and gives a copy of it, or nil for an entity with none.
func checkRemoval[T any](spec EntitySpec[T]) (*Removal, error) {
	if spec.Removal == nil {
		return nil, nil
	}
	removal := *spec.Removal
	statements := map[string]string{"SelectRemoved": removal.SelectRemoved}
	if a := spec.AfterSeal; a != nil {
		statements["AfterSeal.SelectRemoved"] = a.SelectRemoved
	}
	for _, f := range removal.Below {
		if f.Entity == "" || f.Entity == spec.Name {
			return nil, fmt.Errorf("command: a Follower of %s needs the name of another entity", spec.Name)
		}
		statements["Has of "+f.Entity], statements["IDs of "+f.Entity] = f.Has, f.IDs
	}
	if len(removal.Below) > 0 && spec.Tree == nil {
		statements["Mark"], statements["SelectMarked"] = removal.Mark, removal.SelectMarked
	} else if removal.Mark != "" || removal.SelectMarked != "" {
		return nil, fmt.Errorf("command: the Removal of %s has a Mark, and its rows take none or have that of their tree", spec.Name)
	}
	for i, use := range removal.InUse {
		statements[fmt.Sprintf("InUse %d", i)] = use.Has
	}
	for name, text := range statements {
		if !strings.Contains(text, "$1") || !strings.Contains(text, "$2") {
			return nil, fmt.Errorf("command: the statement %s of the Removal of %s does not take the tenant as $1 and the ID as $2", name, spec.Name)
		}
	}
	return &removal, nil
}

// followed tells whether rows of other entities follow the rows of the entity.
func (e *Entity[T]) followed() bool { return e.spec.Removal != nil && len(e.spec.Removal.Below) > 0 }

// takesBelow tells whether a row of the entity can have rows below it, in its tree or that follow it.
func (e *Entity[T]) takesBelow() bool { return e.spec.Tree != nil || e.followed() }

func (e *Entity[T]) removalEvent() string {
	if e.spec.Removal == nil {
		return ""
	}
	return e.spec.Removal.Event
}

// markedStatement is the statement that reads the version of a marked row of an entity that takes the rows below a row.
func (e *Entity[T]) markedStatement() string {
	if e.spec.Tree != nil {
		return e.spec.Tree.SelectMarked
	}
	return e.spec.Removal.SelectMarked
}

// removeOne deletes the row id, which follows a removed row. A row with a mark of its own was deleted before, and its
// audit row and its change event are written, so only the row goes.
func (e *Entity[T]) removeOne(ctx context.Context, s *state, id string) error {
	r := &Repository[T]{st: s, entity: e}
	if e.takesBelow() {
		meta := Meta{ID: id}
		switch err := s.queryRow(ctx, e.markedStatement(), s.tenant.ID(), id).Scan(&meta.Version); {
		case err == nil:
			return r.changeOne(ctx, "remove "+e.spec.Name, e.spec.Delete, meta)
		case !errors.Is(err, sql.ErrNoRows):
			return s.fail(ctx, "remove "+e.spec.Name, err)
		}
	}
	return r.removeRow(ctx, id)
}

// removeAllBelow deletes the rows below the row id, each after the rows below it, until none is left or the step is full:
// those of its tree, and those that follow it. It reports whether none is left. Checking permits no circle of
// references with follows, so the walk ends.
func (e *Entity[T]) removeAllBelow(ctx context.Context, s *state, id string, budget *treeStep, all map[string]TreeEntity) (bool, error) {
	r := &Repository[T]{st: s, entity: e}
	if e.spec.Tree != nil {
		if empty, err := r.emptyBelow(ctx, id, budget, all); err != nil || !empty {
			return false, err
		}
	}
	if !e.followed() {
		return true, nil
	}
	for _, f := range e.spec.Removal.Below {
		follower := all[f.Entity]
		if follower == nil {
			return false, s.breakWith(internalf("the removal has no entity %s, whose rows follow %s", f.Entity, e.spec.Name))
		}
		for {
			if budget.full() {
				return false, nil
			}
			limit := treeStepRows - budget.rows
			ids, err := r.following(ctx, f, id, limit)
			if err != nil {
				return false, err
			}
			for _, child := range ids {
				if empty, err := follower.removeAllBelow(ctx, s, child, budget, all); err != nil || !empty {
					return false, err
				}
				if budget.full() {
					return false, nil
				}
				if err := follower.removeOne(ctx, s, child); err != nil {
					return false, err
				}
				budget.rows++
			}
			if len(ids) < limit {
				break
			}
		}
	}
	return true, nil
}

// following reads the IDs of at most limit rows that follow the row id by the reference f.
func (r *Repository[T]) following(ctx context.Context, f Follower, id string, limit int) (ids []string, err error) {
	s := r.st
	step := "read the rows of " + f.Entity + " that follow " + r.entity.spec.Name
	rows, err := s.query(ctx, f.IDs, s.tenant.ID(), id, limit)
	if err != nil {
		return nil, s.fail(ctx, step, err)
	}
	defer rows.Close()
	for rows.Next() {
		var child string
		if err := rows.Scan(&child); err != nil {
			return nil, s.fail(ctx, step, err)
		}
		ids = append(ids, child)
	}
	if err := rows.Err(); err != nil {
		return nil, s.fail(ctx, step, err)
	}
	return ids, nil
}
