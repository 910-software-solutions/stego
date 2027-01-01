package command

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/staging"
	"github.com/910-software-solutions/stego/registry/runtime/outbox"
)

// The refusals of a write of a row of a tree (ST-SUP-RP10-LC66, ST-SUP-RP10-LC67). Once a handle meets one, every
// later method returns it, and Run commits nothing. OutcomeOf answers each one 409 with its fixed code, and over gRPC
// FailedPrecondition, because the same request gives the same answer until the tree changes.
var (
	// ErrTreeCircle is the error of a move of a row to itself or below itself, and of a write below a row whose own
	// ancestors form a circle, as data that came past the runtime can.
	ErrTreeCircle = errors.New("command: the row would be above itself in its tree")
	// ErrTreeDepth is the error of a write that puts a row on a level deeper than Tree.MaxDepth.
	ErrTreeDepth = errors.New("command: a row would be deeper than the limit of its tree")
	// ErrTreeNotEmpty is the error of a delete of a row with rows below it in a tree that is not Removable.
	ErrTreeNotEmpty = errors.New("command: the row has rows below it")
)

// The fixed codes of the refusals of a tree.
const (
	ErrorCodeTreeCircle   = "tree.circle"
	ErrorCodeTreeDepth    = "tree.depth"
	ErrorCodeTreeNotEmpty = "tree.not_empty"
)

// treeCode gives the fixed code of a refusal of a tree in err, or empty.
func treeCode(err error) string {
	switch {
	case errors.Is(err, ErrTreeCircle):
		return ErrorCodeTreeCircle
	case errors.Is(err, ErrTreeDepth):
		return ErrorCodeTreeDepth
	case errors.Is(err, ErrTreeNotEmpty):
		return ErrorCodeTreeNotEmpty
	}
	return ""
}

const (
	// MinTreeDepth and MaxTreeDepth bound Tree.MaxDepth (ST-DECL-INV118).
	MinTreeDepth = 2
	MaxTreeDepth = 40
	// treeWalk is the most rows that a walk from a row up to its root reads. It is one more than any tree may have
	// levels, and not one more than the MaxDepth of the entity, so a release that lowers max_depth still finds the root
	// of a row that is deeper, and the mark on it.
	treeWalk = MaxTreeDepth + 1
	// treeStepRows is the most rows that one message of TreeRemovalDestination deletes. Each row takes several advisory
	// locks of the outbox until the commit, so the number stays well below the lock table of PostgreSQL.
	treeStepRows = 200
)

// Tree declares that the rows of an entity form a tree through an optional reference to the entity itself
// (ST-DECL-INV118): the runtime then holds that the tree has no circle and no row deeper than MaxDepth
// (ST-SUP-RP10-LC66), and deletes a row together with the rows below it in steps (ST-SUP-RP10-LC67).
//
// A row that heads a tree whose delete has begun is marked in a column of its own, tree_removed_at. A marked row has no
// parent, and Select, SelectForUpdate, SelectForDelete and each list of the entity leave it out; Delete does not test the
// mark, because the worker deletes the marked row with it.
//
// The marks of the trash and the archive (EntitySpec.Marks) are others: a row that has one keeps its parent, and the
// runtime decides on it. For an entity with Marks, Above and AboveAll give after their columns the time of each mark that
// it declares or NULL, the trash first, and go on above a row with such a mark. No statement here has a condition on
// them, so Height, HasBelow and Below count each row.
//
// Each statement takes the tenant as $1, and names a row by its ID. The entity needs an index on the tenant, the
// parent and the ID. A read-only entity (EntitySpec.ReadOnly) gives Field and Above only.
type Tree struct {
	// Field is the declared name of the reference to the parent row, the Field of one Reference of EntitySpec.Parent.
	Field string
	// MaxDepth is the most levels of rows, 2 to 40; a row with no parent is on level 1.
	MaxDepth int
	// Removable is true when the schema proves that the delete permission of a row holds for each row below it, and no
	// other entity refers to this one, so the delete of a row deletes the rows below it. Otherwise it is refused with
	// ErrTreeNotEmpty.
	Removable bool
	// LeavesTrash is true when only child entities (Config.Children) keep it from being Removable: their rows go with a
	// row in the trash, so the delete of such a row deletes the rows below it too (ST-SUP-RP10-LC76).
	LeavesTrash bool

	// Above reads the row $2 and its ancestors, from the row upwards and at most $3 rows: the ID, the parent's ID or
	// NULL, whether tree_removed_at is set, and the times of the marks of EntitySpec.Marks.
	Above string
	// AboveAll reads each row of the IDs $2 and each row above one of them once, in any order, with the columns of Above.
	// A row with tree_removed_at ends its way.
	AboveAll string
	// Height reads one number, the most levels of rows below the row $2, or 0 for none; it looks at most $3 levels down.
	Height string
	// HasBelow reads one boolean, whether a row names $2 as its parent.
	HasBelow string
	// Mark takes the row $2 out of its tree and marks it, only while its version is $3: it sets the parent to NULL and
	// tree_removed_at to the time, and raises the version by one.
	Mark string
	// Below reads at most $3 rows directly below the row $2, in the order of their IDs: the ID, and whether a row names
	// it as its parent.
	Below string
	// SelectMarked reads the version of the row $2 only while it is marked. It gives no field, so a seal of a field
	// (EntitySpec.AfterSeal) changes nothing in it.
	SelectMarked string
}

// checkTree checks EntitySpec.Tree and gives a copy of it, or nil for an entity that is no tree.
func checkTree[T any](spec EntitySpec[T]) (*Tree, error) {
	if spec.Tree == nil {
		return nil, nil
	}
	tree := *spec.Tree
	i := slices.IndexFunc(spec.Parent, func(r Reference[T]) bool { return r.Field == tree.Field })
	if tree.Field == "" || i < 0 || spec.Parent[i].Entity != spec.Name || spec.Parent[i].Required {
		return nil, fmt.Errorf("command: the tree of %s needs the Field of an optional reference of %s to itself", spec.Name, spec.Name)
	}
	if spec.ResourceType == "" || spec.Parent[i].ResourceType != spec.ResourceType {
		return nil, fmt.Errorf("command: the tree of %s needs a resource type on the entity and on its reference to itself", spec.Name)
	}
	above := map[string]string{"Above": tree.Above, "AboveAll": tree.AboveAll}
	below := map[string]string{"Height": tree.Height, "HasBelow": tree.HasBelow, "Mark": tree.Mark, "Below": tree.Below,
		"SelectMarked": tree.SelectMarked}
	if spec.ReadOnly {
		for name, text := range below {
			if text != "" {
				return nil, fmt.Errorf("command: the tree of the read-only entity %s has the statement %s; it takes only Above and AboveAll", spec.Name, name)
			}
		}
		below = nil
	} else if tree.MaxDepth < MinTreeDepth || tree.MaxDepth > MaxTreeDepth {
		return nil, fmt.Errorf("command: the MaxDepth of the tree of %s is not %d to %d", spec.Name, MinTreeDepth, MaxTreeDepth)
	}
	for _, statements := range []map[string]string{above, below} {
		for name, text := range statements {
			if !strings.Contains(text, "$1") {
				return nil, fmt.Errorf("command: the statement %s of the tree of %s does not take the tenant as $1", name, spec.Name)
			}
		}
	}
	return &tree, nil
}

// treeParent is the ID of the parent row of a value of a tree, or empty for a row on the top level and for an entity
// that is no tree.
func (e *Entity[T]) treeParent(value T) string {
	if e.spec.Tree == nil {
		return ""
	}
	for _, ref := range e.spec.Parent {
		if ref.Field == e.spec.Tree.Field {
			return ref.ID(value)
		}
	}
	return ""
}

// The lock of one tree, by the tenant and the entity. A move and a delete take it alone. A create takes it shared: a new
// row has nothing below it, so no two creates can break together a rule that each one keeps.
const (
	treeLock       = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.tree:' || $1, 0))`
	treeLockShared = `SELECT pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('stego.tree:' || $1, 0))`
)

// treeLockName is the parameter of the lock of a tree: the tenant and the entity, each after its length in bytes, so no
// two pairs give one text.
func treeLockName(tenantID, entity string) string {
	return fmt.Sprintf("%d:%s%d:%s", len(tenantID), tenantID, len(entity), entity)
}

// LockTree takes the lock of the tree of the tenant and the entity until the transaction ends, as a move and a delete
// take it (ST-SUP-RP10-LC66). A handler that will move or delete a row takes it before it locks the row: a write that
// already holds a row and then waits for the tree can wait in a circle with one that holds the tree, which PostgreSQL
// ends as a conflict.
func (r *Repository[T]) LockTree(ctx context.Context) error {
	if err := r.st.enter(); err != nil {
		return err
	}
	defer r.st.leave()
	if r.entity.spec.Tree == nil {
		return r.st.breakWith(internalf("%s is no tree and has no lock of one", r.entity.spec.Name))
	}
	return r.lockTree(ctx, false)
}

// LockTreeForMove takes the lock of the tree as LockTree does, only when the row id has another parent than parent, or
// empty for the top level. A handler of an update that always gives the parent calls it before it locks the row, so an
// update that moves no row takes no lock. It decides nothing and tells nothing of the row: the read and the update
// that follow do.
func (r *Repository[T]) LockTreeForMove(ctx context.Context, id, parent string) error {
	if err := r.st.enter(); err != nil {
		return err
	}
	defer r.st.leave()
	s, e := r.st, r.entity
	if e.spec.Tree == nil {
		return s.breakWith(internalf("%s is no tree and has no lock of one", e.spec.Name))
	}
	if e.spec.ValidID != nil && !e.spec.ValidID(id) {
		return nil
	}
	var row string
	var from sql.NullString
	var marked bool
	var at times
	switch err := s.queryRow(ctx, e.spec.Tree.Above, s.tenant.ID(), id, 1).Scan(append([]any{&row, &from, &marked}, at.declared(e.spec.Marks)...)...); {
	case errors.Is(err, sql.ErrNoRows):
		return nil
	case err != nil:
		return s.fail(ctx, "read the parent of "+e.spec.Name, err)
	case from.String == parent:
		return nil
	}
	return r.lockTree(ctx, false)
}

// lockTree takes the lock of the tree, once for each transaction. The transaction runs at READ COMMITTED, so each
// statement after it sees all that a holder before it committed.
func (r *Repository[T]) lockTree(ctx context.Context, shared bool) error {
	s, name := r.st, r.entity.spec.Name
	alone, held := s.trees[name]
	if held && (alone || shared) {
		return nil
	}
	step := "lock the tree of " + name
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, step, err)
	}
	statement := treeLock
	if shared {
		statement = treeLockShared
	}
	if _, err := s.exec(ctx, statement, treeLockName(s.tenant.ID(), name)); err != nil {
		return s.fail(ctx, step, err)
	}
	if s.trees == nil {
		s.trees = map[string]bool{}
	}
	s.trees[name] = !shared
	return nil
}

// treePath is a row and its ancestors, from the row upwards.
type treePath struct {
	ids []string
	// whole is true when the last row has no parent, so it is the root; a circle, and a tree deeper than any may be,
	// end the walk before one.
	whole bool
	// circle is true when a row came twice.
	circle bool
	// fate is what holds for a row directly below the first one. It is gone when the walk found no row, or one that left
	// the tree: the row is not there for any caller.
	fate fate
}

// above walks from the row id up to its root.
func (r *Repository[T]) above(ctx context.Context, id string) (treePath, error) {
	s := r.st
	step := "read the path of " + r.entity.spec.Name
	rows, err := s.query(ctx, r.entity.spec.Tree.Above, s.tenant.ID(), id, treeWalk)
	if err != nil {
		return treePath{}, s.fail(ctx, step, err)
	}
	defer rows.Close()
	path := treePath{fate: fate{gone: true}}
	for rows.Next() {
		var row string
		var parent sql.NullString
		var marked bool
		var at times
		if err := rows.Scan(append([]any{&row, &parent, &marked}, at.declared(r.entity.spec.Marks)...)...); err != nil {
			return treePath{}, s.fail(ctx, step, err)
		}
		path.circle = path.circle || slices.Contains(path.ids, row)
		path.ids = append(path.ids, row)
		path.whole = parent.String == ""
		// The nearest mark of each kind is the first one on the way.
		path.fate = fate{gone: marked || (path.fate.gone && len(path.ids) > 1)}.under(at.trashed.Time, at.archived.Time).
			under(path.fate.trashed, path.fate.archived)
	}
	if err := rows.Err(); err != nil {
		return treePath{}, s.fail(ctx, step, err)
	}
	return path, nil
}

// readPlace gives the marks of the rows above a row with value and meta that a read by ID found (placeOf), and refuses, as
// a row that is not there, the read of one below a row that left the tree (ST-SUP-RP10-LC67), and of one below a row in the
// trash, but for a view of the trash (ST-SUP-RP10-LC74). Select leaves out the row that left the tree itself, so a row on
// the top level needs no walk.
func (r *Repository[T]) readPlace(ctx context.Context, value T, meta Meta) (fate, error) {
	place, err := r.placeOf(ctx, meta.ID, value)
	if err != nil {
		return fate{}, err
	}
	if place.gone {
		return fate{}, fmt.Errorf("%w: %s", ErrNotFound, r.entity.spec.Name)
	}
	return place, r.st.refusal(r.view.rule(place.of(meta.Marks), actRead), r.entity.spec.Name)
}

// liveRows leaves out of the rows of a list those below a row that left the tree, and those whose rows above were deleted
// since the list read them, as a read by ID finds none of them (ST-SUP-RP10-LC67), and those that a mark of the row or of
// a row above it takes out of the list (ST-SUP-RP10-LC74). One statement reads the rows above all the rows together: of the
// tree, or the parents of the rows of a child entity. It gives the marks to the rows that stay, and what is above each of
// them by its ID. An entity that is no tree and no child of a marked one runs no statement.
func (r *Repository[T]) liveRows(ctx context.Context, rows []scanned[T]) ([]scanned[T], map[string]fate, error) {
	e := r.entity
	places := map[string]fate{}
	does := actList
	switch {
	case len(rows) == 0:
		return rows, places, nil
	case e.spec.Tree != nil:
		above, err := r.aboveAll(ctx, rows)
		if err != nil {
			return nil, nil, err
		}
		for _, row := range rows {
			places[row.meta.ID] = above.below(e.treeParent(row.value))
		}
	case len(e.markedParents()) > 0:
		// The call names the parent of the rows, so those of an archived one are read as the parent is.
		does = actRead
		values := make([]T, len(rows))
		for i, row := range rows {
			values[i] = row.value
		}
		fates, err := r.parentFates(ctx, values...)
		if err != nil {
			return nil, nil, err
		}
		for i, row := range rows {
			places[row.meta.ID] = fates[i]
		}
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.meta.ID
	}
	follows, err := r.trashAbove(ctx, ids...)
	if err != nil {
		return nil, nil, err
	}
	for id, at := range follows {
		places[id] = places[id].under(at, time.Time{})
	}
	live := rows[:0]
	for _, row := range rows {
		place := places[row.meta.ID]
		row.meta.Marks = place.of(row.meta.Marks)
		if !place.gone && r.view.rule(row.meta.Marks, does) == nil {
			live = append(live, row)
		}
	}
	return live, places, nil
}

// aboveAll reads the rows of the tree above all of rows in one statement, or in none when each is on the top level.
func (r *Repository[T]) aboveAll(ctx context.Context, rows []scanned[T]) (*markRows, error) {
	above := newMarkRows()
	starts := map[string]bool{}
	for _, row := range rows {
		if parent := r.entity.treeParent(row.value); parent != "" {
			starts[parent] = true
		}
	}
	if len(starts) == 0 {
		return above, nil
	}
	s := r.st
	step := "read the paths of " + r.entity.spec.Name
	found, err := s.query(ctx, r.entity.spec.Tree.AboveAll, s.tenant.ID(), slices.Sorted(maps.Keys(starts)))
	if err != nil {
		return nil, s.fail(ctx, step, err)
	}
	defer found.Close()
	for found.Next() {
		var id string
		var parent sql.NullString
		var row markRow
		var at times
		if err := found.Scan(append([]any{&id, &parent, &row.left}, at.declared(r.entity.spec.Marks)...)...); err != nil {
			return nil, s.fail(ctx, step, err)
		}
		row.above, row.trashed, row.archived = parent.String, at.trashed.Time, at.archived.Time
		above.rows[id] = row
	}
	if err := found.Err(); err != nil {
		return nil, s.fail(ctx, step, err)
	}
	return above, nil
}

// decideTop decides a move of a row of a tree from the top level or to it. The row then has its container as its parent,
// the row that the field names which holds the parent within it, such as a space. So the permission of this reference is
// decided on the container, as a create on the top level decides it and as a move decides the parent that a row leaves
// and gets (ST-SUP-RP10-LC05). A move that also changes the container decided both already, and a tree that no field
// holds has no container.
func (r *Repository[T]) decideTop(ctx context.Context, from, value T, treeFrom, treeTo string) error {
	e := r.entity
	if treeFrom != "" && treeTo != "" {
		return nil
	}
	within := ""
	for _, ref := range e.spec.Parent {
		if ref.Field == e.spec.Tree.Field {
			within = ref.Within
		}
	}
	for _, ref := range e.spec.Parent {
		if within != "" && ref.Field == within && ref.ID(value) != "" && ref.ID(value) == ref.ID(from) {
			return r.st.decideLeft(ctx, reference{entity: ref.Entity, resourceType: ref.ResourceType, id: ref.ID(value), permission: ref.Permission})
		}
	}
	return nil
}

// checkTreeMove checks, under the lock of the tree and after the decisions, the move of the row id from the parent from
// to the parent to. A caller that may not use the new parent gets the answer of the decision and learns nothing of the
// tree. A row below a row that left the tree or that is in the trash does not leave it: it is not there. Neither does one
// below an archived row.
func (r *Repository[T]) checkTreeMove(ctx context.Context, id, from, to string) error {
	level := 1
	if from != "" {
		path, err := r.above(ctx, from)
		if err != nil {
			return err
		}
		if err := r.refusePlace(path); err != nil {
			return err
		}
		level = len(path.ids) + 1
		if !path.whole {
			// Old data holds the row in a circle, or deeper than any tree. Its level is not known, and the move may be
			// the repair, so only the new place is checked, with the rows below.
			level = 0
		}
	}
	if to == "" {
		// No row gets deeper on the way to the top level.
		return nil
	}
	return r.checkTreePlace(ctx, to, id, level)
}

// refusePlace refuses to put a row below the first row of path, or to take one from there: a row in the trash is not
// there, and one in the archive changes no more (ST-SUP-RP10-LC73, ST-SUP-RP10-LC74).
func (r *Repository[T]) refusePlace(path treePath) error {
	err := View(0).rule(path.fate.of(RowMarks{}), actName)
	if path.fate.gone {
		err = ErrNotFound
	}
	return r.st.refusal(err, r.entity.spec.Name)
}

// checkTreePlace checks the place directly below the row parent for the row id, which was on the level was, or 0 for a
// level that is not known; id is empty for a new row. The rows below id are read only when id gets deeper than it was.
func (r *Repository[T]) checkTreePlace(ctx context.Context, parent, id string, was int) error {
	s, tree := r.st, r.entity.spec.Tree
	path, err := r.above(ctx, parent)
	if err != nil {
		return err
	}
	if err := r.refusePlace(path); err != nil {
		return err
	}
	if path.circle || slices.Contains(path.ids, id) {
		return s.breakWith(fmt.Errorf("%w: %s", ErrTreeCircle, r.entity.spec.Name))
	}
	level := len(path.ids) + 1
	if !path.whole || level > tree.MaxDepth {
		return s.breakWith(fmt.Errorf("%w: %s", ErrTreeDepth, r.entity.spec.Name))
	}
	if id == "" || (was > 0 && level <= was) {
		return nil
	}
	var height int
	if err := s.queryRow(ctx, tree.Height, s.tenant.ID(), id, tree.MaxDepth-level+1).Scan(&height); err != nil {
		return s.fail(ctx, "read the height of "+r.entity.spec.Name, err)
	}
	if level+height > tree.MaxDepth {
		return s.breakWith(fmt.Errorf("%w: %s", ErrTreeDepth, r.entity.spec.Name))
	}
	return nil
}

// TreeRemovalDestination is the outbox destination of the rows below a deleted row of a tree (ST-SUP-RP10-LC67). Only
// the delete of a handle and RemoveBelow stage a message for it. TreeRemoval gives its registration.
const TreeRemovalDestination = "command.tree-removals"

const (
	treeRemovalKind    = "tree.remove"
	treeRemovalVersion = 1
)

// TreeRemovalWorker names the runs of RemoveBelow in spans, logs and the built-in worker observations, and the
// principal of the revocations that they record. No declared worker of a service with a tree has this name.
const TreeRemovalWorker = "tree-removal"

// treeRemoval is the payload of a message of TreeRemovalDestination. It holds no field value of a row.
type treeRemoval struct {
	Version int    `json:"version"`
	Entity  string `json:"entity"`
	Root    string `json:"root"`
	// Deleted is the name of the change event of a delete that the command or the worker of the root declares, or empty.
	Deleted string `json:"deleted,omitempty"`
	// OnBehalfOf is the staging principal of a consumer that deleted the root (ST-SUP-RP10-LC16), or empty.
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
}

// stageRemoval stages the message that deletes the rows below the marked row of removal, by the principal by, whose
// action is origin. The key is the root, so one tree is removed by one message at a time.
func (s *state) stageRemoval(removal treeRemoval, by, origin string) error {
	id, err := uuid.NewV7()
	if err != nil {
		return s.breakWith(internalf("the removal of the tree of %s has no message ID", removal.Entity))
	}
	payload, err := json.Marshal(removal)
	if err != nil {
		return s.breakWith(internalf("the removal of the tree of %s cannot be encoded", removal.Entity))
	}
	message := outbox.Message{ID: id, Destination: TreeRemovalDestination, ResourceKey: removal.Entity + ":" + removal.Root,
		Kind: treeRemovalKind, Payload: payload, Principal: by, Origin: origin, MustLand: true, Idempotent: true}
	if err := outbox.ValidateMessage(message); err != nil {
		return s.breakWith(internalf("the removal of the tree of %s is not a valid outbox message", removal.Entity))
	}
	s.staged = append(s.staged, message)
	return nil
}

// deleteWithBelow does the delete of a row that has rows below it, in its tree (ST-SUP-RP10-LC67) or that follow it
// (ST-SUP-RP10-LC79), after the decisions and under the lock of the row and of the tree. It reports false for a row that
// has none, which Delete deletes itself. The row gets the mark, and leaves its tree, so from the commit no read by ID, no
// create and no move finds it or a row below it; its relationships, its audit row and its change event are those of a
// delete, and the message for the rows below commits with them. marks are those of the row: some rows go only with one that
// leaves the trash (Tree.LeavesTrash, Use.LeavesTrash).
func (r *Repository[T]) deleteWithBelow(ctx context.Context, from view[T], marks RowMarks) (bool, error) {
	s, e := r.st, r.entity
	if !e.takesBelow() {
		return false, nil
	}
	step := "delete " + e.spec.Name + " with the rows below it"
	there := func(statements ...string) (there bool, err error) {
		for _, statement := range statements {
			if err := s.queryRow(ctx, statement, s.tenant.ID(), from.meta.ID).Scan(&there); err != nil {
				return false, s.fail(ctx, step, err)
			}
			if there {
				return true, nil
			}
		}
		return false, nil
	}
	below, mark := false, ""
	if tree := e.spec.Tree; tree != nil {
		var err error
		if below, err = there(tree.HasBelow); err != nil {
			return false, err
		}
		if below && !tree.Removable && (!tree.LeavesTrash || !marks.InTrash()) {
			return false, s.breakWith(fmt.Errorf("%w: %s", ErrTreeNotEmpty, e.spec.Name))
		}
		mark = tree.Mark
	}
	if removal := e.spec.Removal; removal != nil {
		for _, f := range removal.Below {
			if below && !f.Ending {
				continue
			}
			follows, err := there(f.Has)
			if err != nil {
				return false, err
			}
			if follows && f.Ending {
				return false, s.breakWith(fmt.Errorf("%w: %s", ErrInUse, e.spec.Name))
			}
			below = below || follows
		}
		if below {
			// A row that refers to this one and does not follow it would keep it in the table. The delete holds this row FOR
			// UPDATE, so no such row comes now, and one that comes after the commit finds the mark.
			used, err := r.used(ctx, step, from.meta.ID, marks)
			if err != nil {
				return false, err
			}
			if used {
				return false, s.breakWith(fmt.Errorf("%w: %s", ErrInUse, e.spec.Name))
			}
		}
		mark = cmp.Or(mark, removal.Mark)
	}
	if !below {
		return false, nil
	}
	if err := r.changeOne(ctx, step, r.viewText(mark), from.meta); err != nil {
		return false, err
	}
	// The files of the marked row go now, so their bytes do not wait for the worker.
	if err := r.deleteFiles(ctx, from); err != nil {
		return false, err
	}
	if err := r.deleted(ctx, from.value, from.meta, false); err != nil {
		return false, err
	}
	if s.inline {
		return true, nil
	}
	return true, s.stageRemoval(treeRemoval{Version: treeRemovalVersion, Entity: e.spec.Name, Root: from.meta.ID,
		Deleted: s.changeEvents[e.spec.Name].Deleted, OnBehalfOf: s.onBehalfOf}, s.principal.Subject().String(), s.action)
}

// TreeRemovalRules are the rules of TreeRemovalDestination, which the resolver of its parked messages applies.
var TreeRemovalRules = outbox.Rules{Name: TreeRemovalDestination, Idempotent: true, MustLand: true}

// TreeEntity is an entity whose rows RemoveBelow deletes: an *Entity of any type with a Tree, with rows that follow its
// rows, or whose rows follow other ones.
type TreeEntity interface {
	Declared
	validRoot(id string) bool
	removalEvent() string
	removeStep(ctx context.Context, s *state, root string, all map[string]TreeEntity) (left bool, err error)
	removeAllBelow(ctx context.Context, s *state, id string, budget *treeStep, all map[string]TreeEntity) (empty bool, err error)
	removeOne(ctx context.Context, s *state, id string) error
}

// validRoot tells whether id can name a marked row of the entity.
func (e *Entity[T]) validRoot(id string) bool {
	return e.takesBelow() && !e.spec.ReadOnly && e.spec.ValidID(id)
}

// TreeRemoval is the registration of TreeRemovalDestination on the outbox worker of a service with a tree, whose handler
// is RemoveBelow. The destination is idempotent, because the state of a removal is in the rows alone; its messages must
// land, because the rows below a marked root are out of reach for every caller; and it serves active tenants only
// (ST-SUP-RC27-OC12). trees holds each TreeEntity of the service by its name, also a tree that is not Removable now: a
// release before may have staged a removal of it. observe gets each run, or is nil.
func TreeRemoval(rt *Runtime, trees map[string]TreeEntity, observe WorkerObserver) outbox.Destination {
	return outbox.Destination{Name: TreeRemovalRules.Name, Idempotent: TreeRemovalRules.Idempotent, MustLand: TreeRemovalRules.MustLand, ActiveTenants: true,
		Handler: func(ctx context.Context, tx *sql.Tx, d outbox.Delivery) error {
			return ObserveConsumer(ctx, observe, RemoveBelow(ctx, rt, trees, tx, d))
		}}
}

// RemoveBelow does one step of the delete of the rows below a marked root, for the claimed message d of
// TreeRemovalDestination, in tx, the outbox worker's transaction of the message's tenant (ST-SUP-RP10-LC67). It deletes
// rows from the bottom, at most 200 and only while half of the time to the deadline of ctx is left, each with its
// relationships, its audit row and its change event, as Delete does. While rows are left it stages the next message in
// tx; with none left it deletes the marked root, whose audit row and event committed with the mark.
//
// It decides nothing: checking proved that who may delete the root may delete each row below it, and the caller held
// that permission. The audit rows name who deleted the root as the actor, and the action of that delete. The rows below
// a marked root only ever get fewer, because no create and no move goes below one, so RemoveBelow takes no lock of the
// tree and holds back no write of another one.
//
// A root that is gone or has no mark ends the message with no write, so a message that runs again, and one that names a
// live row, deletes nothing. RemoveBelow gives the errors of RunConsumer: a conflict, such as with a caller that still
// changes a row, is dispatched again and is not an attempt.
func RemoveBelow(ctx context.Context, rt *Runtime, trees map[string]TreeEntity, tx *sql.Tx, d outbox.Delivery) (err error) {
	if rt == nil || tx == nil || d.Tenant.IsZero() {
		return errors.New("command: RemoveBelow needs the runtime, the transaction and a claimed message")
	}
	ctx, finish := rt.workerSpan(ctx, ConsumerSpanName, TreeRemovalWorker)
	defer func() { finish(spanOutcome(err), false, err != nil && !outbox.IsConflict(err)) }()
	defer func() {
		if err != nil {
			err = rt.consumerFailed(ctx, TreeRemovalWorker, d, err)
		}
	}()
	if err := rt.activeTenant(ctx, d.Tenant); err != nil {
		return err
	}
	var removal treeRemoval
	if err := json.Unmarshal(d.Payload, &removal); err != nil || removal.Version < 1 {
		return outbox.PermanentRefusal(fmt.Errorf("%w: %s: the payload is no removal of a tree", errMessage, TreeRemovalWorker))
	}
	entity := trees[removal.Entity]
	if removal.Version != treeRemovalVersion || entity == nil {
		// The release that staged the message is newer than this worker, as in a rolling release.
		return outbox.NotUnderstood(fmt.Errorf("%w: %s: this release does not have the tree of the message", errMessage, TreeRemovalWorker))
	}
	if !entity.validRoot(removal.Root) {
		return outbox.PermanentRefusal(fmt.Errorf("%w: %s: the message names no row of a tree", errMessage, TreeRemovalWorker))
	}
	by, err := authz.StagingPrincipal(staging.NewStaging(), d.Principal)
	if err != nil || d.Origin == "" {
		return outbox.PermanentRefusal(fmt.Errorf("%w: %s: the message does not name who deleted the root", errMessage, TreeRemovalWorker))
	}
	system, err := authz.System(TreeRemovalWorker)
	if err != nil {
		return outbox.PermanentRefusal(internalf("the principal of the removal was not made"))
	}
	if err := rt.markStep(ctx, tx); err != nil {
		return outbox.Conflict(fmt.Errorf("command: %s: set the writer marker: %w", TreeRemovalWorker, err))
	}
	writes, relations := map[Declared]bool{}, []authz.Relation(nil)
	for _, e := range trees {
		writes[e], relations = true, append(relations, e.relations()...)
	}
	recheckSeals(ctx, rt, writes)
	s := newState(ctx, rt, tx, d.Tenant, by, modeConsumer, d.Origin, writes, nil)
	s.onBehalfOf = removal.OnBehalfOf
	s.request = Request{RequestID: uuid.NewString(), Key: d.ID.String()}
	s.lockTimeout = DefaultLockTimeout
	message := d.ID.String()
	s.inbound = func(id string) string { return lengthPrefixed(message, id) }
	s.changeEvents = map[string]ChangeEvents{}
	for name, e := range trees {
		if event := e.removalEvent(); event != "" && name != removal.Entity {
			s.changeEvents[name] = ChangeEvents{Entity: name, Deleted: event}
		}
	}
	if removal.Deleted != "" {
		s.changeEvents[removal.Entity] = ChangeEvents{Entity: removal.Entity, Deleted: removal.Deleted}
	}
	if err := s.setLockTimeout(ctx); err != nil {
		return consumerError(s.fail(ctx, "lock timeout", err))
	}
	if err := s.checkIsolation(ctx); err != nil {
		return consumerError(err)
	}
	// The revocations of the rows below are not the own writes of the person: a next command that waits for its own
	// writes (ST-SUP-RP10-LC60) does not wait for a large tree.
	if s.az, err = rt.cfg.Authz.Bind(tx, d.Tenant, system, relations); err != nil {
		return outbox.TransientRefusal(internalf("the authorization handle was not bound"))
	}
	s.tuples, s.removed = &[]authz.TupleWrite{}, map[string][]string{}
	left, err := entity.removeStep(ctx, s, removal.Root, trees)
	if err == nil {
		err = s.writeTuples(ctx)
	}
	if err == nil && left {
		err = s.stageRemoval(removal, d.Principal, d.Origin)
	}
	if err == nil {
		err = s.settleDeletes(ctx)
	}
	if err == nil {
		// The outbox moves the message in the same transaction.
		if err = s.setLockTimeout(ctx); err != nil {
			err = s.fail(ctx, "lock timeout", err)
		}
	}
	switch {
	case s.notGranted:
		return outbox.PermanentRefusal(&notGrantedError{worker: TreeRemovalWorker})
	case err != nil:
		return consumerError(err)
	}
	return nil
}

// settleDeletes ends an attempt with no fill that deleted rows. The steps and their order are those of a command that
// deleted the rows (callFill): the private messages and the stored answers of the rows go too, and their files give
// their space back.
func (s *state) settleDeletes(ctx context.Context) error {
	for _, step := range []func(context.Context) error{s.emptyMessages, s.enqueue,
		func(ctx context.Context) error { return s.settleAnswers(ctx, nil) }, s.settleSpace, s.recordEvents} {
		if err := step(ctx); err != nil {
			return err
		}
	}
	return nil
}

// treeStep is what one step may still do.
type treeStep struct {
	rows  int
	until time.Time
	clock runClock
}

// full tells that the step deletes no more rows. It takes one row whatever the time, so each message gets on.
func (t *treeStep) full() bool {
	return t.rows >= treeStepRows || (t.rows > 0 && !t.until.IsZero() && !t.clock.Now().Before(t.until))
}

// removeStep deletes the rows of one step below the marked root, and the root with the last one. It reports whether
// rows are left.
func (e *Entity[T]) removeStep(ctx context.Context, s *state, root string, all map[string]TreeEntity) (bool, error) {
	r := &Repository[T]{st: s, entity: e}
	step := "remove the rows below " + e.spec.Name
	meta := Meta{ID: root}
	err := s.queryRow(ctx, e.markedStatement(), s.tenant.ID(), root).Scan(&meta.Version)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, s.fail(ctx, step, err)
	}
	budget := &treeStep{clock: s.rt.clock()}
	if !s.deadline.IsZero() {
		// The other half is for the outbox messages and the audit rows of the deleted rows.
		now := budget.clock.Now()
		budget.until = now.Add(s.deadline.Sub(now) / 2)
	}
	empty, err := e.removeAllBelow(ctx, s, root, budget, all)
	if err != nil || !empty {
		return true, err
	}
	if empty, err = r.removeChildren(ctx, root, budget); err != nil || !empty {
		return true, err
	}
	return false, r.changeOne(ctx, step, e.spec.Delete, meta)
}

// emptyBelow deletes the rows of the tree below the row id, each after all rows below it, until none is left or the step is full;
// it reports whether none is left. A row has one parent and the marked root has none, so no circle is below the root and
// the walk ends.
func (r *Repository[T]) emptyBelow(ctx context.Context, id string, budget *treeStep, all map[string]TreeEntity) (bool, error) {
	for !budget.full() {
		limit := treeStepRows - budget.rows
		ids, parents, err := r.below(ctx, id, limit)
		if err != nil {
			return false, err
		}
		for i, child := range ids {
			if parents[i] || r.entity.followed() {
				if empty, err := r.entity.removeAllBelow(ctx, r.st, child, budget, all); err != nil || !empty {
					return false, err
				}
			}
			if empty, err := r.removeChildren(ctx, child, budget); err != nil || !empty {
				return false, err
			}
			if budget.full() {
				return false, nil
			}
			if err := r.removeRow(ctx, child); err != nil {
				return false, err
			}
			budget.rows++
		}
		if len(ids) < limit {
			return true, nil
		}
	}
	return false, nil
}

// below reads at most limit rows directly below the row id, and whether each has rows below it.
func (r *Repository[T]) below(ctx context.Context, id string, limit int) (ids []string, parents []bool, err error) {
	s := r.st
	step := "read the rows below " + r.entity.spec.Name
	rows, err := s.query(ctx, r.entity.spec.Tree.Below, s.tenant.ID(), id, limit)
	if err != nil {
		return nil, nil, s.fail(ctx, step, err)
	}
	defer rows.Close()
	for rows.Next() {
		var child string
		var parent bool
		if err := rows.Scan(&child, &parent); err != nil {
			return nil, nil, s.fail(ctx, step, err)
		}
		ids, parents = append(ids, child), append(parents, parent)
	}
	if err := rows.Err(); err != nil {
		return nil, nil, s.fail(ctx, step, err)
	}
	return ids, parents, nil
}

// removeRow deletes the row id below a marked root as Delete deletes a row, with no decision. A row that another
// transaction changed or deleted since the walk is a conflict: the step runs again.
func (r *Repository[T]) removeRow(ctx context.Context, id string) error {
	s, e := r.st, r.entity
	step := "remove " + e.spec.Name
	st := e.statements()
	value, meta, err := st.scan(s.opening(s.queryRow(ctx, st.removed, s.tenant.ID(), id)))
	err = scanFailed(err)
	if errors.Is(err, sql.ErrNoRows) {
		s.conflict = &conflictError{text: "a row of " + e.spec.Name + " went during the removal of its tree"}
		return s.conflict
	}
	if err != nil {
		return s.failOf(ctx, e, step, err)
	}
	if err := r.changeOne(ctx, step, e.spec.Delete, meta); err != nil {
		return err
	}
	if err := r.deleteFiles(ctx, view[T]{value: value, meta: meta}); err != nil {
		return err
	}
	return r.deleted(ctx, value, meta, true)
}
