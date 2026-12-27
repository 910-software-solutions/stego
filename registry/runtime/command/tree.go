package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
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
)

// Tree declares that the rows of an entity form a tree through an optional reference to the entity itself
// (ST-DECL-INV118): the runtime then holds that the tree has no circle and no row deeper than MaxDepth
// (ST-SUP-RP10-LC66), and deletes a row together with the rows below it in steps (ST-SUP-RP10-LC67).
//
// A row that heads a tree whose delete has begun is marked in a column of its own, tree_removed_at. A marked row has no
// parent, and Select, SelectForUpdate, SelectForDelete and each list of the entity leave it out; Delete does not test the
// mark, because the worker deletes the marked row with it.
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

	// Above reads the row $2 and its ancestors, from the row upwards and at most $3 rows: the ID, the parent's ID or
	// NULL, and whether the row is marked.
	Above string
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
	below := map[string]string{"Height": tree.Height, "HasBelow": tree.HasBelow, "Mark": tree.Mark, "Below": tree.Below,
		"SelectMarked": tree.SelectMarked}
	if spec.ReadOnly {
		for name, text := range below {
			if text != "" {
				return nil, fmt.Errorf("command: the tree of the read-only entity %s has the statement %s; it takes only Above", spec.Name, name)
			}
		}
		below = nil
	} else if tree.MaxDepth < MinTreeDepth || tree.MaxDepth > MaxTreeDepth {
		return nil, fmt.Errorf("command: the MaxDepth of the tree of %s is not %d to %d", spec.Name, MinTreeDepth, MaxTreeDepth)
	}
	if !strings.Contains(tree.Above, "$1") {
		return nil, fmt.Errorf("command: the statement Above of the tree of %s does not take the tenant as $1", spec.Name)
	}
	for name, text := range below {
		if !strings.Contains(text, "$1") {
			return nil, fmt.Errorf("command: the statement %s of the tree of %s does not take the tenant as $1", name, spec.Name)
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
	marked bool
}

// hidden tells that the walk found no row, or found the mark: the row is not there for any caller.
func (p treePath) hidden() bool { return len(p.ids) == 0 || p.marked }

// above walks from the row id up to its root.
func (r *Repository[T]) above(ctx context.Context, id string) (treePath, error) {
	s := r.st
	step := "read the path of " + r.entity.spec.Name
	rows, err := s.query(ctx, r.entity.spec.Tree.Above, s.tenant.ID(), id, treeWalk)
	if err != nil {
		return treePath{}, s.fail(ctx, step, err)
	}
	defer rows.Close()
	var path treePath
	for rows.Next() {
		var row string
		var parent sql.NullString
		var marked bool
		if err := rows.Scan(&row, &parent, &marked); err != nil {
			return treePath{}, s.fail(ctx, step, err)
		}
		path.circle = path.circle || slices.Contains(path.ids, row)
		path.ids = append(path.ids, row)
		path.whole = parent.String == ""
		path.marked = path.marked || marked
	}
	if err := rows.Err(); err != nil {
		return treePath{}, s.fail(ctx, step, err)
	}
	return path, nil
}

// readTree refuses the read by ID of a row below a marked root as a row that is not there (ST-SUP-RP10-LC67). Select
// leaves out the marked row itself, so a row on the top level needs no walk.
func (r *Repository[T]) readTree(ctx context.Context, value T) error {
	parent := r.entity.treeParent(value)
	if parent == "" {
		return nil
	}
	path, err := r.above(ctx, parent)
	if err != nil {
		return err
	}
	if path.hidden() {
		return fmt.Errorf("%w: %s", ErrNotFound, r.entity.spec.Name)
	}
	return nil
}

// checkTreeMove checks, under the lock of the tree and after the decisions, the move of the row id from the parent from
// to the parent to. A caller that may not use the new parent gets the answer of the decision and learns nothing of the
// tree. A row below a marked root does not leave it: it is not there.
func (r *Repository[T]) checkTreeMove(ctx context.Context, id, from, to string) error {
	level := 1
	if from != "" {
		path, err := r.above(ctx, from)
		if err != nil {
			return err
		}
		if path.hidden() {
			return fmt.Errorf("%w: %s", ErrNotFound, r.entity.spec.Name)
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

// checkTreePlace checks the place directly below the row parent for the row id, which was on the level was, or 0 for a
// level that is not known; id is empty for a new row. The rows below id are read only when id gets deeper than it was.
func (r *Repository[T]) checkTreePlace(ctx context.Context, parent, id string, was int) error {
	s, tree := r.st, r.entity.spec.Tree
	path, err := r.above(ctx, parent)
	if err != nil {
		return err
	}
	if path.hidden() {
		return fmt.Errorf("%w: %s", ErrNotFound, r.entity.spec.Name)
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
