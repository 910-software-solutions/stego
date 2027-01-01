package command

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The end of the time in the trash (ST-SUP-RP10-LC76). Trash.KeepFor after its mark, PurgeTrash deletes a row for good, as
// Repository.Delete does, with all that goes with it. The controller of the service runs it under its lease.

// TrashPurgeWorker is the name of the service account that deletes the rows whose time in the trash has ended: the actor
// of the audit rows, and their action. No declared worker of a service with a trash has this name.
const TrashPurgeWorker = "trash-purge"

const (
	// PurgeLate is the time after the end of a row from which TrashReport names its entity.
	PurgeLate = 24 * time.Hour
	// purgePage is the most rows that one read of the due rows gives, and purgeStepTime the time of one step: the delete of
	// one row, or one step of the rows below it.
	purgePage     = 100
	purgeStepTime = 30 * time.Second
)

// TrashPurge names an entity whose rows PurgeTrash deletes, and the name of the change event of a delete of it, or empty.
type TrashPurge struct {
	Entity  TrashEntity
	Deleted string
}

// TrashEntity is an entity with a Trash that has a KeepFor: an *Entity of any type.
type TrashEntity interface {
	Declared
	trash() *Trash
	purgeRow(ctx context.Context, s *state, id string, before time.Time) (purged bool, err error)
	removeStep(ctx context.Context, s *state, root string, all map[string]TreeEntity) (left bool, err error)
	takesBelow() bool
}

// TrashReport is what one run of PurgeTrash did: how many rows it deleted, without those below them, and the entities
// with a row that is more than PurgeLate past its end, by their names in order.
type TrashReport struct {
	Deleted int64
	Late    []string
}

// Child is a child entity of an entity with a trash: an entity with no resource type, whose rows are in a row of the other
// one. Nobody reaches them while that row is in the trash, so they go with it (ST-SUP-RP10-LC74, ST-SUP-RP10-LC76).
type Child struct {
	Entity ChildEntity
	// Deleted is the name of the change event of a delete of it, or empty.
	Deleted string
}

// ChildEntity is an entity with a Reference.Rows: an *Entity of any type.
type ChildEntity interface {
	Declared
	rowsOf(entity string) []string
	removeRows(ctx context.Context, s *state, rows, of string, budget *treeStep) (empty bool, err error)
}

func (e *Entity[T]) rowsOf(entity string) []string {
	var out []string
	for _, ref := range e.spec.Parent {
		if ref.Entity == entity && ref.Rows != "" {
			out = append(out, ref.Rows)
		}
	}
	return out
}

// removeChildren deletes the rows of each child entity that name the row id, which is in the trash or below a marked root
// (ST-SUP-RP10-LC76), until none is left or the step is full, and reports whether none is left. No budget is no limit. It
// decides nothing, as the trash of the row did not for them.
func (r *Repository[T]) removeChildren(ctx context.Context, id string, budget *treeStep) (bool, error) {
	s := r.st
	for _, child := range s.rt.cfg.Children {
		for _, rows := range child.Entity.rowsOf(r.entity.spec.Name) {
			if name := child.Entity.entityName(); child.Deleted != "" && s.changeEvents[name].Deleted == "" {
				events := maps.Clone(s.changeEvents)
				if events == nil {
					events = map[string]ChangeEvents{}
				}
				of := events[name]
				of.Entity, of.Deleted = name, child.Deleted
				events[name], s.changeEvents = of, events
			}
			if empty, err := child.Entity.removeRows(ctx, s, rows, id, budget); err != nil || !empty {
				return false, err
			}
		}
	}
	return true, nil
}

func (e *Entity[T]) removeRows(ctx context.Context, s *state, statement, of string, budget *treeStep) (bool, error) {
	r := &Repository[T]{st: s, entity: e}
	step := "read the rows of " + e.spec.Name + " in a row"
	for {
		limit := treeStepRows
		if budget != nil {
			if budget.full() {
				return false, nil
			}
			limit -= budget.rows
		}
		var ids []string
		rows, err := s.query(ctx, statement, s.tenant.ID(), of, limit)
		if err != nil {
			return false, s.fail(ctx, step, err)
		}
		for rows.Next() {
			var id string
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return false, s.fail(ctx, step, err)
			}
			ids = append(ids, id)
		}
		if err := errors.Join(rows.Err(), rows.Close()); err != nil {
			return false, s.fail(ctx, step, err)
		}
		for _, id := range ids {
			if budget != nil && budget.full() {
				return false, nil
			}
			if err := r.removeRow(ctx, id); err != nil {
				return false, err
			}
			if budget != nil {
				budget.rows++
			}
		}
		if len(ids) < limit {
			return true, nil
		}
	}
}

// dueRow is a row whose time in the trash has ended.
type dueRow struct {
	id, by string
	at     time.Time
}

// PurgeTrash deletes each row of the entities whose time in the trash has ended, of each tenant of the tenant list of
// schema, a retired one too (ST-SUP-RP10-LC76). Each row goes in a transaction of its own, as Delete deletes it: with its
// files, its relationships, its audit row, its change event and the copies that the runtime keeps of it. The rows below
// a row, in its tree or that follow it, go in the steps of RemoveBelow, whose trees PurgeTrash takes too: through the
// outbox for an active tenant, and here for one that is not active, whose messages no worker runs. It decides nothing: the caller who put the row in the trash held the permission.
// The audit row names the service account TrashPurgeWorker as the actor, and on whose behalf it acts: the subject ID of
// who put the row in the trash, which its state holds too.
//
// The rows of a child entity (Config.Children) go with the row that they name. A row that another row refers to, and a
// row of a tree with rows below it that no delete may take, stays in the trash and is tried again in the next run. So is
// one that another transaction holds. A fault with one row does not keep the others: the error names each entity with one,
// and no value.
func PurgeTrash(ctx context.Context, rt *Runtime, schema string, trees map[string]TreeEntity, purges ...TrashPurge) (TrashReport, error) {
	var report TrashReport
	if rt == nil {
		return report, errors.New("command: PurgeTrash needs the runtime")
	}
	for _, p := range purges {
		if p.Entity == nil || p.Entity.readOnly() || p.Entity.trash() == nil || p.Entity.trash().KeepFor <= 0 {
			return report, errors.New("command: PurgeTrash takes only an entity whose trash has a KeepFor")
		}
	}
	tenants, err := tenant.ListAll(ctx, rt.cfg.DB, schema)
	if err != nil {
		return report, err
	}
	late, failed := map[string]bool{}, map[string]error{}
	for _, t := range tenants {
		active := true
		if rt.cfg.Tenants != nil {
			if active, err = rt.cfg.Tenants.Active(ctx, t); err != nil {
				return report, internalf("the tenant list was not read")
			}
		}
		for _, p := range purges {
			if err := rt.purgeTenant(ctx, t, trees, p, active, &report, late); err != nil && failed[p.Entity.entityName()] == nil {
				failed[p.Entity.entityName()] = fmt.Errorf("command: purge the trash of %s: %w", p.Entity.entityName(), err)
			}
			if err := ctx.Err(); err != nil {
				return report, err
			}
		}
	}
	for name := range late {
		report.Late = append(report.Late, name)
	}
	slices.Sort(report.Late)
	var all []error
	for _, p := range purges {
		if err := failed[p.Entity.entityName()]; err != nil {
			all = append(all, err)
			delete(failed, p.Entity.entityName())
		}
	}
	return report, errors.Join(all...)
}

// purgeTenant deletes the due rows of one entity of the tenant t, page by page, and gives the first fault.
func (rt *Runtime) purgeTenant(ctx context.Context, t tenant.Tenant, trees map[string]TreeEntity, p TrashPurge, active bool, report *TrashReport, late map[string]bool) error {
	var first error
	var after dueRow
	for {
		page, before, err := rt.dueRows(ctx, t, p.Entity.trash(), after)
		if err != nil {
			return errors.Join(first, err)
		}
		for _, row := range page {
			purged, err := rt.purgeOne(ctx, t, trees, p, active, row, before)
			switch {
			case purged:
				report.Deleted++
				continue
			case ctx.Err() != nil:
				return errors.Join(first, ctx.Err())
			case err == nil, errors.Is(err, ErrConflict), errors.Is(err, errReferred), errors.Is(err, ErrInUse), errors.Is(err, ErrTreeNotEmpty):
			case first == nil:
				first = err
			}
			// A row that was restored meanwhile, or that left its tree, gives no error and is not late.
			if err != nil && row.at.Before(before.Add(-PurgeLate)) {
				late[p.Entity.entityName()] = true
			}
		}
		if len(page) < purgePage {
			return first
		}
		after = page[len(page)-1]
	}
}

// dueRows reads the next page of the rows whose time has ended, after the row after, and the time that their marks may
// not be younger than, by the clock of the database, which also set the marks.
func (rt *Runtime) dueRows(ctx context.Context, t tenant.Tenant, trash *Trash, after dueRow) (page []dueRow, before time.Time, err error) {
	ctx, cancel := context.WithTimeout(ctx, purgeStepTime)
	defer cancel()
	tx, err := tenant.Begin(ctx, rt.cfg.DB, t, nil)
	if err != nil {
		return nil, before, unavailablef("the due rows of the trash were not read")
	}
	defer func() { _ = tx.Rollback() }()
	fault := func(err error) error {
		return &internalError{text: fmt.Sprintf("the read of the due rows of the trash failed with SQLSTATE %q", sqlState(err)), statement: true,
			unavailable: statementUnavailable(ctx, err)}
	}
	var now time.Time
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.now()`).Scan(&now); err != nil {
		return nil, before, fault(err)
	}
	before = now.Add(-trash.KeepFor)
	args := []any{t.ID(), before, purgePage, nil, nil}
	if after.id != "" {
		args[3], args[4] = after.at, after.id
	}
	rt.record(trash.Due, args)
	rows, err := tx.QueryContext(ctx, trash.Due, args...)
	if err != nil {
		return nil, before, fault(err)
	}
	defer rows.Close()
	for rows.Next() {
		var row dueRow
		var by sql.NullString
		if err := rows.Scan(&row.id, &row.at, &by); err != nil {
			return nil, before, fault(err)
		}
		row.by = by.String
		page = append(page, row)
	}
	if err := rows.Err(); err != nil {
		return nil, before, fault(err)
	}
	return page, before, nil
}

// purgeOne deletes one due row, and, for a tenant that is not active, the rows below it.
func (rt *Runtime) purgeOne(ctx context.Context, t tenant.Tenant, trees map[string]TreeEntity, p TrashPurge, active bool, row dueRow, before time.Time) (bool, error) {
	var purged bool
	err := rt.purgeStep(ctx, t, nil, p, row, active, func(ctx context.Context, s *state) (err error) {
		purged, err = p.Entity.purgeRow(ctx, s, row.id, before)
		return err
	})
	if err != nil {
		return false, err
	}
	if active || !p.Entity.takesBelow() {
		return purged, nil
	}
	// A run that stopped between the steps finds the row again: it keeps its mark of the trash until the last step.
	for left := true; left; {
		if err := rt.purgeStep(ctx, t, trees, p, row, active, func(ctx context.Context, s *state) (err error) {
			left, err = p.Entity.removeStep(ctx, s, row.id, trees)
			return err
		}); err != nil {
			return purged, err
		}
	}
	return purged, nil
}

// purgeStep runs do in a transaction of the tenant t, as the service account TrashPurgeWorker, with all that a delete
// removes, and commits it. trees are the entities whose rows a step below the row deletes.
func (rt *Runtime) purgeStep(ctx context.Context, t tenant.Tenant, trees map[string]TreeEntity, p TrashPurge, row dueRow, active bool, do func(ctx context.Context, s *state) error) (err error) {
	ctx, cancel := context.WithTimeout(ctx, purgeStepTime)
	defer cancel()
	system, err := authz.System(TrashPurgeWorker)
	if err != nil {
		return internalf("the principal of the purge was not made")
	}
	name := p.Entity.entityName()
	writes, relations, events := map[Declared]bool{p.Entity: true}, p.Entity.relations(), map[string]ChangeEvents{}
	for of, e := range trees {
		if of == name {
			continue
		}
		writes[e], relations = true, append(slices.Clip(relations), e.relations()...)
		if event := e.removalEvent(); event != "" {
			events[of] = ChangeEvents{Entity: of, Deleted: event}
		}
	}
	if p.Deleted != "" {
		events[name] = ChangeEvents{Entity: name, Deleted: p.Deleted}
	}
	recheckSeals(ctx, rt, writes)
	tx, err := tenant.Begin(ctx, rt.cfg.DB, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return unavailablef("the transaction did not begin")
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err := rt.markStep(ctx, tx); err != nil {
		return &conflictError{text: "the writer marker was not set"}
	}
	s := newState(ctx, rt, tx, t, system, modeWorker, TrashPurgeWorker, writes, nil)
	s.purging, s.inline = row.id, !active
	s.onBehalfOf = row.by
	s.request = Request{RequestID: uuid.NewString()}
	s.lockTimeout = DefaultLockTimeout
	s.inbound = func(id string) string { return lengthPrefixed(TrashPurgeWorker, s.request.RequestID, id) }
	s.changeEvents = events
	if err := s.setLockTimeout(ctx); err != nil {
		return s.fail(ctx, "lock timeout", err)
	}
	if err := s.checkIsolation(ctx); err != nil {
		return err
	}
	if s.az, err = rt.cfg.Authz.Bind(tx, t, system, relations); err != nil {
		return internalf("the authorization handle was not bound")
	}
	if err := do(ctx, s); err != nil {
		return err
	}
	if err := s.settleDeletes(ctx); err != nil {
		return err
	}
	return commit(ctx, s)
}

// purgeRow deletes the row id as Delete does, when it still has a mark of the trash that is not younger than before. It
// gives false for a row that was restored or that left its tree since the read of the due rows.
func (e *Entity[T]) purgeRow(ctx context.Context, s *state, id string, before time.Time) (bool, error) {
	r := &Repository[T]{st: s, entity: e, view: Trashed | Archived}
	if e.spec.Tree != nil {
		if err := r.lockTree(ctx, false); err != nil {
			return false, err
		}
	}
	step := "purge " + e.spec.Name
	st := e.statements()
	row, err := s.lockedRow(ctx, step, r.viewText(st.forDelete), s.tenant.ID(), id)
	if err != nil {
		return false, err
	}
	value, meta, err := st.scan(s.opening(row))
	err = scanFailed(err)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, s.failOf(ctx, e, step, err)
	}
	if meta.Marks.Trashed.IsZero() || meta.Marks.Trashed.After(before) {
		return false, nil
	}
	from := view[T]{value: value, meta: meta, entity: e, st: s, lock: lockDelete, ok: true}
	if done, err := r.deleteWithBelow(ctx, from, meta.Marks); err != nil || done {
		return done, err
	}
	if _, err := r.removeChildren(ctx, id, nil); err != nil {
		return false, err
	}
	if err := r.changeOne(ctx, step, e.spec.Delete, meta); err != nil {
		return false, err
	}
	if err := r.deleteFiles(ctx, from); err != nil {
		return false, err
	}
	return true, r.deleted(ctx, value, meta, true)
}
