package command

import (
	"context"
	"fmt"
	"strings"
)

// Follow is a reference by which a row of the entity follows a row of another one (ST-DECL-INV130).
type Follow[T any] struct {
	// Entity is the name of the entity whose row this one follows.
	Entity string
	// ID reads the ID of that row from a value, or empty for a reference that is not set.
	ID func(value T) string
	// Held counts the rows of the IDs $2, a text array, in the tenant $1 that are not removed and that follow no removed
	// row.
	Held string
}

func checkFollows[T any](entity string, follows []Follow[T]) error {
	for _, f := range follows {
		if f.Entity == "" || f.ID == nil || !strings.Contains(f.Held, "$1") || !strings.Contains(f.Held, "$2") {
			return fmt.Errorf("command: a Follow of %s needs the name of the followed entity, the reader of its ID and a statement Held that takes the tenant as $1 and the IDs as $2", entity)
		}
	}
	return nil
}

// checkFollowed refuses, after the statement that wrote the values, a new row that follows a removed row, or one below
// a removed row, as not found (ST-SUP-RP10-LC79). from is the value before an update, whose references that stay need no
// look, or nil for new rows.
//
// The look comes after the write on purpose. The foreign key of the reference holds the followed row FOR KEY SHARE from
// the write on, and a delete marks a row only after it locked it FOR UPDATE, so each waits for the other: a mark that
// committed before is seen here, and one that comes later finds this row in the table. A lock of its own would need the
// privilege to update the followed table, which a worker that writes only this one does not have.
func (r *Repository[T]) checkFollowed(ctx context.Context, from *T, values ...T) error {
	s, e := r.st, r.entity
	for _, f := range e.spec.Follows {
		var ids []string
		seen := map[string]bool{}
		for _, value := range values {
			id := strings.ToLower(f.ID(value))
			if id == "" || seen[id] || (from != nil && strings.EqualFold(f.ID(*from), id)) {
				continue
			}
			seen[id] = true
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			continue
		}
		var held int
		if err := s.queryRow(ctx, f.Held, s.tenant.ID(), ids).Scan(&held); err != nil {
			return s.failOf(ctx, e, "read the rows that "+e.spec.Name+" follows", err)
		}
		if held != len(ids) {
			return s.breakWith(fmt.Errorf("%w: %s", ErrNotFound, f.Entity))
		}
	}
	return nil
}
