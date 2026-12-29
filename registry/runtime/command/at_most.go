package command

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
)

// MaxAtMost is the largest AtMost of a reference.
const MaxAtMost = 10000

// CodeReferenceFull is the fixed code of the refusal of a row that a referenced row has no place for.
const CodeReferenceFull = "reference.full"

// FullError is the refusal of a write that would give a referenced row more rows than the reference allows (AtMost).
// It names the reference and its limit, and no value.
type FullError struct {
	Field string
	Limit int
}

func (e *FullError) Error() string {
	return fmt.Sprintf("command: the reference %s holds at most %d rows for one row", e.Field, e.Limit)
}

// Is makes the refusal match ErrInvalid: a rerun of the call cannot change it, so no attempt and no worker runs the
// fill again.
func (e *FullError) Is(target error) bool { return target == ErrInvalid }

func (e *FullError) outcome() Outcome {
	return Outcome{Status: http.StatusConflict, Code: CodeReferenceFull, Audit: audit.OutcomeFailed, Field: e.Field,
		Reason: fmt.Sprintf("the row that it names has %d of these rows already, which is the most", e.Limit)}
}

// roomLock serializes the writes that add a row to one referenced row until their transactions end. It is a lock of its
// own and no row lock, so a write needs no right on the referenced table, and no other write of that row waits for it.
const roomLock = `SELECT pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.at-most:' || $1, 0))`

// checkAtMost checks the limit of the reference r of an entity.
func checkAtMost[T any](entity string, r Reference[T]) error {
	if r.AtMost == 0 && r.Count == "" {
		return nil
	}
	if r.AtMost < 1 || r.AtMost > MaxAtMost || r.Field == "" || !strings.Contains(r.Count, "$1") || !strings.Contains(r.Count, "$2") || !strings.Contains(r.Count, "$3") {
		return fmt.Errorf("command: the limit of the reference of %s to %s is from 1 to %d, with its Field and a statement Count that takes the tenant, the ID and the limit", entity, r.Entity, MaxAtMost)
	}
	return nil
}

// makeRoom refuses with a *FullError a row that refs would add to a referenced row that has its most rows. Each write
// that adds one takes the lock of the referenced row first and counts after it, so of many writes at the same time only
// those that fit commit. The state keeps the count, so a call that makes many rows counts once: nobody else adds one
// while it holds the lock. A row that the call deleted is seen when the count is full, because it counts again then.
func (r *Repository[T]) makeRoom(ctx context.Context, refs []reference) error {
	s, e := r.st, r.entity
	for _, ref := range refs {
		if ref.atMost == 0 || ref.id == "" {
			continue
		}
		step := "count the rows of " + e.spec.Name
		key := strings.ToLower(e.spec.Name + "\x00" + ref.field + "\x00" + ref.id)
		n, locked := s.rooms[key]
		if !locked {
			if err := s.setLockTimeout(ctx); err != nil {
				return s.fail(ctx, step, err)
			}
			if _, err := s.exec(ctx, roomLock, s.tenant.ID()+"\x01"+strings.ReplaceAll(key, "\x00", "\x01")); err != nil {
				return s.fail(ctx, step, err)
			}
		}
		if !locked || n >= ref.atMost {
			if err := s.queryRow(ctx, ref.count, s.tenant.ID(), ref.id, ref.atMost).Scan(&n); err != nil {
				return s.fail(ctx, step, err)
			}
		}
		if n >= ref.atMost {
			return s.breakWith(&FullError{Field: ref.field, Limit: ref.atMost})
		}
		if s.rooms == nil {
			s.rooms = map[string]int{}
		}
		s.rooms[key] = n + 1
	}
	return nil
}
