package command

import (
	"fmt"
	"strings"
)

// What a guest may do in a command (ST-SUP-RP10-LC78). A guest is no member of the tenant: only a relation on some rows
// let the guest in. An app may leave a step open to each member of a tenant, as with a command that declares no
// permission or an entity with no resource type, and such a step decides nothing. For a guest it would open more than the
// rows that were given, so the runtime refuses it as not found.

// guest reports whether the caller of the command is a guest.
func (s *state) guest() bool { return s.mode == modeCommand && s.principal.IsGuest() }

// wrote reports whether this attempt wrote the row. The first write of a row that the attempt did not create passes
// guestWrite, so for a guest in a command with no permission it is a row that the attempt created, or that its upsert
// decided.
func (s *state) wrote(entity, id string) bool {
	_, ok := s.written[rowKey{entity, id}]
	return ok
}

// decideStored records that the fill decided the permission of its upsert on the stored row, with an allow.
func (s *state) decideStored(entity, id string) {
	if s.storedRows == nil {
		s.storedRows = map[rowKey]bool{}
	}
	s.storedRows[rowKey{entity, id}] = true
}

// guestWrite refuses, as not found, an update, a delete and an effect of a guest on a row, in a command that declares no
// permission: only a row that the attempt created, or one on which it decided the permission of its upsert, passes. In a
// command with a permission, the runtime decides that permission on the row.
func (s *state) guestWrite(entity, id string) error {
	if !s.guest() || s.commandPermission != "" || s.wrote(entity, id) || s.storedRows[rowKey{entity, id}] {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNotFound, entity)
}

// guestDecided reports whether the command of a guest decided on the row what a change of it needs: the permission of the
// command, which each locked read of it decides, or in one that declares none that of its upsert, or whether it created the row. The caller holds the lock of the
// state.
func (s *state) guestDecided(entity, row string) bool {
	return s.commandPermission != "" && s.decidedRow(entity, row) || s.wrote(entity, row) || s.storedRows[rowKey{entity, row}]
}

// guestMove refuses, as not found, an update of a guest that changes a reference through which rights come to the row: the
// one of a child, whose reads and writes are decided on the row that it refers to, and each one that has a relation. The
// guest would else give the row to the people of another row, or keep it after the share of the first one ended.
func (r *Repository[T]) guestMove(from, value T) error {
	if !r.st.guest() {
		return nil
	}
	for _, ref := range r.entity.spec.Parent {
		if (r.isChild() || ref.Relation != "") && !strings.EqualFold(ref.ID(from), ref.ID(value)) {
			return fmt.Errorf("%w: %s", ErrNotFound, r.entity.spec.Name)
		}
	}
	return nil
}

// guestRead refuses, as not found, a read and a list of a guest that decided no permission: the entity has no resource
// type, and the read allowed nothing on a row that it refers to, since allows is still the count of the decisions that
// allowed before the read. The link of an entity passes, by which a generated handler checks the path of a row.
func (r *Repository[T]) guestRead(allows int) error {
	s, e := r.st, r.entity
	if !s.guest() || e.spec.ResourceType != "" || e.spec.Link || s.allows > allows {
		return nil
	}
	return fmt.Errorf("%w: %s", ErrNotFound, e.spec.Name)
}
