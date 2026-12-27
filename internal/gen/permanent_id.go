package gen

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// A field and an entity keep one permanent ID (ST-DECL-INV125): what STEGO stores about one names this ID and never its
// name, which a rename changes. The ID comes from the schema change that added the field or the entity, whose own ID is
// unique and stays in the declaration (ST-DECL-EN21, ST-GEN-INV33), or, for one of the first release, from the name that
// it had then. So each release and each environment gives the same ID with no lookup, and one that takes a name which
// another one had before has an ID of its own, because its own add step brings it.

// origin is where an entity or a field comes from: a schema change, by its ID, or the first release, by its first name.
type origin struct{ kind, value string }

const (
	fromChange = "schema change"
	fromStart  = "first release"
)

// EntityID gives the permanent ID of the entity with the declared name entity, as the steps of history leave it.
func EntityID(changes []types.SchemaChange, history []types.SchemaStep, entity string) string {
	return permanentID("stego-entity-id-v1", entityOrigin(changes, history, entity))
}

// FieldID gives the permanent ID of the field with the declared name field of the entity, as the steps of history leave
// it: the whole history for a field that is there, and the history before its drop for a dropped one.
func FieldID(changes []types.SchemaChange, history []types.SchemaStep, entity, field string) string {
	from := origin{fromStart, ""}
	walkBack(changes, history, entity, func(change types.SchemaChange) bool {
		switch {
		case change.Kind == "rename" && change.Field == field:
			field = change.From
		case (change.Kind == "add" || change.Kind == "require") && change.Field == field:
			from = origin{fromChange, change.ID}
			return false
		case change.Kind == "add" && change.Field == "":
			// The field came with its entity.
			return false
		}
		return true
	})
	if from.kind == fromStart {
		from.value = field
	}
	return permanentID("stego-field-id-v1", entityOrigin(changes, history, entity), from)
}

func entityOrigin(changes []types.SchemaChange, history []types.SchemaStep, entity string) origin {
	out := origin{fromStart, entity}
	walkBack(changes, history, entity, func(change types.SchemaChange) bool {
		if change.Kind == "add" && change.Field == "" {
			out = origin{fromChange, change.ID}
			return false
		}
		return true
	})
	return out
}

// walkBack gives each schema change of the entity to visit at its first step, the last one first, until visit gives
// false.
func walkBack(changes []types.SchemaChange, history []types.SchemaStep, entity string, visit func(types.SchemaChange) bool) {
	for i := len(history) - 1; i >= 0; i-- {
		if slices.ContainsFunc(history[:i], func(s types.SchemaStep) bool { return s.Change == history[i].Change }) {
			continue
		}
		at := slices.IndexFunc(changes, func(c types.SchemaChange) bool { return c.ID == history[i].Change && c.Entity == entity })
		if at >= 0 && !visit(changes[at]) {
			return
		}
	}
}

// StepsBefore gives the steps of the history before the first step of the change, or all of them when it has none.
func StepsBefore(history []types.SchemaStep, change string) []types.SchemaStep {
	if at := slices.IndexFunc(history, func(s types.SchemaStep) bool { return s.Change == change }); at >= 0 {
		return history[:at]
	}
	return history
}

// permanentID gives the UUID of the origins: version 8, from the SHA-256 of the label and each part with its length.
func permanentID(label string, from ...origin) string {
	h := sha256.New()
	for _, o := range append([]origin{{kind: label}}, from...) {
		for _, part := range []string{o.kind, o.value} {
			var size [4]byte
			binary.BigEndian.PutUint32(size[:], uint32(len(part)))
			h.Write(size[:])
			h.Write([]byte(part))
		}
	}
	id := h.Sum(nil)[:16]
	id[6], id[8] = id[6]&0x0f|0x80, id[8]&0x3f|0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

// FileFieldIDs gives a copy of the entities in which each file field has its permanent ID, which the record of each of
// its files names (ST-DECL-INV116). The entities have their stored names (StoredNames).
func FileFieldIDs(entities []types.Entity, changes []types.SchemaChange, history []types.SchemaStep) []types.Entity {
	if !types.HasFiles(entities) {
		return entities
	}
	out := slices.Clone(entities)
	for i, entity := range out {
		steps := history
		if entity.DroppedBy != "" {
			steps = StepsBefore(history, entity.DroppedBy)
		}
		out[i].Fields = slices.Clone(entity.Fields)
		for j, field := range entity.Fields {
			if field.IsFile() {
				out[i].Fields[j].PermanentID = FieldID(changes, steps, entity.Name, field.ColumnName())
			}
		}
	}
	return out
}
