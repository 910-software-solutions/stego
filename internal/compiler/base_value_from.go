package compiler

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// ValueFromRule is the rule that a fault of a field whose value_from changes against the base names.
const ValueFromRule = "ST-DECL-INV119"

// valueFromFaults refuses a stored field that gets, loses or changes its value_from (ST-DECL-INV119): the rows that are
// there hold another kind of value, such as the e-mail address that an earlier version of STEGO wrote, and one column
// would hold both for good. The fault says how to add a field beside it, in a release that deletes nothing.
func valueFromFaults(base, head *types.ServiceDeclaration) []BaseFault {
	var faults []BaseFault
	for _, e := range base.Entities {
		at := slices.IndexFunc(head.Entities, func(h types.Entity) bool { return h.Name == e.Name })
		if at < 0 {
			continue
		}
		now := head.Entities[at]
		for _, was := range e.Fields {
			i := slices.IndexFunc(now.Fields, func(f types.Field) bool { return f.Name == was.Name })
			if i < 0 || now.Fields[i].ValueFrom == was.ValueFrom {
				continue
			}
			field := now.Fields[i]
			faults = append(faults, BaseFault{Rule: ValueFromRule, Entity: e.Name, Field: was.Name, Message: valueFromMessage(now.WrittenName(), was, field)})
		}
	}
	return faults
}

func valueFromMessage(entity string, was, now types.Field) string {
	name := now.WrittenName()
	switch {
	case was.ValueFrom == "":
		return fmt.Sprintf("the head gives the field %s.%s value_from: %s, and the rows of the base hold another kind of value in it, such as an e-mail address; no one could tell the two apart. Keep the field with no value_from, with writable: never and default: \"\", so its old values stay, and add a field %s_id with type: string, optional: true and value_from: %s beside it. It is empty on the rows of before (docs/upgrade.md)",
			entity, name, now.ValueFrom, name, now.ValueFrom)
	case now.ValueFrom == "":
		return fmt.Sprintf("the base has value_from: %s on the field %s.%s, and the head does not, so a client could write who made or changed a row, also over the values that are there. Keep value_from, or take the field out with a schema change of the kind drop",
			was.ValueFrom, entity, name)
	}
	return fmt.Sprintf("the field %s.%s has value_from: %s in the base and %s in the head, and its rows hold the value of the first one. Keep it, and add a field with optional: true and value_from: %s beside it",
		entity, name, was.ValueFrom, now.ValueFrom, now.ValueFrom)
}
