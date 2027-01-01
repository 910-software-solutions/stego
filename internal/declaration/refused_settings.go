package declaration

import (
	"fmt"

	"github.com/910-software-solutions/stego/internal/types"
)

// removedEntitySettings are the settings of an entity that only the removed GORM store carried out (ST-SUP-RC20-OC39),
// each with what to do in its place. The types keep them, so that a base declaration that holds one can be read.
var removedEntitySettings = []struct {
	key, instead string
	declared     func(types.Entity) bool
}{
	{"versioned", "each table already has the column version, which each write raises", func(e types.Entity) bool { return e.Versioned }},
	{"generation_fields", "to let a write win only over the state that the client read, give the entity a field generation and its upsert collection concurrency: optimistic", func(e types.Entity) bool { return len(e.GenerationFields) > 0 }},
	{"observations", "store what a worker observes in fields with writable: never, and write them in the worker", func(e types.Entity) bool { return len(e.Observations) > 0 }},
	{"conditions", "store a condition in a field with writable: never, and write it in a worker or a command", func(e types.Entity) bool { return len(e.Conditions) > 0 }},
	{"cleanup_owners", "clean up in a worker, and delete the row last", func(e types.Entity) bool { return len(e.CleanupOwners) > 0 }},
	{"cleanup_targets", "clean up in a worker, and delete the row last", func(e types.Entity) bool { return len(e.CleanupTargets) > 0 }},
}

// removedFieldSettings are the settings of a field that only the removed store carried out.
var removedFieldSettings = []struct {
	key, instead string
	declared     func(types.Field) bool
}{
	{"unique_when_live", "a delete removes the row, so its value is free again, and unique or unique_composite alone gives the same", func(f types.Field) bool { return f.UniqueWhenLive }},
	{"unobserved", "give the field a default", func(f types.Field) bool { return f.Unobserved != nil }},
	{"deleting", "store the state in a field, and write it in a command or a worker", func(f types.Field) bool { return f.Deleting != nil }},
}

// validateRemovedSettings refuses each setting that only the removed store carried out (ST-DECL-INV33,
// ST-DECL-INV34): the runtime data path would drop it in silence.
func validateRemovedSettings(entities []types.Entity) []ValidationError {
	var faults []ValidationError
	refuse := func(path, what, key, instead string) {
		faults = append(faults, ValidationError{Category: "field-type", Rule: "removed-setting", Path: path + "." + key, Found: key,
			Message: fmt.Sprintf("%s declares %s, which STEGO does not carry out: the store that did is removed (ST-SUP-RC20-OC39); remove %s: %s", what, key, key, instead)})
	}
	for i, entity := range entities {
		for _, setting := range removedEntitySettings {
			if setting.declared(entity) {
				refuse(entityPath(i), fmt.Sprintf("entity %q", entity.Name), setting.key, setting.instead)
			}
		}
		for j, field := range entity.Fields {
			for _, setting := range removedFieldSettings {
				if setting.declared(field) {
					refuse(fieldPath(i, j), fmt.Sprintf("entity %q field %q", entity.Name, field.Name), setting.key, setting.instead)
				}
			}
		}
	}
	return faults
}

// validateUnbuiltSettings refuses each setting that the design has and no component carries out yet (ST-DECL-INV132),
// so a service never runs without a part that checking accepted.
func validateUnbuiltSettings(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	refuse := func(category, path, found, message string) {
		faults = append(faults, ValidationError{Category: category, Rule: "unbuilt-setting", Path: path, Found: found, Message: message + " (ST-DECL-INV132)"})
	}
	if len(service.Controllers) > 0 {
		refuse("service", "controllers", service.Controllers[0].Name,
			"the declaration names controllers, and STEGO does not build them yet, so none would run; remove controllers, and for work that repeats declare a worker with a trigger such as every 1m, which runs in each tenant")
	}
	for i, entity := range service.Entities {
		if len(entity.ContextFields) > 0 {
			refuse("authorization", entityPath(i)+".context_fields", entity.ContextFields[0],
				fmt.Sprintf("entity %q names context fields, and STEGO does not pass them to the caveats of the schema yet, so each decision that needs one would fail; remove context_fields, and in the schema use relations with no caveat", entity.Name))
		}
	}
	for i, slot := range service.Slots {
		if slot.AuditAnnotations != nil {
			refuse("slot-binding", slotPath(i)+".audit_annotations", "",
				fmt.Sprintf("the binding on %q at %s gives audit annotations, and STEGO does not write them to the audit row yet; remove audit_annotations, and store a value that the audit must show in a field of the entity, which the audit row holds at the level change", slot.Collection, slot.Slot))
		}
	}
	return faults
}
