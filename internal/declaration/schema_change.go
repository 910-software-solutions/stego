package declaration

import (
	"fmt"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

func schemaChangePath(i int) string { return fmt.Sprintf("schema_changes[%d]", i) }
func schemaStepPath(i int) string   { return fmt.Sprintf("schema_history[%d]", i) }

// schemaChangeKinds are the kinds of schema change, in the order the specification gives them.
var schemaChangeKinds = []string{"add", "retype", "require", "drop", "unique", "relax", "within", "seal", "relate", "index", "tree", "follows", "unfollows", "trash", "archive", "untrash", "unarchive"}

// backfillKinds are the kinds of schema change whose expand step starts a backfill, which runs only in controller
// mode.
var backfillKinds = map[string]bool{"retype": true, "require": true, "unique": true, "seal": true}

// maxOpenSchemaChanges is the most schema changes that may be open at one time, because the backfill observations
// carry the change as an enum (ST-SUP-RP12-LC23).
const maxOpenSchemaChanges = 127

// schemaValue says whether a kind of schema change takes a value, and whether it needs it.
type schemaValue int

const (
	valueRefused schemaValue = iota
	valueOptional
	valueRequired
)

// schemaValues gives, for each value of a schema change, what each kind takes (ST-DECL-INV57). Field is optional
// for add and drop, which may change a whole entity, and the four kinds of a mark take only the entity. A relax names its field and gives the field before the change
// as its Definition (decision on finding F12, owner, 2026-11-13).
var schemaValues = map[string]map[string]schemaValue{
	"field":              {"add": valueOptional, "retype": valueRequired, "require": valueRequired, "drop": valueOptional, "unique": valueRequired, "relax": valueRequired, "within": valueRequired, "seal": valueRequired, "index": valueRequired, "tree": valueRequired, "follows": valueRequired, "unfollows": valueRequired},
	"from":               {"retype": valueRequired, "seal": valueOptional},
	"conversion":         {"retype": valueRequired},
	"inverse_conversion": {"retype": valueRequired},
	"fill_value":         {"require": valueRequired, "retype": valueOptional, "drop": valueOptional},
	"definition":         {"drop": valueRequired, "retype": valueOptional, "relax": valueRequired},
	"relation":           {"relate": valueRequired},
}

func schemaValueOf(change types.SchemaChange, value string) bool {
	switch value {
	case "field":
		return change.Field != ""
	case "from":
		return change.From != ""
	case "conversion":
		return change.Conversion != ""
	case "inverse_conversion":
		return change.InverseConversion != ""
	case "fill_value":
		return change.FillValue != nil
	case "definition":
		return change.Definition != ""
	case "relation":
		return change.Relation != ""
	}
	return false
}

// validateSchemaChangeKind checks that each schema change has an ID in lower kebab case that is unique in the
// declaration, a known kind, and only the values its kind takes, with each value it needs (ST-DECL-INV57).
func validateSchemaChangeKind(changes []types.SchemaChange) []ValidationError {
	var faults []ValidationError
	seen := map[string]bool{}
	for i, change := range changes {
		path := schemaChangePath(i)
		switch {
		case !kebabName.MatchString(change.ID):
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + ".id", Found: change.ID, Message: fmt.Sprintf("the schema change ID %q must match %s: lower kebab case", change.ID, kebabName)})
		case seen[change.ID]:
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + ".id", Found: change.ID, Message: fmt.Sprintf("the schema change ID %q is used twice; no change can use the ID of another", change.ID)})
		}
		seen[change.ID] = true
		if !contains(schemaChangeKinds, change.Kind) {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + ".kind", Found: change.Kind, Allowed: schemaChangeKinds, Message: fmt.Sprintf("schema change %q has the kind %q; its kind must be add, retype, require, drop, unique, relax, within, seal, relate, index, tree, follows, unfollows, trash, archive, untrash or unarchive%s", change.ID, change.Kind, newNameHint(change))})
			continue
		}
		for _, value := range []string{"field", "from", "conversion", "inverse_conversion", "fill_value", "definition", "relation"} {
			takes, has := schemaValues[value][change.Kind], schemaValueOf(change, value)
			if change.Kind == "drop" && change.Field == "" && (value == "definition" || value == "fill_value") {
				// A drop of a whole entity takes no Definition and no fill value: the entity stays declared with
				// dropped_by (ST-DECL-INV57, ST-GEN-Q47).
				if has {
					faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + "." + value, Found: schemaValueText(change, value), Message: fmt.Sprintf("schema change %q drops the whole entity %s, which takes no %s: the entity stays declared with dropped_by: %s; remove the %s", change.ID, change.Entity, value, change.ID, value)})
				}
				continue
			}
			switch {
			case takes == valueRequired && !has:
				faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + "." + value, Message: fmt.Sprintf("schema change %q of kind %s has no %s; a %s needs it", change.ID, change.Kind, value, change.Kind)})
			case takes == valueRefused && has:
				faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-kind", Path: path + "." + value, Found: schemaValueText(change, value), Message: fmt.Sprintf("schema change %q of kind %s has a %s, which a %s does not take; remove it", change.ID, change.Kind, value, change.Kind)})
			}
		}
	}
	return faults
}

// newNameHint tells the author of a change of kind rename, which is no kind, how a field gets a new name: its present
// name becomes its permanent ID, and nothing that is stored changes (ST-DECL-INV125). It gives empty text for each
// other kind.
func newNameHint(change types.SchemaChange) string {
	if change.Kind != "rename" {
		return ""
	}
	present := change.From
	if present == "" {
		present = "<its present name>"
	}
	return fmt.Sprintf(". A new name needs no schema change: remove this change and its steps, and write the new name and id: %s on the line of the field; a field that has an id keeps that id", present)
}

func schemaValueText(change types.SchemaChange, value string) string {
	switch value {
	case "field":
		return change.Field
	case "from":
		return change.From
	case "conversion":
		return change.Conversion
	case "inverse_conversion":
		return change.InverseConversion
	case "fill_value":
		return fmt.Sprint(change.FillValue)
	case "relation":
		return change.Relation
	}
	return change.Definition
}

func findEntity(entities []types.Entity, name string) (types.Entity, bool) {
	for _, entity := range entities {
		if entity.Name == name {
			return entity, true
		}
	}
	return types.Entity{}, false
}

func findField(entity types.Entity, name string) (types.Field, bool) {
	for _, field := range entity.Fields {
		if field.Name == name {
			return field, true
		}
	}
	return types.Field{}, false
}

// firstSteps gives the position in the schema history of the first step of each schema change.
func firstSteps(history []types.SchemaStep) map[string]int {
	first := map[string]int{}
	for i, step := range history {
		if _, seen := first[step.Change]; !seen {
			first[step.Change] = i
		}
	}
	return first
}

// fieldShape gives the type and the constraints of a field as text, for a fault that names the shape of a field at
// a step.
func fieldShape(field types.Field) string {
	items := []string{string(field.Type)}
	if field.MinLength != nil {
		items = append(items, fmt.Sprintf("min_length %d", *field.MinLength))
	}
	if field.MaxLength != nil {
		items = append(items, fmt.Sprintf("max_length %d", *field.MaxLength))
	}
	if field.Min != nil {
		items = append(items, fmt.Sprintf("min %v", *field.Min))
	}
	if field.Max != nil {
		items = append(items, fmt.Sprintf("max %v", *field.Max))
	}
	if len(field.Values) > 0 {
		items = append(items, "values "+strings.Join(field.Values, " "))
	}
	if field.Optional {
		items = append(items, "optional")
	}
	if field.Default != nil {
		items = append(items, fmt.Sprintf("default %v", field.Default))
	}
	if field.Pattern != "" {
		items = append(items, "pattern "+field.Pattern)
	}
	return strings.Join(items, ", ")
}

// stepShape is the shape of an entity as the step of one schema change leaves it.
type stepShape struct {
	// entity is the entity after the step; declared is false when the entity does not exist after it.
	entity   types.Entity
	declared bool
	// later is true when a schema change on the entity has its step after the step of the change, so that the
	// shape after the step is not the shape that the declaration declares.
	later bool
	// step is the path of the first step of the change, empty when it has no step.
	step string
	// reason is why a later schema change cannot be undone, and so why the shape is not known; empty when it is.
	reason string
}

// field gives the field of the entity after the step, by its name at that step.
func (s stepShape) field(name string) (types.Field, bool) {
	if !s.declared {
		return types.Field{}, false
	}
	return findField(s.entity, name)
}

// of names, for a fault, the shape of the field after the step when a later step changes the entity, or gives
// empty.
func (s stepShape) of(entity string, field types.Field) string {
	if !s.later {
		return ""
	}
	return fmt.Sprintf(" (the field after the step %s is %s.%s: %s, with each later step undone)", s.step, entity, field.Name, fieldShape(field))
}

// shapeAtStep gives the entity of a schema change as the change's own step leaves it: the entity that the
// declaration declares, with each schema change on the entity whose first step comes after the first step of the
// change undone, the last first, as gen.Context.AtSchemaStep undoes them (decision on ST-DECL-Q17 (a), orchestrator
// under the owner's delegation, 2026-11-14). So each change is checked against the shape of its field at its own
// step, and a chain such as a retype from A to B and then a retype from B to C is checked step by step. An add or a
// require is undone by removing its field, or its entity; a retype by
// giving the field its type and constraints before the change (gen.RetypeField); a relax by giving the field what it
// was before the change (types.SchemaChange.RelaxedFrom); and a drop of a field by giving the entity the field of
// its Definition. A unique, a tree, a follows and an unfollows change no field. A change of a mark is undone by
// giving the entity its setting before the change. A change with no step is checked against the declared shape, and is
// not undone. When a later change cannot be undone, the reason names it, its step and the shape of the field after
// that step; that later change is also refused by its own check.
func shapeAtStep(service *types.ServiceDeclaration, change types.SchemaChange) stepShape {
	entity, declared := findEntity(service.Entities, change.Entity)
	if !declared && !(change.Kind == "drop" && change.Field == "") {
		// An entity that a drop removes stays declared with dropped_by, as it was before the drop (ST-GEN-Q47).
		entity, declared = findEntity(service.DroppedEntities, change.Entity)
	}
	shape := stepShape{declared: declared}
	if declared {
		entity.Fields = append([]types.Field(nil), entity.Fields...)
		shape.entity = entity
	}
	first := firstSteps(service.SchemaHistory)
	at, stepped := first[change.ID]
	if !stepped {
		return shape
	}
	shape.step = schemaStepPath(at)
	var later []types.SchemaChange
	for _, other := range service.SchemaChanges {
		if position, ok := first[other.ID]; ok && other.Entity == change.Entity && position > at && other.Kind != "unique" && other.Kind != "within" && other.Kind != "relate" && other.Kind != "index" && other.Kind != "tree" && other.Kind != types.FollowsKind && other.Kind != types.UnfollowsKind {
			later = append(later, other)
		}
	}
	slices.SortFunc(later, func(a, b types.SchemaChange) int { return first[b.ID] - first[a.ID] })
	for _, other := range later {
		shape.later = true
		if !shape.declared {
			// An entity that a later step drops whole is not built again from its Definition here, and a change on an
			// entity that the shape does not have is refused by its own check.
			return shape
		}
		fields := shape.entity.Fields
		found := slices.IndexFunc(fields, func(f types.Field) bool { return f.Name == other.Field })
		cannot := func(message string) stepShape {
			shape.reason = fmt.Sprintf("the later %s %q at %s cannot be undone: %s", other.Kind, other.ID, schemaStepPath(first[other.ID]), message)
			return shape
		}
		// A retype and a relax need their field: one with no field cannot be undone, and its own check
		// (ST-DECL-INV57) refuses it (security review of PR #372, M1). The index of a field is never read when the
		// shape has no such field.
		if other.Field == "" && (other.Kind == "retype" || other.Kind == "relax") {
			return cannot("it names no field")
		}
		if found < 0 && other.Field != "" && other.Kind != "drop" {
			return cannot(fmt.Sprintf("the entity %s after that step has no field %s", other.Entity, other.Field))
		}
		switch other.Kind {
		case "trash", "untrash", "archive", "unarchive":
			withMark(&shape.entity, other, false)
		case "add", "require":
			if other.Field == "" {
				shape.declared = false
				continue
			}
			shape.entity.Fields = slices.Delete(fields, found, found+1)
		case "retype":
			before := gen.RetypeField(other)
			before.Name, before.Optional, before.Sensitivity = fields[found].Name, fields[found].Optional, fields[found].Sensitivity
			if other.Definition == "" {
				before.Default = nil
			}
			fields[found] = before
		case "relax":
			before, reason := other.RelaxedFrom(fields[found])
			if reason != "" {
				return cannot(fmt.Sprintf("it does not relax the field %s.%s after that step, %s: %s", other.Entity, other.Field, fieldShape(fields[found]), reason))
			}
			fields[found] = before
		case "seal":
			// A seal is undone by giving the field its sensitivity before the change (ST-DECL-INV102).
			if found >= 0 {
				fields[found].Sensitivity, fields[found].CompareOnly = other.From, false
			}
		case "drop":
			// A drop is undone as gen.Context.AtSchemaStep undoes it: a drop of an entity by the entity that the
			// declaration keeps with dropped_by, which the shape is already, and a drop of a field by giving the
			// entity back the field of its Definition in its place (security review of PR #372, L2).
			if other.Field == "" {
				continue
			}
			if found >= 0 {
				return cannot(fmt.Sprintf("the entity %s after that step still has the field %s", other.Entity, other.Field))
			}
			dropped, reason := gen.DropDefinition(other.Definition)
			if reason != "" {
				return cannot(fmt.Sprintf("its definition %q cannot be read: %s", other.Definition, reason))
			}
			dropped.Field.Name = other.Field
			place := 0
			if !dropped.First {
				after := slices.IndexFunc(fields, func(f types.Field) bool { return f.Name == dropped.After })
				if after < 0 {
					return cannot(fmt.Sprintf("its definition puts the field after %s, which the entity %s after that step does not have", dropped.After, other.Entity))
				}
				place = after + 1
			}
			shape.entity.Fields = slices.Insert(fields, place, dropped.Field)
		default:
			return cannot("its kind is not one that checking knows")
		}
	}
	return shape
}

// FieldAtStep gives the field of a schema change as the change's own step leaves it (shapeAtStep): the declared
// field with each later schema change on its entity undone. It tells false when the field does not exist after the
// step, and gives the reason when a later change cannot be undone.
func FieldAtStep(service *types.ServiceDeclaration, change types.SchemaChange) (types.Field, bool, string) {
	shape := shapeAtStep(service, change)
	if shape.reason != "" {
		return types.Field{}, false, shape.reason
	}
	field, found := shape.field(change.Field)
	return field, found, ""
}

// fixedColumns are the columns that the database component adds to each table itself (postgresadapter tables.go):
// the key, the times of the row, its version and its authorization token.
var fixedColumns = map[string]bool{"id": true, "created_time": true, "updated_time": true, "version": true, "authz_token": true}

// validateSchemaChangeEntity checks that the entity and the field of each schema change agree with the declaration
// (ST-DECL-INV58), as the change's own step leaves the entity (shapeAtStep, decision on ST-DECL-Q17 (a)): for add,
// retype and require the entity declares the field, for retype From is not the type of the field, for drop it does not
// declare the field, a drop with no field names an entity that the declaration does not declare, and for unique the
// field names a declared invariant of kind unique on the entity. A change whose shape is not known, because a later
// change cannot be undone, is not checked here: the check of the later change refuses it.
func validateSchemaChangeEntity(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for i, change := range service.SchemaChanges {
		path := schemaChangePath(i)
		shape := shapeAtStep(service, change)
		after := ""
		if shape.later {
			after = fmt.Sprintf(" after its step %s, with each later step undone", shape.step)
			if field, found := shape.field(change.Field); found {
				after = fmt.Sprintf(" after its step %s (%s.%s: %s, with each later step undone)", shape.step, change.Entity, field.Name, fieldShape(field))
			}
		}
		fault := func(where, message string) {
			found, on := change.Entity+"."+change.Field, fmt.Sprintf(" and the field %q", change.Field)
			if _, _, marks := change.Mark(); marks {
				found, on = change.Entity, "" // It names no field.
			}
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-entity", Path: path + where, Found: found, Message: fmt.Sprintf("schema change %q on the entity %q%s%s: %s%s", change.ID, change.Entity, on, after, message, identityHint(service, change))})
		}
		if shape.reason != "" {
			continue
		}
		if change.Kind != "unique" && change.Kind != "within" && change.Kind != "relate" {
			// A column that STEGO adds to each table itself is no declared field, and no schema change may name it
			// (security review of PR #423, L1).
			if name := change.Field; name != "" && (fixedColumns[name] || (service.Tenancy != nil && name == service.Tenancy.Key)) {
				fault(".field", fmt.Sprintf("the name %s is a column that STEGO adds to each table itself (the key, the tenant column, the times, the version or the authorization token); a schema change names only a declared field", name))
			}
			if change.Field == types.TreeRemovedColumn && shape.entity.Tree != nil {
				fault(".field", fmt.Sprintf("the name %s is a column that STEGO adds to the table of a tree itself; a schema change names only a declared field", change.Field))
			}
			if change.Field != "" && slices.Contains(addedMarkColumns(shape.entity), change.Field) {
				fault(".field", fmt.Sprintf("the name %s is a column that STEGO adds to the table of an entity with trash or archive itself; a schema change names only a declared field", change.Field))
			}
		}
		entity, declared := shape.entity, shape.declared
		if change.Kind == "drop" && change.Field == "" {
			// The entity that a drop removes stays declared, with dropped_by naming the drop (ST-DECL-INV58,
			// ST-GEN-Q47).
			dropped, kept := findEntity(service.DroppedEntities, change.Entity)
			switch {
			case declared:
				fault(".entity", fmt.Sprintf("the declaration still declares the entity that the change drops as a live entity; keep it as it is and add dropped_by: %s to it", change.ID))
			case !kept:
				fault(".entity", fmt.Sprintf("the declaration declares no entity %s with dropped_by: %s; the entity that a drop removes stays declared as it was, with dropped_by naming the drop", change.Entity, change.ID))
			case dropped.DroppedBy != change.ID:
				fault(".entity", fmt.Sprintf("the entity %s names the drop %q in dropped_by, not this drop", change.Entity, dropped.DroppedBy))
			}
			continue
		}
		if !declared {
			if contains(schemaChangeKinds, change.Kind) {
				fault(".entity", "the declaration declares no such entity")
			}
			continue
		}
		_, hasField := findField(entity, change.Field)
		switch change.Kind {
		case "add":
			if change.Field != "" && !hasField {
				fault(".field", "the entity does not declare the field that the change adds")
			}
		case "retype", "require", "relax":
			if !hasField {
				fault(".field", fmt.Sprintf("the entity does not declare the field, which a %s names by its id", change.Kind))
			}
			if field, _ := findField(entity, change.Field); change.Kind == "retype" && hasField && change.From == string(field.Type) {
				fault(".from", fmt.Sprintf("the retype is from %s, the type that the field has now; a retype changes the type, so name the type before the change", change.From))
			}
		case "drop":
			if hasField {
				fault(".field", "the entity still declares the field that the change drops; remove the field")
			}
		case "seal":
			// A seal moves a readable secret field out of its clear column (ST-DECL-INV102).
			switch field, _ := findField(entity, change.Field); {
			case !hasField:
				fault(".field", "the entity does not declare the field that the seal moves to its sealed column")
			case !field.Secret() || field.CompareOnly:
				fault(".field", "the field is not a readable secret; a seal moves a field of sensitivity secret that is not compare_only, which the base stores in clear")
			}
		case "relate":
			// A relate gives each row the tuple of a relation that the runtime writes for the rows of the entity: the
			// tenant relation, the relation of a relationship whose subject is a field, or the relation of a reference
			// (decision ST-SUP-Q212 (a)).
			if reason := relateFault(service, entity, change.Relation); reason != "" {
				fault(".relation", reason)
			}
		case "index":
			// An index gives a string field in the search of a listed entity its prefix index (ST-DECL-INV58,
			// ST-SUP-RC01-OC55; decision on the security review sec-73, M1).
			if reason := indexFault(service, entity, change); reason != "" {
				fault(".field", reason)
			}
		case "tree":
			// A tree gives the table of an entity with rows the column and the index of its tree, and the composite key of
			// its parent when that declares within (ST-SUP-RC01-OC59).
			if reason := treeChangeFault(service, change); reason != "" {
				fault(".field", reason)
			}
		case "trash", "archive", "untrash", "unarchive":
			// A change of a mark gives the table of an entity with rows the columns and the indexes of the mark, or takes
			// them away (ST-SUP-RC01-OC60).
			if reason := markChangeFault(service, entity, change); reason != "" {
				fault(".entity", reason)
			}
		case types.FollowsKind, types.UnfollowsKind:
			// A follows gives the table of the referenced entity the mark of its removed rows, and an unfollows takes follows
			// off the reference again (ST-DECL-INV130).
			if reason := followsChangeFault(service, change); reason != "" {
				fault(".field", reason)
			}
		case "within":
			// The reference of a within holds its key within a field (ST-DECL-INV58, ST-DECL-Q42).
			switch field, _ := findField(entity, change.Field); {
			case !hasField || field.Type != types.FieldTypeRef:
				fault(".field", "the entity does not declare the reference whose key a within adds")
			case entity.References[change.Field].WithinField() == "":
				fault(".field", "the reference declares no within or within: none; a within change adds the key of a reference that declares within a field")
			}
		case "unique":
			found := false
			for _, invariant := range service.Invariants {
				if invariant.Name == change.Field && invariant.Kind == "unique" && invariant.On == change.Entity {
					found = true
				}
			}
			// A unique of a field names a field of the entity that is unique or in a unique_composite (ST-DECL-INV58,
			// ST-GEN-Q48).
			field, _ := findField(entity, change.Field)
			switch {
			case found && hasField:
				fault(".field", "the field names both a field of the entity and a declared invariant of kind unique on it; give the invariant a name that is not the name of a field")
			case hasField && !field.Unique && len(field.UniqueComposite) == 0:
				fault(".field", "the field is not unique and is in no unique_composite; a unique of a field names a field that is unique: true or in a unique_composite")
			case !found && !hasField:
				fault(".field", "the field names no declared invariant of kind unique on the entity and no field of the entity")
			}
		}
	}
	return faults
}

// treeChangeFault gives why the tree change names no tree that a step can add, or empty: its entity declares a tree
// whose parent is the field of the change, one change adds it, and the change that adds the parent has its step before
// it. A within change of the parent comes only after it: the step of the tree adds the key of a parent that has within.
func treeChangeFault(service *types.ServiceDeclaration, change types.SchemaChange) string {
	entity, _ := findEntity(service.Entities, change.Entity)
	if entity.Tree == nil || entity.Tree.Parent != change.Field {
		return "the entity declares no tree with this parent; a tree change names the parent of the tree that the entity declares"
	}
	first := firstSteps(service.SchemaHistory)
	for _, other := range service.SchemaChanges {
		if other.ID == change.ID || other.Entity != change.Entity {
			continue
		}
		switch {
		case other.Kind == "tree":
			return fmt.Sprintf("the schema change %q makes the entity a tree too; keep the first one", other.ID)
		case other.Kind == "within" && other.Field == change.Field && first[other.ID] < first[change.ID]:
			return fmt.Sprintf("the schema change %q adds the key of the parent, which only the parent of a tree has; remove that change, because the step of the tree adds the key too", other.ID)
		case other.Kind == "add" && other.Field == change.Field && first[other.ID] > first[change.ID]:
			return fmt.Sprintf("the schema change %q adds the parent in a later step; put its step before the step of the tree", other.ID)
		}
	}
	return ""
}

// markChangeFault gives why the change of a mark cannot be carried out on the entity, given as the step of the change
// leaves it, or empty (ST-SUP-RC01-OC60): the entity has the setting after a trash or an archive and not after an
// untrash or an unarchive, the changes of one mark take turns, and each one is finished before the next one starts.
func markChangeFault(service *types.ServiceDeclaration, entity types.Entity, change types.SchemaChange) string {
	mark, gives, _ := change.Mark()
	first, phases := firstSteps(service.SchemaHistory), schemaPhases(service.SchemaHistory)
	at, stepped := first[change.ID]
	var before *types.SchemaChange
	for i, other := range service.SchemaChanges {
		position, otherStepped := first[other.ID]
		if other.ID == change.ID || other.Entity != change.Entity || !stepped || !otherStepped {
			continue
		}
		if of, _, ok := other.Mark(); ok && of == mark && position < at && (before == nil || position > first[before.ID]) {
			before = &service.SchemaChanges[i]
		}
	}
	if before != nil {
		_, gave, _ := before.Mark()
		switch {
		case gave == gives && gives:
			return fmt.Sprintf("the schema change %q gives the entity %s already; keep the first one", before.ID, mark)
		case gave == gives:
			return fmt.Sprintf("the schema change %q takes %s from the entity already; keep the first one", before.ID, mark)
		case before.Kind != "archive" && (len(phases[before.ID]) < 2 || slices.Index(service.SchemaHistory, types.SchemaStep{Change: before.ID, Phase: "contract"}) > at):
			return fmt.Sprintf("the schema change %q of the same mark is not finished; put its contract step in a release before the expand step of this change", before.ID)
		}
	}
	switch has := entity.HasMark(mark); {
	case gives && !has:
		return fmt.Sprintf("the entity does not declare %s; a change of the kind %s names an entity that declares it, so declare it, or remove the change", mark, change.Kind)
	case !gives && has:
		return fmt.Sprintf("the entity still declares %s; a change of the kind %s takes it away, so remove %s from the entity with its operations and its permissions, or remove the change", mark, change.Kind, mark)
	}
	return ""
}

// withMark gives the entity the setting of the change of a mark, or takes it away, as the entity is after the change,
// or before it when after is false. keep_for is not in the table, so the trash that an untrash took has none here.
func withMark(entity *types.Entity, change types.SchemaChange, after bool) {
	mark, gives, _ := change.Mark()
	has := gives == after
	switch {
	case mark == types.OpArchive:
		entity.Archive = has
	case !has:
		entity.Trash = nil
	case entity.Trash == nil:
		entity.Trash = &types.Trash{}
	}
}

// followsChangeFault gives why the follows or unfollows change does not agree with its reference, or empty. The changes of
// one reference take turns, each after the last step of the one before, and the declaration has follows: true as the last
// one leaves it: an unfollows takes it off at its contract step (ST-DECL-INV130).
func followsChangeFault(service *types.ServiceDeclaration, change types.SchemaChange) string {
	entity, kept := findEntity(service.Entities, change.Entity)
	if !kept {
		entity, _ = findEntity(service.DroppedEntities, change.Entity)
	}
	declared := entity.References[change.Field].Follows
	first, phases := firstSteps(service.SchemaHistory), schemaPhases(service.SchemaHistory)
	if field, ok := findField(entity, change.Field); !ok || field.Type != types.FieldTypeRef {
		return fmt.Sprintf("the entity declares no reference of this name; a change of kind %s names a reference", change.Kind)
	}
	var turns []types.SchemaChange
	for _, other := range service.SchemaChanges {
		if other.Entity != change.Entity {
			continue
		}
		switch {
		case (other.Kind == types.FollowsKind || other.Kind == types.UnfollowsKind) && other.Field == change.Field:
			turns = append(turns, other)
		case other.Kind == "add" && other.Field == change.Field && first[other.ID] > first[change.ID]:
			return fmt.Sprintf("the schema change %q adds the reference in a later step; an add step gives a reference its follows too, so remove this change", other.ID)
		}
	}
	slices.SortStableFunc(turns, func(a, b types.SchemaChange) int { return first[a.ID] - first[b.ID] })
	at := slices.IndexFunc(turns, func(c types.SchemaChange) bool { return c.ID == change.ID })
	if at > 0 {
		before := turns[at-1]
		switch {
		case before.Kind == change.Kind:
			return fmt.Sprintf("the schema change %q names the same reference; keep the first one", before.ID)
		case before.Kind == types.UnfollowsKind && !slices.Contains(service.SchemaHistory[:first[change.ID]], types.SchemaStep{Change: before.ID, Phase: "contract"}):
			return fmt.Sprintf("the schema change %q still takes follows off the reference; put its contract step before this one, in a release of its own", before.ID)
		}
	}
	if at != len(turns)-1 {
		return ""
	}
	switch ended := change.Kind == types.UnfollowsKind && slices.Contains(phases[change.ID], "contract"); {
	case ended && declared:
		return "the change has its contract step, and the reference still declares follows: true; remove follows from it"
	case !ended && !declared && change.Kind == types.UnfollowsKind:
		return "the reference declares no follows: true, which it keeps until the release with the contract step; put follows: true back, or add the contract step when the release with the expand step runs"
	case !ended && !declared:
		return "the entity declares no reference of this name with follows: true; a follows change names a reference that gets follows: true"
	}
	return ""
}

// indexFault gives why the index change names no field that a prefix index serves, or empty: the field of the change
// at its step is a public string field in the search (not out of it, types.Field.Unsearched) of an entity that a
// collection lists, and no index change before it names it (ST-DECL-INV58, ST-SUP-RC01-OC55; decision on the security
// review sec-73, M1).
func indexFault(service *types.ServiceDeclaration, entity types.Entity, change types.SchemaChange) string {
	field, found := findField(entity, change.Field)
	switch {
	case !found:
		return "the entity does not declare the field whose prefix index an index change builds"
	case field.Type != types.FieldTypeString || !field.Public() || field.Unsearched():
		return "the field is not a public string field in the search; an index change builds the prefix index of such a field, which a list searches by field ^= 'text'"
	case !slices.ContainsFunc(service.Collections, func(c types.Collection) bool { return c.Entity == entity.Name && c.Lists() }):
		return "no collection lists the entity, so no list searches the field; an index change builds the prefix index of a field of a listed entity"
	}
	// The first index change of the field builds its index, and each later one is refused.
	for _, other := range service.SchemaChanges {
		if other.ID == change.ID {
			break
		}
		if other.Kind == "index" && other.Entity == change.Entity && other.Field == change.Field {
			return fmt.Sprintf("the index change %q names the field before it; one index change builds its prefix index", other.ID)
		}
	}
	return ""
}

// validateDroppedEntities checks that each entity with dropped_by names a schema change of kind drop with no field
// on that entity, and that the drop has a step: the entity stays declared only to give back the stored shape before
// its drop (ST-DECL-INV58, ST-GEN-Q47). Every other part of the declaration names only live entities, which the
// checks of each part hold, as the declaration keeps a dropped entity apart from its entities.
func validateDroppedEntities(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	first := firstSteps(service.SchemaHistory)
	for _, entity := range service.DroppedEntities {
		at := slices.IndexFunc(service.SchemaChanges, func(c types.SchemaChange) bool { return c.ID == entity.DroppedBy })
		fault := func(message string) {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-entity", Path: "entities." + entity.Name + ".dropped_by", Found: entity.DroppedBy, Message: fmt.Sprintf("the entity %s is dropped by %q: %s", entity.Name, entity.DroppedBy, message)})
		}
		switch {
		case at < 0:
			fault("schema_changes declares no such change; declare a drop with no field of the entity, or remove dropped_by")
		case service.SchemaChanges[at].Kind != "drop" || service.SchemaChanges[at].Field != "" || service.SchemaChanges[at].Entity != entity.Name:
			fault(fmt.Sprintf("the change is not a drop with no field of %s; dropped_by names the drop that removes the whole entity", entity.Name))
		default:
			if _, stepped := first[entity.DroppedBy]; !stepped {
				fault("the drop has no step in schema_history; give it its expand step")
			}
		}
	}
	return faults
}

// schemaPhases gives the phases of each schema change in the order of the schema history.
func schemaPhases(steps []types.SchemaStep) map[string][]string {
	phases := map[string][]string{}
	for _, step := range steps {
		phases[step.Change] = append(phases[step.Change], step.Phase)
	}
	return phases
}

// openSchemaChanges gives the schema changes whose last step is expand, in the order of the declaration. A relax
// finishes at its expand step, in place, so it is never open, and neither is a within or a unique of a field (decision on finding F12, owner, 2026-11-13).
// An archive only adds, so it finishes there too, and a trash is open until its contract step drops the unique indexes
// that count a row in the trash (ST-SUP-RC01-OC60).
// A relax with the item searchable is open after its expand step, as its contract step drops the search index of the
// field (ST-SUP-RC01-OC53; security review of PR #22, M2).
func openSchemaChanges(service *types.ServiceDeclaration) []types.SchemaChange {
	phases := schemaPhases(service.SchemaHistory)
	var open []types.SchemaChange
	for _, change := range service.SchemaChanges {
		// A unique of a field finishes at its expand step too, which builds its unique index (ST-GEN-Q48).
		if (change.Kind == "relax" && !change.RelaxesSearch()) || change.Kind == "within" || change.Kind == "relate" || change.Kind == "index" || change.Kind == "tree" || change.Kind == "follows" || change.Kind == "archive" || change.UniqueOfField(service.Entities) {
			continue
		}
		if steps := phases[change.ID]; len(steps) > 0 && steps[len(steps)-1] == "expand" {
			open = append(open, change)
		}
	}
	return open
}

// validateSchemaSteps checks that the schema history moves each change in order (ST-DECL-INV59): each step names a
// declared change, each change has exactly one expand step and at most one contract step after it, a change of kind
// add has no contract step, and no change has no step.
func validateSchemaSteps(service *types.ServiceDeclaration) []ValidationError {
	declared := map[string]string{}
	for _, change := range service.SchemaChanges {
		declared[change.ID] = change.Kind
	}
	var faults []ValidationError
	for i, step := range service.SchemaHistory {
		if _, known := declared[step.Change]; !known {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-step", Path: schemaStepPath(i) + ".change", Found: step.Change, Message: fmt.Sprintf("the schema step for %q names no declared schema change", step.Change)})
		}
		if step.Phase != "expand" && step.Phase != "contract" {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-step", Path: schemaStepPath(i) + ".phase", Found: step.Phase, Allowed: []string{"expand", "contract"}, Message: fmt.Sprintf("the schema step for %q has the phase %q; a phase is expand or contract", step.Change, step.Phase)})
		}
	}
	phases := schemaPhases(service.SchemaHistory)
	for i, change := range service.SchemaChanges {
		path := schemaChangePath(i)
		fault := func(message string) {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-step", Path: path, Found: strings.Join(phases[change.ID], ", "), Message: fmt.Sprintf("schema change %q has the steps %q: %s", change.ID, strings.Join(phases[change.ID], ", "), message)})
		}
		steps := phases[change.ID]
		switch {
		case len(steps) == 0:
			fault("it has no step; put its expand step at the end of the schema history")
		case steps[0] != "expand":
			fault("its first step must be expand")
		case len(steps) > 2 || (len(steps) == 2 && steps[1] != "contract"):
			fault("it has exactly one expand step and at most one contract step after it")
		case len(steps) == 2 && change.Kind == "add":
			fault("a change of kind add has an expand step only")
		case len(steps) == 2 && change.Kind == "relax" && !change.RelaxesSearch():
			fault("a change of kind relax has an expand step only, which finishes it in place; only a relax with the item searchable has a contract step, which drops the search index of the field")
		case len(steps) == 2 && change.Kind == "within":
			fault("a change of kind within has an expand step only, which adds and validates the key")
		case len(steps) == 2 && change.Kind == "index":
			fault("a change of kind index has an expand step only, which builds the prefix index and finishes the change")
		case len(steps) == 2 && change.Kind == "tree":
			fault("a change of kind tree has an expand step only, which adds the column and the index of the tree and checks the rows")
		case len(steps) == 2 && change.Kind == "archive":
			fault("a change of kind archive has an expand step only, which adds the columns and the index of the archived rows")
		case len(steps) == 2 && change.Kind == "follows":
			fault("a change of kind follows has an expand step only, which adds the mark of the removed rows to the table that the rows follow")
		case len(steps) == 2 && change.Kind == "relate":
			fault("a change of kind relate has an expand step only; the relate job of the controller gives each row the tuple")
		case len(steps) == 2 && change.UniqueOfField(service.Entities):
			fault("a unique of a field has an expand step only, which builds the unique index and finishes the change")
		}
	}
	return faults
}

// openOnField gives the open schema changes that hold a field for ST-DECL-INV60: an add, as a relax, finishes at
// its expand step, as it has no contract step (decision on ST-DECL-Q17 (a), orchestrator under the owner's
// delegation, 2026-11-14), so a later change of the field that an add added is not refused for ever. A relax with
// the item searchable is open until its contract step drops the search index (security review of PR #22, M2), but
// it holds one column, so it holds no field here either.
func openOnField(service *types.ServiceDeclaration) []types.SchemaChange {
	var open []types.SchemaChange
	for _, change := range openSchemaChanges(service) {
		if change.Kind != "add" && change.Kind != "relax" {
			open = append(open, change)
		}
	}
	return open
}

// validateSchemaChangeOpen checks that at most one open schema change names a given field of an entity, and that no
// relax has its step after the expand step of an open change that names its field: the two columns of that change hold
// the field until its contract step (ST-DECL-INV60). An add is not open here (openOnField).
func validateSchemaChangeOpen(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	faults = append(faults, relaxOpenFaults(service)...)
	owner := map[[2]string]string{}
	for _, change := range openOnField(service) {
		if change.Field == "" {
			continue
		}
		key := [2]string{change.Entity, change.Field}
		if first, taken := owner[key]; taken && first != change.ID {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-open", Path: "schema_changes", Found: change.Field, Message: fmt.Sprintf("the schema changes %q and %q are both open on the field %s.%s; finish %q with its contract step before %q moves the same column", first, change.ID, change.Entity, change.Field, first, change.ID)})
			continue
		}
		owner[key] = change.ID
	}
	return faults
}

// validateSchemaChangeMode checks that a declaration with an open schema change whose expand step starts a backfill
// runs the controller mode (ST-DECL-INV61). Checking does not add the mode.
func validateSchemaChangeMode(service *types.ServiceDeclaration) []ValidationError {
	if RunsMode(service, "controller") {
		return nil
	}
	var faults []ValidationError
	changes := openSchemaChanges(service)
	for _, change := range service.SchemaChanges {
		// A relate is never open, and its job runs in the controller mode at each release (decision ST-SUP-Q212 (a)).
		if change.Kind == "relate" {
			changes = append(changes, change)
		}
	}
	for _, change := range changes {
		if backfillKinds[change.Kind] || change.Kind == "relate" {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-mode", Path: "modes", Found: strings.Join(service.Modes, ", "), Allowed: []string{"controller"}, Message: fmt.Sprintf("schema change %q is at expand and its backfill runs only in the mode controller, which the modes %s do not hold; add controller to modes, or leave modes out to run all", change.ID, strings.Join(service.Modes, ", "))})
		}
	}
	return faults
}

// ValueSuits tells whether a value suits the type and the constraints of a field, as valueSuits does.
func ValueSuits(field types.Field, value any) (bool, string) { return valueSuits(field, value) }

// definitionField reads the Definition of a dropped or a retyped field (gen.DefinitionField).
// definitionDefaultFaults refuses the default of a Definition that does not suit the field that the Definition gives:
// its type, its min_length, max_length and pattern, and its min and max (ST-DECL-INV62). Generation writes the default
// into the DEFAULT clause of the column before the change, so a default such as abc of an int32 field gives DDL that
// PostgreSQL refuses (security review of PR #408).
func definitionDefaultFaults(change types.SchemaChange, field types.Field, fault func(path, found, message string)) {
	if field.Default == nil {
		return
	}
	if ok, reason := valueSuits(field, field.Default); !ok {
		fault(".definition", change.Definition, fmt.Sprintf("the default %v of the definition %q does not suit the field it gives: %s", field.Default, change.Definition, reason))
	}
}

func definitionField(definition string) (types.Field, string) { return gen.DefinitionField(definition) }

// zeroValue gives the zero value of a field type that has one: the empty string, 0 or false (ST-DECL-INV62).
func zeroValue(typ types.FieldType) (any, bool) {
	switch typ {
	case types.FieldTypeString, types.FieldTypeEnum:
		return "", true
	case types.FieldTypeInt32, types.FieldTypeInt64, types.FieldTypeFloat, types.FieldTypeDouble:
		return 0, true
	case types.FieldTypeBool:
		return false, true
	}
	return nil, false
}

// valueSuits tells whether a value suits the type and the constraints of a field, and gives the reason when it
// does not.
func valueSuits(field types.Field, value any) (bool, string) {
	probe := field
	probe.Default = value
	if !defaultSuits(probe) {
		return false, fmt.Sprintf("it does not suit the type %s", field.Type)
	}
	if text, ok := value.(string); ok {
		length := utf8.RuneCountInString(text)
		if field.MinLength != nil && length < *field.MinLength {
			return false, fmt.Sprintf("it is shorter than the min_length %d", *field.MinLength)
		}
		if field.MaxLength != nil && length > *field.MaxLength {
			return false, fmt.Sprintf("it is longer than the max_length %d", *field.MaxLength)
		}
		if field.Pattern != "" {
			if pattern, err := regexp.Compile(field.Pattern); err == nil && !pattern.MatchString(text) {
				return false, fmt.Sprintf("it does not match the pattern %s", field.Pattern)
			}
		}
	}
	var number float64
	switch n := value.(type) {
	case int:
		number = float64(n)
	case int64:
		number = float64(n)
	case uint64:
		number = float64(n)
	case float64:
		number = n
		// NaN and an infinity are no value of a bounded column, and a DEFAULT of them is no literal (security review
		// of PR #423, I3).
		if math.IsNaN(n) || math.IsInf(n, 0) {
			return false, "it is not a finite number"
		}
	default:
		return true, ""
	}
	if field.Min != nil && number < *field.Min {
		return false, fmt.Sprintf("it is less than the min %v", *field.Min)
	}
	if field.Max != nil && number > *field.Max {
		return false, fmt.Sprintf("it is more than the max %v", *field.Max)
	}
	return true, ""
}

// validateSchemaChangeValues checks that the values of each schema change suit its field (ST-DECL-INV62), as the
// change's own step leaves the field (shapeAtStep, decision on ST-DECL-Q17 (a)): the field of a require is required
// with no default, a fill value suits the type and the constraints of the field, or for a drop those of its
// Definition, and the Definition of a relax relaxes the field in place. A change whose shape is not known, because
// a later change cannot be undone, is not checked here: the check of the later change refuses it. Checking holds the conversions of a retype against the database component in
// ValidateSchemaConversions.
func validateSchemaChangeValues(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for i, change := range service.SchemaChanges {
		path := schemaChangePath(i)
		fault := func(where, found, message string) {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-value", Path: path + where, Found: found, Message: fmt.Sprintf("schema change %q: %s", change.ID, message)})
		}
		var field types.Field
		var at string
		switch change.Kind {
		case "relax":
			if change.Definition == "" {
				continue
			}
			shape := shapeAtStep(service, change)
			after, found := shape.field(change.Field)
			if shape.reason != "" || !found {
				continue
			}
			if _, reason := change.RelaxedFrom(after); reason != "" {
				fault(".definition", change.Definition, fmt.Sprintf("the relax of %s.%s cannot be carried out in place: %s%s", change.Entity, change.Field, reason, shape.of(change.Entity, after)))
			}
			continue
		case "require", "retype":
			shape := shapeAtStep(service, change)
			found := false
			if shape.reason == "" {
				field, found = shape.field(change.Field)
			}
			if !found {
				continue
			}
			at = shape.of(change.Entity, field)
			if change.Kind == "retype" && change.Definition != "" {
				// The Definition of a retype is the field before the change, whose type is From (decision on
				// ST-GEN-Q07 (a), orchestrator under the owner's delegation, 2026-11-13).
				old, reason := definitionField(change.Definition)
				switch {
				case reason != "":
					fault(".definition", change.Definition, fmt.Sprintf("the definition %q cannot be read: %s", change.Definition, reason))
				case string(old.Type) != change.From:
					fault(".definition", change.Definition, fmt.Sprintf("the definition %q is of the type %s, and the retype is from %s; the Definition gives the field before the change", change.Definition, old.Type, change.From))
				default:
					definitionDefaultFaults(change, old, fault)
				}
			}
			if change.Kind == "require" && (field.Optional || field.Default != nil) {
				fault(".field", change.Field, fmt.Sprintf("the field %s.%s of a require must be required with no default; a field that is optional or has a default is an add%s", change.Entity, change.Field, at))
			}
		case "drop":
			if change.Field == "" || change.Definition == "" {
				continue
			}
			dropped, reason := gen.DropDefinition(change.Definition)
			if reason != "" {
				fault(".definition", change.Definition, fmt.Sprintf("the definition %q cannot be read: %s", change.Definition, reason))
				continue
			}
			field = dropped.Field
			field.Name = change.Field
			definitionDefaultFaults(change, field, fault)
			if dropped.After != "" {
				// The place of the field is a field of the entity as the step of the drop leaves it (ST-DECL-INV62).
				shape := shapeAtStep(service, change)
				if _, found := shape.field(dropped.After); shape.reason == "" && shape.declared && !found {
					fault(".definition", change.Definition, fmt.Sprintf("the definition puts the field after %s, which the entity %s does not have at the step of the drop; name the field that %s came after, or first", dropped.After, change.Entity, change.Field))
				}
			}
			if change.FillValue == nil && !field.Optional && field.Default == nil {
				// The old column of a required field takes the zero value of its type as its DEFAULT at expand, so
				// the zero value must suit the field (ST-DECL-INV62, ST-SUP-RC01-OC34).
				zero, ok := zeroValue(field.Type)
				if !ok {
					fault(".fill_value", "", fmt.Sprintf("the required field %s.%s of the type %s has no zero value, which its old column would take as its default; give the drop a fill_value", change.Entity, change.Field, field.Type))
				} else if suits, why := valueSuits(field, zero); !suits {
					fault(".fill_value", "", fmt.Sprintf("the zero value %q of the required field %s.%s does not suit its definition: %s; its old column takes the default at expand, so give the drop a fill_value that suits", fmt.Sprint(zero), change.Entity, change.Field, why))
				}
			}
		default:
			continue
		}
		if change.FillValue == nil {
			continue
		}
		if ok, reason := valueSuits(field, change.FillValue); !ok {
			fault(".fill_value", fmt.Sprint(change.FillValue), fmt.Sprintf("the fill value %v does not suit the field %s: %s%s", change.FillValue, change.Field, reason, at))
		}
	}
	return faults
}

// relaxOpenFaults refuses a relax or an add whose step comes after the expand step of an open schema change that
// names the same field (ST-DECL-INV60): the two columns of that change hold the field until its contract step. An add is
// never open itself (openOnField), but an add of the field that an open retype retypes meets the old column, which
// still exists (security review of PR #372, L1).
func relaxOpenFaults(service *types.ServiceDeclaration) []ValidationError {
	first := firstSteps(service.SchemaHistory)
	open := openOnField(service)
	var faults []ValidationError
	for _, change := range service.SchemaChanges {
		at, stepped := first[change.ID]
		if (change.Kind != "relax" && change.Kind != "add") || change.Field == "" || !stepped {
			continue
		}
		for _, other := range open {
			if other.Entity != change.Entity || other.Field != change.Field || first[other.ID] > at {
				continue
			}
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-open", Path: "schema_changes", Found: change.Field, Message: fmt.Sprintf("the %s %q of %s.%s comes after the expand step of %q, which is open on the same field; finish %q with its contract step first", change.Kind, change.ID, change.Entity, change.Field, other.ID, other.ID)})
		}
	}
	return faults
}

// validateSchemaChangeCount checks that at most 127 schema changes are open (ST-DECL-INV64).
func validateSchemaChangeCount(service *types.ServiceDeclaration) []ValidationError {
	open := len(openSchemaChanges(service))
	if open <= maxOpenSchemaChanges {
		return nil
	}
	return []ValidationError{{Category: "schema-change", Rule: "schema-change-count", Path: "schema_history", Found: strconv.Itoa(open), Message: fmt.Sprintf("%d schema changes are open at expand; at most %d may be open, so finish some with their contract steps first", open, maxOpenSchemaChanges)}}
}

// schemaChangeSettings gives the phase of each schema change, which is the phase of its last step, so that the
// author sees which changes are open at expand and which are finished at contract. A change with no step has no
// phase. The value is held by the phase of that step in schema_history (From), not by the schema change.
func schemaChangeSettings(service *types.ServiceDeclaration) []Setting {
	last := map[string]int{}
	for j, step := range service.SchemaHistory {
		last[step.Change] = j
	}
	var settings []Setting
	for i, change := range service.SchemaChanges {
		if j, stepped := last[change.ID]; stepped {
			settings = append(settings, Setting{Path: schemaChangePath(i) + ".phase", Value: service.SchemaHistory[j].Phase, From: schemaStepPath(j) + ".phase"})
		}
	}
	return settings
}

// sealSensitivities are the sensitivities that a seal change can give as From: the field before the change. secret
// is a field that its declaration named secret and that a generator before postgres-adapter 6.13.0 stored in clear
// (walkthrough 13, W13-B1).
var sealSensitivities = []string{"", "public", "pii", "secret"}

// validateSealChanges enforces the rest of ST-DECL-INV102 (decision ST-DECL-Q44): From of a seal is public, pii,
// secret or empty; a field has at most one seal change; and no other schema change names a sealed field, but an add or
// a relax whose step comes before the seal's, because the field before the seal is the field of the head with the
// sensitivity From, in its clear column, and another change of the field has no one column before the seal. The kind
// and the field are checked with the other changes (validateSchemaChangeKind, validateSchemaChangeEntity). Each fault
// names the change.
func validateSealChanges(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	sealed := map[[2]string]string{}
	for i, change := range service.SchemaChanges {
		if change.Kind != "seal" {
			continue
		}
		path := schemaChangePath(i)
		if !slices.Contains(sealSensitivities, change.From) {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-seal", Path: path + ".from", Found: change.From, Allowed: []string{"public", "pii", "secret"},
				Message: fmt.Sprintf("schema change %q seals %s.%s from the sensitivity %q; From of a seal is the sensitivity of the field before the change, public, pii or secret (a secret that an older generator stored in clear), or no From when it had none (ST-DECL-INV102)", change.ID, change.Entity, change.Field, change.From)})
		}
		key := [2]string{change.Entity, change.Field}
		if first, taken := sealed[key]; taken {
			faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-seal", Path: path, Found: change.ID,
				Message: fmt.Sprintf("schema changes %q and %q both seal %s.%s; a field has at most one seal change (ST-DECL-INV102)", first, change.ID, change.Entity, change.Field)})
			continue
		}
		sealed[key] = change.ID
	}
	// An add or a relax finishes at its expand step, so one before the expand step of the seal leaves the field in its
	// clear column, which the seal moves; any other change of the field, or one after the seal, has no one column
	// before the seal.
	first := firstSteps(service.SchemaHistory)
	for i, change := range service.SchemaChanges {
		if change.Kind == "seal" {
			continue
		}
		id, ok := sealed[[2]string{change.Entity, change.Field}]
		if !ok || change.Field == "" {
			continue
		}
		at, stepped := first[change.ID]
		sealAt, sealStepped := first[id]
		if (change.Kind == "add" || change.Kind == "relax") && stepped && sealStepped && at < sealAt {
			continue
		}
		faults = append(faults, ValidationError{Category: "schema-change", Rule: "schema-change-seal", Path: schemaChangePath(i), Found: change.ID,
			Message: fmt.Sprintf("schema change %q of kind %s names %s.%s, which the seal %q moves; only an add or a relax before the seal may name a sealed field (ST-DECL-INV102)", change.ID, change.Kind, change.Entity, change.Field, id)})
	}
	return faults
}

// relateFault gives why the entity cannot take a relate of the relation, or empty (decision ST-SUP-Q212 (a)): the
// entity needs a resource type and a tenant that owns its rows, and the relation is one whose tuple the runtime writes
// for each row from what the row holds: tenant, which the schema gives the subject type tenant, the relation of a
// relationship whose subject is a field, or the relation of a reference to an entity with a resource type. A
// relationship whose subject is the caller of the create cannot be given to the rows that are there, as no row holds
// its subject.
func relateFault(service *types.ServiceDeclaration, entity types.Entity, relation string) string {
	if entity.ResourceType == "" {
		return "the entity has no resource type, so no tuple names its rows; a relate gives a relation of the resource type of the entity"
	}
	if entity.Tenant != "" && entity.Tenant != "owned" {
		return "a tenant does not own the rows of the entity; the relate job reads the rows of each tenant"
	}
	for _, r := range entity.Relationships {
		if r.Relation != relation {
			continue
		}
		if r.SubjectSource != types.SubjectSourceField {
			return fmt.Sprintf("the relationship %s takes its subject from the caller of the create, which no row holds, so the rows that are there cannot get its tuple", relation)
		}
		return ""
	}
	for field, ref := range entity.References {
		if ref.Relation == relation {
			if f, ok := findField(entity, field); ok && f.Type == types.FieldTypeRef {
				return ""
			}
		}
	}
	if relation == "tenant" {
		return ""
	}
	return fmt.Sprintf("the entity declares no relationship with a field subject and no reference with the relation %s, and the relation is not tenant; a relate names a relation whose tuple the runtime writes for each row", relation)
}

// RelateWarnings warns of each relate of a field or a reference (security review of PR #493, L2): the relate job gives
// each row the tuple of the value that the row holds now, which the release before wrote under its own rules, with
// no decision of the permission of the reference and no check that the head lets a caller write the field. The
// operator checks those values before the release. A relate of tenant gets no warning: the tenant of a row is the
// tenant that wrote it.
func RelateWarnings(service *types.ServiceDeclaration) []ValidationError {
	var warnings []ValidationError
	for i, change := range service.SchemaChanges {
		if change.Kind != "relate" || change.Relation == "" {
			continue
		}
		entity, ok := findEntity(service.Entities, change.Entity)
		if !ok || relateFault(service, entity, change.Relation) != "" {
			continue
		}
		source := ""
		for _, r := range entity.Relationships {
			if r.Relation == change.Relation {
				source = "the field " + r.SubjectField
			}
		}
		for field, ref := range entity.References {
			if source == "" && ref.Relation == change.Relation {
				source = "the reference " + field
			}
		}
		if source == "" {
			continue
		}
		warnings = append(warnings, ValidationError{Category: "schema-change", Rule: "relate-stored-values", Path: schemaChangePath(i), Found: change.ID,
			Message: fmt.Sprintf("schema change %q grants %s#%s from %s of each row as it is stored now, which the release before wrote under its own rules: no decision of a reference permission and no check of who may write the field; check those values before the release", change.ID, entity.ResourceType, change.Relation, source)})
	}
	return warnings
}
