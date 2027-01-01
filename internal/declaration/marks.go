package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// The checks of the trash and the archive (ST-DECL-INV128): the settings trash and archive of an entity, the operations
// trash, restore, list_trash, archive, unarchive and list_archive of a collection over it, and what the compiled schema
// must prove when its rows are a tree. An upsert needs no check: a row in the trash does not count for its key, and an
// archived row that it finds refuses it.

// The rule names of the faults and the warnings of the trash and the archive.
const (
	ruleEntityMarks     = "entity-marks"
	ruleCollectionMarks = "collection-marks"
)

// markSetting is one of the two settings: its name, which is also the operation that sets the mark, the operations that
// need a permission of their own, and the members that an answer adds to the fields of the row, with what each holds.
type markSetting struct {
	mark      types.Operation
	decided   []types.Operation
	members   []string
	meaning   map[string]string
	operation func(types.Operation) bool
}

var markSettings = []markSetting{
	{types.OpTrash, []types.Operation{types.OpTrash, types.OpRestore}, []string{"trash_time", "purge_time"},
		map[string]string{"trash_time": "the time at which the row went to the trash", "purge_time": "the time from which the row is deleted for good"}, types.Operation.OfTrash},
	{types.OpArchive, []types.Operation{types.OpArchive, types.OpUnarchive}, []string{"archive_time", "archive_inherited"},
		map[string]string{"archive_time": "the time at which the row was archived", "archive_inherited": "whether a row above it was archived"}, types.Operation.OfArchive},
}

// addedMarkColumns gives the columns that the marks of the entity add to its table: those of MarkColumns, and in a tree
// with trash also types.TrashedUnderColumn, which its table gets with the first rule that is wider than one parent.
func addedMarkColumns(e types.Entity) []string {
	columns := e.MarkColumns()
	if e.Trash != nil && e.Tree != nil {
		columns = append(columns, types.TrashedUnderColumn)
	}
	return columns
}

// validateMarks checks the settings trash and archive of each entity from the declaration alone (ST-DECL-INV128): only
// an entity of kind data that a tenant owns, with a resource type and with authorization bound, declares one. Each
// operation that changes a mark names a permission exactly when the entity has the setting, also when no collection has
// the operation, because a command decides the same permission. validateSchemaNames holds the names to the schema.
func validateMarks(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for ei, e := range service.Entities {
		for _, setting := range markSettings {
			has := e.HasMark(setting.mark)
			fault := func(key, found, message string, allowed ...string) {
				faults = append(faults, ValidationError{Category: "entity", Rule: ruleEntityMarks, Path: entityPath(ei) + key, Found: found, Allowed: allowed,
					Message: fmt.Sprintf("entity %q declares %s, %s (ST-DECL-INV128)", e.Name, setting.mark, message)})
			}
			// The entries of an operation that has none, and each entry with no setting.
			for _, entries := range []struct {
				key   string
				given map[types.Operation]string
			}{{"permissions", e.Permissions}, {"public_reasons", e.PublicReasons}} {
				for _, op := range types.MarkOperations {
					value, given := entries.given[op]
					if !given || !setting.operation(op) {
						continue
					}
					message := ""
					switch {
					case !op.ChangesMark():
						message = fmt.Sprintf("entity %q gives %s.%s, but the operation %s has no permission of its own: the permission of %s decides it; remove the entry", e.Name, entries.key, op, op, op.DecidedBy())
					case !has:
						message = fmt.Sprintf("entity %q gives %s.%s, but it does not declare %s, so nothing decides it; add %s to the entity, or remove the entry", e.Name, entries.key, op, setting.mark, markText(setting.mark))
					case entries.key == "public_reasons":
						message = fmt.Sprintf("entity %q gives a reason for a public %s, but %s is never public: each change of a mark takes a decision on the row; remove the reason", e.Name, op, op)
					default:
						continue
					}
					faults = append(faults, ValidationError{Category: "entity", Rule: ruleEntityMarks, Path: fmt.Sprintf("%s.%s.%s", entityPath(ei), entries.key, op), Found: value,
						Message: message + " (ST-DECL-INV128)"})
				}
			}
			if !has {
				continue
			}
			if e.Kind != "" && e.Kind != "data" {
				fault(".kind", e.Kind, fmt.Sprintf("but it is of the kind %s, whose rows no person takes away; remove %s, or declare it on an entity of kind data", e.Kind, setting.mark), "data")
				continue
			}
			if e.Tenant != "" && e.Tenant != tenantOwned {
				fault(".tenant", e.Tenant, fmt.Sprintf("but its tenant is %s, and a mark is for the one tenant of a row; remove the tenant, or remove %s", e.Tenant, setting.mark), tenantOwned)
			}
			switch {
			case service.Authorization == nil:
				fault("."+string(setting.mark), e.Name, fmt.Sprintf("but the declaration binds no authorization, and each change of a mark decides a permission on the row; add the authorization setting and give the entity a resource type, or remove %s", setting.mark))
			case e.ResourceType == "":
				fault(".resource_type", e.Name, fmt.Sprintf("but it has no resource type, and each change of a mark decides a permission on the row; give it the type of the schema that its rows are checked as, or remove %s", setting.mark))
			default:
				for _, op := range setting.decided {
					switch permission := e.Permissions[op]; permission {
					case "":
						fault(".permissions."+string(op), "", fmt.Sprintf("but it names no permission for %s, which each %s decides on the row, in a collection and in a command; name a permission of the resource type %s", op, op, e.ResourceType))
					case types.PermissionPublic:
						fault(".permissions."+string(op), permission, fmt.Sprintf("but its %s is public, and it is never public; name a permission of the resource type %s", op, e.ResourceType))
					}
				}
			}
			if _, whole := e.Trash.Keep(); setting.mark == types.OpTrash && !whole {
				fault(".trash.keep_for", e.Trash.KeepFor, fmt.Sprintf("but its keep_for is %q; give whole days from %dd to %dd, such as 30d, or leave it out for a row that stays until a person or a command deletes it", e.Trash.KeepFor, types.MinKeepDays, types.MaxKeepDays))
			}
			for ci, child := range service.Entities {
				if setting.mark != types.OpTrash || child.ResourceType != "" || types.FollowsRow(child) {
					continue // trashFollowFaults reports a row that follows.
				}
				for fi, f := range child.Fields {
					if f.Type != types.FieldTypeRef || f.To != e.Name {
						continue
					}
					// The row in the trash marks no row of a child entity, so a rule would still hold the values of these rows.
					if rule, held := child.TrashHeldBelow(f.Name, e.Name, service.Invariants, service.Collections...); held {
						faults = append(faults, ValidationError{Category: "entity", Rule: ruleEntityMarks, Path: fmt.Sprintf("%s.fields[%d]", entityPath(ci), fi), Found: f.Name,
							Message: fmt.Sprintf("entity %q is a child entity of %s, which declares trash, and %s is wider than the rows of one %s: a value of a row whose %s is in the trash would stay taken, by a row that nobody can see; put %q in the key of the rule, or give %s a resource type of its own (ST-DECL-INV128)",
								child.Name, e.Name, rule, e.Name, e.Name, f.Name, child.Name)})
					}
				}
			}
			for fi, f := range e.Fields {
				// The generated code names a member by the parts of the name between underscores.
				member := strings.Join(strings.FieldsFunc(f.Name, func(r rune) bool { return r == '_' }), "_")
				why := ""
				switch {
				case slices.Contains(setting.members, member):
					why = fmt.Sprintf("its answers hold %s in the member %s", setting.meaning[member], member)
				case slices.Contains(addedMarkColumns(only(e, setting.mark)), f.Name):
					why = "STEGO adds a column of that name to its table itself, for the mark"
				default:
					continue
				}
				fault(fmt.Sprintf(".fields[%d].name", fi), f.Name, fmt.Sprintf("and it has the field %q, but %s; give the field another name", f.Name, why))
			}
		}
	}
	return append(faults, trashFollowFaults(service)...)
}

// trashFollowFaults refuses a rule of an entity whose rows follow a row that can be in the trash, directly or through
// others, when it is wider than the rows that follow one row (ST-DECL-INV128). That trash marks no row that follows, so a
// rule would still hold the values of these rows.
func trashFollowFaults(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for _, f := range followers(service.Entities) {
		if f.From.Name == f.To.Name || f.To.Trash == nil && !types.UnderTrash(service.Entities, f.To) {
			continue
		}
		if rule, held := f.From.TrashHeldBelow(f.field.Name, f.To.Name, service.Invariants, service.Collections...); held {
			faults = append(faults, ValidationError{Category: "entity", Rule: ruleEntityMarks, Path: f.path(), Found: "true",
				Message: fmt.Sprintf("the rows of %s go to the trash with the %s that %q names, and %s is wider than the rows of one %s: a value of a row that is away would stay taken, by a row that nobody can see; put %q in the key of the rule, or remove follows (ST-DECL-INV128)",
					f.From.Name, f.To.Name, f.field.Name, rule, f.To.Name, f.field.Name)})
		}
	}
	return faults
}

// only gives the entity with the setting of the mark alone.
func only(e types.Entity, mark types.Operation) types.Entity {
	if mark == types.OpTrash {
		e.Archive = false
	} else {
		e.Trash = nil
	}
	return e
}

// markText gives the setting as an author writes it.
func markText(mark types.Operation) string {
	if mark == types.OpTrash {
		return "trash: {keep_for: 30d}"
	}
	return "archive: true"
}

// validateMarkCollections checks each collection with an operation of the trash or the archive, from the declaration
// alone (ST-DECL-INV128): its entity declares the setting, and the permission of list, which decides list_archive, is
// one of the schema. A scope or an implicit field needs no check: the operations act on the rows of the collection, as
// an update and a list do.
func validateMarkCollections(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for _, c := range service.Collections {
		ei, e := entityIndex(service.Entities, c.Entity)
		if e == nil || e.Kind == "ledger" {
			continue // The checks of the collection and of a ledger report it.
		}
		fault := func(path, found, message string) {
			faults = append(faults, ValidationError{Category: "collection", Rule: ruleCollectionMarks, Path: path, Found: found,
				Message: fmt.Sprintf("collection %q %s (ST-DECL-INV128)", c.Name, message)})
		}
		for oi, op := range c.Operations {
			for _, setting := range markSettings {
				if setting.operation(op) && !e.HasMark(setting.mark) {
					fault(fmt.Sprintf("%s.operations[%d]", collectionPath(c.Name), oi), string(op), fmt.Sprintf("has the operation %q, but entity %q does not declare %s; add %s to the entity, or remove the operation", op, e.Name, setting.mark, markText(setting.mark)))
				}
			}
		}
		if e.Archive && slices.Contains(c.Operations, types.OpListArchive) && archiveListUnnamed(service, *e) {
			list := e.Permissions[types.OpList]
			state := "names no permission for it"
			if list == types.PermissionPublic {
				state = "declares it public"
			}
			// validateAuthorizationCoverage names a collection that has the operation list itself.
			if list != "" || !collectionAllows(service.Collections, e.Name, types.OpList) {
				fault(fmt.Sprintf("%s.permissions.%s", entityPath(ei), types.OpList), list, fmt.Sprintf("has the operation %s, which the permission of list decides on each row, but entity %q %s; name a permission of the resource type %s, such as view", types.OpListArchive, e.Name, state, e.ResourceType))
			}
		}
	}
	return faults
}

// unprotected tells whether the operation of the entity names no permission of the schema.
func unprotected(e types.Entity, op types.Operation) bool {
	return e.Permissions[op] == "" || e.Permissions[op] == types.PermissionPublic
}

// archiveListUnnamed tells whether the list of an entity with archive names no permission of the schema while a
// collection over it has the operation list_archive.
func archiveListUnnamed(service *types.ServiceDeclaration, e types.Entity) bool {
	return service.Authorization != nil && e.ResourceType != "" && e.Archive && unprotected(e, types.OpList) && collectionAllows(service.Collections, e.Name, types.OpListArchive)
}

// MarkWarnings gives the notices of an accepted trash or archive that the declaration alone shows (ST-DECL-INV128): an
// erasure that does not see a marked row, a keep_for that a reference holds up, and a rule for which the trash of a row
// writes each row below it.
func MarkWarnings(service *types.ServiceDeclaration) []ValidationError {
	var warnings []ValidationError
	for ei, e := range service.Entities {
		if !e.Marked() {
			continue
		}
		warn := func(key, found, message string) {
			warnings = append(warnings, ValidationError{Category: "entity", Rule: ruleEntityMarks, Path: entityPath(ei) + key, Found: found,
				Message: fmt.Sprintf("entity %q %s (ST-DECL-INV128)", e.Name, message)})
		}
		var personal []string
		for _, f := range e.Fields {
			if f.Sensitivity == "pii" || f.IsFile() {
				personal = append(personal, f.Name)
			}
		}
		if len(personal) > 0 {
			key, misses, view := ".trash", "no read and no list of a command or a worker gives a row in the trash", "command.Trashed"
			switch {
			case e.Trash == nil:
				key, misses, view = ".archive", "no list of a command or a worker gives an archived row", "command.Archived"
			case e.Archive:
				misses, view = misses+", and no list an archived row", "command.Trashed | command.Archived"
			}
			warn(key, strings.Join(personal, ", "), fmt.Sprintf("has the pii and file fields %s, and %s, so an erasure or an export of the data of a person misses it; in the command that does this work, read the rows through the view repo.With(%s)", strings.Join(personal, ", "), misses, view))
		}
		if e.Trash != nil && e.Trash.KeepFor != "" {
			if held := referredBy(service, e); len(held) > 0 {
				warn(".trash.keep_for", e.Trash.KeepFor, fmt.Sprintf("deletes a row for good %s after it went to the trash, but %s; while such a row refers to it, the row stays in the trash, is tried again every 15 minutes, and after 24 hours a health signal names the entity. Delete or change the rows that refer to it in the command that takes the row to the trash, or leave keep_for out", e.Trash.KeepFor, strings.Join(held, ", and ")))
			}
		}
		if rule, reaches := e.TrashReachesBelow(service.Invariants, service.Collections...); reaches {
			fix := ""
			if strings.HasPrefix(rule, "the unique field") {
				fix = fmt.Sprintf(". If the rule is meant for the rows of one parent, give its fields a unique_composite that also holds the parent %q", e.Tree.Parent)
			}
			warn(".trash", rule, fmt.Sprintf("is a tree with trash, and %s is a rule that is wider than one parent, so the trash of a row also writes each row below it, to free the values of these rows, and a restore writes them back: the time grows with their number, and a row with more than %d rows below it gets 409 tree.too_large%s", rule, types.MaxTreeRows, fix))
		}
	}
	return warnings
}

// referredBy gives each reference of the declaration that keeps a row of the entity in the trash, as a part of a sentence:
// each one but the parent of its tree and those of the child entities whose rows go with it.
// The table of an entity with dropped_by still holds its references until its contract step.
func referredBy(service *types.ServiceDeclaration, entity types.Entity) []string {
	var held []string
	for _, e := range service.AllEntities() {
		if service.LeavesWithTrash(e, entity) {
			continue
		}
		for _, f := range e.Fields {
			if f.Type == types.FieldTypeRef && f.To == entity.Name && (e.Name != entity.Name || entity.Tree == nil || f.Name != entity.Tree.Parent) {
				held = append(held, fmt.Sprintf("the field %q of %s refers to it", f.Name, e.Name))
			}
		}
	}
	return held
}

// TreeMarkWarnings gives the notices of a tree with trash or archive that need the schema (ST-DECL-INV128): an operation
// that refuses a row with rows below it, with the reason and the fix. It names the setting when no collection has the
// operation, because a command gets the same refusal.
func TreeMarkWarnings(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	var warnings []ValidationError
	for ei, e := range service.Entities {
		if e.Tree == nil || !schema.namesParent(e) {
			continue // validateTrees and validateReferences report the parent.
		}
		for _, setting := range markSettings {
			if !e.HasMark(setting.mark) {
				continue
			}
			proved, reason := MarkProved(service, schema, e, setting.mark)
			if proved {
				continue
			}
			warn := func(path, who string) {
				warnings = append(warnings, ValidationError{Category: "authorization", Rule: ruleCollectionMarks, Path: path, Found: string(setting.mark),
					Message: fmt.Sprintf("%s has the operation %s on a row of %s, a tree, and a row with rows below it gets 409 tree.not_empty, because %s (ST-DECL-INV128)", who, setting.mark, e.Name, reason)})
			}
			served := false
			for _, c := range service.Collections {
				if i := slices.Index(c.Operations, setting.mark); c.Entity == e.Name && i >= 0 {
					served = true
					warn(fmt.Sprintf("%s.operations[%d]", collectionPath(c.Name), i), fmt.Sprintf("collection %q", c.Name))
				}
			}
			if !served {
				warn(entityPath(ei)+"."+string(setting.mark), "a command")
			}
		}
	}
	return warnings
}

// KeepForWarnings gives the notice of each trash with a keep_for whose permission does not hold that of a delete
// (ST-DECL-INV128): at the end of the time the row is deleted for good, so a person who may only take it to the trash has it
// deleted.
func KeepForWarnings(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	var warnings []ValidationError
	for ei, e := range service.Entities {
		if e.Trash == nil || e.Trash.KeepFor == "" || e.ResourceType == "" || unprotected(e, types.OpTrash) {
			continue
		}
		trash, remove := e.Permissions[types.OpTrash], e.Permissions[types.OpDelete]
		if remove == types.PermissionPublic || schema.HoldsTerm(e.ResourceType, trash, remove) {
			continue
		}
		why := fmt.Sprintf("the schema does not prove that who has it also has %s, the permission of delete", remove)
		if remove == "" {
			why = "the entity names no permission for delete"
		}
		warnings = append(warnings, ValidationError{Category: "authorization", Rule: ruleEntityMarks, Path: entityPath(ei) + ".trash.keep_for", Found: e.Trash.KeepFor,
			Message: fmt.Sprintf("entity %q deletes a row for good %s after it went to the trash, %s decides who takes it there, and %s: such a person deletes a row by waiting. Give trash the permission of delete, leave keep_for out, or keep both when this is meant (ST-DECL-INV128)", e.Name, e.Trash.KeepFor, trash, why)})
	}
	return warnings
}

// MarkProved tells whether the schema proves that the permission that decides the operation op on a row of the entity
// holds for each row below it, so that a mark of the row may hold for these rows with no decision on each
// (ST-SUP-RP10-LC74). An entity that is no tree has no row below another. The reason of a no names what to change. The
// generators ask it for trash and archive, and the runtime refuses a row with rows below it without the proof.
func MarkProved(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity, op types.Operation) (bool, string) {
	if entity.Tree == nil {
		return true, ""
	}
	if service == nil || schema == nil {
		return false, "no schema is known"
	}
	by := op.DecidedBy()
	if reason := treeUnproved(schema, entity, by); reason != "" {
		return false, reason + "; " + treeProofFix(entity, by)
	}
	return true, ""
}
