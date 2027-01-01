package declaration

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// maxSubjectBytes is the most characters of a subject, type:id, that the authorization runtime gives a caller
// (authz.MaxSubjectBytes, ST-SUP-RP06-LC07). The ID is ASCII: base64url text and a |.
const maxSubjectBytes = 255

// maxSubjectID gives the most characters of the subject ID of a caller of the declaration: maxSubjectBytes without
// the subject type of an identity and the colon. With no such type, it takes the shortest one.
func maxSubjectID(service *types.ServiceDeclaration) int {
	kind := 1
	if service.Authorization != nil && service.Authorization.SubjectFromIdentity != "" {
		kind = len(service.Authorization.SubjectFromIdentity)
	}
	return maxSubjectBytes - kind - 1
}

// callerNames are the names of a field that say who made or changed a row. STEGO filled a field of one of them by its
// name before, so a field with no value_from would now take the value of a client (ST-SUP-Q354).
var callerNames = []string{"created_by", "updated_by"}

// namesCaller tells whether the name or the permanent ID of the field is one of callerNames.
func namesCaller(f types.Field) bool {
	return slices.Contains(callerNames, f.Name) || slices.Contains(callerNames, f.WrittenName())
}

// validateValueFrom holds the declaration to ST-DECL-INV119. The value_from of a field, when it is given, is
// caller_id, and a create fills the field with the subject ID of the caller, or last_caller_id, and each write of the row
// does. No client value sets it. So the field is a string of an entity of kind data that is not secret, it gives no other
// source of its value and no rule that a subject ID could break, and no collection takes its value from the path, the
// declaration or a request. It may be optional: it is then empty on a row that is older than the field. A field whose
// name says who made a row has a value_from, or no client can write it. Each field gets one fault at most at its own
// settings, and one for each use in a collection.
func validateValueFrom(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	filled := map[string]map[string]string{}
	room := maxSubjectID(service)
	for ei, e := range service.Entities {
		for fi, f := range e.Fields {
			if f.ValueFrom == "" {
				if namesCaller(f) && f.Writable != types.WritableNever && !f.Computed {
					want := types.ValueFromCallerID
					if f.Name == "updated_by" || f.WrittenName() == "updated_by" {
						want = types.ValueFromLastCallerID
					}
					faults = append(faults, ValidationError{Category: "field-type", Rule: "field-value-from", Path: fieldPath(ei, fi), Found: f.WrittenName(),
						Message: fmt.Sprintf("entity %q field %q has no value_from, so a client could write who made or changed a row. In a new entity, or an entity with no rows, write value_from: %s. For a field that an earlier version of STEGO filled by its name, write writable: never and default: \"\", so its old values stay, and add a field %s_id with optional: true and value_from: %s beside it (docs/upgrade.md, ST-DECL-INV119)",
							e.WrittenName(), f.WrittenName(), want, f.WrittenName(), want)})
				}
				continue
			}
			key, found, reason := "", f.ValueFrom, ""
			switch {
			case !slices.Contains(types.ValueFromValues, f.ValueFrom):
				faults = append(faults, ValidationError{Category: "field-type", Rule: "field-value-from", Path: fieldPath(ei, fi) + ".value_from", Found: f.ValueFrom, Allowed: types.ValueFromValues,
					Message: fmt.Sprintf("entity %q field %q has value_from %q, which is not %s, the subject ID of the caller of a create, or %s, that of the caller of the latest write (ST-DECL-INV119)", e.Name, f.Name, f.ValueFrom, types.ValueFromCallerID, types.ValueFromLastCallerID)})
				continue
			case e.Kind != "" && e.Kind != "data":
				reason = fmt.Sprintf("entity %q is of the kind %s, whose rows no create of a collection or a command fills; remove value_from", e.Name, e.Kind)
			case f.Type != types.FieldTypeString:
				key, found, reason = ".type", string(f.Type), fmt.Sprintf("a subject ID is a text; give the field the type string, not %s", f.Type)
			case f.Secret():
				key, found, reason = ".sensitivity", f.Sensitivity, "a secret is a value that the client gives; make the field public or pii"
			case f.Default != nil:
				key, found, reason = ".default", fmt.Sprint(f.Default), "each create fills it, so no row takes a default; remove the default"
			case f.Computed || f.FilledBy != "":
				key, found, reason = ".computed", "true", "a computed field takes its value from its fill; remove computed and filled_by, or value_from"
			case f.Writable != "":
				key, found, reason = ".writable", f.Writable, "only the service sets it, whatever writable says; remove writable"
			case f.MinLength != nil || f.Pattern != "":
				key, found, reason = ".pattern", f.Pattern, "a caller whose subject ID breaks the rule could create no row; remove pattern"
				if f.MinLength != nil {
					key, found, reason = ".min_length", fmt.Sprint(*f.MinLength), "a caller whose subject ID breaks the rule could create no row; remove min_length"
				}
			case f.MaxLength != nil && *f.MaxLength < room:
				key, found, reason = ".max_length", fmt.Sprint(*f.MaxLength), fmt.Sprintf("a subject ID has up to %d characters; remove max_length, or give at least %d", room, room)
			}
			if reason == "" && f.FromLastCaller() {
				switch {
				case f.Unique || len(f.UniqueComposite) > 0:
					key, found, reason = ".unique", "true", "the second write of one person would be refused; remove it from the unique key"
				case slices.ContainsFunc(e.Relationships, func(r types.Relationship) bool {
					return r.SubjectSource == types.SubjectSourceField && r.SubjectField == f.Name
				}):
					key, found, reason = "", f.ValueFrom, "the subject of a relationship never changes, so the write of a second person would be refused; take the subject from the caller of the create"
				}
			}
			if reason != "" {
				if key == "" {
					key = ".value_from"
				}
				faults = append(faults, ValidationError{Category: "field-type", Rule: "field-value-from", Path: fieldPath(ei, fi) + key, Found: found,
					Message: fmt.Sprintf("entity %q field %q has value_from %s, which fills it with the subject ID of a caller, but %s (ST-DECL-INV119)", e.Name, f.Name, f.ValueFrom, reason)})
			}
			if filled[e.Name] == nil {
				filled[e.Name] = map[string]string{}
			}
			filled[e.Name][f.Name] = f.ValueFrom
		}
	}
	for _, c := range service.Collections {
		refuse := func(path, field, what string) {
			if from := filled[c.Entity][field]; from != "" {
				faults = append(faults, ValidationError{Category: "collection", Rule: "field-value-from", Path: collectionPath(c.Name) + path, Found: field,
					Message: fmt.Sprintf("collection %q: the field %q has value_from %s, so the service fills it with the subject ID of a caller, and %s (ST-DECL-INV119)", c.Name, field, from, what)})
			}
		}
		for _, field := range sortedKeys(c.Scope) {
			refuse(".scope."+field, field, "the path of a request cannot give it; scope the collection by another field")
		}
		for _, field := range sortedKeys(c.Implicit) {
			refuse(".implicit."+field, field, "an implicit value would differ from it; remove it from implicit")
		}
		for i, field := range c.UpsertKey {
			refuse(fmt.Sprintf(".upsert_key[%d]", i), field, "the body of an upsert does not give it, so it finds no row; take it out of upsert_key")
		}
		for i, field := range c.Patchable {
			refuse(fmt.Sprintf(".patchable[%d]", i), field, "no request changes it; take it out of patchable")
		}
	}
	return faults
}
