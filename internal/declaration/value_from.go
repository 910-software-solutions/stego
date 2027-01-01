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

// validateValueFrom holds the declaration to ST-DECL-INV119. The value_from of a field, when it is given, is
// caller_id: a create fills the field with the subject ID of the caller, no client value sets it, and no later write
// changes it. So the field is a required string of an entity of kind data that is not secret, it gives no other source
// of its value and no rule that a subject ID could break, and no collection takes its value from the path, the
// declaration or a request. Each field gets one fault at most at its own settings, and one for each use in a
// collection.
func validateValueFrom(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	filled := map[string]map[string]bool{}
	room := maxSubjectID(service)
	for ei, e := range service.Entities {
		for fi, f := range e.Fields {
			if f.ValueFrom == "" {
				continue
			}
			key, found, reason := "", f.ValueFrom, ""
			switch {
			case !slices.Contains(types.ValueFromValues, f.ValueFrom):
				faults = append(faults, ValidationError{Category: "field-type", Rule: "field-value-from", Path: fieldPath(ei, fi) + ".value_from", Found: f.ValueFrom, Allowed: types.ValueFromValues,
					Message: fmt.Sprintf("entity %q field %q has value_from %q, which is not %s, the subject ID of the caller of a create (ST-DECL-INV119)", e.Name, f.Name, f.ValueFrom, types.ValueFromCallerID)})
				continue
			case e.Kind != "" && e.Kind != "data":
				reason = fmt.Sprintf("entity %q is of the kind %s, whose rows no create of a collection or a command fills; remove value_from", e.Name, e.Kind)
			case f.Type != types.FieldTypeString:
				key, found, reason = ".type", string(f.Type), fmt.Sprintf("a subject ID is a text; give the field the type string, not %s", f.Type)
			case f.Secret():
				key, found, reason = ".sensitivity", f.Sensitivity, "a secret is a value that the client gives; make the field public or pii"
			case f.Optional:
				key, found, reason = ".optional", "true", "each create fills it, so no row is without it; remove optional"
			case f.Default != nil:
				key, found, reason = ".default", fmt.Sprint(f.Default), "each create fills it, so no row takes a default; remove the default"
			case f.Computed || f.FilledBy != "":
				key, found, reason = ".computed", "true", "a computed field takes its value from its fill; remove computed and filled_by, or value_from"
			case f.Writable != "":
				key, found, reason = ".writable", f.Writable, "no client value sets it and no later write changes it, whatever writable says; remove writable"
			case f.MinLength != nil || f.Pattern != "":
				key, found, reason = ".pattern", f.Pattern, "a caller whose subject ID breaks the rule could create no row; remove pattern"
				if f.MinLength != nil {
					key, found, reason = ".min_length", fmt.Sprint(*f.MinLength), "a caller whose subject ID breaks the rule could create no row; remove min_length"
				}
			case f.MaxLength != nil && *f.MaxLength < room:
				key, found, reason = ".max_length", fmt.Sprint(*f.MaxLength), fmt.Sprintf("a subject ID has up to %d characters; remove max_length, or give at least %d", room, room)
			}
			if reason != "" {
				if key == "" {
					key = ".value_from"
				}
				faults = append(faults, ValidationError{Category: "field-type", Rule: "field-value-from", Path: fieldPath(ei, fi) + key, Found: found,
					Message: fmt.Sprintf("entity %q field %q has value_from %s, which fills it with the subject ID of the caller of a create, but %s (ST-DECL-INV119)", e.Name, f.Name, f.ValueFrom, reason)})
			}
			if filled[e.Name] == nil {
				filled[e.Name] = map[string]bool{}
			}
			filled[e.Name][f.Name] = true
		}
	}
	for _, c := range service.Collections {
		refuse := func(path, field, what string) {
			if filled[c.Entity][field] {
				faults = append(faults, ValidationError{Category: "collection", Rule: "field-value-from", Path: collectionPath(c.Name) + path, Found: field,
					Message: fmt.Sprintf("collection %q: the field %q has value_from %s, so a create fills it with the subject ID of its caller, and %s (ST-DECL-INV119)", c.Name, field, types.ValueFromCallerID, what)})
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
			refuse(fmt.Sprintf(".patchable[%d]", i), field, "no later write changes it; take it out of patchable")
		}
	}
	return faults
}
