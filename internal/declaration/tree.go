package declaration

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"

	"github.com/910-software-solutions/stego/internal/types"
)

// The checks of a tree of rows (ST-DECL-INV118): the setting tree of an entity, the operations children, path, size
// and shared of a collection over it with the keys can and shared, and what the compiled schema must prove for them.

// The rule names of the faults and the warnings of a tree.
const (
	ruleEntityTree     = "entity-tree"
	ruleCollectionTree = "collection-tree"
)

// maxCan is the most permissions that can may name: each item of a page takes one decision for each.
const maxCan = 8

// treeItemMembers are the members that an item of children and of shared has beside the fields of its entity, with
// what each holds. validateKeptColumns refuses the names of the two times for each entity.
var treeItemMembers = map[string]string{
	"can":      "the permissions that the caller holds on the row",
	"children": "the count of the children of the row",
}

// validateTrees checks the setting tree of each entity from the declaration alone (ST-DECL-INV118): only an entity of
// kind data that a tenant owns, with a resource type and with authorization bound, declares a tree. Its parent is an
// optional public reference of the entity to itself that no default, fill, scope or implicit value sets. The parent
// may have each writable setting: with create, no write moves a row, and with never, only a command or a worker gives
// a row a parent. validateReferences checks the relation and the permission that references names for the parent.
func validateTrees(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for ei, e := range service.Entities {
		if e.Tree == nil {
			continue
		}
		fault := func(key, found, message string, allowed ...string) {
			faults = append(faults, ValidationError{Category: "entity", Rule: ruleEntityTree, Path: entityPath(ei) + key, Found: found, Allowed: allowed,
				Message: fmt.Sprintf("entity %q declares a tree, %s (ST-DECL-INV118)", e.Name, message)})
		}
		if e.Kind != "" && e.Kind != "data" {
			fault(".kind", e.Kind, fmt.Sprintf("but it is of the kind %s, whose rows no other row holds; remove tree, or declare the tree on an entity of kind data", e.Kind), "data")
			continue
		}
		if e.Tenant != "" && e.Tenant != tenantOwned {
			fault(".tenant", e.Tenant, fmt.Sprintf("but its tenant is %s, and each row of a tree belongs to one tenant; remove the tenant, or remove tree", e.Tenant), tenantOwned)
		}
		switch {
		case service.Authorization == nil:
			fault(".tree", e.Name, "but the declaration binds no authorization, and each read of a tree decides a permission on each row; add the authorization setting and give the entity a resource type, or remove tree")
		case e.ResourceType == "":
			fault(".resource_type", e.Name, "but it has no resource type, and each read of a tree decides a permission on each row; give it the type of the schema that its rows are checked as, or remove tree")
		}
		validateTreeParent(service, e, fault)
		if v := e.Tree.MaxDepth; v != nil && !wholeIn(*v, types.MinTreeDepth, types.MaxTreeDepth) {
			fault(".tree.max_depth", number(*v), fmt.Sprintf("but its max_depth is %s; give a whole number of levels from %d to %d, or leave it out for %d", number(*v), types.MinTreeDepth, types.MaxTreeDepth, types.DefaultTreeDepth))
		}
		if v := e.Tree.MaxRows; v != nil && !wholeIn(*v, 1, types.MaxTreeRows) {
			fault(".tree.max_rows", number(*v), fmt.Sprintf("but its max_rows is %s; give a whole number of rows from 1 to %d, or leave it out for %d", number(*v), types.MaxTreeRows, types.DefaultTreeRows))
		}
		if name := e.Tree.CountBy; name != "" {
			if f, ok := findField(e, name); !ok || f.Type != types.FieldTypeEnum || !f.Public() {
				why := "the entity does not declare"
				switch {
				case ok && f.Type != types.FieldTypeEnum:
					why = fmt.Sprintf("is of the type %s and not enum", f.Type)
				case ok:
					why = fmt.Sprintf("is of the sensitivity %s, and a count for each value tells the values of the rows", f.Sensitivity)
				}
				fault(".tree.count_by", name, fmt.Sprintf("but its count_by names %q, a field that %s; name a public enum field, or remove count_by", name, why), publicEnums(e)...)
			}
		}
		for fi, f := range e.Fields {
			if f.Name == types.TreeRemovedColumn {
				faults = append(faults, ValidationError{Category: "field-type", Rule: ruleEntityTree, Path: fieldPath(ei, fi) + ".name", Found: f.Name,
					Message: fmt.Sprintf("entity %q declares a tree and the field %q, but STEGO adds a column of that name to the table of a tree itself, for the time at which a row and the rows below it were deleted; give the field another name (ST-DECL-INV118)", e.Name, f.Name)})
			}
		}
		for _, entries := range []struct {
			key   string
			given map[types.Operation]string
		}{{"permissions", e.Permissions}, {"public_reasons", e.PublicReasons}} {
			for _, op := range types.TreeOperations {
				if value, given := entries.given[op]; given {
					fault(fmt.Sprintf(".%s.%s", entries.key, op), value, fmt.Sprintf("and its %s name the operation %s, which has no permission of its own: the permission of read decides %s; remove the entry", entries.key, op, operationText(types.TreeOperations)))
				}
			}
		}
	}
	return faults
}

// validateTreeParent checks the parent of the tree of the entity: each fault names the field and what to change.
func validateTreeParent(service *types.ServiceDeclaration, e types.Entity, fault func(key, found, message string, allowed ...string)) {
	name := e.Tree.Parent
	f, ok := findField(e, name)
	refuse := func(why, fix string) {
		fault(".tree.parent", name, fmt.Sprintf("but its parent %q %s; %s", name, why, fix))
	}
	switch {
	case name == "":
		fault(".tree.parent", "", "but it names no parent; name the optional reference of the entity to itself", selfReferences(e)...)
		return
	case !ok || f.Type != types.FieldTypeRef || f.To != e.Name:
		fault(".tree.parent", name, fmt.Sprintf("but its parent %q is no reference of the entity to itself; name a field of the type ref with to: %s and optional: true", name, e.Name), selfReferences(e)...)
		return
	case !f.Optional:
		refuse("is required, so no row could be the first one", "add optional: true to the field: a row with no parent is on the top level")
	case f.Default != nil:
		refuse(fmt.Sprintf("has the default %v, so a create that gives no parent would not make a row of the top level", f.Default), "remove the default")
	case f.Computed || f.FilledBy != "":
		refuse("is computed, and no generated command fills a parent", "remove computed and filled_by")
	case !f.Public():
		refuse(fmt.Sprintf("is of the sensitivity %s, and the list of children filters by it", f.Sensitivity), "remove the sensitivity")
	}
	for _, c := range service.Collections {
		if c.Entity != e.Name {
			continue
		}
		if _, scoped := c.Scope[name]; scoped {
			refuse(fmt.Sprintf("is the scope field of the collection %q", c.Name), fmt.Sprintf("remove the scope, and give the collection the operation children, which lists the rows below a row at {id}/%s", types.OpChildren))
		}
		if _, implicit := c.Implicit[name]; implicit {
			refuse(fmt.Sprintf("is an implicit field of the collection %q, so each row of the collection would have one and the same parent", c.Name), "remove it from implicit")
		}
	}
}

// validateTreeCollections checks each collection with an operation of a tree, or with can or shared, from the
// declaration alone (ST-DECL-INV118).
func validateTreeCollections(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for _, c := range service.Collections {
		ei, e := entityIndex(service.Entities, c.Entity)
		if e == nil || e.Kind == "ledger" {
			continue // The checks of the collection and of a ledger report it.
		}
		fault := func(path, found, message string, allowed ...string) {
			faults = append(faults, ValidationError{Category: "collection", Rule: ruleCollectionTree, Path: path, Found: found, Allowed: allowed,
				Message: fmt.Sprintf("collection %q %s (ST-DECL-INV118)", c.Name, message)})
		}
		place := collectionPath(c.Name)
		for oi, op := range c.Operations {
			if op.OfTree() && e.Tree == nil {
				fault(fmt.Sprintf("%s.operations[%d]", place, oi), string(op), fmt.Sprintf("has the operation %q, but entity %q declares no tree; add tree with its parent to the entity, or remove the operation", op, e.Name))
			}
		}
		children, shared := slices.Contains(c.Operations, types.OpChildren), slices.Contains(c.Operations, types.OpShared)
		if len(c.Can) > 0 && !children && !shared {
			fault(place+".can", strings.Join(c.Can, ", "), "gives can, but it has neither the operation children nor shared, whose items answer it; add one of them, or remove can")
		}
		if len(c.Can) > maxCan {
			fault(place+".can", strconv.Itoa(len(c.Can)), fmt.Sprintf("names %d permissions in can, and each item of a page takes a decision for each; name at most %d", len(c.Can), maxCan))
		}
		repeated(c.Can, func(i int, name string) {
			fault(fmt.Sprintf("%s.can[%d]", place, i), name, fmt.Sprintf("names the permission %q two times in can; keep one", name))
		})
		switch {
		case shared && len(c.Shared) == 0:
			fault(place+".shared", "", "has the operation shared, but no key shared; name in it the relations whose grant to a person counts as a share, such as viewer")
		case !shared && len(c.Shared) > 0:
			fault(place+".shared", strings.Join(c.Shared, ", "), "gives the key shared, but it does not have the operation shared, which reads it; add the operation, or remove the key")
		}
		repeated(c.Shared, func(i int, name string) {
			fault(fmt.Sprintf("%s.shared[%d]", place, i), name, fmt.Sprintf("names the relation %q two times in shared; keep one", name))
		})
		if e.Tree == nil || !c.HasTreeOperation() {
			continue
		}
		if read := e.Permissions[types.OpRead]; service.Authorization != nil && e.ResourceType != "" && treeReadUnnamed(service, *e) {
			state := "names no permission for it"
			if read == types.PermissionPublic {
				state = "declares it public"
			}
			// validateAuthorizationCoverage names a collection that has the operation read itself.
			if read != "" || !collectionAllows(service.Collections, e.Name, types.OpRead) {
				fault(fmt.Sprintf("%s.permissions.%s", entityPath(ei), types.OpRead), read, fmt.Sprintf("has the operations %s, which the permission of read decides on each row, but entity %q %s; name a permission of the resource type %s, such as view",
					operationText(treeOperationsOf(c)), e.Name, state, e.ResourceType))
			}
		}
		// A parent that is an implicit field is a fault of the entity.
		_, fixed := c.Implicit[e.Tree.Parent]
		if below := slices.DeleteFunc(treeOperationsOf(c), func(o types.Operation) bool { return o == types.OpShared }); len(below) > 0 && len(c.Implicit) > 0 && !fixed {
			fault(place+".implicit", strings.Join(sortedKeys(c.Implicit), ", "), fmt.Sprintf("has the operations %s and implicit fields, so it shows a part of the rows of entity %q, and the rows above and below a row can be in the other part; put the operations in a collection with no implicit field", operationText(below), e.Name))
		}
		// Only a parent held within the scope field keeps the rows above and below a row of the scope row in it.
		if scope := c.ScopeField(); scope != "" && scope != e.Tree.Parent {
			below := slices.DeleteFunc(treeOperationsOf(c), func(o types.Operation) bool { return o == types.OpShared })
			// validateReferences reports a parent with no entry in references.
			if reference, named := e.References[e.Tree.Parent]; named && len(below) > 0 && reference.Within != scope {
				fault(fmt.Sprintf("%s.references.%s.within", entityPath(ei), e.Tree.Parent), reference.Within, fmt.Sprintf("has the operations %s and the scope field %q, but the parent %q of entity %q is not held within it, so a row of one %s could be below a row of another; add within: %s to the reference",
					operationText(below), scope, e.Tree.Parent, e.Name, c.ParentEntity(), scope), scope)
			}
		}
		if children || shared {
			for fi, f := range e.Fields {
				// The generated code names a member by the parts of the name between underscores.
				if holds, taken := treeItemMembers[strings.Trim(f.Name, "_")]; taken {
					fault(fieldPath(ei, fi)+".name", f.Name, fmt.Sprintf("has the operation children or shared, whose items hold %s in the member %q, and entity %q has a field of that name; give the field another name", holds, strings.Trim(f.Name, "_"), e.Name))
				}
			}
		}
	}
	return faults
}

// treeReadUnnamed tells whether the read of an entity with a tree names no permission of the schema while a collection
// over it has an operation of the tree.
func treeReadUnnamed(service *types.ServiceDeclaration, e types.Entity) bool {
	read := e.Permissions[types.OpRead]
	return e.Tree != nil && (read == "" || read == types.PermissionPublic) &&
		slices.ContainsFunc(service.Collections, func(c types.Collection) bool { return c.Entity == e.Name && c.HasTreeOperation() })
}

// validateTreeSchema checks what a tree takes from the compiled schema (ST-DECL-INV118): the permissions of can, the
// relations of shared, the proof that a count tells no row that the caller may not read, and the depth that SpiceDB
// answers.
func validateTreeSchema(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	var faults []ValidationError
	for _, c := range service.Collections {
		_, e := entityIndex(service.Entities, c.Entity)
		if e == nil || e.Tree == nil || !schema.Defines(e.ResourceType) {
			continue
		}
		fault := func(path, found, message string, allowed []string) {
			faults = append(faults, ValidationError{Category: "authorization", Rule: ruleCollectionTree, Path: collectionPath(c.Name) + path, Found: found, Allowed: allowed,
				Message: fmt.Sprintf("collection %q %s (ST-DECL-INV118)", c.Name, message)})
		}
		for i, name := range c.Can {
			if !schema.declaresPermission(e.ResourceType, name) {
				fault(fmt.Sprintf(".can[%d]", i), name, fmt.Sprintf("names %q in can, which is no permission of %s in the schema %s; name permissions of this type", name, e.ResourceType, schema.Path), schema.permissionsOf(e.ResourceType))
			}
		}
		caller := service.Authorization.SubjectFromIdentity
		for i, name := range c.Shared {
			if caller != "" && !schema.admitsDirectly(e.ResourceType, name, caller) {
				fault(fmt.Sprintf(".shared[%d]", i), name, fmt.Sprintf("names %q in shared, which is no relation of %s in the schema %s that a %s can hold itself; name relations that admit %s", name, e.ResourceType, schema.Path, caller, caller), schema.relationsOf(e.ResourceType, caller))
			}
		}
		if i := slices.Index(c.Operations, types.OpSize); i >= 0 && schema.namesParent(*e) {
			if reason := treeUnproved(schema, *e, types.OpRead); reason != "" {
				fault(fmt.Sprintf(".operations[%d]", i), string(types.OpSize), fmt.Sprintf("has the operation size, which counts all rows below a row, but %s, so the count could tell of rows that the caller may not read; %s, or remove size", reason, treeProofFix(*e, types.OpRead)), nil)
			}
		}
	}
	for ei, e := range service.Entities {
		if e.Tree == nil || !schema.namesParent(e) {
			continue // validateTrees and validateReferences report the parent.
		}
		if e.Tree.CountBy != "" {
			if reason := treeUnproved(schema, e, types.OpRead); reason != "" {
				faults = append(faults, ValidationError{Category: "authorization", Rule: ruleEntityTree, Path: entityPath(ei) + ".tree.count_by", Found: e.Tree.CountBy,
					Message: fmt.Sprintf("entity %q counts the children of a row by %q, but %s, so the count could tell of rows that the caller may not read; %s, or remove count_by (ST-DECL-INV118)", e.Name, e.Tree.CountBy, reason, treeProofFix(e, types.OpRead))})
			}
		}
		faults = append(faults, treeDepthFaults(service, schema, ei, e)...)
	}
	return faults
}

// TreeWarnings gives the notices of an accepted tree (ST-DECL-INV118): a collection whose delete refuses a row with
// rows below it, with the reason and the fix, and a relation of shared that each create writes for its caller, so
// that the list holds all that the caller made and not only what others shared.
func TreeWarnings(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	var warnings []ValidationError
	for _, c := range service.Collections {
		ei, e := entityIndex(service.Entities, c.Entity)
		if e == nil || e.Tree == nil {
			continue
		}
		if i := slices.Index(c.Operations, types.OpDelete); i >= 0 && schema.namesParent(*e) {
			plain := *service
			plain.Entities = types.WithoutFollows(service.Entities, types.EndingFollows(service.SchemaChanges, service.SchemaHistory))
			if ok, reason := TreeRemovable(&plain, schema, *e); !ok {
				warnings = append(warnings, ValidationError{Category: "authorization", Rule: ruleCollectionTree, Path: fmt.Sprintf("%s.operations[%d]", collectionPath(c.Name), i), Found: string(types.OpDelete),
					Message: fmt.Sprintf("collection %q deletes a row of %s, a tree, and a delete of a row with rows below it gets 409 tree.not_empty, because %s (ST-DECL-INV118)", c.Name, e.Name, reason)})
			}
		}
		for i, name := range c.Shared {
			for ri, r := range e.Relationships {
				if r.Relation == name && r.SubjectSource == types.SubjectSourceCaller {
					warnings = append(warnings, ValidationError{Category: "authorization", Rule: ruleCollectionTree, Path: fmt.Sprintf("%s.shared[%d]", collectionPath(c.Name), i), Found: name,
						Message: fmt.Sprintf("collection %q names %q in shared, and each create of %s gives this relation to its caller (%s.relationships[%d]), so the list also holds each row that the caller made; leave it out when the list is for what others shared (ST-DECL-INV118)", c.Name, name, e.Name, entityPath(ei), ri)})
				}
			}
		}
	}
	return warnings
}

// TreeCounts tells whether the schema proves that the read permission of a row of the tree of the entity holds for
// each row below it, so that a count of these rows tells nothing that the caller may not read (ST-DECL-INV118). The
// generator gives counts only then.
func TreeCounts(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity) bool {
	return service != nil && schema != nil && entity.Tree != nil && treeUnproved(schema, entity, types.OpRead) == ""
}

// TreeRemovable tells whether a delete of a row of the tree of the entity may delete the rows below it with no
// decision on each (ST-DECL-INV118): the schema proves that the delete permission of a row holds for each row below
// it, and no other reference of the declaration refers to the entity, unless its rows follow (ST-DECL-INV130). The reason of a no names what to change.
func TreeRemovable(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity) (bool, string) {
	return treeRemovable(service, schema, entity, false)
}

// TreeLeavesTrash is TreeRemovable for the delete of a row in the trash, whose child entities go with it
// (ST-SUP-RP10-LC76).
func TreeLeavesTrash(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity) bool {
	ok, _ := treeRemovable(service, schema, entity, true)
	return ok && entity.Trash != nil
}

func treeRemovable(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity, inTrash bool) (bool, string) {
	if service == nil || schema == nil || entity.Tree == nil {
		return false, "the entity declares no tree, or no schema is known"
	}
	if reason := treeUnproved(schema, entity, types.OpDelete); reason != "" {
		return false, reason + "; " + treeProofFix(entity, types.OpDelete)
	}
	// The table of an entity with dropped_by still holds its references until its contract step.
	for _, e := range service.AllEntities() {
		if inTrash && service.LeavesWithTrash(e, entity) {
			continue
		}
		for _, f := range e.Fields {
			if f.Type == types.FieldTypeRef && f.To == entity.Name && (e.Name != entity.Name || f.Name != entity.Tree.Parent) && !e.References[f.Name].Follows {
				return false, fmt.Sprintf("the field %q of %s refers to %s, and its rows would keep the row; delete them first in a command, or remove the field", f.Name, e.Name, entity.Name)
			}
		}
	}
	return true, ""
}

// namesParent tells whether the parent of the tree of the entity is a reference to itself whose relation the schema
// declares on its type for its type.
func (s *AuthzSchema) namesParent(e types.Entity) bool {
	f, ok := findField(e, e.Tree.Parent)
	return ok && f.Type == types.FieldTypeRef && f.To == e.Name && s.relationAdmits(e.ResourceType, e.References[f.Name].Relation, e.ResourceType)
}

// treeUnproved gives why the schema does not prove that the permission of the operation of a row holds for each row
// below it, or empty when it does: the parent relation admits only the type of the entity, and the permission is a
// union with a term parent->permission, directly or through more unions, by the rule of ST-DECL-INV108.
func treeUnproved(schema *AuthzSchema, e types.Entity, op types.Operation) string {
	permission, relation := e.Permissions[op], e.References[e.Tree.Parent].Relation
	switch {
	case permission == "":
		return fmt.Sprintf("entity %q names no permission for %s", e.Name, op)
	case permission == types.PermissionPublic:
		return fmt.Sprintf("the %s of entity %q is public, so the schema proves nothing for it", op, e.Name)
	case !schema.cleanRelation(e.ResourceType, relation, e.ResourceType):
		return fmt.Sprintf("the relation %q of %s in the schema %s does not admit only %s, with no caveat, expiration, wildcard or relation of it", relation, e.ResourceType, schema.Path, e.ResourceType)
	case !schema.proves(e.ResourceType, permission, schema.arrowTo(relation, e.ResourceType, permission)):
		expression := ""
		if rewrite, ok := schema.PermissionRewrite(e.ResourceType, permission); ok {
			expression = fmt.Sprintf(", which is %s,", rewriteText(rewrite))
		}
		return fmt.Sprintf("the schema %s does not prove that the permission %s of %s%s holds for each row below a row", schema.Path, permission, e.ResourceType, expression)
	}
	return ""
}

// treeProofFix tells what makes the schema prove the permission of the operation for the rows below a row.
func treeProofFix(e types.Entity, op types.Operation) string {
	permission, relation := e.Permissions[op], e.References[e.Tree.Parent].Relation
	if permission == "" || permission == types.PermissionPublic {
		return fmt.Sprintf("name a permission of the resource type for %s", op)
	}
	if relation == "" {
		relation = "parent"
	}
	return fmt.Sprintf("make it a union with the term %s->%s, and let the relation %s admit only %s", relation, permission, relation, e.ResourceType)
}

// MaxDispatchSteps is the most steps that SpiceDB takes for one check, its default maximum depth
// (--dispatch-max-depth): a check that needs more is an error, also when a shorter way grants it.
const MaxDispatchSteps = 50

// treeDepthFaults refuses a max_depth with which a permission needs more than MaxDispatchSteps steps for a row on the
// lowest level, and names the largest max_depth that fits. It reads each permission of the type of the tree, and each
// permission of the type of another entity that reaches the tree and so grows with it.
func treeDepthFaults(service *types.ServiceDeclaration, schema *AuthzSchema, ei int, e types.Entity) []ValidationError {
	depth := e.Tree.Depth()
	if e.Tree.MaxDepth != nil && !wholeIn(*e.Tree.MaxDepth, types.MinTreeDepth, types.MaxTreeDepth) {
		return nil // validateTrees reports the value.
	}
	steps := TreeSteps(service, schema, e, depth)
	if steps.Steps <= MaxDispatchSteps {
		return nil
	}
	// The steps grow with the levels, so the largest depth that fits is found by halves.
	fits, over := types.MinTreeDepth-1, depth
	for over-fits > 1 {
		if middle := (fits + over) / 2; TreeSteps(service, schema, e, middle).Steps <= MaxDispatchSteps {
			fits = middle
		} else {
			over = middle
		}
	}
	stated := strconv.Itoa(depth)
	if e.Tree.MaxDepth == nil {
		stated += ", the value when it is left out"
	}
	how := "a check of"
	if steps.Lookup {
		how = "a list of small expected cardinality on"
	}
	fix := fmt.Sprintf("give max_depth: %d, the largest that this schema permits, or give the permission fewer steps", fits)
	if fits < types.MinTreeDepth {
		fix = "no max_depth fits this schema; give the permission fewer steps"
	}
	if steps.Repeats {
		fix += "; the schema also has a relation that comes back to itself, such as a group in a group, for which the number holds one round: each further round takes more steps, so leave room for it"
	}
	return []ValidationError{{Category: "authorization", Rule: ruleEntityTree, Path: entityPath(ei) + ".tree.max_depth", Found: strconv.Itoa(depth),
		Message: fmt.Sprintf("entity %q declares a tree with the max_depth %s, but %s the permission %s of %s in the schema %s needs %d steps for a row on the lowest level, and SpiceDB takes at most %d; %s (ST-DECL-INV118)",
			e.Name, stated, how, steps.Permission, steps.ResourceType, schema.Path, steps.Steps, MaxDispatchSteps, fix)}}
}

// TreeStep is the longest check that a tree needs: the permission and its type, the steps that SpiceDB takes for it at
// most, whether it is the resource search of a list of small expected cardinality, and whether the way goes through a
// relation that comes back to itself, of which Steps holds one round.
type TreeStep struct {
	ResourceType, Permission string
	Steps                    int
	Lookup, Repeats          bool
}

// TreeSteps gives the longest check of a row on the lowest of depth levels of the tree of the entity
// (ST-DECL-INV118). It never gives fewer steps than SpiceDB takes, for a schema whose relations come back to
// themselves only through the parent of a tree, or one time through another relation.
//
// SpiceDB takes one step for each relation and each permission that it opens on the way: the permission itself, each
// relation or permission of the same type that its expression names, the target of an arrow on each subject, and the
// relation of a subject such as group#member. The operators, parentheses, self and the tuples of an arrow take none.
// Each branch counts, because a subject that is denied opens all of them, and a branch over the maximum is an error.
// SpiceDB takes no step for a permission that is only another name, such as view = read; the number holds one.
func TreeSteps(service *types.ServiceDeclaration, schema *AuthzSchema, entity types.Entity, depth int) TreeStep {
	walk := &stepWalk{schema: schema, trees: map[string]stepTree{}, done: map[stepNode]stepCount{}, index: map[stepNode]int{}, low: map[stepNode]int{}, edges: map[[2]string][]stepEdge{}}
	for _, e := range service.Entities {
		if e.Tree != nil && e.ResourceType != "" && e.References[e.Tree.Parent].Relation != "" {
			walk.trees[e.ResourceType] = stepTree{relation: e.References[e.Tree.Parent].Relation, levels: e.Tree.Depth()}
		}
	}
	walk.trees[entity.ResourceType] = stepTree{relation: entity.References[entity.Tree.Parent].Relation, levels: depth}
	var most TreeStep
	keep := func(s TreeStep) {
		if s.Steps > most.Steps {
			most = s
		}
	}
	for _, name := range schema.permissionsOf(entity.ResourceType) {
		count := walk.count(walk.top(entity.ResourceType, name))
		keep(TreeStep{ResourceType: entity.ResourceType, Permission: name, Steps: count.steps, Repeats: count.repeats})
		if entity.ExpectedCardinality == types.CardinalitySmall && name == entity.Permissions[types.OpList] {
			keep(TreeStep{ResourceType: entity.ResourceType, Permission: name, Steps: lookupSteps(count), Lookup: true, Repeats: count.repeats})
		}
	}
	for _, e := range service.Entities {
		if e.ResourceType == entity.ResourceType {
			continue
		}
		for _, name := range schema.permissionsOf(e.ResourceType) {
			if count := walk.count(walk.top(e.ResourceType, name)); count.reaches[entity.ResourceType] {
				keep(TreeStep{ResourceType: e.ResourceType, Permission: name, Steps: count.steps, Repeats: count.repeats})
			}
		}
	}
	return most
}

// lookupSteps gives the most steps of the resource search of SpiceDB (LookupResources) for a permission whose check
// takes the steps of count. The search walks the way of the check from its other end, with one step more. Below an
// intersection, an exclusion or an arrow .all() it also checks each row that it finds, with the steps that are left.
func lookupSteps(count stepCount) int {
	if count.checked {
		return 2*count.steps + 1
	}
	return count.steps + 1
}

// stepTree is the parent relation of a tree and its levels.
type stepTree struct {
	relation string
	levels   int
}

// stepNode is a relation or a permission of a type, for a row on a level of its tree, or 0 for a type with no tree.
type stepNode struct {
	typeName, name string
	level          int
}

// stepEdge is one step from a relation or a permission to the next: parent is true for the way to the parent row in
// its tree, and row is true when the step stays on the same row.
type stepEdge struct {
	typeName, name string
	parent, row    bool
}

// stepCount is the most steps from a node: whether the way goes through a cycle, whether a part of it is below an
// intersection, an exclusion or an arrow .all(), and the types that it can reach.
type stepCount struct {
	steps            int
	repeats, checked bool
	reaches          map[string]bool
}

// stepWalk finds the longest way through the schema. The way to the parent of a tree goes down one level, so it ends.
// Each other cycle is in the data, such as a group in a group: the nodes of a cycle are one component, found by the
// algorithm of Tarjan, and a way goes round it one time, which is at most two times its nodes.
type stepWalk struct {
	schema     *AuthzSchema
	trees      map[string]stepTree
	edges      map[[2]string][]stepEdge
	done       map[stepNode]stepCount
	index, low map[stepNode]int
	stack      []stepNode
}

// top gives the node of the name on a row on the lowest level of the tree of the type.
func (w *stepWalk) top(typeName, name string) stepNode {
	return stepNode{typeName, name, w.trees[typeName].levels}
}

func (w *stepWalk) count(n stepNode) stepCount {
	if count, ok := w.done[n]; ok {
		return count
	}
	w.visit(n)
	return w.done[n]
}

func (w *stepWalk) next(n stepNode) []stepNode {
	key := [2]string{n.typeName, n.name}
	edges, ok := w.edges[key]
	if !ok {
		edges = w.schema.stepEdges(n.typeName, n.name, w.trees[n.typeName].relation)
		w.edges[key] = edges
	}
	var nodes []stepNode
	for _, e := range edges {
		switch {
		case e.parent && n.level > 1:
			nodes = append(nodes, stepNode{e.typeName, e.name, n.level - 1})
		case e.parent: // A row on level 1 has no parent.
		case e.row:
			nodes = append(nodes, stepNode{e.typeName, e.name, n.level})
		default:
			nodes = append(nodes, w.top(e.typeName, e.name))
		}
	}
	return nodes
}

// visit finds the component of the node and of each node after it, and counts each component once all after it are
// counted.
func (w *stepWalk) visit(n stepNode) {
	w.index[n] = len(w.index) + 1
	w.low[n] = w.index[n]
	at := len(w.stack)
	w.stack = append(w.stack, n)
	next := w.next(n)
	self := false
	for _, m := range next {
		self = self || m == n
		if _, counted := w.done[m]; counted {
			continue
		}
		if w.index[m] == 0 {
			w.visit(m)
			w.low[n] = min(w.low[n], w.low[m])
			continue
		}
		w.low[n] = min(w.low[n], w.index[m])
	}
	if w.low[n] != w.index[n] {
		return
	}
	component := slices.Clone(w.stack[at:])
	w.stack = w.stack[:at]
	count := stepCount{reaches: map[string]bool{}}
	for _, member := range component {
		count.reaches[member.typeName] = true
		count.checked = count.checked || w.schema.checkedRewrite(member.typeName, member.name)
		for _, m := range w.next(member) {
			after, counted := w.done[m]
			if !counted {
				continue // A node of this component.
			}
			count.steps = max(count.steps, after.steps)
			count.repeats, count.checked = count.repeats || after.repeats, count.checked || after.checked
			for name := range after.reaches {
				count.reaches[name] = true
			}
		}
	}
	if len(component) > 1 || self {
		count.repeats = true
		count.steps += 2 * len(component)
	} else {
		count.steps++
	}
	for _, member := range component {
		w.done[member] = count
	}
}

// stepEdges gives each step that a check of the name of the type can take next, once each. parent is the parent
// relation of the tree of the type, or empty.
func (s *AuthzSchema) stepEdges(typeName, name, parent string) []stepEdge {
	var edges []stepEdge
	seen := map[stepEdge]bool{}
	add := func(e stepEdge) {
		if !seen[e] && s.definitions[e.typeName].has(e.name) {
			seen[e] = true
			edges = append(edges, e)
		}
	}
	definition := s.definitions[typeName]
	for _, subject := range definition.subjects[name] {
		if subject.relation != "" && subject.relation != "..." {
			add(stepEdge{typeName: subject.namespace, name: subject.relation})
		}
	}
	var walk func(*core.UsersetRewrite)
	walk = func(rewrite *core.UsersetRewrite) {
		for _, child := range rewriteChildren(rewrite) {
			tupleset, computed := "", ""
			switch {
			case child.GetComputedUserset() != nil:
				add(stepEdge{typeName: typeName, name: child.GetComputedUserset().GetRelation(), row: true})
				continue
			case child.GetUsersetRewrite() != nil:
				walk(child.GetUsersetRewrite())
				continue
			case child.GetTupleToUserset() != nil:
				tupleset, computed = child.GetTupleToUserset().GetTupleset().GetRelation(), child.GetTupleToUserset().GetComputedUserset().GetRelation()
			case child.GetFunctionedTupleToUserset() != nil:
				tupleset, computed = child.GetFunctionedTupleToUserset().GetTupleset().GetRelation(), child.GetFunctionedTupleToUserset().GetComputedUserset().GetRelation()
			}
			for _, subject := range definition.subjects[tupleset] {
				add(stepEdge{typeName: subject.namespace, name: computed, parent: tupleset == parent && subject.namespace == typeName})
			}
		}
	}
	walk(definition.rewrites[name])
	return edges
}

// checkedRewrite tells whether the expression of the permission holds an intersection, an exclusion or an arrow
// .all(), so that the resource search checks the rows that it finds.
func (s *AuthzSchema) checkedRewrite(typeName, name string) bool {
	var checked func(*core.UsersetRewrite) bool
	checked = func(rewrite *core.UsersetRewrite) bool {
		if rewrite.GetIntersection() != nil || rewrite.GetExclusion() != nil {
			return true
		}
		return slices.ContainsFunc(rewriteChildren(rewrite), func(child *core.SetOperation_Child) bool {
			return child.GetFunctionedTupleToUserset().GetFunction() == core.FunctionedTupleToUserset_FUNCTION_ALL || checked(child.GetUsersetRewrite())
		})
	}
	return checked(s.definitions[typeName].rewrites[name])
}

// rewriteChildren gives the terms of the expression, whatever its operator.
func rewriteChildren(rewrite *core.UsersetRewrite) []*core.SetOperation_Child {
	switch {
	case rewrite.GetUnion() != nil:
		return rewrite.GetUnion().GetChild()
	case rewrite.GetIntersection() != nil:
		return rewrite.GetIntersection().GetChild()
	}
	return rewrite.GetExclusion().GetChild()
}

// admitsDirectly tells whether the relation of the type admits a subject of the type subjectType itself, and not only
// its wildcard or a relation of it.
func (s *AuthzSchema) admitsDirectly(typeName, relation, subjectType string) bool {
	return slices.ContainsFunc(s.definitions[typeName].subjects[relation], func(subject schemaSubject) bool {
		return subject.namespace == subjectType && !subject.wildcard && (subject.relation == "" || subject.relation == "...")
	})
}

// relationsOf gives the relations of the type that admit a subject of the type subjectType itself.
func (s *AuthzSchema) relationsOf(typeName, subjectType string) []string {
	return slices.DeleteFunc(s.Relations(typeName), func(name string) bool { return !s.admitsDirectly(typeName, name, subjectType) })
}

// selfReferences gives the optional references of the entity to itself.
func selfReferences(e types.Entity) []string {
	var names []string
	for _, f := range e.Fields {
		if f.Type == types.FieldTypeRef && f.To == e.Name && f.Optional {
			names = append(names, f.Name)
		}
	}
	return names
}

// publicEnums gives the public enum fields of the entity.
func publicEnums(e types.Entity) []string {
	var names []string
	for _, f := range e.Fields {
		if f.Type == types.FieldTypeEnum && f.Public() {
			names = append(names, f.Name)
		}
	}
	return names
}

// treeOperationsOf gives the operations of a tree that the collection has, in its order.
func treeOperationsOf(c types.Collection) []types.Operation {
	return slices.DeleteFunc(slices.Clone(c.Operations), func(o types.Operation) bool { return !o.OfTree() })
}

// operationText gives the operations as a text, such as children, path and size.
func operationText(operations []types.Operation) string {
	names := operationList(operations)
	if i := strings.LastIndex(names, ", "); i >= 0 {
		return names[:i] + " and " + names[i+2:]
	}
	return names
}

// repeated calls report with the place of each name that the list held before.
func repeated(names []string, report func(i int, name string)) {
	for i, name := range names {
		if slices.Contains(names[:i], name) {
			report(i, name)
		}
	}
}

// wholeIn tells whether the value is a whole number from low to high.
func wholeIn(value float64, low, high int) bool {
	return value >= float64(low) && value <= float64(high) && value == float64(int(value))
}

// number writes a number of the declaration with no exponent.
func number(value float64) string { return strconv.FormatFloat(value, 'f', -1, 64) }

// treeWithinWarning is the warning of WithinWarnings for the parent of a tree with no within, beside the field f that
// refers to another entity: the rows above and below a row may then belong to another row of that entity.
func treeWithinWarning(ei int, e types.Entity, f types.Field, collections []types.Collection) ValidationError {
	// The first field that within may name, which each row holds, is the one to suggest.
	for _, other := range e.Fields {
		if _, held := withinField(e, other.Name, collections); held && other.To != e.Name {
			f = other
			break
		}
	}
	return ValidationError{Category: "authorization", Rule: "reference-within", Path: fmt.Sprintf("entities[%d].references.%s", ei, e.Tree.Parent), Found: e.Tree.Parent,
		Allowed: []string{f.Name, types.WithinNone},
		Message: fmt.Sprintf("entity %q is a tree by its parent %q, and each row also refers to a %s by %s; a row may have a parent under another %s, so one tree may hold the rows of more than one. Add within: %s to the reference %s to hold a row and its parent under the same %s, or within: none when a tree crosses it on purpose",
			e.Name, e.Tree.Parent, f.To, f.Name, f.To, f.Name, e.Tree.Parent, f.To)}
}
