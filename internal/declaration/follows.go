package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

const ruleFollows = "reference-follows"

// followsSlots are the slots that a delete of a row through its collection calls. Nothing calls them for a row that goes
// with another one.
var followsSlots = []string{"before_delete", "after_delete", "on_entity_changed"}

// follower is a reference with follows: true, of the entity From to the entity To.
type follower struct {
	index    int
	From, To types.Entity
	field    types.Field
}

// followers gives the references with follows: true in the order of the declaration.
func followers(entities []types.Entity) []follower {
	var out []follower
	for i, e := range entities {
		for _, f := range e.Fields {
			if f.Type != types.FieldTypeRef || !e.References[f.Name].Follows {
				continue
			}
			if _, to := entityIndex(entities, f.To); to != nil {
				out = append(out, follower{index: i, From: e, To: *to, field: f})
			}
		}
	}
	return out
}

func (f follower) path() string {
	return fmt.Sprintf("%s.references.%s.follows", entityPath(f.index), f.field.Name)
}

func (f follower) fault(category, format string, args ...any) ValidationError {
	return ValidationError{Category: category, Rule: ruleFollows, Path: f.path(), Found: "true",
		Message: fmt.Sprintf("the rows of %s follow %s by the reference %q, but ", f.From.Name, f.To.Name, f.field.Name) + fmt.Sprintf(format, args...) + " (ST-DECL-INV130)"}
}

// validateFollows checks each reference with follows: true, as far as the declaration alone tells (ST-DECL-INV130).
// followsFaults checks it against the schema. It checks the declaration once more with no follows on each reference whose
// unfollows change is at its expand step: a row by such a reference keeps the row that it names already, so no row above
// that one may go with another one.
func validateFollows(service *types.ServiceDeclaration) []ValidationError {
	faults := validateFollowers(service)
	ending := types.EndingFollows(service.SchemaChanges, service.SchemaHistory)
	if len(ending) == 0 {
		return faults
	}
	plain := *service
	plain.Entities = types.WithoutFollows(service.Entities, ending)
	for _, fault := range validateFollowers(&plain) {
		if slices.ContainsFunc(faults, func(f ValidationError) bool { return f.Path == fault.Path && f.Message == fault.Message }) {
			continue
		}
		for i, change := range service.SchemaChanges {
			if change.Kind == types.UnfollowsKind && ending[types.FieldKey{Entity: change.Entity, Field: change.Field}] {
				fault.Message = fmt.Sprintf("the schema change %q takes follows off the reference %q of %s, and without it %s: %s. Give that reference an unfollows step too, in the same release or in one before", change.ID, change.Field, change.Entity, fault.Path, fault.Message)
				fault.Path, fault.Found = schemaChangePath(i), change.ID
				break
			}
		}
		faults = append(faults, fault)
	}
	return faults
}

func validateFollowers(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	all := followers(service.Entities)
	for _, e := range service.DroppedEntities {
		for _, f := range e.Fields {
			if f.Type == types.FieldTypeRef && e.References[f.Name].Follows {
				faults = append(faults, ValidationError{Category: "reference", Rule: ruleFollows, Path: fmt.Sprintf("entities.%s.references.%s.follows", e.Name, f.Name), Found: "true",
					Message: fmt.Sprintf("the drop %s removes %s, whose rows follow %s by the reference %q: a delete of a row of %s would leave them; keep %s, take follows off the reference with a schema change of kind unfollows, and drop %s in the release after its contract step (ST-DECL-INV130)", e.DroppedBy, e.Name, f.To, f.Name, f.To, e.Name, e.Name)})
			}
		}
	}
	bound := map[string][]string{}
	for _, slot := range service.Slots {
		if c, ok := collectionNamed(service.Collections, slot.Collection); ok && slices.Contains(followsSlots, slot.Slot) {
			bound[c.Entity] = append(bound[c.Entity], slot.Slot+" of "+c.Name)
		}
	}
	for _, f := range all {
		fault := func(format string, args ...any) { faults = append(faults, f.fault("reference", format, args...)) }
		owned := func(e types.Entity) bool { return e.Tenant == "" || e.Tenant == "owned" }
		if f.From.Name == f.To.Name {
			if f.From.Tree != nil && f.From.Tree.Parent == f.field.Name {
				fault("it is the parent of a tree, whose rows go with the row above them already; remove follows")
			} else {
				fault("the entity refers to itself; declare a tree with this reference as its parent, or remove follows")
			}
			continue
		}
		switch {
		case isLedger(f.From):
			fault("%s is a ledger, whose rows no delete removes; remove follows", f.From.Name)
		case isLedger(f.To):
			fault("%s is a ledger, whose rows no delete removes; remove follows", f.To.Name)
		case !owned(f.From) || !owned(f.To):
			fault("a delete takes only rows of one tenant with it, and both entities are not owned by a tenant; remove follows")
		}
		// A row below a removed row of its own tree goes by the tree. The two must agree, so each row of a tree names the row
		// that its parent names.
		if tree := f.From.Tree; tree != nil && (f.field.Optional || f.From.References[tree.Parent].WithinField() != f.field.Name) {
			fault("%s is a tree whose rows need not name the same row of %s as the row above them; make %q required and give the reference %q within: %s, or remove follows", f.From.Name, f.To.Name, f.field.Name, tree.Parent, f.field.Name)
		}
		if way, circle := followsWay(all, f, nil); circle {
			fault("the way %s comes back to an entity on it; remove follows from one of these references", strings.Join(way, " to "))
		} else if len(way) > types.MaxFollows+1 {
			fault("the way %s has %d such references, and at most %d are allowed; remove follows from one of them, and delete these rows in a command", strings.Join(way, " to "), len(way)-1, types.MaxFollows)
		}
		if !writtenBy(service, f.From.Name) {
			fault("no collection, command or worker of the service writes %s, so the delete of %s has no code that deletes its rows; add a collection over %s, or remove follows", f.From.Name, f.To.Name, f.From.Name)
		}
		if slots := bound[f.From.Name]; len(slots) > 0 {
			fault("a delete of %s calls no slot of %s, and the declaration binds %s; do this work in the slot of %s or in a worker that takes the deleted event, or remove follows", f.To.Name, f.From.Name, strings.Join(slots, ", "), f.To.Name)
		}
		// Who asks for the delete of one row must not decide over another row above, which the caller may not even see.
		for _, other := range f.From.Fields {
			ref := f.From.References[other.Name]
			if _, to := entityIndex(service.Entities, other.To); other.Type == types.FieldTypeRef && to != nil && to.ResourceType != "" && to.Name != f.From.Name && !ref.Follows {
				fault("%s also refers to %s by %q, which has a resource type and no follows: a delete of %s would take a row out of %s with no decision there; add follows: true to that reference too, or remove it here", f.From.Name, to.Name, other.Name, f.To.Name, to.Name)
			}
		}
		// A row with no resource type has no permission of its own: a delete of it is decided on each row that it names, and
		// who may delete one of these need not hold the permission on the other.
		if f.From.ResourceType == "" {
			for _, other := range f.From.Fields {
				if other.Type == types.FieldTypeRef && other.Name != f.field.Name && f.From.References[other.Name].Permission != "" {
					fault("%s has no resource type and also refers to %s by %q, so each of its rows is decided on both rows, and a right on one proves nothing for the other: a delete of %s would take a row away from who holds the %s; give %s a resource type whose delete permission is a union with a term for each of these references, or remove follows", f.From.Name, other.To, other.Name, f.To.Name, other.To, f.From.Name)
				}
			}
		}
		// A row that keeps a follower in the table would stop the delete half way, and it would for ever: also a row of the
		// same entity, which another person can make. A dropped entity keeps its table until its contract step.
		for _, e := range service.AllEntities() {
			for _, other := range e.Fields {
				if other.Type != types.FieldTypeRef || other.To != f.From.Name || e.References[other.Name].Follows {
					continue
				}
				switch {
				case e.Name != f.From.Name:
					fault("%s refers to %s by %q with no follows, so a row of %s would keep a row of %s; add follows: true to that reference too, or remove it here", e.Name, f.From.Name, other.Name, e.Name, f.From.Name)
				case e.Tree == nil || e.Tree.Parent != other.Name:
					fault("%s refers to itself by %q, so a row of %s would keep another one; move that reference to an entity of its own that follows both rows, or remove follows here", e.Name, other.Name, e.Name)
				}
			}
		}
	}
	return faults
}

// writtenBy tells whether a part of the service has the code that deletes a row of the entity: a collection over it, or a
// command or a worker that writes it.
func writtenBy(service *types.ServiceDeclaration, entity string) bool {
	return slices.ContainsFunc(service.Collections, func(c types.Collection) bool { return c.Entity == entity }) ||
		slices.ContainsFunc(service.Commands, func(c types.Command) bool { return slices.Contains(c.Writes, entity) }) ||
		slices.ContainsFunc(service.Workers, func(w types.Worker) bool { return slices.Contains(w.Writes, entity) })
}

// followsWay gives the names of the entities on the longest way of references with follows from f upwards, and whether
// the way comes back to an entity on it.
func followsWay(all []follower, f follower, before []string) (way []string, circle bool) {
	before = append(slices.Clone(before), f.From.Name)
	if slices.Contains(before, f.To.Name) {
		return append(before, f.To.Name), true
	}
	longest := append(before, f.To.Name)
	for _, next := range all {
		if next.From.Name != f.To.Name || next.From.Name == next.To.Name {
			continue
		}
		way, circle := followsWay(all, next, before)
		if circle {
			return way, true
		}
		if len(way) > len(longest) {
			longest = way
		}
	}
	return longest, false
}

// followsFaults checks each reference with follows: true against the schema (ST-DECL-INV130): a delete of the
// referenced row decides nothing on the rows that go with it, so the schema must prove that its permission holds for
// each of them. The trash of that row takes them away too, and for good at the end of its time, so its permission must hold
// for the trash of each of them, or for the delete of a row with no trash of its own.
func followsFaults(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	var faults []ValidationError
	for _, f := range followers(service.Entities) {
		if f.From.Name == f.To.Name {
			continue // validateFollows reports it.
		}
		reason := followsUnproved(schema, f, types.OpDelete, types.OpDelete)
		if reason == "" && f.To.Trash != nil {
			own := types.OpDelete
			if f.From.Trash != nil {
				own = types.OpTrash
			}
			reason = followsUnproved(schema, f, types.OpTrash, own)
		}
		if reason != "" {
			faults = append(faults, f.fault("authorization", "%s", reason))
		}
	}
	return faults
}

// followsUnproved gives why the schema does not prove that the permission of the operation op on a referenced row holds
// for the operation does on each row that follows it, with the fix, or empty when it does: the relation of the reference
// admits only the type of the referenced entity, and the permission of the row is a union with a term
// relation->permission, by the rule of ST-DECL-INV108. An entity with no resource type needs no proof: it is decided on
// the referenced row alone, because validateFollowers refuses one with another reference that has a permission.
func followsUnproved(schema *AuthzSchema, f follower, op, does types.Operation) string {
	above, relation := f.To.Permissions[op], f.From.References[f.field.Name].Relation
	for i, e := range []types.Entity{f.To, f.From} {
		of := []types.Operation{op, does}[i]
		if e.ResourceType == "" {
			continue
		}
		switch e.Permissions[of] {
		case "":
			return fmt.Sprintf("%s names no permission for %s, which decides who may %s the rows; name it in its permissions, or remove follows", e.Name, of, of)
		case types.PermissionPublic:
			return fmt.Sprintf("the permission of %s for %s is public, so the schema proves nothing for it; name a permission, or remove follows", e.Name, of)
		}
	}
	if f.From.ResourceType == "" {
		return ""
	}
	own := f.From.Permissions[does]
	if !schema.cleanRelation(f.From.ResourceType, relation, f.To.ResourceType) {
		return fmt.Sprintf("the relation %q of %s in the schema %s does not admit only %s, with no caveat, expiration, wildcard or relation of it, so the schema proves nothing for the rows; let it admit only %s, or remove follows",
			relation, f.From.ResourceType, schema.Path, f.To.ResourceType, f.To.ResourceType)
	}
	if !schema.proves(f.From.ResourceType, own, schema.arrowTo(relation, f.To.ResourceType, above)) {
		return fmt.Sprintf("the schema %s does not prove that who may %s a row of %s may %s each row of %s that follows it; make %s of %s a union with the term %s->%s, or remove follows",
			schema.Path, op, f.To.Name, does, f.From.Name, own, f.From.ResourceType, relation, above)
	}
	return ""
}

// collectionNamed gives the collection of the name.
func collectionNamed(collections []types.Collection, name string) (types.Collection, bool) {
	i := slices.IndexFunc(collections, func(c types.Collection) bool { return c.Name == name })
	if i < 0 {
		return types.Collection{}, false
	}
	return collections[i], true
}
