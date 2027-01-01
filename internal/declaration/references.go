package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateReferences checks the References of each entity when the service binds authorization (ST-DECL-INV85):
// each field that refers to an entity with a resource type names a relation that the schema declares on the
// entity's own resource type for the referenced type, and a permission that the schema declares on the referenced
// resource type. A reference that leaves either out, names one that the schema does not declare, or is given for a
// field that is no such reference is refused, naming the field.
//
// A child entity has no resource type of its own (ST-SUP-RP10-LC05), so no relation can name its rows and the runtime
// writes none: each such field names the permission alone, and a relation is refused (ST-DECL-Q57). One of these
// references is required, because a row that sets none of them has no parent to decide on.
func validateReferences(entities []types.Entity, schema *AuthzSchema) []ValidationError {
	var faults []ValidationError
	byName := map[string]*types.Entity{}
	for i := range entities {
		byName[entities[i].Name] = &entities[i]
	}
	for ei, e := range entities {
		path := fmt.Sprintf("entities[%d]", ei)
		references := map[string]bool{}
		child, decided := e.ResourceType == "", false
		var optional []string
		for _, f := range e.Fields {
			to := byName[f.To]
			if f.Type != types.FieldTypeRef || to == nil || to.ResourceType == "" {
				continue
			}
			references[f.Name] = true
			decided = decided || !f.Optional
			if f.Optional {
				optional = append(optional, f.Name)
			}
			fault := func(key, found, message string, allowed []string) {
				faults = append(faults, ValidationError{Category: "authorization", Rule: "entity-references",
					Path: path + ".references." + f.Name + key, Found: found, Allowed: allowed,
					Message: fmt.Sprintf("entity %q field %q refers to %s, which has a resource type: %s", e.Name, f.Name, to.Name, message)})
			}
			ref, ok := e.References[f.Name]
			switch {
			case !ok && child:
				fault("", f.Name, fmt.Sprintf("name the permission of %s that decides the rows of %s in references, and no relation, because %s is a child entity with no resource type of its own", to.Name, e.Name, e.Name), schema.permissionsOf(to.ResourceType))
				continue
			case !ok:
				fault("", f.Name, "name its relation and its permission in references", nil)
				continue
			case child && ref.Relation != "":
				fault(".relation", ref.Relation, fmt.Sprintf("remove the relation %q, because %s is a child entity with no resource type of its own, so the runtime writes no relation for its rows; keep the permission alone, or give %s a resource type of its own", ref.Relation, e.Name, e.Name), nil)
			case child:
				// A child entity has no relation to name.
			case ref.Relation == "":
				fault(".relation", f.Name, "name the relation that the runtime writes to the referenced row", nil)
			case schema != nil && !schema.relationAdmits(e.ResourceType, ref.Relation, to.ResourceType):
				fault(".relation", ref.Relation, fmt.Sprintf("the schema %s declares no relation %q on %q for %q", schema.Path, ref.Relation, e.ResourceType, to.ResourceType), nil)
			}
			switch {
			case ref.Permission == "":
				fault(".permission", f.Name, "name the permission that a create and a move decide on the referenced row", nil)
			case schema != nil && !schema.declaresPermission(to.ResourceType, ref.Permission):
				fault(".permission", ref.Permission, fmt.Sprintf("the schema %s declares no permission %q on %q", schema.Path, ref.Permission, to.ResourceType), schema.permissionsOf(to.ResourceType))
			}
		}
		if child && len(references) > 0 && !decided {
			faults = append(faults, ValidationError{Category: "authorization", Rule: "child-entity", Path: path + ".fields", Found: strings.Join(optional, ", "),
				Message: fmt.Sprintf("entity %q has no resource type of its own, so each of its rows is decided on a row that it refers to, but each reference to an entity with a resource type is optional (%s): a row with none of them set would be decided on nothing; make one of these fields required, or give %s a resource type of its own", e.Name, strings.Join(optional, ", "), e.Name)})
		}
		for _, name := range sortedKeys(e.References) {
			if !references[name] {
				faults = append(faults, ValidationError{Category: "authorization", Rule: "entity-references", Path: path + ".references." + name, Found: name,
					Allowed: sortedKeys(references), Message: fmt.Sprintf("entity %q gives references for %q, which is no field that refers to an entity with a resource type", e.Name, name)})
			}
		}
	}
	return faults
}

// validateRelationWriters checks that at most one part of each entity writes a relation of its rows (ST-DECL-INV85): a
// relationship, a reference, or the relation tenant when the schema gives it the subject type tenant. The runtime
// deletes the tuple of a reference that a row leaves, which would take away the tuple that the other part still needs,
// so it refuses such an entity when the service starts (command.NewEntity).
func validateRelationWriters(entities []types.Entity, schema *AuthzSchema) []ValidationError {
	var faults []ValidationError
	for ei, e := range entities {
		if e.ResourceType == "" {
			continue
		}
		writers := map[string]string{}
		if schema != nil && schema.relationAdmits(e.ResourceType, TenantRelation, TenantResourceType) {
			writers[TenantRelation] = "the relation of each row to its tenant"
		}
		write := func(path, relation, writer, other string) {
			if relation == "" {
				return
			}
			first, taken := writers[relation]
			if !taken {
				writers[relation] = writer
				return
			}
			faults = append(faults, ValidationError{Category: "authorization", Rule: "relation-writer", Path: fmt.Sprintf("entities[%d].%s.relation", ei, path), Found: relation,
				Message: fmt.Sprintf("entity %q writes the relation %s#%s in two parts, %s and %s; a change of one would take away the relationship of the other, so the service does not start; %s", e.Name, e.ResourceType, relation, first, writer, other)})
		}
		for ri, r := range e.Relationships {
			write(fmt.Sprintf("relationships[%d]", ri), r.Relation, fmt.Sprintf("the relationship %d", ri+1), "keep one of them, or give this relationship a relation of its own in the schema")
		}
		for _, f := range e.Fields {
			if ref, ok := e.References[f.Name]; ok {
				write("references."+f.Name, ref.Relation, "the reference "+f.Name, "give the reference "+f.Name+" a relation of its own in the schema, and name both relations in the permissions that need them")
			}
		}
	}
	return faults
}

// relationAdmits tells whether the definition resourceType declares relation with the subject type subjectType.
func (s *AuthzSchema) relationAdmits(resourceType, relation, subjectType string) bool {
	definition, ok := s.definitions[resourceType]
	return ok && slices.Contains(definition.relations[relation], subjectType)
}

// declaresPermission tells whether the definition resourceType declares the permission.
func (s *AuthzSchema) declaresPermission(resourceType, permission string) bool {
	definition, ok := s.definitions[resourceType]
	return ok && definition.permissions[permission]
}

// permissionsOf gives the permission names of the definition resourceType, or none with no schema.
func (s *AuthzSchema) permissionsOf(resourceType string) []string {
	if s == nil {
		return nil
	}
	return sortedKeys(s.definitions[resourceType].permissions)
}

// validateChildEntities refuses each use of a child entity that no decision on its parent guards (ST-DECL-Q57). The
// runtime decides a row of a child, an entity with no resource type and a reference to an entity with one, on the row
// that it refers to, but only in a command (ST-SUP-RP10-LC05, ST-SUP-RP10-LC13). So a declaration that binds
// authorization is refused when:
//   - a child states permissions, relationships or context fields, or belongs to no tenant: none of them would be
//     decided on;
//   - a command writes a child and names a required parent of it in neither its writes nor its reads: the runtime
//     decides each write and each locked read on the loaded row of the parent, which such a command cannot load, so
//     each of them would fail when the service runs (ST-DECL-INV38);
//   - a worker writes or reads a child, or an entity whose references reach an entity with a resource type only
//     through a child: a worker reads such a row with no lock and creates it with no decision;
//   - a query reads a child: the query runtime decides only an entity with a resource type;
//   - a collection that writes rows serves an entity that refers to a child: the request gives the reference, and a
//     reference is decided only on an entity with a resource type.
//
// A collection over a child is refused by validateAuthorizationCoverage.
func validateChildEntities(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	fault := func(path, found, message string) {
		faults = append(faults, ValidationError{Category: "authorization", Rule: "child-entity", Path: path, Found: found, Message: message})
	}
	byName := map[string]types.Entity{}
	for _, e := range service.Entities {
		byName[e.Name] = e
	}
	for ei, e := range service.Entities {
		if child, _ := childEntity(e, byName); !child {
			continue
		}
		path := fmt.Sprintf("entities[%d]", ei)
		for _, part := range []struct {
			key, what string
			given     bool
		}{{"permissions", "permissions", len(e.Permissions) > 0}, {"relationships", "relationships", len(e.Relationships) > 0},
			{"context_fields", "context fields", len(e.ContextFields) > 0}} {
			if part.given {
				fault(path+"."+part.key, e.Name, fmt.Sprintf("entity %q names %s but no resource type, so nothing would decide on them: it is a child entity, whose rows are decided on the row that they refer to; remove the %s, or give the entity a resource type of its own", e.Name, part.what, part.what))
			}
		}
		if e.Tenant == types.TenantSystem {
			fault(path+".tenant", e.Tenant, fmt.Sprintf("entity %q has the tenant system and refers to an entity with a resource type, whose rows a tenant owns; remove the tenant, or the reference", e.Name))
		}
	}
	for ci, command := range service.Commands {
		for i, name := range command.Writes {
			child := byName[name]
			if ok, _ := childEntity(child, byName); !ok {
				continue
			}
			missing := map[string]bool{}
			for _, f := range child.Fields {
				if f.Type != types.FieldTypeRef || f.Optional || byName[f.To].ResourceType == "" || missing[f.To] || slices.Contains(command.Writes, f.To) || slices.Contains(command.Reads, f.To) {
					continue
				}
				missing[f.To] = true
				fault(fmt.Sprintf("%s.writes[%d]", commandPath(ci), i), name, fmt.Sprintf("command %q writes %s, a child entity with no resource type of its own, but names its parent %s (field %q) in neither writes nor reads: each write and each locked read of %s is decided on the loaded row of its parent, which the command cannot load; add %s to reads, or to writes when the command changes it", command.Name, name, f.To, f.Name, name, f.To))
			}
		}
	}
	for wi, worker := range service.Workers {
		for _, list := range []struct {
			key   string
			names []string
		}{{"writes", worker.Writes}, {"reads", worker.Reads}} {
			for i, name := range list.names {
				if e, ok := byName[name]; ok && e.ResourceType == "" && reachesResourceType(e, byName, map[string]bool{}) {
					fault(fmt.Sprintf("%s.%s[%d]", workerPath(wi), list.key, i), name, fmt.Sprintf("worker %q names %s in %s, a child entity with no resource type of its own: a worker reads a row of a child, and creates one, with no decision on the row that it refers to (ST-DECL-Q57); give %s a resource type of its own, or do this work in a command", worker.Name, name, list.key, name))
				}
			}
		}
	}
	for qi, query := range service.Queries {
		for i, name := range query.Reads {
			if child, _ := childEntity(byName[name], byName); child {
				fault(fmt.Sprintf("%s.reads[%d]", queryPath(qi), i), name, fmt.Sprintf("query %q reads %s, a child entity with no resource type of its own, and a query decides only the rows of an entity with one; read %s in a command, or give it a resource type of its own", query.Name, name, name))
			}
		}
	}
	for _, collection := range service.Collections {
		e, ok := byName[collection.Entity]
		if !ok || !slices.ContainsFunc(collection.Operations, writesRows) {
			continue
		}
		for _, f := range e.Fields {
			to, ok := byName[f.To]
			if f.Type != types.FieldTypeRef || !ok || to.ResourceType != "" || !reachesResourceType(to, byName, map[string]bool{}) {
				continue
			}
			fault("collections."+collection.Name+".operations", f.Name, fmt.Sprintf("the collection %q writes %s, whose field %q refers to %s, a child entity with no resource type of its own: the request names the row of %s, and nothing decides that the caller may act on it; write %s in a command, or give %s a resource type of its own", collection.Name, e.Name, f.Name, to.Name, to.Name, e.Name, to.Name))
		}
	}
	return faults
}

// writesRows tells whether the operation of a collection writes a row from the body of a request, so that the body can
// name another row. The body of a restore holds only new values of unique fields, and none of them is a reference
// (ST-SUP-RP10-LC72).
func writesRows(op types.Operation) bool {
	switch op {
	case types.OpRead, types.OpList, types.OpDelete:
		return false
	}
	return !op.OfTree() && !op.OfMarks()
}

// reachesResourceType tells whether a reference of the entity names an entity with a resource type, or an entity
// that reaches one: its rows then hang under rows that the authorization protects.
func reachesResourceType(e types.Entity, byName map[string]types.Entity, visited map[string]bool) bool {
	if visited[e.Name] {
		return false
	}
	visited[e.Name] = true
	for _, f := range e.Fields {
		if to, ok := byName[f.To]; f.Type == types.FieldTypeRef && ok && (to.ResourceType != "" || reachesResourceType(to, byName, visited)) {
			return true
		}
	}
	return false
}

// validateWithin checks the within of each reference (ST-DECL-INV93, ST-DECL-Q42): within is none, or a field that
// the entity and the referenced entity both declare, each a reference to the same entity that is required or is the
// scope field of a collection over its entity, and not the reference itself. Any other within is refused, naming the
// entity, the reference and the field.
func validateWithin(entities []types.Entity, collections []types.Collection) []ValidationError {
	var faults []ValidationError
	byName := map[string]*types.Entity{}
	for i := range entities {
		byName[entities[i].Name] = &entities[i]
	}
	for ei, e := range entities {
		for _, name := range sortedKeys(e.References) {
			ref := e.References[name]
			if ref.Within == "" || ref.Within == types.WithinNone {
				continue
			}
			fault := func(message string) {
				faults = append(faults, ValidationError{Category: "authorization", Rule: "reference-within",
					Path: fmt.Sprintf("entities[%d].references.%s.within", ei, name), Found: ref.Within,
					Message: fmt.Sprintf("entity %q reference %q is held within %q, but %s; name a field that both rows declare as a required reference to the same entity, or within: none", e.Name, name, ref.Within, message)})
			}
			reference, ok := findField(e, name)
			to := byName[reference.To]
			switch {
			case ref.Within == name:
				fault("a reference cannot be held within itself")
				continue
			case !ok || reference.Type != types.FieldTypeRef || to == nil:
				// validateReferences refuses References of a field that is no reference.
				continue
			}
			own, ok := withinField(e, ref.Within, collections)
			if !ok {
				fault(fmt.Sprintf("entity %q declares no required reference %q", e.Name, ref.Within))
				continue
			}
			theirs, ok := withinField(*to, ref.Within, collections)
			if !ok {
				fault(fmt.Sprintf("the referenced entity %q declares no required reference %q", to.Name, ref.Within))
				continue
			}
			if own.To != theirs.To {
				fault(fmt.Sprintf("%q refers to %s on %q and to %s on %q", ref.Within, own.To, e.Name, theirs.To, to.Name))
			}
		}
	}
	return faults
}

// withinField gives the field name of the entity e when it is a reference that is required, or that is the scope
// field of a collection over e, which a row of the collection always holds (ST-DECL-INV93).
func withinField(e types.Entity, name string, collections []types.Collection) (types.Field, bool) {
	f, ok := findField(e, name)
	if !ok || f.Type != types.FieldTypeRef || f.To == "" {
		return types.Field{}, false
	}
	if !f.Optional {
		return f, true
	}
	for _, c := range collections {
		if c.Entity == e.Name && c.ScopeField() == name {
			return f, true
		}
	}
	return types.Field{}, false
}

// WithinWarnings gives one warning for each reference with no within when the entity and the referenced entity both
// declare a reference to the same third entity (ST-DECL-INV93): such a reference may join the rows of two
// ancestors. The warning names the entity, the reference and the shared field, and tells how to declare within or
// within: none. It is a warning, not a fault, because a link across an ancestor can be intended.
func WithinWarnings(service *types.ServiceDeclaration) []ValidationError {
	if service == nil {
		return nil
	}
	var warnings []ValidationError
	byName := map[string]*types.Entity{}
	for i := range service.Entities {
		byName[service.Entities[i].Name] = &service.Entities[i]
	}
	for ei, e := range service.Entities {
		for _, name := range sortedKeys(e.References) {
			if e.References[name].Within != "" {
				continue
			}
			reference, ok := findField(e, name)
			to := byName[reference.To]
			if !ok || reference.Type != types.FieldTypeRef || to == nil {
				continue
			}
			for _, f := range e.Fields {
				if f.Name == name || f.Type != types.FieldTypeRef || f.To == "" || f.To == to.Name {
					continue
				}
				if !slices.ContainsFunc(to.Fields, func(g types.Field) bool { return g.Type == types.FieldTypeRef && g.To == f.To }) {
					continue
				}
				if e.Tree != nil && e.Tree.Parent == name {
					warnings = append(warnings, treeWithinWarning(ei, e, f, service.Collections))
					break
				}
				warnings = append(warnings, ValidationError{Category: "authorization", Rule: "reference-within",
					Path: fmt.Sprintf("entities[%d].references.%s", ei, name), Found: name, Allowed: []string{f.Name, types.WithinNone},
					Message: fmt.Sprintf("entity %q reference %q refers to %s, and both %s and %s refer to %s; a row may refer to a row under another %s. Add within: %s to the reference to hold both rows under the same %s, or within: none when the reference crosses it on purpose", e.Name, name, to.Name, e.Name, to.Name, f.To, f.To, f.Name, f.To)})
				break
			}
		}
	}
	return warnings
}

// validateAtMost checks the at_most of each reference (ST-DECL-INV127): a whole number from 1 to types.MaxAtMost, on a
// field that refers to an entity.
func validateAtMost(entities []types.Entity) []ValidationError {
	var faults []ValidationError
	for ei, e := range entities {
		for _, name := range sortedKeys(e.References) {
			most := e.References[name].AtMost
			if most == nil {
				continue
			}
			fault := func(message string) {
				faults = append(faults, ValidationError{Category: "entity", Rule: "reference-at-most",
					Path: fmt.Sprintf("entities[%d].references.%s.at_most", ei, name), Found: fmt.Sprint(*most),
					Message: fmt.Sprintf("entity %q reference %q states at_most, the most rows of %s that name one row through it, but %s", e.Name, name, e.Name, message)})
			}
			if f, ok := findField(e, name); !ok || f.Type != types.FieldTypeRef {
				fault("the field is no reference to an entity")
			} else if *most < 1 || *most > types.MaxAtMost {
				fault(fmt.Sprintf("it is not a whole number from 1 to %d", types.MaxAtMost))
			}
		}
	}
	return faults
}

// AtMostWarnings gives one warning for each at_most of a reference with no index that begins with it: each create then
// reads the rows of the tenant one by one to count. A list of a collection that is scoped by the reference brings the
// index, and so does a unique key that begins with it.
func AtMostWarnings(service *types.ServiceDeclaration) []ValidationError {
	var warnings []ValidationError
	for ei, e := range service.Entities {
		for _, name := range sortedKeys(e.References) {
			if e.References[name].AtMost == nil || slices.ContainsFunc(e.Fields, func(f types.Field) bool {
				return f.Name == name && f.Unique || len(f.UniqueComposite) > 0 && f.UniqueComposite[0] == name
			}) || slices.ContainsFunc(service.Collections, func(c types.Collection) bool {
				_, scoped := c.Scope[name]
				return c.Entity == e.Name && scoped && slices.Contains(c.Operations, types.OpList)
			}) {
				continue
			}
			warnings = append(warnings, ValidationError{Category: "entity", Rule: "reference-at-most", Path: fmt.Sprintf("entities[%d].references.%s.at_most", ei, name), Found: name,
				Message: fmt.Sprintf("entity %q counts its rows of one %s for each new row, and no index finds them; add a collection over %s with the scope %s and the operation list, whose index serves the count too", e.Name, name, e.Name, name)})
		}
	}
	return warnings
}
