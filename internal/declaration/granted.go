package declaration

import (
	"fmt"
	"slices"
	"strings"

	core "github.com/authzed/spicedb/pkg/proto/core/v1"

	"github.com/910-software-solutions/stego/internal/types"
)

// usedPermission is one field of the declaration that names a permission, with the resource type that it is decided
// on.
type usedPermission struct {
	path, resourceType, permission string
}

// node gives the name of the permission in the schema, such as order#view.
func (u usedPermission) node() string { return u.resourceType + "#" + u.permission }

// UngrantedPermissionWarnings gives one warning for each permission that the declaration names and that nobody can
// hold: each path of the permission needs a tuple of a relation that no part of the declaration writes. Checking
// accepts such a declaration, and then each request is denied and each list is empty, with no other sign. It warns only
// of a permission on a type whose rows the declaration can make (madeResourceTypes): the rows of an entity that the
// service only reads come from outside STEGO, and their relations too. The written relations are:
//
//   - the relations that the runtime writes for each row (RuntimeRelations);
//   - the relations in Relationships written of a command or of a slot binding;
//   - each relation of a resource type whose rows the declaration does not make, such as service#operator,
//     tenant#auditor, outbox_destination#operator or group#member. No part of the declaration makes a row that it
//     belongs to, so an operator or another service writes it, on purpose. The one exception is a relation
//     worker_<name> of the type tenant: the runtime writes it for a declared worker only, and deletes each other
//     tuple of it (ST-SUP-RC35-OC13).
//
// A permission that is denied only because it goes through another warned permission, such as organization->view, gets
// no warning of its own: the warning of that other permission names its field. WorkerRelationWarnings covers the
// permission of a worker. A schema that is nil gives none.
func UngrantedPermissionWarnings(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	entityTypes, made := declaredResourceTypes(service.Entities), madeResourceTypes(service)
	written := writtenRelations(service, made)
	granted := schema.grantable(written, nil)
	fields := map[string][]string{} // the fields that name each permission that nobody can hold
	var denied []usedPermission     // each of these permissions once, in declaration order
	for _, used := range usedPermissions(service) {
		if entityTypes[used.resourceType] && !made[used.resourceType] {
			continue
		}
		if !schema.declaresPermission(used.resourceType, used.permission) || granted[used.node()] {
			continue
		}
		if fields[used.node()] == nil {
			denied = append(denied, used)
		}
		fields[used.node()] = append(fields[used.node()], used.path)
	}
	// The causes are the permissions that stay denied when each other denied permission is granted. In a cycle of
	// permissions each one waits for the other, so the second pass takes the first of the cycle as the cause.
	causes := map[string]bool{}
	for _, d := range denied {
		others := map[string]bool{}
		for _, other := range denied {
			others[other.node()] = other.node() != d.node()
		}
		if !schema.grantable(written, others)[d.node()] {
			causes[d.node()] = true
		}
	}
	for _, d := range denied {
		if !causes[d.node()] && !schema.grantable(written, causes)[d.node()] {
			causes[d.node()] = true
		}
	}
	missing, passes := map[string][]string{}, map[string]map[string]bool{}
	for _, d := range denied {
		missing[d.node()], passes[d.node()] = schema.missingRelations(d.resourceType, d.permission, written, granted)
	}
	var warnings []ValidationError
	for _, d := range denied {
		if !causes[d.node()] {
			continue
		}
		also := append([]string(nil), fields[d.node()][1:]...)
		for _, other := range denied {
			if !causes[other.node()] && passes[other.node()][d.node()] {
				also = append(also, fields[other.node()]...)
			}
		}
		warnings = append(warnings, ValidationError{Category: "authorization", Rule: "permission-ungranted", Path: d.path, Found: d.node(),
			Message: ungrantedMessage(service, schema, d, missing[d.node()], also)})
	}
	return warnings
}

// ungrantedMessage gives the text of one warning: the permission, the relations that nothing writes, the other fields
// that the same cause denies, and the remedy.
func ungrantedMessage(service *types.ServiceDeclaration, schema *AuthzSchema, used usedPermission, missing, also []string) string {
	text := fmt.Sprintf("nobody can hold the permission %s of %s", used.permission, used.resourceType)
	if len(missing) == 0 {
		text += fmt.Sprintf(": in the schema %s its expression is never true", schema.Path)
	} else {
		text += fmt.Sprintf(": in the schema %s it goes through %s, which no part of the declaration writes", schema.Path, strings.Join(missing, " and "))
	}
	text += "; the runtime then denies each request that needs the permission, and each list hides the rows"
	if len(also) > 0 {
		text += "; the same cause denies " + strings.Join(also, ", ")
	}
	if len(missing) == 0 {
		return text + "; give the permission a relation that the declaration writes"
	}
	return text + fmt.Sprintf("; for a new entity, declare the relation in relationships, such as {relation: owner, subject_source: caller, subject_type: %s}. For an entity that a release serves already, no row holds its creator and stego plan --base refuses that: give the permission an arm through tenant, a reference or a relationship with subject_source: field, with a relate step for the rows that are there. A command can also write the relation, in relationships_written. The check reads only the declaration and the schema, and no relationship in SpiceDB: ignore this warning when an operator or another service writes %s there", personType(service), strings.Join(missing, " or "))
}

// personType gives the subject type of the persons of the service, or user when the declaration binds none.
func personType(service *types.ServiceDeclaration) string {
	if service.Authorization == nil || service.Authorization.SubjectFromIdentity == "" {
		return "user"
	}
	return service.Authorization.SubjectFromIdentity
}

// usedPermissions gives each field that names a permission other than public, in declaration order: the operations and
// the references of the entities, the commands, the queries, and Provision and Retire. A create with no parent is
// decided on the resource type of the tenant provisioning (topLevelCreate).
func usedPermissions(service *types.ServiceDeclaration) []usedPermission {
	var used []usedPermission
	add := func(path, resourceType, permission string) {
		if resourceType != "" && permission != "" && permission != types.PermissionPublic {
			used = append(used, usedPermission{path, resourceType, permission})
		}
	}
	provisioning := types.TenantProvisioning{}
	if service.Tenancy != nil && service.Tenancy.Provisioning != nil {
		provisioning = *service.Tenancy.Provisioning
	}
	add("tenancy.provisioning.provision", provisioning.ResourceType, provisioning.Provision)
	add("tenancy.provisioning.retire", provisioning.ResourceType, provisioning.Retire)
	for ei, entity := range service.Entities {
		for _, operation := range sortedOperations(entity.Permissions) {
			resourceType := entity.ResourceType
			if operation == types.OpCreate && types.CreatesTopLevel(service.Collections, entity.Name) {
				resourceType = provisioning.ResourceType
			}
			add(fmt.Sprintf("entities[%d].permissions.%s", ei, operation), resourceType, entity.Permissions[operation])
		}
		for _, field := range entity.Fields {
			reference, ok := entity.References[field.Name]
			if !ok {
				continue
			}
			if _, to := entityIndex(service.Entities, field.To); to != nil {
				add(fmt.Sprintf("entities[%d].references.%s.permission", ei, field.Name), to.ResourceType, reference.Permission)
			}
		}
	}
	for i, command := range service.Commands {
		add(commandPath(i)+".permission", command.ResourceType, command.Permission)
	}
	for i, query := range service.Queries {
		add(queryPath(i)+".permission", query.ResourceType, query.Permission)
	}
	return used
}

// madeResourceTypes gives the resource type of each entity whose rows the declaration can make: by a create or an
// upsert of a collection, or by a command or a worker that writes the entity.
func madeResourceTypes(service *types.ServiceDeclaration) map[string]bool {
	names := map[string]bool{}
	for _, collection := range service.Collections {
		if slices.Contains(collection.Operations, types.OpCreate) || slices.Contains(collection.Operations, types.OpUpsert) {
			names[collection.Entity] = true
		}
	}
	for _, command := range service.Commands {
		for _, name := range command.Writes {
			names[name] = true
		}
	}
	for _, worker := range service.Workers {
		for _, name := range worker.Writes {
			names[name] = true
		}
	}
	made := map[string]bool{}
	for _, entity := range service.Entities {
		if entity.ResourceType != "" && names[entity.Name] {
			made[entity.ResourceType] = true
		}
	}
	return made
}

// writtenRelations tells for each relation of the schema whether something writes its tuples, as
// UngrantedPermissionWarnings states. The map made is that of madeResourceTypes.
func writtenRelations(service *types.ServiceDeclaration, made map[string]bool) func(typeName, relation string) bool {
	written := map[string]bool{}
	for _, entity := range service.Entities {
		if entity.ResourceType == "" {
			continue
		}
		for relation := range RuntimeRelations(entity) {
			written[entity.ResourceType+"#"+relation] = true
		}
	}
	for _, command := range service.Commands {
		for _, relation := range command.RelationshipsWritten {
			written[relation] = true
		}
	}
	for _, slot := range service.Slots {
		for _, relation := range slot.RelationshipsWritten {
			written[relation] = true
		}
	}
	workers := map[string]bool{}
	for _, worker := range service.Workers {
		workers[WorkerRelationPrefix+strings.ReplaceAll(worker.Name, "-", "_")] = true
	}
	return func(typeName, relation string) bool {
		switch {
		case made[typeName]:
			return written[typeName+"#"+relation]
		case typeName == TenantResourceType && strings.HasPrefix(relation, WorkerRelationPrefix):
			return workers[relation]
		}
		return true
	}
}

// grantable computes each relation and permission of the schema, as type#name, that a subject can hold when only the
// written relations have tuples: a union needs one part, an intersection each part, an exclusion its base, and an
// arrow a tuple of its tupleset and the computed name on a type of its subjects. The permissions in given count as
// granted. It runs on the AND/OR graph of wildcardReach, so the work grows with the size of the schema.
func (s *AuthzSchema) grantable(written func(typeName, relation string) bool, given map[string]bool) map[string]bool {
	g := &reachGraph{tuples: true, named: map[string]int{}, arrows: map[string]int{}, edges: map[[2]int]bool{}}
	for typeName, definition := range s.definitions {
		for name := range definition.subjects {
			if node := g.name(typeName + "#" + name); written(typeName, name) {
				g.start(node)
			}
		}
		for name, rewrite := range definition.rewrites {
			node := g.name(typeName + "#" + name)
			if given[typeName+"#"+name] {
				g.start(node)
			}
			g.input(node, s.rewriteGate(g, typeName, rewrite))
		}
	}
	return g.run()
}

// missingRelations gives the relations that nothing writes and that the permission goes through, as type#relation in the
// order of the expression, and the permissions and relations that it visits. It follows only the parts that nobody can hold.
func (s *AuthzSchema) missingRelations(typeName, permission string, written func(typeName, relation string) bool, granted map[string]bool) ([]string, map[string]bool) {
	var missing []string
	visited := map[string]bool{}
	var visit func(typeName, name string)
	var rewrite func(typeName string, r *core.UsersetRewrite)
	arrow := func(typeName, tupleset, computed string) {
		visit(typeName, tupleset)
		for _, subject := range s.definitions[typeName].subjects[tupleset] {
			visit(subject.namespace, computed)
		}
	}
	visit = func(typeName, name string) {
		node := typeName + "#" + name
		definition, ok := s.definitions[typeName]
		if !ok || visited[node] || granted[node] {
			return
		}
		visited[node] = true
		if definition.permissions[name] {
			rewrite(typeName, definition.rewrites[name])
		} else if _, relation := definition.subjects[name]; relation && !written(typeName, name) {
			missing = append(missing, node)
		}
	}
	rewrite = func(typeName string, r *core.UsersetRewrite) {
		children := append(append([]*core.SetOperation_Child(nil), r.GetUnion().GetChild()...), r.GetIntersection().GetChild()...)
		if base := r.GetExclusion().GetChild(); len(base) > 0 {
			children = append(children, base[0])
		}
		for _, c := range children {
			switch {
			case c.GetComputedUserset() != nil:
				visit(typeName, c.GetComputedUserset().GetRelation())
			case c.GetTupleToUserset() != nil:
				arrow(typeName, c.GetTupleToUserset().GetTupleset().GetRelation(), c.GetTupleToUserset().GetComputedUserset().GetRelation())
			case c.GetFunctionedTupleToUserset() != nil:
				arrow(typeName, c.GetFunctionedTupleToUserset().GetTupleset().GetRelation(), c.GetFunctionedTupleToUserset().GetComputedUserset().GetRelation())
			case c.GetUsersetRewrite() != nil:
				rewrite(typeName, c.GetUsersetRewrite())
			}
		}
	}
	visit(typeName, permission)
	return missing, visited
}
