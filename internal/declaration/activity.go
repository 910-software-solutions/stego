package declaration

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/types"
)

// activityRule is the rule of the faults of ST-DECL-INV123.
const activityRule = "activity"

// auditReadAction is the action of the audit rows that record a read. A command or a worker with this name would
// write its changes with it, and the activity of a row, which leaves the reads out, would not show them.
const auditReadAction = "read"

// validateActivity holds the operations activity and viewers to the parts of ST-DECL-INV123 that need no schema: a
// collection serves them only over a data entity that one tenant owns, when the declaration binds authorization;
// neither is public; activity needs an audit that is on, at the level change; viewers needs a collection that serves
// read; Activity after delete needs a collection that serves activity and a permission of its own on the
// service-level resource; Viewers kept is 1 to 400 days; and no command or worker has the name read beside an
// activity. An entity with no resource type, or an operation with no permission, is a fault of the coverage check
// (ST-DECL-INV31), a permission that the schema lacks one of the schema names (ST-DECL-INV22), and a route that two
// operations share one of the route checks of the generators. checkActivityAfterDelete holds Activity after delete
// to the schema.
func validateActivity(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	fault := func(path, found string, allowed []string, format string, args ...any) {
		faults = append(faults, ValidationError{Category: "collection", Rule: activityRule, Path: path, Found: found, Allowed: allowed, Message: fmt.Sprintf(format, args...)})
	}
	activity := map[string]bool{}
	read := map[string]bool{}
	for _, c := range service.Collections {
		activity[c.Entity] = activity[c.Entity] || slices.Contains(c.Operations, types.OpActivity)
		read[c.Entity] = read[c.Entity] || slices.Contains(c.Operations, types.OpRead)
	}
	for _, c := range service.Collections {
		_, entity := entityIndex(service.Entities, c.Entity)
		if entity == nil {
			continue // The collection check reports an entity that the declaration does not declare.
		}
		for i, op := range c.Operations {
			if op != types.OpActivity && op != types.OpViewers {
				continue
			}
			at := fmt.Sprintf("%s.operations[%d]", collectionPath(c.Name), i)
			switch {
			case entity.Kind != "" && entity.Kind != "data":
				fault(at, string(op), nil, "the collection %q serves %s over the entity %q of kind %s; only an entity of kind data has it", c.Name, op, entity.Name, entity.Kind)
				continue
			case entity.Tenant != "" && entity.Tenant != tenantOwned:
				fault(at, string(op), nil, "the collection %q serves %s over the entity %q, whose tenant is %s; only an entity that a tenant owns has it, because its rows and its people belong to one tenant", c.Name, op, entity.Name, entity.Tenant)
				continue
			case service.Authorization == nil:
				fault(at, string(op), nil, "the collection %q serves %s of the entity %q, and the declaration binds no authorization; %s names people, so it is decided on a permission of its own: bind authorization", c.Name, op, entity.Name, op)
				continue
			}
			if op == types.OpViewers && !read[entity.Name] {
				fault(at, string(op), []string{string(types.OpRead)}, "the collection %q serves viewers of the entity %q, and no collection over it serves read, so nobody could view a row; add read, or remove viewers", c.Name, entity.Name)
			}
			if op != types.OpActivity {
				continue
			}
			if !service.Audit.On() {
				fault(at, string(op), nil, "the collection %q serves activity of the entity %q, and the audit is off; the activity of a row is read from its audit rows: turn the audit on, or remove activity", c.Name, entity.Name)
			} else if service.Audit != nil && service.Audit.Level == "metadata" {
				fault(at, string(op), nil, "the collection %q serves activity of the entity %q, and the audit is at the level metadata, which does not store what a change did; set audit.level to %s, or remove activity", c.Name, entity.Name, auditChange)
			}
			if entity.ActivityAfterDelete == "" || len(c.Scope) == 0 {
				continue
			}
			// The row is gone, so its place under the parent is read from the before of its deleted entry, where a
			// pii field is redacted and a secret one is not stored.
			for _, f := range entity.Fields {
				if f.Name == c.ScopeField() && !f.Public() {
					fault(entityPath(slices.IndexFunc(service.Entities, func(e types.Entity) bool { return e.Name == entity.Name }))+".activity_after_delete", entity.ActivityAfterDelete, nil,
						"the entity %q gives activity_after_delete, and the scope field %s of its collection %q is %s, so the audit does not store under which %s a deleted row was; make the field public, or remove activity_after_delete", entity.Name, f.Name, c.Name, f.Sensitivity, c.ParentEntity())
				}
			}
		}
	}
	for i, e := range service.Entities {
		for _, op := range []types.Operation{types.OpActivity, types.OpViewers} {
			if e.Permissions[op] == types.PermissionPublic {
				fault(fmt.Sprintf("%s.permissions.%s", entityPath(i), op), types.PermissionPublic, nil,
					"the entity %q declares %s public; it names people, so it is never public: name a permission of the resource type %s", e.Name, op, e.ResourceType)
			}
		}
		faults = append(faults, activityAfterDeleteFaults(service, i, e, activity[e.Name])...)
	}
	if service.Audit != nil {
		if _, ok := service.Audit.ViewersKeptDays(); !ok {
			fault("audit.viewers_kept", service.Audit.ViewersKept, nil, "audit viewers_kept %q is not a whole number of days from 1 to %d, such as %d days", service.Audit.ViewersKept, types.MaxViewersKeptDays, types.DefaultViewersKeptDays)
		}
	}
	served := slices.IndexFunc(service.Entities, func(e types.Entity) bool { return activity[e.Name] })
	if served < 0 {
		return faults
	}
	reserved := func(kind, path, name string) {
		if name == auditReadAction {
			fault(path+".name", name, nil, "the %s %q has the word with which the audit marks a read, so the activity of the entity %q would not show what the %s changes; give the %s another name", kind, name, service.Entities[served].Name, kind, kind)
		}
	}
	for i, c := range service.Commands {
		reserved("command", commandPath(i), c.Name)
	}
	for i, w := range service.Workers {
		reserved("worker", workerPath(i), w.Name)
	}
	return faults
}

// activityAfterDeleteFaults holds Activity after delete of the entity e to the declaration: it needs a collection
// that serves activity, and a tenant provisioning, on whose resource in the tenant of the caller it is decided
// (ST-SUP-RC29-OC01); it is not public, and neither the provision nor the retire permission, which are decided on
// that resource with no tenant and so are platform-wide (ST-SUP-Q127).
func activityAfterDeleteFaults(service *types.ServiceDeclaration, i int, e types.Entity, served bool) []ValidationError {
	permission := e.ActivityAfterDelete
	if permission == "" {
		return nil
	}
	fault := func(format string, args ...any) []ValidationError {
		return []ValidationError{{Category: "collection", Rule: activityRule, Path: entityPath(i) + ".activity_after_delete", Found: permission, Message: fmt.Sprintf(format, args...)}}
	}
	if !served {
		return fault("the entity %q gives activity_after_delete, and no collection over it serves activity; add activity to the operations of a collection, or remove activity_after_delete", e.Name)
	}
	if permission == types.PermissionPublic {
		return fault("the entity %q declares the activity of its deleted rows public; it names people, so it is never public: name a permission of the resource type of the tenant provisioning", e.Name)
	}
	if service.Tenancy == nil || service.Tenancy.Provisioning == nil || service.Tenancy.Provisioning.ResourceType == "" {
		return fault("the entity %q names the permission %q for the activity of its deleted rows, which is decided on the service-level resource of the tenant provisioning (ST-SUP-RC29-OC01), and the declaration declares none; declare tenancy.provisioning, or remove activity_after_delete", e.Name, permission)
	}
	provisioning := service.Tenancy.Provisioning
	for _, platform := range []struct{ name, permission string }{{"provision", provisioning.Provision}, {"retire", provisioning.Retire}} {
		if permission == platform.permission {
			return fault("the entity %q names the permission %q for the activity of its deleted rows, which tenancy.provisioning.%s also names: a %s is decided on the service-level resource with no tenant, but this activity is decided on that resource in the tenant of the caller, so it needs a permission of its own; declare another permission on %s", e.Name, permission, platform.name, platform.name, provisioning.ResourceType)
		}
	}
	return nil
}

// checkActivityAfterDelete holds Activity after delete of each entity to the schema (ST-DECL-INV123): the resource
// type of the tenant provisioning has the permission, and it reaches no wildcard subject such as user:*, which would
// make it public in effect (security review, M1). A resource type that the schema lacks is a fault of the tenant
// provisioning (ST-DECL-INV78).
func checkActivityAfterDelete(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service.Tenancy == nil || service.Tenancy.Provisioning == nil {
		return nil
	}
	resourceType := service.Tenancy.Provisioning.ResourceType
	definition, defined := schema.definitions[resourceType]
	if !defined {
		return nil
	}
	var faults []ValidationError
	for i, e := range service.Entities {
		permission := e.ActivityAfterDelete
		if permission == "" || permission == types.PermissionPublic {
			continue
		}
		fault := ValidationError{Category: "authorization", Rule: activityRule, Path: entityPath(i) + ".activity_after_delete", Found: permission}
		switch {
		case !definition.permissions[permission]:
			fault.Allowed = sortedKeys(definition.permissions)
			fault.Message = fmt.Sprintf("the entity %q names the permission %q for the activity of its deleted rows, which the resource type %s of the schema %s lacks; that activity is decided on the service-level resource of the tenant provisioning (ST-SUP-RC29-OC01)", e.Name, permission, resourceType, schema.Path)
		case schema.reachesWildcard(resourceType, permission):
			fault.Message = fmt.Sprintf("the entity %q names the permission %q for the activity of its deleted rows, which reaches a wildcard subject of the schema %s, such as user:*, so everybody in a tenant could see who created, changed and deleted each of its deleted rows; it names people, so it is never public: name a permission of %s that reaches no wildcard", e.Name, permission, schema.Path, resourceType)
		default:
			continue
		}
		faults = append(faults, fault)
	}
	return faults
}

// FeedWildcardWarnings gives one warning for each permission of an activity or of a viewers that a collection serves,
// when the permission can grant a wildcard subject of the schema, such as user:* (reachesWildcard): one relationship
// with that subject on a row then shows the people of the row to each subject of that type, also to one who may not
// read the row. It is a warning and not a fault, because it is decided on one row, and an app can want that for a row
// that is shared with everybody, as it can want the permission of the read (ST-SUP-RC20-OC70).
// checkActivityAfterDelete refuses it for the activity of the deleted rows, which holds for each of them. A schema
// that is nil gives none.
func FeedWildcardWarnings(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
	if service == nil || schema == nil {
		return nil
	}
	var warnings []ValidationError
	for i, e := range service.Entities {
		for _, feed := range []struct {
			operation types.Operation
			shows     string
		}{{types.OpActivity, "created and changed"}, {types.OpViewers, "viewed"}} {
			permission := e.Permissions[feed.operation]
			served := slices.ContainsFunc(service.Collections, func(c types.Collection) bool {
				return c.Entity == e.Name && slices.Contains(c.Operations, feed.operation)
			})
			if !served || !schema.reachesWildcard(e.ResourceType, permission) {
				continue
			}
			warnings = append(warnings, ValidationError{Category: "authorization", Rule: "feed-wildcard", Path: fmt.Sprintf("%s.permissions.%s", entityPath(i), feed.operation), Found: e.ResourceType + "#" + permission,
				Message: fmt.Sprintf("the permission %s of %s reaches a wildcard subject of the schema %s, such as user:*, so one relationship with that subject on a row shows who %s the %s to every subject of that type in the tenant, also to one who may not read the row. Name a permission that reaches no wildcard, or ignore this warning when each of them may see that", permission, e.ResourceType, schema.Path, feed.shows, e.Name)})
		}
	}
	return warnings
}
