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
// read; Activity after delete needs a collection that serves activity, and Viewers after erasure one that serves
// viewers, each with a permission of its own on the service-level resource; Viewers kept is 1 to 400 days; and no command or worker has the name read beside an
// activity. An entity with no resource type, or an operation with no permission, is a fault of the coverage check
// (ST-DECL-INV31), a permission that the schema lacks one of the schema names (ST-DECL-INV22), and a route that two
// operations share one of the route checks of the generators. checkServiceFeeds holds these two to the
// schema.
func validateActivity(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	fault := func(path, found string, allowed []string, format string, args ...any) {
		faults = append(faults, ValidationError{Category: "collection", Rule: activityRule, Path: path, Found: found, Allowed: allowed, Message: fmt.Sprintf(format, args...)})
	}
	activity := map[string]bool{}
	viewers := map[string]bool{}
	read := map[string]bool{}
	for _, c := range service.Collections {
		activity[c.Entity] = activity[c.Entity] || slices.Contains(c.Operations, types.OpActivity)
		viewers[c.Entity] = viewers[c.Entity] || slices.Contains(c.Operations, types.OpViewers)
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
		faults = append(faults, serviceFeedFaults(service, i, e, func(op types.Operation) bool {
			return op == types.OpActivity && activity[e.Name] || op == types.OpViewers && viewers[e.Name]
		})...)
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

// serviceFeed is a feed that is decided on the service-level resource of the tenant provisioning in the tenant of the
// caller (ST-SUP-RC29-OC01): its setting in the entity, the operation that it belongs to, and what it shows.
type serviceFeed struct {
	setting, permission string
	operation           types.Operation
	shows               string
}

// serviceFeeds gives the two such feeds of the entity e that it declares: Activity after delete and Viewers after
// erasure.
func serviceFeeds(e types.Entity) []serviceFeed {
	return slices.DeleteFunc([]serviceFeed{
		{"activity_after_delete", e.ActivityAfterDelete, types.OpActivity, "the activity of its deleted rows"},
		{"viewers_after_erasure", e.ViewersAfterErasure, types.OpViewers, "the erased persons among its viewers"},
	}, func(f serviceFeed) bool { return f.permission == "" })
}

// serviceFeedFaults holds Activity after delete and Viewers after erasure of the entity e to the declaration: each
// needs a collection that serves its operation, and a tenant provisioning, on whose resource in the tenant of the
// caller it is decided (ST-SUP-RC29-OC01); it is not public, and neither the provision nor the retire permission,
// which are decided on that resource with no tenant and so are platform-wide (ST-SUP-Q127).
func serviceFeedFaults(service *types.ServiceDeclaration, i int, e types.Entity, served func(types.Operation) bool) []ValidationError {
	var faults []ValidationError
	for _, f := range serviceFeeds(e) {
		fault := func(format string, args ...any) {
			faults = append(faults, ValidationError{Category: "collection", Rule: activityRule, Path: entityPath(i) + "." + f.setting, Found: f.permission, Message: fmt.Sprintf(format, args...)})
		}
		switch {
		case !served(f.operation):
			fault("the entity %q gives %s, and no collection over it serves %s; add %s to the operations of a collection, or remove %s", e.Name, f.setting, f.operation, f.operation, f.setting)
			continue
		case f.permission == types.PermissionPublic:
			fault("the entity %q declares %s public; it names people, so it is never public: name a permission of the resource type of the tenant provisioning", e.Name, f.shows)
			continue
		case service.Tenancy == nil || service.Tenancy.Provisioning == nil || service.Tenancy.Provisioning.ResourceType == "":
			fault("the entity %q names the permission %q for %s, which is decided on the service-level resource of the tenant provisioning (ST-SUP-RC29-OC01), and the declaration declares none; declare tenancy.provisioning, or remove %s", e.Name, f.permission, f.shows, f.setting)
			continue
		}
		provisioning := service.Tenancy.Provisioning
		for _, platform := range []struct{ name, permission string }{{"provision", provisioning.Provision}, {"retire", provisioning.Retire}} {
			if f.permission == platform.permission {
				fault("the entity %q names the permission %q for %s, which tenancy.provisioning.%s also names: a %s is decided on the service-level resource with no tenant, but this feed is decided on that resource in the tenant of the caller, so it needs a permission of its own; declare another permission on %s", e.Name, f.permission, f.shows, platform.name, platform.name, provisioning.ResourceType)
				break
			}
		}
	}
	return faults
}

// checkServiceFeeds holds Activity after delete and Viewers after erasure of each entity to the schema
// (ST-DECL-INV123): the resource type of the tenant provisioning has the permission, and it reaches no wildcard subject
// such as user:*, which would make it public in effect (security review, M1). A resource type that the schema lacks is
// a fault of the tenant provisioning (ST-DECL-INV78).
func checkServiceFeeds(service *types.ServiceDeclaration, schema *AuthzSchema) []ValidationError {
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
		for _, f := range serviceFeeds(e) {
			if f.permission == types.PermissionPublic {
				continue
			}
			fault := ValidationError{Category: "authorization", Rule: activityRule, Path: entityPath(i) + "." + f.setting, Found: f.permission}
			switch {
			case !definition.permissions[f.permission]:
				fault.Allowed = sortedKeys(definition.permissions)
				fault.Message = fmt.Sprintf("the entity %q names the permission %q for %s, which the resource type %s of the schema %s lacks; it is decided on the service-level resource of the tenant provisioning (ST-SUP-RC29-OC01)", e.Name, f.permission, f.shows, resourceType, schema.Path)
			case schema.reachesWildcard(resourceType, f.permission):
				fault.Message = fmt.Sprintf("the entity %q names the permission %q for %s, which reaches a wildcard subject of the schema %s, such as user:*, so everybody in a tenant could see them for each row; it names people, so it is never public: name a permission of %s that reaches no wildcard", e.Name, f.permission, f.shows, schema.Path, resourceType)
			default:
				continue
			}
			faults = append(faults, fault)
		}
	}
	return faults
}

// FeedWildcardWarnings gives one warning for each permission of an activity or of a viewers that a collection serves,
// when the permission can grant a wildcard subject of the schema, such as user:* (reachesWildcard): one relationship
// with that subject on a row then shows the people of the row to each subject of that type, also to one who may not
// read the row. It is a warning and not a fault, because it is decided on one row, and an app can want that for a row
// that is shared with everybody, as it can want the permission of the read (ST-SUP-RC20-OC70).
// checkServiceFeeds refuses it for the feeds of the service-level resource, which hold for each row. A schema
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
