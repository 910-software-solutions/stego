package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateRuntimeData gives each fault that makes the generators refuse a service on the runtime data path
// (Facts.RuntimeData) and that the declaration alone shows, so that checking names the field and generation refuses
// no declaration that checking accepted (ST-DECL-UC03-R03). The generators hold the same rules for each other caller.
func validateRuntimeData(service *types.ServiceDeclaration, facts Facts) []ValidationError {
	if !facts.RuntimeData {
		return nil
	}
	var faults []ValidationError
	faults = append(faults, validateServiceNameLength(service)...)
	planned := plannedEntities(service)
	faults = append(faults, validateKeptColumns(service, planned)...)
	faults = append(faults, validateComputedFields(service, planned)...)
	faults = append(faults, validatePlannedReads(service, planned)...)
	return faults
}

// maxMigratedServiceName is the most characters of the name of a service with a migration Job: the name of the Job is
// <service>-migrate-<ten hex digits of the release>, and Kubernetes holds it as a label value of at most 63
// characters (delivery.MigrationJobName, ST-DLV-UC07-R06).
const maxMigratedServiceName = 63 - len("-migrate-") - 10

func validateServiceNameLength(service *types.ServiceDeclaration) []ValidationError {
	if len(service.Name) <= maxMigratedServiceName || !serviceNameForm.MatchString(service.Name) {
		return nil
	}
	return []ValidationError{{Category: "service", Rule: "name-length", Path: "name", Found: service.Name,
		Message: fmt.Sprintf("the service name %q has %d characters, and the name of its migration Job, <service>-migrate-<release>, has room for a service name of at most %d; use a shorter name", service.Name, len(service.Name), maxMigratedServiceName)}}
}

// plannedUse is why the generators make the declarations that read or write the rows of an entity.
type plannedUse struct {
	// why says which part of the declaration needs the entity.
	why string
	// list is true when the query runtime reads the entity too, which decides its list permission.
	list bool
}

// plannedEntities gives, by name, the entities whose rows the generated commands and queries read or write: the
// entity of each collection and each entity with a resource type that a reference of it names, which the handlers of
// the collection load; the entities that a query reads; and those that a command or a worker writes or reads. The
// first use that reads the list permission is kept, else the first use.
func plannedEntities(service *types.ServiceDeclaration) map[string]plannedUse {
	planned := map[string]plannedUse{}
	use := func(name, why string, list bool) {
		if have, ok := planned[name]; !ok || (list && !have.list) {
			planned[name] = plannedUse{why: why, list: list}
		}
	}
	for _, c := range service.Collections {
		use(c.Entity, fmt.Sprintf("the collection %q serves it", c.Name), true)
	}
	for _, c := range service.Collections {
		_, entity := entityIndex(service.Entities, c.Entity)
		if entity == nil {
			continue // The collection check reports it.
		}
		for _, f := range entity.Fields {
			if _, to := entityIndex(service.Entities, f.To); f.Type == types.FieldTypeRef && to != nil && to.ResourceType != "" {
				use(f.To, fmt.Sprintf("the field %s of %s refers to it, and the collection %q serves %s", f.Name, entity.Name, c.Name, entity.Name), true)
			}
		}
	}
	for _, q := range service.Queries {
		for _, name := range q.Reads {
			use(name, fmt.Sprintf("the query %q reads it", q.Name), true)
		}
	}
	for _, c := range service.Commands {
		for _, name := range c.Writes {
			use(name, fmt.Sprintf("the command %q writes it", c.Name), false)
		}
		for _, name := range c.Reads {
			use(name, fmt.Sprintf("the command %q reads it", c.Name), false)
		}
	}
	for _, w := range service.Workers {
		for _, name := range w.Writes {
			use(name, fmt.Sprintf("the worker %q writes it", w.Name), false)
		}
		for _, name := range w.Reads {
			use(name, fmt.Sprintf("the worker %q reads it", w.Name), false)
		}
	}
	return planned
}

// keptColumns says what each column holds that the database component adds to a table itself (fixedColumns).
var keptColumns = map[string]string{
	"id":           "the key of the row",
	"created_time": "the time at which the row was created",
	"updated_time": "the time of the last change of the row",
	"version":      "the version of the row, which each change raises",
	"authz_token":  "the authorization token of the row",
}

// validateKeptColumns refuses a field with the name of a column that the database component adds to each table
// itself: one of fixedColumns, or the tenant column of pooled tenancy. Only a table of an entity with a resource type
// has the authorization token, and the generated commands and queries keep the name for each entity that they read.
func validateKeptColumns(service *types.ServiceDeclaration, planned map[string]plannedUse) []ValidationError {
	var faults []ValidationError
	for ei, e := range service.Entities {
		if e.Kind == "ledger" {
			continue // The ledger component makes the tables of a ledger.
		}
		_, read := planned[e.Name]
		for fi, f := range e.Fields {
			// The generated code names a member by the parts of the name between underscores, so created__time is the
			// member of created_time.
			name := strings.Join(strings.FieldsFunc(f.Name, func(r rune) bool { return r == '_' }), "_")
			message := ""
			switch {
			case name != f.Name && read && (name == "created_time" || name == "updated_time"):
				message = fmt.Sprintf("the generated code gives it the name of the column %s, which STEGO adds to each table itself, for %s; remove the field, or give it another name", name, keptColumns[name])
			case service.Tenancy != nil && service.Tenancy.Key != "" && f.Name == service.Tenancy.Key:
				message = "that name is the tenant column of the table, and the tenant of a row comes from the verified identity; remove the field"
			case f.Name == "authz_token" && e.ResourceType == "" && !read:
				continue
			case fixedColumns[f.Name]:
				message = fmt.Sprintf("STEGO adds a column of that name to each table itself, for %s; remove the field, or give it another name", keptColumns[f.Name])
			default:
				continue
			}
			faults = append(faults, ValidationError{Category: "field-type", Rule: "kept-column", Path: fieldPath(ei, fi) + ".name", Found: f.Name,
				Message: fmt.Sprintf("entity %q declares the field %q, but %s", e.Name, f.Name, message)})
		}
	}
	return faults
}

// validateComputedFields refuses a computed field of an entity that the generated commands and queries read or
// write: no part of the runtime data path fills it.
func validateComputedFields(service *types.ServiceDeclaration, planned map[string]plannedUse) []ValidationError {
	var faults []ValidationError
	for ei, e := range service.Entities {
		use, ok := planned[e.Name]
		if !ok || e.Kind == "ledger" {
			continue
		}
		for fi, f := range e.Fields {
			if f.Computed {
				faults = append(faults, ValidationError{Category: "field-type", Rule: "computed-served", Path: fieldPath(ei, fi) + ".computed", Found: "true",
					Message: fmt.Sprintf("entity %q field %q is computed, and %s, but no generated command writes a computed field; remove computed and filled_by, and set the field in a command, with writable: never to keep it out of the collections", e.Name, f.Name, use.why)})
			}
		}
	}
	return faults
}

// validatePlannedReads refuses an entity with a resource type that the generated commands and queries read, and that
// names no permission of the type for its read, or for its list when the query runtime reads it: the runtime decides
// the permission of each row that it gives (ST-SUP-RP10-LC13, ST-SUP-RC33-OC01), also when no collection has the
// operation, and it reads no protected row on public.
func validatePlannedReads(service *types.ServiceDeclaration, planned map[string]plannedUse) []ValidationError {
	var faults []ValidationError
	for ei, e := range service.Entities {
		use, ok := planned[e.Name]
		if !ok || e.ResourceType == "" || e.Kind == "ledger" {
			continue
		}
		operations := []types.Operation{types.OpRead}
		if use.list {
			operations = append(operations, types.OpList)
		}
		for _, operation := range operations {
			permission := e.Permissions[operation]
			if permission != "" && permission != types.PermissionPublic {
				continue
			}
			if operation == types.OpRead && service.Authorization != nil && treeReadUnnamed(service, e) {
				continue // validateTreeCollections or validateAuthorizationCoverage names the collection.
			}
			if operation == types.OpList && archiveListUnnamed(service, e) {
				continue // validateMarkCollections or validateAuthorizationCoverage names the collection.
			}
			if permission == "" && collectionAllows(service.Collections, e.Name, operation) && service.Authorization != nil {
				continue // validateAuthorizationCoverage names the collection whose operation has no permission.
			}
			state := fmt.Sprintf("names no permission for the operation %q", operation)
			if permission == types.PermissionPublic {
				state = fmt.Sprintf("declares the operation %q public", operation)
			}
			faults = append(faults, ValidationError{Category: "authorization", Rule: "read-permission", Path: fmt.Sprintf("entities[%d].permissions.%s", ei, operation), Found: permission,
				Message: fmt.Sprintf("entity %q has the resource type %s and %s, and %s; the generated commands and queries decide a permission of %s on each row that they %s, and give no row of a resource type to every caller; name a permission of %s here, such as view",
					e.Name, e.ResourceType, state, use.why, e.ResourceType, strings.ToLower(string(operation)), e.ResourceType)})
		}
	}
	return faults
}

// collectionAllows tells whether a collection over the entity has the operation.
func collectionAllows(collections []types.Collection, entity string, operation types.Operation) bool {
	return slices.ContainsFunc(collections, func(c types.Collection) bool {
		return c.Entity == entity && slices.Contains(c.Operations, operation)
	})
}
