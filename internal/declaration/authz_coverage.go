package declaration

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateAuthorizationCoverage checks that authorization fails closed (ST-DECL-INV31): when the declaration binds
// authorization, each entity a collection reads, other than an entity whose tenant is system, declares a resource type, and each operation of each collection
// names a permission or public with a reason. Each entity and each operation left out is its own fault, so no
// operation is unprotected by omission.
func validateAuthorizationCoverage(service *types.ServiceDeclaration) []ValidationError {
	if service.Authorization == nil {
		return nil
	}
	var faults []ValidationError
	reported := map[string]bool{}
	for _, collection := range service.Collections {
		ei, entity := entityIndex(service.Entities, collection.Entity)
		if entity == nil {
			continue // The collection check reports an entity the declaration does not declare.
		}
		if entity.Tenant == types.TenantSystem {
			continue // An entity with no tenant names no resource type (validateSystemEntities).
		}
		if entity.ResourceType == "" {
			if !reported[entity.Name] {
				reported[entity.Name] = true
				faults = append(faults, ValidationError{Category: "authorization", Rule: "authorization-coverage", Path: fmt.Sprintf("entities[%d].resource_type", ei), Found: entity.Name,
					Message: fmt.Sprintf("entity %q, which the collection %q reads, declares no resource type; with authorization bound, give it the type of the schema that its rows are checked as", entity.Name, collection.Name)})
			}
			continue
		}
		for _, operation := range collection.Operations {
			if operation.OfTree() {
				continue // The permission of read decides it, and validateTreeCollections checks that (ST-DECL-INV118).
			}
			if operation.OfMarks() {
				continue // It is never public: validateMarks and validateMarkCollections check it (ST-DECL-INV128).
			}
			place := fmt.Sprintf("entities[%d].permissions.%s", ei, operation)
			permission, named := entity.Permissions[operation]
			switch {
			case !named || permission == "":
				faults = append(faults, ValidationError{Category: "authorization", Rule: "authorization-coverage", Path: fmt.Sprintf("entities[%d].permissions", ei), Found: collection.Name + "." + string(operation),
					Message: fmt.Sprintf("the collection %q allows the operation %q, but entity %q names no permission for it; name a permission of the resource type %s, or public with a reason", collection.Name, operation, entity.Name, entity.ResourceType)})
			case permission == types.PermissionPublic && strings.TrimSpace(entity.PublicReasons[operation]) == "":
				faults = append(faults, ValidationError{Category: "authorization", Rule: "authorization-coverage", Path: place, Found: collection.Name + "." + string(operation),
					Message: fmt.Sprintf("the collection %q declares the operation %q public with no reason; give the reason in public_reasons.%s of entity %q", collection.Name, operation, operation, entity.Name)})
			}
		}
	}
	return faults
}

// operationUnprotected is the predicate of ST-DECL-SP18: the declaration binds an authorization provider, and a
// collection reads an entity with no resource type or allows an operation that names neither a permission nor
// public with a reason.
func operationUnprotected(service *types.ServiceDeclaration) bool {
	return len(validateAuthorizationCoverage(service)) > 0 || service.Authorization != nil && slices.ContainsFunc(service.Collections, func(c types.Collection) bool {
		_, e := entityIndex(service.Entities, c.Entity)
		return e != nil && slices.ContainsFunc(c.Operations, func(op types.Operation) bool { return op.OfMarks() && unprotected(*e, op.DecidedBy()) })
	})
}

// entityIndex gives the index and the entity of the name, or nil.
func entityIndex(entities []types.Entity, name string) (int, *types.Entity) {
	for i := range entities {
		if entities[i].Name == name {
			return i, &entities[i]
		}
	}
	return -1, nil
}
