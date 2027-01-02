package declaration

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// validateAPIBreaks checks each entry of api_breaks (ST-GEN-INV46): it names one field as <Entity>.<field>, one
// operation or one parameter, and gives a reason, and no two entries name the same. The check against the base tells whether the entry
// names a change of the release.
func validateAPIBreaks(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	seen := map[string]bool{}
	for i, entry := range service.APIBreaks {
		fault := func(message string) {
			faults = append(faults, ValidationError{Category: "service", Rule: "api-break", Path: fmt.Sprintf("api_breaks[%d]", i), Found: entry.Subject(), Message: message})
		}
		entity, name, dotted := strings.Cut(entry.Field, ".")
		switch {
		case len(slices.DeleteFunc([]string{entry.Field, entry.Operation, entry.Parameter}, func(name string) bool { return name == "" })) != 1:
			fault("an entry of api_breaks names one field, one operation or one parameter")
		case entry.Field != "" && (!dotted || entity == "" || name == ""):
			fault("the field of an entry of api_breaks is <Entity>.<field>, or <message>.<field> with the full name of a protobuf message")
		case strings.TrimSpace(entry.Reason) == "":
			fault("an entry of api_breaks gives the reason why the change cannot wait for the end of the API version")
		case seen[entry.Subject()]:
			fault("two entries of api_breaks name the same field, operation or parameter")
		}
		seen[entry.Subject()] = true
	}
	return faults
}

// validateAPIVersions checks the major versions of the API that the declaration serves (ST-DECL-INV129): each earlier
// version has its own number below that of base_path, the day from which it is deprecated and its last day; and each
// last_version names an earlier version that the service serves, on a thing that a client of the current version can
// do without.
func validateAPIVersions(service *types.ServiceDeclaration) []ValidationError {
	v := &apiVersions{service: service, served: map[int]bool{}}
	v.current()
	if service.APIVersion != "" {
		_, current, _ := types.SplitVersion(service.BasePath)
		v.stated("api_version", service.APIVersion, current)
	}
	v.earlier()
	for i, entity := range service.Entities {
		for j, field := range entity.Fields {
			if field.LastVersion != 0 {
				v.field(fmt.Sprintf("entities[%d].fields[%d]", i, j), entity, field)
			}
		}
	}
	first := types.FirstCollections(service.Collections)
	for _, collection := range service.Collections {
		v.collection(collection, first)
	}
	v.ledgers()
	for i, command := range service.Commands {
		v.last(commandPath(i)+".last_version", "the command "+command.Name, command.LastVersion)
	}
	for i, query := range service.Queries {
		v.last(queryPath(i)+".last_version", "the query "+query.Name, query.LastVersion)
	}
	return v.faults
}

// apiVersions holds the check of the versions of one declaration: the numbers of the earlier versions, and the faults.
type apiVersions struct {
	service *types.ServiceDeclaration
	served  map[int]bool
	faults  []ValidationError
}

func (v *apiVersions) fault(path, found, format string, args ...any) {
	v.faults = append(v.faults, ValidationError{Category: "service", Rule: "api-version", Path: path, Found: found, Message: fmt.Sprintf(format, args...)})
}

// current checks that the base path of a service with HTTP routes ends in the major version of its API. With no number,
// a later version would have no address beside this one (AIP-185).
func (v *apiVersions) current() {
	if _, _, ok := types.SplitVersion(v.service.BasePath); ok || len(v.service.EarlierVersions) > 0 {
		return
	}
	routes := slices.ContainsFunc(v.service.Commands, func(c types.Command) bool { return c.Route != "" }) ||
		slices.ContainsFunc(v.service.Queries, func(q types.Query) bool { return q.Route != "" })
	if len(v.service.Collections) == 0 && !routes {
		return
	}
	path := strings.TrimSuffix(v.service.BasePath, "/")
	if path == "" {
		path = "/api/" + v.service.WrittenName()
	}
	v.fault("base_path", v.service.BasePath, "the base_path of a service with HTTP routes ends in /v and the number of its API version; with no number, a later version that breaks a client would have no address beside this one. Write base_path: %s/v1. When clients use the present address, move them first as docs/upgrade.md says (Give the base path a version)", path)
}

// statedVersion is a version of an API: three numbers with no zero in front (Semantic Versioning 2.0.0, item 2).
var statedVersion = regexp.MustCompile(`^([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// stated checks the version that the OpenAPI document of a major version states (ST-SUP-RC20-OC53).
func (v *apiVersions) stated(path, version string, major int) {
	if major == 0 {
		v.fault(path, version, "api_version is the version of the HTTP API of the service, so it needs a base_path that ends in /v and a number, such as /api/orders/v1")
		return
	}
	if match := statedVersion.FindStringSubmatch(version); match == nil || match[1] != strconv.Itoa(major) {
		v.fault(path, version, "the version of the API is three numbers, and the first is the number of its address, such as %d.2.0. A change that breaks a client is a new major version with an address of its own (docs/api-versions.md)", major)
	}
}

// earlier checks the list of the earlier versions.
func (v *apiVersions) earlier() {
	versions := v.service.EarlierVersions
	if len(versions) == 0 {
		return
	}
	_, current, ok := types.SplitVersion(v.service.BasePath)
	if !ok {
		v.fault("base_path", v.service.BasePath, "a service with earlier_versions has a base_path that ends in /v and the number of the current version, such as /api/orders/v2")
		return
	}
	for i, earlier := range versions {
		path := fmt.Sprintf("earlier_versions[%d]", i)
		if earlier.Version < 1 || earlier.Version >= current {
			v.fault(path+".version", strconv.Itoa(earlier.Version), "an earlier version has a number from 1 to %d, below the version %d of base_path", current-1, current)
			continue
		}
		if v.served[earlier.Version] {
			v.fault(path+".version", strconv.Itoa(earlier.Version), "two entries of earlier_versions have the version %d", earlier.Version)
			continue
		}
		v.served[earlier.Version] = true
		if earlier.APIVersion != "" {
			v.stated(path+".api_version", earlier.APIVersion, earlier.Version)
		}
		deprecated, err := earlier.DeprecatedDay()
		if err != nil {
			v.fault(path+".deprecated", earlier.Deprecated, "deprecated is the day from which the version %d is deprecated, such as 2027-01-10", earlier.Version)
			continue
		}
		end, err := earlier.End()
		if err != nil {
			v.fault(path+".until", earlier.Until, "until is the last day, in UTC, on which a client can count on the version %d, such as 2027-06-30", earlier.Version)
			continue
		}
		if !end.After(deprecated) {
			v.fault(path+".until", earlier.Until, "the last day of the version %d is before the day from which it is deprecated, %s", earlier.Version, earlier.Deprecated)
		}
	}
}

// last checks that a last_version names an earlier version that the service serves. It gives false for none.
func (v *apiVersions) last(path, what string, version int) bool {
	if version == 0 || v.served[version] {
		return version != 0
	}
	served := "the service serves no earlier version"
	if len(v.served) > 0 {
		served = "the earlier versions of the service are " + v.numbers()
	}
	v.fault(path, strconv.Itoa(version), "last_version of %s names the version %d, and %s; when that version is gone, take %s out of the declaration, a stored field with a schema change of the kind drop", what, version, served, what)
	return false
}

func (v *apiVersions) numbers() string {
	var numbers []string
	for _, earlier := range v.service.EarlierVersions {
		numbers = append(numbers, strconv.Itoa(earlier.Version))
	}
	return strings.Join(numbers, ", ")
}

// field checks one field with last_version: a create of the current version does not name it, so stego gives its
// value, and the service itself does not need it in the path or for the state of the row.
func (v *apiVersions) field(path string, entity types.Entity, field types.Field) {
	name := entity.Name + "." + field.Name
	if !v.last(path+".last_version", "the field "+name, field.LastVersion) {
		return
	}
	if field.Name == "generation" {
		v.fault(path+".last_version", name, "the field %s is the version of the row, which each version of the API shows", name)
	}
	server := field.Computed || field.Type == types.FieldTypeTimestamp && !field.ClientSetTime() || field.FromCaller()
	if !field.Optional && field.Default == nil && !server {
		v.fault(path, name, "the field %s is required and has a last_version, so a create of the current version gives no value for it; make it optional, or give it a default", name)
	}
	if !field.Optional && field.Unique {
		v.fault(path, name, "the field %s is required and unique and has a last_version, so two rows of the current version would get the same default; make it optional first", name)
	}
	for _, collection := range v.service.Collections {
		if collection.Entity != entity.Name || collection.LastVersion != 0 && collection.LastVersion <= field.LastVersion {
			continue
		}
		_, scoped := collection.Scope[field.Name]
		_, implicit := collection.Implicit[field.Name]
		if scoped || implicit || slices.Contains(collection.UpsertKey, field.Name) {
			v.fault(path+".last_version", name, "the collection %s takes the field %s from its path, its implicit value or its upsert key, and a later version than %d has the collection", collection.Name, name, field.LastVersion)
		}
	}
}

// collection checks the last_version of a collection, of its old operations and of its old patchable fields.
func (v *apiVersions) collection(collection types.Collection, first map[string]types.Collection) {
	path := "collections." + collection.Name
	v.last(path+".last_version", "the collection "+collection.Name, collection.LastVersion)
	for i, old := range collection.OldOperations {
		at := fmt.Sprintf("%s.old_operations[%d]", path, i)
		if old.LastVersion == 0 {
			v.fault(at, old.Name, "an entry of old_operations gives the operation and its last_version")
		}
		v.last(at+".last_version", "the operation "+old.Name+" of "+collection.Name, old.LastVersion)
	}
	for i, old := range collection.OldPatchable {
		at := fmt.Sprintf("%s.old_patchable[%d]", path, i)
		if old.LastVersion == 0 {
			v.fault(at, old.Name, "an entry of old_patchable gives the field and its last_version")
		}
		v.last(at+".last_version", "the patchable field "+old.Name+" of "+collection.Name, old.LastVersion)
	}
	// The path of a child follows the collection of its parent, so no version has the child without the parent.
	if parent, ok := first[collection.ParentEntity()]; ok && collection.ParentEntity() != "" && parent.LastVersion != 0 && (collection.LastVersion == 0 || collection.LastVersion > parent.LastVersion) {
		v.fault(path+".last_version", collection.Name, "the path of the collection %s holds that of %s, whose last_version is %d; give %s the same last_version or an earlier one", collection.Name, parent.Name, parent.LastVersion, collection.Name)
	}
}

// ledgers refuses a last_version on a ledger and its collections: the ledger component serves its routes itself, with
// no base path, so each version of the API has all of them.
func (v *apiVersions) ledgers() {
	for _, entity := range v.service.Entities {
		if entity.Ledger == nil {
			continue
		}
		for _, field := range entity.HiddenFields() {
			v.fault("entities", entity.Name+"."+field.Name, "the field %s of the ledger %s has a last_version, and each version of the API shows a ledger whole", field.Name, entity.Name)
		}
		for _, collection := range v.service.Collections {
			if collection.Entity == entity.Name && (collection.LastVersion != 0 || len(collection.OldOperations) > 0 || len(collection.OldPatchable) > 0) {
				v.fault("collections."+collection.Name, collection.Name, "the collection %s of the ledger %s has a last_version, and each version of the API shows a ledger whole", collection.Name, entity.Name)
			}
		}
	}
}
