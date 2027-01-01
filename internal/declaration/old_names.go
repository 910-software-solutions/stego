package declaration

import (
	"fmt"
	"slices"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// envelopeNames are the members that the API adds to each entity.
var envelopeNames = []string{"id", "kind", "href"}

// validateOldNames refuses an old name of a field that no client can use for that one field (ST-SUP-RC20-OC73): one
// with a wrong form, with a last version that is no version of the API so far, or that the API shows for another
// field of the entity too.
func validateOldNames(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	version, _ := gen.MajorVersion(service.BasePath)
	// One name stands for one field in all the versions that the service serves together.
	earliest := gen.EarliestVersion(service.BasePath, service.EarlierVersions)
	kinds := map[string]string{}
	for ei, e := range service.Entities {
		if e.DroppedBy != "" {
			continue
		}
		refuse := func(path, found, format string, args ...any) {
			faults = append(faults, ValidationError{Category: "entity", Rule: "old-name", Path: entityPath(ei) + path, Found: found, Message: fmt.Sprintf(format, args...)})
		}
		for oi, old := range e.OldNames {
			path := fmt.Sprintf(".old_names[%d]", oi)
			if !types.EntityNameForm.MatchString(old.Name) {
				refuse(path+".name", old.Name, "the old name %q of the entity %s does not match %s", old.Name, e.WrittenName(), types.EntityNameForm)
			}
			if old.LastVersion < 1 || old.LastVersion > version {
				refuse(path+".last_version", fmt.Sprint(old.LastVersion), "the old name %s of the entity %s has the last version %d; it is the last major version of the API that serves the name, from 1 to %d, the version of the base path", old.Name, e.WrittenName(), old.LastVersion, version)
			}
		}
		for _, member := range gen.EntityMembers(e, earliest) {
			if other, taken := kinds[member.Name]; taken && member.Old || taken && other != e.WrittenName() {
				refuse(".old_names", member.Name, "the API would show %s for the entity %s and for the entity %s; a name of the API stands for one entity", member.Name, other, e.WrittenName())
				continue
			}
			kinds[member.Name] = e.WrittenName()
		}
	}
	for ei, e := range service.Entities {
		shown := map[string]string{}
		renamed := false
		for _, f := range e.Fields {
			renamed = renamed || f.Label != "" || len(f.OldNames) > 0
		}
		if !renamed {
			continue
		}
		for fi, f := range e.Fields {
			at := fmt.Sprintf("%s.fields[%d]", entityPath(ei), fi)
			refuse := func(path, found, format string, args ...any) {
				faults = append(faults, ValidationError{Category: "field", Rule: "old-name", Path: at + path, Found: found, Message: fmt.Sprintf(format, args...)})
			}
			for oi, old := range f.OldNames {
				path := fmt.Sprintf(".old_names[%d]", oi)
				if !fieldNameForm.MatchString(old.Name) {
					refuse(path+".name", old.Name, "the old name %q of the field %s does not match %s", old.Name, f.WrittenName(), fieldNameForm)
				}
				if old.LastVersion < 1 || old.LastVersion > version {
					refuse(path+".last_version", fmt.Sprint(old.LastVersion), "the old name %s of the field %s has the last version %d; it is the last major version of the API that serves the name, from 1 to %d, the version of the base path", old.Name, f.WrittenName(), old.LastVersion, version)
				}
			}
			for i, member := range gen.APIMembers(f, earliest) {
				path := ".name"
				if i > 0 {
					path = ".old_names"
				}
				if other, taken := shown[member.Name]; taken {
					refuse(path, member.Name, "the API would show %s for the field %s and for the field %s of the entity %s; a name of the API stands for one field", member.Name, other, f.WrittenName(), e.WrittenName())
					continue
				}
				if slices.Contains(envelopeNames, member.Name) && (i > 0 || f.Label != "") {
					refuse(path, member.Name, "the API gives each entity a member %s of its own, so no field can have this name", member.Name)
				}
				shown[member.Name] = f.WrittenName()
			}
		}
	}
	return faults
}
