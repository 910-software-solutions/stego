package declaration

import (
	"fmt"
	"math"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/types"
)

// set is one setting of a declaration and whether the declaration states it.
type set struct {
	name   string
	stated bool
}

// downloadOperations are the operations that the query runtime writes in the audit rows of a download route
// (query.OperationDownload and query.OperationDownloadCheck).
var downloadOperations = []string{"download", "download-check"}

// validateFileFields holds the declaration to ST-DECL-INV116 (decision ST-SUP-Q320): what a file field needs, its
// limits, and each place where a file cannot be. It also holds the settings that only a file field or a string field
// takes, the files of a service and the files of a command to their fields. Each fault names the field.
func validateFileFields(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	add := func(path, found string, allowed []string, format string, args ...any) {
		faults = append(faults, ValidationError{Category: "field-type", Rule: "file-field", Path: path, Found: found, Allowed: allowed,
			Message: fmt.Sprintf(format, args...) + " (ST-DECL-INV116)"})
	}
	reads := map[string]bool{}
	for _, c := range service.Collections {
		if slices.Contains(c.Operations, types.OpRead) {
			reads[c.Entity] = true
		}
	}
	for i, entity := range service.Entities {
		for j, field := range entity.Fields {
			path, where := fieldPath(i, j), fmt.Sprintf("the field %q of the entity %q", field.Name, entity.Name)
			if field.Format != "" {
				switch {
				case field.Format != types.FormatFileName:
					add(path+".format", field.Format, []string{types.FormatFileName}, "%s has a format that is not known", where)
				case field.Type != types.FieldTypeString || field.Secret():
					add(path+".format", field.Format, nil, "%s has the format file_name, which is for a string field that is not secret", where)
				}
			}
			if !field.IsFile() {
				for _, member := range []set{{"max_bytes", field.MaxBytes != nil}, {"media_types", field.MediaTypes != nil}, {"name_from", field.NameFrom != ""}, {"versions", field.Versions != ""}, {"scan", field.Scan != nil}, {"counts_as_view", field.CountsAsView != nil}} {
					if member.stated {
						add(path+"."+member.name, string(field.Type), []string{string(types.FieldTypeFile)}, "%s states %s, which is only for a file field", where, member.name)
					}
				}
				continue
			}
			where = fmt.Sprintf("the file field %q of the entity %q", field.Name, entity.Name)
			fault := func(member, found, why string, args ...any) {
				add(path+member, found, nil, "%s %s", where, fmt.Sprintf(why, args...))
			}
			// The entity has a row that is decided, a route that reads it, and a way in.
			if entity.Kind != "" && entity.Kind != "data" {
				fault("", entity.Kind, "is on an entity of the kind %s; a file is on an entity of kind data", entity.Kind)
			}
			if entity.ResourceType == "" {
				fault("", "", "needs a resource_type of the entity: each transfer is decided on the row")
			}
			if entity.Tenant != "" && entity.Tenant != tenantOwned {
				fault("", entity.Tenant, "is on an entity whose rows are not owned by a tenant; a file belongs to a row of one tenant")
			}
			if !reads[entity.Name] {
				fault("", "", "needs a collection of the entity that serves read: the routes of the file are under it")
			}
			switch permission := entity.Permissions[types.OpUpload]; permission {
			case "":
				add(fmt.Sprintf("entities[%d].permissions", i), "", nil, "%s needs a permission for upload: declare permissions.upload of the entity", where)
			case types.PermissionPublic:
				add(fmt.Sprintf("entities[%d].permissions.upload", i), permission, nil, "%s has a public upload; an upload needs a permission on the row", where)
			}
			// The limits.
			switch size := field.MaxBytes; {
			case size == nil:
			case field.Outside && (!size.Whole || size.Bytes < 1 || size.Bytes > types.MaxOutsideFileBytes):
				fault(".max_bytes", size.Text, "has a max_bytes that is not from 1 byte to 5GiB, the most of the file store in object storage")
			case !field.Outside && (!size.Whole || size.Bytes < 1 || size.Bytes > types.MaxFileBytes):
				fault(".max_bytes", size.Text, "has a max_bytes that is not from 1 byte to 25MiB, the most of the file store in the database; with files.object_storage it is up to 5GiB")
			}
			if scan := field.Scan; scan != nil {
				if !slices.Contains(types.ScanProviders, scan.Provider) {
					add(path+".scan.provider", scan.Provider, types.ScanProviders, "%s has a scan by a provider that is not known", where)
				}
				if keep, err := scan.Keep(); err != nil || keep < 0 || keep == 0 && scan.KeepRefused != "" || keep > types.MaxKeepRefused {
					fault(".scan.keep_refused", scan.KeepRefused, "keeps the bytes of a refused file for a time that is not a duration above zero of at most 720h, such as 72h")
				}
				switch large := field.FileBytes() > types.ScanFileBytes; scan.TooLarge {
				case "", types.TooLargeRefuse:
					if large {
						fault(".max_bytes", field.MaxBytes.Text, "takes files of more than 2000MiB, the most that %s checks as a whole: set max_bytes to at most 2000MiB, or, for videos only, state scan.too_large: %s, and each such video says that nobody scanned it", scan.Provider, types.TooLargeVideo)
					}
				case types.TooLargeVideo:
					if len(field.LargeTypes()) == 0 {
						fault(".scan.too_large", scan.TooLarge, "accepts videos that are not scanned, and none of its media_types is a video: video/mp4 or video/quicktime")
					}
					if !large {
						fault(".scan.too_large", scan.TooLarge, "accepts videos that are not scanned, and its max_bytes is not above 2000MiB, so each file is scanned: raise max_bytes, or take too_large away")
					}
				default:
					add(path+".scan.too_large", scan.TooLarge, []string{types.TooLargeRefuse, types.TooLargeVideo}, "%s has a scan.too_large that is not known", where)
				}
			} else if field.FileBytes() > types.ScanFileBytes && (field.MediaTypes.Any() || len(field.LargeTypes()) != len(field.MediaTypes)) {
				fault(".max_bytes", field.MaxBytes.Text, "takes files of more than 2000MiB of a type that is no video and has no scan: set max_bytes to at most 2000MiB, or take only video/mp4 and video/quicktime")
			}
			switch {
			case len(field.MediaTypes) == 0:
				add(path+".media_types", "", append(slices.Clone(types.FileMediaTypes), types.MediaTypeAny), "%s needs its media_types: a list of the types that an upload may have, or the word any", where)
			case len(field.MediaTypes) > types.MaxMediaTypes:
				fault(".media_types", fmt.Sprint(len(field.MediaTypes)), "has more than %d media_types", types.MaxMediaTypes)
			case !field.MediaTypes.Any():
				for k, name := range field.MediaTypes {
					if !slices.Contains(types.FileMediaTypes, name) {
						add(fmt.Sprintf("%s.media_types[%d]", path, k), name, append(slices.Clone(types.FileMediaTypes), types.MediaTypeAny), "%s has a media type that STEGO cannot check by the first bytes of a file; a field that takes other types states any alone, and gives each such file the neutral type", where)
					} else if slices.Contains(field.MediaTypes[:k], name) {
						fault(fmt.Sprintf(".media_types[%d]", k), name, "has one media type two times")
					}
				}
			}
			if field.NameFrom != "" {
				at := slices.IndexFunc(entity.Fields, func(f types.Field) bool { return f.Name == field.NameFrom })
				if at < 0 || entity.Fields[at].Type != types.FieldTypeString || entity.Fields[at].Secret() {
					fault(".name_from", field.NameFrom, "takes its name from %q, which is not a string field of the entity that is not secret", field.NameFrom)
				}
			}
			if field.Versions != "" && field.Versions != types.VersionsKeep {
				add(path+".versions", field.Versions, []string{types.VersionsKeep}, "%s has a versions that is not keep, the one value; a file with no versions is written once", where)
			}
			// The places where a file cannot be.
			for _, member := range []set{{"unique", field.Unique || field.UniqueWhenLive}, {"unique_composite", len(field.UniqueComposite) > 0},
				{"computed", field.Computed || field.FilledBy != ""}, {"default", field.Default != nil}, {"writable", field.Writable != ""}, {"sensitivity: secret", field.Secret()}} {
				if member.stated {
					name, _, _ := strings.Cut(member.name, ":")
					fault("."+name, "", "states %s; only its upload route, a command or a worker gives a row its file, one time", member.name)
				}
			}
			for _, other := range entity.Fields {
				if slices.Contains(other.UniqueComposite, field.Name) {
					fault("", other.Name, "is in the unique_composite of the field %q; a file is in no key", other.Name)
				}
			}
			if slices.Contains(entity.GenerationFields, field.Name) {
				fault("", field.Name, "is one of the generation_fields of the entity")
			}
			if entity.Events != nil && slices.Contains(entity.Events.Fields, field.Name) {
				fault("", field.Name, "is one of the event fields of the entity; a change event tells that the row changed, and a consumer reads the file through the API")
			}
			for _, r := range entity.Relationships {
				if r.SubjectSource == types.SubjectSourceField && r.SubjectField == field.Name {
					fault("", field.Name, "is the subject of a relationship")
				}
			}
			for k, inv := range service.Invariants {
				if inv.On == entity.Name && slices.Contains(inv.By, field.Name) {
					add(fmt.Sprintf("invariants[%d].by", k), field.Name, nil, "%s is in the invariant %q; a file is in no key", where, inv.Name)
				}
			}
			for k, change := range service.SchemaChanges {
				if change.Entity == entity.Name && change.Field == field.Name && change.Kind != "add" && change.Kind != "drop" {
					// The value of the field only points at bytes that are sealed already: no copy or conversion of a
					// column makes or reads them, and the record of each file holds the ID of its field.
					add(fmt.Sprintf("schema_changes[%d].kind", k), change.Kind, []string{"add", "drop"}, "%s is in a schema change of the kind %s, which makes a new column; its value points at sealed bytes, whose record holds the ID of the field, so no change of a column can move them", where, change.Kind)
				}
			}
			for _, c := range service.Collections {
				if c.Entity != entity.Name {
					continue
				}
				_, implicit := c.Implicit[field.Name]
				_, scope := c.Scope[field.Name]
				for _, member := range []set{{"implicit", implicit}, {"scope", scope}, {"upsert_key", slices.Contains(c.UpsertKey, field.Name)}, {"patchable", slices.Contains(c.Patchable, field.Name)}} {
					if member.stated {
						add(collectionPath(c.Name)+"."+member.name, field.Name, nil, "%s is in %s of the collection %q; a file is in no key and in no JSON body", where, member.name, c.Name)
					}
				}
			}
		}
	}
	for k, change := range service.SchemaChanges {
		if change.Kind == "retype" && change.From == string(types.FieldTypeFile) {
			add(fmt.Sprintf("schema_changes[%d].from", k), change.From, nil, "the schema change %s makes a file field a field of another type; its value points at sealed bytes, which no conversion of a column can read, so add another field and drop this one", change.ID)
		}
	}
	if types.HasFiles(service.Entities) {
		for i, query := range service.Queries {
			if slices.Contains(downloadOperations, query.Name) {
				add(fmt.Sprintf("queries[%d].name", i), query.Name, nil, "the query %q has the name that the audit gives to a download of a file, so nobody could tell its reads from downloads; give it another name", query.Name)
			}
		}
	}
	if service.Files != nil {
		if !types.HasFiles(service.Entities) {
			add("files", "", nil, "the service states files and has no file field")
		}
		if size := service.Files.TenantBytes; size != nil && (!size.Whole || size.Bytes < 1 || size.Bytes > 1<<50) {
			add("files.tenant_bytes", size.Text, nil, "files.tenant_bytes is not from 1 byte to 1024TiB")
		}
	}
	return append(faults, validateCommandFiles(service)...)
}

// validateCommandFiles holds the files of each command to ST-SUP-RC20-OC66: its limits, the members that name its files,
// no gRPC form, and an entity with a file field that the command writes. The generator holds the members to the request
// message.
func validateCommandFiles(service *types.ServiceDeclaration) []ValidationError {
	var faults []ValidationError
	for i, c := range service.Commands {
		if c.Files == nil {
			continue
		}
		fault := func(member, found, why string) {
			faults = append(faults, ValidationError{Category: "command", Rule: "command-files", Path: fmt.Sprintf("commands[%d].files%s", i, member), Found: found,
				Message: fmt.Sprintf("the command %q takes files and %s (ST-SUP-RC20-OC66)", c.Name, why)})
		}
		if n := c.Files.MaxCount; n != nil && (*n != math.Trunc(*n) || *n < 1 || *n > types.MaxCommandFiles) {
			fault(".max_count", fmt.Sprint(*n), "has a max_count that is not a whole number from 1 to 1000")
		}
		if size := c.Files.MaxBytes; size != nil && (!size.Whole || size.Bytes < 1 || size.Bytes > types.MaxCommandFileBytes) {
			fault(".max_bytes", size.Text, "has a max_bytes that is not from 1 byte to 16MiB")
		}
		if len(c.Files.Members) == 0 {
			fault(".members", "", "names no member of its request that holds the name of a file, such as sounds.file")
		}
		for k, member := range c.Files.Members {
			if member == "" || strings.HasPrefix(member, ".") || strings.HasSuffix(member, ".") || strings.Contains(member, "..") {
				fault(fmt.Sprintf(".members[%d]", k), member, "has a member that is not a name, or names joined by a dot")
			} else if slices.Contains(c.Files.Members[:k], member) {
				fault(fmt.Sprintf(".members[%d]", k), member, "names one member two times")
			}
		}
		if c.Method != "" {
			fault("", c.Method, "has a gRPC method; a request with files is multipart/form-data over HTTP only")
		}
		if !slices.ContainsFunc(service.Entities, func(e types.Entity) bool {
			return slices.Contains(c.Writes, e.Name) && len(e.FileFields()) > 0
		}) {
			fault("", strings.Join(c.Writes, ", "), "writes no entity with a file field")
		}
	}
	return faults
}

// FileWarnings warns of each file field that takes any type and declares no scan (ST-DECL-INV116).
func FileWarnings(service *types.ServiceDeclaration) []ValidationError {
	var warnings []ValidationError
	for i, entity := range service.Entities {
		for j, field := range entity.Fields {
			if field.IsFile() && field.MediaTypes.Any() && field.Scan == nil {
				warnings = append(warnings, ValidationError{Category: "field-type", Rule: "file-any", Path: fieldPath(i, j) + ".media_types", Found: types.MediaTypeAny,
					Message: fmt.Sprintf("the file field %q of the entity %q takes any type and declares no scan: a person can store a harmful file, and another one can download it; declare a scan, name the types that the field needs, or tell the readers", field.Name, entity.Name)})
			}
		}
	}
	return warnings
}
