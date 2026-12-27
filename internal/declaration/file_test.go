package declaration

import (
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/parser"
	"github.com/910-software-solutions/stego/internal/types"
)

// photoService is a valid declaration of an entity with a file field, whose parts a test replaces.
const photoService = `kind: service
name: photos
archetype: rest-crud
language: go
base_path: /api/v1
files: {tenant_bytes: 2GiB}
entities:
  - name: Photo
    resource_type: photo
    permissions: {read: view, upload: edit}
    fields:
      - { name: name, type: string, max_length: 200, format: file_name }
      - { name: count, type: int32 }
      - { name: content, type: file, max_bytes: 5MiB, media_types: [image/jpeg, image/png], name_from: name }
collections:
  photos:
    entity: Photo
    operations: [read]
commands:
  - name: add-photos
    writes: [Photo]
    fill: add-photos
    route: POST /photos/add
    files: {members: [photos.file], max_count: 200, max_bytes: 8MiB}
`

// photoWith reads photoService with each old text replaced by the new one.
func photoWith(t *testing.T, replace ...string) *types.ServiceDeclaration {
	t.Helper()
	text := photoService
	for i := 0; i+1 < len(replace); i += 2 {
		if strings.Count(text, replace[i]) != 1 {
			t.Fatalf("the declaration holds %q %d times", replace[i], strings.Count(text, replace[i]))
		}
		text = strings.Replace(text, replace[i], replace[i+1], 1)
	}
	service, undeclared, err := parser.ReadServiceDeclaration([]byte(text), "service.yaml")
	if err != nil || len(undeclared) != 0 {
		t.Fatalf("read the declaration: %v %v", err, undeclared)
	}
	return service
}

func fileFaults(service *types.ServiceDeclaration) (faults []ValidationError) {
	for _, fault := range Validate(service).All() {
		if fault.Rule == "file-field" || fault.Rule == "command-files" {
			faults = append(faults, fault)
		}
	}
	return faults
}

func TestFileFields(t *testing.T) {
	const field = "- { name: content, type: file, max_bytes: 5MiB, media_types: [image/jpeg, image/png], name_from: name }"
	t.Run("ST-DECL-INV116-T A file field with no way in, a limit out of range, a type that is not checked, or in a key, a body or an event is refused with a fault that names it", func(t *testing.T) {
		service := photoWith(t)
		if faults := fileFaults(service); len(faults) != 0 {
			t.Fatalf("a valid file field is refused: %v", faults)
		}
		f := service.Entities[0].Fields[2]
		if f.Sensitivity != "pii" || !f.Optional || f.FileBytes() != 5<<20 || service.Files.TenantBytes.Bytes != 2<<30 || service.Commands[0].Files.Count() != 200 || service.Commands[0].Files.Bytes() != 8<<20 {
			t.Errorf("the declaration reads as %+v", f)
		}
		omitted := photoWith(t, "max_bytes: 5MiB, ", "", ", max_count: 200, max_bytes: 8MiB", "")
		if f := omitted.Entities[0].Fields[2]; f.FileBytes() != 10<<20 || omitted.Commands[0].Files.Count() != 100 || omitted.Commands[0].Files.Bytes() != 4<<20 {
			t.Errorf("the omitted limits are %d, %d and %d", f.FileBytes(), omitted.Commands[0].Files.Count(), omitted.Commands[0].Files.Bytes())
		}
		for name, c := range map[string]struct {
			path    string
			replace []string
		}{
			"no upload permission":        {"entities[0].permissions", []string{", upload: edit", ""}},
			"a public upload":             {"entities[0].permissions.upload", []string{"upload: edit", "upload: public"}},
			"no resource type":            {"entities[0].fields[2]", []string{"    resource_type: photo\n", ""}},
			"a ledger":                    {"entities[0].fields[2]", []string{"    resource_type: photo\n", "    resource_type: photo\n    kind: ledger\n"}},
			"rows of no tenant":           {"entities[0].fields[2]", []string{"    resource_type: photo\n", "    resource_type: photo\n    tenant: shared\n"}},
			"no route that reads":         {"entities[0].fields[2]", []string{"operations: [read]", "operations: [list]"}},
			"0 bytes":                     {"entities[0].fields[2].max_bytes", []string{"5MiB", "0"}},
			"one byte over the store":     {"entities[0].fields[2].max_bytes", []string{"5MiB", "26214401"}},
			"a size that is no number":    {"entities[0].fields[2].max_bytes", []string{"5MiB", "5MB"}},
			"no media types":              {"entities[0].fields[2].media_types", []string{" media_types: [image/jpeg, image/png],", ""}},
			"an empty list":               {"entities[0].fields[2].media_types", []string{"[image/jpeg, image/png]", "[]"}},
			"a page":                      {"entities[0].fields[2].media_types[1]", []string{"image/png]", "text/html]"}},
			"a drawing with scripts":      {"entities[0].fields[2].media_types[1]", []string{"image/png]", "image/svg+xml]"}},
			"a wildcard":                  {"entities[0].fields[2].media_types[0]", []string{"[image/jpeg, image/png]", `["image/*"]`}},
			"any in a list":               {"entities[0].fields[2].media_types[1]", []string{"image/png]", "any]"}},
			"one type two times":          {"entities[0].fields[2].media_types[1]", []string{"image/png]", "image/jpeg]"}},
			"21 types":                    {"entities[0].fields[2].media_types", []string{"[image/jpeg, image/png]", "[" + strings.Repeat("image/jpeg, ", 20) + "image/png]"}},
			"a name from an int":          {"entities[0].fields[2].name_from", []string{"name_from: name", "name_from: count"}},
			"a name from nowhere":         {"entities[0].fields[2].name_from", []string{"name_from: name", "name_from: title"}},
			"a name from a secret":        {"entities[0].fields[2].name_from", []string{"format: file_name", "sensitivity: secret"}},
			"one version of three":        {"entities[0].fields[2].versions", []string{"name_from: name", "versions: 3"}},
			"versions of a string":        {"entities[0].fields[0].versions", []string{"format: file_name", "versions: keep"}},
			"a unique file":               {"entities[0].fields[2].unique", []string{"name_from: name", "unique: true"}},
			"a file with a composite key": {"entities[0].fields[2].unique_composite", []string{"name_from: name", "unique_composite: [name]"}},
			"a file in a composite key":   {"entities[0].fields[2]", []string{"type: int32", "type: int32, unique_composite: [content]"}},
			"a computed file":             {"entities[0].fields[2].computed", []string{"name_from: name", "computed: true, filled_by: x"}},
			"a default":                   {"entities[0].fields[2].default", []string{"name_from: name", "default: x"}},
			"a writable setting":          {"entities[0].fields[2].writable", []string{"name_from: name", "writable: create"}},
			"a secret file":               {"entities[0].fields[2].sensitivity", []string{"name_from: name", "sensitivity: secret"}},
			"an event field":              {"entities[0].fields[2]", []string{"    resource_type: photo\n", "    resource_type: photo\n    events: {fields: [content], pii_reasons: {content: x}}\n"}},
			"a unique invariant":          {"invariants[0].by", []string{"commands:\n", "invariants:\n  - {name: one, kind: unique, on: Photo, by: [content]}\ncommands:\n"}},
			"an upsert key":               {"collections.photos.upsert_key", []string{"operations: [read]", "operations: [read, upsert]\n    upsert_key: [content]"}},
			"a patchable file":            {"collections.photos.patchable", []string{"operations: [read]", "operations: [read, patch]\n    patchable: [content]"}},
			"a rename":                    {"schema_changes[0].kind", []string{"commands:\n", "schema_changes:\n  - {id: r, kind: rename, entity: Photo, field: content, from: old}\nschema_history:\n  - {change: r, phase: expand}\ncommands:\n"}},
			"a retype to a file":          {"schema_changes[0].kind", []string{"commands:\n", "schema_changes:\n  - {id: r, kind: retype, entity: Photo, field: content, from: string}\nschema_history:\n  - {change: r, phase: expand}\ncommands:\n"}},
			"a retype from a file":        {"schema_changes[0].from", []string{"commands:\n", "schema_changes:\n  - {id: r, kind: retype, entity: Photo, field: count, from: file}\nschema_history:\n  - {change: r, phase: expand}\ncommands:\n"}},
			"a seal":                      {"schema_changes[0].kind", []string{"commands:\n", "schema_changes:\n  - {id: r, kind: seal, entity: Photo, field: content}\nschema_history:\n  - {change: r, phase: expand}\ncommands:\n"}},
			"a limit of a string":         {"entities[0].fields[0].max_bytes", []string{"format: file_name", "max_bytes: 5"}},
			"media types of a string":     {"entities[0].fields[0].media_types", []string{"format: file_name", "media_types: any"}},
			"a preview that is a string":  {"entities[0].fields[0].counts_as_view", []string{"format: file_name", "counts_as_view: false"}},
			"a query named download":      {"queries[0].name", []string{"commands:\n", "queries:\n  - {name: download, reads: [Photo], fill: x}\ncommands:\n"}},
			"a query named as a check":    {"queries[0].name", []string{"commands:\n", "queries:\n  - {name: download-check, reads: [Photo], fill: x}\ncommands:\n"}},
			"a format that is not known":  {"entities[0].fields[0].format", []string{"format: file_name", "format: email"}},
			"a format of an int":          {"entities[0].fields[1].format", []string{"type: int32", "type: int32, format: file_name"}},
			"no space of a tenant":        {"files.tenant_bytes", []string{"2GiB", "0"}},
			"files with no file field":    {"files", []string{field, "- { name: x, type: string }", "    files: {members: [photos.file], max_count: 200, max_bytes: 8MiB}\n", ""}},
			"a command: no member":        {"commands[0].files.members", []string{"[photos.file]", "[]"}},
			"a command: no name":          {"commands[0].files.members[0]", []string{"[photos.file]", "[photos.]"}},
			"a command: one member twice": {"commands[0].files.members[1]", []string{"[photos.file]", "[photos.file, photos.file]"}},
			"a command: 1,001 files":      {"commands[0].files.max_count", []string{"max_count: 200", "max_count: 1001"}},
			"a command: half a file":      {"commands[0].files.max_count", []string{"max_count: 200", "max_count: 0.5"}},
			"a command: over 16 MiB":      {"commands[0].files.max_bytes", []string{"8MiB", "16777217"}},
			"a command: a gRPC method":    {"commands[0].files", []string{"    route: POST", "    method: a.B/C\n    route: POST"}},
			"a command: no file to write": {"commands[0].files", []string{"writes: [Photo]", "writes: [Other]"}},
		} {
			faults := fileFaults(photoWith(t, c.replace...))
			if !slices.ContainsFunc(faults, func(f ValidationError) bool { return f.Path == c.path }) {
				t.Errorf("%s: want a fault at %s, got %v", name, c.path, faults)
			}
			for _, f := range faults {
				if strings.HasPrefix(c.path, "entities[0].fields[2]") && !strings.Contains(f.Message, `"content"`) {
					t.Errorf("%s: the fault does not name the field: %s", name, f.Message)
				}
			}
		}
		faults := Validate(photoWith(t, "operations: [read]", "operations: [read, upload]")).All()
		if !slices.ContainsFunc(faults, func(f ValidationError) bool { return f.Path == "collections.photos.operations[1]" }) {
			t.Errorf("a collection with the operation upload is not refused: %v", faults)
		}
	})

	t.Run("ST-DECL-INV116-T A file field that keeps its versions is accepted", func(t *testing.T) {
		service := photoWith(t, "name_from: name", "name_from: name, versions: keep")
		if faults := fileFaults(service); len(faults) != 0 || !service.Entities[0].Fields[2].KeepsVersions() || photoWith(t).Entities[0].Fields[2].KeepsVersions() {
			t.Errorf("a field that keeps its versions gives %v", faults)
		}
	})

	t.Run("ST-DECL-INV116-T With object storage a file has up to 5 GiB, and a scan names a provider that STEGO has and a time of at most 30 days", func(t *testing.T) {
		const files, outside, large = "files: {tenant_bytes: 2GiB}", "files: {tenant_bytes: 2GiB, object_storage: true}", "- { name: content, type: file, max_bytes: 100MiB, media_types: any, scan: {provider: clamav, keep_refused: 72h} }"
		service := photoWith(t, files, outside, field, large)
		f := service.Entities[0].Fields[2]
		keep, err := f.Scan.Keep()
		if faults := fileFaults(service); len(faults) != 0 || !f.Outside || f.FileBytes() != 100<<20 || f.LargeVideo() || types.LargeFiles(service.Entities) || keep != 72*time.Hour || err != nil || len(FileWarnings(service)) != 0 {
			t.Fatalf("a field with object storage and a scan: %v, %+v, %v", faults, f, FileWarnings(service))
		}
		for name, c := range map[string]struct {
			replace []string
			path    string
		}{
			"no object storage":       {[]string{field, large}, "entities[0].fields[2].max_bytes"},
			"more than 5 GiB":         {[]string{files, outside, field, "- { name: content, type: file, max_bytes: 5121MiB, media_types: [video/mp4] }"}, "entities[0].fields[2].max_bytes"},
			"a provider that is none": {[]string{files, outside, field, strings.Replace(large, "clamav", "virus-total", 1)}, "entities[0].fields[2].scan.provider"},
			"31 days":                 {[]string{files, outside, field, strings.Replace(large, "72h", "744h", 1)}, "entities[0].fields[2].scan.keep_refused"},
			"no time":                 {[]string{files, outside, field, strings.Replace(large, "72h", "0s", 1)}, "entities[0].fields[2].scan.keep_refused"},
			"no duration":             {[]string{files, outside, field, strings.Replace(large, "72h", "3 days", 1)}, "entities[0].fields[2].scan.keep_refused"},
			"a scan of a number":      {[]string{"- { name: count, type: int32 }", "- { name: count, type: int32, scan: {provider: clamav} }"}, "entities[0].fields[1].scan"},
		} {
			if faults := fileFaults(photoWith(t, c.replace...)); len(faults) != 1 || faults[0].Path != c.path {
				t.Errorf("%s gives %v, want one fault at %s", name, faults, c.path)
			}
		}
	})

	t.Run("ST-DECL-INV116-T A file field counts as a view until it states counts_as_view: false, and a service with no file field may name a query download", func(t *testing.T) {
		if f := photoWith(t).Entities[0].Fields[2]; f.Preview() {
			t.Error("a field that states nothing is a preview")
		}
		for value, preview := range map[string]bool{"false": true, "true": false} {
			service := photoWith(t, "name_from: name", "counts_as_view: "+value)
			if faults := fileFaults(service); len(faults) != 0 || service.Entities[0].Fields[2].Preview() != preview {
				t.Errorf("counts_as_view: %s gives %v and the faults %v", value, service.Entities[0].Fields[2].Preview(), faults)
			}
		}
		service := photoWith(t, field, "- { name: x, type: string }", "    files: {members: [photos.file], max_count: 200, max_bytes: 8MiB}\n", "", "files: {tenant_bytes: 2GiB}\n", "",
			"commands:\n", "queries:\n  - {name: download, reads: [Photo], fill: x}\ncommands:\n")
		if faults := fileFaults(service); len(faults) != 0 {
			t.Errorf("a query named download of a service with no file is refused: %v", faults)
		}
	})

	t.Run("ST-DECL-INV116-T A field with a scan takes a file that is larger than the provider checks only as a video that the declaration accepts with no scan", func(t *testing.T) {
		with := func(size, kinds, scan string) *types.ServiceDeclaration {
			return photoWith(t, "files: {tenant_bytes: 2GiB}", "files: {tenant_bytes: 20GiB, object_storage: true}", field,
				"- { name: content, type: file, max_bytes: "+size+", media_types: "+kinds+scan+" }")
		}
		const refuse, omitted, accept = ", scan: {provider: clamav, too_large: refuse}", ", scan: {provider: clamav}", ", scan: {provider: clamav, too_large: accept_video_not_scanned}"
		for name, c := range map[string]struct {
			size, kinds, scan, path string
			words                   []string
		}{
			"all that the provider checks":       {"2000MiB", "any", refuse, "", nil},
			"a video of 5 GiB, accepted":         {"5GiB", "any", accept, "", nil},
			"a list with one video":              {"2001MiB", "[image/png, video/quicktime]", accept, "", nil},
			"videos with no scan":                {"5GiB", "[video/mp4, video/quicktime]", "", "", nil},
			"over the provider, refused":         {"2001MiB", "any", refuse, ".max_bytes", []string{"at most 2000MiB", "accept_video_not_scanned"}},
			"over the provider, nothing stated":  {"5GiB", "[video/mp4]", omitted, ".max_bytes", []string{"at most 2000MiB", "accept_video_not_scanned"}},
			"accepted with no video":             {"5GiB", "[image/png]", accept, ".scan.too_large", []string{"video/mp4"}},
			"accepted with nothing too large":    {"2000MiB", "any", accept, ".scan.too_large", []string{"max_bytes"}},
			"a value that is not known":          {"100MiB", "any", ", scan: {provider: clamav, too_large: accept}", ".scan.too_large", []string{"not known"}},
			"no scan and any type":               {"2001MiB", "any", "", ".max_bytes", []string{"no scan"}},
			"no scan and one type of no video":   {"2001MiB", "[video/mp4, image/png]", "", ".max_bytes", []string{"no scan"}},
			"no scan, at the most of the others": {"2000MiB", "any", "", "", nil},
		} {
			service := with(c.size, c.kinds, c.scan)
			faults := fileFaults(service)
			if c.path == "" {
				if f := service.Entities[0].Fields[2]; len(faults) != 0 || f.LargeVideo() != (c.scan == accept) || !types.LargeFiles(service.Entities) {
					t.Errorf("%s gives %v, and the field %+v", name, faults, f)
				}
				continue
			}
			if len(faults) != 1 || faults[0].Path != "entities[0].fields[2]"+c.path {
				t.Errorf("%s gives %v, want one fault at %s", name, faults, c.path)
				continue
			}
			for _, word := range append(c.words, `"content"`) {
				if !strings.Contains(faults[0].Message, word) {
					t.Errorf("%s gives %q, which does not say %s", name, faults[0].Message, word)
				}
			}
		}
	})

	t.Run("ST-DECL-INV116-T A rename of the field that gives a file its name is accepted", func(t *testing.T) {
		service := photoWith(t, "commands:\n", "schema_changes:\n  - {id: s, kind: rename, entity: Photo, field: name, from: title}\nschema_history:\n  - {change: s, phase: expand}\ncommands:\n")
		if faults := fileFaults(service); len(faults) != 0 {
			t.Errorf("a rename is refused: %v", faults)
		}
	})

	t.Run("ST-DECL-INV116-T A field that takes any type is accepted with a warning, and a list with none", func(t *testing.T) {
		service := photoWith(t, "[image/jpeg, image/png]", "any")
		warnings := FileWarnings(service)
		if len(fileFaults(service)) != 0 || len(warnings) != 1 || warnings[0].Path != "entities[0].fields[2].media_types" || !strings.Contains(warnings[0].Message, `"content"`) {
			t.Errorf("any gives %v and %v", fileFaults(service), warnings)
		}
		if warnings := FileWarnings(photoWith(t)); len(warnings) != 0 {
			t.Errorf("a list gives %v", warnings)
		}
	})

	t.Run("ST-DECL-INV116-T The declaration names the media types and the limits that the file runtime checks", func(t *testing.T) {
		source, err := os.ReadFile("../../registry/runtime/files/types.go")
		if err != nil {
			t.Fatal(err)
		}
		var known []string
		for _, m := range regexp.MustCompile(`(?m)^\t\{"([a-z]+/[a-z0-9+.-]+)", `).FindAllStringSubmatch(string(source), -1) {
			known = append(known, m[1])
		}
		if !slices.Equal(known, types.FileMediaTypes) {
			t.Errorf("the runtime knows %v and the declaration %v", known, types.FileMediaTypes)
		}
		limits, err := os.ReadFile("../../registry/runtime/files/store.go")
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range []string{"MaxFileBytes       = 25 << 20", "DefaultFileBytes   = 10 << 20", "DefaultTenantBytes = 1 << 30"} {
			if !strings.Contains(string(limits), line) {
				t.Errorf("the runtime does not hold %s", line)
			}
		}
	})
}
