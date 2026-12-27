package main

import (
	"strings"
	"testing"
)

// The checks of TestAPIVersions in the module of the generated service, each with the ID of the test record it proves.
var apiVersionChecks = []string{
	"ST-DECL-INV129-T One binary serves both versions, and each shows its own fields and operations",
}

// versionedService is ST-DECL-TD02 at version 2 of its API, beside version 1. Version 1 alone has the fields done and
// note of Todo, the delete, the patch of color, the old name label of the field tag, and
// the old name Todo of the entity Task with its address.
func versionedService() string {
	edit := func(service, old, new string) string {
		if !strings.Contains(service, old) {
			panic("the declaration has no " + old)
		}
		return strings.Replace(service, old, new, 1)
	}
	service := edit(td02Plain, "base_path: /api/todo/v1\n", "base_path: /api/todo/v2\nearlier_versions:\n  - {version: 1, deprecated: 2027-01-10, until: 2027-06-30}\n")
	service = edit(service, "      - {name: done, type: bool, default: false}\n", "      - {name: done, type: bool, default: false, last_version: 1}\n"+
		"      - {name: note, type: string, optional: true, max_length: 100, last_version: 1}\n      - {name: color, type: string, optional: true, max_length: 100}\n"+
		"      - {name: tag, id: label, old_names: [{name: label, last_version: 1}], type: string, optional: true, max_length: 100}\n")
	service = edit(service, "    operations: [create, read, update, delete, list]\n", "    operations: [create, read, update, list, patch]\n    old_operations: [{name: delete, last_version: 1}]\n"+
		"    patchable: [title, note, tag]\n    old_patchable: [{name: color, last_version: 1}]\n")
	service = onRuntimePath(service)
	service = edit(service, "  - name: Todo\n", "  - name: Task\n    id: Todo\n    old_names: [{name: Todo, last_version: 1}]\n")
	return withIdempotency(edit(service, "    entity: Todo\n", "    entity: Task\n"), "create, patch")
}

// TestAPIVersions generates versionedService, builds it with the pinned Go SDK, and runs the checks of
// testdata/generated_service/check/versions_test.go against it over HTTP (ST-DECL-INV129). A missing server fails the
// test: a missing result is not a pass.
func TestAPIVersions(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	service := versionedService()
	project := td02Project(t, service)
	putFile(t, project, "authz/schema.zed", runtimeSchema(service))
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	// The helpers of the checks are in fingerprint_test.go.
	output, runErr := runServiceCheck(t, project, "TestAPIVersions", "fingerprint_test.go", "versions_test.go")
	for _, id := range apiVersionChecks {
		t.Run(id, func(t *testing.T) { checkPassed(t, output, runErr, "TestAPIVersions", id) })
	}
}
