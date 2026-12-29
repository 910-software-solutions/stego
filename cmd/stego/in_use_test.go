package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// The checks of TestDeleteInUse in the module of the generated service, each with the ID of the test record it proves.
const (
	inUseCollection = "ST-SUP-RC20-OC72-T01 A collection of a built service answers a delete of a row that another row refers to with 409 reference.in_use"
	inUseCommand    = "ST-SUP-RP10-LC69-T03 A command of a built service answers a delete of a row that another row refers to with 409 reference.in_use"
	inUseDocument   = "ST-SUP-RC20-OC72-T02 The OpenAPI document names reference.in_use for each delete that can meet it, and for no other"
)

// inUseService is a service whose Documents refer to a Folder. A Folder goes through the collection folders and the
// command remove-folder. The name and the base path are those of ST-DECL-TD02, which the checks of a generated service
// call.
const inUseService = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
error_type_base: https://errors.example.com/
tenancy: {kind: pooled, key: tenant_id, provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
audit: {level: change}
entities:
  - name: Folder
    resource_type: folder
    permissions: {create: public, read: view, list: view, delete: edit}
    public_reasons: {create: a new folder has no resource to decide on before it exists}
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
  - name: Document
    resource_type: document
    permissions: {create: public, read: view, list: view, delete: edit}
    public_reasons: {create: a new document is decided on edit of its folder}
    references:
      folder_id: {relation: folder, permission: edit}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: text, type: string, min_length: 1, max_length: 255}
collections:
  folders: {entity: Folder, operations: [create, read, delete, list]}
  documents: {entity: Document, operations: [create, read, delete, list]}
commands:
  - name: remove-folder
    writes: [Folder]
    resource_type: folder
    permission: edit
    resource_member: folder_id
    fill: remove-folder
    route: POST /folders/{folder_id}/remove
overrides:
  command: {proto_files: [{path: proto/files.proto, import_path: files.proto}]}
  postgres-adapter: {schema_generation: tables-v1}
`

const inUseSchema = `definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition folder {
	relation owner: user
	permission view = owner
	permission edit = owner
}

definition document {
	relation folder: folder
	relation owner: user
	permission view = owner
	permission edit = owner
}
`

const inUseProto = `syntax = "proto3";

package files.v1;

option go_package = "files/v1;filesv1";

message RemoveFolderRequest {
  string folder_id = 1;
}

message RemoveFolderResponse {
  string folder_id = 1;
}
`

const removeFolderFill = `package remove_folder

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command remove-folder.
func New() commands.RemoveFolderFill {
	return func(ctx context.Context, request *commands.RemoveFolderRequest, h *commands.RemoveFolderHandle) (*commands.RemoveFolderResponse, error) {
		folders, err := commands.FolderRepository(h)
		if err != nil {
			return nil, err
		}
		folder, err := folders.GetForDelete(ctx, request.FolderId)
		if err != nil {
			return nil, err
		}
		if err := folders.Delete(ctx, folder); err != nil {
			return nil, err
		}
		return &commands.RemoveFolderResponse{FolderId: folder.ID()}, nil
	}
}
`

// TestDeleteInUse builds the service of inUseService as a service author does, and deletes Folders over HTTP against
// PostgreSQL and SpiceDB while a Document refers to them. A missing server fails the test: a missing result is not a
// pass.
func TestDeleteInUse(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	keys := testFillKeys(t)
	p := &fillProject{dir: serviceFolder(t), keys: keys}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	p.write(t, "service.yaml", inUseService)
	p.write(t, "authz/schema.zed", inUseSchema)
	p.write(t, "proto/files.proto", inUseProto)
	p.write(t, "SIGNERS", keys.signers)
	p.write(t, "fills/remove-folder/fill.yaml", "kind: fill\nname: remove-folder\nimplements: command.command\n")
	p.write(t, "fills/remove-folder/fill.go", removeFolderFill)
	p.write(t, "fills/remove-folder/fill_test.go", "package remove_folder\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {\n\tif New() == nil {\n\t\tt.Fatal(\"no fill\")\n\t}\n}\n")
	p.must(t, "no-key", "test")
	p.must(t, "listed-ssh", "fill", "sign", "remove-folder")
	p.must(t, "no-key", "plan")
	p.must(t, "no-key", "apply")
	t.Run(inUseDocument, func(t *testing.T) {
		var document struct {
			Paths map[string]map[string]struct {
				Responses map[string]struct{ Description string }
			}
		}
		if err := json.Unmarshal(p.read(t, "out/internal/api/openapi.json"), &document); err != nil {
			t.Fatal(err)
		}
		for _, c := range []struct {
			path, method string
			named        bool
		}{
			{"/api/todo/v1/folders/{id}", "delete", true},
			{"/api/todo/v1/folders/{folder_id}/remove", "post", true},
			{"/api/todo/v1/documents/{id}", "delete", false},
			{"/api/todo/v1/folders", "post", false},
		} {
			operation, found := document.Paths[c.path][c.method]
			if !found || strings.Contains(operation.Responses["409"].Description, "reference.in_use") != c.named {
				t.Errorf("%s %s: found %v, its 409 is %q, want reference.in_use named: %v", c.method, c.path, found, operation.Responses["409"].Description, c.named)
			}
		}
	})
	output, runErr := runServiceCheck(t, p.dir, "TestDeleteInUse", "fingerprint_test.go", "child_entity_test.go", "list_test.go", "in_use_test.go")
	t.Run(inUseCollection, func(t *testing.T) { checkPassed(t, output, runErr, "TestDeleteInUse", inUseCollection) })
	t.Run(inUseCommand, func(t *testing.T) { checkPassed(t, output, runErr, "TestDeleteInUse", inUseCommand) })
}
