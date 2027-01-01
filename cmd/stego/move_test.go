package main

import (
	"strings"
	"testing"
)

// The checks of TestMove in the module of the generated service, each with the ID of the test record it proves.
const (
	moveCollection = "ST-SUP-RP10-LC05-T32 A collection of a built service moves a row only with the permission on the parent that it leaves"
	moveCommand    = "ST-SUP-RC32-OC06-T03 A command of a built service moves a row only with the permission on the parent that it leaves"
)

// moveService is a service whose rows can leave a Folder in each way that a declaration gives: an update of a required
// reference (Document), of an optional one that it can also clear (Memo), of a second reference in a scoped collection
// (folder-documents), an upsert by another key (Card), and the command move-document. Each such row also has an owner
// of its own, who may edit it with no right on its Folder. The name and the base path are those of ST-DECL-TD02, which
// the checks of a generated service call.
const moveService = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
tenancy: {kind: pooled, key: tenant_id, provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}}
authorization: {provider: spicedb, schema_path: authz/schema.zed, subject_from_identity: user}
audit: {level: change}
entities:
  - name: Folder
    resource_type: folder
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new folder has no resource to decide on before it exists}
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
  - name: Document
    resource_type: document
    permissions: {create: public, read: view, list: view, update: edit, delete: remove}
    public_reasons: {create: a new document is decided on edit of its folder}
    references:
      folder_id: {relation: folder, permission: edit}
      shelf_id: {relation: shelf, permission: edit, within: none}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: shelf_id, type: ref, to: Folder, optional: true}
      - {name: text, type: string, min_length: 1, max_length: 255}
  - name: Memo
    resource_type: memo
    permissions: {create: public, read: view, list: view, update: edit}
    public_reasons: {create: a new memo is decided on edit of its folder}
    references:
      folder_id: {relation: folder, permission: edit}
    fields:
      - {name: folder_id, type: ref, to: Folder, optional: true}
      - {name: text, type: string, min_length: 1, max_length: 255}
  - name: Card
    resource_type: card
    permissions: {read: view, list: view, upsert: edit}
    references:
      folder_id: {relation: folder, permission: edit}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: code, type: string, unique: true, max_length: 40}
      - {name: text, type: string, min_length: 1, max_length: 255}
collections:
  folders: {entity: Folder, operations: [create, read, list]}
  documents: {entity: Document, operations: [create, read, update, delete, list]}
  folder-documents: {entity: Document, operations: [update], scope: {folder_id: Folder}, path_prefix: "/folders/{folder_id}/documents"}
  memos: {entity: Memo, operations: [create, read, update, list]}
  cards: {entity: Card, operations: [read, list, upsert], upsert_key: [code]}
commands:
  - name: move-document
    writes: [Document]
    reads: [Folder]
    resource_type: document
    permission: edit
    resource_member: document_id
    fill: move-document
    route: POST /documents/{document_id}/move
overrides:
  command: {proto_files: [{path: proto/files.proto, import_path: files.proto}]}
  postgres-adapter: {schema_generation: tables-v1}
`

const moveSchema = `definition user {}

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
	relation shelf: folder
	relation owner: user
	permission view = owner + folder->view
	permission edit = owner + folder->edit
	permission remove = folder->edit
}

definition memo {
	relation folder: folder
	relation owner: user
	permission view = owner + folder->view
	permission edit = owner + folder->edit
}

definition card {
	relation folder: folder
	relation owner: user
	permission view = owner + folder->view
	permission edit = owner + folder->edit
}
`

const moveProto = `syntax = "proto3";

package files.v1;

option go_package = "files/v1;filesv1";

message MoveDocumentRequest {
  string document_id = 1;
  string to = 2;
}

message MoveDocumentResponse {
  string folder_id = 1;
}
`

// moveDocumentFill moves a document and checks no authority of its own, so each refusal comes from the handle.
const moveDocumentFill = `package move_document

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command move-document.
func New() commands.MoveDocumentFill {
	return func(ctx context.Context, request *commands.MoveDocumentRequest, h *commands.MoveDocumentHandle) (*commands.MoveDocumentResponse, error) {
		folders, err := commands.FolderReader(h)
		if err != nil {
			return nil, err
		}
		documents, err := commands.DocumentRepository(h)
		if err != nil {
			return nil, err
		}
		from, err := documents.GetForUpdate(ctx, request.DocumentId)
		if err != nil {
			return nil, err
		}
		to, err := folders.Get(ctx, request.To)
		if err != nil {
			return nil, err
		}
		value := from.Value()
		value.FolderID = to.ID()
		moved, err := documents.Move(ctx, from, value, to)
		if err != nil {
			return nil, err
		}
		return &commands.MoveDocumentResponse{FolderId: moved.Value().FolderID}, nil
	}
}
`

// TestMove builds the service of moveService as a service author does, and moves rows out of a Folder over HTTP against
// PostgreSQL and SpiceDB, with and without the permission on that Folder. A missing server fails the test: a missing
// result is not a pass.
func TestMove(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	keys := testFillKeys(t)
	p := &fillProject{dir: serviceFolder(t), keys: keys}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	p.write(t, "service.yaml", moveService)
	p.write(t, "authz/schema.zed", moveSchema)
	p.write(t, "proto/files.proto", moveProto)
	p.write(t, "SIGNERS", keys.signers)
	p.write(t, "fills/move-document/fill.yaml", "kind: fill\nname: move-document\nimplements: command.command\n")
	p.write(t, "fills/move-document/fill.go", moveDocumentFill)
	p.write(t, "fills/move-document/fill_test.go", "package move_document\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {\n\tif New() == nil {\n\t\tt.Fatal(\"no fill\")\n\t}\n}\n")
	p.must(t, "no-key", "test")
	p.must(t, "listed-ssh", "fill", "sign", "move-document")
	// A project with no apply has no older release, so no write of it changes its behaviour.
	if output := p.must(t, "no-key", "validate"); strings.Contains(output, "move-access") {
		t.Errorf("stego validate of a new project warns move-access: %s", output)
	}
	p.must(t, "no-key", "plan")
	p.must(t, "no-key", "apply")
	output, runErr := runServiceCheck(t, p.dir, "TestMove", "fingerprint_test.go", "child_entity_test.go", "move_test.go")
	t.Run(moveCollection, func(t *testing.T) { checkPassed(t, output, runErr, "TestMove", moveCollection) })
	t.Run(moveCommand, func(t *testing.T) { checkPassed(t, output, runErr, "TestMove", moveCommand) })
}
