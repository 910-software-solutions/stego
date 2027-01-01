package main

import "testing"

// oneParentCollection is the check of TestOneParent in the module of the generated service, with the ID of the test
// record it proves.
const oneParentCollection = "ST-SUP-RP10-LC05-T34 A collection of a built service writes a row whose two references name one row, and decides each with its own permission"

// oneParentService is a service whose rows can name one Folder twice: folder_id with the permission edit, and shelf_id
// with the permission shelve, which an editor of the Folder does not hold. The name and the base path are those of
// ST-DECL-TD02, which the checks of a generated service call.
const oneParentService = `kind: service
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
    permissions: {create: public, read: view, list: view, update: edit}
    public_reasons: {create: a new document is decided on edit of its folder}
    references:
      folder_id: {relation: folder, permission: edit}
      shelf_id: {relation: shelf, permission: shelve, within: none}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: shelf_id, type: ref, to: Folder, optional: true}
      - {name: text, type: string, min_length: 1, max_length: 255}
  - name: Card
    resource_type: card
    permissions: {read: view, list: view, upsert: edit}
    references:
      folder_id: {relation: folder, permission: edit}
      shelf_id: {relation: shelf, permission: shelve, within: none}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: shelf_id, type: ref, to: Folder, optional: true}
      - {name: code, type: string, unique: true, max_length: 40}
      - {name: text, type: string, min_length: 1, max_length: 255}
collections:
  folders: {entity: Folder, operations: [create, read, list]}
  documents: {entity: Document, operations: [create, read, update, list]}
  folder-documents: {entity: Document, operations: [create, update], scope: {folder_id: Folder}, path_prefix: "/folders/{folder_id}/documents"}
  cards: {entity: Card, operations: [read, list, upsert], upsert_key: [code]}
overrides:
  postgres-adapter: {schema_generation: tables-v1}
`

const oneParentSchema = `definition user {}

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
	relation editor: user
	permission view = owner + editor
	permission edit = owner + editor
	permission shelve = owner
}

definition document {
	relation folder: folder
	relation shelf: folder
	relation owner: user
	permission view = owner + folder->view
	permission edit = owner + folder->edit
}

definition card {
	relation folder: folder
	relation shelf: folder
	relation owner: user
	permission view = owner + folder->view
	permission edit = owner + folder->edit
}
`

// TestOneParent builds the service of oneParentService as a service author does, and writes rows whose two references
// name one Folder over HTTP against PostgreSQL and SpiceDB. A missing server fails the test: a missing result is not a
// pass.
func TestOneParent(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	p := &fillProject{dir: serviceFolder(t), keys: testFillKeys(t)}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	p.write(t, "service.yaml", oneParentService)
	p.write(t, "authz/schema.zed", oneParentSchema)
	p.must(t, "no-key", "plan")
	p.must(t, "no-key", "apply")
	output, runErr := runServiceCheck(t, p.dir, "TestOneParent", "fingerprint_test.go", "child_entity_test.go", "list_test.go", "one_parent_test.go")
	t.Run(oneParentCollection, func(t *testing.T) { checkPassed(t, output, runErr, "TestOneParent", oneParentCollection) })
}
