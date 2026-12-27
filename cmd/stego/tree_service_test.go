package main

import (
	"strings"
	"testing"
)

// treeService is a service with a tree: Node, whose rows are in a Space (ST-DECL-INV118). Its limit of 4 levels lets a
// check reach it. The name of a node has an index for a search by its start, so the order of a list has no regard to case.
const treeService = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
` + runtimeHeader + `entities:
  - name: Space
    resource_type: space
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new space has no resource to decide on before it exists}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
    fields:
      - {name: title, type: string, min_length: 1, max_length: 255}
  - name: Node
    resource_type: node
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: remove}
    public_reasons: {create: a new node is decided on add of its space and of its parent through the references}
    tree: {parent: parent_id, max_depth: 4, max_rows: 5, count_by: variant}
    references:
      space_id: {relation: space, permission: add}
      parent_id: {relation: parent, permission: add, within: space_id}
    fields:
      - {name: space_id, type: ref, to: Space}
      - {name: parent_id, type: ref, to: Node, optional: true}
      - {name: variant, type: enum, values: [folder, leaf]}
      - {name: name, type: string, min_length: 1, max_length: 255}
      - {name: made_by, type: string, value_from: caller_id}
schema_changes:
  - {id: node-name-index, kind: index, entity: Node, field: name}
schema_history:
  - {change: node-name-index, phase: expand}
collections:
  spaces:
    entity: Space
    operations: [create, read]
  nodes:
    entity: Node
    scope: {space_id: Space}
    operations: [create, read, update, patch, delete, list, children, path, size, shared]
    patchable: [name]
    can: [edit, remove]
    shared: [viewer, editor]
overrides:
  postgres-adapter: {schema_generation: tables-v1}
`

// treeSchema is the schema of treeService: each permission on a node holds for each node below it.
const treeSchema = `definition user {}

definition service {
	relation operator: user
	permission provision = operator
	permission retire = operator
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}

definition space {
	relation owner: user
	relation member: user
	permission add = owner
	permission view = owner + member
}

definition node {
	relation space: space
	relation parent: node
	relation viewer: user
	relation editor: user
	permission add = edit
	permission view = viewer + edit + space->view + parent->view
	permission edit = editor + remove + parent->edit
	permission remove = space->add + parent->remove
}
`

// The checks of testdata/generated_service/check/tree_test.go.
var treeChecks = []string{
	"ST-SUP-RC20-OC68-T01 A built service lists the rows with no parent of a space and the rows below a row, sorted and page by page, with no answer for a space or a row that the caller may not read",
	"ST-SUP-RC20-OC68-T02 A built service gives the path of a row down from the highest one that the caller may read, and the number of the rows below it",
	"ST-SUP-RC20-OC69-T01 A built service lists the rows that others gave to the caller, and tells nothing of a folder or a space that the caller may not read but the ID of the parent",
	"ST-SUP-RC20-OC69-T02 A built service refuses a move that makes a circle, a level too many or a row in another space, and changes nothing",
	"ST-SUP-RC20-OC69-T03 A built service answers each request on a row below a deleted folder with 404 from the delete on, leaves it out of each list, and then removes the rows",
	"ST-SUP-RC20-OC69-T04 A built service stores the caller as the maker of a row, and no request changes it",
}

// TestTree generates the service of treeService with its clients, builds it with the pinned Go SDK, and runs the checks
// of a tree against it over HTTP and through each client. A missing server fails the test: a missing result
// is not a pass.
func TestTree(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := td02Project(t, treeClientsService)
	putFile(t, project, "authz/schema.zed", treeSchema)
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	// The helpers of the checks are in fingerprint_test.go, which the check of a tree takes too.
	output, runErr := runServiceCheck(t, project, "(TestTree|TestTreeClients)", "fingerprint_test.go", "list_test.go", "tree_test.go", "tree_clients_test.go", "tree_clients.mjs")
	for _, check := range treeChecks {
		t.Run(strings.SplitN(check, " ", 2)[0], func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", check) })
	}
	for _, check := range treeClientChecks {
		t.Run(strings.SplitN(check, " ", 2)[0], func(t *testing.T) {
			skipWithoutNode(t, check)
			checkPassed(t, output, runErr, "TestTreeClients", check)
		})
	}
}
