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
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, upload: edit, delete: remove, activity: view, viewers: view}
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
      - {name: content, type: file, media_types: any, max_bytes: 4MiB, versions: keep, name_from: name, sensitivity: public}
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
    operations: [create, read, update, patch, delete, list, children, path, size, shared, activity, viewers]
    patchable: [name]
    can: [edit, remove]
    shared: [viewer, editor]
overrides:
  postgres-adapter: {schema_generation: tables-v1}
`

// treeQueryService is treeClientsService with a declared query on the rows of the tree, which hold a file with kept
// versions.
var treeQueryService = strings.Replace(treeClientsService, "overrides:\n", `queries:
  - name: node-note
    reads: [Node]
    resource_type: node
    permission: view
    resource_member: nodeId
    fill: node-note
    route: GET /nodes/{nodeId}/note
overrides:
`, 1)

// treeQueryFill is the fill of the query node-note: the name of the node and the number of bytes of its file.
const treeQueryFill = `package nodenote

import (
	"context"

	"example.com/fills/out/queries"
)

func Fill(ctx context.Context, req queries.NodeNoteRequest, h *queries.NodeNoteHandle) (queries.NodeNoteResponse, error) {
	nodes, err := queries.NodeNoteNodes(h)
	if err != nil {
		return nil, err
	}
	node, err := nodes.Get(ctx, req.NodeID)
	if err != nil {
		return nil, err
	}
	value := node.Value()
	return map[string]any{"name": value.Name, "bytes": value.Content.Bytes()}, nil
}
`

// treeQueryFillTest holds that the fill builds against its contract.
const treeQueryFillTest = `package nodenote

import (
	"context"
	"testing"

	"example.com/fills/out/queries"
)

func TestBuilds(t *testing.T) {
	var fill func(context.Context, queries.NodeNoteRequest, *queries.NodeNoteHandle) (queries.NodeNoteResponse, error) = Fill
	if fill == nil {
		t.Fatal("no fill")
	}
}
`

// treeSchema is the schema of treeService: each permission on a node holds for each node below it.
const treeSchema = `definition user {}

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

// The checks of testdata/generated_service/check, of tree_test.go, of tree_files_test.go and then of tree_clients_test.go.
const (
	treeLevels           = "ST-SUP-RC20-OC68-T01 A built service lists the rows with no parent of a space and the rows below a row, sorted and page by page, with no answer for a space or a row that the caller may not read"
	treePathAndSize      = "ST-SUP-RC20-OC68-T02 A built service gives the path of a row down from the highest one that the caller may read, and the number of the rows below it"
	treeShared           = "ST-SUP-RC20-OC69-T01 A built service lists the rows that others gave to the caller, and tells nothing of a folder or a space that the caller may not read but the ID of the parent"
	treeMoves            = "ST-SUP-RC20-OC69-T02 A built service refuses a move that makes a circle, a level too many or a row in another space, and changes nothing"
	treeDeletes          = "ST-SUP-RC20-OC69-T03 A built service answers each request on a row below a deleted folder with 404 from the delete on, leaves it out of each list, and then removes the rows"
	treeMaker            = "ST-SUP-RC20-OC69-T04 A built service stores the caller as the maker of a row, and no request changes it"
	treeFiles            = "ST-SUP-RC20-OC74-T10 A built service keeps each version of a file in a folder, refuses an upload that names another version or none, and serves an old version to who may read the row alone"
	treeFileSizes        = "ST-SUP-RC20-OC68-T27 A built service gives the size of the files below each folder and orders a level by the size and the type of a file, and a delete of a folder takes the files with it"
	treeGoClient         = "ST-SUP-RC20-OC68-T20 The Go client of a built service lists the levels of a tree page by page, reads the path and the size of a row and the shared rows, and gets the code of a refused move"
	treeGoFiles          = "ST-SUP-RC20-OC74-T11 The Go client of a built service uploads the next version of a file, gets the code of a refused one, and reads the list and an old version"
	treeTypeScriptFiles  = "ST-SUP-RC20-OC74-T12 The TypeScript client of a built service uploads the next version of a file, gives the codes of the refused ones with no list of them, and reads the list and an old version"
	treeTypeScriptClient = "ST-SUP-RC20-OC68-T21 The TypeScript client of a built service takes the answers of a tree, sends the parameters of each request, and gives the listed codes of its refusals"
	treeQuery            = "ST-SUP-RC33-OC02-T06 A built service with a tree, kept versions of a file and a query serves the query on a row of the tree to who may read the row, and on no row below a deleted folder"
	treeCLI              = "ST-SUP-RC20-OC68-T22 The CLI of a built service has a command for each request of a tree, and none of its writes takes the maker of a row"
)

// treeProject makes the project of treeQueryService with its tested and signed fill, and applies it. It gives the
// folder of the project.
func treeProject(t *testing.T) string {
	t.Helper()
	keys := testFillKeys(t)
	p := &fillProject{dir: serviceFolder(t), keys: keys}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	p.write(t, "service.yaml", treeQueryService)
	p.write(t, "authz/schema.zed", treeSchema)
	p.write(t, "SIGNERS", keys.signers)
	p.write(t, "fills/node-note/fill.yaml", "kind: fill\nname: node-note\nimplements: query.query\n")
	p.write(t, "fills/node-note/fill.go", treeQueryFill)
	p.write(t, "fills/node-note/fill_test.go", treeQueryFillTest)
	p.must(t, "no-key", "test")
	p.must(t, "listed-ssh", "fill", "sign", "node-note")
	p.must(t, "no-key", "apply")
	return p.dir
}

// TestTree generates the service of treeService with its clients, builds it with the pinned Go SDK, and runs the checks
// of a tree against it over HTTP and through each client. A missing server fails the test: a missing result
// is not a pass.
func TestTree(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := treeProject(t)
	// The helpers of the checks are in fingerprint_test.go, which the check of a tree takes too.
	output, runErr := runServiceCheck(t, project, "(TestTree|TestTreeFiles|TestTreeClients)", "fingerprint_test.go", "list_test.go", "tree_test.go", "tree_files_test.go", "tree_clients_test.go", "tree_clients.mjs", "tree_files.mjs")
	t.Run(treeLevels, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treeLevels) })
	t.Run(treePathAndSize, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treePathAndSize) })
	t.Run(treeShared, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treeShared) })
	t.Run(treeMoves, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treeMoves) })
	t.Run(treeDeletes, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treeDeletes) })
	t.Run(treeMaker, func(t *testing.T) { checkPassed(t, output, runErr, "TestTree", treeMaker) })
	t.Run(treeFiles, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeFiles", treeFiles) })
	t.Run(treeFileSizes, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeFiles", treeFileSizes) })
	t.Run(treeQuery, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeFiles", treeQuery) })
	t.Run(treeGoClient, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeClients", treeGoClient) })
	t.Run(treeCLI, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeClients", treeCLI) })
	t.Run(treeGoFiles, func(t *testing.T) { checkPassed(t, output, runErr, "TestTreeClients", treeGoFiles) })
	t.Run(treeTypeScriptFiles, func(t *testing.T) {
		skipWithoutNode(t)
		checkPassed(t, output, runErr, "TestTreeClients", treeTypeScriptFiles)
	})
	t.Run(treeTypeScriptClient, func(t *testing.T) {
		skipWithoutNode(t)
		checkPassed(t, output, runErr, "TestTreeClients", treeTypeScriptClient)
	})
}
