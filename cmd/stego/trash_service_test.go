package main

import (
	"strings"
	"testing"
)

// trashService is treeClientsService whose nodes have a trash, an archive and a unique code (ST-DECL-INV128). The code is
// unique in the tenant, so the trash of a folder also frees the codes of the rows in it. A node has lines, a child entity,
// and the command add-line makes one.
var trashService = strings.NewReplacer(
	"    tree: {parent: parent_id", "    trash: {keep_for: 30d}\n    archive: true\n    tree: {parent: parent_id",
	"upload: edit, delete: remove,", "upload: edit, delete: remove, trash: edit, restore: edit, archive: remove, unarchive: remove,",
	"      - {name: made_by,", "      - {name: code, type: string, optional: true, unique: true, max_length: 20}\n      - {name: made_by,",
	"children, path, size, shared,", "children, path, size, shared, trash, restore, list_trash, archive, unarchive, list_archive,",
	"error_codes: [", "error_codes: [row.archived, row.not_archived, row.not_in_trash, row.taken, resource.conflict, ",
	"schema_changes:\n", `  - name: Line
    references:
      node_id: {permission: edit}
    fields:
      - {name: node_id, type: ref, to: Node}
      - {name: text, type: string, min_length: 1, max_length: 255}
schema_changes:
`,
).Replace(treeClientsService) + `commands:
  - name: add-line
    writes: [Line]
    reads: [Node]
    resource_type: node
    permission: view
    resource_member: node_id
    fill: add-line
    route: POST /nodes/{node_id}/lines
`

const lineProto = `syntax = "proto3";

package todo.v1;

option go_package = "todo/v1;todov1";

// AddLineRequest names the node of the path and the text of the line.
message AddLineRequest {
  string node_id = 1;
  string text = 2;
}

message AddLineResponse {
  string line_id = 1;
}
`

const addLineFill = `package add_line

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command add-line.
func New() commands.AddLineFill {
	return func(ctx context.Context, request *commands.AddLineRequest, h *commands.AddLineHandle) (*commands.AddLineResponse, error) {
		nodes, err := commands.NodeReader(h)
		if err != nil {
			return nil, err
		}
		lines, err := commands.LineRepository(h)
		if err != nil {
			return nil, err
		}
		node, err := nodes.Get(ctx, request.NodeId)
		if err != nil {
			return nil, err
		}
		line, err := lines.Create(ctx, commands.Line{NodeID: node.ID(), Text: request.Text}, node)
		if err != nil {
			return nil, err
		}
		return &commands.AddLineResponse{LineId: line.ID()}, nil
	}
}
`

// sharedLineService is trashService whose line names a second node, such as the item of a catalog beside the order that the
// line is in.
var (
	sharedLineService = strings.NewReplacer("      node_id: {permission: edit}\n", "      node_id: {permission: edit}\n      item_id: {permission: view}\n",
		"      - {name: node_id, type: ref, to: Node}\n", "      - {name: node_id, type: ref, to: Node}\n      - {name: item_id, type: ref, to: Node, optional: true}\n").Replace(trashService)
	sharedLineProto = strings.Replace(lineProto, "  string text = 2;\n", "  string text = 2;\n  string item_id = 3;\n", 1)
	sharedLineFill  = strings.Replace(addLineFill, "		line, err := lines.Create(ctx, commands.Line{NodeID: node.ID(), Text: request.Text}, node)\n", `		item, err := nodes.Get(ctx, request.ItemId)
		if err != nil {
			return nil, err
		}
		id := item.ID()
		line, err := lines.Create(ctx, commands.Line{NodeID: node.ID(), ItemID: &id, Text: request.Text}, node, item)
`, 1)
)

// namedLineService is trashService with papers, which follow a node, and clips, which are in a node and name a line of any
// node. So a node with papers goes in steps, and its lines do not go with it.
var (
	namedLineService = strings.NewReplacer("schema_changes:\n", `  - name: Paper
    resource_type: paper
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: a new paper is decided on add of its node through the reference}
    references:
      node_id: {relation: node, permission: add, follows: true}
    fields:
      - {name: node_id, type: ref, to: Node}
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Clip
    references:
      node_id: {permission: edit}
    fields:
      - {name: node_id, type: ref, to: Node}
      - {name: line_id, type: ref, to: Line}
schema_changes:
`, "collections:\n", "collections:\n  papers:\n    entity: Paper\n    operations: [create, read, delete, list]\n").Replace(trashService)
	namedLineSchema = treeSchema + `
definition paper {
	relation node: node
	permission view = node->view
	permission remove = node->edit + node->remove
}
`
)

// The checks of testdata/generated_service/check, of trash_test.go and then of trash_clients_test.go.
const (
	trashFolder           = "ST-SUP-RC20-OC75-T53 A built service takes a folder to the trash with its rows, files and shares, gives its unique values to others, and brings all of it back with a new value for a taken one"
	trashArchive          = "ST-SUP-RC20-OC75-T54 A built service gives an archived folder and its rows to who may read them, leaves them out of the lists, and refuses each change of them, and a row of a child entity in them, until the folder is unarchived"
	trashEnd              = "ST-SUP-RC20-OC75-T55 The controller of a built service deletes a folder whose time in the trash has ended, with its rows, their files and the rows of a child entity in them, and keeps one whose time has not"
	trashShared           = "ST-SUP-RC20-OC75-T60 A row of a child entity that names two rows keeps each of them in the trash of a built service, for a delete and at the end of the time, and no such row is lost"
	trashNamed            = "ST-SUP-RP10-LC79-T24 A row of a tree of a built service with rows that follow it leaves the trash in steps when another entity can name the rows of its child entity, and one with such a row, or with rows below it, stays"
	trashGoClient         = "ST-SUP-RC20-OC75-T56 The Go client of a built service takes a row to the trash and to the archive, lists both, brings the row back with new values, and gets the codes of the refusals"
	trashTypeScriptClient = "ST-SUP-RC20-OC75-T57 The TypeScript client of a built service takes the row that was read to the trash and to the archive and back, and gives the listed codes of the refusals"
	trashCLI              = "ST-SUP-RC20-OC75-T58 The CLI of a built service has a command for each request of the trash and the archive, and each change of them names the version"
)

// TestTrash generates the service of trashService with its clients, builds it with the pinned Go SDK, and runs the checks
// of the trash and the archive against it over HTTP and through each client. A missing server fails the test: a missing
// result is not a pass.
func TestTrash(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := filledProject(t, trashService, treeSchema, lineProto, map[string]string{"add-line": addLineFill})
	// The helpers of the checks are in the files of the checks of a tree, which the check of the trash takes too.
	output, runErr := runServiceCheck(t, project, "(TestTrash|TestTrashEnd|TestTrashClients)", "fingerprint_test.go", "list_test.go", "tree_test.go", "tree_files_test.go", "tree_clients_test.go",
		"trash_test.go", "trash_clients_test.go", "trash_clients.mjs")
	t.Run(trashFolder, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrash", trashFolder) })
	t.Run(trashArchive, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrash", trashArchive) })
	t.Run(trashEnd, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashEnd", trashEnd) })
	t.Run(trashGoClient, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashClients", trashGoClient) })
	t.Run(trashCLI, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashClients", trashCLI) })
	t.Run(trashTypeScriptClient, func(t *testing.T) {
		skipWithoutNode(t)
		checkPassed(t, output, runErr, "TestTrashClients", trashTypeScriptClient)
	})
}

// TestTrashShared is TestTrash for the service of sharedLineService.
func TestTrashShared(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := filledProject(t, sharedLineService, treeSchema, sharedLineProto, map[string]string{"add-line": sharedLineFill})
	output, runErr := runServiceCheck(t, project, "TestTrashShared", "fingerprint_test.go", "list_test.go", "tree_test.go", "tree_files_test.go", "trash_test.go")
	t.Run(trashShared, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashShared", trashShared) })
}

// TestTrashNamed is TestTrash for the service of namedLineService.
func TestTrashNamed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := filledProject(t, namedLineService, namedLineSchema, lineProto, map[string]string{"add-line": addLineFill})
	output, runErr := runServiceCheck(t, project, "TestTrashNamed", "fingerprint_test.go", "list_test.go", "tree_test.go", "tree_files_test.go", "trash_test.go")
	t.Run(trashNamed, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashNamed", trashNamed) })
}
