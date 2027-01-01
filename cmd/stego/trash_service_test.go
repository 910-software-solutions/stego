package main

import (
	"strings"
	"testing"
)

// trashService is treeClientsService whose nodes have a trash, an archive and a unique code (ST-DECL-INV128). The code is
// unique in the tenant, so the trash of a folder also frees the codes of the rows in it.
var trashService = strings.NewReplacer(
	"    tree: {parent: parent_id", "    trash: {keep_for: 30d}\n    archive: true\n    tree: {parent: parent_id",
	"upload: edit, delete: remove}", "upload: edit, delete: remove, trash: edit, restore: edit, archive: remove, unarchive: remove}",
	"      - {name: made_by,", "      - {name: code, type: string, optional: true, unique: true, max_length: 20}\n      - {name: made_by,",
	"children, path, size, shared]", "children, path, size, shared, trash, restore, list_trash, archive, unarchive, list_archive]",
	"error_codes: [", "error_codes: [row.archived, row.not_archived, row.not_in_trash, row.taken, resource.conflict, ",
).Replace(treeClientsService)

// The checks of testdata/generated_service/check, of trash_test.go and then of trash_clients_test.go.
const (
	trashFolder           = "ST-SUP-RC20-OC75-T53 A built service takes a folder to the trash with its rows, files and shares, gives its unique values to others, and brings all of it back with a new value for a taken one"
	trashArchive          = "ST-SUP-RC20-OC75-T54 A built service gives an archived folder and its rows to who may read them, leaves them out of the lists, and refuses each change of them until the folder is unarchived"
	trashEnd              = "ST-SUP-RC20-OC75-T55 The controller of a built service deletes a folder whose time in the trash has ended, with its rows and files, and keeps one whose time has not"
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
	project := td02Project(t, trashService)
	putFile(t, project, "authz/schema.zed", treeSchema)
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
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
