package main

import (
	"strings"
	"testing"
)

// followsService is a service whose tasks, folders and papers go with their project, directly or through others
// (ST-DECL-INV130): a folder is a row of a tree, and a paper is in a folder.
const followsService = `kind: service
name: todo-svc
archetype: rest-crud
language: go
base_path: /api/todo/v1
` + runtimeHeader + `entities:
  - name: Project
    resource_type: project
    permissions: {create: public, read: view, list: view, patch: edit, delete: remove}
    public_reasons: {create: a new project has no resource to decide on before it exists}
    relationships:
      - {relation: owner, subject_source: caller, subject_type: user}
    references:
      copied_from: {relation: copied, permission: view}
    fields:
      - {name: name, type: string, min_length: 1, max_length: 255}
      - {name: copied_from, type: ref, to: Project, optional: true}
  - name: Task
    resource_type: task
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, upload: edit, delete: remove, activity: view, viewers: view}
    public_reasons: {create: a new task is decided on add of its project through the reference}
    references:
      project_id: {relation: project, permission: add, follows: true}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: name, type: string, min_length: 1, max_length: 255}
      - {name: content, type: file, media_types: any, max_bytes: 4MiB, name_from: name, sensitivity: public}
  - name: Comment
    resource_type: comment
    permissions: {create: public, read: view, list: view, patch: edit, delete: remove}
    public_reasons: {create: a new comment is decided on add of its task through the reference}
    references:
      task_id: {relation: task, permission: add, follows: true}
    fields:
      - {name: task_id, type: ref, to: Task}
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Folder
    resource_type: folder
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: remove}
    public_reasons: {create: a new folder is decided on add of its project and of its parent through the references}
    tree: {parent: parent_id, max_depth: 4}
    references:
      project_id: {relation: project, permission: add, follows: true}
      parent_id: {relation: parent, permission: add, within: project_id}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: parent_id, type: ref, to: Folder, optional: true}
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Paper
    resource_type: paper
    permissions: {create: public, read: view, list: view, update: edit, patch: edit, delete: remove, activity: view, viewers: view}
    public_reasons: {create: a new paper is decided on add of its folder through the reference}
    references:
      folder_id: {relation: folder, permission: add, follows: true}
    fields:
      - {name: folder_id, type: ref, to: Folder}
      - {name: name, type: string, min_length: 1, max_length: 255}
  - name: Invoice
    resource_type: invoice
    permissions: {create: public, read: view, list: view, patch: edit, delete: remove}
    public_reasons: {create: a new invoice is decided on add of its project through the reference}
    references:
      project_id: {relation: project, permission: add}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: name, type: string, min_length: 1, max_length: 255}
collections:
  projects:
    entity: Project
    operations: [create, read, list, patch, delete]
    patchable: [name]
  tasks:
    entity: Task
    scope: {project_id: Project}
    operations: [create, read, update, patch, delete, list, activity, viewers]
    patchable: [name]
  comments:
    entity: Comment
    scope: {task_id: Task}
    operations: [create, read, patch, delete, list]
    patchable: [name]
  folders:
    entity: Folder
    scope: {project_id: Project}
    operations: [create, read, update, patch, delete, list, children, path, size]
    patchable: [name]
  papers:
    entity: Paper
    operations: [create, read, update, patch, delete, list, activity, viewers]
    patchable: [name]
  invoices:
    entity: Invoice
    operations: [create, read, patch, delete, list]
    patchable: [name]
overrides:
  postgres-adapter: {schema_generation: tables-v1}
`

// followsSchema is the schema of followsService: who may remove a project may remove each row that goes with it.
const followsSchema = `definition user {}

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

definition project {
	relation owner: user
	relation copied: project
	permission add = owner
	permission view = owner
	permission edit = owner
	permission remove = owner
}

definition task {
	relation project: project
	relation viewer: user
	permission add = edit
	permission view = viewer + project->view
	permission edit = project->edit
	permission remove = project->remove
}

definition comment {
	relation task: task
	relation viewer: user
	permission view = viewer + task->view
	permission edit = task->edit
	permission remove = task->remove
}

definition folder {
	relation project: project
	relation parent: folder
	permission add = edit
	permission view = project->view + parent->view
	permission edit = project->edit + parent->edit
	permission remove = project->remove + parent->remove
}

definition paper {
	relation folder: folder
	relation viewer: user
	permission view = viewer + folder->view
	permission edit = folder->edit
	permission remove = folder->remove
}

definition invoice {
	relation project: project
	permission view = project->view
	permission edit = project->edit
	permission remove = project->remove
}
`

// The checks of testdata/generated_service/check/follows_test.go.
const (
	followsHidden = "ST-SUP-RP10-LC79-T01 A built service answers each read, list and write of a removed row and of each row that follows it with 404 or leaves it out, also for a caller with a relationship on that row itself"
	followsWrites = "ST-SUP-RP10-LC79-T02 A built service creates no row below a removed row and moves none there, also when the row is removed while the request runs"
	followsDelete = "ST-SUP-RP10-LC79-T03 A built service deletes a row with every row that follows it: all are gone for each caller at once, and then from the tables and from SpiceDB, each with one record of its delete"
	followsInUse  = "ST-SUP-RP10-LC79-T04 A built service refuses the delete of a row with rows that follow it while another row refers to it, and then changes nothing"
)

// TestFollows generates the service of followsService, builds it with the pinned Go SDK, and runs the checks of the rows
// that go with another row against it over HTTP. A missing server fails the test: a missing result is not a pass.
func TestFollows(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := td02Project(t, followsService)
	putFile(t, project, "authz/schema.zed", followsSchema)
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	output, runErr := runServiceCheck(t, project, "TestFollows", "fingerprint_test.go", "list_test.go", "tree_test.go", "follows_test.go")
	t.Run(followsHidden, func(t *testing.T) { checkPassed(t, output, runErr, "TestFollows", followsHidden) })
	t.Run(followsWrites, func(t *testing.T) { checkPassed(t, output, runErr, "TestFollows", followsWrites) })
	t.Run(followsDelete, func(t *testing.T) { checkPassed(t, output, runErr, "TestFollows", followsDelete) })
	t.Run(followsInUse, func(t *testing.T) { checkPassed(t, output, runErr, "TestFollows", followsInUse) })
}

// trashFollowsService is followsService whose projects and tasks have a trash, with pairs, which go with each of their two
// projects.
var (
	trashFollowsService = strings.NewReplacer(
		"permissions: {create: public, read: view, list: view, patch: edit, delete: remove}\n    public_reasons: {create: a new project", "permissions: {create: public, read: view, list: view, patch: edit, delete: remove, trash: remove, restore: remove}\n    trash: {keep_for: 30d}\n    public_reasons: {create: a new project",
		"delete: remove, activity: view, viewers: view}\n    public_reasons: {create: a new task", "delete: remove, activity: view, viewers: view, trash: remove, restore: remove}\n    trash: {keep_for: 30d}\n    public_reasons: {create: a new task",
		"operations: [create, read, list, patch, delete]", "operations: [create, read, list, patch, delete, trash, restore, list_trash]",
		"operations: [create, read, update, patch, delete, list, activity, viewers]\n    patchable: [name]\n  comments:", "operations: [create, read, update, patch, delete, list, activity, viewers, trash, restore, list_trash]\n    patchable: [name]\n  comments:",
		"collections:\n", `  - name: Pair
    resource_type: pair
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: a new pair is decided on both projects through the references}
    references:
      left_id: {relation: left, permission: add, follows: true}
      right_id: {relation: right, permission: add, follows: true}
    fields:
      - {name: left_id, type: ref, to: Project}
      - {name: right_id, type: ref, to: Project}
      - {name: name, type: string, min_length: 1, max_length: 255}
collections:
  pairs:
    entity: Pair
    operations: [create, read, delete, list]
`).Replace(followsService)
	trashFollowsSchema = followsSchema + `
definition pair {
	relation left: project
	relation right: project
	permission view = left->view + right->view
	permission remove = left->remove + right->remove
}
`
)

// The checks of testdata/generated_service/check/trash_follows_test.go.
const (
	trashFollowsAway = "ST-SUP-RP10-LC79-T17 A row that follows one in the trash of a built service is away with it for each read, list and write, also one that follows two rows with either of them, and comes back with it"
	trashFollowsEnd  = "ST-SUP-RP10-LC79-T18 A row that leaves the trash of a built service for good takes each row that follows it, also one that follows two rows and one in the trash itself, for a delete and at the end of the time, and a row that does not follow keeps it"
)

// TestTrashFollows is TestFollows for the trash of trashFollowsService.
func TestTrashFollows(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := td02Project(t, trashFollowsService)
	putFile(t, project, "authz/schema.zed", trashFollowsSchema)
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	output, runErr := runServiceCheck(t, project, "TestTrashFollows", "fingerprint_test.go", "list_test.go", "tree_test.go", "follows_test.go", "trash_follows_test.go")
	t.Run(trashFollowsAway, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashFollows", trashFollowsAway) })
	t.Run(trashFollowsEnd, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashFollows", trashFollowsEnd) })
}

// trashPinsService is trashFollowsService whose pairs have a file and a trash of their own, and whose projects also have
// pins: an entity with no resource type, whose rows do not follow. trashClipsService has clips too, which are in a project
// and name a pin of any project.
var (
	trashPinsService = strings.NewReplacer(
		"permissions: {create: public, read: view, list: view, delete: remove}\n    public_reasons: {create: a new pair", "permissions: {create: public, read: view, list: view, update: edit, patch: edit, upload: edit, delete: remove, activity: view, viewers: view, trash: remove, restore: remove}\n    trash: {keep_for: 30d}\n    public_reasons: {create: a new pair",
		"      - {name: right_id, type: ref, to: Project}\n", "      - {name: right_id, type: ref, to: Project}\n      - {name: content, type: file, media_types: any, max_bytes: 4MiB, name_from: name, sensitivity: public}\n",
		"    entity: Pair\n    operations: [create, read, delete, list]\n", "    entity: Pair\n    operations: [create, read, update, patch, delete, list, activity, viewers, trash, restore, list_trash]\n    patchable: [name]\n",
		"collections:\n", `  - name: Pin
    references:
      project_id: {permission: edit}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: text, type: string, min_length: 1, max_length: 255}
collections:
`, "overrides:\n", `commands:
  - name: add-line
    writes: [Pin]
    reads: [Project]
    resource_type: project
    permission: edit
    resource_member: node_id
    fill: add-line
    route: POST /projects/{node_id}/pins
overrides:
`).Replace(trashFollowsService)
	trashClipsService = strings.Replace(trashPinsService, "collections:\n", `  - name: Clip
    references:
      project_id: {permission: edit}
    fields:
      - {name: project_id, type: ref, to: Project}
      - {name: pin_id, type: ref, to: Pin}
collections:
`, 1)
	trashPinsSchema = strings.Replace(trashFollowsSchema, "	permission view = left->view + right->view\n", "	relation viewer: user\n	permission view = viewer + left->view + right->view\n	permission edit = left->edit + right->edit\n", 1)
	trashPinsFill   = strings.NewReplacer("commands.NodeReader", "commands.ProjectReader", "commands.LineRepository", "commands.PinRepository", "commands.Line{NodeID:", "commands.Pin{ProjectID:").Replace(addLineFill)
)

// The checks of testdata/generated_service/check/trash_pins_test.go.
const (
	trashPinsRoutes = "ST-SUP-RP10-LC79-T21 No request of a built service reaches a row that follows two rows while either of them is in the trash, not its file, its feeds, a list of any form or a write, and the row comes back as it was with the last of them"
	trashPinsEnd    = "ST-SUP-RP10-LC79-T22 A row with rows that follow it and rows of a child entity leaves the trash of a built service with both, also when it has no child row and when others make rows below it at that time, and a row that does not follow keeps all of them"
	trashPinsNamed  = "ST-SUP-RP10-LC79-T23 A row of a child entity that another row can name keeps its row in the trash of a built service, which then changes nothing, and a row with none goes with the rows that follow it"
)

// TestTrashPins is TestTrashFollows for trashPinsService.
func TestTrashPins(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := filledProject(t, trashPinsService, trashPinsSchema, lineProto, map[string]string{"add-line": trashPinsFill})
	output, runErr := runServiceCheck(t, project, "TestTrashPins", "fingerprint_test.go", "list_test.go", "tree_test.go", "follows_test.go", "trash_follows_test.go", "trash_pins_test.go")
	t.Run(trashPinsRoutes, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashPins", trashPinsRoutes) })
	t.Run(trashPinsEnd, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashPins", trashPinsEnd) })
}

// TestTrashPinsNamed is TestTrashPins for trashClipsService.
func TestTrashPinsNamed(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := filledProject(t, trashClipsService, trashPinsSchema, lineProto, map[string]string{"add-line": trashPinsFill})
	output, runErr := runServiceCheck(t, project, "TestTrashPinsNamed", "fingerprint_test.go", "list_test.go", "tree_test.go", "follows_test.go", "trash_follows_test.go", "trash_pins_test.go")
	t.Run(trashPinsNamed, func(t *testing.T) { checkPassed(t, output, runErr, "TestTrashPinsNamed", trashPinsNamed) })
}

// The checks of testdata/generated_service/check/unfollows_test.go.
const (
	unfollowsInUse = "ST-SUP-RP10-LC81-T03 A built service at the expand step refuses the delete of a row with rows of the ending reference and changes nothing, and each other delete still takes its rows with it"
	unfollowsBegun = "ST-SUP-RP10-LC81-T04 A built service at the expand step hides the rows of a delete that the release before began, lets no row in below it, and deletes them"
)

// unfollowsSteps are the expand steps that take follows off the references of the tasks and the folders to their project.
const unfollowsSteps = `schema_changes:
  - {id: task-ends, kind: unfollows, entity: Task, field: project_id}
  - {id: folder-ends, kind: unfollows, entity: Folder, field: project_id}
schema_history:
  - {change: task-ends, phase: expand}
  - {change: folder-ends, phase: expand}
`

// TestUnfollows generates the service of followsService in the release of the expand steps of unfollowsSteps, and runs its
// checks over HTTP.
func TestUnfollows(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := td02Project(t, strings.Replace(followsService, "overrides:\n", unfollowsSteps+"overrides:\n", 1))
	putFile(t, project, "authz/schema.zed", followsSchema)
	if run := stegoIn(t, project, []string{"STEGO_MODULE=example.com/fills"}, "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	output, runErr := runServiceCheck(t, project, "TestUnfollows", "fingerprint_test.go", "list_test.go", "tree_test.go", "follows_test.go", "unfollows_test.go")
	t.Run(unfollowsInUse, func(t *testing.T) { checkPassed(t, output, runErr, "TestUnfollows", unfollowsInUse) })
	t.Run(unfollowsBegun, func(t *testing.T) { checkPassed(t, output, runErr, "TestUnfollows", unfollowsBegun) })
}
