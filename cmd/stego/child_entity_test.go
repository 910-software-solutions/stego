package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// The checks of TestChildEntity in the module of the generated service, each with the ID of the test record it
// proves.
const (
	childList  = "ST-SUP-RC32-OC16-T04 A built service lists the rows of a child entity under a parent that the caller may act on, and no other"
	childReads = "ST-SUP-RC32-OC31-T07 A built service reads a row of a child entity only for a caller that may read its parent"
	childWrite = "ST-SUP-RC32-OC26-T02 A built service creates, updates and deletes a row of a child entity on the decision of its parent"
)

// childService is ST-DECL-TD02 on the runtime data path with the entity Item, a child of Todo: it has no resource
// type of its own and a required reference to a Todo, whose permission edit decides each write of it. The command
// change-item writes it, with a list of the items of a loaded Todo, and count-items only reads it, with the same
// list. Both need only the permission view on the Todo of their path, so a caller that may view a Todo and not edit it
// reaches the fill, and the decision on the parent alone stops its write.
var childService = strings.Replace(td02, "collections:\n", `  - name: Item
    references:
      todo_id: {permission: edit}
    fields:
      - {name: todo_id, type: ref, to: Todo}
      - {name: text, type: string, min_length: 1, max_length: 255}
collections:
`, 1) + `commands:
  - name: change-item
    writes: [Item]
    reads: [Todo]
    resource_type: todo
    permission: view
    resource_member: todo_id
    fill: change-item
    route: POST /todos/{todo_id}/items
    lists:
      - name: of-todo
        entity: Item
        filter:
          - {field: todo_id, op: equals, parent: true}
  - name: count-items
    writes: [Todo]
    reads: [Item]
    resource_type: todo
    permission: view
    resource_member: todo_id
    fill: count-items
    route: POST /todos/{todo_id}/count
    lists:
      - name: of-todo
        entity: Item
        filter:
          - {field: todo_id, op: equals, parent: true}
`

// childSchema is the schema of childService: an owner may edit a Todo, and a viewer may only view it.
const childSchema = `definition user {}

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

definition todo {
	relation owner: user
	relation viewer: user
	permission view = owner + viewer
	permission edit = owner
}
`

// childProto is the message file of the commands of childService.
const childProto = `syntax = "proto3";

package todo.v1;

option go_package = "todo/v1;todov1";

// ChangeItemRequest names the Todo of the path, an item and what the fill does.
message ChangeItemRequest {
  string todo_id = 1;
  string item_id = 2;
  string action = 3;
  string text = 4;
}

message ChangeItemResponse {
  string item_id = 1;
  string text = 2;
  int32 count = 3;
}

message CountItemsRequest {
  string todo_id = 1;
  string item_id = 2;
}

message CountItemsResponse {
  int32 count = 1;
}
`

// changeItemFill is the fill of change-item. It checks no authority of its own: it takes the item that the request
// names, under whatever Todo that item is, so only the handle can stop a caller.
const changeItemFill = `package change_item

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command change-item.
func New() commands.ChangeItemFill {
	return func(ctx context.Context, request *commands.ChangeItemRequest, h *commands.ChangeItemHandle) (*commands.ChangeItemResponse, error) {
		todos, err := commands.TodoReader(h)
		if err != nil {
			return nil, err
		}
		items, err := commands.ItemRepository(h)
		if err != nil {
			return nil, err
		}
		todo, err := todos.Get(ctx, request.TodoId)
		if err != nil {
			return nil, err
		}
		switch request.Action {
		case "add":
			item, err := items.Create(ctx, commands.Item{TodoID: todo.ID(), Text: request.Text}, todo)
			if err != nil {
				return nil, err
			}
			return &commands.ChangeItemResponse{ItemId: item.ID(), Text: item.Value().Text}, nil
		case "list":
			rows, err := items.List(ctx, commands.ChangeItemOfTodoWith(todo), 100)
			if err != nil {
				return nil, err
			}
			return &commands.ChangeItemResponse{Count: int32(len(rows))}, nil
		case "blind":
			// The locked read gives the Todo of the path as the parent, with no look at the item before it.
			item, err := items.GetForUpdate(ctx, request.ItemId, todo)
			if err != nil {
				return nil, err
			}
			return &commands.ChangeItemResponse{ItemId: item.ID(), Text: item.Value().Text}, nil
		}
		item, err := items.Get(ctx, request.ItemId)
		if err != nil {
			return nil, err
		}
		if request.Action == "get" {
			return &commands.ChangeItemResponse{ItemId: item.ID(), Text: item.Value().Text}, nil
		}
		parent, err := todos.Get(ctx, item.Value().TodoID)
		if err != nil {
			return nil, err
		}
		if request.Action == "delete" {
			locked, err := items.GetForDelete(ctx, item.ID(), parent)
			if err != nil {
				return nil, err
			}
			return &commands.ChangeItemResponse{ItemId: item.ID()}, items.Delete(ctx, locked, parent)
		}
		locked, err := items.GetForUpdate(ctx, item.ID(), parent)
		if err != nil {
			return nil, err
		}
		value := locked.Value()
		value.Text = request.Text
		stored, err := items.Update(ctx, locked, value, parent)
		if err != nil {
			return nil, err
		}
		return &commands.ChangeItemResponse{ItemId: stored.ID(), Text: stored.Value().Text}, nil
	}
}
`

// countItemsFill is the fill of count-items: it reads the item that the request names, if any, and counts the items
// of the Todo through its reader, which has no write.
const countItemsFill = `package count_items

import (
	"context"

	commands "example.com/fills/out/commands"
)

// New gives the fill of the command count-items.
func New() commands.CountItemsFill {
	return func(ctx context.Context, request *commands.CountItemsRequest, h *commands.CountItemsHandle) (*commands.CountItemsResponse, error) {
		todos, err := commands.TodoRepository(h)
		if err != nil {
			return nil, err
		}
		items, err := commands.ItemReader(h)
		if err != nil {
			return nil, err
		}
		if request.ItemId != "" {
			if _, err := items.Get(ctx, request.ItemId); err != nil {
				return nil, err
			}
		}
		todo, err := todos.Get(ctx, request.TodoId)
		if err != nil {
			return nil, err
		}
		rows, err := items.List(ctx, commands.CountItemsOfTodoWith(todo), 100)
		if err != nil {
			return nil, err
		}
		return &commands.CountItemsResponse{Count: int32(len(rows))}, nil
	}
}
`

// childProject makes the project of childService.
func childProject(t *testing.T) string {
	t.Helper()
	return filledProject(t, childService, childSchema, childProto, map[string]string{"change-item": changeItemFill, "count-items": countItemsFill})
}

// filledProject makes a project with commands as a service author does: stego init, stego validate, the fills with
// stego test and a sign-off by a key that SIGNERS lists, then stego plan and stego apply.
func filledProject(t *testing.T, service, schema, proto string, fills map[string]string) string {
	t.Helper()
	keys := testFillKeys(t)
	p := &fillProject{dir: serviceFolder(t), keys: keys}
	p.must(t, "no-key", "init", "--archetype", "rest-crud")
	service = strings.Replace(service, "overrides:\n", "overrides:\n  command: {proto_files: [{path: proto/todo.proto, import_path: todo.proto}]}\n", 1)
	p.write(t, "service.yaml", service)
	p.write(t, "authz/schema.zed", schema)
	p.write(t, "proto/todo.proto", proto)
	p.write(t, "SIGNERS", keys.signers)
	for name, source := range fills {
		folder := strings.ReplaceAll(name, "-", "_")
		p.write(t, "fills/"+name+"/fill.yaml", "kind: fill\nname: "+name+"\nimplements: command.command\n")
		p.write(t, "fills/"+name+"/fill.go", source)
		p.write(t, "fills/"+name+"/fill_test.go", "package "+folder+"\n\nimport \"testing\"\n\n// TestBuilds holds that the fill builds against its contract.\nfunc TestBuilds(t *testing.T) {\n\tif New() == nil {\n\t\tt.Fatal(\"no fill\")\n\t}\n}\n")
	}
	p.must(t, "no-key", "test")
	for name := range fills {
		p.must(t, "listed-ssh", "fill", "sign", name)
	}
	p.must(t, "no-key", "validate")
	p.must(t, "no-key", "plan")
	p.must(t, "no-key", "apply")
	return p.dir
}

// TestChildEntity takes a declaration with a child entity through stego validate, plan and apply and go build of the
// service, and calls the built service as the owner of a Todo, as a viewer of it and as a stranger, each check over
// HTTP against PostgreSQL and SpiceDB. A missing server fails the test: a missing result is not a pass.
func TestChildEntity(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs a generated service")
	}
	t.Parallel()
	project := childProject(t)
	vet := exec.Command(pinnedGo(t), "vet", "-trimpath", "./out/...")
	vet.Dir = project
	vet.Env = localtest.GoEnv("PATH="+filepath.Dir(pinnedGo(t))+string(os.PathListSeparator)+os.Getenv("PATH"), localtest.RuntimeWorkspace(t, project))
	if output, err := vet.CombinedOutput(); err != nil {
		t.Fatalf("go vet of the generated service: %v\n%s", err, output)
	}
	output, runErr := runServiceCheck(t, project, "TestChildEntity", "fingerprint_test.go", "child_entity_test.go")
	t.Run(childList, func(t *testing.T) { checkPassed(t, output, runErr, "TestChildEntity", childList) })
	t.Run(childReads, func(t *testing.T) { checkPassed(t, output, runErr, "TestChildEntity", childReads) })
	t.Run(childWrite, func(t *testing.T) { checkPassed(t, output, runErr, "TestChildEntity", childWrite) })
}
