package main

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/910-software-solutions/stego/internal/localtest"
)

// clientMixins select each client that STEGO generates from the OpenAPI document of the service.
const clientMixins = "mixins: [go-sdk, cli-application, typescript-sdk]\n"

// treeClientsService is treeService with its clients. The TypeScript client gives a caller only the codes that the
// declaration lists (ST-SUP-RC24-OC09).
var treeClientsService = strings.Replace(treeService, "overrides:\n", "overrides:\n  typescript-sdk: {error_codes: [tree.circle, tree.depth, tree.not_empty, tree.too_many_shared]}\n", 1) + clientMixins

// The checks of testdata/generated_service/check/tree_clients_test.go, which TestTree runs.
var treeClientChecks = []string{
	"ST-SUP-RC20-OC68-T20 The Go client of a built service lists the levels of a tree page by page, reads the path and the size of a row and the shared rows, and gets the code of a refused move",
	typeScriptTreeCheck,
	"ST-SUP-RC20-OC68-T22 The CLI of a built service has a command for each request of a tree, and none of its writes takes the maker of a row",
}

const typeScriptTreeCheck = "ST-SUP-RC20-OC68-T21 The TypeScript client of a built service takes the answers of a tree, sends the parameters of each request, and gives the listed codes of its refusals"

// skipWithoutNode skips the check of the TypeScript client, which skipped itself, when there is no Node.js and the run
// does not require it.
func skipWithoutNode(t *testing.T, check string) {
	t.Helper()
	if _, err := exec.LookPath("node"); check == typeScriptTreeCheck && err != nil && os.Getenv("STEGO_REQUIRE_NODE") != "1" {
		t.Skip("Node.js is unavailable")
	}
}

// plainTree is a use of the Go client of a service with a tree and no envelope, which must compile.
const plainTree = `package treeuse

import (
	"context"

	"example.com/fills/out/cli/app"
	"example.com/fills/out/sdk"
)

var Commands = app.Commands

func Level(ctx context.Context, client *sdk.Client) (count, below int, edit bool, path []string, err error) {
	level, err := client.ListChildrenNodesWithResponse(ctx, "s", "r", nil)
	if err != nil {
		return
	}
	// The lists of a tree have one type for their items.
	shared, err := client.ListSharedNodesWithResponse(ctx, "s", nil)
	if err != nil {
		return
	}
	for _, items := range [][]sdk.NodesTreeItem{*level.JSON200, *shared.JSON200} {
		for _, item := range items {
			count, edit = count+item.Children.Count, item.Can.Edit
		}
	}
	size, err := client.ReadSizeNodesWithResponse(ctx, "s", "r", nil)
	if err != nil {
		return
	}
	rows, err := client.ReadPathNodesWithResponse(ctx, "s", "r", nil)
	if err != nil {
		return
	}
	for _, row := range *rows.JSON200 {
		path = append(path, row.Name)
	}
	return count, size.JSON200.Count, edit, path, nil
}
`

// treeClients generates the service in a new project with the schema and the environment, and gives its folder.
func treeClients(t *testing.T, service, schema string, environment ...string) string {
	t.Helper()
	project := td02Project(t, service)
	putFile(t, project, "authz/schema.zed", schema)
	if run := stegoIn(t, project, append(environment, "STEGO_MODULE=example.com/fills"), "apply"); run.code != 0 {
		t.Fatalf("stego apply exited %d:\n%s%s", run.code, run.stdout, run.stderr)
	}
	return project
}

// replaced gives text with old, which it must hold, replaced by new.
func replaced(t *testing.T, text, old, new string) string {
	t.Helper()
	if !strings.Contains(text, old) {
		t.Fatalf("the text has no %q", old)
	}
	return strings.Replace(text, old, new, 1)
}

// strictTypes compiles the use of the TypeScript client under strict TypeScript.
func strictTypes(t *testing.T, project, use string) {
	t.Helper()
	missing := func(what string) {
		t.Helper()
		if os.Getenv("STEGO_REQUIRE_NODE") == "1" {
			t.Fatal(what + " is required")
		}
		t.Skip(what + " is unavailable")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		missing("Node.js")
	}
	tsc := os.Getenv("STEGO_TEST_TSC_FILE")
	if tsc == "" {
		tsc, _ = filepath.Abs("../../internal/generator/typescriptsdk/testdata/node_modules/typescript/lib/tsc.js")
	}
	if _, err := os.Stat(tsc); err != nil {
		missing("the TypeScript compiler")
	}
	source, err := os.ReadFile(filepath.Join("testdata/tree_clients", use))
	if err != nil {
		t.Fatal(err)
	}
	putFile(t, project, "out/"+use, string(source))
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, node, tsc, "--strict", "--noEmit", "--target", "ES2022", "--module", "NodeNext", "--moduleResolution", "NodeNext", use)
	command.Dir = filepath.Join(project, "out")
	if output, err := command.CombinedOutput(); err != nil {
		t.Errorf("%s does not compile: %v\n%s", use, err, output)
	}
}

// clientParts are the parts of the clients of one service by their name: the operations of the TypeScript client, the
// methods of the Go client and the commands of the CLI, each with its text, and the models.
type clientParts struct {
	Operations, Models map[string]json.RawMessage
	methods, commands  map[string]string
}

var (
	goMethod   = regexp.MustCompile(`(?m)^func \(c \*Client\) (\w+)WithResponse(\(.*)$`)
	cliCommand = regexp.MustCompile(`(?m)^\s*\{Name: \[\]string\{"([a-z-]+)"\}(.*)$`)
)

func readClients(t *testing.T, project string) clientParts {
	t.Helper()
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(project, "out", name))
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	_, contract, _ := strings.Cut(read("tssdk/index.js"), "JSON.parse(")
	contract, _, _ = strings.Cut(contract, ");\n")
	var text string
	parts := clientParts{methods: map[string]string{}, commands: map[string]string{}}
	if err := json.Unmarshal([]byte(contract), &text); err != nil {
		t.Fatalf("the contract of the TypeScript client: %v", err)
	}
	if err := json.Unmarshal([]byte(text), &parts); err != nil {
		t.Fatalf("the contract of the TypeScript client: %v", err)
	}
	for _, m := range goMethod.FindAllStringSubmatch(read("sdk/api.go"), -1) {
		parts.methods[m[1]] = m[2]
	}
	for _, m := range cliCommand.FindAllStringSubmatch(read("cli/app/commands.go"), -1) {
		parts.commands[m[1]] = m[2]
	}
	return parts
}

// added gives the names of more that less has not, and reports each name of less that more has not as it is.
func added[T string | json.RawMessage](t *testing.T, what string, less, more map[string]T) []string {
	t.Helper()
	var names []string
	for name, text := range more {
		if had, ok := less[name]; !ok {
			names = append(names, name)
		} else if string(had) != string(text) {
			t.Errorf("the tree changes the %s %s from %s to %s", what, name, had, text)
		}
	}
	for name := range less {
		if _, ok := more[name]; !ok {
			t.Errorf("the tree removes the %s %s", what, name)
		}
	}
	slices.Sort(names)
	return names
}

// TestTreeClientSource checks the source of the clients of a service with a tree, with no running service. The check
// TestTreeClients of TestTree calls the clients.
func TestTreeClientSource(t *testing.T) {
	t.Parallel()
	const operations = "operations: [create, read, update, patch, delete, list, children, path, size, shared]"
	t.Run("ST-SUP-RC20-OC68-T23 The TypeScript client gives the item, the count, the page, the path and the size of a tree their types under strict TypeScript", func(t *testing.T) {
		strictTypes(t, treeClients(t, treeClientsService, treeSchema), "usage.mts")
	})

	t.Run("ST-SUP-RC20-OC68-T24 Each client has only the requests of a tree that the collection declares, and an item has no count and no permission that the service does not give", func(t *testing.T) {
		service := replaced(t, treeClientsService, operations, "operations: [create, read, list, children]")
		service = replaced(t, service, "    patchable: [name]\n    can: [edit, remove]\n    shared: [viewer, editor]\n", "")
		service = replaced(t, service, ", count_by: variant", "")
		// With no proof that the read of a row holds for each row below it, a tree counts nothing.
		clients := readClients(t, treeClients(t, service, replaced(t, treeSchema, " + parent->view", "")))
		for what, names := range map[string][]string{"operations": slices.Collect(maps.Keys(clients.Operations)),
			"methods": slices.Collect(maps.Keys(clients.methods)), "commands": slices.Collect(maps.Keys(clients.commands))} {
			var tree []string
			for _, name := range names {
				if name = strings.ToLower(strings.ReplaceAll(name, "-", "")); strings.HasSuffix(name, "nodes") {
					tree = append(tree, name)
				}
			}
			slices.Sort(tree)
			if got := strings.Join(tree, " "); got != "createnodes listchildrennodes listnodes listtopnodes readnodes" {
				t.Errorf("the %s of the nodes are %s", what, got)
			}
		}
		for _, name := range []string{"listTopNodes", "listChildrenNodes"} {
			if text := string(clients.Operations[name]); !strings.Contains(text, `"#/components/schemas/NodesTreeItem"`) {
				t.Errorf("the operation %s is %s, want the items of the tree", name, text)
			}
		}
		if text := string(clients.Models["NodesTreeItem"]); !strings.Contains(text, `"created_time"`) || !strings.Contains(text, `"updated_time"`) || strings.Contains(text, `"can"`) || strings.Contains(text, `"children"`) {
			t.Errorf("an item of the tree is %s, want the times, no can and no children", text)
		}
	})

	t.Run("ST-SUP-RC20-OC68-T25 The Go and TypeScript clients of a service with no envelope give a page of a tree as the array of its items", func(t *testing.T) {
		source, _ := declaringRegistry(t)
		registry := filepath.Join(t.TempDir(), "registry")
		if output, err := exec.Command("cp", "-R", source, registry).CombinedOutput(); err != nil {
			t.Fatalf("copy the registry: %v\n%s", err, output)
		}
		archetype := filepath.Join(registry, "archetypes", "rest-crud", "archetype.yaml")
		data, err := os.ReadFile(archetype)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(archetype, []byte(replaced(t, string(data), "response_format: envelope", "response_format: bare")), 0o644); err != nil {
			t.Fatal(err)
		}
		project := treeClients(t, treeClientsService, treeSchema, "STEGO_REGISTRY="+registry)
		putFile(t, project, "treeuse/use.go", plainTree)
		build := exec.Command("go", "build", "./treeuse", "./out/cli/cmd")
		build.Dir, build.Env = project, localtest.GoEnv(localtest.RuntimeWorkspace(t, project))
		if output, err := build.CombinedOutput(); err != nil {
			t.Errorf("the Go clients do not compile: %v\n%s", err, output)
		}
		strictTypes(t, project, "plain.mts")
	})

	t.Run("ST-SUP-RC20-OC68-T26 A tree adds its requests to each client, and changes no other request, model or command", func(t *testing.T) {
		flat := replaced(t, treeClientsService, "    tree: {parent: parent_id, max_depth: 4, max_rows: 5, count_by: variant}\n", "")
		flat = replaced(t, flat, ", within: space_id", "") // Only the parent of a tree may be held within a field.
		flat = replaced(t, flat, operations, "operations: [create, read, update, patch, delete, list]")
		flat = replaced(t, flat, "    can: [edit, remove]\n    shared: [viewer, editor]\n", "")
		without, with := readClients(t, treeClients(t, flat, treeSchema)), readClients(t, treeClients(t, treeClientsService, treeSchema))
		for what, got := range map[string][]string{
			"listChildrenNodes listSharedNodes listTopNodes readPathNodes readSizeNodes": added(t, "operation", without.Operations, with.Operations),
			"NodesTreeItem": added(t, "model", without.Models, with.Models),
			"ListChildrenNodes ListSharedNodes ListTopNodes ReadPathNodes ReadSizeNodes":           added(t, "method", without.methods, with.methods),
			"list-children-nodes list-shared-nodes list-top-nodes read-path-nodes read-size-nodes": added(t, "command", without.commands, with.commands),
		} {
			if strings.Join(got, " ") != what {
				t.Errorf("the tree adds %q, want %q", got, what)
			}
		}
		if len(without.commands) < 8 || len(without.methods) != len(without.commands) || len(without.Operations) != len(without.commands) {
			t.Errorf("the clients of the flat service have %d operations, %d methods and %d commands", len(without.Operations), len(without.methods), len(without.commands))
		}
	})
}
