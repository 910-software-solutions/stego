package compiler

import (
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/generator/command"
	"github.com/910-software-solutions/stego/internal/types"
)

// treeWiringService is a service with the tree Node under Space, a collection over each and no declared worker.
const treeWiringService = `kind: service
name: spaces
archetype: rest-crud
language: go
base_path: /api/spaces/v1
error_type_base: https://errors.example.com/spaces/
tenancy:
  kind: pooled
  key: tenant_id
  provisioning: {resource_type: service, provision: provision, retire: retire, admin: admin}
authorization:
  provider: spicedb
  schema_path: authz/schema.zed
  subject_from_identity: user
audit:
  level: change
experimental_acceptances:
  - {component: tenancy, accepted_until: 2027-04-30, reason: the runtime data path needs pooled tenancy}
  - {component: spicedb-authz, accepted_until: 2027-04-30, reason: the runtime data path decides each permission}
  - {component: audit-log, accepted_until: 2027-04-30, reason: the runtime data path audits each write}
overrides:
  jwt-auth:
    issuer: https://issuer.wiring.test/realms/r1
    audience: spaces
  postgres-adapter:
    schema_generation: tables-v1
entities:
  - name: Space
    resource_type: space
    permissions: {create: public, read: view, list: view}
    public_reasons: {create: a new space has no resource to decide on before it exists}
    fields:
      - {name: name, type: string}
  - name: Node
    resource_type: node
    permissions: {create: public, read: view, list: view, delete: remove}
    public_reasons: {create: the space and the parent decide it}
    tree: {parent: parent_id, max_depth: 8}
    references:
      space_id: {relation: space, permission: add}
      parent_id: {relation: parent, permission: add, within: space_id}
    fields:
      - {name: space_id, type: ref, to: Space}
      - {name: parent_id, type: ref, to: Node, optional: true}
      - {name: name, type: string, max_length: 255}
collections:
  spaces:
    entity: Space
    operations: [create, read, list]
  nodes:
    entity: Node
    scope: {space_id: Space}
    operations: [create, read, list, delete]
`

const treeWiringSchema = `definition user {}

definition service {
	relation operator: user
	relation admin: user
	permission provision = operator
	permission retire = operator
}

definition space {
	relation owner: user
	permission add = owner
	permission view = owner
}

definition node {
	relation space: space
	relation parent: node
	relation owner: user
	permission add = remove
	permission view = owner + space->view + parent->view
	permission remove = owner + space->add + parent->remove
}

definition outbox_destination {
	relation operator: user
	permission resolve = operator
}
`

func TestTreeWiring(t *testing.T) {
	pkg := func(component string, sub ...string) string {
		return path.Join(append([]string{"example.com/spaces/out", component}, sub...)...)
	}
	render := func(t *testing.T, svc *types.ServiceDeclaration, api string) string {
		t.Helper()
		data := runtimeWiringData{API: api}
		data.trees(svc, pkg)
		wiring, err := renderRuntimeWiring(data)
		if err != nil {
			t.Fatal(err)
		}
		return string(wiring)
	}
	entities := func(trees ...string) []types.Entity {
		list := []types.Entity{{Name: "Space"}}
		for _, name := range trees {
			list = append(list, types.Entity{Name: name, Tree: &types.Tree{Parent: "parent_id"}, Fields: []types.Field{{Name: "parent_id", Type: "ref", To: name, Optional: true}}})
		}
		return list
	}
	t.Run("ST-SUP-RP14-LC04-T06 The worker mode gets each tree that a collection, a command or a worker writes, with its table, also in a service with no worker", func(t *testing.T) {
		svc := &types.ServiceDeclaration{Entities: entities("Node", "Category", "Task", "Unused"),
			Collections: []types.Collection{{Name: "nodes", Entity: "Node", Operations: []types.Operation{types.OpCreate, types.OpDelete}}},
			Commands:    []types.Command{{Name: "drop-node", Writes: []string{"Node"}}, {Name: "drop-category", Writes: []string{"Category"}, Reads: []string{"Unused"}}},
			Workers:     []types.Worker{{Name: "clean", Trigger: "every 1h", Writes: []string{"Task"}, Reads: []string{"Unused"}}}}
		text := render(t, svc, "example.com/spaces/out/rest-api")
		for _, want := range []string{
			"Trees: map[string]command.TreeEntity{\n\t\t\t\t\"Node\":     collectionentities.NodeEntity,\n\t\t\t\t\"Category\": commandentities.CategoryEntity,\n\t\t\t\t\"Task\":     workerentities.TaskEntity,\n\t\t\t},",
			`TreeTables: []string{"nodes", "categories", "tasks"},`, `collectionentities "example.com/spaces/out/rest-api/data"`,
			`commandentities "example.com/spaces/out/command"`, `workerentities "example.com/spaces/out/worker"`,
		} {
			if strings.Count(text, want) != 1 {
				t.Errorf("the wiring does not hold one %s:\n%s", want, text)
			}
		}
		if strings.Contains(text, "Unused") || strings.Contains(text, "TreeAttempts") {
			t.Error("the wiring names a tree that nothing writes, or counts of wrong checks that no tree has")
		}
		// With no worker and no command, the collections alone give the trees.
		svc.Commands, svc.Workers = nil, nil
		svc.Entities[1].Fields = append(svc.Entities[1].Fields, types.Field{Name: "pin", Type: "string", CompareOnly: true, Attempts: &types.FieldAttempts{Limit: 3}})
		text = render(t, svc, "example.com/spaces/out/rest-api")
		if !strings.Contains(text, "TreeTables:   []string{\"nodes\"},\n\t\t\tTreeAttempts: true,") || strings.Contains(text, "commandentities") || strings.Contains(text, "workerentities") {
			t.Errorf("the wiring of a service with a collection alone is\n%s", text)
		}
		// With no collection, the command gives the value, and the runtime package has its import.
		svc.Collections, svc.Commands = nil, []types.Command{{Name: "drop-node", Writes: []string{"Node"}}}
		if text = render(t, svc, ""); !strings.Contains(text, `"Node": commandentities.NodeEntity,`) || !strings.Contains(text, "registry/runtime/command\"") {
			t.Errorf("the wiring of a service with a command alone is\n%s", text)
		}
	})
	t.Run("ST-SUP-RP10-LC79-T05 The worker mode gets each entity whose rows follow others or that others follow, with its table, and no other one", func(t *testing.T) {
		ref := func(field, to string, follows bool) types.Entity {
			return types.Entity{Fields: []types.Field{{Name: field, Type: types.FieldTypeRef, To: to}}, EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{field: {Permission: "add", Follows: follows}}}}
		}
		task, comment, invoice := ref("space_id", "Space", true), ref("task_id", "Task", true), ref("space_id", "Space", false)
		task.Name, comment.Name, invoice.Name = "Task", "Comment", "Invoice"
		comment.Fields = append(comment.Fields, types.Field{Name: "scan", Type: types.FieldTypeFile})
		comment.Shares, invoice.Shares = map[string]types.Share{"reader": {GivenBy: "remove"}}, map[string]types.Share{"reader": {GivenBy: "remove"}}
		svc := &types.ServiceDeclaration{Entities: []types.Entity{{Name: "Space"}, task, comment, invoice},
			Collections: []types.Collection{{Name: "spaces", Entity: "Space"}, {Name: "tasks", Entity: "Task"}, {Name: "invoices", Entity: "Invoice"}},
			Commands:    []types.Command{{Name: "say", Writes: []string{"Comment"}}}}
		text := render(t, svc, "example.com/spaces/out/rest-api")
		for _, want := range []string{
			"Trees: map[string]command.TreeEntity{\n\t\t\t\t\"Space\":   collectionentities.SpaceEntity,\n\t\t\t\t\"Task\":    collectionentities.TaskEntity,\n\t\t\t\t\"Comment\": commandentities.CommentEntity,\n\t\t\t},",
			`TreeTables: []string{"spaces", "tasks", "comments"},`, "TreeValues: true",
			"TreeShares: true",
		} {
			if strings.Count(text, want) != 1 {
				t.Errorf("the wiring does not hold one %s:\n%s", want, text)
			}
		}
		// A share of a row that follows no other gives the worker role nothing.
		svc.Commands = nil
		if text = render(t, svc, "example.com/spaces/out/rest-api"); strings.Contains(text, "TreeShares") {
			t.Errorf("the wiring names a share of a row that the worker deletes:\n%s", text)
		}
	})
	t.Run("ST-SUP-RP14-LC04-T07 A service with no tree keeps the wiring of a release before", func(t *testing.T) {
		svc := &types.ServiceDeclaration{Entities: entities(), Collections: []types.Collection{{Name: "spaces", Entity: "Space"}}}
		before, err := renderRuntimeWiring(runtimeWiringData{API: "example.com/spaces/out/rest-api"})
		if err != nil {
			t.Fatal(err)
		}
		if got := render(t, svc, "example.com/spaces/out/rest-api"); got != string(before) || strings.Contains(strings.ToLower(got), "tree") {
			t.Errorf("the wiring of a service with no tree is\n%s", got)
		}
	})
	t.Run("ST-SUP-RP10-LC76-T30 The controller gets each entity with a time in the trash that something writes, with its delete event where the service has change events", func(t *testing.T) {
		keeps := func(name, keep string) types.Entity {
			return types.Entity{Name: name, Trash: &types.Trash{KeepFor: keep}}
		}
		svc := &types.ServiceDeclaration{Name: "work", Entities: []types.Entity{keeps("Project", "30d"), keeps("Note", ""), keeps("Unused", "30d"), {Name: "Space"}},
			Collections: []types.Collection{{Name: "notes", Entity: "Note"}}, Commands: []types.Command{{Name: "trash-project", Writes: []string{"Project"}}}}
		text := render(t, svc, "example.com/spaces/out/rest-api")
		if !strings.Contains(text, "Trash: []command.TrashPurge{\n\t\t\t{Entity: commandentities.ProjectEntity, Deleted: \"work.project.deleted\"},\n\t\t},") || strings.Contains(text, "collectionentities") || strings.Contains(text, "TreeTables") {
			t.Errorf("the wiring is\n%s", text)
		}
		data := runtimeWiringData{}
		data.trees(svc, func(component string, sub ...string) string {
			if component == command.KafkaComponent {
				return ""
			}
			return pkg(component, sub...)
		})
		if len(data.Trash) != 1 || data.Trash[0].Deleted != "" {
			t.Errorf("a service with no change events purges %+v", data.Trash)
		}
	})
	t.Run("ST-SUP-RP10-LC76-T32 The runtime gets each child entity of an entity with a trash that something writes, one that refers to another one before it, and the worker role the tables of those of a tree", func(t *testing.T) {
		ref := func(name, to string) types.Field { return types.Field{Name: name, Type: types.FieldTypeRef, To: to} }
		svc := &types.ServiceDeclaration{Name: "work", Entities: []types.Entity{
			{Name: "Project", Trash: &types.Trash{}, EntityAuthorization: types.EntityAuthorization{ResourceType: "project"}},
			{Name: "Node", Trash: &types.Trash{}, Tree: &types.Tree{Parent: "parent_id"}, Fields: []types.Field{{Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true}}, EntityAuthorization: types.EntityAuthorization{ResourceType: "node"}},
			{Name: "Plain", EntityAuthorization: types.EntityAuthorization{ResourceType: "plain"}},
			{Name: "Line", Fields: []types.Field{ref("project_id", "Project")}},
			{Name: "Part", Fields: []types.Field{ref("project_id", "Project"), ref("line_id", "Line")}},
			{Name: "Tag", Fields: []types.Field{ref("node_id", "Node")}},
			{Name: "Bit", Fields: []types.Field{ref("plain_id", "Plain")}},
			{Name: "Shared", Fields: []types.Field{ref("project_id", "Project"), ref("plain_id", "Plain")}},
			{Name: "Unused", Fields: []types.Field{ref("node_id", "Node")}},
			{Name: "Task", Fields: []types.Field{ref("node_id", "Node")}, EntityAuthorization: types.EntityAuthorization{ResourceType: "task"}}},
			Commands: []types.Command{{Name: "write", Writes: []string{"Node", "Line", "Part", "Tag", "Bit", "Shared", "Task"}, Reads: []string{"Unused"}}}}
		text := render(t, svc, "")
		for _, want := range []string{`ChildTables: []string{"tags"},`,
			"Children: []command.Child{\n\t\t\t{Entity: commandentities.PartEntity, Deleted: \"work.part.deleted\"},\n\t\t\t{Entity: commandentities.LineEntity, Deleted: \"work.line.deleted\"},\n\t\t\t{Entity: commandentities.TagEntity, Deleted: \"work.tag.deleted\"},\n\t\t},"} {
			if strings.Count(text, want) != 1 {
				t.Errorf("the wiring does not hold one %s:\n%s", want, text)
			}
		}
		// With no trash, a child entity keeps the wiring of a release before.
		svc.Entities[0].Trash, svc.Entities[1].Trash = nil, nil
		if text := render(t, svc, ""); strings.Contains(text, "Child") {
			t.Errorf("a service with no trash has child entities:\n%s", text)
		}
	})
	t.Run("ST-SUP-RP10-LC76-T33 The worker role gets the table of each child entity of a row that is removed in steps, also of one that is no tree and of one whose rows stay, and a child row that another one can name does not leave with such a row", func(t *testing.T) {
		ref := func(name, to string, follows bool) types.Entity {
			return types.Entity{Name: name, Fields: []types.Field{{Name: "of_id", Type: types.FieldTypeRef, To: to}}, EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{"of_id": {Permission: "add", Follows: follows}}}}
		}
		node, pair := ref("Node", "Node", false), ref("Pair", "Project", true)
		node.Trash, node.Tree, node.ResourceType, node.Fields[0].Optional = &types.Trash{}, &types.Tree{Parent: "of_id"}, "node", true
		pair.ResourceType = "pair"
		project, order := types.Entity{Name: "Project", Trash: &types.Trash{}}, types.Entity{Name: "Order", Trash: &types.Trash{}}
		project.ResourceType, order.ResourceType = "project", "order"
		clip := func(to string) types.Entity {
			e := ref("Clip", "Order", false)
			e.Fields = append(e.Fields, types.Field{Name: "other_id", Type: types.FieldTypeRef, To: to})
			return e
		}
		for _, c := range []struct {
			name, child, of, tables string
			named, leaves           bool
		}{
			{name: "a row that others follow", child: "Pin", of: "Project", tables: `ChildTables: []string{"pins"},`, leaves: true},
			{name: "the same with a child that another row names", child: "Pin", of: "Project", tables: `ChildTables: []string{"pins"},`, named: true},
			{name: "a tree", child: "Tag", of: "Node", tables: `ChildTables: []string{"tags"},`, leaves: true},
			{name: "the same with a child that another row names", child: "Tag", of: "Node", tables: `ChildTables: []string{"tags"},`, named: true},
			{name: "a row that goes with one delete", child: "Line", of: "Order", leaves: true},
			{name: "the same with a child that another row names", child: "Line", of: "Order", named: true, leaves: true},
		} {
			child := ref(c.child, c.of, false)
			svc := &types.ServiceDeclaration{Name: "work", Entities: []types.Entity{project, node, order, pair, child}, Commands: []types.Command{{Name: "write", Writes: []string{"Project", "Node", "Order", "Pair", c.child}}}}
			if c.named {
				svc.Entities = append(svc.Entities, clip(c.child))
			}
			of := svc.Entities[slices.IndexFunc(svc.Entities, func(e types.Entity) bool { return e.Name == c.of })]
			if leaves := svc.LeavesWithTrash(child, of); leaves != c.leaves {
				t.Errorf("%s: a row of %s leaves the trash with its %s: %t, want %t", c.name, c.child, c.of, leaves, c.leaves)
			}
			if text := render(t, svc, ""); c.tables == "" && strings.Contains(text, "ChildTables") || !strings.Contains(text, c.tables) {
				t.Errorf("%s: the wiring does not give the worker role %q alone:\n%s", c.name, c.tables, text)
			}
		}
	})
	t.Run("ST-SUP-RP14-LC04-T08 A generated service with a tree and no declared worker builds with the removal of the rows below a deleted row", func(t *testing.T) {
		if testing.Short() {
			t.Skip("builds a generated service")
		}
		p := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
		p.write("service.yaml", treeWiringService)
		p.write("authz/schema.zed", treeWiringSchema)
		if err := p.release(filepath.Join(p.dir, "bin", "service")); err != nil {
			t.Fatal(err)
		}
		if wiring := p.read("out/internal/stegoruntime/runtime.go"); !strings.Contains(wiring, `"Node": collectionentities.NodeEntity,`) || strings.Contains(wiring, "workerrunners") {
			t.Errorf("the wiring of the service is\n%s", wiring)
		}
		p.goCommand("vet", "-trimpath", "./out/internal/...")
	})
}

// treeWords are the words that the generated files of a service with a tree and with a value_from field hold, and that
// those of any other service do not.
var treeWords = []string{"treeItem", "treeConflicts", "treePage", "TreeRequest", "query.Tree{", "command.Tree{", "tree_removed_at", "LockTree", "AboveAll", "SelectMarked",
	"CallerField", "TreeTables", "tree.depth", "tree.not_empty", "tree.too_many_shared", "/children", "/shared"}

// generatedText gives each file that an apply wrote in the project, by its path: the output and the architecture.
func (p *wiringProject) generatedText() map[string]string {
	p.t.Helper()
	files := map[string]string{}
	for _, folder := range []string{"out", "architecture"} {
		if err := filepath.WalkDir(filepath.Join(p.dir, folder), func(name string, entry fs.DirEntry, err error) error {
			if err != nil || entry.IsDir() {
				return err
			}
			data, err := os.ReadFile(name)
			files[strings.TrimPrefix(name, p.dir+"/")] = string(data)
			return err
		}); err != nil {
			p.t.Fatal(err)
		}
	}
	return files
}

func TestNoTree(t *testing.T) {
	t.Run("ST-SUP-RC20-OC68-T09 The output of a service that declares no tree and no value_from holds no word of them, with each generator that a tree changes and the clients", func(t *testing.T) {
		if testing.Short() {
			t.Skip("generates two services")
		}
		// The shop has collections, a command, a query, two workers, change events, and here each client.
		shop := newWiringProject(t, stegoBinary(t), runtimeArchetype)
		shop.write("service.yaml", strings.Replace(shop.read("service.yaml"), "  - event-publisher\n", "  - event-publisher\n  - go-sdk\n  - cli-application\n  - typescript-sdk\n", 1))
		shop.stego("apply")
		plain := shop.generatedText()
		for _, part := range []string{"out/commands/", "out/queries/", "out/workers/", "out/internal/api/data/", "out/internal/idempotency/", "out/internal/authz/", "out/internal/storage/", "out/internal/stegoruntime/", "out/sdk/", "out/tssdk/", "out/cli/", "architecture/"} {
			if !slices.ContainsFunc(slices.Collect(maps.Keys(plain)), func(name string) bool { return strings.HasPrefix(name, part) }) {
				t.Errorf("the service has no file under %s, so the check does not hold for it: %q", part, slices.Sorted(maps.Keys(plain)))
			}
		}
		// The index method btree is the one word with tree in it.
		anyTree := regexp.MustCompile(`(?i)[^\n]{0,60}(^|[^b])tree[^\n]{0,60}`)
		for _, name := range slices.Sorted(maps.Keys(plain)) {
			for _, word := range treeWords {
				if strings.Contains(plain[name], word) {
					t.Errorf("%s of a service with no tree holds %s", name, word)
				}
			}
			if found := anyTree.FindString(plain[name]); found != "" {
				t.Errorf("%s of a service with no tree names one: %s", name, found)
			}
		}

		// The same words are in the output of a service with a tree, so none of them is out of date.
		tree := newRegistryProject(t, stegoBinary(t), runtimeArchetype)
		treed := strings.Replace(treeWiringService, "operations: [create, read, list, delete]", "operations: [create, read, list, delete, children, path, size, shared]\n    shared: [owner]", 1)
		treed = strings.Replace(treed, "      - {name: name, type: string, max_length: 255}\n", "      - {name: name, type: string, max_length: 255}\n      - {name: made_by, type: string, value_from: caller_id}\n", 1)
		tree.write("service.yaml", treed)
		tree.write("authz/schema.zed", treeWiringSchema)
		tree.stego("apply")
		all := strings.Join(slices.Collect(maps.Values(tree.generatedText())), "\n")
		for _, word := range treeWords {
			if !strings.Contains(all, word) {
				t.Errorf("the output of a service with a tree does not hold %s, so the check of it proves nothing", word)
			}
		}
	})
}
