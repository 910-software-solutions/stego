package compiler

import (
	"path"
	"path/filepath"
	"strings"
	"testing"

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
  claim: tenant
  provisioning: {resource_type: service, provision: provision, retire: retire}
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
