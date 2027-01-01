package command

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/localtest"
	"github.com/910-software-solutions/stego/internal/types"
)

// markContext is treeContext with a trash and an archive on Node, two unique rules that are wider than one parent, and
// the child entity Note, which refers to Node.
func markContext() gen.Context {
	ctx := treeContext()
	ctx.Inputs["authz/schema.zed"] = []byte(strings.Replace(treeSchema, "permission remove = space->add + parent->remove", "permission remove = space->add + parent->remove\n\tpermission restore = remove", 1))
	node := &ctx.Entities[1]
	node.Trash, node.Archive = &types.Trash{KeepFor: "30d"}, true
	node.Permissions[types.OpTrash], node.Permissions[types.OpRestore], node.Permissions[types.OpArchive], node.Permissions[types.OpUnarchive] = "remove", "remove", "remove", "remove"
	node.Fields = append(node.Fields, types.Field{Name: "number", Type: types.FieldTypeString, Optional: true, Unique: true},
		types.Field{Name: "state", Type: types.FieldTypeString})
	ctx.Invariants = []types.DeclaredInvariant{{Name: "one_open", Kind: "unique", On: "Node", By: []string{"space_id"}, Where: "state = 'open'"}}
	ctx.Entities = append(ctx.Entities, types.Entity{Name: "Note", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}, {Name: "text", Type: types.FieldTypeString}},
		EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{"node_id": {Permission: "edit"}}}})
	return ctx
}

func TestMarkedEntity(t *testing.T) {
	names := []string{"Space", "Node", "Note"}
	source := treeFile(t, markContext(), names, []string{"Node", "Note"})
	t.Run("ST-SUP-RP10-LC71-T30 The runtime takes the generated declaration of an entity with a trash and an archive, of its child entity and of their views", func(t *testing.T) {
		runtime, err := filepath.Abs("../../../registry/runtime")
		if err != nil {
			t.Fatal(err)
		}
		// The package lies in the module of the runtime, whose constructors panic for a declaration that they refuse.
		dir, err := os.MkdirTemp(filepath.Join(runtime, "command"), "marks_generated_")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		main := "package main\n\nimport _ \"github.com/910-software-solutions/stego/registry/runtime/command/" + filepath.Base(dir) + "/data\"\n\nfunc main() {}\n"
		if err := os.MkdirAll(filepath.Join(dir, "data"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"main.go": main, "data/entities.go": source} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(pinnedGo(), "run", "-trimpath", "./command/"+filepath.Base(dir))
		cmd.Dir = runtime
		cmd.Env = localtest.GoEnv()
		if output, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("the runtime refuses the declarations: %v\n%s", err, output)
		}
	})
	t.Run("ST-SUP-RP10-LC71-T31 A service with change events names an event for each change of a mark that the entity declares, and an entity with none keeps its three", func(t *testing.T) {
		ctx := markContext()
		ctx.ServiceName, ctx.PeerNamespaces = "work", map[string]string{KafkaComponent: "events", "outbox": "outbox"}
		want := `	ChangeEvents: []command.ChangeEvents{{Entity: "Node", Created: "work.node.created", Updated: "work.node.updated", Deleted: "work.node.deleted", ` +
			`Trashed: "work.node.trashed", Restored: "work.node.restored", Archived: "work.node.archived", Unarchived: "work.node.unarchived"}, ` +
			`{Entity: "Space", Created: "work.space.created", Updated: "work.space.updated", Deleted: "work.space.deleted"}},` + "\n"
		if got := ChangeEventsSpec(ctx, []string{"Node", "Space"}); got != want {
			t.Errorf("the change events are\n%s\nwant\n%s", got, want)
		}
		// The longest event name decides whether Kafka takes the names of the entity.
		ctx.ServiceName = strings.Repeat("o", 128-len(".node.unarchived"))
		if err := CheckChangeEvents(ctx, "command", "ST-SUP-RC32-OC14", []string{"Node"}); err != nil {
			t.Error(err)
		}
		ctx.ServiceName += "o"
		if err := CheckChangeEvents(ctx, "command", "ST-SUP-RC32-OC14", []string{"Node"}); err == nil {
			t.Error("an event name of 129 characters passes")
		}
	})
}
