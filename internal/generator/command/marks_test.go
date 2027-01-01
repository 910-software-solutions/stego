package command

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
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
	t.Run("ST-SUP-RP10-LC70-T18 Each statement of a mark stores who changes it in the fields of the latest write, and in no other field of a caller", func(t *testing.T) {
		ctx := markContext()
		node := &ctx.Entities[1]
		node.Fields = append(node.Fields, types.Field{Name: "changed_by", Type: types.FieldTypeString, Optional: true, ValueFrom: types.ValueFromLastCallerID})
		source := treeFile(t, ctx, []string{"Space", "Node"}, nil)
		for _, mark := range []string{`\"trashed_at\" = now(), \"trashed_by\" = $4`, `\"trashed_at\" = NULL, \"trashed_by\" = NULL`, `\"archived_at\" = now(), \"archived_by\" = $4`, `\"archived_at\" = NULL, \"archived_by\" = NULL`} {
			if strings.Count(source, mark+`, \"changed_by\" = $4, \"version\"`) != 1 {
				t.Errorf("no statement with %s stores the caller in changed_by", mark)
			}
		}
		if strings.Contains(source, `\"made_by\" = $4`) {
			t.Error("a statement of a mark changes who made the row")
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

func TestMarkedLists(t *testing.T) {
	ctx := markContext()
	relations, err := SchemaRelations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	note := &ctx.Entities[len(ctx.Entities)-1]
	t.Run("ST-SUP-RP10-LC72-T25 The statements of a declared list leave out the rows in the trash, those below one and the archived ones, and read the columns of the marks, for a writer and for a reader", func(t *testing.T) {
		list := types.WorkerList{Name: "by-state", Entity: "Node", Filter: []types.ListTerm{{Field: "state", Op: types.ListEquals, Param: "state"}}}
		written, err := ListStatements(list, ctx.Entities, "tenant_id", nil, relations)
		if err != nil {
			t.Fatal(err)
		}
		read, err := ViewListStatements(list, ctx.Entities, "tenant_id", []string{"Node"}, relations)
		if err != nil {
			t.Fatal(err)
		}
		for who, statement := range map[string]string{"a writer": written.Read, "a reader": read.Read} {
			for _, want := range []string{` AND "trashed_at" IS NULL AND "trashed_under" IS NULL`, ` AND "archived_at" IS NULL`, `"trashed_at", "archived_at" FROM`, ` ORDER BY "id" LIMIT $2`} {
				if !strings.Contains(statement, want) {
					t.Errorf("the list of %s does not hold %q:\n%s", who, want, statement)
				}
			}
		}
	})
	t.Run("ST-SUP-RP10-LC76-T31 A reference of a child entity reads the rows in a row with a trash when that row is their one parent, and a reference to a child entity reads the marks of the row that it is in", func(t *testing.T) {
		byName := map[string]types.Entity{}
		for _, e := range ctx.Entities {
			byName[e.Name] = e
		}
		if got, want := relations.rowsIn(*note, note.Fields[0], byName["Node"], "tenant_id"), `SELECT "id"::text FROM public."notes" WHERE "tenant_id" = $1 AND "node_id" = $2::uuid ORDER BY "id" LIMIT $3`; got != want {
			t.Errorf("the rows of a node are read by\n%s\nwant\n%s", got, want)
		}
		if got := relations.rowsIn(byName["Node"], byName["Node"].Fields[0], byName["Space"], "tenant_id"); got != "" {
			t.Errorf("an entity with a resource type is read as a child: %s", got)
		}
		// A row in two rows goes with neither, also when both are of one entity.
		for _, to := range []string{"Space", "Node", "Dropped"} {
			two := *note
			two.Fields = append(slices.Clone(note.Fields), types.Field{Name: "other_id", Type: types.FieldTypeRef, To: to, Optional: true})
			for _, f := range []types.Field{two.Fields[0], two.Fields[len(two.Fields)-1]} {
				if got := relations.rowsIn(two, f, byName["Node"], "tenant_id"); got != "" {
					t.Errorf("a row of a node that also names a %s is read by %s to go with the node: %s", to, f.Name, got)
				}
			}
		}
		of := relations.marksOf(*note, byName, "tenant_id")
		for _, want := range []string{`n."id" = ANY(ARRAY(SELECT c."node_id" FROM public."notes" AS c WHERE c."tenant_id" = $1 AND c."id" = ANY($2::text[]::uuid[])))`,
			` UNION ALL SELECT c."id"::text, c."node_id"::text, false, NULL::timestamptz, NULL::timestamptz FROM public."notes" AS c WHERE c."tenant_id" = $1 AND c."id" = ANY($2::text[]::uuid[])`} {
			if !strings.Contains(of, want) {
				t.Errorf("the marks of a note do not hold\n%s\nbut are\n%s", want, of)
			}
		}
		if of := relations.marksOf(byName["Space"], byName, "tenant_id"); of != "" {
			t.Errorf("an entity with no marks is read for them: %s", of)
		}
	})
}
