package command

import (
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// followsContext is treeContext with the nodes going with their space, notes going with their node, and a bill that
// refers to a space and does not follow it.
func followsContext() gen.Context {
	ctx := treeContext()
	ctx.Entities[1].References["space_id"] = types.Reference{Relation: "space", Permission: "add", Follows: true}
	ctx.Entities = append(ctx.Entities,
		types.Entity{Name: "Note", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}}, EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{"node_id": {Permission: "add", Follows: true}}}},
		types.Entity{Name: "Bill", Fields: []types.Field{{Name: "space_id", Type: types.FieldTypeRef, To: "Space"}}, EntityAuthorization: types.EntityAuthorization{References: map[string]types.Reference{"space_id": {Permission: "add"}}}})
	return ctx
}

func TestFollowsEntity(t *testing.T) {
	const at = `"tenant_id" = $1 AND "id" = $2::uuid`
	has := func(table, column string) string {
		return strconv.Quote(`SELECT EXISTS (SELECT 1 FROM public."` + table + `" AS c WHERE c."tenant_id" = $1 AND c."` + column + `" = $2::uuid)`)
	}
	ids := func(table, column, more string) string {
		return strconv.Quote(`SELECT c."id"::text FROM public."` + table + `" AS c WHERE c."tenant_id" = $1 AND c."` + column + `" = $2::uuid` + more + ` ORDER BY c."id" LIMIT $3`)
	}
	removal := func(t *testing.T, ctx gen.Context, entity string) string {
		t.Helper()
		source := line(treeFile(t, ctx, []string{entity}, nil))
		_, text, ok := strings.Cut(source, "Removal: &command.Removal{ ")
		if !ok {
			return ""
		}
		_, text, _ = strings.Cut(text, `", `)
		text, _, _ = strings.Cut(text, "Scan: func")
		return text
	}
	t.Run("ST-SUP-RP10-LC79-T06 An entity names the references whose rows go with its rows, its mark, and the references that keep a row, also of a dropped entity while its table is there", func(t *testing.T) {
		ctx := followsContext()
		space := removal(t, ctx, "Space")
		for _, want := range []string{
			`Below: []command.Follower{ {Entity: "Node", Has: ` + has("nodes", "space_id") + `, IDs: ` + ids("nodes", "space_id", ` AND c."parent_id" IS NULL`) + `}, },`,
			`Mark: ` + strconv.Quote(`UPDATE public."spaces" SET "removed_at" = now(), "version" = "version" + 1, "updated_time" = now() WHERE `+at+` AND "version" = $3 AND "removed_at" IS NULL`) + `,`,
			`SelectMarked: ` + strconv.Quote(`SELECT "version" FROM public."spaces" WHERE `+at+` AND "removed_at" IS NOT NULL`) + `,`,
			`InUse: []command.Use{ {Has: ` + has("bills", "space_id") + `}, },`,
		} {
			if strings.Count(space, want) != 1 {
				t.Errorf("the removal of a space does not hold one %s:\n%s", want, space)
			}
		}
		// A tree has the mark of its tree.
		if node := removal(t, ctx, "Node"); !strings.Contains(node, `Below: []command.Follower{ {Entity: "Note", Has: `+has("notes", "node_id")+`, IDs: `+ids("notes", "node_id", "")+`}, },`) || strings.Contains(node, "Mark: ") || strings.Contains(node, "InUse") {
			t.Errorf("the removal of a node is\n%s", node)
		}
		note := line(treeFile(t, ctx, []string{"Note"}, nil))
		if !strings.Contains(note, `Removal: &command.Removal{ SelectRemoved: "SELECT \"id\"`) || strings.Contains(note, "command.Follower{") {
			t.Errorf("a note, which no row follows, is\n%s", note)
		}
		if bill := removal(t, ctx, "Bill"); bill != "" {
			t.Errorf("a bill, which follows no row, has the removal %s", bill)
		}
		// The rows of a dropped entity keep the row until the contract step of the drop.
		ctx.DroppedEntities = []types.Entity{{Name: "Old", DroppedBy: "old-drop", Fields: []types.Field{{Name: "space_id", Type: types.FieldTypeRef, To: "Space"}}}}
		ctx.SchemaHistory = []types.SchemaStep{{Change: "old-drop", Phase: "expand"}}
		if want := `{Has: ` + has("olds", "space_id") + `, Table: "public.\"olds\""},`; !strings.Contains(removal(t, ctx, "Space"), want) {
			t.Errorf("the removal of a space leaves out the dropped entity:\n%s\nwant %s", removal(t, ctx, "Space"), want)
		}
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "old-drop", Phase: "contract"})
		if strings.Contains(removal(t, ctx, "Space"), "olds") {
			t.Error("the removal of a space names a table that the contract step dropped")
		}
		buildEntityFile(t, []byte(treeFile(t, ctx, []string{"Space", "Node", "Note", "Bill"}, nil)))
	})
	t.Run("ST-SUP-RP10-LC81-T02 A reference whose unfollows is at its expand step keeps its statements and is marked as ending, a tree with such rows does not take its rows with it, and after the contract step the reference keeps the row", func(t *testing.T) {
		ctx := followsContext()
		before := removal(t, ctx, "Space")
		ctx.SchemaChanges = []types.SchemaChange{{ID: "node-ends", Kind: "unfollows", Entity: "Node", Field: "space_id"}}
		ctx.SchemaHistory = []types.SchemaStep{{Change: "node-ends", Phase: "expand"}}
		during := removal(t, ctx, "Space")
		if strings.Count(during, ", Ending: true}") != 1 || strings.Replace(during, ", Ending: true}", "}", 1) != before {
			t.Errorf("at the expand step the removal of a space is\n%s\nand before it\n%s", during, before)
		}
		ctx.SchemaChanges = append(ctx.SchemaChanges, types.SchemaChange{ID: "note-ends", Kind: "unfollows", Entity: "Note", Field: "node_id"})
		if source := line(treeFile(t, ctx, []string{"Node"}, nil)); !strings.Contains(source, "Removable: true") {
			t.Errorf("a tree whose rows others follow does not take them with it:\n%s", source)
		}
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "note-ends", Phase: "expand"})
		if source := line(treeFile(t, ctx, []string{"Node"}, nil)); !strings.Contains(source, "Removable: false") {
			t.Errorf("a tree with rows of an ending reference takes its own rows with it:\n%s", source)
		}
		ctx.SchemaHistory = append(ctx.SchemaHistory, types.SchemaStep{Change: "node-ends", Phase: "contract"})
		for i, e := range ctx.Entities {
			if ref := e.References["space_id"]; e.Name == "Node" {
				ref.Follows = false
				ctx.Entities[i].References["space_id"] = ref
			}
		}
		if after := removal(t, ctx, "Space"); strings.Contains(after, `Entity: "Node"`) {
			t.Errorf("after the contract step the removal of a space still takes the nodes:\n%s", after)
		}
	})
	t.Run("ST-SUP-RP10-LC79-T07 Each reference to an entity whose rows others follow names the statement that refuses a removed row, also one that does not follow", func(t *testing.T) {
		for name, want := range map[string]int{"Node": 1, "Note": 1, "Bill": 1, "Space": 0} {
			if source := treeFile(t, followsContext(), []string{name}, nil); strings.Count(source, "command.Follow["+name+"]{") != min(want, 1) {
				t.Errorf("%s has not %d references with a check of the row above:\n%s", name, want, source)
			}
		}
	})
	t.Run("ST-SUP-RP10-LC79-T20 An entity whose rows follow a row with a trash, directly or through others, names the time of that trash and the two conditions of its reads, also when a command only reads it, and no other entity does", func(t *testing.T) {
		ctx := followsContext()
		ctx.Entities[0].Trash = &types.Trash{}
		part := func(entity string, read bool) string {
			writes, reads := []string{entity}, []string(nil)
			if read {
				writes, reads = []string{"Bill"}, writes
			}
			source := line(treeFile(t, ctx, writes, reads))
			_, text, _ := strings.Cut(source, "TrashAbove: &command.TrashAbove{ ")
			text, _, _ = strings.Cut(text, " },")
			if text != "" {
				_, live, _ := strings.Cut(text, "Live: ")
				live, _, _ = strings.Cut(live, `", InTrash`)
				if selected := strings.Count(source, strings.TrimPrefix(live, `"`)); selected < 2 {
					t.Errorf("no statement of %s holds the condition %s:\n%s", entity, live, source)
				}
			}
			return text
		}
		for _, read := range []bool{false, true} {
			for name, ways := range map[string]int{"Node": 1, "Note": 2} {
				of, conditions, _ := strings.Cut(part(name, read), `", Live: `)
				live, inTrash, _ := strings.Cut(conditions, `", InTrash: `)
				if strings.Count(of, "(SELECT coalesce(") != ways || !strings.Contains(of, `a`+strconv.Itoa(ways)+`.\"trashed_at\"`) || strings.Count(live, "trashed_at") != 2 || inTrash == "" || strings.Contains(inTrash, "trashed_at") || !strings.Contains(inTrash, "removed_at") {
					t.Errorf("the trash above %s, read only %v, is\n%s\n%s\n%s", name, read, of, live, inTrash)
				}
			}
		}
		for _, name := range []string{"Space", "Bill"} {
			if text := part(name, false); text != "" {
				t.Errorf("%s follows no row with a trash and has %s", name, text)
			}
		}
		buildEntityFile(t, []byte(treeFile(t, ctx, []string{"Space", "Node", "Note"}, nil)))
	})
}
