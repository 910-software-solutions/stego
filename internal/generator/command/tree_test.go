package command

import (
	"fmt"
	"go/format"
	"strconv"
	"strings"
	"testing"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// treeSchema is the schema of treeContext, in which the delete permission of a node holds for each node below it.
const treeSchema = `definition user {}

definition space {
	relation owner: user
	permission add = owner
	permission view = owner
}

definition node {
	relation space: space
	relation parent: node
	relation editor: user
	permission add = edit
	permission view = edit + space->view + parent->view
	permission edit = editor + remove + parent->edit
	permission remove = space->add + parent->remove
}
`

// treeContext is the service of the tests of a tree: the entity Space, and Node, whose rows form a tree of at most four
// levels in a space. The caller who creates a node is in its field made_by.
func treeContext() gen.Context {
	depth := 4.0
	return gen.Context{
		Tenancy:       &gen.Tenancy{Key: "tenant_id"},
		Authorization: &types.Authorization{Provider: "spicedb", SchemaPath: "authz/schema.zed", SubjectFromIdentity: "user"},
		Inputs:        map[string][]byte{"authz/schema.zed": []byte(treeSchema)},
		Entities: []types.Entity{
			{Name: "Space", Fields: []types.Field{{Name: "title", Type: types.FieldTypeString}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "space", Permissions: map[types.Operation]string{types.OpRead: "view"}}},
			{Name: "Node", Tree: &types.Tree{Parent: "parent_id", MaxDepth: &depth},
				Fields: []types.Field{{Name: "space_id", Type: types.FieldTypeRef, To: "Space"}, {Name: "parent_id", Type: types.FieldTypeRef, To: "Node", Optional: true},
					{Name: "name", Type: types.FieldTypeString}, {Name: "made_by", Type: types.FieldTypeString, ValueFrom: types.ValueFromCallerID}},
				EntityAuthorization: types.EntityAuthorization{ResourceType: "node", Permissions: map[types.Operation]string{types.OpRead: "view", types.OpDelete: "remove"},
					References: map[string]types.Reference{"space_id": {Relation: "space", Permission: "add"}, "parent_id": {Relation: "parent", Permission: "add", Within: "space_id"}}}},
		},
	}
}

// treeFile gives the entity file of the entities names, and of the views of the entities views, of the context.
func treeFile(t *testing.T, ctx gen.Context, names, views []string) string {
	t.Helper()
	relations, err := SchemaRelations(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source, err := EntityFileWithViews("data", names, views, ctx.Entities, ctx.Tenancy.Key, relations)
	if err != nil {
		t.Fatal(err)
	}
	if formatted, err := format.Source(source); err != nil || string(formatted) != string(source) {
		t.Errorf("the entity file is not in the form of gofmt: %v\n%s", err, source)
	}
	return string(source)
}

// line gives the source with one space for each run of white space.
func line(source string) string { return strings.Join(strings.Fields(source), " ") }

func TestTreeEntity(t *testing.T) {
	const (
		row   = `n."id", n."parent_id", n."tree_removed_at"`
		nodes = `public."nodes"`
		mine  = `n."tenant_id" = $1`
	)
	above := []string{
		`Above: ` + strconv.Quote(`WITH RECURSIVE up (id, parent, removed, level) AS (SELECT `+row+`, 1 FROM `+nodes+` AS n WHERE `+mine+` AND n."id" = $2::uuid UNION ALL SELECT `+row+
			`, up.level + 1 FROM up JOIN `+nodes+` AS n ON `+mine+` AND n."id" = up.parent WHERE up.level < $3) SELECT id::text, parent::text, removed IS NOT NULL FROM up ORDER BY level`) + `,`,
		`AboveAll: ` + strconv.Quote(`WITH RECURSIVE up (id, parent, removed) AS (SELECT `+row+` FROM `+nodes+` AS n WHERE `+mine+` AND n."id" = ANY($2::text[]::uuid[]) UNION SELECT u.* FROM up CROSS JOIN LATERAL (SELECT `+row+
			` FROM `+nodes+` AS n WHERE `+mine+` AND n."id" = up.parent OFFSET 0) AS u WHERE up.removed IS NULL) SELECT id::text, parent::text, removed IS NOT NULL FROM up`) + `,`,
	}
	t.Run("ST-SUP-RP10-LC66-T20 The entity of a tree has each statement of its tree, and each read of it leaves out a row whose tree is being deleted", func(t *testing.T) {
		// ST-SUP-RC01-OC59-T05 reads the plans of these statements on PostgreSQL, from the output of this generator.
		source := treeFile(t, treeContext(), []string{"Node", "Space"}, nil)
		tree := strings.Join(append([]string{`Tree: &command.Tree{ Field: "parent_id",`}, append(above,
			`MaxDepth: 4, Removable: true,`,
			`Height: `+strconv.Quote(`WITH RECURSIVE down (id, level) AS (SELECT n."id", 1 FROM `+nodes+` AS n WHERE `+mine+` AND n."parent_id" = $2::uuid UNION ALL SELECT n."id", down.level + 1 FROM down JOIN `+nodes+
				` AS n ON `+mine+` AND n."parent_id" = down.id WHERE down.level < $3) SELECT coalesce(max(level), 0) FROM down`)+`,`,
			`HasBelow: `+strconv.Quote(`SELECT EXISTS (SELECT 1 FROM `+nodes+` AS n WHERE `+mine+` AND n."parent_id" = $2::uuid)`)+`,`,
			`Mark: `+strconv.Quote(`UPDATE `+nodes+` SET "parent_id" = NULL, "tree_removed_at" = now(), "version" = "version" + 1, "updated_time" = now() WHERE "tenant_id" = $1 AND "id" = $2::uuid AND "version" = $3 AND "tree_removed_at" IS NULL`)+`,`,
			`Below: `+strconv.Quote(`SELECT n."id"::text, EXISTS (SELECT 1 FROM `+nodes+` AS c WHERE c."tenant_id" = $1 AND c."parent_id" = n."id") FROM `+nodes+` AS n WHERE `+mine+` AND n."parent_id" = $2::uuid ORDER BY n."id" LIMIT $3`)+`,`,
			`SelectMarked: `+strconv.Quote(`SELECT "version" FROM `+nodes+` WHERE "tenant_id" = $1 AND "id" = $2::uuid AND "tree_removed_at" IS NOT NULL`)+`, },`)...), " ")
		if !strings.Contains(line(source), tree) {
			t.Errorf("the entity Node does not hold\n%s\nin\n%s", tree, source)
		}
		const live = `WHERE \"tenant_id\" = $1 AND \"id\" = $2::uuid AND \"tree_removed_at\" IS NULL`
		for _, want := range []string{live + `",`, live + ` FOR NO KEY UPDATE",`, live + ` FOR UPDATE",`} {
			if strings.Count(source, want) != 1 {
				t.Errorf("the entity Node does not hold one %s:\n%s", want, source)
			}
		}
		if _, space, _ := strings.Cut(source, "type Space struct"); strings.Contains(space, "tree_removed_at") || strings.Contains(space, "command.Tree{") {
			t.Errorf("the entity Space, which is no tree, is\n%s", space)
		}
		// The parent is held within the space, so its reference has the field that the tree names; the reference of
		// one that is not held has it too.
		loose := treeContext()
		loose.Entities[1].References["parent_id"] = types.Reference{Relation: "parent", Permission: "add"}
		for what, text := range map[string]string{"held within the space": source, "not held": treeFile(t, loose, []string{"Node"}, nil)} {
			// The entity names the field in its reference and in its tree.
			if n := strings.Count(line(text), `Field: "parent_id"`); n != 2 {
				t.Errorf("the entity Node with a parent %s names the field of the parent %d times, want in its reference and in its tree:\n%s", what, n, text)
			}
		}
		buildEntityFile(t, []byte(source))

		// A list of a command and one of a worker that only reads the entity leave the marked rows out.
		list := types.WorkerList{Name: "by-name", Entity: "Node", Filter: []types.ListTerm{{Field: "name", Op: types.ListEquals, Param: "name"}}}
		written, err := ListStatements(list, treeContext().Entities, "tenant_id", nil, Relations{})
		if err != nil {
			t.Fatal(err)
		}
		most := 10.0
		lockable := treeContext()
		lockable.Entities[1].LockAtMost = &most
		list.Lock = true
		locked, err := ListStatements(list, lockable.Entities, "tenant_id", nil, Relations{})
		if err != nil {
			t.Fatal(err)
		}
		list.Lock = false
		viewed, err := ViewListStatements(list, treeContext().Entities, "tenant_id", []string{"Node"}, Relations{})
		if err != nil {
			t.Fatal(err)
		}
		for what, statement := range map[string]string{"list": written.Read, "locked list": locked.Lock, "list of a view": viewed.Read} {
			if !strings.Contains(statement, ` = $1 AND "tree_removed_at" IS NULL AND `) {
				t.Errorf("the %s of a tree is\n%s\nwant the marked rows left out", what, statement)
			}
		}
		list.Entity, list.Filter[0].Field = "Space", "title"
		if plain, err := ListStatements(list, treeContext().Entities, "tenant_id", nil, Relations{}); err != nil || strings.Contains(plain.Read, "tree_removed_at") {
			t.Errorf("the list of an entity with no tree is %q and %v", plain.Read, err)
		}
	})
	t.Run("ST-SUP-RP06-LC29-T10 The entity whose removed rows leave no permission behind says so, and one whose rows give others a permission does not", func(t *testing.T) {
		for want, schema := range map[int]string{2: treeSchema, 1: strings.Replace(treeSchema, "relation editor: user", "relation editor: user | space#owner", 1)} {
			ctx := treeContext()
			ctx.Inputs = map[string][]byte{"authz/schema.zed": []byte(schema)}
			if n := strings.Count(line(treeFile(t, ctx, []string{"Node", "Space"}, nil)), " Cleanup: true, "); n != want {
				t.Errorf("%d entities have the clean-up, want %d", n, want)
			}
		}
	})
	t.Run("ST-SUP-RP10-LC66-T21 A tree is removable only when the schema proves the delete of the rows below a row and no other reference holds them, and a view of it only walks up", func(t *testing.T) {
		for what, c := range map[string]struct {
			change func(*gen.Context)
			want   bool
		}{
			"a delete permission that holds for each row below": {func(*gen.Context) {}, true},
			"a delete permission with no term of the parent": {func(c *gen.Context) {
				c.Inputs = map[string][]byte{"authz/schema.zed": []byte(strings.Replace(treeSchema, " + parent->remove", "", 1))}
			}, false},
			"no delete permission": {func(c *gen.Context) { delete(c.Entities[1].Permissions, types.OpDelete) }, false},
			"a reference of another entity to the tree": {func(c *gen.Context) {
				c.Entities = append(c.Entities, types.Entity{Name: "Note", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}}})
			}, false},
			"a reference of a dropped entity, whose table is still there": {func(c *gen.Context) {
				c.DroppedEntities = []types.Entity{{Name: "Note", Fields: []types.Field{{Name: "node_id", Type: types.FieldTypeRef, To: "Node"}}}}
			}, false},
		} {
			ctx := treeContext()
			c.change(&ctx)
			if source := treeFile(t, ctx, []string{"Node"}, nil); strings.Count(line(source), fmt.Sprintf("Removable: %t,", c.want)) != 1 {
				t.Errorf("with %s the tree of Node is not Removable: %t:\n%s", what, c.want, source)
			}
		}
		// A view writes nothing, so it has the walks up of each read and no statement of a move or of a delete.
		view := line(treeFile(t, treeContext(), nil, []string{"Node"}))
		if want := `Tree: &command.Tree{ Field: "parent_id", ` + strings.Join(above, " ") + ` },`; !strings.Contains(view, want) {
			t.Errorf("the view of Node does not hold\n%s\nin\n%s", want, view)
		}
		if !strings.Contains(view, `AND \"tree_removed_at\" IS NULL",`) || strings.Count(view, `Field: "parent_id"`) != 2 {
			t.Errorf("the view of Node reads a marked row, or its reference does not name the field of the parent:\n%s", view)
		}
		columns := strings.Join(Relations{}.ViewColumns(treeContext().Entities[1], "tenant_id"), " ")
		if want := "tenant_id id space_id parent_id name made_by version authz_token tree_removed_at"; columns != want {
			t.Errorf("a worker that reads Node may read the columns %s, want %s", columns, want)
		}
	})
	t.Run("ST-SUP-RP10-LC70-T05 The entity names each field that holds the caller of its create, and an entity with none names none", func(t *testing.T) {
		source := treeFile(t, treeContext(), []string{"Node"}, nil)
		if want := `Caller: []command.CallerField[Node]{ {Field: "made_by", Of: func(v *Node) *string { return &v.MadeBy }}, },`; strings.Count(line(source), want) != 1 {
			t.Errorf("the entity Node does not hold one %s:\n%s", want, source)
		}
		ctx := treeContext()
		ctx.Entities[1].Fields[3].ValueFrom = ""
		for what, text := range map[string]string{"with no such field": treeFile(t, ctx, []string{"Node", "Space"}, nil), "of a view": treeFile(t, treeContext(), nil, []string{"Node"})} {
			if strings.Contains(text, "CallerField") {
				t.Errorf("the declaration %s names a field of the caller:\n%s", what, text)
			}
		}
	})
	t.Run("ST-SUP-RP10-LC70-T15 The entity marks the field of the latest write, and gives the place of an optional field as a pointer", func(t *testing.T) {
		ctx := treeContext()
		ctx.Entities[1].Fields[3].Optional = true
		ctx.Entities[1].Fields = append(ctx.Entities[1].Fields, types.Field{Name: "changed_by", Type: types.FieldTypeString, ValueFrom: types.ValueFromLastCallerID},
			types.Field{Name: "changed_by_id", Type: types.FieldTypeString, Optional: true, ValueFrom: types.ValueFromLastCallerID})
		source := line(treeFile(t, ctx, []string{"Node"}, nil))
		for _, want := range []string{
			`{Field: "made_by", OfOptional: func(v *Node) **string { return &v.MadeBy }},`,
			`{Field: "changed_by", Last: true, Of: func(v *Node) *string { return &v.ChangedBy }},`,
			`{Field: "changed_by_id", Last: true, OfOptional: func(v *Node) **string { return &v.ChangedByID }},`,
		} {
			if strings.Count(source, want) != 1 {
				t.Errorf("the entity Node does not hold one %s:\n%s", want, source)
			}
		}
	})
}
