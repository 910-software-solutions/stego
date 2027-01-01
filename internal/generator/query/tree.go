package query

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	authzschema "github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/follows"
	"github.com/910-software-solutions/stego/internal/types"
)

// TreeRead is what the query runtime reads of the tree of one entity beside its declaration (ST-SUP-RP11-LC26).
type TreeRead struct {
	// Counts tells that the schema proves the read permission of a row for each row below it (ST-DECL-INV118).
	Counts bool
	// Permissions and Relations are those that the collections of the entity name under can and shared.
	Permissions, Relations []string
}

// TreeReads gives the TreeRead of each entity with a tree, by the name of the entity, and nil for a service that
// declares none. It reads the schema that the authorization setting names among the inputs of the generator.
func TreeReads(ctx gen.Context) (map[string]*TreeRead, error) {
	if !slices.ContainsFunc(ctx.Entities, func(e types.Entity) bool { return e.Tree != nil }) {
		return nil, nil
	}
	if ctx.Authorization == nil {
		return nil, fmt.Errorf("an entity declares a tree, and the service has no authorization (ST-DECL-INV118)")
	}
	source, ok := ctx.Inputs[ctx.Authorization.SchemaPath]
	if !ok {
		return nil, fmt.Errorf("the schema %q that the authorization setting names is not among the inputs of the generator", ctx.Authorization.SchemaPath)
	}
	schema, err := authzschema.CompileAuthzSchema(ctx.Authorization.SchemaPath, source)
	if err != nil {
		return nil, fmt.Errorf("the schema %q does not compile: %w", ctx.Authorization.SchemaPath, err)
	}
	service := &types.ServiceDeclaration{Entities: ctx.Entities, DroppedEntities: ctx.DroppedEntities}
	reads := map[string]*TreeRead{}
	for _, e := range ctx.Entities {
		if e.Tree == nil {
			continue
		}
		read := &TreeRead{Counts: authzschema.TreeCounts(service, schema, e)}
		for _, c := range ctx.Collections {
			if c.Entity == e.Name {
				read.Permissions = append(read.Permissions, c.Can...)
				read.Relations = append(read.Relations, c.Shared...)
			}
		}
		for _, names := range []*[]string{&read.Permissions, &read.Relations} {
			slices.Sort(*names)
			*names = slices.Compact(*names)
		}
		reads[e.Name] = read
	}
	return reads, nil
}

// bindTree gives the entity the read of its tree. An entity with a tree and no read is refused: its statements would
// read the rows of a tree that is being deleted.
func (e *entity) bindTree(trees map[string]*TreeRead) error {
	e.tree = trees[e.value.Entity.Name]
	if (e.value.Entity.Tree != nil) != (e.tree != nil) {
		return fmt.Errorf("its tree and the read of it do not go together")
	}
	return nil
}

// liveRows gives the condition that hides a removed row and the rows that follow it, for query.Spec.Live, or empty for
// an entity that follows no row and that no row follows (ST-SUP-RP10-LC79).
func liveRows(entities []types.Entity, e *entity) string {
	return follows.New(entities, "tenant_id").Live(e.value.Entity.Name, follows.Row)
}

// liveInTrash gives the condition of liveRows for a view that reads the trash, for query.Spec.LiveInTrash, or empty for an
// entity whose rows follow no row that can be in the trash.
func liveInTrash(entities []types.Entity, e *entity) string {
	rows := follows.New(entities, "tenant_id")
	if rows.TrashAbove(e.value.Entity.Name) == "" {
		return ""
	}
	return rows.InTrash().Live(e.value.Entity.Name, follows.Row)
}

// renderTree writes Tree of the query.Spec of an entity with a tree.
func renderTree(w *writer, e *entity) {
	t := e.value.Entity.Tree
	if t == nil {
		return
	}
	// The runtime reads columns, and the column of a renamed or a retyped field is not its name.
	columns := map[string]string{}
	for _, f := range e.value.Entity.Fields {
		columns[f.Name] = f.ColumnName()
	}
	w.p("Tree: &query.Tree{Parent: %q, Removed: %q, MaxDepth: %d, MaxRows: %d,", columns[t.Parent], types.TreeRemovedColumn, t.Depth(), t.Rows())
	if e.tree.Counts {
		if t.CountBy != "" {
			w.p("CountBy: %q,", columns[t.CountBy])
		}
		w.p("Counts: true,")
		var files []string
		for _, f := range e.value.Entity.FileFields() {
			files = append(files, f.ColumnName())
		}
		if len(files) > 0 {
			w.p("Files: []string{%s},", quoted(files))
		}
	}
	if len(e.tree.Permissions) > 0 {
		w.p("Permissions: []string{%s},", quoted(e.tree.Permissions))
	}
	if len(e.tree.Relations) > 0 {
		w.p("Relations: []string{%s},", quoted(e.tree.Relations))
	}
	w.p("},")
}

// quoted gives the names as Go strings, each after a comma but the first.
func quoted(names []string) string {
	out := make([]string, len(names))
	for i, name := range names {
		out[i] = strconv.Quote(name)
	}
	return strings.Join(out, ", ")
}
