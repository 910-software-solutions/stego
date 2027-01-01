package query

import (
	"fmt"
	"slices"
	"time"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// MarkRead is what the query runtime reads of the marks of the rows of an entity: its own (query.Marks), and those of
// the marked entities that it refers to, which hold for a row of a child entity (query.ParentMark, ST-SUP-RP10-LC71).
type MarkRead struct {
	marks   *types.Entity
	keep    time.Duration
	parents []parentMark
}

type parentMark struct {
	entity types.Entity
	// column is the column of the reference, or the key for the link of the entity itself.
	column string
}

// MarkReads gives the MarkRead of each entity that has marks or is a child entity of one with marks, by its name, and
// nil for a service in which no entity has any.
func MarkReads(ctx gen.Context) (map[string]*MarkRead, error) {
	if !slices.ContainsFunc(ctx.Entities, types.Entity.Marked) {
		return nil, nil
	}
	byName := map[string]types.Entity{}
	for _, e := range ctx.Entities {
		byName[e.Name] = e
	}
	reads := map[string]*MarkRead{}
	for _, e := range ctx.Entities {
		read := &MarkRead{}
		if e.Marked() {
			keep, ok := e.Trash.Keep()
			if !ok || e.ResourceType == "" || (e.Trash != nil && e.Permissions[types.OpRestore] == "") {
				return nil, fmt.Errorf("the entity %s has marks and needs a resource type, a keep_for in whole days and, for its trash, the permission of restore (ST-DECL-INV128)", e.Name)
			}
			read.marks, read.keep = &e, keep
		}
		for _, f := range e.Fields {
			// The mark of a row holds for the rows of a child entity, and not for a row with a resource type of its own.
			if to := byName[f.To]; e.ResourceType == "" && f.Type == types.FieldTypeRef && to.Marked() {
				read.parents = append(read.parents, parentMark{to, f.ColumnName()})
			}
		}
		if read.marks != nil || len(read.parents) > 0 {
			reads[e.Name] = read
		}
	}
	return reads, nil
}

// LinkMarks gives the ParentMarks of the Spec of a link of the entity, which reads the row with no resource type and
// decides nothing, or empty for one that no mark can hold for: a link of a marked entity names the row itself by its key.
func (m *MarkRead) LinkMarks() string {
	if m == nil {
		return ""
	}
	parents := m.parents
	if m.marks != nil {
		parents = []parentMark{{*m.marks, "id"}}
	}
	return renderParents(parents)
}

func renderParents(parents []parentMark) string {
	if len(parents) == 0 {
		return ""
	}
	w := &writer{}
	w.p("ParentMarks: []query.ParentMark{")
	for _, p := range parents {
		tree := ""
		if t := p.entity.Tree; t != nil {
			tree = fmt.Sprintf(", Tree: &query.ParentTree{Parent: %q, Removed: %q}", columnOf(p.entity, t.Parent), types.TreeRemovedColumn)
		}
		trashed, archived := markColumns(p.entity)
		w.p("{Entity: %q, Column: %q, Schema: \"public\", Table: %q, Key: \"id\", Trashed: %q, Archived: %q%s},", p.entity.Name, p.column, postgresadapter.TableName(p.entity.Name), trashed, archived, tree)
	}
	w.p("},")
	return w.String()
}

// markColumns gives the columns of the times of the marks that the entity declares, empty for one that it does not.
func markColumns(e types.Entity) (trashed, archived string) {
	if e.Trash != nil {
		trashed = types.TrashedAtColumn
	}
	if e.Archive {
		archived = types.ArchivedAtColumn
	}
	return trashed, archived
}

func columnOf(e types.Entity, field string) string {
	for _, f := range e.Fields {
		if f.Name == field {
			return f.ColumnName()
		}
	}
	return field
}

// keeps tells whether the Spec of the entity states a time, so its file imports the package time.
func (e *entity) keeps() bool { return e.marks != nil && e.marks.keep > 0 }

// renderMarks writes Marks and ParentMarks of the query.Spec of an entity.
func renderMarks(w *writer, e *entity) {
	if e.marks == nil {
		return
	}
	if own := e.marks.marks; own != nil {
		trashed, archived := markColumns(*own)
		w.p("Marks: &query.Marks{Trashed: %q, Archived: %q,", trashed, archived)
		if own.Trash != nil {
			w.p("RestorePermission: %q,", own.Permissions[types.OpRestore])
		}
		if e.keeps() {
			w.p("KeepFor: %d * time.Hour,", int(e.marks.keep/time.Hour))
		}
		w.p("},")
	}
	w.WriteString(renderParents(e.marks.parents))
}
