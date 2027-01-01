// Package follows gives the SQL that hides the rows that go with a marked row (ST-DECL-INV130, ST-SUP-RP10-LC79): a
// row whose reference has follows: true is not there when the row that it follows, or one that this row follows, has a
// mark. The mark is on the row above alone, so a delete of any number of rows is one write.
package follows

import (
	"fmt"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// Rows gives the SQL for the entities of a service. The zero value is not usable: see New.
type Rows struct {
	list     []types.Entity
	entities map[string]types.Entity
	tenant   string
	ending   map[types.FieldKey]bool
	// inTrash leaves the trash out of the conditions (InTrash).
	inTrash bool
}

// New gives the SQL for the entities, whose tables have the tenant column tenantKey.
func New(entities []types.Entity, tenantKey string) *Rows {
	r := &Rows{list: entities, entities: map[string]types.Entity{}, tenant: quote(tenantKey)}
	for _, e := range entities {
		r.entities[e.Name] = e
	}
	return r
}

// Ending names the references whose unfollows change is at its expand step (types.EndingFollows), and gives r.
func (r *Rows) Ending(references map[types.FieldKey]bool) *Rows {
	r.ending = references
	return r
}

// InTrash gives the SQL that also finds the rows that follow a row in the trash, for a view that reads the trash
// (command.Trashed, query.Trashed): only a removed row takes them away.
func (r *Rows) InTrash() *Rows {
	view := *r
	view.inTrash = true
	return &view
}

// marks gives the columns of the marks of an entity: no row that follows a row with a value in one of them is there. A
// delete sets the first one, and the trash takes the rows away too, as a delete does (ST-SUP-RP10-LC76).
func (r *Rows) marks(e types.Entity) []string {
	var out []string
	if column := types.RemovedColumnOf(r.list, e); column != "" {
		out = append(out, column)
	}
	if e.Trash != nil && !r.inTrash {
		out = append(out, types.TrashedAtColumn)
	}
	return out
}

// Row is the name of the row in the text of Live for the query runtime, which puts the name of its table or an alias in
// its place (query.Spec.Live).
const Row = "{row}"

// Live gives the condition, with AND before it, that a row of the entity is there: it is not removed, and no row that it
// follows is removed or in the trash. Whether the row itself is in the trash is not in it: its entity declares that mark
// (command.Marks, query.Marks). row is the alias of the row in the statement, or empty for a statement that gives the table no alias,
// and $1 is the tenant. It is empty for an entity that follows no row and that no row follows. The mark of a row of a
// tree and of the rows of the tree above it is not in it: the statements of a tree look at these themselves.
func (r *Rows) Live(entity, row string) string {
	e, out := r.entities[entity], ""
	if row == "" {
		row = r.table(e)
	}
	if e.Tree == nil {
		if column := types.RemovedColumnOf(r.list, e); column != "" {
			out = " AND NOT (" + row + "." + quote(column) + " IS NOT NULL)"
		}
	}
	return out + r.condition(e, row)
}

// Held gives the statement that counts the rows of the IDs $2, a text array, in the tenant $1 that a row can name by the
// field of the entity: a row with a mark, or below one, is not counted. ok is false for a field that is no reference to an
// entity that rows follow: the row of another reference, with no follows, would keep the marked row in its table.
func (r *Rows) Held(entity, field string) (statement string, ok bool) {
	e := r.entities[entity]
	for _, f := range e.Fields {
		to, known := r.entities[f.To]
		if f.Name != field || f.Type != types.FieldTypeRef || !known || treeParent(e, f) || !types.Followed(r.list, f.To) {
			continue
		}
		statement = fmt.Sprintf(`SELECT pg_catalog.count(*) FROM %s AS p WHERE p.%s = $1 AND p."id" = ANY($2::text[]::uuid[]) AND NOT (%s)`, r.table(to), r.tenant, r.marked(to, "p"))
		if to.Tree != nil {
			statement += " AND " + r.freeTree(to, "p")
		}
		return statement + r.condition(to, "p"), true
	}
	return "", false
}

// Above gives each entity whose rows the statements of Live and Held read beside the rows of the entity itself.
func (r *Rows) Above(entity string) []types.Entity {
	e, seen := r.entities[entity], map[string]bool{}
	out := r.above(e, seen)
	for _, f := range e.Fields {
		if to, ok := r.entities[f.To]; ok && f.Type == types.FieldTypeRef && f.To != entity && !seen[f.To] && types.Followed(r.list, f.To) {
			seen[f.To] = true
			out = append(append(out, to), r.above(to, seen)...)
		}
	}
	return out
}

// Removal are the statements of a delete that takes the rows below a row with it (command.Removal).
type Removal struct {
	// Below are the references by which rows of other entities follow a row of the entity.
	Below []Follower
	// Mark and SelectMarked are those of an entity that is no tree, or empty.
	Mark, SelectMarked string
	// InUse are the references to the row that do not say that their rows follow it, one of its own entity too, but not the
	// parent of its tree.
	InUse []Use
}

// Use is one reference of Entity that keeps a row in its table, with the table of a dropped entity (command.Use).
type Use struct{ Entity, Has, Table string }

// Follower is one reference by which rows of Entity follow a row (command.Follower).
type Follower struct {
	Entity, Has, IDs string
	Ending           bool
}

// Removal gives the statements of a delete of a row of the entity, and false for an entity whose rows follow no row and
// that no row follows. Each statement takes the tenant as $1 and the ID of the row as $2. dropped are the entities that
// the service drops and whose tables are still there: their rows keep a row that they refer to. Checking permits none of
// them to follow one (ST-DECL-INV130).
func (r *Rows) Removal(entity string, dropped []types.Entity) (out Removal, ok bool) {
	e := r.entities[entity]
	if !types.Followed(r.list, entity) {
		return out, types.FollowsRow(e)
	}
	for i, from := range slices.Concat(r.list, dropped) {
		for _, f := range from.Fields {
			if f.Type != types.FieldTypeRef || f.To != entity || treeParent(from, f) {
				continue
			}
			rows := fmt.Sprintf(`FROM %s AS c WHERE c.%s = $1 AND c.%s = $2::uuid`, r.table(from), r.tenant, quote(f.ColumnName()))
			if from.Name == entity {
				// A row that names itself goes with its own delete.
				rows += ` AND c."id" <> $2::uuid`
			}
			has := "SELECT EXISTS (SELECT 1 " + rows + ")"
			if !from.References[f.Name].Follows {
				use := Use{Entity: from.Name, Has: has}
				if i >= len(r.list) {
					use.Table = r.table(from)
				}
				out.InUse = append(out.InUse, use)
				continue
			}
			top := ""
			if from.Tree != nil {
				top = " AND c." + r.parent(from) + " IS NULL"
			}
			out.Below = append(out.Below, Follower{Entity: from.Name, Has: has, IDs: `SELECT c."id"::text ` + rows + top + ` ORDER BY c."id" LIMIT $3`, Ending: r.ending[types.FieldKey{Entity: from.Name, Field: f.Name}]})
		}
	}
	if e.Tree == nil {
		column := quote(types.RemovedColumn)
		out.Mark = fmt.Sprintf(`UPDATE %s SET %s = now(), "version" = "version" + 1, "updated_time" = now() WHERE %s = $1 AND "id" = $2::uuid AND "version" = $3 AND %s IS NULL`, r.table(e), column, r.tenant, column)
		out.SelectMarked = fmt.Sprintf(`SELECT "version" FROM %s WHERE %s = $1 AND "id" = $2::uuid AND %s IS NOT NULL`, r.table(e), r.tenant, column)
	}
	return out, true
}

// treeParent tells whether the field is the reference of a tree to the row above, which the code of the tree keeps.
func treeParent(e types.Entity, f types.Field) bool { return e.Tree != nil && e.Tree.Parent == f.Name }

// parent gives the column of the parent of a tree.
func (r *Rows) parent(e types.Entity) string {
	for _, f := range e.Fields {
		if f.Name == e.Tree.Parent {
			return quote(f.ColumnName())
		}
	}
	return ""
}

func quote(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

func (r *Rows) table(e types.Entity) string {
	return "public." + quote(postgresadapter.TableName(e.Name))
}

// condition gives, with AND before it, that no row that the row of e in the alias row follows has a mark, directly or
// through others, or nothing for an entity with no reference that follows.
//
// PostgreSQL looks once for each statement whether the tenant has a marked row above, in an index that holds the marked
// rows alone, and reads the rows above each row, by their primary keys, only when it has one. OFFSET 0 keeps the read of
// the rows above one row a subquery of its own: without it the planner reads all rows above of the tenant once, which a
// page of a hundred rows then waits for.
func (r *Rows) condition(e types.Entity, row string) string {
	above := r.above(e, map[string]bool{})
	if len(above) == 0 {
		return ""
	}
	var none []string
	for _, to := range above {
		// Each mark has an index of its own.
		for _, column := range r.marks(to) {
			none = append(none, fmt.Sprintf(`NOT EXISTS (SELECT 1 FROM %s AS m WHERE m.%s = $1 AND (m.%s IS NOT NULL))`, r.table(to), r.tenant, quote(column)))
		}
	}
	return " AND ((" + strings.Join(none, " AND ") + ") OR (" + r.free(e, row, 0) + "))"
}

// above gives each entity on a way of references with follows from e upwards, once.
func (r *Rows) above(e types.Entity, seen map[string]bool) []types.Entity {
	var out []types.Entity
	for _, f := range e.Fields {
		to, ok := r.entities[f.To]
		if f.Type != types.FieldTypeRef || !e.References[f.Name].Follows || !ok || seen[to.Name] {
			continue
		}
		seen[to.Name] = true
		out = append(append(out, to), r.above(to, seen)...)
	}
	return out
}

func (r *Rows) marked(e types.Entity, alias string) string {
	var terms []string
	for _, column := range r.marks(e) {
		terms = append(terms, alias+"."+quote(column)+" IS NOT NULL")
	}
	return strings.Join(terms, " OR ")
}

// free gives the condition that no row above the row of e in alias has a mark.
func (r *Rows) free(e types.Entity, alias string, level int) string {
	var terms []string
	for _, f := range e.Fields {
		to, ok := r.entities[f.To]
		if f.Type != types.FieldTypeRef || !e.References[f.Name].Follows || !ok {
			continue
		}
		next := fmt.Sprintf("a%d", level+1)
		column := alias + "." + quote(f.ColumnName())
		term := fmt.Sprintf(`EXISTS (SELECT 1 FROM %s AS %s WHERE %s.%s = $1 AND %s."id" = %s AND NOT (%s)`, r.table(to), next, next, r.tenant, next, column, r.marked(to, next))
		if to.Tree != nil {
			term += " AND " + r.freeTree(to, next)
		}
		if up := r.free(to, next, level+1); up != "" {
			term += " AND " + up
		}
		term += " OFFSET 0)"
		if f.Optional {
			term = "(" + column + " IS NULL OR " + term + ")"
		}
		terms = append(terms, term)
	}
	return strings.Join(terms, " AND ")
}

// freeTree gives the condition that no row of the tree above the row in alias has a mark. UNION takes each row once, so
// the walk ends also when old data holds a circle.
func (r *Rows) freeTree(e types.Entity, alias string) string {
	parent := r.parent(e)
	return fmt.Sprintf(`NOT EXISTS (WITH RECURSIVE up (id, marked) AS (SELECT %s.%s, false UNION SELECT u.%s, %s FROM up JOIN %s AS u ON u.%s = $1 AND u."id" = up.id WHERE NOT up.marked) SELECT 1 FROM up WHERE up.marked)`,
		alias, parent, parent, r.marked(e, "u"), r.table(e), r.tenant)
}

// TrashAbove gives the statement, in the form of command.Marks.Of, that reads for each row of the IDs $2 the time of a row
// in the trash that it follows, directly or through others, or NULL. It is empty for an entity whose rows follow no entity
// with a trash.
func (r *Rows) TrashAbove(entity string) string {
	e := r.entities[entity]
	at := r.trashed(e, "c", 0)
	if at == "" {
		return ""
	}
	return fmt.Sprintf(`SELECT c."id"::text, NULL::text, false, %s, NULL::timestamptz FROM %s AS c WHERE c.%s = $1 AND c."id" = ANY($2::text[]::uuid[])`, at, r.table(e), r.tenant)
}

// trashed gives the time of a row in the trash above the row of e in alias, or nothing when none of its ways has one.
func (r *Rows) trashed(e types.Entity, alias string, level int) string {
	var ways []string
	for _, f := range e.Fields {
		to, ok := r.entities[f.To]
		if f.Type != types.FieldTypeRef || !e.References[f.Name].Follows || !ok {
			continue
		}
		next := fmt.Sprintf("a%d", level+1)
		var times []string
		if to.Trash != nil {
			at := quote(types.TrashedAtColumn)
			times = append(times, next+"."+at)
			if to.Tree != nil {
				parent := r.parent(to)
				times = append(times, fmt.Sprintf(`(WITH RECURSIVE up (id, at) AS (SELECT %s.%s, NULL::timestamptz UNION SELECT u.%s, u.%s FROM up JOIN %s AS u ON u.%s = $1 AND u."id" = up.id WHERE up.at IS NULL) SELECT up.at FROM up WHERE up.at IS NOT NULL LIMIT 1)`,
					next, parent, parent, at, r.table(to), r.tenant))
			}
		}
		if up := r.trashed(to, next, level+1); up != "" {
			times = append(times, up)
		}
		if len(times) > 0 {
			ways = append(ways, fmt.Sprintf(`(SELECT coalesce(%s) FROM %s AS %s WHERE %s.%s = $1 AND %s."id" = %s.%s)`, strings.Join(times, ", "), r.table(to), next, next, r.tenant, next, alias, quote(f.ColumnName())))
		}
	}
	switch len(ways) {
	case 0:
		return ""
	case 1:
		return ways[0]
	}
	return "coalesce(" + strings.Join(ways, ", ") + ")"
}
