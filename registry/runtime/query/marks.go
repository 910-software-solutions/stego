package query

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/loaded"
)

// RowMarks are the marks of a loaded row: the trash and the archive (ST-SUP-RP10-LC71).
type RowMarks = loaded.Marks

// Marks declares the marks of the rows of an entity (ST-DECL-INV128), each by the column of its time, or empty for a
// mark that the entity does not declare. The package reads the column beside Columns, and never as a field.
//
// A row is in the trash, or in the archive, by its own mark or by the one of a row above it in its tree. A plain
// repository finds no row in the trash. It gives an archived row by its ID, and in a list only with Children of an
// archived row: a list, a count or a size leaves out each archived row below a live one.
type Marks struct {
	// Trashed is the column of the time from which the row is in the trash: no read finds it or a row below it.
	Trashed string
	// Archived is the column of the time from which the row is archived: a read by ID gives it, and a list does not.
	Archived string
	// RestorePermission decides each row of the list of the trash.
	RestorePermission string
	// KeepFor is the time after which a row in the trash is deleted for good, in whole days, or zero for never.
	KeepFor time.Duration
}

// MaxKeepFor is the longest Marks.KeepFor.
const MaxKeepFor = 365 * 24 * time.Hour

// ParentMark tells, for a row of a child entity, which has no resource type, where the marks of the row that it refers
// to are: the mark of the parent holds for the child too (ST-SUP-RP10-LC74). A list of the child that filters on
// Column names the parent, so it gives the rows of an archived one, as Children of a tree does.
type ParentMark struct {
	// Entity is the name of the parent entity, and Column the column of the reference to it. The link of a row of a
	// parent chain names the key, which is then the row itself.
	Entity, Column string
	// Schema, Table and Key name the table of the parent entity and its key. An empty schema is public.
	Schema, Table, Key string
	// Trashed and Archived are the columns of the marks of the parent entity, as those of its Marks.
	Trashed, Archived string
	// Tree is the tree of the parent entity, or nil: a mark holds from each row above the parent too.
	Tree *ParentTree
}

// ParentTree names two columns of the tree of a parent entity, as Tree does.
type ParentTree struct{ Parent, Removed string }

// View names the marks whose rows a repository reads beside the live ones (ST-SUP-RP10-LC75).
type View uint8

// The views. An erasure and an export read with both.
const (
	Trashed View = 1 << iota
	Archived
)

// With gives a repository whose reads also give the rows in the trash, in the archive, or in both, each with its marks
// (Loaded.Marks) and each decided as before (ST-SUP-RP10-LC75). A list gives a row when the view names each mark that
// the row has, by itself or by a row above it. A count and a size count the rows that the lists of the view give. The
// view adds to one that the repository has, and changes nothing for an entity with no such mark.
func (r *Repository[T]) With(v View) *Repository[T] {
	with := *r
	with.view |= v & (Trashed | Archived)
	return &with
}

// PurgeTime gives the time at which a row with the marks m is deleted for good, and false for a row that is not in the
// trash or that stays there.
func (e *Entity[T]) PurgeTime(m RowMarks) (time.Time, bool) {
	at := m.Trashed
	if at.IsZero() || !m.TrashedAbove.IsZero() && m.TrashedAbove.Before(at) {
		at = m.TrashedAbove
	}
	if at.IsZero() || e.e.spec.Marks == nil || e.e.spec.Marks.KeepFor == 0 {
		return time.Time{}, false
	}
	return at.Add(e.e.spec.Marks.KeepFor), true
}

// Trashed reads one page of the rows that are in the trash by their own mark, the last one first and then by the key
// (ST-SUP-RP10-LC72). It decides the restore permission of the entity on each. A row below another row in the trash is
// not in it, because it comes back with that one. The page has the limits, the filter and the cursor of List, and takes
// no order.
func (r *Repository[T]) Trashed(ctx context.Context, request ListRequest) (ListResult[T], error) {
	return r.listMarked(ctx, request, Trashed)
}

// Archived is Trashed for the archive. It decides the permission of a list on each row, and leaves out a row in the
// trash and a row below another archived one (ST-SUP-RP10-LC73).
func (r *Repository[T]) Archived(ctx context.Context, request ListRequest) (ListResult[T], error) {
	return r.listMarked(ctx, request, Archived)
}

func (r *Repository[T]) listMarked(ctx context.Context, request ListRequest, mark View) (ListResult[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return ListResult[T]{}, err
	}
	defer c.life.leave()
	e := &r.entity.e
	if c.hiddenFromGuest(e) {
		return ListResult[T]{}, ErrNotFound
	}
	var column, permission, kind string
	// seen names the marks that a row may have beside the one of the list.
	var seen View
	if m := e.spec.Marks; m != nil && mark == Trashed {
		column, permission, kind, seen = m.Trashed, m.RestorePermission, "trash", Archived
	} else if m != nil {
		column, permission, kind = m.Archived, r.permission(), "archive"
	}
	if column == "" {
		return ListResult[T]{}, fmt.Errorf("query: the entity %s does not declare the mark of this list", e.spec.Name)
	}
	if len(request.Order) > 0 {
		return ListResult[T]{}, fmt.Errorf("%w: the list of the marked rows of %s has the order of the time of the mark", ErrBadRequest, e.spec.Name)
	}
	request.Order = []OrderBy{{Field: column, Descending: true, mark: mark}}
	read, err := e.pageOf(request, treeDigest(kind, nil, request.Where))
	if err != nil {
		return ListResult[T]{}, err
	}
	read.seen, read.permissions = seen, []string{permission}
	read.where = slices.Concat([]Equal{{Field: column, set: true}}, e.unseen(seen|mark), request.Where)
	// As for a list in an order of fields, the work does not grow with the rows that the principal may not see
	// (ST-SUP-RP11-LC20). Each row of it is decided again.
	if read.keys, _, err = r.searchedKeys(ctx, permission); err != nil {
		return ListResult[T]{}, err
	}
	result, _, err := r.With(mark).tablePage(ctx, read)
	c.decide(err == nil)
	return result, err
}

// checkMarks refuses marks that the statements and the decisions of the package cannot serve (ST-SUP-RP10-LC72 to
// LC74).
func (s *Spec) checkMarks() error {
	refuse := func(what string) error { return fmt.Errorf("query: the marks of the entity %s %s", s.Name, what) }
	// used holds the names that a column of a mark cannot have: it is never a field, and it has one meaning alone.
	used := append([]string{TenantColumn, s.TokenColumn}, s.Columns...)
	if s.Tree != nil {
		used = append(used, s.Tree.Removed)
	}
	if m := s.Marks; m != nil {
		switch days := m.KeepFor / (24 * time.Hour); {
		case s.ResourceType == "":
			return refuse("need a resource type")
		case len(s.ParentMarks) > 0:
			return refuse("are its own and those of a parent")
		case !markColumns(m.Trashed, m.Archived, used):
			return refuse("name no column, or one that is a field, that is there twice or that is not a plain lower-case name")
		case m.Trashed == "" && (m.RestorePermission != "" || m.KeepFor != 0):
			return refuse("have a permission of restore or a time, and no trash")
		case m.KeepFor != days*24*time.Hour || m.KeepFor < 0 || m.KeepFor > MaxKeepFor:
			return refuse("keep a row in the trash for a time that is not a number of whole days up to 365")
		}
		if m.Trashed != "" {
			if _, err := authz.ParseRelation(s.ResourceType + "#" + m.RestorePermission); err != nil {
				return refuse("have a trash and no permission of restore")
			}
		}
	}
	for i := range s.ParentMarks {
		p := &s.ParentMarks[i]
		if p.Schema == "" {
			p.Schema = "public"
		}
		typ, typed := s.Types[p.Column]
		tenantAndKey := []string{TenantColumn, p.Key}
		switch {
		case s.ResourceType != "":
			return refuse("are those of a parent, and it has a resource type")
		case p.Entity == "" || !plainName.MatchString(p.Schema) || !plainName.MatchString(p.Table) || !plainName.MatchString(p.Key) || p.Key == TenantColumn:
			return refuse("name no table or no key of the parent")
		case !slices.Contains(s.Columns, p.Column) || s.Fields[p.Column] != "" || typed && typ != ColumnText ||
			slices.ContainsFunc(s.ParentMarks[:i], func(other ParentMark) bool { return other.Column == p.Column }):
			return refuse("name a reference to the parent that is not one of its reference columns, or name it twice")
		case !markColumns(p.Trashed, p.Archived, tenantAndKey):
			return refuse("name no column of the parent, or one that is there twice or that is not a plain lower-case name")
		case p.Tree != nil && (!markColumns(p.Tree.Parent, p.Tree.Removed, append(tenantAndKey, p.Trashed, p.Archived)) || p.Tree.Parent == "" || p.Tree.Removed == ""):
			return refuse("name a tree of the parent with no parent column or no removed column")
		}
	}
	return nil
}

// markColumns tells whether at least one of two columns is there, each a plain name that is not one of used, and the
// two apart.
func markColumns(a, b string, used []string) bool {
	for _, name := range []string{a, b} {
		if name != "" && (!plainName.MatchString(name) || slices.Contains(used, name)) {
			return false
		}
	}
	return a != b
}

// cloneMarks takes the marks out of the hands of the caller of NewEntity.
func (s *Spec) cloneMarks() {
	if s.Marks != nil {
		m := *s.Marks
		s.Marks = &m
	}
	s.ParentMarks = slices.Clone(s.ParentMarks)
	for i, p := range s.ParentMarks {
		if p.Tree != nil {
			t := *p.Tree
			s.ParentMarks[i].Tree = &t
		}
	}
}

// climb is one way upwards from a row of an entity: from the value of a column of the row to the row of a table with
// that key and, when the table holds a tree, to each row above it.
type climb struct {
	// column is the column of the row that names the first row of the way.
	column     string
	table, key string
	// parent and removed are the columns of the tree of the table, or empty.
	parent, removed string
	// trashed and archived are the columns of the marks of the table, or empty.
	trashed, archived string
}

// climbsOf gives the ways upwards of an entity: the one of its tree, or one for each marked parent of a child entity.
func climbsOf(s Spec) []climb {
	if t := s.Tree; t != nil {
		up := climb{column: t.Parent, table: s.Schema + "." + s.Table, key: s.Key, parent: t.Parent, removed: t.Removed}
		if s.Marks != nil {
			up.trashed, up.archived = s.Marks.Trashed, s.Marks.Archived
		}
		return []climb{up}
	}
	var ways []climb
	for _, p := range s.ParentMarks {
		up := climb{column: p.Column, table: p.Schema + "." + p.Table, key: p.Key, trashed: p.Trashed, archived: p.Archived}
		if p.Tree != nil {
			up.parent, up.removed = p.Tree.Parent, p.Tree.Removed
		}
		ways = append(ways, up)
	}
	return ways
}

// marked tells whether a row of the entity can have a mark, by itself or by its parent. The statements of an entity
// that is not are as before marks.
func (e *entity) marked() bool { return e.spec.Marks != nil || len(e.spec.ParentMarks) > 0 }

// unseen gives the conditions that a row has no mark of its own but those that seen names.
func (e *entity) unseen(seen View) []Equal {
	var out []Equal
	if m := e.spec.Marks; m != nil {
		if m.Trashed != "" && seen&Trashed == 0 {
			out = append(out, Equal{Field: m.Trashed, null: true})
		}
		if m.Archived != "" && seen&Archived == 0 {
			out = append(out, Equal{Field: m.Archived, null: true})
		}
	}
	return out
}

// unseenSQL is unseen as a predicate for the table under the alias with its period, or empty for none.
func (e *entity) unseenSQL(alias string, seen View) string {
	var b strings.Builder
	for _, w := range e.unseen(seen) {
		b.WriteString(" AND " + alias + w.Field + " IS NULL")
	}
	return b.String()
}

// digestOf gives the part of a cursor digest that binds it to the view of the repository: a cursor of one view is refused
// for another.
func (r *Repository[T]) digestOf(digest string) string {
	if r.view == 0 || !r.entity.e.marked() && r.entity.e.spec.LiveInTrash == "" {
		return digest
	}
	return treeDigest("view", []string{strconv.Itoa(int(r.view)), digest}, nil)
}

// marks tells whether the table of the way has marks. Without them its statements have no column of a mark.
func (up climb) marks() bool { return up.trashed != "" || up.archived != "" }

// names gives the names of the columns of the way, each after the prefix.
func (up climb) names(prefix string) string {
	names := prefix + "id, " + prefix + "parent, " + prefix + "marked"
	if up.marks() {
		names += ", " + prefix + "trashed, " + prefix + "archived"
	}
	return names
}

// row gives the columns of the way of the row under the alias t: its key, its parent, whether its tree is being deleted
// and the times of its marks.
func (up climb) row() string {
	parent, removed := "NULL::pg_catalog.text", "false"
	if up.parent != "" {
		parent, removed = "t."+up.parent, "t."+up.removed+" IS NOT NULL"
	}
	columns := "t." + up.key + ", " + parent + ", " + removed
	if up.marks() {
		for _, column := range []string{up.trashed, up.archived} {
			if column == "" {
				columns += ", NULL::pg_catalog.timestamptz"
			} else {
				columns += ", t." + column
			}
		}
	}
	return columns
}

// from gives the common table expression of the way of one row: the row t that start reads and the rows above it,
// at most $3 of them, so the walk ends also when old data holds a circle. A row whose tree is being deleted ends it,
// since it is out of the tree above it; a row in the trash or in the archive has a place in the tree and does not.
func (up climb) from(start string) string {
	text := wayName + " (" + up.names("") + ", level) AS (SELECT " + up.row() + ", 1" + start
	if up.parent != "" {
		text += " UNION ALL SELECT " + up.row() + ", a.level + 1 FROM " + wayName + " AS a JOIN " + up.table + " AS t ON t." + TenantColumn +
			" = $1 AND t." + up.key + " = a.parent WHERE a.level < $3 AND NOT a.marked"
	}
	return text + ")"
}

// fromAll gives the common table expression of the ways of many rows: each row of the keys $n and each row above
// one of them once. UNION takes each row once, so the walk ends also when old data holds a circle. OFFSET 0 keeps the
// read of one row a subquery of its own, so the planner always reads it by its key and never the whole table for each
// level.
func (up climb) fromAll(n int) string {
	columns := "SELECT " + up.row() + " FROM " + up.table + " AS t WHERE t." + TenantColumn + " = $1 AND t." + up.key
	text := wayName + " (" + up.names("") + ") AS (" + columns + " = ANY($" + strconv.Itoa(n) + ")"
	if up.parent != "" {
		text += " UNION SELECT " + up.names("u.") + " FROM " + wayName + " AS a CROSS JOIN LATERAL (" +
			columns + " = a.parent OFFSET 0) AS u (" + up.names("") + ") WHERE NOT a.marked"
	}
	return text + ")"
}

// wayName stands for the name of a way in a part of a statement, and named puts the name of the way i in its place.
const wayName = `"stego way"`

func named(i int, part string) string {
	name := "above"
	if i > 0 {
		name += "_" + strconv.Itoa(i+1)
	}
	return strings.ReplaceAll(part, wayName, name)
}

// aboveSQL gives the start of a statement that knows the rows above the row $2: for a tree the row itself and the rows
// above it, from the row upwards, and for a child entity each marked parent and the rows above that.
func (e *entity) aboveSQL() string {
	ways := make([]string, len(e.climbs))
	for i, up := range e.climbs {
		start := " FROM " + e.table + " AS t WHERE t." + TenantColumn + " = $1 AND t." + e.spec.Key + " = $2"
		if e.spec.Tree == nil {
			start = " FROM " + e.table + " AS r JOIN " + up.table + " AS t ON t." + TenantColumn + " = $1 AND t." + up.key + " = r." + up.column +
				" WHERE r." + TenantColumn + " = $1 AND r." + e.spec.Key + " = $2"
		}
		ways[i] = named(i, up.from(start))
	}
	return "WITH RECURSIVE " + strings.Join(ways, ", ") + " "
}

// hidden is the condition that no row of aboveSQL is one of a tree that is being deleted or, unless seen names the
// trash, one in the trash.
func (e *entity) hidden(seen View) string {
	conditions := make([]string, len(e.climbs))
	for i, up := range e.climbs {
		condition := "NOT EXISTS (SELECT 1 FROM " + wayName + " WHERE " + wayName + ".marked"
		if up.trashed != "" && seen&Trashed == 0 {
			condition += " OR " + wayName + ".trashed IS NOT NULL"
		}
		conditions[i] = named(i, condition+")")
	}
	return strings.Join(conditions, " AND ")
}

// marksAbove gives, for a statement after aboveSQL, the time of the nearest mark above the row of each kind, or
// nothing for an entity with no marks.
func (e *entity) marksAbove() string {
	if !e.marked() {
		return ""
	}
	nearest := func(mark string, has func(climb) bool) string {
		var times []string
		for i, up := range e.climbs {
			if !has(up) {
				continue
			}
			above := "a." + mark + " IS NOT NULL"
			if e.spec.Tree != nil {
				above += " AND a.level > 1"
			}
			times = append(times, named(i, "(SELECT a."+mark+" FROM "+wayName+" AS a WHERE "+above+" ORDER BY a.level LIMIT 1)"))
		}
		if len(times) == 0 {
			return ", NULL::pg_catalog.timestamptz"
		}
		return ", coalesce(" + strings.Join(times, ", ") + ")"
	}
	return nearest("trashed", func(up climb) bool { return up.trashed != "" }) + nearest("archived", func(up climb) bool { return up.archived != "" })
}

// levels is the most rows of a walk upwards from one row. With marks it does not follow MaxDepth, which a release can
// lower while older rows are deeper: no mark above a row may be out of reach.
func (e *entity) levels() int {
	if e.spec.Tree != nil && !e.marked() {
		return e.spec.Tree.MaxDepth + 1
	}
	return MaxTreeDepth + 1
}

// byID gives the statement that reads columns of the row id, and its arguments after the tenant: it finds no row in a
// tree that is being deleted and, unless seen names the trash, no row in the trash. above tells whether the times of
// marksAbove come after the columns.
func (e *entity) byID(columns string, id string, seen View, above bool) (string, []any) {
	if len(e.climbs) == 0 {
		return "SELECT " + columns + " FROM " + e.table + " WHERE " + TenantColumn + " = $1 AND " + e.spec.Key + " = $2" + e.unseenSQL("", seen|Archived) + e.live("", seen), []any{id}
	}
	if above {
		columns += e.marksAbove()
	}
	args := []any{id}
	if slices.ContainsFunc(e.climbs, func(up climb) bool { return up.parent != "" }) {
		args = append(args, e.levels())
	}
	return e.aboveSQL() + "SELECT " + columns + " FROM " + e.table + e.tenantSQL(seen) + " AND " + e.spec.Key + " = $2 AND " + e.hidden(seen), args
}

// there tells whether a read by ID in the view finds the row id now. It reads no value of the row.
func (c *core) there(ctx context.Context, e *entity, id string, seen View) (bool, error) {
	statement, args := e.byID(e.spec.Key, id, seen, false)
	var key string
	err := c.tx.QueryRowContext(ctx, statement, append([]any{c.tenant.ID()}, args...)...).Scan(&key)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
	}
	return true, nil
}

// aboveAllStatement gives the statement of above: the ways of the rows of a page together, each from the keys of its
// parameter, $2 for the first.
func (e *entity) aboveAllStatement() string {
	ways, reads := make([]string, len(e.climbs)), make([]string, len(e.climbs))
	for i, up := range e.climbs {
		ways[i] = named(i, up.fromAll(i+2))
		read := "SELECT " + up.names("") + " FROM " + wayName
		if e.marked() {
			read = "SELECT " + strconv.Itoa(i) + ", id::pg_catalog.text, parent::pg_catalog.text, marked, trashed, archived FROM " + wayName
		}
		reads[i] = named(i, read)
	}
	return "WITH RECURSIVE " + strings.Join(ways, ", ") + " " + strings.Join(reads, " UNION ALL ")
}

// standing is what holds for a row by itself and by the rows above it: gone for a row whose tree is being deleted, or
// that is not there any more, and the time of the nearest mark of each kind.
type standing struct {
	gone              bool
	trashed, archived time.Time
}

// step is one row of a way: its parent, and what it has by itself.
type step struct {
	parent string
	standing
}

// under gives the standing of a row below s that has own by itself.
func (s standing) under(own standing) standing {
	s.gone = s.gone || own.gone
	if !own.trashed.IsZero() {
		s.trashed = own.trashed
	}
	if !own.archived.IsZero() {
		s.archived = own.archived
	}
	return s
}

// stand gives the standing of the row key from the steps, and keeps it in known for each row that it passes, so each
// row is looked at once.
func stand(steps map[string]step, known map[string]standing, key string) standing {
	var way []string
	place := map[string]int{}
	var at standing
	for key != "" {
		if found, ok := known[key]; ok {
			at = found
			break
		}
		if first, ok := place[key]; ok {
			// Old data holds a circle: each row of it is above each other one.
			for _, key := range way[first:] {
				at = at.under(steps[key].standing)
			}
			break
		}
		next, there := steps[key]
		if !there {
			// The row was deleted since the page was read, and the rows below it are too.
			at.gone = true
			break
		}
		place[key] = len(way)
		way = append(way, key)
		if next.gone {
			break
		}
		key = next.parent
	}
	for _, key := range slices.Backward(way) {
		at = at.under(steps[key].standing)
		known[key] = at
	}
	return at
}

// above puts the marks above each row of a page with the row, and gives the keys of the rows that the page leaves out:
// those of a tree that is being deleted, those whose rows above were deleted since the page was read, and those below a
// row with a mark that the page does not see (ST-SUP-RP11-LC26, ST-SUP-RP10-LC74). One statement walks up from all the
// rows together and reads each row above once; the rows of one level need none.
func (c *core) above(ctx context.Context, e *entity, page []Row, read pageRead) (map[string]bool, error) {
	out := map[string]bool{}
	if len(e.climbs) == 0 {
		return out, nil
	}
	if read.sameLevel {
		for i := range page {
			page[i].marks.TrashedAbove, page[i].marks.ArchivedAbove = read.over.trashed, read.over.archived
		}
		return out, nil
	}
	starts, some := make([]map[string]bool, len(e.climbs)), false
	for i, up := range e.climbs {
		starts[i] = map[string]bool{}
		for _, row := range page {
			key, err := row.Text(up.column)
			if err != nil {
				return nil, err
			}
			if key != "" {
				starts[i][key], some = true, true
			}
		}
	}
	if !some {
		return out, nil
	}
	steps, err := c.steps(ctx, e, starts)
	if err != nil {
		return nil, fmt.Errorf("query: read the rows above the rows of %s: %w", e.spec.Name, err)
	}
	known := make([]map[string]standing, len(e.climbs))
	for i := range known {
		known[i] = map[string]standing{}
	}
	for i := range page {
		key, err := page[i].Text(e.spec.Key)
		if err != nil {
			return nil, err
		}
		marks := &page[i].marks
		for n, up := range e.climbs {
			start, err := page[i].Text(up.column)
			if err != nil {
				return nil, err
			}
			if start == "" {
				continue
			}
			at := stand(steps[n], known[n], start)
			if marks.TrashedAbove.IsZero() {
				marks.TrashedAbove = at.trashed
			}
			if marks.ArchivedAbove.IsZero() {
				marks.ArchivedAbove = at.archived
			}
			// A list of a child entity that filters on the reference names the parent, so it sees an archived one.
			named := e.spec.Tree == nil && slices.ContainsFunc(read.where, func(w Equal) bool { return w.Field == up.column && !w.Prefix && !w.null && !w.set })
			if at.gone || !at.trashed.IsZero() && read.seen&Trashed == 0 || !at.archived.IsZero() && read.seen&Archived == 0 && !named {
				out[key] = true
			}
		}
	}
	return out, nil
}

// steps reads the rows of each way from its starts upwards with one statement.
func (c *core) steps(ctx context.Context, e *entity, starts []map[string]bool) ([]map[string]step, error) {
	steps, args := make([]map[string]step, len(starts)), []any{c.tenant.ID()}
	for i, keys := range starts {
		steps[i] = map[string]step{}
		args = append(args, append([]string{}, slices.Sorted(maps.Keys(keys))...))
	}
	rows, err := c.tx.QueryContext(ctx, e.aboveAllStatement(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var way int
		var key string
		var parent sql.NullString
		var trashed, archived sql.NullTime
		var at step
		dest := []any{&key, &parent, &at.gone}
		if e.marked() {
			dest = []any{&way, &key, &parent, &at.gone, &trashed, &archived}
		}
		if err := rows.Scan(dest...); err != nil {
			return nil, err
		}
		if way < 0 || way >= len(steps) {
			return nil, errors.New("a row of no way")
		}
		at.parent, at.trashed, at.archived = parent.String, trashed.Time.UTC(), archived.Time.UTC()
		steps[way][key] = at
	}
	return steps, rows.Err()
}
