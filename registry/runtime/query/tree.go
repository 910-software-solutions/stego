package query

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/audit"
	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/files"
)

// Tree declares that the rows of an entity form a tree: a row names its parent, a row of the same table and tenant,
// or none (ST-SUP-RP11-LC26). The table has an index on the tenant column and Parent.
type Tree struct {
	// Parent is the column of the reference of a row to its parent. It is one of the entity's Columns.
	Parent string
	// Removed is the column of the time from which the tree below a row is being deleted. A row that has it is marked:
	// no statement of the entity reads it, and a read by ID of the row or of one below it finds nothing.
	Removed string
	// MaxDepth is the most levels of the tree, and MaxRows the most rows that Size counts.
	MaxDepth, MaxRows int
	// CountBy is the column of the enum field by which a count of children is told apart, or empty.
	CountBy string
	// Files are the file columns whose sizes a count adds up, or none for a tree with no file (ST-SUP-RP11-LC30).
	Files []string
	// Counts tells that the schema proves the read permission of a row for each row below it. Only then do Children
	// and Shared count rows, and Size too: a count of rows that no decision covers could tell of hidden ones.
	Counts bool
	// Permissions are the permissions that a request may name in Can, and Relations the relations whose direct grants
	// Shared may read.
	Permissions []string
	Relations   []string
}

// The ranges of a tree. An answer never counts more than MaxChildren rows below one row of a page.
const (
	MinTreeDepth = 2
	MaxTreeDepth = 40
	MaxTreeRows  = 100000
	MaxChildren  = 1000
)

// updatedColumn is the column of the time of the last change of a row, which orders the shared rows.
const updatedColumn = "updated_time"

func (t *Tree) clone() *Tree {
	if t == nil {
		return nil
	}
	c := *t
	c.Files, c.Permissions, c.Relations = slices.Clone(t.Files), slices.Clone(t.Permissions), slices.Clone(t.Relations)
	return &c
}

// checkTree refuses a tree that the statements and the decisions of the package cannot serve.
func (s *Spec) checkTree() error {
	t := s.Tree
	if t == nil {
		return nil
	}
	refuse := func(what string) error { return fmt.Errorf("query: the tree of the entity %s %s", s.Name, what) }
	// column tells whether the entity loads the column as type want, or with no declared type, and not as personal data.
	column := func(name string, want ColumnType) bool {
		typ, typed := s.Types[name]
		return slices.Contains(s.Columns, name) && name != s.Key && s.Fields[name] == "" && (!typed || typ == want)
	}
	switch {
	case s.ResourceType == "":
		return refuse("needs a resource type")
	case !column(t.Parent, ColumnText):
		return refuse("names a parent that is not one of its reference columns")
	case !plainName.MatchString(t.Removed):
		return refuse("names a removed column that is not a plain lower-case name")
	case t.MaxDepth < MinTreeDepth || t.MaxDepth > MaxTreeDepth:
		return refuse(fmt.Sprintf("has a depth that is not from %d to %d", MinTreeDepth, MaxTreeDepth))
	case t.MaxRows < 1 || t.MaxRows > MaxTreeRows:
		return refuse(fmt.Sprintf("counts at most a number of rows that is not from 1 to %d", MaxTreeRows))
	case t.CountBy != "" && (!t.Counts || t.CountBy == t.Parent || !column(t.CountBy, ColumnText)):
		return refuse("counts by a column that is not one of its enum columns, or counts by one with no counts")
	case slices.ContainsFunc(t.Files, func(name string) bool { return !slices.Contains(s.Columns, name) || s.Types[name] != ColumnFile }):
		return refuse("counts the bytes of a column that is not one of its file columns")
	case len(t.Relations) > 0 && !column(updatedColumn, ColumnTime):
		return refuse("lists shared rows and has no " + updatedColumn)
	}
	for _, name := range slices.Concat(t.Permissions, t.Relations) {
		if _, err := authz.ParseRelation(s.ResourceType + "#" + name); err != nil {
			return refuse("names a permission or a relation that is not a name")
		}
	}
	return nil
}

// TreeRequest is one page of Children or Shared. Parent is the ID of the row whose children Children reads, and empty
// for the rows with no parent; Shared takes none. Can names the permissions to decide on each row of the page, each
// one of Tree.Permissions.
type TreeRequest struct {
	ListRequest
	Parent string
	Can    []string
}

// TreeItem is one row of a page: its value, the decision of each permission that the request names in Can, and the
// count of the rows directly below it, which is nil when the tree has no counts.
type TreeItem[T any] struct {
	Value    Loaded[T]
	Can      map[string]bool
	Children *Count
}

// Count is a number of rows that stops at its limit: More tells that there are more than Rows. By holds the number of
// the rows for each value of the field that the tree counts by, only for the values that are there; a row with no
// value is in Rows alone. By is nil when the tree counts by no field, and for Size. Bytes is the size of the files of the
// counted rows, of their last versions alone, and nil when the tree has no files.
type Count struct {
	Rows  int64
	More  bool
	By    map[string]int64
	Bytes *int64
}

// TreePage is one page of Children or Shared, with the cursor of the next one when More is true, as in ListResult.
type TreePage[T any] struct {
	Items []TreeItem[T]
	Next  Cursor
	More  bool
}

// Children reads one level of the tree (ST-SUP-RP11-LC26): one page of the rows directly below request.Parent, or of
// the rows with no parent when it is empty. It decides the read permission of the entity on the parent, of which it
// reads no value, and gives ErrNotFound for a parent that is not there, that the principal may not read or that is in
// a tree that is being deleted. It then decides the read permission and those of request.Can on each row of the page
// in one batch, and counts the rows below each row that it returns in one statement.
//
// The rows with no parent have no row to decide on. In a scoped collection the caller reads the scope row first and
// filters on it, as for a scoped list.
//
// The page has the rules of List: its limits, its filter, its order and its cursor, which also holds the parent, so
// a cursor of the children of another row is ErrBadCursor.
//
// The rows below an archived row are archived with it, and this request names the row, so it gives them, each with its
// marks. Below a live row and on the top level it leaves out the archived rows. It never gives a row in the trash, and
// the view of the repository (With) also gives what it names (ST-SUP-RP10-LC72 to LC75).
func (r *Repository[T]) Children(ctx context.Context, request TreeRequest) (TreePage[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return TreePage[T]{}, err
	}
	defer c.life.leave()
	e := &r.entity.e
	permissions, err := e.treePermissions(request.Can)
	if err != nil {
		return TreePage[T]{}, err
	}
	read, err := e.pageOf(request.ListRequest, r.digestOf(treeDigest("children", []string{request.Parent}, request.Where)))
	if err != nil {
		return TreePage[T]{}, err
	}
	below := Equal{Field: e.spec.Tree.Parent, null: true}
	read.permissions, read.sameLevel, read.seen = permissions, true, r.view
	if request.Parent != "" {
		var parent string
		if parent, read.over, err = c.readable(ctx, e, request.Parent, r.view); err != nil {
			return TreePage[T]{}, err
		}
		below = Equal{Field: e.spec.Tree.Parent, Value: parent}
		read.seen = read.over.sees(r.view)
	}
	read.where = slices.Concat([]Equal{below}, e.unseen(read.seen), request.Where)
	return r.treePage(ctx, read, request.Can)
}

// Shared reads one page of the rows on which the principal itself holds one of relations, each one of Tree.Relations
// (ST-SUP-RP11-LC26). A row that the principal reads through a group or through a row above it is not one of them. It
// reads all the grants first, page by page, and takes a row with two of the relations once; more than MaxSearchKeys
// rows is ErrTooManyKeys, and a provider that reads no grants gives authz.ErrNoSearch. It then reads only these rows,
// and decides the read permission and those of request.Can on each, as Children does: a grant is not a decision. With
// no order the row that changed last comes first. A row in the trash and an archived one are not among them, by
// themselves or by a row above them, but those of the view of the repository.
func (r *Repository[T]) Shared(ctx context.Context, request TreeRequest, relations []string) (TreePage[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return TreePage[T]{}, err
	}
	defer c.life.leave()
	e := &r.entity.e
	permissions, err := e.treePermissions(request.Can)
	if err != nil {
		return TreePage[T]{}, err
	}
	if len(relations) == 0 || request.Parent != "" {
		return TreePage[T]{}, fmt.Errorf("%w: the shared rows of %s need a relation and take no parent", ErrBadRequest, e.spec.Name)
	}
	for _, relation := range relations {
		if !slices.Contains(e.spec.Tree.Relations, relation) {
			return TreePage[T]{}, fmt.Errorf("%w: the tree of %s shares no relation %q", ErrBadRequest, e.spec.Name, relation)
		}
	}
	relations = slices.Compact(slices.Sorted(slices.Values(relations)))
	if len(request.Order) == 0 {
		request.Order = []OrderBy{{Field: updatedColumn, Descending: true}}
	}
	read, err := e.pageOf(request.ListRequest, r.digestOf(treeDigest("shared", relations, request.Where)))
	if err != nil {
		return TreePage[T]{}, err
	}
	read.keys, read.permissions = []string{}, permissions
	read.seen, read.where = r.view, append(e.unseen(r.view), request.Where...)
	seen := map[string]bool{}
	for _, relation := range relations {
		read.keys, err = r.keysOf(ctx, read.keys, func(page authz.Page) (authz.SearchResult, error) {
			found, err := c.authz.Grants(ctx, e.spec.ResourceType, relation, page)
			// A key that does not have the form of the entity's key has no row, and would fail the statement.
			found.Keys = slices.DeleteFunc(found.Keys, func(key string) bool {
				drop := seen[key] || (e.spec.ValidID != nil && !e.spec.ValidID(key))
				seen[key] = true
				return drop
			})
			return found, err
		})
		if errors.Is(err, ErrTooManyKeys) {
			overShared.warn(ctx, e.spec.Name)
		}
		if err != nil {
			return TreePage[T]{}, err
		}
	}
	return r.treePage(ctx, read, request.Can)
}

// Path reads the row id and the rows above it that the principal may read (ST-SUP-RP11-LC26), the top one first and
// the row last. From the row upwards it stops below the first row that the principal may not read, and does not tell
// that there is one. One statement reads the rows and one batch decides them. A row that is not there, that the
// principal may not read or that is in a tree that is being deleted is ErrNotFound, and so is a row in the trash. Each
// row of the path tells its marks.
func (r *Repository[T]) Path(ctx context.Context, id string) ([]Loaded[T], error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return nil, err
	}
	defer c.life.leave()
	e := &r.entity.e
	permissions, err := e.treePermissions(nil)
	if err != nil {
		return nil, err
	}
	var run []Row
	var tokens []authz.Token
	if e.spec.ValidID == nil || e.spec.ValidID(id) {
		rows, err := c.tx.QueryContext(ctx, e.pathStatement(r.view), c.tenant.ID(), id, e.levels())
		if err != nil {
			return nil, fmt.Errorf("query: read the path of %s: %w", e.spec.Name, err)
		}
		if run, tokens, err = readRows(rows, e); err != nil {
			return nil, err
		}
	}
	if e.marked() {
		// The run goes up to the top row, so the marks above each row of it are those of the rows after it.
		var over standing
		for i, row := range slices.Backward(run) {
			run[i].marks.TrashedAbove, run[i].marks.ArchivedAbove = over.trashed, over.archived
			over = over.under(standing{trashed: row.marks.Trashed, archived: row.marks.Archived})
		}
	}
	// A missing row is decided as Get decides it, on the key that the fill gave.
	ids := []string{id}
	if len(run) > 0 {
		ids = ids[:0]
	} else {
		tokens = []authz.Token{{}}
	}
	for i, row := range run {
		key, err := row.Text(e.spec.Key)
		if err != nil {
			return nil, err
		}
		if slices.Contains(ids, key) {
			// Old data can hold a circle: the path ends before it comes to a row again.
			run, tokens = run[:i], tokens[:i]
			break
		}
		ids = append(ids, key)
	}
	candidates := make([]authz.Row, len(ids))
	for i, key := range ids {
		resource, err := c.resource(e, key)
		if err != nil {
			return nil, undecided(ctx, e.spec.Name, err)
		}
		candidates[i] = authz.Row{Resource: resource, Token: tokens[i]}
	}
	each, err := c.authz.EvaluateEach(ctx, permissions, candidates)
	if err != nil {
		if err := c.auditedFailure(ctx, e, audit.ErrorCodeUndecided, ids...); err != nil {
			return nil, err
		}
		return nil, undecided(ctx, e.spec.Name, err)
	}
	var path []Loaded[T]
	var read []readRow
	for i, row := range run {
		if !each[i][0] {
			break
		}
		loaded, err := r.load(row, tokens[i])
		if err != nil {
			return nil, err
		}
		path, read = append(path, loaded), append(read, readRow{loaded.ID(), row})
	}
	if err := c.audited(ctx, e, read...); err != nil {
		return nil, err
	}
	if len(path) == 0 {
		return nil, ErrNotFound
	}
	slices.Reverse(path)
	return path, nil
}

// Size counts all the rows below the row id, on each level, up to MaxRows of the tree (ST-SUP-RP11-LC26). It decides
// the read permission on the row, of which it reads no value; the permission of the rows below it is proved by the
// schema, so a tree with no counts refuses Size. ErrNotFound is as for Path. It counts no row in the trash. It counts the
// archived rows only below an archived row: the size of a live row leaves out each one and the rows below it.
func (r *Repository[T]) Size(ctx context.Context, id string) (Count, error) {
	c := r.core
	if err := c.life.enter(); err != nil {
		return Count{}, err
	}
	defer c.life.leave()
	e := &r.entity.e
	if _, err := e.treePermissions(nil); err != nil {
		return Count{}, err
	}
	if !e.spec.Tree.Counts {
		return Count{}, fmt.Errorf("query: the tree of %s has no counts, because its schema does not prove the read permission of the rows below a row", e.spec.Name)
	}
	key, at, err := c.readable(ctx, e, id, r.view)
	if err != nil {
		return Count{}, err
	}
	var count Count
	var bytes int64
	if err := c.tx.QueryRowContext(ctx, e.sizeStatement(at.sees(r.view)), c.tenant.ID(), key, e.spec.Tree.MaxRows+1).Scan(&count.Rows, &bytes); err != nil {
		return Count{}, fmt.Errorf("query: count the rows below a row of %s: %w", e.spec.Name, err)
	}
	if most := int64(e.spec.Tree.MaxRows); count.Rows > most {
		count.Rows, count.More = most, true
	}
	if len(e.spec.Tree.Files) > 0 {
		count.Bytes = &bytes
	}
	return count, nil
}

// treePermissions gives the permissions to decide on each row of a tree: the read permission of the entity first,
// which makes the row visible, and then those of can. It refuses an entity that is no tree, and a permission that is
// not one of Tree.Permissions.
func (e *entity) treePermissions(can []string) ([]string, error) {
	if e.spec.Tree == nil {
		return nil, fmt.Errorf("query: the entity %s declares no tree", e.spec.Name)
	}
	permissions := []string{e.spec.ReadPermission}
	for _, permission := range can {
		if !slices.Contains(e.spec.Tree.Permissions, permission) {
			return nil, fmt.Errorf("%w: the tree of %s tells no permission %q", ErrBadRequest, e.spec.Name, permission)
		}
		if !slices.Contains(permissions, permission) {
			permissions = append(permissions, permission)
		}
	}
	return permissions, nil
}

// treeDigest is the filter digest of a cursor of kind, children or shared, with the parent or the relations that
// choose its rows, so that no cursor serves another list, another parent or other relations.
func treeDigest(kind string, of []string, where []Equal) string {
	text := appendText(nil, kind)
	for _, part := range of {
		text = appendText(text, part)
	}
	sum := sha256.Sum256(appendText(text, filterDigest(where)))
	return hex.EncodeToString(sum[:])
}

// readable gives the stored key of the row id of a tree when the principal may read it, and ErrNotFound otherwise, as
// Get does in the view, and what holds for the row and so for each row below it. It reads no value of the row, so it
// writes no read audit row.
func (c *core) readable(ctx context.Context, e *entity, id string, view View) (string, standing, error) {
	var none, over, own standing
	key, found := id, false
	var token authz.Token
	if e.spec.ValidID == nil || e.spec.ValidID(id) {
		var stored string
		var text sql.NullString
		columns, dest := e.spec.Key+", "+e.spec.TokenColumn, []any{&stored, &text}
		var times [4]sql.NullTime
		if m := e.spec.Marks; m != nil {
			for i, column := range []string{m.Trashed, m.Archived} {
				if column != "" {
					columns, dest = columns+", "+column, append(dest, &times[i])
				}
			}
			dest = append(dest, &times[2], &times[3])
		}
		statement, args := e.byID(columns, id, view, true)
		err := c.tx.QueryRowContext(ctx, statement, append([]any{c.tenant.ID()}, args...)...).Scan(dest...)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return "", none, fmt.Errorf("query: read %s: %w", e.spec.Name, err)
		}
		own.trashed, own.archived = times[0].Time.UTC(), times[1].Time.UTC()
		over.trashed, over.archived = times[2].Time.UTC(), times[3].Time.UTC()
		if err == nil {
			key, found = stored, true
			if token, err = authz.ParseToken(text.String); err != nil {
				return "", none, fmt.Errorf("query: the token of a row of %s: %w", e.spec.Name, err)
			}
		}
	}
	allowed, err := c.allowRead(ctx, e, key, token)
	if err != nil {
		return "", none, undecided(ctx, e.spec.Name, err)
	}
	if !found || !allowed {
		return "", none, ErrNotFound
	}
	return key, over.under(own), nil
}

// sees gives the marks that a read of the rows below s sees in the view: below an archived row that the request names,
// each row is archived, and the read gives them all.
func (s standing) sees(view View) View {
	if !s.archived.IsZero() {
		return view | Archived
	}
	return view
}

// treePage reads one page of the table and puts the decisions of can and the count of children with each row of it.
func (r *Repository[T]) treePage(ctx context.Context, read pageRead, can []string) (TreePage[T], error) {
	list, decided, err := r.tablePage(ctx, read)
	if err != nil {
		return TreePage[T]{}, err
	}
	page := TreePage[T]{Items: make([]TreeItem[T], len(list.Items)), Next: list.Next, More: list.More}
	ids, archived := make([]string, len(list.Items)), []string{}
	for i, value := range list.Items {
		ids[i] = value.ID()
		if value.Marks().InArchive() {
			archived = append(archived, ids[i])
		}
		page.Items[i] = TreeItem[T]{Value: value, Can: make(map[string]bool, len(can))}
		for _, permission := range can {
			page.Items[i].Can[permission] = decided[i][slices.Index(read.permissions, permission)]
		}
	}
	if !r.entity.e.spec.Tree.Counts || len(ids) == 0 {
		return page, nil
	}
	counts, err := r.core.countChildren(ctx, &r.entity.e, ids, archived, r.view)
	if err != nil {
		return TreePage[T]{}, err
	}
	for i, id := range ids {
		page.Items[i].Children = counts[id]
	}
	return page, nil
}

// countChildren counts the rows directly below each row of ids, at most MaxChildren for each, in one statement: those that
// Children of the row gives in the view, so the archived ones only for a row of archived, which are those of ids in the
// archive.
func (c *core) countChildren(ctx context.Context, e *entity, ids, archived []string, view View) (map[string]*Count, error) {
	counts := make(map[string]*Count, len(ids))
	for _, id := range ids {
		counts[id] = &Count{}
		if e.spec.Tree.CountBy != "" {
			counts[id].By = map[string]int64{}
		}
		if len(e.spec.Tree.Files) > 0 {
			counts[id].Bytes = new(int64)
		}
	}
	fail := func(err error) (map[string]*Count, error) {
		return nil, fmt.Errorf("query: count the children of %s: %w", e.spec.Name, err)
	}
	statement, args := e.countStatement(view), []any{c.tenant.ID(), ids}
	if e.countsArchived(view) {
		args = append(args, archived)
	}
	rows, err := c.tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return fail(err)
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var value sql.NullString
		var over bool
		var n, bytes int64
		if err := rows.Scan(&id, &value, &over, &n, &bytes); err != nil {
			return fail(err)
		}
		count := counts[id]
		switch {
		case count == nil:
			return fail(errors.New("a row that is not one of the page"))
		case over:
			count.More = true
			continue
		}
		count.Rows += n
		if count.Bytes != nil {
			*count.Bytes += bytes
		}
		if count.By != nil && value.Valid {
			count.By[value.String] = n
		}
	}
	if err := rows.Err(); err != nil {
		return fail(err)
	}
	return counts, nil
}

// pathStatement gives the statement of Path: the row $2 and the rows above it, from the row upwards, and no row when
// one of them hides the row in the view.
func (e *entity) pathStatement(view View) string {
	return e.aboveSQL() + "SELECT t." + strings.ReplaceAll(e.selectList, ", ", ", t.") + " FROM above AS a JOIN " + e.table + " AS t ON t." + TenantColumn +
		" = $1 AND t." + e.spec.Key + " = a.id WHERE " + e.hidden(view) + e.live("t.", view) + " ORDER BY a.level"
}

// below gives the predicate of the rows directly below parent, under the alias t: the tenant, no mark that seen does not
// name, and the parent.
func (e *entity) below(parent string, seen View) string {
	return e.tenantOf("t.", seen) + e.unseenSQL("t.", seen) + " AND " + e.comparedOf("t.", e.spec.Tree.Parent) + " = " + parent
}

// sizeStatement gives the statement of Size: the number of the rows below the row $2, on each level, at most $3.
// PostgreSQL makes the rows of a recursive query only as they are read, so the LIMIT also ends the walk. UNION takes
// each row once, so the walk ends, and counts right, also when old data holds a circle. OFFSET 0 keeps the read of
// the children of one row a subquery of its own, so the planner always reads them through the index of the parent
// and never the whole table for each level. A row with a mark that seen does not name ends its way. With the number
// comes the size of the files of the first $3 less one rows.
func (e *entity) sizeStatement(seen View) string {
	key := "t." + e.spec.Key
	children := func(parent string) string {
		return "SELECT " + key + ", " + e.fileBytes("t.") + " FROM " + e.table + " AS t" + e.below(parent, seen) + " AND " + key + " <> $2"
	}
	return "WITH RECURSIVE below (id, bytes) AS (" + children("$2") + " UNION SELECT c.id, c.bytes FROM below AS b CROSS JOIN LATERAL (" +
		children("b.id") + " OFFSET 0) AS c (id, bytes)) SELECT pg_catalog.count(*), coalesce(pg_catalog.sum(s.bytes) FILTER (WHERE s.place < $3), 0)::pg_catalog.int8 " +
		"FROM (SELECT b.bytes, pg_catalog.row_number() OVER () AS place FROM (SELECT bytes FROM below LIMIT $3) AS b) AS s"
}

// fileBytes gives the size of the files of a row under the alias, or zero for a tree with no files.
func (e *entity) fileBytes(alias string) string {
	sizes := []string{"0::pg_catalog.int8"}
	for _, column := range e.spec.Tree.Files {
		sizes = append(sizes, "coalesce("+files.SizeSQL(alias+column)+", 0)")
	}
	return strings.Join(sizes, " + ")
}

// countStatement gives the statement of the counts of a page: for each row of the keys $2 the number of the rows
// directly below it for each value of the field of the count, of the first MaxChildren ones, and apart from them the
// one after, which tells that there are more. The keys are read from the table, so $2 has the type of the key. $3 holds
// the keys of the rows whose archived children count (countsArchived).
func (e *entity) countStatement(view View) string {
	below := e.below("p."+e.spec.Key, view|Archived)
	if e.countsArchived(view) {
		below += " AND (t." + e.spec.Marks.Archived + " IS NULL OR p." + e.spec.Key + " = ANY($3))"
	}
	value := "NULL::pg_catalog.text"
	if by := e.spec.Tree.CountBy; by != "" {
		value = "t." + by + "::pg_catalog.text"
	}
	most := strconv.Itoa(MaxChildren)
	return "SELECT p." + e.spec.Key + ", c.value, c.over, c.n, c.bytes FROM " + e.table + " AS p CROSS JOIN LATERAL (" +
		"SELECT r.value, r.place > " + most + " AS over, pg_catalog.count(*) AS n, coalesce(pg_catalog.sum(r.bytes), 0)::pg_catalog.int8 AS bytes FROM (" +
		"SELECT b.value, b.bytes, pg_catalog.row_number() OVER () AS place FROM (" +
		"SELECT " + value + " AS value, " + e.fileBytes("t.") + " AS bytes FROM " + e.table + " AS t" + below + " LIMIT " + strconv.Itoa(MaxChildren+1) +
		") AS b) AS r GROUP BY 1, 2) AS c" + e.tenantOf("p.", view) + " AND p." + e.spec.Key + " = ANY($2)"
}

// countsArchived tells whether the count of children asks, for each row, whether its archived children count: they do for
// a row that is archived itself. A view of the archive counts them all.
func (e *entity) countsArchived(view View) bool {
	return e.spec.Marks != nil && e.spec.Marks.Archived != "" && view&Archived == 0
}
