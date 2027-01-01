package command

import (
	"fmt"
	"slices"
	"strings"
	"time"

	authzschema "github.com/910-software-solutions/stego/internal/declaration"
	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/generator/postgresadapter"
	"github.com/910-software-solutions/stego/internal/types"
)

// marking is what the statements of an entity whose rows can go to the trash or the archive need besides its declaration
// (ST-SUP-RP10-LC71, ST-SUP-RP10-LC74).
type marking struct {
	entity types.Entity
	// under is true when a row in the trash writes its ID in each row below it (types.Entity.TrashReachesBelow).
	under bool
	// trashProved and archiveProved tell that the schema proves the permission of the mark for each row below a row.
	trashProved, archiveProved bool
	// rules are the unique rules of the table, whose values a restore can find taken.
	rules []postgresadapter.UniqueRule
	keep  time.Duration
}

// markings gives the marking of each entity of the service that declares a mark, by its name.
func markings(ctx gen.Context, schema *authzschema.AuthzSchema) (map[string]*marking, error) {
	if !slices.ContainsFunc(ctx.Entities, types.Entity.Marked) {
		return nil, nil
	}
	rules, err := postgresadapter.UniqueRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("command: %w", err)
	}
	service := &types.ServiceDeclaration{Entities: ctx.Entities, DroppedEntities: ctx.DroppedEntities}
	out := map[string]*marking{}
	for _, e := range ctx.Entities {
		if !e.Marked() {
			continue
		}
		keep, ok := e.Trash.Keep()
		if !ok {
			return nil, fmt.Errorf("command: the entity %s has the trash keep_for %q, which is not whole days from %dd to %dd (ST-DECL-INV128)", e.Name, e.Trash.KeepFor, types.MinKeepDays, types.MaxKeepDays)
		}
		m := &marking{entity: e, rules: rules[e.Name], keep: keep, trashProved: e.Tree == nil, archiveProved: e.Tree == nil}
		_, m.under = e.TrashReachesBelow(ctx.Invariants, ctx.Collections...)
		if e.Tree != nil && schema != nil {
			m.trashProved, _ = authzschema.MarkProved(service, schema, e, types.OpTrash)
			m.archiveProved, _ = authzschema.MarkProved(service, schema, e, types.OpArchive)
		}
		out[e.Name] = m
	}
	return out, nil
}

// times gives the quoted columns of the times of the marks that the entity declares, the trash first, each after alias.
func (m *marking) times(alias string) []string {
	if m == nil {
		return nil
	}
	var out []string
	if m.entity.Trash != nil {
		out = append(out, alias+quote(types.TrashedAtColumn))
	}
	if m.entity.Archive {
		out = append(out, alias+quote(types.ArchivedAtColumn))
	}
	return out
}

// targets gives the targets of these columns in a generated Scan.
func (m *marking) targets() []string {
	var out []string
	if m != nil && m.entity.Trash != nil {
		out = append(out, "command.MarkAt(&m.Marks.Trashed)")
	}
	if m != nil && m.entity.Archive {
		out = append(out, "command.MarkAt(&m.Marks.Archived)")
	}
	return out
}

// notTrashed and notArchived are the conditions of the statements of a list that leave out the rows with a mark. The
// runtime takes the text out for a view of the marked rows (command.Mark.Not).
func (m *marking) notTrashed() string {
	if m == nil || m.entity.Trash == nil {
		return ""
	}
	not := " AND " + quote(types.TrashedAtColumn) + " IS NULL"
	if m.under {
		not += " AND " + quote(types.TrashedUnderColumn) + " IS NULL"
	}
	return not
}

func (m *marking) notArchived() string {
	if m == nil || !m.entity.Archive {
		return ""
	}
	return " AND " + quote(types.ArchivedAtColumn) + " IS NULL"
}

// treeParent gives the column of the parent of an entity with a tree, or empty.
func treeParent(e types.Entity) string {
	for _, f := range e.Fields {
		if e.Tree != nil && f.Name == e.Tree.Parent {
			return f.ColumnName()
		}
	}
	return ""
}

// of gives the statement of command.Marks.Of, or empty for an entity with no mark: the marks of each row of the IDs $2
// and, in a tree, of each row above one of them, once.
func (m *marking) of(tenantKey string) string {
	if m == nil {
		return ""
	}
	table, tenant := "public."+quote(TableName(m.entity.Name)), quote(tenantKey)
	at := func(set bool, column string) string {
		if set {
			return quote(column)
		}
		return "NULL::timestamptz"
	}
	trashed, archived := at(m.entity.Trash != nil, types.TrashedAtColumn), at(m.entity.Archive, types.ArchivedAtColumn)
	parent := treeParent(m.entity)
	if parent == "" {
		return fmt.Sprintf(`SELECT "id"::text, NULL::text, false, %s, %s FROM %s WHERE %s = $1 AND "id" = ANY($2::text[]::uuid[])`, trashed, archived, table, tenant)
	}
	row := func(where string) string {
		columns := fmt.Sprintf(`n."id", n.%s, n.%s`, quote(parent), quote(types.TreeRemovedColumn))
		for _, column := range m.times("n.") {
			columns += ", " + column
		}
		return fmt.Sprintf("SELECT %s FROM %s AS n WHERE n.%s = $1 AND %s", columns, table, tenant, where)
	}
	// UNION takes each row once, and OFFSET 0 keeps the read of one row by its key.
	return fmt.Sprintf(`WITH RECURSIVE up (%s) AS (%s UNION SELECT u.* FROM up CROSS JOIN LATERAL (%s OFFSET 0) AS u WHERE up.removed IS NULL) SELECT id::text, parent::text, removed IS NOT NULL, %s, %s FROM up`,
		strings.Join(append([]string{"id", "parent", "removed"}, m.times("")...), ", "), row(`n."id" = ANY($2::text[]::uuid[])`), row(`n."id" = up.parent`), trashed, archived)
}

// set gives the statement that sets or clears a mark: assign is the assignment, and where the condition of the row. Each
// field of the latest write gets $4, who changes the mark (ST-SUP-RP10-LC70).
func (m *marking) set(tenantKey, assign, where string) string {
	for _, f := range m.entity.Fields {
		if f.FromLastCaller() {
			assign += ", " + quote(f.ColumnName()) + " = $4"
		}
	}
	live := ""
	if m.entity.Tree != nil {
		live = " AND " + quote(types.TreeRemovedColumn) + " IS NULL"
	}
	return fmt.Sprintf(`UPDATE public.%s SET %s, "version" = "version" + 1, "updated_time" = now() WHERE %s = $1 AND "id" = $2::uuid AND "version" = $3 AND %s%s RETURNING %s`,
		quote(TableName(m.entity.Name)), assign, quote(tenantKey), where, live, strings.Join(append([]string{`"version"`}, m.times("")...), ", "))
}

// due gives the statement of command.Trash.Due: a page of the rows whose time in the trash has ended.
func (m *marking) due(tenantKey string) string {
	at := quote(types.TrashedAtColumn)
	return fmt.Sprintf(`SELECT "id"::text, %s, %s FROM public.%s WHERE %s = $1 AND %s <= $2 AND ($4::timestamptz IS NULL OR (%s, "id") > ($4::timestamptz, $5::uuid)) ORDER BY %s, "id" LIMIT $3`,
		at, quote(types.TrashedByColumn), quote(TableName(m.entity.Name)), quote(tenantKey), at, at, at)
}

// below gives the statements of command.TrashBelow.
func (m *marking) below(tenantKey string) (set, taken, clear string) {
	table, tenant := "public."+quote(TableName(m.entity.Name)), quote(tenantKey)
	parent, at, under := quote(treeParent(m.entity)), quote(types.TrashedAtColumn), quote(types.TrashedUnderColumn)
	// The rows are named by an array and not by a join: joined to the walk, PostgreSQL expects a large share of the table
	// below each row and reads all of it for a folder of three (ST-SUP-RC01-OC60).
	set = fmt.Sprintf(`WITH RECURSIVE down (id) AS (SELECT n."id" FROM %[1]s AS n WHERE n.%[2]s = $1 AND n.%[3]s = $2::uuid AND n.%[4]s IS NULL UNION ALL SELECT n."id" FROM down JOIN %[1]s AS n ON n.%[2]s = $1 AND n.%[3]s = down.id AND n.%[4]s IS NULL), `+
		`found AS MATERIALIZED (SELECT id FROM down LIMIT $3), total AS (SELECT pg_catalog.count(*) AS n FROM found), `+
		`marked AS (UPDATE %[1]s AS n SET %[5]s = $2::uuid WHERE n.%[2]s = $1 AND n."id" = ANY (ARRAY(SELECT f.id FROM found AS f)) AND (SELECT t.n FROM total AS t) < $3 RETURNING 1) SELECT n FROM total`,
		table, tenant, parent, at, under)
	clear = fmt.Sprintf(`UPDATE %s SET %s = NULL WHERE %s = $1 AND %s = $2::uuid`, table, under, tenant, under)
	if len(m.rules) == 0 {
		// Only a sum rule reaches below, which its own trigger checks on the way back.
		return set, fmt.Sprintf(`SELECT "id"::text, '' FROM %s WHERE %s = $1 AND %s = $2::uuid AND false LIMIT $3`, table, tenant, under), clear
	}
	// One SELECT for each rule, and the rows that come back together counted apart from the live ones: with both in one
	// EXISTS PostgreSQL compares each row with each row.
	var freed, parts []string
	for i, rule := range m.rules {
		var columns, set, same []string
		for _, c := range rule.Columns {
			name := quote(c.Name)
			columns, set = append(columns, name), append(set, name+" IS NOT NULL")
			collate := ""
			if c.Text {
				// The unique indexes are in the C collation (ST-SUP-RC01-OC41).
				collate = ` COLLATE pg_catalog."C"`
			}
			same = append(same, fmt.Sprintf("o.%s%s = f.%s", name, collate, name))
		}
		where := ""
		if rule.Where != "" {
			where = " AND " + rule.Where
		}
		freed = append(freed, fmt.Sprintf(`freed%d AS MATERIALIZED (SELECT "id", %s, pg_catalog.count(*) OVER (PARTITION BY %s) AS same FROM %s WHERE %s = $1 AND %s = $2::uuid AND %s%s)`,
			i, strings.Join(columns, ", "), strings.Join(columns, ", "), table, tenant, under, strings.Join(set, " AND "), where))
		parts = append(parts, fmt.Sprintf(`SELECT f."id" AS id, %s AS fields FROM freed%d AS f WHERE f.same > 1 OR EXISTS (SELECT 1 FROM %s AS o WHERE o.%s = $1 AND o.%s COLLATE pg_catalog."C" = $1 AND %s AND o.%s IS NULL AND o.%s IS NULL%s)`,
			"'"+strings.Join(m.fieldsOf(rule), ", ")+"'", i, table, tenant, tenant, strings.Join(same, " AND "), at, under, where))
	}
	return set, fmt.Sprintf(`WITH %s SELECT t.id::text, t.fields FROM (%s) AS t ORDER BY t.id, t.fields LIMIT $3`, strings.Join(freed, ", "), strings.Join(parts, " UNION ALL ")), clear
}

// fieldsOf gives the declared fields of the columns of a unique rule.
func (m *marking) fieldsOf(rule postgresadapter.UniqueRule) []string {
	out := make([]string, len(rule.Columns))
	for i, c := range rule.Columns {
		out[i] = c.Name
		for _, f := range m.entity.Fields {
			if f.ColumnName() == c.Name {
				out[i] = f.Name
			}
		}
	}
	return out
}

// renamable tells whether a restore may give the field a new value: a field of a unique rule that is no reference, which
// would be a move that nobody decided, and not one that the runtime sets.
func (m *marking) renamable(f types.Field) bool {
	if f.Type == types.FieldTypeRef || f.FromCaller() || f.Computed {
		return false
	}
	return slices.ContainsFunc(m.rules, func(r postgresadapter.UniqueRule) bool {
		return slices.ContainsFunc(r.Columns, func(c postgresadapter.RuleColumn) bool { return c.Name == f.ColumnName() })
	})
}

// renderMarks writes Marks and WithUnique of the declaration of an entity whose rows can go to the trash or the archive
// (ST-SUP-RP10-LC71 to LC76), and nothing for any other entity.
func renderMarks(w *writer, e *entity, tenantKey string) {
	m := e.marks
	if m == nil {
		return
	}
	w.f("\t// The rows can go to the trash or the archive and back (ST-SUP-RP10-LC71).\n\tMarks: &command.Marks{\n")
	mark := func(at, by, not string, proved bool) string {
		if e.readOnly {
			return fmt.Sprintf("command.Mark{Not: %q}", not)
		}
		at, by = quote(at), quote(by)
		return fmt.Sprintf("command.Mark{\n\t\t\tSet: %q,\n\t\t\tClear: %q,\n\t\t\tNot: %q,\n\t\t\tProved: %t,\n\t\t}",
			m.set(tenantKey, at+" = now(), "+by+" = $4", at+" IS NULL"), m.set(tenantKey, at+" = NULL, "+by+" = NULL", at+" IS NOT NULL"), not, proved)
	}
	if m.entity.Trash != nil {
		w.f("\t\tTrash: &command.Trash{Mark: %s,\n", mark(types.TrashedAtColumn, types.TrashedByColumn, m.notTrashed(), m.trashProved))
		if !e.readOnly {
			if m.keep > 0 {
				w.f("\t\t\t// keep_for %s: the job trash-purge deletes the row after it (ST-SUP-RP10-LC76).\n\t\t\tKeepFor: %d * time.Hour,\n\t\t\tDue: %q,\n", m.entity.Trash.KeepFor, int(m.keep/time.Hour), m.due(tenantKey))
			}
			if m.under {
				set, taken, clear := m.below(tenantKey)
				w.f("\t\t\tBelow: &command.TrashBelow{\n\t\t\t\tSet: %q,\n\t\t\t\tTaken: %q,\n\t\t\t\tClear: %q,\n\t\t\t},\n", set, taken, clear)
			}
		}
		w.f("\t\t},\n")
	}
	if m.entity.Archive {
		w.f("\t\tArchive: &command.Archive{Mark: %s},\n", mark(types.ArchivedAtColumn, types.ArchivedByColumn, m.notArchived(), m.archiveProved))
	}
	if !e.readOnly {
		w.f("\t\tOf: %q,\n", m.of(tenantKey))
	}
	w.f("\t},\n")
	if m.entity.Trash == nil || e.readOnly {
		return
	}
	w.f("\tWithUnique: func(before, after %s) %s {\n", e.goName, e.goName)
	for _, f := range e.fields {
		if m.renamable(f.decl) {
			w.f("\t\tbefore.%s = after.%s\n", f.goName, f.goName)
		}
	}
	w.f("\t\treturn before\n\t},\n")
}

// MarksOf gives the statement that reads the marks of rows of the entity (command.Marks.Of), or empty for an entity with
// no mark. A generator outside this package gives it to the Resource of a command on a row of the entity.
func (r Relations) MarksOf(entity, tenantKey string) string { return r.marks[entity].of(tenantKey) }

// MarksOf is Relations.MarksOf for the wiring, which has the entity alone.
func MarksOf(e types.Entity, tenantKey string) string {
	if !e.Marked() {
		return ""
	}
	return (&marking{entity: e}).of(tenantKey)
}

// marksOf gives the statement that reads the marks of the rows of an entity which a reference names: of the entity itself,
// or, for a child entity, whose rows have the marks of the row that they are in, one that goes on from the row to that one
// (command.Reference.Marks).
func (r Relations) marksOf(to types.Entity, byName map[string]types.Entity, tenantKey string) string {
	if to.ResourceType != "" {
		return r.marks[to.Name].of(tenantKey)
	}
	var in *types.Field
	for i, f := range to.Fields {
		// A child entity has a required reference to the entity that decides its rows.
		if f.Type == types.FieldTypeRef && r.marks[f.To] != nil && (in == nil || in.Optional && !f.Optional) {
			in = &to.Fields[i]
		}
	}
	if in == nil {
		return ""
	}
	const ids = "ANY($2::text[]::uuid[])"
	rows := fmt.Sprintf(`FROM public.%s AS c WHERE c.%s = $1 AND c."id" = %s`, quote(TableName(to.Name)), quote(tenantKey), ids)
	column := "c." + quote(in.ColumnName())
	of := strings.ReplaceAll(r.marks[in.To].of(tenantKey), ids, fmt.Sprintf("ANY(ARRAY(SELECT %s %s))", column, rows))
	return of + fmt.Sprintf(` UNION ALL SELECT c."id"::text, %s::text, false, NULL::timestamptz, NULL::timestamptz %s`, column, rows)
}

// rowsIn gives the statement that reads the rows of the child entity e that are in one row of to, which has a trash, by the
// field f (command.Reference.Rows), or empty: also for an entity whose rows are in a row of another entity too.
func (r Relations) rowsIn(e types.Entity, f types.Field, to types.Entity, tenantKey string) string {
	if to.ResourceType == "" || to.Trash == nil || !e.OneParent(r.entities) || types.FollowsRow(e) {
		return ""
	}
	return fmt.Sprintf(`SELECT "id"::text FROM public.%s WHERE %s = $1 AND %s = $2::uuid ORDER BY "id" LIMIT $3`, quote(TableName(e.Name)), quote(tenantKey), quote(f.ColumnName()))
}
