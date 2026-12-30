package postgresadapter

import (
	"bytes"
	_ "embed"
	"fmt"
	"go/format"
	"path"
	"reflect"
	"slices"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The marks of the rows of an entity with trash or archive, and the schema steps that give them to a table with rows and
// take them away (ST-SUP-RC01-OC60). A mark is the time and the subject ID of who set it, in two nullable columns. A row
// in the trash is not there for anybody, so each unique index of a declared rule holds only the live rows, and a
// sum_limit counts only them:
//
//   - The unique index of the live rows has a name of its own, <name>_live, beside <table>_<columns>_key and the name of
//     an invariant, which are the indexes of each row. So the step of a trash builds the one while the other holds, the
//     contract step drops the other, and no step renames an index.
//   - A trash at expand adds the columns, the CHECK of them and the function of a sum_limit in its own migration, and
//     builds each index CONCURRENTLY. The release before knows no mark, so its rows are live and both indexes hold them.
//     While the index of each row is there, a value of a row in the trash stays taken; it is never there twice. The
//     contract step drops that index when no release before runs. An archive has no contract step.
//   - An untrash and an unarchive at expand lock the table, count the rows with the mark, refuse with the count while
//     there is one, and add a CHECK that no row has the mark, all in one transaction, so no release can mark a row after
//     the count. Then the unique indexes of each row are built, and those of the live rows, which hold the same rows
//     now, are dropped. The contract step counts again and drops the columns when no release before runs.

// markModel is what the marks of an entity add to its table: the marks that it declares, and under for the column
// trashed_under of a tree whose trash reaches the rows below a row (types.Entity.TrashReachesBelow), with the rule that
// needs it as reason.
type markModel struct {
	trash, archive, under bool
	reason                string
}

// marksOf gives the marks of the entity in the shape ctx.
func marksOf(ctx gen.Context, entity types.Entity) markModel {
	reason, under := entity.TrashReachesBelow(ctx.Invariants, ctx.Collections...)
	return markModel{trash: entity.Trash != nil, archive: entity.Archive, under: under, reason: reason}
}

// only gives the part of the marks that the change of a mark gives or takes away.
func (m markModel) only(mark types.Operation) markModel {
	if mark == types.OpArchive {
		return markModel{archive: m.archive}
	}
	return markModel{trash: m.trash, under: m.under, reason: m.reason}
}

// names gives the columns of the marks, in their order.
func (m markModel) names() []string {
	names := types.Entity{Archive: m.archive}.MarkColumns()
	if m.trash {
		names = append(types.Entity{Trash: &types.Trash{}}.MarkColumns(), names...)
	}
	if m.under {
		names = append(names, types.TrashedUnderColumn)
	}
	return names
}

// columns gives the columns of the marks: each nullable and with no default, so a table with rows takes them with no
// rewrite and the release before writes rows with no mark.
func (m markModel) columns() []columnModel {
	var columns []columnModel
	for _, name := range m.names() {
		typ := "text"
		switch name {
		case types.TrashedAtColumn, types.ArchivedAtColumn:
			typ = "timestamp with time zone"
		case types.TrashedUnderColumn:
			typ = "uuid"
		}
		columns = append(columns, columnModel{name: name, typ: typ})
	}
	return columns
}

// pairs gives the column of the time and the column of the subject of each mark.
func (m markModel) pairs() [][2]string {
	var pairs [][2]string
	if m.trash {
		pairs = append(pairs, [2]string{types.TrashedAtColumn, types.TrashedByColumn})
	}
	if m.archive {
		pairs = append(pairs, [2]string{types.ArchivedAtColumn, types.ArchivedByColumn})
	}
	return pairs
}

// checks gives the CHECK of each mark: its time and its subject are both set or both empty.
func (m markModel) checks(table string) []checkModel {
	var checks []checkModel
	for _, p := range m.pairs() {
		checks = append(checks, checkModel{name: sqlName(table, p[0], "check"),
			expression: "(" + sqlIdentifier(p[0]) + " IS NULL) = (" + sqlIdentifier(p[1]) + " IS NULL)",
			definition: "CHECK (((" + p[0] + " IS NULL) = (" + p[1] + " IS NULL)))"})
	}
	return checks
}

// unmarked gives the CHECK that no row has one of the marks, which an untrash and an unarchive add at expand and the
// contract step drops with the columns.
func (m markModel) unmarked(table string) checkModel {
	columns := []string{types.ArchivedAtColumn}
	if m.trash {
		columns[0] = types.TrashedAtColumn
	}
	if m.under {
		columns = append(columns, types.TrashedUnderColumn)
	}
	sql, terms := nullTerms(columns)
	return checkModel{name: sqlName(table, columns[0], "unmarked"), expression: strings.Join(sql, " AND "), definition: "CHECK (" + joinTerms(terms) + ")"}
}

// live gives the terms of the condition that a row is not in the trash and not below a row in it, as a migration writes
// them with alias before each column, and as pg_get_expr writes them with none; none for an entity with no trash.
func (m markModel) live(alias string) ([]string, []string) {
	if !m.trash {
		return nil, nil
	}
	columns := []string{types.TrashedAtColumn}
	if m.under {
		columns = append(columns, types.TrashedUnderColumn)
	}
	sql, terms := nullTerms(columns)
	for i := range sql {
		sql[i] = alias + sql[i]
	}
	return sql, terms
}

// nullTerms gives a test of IS NULL for each column, as a migration writes it and as pg_get_expr does.
func nullTerms(columns []string) (sql, terms []string) {
	for _, column := range columns {
		sql = append(sql, sqlIdentifier(column)+" IS NULL")
		terms = append(terms, "("+deparsedName(column)+" IS NULL)")
	}
	return sql, terms
}

// joinTerms joins the terms of a condition as pg_get_expr writes them: one term as it is, and more in one pair of
// parentheses with AND between them.
func joinTerms(terms []string) string {
	if len(terms) < 2 {
		return strings.Join(terms, "")
	}
	return "(" + strings.Join(terms, " AND ") + ")"
}

// liveName gives the name of the unique index of the live rows in place of the index name of each row.
func liveName(name string) string { return sqlName(strings.TrimSuffix(name, "_key"), "live") }

// markedIndex is an index of the rows with a mark: its column after the tenant column, before the key.
type markedIndex struct{ table, column string }

// markedIndexes gives the indexes of the marked rows of the table: for each mark one of its time and the key, which gives
// a list of the marked rows by the time of the mark, forwards or backwards, and the rows of the trash whose time has
// ended; and for trashed_under one that gives the rows below a row in the trash.
func markedIndexes(table tableModel, marks markModel) []markedIndex {
	var indexes []markedIndex
	for _, p := range marks.pairs() {
		indexes = append(indexes, markedIndex{table.name, p[0]})
	}
	if marks.under {
		indexes = append(indexes, markedIndex{table.name, types.TrashedUnderColumn})
	}
	return indexes
}

func (i markedIndex) name() string { return sqlName(i.table, i.column, "marked") }

// keys gives the key columns. As in the tree index, the tenant column has no COLLATE, because the statements and the
// tenant policy compare it in the default collation.
func (i markedIndex) keys(table tableModel) []string {
	return append(append([]string{}, table.lead...), i.column, keyColumn)
}

func (i markedIndex) predicate() string { return "(" + i.column + " IS NOT NULL)" }

func (i markedIndex) sql(table tableModel) string {
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s) WHERE %s IS NOT NULL;\n", sqlIdentifier(i.name()), sqlIdentifier(i.table),
		strings.Join(quoted(i.keys(table)), ", "), sqlIdentifier(i.column))
}

func (i markedIndex) definition(table tableModel) string {
	return "CREATE INDEX " + deparsedName(i.name()) + " ON public." + deparsedName(i.table) + " USING btree (" + deparsedList(i.keys(table)) + ") WHERE " + i.predicate()
}

// step gives the build of the index on a table with rows.
func (i markedIndex) step(table tableModel) stepIndex {
	return stepIndex{name: "public." + sqlIdentifier(i.name()), statement: concurrently(i.sql(table)), definition: i.definition(table)}
}

// uniqueIndex is one unique index of a table: its name, its key columns after the tenant column, and its condition as
// pg_get_expr writes it.
type uniqueIndex struct {
	name      string
	columns   []string
	predicate string
}

// ruleIndexes gives the unique index of each declared unique rule of the table, of its fields, its groups, its upsert keys
// and its invariants, with its build on a table with rows. The key that a foreign key refers to is no rule: it holds
// each row, with trash too (uniqueLive).
func ruleIndexes(table tableModel) ([]uniqueIndex, []stepIndex) {
	var indexes []uniqueIndex
	var steps []stepIndex
	add := func(name, statement, definition string, columns []string, predicate string) {
		indexes = append(indexes, uniqueIndex{name, columns, predicate})
		steps = append(steps, stepIndex{name: "public." + sqlIdentifier(name), statement: concurrently(statement), definition: definition})
	}
	for _, columns := range table.unique {
		if !slices.Contains(columns, keyColumn) {
			name, _, predicate := uniqueLive(table, columns)
			add(name, uniqueIndexSQL(table, columns), uniqueIndexDefinition(table, columns), columns, predicate)
		}
	}
	for _, m := range table.invariants {
		if m.kind == invariantUnique {
			add(m.index, m.sql(table), m.definition(table), m.columns, m.predicate)
		}
	}
	return indexes, steps
}

// uniqueLive gives the name of the unique index of the table over columns and its condition, as the migration writes it
// and as pg_get_expr does, or empty: with trash only the live rows are in it, except in the key that a within foreign
// key refers to, which holds the key id and must stay on each row.
func uniqueLive(table tableModel, columns []string) (name, where, predicate string) {
	name = uniqueName(table.name, columns)
	if !table.marks.trash || slices.Contains(columns, keyColumn) {
		return name, "", ""
	}
	sql, terms := table.marks.live("")
	return liveName(name), strings.Join(sql, " AND "), joinTerms(terms)
}

// markedField gives a fault for a field of the entity that takes the name of a column that its marks add.
func markedField(entity types.Entity, marks markModel) error {
	for _, field := range entity.Fields {
		if slices.Contains(marks.names(), field.ColumnName()) {
			return fmt.Errorf("entity %s: the field %s takes the name of a column that trash or archive adds to its table; give it another name", entity.Name, field.Name)
		}
	}
	return nil
}

// openMark is a change of a mark at expand, in the table that it leaves until its contract step: for a trash, whole, the
// unique indexes of each row; for an untrash and an unarchive, leaving, the marks whose columns and indexes are there.
type openMark struct {
	whole   []uniqueIndex
	leaving markModel
}

// withOpenMark gives the models after a step with what the change of a mark leaves until its contract step, from the
// models earlier, before its expand step.
func withOpenMark(models, earlier []tableModel, change types.SchemaChange) ([]tableModel, error) {
	name := tableName(change.Entity)
	old, ok := findTable(earlier, name)
	at := slices.IndexFunc(models, func(t tableModel) bool { return t.name == name })
	if !ok || at < 0 {
		return nil, fmt.Errorf("the %s names the entity %s, whose table is not there", change.Kind, change.Entity)
	}
	mark, gives, _ := change.Mark()
	out := slices.Clone(models)
	table := out[at]
	if gives {
		table.open.whole, _ = ruleIndexes(old)
	} else {
		leaving := old.marks.only(mark)
		table.open.leaving.trash = table.open.leaving.trash || leaving.trash
		table.open.leaving.archive = table.open.leaving.archive || leaving.archive
		table.open.leaving.under = table.open.leaving.under || leaving.under
		table.columns = append(slices.Clone(table.columns), leaving.columns()...)
		table.checks = append(append(slices.Clone(table.checks), leaving.checks(name)...), leaving.unmarked(name))
	}
	out[at] = table
	return out, nil
}

// markSteps gives the migrations of the step of the change of a mark at the position of the schema history, from the
// models before and after it; expand is the expand migration of the change for a contract step. It refuses a step that
// changes more than the marks of its table.
func markSteps(ctx gen.Context, position int, before, after []tableModel, change types.SchemaChange, phase, expand string) ([]schemaStep, error) {
	name := tableName(change.Entity)
	old, okOld := findTable(before, name)
	next, okNext := findTable(after, name)
	if !okOld || !okNext {
		return nil, fmt.Errorf("the %s names the entity %s, whose table is not there", change.Kind, change.Entity)
	}
	if len(before) != len(after) || slices.ContainsFunc(before, func(t tableModel) bool {
		other, ok := findTable(after, t.name)
		return t.name != name && (!ok || !reflect.DeepEqual(other, t))
	}) {
		return nil, fmt.Errorf("the %s of %s changes another table", change.Kind, change.Entity)
	}
	if !reflect.DeepEqual(unmarkedTable(old), unmarkedTable(next)) {
		return nil, fmt.Errorf("the %s of %s changes more of its table than the marks", change.Kind, change.Entity)
	}
	mark, gives, _ := change.Mark()
	step := &markStep{change: change.ID, table: name, secured: old.owned}
	migration := schemaStep{Name: StepMigrationName(position, change.ID, phase), Change: change, Phase: phase, Mark: step}
	table := "public." + sqlIdentifier(name)
	if phase == "contract" {
		step.expand = expand
		if gives {
			step.needs = "the unique indexes that hold each row"
			var body strings.Builder
			for _, index := range old.open.whole {
				fmt.Fprintf(&body, "DROP INDEX IF EXISTS public.%s;\n", sqlIdentifier(index.name))
			}
			migration.Body = body.String()
			return []schemaStep{migration}, nil
		}
		leaving := old.open.leaving.only(mark)
		step.needs, step.columns = "the columns of the mark", leaving.waits()
		drops := leaving.names()
		for i := range drops {
			drops[i] = "DROP COLUMN IF EXISTS " + sqlIdentifier(drops[i])
		}
		// PostgreSQL drops the CHECKs of the columns and the indexes with one of them in the key or the condition.
		migration.Body = fmt.Sprintf("ALTER TABLE %s %s;\n", table, strings.Join(drops, ", "))
		return []schemaStep{migration}, nil
	}

	var body, drops strings.Builder
	var indexes []stepIndex
	var checks []checkModel
	if gives {
		marks := next.marks.only(mark)
		for _, column := range marks.columns() {
			fmt.Fprintf(&body, "ALTER TABLE %s ADD COLUMN %s;\n", table, columnSQL(column))
		}
		checks = marks.checks(name)
		for _, index := range markedIndexes(next, marks) {
			indexes = append(indexes, index.step(next))
		}
		// Nothing of the step waits for rows: it is a plain migration.
		migration.Mark = nil
	} else {
		leaving := old.marks.only(mark)
		step.columns = leaving.waits()
		checks = []checkModel{leaving.unmarked(name)}
	}
	validates := make([]validation, len(checks))
	for i, check := range checks {
		fmt.Fprintf(&body, "ALTER TABLE %s ADD CONSTRAINT %s CHECK (%s) NOT VALID;\n", table, sqlIdentifier(check.name), check.expression)
		validates[i] = validation{table: table, schema: "public", tableName: name, name: check.name}
	}
	if mark == types.OpTrash {
		_, builds := ruleIndexes(next)
		indexes = append(indexes, builds...)
		body.WriteString(sumLimitChange(old, next))
		if !gives {
			// The indexes of the live rows hold the rows that the new ones hold, because no row can have the mark any more.
			live, _ := ruleIndexes(old)
			for _, index := range live {
				fmt.Fprintf(&drops, "DROP INDEX IF EXISTS public.%s;\n", sqlIdentifier(index.name))
			}
		}
	}
	if change.Kind != "archive" {
		// The contract step refuses while a release before the expand step reports itself (ST-SUP-RP09-LC14).
		runtime, _, err := serviceRoles(ctx)
		if err != nil {
			return nil, fmt.Errorf("a change of the kind %s needs the release reports of the tenancy component: %w", change.Kind, err)
		}
		fmt.Fprintf(&body, releasesText, sqlIdentifier(runtime))
	}
	if len(indexes) > maxStepIndexes {
		return nil, fmt.Errorf("the step builds %d indexes; at most %d are allowed", len(indexes), maxStepIndexes)
	}
	migration.Body = body.String()
	steps := []schemaStep{migration}
	for n, index := range indexes {
		steps = append(steps, schemaStep{Name: IndexMigrationName(migration.Name, n+1), Change: change, Phase: phase, Body: index.statement, Index: index.name, Definition: index.definition})
	}
	if drops.Len() > 0 {
		steps = append(steps, schemaStep{Name: KeysMigrationName(migration.Name), Change: change, Phase: phase, Body: drops.String()})
	}
	return append(steps, schemaStep{Name: ValidateMigrationName(migration.Name), Change: change, Phase: phase, Body: validateBody(validates), Validate: true, Validations: validates}), nil
}

// waits gives the columns of the marks that no row may have set before they go.
func (m markModel) waits() []string {
	var columns []string
	for _, p := range m.pairs() {
		columns = append(columns, p[0])
	}
	if m.under {
		columns = append(columns, types.TrashedUnderColumn)
	}
	return columns
}

// unmarkedTable gives the table with no mark, to compare what a step changes besides the marks.
func unmarkedTable(table tableModel) tableModel {
	marks := markModel{trash: true, archive: true, under: true}
	names := marks.names()
	table.columns = slices.DeleteFunc(slices.Clone(table.columns), func(c columnModel) bool { return slices.Contains(names, c.name) })
	checks := marks.checks(table.name)
	for _, m := range []markModel{{trash: true}, {archive: true}} {
		checks = append(checks, m.unmarked(table.name))
	}
	table.checks = slices.DeleteFunc(slices.Clone(table.checks), func(c checkModel) bool {
		return slices.ContainsFunc(checks, func(m checkModel) bool { return m.name == c.name })
	})
	table.marks, table.open = markModel{}, openMark{}
	table.invariants = slices.Clone(table.invariants)
	for i := range table.invariants {
		m := &table.invariants[i]
		m.index, m.predicate, m.where, m.function, m.restore = "", "", "", "", ""
	}
	return normalized(table)
}

// sameReach refuses a step, other than the change of a mark, after which the trash of a table that is there reaches the
// rows below a row, or no longer does: the rows below a row that is in the trash now would keep their values, or the
// indexes of the live rows would need another condition, and no step carries that out.
func sameReach(before, after []tableModel) error {
	for _, old := range before {
		next, ok := findTable(after, old.name)
		if !ok || !old.marks.trash || !next.marks.trash || old.marks.under == next.marks.under {
			continue
		}
		reason := old.marks.reason + next.marks.reason
		return fmt.Errorf(" changes how far the trash of %s reaches: %s is wider than one parent of its tree, so the trash of a row must also mark the rows below it, and a table that has the trash already cannot change that; take the trash off by a change of the kind untrash first, and give it back by a change of the kind trash after this change", old.entity, reason)
	}
	return nil
}

// markStep is what a migration of an untrash or an unarchive, and of the contract step of a trash, checks in its
// transaction (MarkStep of mark_steps.go).
type markStep struct {
	change, table, expand, needs string
	columns                      []string
	secured                      bool
}

//go:embed mark_steps.go.tmpl
var markStepsSource string

// markedTables gives the tables of ctx with a mark, one entry for each mark, for mark_steps.go.
func markedTables(ctx gen.Context) []markedTable {
	var tables []markedTable
	for _, entity := range ctx.Entities {
		if entity.Trash != nil {
			tables = append(tables, markedTable{tableName(entity.Name), types.TrashedAtColumn, "the trash"})
		}
		if entity.Archive {
			tables = append(tables, markedTable{tableName(entity.Name), types.ArchivedAtColumn, "the archive"})
		}
	}
	return tables
}

type markedTable struct{ Table, Column, Place string }

// generateMarkSteps gives mark_steps.go, the check of the steps that wait for the marked rows or for the release before
// and the count of the marked rows in a refusal, and false when the service has neither such a step nor a mark, so it
// keeps its files.
func generateMarkSteps(ctx gen.Context, steps []schemaStep) (gen.File, bool, error) {
	ns := ctx.OutputNamespace
	data := struct {
		Package, Tenant string
		Steps           bool
		Tables          []markedTable
	}{path.Base(ns), "", slices.ContainsFunc(steps, func(s schemaStep) bool { return s.Mark != nil }), markedTables(ctx)}
	if key := tenantColumn(ctx); key != "" {
		data.Tenant = sqlIdentifier(key)
	}
	if !data.Steps && len(data.Tables) == 0 {
		return gen.File{}, false, nil
	}
	t, err := template.New("mark-steps").Parse(markStepsSource)
	if err != nil {
		return gen.File{}, false, err
	}
	var output bytes.Buffer
	if err := t.Execute(&output, data); err != nil {
		return gen.File{}, false, err
	}
	code, err := format.Source(output.Bytes())
	if err != nil {
		return gen.File{}, false, fmt.Errorf("formatting mark_steps.go: %w", err)
	}
	return gen.File{Path: path.Join(ns, "mark_steps.go"), Content: code}, true, nil
}

// UniqueRule is one unique rule of a table as a statement tests it: its columns after the tenant column, and its own
// condition as a migration writes it, without the condition on the marks, or empty.
type UniqueRule struct {
	Columns []RuleColumn
	Where   string
}

// RuleColumn is a column of a unique rule, not quoted. Text tells that its index is in the C collation.
type RuleColumn struct {
	Name string
	Text bool
}

// UniqueRules gives the unique rules of the table of each entity with trash, by the name of the entity, from which the
// command generator writes the check that a restore finds no value taken (ST-SUP-RP10-LC74). The key that a foreign key
// refers to is no rule.
func UniqueRules(ctx gen.Context) (map[string][]UniqueRule, error) {
	tables, err := tableModels(ctx)
	if err != nil {
		return nil, err
	}
	out := map[string][]UniqueRule{}
	for _, table := range tables {
		if !table.marks.trash {
			continue
		}
		text := map[string]bool{}
		for _, c := range table.columns {
			text[c.name] = c.typ == "text"
		}
		add := func(names []string, where string) {
			rule := UniqueRule{Where: where}
			for _, name := range names {
				rule.Columns = append(rule.Columns, RuleColumn{name, text[name]})
			}
			out[table.entity] = append(out[table.entity], rule)
		}
		for _, columns := range table.unique {
			if !slices.Contains(columns, keyColumn) {
				add(columns, "")
			}
		}
		for _, m := range table.invariants {
			if m.kind == invariantUnique {
				add(m.columns, m.own)
			}
		}
	}
	return out, nil
}
