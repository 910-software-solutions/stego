package postgresadapter

import (
	"fmt"
	"go/format"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The declared invariants of the store (ST-DECL-EN17, ST-STD-TXN-R17). From postgres-adapter 6.41.0 the adapter emits
// a declared invariant of the kind unique as a partial unique index (ST-SUP-RC01-OC17) and one of the kind sum_limit
// as a constraint trigger that locks the parent row (ST-SUP-RC01-OC19), each named by the invariant, in the migration
// of the table of its entity and in the schema manifest, so the schema check of the service runtime takes them. It
// refuses every other kind, naming the invariant and the slot the rule belongs in (ST-SUP-RC01-OC20): no_overlap
// stays refused, because the schema check of the runtime library takes no exclusion index over the range of two
// fields on a table with row-level security (decided in SUP-1 run 20; a follow-up of the runtime).

// Kinds of a declared invariant that the adapter emits.
const (
	invariantUnique   = "unique"
	invariantSumLimit = "sum_limit"
)

// invariantModel is one declared invariant as the table of its entity holds it: a partial unique index (unique) or
// a trigger function with its constraint trigger (sum_limit).
type invariantModel struct {
	name, kind string
	// columns are the columns of the unique index after the tenant column, and predicate and where its condition
	// as pg_get_expr writes it and as the migration writes it.
	columns          []string
	predicate, where string
	// own is where without the condition on the marks.
	own string
	// index is the name of the unique index: the name of the invariant, or liveName of it with trash (ST-SUP-RC01-OC60).
	index string
	// function is the source of the trigger function of a sum_limit, which the manifest names whole, and restore the one
	// of its restore trigger, or empty (sumLimitRestore).
	function, restore string
	// field is the declared field that a sum_limit sums, which a refusal of the command names, and parent the entity
	// that holds its limit; parentTable is the table of parent, on which a second constraint trigger runs the
	// function when a row of it changes (security review of PR #75, M1).
	field, parent, parentTable string
}

// whereTermForm is one term of the where of a declared invariant, the form that checking holds it to
// (ST-DECL-INV30): a field, an operator and a literal. A whole number has its one canonical form, with no leading
// zero and no -0, which is the text that pg_get_expr gives back for the predicate of the index (security review of
// PR #75, L2).
var whereTermForm = regexp.MustCompile(`^([a-z][a-z0-9_]{0,62}) *(=|<>|!=) *(true|false|0|-?[1-9][0-9]{0,17}|'[A-Za-z0-9 _.:-]{0,255}')$`)

// changedByStep refuses a declared invariant over an entity that a schema change of the declaration changes: the
// adapter emits an invariant in the migration of the first release of its table only, and a step that adds the
// table, or changes a field, would need its own form of the index or the trigger. A unique invariant that a unique
// change names is emitted by the contract step of that change (ST-SUP-RC01-OC35): the change itself, and each other
// change of the entity whose steps all come before the first step of that change, are no refusal; a change of the
// entity with a step at or after it is.
func changedByStep(ctx gen.Context, invariant string, entities ...string) error {
	first := map[string]int{}
	last := map[string]int{}
	for i, step := range ctx.SchemaHistory {
		if _, seen := first[step.Change]; !seen {
			first[step.Change] = i
		}
		last[step.Change] = i
	}
	var unique *types.SchemaChange
	for i, change := range ctx.SchemaChanges {
		if change.Field == invariant && change.UniqueOfInvariant(ctx.Entities, ctx.Invariants) {
			unique = &ctx.SchemaChanges[i]
		}
	}
	for _, change := range ctx.SchemaChanges {
		if change.Entity == "" || !slices.Contains(entities, change.Entity) {
			continue
		}
		if _, _, marks := change.Mark(); marks {
			// The step of a mark builds the index of the invariant again, or gives the trigger its function
			// (ST-SUP-RC01-OC60).
			continue
		}
		if unique != nil {
			at, stepped := first[unique.ID]
			if change.ID == unique.ID || (stepped && last[change.ID] < at) {
				continue
			}
			return fmt.Errorf("the schema change %s changes %s at or after the first step of the unique change %s of the invariant, and a unique change of an invariant over an entity that a later schema change changes is not carried out yet; declare %s in a later release, after the contract step of %s",
				change.ID, change.Entity, unique.ID, change.ID, unique.ID)
		}
		return fmt.Errorf("the schema change %s changes %s, and an invariant over an entity that a schema change changes is not emitted yet; declare the invariant in a release with no change of %s, or make it unique by a unique change that names it (ST-SUP-RC01-OC35)",
			change.ID, change.Entity, change.Entity)
	}
	return nil
}

// openUnique tells whether the invariant is named by a unique change whose contract step the schema history does not
// hold: its unique index is not there yet, so the tables and the schema manifest of the release leave it out
// (ST-SUP-RC01-OC35).
func openUnique(ctx gen.Context, invariant string) bool {
	for _, change := range ctx.SchemaChanges {
		if change.Field != invariant || !change.UniqueOfInvariant(ctx.Entities, ctx.Invariants) {
			continue
		}
		return !slices.ContainsFunc(ctx.SchemaHistory, func(s types.SchemaStep) bool { return s.Change == change.ID && s.Phase == "contract" })
	}
	return false
}

// sql gives the statements of the invariant after the CREATE TABLE of table.
func (m invariantModel) sql(table tableModel) string {
	switch m.kind {
	case invariantUnique:
		// Each text column of the key takes the C collation, as the key of each unique index does (uniqueKeySQL).
		statement := fmt.Sprintf("CREATE UNIQUE INDEX %s ON public.%s (%s)", sqlIdentifier(m.index), sqlIdentifier(table.name),
			uniqueKeySQL(table, append(append([]string{}, table.lead...), m.columns...), false))
		if m.where != "" {
			statement += " WHERE " + m.where
		}
		return statement + ";\n"
	case invariantSumLimit:
		// The second trigger runs the function on a change of the parent row, so a limit is never lowered under the
		// sum of its children (security review of PR #75, M1). The parent table comes before the table of the child,
		// which refers to it.
		return m.functionSQL("CREATE") + fmt.Sprintf("CREATE CONSTRAINT TRIGGER %s AFTER INSERT OR UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.%s();\n"+
			"CREATE CONSTRAINT TRIGGER %s AFTER UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.%s();\n",
			sqlIdentifier(m.name), sqlIdentifier(table.name), sqlIdentifier(m.name),
			sqlIdentifier(m.name), sqlIdentifier(m.parentTable), sqlIdentifier(m.name)) + m.restoreSQL(table)
	}
	return ""
}

// triggerFunctionSQL gives the statement of a trigger function of a sum_limit; create is CREATE or CREATE OR REPLACE.
func triggerFunctionSQL(create, name, source string) string {
	return fmt.Sprintf("%s FUNCTION public.%s() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $stego$%s$stego$;\n",
		create, sqlIdentifier(name), source)
}

// functionSQL gives the statement of the trigger function of a sum_limit.
func (m invariantModel) functionSQL(create string) string {
	return triggerFunctionSQL(create, m.name, m.function)
}

// restoreName gives the name of the restore trigger of a sum_limit and of its function.
func (m invariantModel) restoreName() string { return sqlName(m.name, "restore") }

// restoreSQL gives the restore trigger of a sum_limit on table with its function, or nothing for a sum_limit with none.
func (m invariantModel) restoreSQL(table tableModel) string {
	if m.restore == "" {
		return ""
	}
	name := sqlIdentifier(m.restoreName())
	return triggerFunctionSQL("CREATE", m.restoreName(), m.restore) + fmt.Sprintf("CREATE TRIGGER %s AFTER UPDATE ON public.%s REFERENCING OLD TABLE AS old_rows NEW TABLE AS new_rows FOR EACH STATEMENT EXECUTE FUNCTION public.%s();\n",
		name, sqlIdentifier(table.name), name)
}

// sumLimitChange gives the statements that give each sum_limit of the table old the functions and the restore trigger of
// the table next, when a change of the trash changes which rows count (ST-SUP-RC01-OC60). The triggers stay as they are.
func sumLimitChange(old, next tableModel) string {
	var out strings.Builder
	for _, m := range next.invariants {
		at := slices.IndexFunc(old.invariants, func(o invariantModel) bool { return o.name == m.name })
		if m.kind != invariantSumLimit || at < 0 {
			continue
		}
		before := old.invariants[at]
		if before.function != m.function {
			out.WriteString(m.functionSQL("CREATE OR REPLACE"))
		}
		if before.restore != "" && m.restore == "" {
			fmt.Fprintf(&out, "DROP TRIGGER %s ON public.%s;\nDROP FUNCTION public.%s();\n", sqlIdentifier(m.restoreName()), sqlIdentifier(next.name), sqlIdentifier(m.restoreName()))
		}
		if before.restore == "" {
			out.WriteString(m.restoreSQL(next))
		}
	}
	return out.String()
}

// definition gives the definition of the unique index of the invariant on table as pg_get_indexdef writes it.
func (m invariantModel) definition(table tableModel) string {
	definition := "CREATE UNIQUE INDEX " + deparsedName(m.index) + " ON public." + deparsedName(table.name) + " USING btree (" +
		uniqueKeySQL(table, append(append([]string{}, table.lead...), m.columns...), true) + ")"
	if m.predicate != "" {
		definition += " WHERE " + m.predicate
	}
	return definition
}

// invariantField finds the field of entity that an invariant names: by its declared name, which is the column, or by
// its API name.
func invariantField(entity types.Entity, name string) (types.Field, bool) {
	for _, f := range entity.Fields {
		if f.ColumnName() == name {
			return f, true
		}
	}
	for _, f := range entity.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return types.Field{}, false
}

// invariantModels gives the models of the declared invariants of ctx by the entity they are on, and refuses an
// invariant that the adapter does not emit (ST-SUP-RC01-OC20) or whose entity or fields it cannot emit it over. Each
// error names the invariant.
func invariantModels(ctx gen.Context, owned map[string]bool, key string) (map[string][]invariantModel, error) {
	if len(ctx.Invariants) == 0 {
		return nil, nil
	}
	byName, marks := map[string]types.Entity{}, map[string]markModel{}
	for _, entity := range ctx.Entities {
		byName[entity.Name], marks[entity.Name] = entity, marksOf(ctx, entity)
	}
	models := map[string][]invariantModel{}
	for _, invariant := range ctx.Invariants {
		model, entity, err := invariantModelOf(invariant, byName, marks, owned, key)
		if err == nil {
			err = changedByStep(ctx, invariant.Name, entity, model.parent)
		}
		if err != nil {
			return nil, fmt.Errorf("declared invariant %s: %w", invariant.Name, err)
		}
		if openUnique(ctx, invariant.Name) {
			continue
		}
		models[entity] = append(models[entity], model)
	}
	return models, nil
}

func invariantModelOf(invariant types.DeclaredInvariant, byName map[string]types.Entity, marks map[string]markModel, owned map[string]bool, key string) (invariantModel, string, error) {
	model := invariantModel{name: invariant.Name, kind: invariant.Kind}
	if invariant.Kind != invariantUnique && invariant.Kind != invariantSumLimit {
		return model, "", fmt.Errorf("the kind %s has no emission in the store; postgres-adapter emits unique and sum_limit, so state the rule as a slot binding at before_create and before_update of the collection of %s (ST-SUP-RC01-OC20)",
			invariant.Kind, invariant.On)
	}
	entityName, onField, _ := strings.Cut(invariant.On, ".")
	entity, ok := byName[entityName]
	if !ok {
		return model, "", fmt.Errorf("it is on %s, which is no entity with a table", invariant.On)
	}
	column := func(name string) (types.Field, error) {
		f, ok := invariantField(entity, name)
		switch {
		case !ok:
			return f, fmt.Errorf("%s has no field %s", entity.Name, name)
		case f.Secret():
			return f, fmt.Errorf("the field %s.%s is a secret, whose stored form is not its value", entity.Name, name)
		}
		return f, nil
	}
	if invariant.Kind == invariantUnique {
		if onField != "" {
			return model, "", fmt.Errorf("a unique invariant is on an entity, not on %s; its key is by", invariant.On)
		}
		for _, name := range invariant.By {
			f, err := column(name)
			if err != nil {
				return model, "", err
			}
			if slices.Contains(model.columns, f.ColumnName()) {
				return model, "", fmt.Errorf("by names %s twice", name)
			}
			if f.Optional || f.Computed {
				// A unique index takes two rows with NULL in a column of its key as distinct, so the invariant would not
				// hold for rows with no value; the schema check of the runtime library takes no index that treats nulls
				// as not distinct (security review of PR #75, L3).
				return model, "", fmt.Errorf("by names the field %s.%s, which may hold no value, and a unique index does not compare rows with no value; make %s required or leave it out of by",
					entity.Name, name, name)
			}
			model.columns = append(model.columns, f.ColumnName())
		}
		var where, predicate []string
		if invariant.Where != "" {
			var err error
			if where, predicate, err = invariantWhere(invariant.Where, column); err != nil {
				return model, "", err
			}
		}
		model.index = model.name
		model.own = strings.Join(where, " AND ")
		if live, terms := marks[entity.Name].live(""); len(live) > 0 {
			model.index, where, predicate = liveName(model.name), append(where, live...), append(predicate, terms...)
		}
		model.where, model.predicate = strings.Join(where, " AND "), joinTerms(predicate)
		return model, entity.Name, nil
	}
	// sum_limit: on is the entity and the field it sums; parent is the reference or the entity of the parent and the
	// field of its limit.
	if onField == "" {
		return model, "", fmt.Errorf("a sum_limit is on the entity and the field it sums, such as %s.amount", entity.Name)
	}
	summed, err := column(onField)
	if err != nil {
		return model, "", err
	}
	if !numericField(summed) {
		return model, "", fmt.Errorf("it sums %s.%s, which is not a number", entity.Name, onField)
	}
	if invariant.Where != "" || len(invariant.By) > 0 {
		return model, "", fmt.Errorf("a sum_limit takes no where and no by")
	}
	parentName, limitName, _ := strings.Cut(invariant.Parent, ".")
	ref, parent, err := parentReference(entity, parentName, byName)
	if err != nil {
		return model, "", err
	}
	// The trigger locks the parent row and sums the children of its tenant, so the parent is another entity that the
	// tenant owns as it owns the child: the runtime role reads a shared table and does not lock or write it, and a
	// shared limit would be one for every tenant while each tenant sums its own rows (security review of PR #75, M2).
	switch {
	case parent.Name == entity.Name:
		return model, "", fmt.Errorf("the parent %s is the entity %s itself; a sum_limit sums the children of another entity", parentName, entity.Name)
	case owned[entity.Name] != owned[parent.Name] || (key != "" && !owned[parent.Name]):
		return model, "", fmt.Errorf("the parent %s is %s and %s is %s; a sum_limit takes a parent that the tenant owns as it owns the child, because the trigger locks the parent row and sums the rows of one tenant",
			parent.Name, ownership(parent, key), entity.Name, ownership(entity, key))
	}
	limit, ok := invariantField(parent, limitName)
	switch {
	case !ok:
		return model, "", fmt.Errorf("the parent %s has no field %s", parent.Name, limitName)
	case limit.Secret() || !numericField(limit):
		return model, "", fmt.Errorf("the limit %s.%s is not a number", parent.Name, limitName)
	}
	model.field, model.parent, model.parentTable = summed.Name, parent.Name, tableName(parent.Name)
	sums := sumLimit{name: invariant.Name, child: tableName(entity.Name), parent: tableName(parent.Name), column: summed.ColumnName(), ref: ref.ColumnName(),
		limit: limit.ColumnName(), key: key, owned: owned[entity.Name], marks: marks[entity.Name]}
	model.function = sumLimitFunction(sums)
	if sums.marks.under {
		model.restore = sumLimitRestore(sums)
	}
	return model, entity.Name, nil
}

// ownership names how the tenant holds the rows of the entity, for a refusal: owned, shared or system, and with no
// tenant column the rows of the one tenant.
func ownership(entity types.Entity, key string) string {
	switch {
	case key == "":
		return "not owned by a tenant"
	case ownedEntity(entity):
		return "owned by the tenant"
	}
	return entity.Tenant
}

// numericField tells whether a field holds a number that a sum and a limit compare.
func numericField(f types.Field) bool {
	switch f.Type {
	case types.FieldTypeInt32, types.FieldTypeInt64, types.FieldTypeFloat, types.FieldTypeDouble:
		return true
	}
	return false
}

// parentReference finds the reference of entity to the parent of a sum_limit: the reference field of that name, or
// else the one reference to the entity of that name.
func parentReference(entity types.Entity, name string, byName map[string]types.Entity) (types.Field, types.Entity, error) {
	if f, ok := invariantField(entity, name); ok {
		if f.Type != types.FieldTypeRef || f.To == "" {
			return f, types.Entity{}, fmt.Errorf("the parent %s is a field of %s that is no reference", name, entity.Name)
		}
		parent, ok := byName[f.To]
		if !ok {
			return f, types.Entity{}, fmt.Errorf("the reference %s.%s is to %s, which is no entity with a table", entity.Name, name, f.To)
		}
		return f, parent, nil
	}
	var refs []types.Field
	for _, f := range entity.Fields {
		if f.Type == types.FieldTypeRef && strings.EqualFold(f.To, name) {
			refs = append(refs, f)
		}
	}
	switch {
	case len(refs) == 0:
		return types.Field{}, types.Entity{}, fmt.Errorf("the parent %s is no reference of %s and no entity it refers to", name, entity.Name)
	case len(refs) > 1:
		return types.Field{}, types.Entity{}, fmt.Errorf("%s refers to %s more than once; name the reference field as the parent", entity.Name, name)
	}
	parent, ok := byName[refs[0].To]
	if !ok {
		return refs[0], types.Entity{}, fmt.Errorf("the parent %s is no entity with a table", refs[0].To)
	}
	return refs[0], parent, nil
}

// sumLimitFunction gives the source of the trigger function of a sum_limit (ST-SUP-RC01-OC19), which runs on a write
// of a child and on a change of the parent row. On a child it first locks the parent row FOR NO KEY UPDATE, so two
// writers of children of one parent take turns, and then reads the sum of the children and the limit in a statement
// of its own: under READ COMMITTED each statement of the function takes a new snapshot, so the sum that it reads
// after the lock wait holds the children that the writer before committed. A fill that holds the parent from
// GetForUpdate takes no stronger lock with it and does not deadlock. On the parent, the UPDATE holds the row, so a
// writer of a child waits for it, and the function compares the new limit with the sum of the children, which it
// reads in a statement after the update (security review of PR #75, M1). A limit that is null limits nothing. In a
// transaction that is not READ COMMITTED a statement does not take a new snapshot, so the sum could miss a child that
// committed during the lock wait: the function then raises a serialization failure, which the runtime retries as a
// conflict (security review of PR #75, L1). The error names the invariant, the table and the column, never a value.
func sumLimitFunction(l sumLimit) string {
	newLimit := "NEW." + sqlIdentifier(l.limit)
	// A row in the trash does not count, so a write of it is checked when it comes back (ST-SUP-RC01-OC60). The rows below
	// a row that comes back do so in one statement, whose restore trigger checks each parent once (sumLimitRestore).
	skips := ""
	if l.marks.trash {
		skips = "  IF NEW." + sqlIdentifier(types.TrashedAtColumn) + " IS NOT NULL"
		if l.marks.under {
			skips += " OR NEW." + sqlIdentifier(types.TrashedUnderColumn) + " IS NOT NULL"
		}
		skips += " THEN\n    RETURN NULL;\n  END IF;\n"
	}
	if l.marks.under {
		skips += "  IF TG_OP = 'UPDATE' THEN\n    IF OLD." + sqlIdentifier(types.TrashedUnderColumn) + " IS NOT NULL THEN\n      RETURN NULL;\n    END IF;\n  END IF;\n"
	}
	return "\nBEGIN\n" +
		"  IF TG_TABLE_NAME = " + sqlString(l.parent) + " THEN\n" +
		"    IF " + newLimit + " IS NULL OR " + newLimit + " IS NOT DISTINCT FROM OLD." + sqlIdentifier(l.limit) + " THEN\n      RETURN NULL;\n    END IF;\n" +
		indent(l.readCommitted()) +
		"    IF " + l.sum("NEW.id") + " > " + newLimit + " THEN\n" +
		"  " + l.raise(l.parent, l.limit) +
		"    END IF;\n    RETURN NULL;\n  END IF;\n" +
		"  IF NEW." + sqlIdentifier(l.ref) + " IS NULL THEN\n    RETURN NULL;\n  END IF;\n" +
		skips +
		l.readCommitted() +
		l.check("NEW") +
		"  RETURN NULL;\nEND\n"
}

// sumLimitRestore gives the source of the restore trigger function of a sum_limit on a tree whose trash reaches the rows
// below a row (ST-SUP-RC01-OC60). A restore clears trashed_under of up to 100,000 rows in one statement. The trigger of
// each row would sum all children of its parent for each one, so the time would grow with the square of the rows. This
// trigger runs once for the statement and checks each parent of its rows once, in the order of the keys, with the lock
// and the snapshot of sumLimitFunction. It checks every row that counts after the statement, not only those that came
// back, so it needs no join of the two transition tables.
func sumLimitRestore(l sumLimit) string {
	columns := "n." + sqlIdentifier(l.ref)
	if l.owned {
		columns = "n." + sqlIdentifier(l.key) + ", " + columns
	}
	live, _ := l.marks.live("n.")
	return "\nDECLARE\n  child record;\nBEGIN\n" +
		"  IF NOT EXISTS (SELECT 1 FROM old_rows o WHERE o." + sqlIdentifier(types.TrashedUnderColumn) + " IS NOT NULL) THEN\n    RETURN NULL;\n  END IF;\n" +
		l.readCommitted() +
		"  FOR child IN SELECT DISTINCT " + columns + " FROM new_rows n WHERE n." + sqlIdentifier(l.ref) + " IS NOT NULL AND " + strings.Join(live, " AND ") + " ORDER BY " + columns + " LOOP\n" +
		indent(l.check("child")) +
		"  END LOOP;\n  RETURN NULL;\nEND\n"
}

// sumLimit is what the functions of a sum_limit name: the invariant, the tables of the child and of the parent, the
// summed column, the reference to the parent and the limit, the tenant column of owned tables, and the marks of the
// child, whose rows in the trash do not count.
type sumLimit struct {
	name, child, parent, column, ref, limit, key string
	owned                                        bool
	marks                                        markModel
}

// sum gives the sum of the children that count of the parent with the key id, in the tenant of the row that id names.
func (l sumLimit) sum(id string) string {
	where := "c." + sqlIdentifier(l.ref) + " = " + id
	if l.owned {
		row, _, _ := strings.Cut(id, ".")
		where = "c." + sqlIdentifier(l.key) + " = " + row + "." + sqlIdentifier(l.key) + " AND " + where
	}
	live, _ := l.marks.live("c.")
	return "(SELECT COALESCE(sum(c." + sqlIdentifier(l.column) + "), 0) FROM public." + sqlIdentifier(l.child) + " c WHERE " + strings.Join(append([]string{where}, live...), " AND ") + ")"
}

// check gives the statements that lock the parent of the child row and then compare the sum of its children with its
// limit.
func (l sumLimit) check(row string) string {
	parentKey := "p.id = " + row + "." + sqlIdentifier(l.ref)
	if l.owned {
		parentKey = "p." + sqlIdentifier(l.key) + " = " + row + "." + sqlIdentifier(l.key) + " AND " + parentKey
	}
	return "  PERFORM 1 FROM public." + sqlIdentifier(l.parent) + " p WHERE " + parentKey + " FOR NO KEY UPDATE;\n" +
		"  IF " + l.sum(row+"."+sqlIdentifier(l.ref)) + "\n" +
		"     > (SELECT p." + sqlIdentifier(l.limit) + " FROM public." + sqlIdentifier(l.parent) + " p WHERE " + parentKey + ") THEN\n" +
		l.raise(l.child, l.column) +
		"  END IF;\n"
}

// raise gives the statement that refuses the write, naming the invariant, the table and the column.
func (l sumLimit) raise(table, column string) string {
	message := fmt.Sprintf("the sum of %s.%s passes the limit %s.%s of the invariant %s", l.child, l.column, l.parent, l.limit, l.name)
	return "    RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = " + sqlString(l.name) + ", TABLE = " + sqlString(table) +
		", COLUMN = " + sqlString(column) + ", MESSAGE = " + sqlString(message) + ";\n"
}

// readCommitted gives the statement that refuses a transaction of another isolation level.
func (l sumLimit) readCommitted() string {
	return "  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN\n" +
		"    RAISE EXCEPTION USING ERRCODE = 'serialization_failure', CONSTRAINT = " + sqlString(l.name) + ", MESSAGE = " +
		sqlString("the invariant "+l.name+" sums its children under READ COMMITTED only") + ";\n  END IF;\n"
}

// indent puts two more spaces before each line of the statements.
func indent(statements string) string {
	return "  " + strings.ReplaceAll(strings.TrimSuffix(statements, "\n"), "\n", "\n  ") + "\n"
}

// invariantWhere gives the terms of the condition of a unique invariant as the migration writes them and as pg_get_expr writes the
// predicate of its index. Checking holds each term to field = value or field <> value (ST-DECL-INV30); the adapter
// takes a quoted text on a text or enum field, true or false on a bool field, and a whole number on an integer
// field, and refuses every other pairing, because a predicate whose text it cannot give is a schema check fault at
// each start.
func invariantWhere(where string, column func(string) (types.Field, error)) (sqlTerms, exprTerms []string, err error) {
	for _, term := range strings.Split(where, " and ") {
		match := whereTermForm.FindStringSubmatch(strings.TrimSpace(term))
		if match == nil {
			return nil, nil, fmt.Errorf("the condition %q is not of the form field = value", term)
		}
		f, err := column(match[1])
		if err != nil {
			return nil, nil, err
		}
		op, literal := match[2], match[3]
		if op == "!=" {
			op = "<>"
		}
		typ, err := columnType(f)
		if err != nil {
			return nil, nil, err
		}
		name := f.ColumnName()
		ref := deparsedName(name)
		var expr string
		switch {
		case strings.HasPrefix(literal, "'") && (f.Type == types.FieldTypeString || f.Type == types.FieldTypeEnum):
			if typ != "text" {
				ref = "(" + ref + ")::text"
			}
			expr = "(" + ref + " " + op + " " + literal + "::text)"
		case (literal == "true" || literal == "false") && f.Type == types.FieldTypeBool:
			expr = "(" + ref + " " + op + " " + literal + ")"
		case !strings.HasPrefix(literal, "'") && literal != "true" && literal != "false" &&
			(f.Type == types.FieldTypeInt32 || f.Type == types.FieldTypeInt64):
			expr = deparsedBound(ref, typ, op, literal)
		default:
			return nil, nil, fmt.Errorf("the condition %q compares the %s field %s with %s; the adapter takes a quoted text on a text or enum field, true or false on a bool field and a whole number on an integer field",
				term, f.Type, match[1], literal)
		}
		sqlTerms = append(sqlTerms, sqlIdentifier(name)+" "+op+" "+literal)
		exprTerms = append(exprTerms, expr)
	}
	return sqlTerms, exprTerms, nil
}

// InvariantConstraints gives, for the entity, the declared field that each sum_limit names in the error of its
// trigger, by the name of the invariant, which the error names as the constraint: the summed field on the entity of
// the children, and the limit on the entity of the parent, whose change the trigger refuses when it lowers the limit
// under the sum (security review of PR #75, M1). The command generator puts each in the Constraints of the entity, so
// a write that passes the limit is invalid, naming the field, and never an internal error (ST-SUP-RC01-OC19).
// entities are the entities of the service, among which the parent is found.
func InvariantConstraints(invariants []types.DeclaredInvariant, entities []types.Entity, entity types.Entity) map[string]string {
	byName := map[string]types.Entity{}
	for _, e := range entities {
		byName[e.Name] = e
	}
	out := map[string]string{}
	for _, invariant := range invariants {
		name, field, _ := strings.Cut(invariant.On, ".")
		if invariant.Kind != invariantSumLimit {
			continue
		}
		if name == entity.Name {
			if f, ok := invariantField(entity, field); ok {
				out[invariant.Name] = f.Name
			}
			continue
		}
		child, ok := byName[name]
		if !ok {
			continue
		}
		parentName, limitName, _ := strings.Cut(invariant.Parent, ".")
		if _, parent, err := parentReference(child, parentName, byName); err == nil && parent.Name == entity.Name {
			if f, ok := invariantField(entity, limitName); ok {
				out[invariant.Name] = f.Name
			}
		}
	}
	return out
}

// InvariantIndexes gives, for the entity, the columns of the key of each unique invariant on it, by the name of its
// index, as UniqueIndexes does for the unique fields, so a unique violation of the invariant names its key. With trash the
// index of the live rows has a second name (ST-SUP-RC01-OC60).
func InvariantIndexes(invariants []types.DeclaredInvariant, entity types.Entity) map[string][]string {
	out := map[string][]string{}
	for _, invariant := range invariants {
		if invariant.Kind != invariantUnique || invariant.On != entity.Name {
			continue
		}
		var columns []string
		for _, name := range invariant.By {
			f, ok := invariantField(entity, name)
			if !ok {
				columns = nil
				break
			}
			columns = append(columns, f.ColumnName())
		}
		if len(columns) > 0 {
			out[invariant.Name] = columns
			if entity.Trash != nil {
				out[liveName(invariant.Name)] = columns
			}
		}
	}
	return out
}

// uniqueInvariantOf gives the model of the declared invariant that the unique change names, over the entities of
// ctx, and refuses one that the adapter cannot emit, as the first release of its table would (ST-SUP-RC01-OC17).
func uniqueInvariantOf(ctx gen.Context, change types.SchemaChange) (invariantModel, error) {
	key := tenantColumn(ctx)
	owned := map[string]bool{}
	byName, marks := map[string]types.Entity{}, map[string]markModel{}
	for _, entity := range ctx.Entities {
		owned[entity.Name] = key != "" && ownedEntity(entity)
		byName[entity.Name], marks[entity.Name] = entity, marksOf(ctx, entity)
	}
	for _, invariant := range ctx.Invariants {
		if invariant.Name != change.Field || invariant.Kind != invariantUnique {
			continue
		}
		model, _, err := invariantModelOf(invariant, byName, marks, owned, key)
		if err != nil {
			return model, fmt.Errorf("declared invariant %s: %w", invariant.Name, err)
		}
		return model, nil
	}
	return invariantModel{}, fmt.Errorf("the unique change names %s, which is no declared invariant of kind unique on %s", change.Field, change.Entity)
}

// uniqueExpandSQL gives the migration of the expand step of a unique change of a declared invariant
// (ST-SUP-RC01-OC35): it changes no table and enforces nothing, so no write of either release is refused before the
// contract step; it makes the table of the backfill checkpoints with its two functions, as the expand step of a retype
// does, and the checkpoint row of the change, into which the backfill of the migration job writes the count of the
// duplicate groups of the key of the invariant. Its index migration builds the lookup index of the duplicate count,
// CONCURRENTLY (duplicateIndex), so each batch of the count finds the rows of a key through it.
func uniqueExpandSQL(ctx gen.Context, tables []tableModel, change types.SchemaChange) (string, stepIndex, error) {
	model, err := uniqueInvariantOf(ctx, change)
	if err != nil {
		return "", stepIndex{}, err
	}
	table, ok := findTable(tables, tableName(change.Entity))
	if !ok {
		return "", stepIndex{}, fmt.Errorf("the unique change names the entity %s, whose table is not there", change.Entity)
	}
	if err := duplicateIndexFree(ctx, tables, model); err != nil {
		return "", stepIndex{}, err
	}
	return backfillsTable + ";\n" + backfillFunctions +
		fmt.Sprintf("INSERT INTO stego_schema.backfills (change_id) VALUES (%s) ON CONFLICT (change_id) DO NOTHING;\n", sqlString(change.ID)), duplicateIndex(table, model), nil
}

// duplicateIndexName gives the name of the lookup index of the duplicate count of the unique invariant invariant:
// <invariant>_dups, cut as sqlName cuts a name.
func duplicateIndexName(invariant string) string { return sqlName(invariant, "dups") }

// duplicateIndexFree refuses the unique change of the invariant model when the name of the lookup index of its
// duplicate count (duplicateIndexName) is the name of a declared invariant, or of a table, an index or a constraint
// that the generated schema of tables holds (security review of PR #98, N1). With such a name, the expand step finds
// an index of that name: it fails on each run when the definition is not the same, and takes the index when it is,
// and then the contract step drops it.
func duplicateIndexFree(ctx gen.Context, tables []tableModel, model invariantModel) error {
	name := duplicateIndexName(model.name)
	for _, invariant := range ctx.Invariants {
		if invariant.Name == name {
			return fmt.Errorf("the lookup index of the duplicate count of the invariant %s is %s, which is the name of the declared invariant %s; give one of the two invariants another name", model.name, name, invariant.Name)
		}
	}
	key := tenantColumn(ctx)
	for _, table := range tables {
		if slices.Contains(schemaNames(table, key), name) {
			return fmt.Errorf("the lookup index of the duplicate count of the invariant %s is %s, which is a name that the table %s or its indexes or constraints have; give the invariant another name", model.name, name, table.name)
		}
	}
	return nil
}

// schemaNames gives the name of the table and the names of its indexes and constraints, as the migrations and the
// schema manifest give them; key is the tenant column. The index or trigger of an invariant has the name of the
// invariant, which duplicateIndexFree checks over every declared invariant, emitted or not.
func schemaNames(table tableModel, key string) []string {
	names := []string{table.name, primaryName(table.name)}
	if table.owned {
		names = append(names, TenantKeyName(table.name, key))
	}
	for _, check := range table.checks {
		names = append(names, check.name)
	}
	for _, fk := range table.foreign {
		names = append(names, fk.name)
	}
	for _, columns := range table.unique {
		names = append(names, uniqueName(table.name, columns))
	}
	for _, column := range table.search {
		names = append(names, searchName(table.name, column))
	}
	for _, column := range table.prefix {
		names = append(names, prefixName(table.name, column))
	}
	for _, column := range table.follows {
		names = append(names, followsName(table.name, column))
	}
	return names
}

// duplicateIndex gives the lookup index that the expand step of a unique change of the invariant model builds on its
// table (security review of PR #98, M1): a plain index of the tenant column and the columns of the key, with no
// condition, which no schema manifest names. Without it each batch of the duplicate count reads every row of the
// tenant, so the whole count grows with the square of the rows. It has no condition, because the schema check of the
// release before the expand step, which runs on beside it, refuses an index with a predicate that its manifest does
// not name, and takes a plain index that is not unique; the condition of the invariant filters the rows that it finds.
// The index migration of the contract step drops it, CONCURRENTLY, after the unique index is built.
func duplicateIndex(table tableModel, model invariantModel) stepIndex {
	name := duplicateIndexName(model.name)
	key := append(append([]string{}, table.lead...), model.columns...)
	return stepIndex{name: "public." + sqlIdentifier(name),
		statement:  concurrently(fmt.Sprintf("CREATE INDEX %s ON public.%s (%s);\n", sqlIdentifier(name), sqlIdentifier(table.name), strings.Join(quoted(key), ", "))),
		definition: "CREATE INDEX " + deparsedName(name) + " ON public." + deparsedName(table.name) + " USING btree (" + deparsedList(key) + ")"}
}

// uniqueContractSQL gives the contract step of a unique change of a declared invariant (ST-SUP-RC01-OC35,
// ST-SUP-RC01-OC24): its migration changes no schema and checks, in its own transaction, that the backfill of the
// change is complete and that no two rows of a listed tenant hold one value of the key of the invariant, and refuses
// with the change and the count of the duplicate groups and no row value; then the unique index of the invariant, by
// its name, with its key after the tenant column and its condition, is its own migration, built CONCURRENTLY with
// its definition checked before its ledger row (ST-SUP-RC01-OC38), which then drops the lookup index of the duplicate
// count that the expand step built (duplicateIndex). before is the tables of the expand step, with no
// index of the invariant, and after the tables after the step, with it.
func uniqueContractSQL(ctx gen.Context, before, after []tableModel, change types.SchemaChange) (*contractStep, stepIndex, error) {
	name := tableName(change.Entity)
	old, okOld := findTable(before, name)
	next, okNext := findTable(after, name)
	if !okOld || !okNext {
		return nil, stepIndex{}, fmt.Errorf("the unique change names the entity %s, whose table is not there", change.Entity)
	}
	at := slices.IndexFunc(next.invariants, func(m invariantModel) bool { return m.name == change.Field && m.kind == invariantUnique })
	if at < 0 || slices.ContainsFunc(old.invariants, func(m invariantModel) bool { return m.name == change.Field }) {
		return nil, stepIndex{}, fmt.Errorf("the contract step of the unique change does not add the index of the invariant %s to the table %s", change.Field, name)
	}
	model := next.invariants[at]
	if err := duplicateIndexFree(ctx, append(append([]tableModel{}, before...), after...), model); err != nil {
		return nil, stepIndex{}, err
	}
	key := append(append([]string{}, next.lead...), model.columns...)
	out := &contractStep{change: change.ID, table: "public." + sqlIdentifier(name), schema: "public", tableName: name, unique: true,
		key: strings.Join(quoted(key), ", "), where: model.where}
	if old.owned {
		out.tenant, out.tenantSchema = sqlIdentifier(tenantColumn(ctx)), runtimeSchema
	}
	definition := model.definition(next)
	index := stepIndex{name: "public." + sqlIdentifier(model.index), statement: concurrently(model.sql(next)), definition: definition,
		then: "DROP INDEX CONCURRENTLY IF EXISTS " + duplicateIndex(next, model).name + ";\n"}
	return out, index, nil
}

// duplicatesFile is the Go file of the backfill of each open unique change of a declared invariant.
const duplicatesFile = "backfill_duplicates.go"

// generateDuplicateCounts gives backfill_duplicates.go, the variable BackfillDuplicates with the batch of the backfill
// of each unique change of a declared invariant whose last step is expand (ST-SUP-RC01-OC35), which the migration
// job of the runtime wiring runs with the backfills of the retypes; and false when the schema history has none.
func generateDuplicateCounts(ctx gen.Context) (gen.File, bool, error) {
	contracted := map[string]bool{}
	for _, step := range ctx.SchemaHistory {
		if step.Phase == "contract" {
			contracted[step.Change] = true
		}
	}
	key := tenantColumn(ctx)
	var entries strings.Builder
	for _, change := range ctx.SchemaChanges {
		if !change.UniqueOfInvariant(ctx.Entities, ctx.Invariants) || contracted[change.ID] {
			continue
		}
		model, err := uniqueInvariantOf(ctx, change)
		if err != nil {
			return gen.File{}, false, changeFault(change, ": %w", err)
		}
		tenant := ""
		for _, entity := range ctx.Entities {
			if entity.Name == change.Entity && key != "" && ownedEntity(entity) {
				tenant = key
			}
		}
		fmt.Fprintf(&entries, "{Change: %q, Table: %q, TenantColumn: %q, Key: %#v, Where: %q},\n", change.ID, tableName(change.Entity), tenant, model.columns, model.where)
	}
	if entries.Len() == 0 {
		return gen.File{}, false, nil
	}
	source := fmt.Sprintf(duplicatesSource, path.Base(ctx.OutputNamespace), leaseImport, entries.String())
	formatted, err := format.Source([]byte(source))
	if err != nil {
		return gen.File{}, false, fmt.Errorf("formatting %s: %w", duplicatesFile, err)
	}
	return gen.File{Path: path.Join(ctx.OutputNamespace, duplicatesFile), Content: formatted}, true, nil
}

// duplicatesSource is the source of backfill_duplicates.go: %[1]s is the package, %[2]s the import of the lease
// runtime and %[3]s the entries of BackfillDuplicates.
const duplicatesSource = `package %[1]s

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	%[2]q
)

// DuplicateCount is the batch of the backfill of a unique change of a declared invariant at expand
// (ST-SUP-RC01-OC35): in the table public.Table it reads the rows after the checkpoint key in the order of the key,
// and counts each row that is the first, by its id, of two or more rows that hold one value of the columns Key of
// the invariant, of one tenant, among the rows that Where, the condition of the invariant, selects: each duplicate
// group counts once, at its first row. It writes no row and changes no table, so it refuses no write. The key of the
// batches is (TenantColumn, id) for an owned table, and id for a shared one. The batch runs as the owner role, which
// row-level security binds to the tenant of the transaction, so a batch of an owned table reads the rows of one
// tenant of the tenant list, as the copy of a retype does (lease.Copy). The checkpoint row of the change sums the
// counts, and the probe reports them as schema.backfill.duplicate_groups: counts only, never a row value.
type DuplicateCount struct {
	Change, Table, TenantColumn string
	Key                         []string
	Where                       string
}

// BackfillDuplicates are the batches of the backfill of each unique change of a declared invariant whose last step
// is expand, which the migration job runs before the rollout (ST-SUP-RC01-OC35).
var BackfillDuplicates = []DuplicateCount{
%[3]s}

// DuplicateBatchTime is the target time of one batch of a duplicate count, which the migration job gives the backfill
// as its TargetBatchTime: a batch that takes longer halves the rows of the next, so a batch stays well under the
// statement timeout of the lease runtime on a large tenant (security review of PR #98, M1).
const DuplicateBatchTime = time.Second

// Settings gives the key type of the batches of d.
func (d DuplicateCount) Settings() (lease.KeyType, []lease.KeyType) {
	if d.TenantColumn == "" {
		return lease.KeyUUID, nil
	}
	return lease.KeyComposite, []lease.KeyType{lease.KeyText, lease.KeyUUID}
}

// duplicateQuote quotes one SQL name.
func duplicateQuote(n string) string { return "\"" + strings.ReplaceAll(n, "\"", "\"\"") + "\"" }

// duplicateTenantList gives the schema and the name of the tenant list that SQL text names.
const duplicateTenantList = "SELECT n.nspname, c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE c.oid = pg_catalog.to_regclass($1::pg_catalog.text)"

// Step gives the step of d over the tenant list stego_tenants of the schema tenantSchema, empty for stego, the schema
// of the runtime.
func (d DuplicateCount) Step(tenantSchema string) (lease.Step, error) {
	if d.Change == "" || d.Table == "" || len(d.Key) == 0 {
		return nil, errors.New("backfill: a duplicate count needs its change, its table and the columns of its key")
	}
	if tenantSchema == "" {
		tenantSchema = "stego"
	}
	tenants := duplicateQuote(tenantSchema) + ".stego_tenants"
	table := "public." + duplicateQuote(d.Table)
	where, own, same := "", "", []string{}
	if d.Where != "" {
		where = " AND (" + d.Where + ")"
	}
	if d.TenantColumn != "" {
		own = duplicateQuote(d.TenantColumn) + " = $3 AND "
		same = append(same, "o."+duplicateQuote(d.TenantColumn)+" = r."+duplicateQuote(d.TenantColumn))
	}
	for _, column := range d.Key {
		same = append(same, "o."+duplicateQuote(column)+" = r."+duplicateQuote(column))
	}
	group := strings.Join(same, " AND ")
	batch := "WITH batch AS (SELECT id FROM ONLY " + table + " WHERE " + own + "($1::text IS NULL OR id > $1::uuid) ORDER BY id LIMIT $2)\n" +
		"SELECT (SELECT pg_catalog.count(*) FROM batch), (SELECT pg_catalog.count(*) FROM ONLY " + table + " r WHERE " + strings.ReplaceAll(own, duplicateQuote(d.TenantColumn), "r."+duplicateQuote(d.TenantColumn)) +
		"r.id IN (SELECT b.id FROM batch b)" + where +
		" AND EXISTS (SELECT 1 FROM ONLY " + table + " o WHERE " + group + where + " AND o.id > r.id)" +
		" AND NOT EXISTS (SELECT 1 FROM ONLY " + table + " o WHERE " + group + where + " AND o.id < r.id)), (SELECT id::text FROM batch ORDER BY id DESC LIMIT 1)"
	return func(ctx context.Context, tx *sql.Tx, after *lease.Key, limit int) (lease.Batch, error) {
		var schema, name string
		if d.TenantColumn != "" {
			err := tx.QueryRowContext(ctx, duplicateTenantList, tenants).Scan(&schema, &name)
			if errors.Is(err, sql.ErrNoRows) {
				return lease.Batch{}, fmt.Errorf("backfill: the tenant list %%s is not there", tenants)
			}
			if err != nil {
				return lease.Batch{}, err
			}
		}
		next := "SELECT pg_catalog.min(tenant_id) FROM " + duplicateQuote(schema) + "." + duplicateQuote(name) + " WHERE $1::text IS NULL OR tenant_id > $1::text"
		var tenant, id sql.NullString
		if after != nil {
			if d.TenantColumn == "" {
				id = sql.NullString{String: after.Value, Valid: true}
			} else if len(after.Parts) == 2 {
				tenant = sql.NullString{String: after.Parts[0].Value, Valid: true}
				id = sql.NullString{String: after.Parts[1].Value, Valid: true}
			}
		}
		if d.TenantColumn != "" && !tenant.Valid {
			if err := tx.QueryRowContext(ctx, next, nil).Scan(&tenant); err != nil {
				return lease.Batch{}, err
			}
		}
		for {
			if d.TenantColumn != "" && !tenant.Valid {
				return lease.Batch{}, nil
			}
			if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', $1, true)", tenant.String); err != nil {
				return lease.Batch{}, err
			}
			args := []any{id, limit}
			if d.TenantColumn != "" {
				args = append(args, tenant.String)
			}
			var read, groups int64
			var last sql.NullString
			if err := tx.QueryRowContext(ctx, batch, args...).Scan(&read, &groups, &last); err != nil {
				return lease.Batch{}, err
			}
			if read > 0 {
				key := lease.UUIDKey(last.String)
				if d.TenantColumn != "" {
					key = lease.CompositeKey(lease.TextKey(tenant.String), key)
				}
				return lease.Batch{Read: int(read), LastKey: key, Duplicates: groups}, nil
			}
			if d.TenantColumn == "" {
				return lease.Batch{}, nil
			}
			if err := tx.QueryRowContext(ctx, next, tenant.String).Scan(&tenant); err != nil {
				return lease.Batch{}, err
			}
			id = sql.NullString{}
		}
	}, nil
}
`
