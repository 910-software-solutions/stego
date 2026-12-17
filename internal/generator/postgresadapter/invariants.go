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
// of the table of its entity and in the schema manifest, so the schema check of the service runtime takes them. From
// postgres-adapter 7.1.0 it emits one of the kind no_overlap as an exclusion constraint EXCLUDE USING gist over the
// key and the half-open range of its two time fields, with the btree_gist extension (ST-SUP-RC01-OC18), which the
// schema check of the runtime library takes with the index that backs it from the runtime version of decision
// ST-SUP-Q246 (a) on. It refuses every other kind, naming the invariant and the slot the rule belongs in
// (ST-SUP-RC01-OC20).

// Kinds of a declared invariant that the adapter emits.
const (
	invariantUnique    = "unique"
	invariantSumLimit  = "sum_limit"
	invariantNoOverlap = "no_overlap"
)

// invariantModel is one declared invariant as the table of its entity holds it: a partial unique index (unique) or
// a trigger function with its constraint trigger (sum_limit).
type invariantModel struct {
	name, kind string
	// columns are the columns of the unique index after the tenant column, and predicate and where its condition
	// as pg_get_expr writes it and as the migration writes it.
	columns          []string
	predicate, where string
	// function is the source of the trigger function of a sum_limit, which the manifest names whole.
	function string
	// field is the declared field that a sum_limit sums, which a refusal of the command names, and parent the entity
	// that holds its limit; parentTable is the table of parent, on which a second constraint trigger runs the
	// function when a row of it changes (security review of PR #75, M1).
	field, parent, parentTable string
	// starts and ends are the columns of the two time fields that bound the range of a no_overlap, which the
	// exclusion constraint compares as the half-open range [starts, ends) after the columns of its key.
	starts, ends string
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
		statement := fmt.Sprintf("CREATE UNIQUE INDEX %s ON public.%s (%s)", sqlIdentifier(m.name), sqlIdentifier(table.name),
			strings.Join(quoted(append(append([]string{}, table.lead...), m.columns...)), ", "))
		if m.where != "" {
			statement += " WHERE " + m.where
		}
		return statement + ";\n"
	case invariantNoOverlap:
		// btree_gist gives the operator classes of = on the key columns in a gist index; the extension is trusted, so
		// the owner role, which may create in the database, installs it into public, whose CREATE only the owner holds.
		key := make([]string, 0, len(table.lead)+len(m.columns))
		for _, column := range append(append([]string{}, table.lead...), m.columns...) {
			key = append(key, sqlIdentifier(column)+" WITH =")
		}
		statement := fmt.Sprintf("CREATE EXTENSION IF NOT EXISTS btree_gist WITH SCHEMA public;\nALTER TABLE public.%s ADD CONSTRAINT %s EXCLUDE USING gist (%s, tstzrange(%s, %s, '[)') WITH &&)",
			sqlIdentifier(table.name), sqlIdentifier(m.name), strings.Join(key, ", "), sqlIdentifier(m.starts), sqlIdentifier(m.ends))
		if m.where != "" {
			statement += " WHERE (" + m.where + ")"
		}
		return statement + ";\n"
	case invariantSumLimit:
		// The second trigger runs the function on a change of the parent row, so a limit is never lowered under the
		// sum of its children (security review of PR #75, M1). The parent table comes before the table of the child,
		// which refers to it.
		return fmt.Sprintf("CREATE FUNCTION public.%s() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $stego$%s$stego$;\n"+
			"CREATE CONSTRAINT TRIGGER %s AFTER INSERT OR UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.%s();\n"+
			"CREATE CONSTRAINT TRIGGER %s AFTER UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.%s();\n",
			sqlIdentifier(m.name), m.function, sqlIdentifier(m.name), sqlIdentifier(table.name), sqlIdentifier(m.name),
			sqlIdentifier(m.name), sqlIdentifier(m.parentTable), sqlIdentifier(m.name))
	}
	return ""
}

// exclusionDefinition gives the exclusion constraint of a no_overlap as pg_get_constraintdef writes it with the search
// path pg_catalog, pg_temp, which the schema manifest names (ST-SUP-RC01-OC18): the key columns of table with =, the
// range with &&, and the predicate of the where.
func (m invariantModel) exclusionDefinition(table tableModel) string {
	key := make([]string, 0, len(table.lead)+len(m.columns))
	for _, column := range append(append([]string{}, table.lead...), m.columns...) {
		key = append(key, deparsedName(column)+" WITH =")
	}
	definition := fmt.Sprintf("EXCLUDE USING gist (%s, tstzrange(%s, %s, '[)'::text) WITH &&)", strings.Join(key, ", "), deparsedName(m.starts), deparsedName(m.ends))
	if m.predicate != "" {
		definition += " WHERE (" + m.predicate + ")"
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
	byName := map[string]types.Entity{}
	for _, entity := range ctx.Entities {
		byName[entity.Name] = entity
	}
	models := map[string][]invariantModel{}
	for _, invariant := range ctx.Invariants {
		model, entity, err := invariantModelOf(invariant, byName, owned, key)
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

func invariantModelOf(invariant types.DeclaredInvariant, byName map[string]types.Entity, owned map[string]bool, key string) (invariantModel, string, error) {
	model := invariantModel{name: invariant.Name, kind: invariant.Kind}
	if invariant.Kind != invariantUnique && invariant.Kind != invariantSumLimit && invariant.Kind != invariantNoOverlap {
		return model, "", fmt.Errorf("the kind %s has no emission in the store; postgres-adapter emits unique, no_overlap and sum_limit, so state the rule as a slot binding at before_create and before_update of the collection of %s (ST-SUP-RC01-OC20)",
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
	if invariant.Kind == invariantNoOverlap {
		return noOverlapModel(model, invariant, entity, onField, column)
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
		if invariant.Where != "" {
			where, predicate, err := invariantWhere(invariant.Where, column)
			if err != nil {
				return model, "", err
			}
			model.where, model.predicate = where, predicate
		}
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
	model.function = sumLimitFunction(invariant.Name, tableName(entity.Name), tableName(parent.Name), summed.ColumnName(), ref.ColumnName(),
		limit.ColumnName(), key, owned[entity.Name])
	return model, entity.Name, nil
}

// noOverlapModel gives the model of a no_overlap on entity (ST-SUP-RC01-OC18): its key, the fields of by, each a
// required text, enum, reference or integer field, whose = the gist operator classes of btree_gist give; its range,
// two different required time fields, so a row with no bound never stands for an unbounded range; and its where, as
// a unique invariant takes it. column finds a field of the entity by its name and refuses a secret.
func noOverlapModel(model invariantModel, invariant types.DeclaredInvariant, entity types.Entity, onField string, column func(string) (types.Field, error)) (invariantModel, string, error) {
	if onField != "" {
		return model, "", fmt.Errorf("a no_overlap invariant is on an entity, not on %s; its key is by and its fields are range", invariant.On)
	}
	if invariant.Parent != "" {
		return model, "", fmt.Errorf("a no_overlap takes no parent")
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
			// = in an exclusion constraint does not compare rows with no value, so the invariant would not hold for them.
			return model, "", fmt.Errorf("by names the field %s.%s, which may hold no value, and an exclusion constraint does not compare rows with no value; make %s required or leave it out of by",
				entity.Name, name, name)
		}
		switch f.Type {
		case types.FieldTypeString, types.FieldTypeEnum, types.FieldTypeRef, types.FieldTypeInt32, types.FieldTypeInt64:
		default:
			return model, "", fmt.Errorf("by names the %s field %s.%s; a no_overlap takes a text, enum, reference or integer field in by", f.Type, entity.Name, name)
		}
		model.columns = append(model.columns, f.ColumnName())
	}
	bounds := strings.Split(invariant.Range, ",")
	if len(bounds) != 2 {
		return model, "", fmt.Errorf("the range %q is not two fields, such as starts_at, ends_at", invariant.Range)
	}
	var columns [2]string
	for i, bound := range bounds {
		name := strings.TrimSpace(bound)
		f, err := column(name)
		if err != nil {
			return model, "", err
		}
		if f.Type != types.FieldTypeTimestamp || f.Optional || f.Computed {
			return model, "", fmt.Errorf("the range names %s.%s, and a bound of the range is a required timestamp field", entity.Name, name)
		}
		columns[i] = f.ColumnName()
	}
	if columns[0] == columns[1] {
		return model, "", fmt.Errorf("the range %q names one field twice", invariant.Range)
	}
	model.starts, model.ends = columns[0], columns[1]
	if invariant.Where != "" {
		where, predicate, err := invariantWhere(invariant.Where, column)
		if err != nil {
			return model, "", err
		}
		model.where, model.predicate = where, predicate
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
func sumLimitFunction(name, child, parent, column, ref, limit, key string, owned bool) string {
	tenant := sqlIdentifier(key)
	parentKey := "p.id = NEW." + sqlIdentifier(ref)
	childKey := "c." + sqlIdentifier(ref) + " = NEW." + sqlIdentifier(ref)
	childrenOf := "c." + sqlIdentifier(ref) + " = NEW.id"
	if owned {
		parentKey = "p." + tenant + " = NEW." + tenant + " AND " + parentKey
		childKey = "c." + tenant + " = NEW." + tenant + " AND " + childKey
		childrenOf = "c." + tenant + " = NEW." + tenant + " AND " + childrenOf
	}
	sum := "(SELECT COALESCE(sum(c." + sqlIdentifier(column) + "), 0) FROM public." + sqlIdentifier(child) + " c WHERE "
	message := fmt.Sprintf("the sum of %s.%s passes the limit %s.%s of the invariant %s", child, column, parent, limit, name)
	raise := func(table, column string) string {
		return "    RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = " + sqlString(name) + ", TABLE = " + sqlString(table) +
			", COLUMN = " + sqlString(column) + ", MESSAGE = " + sqlString(message) + ";\n"
	}
	readCommitted := "  IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN\n" +
		"    RAISE EXCEPTION USING ERRCODE = 'serialization_failure', CONSTRAINT = " + sqlString(name) + ", MESSAGE = " +
		sqlString("the invariant "+name+" sums its children under READ COMMITTED only") + ";\n  END IF;\n"
	newLimit := "NEW." + sqlIdentifier(limit)
	return "\nBEGIN\n" +
		"  IF TG_TABLE_NAME = " + sqlString(parent) + " THEN\n" +
		"    IF " + newLimit + " IS NULL OR " + newLimit + " IS NOT DISTINCT FROM OLD." + sqlIdentifier(limit) + " THEN\n      RETURN NULL;\n    END IF;\n" +
		indent(readCommitted) +
		"    IF " + sum + childrenOf + ") > " + newLimit + " THEN\n" +
		"  " + raise(parent, limit) +
		"    END IF;\n    RETURN NULL;\n  END IF;\n" +
		"  IF NEW." + sqlIdentifier(ref) + " IS NULL THEN\n    RETURN NULL;\n  END IF;\n" +
		readCommitted +
		"  PERFORM 1 FROM public." + sqlIdentifier(parent) + " p WHERE " + parentKey + " FOR NO KEY UPDATE;\n" +
		"  IF " + sum + childKey + ")\n" +
		"     > (SELECT p." + sqlIdentifier(limit) + " FROM public." + sqlIdentifier(parent) + " p WHERE " + parentKey + ") THEN\n" +
		raise(child, column) +
		"  END IF;\n  RETURN NULL;\nEND\n"
}

// indent puts two more spaces before each line of the statements.
func indent(statements string) string {
	return "  " + strings.ReplaceAll(strings.TrimSuffix(statements, "\n"), "\n", "\n  ") + "\n"
}

// invariantWhere gives the condition of a unique invariant as the migration writes it and as pg_get_expr writes the
// predicate of its index. Checking holds each term to field = value or field <> value (ST-DECL-INV30); the adapter
// takes a quoted text on a text or enum field, true or false on a bool field, and a whole number on an integer
// field, and refuses every other pairing, because a predicate whose text it cannot give is a schema check fault at
// each start.
func invariantWhere(where string, column func(string) (types.Field, error)) (string, string, error) {
	var sqlTerms, exprTerms []string
	for _, term := range strings.Split(where, " and ") {
		match := whereTermForm.FindStringSubmatch(strings.TrimSpace(term))
		if match == nil {
			return "", "", fmt.Errorf("the condition %q is not of the form field = value", term)
		}
		f, err := column(match[1])
		if err != nil {
			return "", "", err
		}
		op, literal := match[2], match[3]
		if op == "!=" {
			op = "<>"
		}
		typ, err := columnType(f)
		if err != nil {
			return "", "", err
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
			return "", "", fmt.Errorf("the condition %q compares the %s field %s with %s; the adapter takes a quoted text on a text or enum field, true or false on a bool field and a whole number on an integer field",
				term, f.Type, match[1], literal)
		}
		sqlTerms = append(sqlTerms, sqlIdentifier(name)+" "+op+" "+literal)
		exprTerms = append(exprTerms, expr)
	}
	predicate := exprTerms[0]
	if len(exprTerms) > 1 {
		predicate = "(" + strings.Join(exprTerms, " AND ") + ")"
	}
	return strings.Join(sqlTerms, " AND "), predicate, nil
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
// index, as UniqueIndexes does for the unique fields, so a unique violation of the invariant names its key.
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
		}
	}
	return out
}

// uniqueInvariantOf gives the model of the declared invariant that the unique change names, over the entities of
// ctx, and refuses one that the adapter cannot emit, as the first release of its table would (ST-SUP-RC01-OC17).
func uniqueInvariantOf(ctx gen.Context, change types.SchemaChange) (invariantModel, error) {
	key := tenantColumn(ctx)
	owned := map[string]bool{}
	byName := map[string]types.Entity{}
	for _, entity := range ctx.Entities {
		owned[entity.Name] = key != "" && ownedEntity(entity)
		byName[entity.Name] = entity
	}
	for _, invariant := range ctx.Invariants {
		if invariant.Name != change.Field || invariant.Kind != invariantUnique {
			continue
		}
		model, _, err := invariantModelOf(invariant, byName, owned, key)
		if err != nil {
			return model, fmt.Errorf("declared invariant %s: %w", invariant.Name, err)
		}
		return model, nil
	}
	return invariantModel{}, fmt.Errorf("the unique change names %s, which is no declared invariant of kind unique on %s", change.Field, change.Entity)
}

// uniqueExpandSQL gives the migration of the expand step of a unique change of a declared invariant
// (ST-SUP-RC01-OC35): it changes no table and enforces nothing, so no write of either release is refused before the
// contract step; it makes the table of the backfill checkpoints with its two functions, as the expand step of a rename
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
		out.tenant, out.tenantSchema = sqlIdentifier(tenantColumn(ctx)), "public"
	}
	definition := "CREATE UNIQUE INDEX " + deparsedName(model.name) + " ON public." + deparsedName(next.name) + " USING btree (" + deparsedList(key) + ")"
	if model.predicate != "" {
		definition += " WHERE " + model.predicate
	}
	index := stepIndex{name: "public." + sqlIdentifier(model.name), statement: concurrently(model.sql(next)), definition: definition,
		then: "DROP INDEX CONCURRENTLY IF EXISTS " + duplicateIndex(next, model).name + ";\n"}
	return out, index, nil
}

// duplicatesFile is the Go file of the backfill of each open unique change of a declared invariant.
const duplicatesFile = "backfill_duplicates.go"

// generateDuplicateCounts gives backfill_duplicates.go, the variable BackfillDuplicates with the batch of the backfill
// of each unique change of a declared invariant whose last step is expand (ST-SUP-RC01-OC35), which the migration
// job of the runtime wiring runs with the backfills of the renames; and false when the schema history has none.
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
			return gen.File{}, false, fmt.Errorf("schema change %s: %w", change.ID, err)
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
// tenant of the tenant list, as the copy of a rename does (lease.Copy). The checkpoint row of the change sums the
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

// Step gives the step of d over the tenant list stego_tenants of the schema tenantSchema, empty for public.
func (d DuplicateCount) Step(tenantSchema string) (lease.Step, error) {
	if d.Change == "" || d.Table == "" || len(d.Key) == 0 {
		return nil, errors.New("backfill: a duplicate count needs its change, its table and the columns of its key")
	}
	if tenantSchema == "" {
		tenantSchema = "public"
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
