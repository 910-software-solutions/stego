package postgresadapter

import (
	"fmt"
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
	// function is the source of the trigger function of a sum_limit, which the manifest names whole.
	function string
	// field is the declared field that a sum_limit sums, which a refusal of the command names, and parent the entity
	// that holds its limit.
	field, parent string
}

// whereTermForm is one term of the where of a declared invariant, the form that checking holds it to
// (ST-DECL-INV30): a field, an operator and a literal.
var whereTermForm = regexp.MustCompile(`^([a-z][a-z0-9_]{0,62}) *(=|<>|!=) *(true|false|-?[0-9]{1,18}|'[A-Za-z0-9 _.:-]{0,255}')$`)

// changedByStep refuses a declared invariant over an entity that a schema change of the declaration changes: the
// adapter emits an invariant in the migration of the first release of its table only, and a step that adds the
// table, or changes a field, would need its own form of the index or the trigger.
func changedByStep(changes []types.SchemaChange, entities ...string) error {
	for _, change := range changes {
		if change.Entity != "" && slices.Contains(entities, change.Entity) {
			return fmt.Errorf("the schema change %s changes %s, and an invariant over an entity that a schema change changes is not emitted yet; declare the invariant in a release with no change of %s",
				change.ID, change.Entity, change.Entity)
		}
	}
	return nil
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
	case invariantSumLimit:
		return fmt.Sprintf("CREATE FUNCTION public.%s() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $stego$%s$stego$;\n"+
			"CREATE CONSTRAINT TRIGGER %s AFTER INSERT OR UPDATE ON public.%s FOR EACH ROW EXECUTE FUNCTION public.%s();\n",
			sqlIdentifier(m.name), m.function, sqlIdentifier(m.name), sqlIdentifier(table.name), sqlIdentifier(m.name))
	}
	return ""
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
			err = changedByStep(ctx.SchemaChanges, entity, model.parent)
		}
		if err != nil {
			return nil, fmt.Errorf("declared invariant %s: %w", invariant.Name, err)
		}
		models[entity] = append(models[entity], model)
	}
	return models, nil
}

func invariantModelOf(invariant types.DeclaredInvariant, byName map[string]types.Entity, owned map[string]bool, key string) (invariantModel, string, error) {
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
	limit, ok := invariantField(parent, limitName)
	switch {
	case !ok:
		return model, "", fmt.Errorf("the parent %s has no field %s", parent.Name, limitName)
	case limit.Secret() || !numericField(limit):
		return model, "", fmt.Errorf("the limit %s.%s is not a number", parent.Name, limitName)
	}
	model.field, model.parent = summed.Name, parent.Name
	model.function = sumLimitFunction(invariant.Name, tableName(entity.Name), tableName(parent.Name), summed.ColumnName(), ref.ColumnName(),
		limit.ColumnName(), key, owned[entity.Name], owned[parent.Name])
	return model, entity.Name, nil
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

// sumLimitFunction gives the source of the trigger function of a sum_limit (ST-SUP-RC01-OC19). It first locks the
// parent row FOR NO KEY UPDATE, so two writers of children of one parent take turns, and then reads the sum of the
// children and the limit in a statement of its own: under READ COMMITTED each statement of the function takes a new
// snapshot, so the sum that it reads after the lock wait holds the children that the writer before committed. A
// fill that holds the parent from GetForUpdate takes no stronger lock with it and does not deadlock. A limit that is
// null limits nothing. The error names the invariant, the table and the column, never a value.
func sumLimitFunction(name, child, parent, column, ref, limit, key string, childOwned, parentOwned bool) string {
	parentKey := "p.id = NEW." + sqlIdentifier(ref)
	tenant := sqlIdentifier(key)
	if childOwned && parentOwned {
		parentKey = "p." + tenant + " = NEW." + tenant + " AND " + parentKey
	}
	childKey := "c." + sqlIdentifier(ref) + " = NEW." + sqlIdentifier(ref)
	if childOwned {
		childKey = "c." + tenant + " = NEW." + tenant + " AND " + childKey
	}
	message := fmt.Sprintf("the sum of %s.%s passes the limit %s.%s of the invariant %s", child, column, parent, limit, name)
	return "\nBEGIN\n" +
		"  IF NEW." + sqlIdentifier(ref) + " IS NULL THEN\n    RETURN NULL;\n  END IF;\n" +
		"  PERFORM 1 FROM public." + sqlIdentifier(parent) + " p WHERE " + parentKey + " FOR NO KEY UPDATE;\n" +
		"  IF (SELECT COALESCE(sum(c." + sqlIdentifier(column) + "), 0) FROM public." + sqlIdentifier(child) + " c WHERE " + childKey + ")\n" +
		"     > (SELECT p." + sqlIdentifier(limit) + " FROM public." + sqlIdentifier(parent) + " p WHERE " + parentKey + ") THEN\n" +
		"    RAISE EXCEPTION USING ERRCODE = 'check_violation', CONSTRAINT = " + sqlString(name) + ", TABLE = " + sqlString(child) +
		", COLUMN = " + sqlString(column) + ", MESSAGE = " + sqlString(message) + ";\n" +
		"  END IF;\n  RETURN NULL;\nEND\n"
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

// InvariantConstraints gives, for the entity, the declared field that each sum_limit on it sums, by the name of the
// invariant, which the error of its trigger names as the constraint: the command generator puts each in the
// Constraints of the entity, so a write that passes the limit is invalid, naming the field, and never an internal
// error (ST-SUP-RC01-OC19).
func InvariantConstraints(invariants []types.DeclaredInvariant, entity types.Entity) map[string]string {
	out := map[string]string{}
	for _, invariant := range invariants {
		name, field, _ := strings.Cut(invariant.On, ".")
		if invariant.Kind != invariantSumLimit || name != entity.Name {
			continue
		}
		if f, ok := invariantField(entity, field); ok {
			out[invariant.Name] = f.Name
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
