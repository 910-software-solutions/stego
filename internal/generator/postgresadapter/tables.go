package postgresadapter

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"fmt"
	"go/format"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The tables of the runtime data path (ST-SUP-RC01-OC41), the only data path (ST-SUP-RC20-OC39): the generated
// commands and queries carry all data access, the migration 001_initial is the SQL text of the tables of the
// declaration, and the adapter emits no store, no entity model and no migration of models. The migration ledger, the
// schema generation marker and the row-level security of the tenancy component go through the same ledger as every
// other migration (ST-SUP-RC01-OC11).
//
// The shape of each table is fixed by the declaration alone and in this order: the tenant column of an owned
// entity in a pooled service (ST-SUP-RC01-OC40), the key id, each declared field, created_time and updated_time,
// the resource version that a write carries (ST-SUP-RP10-LC24) and, for a protected entity, the
// authorization token (ST-SUP-RC29-OC06). The tables follow their references and then their names, never the order
// of the declaration, so that the same entities give the same body and the same ledger digest.

// tablesFile is the Go file of the runtime data path that holds the SQL text of 001_initial, and tablesConstant
// the name of that constant.
const (
	tablesFile     = "tables.go"
	tablesConstant = "InitialTables"
)

// tableColumns are the columns of every table that the declaration does not name, after its fields.
const (
	createdColumn = "created_time"
	updatedColumn = "updated_time"
	versionColumn = "version"
	tokenColumn   = "authz_token"
	keyColumn     = "id"
)

// storeOnly names the declaration settings of an entity that only the GORM store carried out: the runtime data
// path has no deleted rows, no observations and no conditions, so the adapter refuses them rather than drop them.
func storeOnly(entity types.Entity) string {
	switch {
	case len(entity.GenerationFields) > 0:
		return "generation_fields"
	case len(entity.Observations) > 0:
		return "observations"
	case len(entity.Conditions) > 0:
		return "conditions"
	case len(entity.CleanupOwners) > 0:
		return "cleanup_owners"
	case len(entity.CleanupTargets) > 0:
		return "cleanup_targets"
	case entity.Versioned:
		return "versioned"
	case slices.ContainsFunc(entity.Fields, func(f types.Field) bool { return f.UniqueWhenLive }):
		return "unique_when_live"
	}
	return ""
}

// removedStore is the cause that each refusal of a declaration of the removed GORM store names.
const removedStore = "STEGO serves data only through the generated commands and queries, and the GORM store that served it before is removed (ST-SUP-RC20-OC39)"

// validateRuntimeData refuses a service with entities that the runtime data path cannot serve, with the setting to
// change. Every such declaration had this component as its GORM store, so the refusal is here: a component set
// without the command or the query component, which carry all data access, and an entity setting that only the
// store carried out. The migration ledger exists only with schema_generation, and a SQL table cannot be created
// twice, so the path needs it.
func validateRuntimeData(ctx gen.Context) error {
	if ctx.PeerNamespaces["command"] == "" || ctx.PeerNamespaces["query"] == "" {
		return fmt.Errorf("postgres-adapter: the service declares entities, and its component set has no command or query component: %s; add the command and query components, or use an archetype that holds them", removedStore)
	}
	if ctx.ComponentConfig["schema_generation"] == nil {
		return fmt.Errorf("postgres-adapter needs schema_generation: its tables are SQL migrations, which only the migration ledger applies once")
	}
	for _, entity := range ctx.Entities {
		if setting := storeOnly(entity); setting != "" {
			return fmt.Errorf("postgres-adapter: entity %s: %s is a setting of the GORM store: %s; remove the setting", entity.Name, setting, removedStore)
		}
		// PostgreSQL cuts a longer name to 63 bytes, so two long names could become one column or one table.
		if table := tableName(entity.Name); len(table) > 63 {
			return fmt.Errorf("entity %s: the table name %s is longer than 63 bytes, which PostgreSQL cuts", entity.Name, table)
		}
		for _, field := range entity.Fields {
			if len(field.ColumnName()) > 63 {
				return fmt.Errorf("entity %s: the field name %s is longer than 63 bytes, which PostgreSQL cuts", entity.Name, field.ColumnName())
			}
		}
	}
	return nil
}

// sqlIdentifier quotes a name as a PostgreSQL identifier. The names that the declaration gives are checked to the
// characters of validFieldNamePattern, so a quote is the only character to double.
func sqlIdentifier(name string) string {
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`
}

// sqlString quotes a value as a PostgreSQL string literal.
func sqlString(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "''") + "'"
}

// sqlName joins the parts of a constraint or an index name. PostgreSQL keeps 63 bytes of a name, so a longer name
// keeps its first 46 bytes and adds 16 hexadecimal digits of the digest of the whole name, which keeps it unique.
func sqlName(parts ...string) string {
	name := strings.Join(parts, "_")
	if len(name) <= 63 {
		return name
	}
	sum := sha256.Sum256([]byte(name))
	return name[:46] + "_" + hex.EncodeToString(sum[:8])
}

// columnType gives the PostgreSQL type of a declared field. A reference holds the key of the row it refers to,
// which is a uuid.
func columnType(field types.Field) (string, error) {
	// A secret column holds the sealed bytes of a readable secret, or the Argon2id string of a compare-only one, and
	// never the value (ST-SUP-RC01-OC48).
	if field.Secret() && !field.ClearStored && (field.Type == types.FieldTypeString || field.Type == types.FieldTypeJsonb) {
		if field.CompareOnly {
			return "text", nil
		}
		return "bytea", nil
	}
	switch field.Type {
	case types.FieldTypeString:
		if field.MaxLength != nil {
			return fmt.Sprintf("character varying(%d)", *field.MaxLength), nil
		}
		return "text", nil
	case types.FieldTypeEnum:
		return "text", nil
	case types.FieldTypeRef:
		return "uuid", nil
	case types.FieldTypeInt32:
		return "integer", nil
	case types.FieldTypeInt64:
		return "bigint", nil
	case types.FieldTypeFloat:
		return "real", nil
	case types.FieldTypeDouble:
		return "double precision", nil
	case types.FieldTypeBool:
		return "boolean", nil
	case types.FieldTypeBytes:
		return "bytea", nil
	case types.FieldTypeTimestamp:
		return "timestamp with time zone", nil
	case types.FieldTypeJsonb, types.FieldTypeFile:
		// The column of a file field holds what the rows and the lists need of the file: its ID, its state, its size,
		// its type and its sums. The sealed bytes are in the table of the file runtime (ST-SUP-RC20-OC63).
		return "jsonb", nil
	}
	return "", fmt.Errorf("field %s: the type %q has no column type", field.Name, field.Type)
}

// columnDefault gives the DEFAULT clause of a declared field's default, or "" when it has none. Checking has
// matched the default to the field's type (ST-DECL-EN03); a text default of a timestamp or a jsonb field is a
// literal that PostgreSQL reads as the column's type when the migration runs.
func columnDefault(field types.Field) (string, error) {
	switch value := field.Default.(type) {
	case nil:
		return "", nil
	case string:
		return " DEFAULT " + sqlString(value), nil
	case bool:
		return " DEFAULT " + strconv.FormatBool(value), nil
	case int:
		return " DEFAULT " + strconv.Itoa(value), nil
	case int64:
		return " DEFAULT " + strconv.FormatInt(value, 10), nil
	case uint64:
		return " DEFAULT " + strconv.FormatUint(value, 10), nil
	case float64:
		return " DEFAULT " + strconv.FormatFloat(value, 'g', -1, 64), nil
	}
	return "", fmt.Errorf("field %s: the default %v has no SQL literal", field.Name, field.Default)
}

// literalDefault gives a declared field's default as the schema manifest states it: the value as a quoted literal
// with a cast to the column's type, which the check compares by its value with the default of the column; "" when
// the field has none.
func literalDefault(value any, columnType string) string {
	var text string
	switch v := value.(type) {
	case nil:
		return ""
	case string:
		text = v
	case bool:
		text = strconv.FormatBool(v)
	case int:
		text = strconv.Itoa(v)
	case int64:
		text = strconv.FormatInt(v, 10)
	case uint64:
		text = strconv.FormatUint(v, 10)
	case float64:
		text = strconv.FormatFloat(v, 'g', -1, 64)
	default:
		return ""
	}
	return sqlString(text) + "::" + columnType
}

// checkItem is one CHECK expression of a field: its text in the migration, and its text as pg_get_constraintdef
// writes it, which the schema manifest holds (ST-SUP-RC01-OC12).
type checkItem struct{ source, deparsed string }

// columnChecks gives the CHECK expressions of a declared field of the column type typ: its length bounds, its
// numeric bounds, the finite value of a bounded float, and the declared values of an enum. A pattern stays with
// request validation, because PostgreSQL's regular expressions are not the RE2 expressions that the API checks.
func columnChecks(field types.Field, typ string) []checkItem {
	// The stored form of a secret is not its value: the command runtime checks the declared constraints on the value
	// before it seals it (ST-SUP-RC01-OC48). A secret that an older generator stored in clear kept its CHECKs.
	if field.Secret() && !field.ClearStored {
		return nil
	}
	column := sqlIdentifier(field.ColumnName())
	ref := deparsedName(field.ColumnName())
	var checks []checkItem
	if field.MinLength != nil {
		length := ref
		if typ != "text" {
			length = "(" + ref + ")::text"
		}
		checks = append(checks, checkItem{fmt.Sprintf("char_length(%s) >= %d", column, *field.MinLength),
			fmt.Sprintf("(char_length(%s) >= %d)", length, *field.MinLength)})
	}
	for _, bound := range []struct {
		op    string
		value *float64
	}{{">=", field.Min}, {"<=", field.Max}} {
		if bound.value == nil {
			continue
		}
		literal := strconv.FormatFloat(*bound.value, 'g', -1, 64)
		checks = append(checks, checkItem{column + " " + bound.op + " " + literal, deparsedBound(ref, typ, bound.op, literal)})
	}
	if (field.Min != nil || field.Max != nil) && (field.Type == types.FieldTypeFloat || field.Type == types.FieldTypeDouble) {
		checks = append(checks, checkItem{column + " NOT IN ('NaN'::double precision, 'Infinity'::double precision, '-Infinity'::double precision)",
			"(" + ref + " <> ALL (ARRAY['NaN'::double precision, 'Infinity'::double precision, '-Infinity'::double precision]))"})
	}
	if field.Type == types.FieldTypeEnum && len(field.Values) > 0 {
		values := make([]string, len(field.Values))
		typed := make([]string, len(field.Values))
		for i, value := range field.Values {
			values[i] = sqlString(value)
			typed[i] = sqlString(value) + "::text"
		}
		deparsed := "(" + ref + " = ANY (ARRAY[" + strings.Join(typed, ", ") + "]))"
		if len(typed) == 1 {
			deparsed = "(" + ref + " = " + typed[0] + ")"
		}
		checks = append(checks, checkItem{column + " IN (" + strings.Join(values, ", ") + ")", deparsed})
	}
	return checks
}

// tableOrder gives the entities in the order of their tables: each table after the tables its references need,
// and else by table name, so the order of the declaration does not change the migration body.
func tableOrder(entities []types.Entity) ([]types.Entity, error) {
	named := append([]types.Entity(nil), entities...)
	sort.SliceStable(named, func(i, j int) bool { return tableName(named[i].Name) < tableName(named[j].Name) })
	return topoSortEntities(named)
}

// uniqueKeys gives the column lists of the unique indexes of an entity: each unique field, each unique_composite
// group once, and each upsert key of a collection over the entity with its scope and implicit fields
// (types.Collection.UpsertLookup), in that order. A unique_when_live field is
// unique over all rows, because a command's delete removes the row and leaves no deleted row to leave out.
func uniqueKeys(entity types.Entity, upsertKeys [][]string) [][]string {
	var keys [][]string
	seen := map[string]bool{}
	add := func(columns []string) {
		id := strings.Join(columns, "\x00")
		if seen[id] {
			return
		}
		seen[id] = true
		keys = append(keys, columns)
	}
	for _, field := range entity.Fields {
		if field.Unique {
			add([]string{field.ColumnName()})
		}
	}
	for _, field := range entity.Fields {
		if len(field.UniqueComposite) > 0 {
			add(field.UniqueComposite)
		}
	}
	for _, key := range upsertKeys {
		add(key)
	}
	return keys
}

// tableModel is the shape of one table of the runtime data path, from the declaration alone: the model that both
// the migration 001_initial (tablesSQL) and the schema manifest (schemaManifest) are made from, so the two cannot
// differ (ST-SUP-RC01-OC41, ST-SUP-RC01-OC12). Names are not quoted.
type tableModel struct {
	name string
	// entity is the entity whose table it is.
	entity string
	// owned tells that the table carries the tenant column of a pooled service, which leads the table, its
	// primary key and every index (ST-SUP-RC01-OC40), and has the row-level security of the tenancy component.
	owned bool
	// lead is the tenant column when owned, and else empty.
	lead    []string
	columns []columnModel
	checks  []checkModel
	foreign []foreignModel
	// search are the columns of the search indexes, each after lead; unique are the column lists of the unique
	// indexes, each after lead.
	search []string
	unique [][]string
	// prefix are the columns with a prefix index: the string fields in the search of a listed entity that a schema
	// change of kind index names (gen.Context.PrefixIndexed, ST-SUP-RC01-OC55, decision ST-SUP-Q244). Each keeps a
	// lower-case copy, the stored generated column lowerName(column) of the C collation, and the prefix index is
	// the index of lead and the copy, so a prefix search under row-level security reads it with a range of the copy
	// (decision on the security review sec-73, M2). Only the step of such a change adds them, so no migration that a
	// release applied, 001_initial or the step of an add, changes its body (sec-73, M1).
	prefix []string
	// secret are the columns that hold the sealed bytes or the hash of a secret field, which the manifest marks
	// Secret, so the schema check of the release before takes no unique index of a later step on them
	// (ST-SUP-RP15-LC01; security review of PR #484, L2).
	secret []string
	// tree is the column of the parent of the table of an entity with a tree, or empty for any other table. The table
	// then has the column types.TreeRemovedColumn and the tree index (ST-SUP-RC01-OC59).
	tree string
	// marks are the marks of the rows of an entity with trash or archive, whose columns and CHECKs are in columns and
	// checks, and open is what a change of a mark leaves in the table until its contract step (ST-SUP-RC01-OC60).
	marks markModel
	open  openMark
	// removed is the column of the mark of a removed row (types.RemovedColumnOf) of an entity whose rows other rows
	// follow, or empty for any other table. The table then has an index of its marked rows alone (ST-SUP-RP10-LC79).
	removed string
	// follows are the reference columns by which the rows follow a row of another table (types.Reference.Follows). Each one
	// has an index, which finds the rows below a removed row (ST-SUP-RP10-LC79).
	follows []string
	// invariants are the declared invariants on the entity of the table that the adapter emits after its indexes
	// (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19).
	invariants []invariantModel
}

// columnModel is one column: its name, its type, its NOT NULL, its DEFAULT clause, and its default as the schema
// manifest states it (ST-SUP-RC01-OC12). droppable marks the clear column of an open seal, which the manifest names
// as droppable, because the release goes on after the contract step drops it (ST-SUP-RP15-LC05).
type columnModel struct {
	name, typ, defaultClause, manifestDefault string
	notNull, droppable                        bool
}

// checkModel is one CHECK constraint: its name, its expression, and its definition as pg_get_constraintdef
// writes it.
type checkModel struct{ name, expression, definition string }

// foreignModel is one FOREIGN KEY constraint: its name, its columns, the table it refers to and that table's
// columns.
type foreignModel struct {
	name, table string
	from, to    []string
}

// primaryName, uniqueName and searchName give the names of the primary key, a unique index and a search index of a
// table.
func primaryName(table string) string { return sqlName(table, "pkey") }

func uniqueName(table string, columns []string) string {
	return sqlName(append([]string{table}, append(append([]string{}, columns...), "key")...)...)
}

func searchName(table, column string) string { return sqlName(table, column, "search") }

// prefixName gives the name of the prefix index of a column of a table (ST-SUP-RC01-OC55).
func prefixName(table, column string) string { return sqlName(table, column, "prefix") }

// treeName gives the name of the tree index of a table whose rows name their parent in column (ST-SUP-RC01-OC59).
func treeName(table, column string) string { return sqlName(table, column, "tree") }

// markedName gives the name of the index of the marked rows of a table (ST-SUP-RP10-LC79).
func markedName(table, column string) string { return sqlName(table, column, "marked") }

// followsName gives the name of the index of a reference by which the rows of a table follow others (ST-SUP-RP10-LC79).
func followsName(table, column string) string { return sqlName(table, column, "follows") }

// lowerName gives the name of the lower-case copy of a column: <column>_lower, cut as sqlName cuts a name, as the
// runtime's manifest.LowerColumn and query.LowerColumn give it (ST-SUP-RC01-OC55).
func lowerName(column string) string { return sqlName(column, "lower") }

// UniqueIndexes gives the unique indexes of the declared keys of entity, by the name that the migration gives each
// index, with the columns of its key after the tenant column: each unique field and each unique_composite group
// (uniqueKeys with no upsert key). An entity with trash has two names for each key, the one of the live rows and the one
// that holds each row until the contract step of the trash (ST-SUP-RC01-OC60). The command generator names the fields of a key that a unique violation broke from
// it (ST-SUP-RC32-OC22, ST-SUP-RP10-LC48).
func UniqueIndexes(entity types.Entity) map[string][]string {
	keys := uniqueKeys(entity, nil)
	indexes := make(map[string][]string, len(keys))
	for _, columns := range keys {
		name := uniqueName(tableName(entity.Name), columns)
		indexes[name] = columns
		if entity.Trash != nil {
			indexes[liveName(name)] = columns
		}
	}
	return indexes
}

// tableModels gives the model of each table of the declaration, in the order of tableOrder.
func tableModels(ctx gen.Context) ([]tableModel, error) {
	ordered, err := tableOrder(ctx.Entities)
	if err != nil {
		return nil, err
	}
	key := tenantColumn(ctx)
	owned := map[string]bool{}
	for _, entity := range ctx.Entities {
		owned[entity.Name] = key != "" && ownedEntity(entity)
	}
	upsertKeys := map[string][][]string{}
	for _, collection := range ctx.Collections {
		if len(collection.UpsertKey) > 0 {
			upsertKeys[collection.Entity] = append(upsertKeys[collection.Entity], collection.UpsertLookup())
		}
	}
	within, err := withinKeys(ctx.Entities, owned)
	if err != nil {
		return nil, err
	}
	invariants, err := invariantModels(ctx, owned, key)
	if err != nil {
		return nil, err
	}
	var models []tableModel
	for _, entity := range ordered {
		table := tableModel{name: tableName(entity.Name), entity: entity.Name, owned: owned[entity.Name]}
		if table.owned {
			table.lead = []string{key}
			table.columns = append(table.columns, columnModel{name: key, typ: "text", notNull: true, defaultClause: " DEFAULT current_setting('app.tenant')",
				manifestDefault: "current_setting('app.tenant'::text)"})
		}
		table.columns = append(table.columns, columnModel{name: keyColumn, typ: "uuid", notNull: true})
		for _, field := range entity.Fields {
			columnTypeName, err := columnType(field)
			if err != nil {
				return nil, tableFault(table, fmt.Errorf("entity %s: %w", entity.Name, err))
			}
			fieldDefault, err := columnDefault(field)
			if err != nil {
				return nil, tableFault(table, fmt.Errorf("entity %s: %w", entity.Name, err))
			}
			table.columns = append(table.columns, columnModel{name: field.ColumnName(), typ: columnTypeName,
				notNull: !field.Optional && !field.Computed, defaultClause: fieldDefault, manifestDefault: literalDefault(field.Default, columnTypeName)})
			if field.Secret() && !field.ClearStored {
				table.secret = append(table.secret, field.ColumnName())
			}
			if checks := columnChecks(field, columnTypeName); len(checks) > 0 {
				table.checks = append(table.checks, checkModel{name: sqlName(table.name, field.ColumnName(), "check"),
					expression: joinChecks(checks, false), definition: "CHECK (" + joinChecks(checks, true) + ")"})
			}
		}
		table.columns = append(table.columns,
			columnModel{name: createdColumn, typ: "timestamp with time zone", notNull: true, defaultClause: " DEFAULT now()", manifestDefault: "now()"},
			columnModel{name: updatedColumn, typ: "timestamp with time zone", notNull: true, defaultClause: " DEFAULT now()", manifestDefault: "now()"},
			columnModel{name: versionColumn, typ: "bigint", notNull: true, defaultClause: " DEFAULT 1", manifestDefault: "1"})
		if entity.ResourceType != "" {
			table.columns = append(table.columns, columnModel{name: tokenColumn, typ: "text", notNull: true, defaultClause: " DEFAULT ''", manifestDefault: "''::text"})
		}
		if table.tree, err = treeColumn(entity); err != nil {
			return nil, tableFault(table, err)
		}
		if table.tree != "" {
			table.columns = append(table.columns, columnModel{name: types.TreeRemovedColumn, typ: "timestamp with time zone"})
		}
		table.marks = marksOf(ctx, entity)
		if err := markedField(entity, table.marks); err != nil {
			return nil, tableFault(table, err)
		}
		table.columns = append(table.columns, table.marks.columns()...)
		table.checks = append(table.checks, table.marks.checks(table.name)...)
		if types.KeepsRemovedColumn(slices.Concat(ctx.Entities, ctx.DroppedEntities), ctx.SchemaChanges, entity.Name) {
			if table.removed = types.RemovedColumn; table.tree != "" {
				table.removed = types.TreeRemovedColumn
			}
			if slices.ContainsFunc(entity.Fields, func(f types.Field) bool { return f.ColumnName() == table.removed }) {
				return nil, tableFault(table, fmt.Errorf("entity %s: a field takes the name of the column %s, which the table of an entity gets whose rows other rows follow; give the field another name", entity.Name, table.removed))
			}
			if table.tree == "" {
				table.columns = append(table.columns, columnModel{name: table.removed, typ: "timestamp with time zone"})
			}
		}
		for _, field := range entity.Fields {
			if field.Type != types.FieldTypeRef || field.To == "" {
				continue
			}
			if types.KeepsFollowsIndex(ctx.SchemaChanges, entity, field.Name) {
				table.follows = append(table.follows, field.ColumnName())
			}
			from, to := []string{field.ColumnName()}, []string{keyColumn}
			if table.owned && owned[field.To] {
				from, to = append(append([]string{}, table.lead...), from...), append(append([]string{}, table.lead...), to...)
			}
			table.foreign = append(table.foreign, foreignModel{name: sqlName(table.name, field.ColumnName(), "fkey"), table: tableName(field.To), from: from, to: to})
		}
		for _, key := range within.from[entity.Name] {
			table.foreign = append(table.foreign, key.foreign(table.lead))
			if check, ok := key.check(); ok {
				table.checks = append(table.checks, check)
			}
		}
		searched := entity
		if treeAdopted(ctx, entity.Name) {
			// The table keeps the search index that its parent had before the step of the tree, which only adds.
			searched.Tree = nil
		}
		table.search = searchColumns(searched, ctx.Collections)
		table.prefix = prefixColumns(ctx, entity)
		table.unique = uniqueKeys(entity, upsertKeys[entity.Name])
		for _, columns := range within.to[entity.Name] {
			if !slices.ContainsFunc(table.unique, func(u []string) bool { return slices.Equal(u, columns) }) {
				table.unique = append(table.unique, columns)
			}
		}
		table.invariants = invariants[entity.Name]
		models = append(models, table)
	}
	if err := checkNamesApart(models); err != nil {
		return nil, err
	}
	if err := checkStartable(models); err != nil {
		return nil, err
	}
	return models, nil
}

// tableFault gives err as a fault of the entity of the table, so that checking names the entity by its path.
func tableFault(table tableModel, err error) error {
	return &gen.DeclarationFault{Entity: table.entity, Err: err}
}

// checkNamesApart refuses two constraints of one table, or two tables or indexes of the schema, that take the same
// name. PostgreSQL refuses such a migration only when it runs; generation names both parts here, before any
// migration is written. The names stay as they are, so no database that holds them needs a rename (sec-413 I1): a
// field named <reference>_within, for example, gives its foreign key the name of the composite key of a within on
// <reference>.
func checkNamesApart(models []tableModel) error {
	relations, functions := map[string]string{}, map[string]string{}
	for _, table := range models {
		for _, invariant := range table.invariants {
			if invariant.kind == invariantSumLimit {
				functions[invariant.name] = "the trigger of the declared invariant " + invariant.name
			}
		}
	}
	claim := func(names map[string]string, name, part string) error {
		if other, ok := names[name]; ok {
			return fmt.Errorf("the names of %s and %s are both %s; give one of the fields another name so that the database can hold both", other, part, name)
		}
		names[name] = part
		return nil
	}
	for _, table := range models {
		if err := claim(relations, table.name, "the table "+table.name); err != nil {
			return tableFault(table, err)
		}
	}
	for _, table := range models {
		constraints := map[string]string{}
		primary := primaryName(table.name)
		if err := claim(constraints, primary, "the primary key of "+table.name); err != nil {
			return tableFault(table, err)
		}
		if err := claim(relations, primary, "the primary key of "+table.name); err != nil {
			return tableFault(table, err)
		}
		for _, check := range table.checks {
			if err := claim(constraints, check.name, "the CHECK "+check.name+" of "+table.name); err != nil {
				return tableFault(table, err)
			}
		}
		for _, fk := range table.foreign {
			if err := claim(constraints, fk.name, "the foreign key from "+table.name+" ("+strings.Join(fk.from, ", ")+")"); err != nil {
				return tableFault(table, err)
			}
		}
		for _, columns := range table.unique {
			name, _, _ := uniqueLive(table, columns)
			if err := claim(relations, name, "the unique index of "+table.name+" ("+strings.Join(columns, ", ")+")"); err != nil {
				return tableFault(table, err)
			}
		}
		for _, column := range table.search {
			if err := claim(relations, searchName(table.name, column), "the search index of "+table.name+" ("+column+")"); err != nil {
				return tableFault(table, err)
			}
		}
		for _, column := range table.prefix {
			if err := claim(relations, prefixName(table.name, column), "the prefix index of "+table.name+" ("+column+")"); err != nil {
				return tableFault(table, err)
			}
		}
		if table.tree != "" {
			if err := claim(relations, treeName(table.name, table.tree), "the tree index of "+table.name+" ("+table.tree+")"); err != nil {
				return tableFault(table, err)
			}
		}
		for _, index := range markedIndexes(table, table.marks) {
			if err := claim(relations, index.name(), "the index of the marked rows of "+table.name+" ("+index.column+")"); err != nil {
				return tableFault(table, err)
			}
		}
		for _, column := range table.follows {
			if err := claim(relations, followsName(table.name, column), "the index of the rows of "+table.name+" that follow by "+column); err != nil {
				return tableFault(table, err)
			}
		}
		if table.removed != "" {
			if err := claim(relations, markedName(table.name, table.removed), "the index of the removed rows of "+table.name); err != nil {
				return tableFault(table, err)
			}
		}
		for _, invariant := range table.invariants {
			switch {
			case invariant.kind == invariantUnique:
				if err := claim(relations, invariant.index, "the index of the declared invariant "+invariant.name); err != nil {
					return tableFault(table, err)
				}
			case invariant.restore != "":
				if err := claim(functions, invariant.restoreName(), "the restore trigger of the declared invariant "+invariant.name); err != nil {
					return tableFault(table, err)
				}
			}
		}
		// The lower-case copy of a column with a prefix index is a column of the table too.
		columns := map[string]string{}
		for _, column := range table.columns {
			columns[column.name] = "the column " + column.name + " of " + table.name
		}
		for _, column := range table.prefix {
			if err := claim(columns, lowerName(column), "the lower-case copy of "+table.name+"."+column); err != nil {
				return tableFault(table, err)
			}
		}
	}
	// A declared invariant names its index or its constraint trigger, and the command maps an error of the database
	// to a field by that name or by the name of a column, so the name of an invariant is no column, CHECK or foreign
	// key of a table it is on: of its entity, and for a sum_limit of the parent too (security review of PR #75, I2).
	byTable := map[string]tableModel{}
	for _, table := range models {
		byTable[table.name] = table
	}
	for _, table := range models {
		for _, invariant := range table.invariants {
			on := []tableModel{table}
			if invariant.kind == invariantSumLimit {
				on = append(on, byTable[invariant.parentTable])
			}
			for _, t := range on {
				names := map[string]string{primaryName(t.name): "the primary key"}
				for _, column := range t.columns {
					names[column.name] = "the column"
				}
				for _, check := range t.checks {
					names[check.name] = "the CHECK"
				}
				for _, fk := range t.foreign {
					names[fk.name] = "the foreign key"
				}
				for _, column := range t.prefix {
					names[lowerName(column)] = "the lower-case copy column"
				}
				if t.owned {
					names[TenantKeyName(t.name, t.lead[0])] = "the foreign key"
				}
				if part, ok := names[invariant.name]; ok {
					return fmt.Errorf("declared invariant %s: its name is the name of %s %s of the table %s, and the database and the command name both by it; give the invariant another name",
						invariant.name, part, invariant.name, t.name)
				}
			}
		}
	}
	return nil
}

// treeColumn gives the column of the parent of an entity with a tree, or empty for any other entity. It refuses a
// parent that is not a reference of the entity to itself, and a field with the name of the column that the adapter adds.
func treeColumn(entity types.Entity) (string, error) {
	if entity.Tree == nil {
		return "", nil
	}
	parent := ""
	for _, field := range entity.Fields {
		if field.ColumnName() == types.TreeRemovedColumn {
			return "", fmt.Errorf("entity %s: the field %s takes the name of the column that a tree adds to its table; give it another name", entity.Name, field.Name)
		}
		if field.Name == entity.Tree.Parent && field.Type == types.FieldTypeRef && field.To == entity.Name && field.Optional {
			parent = field.ColumnName()
		}
	}
	if parent == "" {
		return "", fmt.Errorf("entity %s: the parent %s of its tree is not an optional reference of the entity to itself", entity.Name, entity.Tree.Parent)
	}
	return parent, nil
}

// treeAdopted tells whether a schema change makes the entity a tree, so that its table was there before the tree
// (ST-SUP-RC01-OC59).
func treeAdopted(ctx gen.Context, entity string) bool {
	return slices.ContainsFunc(ctx.SchemaChanges, func(c types.SchemaChange) bool { return c.Kind == "tree" && c.Entity == entity })
}

// withinKey is the composite key of one reference that declares within a field (ST-SUP-RC01-OC46): the referring
// table and its reference column, the referenced table, and the column of the within field in each table.
type withinKey struct {
	table, column, referenced, own, theirs string
	// optional tells that the within field of the referring table may be NULL: it is the scope field of a
	// collection, which ST-DECL-INV93 accepts.
	optional bool
}

// WithinKeyName gives the name of the composite foreign key of the reference column of the table of entity, which
// the runtime maps to the refusal of the reference (ST-SUP-RP10-LC37).
func WithinKeyName(entity, column string) string {
	return sqlName(tableName(entity), column, "within", "fkey")
}

// foreign gives the foreign key of the within key: the tenant column lead, the within field and the reference onto
// the unique key of the tenant column, the within field and the key id of the referenced table, MATCH SIMPLE, so a
// reference that is not set is not checked.
func (k withinKey) foreign(lead []string) foreignModel {
	return foreignModel{name: sqlName(k.table, k.column, "within", "fkey"), table: k.referenced,
		from: append(append([]string{}, lead...), k.own, k.column), to: append(append([]string{}, lead...), k.theirs, keyColumn)}
}

// CheckName gives the name of the CHECK of the declared constraints of the column of the table of entity: its length
// and numeric bounds and its enum values. The command runtime maps its violation to the declared field
// (walkthrough 10, B4).
func CheckName(entity, column string) string { return sqlName(tableName(entity), column, "check") }

// ForeignKeyName gives the name of the foreign key of the reference column of the table of entity.
func ForeignKeyName(entity, column string) string { return sqlName(tableName(entity), column, "fkey") }

// WithinCheckName gives the name of the CHECK that holds the within field of the table of entity set when its
// reference column is set. The suffix wcheck keeps it apart from the CHECK of a field named <column>_within.
func WithinCheckName(entity, column string) string {
	return sqlName(tableName(entity), column, "wcheck")
}

// check gives the CHECK of a within key whose within field may be NULL: the reference is NULL or the within field is
// set. MATCH SIMPLE checks no key that holds a NULL, so without it a row written outside the collection whose scope
// field is the within field (a second collection or a worker) could refer to a row of another ancestor (security
// review of PR #413, L1). A within field that is NOT NULL needs no CHECK.
func (k withinKey) check() (checkModel, bool) {
	if !k.optional {
		return checkModel{}, false
	}
	expression := sqlIdentifier(k.column) + " IS NULL OR " + sqlIdentifier(k.own) + " IS NOT NULL"
	definition := "CHECK (((" + deparsedName(k.column) + " IS NULL) OR (" + deparsedName(k.own) + " IS NOT NULL)))"
	return checkModel{name: sqlName(k.table, k.column, "wcheck"), expression: expression, definition: definition}, true
}

// withinKeySet holds, for each entity, the within keys of its references (from) and the column lists, after the tenant
// column, of the unique keys that the within keys of other tables need on its table (to).
type withinKeySet struct {
	from map[string][]withinKey
	to   map[string][][]string
}

// withinKeys gives the composite key of each reference that declares within a field (ST-DECL-INV93,
// ST-SUP-RC01-OC46), in the order of the entities and of their fields. Of the references of an entity to itself it
// takes only the parent of a tree, whose key keeps a row and its parent in one container (ST-DECL-INV118). It refuses
// a within of two tables of which only one holds the tenant column, whose keys cannot match.
func withinKeys(entities []types.Entity, owned map[string]bool) (withinKeySet, error) {
	set := withinKeySet{from: map[string][]withinKey{}, to: map[string][][]string{}}
	byName := map[string]types.Entity{}
	for _, e := range entities {
		byName[e.Name] = e
	}
	column := func(e types.Entity, name string) (string, bool) {
		for _, f := range e.Fields {
			if f.Name == name {
				return f.ColumnName(), true
			}
		}
		return "", false
	}
	optional := func(e types.Entity, name string) bool {
		for _, f := range e.Fields {
			if f.Name == name {
				return f.Optional
			}
		}
		return false
	}
	for _, e := range entities {
		for _, field := range e.Fields {
			ref, ok := e.References[field.Name]
			within := ref.WithinField()
			if !ok || within == "" || field.Type != types.FieldTypeRef {
				continue
			}
			to, known := byName[field.To]
			own, ownOK := column(e, within)
			theirs, theirsOK := column(to, within)
			switch {
			case !known || !ownOK || !theirsOK:
				return withinKeySet{}, fmt.Errorf("entity %s: the reference %s is held within %s, which %s and %s do not both declare", e.Name, field.Name, within, e.Name, field.To)
			case field.To == e.Name && (e.Tree == nil || e.Tree.Parent != field.Name):
				return withinKeySet{}, fmt.Errorf("entity %s: the reference %s refers to its own entity and is held within %s; the composite key of a reference to its own table is built only for the parent of a tree", e.Name, field.Name, within)
			case owned[e.Name] != owned[field.To]:
				return withinKeySet{}, fmt.Errorf("entity %s: the reference %s is held within %s, but only one of %s and %s holds the tenant column, so the composite key cannot match", e.Name, field.Name, within, e.Name, field.To)
			}
			set.from[e.Name] = append(set.from[e.Name], withinKey{table: tableName(e.Name), column: field.ColumnName(), referenced: tableName(field.To), own: own, theirs: theirs,
				optional: optional(e, within)})
			columns := []string{theirs, keyColumn}
			if !slices.ContainsFunc(set.to[field.To], func(c []string) bool { return slices.Equal(c, columns) }) {
				set.to[field.To] = append(set.to[field.To], columns)
			}
		}
	}
	return set, nil
}

// quoted quotes each name as a PostgreSQL identifier.
func quoted(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = sqlIdentifier(n)
	}
	return out
}

// tablesSQL gives the SQL text of 001_initial on the runtime data path: one CREATE TABLE for each entity of the
// baseline, the declaration with every schema step undone (gen.Context.AtSchemaStep), and one CREATE UNIQUE INDEX
// for each of its unique keys, from the declaration alone (ST-SUP-RC01-OC41). The steps add the rest in migrations
// of their own (schemaSteps), so the body and its ledger digest stay those of the first release. In a pooled service
// the tenant column leads the table, its primary key, every index and every foreign key to another owned table
// (ST-SUP-RC01-OC40).
func tablesSQL(ctx gen.Context) (string, error) {
	baseline, err := ctx.AtSchemaStep(0)
	if err != nil {
		return "", err
	}
	models, err := tableModels(baseline)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	for _, table := range models {
		out.WriteString(createTableSQL(table))
	}
	return out.String(), nil
}

// BaselineTable is what the migration 001_initial holds for one table of the baseline: the entity whose table it is,
// the name of the table, its CREATE TABLE statement and its indexes.
type BaselineTable struct {
	Entity, Table, Create, Indexes string
}

// Baseline gives what a release with the declaration of ctx writes for its baseline: each table of 001_initial in
// its order (tablesSQL), and the digest of the stored shape that the schema marker holds (markerDefinitions). The
// check against the base compares it for the base and the head (ST-GEN-INV33), so an edit that changes either one,
// such as a new order of the fields or a field that leaves a search index, is refused before a release fails the
// ledger or the marker check of a database with rows.
func Baseline(ctx gen.Context) ([]BaselineTable, string, error) {
	baseline, err := ctx.AtSchemaStep(0)
	if err != nil {
		return nil, "", err
	}
	models, err := tableModels(baseline)
	if err != nil {
		return nil, "", err
	}
	tables := make([]BaselineTable, len(models))
	for i, table := range models {
		tables[i] = BaselineTable{Entity: table.entity, Table: table.name, Create: tableSQL(table), Indexes: indexSQL(table)}
	}
	marker, _, err := markerDefinitions(ctx)
	if err != nil {
		return nil, "", err
	}
	return tables, marker, nil
}

// columnSQL gives the definition of one column, as CREATE TABLE and ADD COLUMN write it.
func columnSQL(column columnModel) string {
	line := sqlIdentifier(column.name) + " " + column.typ
	if column.notNull {
		line += " NOT NULL"
	}
	return line + column.defaultClause
}

// foreignSQL gives the FOREIGN KEY clause of one foreign key, after its CONSTRAINT name.
func foreignSQL(fk foreignModel) string {
	return "FOREIGN KEY (" + strings.Join(quoted(fk.from), ", ") + ") REFERENCES public." + sqlIdentifier(fk.table) + " (" + strings.Join(quoted(fk.to), ", ") + ")"
}

// searchIndexSQL and uniqueIndexSQL give the statements of a search index and of a unique index of a table. A search
// index orders text in code-point order (decision of the Product owner, 2026-12-17): the tenant column and a text or
// character varying column are keys of the C collation (searchKeys), so a comparison of two long strings costs no
// collation of the locale of the database. The statement names the collation with its schema, pg_catalog."C", as
// lowerColumnSQL does, so no collation of another schema on the search path of the migration takes its place
// (security review sec-73, I1). The releases before gave no
// COLLATE in a CREATE INDEX statement, so the statement of a release before is this one with each COLLATE removed.
func searchIndexSQL(table tableModel, column string) string {
	keys, collated := searchKeys(table, column)
	parts := quoted(keys)
	for i := range parts {
		if collated[i] {
			parts[i] += ` COLLATE pg_catalog."C"`
		}
	}
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s);\n", sqlIdentifier(searchName(table.name, column)),
		sqlIdentifier(table.name), strings.Join(parts, ", "))
}

// searchKeys gives the key columns of the search index of a column, the tenant column of an owned table and then the
// column, and for each whether the index orders it in the C collation: the tenant column and a column of the type
// text or character varying. A uuid, a number or a boolean has no collation.
func searchKeys(table tableModel, column string) ([]string, []bool) {
	keys := append(append([]string{}, table.lead...), column)
	collated := make([]bool, len(keys))
	for i, key := range keys {
		c, ok := findColumn(table, key)
		collated[i] = ok && collatable(c.typ)
	}
	return keys, collated
}

// collatable tells whether a column of the type typ takes a collation in a search index: text and character
// varying.
func collatable(typ string) bool {
	return typ == "text" || strings.HasPrefix(typ, "character varying")
}

// CodePointSearch gives what the query runtime reads of the search indexes of the table of entity (query.Spec
// CodePoint and Collated): codePoint tells that the table has search indexes, each led by the tenant column of the C
// collation, and collated are the columns of the search of the type text or character varying, in the entity's
// order, which the indexes order in the C collation (searchIndexSQL). key is the tenant column of a pooled service,
// or "" for none; a table with no tenant column has no codePoint.
func CodePointSearch(entity types.Entity, collections []types.Collection, key string) (codePoint bool, collated []string) {
	columns := searchColumns(entity, collections)
	if len(columns) == 0 {
		return false, nil
	}
	byColumn := map[string]types.Field{}
	for _, f := range entity.Fields {
		byColumn[f.ColumnName()] = f
	}
	for _, column := range columns {
		if typ, err := columnType(byColumn[column]); err == nil && collatable(typ) {
			collated = append(collated, column)
		}
	}
	return key != "" && ownedEntity(entity), collated
}

// lowerColumnSQL gives the statement that adds the lower-case copy of a column (ST-SUP-RC01-OC55; decision on the
// security review sec-73, M2): the stored generated column lowerName(column), text of the C collation, generated
// always as lower(column). A prefix search reads the copy with a range of the C collation, whose operators are
// leakproof, so under row-level security its index serves the search, while lower(column) or LIKE would read every
// row of the tenant. The function is named with its schema, so no function of another schema on the search path of
// the migration takes its place. On a table with rows the statement writes each row again under an ACCESS EXCLUSIVE
// lock, within the statement timeout of a step.
func lowerColumnSQL(table tableModel, column string) string {
	return fmt.Sprintf("ALTER TABLE public.%s ADD COLUMN %s text COLLATE pg_catalog.\"C\" GENERATED ALWAYS AS (pg_catalog.lower(%s)) STORED;\n",
		sqlIdentifier(table.name), sqlIdentifier(lowerName(column)), sqlIdentifier(column))
}

// lowerExpression gives the expression of the lower-case copy of a column as pg_get_expr gives it, which follows the
// type of the column: lower takes text, so PostgreSQL casts a character varying column, the column of a string
// field with max_length, and writes lower((column)::text); a text column is lower(column) (security review sec-73,
// H1). The schema check of a start compares the copy with it (manifest.Column.Generated).
func lowerExpression(table tableModel, column string) string {
	argument := deparsedName(column)
	if c, ok := findColumn(table, column); ok && strings.HasPrefix(c.typ, "character varying") {
		argument = "(" + argument + ")::text"
	}
	return "lower(" + argument + ")"
}

// prefixIndexSQL gives the statement of the prefix index of a column (ST-SUP-RC01-OC55): the tenant column, then the
// lower-case copy of the column (lowerColumnSQL), with the default operator class and the C collation of the copy,
// so the range of a prefix search uses it (ST-SUP-RP11-LC25).
func prefixIndexSQL(table tableModel, column string) string {
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s);\n", sqlIdentifier(prefixName(table.name, column)),
		sqlIdentifier(table.name), strings.Join(quoted(append(append([]string{}, table.lead...), lowerName(column))), ", "))
}

// prefixIndexDefinition gives the definition of the prefix index of a column as pg_get_indexdef writes it. The
// migration of the index step checks the index against it (indexBuilt).
func prefixIndexDefinition(table tableModel, column string) string {
	return "CREATE INDEX " + deparsedName(prefixName(table.name, column)) + " ON public." + deparsedName(table.name) +
		" USING btree (" + deparsedList(append(append([]string{}, table.lead...), lowerName(column))) + ")"
}

// treeKeys gives the key columns of the tree index: the tenant column, the parent and the key. The index serves each
// read of one level: the rows below a row in the order of their IDs, and with them the walks down and the counts, and
// the check of the foreign key of the parent when a row is deleted. The walks up read the primary key.
func treeKeys(table tableModel) []string {
	return append(append([]string{}, table.lead...), table.tree, keyColumn)
}

// treeIndexSQL gives the statement of the tree index (ST-SUP-RC01-OC59). Its tenant column has no COLLATE, as in a
// prefix index and unlike a search index: each statement of a tree and the tenant policy compare the tenant in the
// default collation, and PostgreSQL uses an index only for a compare in the collation of the key.
func treeIndexSQL(table tableModel) string {
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s);\n", sqlIdentifier(treeName(table.name, table.tree)),
		sqlIdentifier(table.name), strings.Join(quoted(treeKeys(table)), ", "))
}

// treeIndexDefinition gives the definition of the tree index as pg_get_indexdef writes it, which the migration of the
// step that builds it checks (indexBuilt).
func treeIndexDefinition(table tableModel) string {
	return "CREATE INDEX " + deparsedName(treeName(table.name, table.tree)) + " ON public." + deparsedName(table.name) +
		" USING btree (" + deparsedList(treeKeys(table)) + ")"
}

// followsKeys gives the key columns of the index of a reference by which the rows follow others: the tenant column, the
// reference and the key, in which a removal reads the rows. Its tenant column has no COLLATE, as in the tree index.
func followsKeys(table tableModel, column string) []string {
	return append(append([]string{}, table.lead...), column, keyColumn)
}

func followsIndexSQL(table tableModel, column string) string {
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s);\n", sqlIdentifier(followsName(table.name, column)),
		sqlIdentifier(table.name), strings.Join(quoted(followsKeys(table, column)), ", "))
}

// followsIndexDefinition gives the definition of that index as pg_get_indexdef writes it.
func followsIndexDefinition(table tableModel, column string) string {
	return "CREATE INDEX " + deparsedName(followsName(table.name, column)) + " ON public." + deparsedName(table.name) +
		" USING btree (" + deparsedList(followsKeys(table, column)) + ")"
}

// markedKeys gives the key columns of the index of the marked rows: the tenant column and the key. Nearly always it holds
// no row, so a statement that asks whether the tenant has a marked row reads next to nothing (ST-SUP-RP10-LC79).
func markedKeys(table tableModel) []string {
	return append(append([]string{}, table.lead...), keyColumn)
}

// markedPredicate is the predicate of the index of the marked rows, as pg_get_expr writes it.
func markedPredicate(table tableModel) string {
	return "(" + deparsedName(table.removed) + " IS NOT NULL)"
}

func markedIndexSQL(table tableModel) string {
	return fmt.Sprintf("CREATE INDEX %s ON public.%s (%s) WHERE %s IS NOT NULL;\n", sqlIdentifier(markedName(table.name, table.removed)),
		sqlIdentifier(table.name), strings.Join(quoted(markedKeys(table)), ", "), sqlIdentifier(table.removed))
}

// markedIndexDefinition gives the definition of the index of the marked rows as pg_get_indexdef writes it.
func markedIndexDefinition(table tableModel) string {
	return "CREATE INDEX " + deparsedName(markedName(table.name, table.removed)) + " ON public." + deparsedName(table.name) +
		" USING btree (" + deparsedList(markedKeys(table)) + ") WHERE " + markedPredicate(table)
}

func uniqueIndexSQL(table tableModel, columns []string) string {
	name, where, _ := uniqueLive(table, columns)
	if where != "" {
		where = " WHERE " + where
	}
	return fmt.Sprintf("CREATE UNIQUE INDEX %s ON public.%s (%s)%s;\n", sqlIdentifier(name),
		sqlIdentifier(table.name), uniqueKeySQL(table, append(append([]string{}, table.lead...), columns...), false), where)
}

// textColumn tells whether the column of the table holds text, of the type text or character varying, whose key in a
// unique index takes the C collation.
func textColumn(table tableModel, name string) bool {
	c, ok := findColumn(table, name)
	return ok && (c.typ == "text" || strings.HasPrefix(c.typ, "character varying"))
}

// uniqueKeySQL gives the key of a unique index of the table over columns: each column quoted, as the migration writes
// it (deparsed false), or as pg_get_indexdef writes it (deparsed true), and each text column with the C collation.
// Under a glibc locale a compare of two long text values of the default collation costs time that grows with the
// square of their length, and an insert compares the new key with a key on each level of the index, so a client
// could stall the writes of the table with long values; the C collation compares bytes, in code-point order (decision
// of John, 2026-12-17). It is deterministic, as the default collation is, so the index refuses the same duplicates.
func uniqueKeySQL(table tableModel, columns []string, deparsed bool) string {
	out := make([]string, len(columns))
	for i, column := range columns {
		if deparsed {
			out[i] = deparsedName(column)
		} else {
			out[i] = sqlIdentifier(column)
		}
		// The statement names the collation with its schema, as searchIndexSQL does, so no collation of another schema
		// on the search path of the migration takes its place (security review sec-73, I1); pg_get_indexdef names a
		// collation of pg_catalog with no schema.
		if textColumn(table, column) && deparsed {
			out[i] += ` COLLATE "C"`
		} else if textColumn(table, column) {
			out[i] += ` COLLATE pg_catalog."C"`
		}
	}
	return strings.Join(out, ", ")
}

// searchIndexDefinition and uniqueIndexDefinition give the definitions of a search index and of a unique index of a
// table as pg_get_indexdef writes them, which the migration of a step that builds the index checks before its ledger
// row (ST-SUP-RC01-OC38).
func searchIndexDefinition(table tableModel, column string) string {
	keys, collated := searchKeys(table, column)
	parts := make([]string, len(keys))
	for i, key := range keys {
		parts[i] = deparsedName(key)
		if collated[i] {
			// pg_get_indexdef names a collation of pg_catalog with no schema.
			parts[i] += ` COLLATE "C"`
		}
	}
	return "CREATE INDEX " + deparsedName(searchName(table.name, column)) + " ON public." + deparsedName(table.name) +
		" USING btree (" + strings.Join(parts, ", ") + ")"
}

func uniqueIndexDefinition(table tableModel, columns []string) string {
	name, _, predicate := uniqueLive(table, columns)
	if predicate != "" {
		predicate = " WHERE " + predicate
	}
	return "CREATE UNIQUE INDEX " + deparsedName(name) + " ON public." + deparsedName(table.name) +
		" USING btree (" + uniqueKeySQL(table, append(append([]string{}, table.lead...), columns...), true) + ")" + predicate
}

// createTableSQL gives the CREATE TABLE of one table and its indexes: the text of the table in 001_initial, and in
// the step that adds its entity.
func createTableSQL(table tableModel) string {
	return tableSQL(table) + indexSQL(table)
}

// tableSQL gives the CREATE TABLE statement of one table, with its columns and constraints and no index.
func tableSQL(table tableModel) string {
	var out strings.Builder
	var lines []string
	for _, column := range table.columns {
		lines = append(lines, columnSQL(column))
	}
	lines = append(lines, "CONSTRAINT "+sqlIdentifier(primaryName(table.name))+" PRIMARY KEY ("+strings.Join(quoted(append(append([]string{}, table.lead...), keyColumn)), ", ")+")")
	for _, check := range table.checks {
		lines = append(lines, "CONSTRAINT "+sqlIdentifier(check.name)+" CHECK ("+check.expression+")")
	}
	for _, fk := range table.foreign {
		if ownIndexKey(table, fk) {
			continue // indexSQL adds it.
		}
		lines = append(lines, "CONSTRAINT "+sqlIdentifier(fk.name)+" "+foreignSQL(fk))
	}
	fmt.Fprintf(&out, "CREATE TABLE public.%s (\n  %s\n);\n", sqlIdentifier(table.name), strings.Join(lines, ",\n  "))
	// The lower-case copy of each column with a prefix index (ST-SUP-RC01-OC55).
	for _, column := range table.prefix {
		out.WriteString(lowerColumnSQL(table, column))
	}
	return out.String()
}

// ownIndexKey tells whether the foreign key refers to a unique index of its own table, as the within key of the parent
// of a tree does (ST-SUP-RC01-OC59): CREATE TABLE cannot hold it, because the index comes after the table.
func ownIndexKey(table tableModel, fk foreignModel) bool {
	return fk.table == table.name && !slices.Equal(fk.to, append(append([]string{}, table.lead...), keyColumn))
}

// indexSQL gives the indexes of one table: its search indexes and its unique indexes, and the foreign key that refers
// to one of them.
func indexSQL(table tableModel) string {
	var out strings.Builder
	// A list filters a table on its scope field, its implicit fields and the fields of its search, each with the
	// tenant: an index of each keeps a filtered list from scanning the tenant's whole table (ST-SUP-RP11-LC20).
	for _, column := range table.search {
		out.WriteString(searchIndexSQL(table, column))
	}
	// A prefix search of a string field in the search uses its prefix index (ST-SUP-RC01-OC55).
	for _, column := range table.prefix {
		out.WriteString(prefixIndexSQL(table, column))
	}
	// The rows below a row of a tree are read through its tree index (ST-SUP-RC01-OC59).
	if table.tree != "" {
		out.WriteString(treeIndexSQL(table))
	}
	// The marked rows are read through an index of them alone (ST-SUP-RC01-OC60).
	for _, index := range markedIndexes(table, table.marks) {
		out.WriteString(index.sql(table))
	}
	// A removal reads the rows that follow a row through the index of their reference (ST-SUP-RP10-LC79).
	for _, column := range table.follows {
		out.WriteString(followsIndexSQL(table, column))
	}
	// Each read of a row that follows another one looks whether the tenant has a marked row above (ST-SUP-RP10-LC79).
	if table.removed != "" {
		out.WriteString(markedIndexSQL(table))
	}
	for _, columns := range table.unique {
		out.WriteString(uniqueIndexSQL(table, columns))
	}
	for _, fk := range table.foreign {
		if ownIndexKey(table, fk) {
			fmt.Fprintf(&out, "ALTER TABLE public.%s ADD CONSTRAINT %s %s;\n", sqlIdentifier(table.name), sqlIdentifier(fk.name), foreignSQL(fk))
		}
	}
	// The declared invariants on the entity of the table (ST-SUP-RC01-OC17, ST-SUP-RC01-OC19).
	for _, invariant := range table.invariants {
		out.WriteString(invariant.sql(table))
	}
	return out.String()
}

// searchColumns gives the columns of the entity that a list of a collection over it filters on, in the entity's
// order: the scope field and the implicit fields of each collection that gives pages of rows (types.Collection.Lists:
// list, and children and shared of a tree), and the fields that its search takes,
// which are the fields that are not pii or secret, of a text, enum, number or bool type, and not out of the search
// (Searchable). The parent of a tree has none, also with searchable: true: its tree index has the same two keys first.
func searchColumns(entity types.Entity, collections []types.Collection) []string {
	filtered := map[string]bool{}
	listed := false
	for _, c := range collections {
		if c.Entity != entity.Name || !c.Lists() {
			continue
		}
		listed = true
		for field := range c.Scope {
			filtered[field] = true
		}
		for field := range c.Implicit {
			filtered[field] = true
		}
	}
	if !listed {
		return nil
	}
	var columns []string
	for _, f := range entity.Fields {
		if entity.Tree != nil && f.Name == entity.Tree.Parent {
			continue
		}
		if filtered[f.Name] || Searchable(f) {
			columns = append(columns, f.ColumnName())
		}
	}
	return columns
}

// prefixColumns gives the columns of the string fields that the search of a list of the entity takes and that a
// schema change of kind index names (gen.Context.PrefixIndexed), in the entity's order, each of which a list searches
// by a case-insensitive prefix too (ST-SUP-RC01-OC55, decision ST-SUP-Q244); none when no collection lists the entity.
func prefixColumns(ctx gen.Context, entity types.Entity) []string {
	collections := ctx.Collections
	listed := slices.ContainsFunc(collections, func(c types.Collection) bool {
		return c.Entity == entity.Name && c.Lists()
	})
	if !listed {
		return nil
	}
	var columns []string
	for _, f := range entity.Fields {
		if f.Type == types.FieldTypeString && Searchable(f) && ctx.PrefixIndexed(entity.Name, f.Name) {
			columns = append(columns, f.ColumnName())
		}
	}
	return columns
}

// Searchable tells whether the search of a list takes the field, so that each table of a listed entity has a search
// index on it: a field that is not pii or secret, of a text, enum, number or bool type. A field written public is
// such a field, as one with no sensitivity, from postgres-adapter 6.19.0 (decision ST-DECL-Q46 (a)). From
// postgres-adapter 6.34.0 a string field that is out of the search (types.Field.Unsearched: searchable: false, or a
// max_length over 500 with no searchable setting) is not: a b-tree entry of its value could pass the size that
// PostgreSQL takes, and the write would fail (ST-SUP-RC01-OC53, decision ST-DECL-Q50). The check against the base
// reads it too (ST-GEN-INV33). From postgres-adapter 6.39.0 a ref field that sets searchable: true is in the search
// with its search index too (types.Field.SearchedRef, ST-SUP-RC01-OC54, decision ST-SUP-Q242 (a)).
func Searchable(f types.Field) bool {
	// A ref field is in the search only with searchable: true (decision ST-SUP-Q242 (a)).
	if f.Type == types.FieldTypeRef {
		return f.Public() && f.SearchedRef()
	}
	return f.Public() && !f.Unsearched() && (f.Type == types.FieldTypeString || f.Type == types.FieldTypeEnum ||
		f.Type == types.FieldTypeInt32 || f.Type == types.FieldTypeInt64 || f.Type == types.FieldTypeFloat ||
		f.Type == types.FieldTypeDouble || f.Type == types.FieldTypeBool)
}

// generateTables gives the files of the tables on the runtime data path: the SQL text of 001_initial as the
// constant InitialTables, which the migration ledger registers, and the same text as migrations/001_initial.sql
// for a reader and for an operator who runs the migrations outside the service.
func generateTables(ctx gen.Context) ([]gen.File, error) {
	body, err := tablesSQL(ctx)
	if err != nil {
		return nil, err
	}
	source := fmt.Sprintf("package %s\n\n// %s creates the table of each entity of the declaration, the body of the migration 001_initial.\nconst %s = %q\n",
		path.Base(ctx.OutputNamespace), tablesConstant, tablesConstant, body)
	formatted, err := format.Source([]byte(source))
	if err != nil {
		return nil, fmt.Errorf("formatting tables: %w", err)
	}
	return []gen.File{
		{Path: path.Join(ctx.OutputNamespace, tablesFile), Content: formatted},
		{Path: path.Join(ctx.OutputNamespace, "migrations", "001_initial.sql"), Content: []byte(body)},
	}, nil
}

//go:embed runtime_access.go.tmpl
var runtimeAccessSource string

// generateRuntimeAccess gives runtime_access.go of the runtime data path: TenantConfig, the configuration of the
// runtime library's connectors from the adapter's opener, and CheckLedger, the read-only check of the migration job
// that refuses a database whose ledger is not a prefix of this release's migrations or that holds a table of the
// declaration with no ledger.
func generateRuntimeAccess(ctx gen.Context) (gen.File, error) {
	t, err := template.New("runtime-access").Parse(runtimeAccessSource)
	if err != nil {
		return gen.File{}, err
	}
	var tables []string
	for _, entity := range ctx.Entities {
		tables = append(tables, tableName(entity.Name))
	}
	var output bytes.Buffer
	if err := t.Execute(&output, struct {
		Package string
		Tables  []string
	}{path.Base(ctx.OutputNamespace), tables}); err != nil {
		return gen.File{}, err
	}
	code, err := format.Source(output.Bytes())
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting runtime_access.go: %w", err)
	}
	return gen.File{Path: path.Join(ctx.OutputNamespace, "runtime_access.go"), Content: code}, nil
}

// generateRuntimeData gives the files and the wiring of the runtime data path: the database opener, the schema
// generation marker, the migration ledger with 001_initial as the SQL of InitialTables and, in a pooled service,
// the row-level security of the tenancy component after it, and the schema manifest of the tables, which the service
// runtime checks at startup (ST-SUP-RC01-OC12). It emits no entity model and no store, so data access
// goes only through the generated commands and queries (ST-SUP-RC01-OC41). The ledger runs on database/sql, on the
// connection of the migration job; the runtime role gets the grants of ST-SUP-RC27-OC07 and ST-STD-TXN-R03.
func generateRuntimeData(ctx gen.Context) ([]gen.File, *gen.Wiring, error) {
	files, err := generateTables(ctx)
	if err != nil {
		return nil, nil, err
	}
	rowSecurity, err := rowSecurityImport(ctx)
	if err != nil {
		return nil, nil, err
	}
	steps, err := schemaSteps(ctx)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, generateSteps(ctx.OutputNamespace, steps)...)
	checkpoints, err := sealCheckpointsOf(ctx, steps)
	if err != nil {
		return nil, nil, err
	}
	initial, err := tablesSQL(ctx)
	if err != nil {
		return nil, nil, err
	}
	collation, err := collationIndexes(ctx)
	if err != nil {
		return nil, nil, err
	}
	migrateFile, err := generateMigrate(ctx.OutputNamespace, rowSecurity, steps, checkpoints, initial, collation, len(markedTables(ctx)) > 0)
	if err != nil {
		return nil, nil, fmt.Errorf("generating migrate: %w", err)
	}
	schemaFile, err := generateSchemaGeneration(ctx)
	if err != nil {
		return nil, nil, err
	}
	opener, err := generateDatabaseOpener(ctx)
	if err != nil {
		return nil, nil, err
	}
	access, err := generateRuntimeAccess(ctx)
	if err != nil {
		return nil, nil, err
	}
	schemaManifest, err := generateSchemaManifest(ctx)
	if err != nil {
		return nil, nil, err
	}
	files = append(files, migrateFile, schemaFile, opener, access, schemaManifest)
	if sealed, ok, err := generateSealedColumns(ctx); err != nil {
		return nil, nil, err
	} else if ok {
		files = append(files, sealed)
	}
	if relate, ok, err := generateRelateChanges(ctx); err != nil {
		return nil, nil, err
	} else if ok {
		files = append(files, relate)
	}
	if tree, ok, err := generateTreeSteps(ctx.OutputNamespace, steps); err != nil {
		return nil, nil, err
	} else if ok {
		files = append(files, tree)
	}
	if marks, ok, err := generateMarkSteps(ctx, steps); err != nil {
		return nil, nil, err
	} else if ok {
		files = append(files, marks)
	}
	if duplicates, ok, err := generateDuplicateCounts(ctx); err != nil {
		return nil, nil, err
	} else if ok {
		files = append(files, duplicates)
	}
	// The migration job of the runtime wiring runs the ledger (service.Migrate), so the wiring has no call after
	// the database opens.
	wiring := &gen.Wiring{
		Imports:        []string{ctx.OutputNamespace},
		NeedsDB:        true,
		DatabaseOpener: &gen.DatabaseOpenerSpec{Namespace: ctx.OutputNamespace, Function: "OpenDatabase"},
		GoModRequires: map[string]string{
			"github.com/google/uuid":  "v1.6.0",
			"github.com/jackc/pgx/v5": "v5.11.0",
		},
	}
	entityAccess(ctx, wiring)
	schemaGenerationAccess(ctx, wiring)
	if value, _ := ctx.ComponentConfig["migrations"].(string); value == "external" {
		wiring.VerifyDatabaseAccess = true
	}
	if err := sealMigrations(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	if err := gen.ValidateNamespace(ctx.OutputNamespace, files); err != nil {
		return nil, nil, err
	}
	return files, wiring, nil
}
