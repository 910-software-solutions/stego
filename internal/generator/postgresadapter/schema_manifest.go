package postgresadapter

import (
	"fmt"
	"go/format"
	"math"
	"math/big"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
	"github.com/910-software-solutions/stego/internal/types"
)

// The schema manifest of the runtime data path (ST-SUP-RC01-OC12): what the generated commands and queries need of
// the tables of the declaration, which the service runtime checks against the catalog before the service serves
// (ST-SUP-RP14-LC06). It comes from tableModels, the model of the migration 001_initial, and from the row-level
// security of the tenancy component, so a database that the migrations made holds it.

// schemaManifestFile is the Go file that holds the manifest, and schemaManifestVariable its variable.
const (
	schemaManifestFile     = "schema_manifest.go"
	schemaManifestVariable = "SchemaManifest"
	manifestImport         = "github.com/910-software-solutions/stego/registry/runtime/manifest"
	leaseImport            = "github.com/910-software-solutions/stego/registry/runtime/lease"
	runtimeTenantImport    = "github.com/910-software-solutions/stego/registry/runtime/tenant"
	runtimeAdapterImport   = "github.com/910-software-solutions/stego/registry/runtime/pgconn/pgadapter"
)

// StepSchema is the held schema of the sync functions of the schema steps (ST-SUP-RP15-LC02): the manifest names it,
// so the schema check of a release accepts the sync trigger of a later step, and the step that first needs it makes
// it. Each table of the manifest is the table of a declared entity, on which the schema check accepts the sync
// trigger, the foreign key and the constant default of a later step in their exact form.
const StepSchema = "stego_steps"

// TenantKeyName gives the name of the foreign key from the tenant column key of an owned table to the tenant list:
// <table>_<key>_fkey, cut as sqlName cuts a name. No declared field has the name of the key (validateTenantColumn),
// so no foreign key of a reference has this name.
func TenantKeyName(table, key string) string { return sqlName(table, key, "fkey") }

// runtimeSchema is the schema of the shared tables of the runtime library, which the migration job makes, such as the
// tenant list, the leases and the counts of wrong checks. The tables of the entities are in public.
const runtimeSchema = "stego"

// tenantList is the tenant list of the migration job as pg_get_constraintdef names it with the search path pg_catalog
// (the generated wiring gives the job the tenant schema runtimeSchema).
const tenantList = runtimeSchema + ".stego_tenants"

// TenantPolicy is the name of the one tenant policy that the tenancy component makes on each owned table
// (ST-SUP-RC27-OC03); the manifest names it.
const TenantPolicy = "stego_tenant"

// keywords are the PostgreSQL 17 keywords that are not unreserved, from pg_get_keywords(): pg_get_expr quotes a
// column name that is one of them, and no other lower-case name of the tenant key's grammar.
var keywords = map[string]bool{}

func init() {
	for _, word := range strings.Fields(`all analyse analyze and any array as asc asymmetric authorization between bigint
binary bit boolean both case cast char character check coalesce collate collation column concurrently constraint
create cross current_catalog current_date current_role current_schema current_time current_timestamp current_user
dec decimal default deferrable desc distinct do else end except exists extract false fetch float for foreign freeze
from full grant greatest group grouping having ilike in initially inner inout int integer intersect interval into
is isnull join json json_array json_arrayagg json_exists json_object json_objectagg json_query json_scalar
json_serialize json_table json_value lateral leading least left like limit localtime localtimestamp merge_action
national natural nchar none normalize not notnull null nullif numeric offset on only or order out outer overlaps
overlay placing position precision primary real references returning right row select session_user setof similar
smallint some substring symmetric system_user table tablesample then time timestamp to trailing treat trim true
union unique user using values varchar variadic verbose when where window with xmlattributes xmlconcat xmlelement
xmlexists xmlforest xmlnamespaces xmlparse xmlpi xmlroot xmlserialize xmltable`) {
		keywords[word] = true
	}
}

// plainName is a name that PostgreSQL writes with no quotes when it is not a keyword.
var plainName = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)

// deparsedName gives a column name as pg_get_expr and pg_get_constraintdef write it: with no quotes when it is a
// lower-case name that is not a keyword that is not unreserved, and else quoted.
func deparsedName(column string) string {
	if plainName.MatchString(column) && !keywords[column] {
		return column
	}
	return sqlIdentifier(column)
}

// joinChecks joins the CHECK expressions of one field with AND: the text of the migration, or the text that
// pg_get_constraintdef writes, which puts the expressions of an AND of more than one in one pair of parentheses.
func joinChecks(checks []checkItem, deparsed bool) string {
	parts := make([]string, len(checks))
	for i, c := range checks {
		parts[i] = c.source
		if deparsed {
			parts[i] = c.deparsed
		}
	}
	if deparsed && len(parts) > 1 {
		return "(" + strings.Join(parts, " AND ") + ")"
	}
	return strings.Join(parts, " AND ")
}

// The types that PostgreSQL gives a numeric literal of the migration.
const (
	literalInteger = "integer"
	literalBigint  = "bigint"
	literalNumeric = "numeric"
)

// boundPrecision is the precision in bits at which literalConstant reads a bound: PostgreSQL writes each digit of a
// numeric, and the digits of the largest double, about 1.8e308, and of the smallest, 5e-324, need less than this.
const boundPrecision = 4096

// literalConstant gives the type that PostgreSQL gives the literal text of a bound, and the constant as
// pg_get_constraintdef writes it: a literal with a point or an exponent is numeric, and else an integer, a bigint
// or a numeric by its size; a negative literal is the constant of its absolute value, negated. An integer of zero or
// more has no quotes, a numeric with a point and no sign has none, and every other constant is quoted with its
// type.
func literalConstant(literal string) (string, string) {
	digits := strings.TrimPrefix(literal, "-")
	negative := digits != literal
	typ := literalNumeric
	if !strings.ContainsAny(digits, ".eE") {
		if n, err := strconv.ParseInt(digits, 10, 64); err == nil {
			typ = literalBigint
			if n <= math.MaxInt32 {
				typ = literalInteger
			}
		}
	}
	text := digits
	if typ == literalNumeric {
		value, _, err := big.ParseFloat(digits, 10, boundPrecision, big.ToNearestEven)
		if err == nil {
			text = decimalText(digits, value)
		}
	}
	if negative {
		text = "-" + text
	}
	switch {
	case typ == literalInteger && !negative:
		return typ, text
	case typ == literalNumeric && !negative && strings.Contains(text, "."):
		return typ, text
	}
	return typ, "'" + text + "'::" + typ
}

// decimalText gives the text of a numeric literal as PostgreSQL writes the numeric value: its digits with the scale
// of the literal, which for an exponent is the digits after the point less the exponent.
func decimalText(literal string, value *big.Float) string {
	mantissa, exponent, _ := strings.Cut(strings.ToLower(literal), "e")
	scale := 0
	if _, fraction, found := strings.Cut(mantissa, "."); found {
		scale = len(fraction)
	}
	if exponent != "" {
		e, _ := strconv.Atoi(exponent)
		scale -= e
	}
	if scale < 0 {
		scale = 0
	}
	return value.Text('f', scale)
}

// deparsedBound gives a numeric bound of a column of the type typ as pg_get_constraintdef writes it: an integer
// column against an integer or a bigint compares as is, and against a numeric as numeric; a float column compares
// against the constant as double precision.
func deparsedBound(column, typ, op, literal string) string {
	constType, constant := literalConstant(literal)
	switch {
	case typ == "real" || typ == "double precision":
		return "(" + column + " " + op + " (" + constant + ")::double precision)"
	case constType == literalNumeric:
		return "((" + column + ")::numeric " + op + " " + constant + ")"
	}
	return "(" + column + " " + op + " " + constant + ")"
}

// tenantPolicyExpression is the USING and WITH CHECK expression of the tenant policy on the tenant column, as
// pg_get_expr gives it with the search path pg_catalog.
func tenantPolicyExpression(key string) string {
	return "(" + deparsedName(key) + " = current_setting('app.tenant'::text, true))"
}

// deparsedList gives column names as pg_get_constraintdef lists them.
func deparsedList(columns []string) string {
	out := make([]string, len(columns))
	for i, c := range columns {
		out[i] = deparsedName(c)
	}
	return strings.Join(out, ", ")
}

// indexSource gives the Go source of a unique index of the table in the manifest.
func indexSource(table tableModel, index uniqueIndex) string {
	columns := append(append([]string{}, table.lead...), index.columns...)
	if index.predicate == "" {
		return fmt.Sprintf("{Name: %q, Columns: %#v},\n", index.name, columns)
	}
	return fmt.Sprintf("{Name: %q, Columns: %#v, Predicate: %q},\n", index.name, columns, index.predicate)
}

// source gives the Go source of the index of the marked rows in the manifest.
func (i markedIndex) source(table tableModel) string {
	return fmt.Sprintf("{Name: %q, Columns: %#v, Predicate: %q, Lookup: true},\n", i.name(), i.keys(table), i.predicate())
}

// openMarks gives the models of the manifest what each change of a mark whose last step is expand leaves in its table
// (withOpenMark), which the contract step of a later release drops while this release runs: the indexes, and in optional
// the CHECKs. The columns are not in the manifest, because this release reads none of them.
func openMarks(ctx gen.Context, models []tableModel, optional map[string][]syncTrigger) ([]tableModel, error) {
	if !slices.ContainsFunc(ctx.SchemaChanges, func(c types.SchemaChange) bool { _, _, marks := c.Mark(); return marks }) {
		return models, nil
	}
	left, err := modelsAt(ctx, len(ctx.SchemaHistory))
	if err != nil {
		return nil, err
	}
	out := slices.Clone(models)
	for i := range out {
		table, _ := findTable(left, out[i].name)
		out[i].open = table.open
		if leaving := table.open.leaving; leaving.trash || leaving.archive {
			checks := leaving.checks(table.name)
			for _, mark := range []types.Operation{types.OpTrash, types.OpArchive} {
				if part := leaving.only(mark); part.trash || part.archive {
					checks = append(checks, part.unmarked(table.name))
				}
			}
			for _, check := range checks {
				optional[table.name] = append(optional[table.name], syncTrigger{check: check.name, definition: check.definition})
			}
		}
	}
	return out, nil
}

// manifestSource gives the Go source of the manifest of the tables: for each table its columns with their types
// and NOT NULL, its primary key, check and foreign key constraints with their definitions as pg_get_constraintdef
// writes them, its primary key and unique indexes, its search indexes as lookup indexes, and on an
// owned table of a pooled service the row-level security and the tenant policy. A list that has no search index is
// slower, not wrong, so a start without one alerts and starts, as for every fault (decision on ST-SUP-Q123 (b),
// orchestrator under the owner's delegation, 2026-11-14).
func manifestSource(models []tableModel, key string, optional map[string][]syncTrigger) string {
	var b strings.Builder
	fmt.Fprintf(&b, "manifest.Manifest{Schemas: []manifest.Schema{{Name: %q, Steps: true}},\nTables: []manifest.Table{\n", StepSchema)
	for _, table := range models {
		fmt.Fprintf(&b, "{Schema: %q, Name: %q, Entity: true,\n", "public", table.name)
		b.WriteString("Columns: []manifest.Column{\n")
		for _, column := range table.columns {
			droppable := ""
			if column.droppable {
				// A start on a database without it alerts and is ready (ST-SUP-RC01-OC12, ST-SUP-RP15-LC05).
				droppable = ", Droppable: true"
			}
			if slices.Contains(table.secret, column.name) {
				// A column of a secret takes no unique index of a later step (ST-SUP-RP15-LC01; security review of
				// PR #484, L2).
				droppable += ", Secret: true"
			}
			if column.manifestDefault != "" {
				fmt.Fprintf(&b, "{Name: %q, Type: %q, NotNull: %t, Default: %q%s},\n", column.name, column.typ, column.notNull, column.manifestDefault, droppable)
				continue
			}
			fmt.Fprintf(&b, "{Name: %q, Type: %q, NotNull: %t%s},\n", column.name, column.typ, column.notNull, droppable)
		}
		// The lower-case copy of each column with a prefix index, a stored generated column (ST-SUP-RC01-OC55).
		for _, column := range table.prefix {
			fmt.Fprintf(&b, "{Name: %q, Type: \"text\", NotNull: false, Generated: %q},\n", lowerName(column), lowerExpression(table, column))
		}
		b.WriteString("},\nConstraints: []manifest.Constraint{\n")
		fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindPrimaryKey, Definition: %q},\n", primaryName(table.name),
			"PRIMARY KEY ("+deparsedList(append(append([]string{}, table.lead...), keyColumn))+")")
		for _, check := range table.checks {
			fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindCheck, Definition: %q},\n", check.name, check.definition)
		}
		for _, fk := range table.foreign {
			fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindForeignKey, Definition: %q},\n", fk.name,
				"FOREIGN KEY ("+deparsedList(fk.from)+") REFERENCES public."+deparsedName(fk.table)+"("+deparsedList(fk.to)+")")
		}
		if table.owned {
			fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindForeignKey, Definition: %q},\n", TenantKeyName(table.name, key),
				"FOREIGN KEY ("+deparsedName(key)+") REFERENCES "+tenantList+"(tenant_id)")
		}
		b.WriteString("},\nIndexes: []manifest.Index{\n")
		fmt.Fprintf(&b, "{Name: %q, Columns: %#v},\n", primaryName(table.name), append(append([]string{}, table.lead...), keyColumn))
		for _, columns := range table.unique {
			name, _, predicate := uniqueLive(table, columns)
			b.WriteString(indexSource(table, uniqueIndex{name, columns, predicate}))
		}
		for _, column := range table.search {
			// The manifest names the C collation of each key that the search index orders in it, so the schema check
			// refuses a search index in the collation of the database (searchIndexSQL).
			keys, collated := searchKeys(table, column)
			collations, named := make([]string, len(keys)), false
			for i := range keys {
				if collated[i] {
					collations[i], named = "C", true
				}
			}
			if named {
				fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Collations: %#v, Lookup: true},\n", searchName(table.name, column), keys, collations)
				continue
			}
			fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Lookup: true},\n", searchName(table.name, column), keys)
		}
		for _, column := range table.prefix {
			fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Lookup: true},\n", prefixName(table.name, column),
				append(append([]string{}, table.lead...), lowerName(column)))
		}
		if table.tree != "" {
			// The tree index (ST-SUP-RC01-OC59).
			fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Lookup: true},\n", treeName(table.name, table.tree), treeKeys(table))
		}
		// The index of the marked rows (ST-SUP-RC01-OC60).
		for _, index := range markedIndexes(table, table.marks) {
			b.WriteString(index.source(table))
		}
		for _, column := range table.follows {
			// The index of a reference by which the rows follow others (ST-SUP-RP10-LC79).
			fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Lookup: true},\n", followsName(table.name, column), followsKeys(table, column))
		}
		if table.removed != "" {
			// The index of the marked rows (ST-SUP-RP10-LC79).
			fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Predicate: %q, Lookup: true},\n", markedName(table.name, table.removed), markedKeys(table), markedPredicate(table))
		}
		// The partial unique index of each unique invariant (ST-SUP-RC01-OC17).
		for _, invariant := range table.invariants {
			if invariant.kind == invariantUnique {
				fmt.Fprintf(&b, "{Name: %q, Columns: %#v, Predicate: %q},\n", invariant.index, append(append([]string{}, table.lead...), invariant.columns...), invariant.predicate)
			}
		}
		b.WriteString("},\n")
		// The constraint trigger of each sum_limit and its function (ST-SUP-RC01-OC19), which the schema check holds
		// to its exact source and settings: on the table of the child on INSERT and UPDATE, and on the table of the
		// parent on UPDATE, after the triggers of the table's own invariants (security review of PR #75, M1).
		var limits, parents []invariantModel
		for _, invariant := range table.invariants {
			if invariant.kind == invariantSumLimit {
				limits = append(limits, invariant)
			}
		}
		for _, child := range models {
			for _, invariant := range child.invariants {
				if invariant.kind == invariantSumLimit && invariant.parentTable == table.name {
					parents = append(parents, invariant)
				}
			}
		}
		if len(limits)+len(parents) > 0 {
			b.WriteString("Triggers: []manifest.Trigger{\n")
			for _, invariant := range limits {
				fmt.Fprintf(&b, "{Name: %q, Timing: \"AFTER\", Row: true, Events: []string{\"INSERT\", \"UPDATE\"},\nFunction: manifest.Function{Name: %q, Language: \"plpgsql\", Source: %q, Config: []string{%q}}},\n",
					invariant.name, "public."+invariant.name, invariant.function, syncConfig)
			}
			for _, invariant := range limits {
				if invariant.restore != "" {
					fmt.Fprintf(&b, "{Name: %q, Timing: \"AFTER\", Events: []string{\"UPDATE\"},\nFunction: manifest.Function{Name: %q, Language: \"plpgsql\", Source: %q, Config: []string{%q}}},\n",
						invariant.restoreName(), "public."+invariant.restoreName(), invariant.restore, syncConfig)
				}
			}
			for _, invariant := range parents {
				fmt.Fprintf(&b, "{Name: %q, Timing: \"AFTER\", Row: true, Events: []string{\"UPDATE\"},\nFunction: manifest.Function{Name: %q, Language: \"plpgsql\", Source: %q, Config: []string{%q}}},\n",
					invariant.name, "public."+invariant.name, invariant.function, syncConfig)
			}
			b.WriteString("},\n")
		}
		if triggers := optional[table.name]; len(triggers) > 0 {
			b.WriteString("OptionalTriggers: []manifest.Trigger{\n")
			for _, trigger := range triggers {
				if trigger.name == "" {
					continue
				}
				fmt.Fprintf(&b, "{Name: %q, Timing: \"BEFORE\", Row: true, Events: []string{\"INSERT\", \"UPDATE\"},\nFunction: manifest.Function{Name: %q, Language: \"plpgsql\", Source: %q, Config: []string{%q}}},\n",
					trigger.name, StepSchema+"."+trigger.name, trigger.source, syncConfig)
			}
			// The completeness CHECK of each open retype is validated when the table has it, and the contract step
			// drops it (decision on ST-SUP-Q120 (c), orchestrator under the owner's delegation, 2026-11-14).
			b.WriteString("},\nOptionalConstraints: []manifest.Constraint{\n")
			for _, trigger := range triggers {
				if trigger.check != "" {
					fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindCheck, Definition: %q},\n", trigger.check, trigger.definition)
				}
				// The contract step of the change of a required field adds this CHECK NOT VALID, validates it and drops it,
				// each in its own short transaction, while this release runs (ST-SUP-RC01-OC39).
				if trigger.notNull != "" {
					fmt.Fprintf(&b, "{Name: %q, Kind: manifest.KindCheck, Definition: %q, NotValid: true},\n", trigger.notNull, trigger.notNullDefinition)
				}
			}
			b.WriteString("},\n")
		}
		// The indexes that a change of a mark at expand leaves until its contract step, which drops them while this release
		// runs (ST-SUP-RC01-OC60).
		if left := markedIndexes(table, table.open.leaving); len(left)+len(table.open.whole) > 0 {
			b.WriteString("OptionalIndexes: []manifest.Index{\n")
			for _, index := range table.open.whole {
				b.WriteString(indexSource(table, index))
			}
			for _, index := range left {
				b.WriteString(index.source(table))
			}
			b.WriteString("},\n")
		}
		if table.owned {
			expression := tenantPolicyExpression(key)
			fmt.Fprintf(&b, "RowSecurity: true,\nPolicies: []manifest.Policy{{Name: %q, Command: \"*\", Using: %q, WithCheck: %q}},\n",
				TenantPolicy, expression, expression)
			// The migration job adds the tenant key after the tenant list and validates it (decision on ST-SUP-Q124
			// (a), orchestrator under the owner's delegation, 2026-11-14).
			fmt.Fprintf(&b, "TenantKey: &manifest.TenantKey{Name: %q, Column: %q},\n", TenantKeyName(table.name, key), key)
		}
		b.WriteString("},\n")
	}
	b.WriteString("}}")
	return b.String()
}

// syncConfig is the one setting of a sync function, as pg_proc.proconfig holds it (registry/runtime/manifest.SyncConfig).
const syncConfig = "search_path=pg_catalog, pg_temp"

// syncTrigger is the sync trigger of an open retype: its name, which is also the name of its function, and the
// source of its function; with the CHECKs that the steps of an open change add and drop while this release runs.
type syncTrigger struct{ name, source, check, definition, notNull, notNullDefinition string }

// openRetypes gives, for each table, the sync trigger of each retype whose last step in the declaration is expand,
// and makes the new column of each such retype nullable with no default in the models (ST-SUP-RC01-OC12): the
// backfill has not set it in every row yet, and the release reads only the new column, so the manifest leaves out
// the old column, its CHECK and its indexes, which the head's models do not hold, and names the sync trigger as
// optional, because the contract step drops it while this release runs. It also gives the CHECK that the contract step
// of each open require adds and drops.
func openRetypes(ctx gen.Context, models []tableModel) (map[string][]syncTrigger, []openRetype, error) {
	last := map[string]string{}
	for _, step := range ctx.SchemaHistory {
		last[step.Change] = step.Phase
	}
	optional := map[string][]syncTrigger{}
	var open []openRetype
	for _, change := range ctx.SchemaChanges {
		if change.Kind == "require" && last[change.ID] == "expand" {
			// An open require has no sync trigger; its contract step adds CHECK (U IS NOT NULL) NOT VALID, validates
			// it and drops it while this release runs (decision on ST-GEN-Q22 (a), orchestrator under the owner's
			// delegation, 2026-11-14).
			name := tableName(change.Entity)
			optional[name] = append(optional[name], syncTrigger{notNull: NotNullCheckName(change.Entity, change.Field),
				notNullDefinition: "CHECK ((" + deparsedName(change.Field) + " IS NOT NULL))"})
			continue
		}
		if change.Kind != "retype" || last[change.ID] != "expand" {
			continue
		}
		_, owner, err := serviceRoles(ctx)
		if err != nil {
			return nil, nil, err
		}
		pair, err := pairOf(ctx, change)
		if err != nil {
			return nil, nil, err
		}
		name := tableName(change.Entity)
		for i := range models {
			if models[i].name != name {
				continue
			}
			required := false
			for j := range models[i].columns {
				if models[i].columns[j].name == pair.u {
					required = models[i].columns[j].notNull
					models[i].columns[j].notNull, models[i].columns[j].manifestDefault = false, ""
				}
			}
			trigger := SyncTriggerName(change.Entity, change.Field)
			sync := syncTrigger{name: trigger, source: syncSourceOf(change.ID, owner, pair),
				check: CompleteCheckName(change.Entity, pair.u), definition: completeDefinitionOf(pair)}
			if required {
				sync.notNull = NotNullCheckName(change.Entity, pair.u)
				sync.notNullDefinition = "CHECK ((" + deparsedName(pair.u) + " IS NOT NULL))"
			}
			optional[name] = append(optional[name], sync)
			tenant := ""
			if models[i].owned {
				tenant = tenantColumn(ctx)
			}
			open = append(open, openRetype{change: change.ID, table: name, tenant: tenant, from: pair.k, to: pair.u, check: CompleteCheckName(change.Entity, pair.u),
				convert: pair.forward("{K}"), guard: pair.failGuard("{K}"), fillDigest: pair.fillDigest()})
		}
	}
	return optional, open, nil
}

// openRetype is the copy of the backfill of an open retype: its change, its table, the tenant column of an owned
// table, the old and the new column, and the conversion of the one to the other (registry/runtime/lease.Copy).
type openRetype struct{ change, table, tenant, from, to, check, convert, guard, fillDigest string }

// stepsSource gives the variables SchemaSteps, the IDs of the open retypes, which the writer marker names
// (ST-SUP-RC01-OC23), and BackfillCopies, the copy of the backfill of each (ST-GEN-UC13).
func stepsSource(open []openRetype, release string) string {
	var ids, copies strings.Builder
	for _, r := range open {
		fmt.Fprintf(&ids, "%q,\n", r.change)
		fmt.Fprintf(&copies, "{Change: %q, Table: %q, TenantColumn: %q, From: %q, To: %q, Check: %q, Convert: %q, Guard: %q, FillDigest: %q},\n", r.change, r.table, r.tenant, r.from, r.to, r.check, r.convert, r.guard, r.fillDigest)
	}
	return fmt.Sprintf(`
// SchemaSteps are the IDs of the schema changes of this release whose last step is expand and that have a sync
// trigger. Each transaction that writes sets the writer marker stego.schema_step to them, so the sync trigger of each
// copies the new column into the old one (ST-SUP-RC01-OC23).
var SchemaSteps = []string{
%s}

// BackfillCopies are the batches of the backfill of each of them, which the migration job runs before the rollout
// (ST-GEN-UC13).
var BackfillCopies = []lease.Copy{
%s}

// SchemaRelease is the name of the last migration of this release, under which each process of the release reports
// itself in the database, so that the contract step of a schema change that this release does not know refuses
// while it runs (ST-SUP-RP09-LC14).
const SchemaRelease = %q
`, ids.String(), copies.String(), release)
}

// generateSchemaManifest gives schema_manifest.go of the runtime data path: the variable SchemaManifest, which the
// service runtime takes in its parts and checks at startup (ST-SUP-RC01-OC12).
func generateSchemaManifest(ctx gen.Context) (gen.File, error) {
	models, err := tableModels(ctx)
	if err != nil {
		return gen.File{}, err
	}
	if models, err = requiredAt(ctx, models, len(ctx.SchemaHistory)); err != nil {
		return gen.File{}, err
	}
	optional, open, err := openRetypes(ctx, models)
	if err != nil {
		return gen.File{}, err
	}
	// This release writes the clear column of each open seal too (ST-SUP-RC01-OC49).
	if models, err = openSeals(ctx, models, optional); err != nil {
		return gen.File{}, err
	}
	if models, err = openMarks(ctx, models, optional); err != nil {
		return gen.File{}, err
	}
	release, err := lastMigration(ctx)
	if err != nil {
		return gen.File{}, err
	}
	source := fmt.Sprintf(`package %s

import (
	%q
	%q
)

// %s is what the commands and queries of the service need of the tables of the declaration: the columns with
// their types, the constraints, the primary key and unique indexes and, on an owned table, the row-level security
// with its tenant policy. The service runtime reads the catalog as the runtime role before the service serves, and
// refuses to start on a database that does not hold it (ST-SUP-RC01-OC12).
var %s = %s
%s`, path.Base(ctx.OutputNamespace), leaseImport, manifestImport, schemaManifestVariable, schemaManifestVariable, manifestSource(models, tenantColumn(ctx), optional), stepsSource(open, release))
	formatted, err := format.Source([]byte(source))
	if err != nil {
		return gen.File{}, fmt.Errorf("formatting %s: %w", schemaManifestFile, err)
	}
	return gen.File{Path: path.Join(ctx.OutputNamespace, schemaManifestFile), Content: formatted}, nil
}

// lastMigration gives the name of the last migration that the adapter registers: the last migration of the last
// schema step, else the row-level security of a pooled service, else 001_initial (ST-SUP-RP09-LC14).
func lastMigration(ctx gen.Context) (string, error) {
	steps, err := schemaSteps(ctx)
	if err != nil {
		return "", err
	}
	if len(steps) > 0 {
		return steps[len(steps)-1].Name, nil
	}
	security, err := rowSecurityImport(ctx)
	if err != nil {
		return "", err
	}
	if security != "" {
		return tenancyMigration, nil
	}
	return "001_initial", nil
}
