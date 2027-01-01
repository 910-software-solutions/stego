// Package manifest is the schema manifest of the runtime library (ST-SUP-RP15): the tables, columns, constraints,
// unique indexes, row-level security policies and triggers that the code of a service needs in its database, and
// Check, which reads the catalog of the database and refuses one that does not hold them (ST-SUP-RC01-OC12).
//
// It is a library, not a framework (ST-STD-RUNTIME-R01): generated code gives the manifest of its declaration,
// and the package calls back into no generated code.
package manifest

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Manifest is what the code of a service needs in its database. A database may hold more: Check refuses what is
// missing or different, and on a table with row-level security or that checks its grants each object that runs code
// as the role that writes or reads a row and that the manifest does not name (see Table.RowSecurity).
type Manifest struct {
	Tables []Table
	// Functions are the functions that the code calls and that are no trigger function, such as the SECURITY
	// DEFINER function audit_maintain of the audit record: each takes no argument, and its language, source,
	// SECURITY DEFINER and settings must be those of the manifest, and its owner Owner.
	Functions []Function
	// Owner is the role that must own each table and each trigger function of the manifest: the owner role of the
	// service, which the migration job runs as. Empty leaves the owner of the table unchecked.
	Owner string
	// Schemas are the schemas that the runtime holds whole, such as stego_outbox: each belongs to Owner, gives
	// USAGE with no grant option to its Usage roles and to no other role, PUBLIC included, gives no other privilege
	// to a role but its owner, and holds no function that the manifest does not name, so no overload of a function
	// of the manifest can stand in for it.
	Schemas []Schema
	// Confined are the roles that own no object but the functions of the manifest that name them as their Owner: no
	// other function, relation, type, schema, large object, operator, operator class or family, collation,
	// conversion, text search configuration or dictionary, statistics object, foreign-data wrapper, foreign
	// server, event trigger, extension, language, publication, subscription, database or tablespace, and no default
	// privileges; that are a member of no role, and have no member but the Owner of the manifest WITH SET TRUE,
	// INHERIT FALSE and no ADMIN; and that hold no privilege on a relation or a column of a relation
	// that is not a table of the manifest. A SECURITY DEFINER function runs with the rights of its owner, so a
	// confined role has the rights that the manifest names only.
	Confined []string
}

// Schema is one schema that the runtime holds whole, and the roles that may use it. A Shared schema, such as
// public, holds the objects of others too: it is not held whole, and only its CREATE is checked, which goes to no
// role but the owner of the schema and the owner of the manifest, so no other role can make a function or a table
// in it.
//
// A Steps schema is the held schema of the sync functions of schema steps (ST-SUP-RP15-LC02): it may be missing
// until a step makes it, and besides the functions of the manifest it holds only sync functions in their strict
// template form, each bound to the one sync trigger that Check accepts.
type Schema struct {
	Name   string
	Usage  []string
	Shared bool
	Steps  bool
}

// Table is one table that the code reads or writes, in its schema.
type Table struct {
	Schema, Name string
	// Partitioned tells that the table is partitioned, as the audit events table is; its partitions may inherit
	// from it. Every other table of the manifest is a plain table that is no partition, inherits from no table, and
	// that no table inherits from.
	Partitioned bool
	// Columns are the columns that the code reads or writes, each with its type and its NOT NULL.
	Columns []Column
	// Constraints are the primary key, check and foreign key constraints of the table, by name.
	Constraints []Constraint
	// Indexes are the unique indexes that the table has: the primary key and each unique and upsert key; and each
	// lookup index with an expression or a predicate that the table has.
	Indexes []Index
	// OptionalIndexes are indexes that the table may lack, such as the index of an operation that this release does
	// not serve and that a running process of the release before still reads, or the unique index that a schema change at
	// expand leaves until its contract step drops it (ST-SUP-RC01-OC60): when the table has an index of that
	// exact name, it must be the index of the manifest, as one of Indexes must; when it lacks it, or when a build left
	// it invalid, that is no fault (ST-SUP-RC28-OC10).
	OptionalIndexes []Index
	// RowSecurity tells that row-level security is enabled and forced on the table. Then, as with CheckGrants, the
	// table holds no object that runs code as the role that writes or reads a row and that the manifest does not
	// name: each trigger, foreign key, check and exclusion constraint and policy (permissive or restrictive) is the
	// manifest's, and so is each index with an expression or a predicate, since PostgreSQL computes these on each
	// INSERT or UPDATE or on each read, with the functions that they call (decision of the orchestrator under the
	// owner's delegation, 2026-11-13), and each unique index, which checks its key over the rows of every tenant
	// (review of PR #270). On the table of a declared entity, Check accepts in their exact forms the sync trigger, the
	// foreign key, the CHECK and the unique index that a later step gives (Entity). Each partition of a partitioned
	// table holds no check, exclusion or foreign key constraint of its own, and no unique index or index with an
	// expression or a predicate that is not a partition of an index of the table.
	RowSecurity bool
	// Policies are the row-level security policies of the table.
	Policies []Policy
	// Triggers are the triggers of the table.
	Triggers []Trigger
	// CheckGrants tells that the privileges of the table and its columns, for each role but its owner, must be
	// exactly Grants: each privilege that Grants does not name, PUBLIC included, is a fault, and so is each one that
	// it names and the table does not grant. Without CheckGrants the grants are not read.
	CheckGrants bool
	Grants      []Grant
	// PartitionTriggers are the triggers that each partition of a partitioned table has of its own, each named by
	// the partition's name and the trigger's Name as a suffix, such as audit_event_p202611 and _reject_statement.
	PartitionTriggers []Trigger
	// OptionalTriggers are triggers that the table may lack, such as the sync trigger of a schema step that a later
	// contract step drops: when the table has a trigger of that exact name, it must be the trigger of the manifest,
	// as one of Triggers must; when it lacks it, that is no fault. A name matches only as a whole.
	OptionalTriggers []Trigger
	// OptionalConstraints are constraints that the table may lack, such as the completeness CHECK of a schema step
	// at expand, which the contract step drops: when the table has a constraint of that exact name, it must be the
	// constraint of the manifest, of its kind and definition and validated, as one of Constraints must; when it lacks
	// it, that is no fault (decision on ST-SUP-Q120 (c), orchestrator under the owner's delegation, 2026-11-14).
	OptionalConstraints []Constraint
	// Entity tells that the table is the table of a declared entity, which later schema steps change: on it, and only
	// on it, Check accepts a sync trigger, a foreign key, a CHECK, a unique index and a column default that the
	// manifest does not name, each only in the exact form that a later step gives (ST-SUP-RP15-LC02, ST-SUP-RP15-LC03,
	// ST-SUP-RP15-LC01, ST-GEN-Q15). A runtime table is never an entity table.
	Entity bool
	// TenantKey, on an owned table of a pooled service, is the foreign key from the tenant column of the table to
	// the tenant list stego_tenants, which the migration job adds NOT VALID and then validates, so a row of a tenant
	// that the list does not hold cannot be written (decision on ST-SUP-Q124 (a), orchestrator under the owner's
	// delegation, 2026-11-14). The table has row-level security; Constraints name the key, a foreign key, by the
	// same name; and Indexes name an index that leads with the tenant column, so the check of a delete from the
	// tenant list is an index probe.
	TenantKey *TenantKey
}

// TenantKey is the foreign key of a table to the tenant list: its name and the tenant column of the table.
type TenantKey struct {
	Name, Column string
}

// runtimeTable is the grammar of the names of the tables that the runtime library makes in the schema of the entities,
// which are never the table of a declared entity (ST-SUP-RP15-LC02 rule 1). The runtime holds its other schemas, such as
// stego_outbox, whole, and no entity has its table there.
var runtimeTable = regexp.MustCompile(`^(?:idempotency_keys|idempotency_rows|attempt_counts|leases|audit_event(?:_p[0-9]{6})?|audit_chain_heads|audit_anchor_boundaries|audit_retention_checkpoints|authz_floor|authz_revocations|authz_revocation_tuples|stego_.*)$`)

// Column is one column: its name, its type as format_type gives it, such as character varying(255), and whether
// the code needs it NOT NULL. A column that the code takes as nullable may be NOT NULL in the database. A column of a
// type with a collation must have the default or the C collation, so equality is the byte equality that the tenant
// wall and the keys rely on.
//
// Default is the column's default as pg_get_expr gives it with the search path pg_catalog, such as now() or
// current_setting('app.tenant'::text), or a literal of the column's type, such as ”::text; empty is no default. An
// INSERT that leaves a column out takes its default, so a column of a table of the manifest, listed or not, has the
// default that the manifest states and no other: a default that differs, or one on a column that the manifest
// states none for, is a fault. A literal default is compared by its value, so the manifest may write it in any form
// that PostgreSQL reads as the same value of the column's type.
//
// Identity is the identity of the column as pg_attribute.attidentity gives it: a for GENERATED ALWAYS, d for
// GENERATED BY DEFAULT, or empty for none. A column of a table of the manifest, listed or not, has the identity that
// the manifest states and no other, and the sequence of an identity counts up by 1 from 1 to the maximum of its type
// and does not cycle, so its values keep the order of the inserts.
//
// Droppable marks a column that the contract step of a later release may drop while this release goes on, such as
// the clear column of a seal whose last step in the declaration is expand (ST-SUP-RC01-OC12): its missing column is
// still a fault, but not one that blocks (Mismatch.Blocking, ST-SUP-RP15-LC05).
type Column struct {
	Name, Type string
	NotNull    bool
	Default    string
	Identity   string
	Droppable  bool
	// Secret marks a column that holds the sealed bytes or the hash of a secret field. Check takes no unique index of
	// a later step on it (acceptUnique; ST-SUP-RP15-LC01, security review of PR #484, L2).
	Secret bool
	// Generated is the expression of a stored generated column as pg_get_expr gives it with the search path
	// pg_catalog, pg_temp, such as lower(name) or lower((name)::text): the lower-case copy of a string field with a
	// prefix index (LowerColumn, ST-SUP-RC01-OC55; decision on the security review sec-73, M2). Check needs the
	// column to be a stored generated column of exactly that expression with the C collation; a column with no
	// Generated must not be a generated column.
	Generated string
}

// builtinType is a column type of pg_catalog whose input and comparison functions are built in and have no side
// effect, so Check may read a literal of it as a value: no domain, enum or other type of a schema of the database.
var builtinType = regexp.MustCompile(`^(?:text|character varying(?:\([0-9]+\))?|uuid|jsonb|bytea|boolean|smallint|integer|bigint|real|double precision|numeric(?:\([0-9, ]+\))?|timestamp with time zone|date)$`)

// literalDefault is a default that is a constant: a number, true or false, or a quoted literal with a cast to a
// type of pg_catalog that has no schema in its name, so its value is read by a built-in input function only.
var literalDefault = regexp.MustCompile(`^(?:(-?[0-9]+(?:\.[0-9]+)?)|(true|false)|'((?:[^']|'')*)'::([a-z][a-z0-9 ]*(?:\([0-9, ]+\))?))$`)

// literal gives the text and the type of a literal default: a number is numeric and true or false boolean. ok is
// false for a default that is no literal or whose type is not built in.
func literal(expr string) (text, typ string, ok bool) {
	m := literalDefault.FindStringSubmatch(expr)
	switch {
	case m == nil:
		return "", "", false
	case m[1] != "":
		return m[1], "numeric", true
	case m[2] != "":
		return m[2], "boolean", true
	}
	return strings.ReplaceAll(m[3], "''", "'"), m[4], builtinType.MatchString(m[4])
}

// The kinds of a constraint, as pg_constraint.contype gives them.
const (
	KindPrimaryKey = "p"
	KindCheck      = "c"
	KindForeignKey = "f"
	KindUnique     = "u"
	// kindExclusion is the kind of an exclusion constraint, which no manifest names.
	kindExclusion = "x"
)

// Constraint is one constraint of a table, by name: its kind and its definition as pg_get_constraintdef gives it
// with the search path pg_catalog, pg_temp, such as CHECK ((total >= 1)) or FOREIGN KEY (tenant_id, org_id)
// REFERENCES public.organizations(tenant_id, id). The definition holds the expression of a check, and the columns,
// the referenced table and columns, the actions, the match type and the deferrability of a foreign key. The
// constraint must be validated. NotValid, only for one of Table.OptionalConstraints, accepts it NOT VALID too, such
// as the NOT NULL CHECK that the contract step of a schema change adds NOT VALID, validates, and drops in its own
// short transactions while the release before runs (ST-SUP-RC01-OC39).
type Constraint struct {
	Name, Kind, Definition string
	NotValid               bool
}

// Index is one unique index of a table: its key columns in order and its predicate as pg_get_expr gives it, or
// empty for an index on every row. The index must be valid, ready, not deferrable, treat nulls as distinct, and
// have no expression column, and each key column must have the default operator class and the default or the C
// collation. A Lookup index is an index that is not unique, such as a partial index that orders the open messages
// of the outbox, with the same rules but uniqueness. Collations, when given, has one item for each of Columns: "C"
// needs the C collation of that key, such as the keys of a search index, which orders text in code-point order;
// "" takes the default or the C collation, as no Collations does.
type Index struct {
	Name       string
	Columns    []string
	Collations []string
	Predicate  string
	Lookup     bool
}

// CommandAll is the command of a policy for every command.
const CommandAll = "*"

// Policy is one permissive row-level security policy: its command (* for all, or r, a, w and d as pg_policy.polcmd
// gives them), its USING and WITH CHECK expressions as pg_get_expr gives them with the search path pg_catalog, and
// the roles it applies to. No Roles is a policy for every role (PUBLIC); with Roles, the policy must apply to these
// roles and to no other.
type Policy struct {
	Name, Command, Using, WithCheck string
	Roles                           []string
}

// Grant is one grant of a table to a role other than its owner: the privileges, such as SELECT and INSERT, on the
// whole table, or with Columns on these columns only. A grant with the grant option is never the manifest's.
type Grant struct {
	Role       string
	Privileges []string
	Columns    []string
}

// Trigger is one trigger of a table: when it fires (BEFORE or AFTER), for each row or for each statement, on
// which events (INSERT, UPDATE, DELETE, TRUNCATE), and the function it runs. The trigger must be enabled, with no
// WHEN condition, no column list and no argument. On a table with row-level security, each trigger that is not
// internal is one of the manifest.
type Trigger struct {
	Name, Timing string
	Row          bool
	Events       []string
	Function     Function
}

// Function is the trigger function that the DDL makes: its name as schema.function, its language, its source (the
// text between the dollar quotes), whether it is SECURITY DEFINER, and its settings as pg_proc.proconfig gives
// them, such as search_path=pg_catalog, pg_temp. The function must return trigger, take no argument, be volatile,
// and belong to the owner of the table, or to the role that its Owner names.
type Function struct {
	Name, Language, Source string
	SecurityDefiner        bool
	Config                 []string
	// Execute, for a function of Manifest.Functions, are the roles that may run it besides its owner: EXECUTE must
	// go to these roles, with no grant option, and to no other grantee, PUBLIC included.
	Execute []string
	// Args, for a function of Manifest.Functions, are the types of its arguments as regprocedure takes them, such as
	// timestamptz, integer; empty is a function of no argument.
	Args string
	// Owner is the role that must own the function. Empty is, for a function of Manifest.Functions, the Owner of
	// the manifest, and for a trigger function, the owner of the table.
	Owner string
	// Returns, for a function of Manifest.Functions, is its result as pg_get_function_result gives it, such as
	// bigint or SETOF stego_outbox.messages; Strict tells that it is STRICT, and Volatility is its volatility as
	// pg_proc.provolatile gives it: i, s, or v, which empty means.
	Returns    string
	Strict     bool
	Volatility string
}

// argsText is the grammar of the argument types of a function of the manifest, such as timestamptz, integer.
var argsText = regexp.MustCompile(`^[a-z0-9_ ,]{0,512}$`)

// Join gives one manifest with the tables of each manifest, in order.
func Join(manifests ...Manifest) Manifest {
	var joined Manifest
	for _, m := range manifests {
		joined.Tables = append(joined.Tables, m.Tables...)
		joined.Functions = append(joined.Functions, m.Functions...)
		for _, sc := range m.Schemas {
			// A shared schema that two manifests name is checked once.
			if sc.Shared && slices.ContainsFunc(joined.Schemas, func(o Schema) bool { return o.Shared && o.Name == sc.Name }) {
				continue
			}
			joined.Schemas = append(joined.Schemas, sc)
		}
		for _, role := range m.Confined {
			if !slices.Contains(joined.Confined, role) {
				joined.Confined = append(joined.Confined, role)
			}
		}
		if joined.Owner == "" {
			joined.Owner = m.Owner
		}
	}
	return joined
}

// name is the grammar of a name of the catalog in the manifest: what PostgreSQL keeps of a name, 1 to 63 bytes
// (NAMEDATALEN 64, so a name of 63 characters of more than one byte each is too long), with no control character. A
// longer name would be cut by PostgreSQL, and refused by the name[] parameters of Check (security review sec-102,
// B1), so Validate refuses it with the same message on both paths.
var name = catalogName{regexp.MustCompile(`^[^\x00-\x1f]+$`)}

// catalogName is a name grammar whose length is counted in bytes.
type catalogName struct{ grammar *regexp.Regexp }

// MatchString tells that s is a name of 1 to 63 bytes of the grammar.
func (n catalogName) MatchString(s string) bool { return len(s) <= 63 && n.grammar.MatchString(s) }

// Validate refuses a manifest with a missing or long name, a table named twice, an object named twice in its
// table, an unknown constraint kind, policy command, trigger timing or event, a foreign key with no table, or an
// index with no column.
func (m Manifest) Validate() error {
	if m.Owner != "" && !name.MatchString(m.Owner) {
		return fmt.Errorf("manifest: the owner %q needs a name of at most 63 bytes", m.Owner)
	}
	functions := map[string]bool{}
	for _, f := range m.Functions {
		schema, fn, ok := strings.Cut(f.Name, ".")
		if !ok || !name.MatchString(schema) || !name.MatchString(fn) || f.Language == "" || f.Source == "" {
			return fmt.Errorf("manifest: the function %q needs a schema and a name of at most 63 bytes, a language and a source", f.Name)
		}
		if !argsText.MatchString(f.Args) || (f.Owner != "" && !name.MatchString(f.Owner)) {
			return fmt.Errorf("manifest: the function %s needs argument types of letters, digits, spaces and commas, and an owner of at most 63 bytes", f.Name)
		}
		if f.Returns == "" || !slices.Contains([]string{"", "i", "s", "v"}, f.Volatility) {
			return fmt.Errorf("manifest: the function %s needs its result and a volatility of i, s or v", f.Name)
		}
		for _, r := range f.Execute {
			if !name.MatchString(r) || r == "PUBLIC" {
				return fmt.Errorf("manifest: the function %s gives EXECUTE to %q; only named roles may run it", f.Name, r)
			}
		}
		id := f.Name + "(" + f.Args + ")"
		if functions[id] {
			return fmt.Errorf("manifest: the function %s is named twice", id)
		}
		functions[id] = true
	}
	schemas := map[string]bool{}
	for _, sc := range m.Schemas {
		if !name.MatchString(sc.Name) || schemas[sc.Name] {
			return fmt.Errorf("manifest: the schema %q needs a name of at most 63 bytes, named once", sc.Name)
		}
		schemas[sc.Name] = true
		if sc.Shared && len(sc.Usage) > 0 {
			return fmt.Errorf("manifest: the shared schema %s names USAGE, which only a held schema checks", sc.Name)
		}
		for _, r := range sc.Usage {
			if !name.MatchString(r) || r == "PUBLIC" {
				return fmt.Errorf("manifest: the schema %s gives USAGE to %q; only named roles may use it", sc.Name, r)
			}
		}
	}
	if len(m.Schemas) > 0 && m.Owner == "" {
		return errors.New("manifest: a schema of the manifest needs the owner of the manifest")
	}
	steps := 0
	for _, sc := range m.Schemas {
		if sc.Steps {
			steps++
			if sc.Shared {
				return fmt.Errorf("manifest: the schema %s of the sync functions is shared; it must be held whole", sc.Name)
			}
		}
	}
	if steps > 1 {
		return errors.New("manifest: more than one schema holds the sync functions of the schema steps")
	}
	for _, r := range m.Confined {
		if !name.MatchString(r) || r == "PUBLIC" {
			return fmt.Errorf("manifest: the confined role %q needs a name of at most 63 bytes", r)
		}
	}
	tables := map[string]bool{}
	for _, t := range m.Tables {
		if !name.MatchString(t.Schema) || !name.MatchString(t.Name) {
			return fmt.Errorf("manifest: the table %q.%q needs a schema and a name of at most 63 bytes", t.Schema, t.Name)
		}
		id := t.Schema + "." + t.Name
		if tables[id] {
			return fmt.Errorf("manifest: the table %s is named twice", id)
		}
		tables[id] = true
		seen := map[string]bool{}
		named := func(kind, n string) error {
			if !name.MatchString(n) {
				return fmt.Errorf("manifest: table %s: the %s %q needs a name of at most 63 bytes", id, kind, n)
			}
			if seen[kind+"\x00"+n] {
				return fmt.Errorf("manifest: table %s: the %s %s is named twice", id, kind, n)
			}
			seen[kind+"\x00"+n] = true
			return nil
		}
		for _, c := range t.Columns {
			if err := named("column", c.Name); err != nil {
				return err
			}
			if c.Type == "" {
				return fmt.Errorf("manifest: table %s: the column %s has no type", id, c.Name)
			}
			if c.Generated != "" && (c.Default != "" || c.Identity != "") {
				return fmt.Errorf("manifest: table %s: the generated column %s has a default or an identity", id, c.Name)
			}
		}
		for _, c := range slices.Concat(t.Constraints, t.OptionalConstraints) {
			if err := named("constraint", c.Name); err != nil {
				return err
			}
			if !slices.Contains([]string{KindPrimaryKey, KindCheck, KindForeignKey, KindUnique}, c.Kind) {
				return fmt.Errorf("manifest: table %s: the constraint %s has the unknown kind %q", id, c.Name, c.Kind)
			}
			if c.Definition == "" {
				return fmt.Errorf("manifest: table %s: the constraint %s has no definition", id, c.Name)
			}
		}
		for _, c := range t.Constraints {
			if c.NotValid {
				return fmt.Errorf("manifest: table %s: the constraint %s accepts NOT VALID and is not optional", id, c.Name)
			}
		}
		for _, c := range t.OptionalConstraints {
			if c.NotValid && c.Kind != KindCheck {
				return fmt.Errorf("manifest: table %s: the constraint %s accepts NOT VALID and is no CHECK", id, c.Name)
			}
		}
		for _, i := range slices.Concat(t.Indexes, t.OptionalIndexes) {
			if err := named("index", i.Name); err != nil {
				return err
			}
			if len(i.Columns) == 0 {
				return fmt.Errorf("manifest: table %s: the index %s has no column", id, i.Name)
			}
			if len(i.Collations) > 0 && len(i.Collations) != len(i.Columns) {
				return fmt.Errorf("manifest: table %s: the index %s has %d collations for %d columns", id, i.Name, len(i.Collations), len(i.Columns))
			}
			for _, c := range i.Collations {
				if c != "" && c != CollationC {
					return fmt.Errorf("manifest: table %s: the index %s names the collation %q; an index key takes \"\" or %q", id, i.Name, c, CollationC)
				}
			}
		}
		if k := t.TenantKey; k != nil {
			if !t.RowSecurity || !name.MatchString(k.Name) || !name.MatchString(k.Column) {
				return fmt.Errorf("manifest: table %s: a tenant key needs row-level security, a name and a tenant column", id)
			}
			if !slices.ContainsFunc(t.Constraints, func(c Constraint) bool { return c.Name == k.Name && c.Kind == KindForeignKey }) {
				return fmt.Errorf("manifest: table %s: the tenant key %s is no foreign key of the constraints", id, k.Name)
			}
			if !slices.ContainsFunc(t.Indexes, func(i Index) bool { return i.Columns[0] == k.Column && i.Predicate == "" }) {
				return fmt.Errorf("manifest: table %s: no index leads with the tenant column %s of the tenant key %s", id, k.Column, k.Name)
			}
		}
		for _, p := range t.Policies {
			if err := named("policy", p.Name); err != nil {
				return err
			}
			if !slices.Contains([]string{"*", "r", "a", "w", "d"}, p.Command) {
				return fmt.Errorf("manifest: table %s: the policy %s has the unknown command %q", id, p.Name, p.Command)
			}
			for _, r := range p.Roles {
				if !name.MatchString(r) || r == "PUBLIC" {
					return fmt.Errorf("manifest: table %s: the policy %s names the role %q; a policy for every role names none", id, p.Name, r)
				}
			}
		}
		if !t.CheckGrants && len(t.Grants) > 0 {
			return fmt.Errorf("manifest: table %s names grants but does not check them", id)
		}
		for _, g := range t.Grants {
			if !name.MatchString(g.Role) || g.Role == "PUBLIC" || len(g.Privileges) == 0 {
				return fmt.Errorf("manifest: table %s: a grant needs a role that is not PUBLIC and a privilege", id)
			}
			for _, privilege := range g.Privileges {
				if !slices.Contains([]string{"SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER", "MAINTAIN"}, privilege) {
					return fmt.Errorf("manifest: table %s: the grant to %s has the unknown privilege %q", id, g.Role, privilege)
				}
			}
			for _, c := range g.Columns {
				if !name.MatchString(c) {
					return fmt.Errorf("manifest: table %s: the grant to %s names the column %q", id, g.Role, c)
				}
			}
		}
		for _, tr := range t.PartitionTriggers {
			if !t.Partitioned {
				return fmt.Errorf("manifest: table %s: only a partitioned table has partition triggers", id)
			}
			if _, err := tr.tgtype(); err != nil || tr.Name == "" || tr.Function.Name == "" || tr.Function.Source == "" {
				return fmt.Errorf("manifest: table %s: the partition trigger %q is not complete", id, tr.Name)
			}
		}
		if t.Entity && (t.Partitioned || strings.HasPrefix(t.Schema, "stego_") || runtimeTable.MatchString(t.Name)) {
			return fmt.Errorf("manifest: table %s is partitioned or a runtime table, so it is not the table of a declared entity", id)
		}
		if t.Partitioned && len(t.OptionalTriggers) > 0 {
			return fmt.Errorf("manifest: table %s: a partitioned table has no optional trigger", id)
		}
		for _, tr := range slices.Concat(t.Triggers, t.OptionalTriggers) {
			if err := named("trigger", tr.Name); err != nil {
				return err
			}
			if _, err := tr.tgtype(); err != nil {
				return fmt.Errorf("manifest: table %s: the trigger %s: %w", id, tr.Name, err)
			}
			if tr.Function.Name == "" || tr.Function.Language == "" || tr.Function.Source == "" {
				return fmt.Errorf("manifest: table %s: the trigger %s has no function name, language or source", id, tr.Name)
			}
			if tr.Function.Owner != "" && !name.MatchString(tr.Function.Owner) {
				return fmt.Errorf("manifest: table %s: the trigger %s names the owner %q of its function", id, tr.Name, tr.Function.Owner)
			}
		}
	}
	return nil
}

// The bits of pg_trigger.tgtype.
const (
	triggerRow      = 1 << 0
	triggerBefore   = 1 << 1
	triggerInsert   = 1 << 2
	triggerDelete   = 1 << 3
	triggerUpdate   = 1 << 4
	triggerTruncate = 1 << 5
	triggerInstead  = 1 << 6
)

// tgtype gives the pg_trigger.tgtype of the trigger.
func (tr Trigger) tgtype() (int16, error) {
	var bits int16
	switch tr.Timing {
	case "BEFORE":
		bits |= triggerBefore
	case "AFTER":
	case "INSTEAD OF":
		bits |= triggerInstead
	default:
		return 0, fmt.Errorf("the timing %q is not BEFORE, AFTER or INSTEAD OF", tr.Timing)
	}
	if tr.Row {
		bits |= triggerRow
	}
	if len(tr.Events) == 0 {
		return 0, errors.New("it fires on no event")
	}
	for _, event := range tr.Events {
		switch event {
		case "INSERT":
			bits |= triggerInsert
		case "UPDATE":
			bits |= triggerUpdate
		case "DELETE":
			bits |= triggerDelete
		case "TRUNCATE":
			bits |= triggerTruncate
		default:
			return 0, fmt.Errorf("the event %q is not INSERT, UPDATE, DELETE or TRUNCATE", event)
		}
	}
	return bits, nil
}

// ErrNotSatisfied is the refusal of a database that does not satisfy the manifest. A *Mismatch matches it.
var ErrNotSatisfied = errors.New("the database does not satisfy the schema manifest")

// Mismatch is the refusal of Check: one fault for each missing or different object, each with the names of the
// catalog only and with no value of a row or of a setting.
//
// Blocking are the faults of Faults with which each statement on their table fails (ST-SUP-RP15-LC05): each table
// of the manifest that is missing, and each column of a table of the manifest that is missing and that the manifest
// does not mark as droppable. Each one is also in Faults, with the same text.
type Mismatch struct {
	Faults   []string
	Blocking []string
}

func (m *Mismatch) Error() string {
	return ErrNotSatisfied.Error() + ": " + strings.Join(m.Faults, "; ")
}

func (m *Mismatch) Is(target error) bool { return target == ErrNotSatisfied }

// Timeout bounds Check.
const Timeout = 30 * time.Second

// Check reads the catalog and the session_replication_role of the session in one read-only transaction on db, with the search path pg_catalog,
// pg_temp, so no temporary object stands in for a catalog object. It gives a *Mismatch that names each table,
// column, constraint, index, policy and trigger of the manifest that the database does not hold as the manifest
// states it, and each rule, extra permissive policy and extra trigger that it does not allow (ST-SUP-RC01-OC12). It reads only the catalog, so the runtime
// role of the service can run it, and it writes nothing. An invalid manifest, a database whose server encoding is not
// UTF8 (ErrEncoding), or a catalog it cannot read, is an error too, so the caller fails closed.
// Beginner is a database or one connection of it, on which Check opens its transaction: the main pool of the
// runtime role at the start of a service, or the one connection of the migration job.
type Beginner interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

func Check(ctx context.Context, db Beginner, m Manifest) (err error) {
	return check(ctx, db, m, nil)
}

// Job is what the migration job checks with CheckCatalog beyond the catalog of the manifest.
type Job struct {
	// RuntimeRole is the role that the service runs as. CheckCatalog checks the search path that a new session of
	// the role gets as Check checks the path of its session, and refuses each setting of search_path or
	// session_replication_role of the role or of the database that the role gets (review of PR #305, M2,
	// orchestrator under the owner's delegation, 2026-11-14). Empty checks no role.
	RuntimeRole string
	// BeforeBackfill is set for the check before the backfills: an optional constraint of a table, such as the
	// completeness CHECK of an open retype of this release, may then be NOT VALID in its exact form when Open names
	// it. Else, as at the end of the job and at the start of a pod, it must be validated (review of PR #305, M1,
	// orchestrator under the owner's delegation, 2026-11-14).
	BeforeBackfill bool
	// Open are the completeness CHECKs of the schema changes whose backfill the job runs.
	Open []Open
}

// Open is the completeness CHECK Check of an open schema change on the table Schema.Table.
type Open struct {
	Schema, Table, Check string
}

// CheckCatalog is Check with no check of the session that it runs in: the migration job runs it on its own
// connection, as the owner role with its own fixed search path, before its backfills and at its end (decision on
// finding F10 of the schema-change research, owner, 2026-11-13; review of PR #305, M1). In place of the session, it
// checks the search path and the settings of the runtime role of job.
func CheckCatalog(ctx context.Context, db Beginner, m Manifest, job Job) error {
	return check(ctx, db, m, &job)
}

// ErrEncoding is the refusal of a database whose server encoding is not UTF8: STEGO and the services that it generates
// take text as Unicode, such as the upper bound of a prefix match, pg_catalog.chr(1114111), which a database of the
// encoding SQL_ASCII refuses with "requested character too large for encoding" (erp-demo#133).
var ErrEncoding = errors.New("manifest: the database does not have the server encoding UTF8")

// checkEncoding refuses a database whose server encoding is not UTF8 (ErrEncoding), with an error that names the
// encoding and how to make a UTF8 database. It is a refusal, not a fault of the manifest: no migration and no
// backfill makes the encoding of a database other.
func checkEncoding(ctx context.Context, tx *sql.Tx) error {
	var encoding string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('server_encoding')").Scan(&encoding); err != nil {
		return fmt.Errorf("manifest: read the server encoding: %w", err)
	}
	if encoding != "UTF8" {
		return fmt.Errorf("%w: it has the encoding %s. Make the database again with the encoding UTF8, such as "+
			"CREATE DATABASE <name> ENCODING 'UTF8' TEMPLATE template0, or initdb --encoding=UTF8 for a new server, and run the migration Job on it",
			ErrEncoding, encoding)
	}
	return nil
}

// check is Check when job is nil, with the checks of its session, and CheckCatalog for job when it is not.
func check(ctx context.Context, db Beginner, m Manifest, job *Job) (err error) {
	if db == nil {
		return errors.New("manifest: Check needs a database")
	}
	if err := m.Validate(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, Timeout)
	defer cancel()
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	// The search path of the session, and the role that it runs as, before the check fixes its own path.
	var path, role string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.array_to_string(pg_catalog.current_schemas(true), chr(31)), current_user").Scan(&path, &role); err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	if _, err := tx.ExecContext(ctx, "SET LOCAL search_path = pg_catalog, pg_temp"); err != nil {
		return fmt.Errorf("manifest: read the catalog: %w", err)
	}
	if err := checkEncoding(ctx, tx); err != nil {
		return err
	}
	var faults []string
	if job != nil && job.RuntimeRole != "" {
		found, err := checkRoleSettings(ctx, tx, m, job.RuntimeRole)
		if err != nil {
			return fmt.Errorf("manifest: read the settings of the role %s: %w", job.RuntimeRole, err)
		}
		faults = append(faults, found...)
	}
	if job == nil {
		found, err := checkSearchPath(ctx, tx, m, strings.Split(path, "\x1f"), role)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the search path: %w", err)
		}
		faults = append(faults, found...)
		// session_replication_role replica or local skips each ordinary trigger, so the triggers of the manifest
		// would not run in this session or in the sessions of its role.
		var replication string
		if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('session_replication_role')").Scan(&replication); err != nil {
			return fmt.Errorf("manifest: read the catalog: %w", err)
		}
		if replication != "origin" {
			faults = append(faults, "the session runs with session_replication_role "+replication+", which skips the triggers")
		}
	}
	// The catalog of every table and function of the manifest, in one statement (ST-SUP-Q254).
	signatures, names := catalogFunctions(m)
	cat, err := readCatalog(ctx, tx, m, signatures, names)
	if err != nil {
		return fmt.Errorf("manifest: read the catalog of the tables and functions: %w", err)
	}
	tables, entities, shared := map[uint32]bool{}, map[uint32]bool{}, map[uint32]bool{}
	for _, t := range m.Tables {
		if oid, ok := cat.regclass[tableKey(t.Schema, t.Name)]; ok {
			tables[oid] = true
			entities[oid] = t.Entity
			shared[oid] = t.Entity && !t.RowSecurity
		}
	}
	steps := &stepState{owner: m.Owner, entities: entities, shared: shared, accepted: map[uint32]bool{}}
	if job != nil && job.BeforeBackfill {
		steps.open = map[string]bool{}
		for _, o := range job.Open {
			steps.open[o.Schema+"."+o.Table+"\x1f"+o.Check] = true
		}
	}
	for _, sc := range m.Schemas {
		if sc.Steps {
			steps.schema = sc.Name
		}
	}
	for _, t := range m.Tables {
		found, err := checkTable(ctx, tx, cat, t, m.Owner, steps)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the table %s.%s: %w", t.Schema, t.Name, err)
		}
		faults = append(faults, found...)
	}
	for i, f := range m.Functions {
		faults = append(faults, checkFunction(cat.of(rowFunction, uint32(i+1)), f, m.Owner)...)
	}
	named := namedFunctions(cat, signatures)
	for _, sc := range m.Schemas {
		found, err := checkSchema(ctx, tx, sc, m.Owner, named, steps.accepted)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the schema %s: %w", sc.Name, err)
		}
		faults = append(faults, found...)
	}
	faults = append(faults, checkNames(cat, names, named)...)
	for _, role := range m.Confined {
		found, err := checkConfined(ctx, tx, role, m.Owner, named, tables)
		if err != nil {
			return fmt.Errorf("manifest: read the catalog of the objects of the role %s: %w", role, err)
		}
		faults = append(faults, found...)
	}
	if len(faults) > 0 {
		return &Mismatch{Faults: faults, Blocking: steps.blocking}
	}
	return nil
}

// namedFunctions gives the oids of the functions of the manifest that the database holds, the functions of
// Manifest.Functions by their signature and the trigger functions by their name and no argument (catalogFunctions),
// each with the role that the manifest names as its owner, or "" when it names none.
func namedFunctions(cat *catalog, signatures []signature) map[uint32]string {
	named := map[uint32]string{}
	for i, s := range signatures {
		for _, r := range cat.of(rowNamed, uint32(i+1)) {
			if !r.null(0) {
				named[r.oid(0)] = s.owner
			}
		}
	}
	return named
}

// checkSearchPath gives a fault for each relation that has the name of a table of the manifest in a schema of the
// search path of the session (path, as current_schemas(true) gives it) that comes before the schema of the table, or
// in any schema of the path when the path does not hold that schema: a name with no schema resolves to it first. A
// relation that is a table of the manifest itself gives none. It
// gives a fault for each function that has the name of a function of the manifest in a schema of the path before the
// schema of that function, when the path holds that schema. It also refuses a schema
// named after the role of the session (role), which the default search path "$user", public puts first.
func checkSearchPath(ctx context.Context, tx *sql.Tx, m Manifest, path []string, role string) ([]string, error) {
	var faults []string
	var own bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = $1)`, role).Scan(&own); err != nil {
		return nil, err
	}
	if own {
		faults = append(faults, "the schema "+role+" has the name of the role of the session, which a search path of \"$user\" puts first")
	}
	// earlier gives the schemas of the path before schema, or the whole path when it does not hold schema.
	earlier := func(schema string) []string {
		if i := slices.Index(path, schema); i >= 0 {
			return path[:i]
		}
		return path
	}
	type object struct{ kind, schema, name string }
	var objects []object
	// A table of the manifest is no stranger in the place of another one: Check holds it to the manifest, and each
	// statement names the schema of its tables. So an entity Message has the table public.messages beside
	// stego_outbox.messages.
	declared := map[string]bool{}
	for _, t := range m.Tables {
		objects = append(objects, object{"relation", t.Schema, t.Name})
		declared[tableKey(t.Schema, t.Name)] = true
	}
	for _, f := range m.Functions {
		schema, fn, _ := strings.Cut(f.Name, ".")
		objects = append(objects, object{"function", schema, fn})
	}
	// The relations and functions of the names of the objects in the schemas of the path, in one statement (ST-SUP-Q254),
	// each name by kind with its schemas in order; then for each object those in the schemas of the path before its own.
	var relations, functions []string
	for _, o := range objects {
		// A function of the manifest is called with its schema (ST-STD-TXN-R19), so only a function earlier on the
		// path than its own schema, when that schema is on it, could stand in for a call with no schema.
		if o.kind == "function" && !slices.Contains(path, o.schema) || len(earlier(o.schema)) == 0 {
			continue
		}
		if o.kind == "function" {
			functions = append(functions, o.name)
		} else {
			relations = append(relations, o.name)
		}
	}
	if len(relations)+len(functions) == 0 {
		return faults, nil
	}
	found := map[string][]string{}
	rows, err := tx.QueryContext(ctx, `SELECT 'relation', c.relname, n.nspname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
  WHERE c.relname = ANY ($1::pg_catalog.name[]) AND n.nspname = ANY ($3::text[])
  UNION ALL SELECT DISTINCT 'function', p.proname, n.nspname FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE p.proname = ANY ($2::pg_catalog.name[]) AND n.nspname = ANY ($3::text[]) ORDER BY 1, 2, 3`, relations, functions, path)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var kind, name, schema string
		if err := rows.Scan(&kind, &name, &schema); err != nil {
			rows.Close()
			return nil, err
		}
		found[kind+"\x1f"+name] = append(found[kind+"\x1f"+name], schema)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	for _, o := range objects {
		if o.kind == "function" && !slices.Contains(path, o.schema) {
			continue
		}
		before := earlier(o.schema)
		for _, schema := range found[o.kind+"\x1f"+o.name] {
			if o.kind == "relation" && declared[tableKey(schema, o.name)] {
				continue
			}
			if schema != o.schema && slices.Contains(before, schema) {
				faults = append(faults, fmt.Sprintf("the %s %s.%s comes before %s.%s on the search path of the session", o.kind, schema, o.name, o.schema, o.name))
			}
		}
	}
	return faults, nil
}

// roleSettingSources are the sources of a setting that a new session of a role gets from pg_db_role_setting, from
// the one that wins to the one that loses: the role in this database, the role, the database, and every role.
// own tells that the setting is the role's own.
var roleSettingSources = []struct {
	name, where string
	own         bool
}{
	{"of the role in the database", "s.setrole = r.oid AND s.setdatabase = d.oid", true},
	{"of the role", "s.setrole = r.oid AND s.setdatabase = 0", true},
	{"of the database", "s.setrole = 0 AND s.setdatabase = d.oid", false},
	{"of every role", "s.setrole = 0 AND s.setdatabase = 0", false},
}

// rolePath is the search path that the role migration of the service sets for each of its login roles
// (internal/generator/tenancy): public, pg_temp, with pg_catalog first.
var rolePath = []string{"pg_catalog", "public", "pg_temp"}

// checkRoleSettings gives a fault for each setting of search_path or session_replication_role in pg_db_role_setting
// that a new session of role in this database gets, but the role's own search_path public, pg_temp that the role
// migration of the service sets (rolePath), and the faults of checkSearchPath for the search path that such a session
// gets: the value of the setting that wins, or "$user", public. A session of the role then finds a name with
// no schema as the start check finds it (review of PR #305, M2, orchestrator under the owner's delegation,
// 2026-11-14). A role that the catalog does not hold has no setting.
func checkRoleSettings(ctx context.Context, tx *sql.Tx, m Manifest, role string) ([]string, error) {
	var faults []string
	path := `"$user", public`
	pathSet := false
	for _, source := range roleSettingSources {
		rows, err := tx.QueryContext(ctx, `SELECT c FROM pg_catalog.pg_db_role_setting s, pg_catalog.pg_roles r, pg_catalog.pg_database d,
  pg_catalog.unnest(s.setconfig) AS c WHERE r.rolname = $1 AND d.datname = pg_catalog.current_database() AND `+source.where+` ORDER BY 1`, role)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var setting string
			if err := rows.Scan(&setting); err != nil {
				rows.Close()
				return nil, err
			}
			name, value, _ := strings.Cut(setting, "=")
			switch strings.ToLower(name) {
			case "search_path":
				if !source.own || !slices.Equal(searchPath(value, role), rolePath) {
					faults = append(faults, "the role "+role+" gets search_path from a setting "+source.name+", which the manifest does not allow")
				}
				if !pathSet {
					path, pathSet = value, true
				}
			case "session_replication_role":
				faults = append(faults, "the role "+role+" gets session_replication_role from a setting "+source.name+", which skips the triggers")
			}
		}
		if err := closed(rows); err != nil {
			return nil, err
		}
	}
	found, err := checkSearchPath(ctx, tx, m, searchPath(path, role), role)
	if err != nil {
		return nil, err
	}
	return append(faults, found...), nil
}

// searchPath gives the schemas of the search path setting value of a session of role, as current_schemas(true)
// gives them: pg_catalog first unless the path names it, then each schema in turn, "$user" as role, a quoted name as
// it is and a name with no quotes in lower case.
func searchPath(value, role string) []string {
	var names []string
	var b strings.Builder
	quoted, inQuotes := false, false
	end := func() {
		n := b.String()
		if !quoted {
			n = strings.ToLower(strings.TrimSpace(n))
		}
		if n == "$user" {
			n = role
		}
		if n != "" {
			names = append(names, n)
		}
		b.Reset()
		quoted = false
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		switch {
		case inQuotes && c == '"' && i+1 < len(value) && value[i+1] == '"':
			b.WriteByte('"')
			i++
		case inQuotes && c == '"':
			inQuotes = false
		case inQuotes:
			b.WriteByte(c)
		case c == ',':
			end()
		case c == '"':
			b.Reset()
			inQuotes, quoted = true, true
		case !quoted:
			b.WriteByte(c)
		}
	}
	end()
	if !slices.Contains(names, "pg_catalog") {
		names = append([]string{"pg_catalog"}, names...)
	}
	return names
}

// checkNames gives a fault for each function that has the schema and the name of a function of the manifest and that
// is not one of the manifest, such as an overload with other argument types, which a call with untyped arguments
// could run in its place. A function in a held schema is the fault of that schema. names are the functions of the
// manifest in no held schema, sorted (catalogFunctions).
func checkNames(cat *catalog, names []string, named map[uint32]string) []string {
	var faults []string
	for i := range names {
		for _, r := range cat.of(rowSameName, uint32(i+1)) {
			if _, ok := named[r.oid(0)]; !ok {
				faults = append(faults, "function "+r.text(1)+" has the name of a function of the manifest, and is not one of it")
			}
		}
	}
	return faults
}

// checkSchema gives the faults of one schema that the runtime holds whole: missing, of another owner, a privilege
// of a role other than its owner that the manifest does not give, PUBLIC included, one with the grant option, a
// USAGE of the manifest that it does not give, and each function in it that the manifest does not name.
func checkSchema(ctx context.Context, tx *sql.Tx, sc Schema, wantOwner string, named map[uint32]string, accepted map[uint32]bool) ([]string, error) {
	var oid uint32
	var owner string
	err := tx.QueryRowContext(ctx, `SELECT oid, pg_catalog.pg_get_userbyid(nspowner) FROM pg_catalog.pg_namespace WHERE nspname = $1`, sc.Name).Scan(&oid, &owner)
	if errors.Is(err, sql.ErrNoRows) {
		if sc.Steps {
			// The held schema of the sync functions is made by the first step that needs it.
			return nil, nil
		}
		return []string{"schema " + sc.Name + " is missing"}, nil
	}
	if err != nil {
		return nil, err
	}
	var faults []string
	fault := func(format string, args ...any) {
		faults = append(faults, "schema "+sc.Name+": "+fmt.Sprintf(format, args...))
	}
	if sc.Shared {
		rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END
  FROM pg_catalog.pg_namespace n, pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
  WHERE n.oid = $1 AND a.grantee <> n.nspowner AND a.privilege_type = 'CREATE' ORDER BY 1`, oid)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var role string
			if err := rows.Scan(&role); err != nil {
				rows.Close()
				return nil, err
			}
			if role != wantOwner {
				fault("the privilege CREATE to %s is granted, and the manifest gives it to no role but the owner", role)
			}
		}
		return faults, closed(rows)
	}
	if owner != wantOwner {
		fault("the schema belongs to the role %s, and the manifest needs %s", owner, wantOwner)
	}
	rows, err := tx.QueryContext(ctx, `SELECT CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END, a.privilege_type, a.is_grantable
  FROM pg_catalog.pg_namespace n, pg_catalog.aclexplode(COALESCE(n.nspacl, pg_catalog.acldefault('n', n.nspowner))) a
  WHERE n.oid = $1 AND a.grantee <> n.nspowner`, oid)
	if err != nil {
		return nil, err
	}
	got := map[string]bool{}
	for rows.Next() {
		var role, privilege string
		var grantable bool
		if err := rows.Scan(&role, &privilege, &grantable); err != nil {
			rows.Close()
			return nil, err
		}
		key := grantKey(role, privilege, "")
		if grantable {
			fault("the privilege %s is granted with the grant option", key)
		}
		got[key] = true
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	want := map[string]bool{}
	for _, role := range sc.Usage {
		want[grantKey(role, "USAGE", "")] = true
	}
	var extra, missing []string
	for key := range got {
		if !want[key] {
			extra = append(extra, key)
		}
	}
	for key := range want {
		if !got[key] {
			missing = append(missing, key)
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	for _, key := range extra {
		fault("the privilege %s is granted, and the manifest does not grant it", key)
	}
	for _, key := range missing {
		fault("the privilege %s of the manifest is not granted", key)
	}
	rows, err = tx.QueryContext(ctx, `SELECT p.oid, p.oid::pg_catalog.regprocedure::text FROM pg_catalog.pg_proc p WHERE p.pronamespace = $1 ORDER BY 2`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var fn uint32
		var signature string
		if err := rows.Scan(&fn, &signature); err != nil {
			rows.Close()
			return nil, err
		}
		if _, ok := named[fn]; !ok && !(sc.Steps && accepted[fn]) {
			fault("function %s is a function that the manifest does not name", signature)
		}
	}
	return faults, closed(rows)
}

// checkConfined gives the faults of one confined role: missing, or the owner of a function that the manifest does
// not name with the role as its owner, of a relation, of a type that is no row or array type of another object, or
// of a schema.
func checkConfined(ctx context.Context, tx *sql.Tx, role, owner string, named map[uint32]string, tables map[uint32]bool) ([]string, error) {
	var oid uint32
	err := tx.QueryRowContext(ctx, `SELECT oid FROM pg_catalog.pg_roles WHERE rolname = $1`, role).Scan(&oid)
	if errors.Is(err, sql.ErrNoRows) {
		return []string{"the confined role " + role + " is missing"}, nil
	}
	if err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT 'function', p.oid, p.oid::pg_catalog.regprocedure::text FROM pg_catalog.pg_proc p WHERE p.proowner = $1
  UNION ALL SELECT 'relation', c.oid, c.oid::pg_catalog.regclass::text FROM pg_catalog.pg_class c WHERE c.relowner = $1
  UNION ALL SELECT 'type', t.oid, t.oid::pg_catalog.regtype::text FROM pg_catalog.pg_type t WHERE t.typowner = $1 AND t.typrelid = 0
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_type e WHERE e.typarray = t.oid)
  UNION ALL SELECT 'schema', n.oid, n.nspname::text FROM pg_catalog.pg_namespace n WHERE n.nspowner = $1
  UNION ALL SELECT 'large object', l.oid, l.oid::text FROM pg_catalog.pg_largeobject_metadata l WHERE l.lomowner = $1
  UNION ALL SELECT 'operator', o.oid, o.oid::pg_catalog.regoperator::text FROM pg_catalog.pg_operator o WHERE o.oprowner = $1
  UNION ALL SELECT 'operator class', c.oid, c.opcname::text FROM pg_catalog.pg_opclass c WHERE c.opcowner = $1
  UNION ALL SELECT 'operator family', f.oid, f.opfname::text FROM pg_catalog.pg_opfamily f WHERE f.opfowner = $1
  UNION ALL SELECT 'collation', c.oid, c.oid::pg_catalog.regcollation::text FROM pg_catalog.pg_collation c WHERE c.collowner = $1
  UNION ALL SELECT 'conversion', c.oid, c.conname::text FROM pg_catalog.pg_conversion c WHERE c.conowner = $1
  UNION ALL SELECT 'text search configuration', c.oid, c.oid::pg_catalog.regconfig::text FROM pg_catalog.pg_ts_config c WHERE c.cfgowner = $1
  UNION ALL SELECT 'text search dictionary', d.oid, d.oid::pg_catalog.regdictionary::text FROM pg_catalog.pg_ts_dict d WHERE d.dictowner = $1
  UNION ALL SELECT 'statistics object', x.oid, x.stxname::text FROM pg_catalog.pg_statistic_ext x WHERE x.stxowner = $1
  UNION ALL SELECT 'foreign-data wrapper', w.oid, w.fdwname::text FROM pg_catalog.pg_foreign_data_wrapper w WHERE w.fdwowner = $1
  UNION ALL SELECT 'foreign server', v.oid, v.srvname::text FROM pg_catalog.pg_foreign_server v WHERE v.srvowner = $1
  UNION ALL SELECT 'event trigger', e.oid, e.evtname::text FROM pg_catalog.pg_event_trigger e WHERE e.evtowner = $1
  UNION ALL SELECT 'extension', x.oid, x.extname::text FROM pg_catalog.pg_extension x WHERE x.extowner = $1
  UNION ALL SELECT 'language', g.oid, g.lanname::text FROM pg_catalog.pg_language g WHERE g.lanowner = $1
  UNION ALL SELECT 'publication', b.oid, b.pubname::text FROM pg_catalog.pg_publication b WHERE b.pubowner = $1
  UNION ALL SELECT 'subscription', b.oid, b.subname::text FROM pg_catalog.pg_subscription b WHERE b.subowner = $1
  UNION ALL SELECT 'database', d.oid, d.datname::text FROM pg_catalog.pg_database d WHERE d.datdba = $1
  UNION ALL SELECT 'tablespace', t.oid, t.spcname::text FROM pg_catalog.pg_tablespace t WHERE t.spcowner = $1
  UNION ALL SELECT 'default privileges', d.oid, COALESCE(n.nspname || ' ', '') || 'for ' || d.defaclobjtype::text
    FROM pg_catalog.pg_default_acl d LEFT JOIN pg_catalog.pg_namespace n ON n.oid = d.defaclnamespace WHERE d.defaclrole = $1
  ORDER BY 1, 3`, oid)
	if err != nil {
		return nil, err
	}
	var faults []string
	for rows.Next() {
		var kind, object string
		var objectOID uint32
		if err := rows.Scan(&kind, &objectOID, &object); err != nil {
			rows.Close()
			return nil, err
		}
		if owner, ok := named[objectOID]; kind == "function" && ok && owner == role {
			continue
		}
		faults = append(faults, "the confined role "+role+" owns the "+kind+" "+object+", which the manifest does not name for it")
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	// A membership gives the role the rights of another role; a SECURITY DEFINER function of it would use them.
	rows, err = tx.QueryContext(ctx, `SELECT g.rolname FROM pg_catalog.pg_auth_members m JOIN pg_catalog.pg_roles g ON g.oid = m.roleid
  WHERE m.member = $1 ORDER BY 1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var group string
		if err := rows.Scan(&group); err != nil {
			rows.Close()
			return nil, err
		}
		faults = append(faults, "the confined role "+role+" is a member of the role "+group+", which the manifest does not name for it")
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	// A member of the role gets its rights, and through its SECURITY DEFINER functions the rows of every tenant: the
	// owner of the manifest alone may be one, to make the functions as the role, WITH SET TRUE, INHERIT FALSE and no
	// ADMIN, as the role migration of the service grants it.
	// LEFT JOIN: a membership whose member or grantor the catalog does not name still counts, and fails closed.
	rows, err = tx.QueryContext(ctx, `SELECT COALESCE(mr.rolname::text, m.member::text), m.admin_option, m.inherit_option, m.set_option,
  COALESCE(gr.rolname::text, ''), COALESCE(gr.rolsuper, false)
  FROM pg_catalog.pg_auth_members m LEFT JOIN pg_catalog.pg_roles mr ON mr.oid = m.member LEFT JOIN pg_catalog.pg_roles gr ON gr.oid = m.grantor
  WHERE m.roleid = $1 ORDER BY 1`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var member, grantor string
		var admin, inherit, set, superuser bool
		if err := rows.Scan(&member, &admin, &inherit, &set, &grantor, &superuser); err != nil {
			rows.Close()
			return nil, err
		}
		if member != owner || admin || inherit || !set {
			fault := "the role " + member + " is a member of the confined role " + role + ", which the manifest grants only to its owner WITH SET TRUE, INHERIT FALSE and no ADMIN"
			// A login with CREATEROLE that made the role holds it WITH ADMIN, granted by the bootstrap superuser,
			// and cannot revoke it itself.
			if admin && superuser {
				// Each name is a quoted SQL identifier, so a role name cannot make the remedy run other SQL.
				fault += "; a superuser runs REVOKE " + quoteIdent(role) + " FROM " + quoteIdent(member) + " GRANTED BY " + quoteIdent(grantor) +
					", or the role migration runs as a superuser"
			}
			faults = append(faults, fault)
		}
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	// A privilege on a relation that is not a table of the manifest, which the grants of a table of the manifest do
	// not hold, would reach rows of another tenant or another service.
	rows, err = tx.QueryContext(ctx, `SELECT DISTINCT c.oid, c.oid::pg_catalog.regclass::text FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a
  WHERE c.relacl IS NOT NULL AND a.grantee = $1 AND c.relowner <> $1
  UNION SELECT DISTINCT c.oid, c.oid::pg_catalog.regclass::text FROM pg_catalog.pg_attribute t JOIN pg_catalog.pg_class c ON c.oid = t.attrelid,
    pg_catalog.aclexplode(t.attacl) a
  WHERE t.attacl IS NOT NULL AND NOT t.attisdropped AND a.grantee = $1 AND c.relowner <> $1 ORDER BY 2`, oid)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var rel uint32
		var name string
		if err := rows.Scan(&rel, &name); err != nil {
			rows.Close()
			return nil, err
		}
		if !tables[rel] {
			faults = append(faults, "the confined role "+role+" holds a privilege on the relation "+name+", which the manifest does not name for it")
		}
	}
	return faults, closed(rows)
}

// checkDefaults gives the faults of the defaults of the columns of a table, its rows of readCatalog (rowDefault), against columns: a generated
// column; a default of a column that the manifest states none for, listed or not, but for the case of entity below; a
// default that is not the one of the manifest; and a default that the manifest states and the column lacks. A default
// is the one of the manifest when its text is the same, or when both are literals of built-in types (literal) and the column's
// type is one of builtinType and the two values are the same as the column's type. Check reads the two values only in
// that case, with the literals as parameters, so the comparison runs only built-in input and cast functions.
//
// On the table of a declared entity (entity), a default of a column that the manifest does not list is accepted when
// it is a literal (literalDefault) whose type is one of builtinType, on a column whose type is one of builtinType, such
// as the constant default that a later add step gives its new column (decision on ST-GEN-Q15 (a)); Check does not read
// its value. A literal is stored as a constant, so an INSERT that leaves the column out runs no function of the
// database for it but the built-in length coercion of a type with a length, such as character varying(255); and
// checkTable refuses an unlisted column of any table whose type is no built-in base type of pg_catalog, such as a
// domain with a CHECK that calls a function (decision of the orchestrator under the owner's delegation, 2026-11-13).
// A listed column keeps the default of the manifest.
func checkDefaults(ctx context.Context, tx *sql.Tx, rows []catalogRow, columns []Column, entity bool, relaxed map[string]string, copies map[string]bool) ([]string, error) {
	want := map[string]string{}
	listed := map[string]bool{}
	generated := map[string]string{}
	for _, c := range columns {
		want[c.Name] = c.Default
		listed[c.Name] = true
		generated[c.Name] = c.Generated
	}
	type stored struct{ name, expr, typ, generated string }
	var defaults []stored
	for _, r := range rows {
		defaults = append(defaults, stored{name: r.text(0), expr: r.text(1), typ: r.text(2), generated: r.text(3)})
	}
	var faults []string
	got := map[string]bool{}
	for _, d := range defaults {
		got[d.name] = true
		expected := want[d.name]
		switch {
		case d.generated == "s" && generated[d.name] != "" && d.expr == generated[d.name]:
			// The stored generated column of the manifest, with its exact expression (ST-SUP-RC01-OC55).
		case d.generated == "s" && generated[d.name] != "":
			faults = append(faults, "column "+d.name+" has another generation expression than the manifest states")
		case d.generated != "" && copies[d.name]:
			// The lower-case copy of a later index step in its exact form (acceptCopies).
		case d.generated != "":
			faults = append(faults, "column "+d.name+" is a generated column, which the manifest does not state")
		case generated[d.name] != "":
			faults = append(faults, "column "+d.name+" is not the generated column that the manifest states")
		case expected == "" && listed[d.name] && relaxed[d.name] != "":
			// The default that the relax step of a later release gave the column, in the exact form of its marker
			// (ST-SUP-RP15-LC04), compared as a stated default.
			same, err := sameLiteral(ctx, tx, d.expr, relaxed[d.name], d.typ)
			if err != nil {
				return nil, err
			}
			if !same {
				faults = append(faults, "column "+d.name+" has another default than the relax step of the column states")
			}
		case expected == "" && entity && !listed[d.name]:
			if _, _, ok := literal(d.expr); !ok || !builtinType.MatchString(d.typ) {
				faults = append(faults, "column "+d.name+" has a default that the manifest does not state, and that is not a constant of a built-in type")
			}
		case expected == "":
			faults = append(faults, "column "+d.name+" has a default that the manifest does not state")
		case d.expr == expected:
		case literalPair(d.expr, expected) && builtinType.MatchString(d.typ):
			// Both are constants of built-in types: compare their values as the column's type, with the literals as
			// parameters and only built-in type names in the statement.
			gotText, gotType, _ := literal(d.expr)
			wantText, wantType, _ := literal(expected)
			var same bool
			if err := tx.QueryRowContext(ctx, "SELECT ($1::"+gotType+")::"+d.typ+" IS NOT DISTINCT FROM ($2::"+wantType+")::"+d.typ,
				gotText, wantText).Scan(&same); err != nil {
				return nil, err
			}
			if !same {
				faults = append(faults, "column "+d.name+" has another default than the manifest states")
			}
		default:
			faults = append(faults, "column "+d.name+" has another default than the manifest states")
		}
	}
	for _, c := range columns {
		if c.Default != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" has no default, and the manifest states one")
		}
		if c.Generated != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" is not the generated column that the manifest states")
		}
	}
	return faults, nil
}

// identityMax is the maximum of the sequence of an identity of each integer type.
var identityMax = map[string]int64{"smallint": 32767, "integer": 2147483647, "bigint": 9223372036854775807}

// checkIdentities gives the faults of the identity columns of a table, its rows of readCatalog (rowIdentity), against columns: an identity on a column
// that the manifest states none for, listed or not, another kind of identity, a stated identity that is missing, and
// an identity whose sequence does not count up by 1 from 1 to the maximum of its type with a cache of 1 and no cycle.
// A column of the manifest that a serial sequence fills (a default of nextval) needs the same checks of its
// sequence; no manifest states one yet. A RESTART is not seen here, as the role of the check cannot read the
// sequence: the migration job checks it (ST-SUP-RP14-LC03).
func checkIdentities(rows []catalogRow, columns []Column) []string {
	want := map[string]string{}
	for _, c := range columns {
		want[c.Name] = c.Identity
	}
	var faults []string
	got := map[string]bool{}
	for _, r := range rows {
		name, kind, typ := r.text(0), r.text(1), r.text(2)
		got[name] = true
		switch {
		case want[name] == "":
			faults = append(faults, "column "+name+" is an identity that the manifest does not state")
			continue
		case want[name] != kind:
			faults = append(faults, "column "+name+" is another identity than the manifest states")
			continue
		}
		if !r.flag(3) {
			faults = append(faults, "column "+name+" is an identity with no sequence")
			continue
		}
		increment, minimum, maximum, cache, cycle, seqType := r.number(4), r.number(5), r.number(6), r.number(7), r.flag(8), r.text(9)
		// A cache above 1 gives each session a block of its own, so a later insert of another session can take a smaller
		// value than an earlier one.
		if top, ok := identityMax[typ]; !ok || increment != 1 || minimum != 1 || maximum != top || cache != 1 || cycle || seqType != typ {
			faults = append(faults, "column "+name+" is an identity whose sequence does not count up by 1 from 1 to the maximum of its type with a cache of 1 and no cycle")
		}
	}
	for _, c := range columns {
		if c.Identity != "" && !got[c.Name] {
			faults = append(faults, "column "+c.Name+" is no identity, and the manifest states one")
		}
	}
	return faults
}

// literalPair tells that both defaults are literals of built-in types.
func literalPair(got, want string) bool {
	_, _, gotOK := literal(got)
	_, _, wantOK := literal(want)
	return gotOK && wantOK
}

// quoteIdent quotes a name as an SQL identifier, with each double quote doubled.
func quoteIdent(name string) string { return `"` + strings.ReplaceAll(name, `"`, `""`) + `"` }

// sortedJoin gives the names sorted and joined by the separator of the catalog reads, chr(31).
func sortedJoin(names []string) string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	return strings.Join(sorted, "\x1f")
}

// checkGrants gives the faults of the privileges of a table and its columns, its rows of readCatalog (rowGrant), against grants: each privilege
// that a role other than the owner holds, PUBLIC as grantee 0, and that grants does not name, each one with the grant
// option, and each privilege of grants that the table does not give. Each fault names the role, the privilege and the
// column, which are objects of the catalog.
func checkGrants(rows []catalogRow, grants []Grant) []string {
	got := map[string]bool{}
	var grantable []string
	for _, r := range rows {
		key := grantKey(r.text(0), r.text(1), r.text(2))
		if r.flag(3) {
			grantable = append(grantable, key)
		}
		got[key] = true
	}
	// The privileges with the grant option are sorted, as the others are below: the rows of the catalog come in no
	// fixed order (security review sec-102, B2).
	slices.Sort(grantable)
	var faults []string
	for _, key := range grantable {
		faults = append(faults, "the privilege "+key+" is granted with the grant option")
	}
	want := map[string]bool{}
	for _, g := range grants {
		for _, privilege := range g.Privileges {
			if len(g.Columns) == 0 {
				want[grantKey(g.Role, privilege, "")] = true
			}
			for _, column := range g.Columns {
				want[grantKey(g.Role, privilege, column)] = true
			}
		}
	}
	var extra, missing []string
	for key := range got {
		if !want[key] {
			extra = append(extra, key)
		}
	}
	for key := range want {
		if !got[key] {
			missing = append(missing, key)
		}
	}
	slices.Sort(extra)
	slices.Sort(missing)
	for _, key := range extra {
		faults = append(faults, "the privilege "+key+" is granted, and the manifest does not grant it")
	}
	for _, key := range missing {
		faults = append(faults, "the privilege "+key+" of the manifest is not granted")
	}
	return faults
}

// grantKey names one privilege of a role, such as SELECT to runtime or INSERT (payload) to worker.
func grantKey(role, privilege, column string) string {
	if column != "" {
		return privilege + " (" + column + ") to " + role
	}
	return privilege + " to " + role
}

// checkFunction gives the faults of one function of the manifest that takes no argument: missing, or with another
// language, source, SECURITY DEFINER, settings or owner. Its fault names the function only. rows are its row of
// readCatalog (rowFunction), or none when the catalog does not hold it.
func checkFunction(rows []catalogRow, f Function, wantOwner string) []string {
	if len(rows) == 0 {
		return []string{"function " + f.Name + " is missing"}
	}
	r := rows[0]
	language, source, config, definer, owner, grantees := r.text(0), r.text(1), r.text(2), r.flag(3), r.text(4), r.text(5)
	strict, volatility, result := r.flag(6), r.text(7), r.text(8)
	wantVolatility := f.Volatility
	if wantVolatility == "" {
		wantVolatility = "v"
	}
	switch {
	case language != f.Language || source != f.Source || definer != f.SecurityDefiner || config != strings.Join(f.Config, "\x1f"):
		return []string{"function " + f.Name + " is not the function of the manifest"}
	case strict != f.Strict || volatility != wantVolatility || result != f.Returns:
		return []string{"function " + f.Name + " has another strictness, volatility or result than the manifest"}
	case f.Owner != "" && owner != f.Owner, f.Owner == "" && wantOwner != "" && owner != wantOwner:
		return []string{"function " + f.Name + " has another owner"}
	}
	// The grantees are sorted here, byte by byte, and not by the collation of the database.
	if sortedJoin(strings.Split(grantees, "\x1f")) != sortedJoin(f.Execute) {
		return []string{"function " + f.Name + " may be run by roles that the manifest does not name"}
	}
	return nil
}

// checkTable gives the faults of one table.
// The catalog of the table is that of readCatalog (cat); tx reads the step forms of objects that the manifest does
// not name, and the values of literal defaults.
func checkTable(ctx context.Context, tx *sql.Tx, cat *catalog, t Table, wantOwner string, steps *stepState) ([]string, error) {
	id := t.Schema + "." + t.Name
	table, ok := cat.table(t.Schema, t.Name)
	if !ok {
		steps.block("table " + id + " is missing")
		return []string{"table " + id + " is missing"}, nil
	}
	oid, ownerName, kind := table.oid, table.ownerName, table.kind
	rowSecurity, forceRows, partition, child, parent := table.rowSecurity, table.forceRows, table.partition, table.child, table.parent
	var err error
	var faults []string
	fault := func(format string, args ...any) {
		faults = append(faults, "table "+id+": "+fmt.Sprintf(format, args...))
	}
	// A partition or a child of another table is read through its parent, which the tenant wall of the manifest
	// does not hold; a partitioned table routes its rows to partitions whose triggers the manifest does not name.
	switch {
	case kind == "p" && !t.Partitioned:
		fault("the table is partitioned, and the manifest needs a plain table")
	case kind != "p" && t.Partitioned:
		fault("the table is not partitioned, and the manifest needs a partitioned table")
	}
	if partition || child {
		fault("the table is a partition or a child of another table")
	}
	if parent && !t.Partitioned {
		fault("another table inherits from the table")
	}
	if wantOwner != "" && ownerName != wantOwner {
		fault("the table belongs to the role %s, and the manifest needs %s", ownerName, wantOwner)
	}
	// The step rules hold only on a plain table that is no partition, inherits from no table and that no table
	// inherits from (ST-SUP-RP15-LC02 rule 1).
	plainTable := kind == "r" && !partition && !child && !parent
	var stepCols map[string]tableColumn
	// relaxed holds the columns that the relax step of a later release marked (ST-SUP-RP15-LC04).
	var relaxed *relaxState
	if t.Entity && plainTable {
		stepCols = stepColumns(cat.of(rowColumn, oid))
		marked := relaxedColumns(cat.of(rowRelax, oid))
		if len(marked) > 0 {
			relaxed = &relaxState{table: t.Name, columns: marked, named: map[string]Constraint{}}
			for _, c := range t.Constraints {
				relaxed.named[c.Name] = c
			}
		}
	}

	type column struct {
		typ, collation string
		notNull        bool
		plainCollation bool
		builtin        bool
	}
	columns := map[string]column{}
	for _, r := range cat.of(rowColumn, oid) {
		columns[r.text(0)] = column{typ: r.text(1), notNull: r.flag(2), plainCollation: r.flag(3), collation: r.text(4), builtin: r.flag(5)}
	}
	for _, want := range t.Columns {
		got, ok := columns[want.Name]
		switch {
		case !ok:
			fault("column %s is missing", want.Name)
			if !want.Droppable {
				steps.block(faults[len(faults)-1])
			}
		case got.typ != want.Type && !relaxed.acceptType(want, got.typ):
			fault("column %s has the type %s, and the manifest needs %s", want.Name, got.typ, want.Type)
		case want.NotNull && !got.notNull && !relaxed.acceptNullable(want.Name):
			fault("column %s is nullable, and the manifest needs NOT NULL", want.Name)
		case !got.plainCollation:
			fault("column %s has the collation %s, and the manifest needs the default or the C collation", want.Name, got.collation)
		case want.Generated != "" && got.collation != "pg_catalog.C":
			// The prefix search compares the copy in the C collation, which its index orders by (ST-SUP-RP11-LC25).
			fault("column %s has the collation %s, and the manifest needs the C collation of a lower-case copy", want.Name, got.collation)
		}
	}
	// A column that the manifest does not list is of a built-in base type of pg_catalog: a domain, an enum, a range or
	// a type of another schema can run a function of the database on each INSERT that leaves the column out, such as
	// the CHECK of a domain (decisions of the orchestrator under the owner's delegation, 2026-11-13: an entity table
	// refuses an unlisted column of a non-built-in type, and so does each other table of the manifest).
	{
		listed := map[string]bool{}
		for _, c := range t.Columns {
			listed[c.Name] = true
		}
		var unlisted []string
		for n, c := range columns {
			if !listed[n] && !c.builtin {
				unlisted = append(unlisted, n)
			}
		}
		slices.Sort(unlisted)
		for _, n := range unlisted {
			fault("column %s is not in the manifest and has the type %s, which is no built-in base type of pg_catalog", n, columns[n].typ)
		}
	}
	// On the table of a declared entity, the lower-case copy of a later index step is accepted in its exact form
	// (acceptCopies; decision on the security review sec-73, M2), so the release before starts after the step.
	var copies map[string]bool
	if t.Entity && plainTable {
		facts := map[string]copyFacts{}
		for n, c := range columns {
			facts[n] = copyFacts{typ: c.typ, collation: c.collation, notNull: c.notNull}
		}
		copies = acceptCopies(cat.of(rowCopy, oid), t, facts)
	}
	found, err := checkDefaults(ctx, tx, cat.of(rowDefault, oid), t.Columns, t.Entity, relaxed.defaults(), copies)
	if err != nil {
		return nil, err
	}
	for _, f := range found {
		fault("%s", f)
	}
	for _, f := range checkIdentities(cat.of(rowIdentity, oid), t.Columns) {
		fault("%s", f)
	}

	type constraint = constraintRow
	constraints := map[string]constraint{}
	for _, r := range cat.of(rowConstraint, oid) {
		constraints[r.text(0)] = constraint{kind: r.text(1), definition: r.text(2), validated: r.flag(3)}
	}
	// completes are the CHECKs that the manifest does not name and that are not the CHECK of a later add step, by
	// name with their definitions; each is a fault unless it is the completeness CHECK of the accepted sync trigger.
	completes := map[string]string{}
	if t.RowSecurity || t.CheckGrants {
		// A referential action runs with the rights of the table owner and passes row-level security and the
		// grants, and a check or exclusion constraint runs its expression or operators as the role that writes the
		// row, so on a table with row-level security or that checks its grants each one is the manifest's.
		namedConstraints := map[string]bool{}
		for _, want := range slices.Concat(t.Constraints, t.OptionalConstraints) {
			namedConstraints[want.Name] = true
		}
		var extra []string
		for n, c := range constraints {
			if !namedConstraints[n] && (c.kind == KindForeignKey || c.kind == KindCheck || c.kind == kindExclusion) {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			kind := constraints[n].kind
			// The CHECK of a relax of a marked column (ST-SUP-RP15-LC04).
			if relaxed.acceptRelax(n, constraints[n]) {
				continue
			}
			// On the table of a declared entity, the foreign key and the CHECK of a later add step are accepted in
			// their exact forms (ST-SUP-RP15-LC03, ST-SUP-RP15-LC01).
			if t.Entity && plainTable && kind != kindExclusion {
				accept := acceptForeignKey
				if kind == KindCheck {
					accept = func(ctx context.Context, tx *sql.Tx, t Table, rel uint32, n string, _ *stepState, columns map[string]tableColumn) (bool, error) {
						return acceptCheck(ctx, tx, t, rel, n, columns)
					}
				}
				ok, err := accept(ctx, tx, t, oid, n, steps, stepCols)
				if err != nil {
					return nil, err
				}
				if ok {
					continue
				}
				// The completeness CHECK of a later step at expand is accepted only with the sync trigger of that
				// step, which the triggers below find (ST-SUP-RP15-LC02 rule 8).
				if kind == KindCheck {
					completes[n] = constraints[n].definition
					continue
				}
			}
			switch kind {
			case KindForeignKey:
				fault("constraint %s is a foreign key that the manifest does not name", n)
			case KindCheck:
				fault("constraint %s is a check constraint that the manifest does not name", n)
			default:
				fault("constraint %s is an exclusion constraint that the manifest does not name", n)
			}
		}
	}
	// A foreign key of another table that refers to this one with an action that writes deletes or changes its rows
	// with the rights of its owner, past row-level security.
	for _, r := range cat.of(rowReferring, oid) {
		fault("the foreign key %s refers to the table with an action that writes", r.text(0))
	}
	for _, want := range t.Constraints {
		got, ok := constraints[want.Name]
		if relaxed.acceptNamed(want, got, ok, constraints) {
			continue
		}
		switch {
		case !ok:
			fault("constraint %s is missing", want.Name)
		case got.kind != want.Kind || strings.TrimSuffix(got.definition, " NOT VALID") != want.Definition:
			fault("constraint %s is not the constraint of the manifest", want.Name)
		case !got.validated:
			fault("constraint %s is not validated", want.Name)
		}
	}
	for _, want := range t.OptionalConstraints {
		got, ok := constraints[want.Name]
		switch {
		case !ok:
		case got.kind != want.Kind || strings.TrimSuffix(got.definition, " NOT VALID") != want.Definition:
			fault("constraint %s is not the constraint of the manifest", want.Name)
		case !got.validated && !want.NotValid && !steps.openCheck(t, want.Name):
			fault("constraint %s is not validated", want.Name)
		}
	}

	type index struct {
		columns, collations                       []string
		predicate                                 string
		unique, valid, ready, immediate, distinct bool
		expressions, plainKeys, primary           bool
	}
	indexes := map[string]*index{}
	for _, r := range cat.of(rowIndex, oid) {
		indexes[r.text(0)] = &index{unique: r.flag(1), valid: r.flag(2), ready: r.flag(3), immediate: r.flag(4), primary: r.flag(5),
			distinct: r.flag(6), expressions: r.flag(7), predicate: r.text(8), plainKeys: r.flag(9)}
	}
	// The key columns of each index, one row each in order, so no name of a column can stand for two, with the
	// collation of each key: C for the C collation, else "".
	for _, r := range cat.of(rowIndexKey, oid) {
		if i := indexes[r.text(0)]; i != nil {
			i.columns = append(i.columns, r.text(1))
			i.collations = append(i.collations, r.text(2))
		}
	}
	for n, want := range slices.Concat(t.Indexes, t.OptionalIndexes) {
		got, ok := indexes[want.Name]
		switch {
		case !ok && n >= len(t.Indexes):
		case !ok:
			fault("index %s is missing", want.Name)
		case !got.unique && !want.Lookup:
			fault("index %s is not unique", want.Name)
		case got.unique && want.Lookup:
			fault("index %s is unique, and the manifest needs a lookup index", want.Name)
		case got.expressions || !slices.Equal(got.columns, want.Columns):
			fault("index %s does not have the columns (%s) of the manifest", want.Name, strings.Join(want.Columns, ", "))
		case got.predicate != want.Predicate:
			fault("index %s does not have the predicate of the manifest", want.Name)
		case (!got.valid || !got.ready) && n < len(t.Indexes):
			fault("index %s is not valid", want.Name)
		case !got.immediate:
			fault("index %s is deferrable", want.Name)
		case !got.distinct:
			fault("index %s treats nulls as not distinct", want.Name)
		case !got.plainKeys:
			fault("index %s has an operator class or a collation that is not the default", want.Name)
		case !collationsMatch(want.Collations, got.collations):
			fault("index %s does not have the C collation that the manifest needs on the keys (%s)", want.Name, strings.Join(cKeys(want), ", "))
		}
	}

	if t.RowSecurity || t.CheckGrants {
		// An expression or a predicate of an index is computed on each INSERT or UPDATE as the role that writes the
		// row, with the functions that it calls, so on a table with row-level security or that checks its grants each
		// such index is one of the manifest. An index on plain columns runs only the built-in functions of its
		// operator class, which only a superuser can make. A unique index checks its key over the rows of every
		// tenant, past row-level security, so a write that fails on it with 23505 tells the writer that a row it
		// cannot read holds the value: each unique index is one of the manifest too (review of PR #270). On the table
		// of a declared entity, the unique index of a later add step is accepted in its exact form (acceptUnique).
		namedIndexes := map[string]bool{}
		for _, want := range slices.Concat(t.Indexes, t.OptionalIndexes) {
			namedIndexes[want.Name] = true
		}
		var primary []string
		for _, i := range indexes {
			if i.primary {
				primary = i.columns
			}
		}
		var extra, unique []string
		for n, i := range indexes {
			switch {
			case namedIndexes[n]:
			case i.expressions || i.predicate != "":
				extra = append(extra, n)
			case i.unique:
				// An index that a build left invalid or not ready is no step form (security review of PR #484, L1).
				if t.Entity && plainTable && !i.primary && i.valid && i.ready && i.immediate && i.distinct && i.plainKeys && acceptUnique(t, n, i.columns, primary, stepCols) {
					continue
				}
				unique = append(unique, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			fault("index %s has an expression or a predicate, and the manifest does not name it", n)
		}
		slices.Sort(unique)
		for _, n := range unique {
			fault("index %s is a unique index that the manifest does not name", n)
		}
	}

	if t.RowSecurity && (!rowSecurity || !forceRows) {
		fault("row-level security is not enabled and forced")
	}
	type policy struct {
		command, using, withCheck, roles string
		permissive, public               bool
	}
	policies := map[string]policy{}
	for _, r := range cat.of(rowPolicy, oid) {
		p := policy{command: r.text(1), permissive: r.flag(2), public: r.flag(3), using: r.text(4), withCheck: r.text(5)}
		// polroles keeps the order of the statement, so the names are sorted here, byte by byte as sortedJoin sorts.
		p.roles = sortedJoin(strings.Split(r.text(6), "\x1f"))
		policies[r.text(0)] = p
	}
	named := map[string]bool{}
	for _, want := range t.Policies {
		named[want.Name] = true
		got, ok := policies[want.Name]
		switch {
		case !ok:
			fault("policy %s is missing", want.Name)
		case !got.permissive || got.command != want.Command || got.using != want.Using || got.withCheck != want.WithCheck:
			fault("policy %s is not the policy of the manifest", want.Name)
		case len(want.Roles) == 0 && !got.public:
			fault("policy %s is not the policy of the manifest", want.Name)
		case len(want.Roles) > 0 && got.roles != sortedJoin(want.Roles):
			fault("policy %s applies to other roles than the manifest names", want.Name)
		}
	}
	if t.RowSecurity || t.CheckGrants {
		// A permissive policy widens what a role sees, and the expression of each policy, restrictive too, runs as the
		// role that reads or writes a row, with the functions that it calls, so on a table with row-level security or
		// that checks its grants each policy is the manifest's.
		var extra []string
		for n := range policies {
			if !named[n] {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		for _, n := range extra {
			if policies[n].permissive {
				fault("policy %s is a permissive policy that the manifest does not name", n)
				continue
			}
			fault("policy %s is a restrictive policy that the manifest does not name", n)
		}
	}

	if t.CheckGrants {
		for _, f := range checkGrants(cat.of(rowGrant, oid), t.Grants) {
			fault("%s", f)
		}
	}

	triggers := readTriggers(cat.of(rowTrigger, oid))
	namedTriggers := map[string]bool{}
	namedRows := map[uint32]string{}
	// An optional trigger may be missing; when the table has a trigger of its name, it is the trigger of the manifest.
	// The columns that a present optional sync trigger moves are in no other sync trigger (ST-SUP-RP15-LC02 rule 2).
	used := map[string]bool{}
	for _, want := range t.OptionalTriggers {
		namedTriggers[want.Name] = true
		got, ok := triggers[want.Name]
		if !ok {
			continue
		}
		if f := triggerFault(want, got); f != "" {
			fault("trigger %s %s", want.Name, f)
		}
		if stepCols != nil {
			var pairs [][2]string
			for k := range stepCols {
				for u := range stepCols {
					if k != u {
						pairs = append(pairs, [2]string{k, u})
					}
				}
			}
			if match, ok := syncPair(got.source, steps.owner, pairs, stepCols); ok {
				used[match.k], used[match.u] = true, true
			}
		}
	}
	for _, want := range t.Triggers {
		namedTriggers[want.Name] = true
		got, ok := triggers[want.Name]
		if !ok {
			fault("trigger %s is missing", want.Name)
			continue
		}
		if want.Row {
			namedRows[got.oid] = want.Name
		}
		if f := triggerFault(want, got); f != "" {
			fault("trigger %s %s", want.Name, f)
		}
	}
	if t.RowSecurity || t.CheckGrants {
		// A trigger runs on every row that a role writes, and can drop, change or copy it, so on a table with
		// row-level security or that checks its grants, such as the revocation floor, each trigger is the
		// manifest's.
		var extra []string
		for n := range triggers {
			if !namedTriggers[n] {
				extra = append(extra, n)
			}
		}
		slices.Sort(extra)
		// On the table of a declared entity, one sync trigger of a later step is accepted in its strict template form
		// (ST-SUP-RP15-LC02); two or more are each refused.
		accepted := map[string]uint32{}
		matches := map[string]syncMatch{}
		if t.Entity && plainTable {
			var keys [][]string
			for _, i := range indexes {
				if i.unique || i.primary {
					keys = append(keys, i.columns)
				}
			}
			for _, n := range extra {
				function, match, ok, err := acceptSync(ctx, tx, t, oid, n, steps, stepCols, keys, used)
				if err != nil {
					return nil, err
				}
				if ok {
					accepted[n] = function
					matches[n] = match
				}
			}
		}
		// The completeness CHECK of the accepted sync trigger, of template version 2 or later, is accepted in its exact
		// form, NOT VALID as the step adds it or validated as the backfill leaves it (ST-SUP-RP15-LC02 rule 8; decision
		// on ST-SUP-Q120 (c), orchestrator under the owner's delegation, 2026-11-14).
		if len(accepted) == 1 {
			for _, match := range matches {
				n := CompleteName(t.Name, match.u)
				if definition, ok := completes[n]; ok && match.version >= 2 &&
					strings.TrimSuffix(definition, " NOT VALID") == CompleteDefinition(match.k, match.u, match.conversion, match.hasFill) {
					delete(completes, n)
				}
			}
		}
		for _, n := range extra {
			if function, ok := accepted[n]; ok && len(accepted) == 1 {
				steps.accepted[function] = true
				continue
			}
			if _, ok := accepted[n]; ok {
				fault("trigger %s is one of more than one sync trigger that the manifest does not name", n)
				continue
			}
			fault("trigger %s is a trigger that the manifest does not name", n)
		}
	}
	var unnamed []string
	for n := range completes {
		unnamed = append(unnamed, n)
	}
	slices.Sort(unnamed)
	for _, n := range unnamed {
		fault("constraint %s is a check constraint that the manifest does not name", n)
	}

	// A rule rewrites each statement on the table, and can copy or drop its rows, so a table of the manifest has none.
	for _, r := range cat.of(rowRule, oid) {
		fault("rule %s is a rule that the manifest does not allow", r.text(0))
	}
	if t.Partitioned {
		for _, f := range checkPartitions(cat, t, oid, ownerName, namedRows, t.RowSecurity || t.CheckGrants) {
			fault("%s", f)
		}
	}
	return faults, nil
}

// catalogTrigger is one trigger of a table as the catalog holds it.
type catalogTrigger struct {
	oid, parent                             uint32
	tgtype                                  int16
	enabled, function, language, source     string
	config, functionOwner                   string
	plain, securityDefiner, fits, ownerSame bool
}

// readTriggers gives the triggers of a table or a partition that are not internal, by name, with their functions,
// from its rows of readCatalog (rowTrigger); ownerSame tells that the function belongs to the owner of the table.
func readTriggers(rows []catalogRow) map[string]catalogTrigger {
	triggers := map[string]catalogTrigger{}
	for _, r := range rows {
		triggers[r.text(0)] = catalogTrigger{oid: r.oid(1), parent: r.oid(2), tgtype: r.small(3), enabled: r.text(4), function: r.text(5),
			language: r.text(6), source: r.text(7), config: r.text(8), securityDefiner: r.flag(9), plain: r.flag(10), fits: r.flag(11),
			ownerSame: r.flag(12), functionOwner: r.text(13)}
	}
	return triggers
}

// triggerFault gives what is wrong with the trigger got against want, such as "is disabled", or "".
func triggerFault(want Trigger, got catalogTrigger) string {
	bits, _ := want.tgtype()
	switch {
	case got.tgtype != bits || got.function != want.Function.Name || !got.plain:
		return "is not the trigger of the manifest"
	case got.enabled != "O" && got.enabled != "A":
		return "is disabled"
	case got.language != want.Function.Language || got.source != want.Function.Source ||
		got.securityDefiner != want.Function.SecurityDefiner || got.config != strings.Join(want.Function.Config, "\x1f") || !got.fits:
		return "runs the function " + want.Function.Name + ", which is not the function of the manifest"
	case want.Function.Owner != "" && got.functionOwner != want.Function.Owner:
		return "runs the function " + want.Function.Name + ", which the role " + want.Function.Owner + " does not own"
	case want.Function.Owner == "" && !got.ownerSame:
		return "runs the function " + want.Function.Name + ", which the owner of the table does not own"
	}
	return ""
}

// checkPartitions gives the faults of the partitions of the partitioned table t (oid parent, owned by owner). A row
// written to the table is written to a partition, so each partition is a plain table of the owner with no rule; its
// triggers are the clones of the row triggers of the manifest on the table, each enabled, and the triggers that
// Table.PartitionTriggers names for each partition; it grants no privilege, on it or on a column, to another role
// than its owner, since a partition has no row-level security of its own; and it has a clone of each row trigger of
// the manifest. With strict, it has no check, exclusion or foreign key constraint of its own, and no unique index or
// index with an expression or a predicate that is not a partition of an index of the table.
// namedRows are the row triggers of the manifest on the table, by oid. The partitions are the rows of readCatalog of
// the table (rowPartition), and their rules, constraints, indexes and triggers those of each partition (cat).
func checkPartitions(cat *catalog, t Table, parent uint32, owner string, namedRows map[uint32]string, strict bool) []string {
	type partition struct {
		oid                   uint32
		name, kind, ownerName string
		isPartition, granted  bool
	}
	var partitions []partition
	for _, r := range cat.of(rowPartition, parent) {
		partitions = append(partitions, partition{oid: r.oid(0), name: r.text(1), kind: r.text(2), ownerName: r.text(4), isPartition: r.flag(5),
			granted: r.flag(6)})
	}
	var faults []string
	for _, p := range partitions {
		fault := func(format string, args ...any) {
			faults = append(faults, "partition "+p.name+": "+fmt.Sprintf(format, args...))
		}
		if p.kind != "r" || !p.isPartition {
			fault("the partition is not a plain table partition")
		}
		if p.ownerName != owner {
			fault("the partition belongs to the role %s, and the table belongs to %s", p.ownerName, owner)
		}
		// A partition has no row-level security of its own: a role with a grant on it reads or writes the rows of
		// every tenant past the policy of the table, so only the owner holds a privilege on it.
		if p.granted {
			fault("the partition grants a privilege on it or on a column to another role than its owner")
		}
		if len(cat.of(rowRule, p.oid)) > 0 {
			fault("the partition has a rule")
		}
		// A row that the table routes to the partition meets the check, exclusion and foreign key constraints and the
		// indexes of the partition, and a foreign key and a unique index check their key past row-level security, so
		// with strict (row-level security or checked grants) the partition holds no such constraint of its own, and no
		// unique index or index with an expression or a predicate that is not a partition of an index of the table.
		if strict {
			for _, r := range cat.of(rowOwn, p.oid) {
				fault("%s is a check, exclusion or foreign key constraint, a unique index or an index with an expression or a predicate of the partition alone", r.text(0))
			}
		}
		triggers := readTriggers(cat.of(rowTrigger, p.oid))
		_, relname, _ := strings.Cut(p.name, ".")
		own := map[string]Trigger{}
		for _, want := range t.PartitionTriggers {
			own[relname+want.Name] = want
		}
		cloned := map[uint32]bool{}
		var names []string
		for n := range triggers {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			got := triggers[n]
			if want, ok := own[n]; ok && got.parent == 0 {
				if f := triggerFault(want, got); f != "" {
					fault("trigger %s %s", n, f)
				}
				delete(own, n)
				continue
			}
			if _, named := namedRows[got.parent]; got.parent == 0 || !named {
				fault("trigger %s is a trigger that the manifest does not name", n)
				continue
			}
			cloned[got.parent] = true
			if got.enabled != "O" && got.enabled != "A" {
				fault("trigger %s is disabled", n)
			}
		}
		var missing []string
		for oid, n := range namedRows {
			if !cloned[oid] {
				missing = append(missing, n)
			}
		}
		for n := range own {
			missing = append(missing, n)
		}
		slices.Sort(missing)
		for _, n := range missing {
			fault("trigger %s is missing", n)
		}
	}
	return faults
}

// closed closes rows and gives the error of the iteration.
func closed(rows *sql.Rows) error {
	err := rows.Err()
	if cerr := rows.Close(); err == nil {
		err = cerr
	}
	return err
}

// CollationC is the item of Index.Collations that needs the C collation of a key.
const CollationC = "C"

// collationsMatch tells whether the collations got of the keys of an index, C or "" for each, have the C collation
// where want, the Collations of the manifest, needs it.
func collationsMatch(want, got []string) bool {
	for i, c := range want {
		if c == CollationC && (i >= len(got) || got[i] != CollationC) {
			return false
		}
	}
	return true
}

// cKeys gives the key columns of an index of the manifest that need the C collation.
func cKeys(i Index) []string {
	var keys []string
	for n, c := range i.Collations {
		if c == CollationC && n < len(i.Columns) {
			keys = append(keys, i.Columns[n])
		}
	}
	return keys
}
