package manifest

import (
	"context"
	"database/sql"
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// The start of a service checks its schema before it serves, and each statement of the check costs one round trip
// to the database. Check reads the catalog of every table and function of the manifest in one statement (readCatalog)
// and the relations and functions that the search path could put before them in one more (checkSearchPath), inside
// its one read-only transaction, so the number of its statements does not grow with the tables of the manifest
// (decision ST-SUP-Q254, orchestrator, 2026-12-03). Each read is the read of one table or function that Check made
// before, for all of them at once; the faults, their order and the accepted sync functions are the same.

// The kinds of the rows of readCatalog: each is the read of one table, partition or function that Check made with a
// statement of its own before ST-SUP-Q254.
const (
	rowRegclass   = iota + 1 // each table of the manifest and the oid of the relation of its name, of any kind
	rowTable                 // each table of the manifest that is a plain or a partitioned table
	rowColumn                // each column of a table
	rowRelax                 // each column of a table whose comment starts with the relax marker
	rowCopy                  // each generated column of a table, with each other column as its source
	rowDefault               // each default and generation expression of a table, in the order of the columns
	rowIdentity              // each identity column of a table, in the order of the columns, with its sequence
	rowConstraint            // each constraint of a table
	rowReferring             // each foreign key of another table that refers to a table with an action that writes
	rowIndex                 // each index of a table
	rowIndexKey              // each key column of each index of a table, in order
	rowPolicy                // each row-level security policy of a table
	rowGrant                 // each privilege of a role other than the owner on a table or one of its columns
	rowTrigger               // each trigger of a table or a partition that is not internal, with its function
	rowRule                  // each rule of a table or a partition
	rowPartition             // each partition of a partitioned table of the manifest
	rowOwn                   // each constraint and index of a partition of its own, as checkPartitions reads them
	rowFunction              // each function of Manifest.Functions
	rowNamed                 // each function that the manifest names, by its signature
	rowSameName              // each function with the schema and the name of a function of the manifest
)

// catalogWidth is the number of the value columns of a row of readCatalog: the most of any kind (rowTrigger).
const catalogWidth = 14

// catalogPart is the read of one kind of readCatalog: rel is the oid of the table, partition or function (by its
// place in the list of the statement) that a row belongs to, order the order of the rows of one of them, or "" when
// Check reads them into a map, and columns the values, each read as text.
type catalogPart struct {
	kind    int
	rel     string
	order   string
	columns []string
	from    string
}

// The parameters of readCatalog: $1, $2 and $3 the schemas, the names and Table.Partitioned of the tables of the
// manifest; $4 the prefix of a relax marker; $5, $6 and $7 the schemas, the names and the signatures (empty for none)
// of Manifest.Functions; $8, $9, $10 and $11 the signatures that namedFunctions reads, whether each takes no argument,
// and then its schema and name; $12 and $13 the schemas and names that checkNames reads.
const catalogWith = `WITH m AS (SELECT m.s, m.n, m.p
  FROM ROWS FROM (pg_catalog.unnest($1::pg_catalog.text[]), pg_catalog.unnest($2::pg_catalog.text[]), pg_catalog.unnest($3::pg_catalog.bool[])) AS m(s, n, p)),
t AS (SELECT c.oid, pg_catalog.bool_or(m.p) AS p FROM m JOIN pg_catalog.pg_namespace n ON n.nspname = m.s::pg_catalog.name
  JOIN pg_catalog.pg_class c ON c.relnamespace = n.oid AND c.relname = m.n::pg_catalog.name WHERE c.relkind IN ('r', 'p') GROUP BY c.oid),
pt AS (SELECT DISTINCT i.inhrelid AS oid FROM pg_catalog.pg_inherits i JOIN t ON t.oid = i.inhparent WHERE t.p),
r AS (SELECT oid FROM t UNION SELECT oid FROM pt),
f AS (SELECT f.s, f.n, f.sig, f.i
  FROM ROWS FROM (pg_catalog.unnest($5::pg_catalog.text[]), pg_catalog.unnest($6::pg_catalog.text[]), pg_catalog.unnest($7::pg_catalog.text[]))
  WITH ORDINALITY AS f(s, n, sig, i)),
g AS (SELECT g.sig, g.noarg, g.s, g.n, g.i
  FROM ROWS FROM (pg_catalog.unnest($8::pg_catalog.text[]), pg_catalog.unnest($9::pg_catalog.bool[]), pg_catalog.unnest($10::pg_catalog.text[]),
    pg_catalog.unnest($11::pg_catalog.text[])) WITH ORDINALITY AS g(sig, noarg, s, n, i)),
h AS (SELECT h.s, h.n, h.i FROM ROWS FROM (pg_catalog.unnest($12::pg_catalog.text[]), pg_catalog.unnest($13::pg_catalog.text[]))
  WITH ORDINALITY AS h(s, n, i))
`

// granteeSQL names the grantee of a row of aclexplode a: PUBLIC for 0, else the name of the role.
const granteeSQL = `CASE WHEN a.grantee = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(a.grantee) END`

// catalogParts are the reads of readCatalog, each the statement that Check made for one table, partition or function
// before ST-SUP-Q254, with the same expressions, for all of them.
var catalogParts = []catalogPart{
	{kind: rowRegclass, rel: "0", columns: []string{"m.s", "m.n",
		`pg_catalog.to_regclass(pg_catalog.quote_ident(m.s) || '.' || pg_catalog.quote_ident(m.n))::pg_catalog.oid`}, from: "FROM m"},
	{kind: rowTable, rel: "c.oid", columns: []string{"n.nspname", "c.relname", "pg_catalog.pg_get_userbyid(c.relowner)", "c.relkind",
		"c.relrowsecurity", "c.relforcerowsecurity", "c.relispartition",
		"EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhrelid = c.oid)",
		"EXISTS (SELECT 1 FROM pg_catalog.pg_inherits i WHERE i.inhparent = c.oid)"},
		from: "FROM t JOIN pg_catalog.pg_class c ON c.oid = t.oid JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace"},
	{kind: rowColumn, rel: "a.attrelid", columns: []string{"a.attname", "pg_catalog.format_type(a.atttypid, a.atttypmod)", "a.attnotnull",
		"a.attcollation IN (0, 100, 950)", "COALESCE(cn.nspname || '.' || co.collname, '')", builtinTypeSQL, "a.atthasdef",
		"a.attgenerated <> '' OR a.attidentity <> ''"},
		from: `FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_type ty ON ty.oid = a.atttypid
  LEFT JOIN pg_catalog.pg_collation co ON co.oid = a.attcollation
  LEFT JOIN pg_catalog.pg_namespace cn ON cn.oid = co.collnamespace
  WHERE a.attrelid IN (SELECT oid FROM t) AND a.attnum > 0 AND NOT a.attisdropped`},
	{kind: rowRelax, rel: "a.attrelid", columns: []string{"a.attname", "pg_catalog.col_description(a.attrelid, a.attnum)"},
		from: `FROM pg_catalog.pg_attribute a
  WHERE a.attrelid IN (SELECT oid FROM t) AND a.attnum > 0 AND NOT a.attisdropped
    AND pg_catalog.starts_with(pg_catalog.col_description(a.attrelid, a.attnum), $4)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary AND a.attnum = ANY (i.indkey))`},
	{kind: rowCopy, rel: "a.attrelid", columns: []string{"a.attname", "pg_catalog.pg_get_expr(d.adbin, d.adrelid)", "pg_catalog.quote_ident(s.attname)", "s.attname"},
		from: `FROM pg_catalog.pg_attribute a JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
  JOIN pg_catalog.pg_attribute s ON s.attrelid = a.attrelid AND s.attnum > 0 AND NOT s.attisdropped AND s.attnum <> a.attnum
  WHERE a.attrelid IN (SELECT oid FROM t) AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = 's'
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i WHERE i.indrelid = a.attrelid AND i.indisprimary AND s.attnum = ANY (i.indkey))`},
	{kind: rowDefault, rel: "d.adrelid", order: "a.attnum", columns: []string{"a.attname", "pg_catalog.pg_get_expr(d.adbin, d.adrelid)",
		"pg_catalog.format_type(a.atttypid, a.atttypmod)", "a.attgenerated::text"},
		from: `FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum
  WHERE d.adrelid IN (SELECT oid FROM t) AND NOT a.attisdropped`},
	{kind: rowIdentity, rel: "a.attrelid", order: "a.attnum", columns: []string{"a.attname", "a.attidentity::text",
		"pg_catalog.format_type(a.atttypid, a.atttypmod)", "q.seqrelid IS NOT NULL", "q.seqincrement", "q.seqmin", "q.seqmax", "q.seqcache",
		"q.seqcycle", "pg_catalog.format_type(q.seqtypid, NULL)"},
		from: `FROM pg_catalog.pg_attribute a LEFT JOIN LATERAL (SELECT s.seqrelid, s.seqincrement, s.seqmin, s.seqmax, s.seqcache, s.seqcycle, s.seqtypid
    FROM pg_catalog.pg_sequence s
    WHERE s.seqrelid = pg_catalog.pg_get_serial_sequence((a.attrelid::pg_catalog.oid)::pg_catalog.regclass::text, a.attname::text)::pg_catalog.regclass) q ON true
  WHERE a.attrelid IN (SELECT oid FROM t) AND a.attnum > 0 AND NOT a.attisdropped AND a.attidentity <> ''`},
	{kind: rowConstraint, rel: "c.conrelid", columns: []string{"c.conname", "c.contype::text", "pg_catalog.pg_get_constraintdef(c.oid)", "c.convalidated",
		"COALESCE((SELECT ic.relname FROM pg_catalog.pg_class ic WHERE ic.oid = c.conindid), '')"},
		from: `FROM pg_catalog.pg_constraint c WHERE c.conrelid IN (SELECT oid FROM t)`},
	{kind: rowReferring, rel: "c.confrelid", order: "rn.nspname || '.' || r.relname || '.' || c.conname",
		columns: []string{"rn.nspname || '.' || r.relname || '.' || c.conname"},
		from: `FROM pg_catalog.pg_constraint c
  JOIN pg_catalog.pg_class r ON r.oid = c.conrelid JOIN pg_catalog.pg_namespace rn ON rn.oid = r.relnamespace
  WHERE c.contype = 'f' AND c.confrelid IN (SELECT oid FROM t) AND c.conrelid <> c.confrelid
    AND (c.confdeltype NOT IN ('a', 'r') OR c.confupdtype NOT IN ('a', 'r'))`},
	{kind: rowIndex, rel: "i.indrelid", columns: []string{"ic.relname", "i.indisunique", "i.indisvalid", "i.indisready", "i.indimmediate", "i.indisprimary",
		"NOT i.indnullsnotdistinct", "i.indexprs IS NOT NULL", "COALESCE(pg_catalog.pg_get_expr(i.indpred, i.indrelid), '')",
		`NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(i.indclass::pg_catalog.oid[]) WITH ORDINALITY AS k(opclass, o)
    WHERE k.o <= i.indnkeyatts AND NOT (SELECT oc.opcdefault FROM pg_catalog.pg_opclass oc WHERE oc.oid = k.opclass))
  AND NOT EXISTS (SELECT 1 FROM pg_catalog.unnest(i.indcollation::pg_catalog.oid[]) WITH ORDINALITY AS k(coll, o)
    WHERE k.o <= i.indnkeyatts AND k.coll NOT IN (0, 100, 950))`},
		from: `FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid WHERE i.indrelid IN (SELECT oid FROM t)`},
	{kind: rowIndexKey, rel: "i.indrelid", order: "ic.relname, k.o", columns: []string{"ic.relname",
		"COALESCE((SELECT a.attname FROM pg_catalog.pg_attribute a WHERE a.attrelid = i.indrelid AND a.attnum = k.n AND k.n > 0), '')"},
		from: `FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
  CROSS JOIN LATERAL pg_catalog.unnest(i.indkey::pg_catalog.int2[]) WITH ORDINALITY AS k(n, o)
  WHERE i.indrelid IN (SELECT oid FROM t) AND k.o <= i.indnkeyatts`},
	{kind: rowPolicy, rel: "polrelid", columns: []string{"polname", "polcmd::text", "polpermissive", "polroles = '{0}'::pg_catalog.oid[]",
		"COALESCE(pg_catalog.pg_get_expr(polqual, polrelid), '')", "COALESCE(pg_catalog.pg_get_expr(polwithcheck, polrelid), '')",
		`COALESCE((SELECT pg_catalog.string_agg(CASE WHEN r = 0 THEN 'PUBLIC' ELSE pg_catalog.pg_get_userbyid(r) END, chr(31))
    FROM pg_catalog.unnest(polroles) AS r), '')`},
		from: `FROM pg_catalog.pg_policy WHERE polrelid IN (SELECT oid FROM t)`},
	{kind: rowGrant, rel: "x.rel", columns: []string{"x.role", "x.privilege", "x.col", "x.grantable"},
		from: `FROM (SELECT c.oid AS rel, ` + granteeSQL + ` AS role, a.privilege_type AS privilege, ''::pg_catalog.text AS col, a.is_grantable AS grantable
  FROM pg_catalog.pg_class c, pg_catalog.aclexplode(c.relacl) a WHERE c.oid IN (SELECT oid FROM t) AND c.relacl IS NOT NULL AND a.grantee <> c.relowner
  UNION ALL
  SELECT t.attrelid, ` + granteeSQL + `, a.privilege_type, t.attname::pg_catalog.text, a.is_grantable
  FROM pg_catalog.pg_attribute t JOIN pg_catalog.pg_class c ON c.oid = t.attrelid, pg_catalog.aclexplode(t.attacl) a
  WHERE t.attrelid IN (SELECT oid FROM t) AND t.attacl IS NOT NULL AND NOT t.attisdropped AND a.grantee <> c.relowner) x`},
	{kind: rowTrigger, rel: "t.tgrelid", columns: []string{"t.tgname", "t.oid", "t.tgparentid", "t.tgtype", "t.tgenabled::text", "pn.nspname || '.' || p.proname",
		"l.lanname", "p.prosrc", "COALESCE(pg_catalog.array_to_string(p.proconfig, chr(31)), '')", "p.prosecdef",
		"t.tgqual IS NULL AND pg_catalog.cardinality(t.tgattr::pg_catalog.int2[]) = 0 AND t.tgnargs = 0",
		"p.prorettype = 'pg_catalog.trigger'::pg_catalog.regtype AND p.pronargs = 0 AND p.provolatile = 'v' AND NOT p.proretset",
		"p.proowner = rc.relowner", "pg_catalog.pg_get_userbyid(p.proowner)"},
		from: `FROM pg_catalog.pg_trigger t JOIN pg_catalog.pg_class rc ON rc.oid = t.tgrelid JOIN pg_catalog.pg_proc p ON p.oid = t.tgfoid
  JOIN pg_catalog.pg_namespace pn ON pn.oid = p.pronamespace JOIN pg_catalog.pg_language l ON l.oid = p.prolang
  WHERE t.tgrelid IN (SELECT oid FROM r) AND NOT t.tgisinternal`},
	{kind: rowRule, rel: "ev_class", order: "rulename", columns: []string{"rulename"},
		from: `FROM pg_catalog.pg_rewrite WHERE ev_class IN (SELECT oid FROM r)`},
	{kind: rowPartition, rel: "i.inhparent", order: "n.nspname || '.' || c.relname", columns: []string{"c.oid", "n.nspname || '.' || c.relname",
		"c.relkind::text", "c.relowner", "pg_catalog.pg_get_userbyid(c.relowner)", "c.relispartition",
		`EXISTS (SELECT 1 FROM pg_catalog.aclexplode(c.relacl) a WHERE a.grantee <> c.relowner)
  OR EXISTS (SELECT 1 FROM pg_catalog.pg_attribute att CROSS JOIN LATERAL pg_catalog.aclexplode(att.attacl) a
    WHERE att.attrelid = c.oid AND a.grantee <> c.relowner)`},
		from: `FROM pg_catalog.pg_inherits i JOIN pg_catalog.pg_class c ON c.oid = i.inhrelid
  JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace WHERE i.inhparent IN (SELECT oid FROM t WHERE p)`},
	{kind: rowOwn, rel: "o.rel", order: "o.name", columns: []string{"o.name"},
		from: `FROM (SELECT c.conrelid AS rel, c.conname AS name FROM pg_catalog.pg_constraint c
  WHERE c.conrelid IN (SELECT oid FROM pt) AND c.contype IN ('c', 'x', 'f') AND c.conislocal
  UNION ALL SELECT i.indrelid, ic.relname FROM pg_catalog.pg_index i JOIN pg_catalog.pg_class ic ON ic.oid = i.indexrelid
  WHERE i.indrelid IN (SELECT oid FROM pt) AND (i.indexprs IS NOT NULL OR i.indpred IS NOT NULL OR i.indisunique)
    AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_inherits h WHERE h.inhrelid = i.indexrelid)) o`},
}

// functionColumns are the values of rowFunction: the grantees of EXECUTE other than the owner, by name, PUBLIC for
// grantee 0, each marked when it holds the grant option, which would let it give EXECUTE on; a function with no ACL
// has the default one, which gives EXECUTE to PUBLIC.
var functionColumns = []string{"l.lanname", "p.prosrc", "COALESCE(pg_catalog.array_to_string(p.proconfig, chr(31)), '')", "p.prosecdef",
	"pg_catalog.pg_get_userbyid(p.proowner)",
	`COALESCE((SELECT pg_catalog.string_agg(` + granteeSQL + ` ||
      CASE WHEN a.is_grantable THEN ' WITH GRANT OPTION' ELSE '' END, chr(31))
    FROM pg_catalog.aclexplode(COALESCE(p.proacl, pg_catalog.acldefault('f', p.proowner))) a
    WHERE a.privilege_type = 'EXECUTE' AND a.grantee <> p.proowner), '')`,
	"p.proisstrict", "p.provolatile::text", "pg_catalog.pg_get_function_result(p.oid)"}

// functionParts are the reads of the functions of readCatalog. A function with arguments is found by its signature,
// and one with none by its name and no argument, which needs no USAGE on its schema, as a trigger function in the
// held schema of the sync functions has none.
var functionParts = []catalogPart{
	{kind: rowFunction, rel: "f.i", columns: functionColumns,
		from: `FROM f JOIN pg_catalog.pg_namespace n ON n.nspname = f.s::pg_catalog.name
  JOIN pg_catalog.pg_proc p ON p.pronamespace = n.oid AND p.proname = f.n::pg_catalog.name AND p.pronargs = 0
  JOIN pg_catalog.pg_language l ON l.oid = p.prolang WHERE f.sig = ''`},
	{kind: rowFunction, rel: "f.i", columns: functionColumns,
		from: `FROM f JOIN pg_catalog.pg_proc p ON p.oid = pg_catalog.to_regprocedure(f.sig) JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  JOIN pg_catalog.pg_language l ON l.oid = p.prolang WHERE f.sig <> ''`},
	{kind: rowNamed, rel: "g.i", columns: []string{`CASE WHEN g.noarg THEN (SELECT p.oid FROM pg_catalog.pg_proc p JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
  WHERE n.nspname = g.s::pg_catalog.name AND p.proname = g.n::pg_catalog.name AND p.pronargs = 0) ELSE pg_catalog.to_regprocedure(g.sig)::pg_catalog.oid END`},
		from: "FROM g"},
	{kind: rowSameName, rel: "h.i", order: "p.oid::pg_catalog.regprocedure::text", columns: []string{"p.oid", "p.oid::pg_catalog.regprocedure::text"},
		from: `FROM h JOIN pg_catalog.pg_namespace n ON n.nspname = h.s::pg_catalog.name JOIN pg_catalog.pg_proc p ON p.pronamespace = n.oid
  AND p.proname = h.n::pg_catalog.name`},
}

// catalogSQL is the statement of readCatalog: the reads of catalogParts and functionParts, each row with its kind,
// its relation, its place among the rows of that relation, and its values as text, in that order.
var catalogSQL = func() string {
	statement, err := catalogStatement(append(append([]catalogPart{}, catalogParts...), functionParts...))
	if err != nil {
		panic(err)
	}
	return statement
}()

// catalogStatement joins the reads of parts into the statement of readCatalog. It refuses a read of more values than
// a row holds (catalogWidth), whose values past it the statement would drop (security review sec-102, B3).
func catalogStatement(parts []catalogPart) (string, error) {
	var b strings.Builder
	b.WriteString(catalogWith)
	for i, p := range parts {
		if len(p.columns) > catalogWidth {
			return "", fmt.Errorf("manifest: the read of kind %d has %d values, more than the %d of a row of the catalog", p.kind, len(p.columns), catalogWidth)
		}
		if i > 0 {
			b.WriteString("\nUNION ALL\n")
		}
		order := "0::pg_catalog.int8"
		if p.order != "" {
			order = "pg_catalog.row_number() OVER (ORDER BY " + p.rel + ", " + p.order + ")"
		}
		fmt.Fprintf(&b, "SELECT %d, (%s)::pg_catalog.oid, %s", p.kind, p.rel, order)
		for j := range catalogWidth {
			if j < len(p.columns) {
				b.WriteString(", (" + p.columns[j] + ")::pg_catalog.text")
			} else {
				b.WriteString(", NULL::pg_catalog.text")
			}
		}
		b.WriteString("\n" + p.from)
	}
	b.WriteString("\nORDER BY 1, 2, 3")
	return b.String(), nil
}

// catalogRow is one row of readCatalog: its values, with NULL as not valid.
type catalogRow []sql.NullString

// text gives the value i.
func (r catalogRow) text(i int) string { return r[i].String }

// flag gives the value i of a boolean.
func (r catalogRow) flag(i int) bool { return r[i].String == "true" }

// null tells that the value i is NULL.
func (r catalogRow) null(i int) bool { return !r[i].Valid }

// oid gives the value i of an oid.
func (r catalogRow) oid(i int) uint32 {
	n, _ := strconv.ParseUint(r[i].String, 10, 32)
	return uint32(n)
}

// number gives the value i of a bigint.
func (r catalogRow) number(i int) int64 {
	n, _ := strconv.ParseInt(r[i].String, 10, 64)
	return n
}

// small gives the value i of a smallint.
func (r catalogRow) small(i int) int16 {
	n, _ := strconv.ParseInt(r[i].String, 10, 16)
	return int16(n)
}

// catalog holds the rows of readCatalog: by kind and by the relation, or the place of the function, of each row,
// in the order of the read; and the tables and the relations of the names of the tables of the manifest, by
// schema and name.
type catalog struct {
	rows     map[int]map[uint32][]catalogRow
	tables   map[string]tableRow
	regclass map[string]uint32
}

// tableKey is the key of the table schema.name in catalog.tables and catalog.regclass.
func tableKey(schema, name string) string { return schema + "\x1f" + name }

// of gives the rows of the kind of the relation rel.
func (c *catalog) of(kind int, rel uint32) []catalogRow { return c.rows[kind][rel] }

// tableRow is a table of the manifest as readCatalog reads it: a plain or a partitioned table.
type tableRow struct {
	oid                    uint32
	ownerName, kind        string
	rowSecurity, forceRows bool
	partition              bool
	child, parent          bool
}

// table gives the plain or partitioned table schema.name, and false when the catalog holds none.
func (c *catalog) table(schema, name string) (tableRow, bool) {
	t, ok := c.tables[tableKey(schema, name)]
	return t, ok
}

// signature is one function that namedFunctions finds, with the role that the manifest names as its owner.
type signature struct {
	text, owner string
}

// catalogFunctions are the functions of the manifest that namedFunctions finds by their signature, the functions of
// Manifest.Functions by their signature and the trigger functions by their name and no argument, each once, and the
// names that checkNames reads, each function in a schema that the manifest does not hold, sorted.
func catalogFunctions(m Manifest) ([]signature, []string) {
	owners := map[string]string{}
	var signatures []string
	add := func(s, owner string) {
		if _, ok := owners[s]; !ok {
			signatures = append(signatures, s)
		}
		owners[s] = owner
	}
	for _, f := range m.Functions {
		add(f.Name+"("+f.Args+")", f.Owner)
	}
	for _, t := range m.Tables {
		for _, tr := range slices.Concat(t.Triggers, t.PartitionTriggers, t.OptionalTriggers) {
			add(tr.Function.Name+"()", tr.Function.Owner)
		}
	}
	named := make([]signature, len(signatures))
	for i, s := range signatures {
		named[i] = signature{text: s, owner: owners[s]}
	}
	held := map[string]bool{}
	for _, sc := range m.Schemas {
		if !sc.Shared {
			held[sc.Name] = true
		}
	}
	seen := map[string]bool{}
	var names []string
	addName := func(f string) {
		if schema, _, _ := strings.Cut(f, "."); !held[schema] && !seen[f] {
			seen[f] = true
			names = append(names, f)
		}
	}
	for _, f := range m.Functions {
		addName(f.Name)
	}
	for _, t := range m.Tables {
		for _, tr := range slices.Concat(t.Triggers, t.PartitionTriggers, t.OptionalTriggers) {
			addName(tr.Function.Name)
		}
	}
	slices.Sort(names)
	return named, names
}

// readCatalog reads the catalog of each table, partition and function of m that Check checks in one statement on tx.
func readCatalog(ctx context.Context, tx *sql.Tx, m Manifest, named []signature, names []string) (*catalog, error) {
	var schemas, tables []string
	var partitioned []bool
	for _, t := range m.Tables {
		schemas, tables, partitioned = append(schemas, t.Schema), append(tables, t.Name), append(partitioned, t.Partitioned)
	}
	var fSchemas, fNames, fSignatures []string
	for _, f := range m.Functions {
		schema, fn, _ := strings.Cut(f.Name, ".")
		signature := ""
		if f.Args != "" {
			signature = f.Name + "(" + f.Args + ")"
		}
		fSchemas, fNames, fSignatures = append(fSchemas, schema), append(fNames, fn), append(fSignatures, signature)
	}
	var gSignatures, gSchemas, gNames []string
	var gNoArg []bool
	for _, s := range named {
		function, noArg := strings.CutSuffix(s.text, "()")
		schema, fn := "", ""
		if noArg {
			schema, fn, _ = strings.Cut(function, ".")
		}
		gSignatures, gNoArg, gSchemas, gNames = append(gSignatures, s.text), append(gNoArg, noArg), append(gSchemas, schema), append(gNames, fn)
	}
	var hSchemas, hNames []string
	for _, f := range names {
		schema, fn, _ := strings.Cut(f, ".")
		hSchemas, hNames = append(hSchemas, schema), append(hNames, fn)
	}
	rows, err := tx.QueryContext(ctx, catalogSQL, schemas, tables, partitioned, RelaxMarker+" ", fSchemas, fNames, fSignatures,
		gSignatures, gNoArg, gSchemas, gNames, hSchemas, hNames)
	if err != nil {
		return nil, err
	}
	c := &catalog{rows: map[int]map[uint32][]catalogRow{}}
	for rows.Next() {
		var kind int
		var rel uint32
		var order int64
		values := make(catalogRow, catalogWidth)
		dest := []any{&kind, &rel, &order}
		for i := range values {
			dest = append(dest, &values[i])
		}
		if err := rows.Scan(dest...); err != nil {
			rows.Close()
			return nil, err
		}
		if c.rows[kind] == nil {
			c.rows[kind] = map[uint32][]catalogRow{}
		}
		c.rows[kind][rel] = append(c.rows[kind][rel], values)
	}
	if err := closed(rows); err != nil {
		return nil, err
	}
	c.tables, c.regclass = map[string]tableRow{}, map[string]uint32{}
	for rel, rows := range c.rows[rowTable] {
		r := rows[0]
		c.tables[tableKey(r.text(0), r.text(1))] = tableRow{oid: rel, ownerName: r.text(2), kind: r.text(3), rowSecurity: r.flag(4),
			forceRows: r.flag(5), partition: r.flag(6), child: r.flag(7), parent: r.flag(8)}
	}
	for _, r := range c.rows[rowRegclass][0] {
		if !r.null(2) {
			c.regclass[tableKey(r.text(0), r.text(1))] = r.oid(2)
		}
	}
	return c, nil
}
