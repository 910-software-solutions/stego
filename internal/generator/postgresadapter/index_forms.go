package postgresadapter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/internal/gen"
)

// collationIndex is an index of the release that the migration job holds in the C collation, which it rebuilds on a
// database where a release before the code-point order built it in the default collation of the database (decision
// of John, 2026-12-17; CollationIndex of migrate.go): its qualified name, the qualified name of the temporary index
// of the rebuild, the CREATE INDEX CONCURRENTLY statement of the temporary index, and the definitions of the index
// under its name and under the temporary name as pg_get_indexdef gives them.
type collationIndex struct {
	name, temp, build, definition, tempDefinition string
	// keys are the foreign keys bound to the index, which the swap drops and adds again NOT VALID onto the index of
	// the C collation, and which the job then validates (BoundKey of migrate.go).
	keys []boundKey
}

// boundKey is a foreign key of another table, or of the same, that refers to the key of a unique index: the schema and
// the name of the table that holds it, its name, its FOREIGN KEY clause as the migration writes it, and as pg_get_constraintdef writes
// it, as the schema manifest names it.
type boundKey struct{ schema, table, name, definition, constraint string }

// collationTemp gives the name of the temporary index of the rebuild of the index name: stego_cp_ and the first 16
// hexadecimal digits of the SHA-256 digest of the name, a plain name of 25 bytes that no generated name has.
func collationTemp(name string) string {
	sum := sha256.Sum256([]byte(name))
	return "stego_cp_" + hex.EncodeToString(sum[:8])
}

// renamedIndex gives the statement or the definition of an index, whose text starts with head and the name, with the
// name other in place of the name.
func renamedIndex(text, head, name, other string) (string, error) {
	prefix := head + name + " "
	if !strings.HasPrefix(text, prefix) {
		return "", fmt.Errorf("the index text %q does not start with %q", text, prefix)
	}
	return head + other + " " + strings.TrimPrefix(text, prefix), nil
}

// collationIndexes gives the indexes of the release that hold a key in the C collation: the search index of each
// searched column of each table of the declaration with every schema step applied, in the order of the tables and
// of their columns. A search index with no text key, such as one of a uuid reference on a table with no tenant
// column, is the same in both forms and is not listed.
func collationIndexes(ctx gen.Context) ([]collationIndex, error) {
	models, err := tableModels(ctx)
	if err != nil {
		return nil, err
	}
	var out []collationIndex
	for _, table := range models {
		for _, column := range table.search {
			name := searchName(table.name, column)
			definition := searchIndexDefinition(table, column)
			if !strings.Contains(definition, ` COLLATE "C"`) {
				continue
			}
			temp := collationTemp(name)
			build, err := renamedIndex(strings.TrimSuffix(concurrently(searchIndexSQL(table, column)), ";\n"),
				"CREATE INDEX CONCURRENTLY IF NOT EXISTS ", sqlIdentifier(name), sqlIdentifier(temp))
			if err != nil {
				return nil, err
			}
			tempDefinition, err := renamedIndex(definition, "CREATE INDEX ", deparsedName(name), deparsedName(temp))
			if err != nil {
				return nil, err
			}
			out = append(out, collationIndex{name: "public." + sqlIdentifier(name), temp: "public." + sqlIdentifier(temp),
				build: build, definition: definition, tempDefinition: tempDefinition})
		}
	}
	// The unique indexes: of each unique field, unique_composite group, upsert key and within key, and of each
	// declared unique invariant, whose key compares in the C collation too (uniqueKeySQL). A unique index is the
	// arbiter of a write, which compares the new key with a key on each level of the index, so under a glibc locale
	// a long text value in the default collation would stall each write of the table.
	for _, table := range models {
		for _, columns := range table.unique {
			name, _, _ := uniqueLive(table, columns)
			item, ok, err := uniqueCollationIndex(name, uniqueIndexSQL(table, columns), uniqueIndexDefinition(table, columns))
			if err != nil {
				return nil, err
			}
			if !ok {
				continue
			}
			// The foreign keys of the within keys refer to the unique key (tenant column, within field, id) of the
			// referenced table, and PostgreSQL binds each to the index of that key, so the swap moves them with it.
			key := append(append([]string{}, table.lead...), columns...)
			for _, referring := range models {
				for _, fk := range referring.foreign {
					if fk.table == table.name && slices.Equal(fk.to, key) {
						item.keys = append(item.keys, boundKey{schema: "public", table: referring.name, name: fk.name, definition: foreignSQL(fk),
							constraint: "FOREIGN KEY (" + deparsedList(fk.from) + ") REFERENCES public." + deparsedName(fk.table) + "(" + deparsedList(fk.to) + ")"})
					}
				}
			}
			out = append(out, item)
		}
		for _, invariant := range table.invariants {
			if invariant.kind != invariantUnique {
				continue
			}
			item, ok, err := uniqueCollationIndex(invariant.index, invariant.sql(table), invariant.definition(table))
			if err != nil {
				return nil, err
			}
			if ok {
				out = append(out, item)
			}
		}
	}
	return out, nil
}

// uniqueCollationIndex gives the rebuild of the unique index name, whose statement is statement and whose definition
// as pg_get_indexdef writes it is definition; false when its key holds no text column, so that both forms are one.
func uniqueCollationIndex(name, statement, definition string) (collationIndex, bool, error) {
	if !strings.Contains(definition, ` COLLATE "C"`) {
		return collationIndex{}, false, nil
	}
	temp := collationTemp(name)
	build, err := renamedIndex(strings.TrimSuffix(concurrently(statement), ";\n"), "CREATE UNIQUE INDEX CONCURRENTLY IF NOT EXISTS ", sqlIdentifier(name), sqlIdentifier(temp))
	if err != nil {
		return collationIndex{}, false, err
	}
	tempDefinition, err := renamedIndex(definition, "CREATE UNIQUE INDEX ", deparsedName(name), deparsedName(temp))
	if err != nil {
		return collationIndex{}, false, err
	}
	return collationIndex{name: "public." + sqlIdentifier(name), temp: "public." + sqlIdentifier(temp), build: build,
		definition: definition, tempDefinition: tempDefinition}, true, nil
}

// DefaultCollationBody gives the body of a migration as a release before the code-point order wrote it: each line
// that creates an index with no COLLATE clause in its key. A release before it put no COLLATE in a CREATE INDEX line,
// and this release puts one only on the keys of the indexes that it holds in the C collation (collationIndexes), so
// the body with the clauses taken out of those lines is the body that a database of such a release applied.
func DefaultCollationBody(body string) string {
	lines := strings.SplitAfter(body, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "CREATE INDEX ") || strings.HasPrefix(line, "CREATE UNIQUE INDEX ") {
			line = strings.ReplaceAll(line, ` COLLATE pg_catalog."C"`, "")
			lines[i] = strings.ReplaceAll(line, ` COLLATE "C"`, "")
		}
	}
	return strings.Join(lines, "")
}

// SearchCollationBody gives the body of a migration as release 3.353.0 wrote it, the first release of the code-point
// order: its search indexes in the C collation and its unique indexes in the default collation of the database. That
// release put COLLATE only in the keys of its search indexes, the lines that start with CREATE INDEX, and this release
// adds it to the keys of the unique indexes, the lines that start with CREATE UNIQUE INDEX (ST-SUP-RC01-OC57), so the
// body with the clauses taken out of those lines only is the body that a database of 3.353.0 applied.
func SearchCollationBody(body string) string {
	lines := strings.SplitAfter(body, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "CREATE UNIQUE INDEX ") {
			line = strings.ReplaceAll(line, ` COLLATE pg_catalog."C"`, "")
			lines[i] = strings.ReplaceAll(line, ` COLLATE "C"`, "")
		}
	}
	return strings.Join(lines, "")
}

// runtimeTableNames are the names with their schema of the shared tables of the runtime that a migration body can hold.
var runtimeTableNames = regexp.MustCompile(`\b` + runtimeSchema + `\.(leases|stego_tenants|attempt_counts)\b`)

// PublicSchemaBody gives the body of a migration as the releases wrote it that made the shared tables of the runtime in
// public: each such table has the schema public in place of the schema of the runtime.
func PublicSchemaBody(body string) string {
	return runtimeTableNames.ReplaceAllString(body, "public.$1")
}

// earlierBodies gives the earlier digests of a migration body, which the ledger accepts as well as the digest of the
// body: the digests of its collation forms (earlierCollation) and, for a body that names a shared table of the runtime,
// the digest of the body with that table in public (PublicSchemaBody), since a release before the schema of the runtime
// wrote it so. Each release that wrote another collation form had these tables in public too. The migration job moves
// the tables, and the ledger row keeps its digest.
func earlierBodies(body string) []string {
	before := PublicSchemaBody(body)
	digests := earlierCollation(before)
	if before != body {
		digests = append(digests, ledgerDigest(before))
	}
	return digests
}

// earlierCollation gives the earlier digests of a migration whose body holds an index in the C collation, which the
// ledger accepts as well as the digest of the body, so a database where a release before applied the migration passes
// the ledger check and the migration job then rebuilds its indexes (rebuildCollationIndexes): the digest of its body
// with the default collation (DefaultCollationBody), as a release before the code-point order wrote it, and the digest
// of its body as release 3.353.0 wrote it (SearchCollationBody), when that is another body. A body with no such index
// gives none.
func earlierCollation(body string) []string {
	var digests []string
	for _, earlier := range []string{DefaultCollationBody(body), SearchCollationBody(body)} {
		if earlier == body {
			continue
		}
		if digest := ledgerDigest(earlier); !slices.Contains(digests, digest) {
			digests = append(digests, digest)
		}
	}
	return digests
}
