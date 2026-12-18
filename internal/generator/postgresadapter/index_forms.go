package postgresadapter

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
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
}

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
	return out, nil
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

// earlierCollation gives the earlier digest of a migration whose body holds an index in the C collation: the
// digest of its body with the default collation (DefaultCollationBody), which the ledger accepts as well as the
// digest of the body, so a database where a release before applied the migration passes the ledger check, and the
// migration job then rebuilds its indexes (rebuildCollationIndexes). A body with no such index gives none.
func earlierCollation(body string) []string {
	old := DefaultCollationBody(body)
	if old == body {
		return nil
	}
	return []string{ledgerDigest(old)}
}
