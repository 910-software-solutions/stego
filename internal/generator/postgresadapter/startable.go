package postgresadapter

import (
	"fmt"
	"strings"
)

// This file refuses a table that PostgreSQL would refuse when the migration job runs
// (ST-DECL-INV135). It counts what the migration makes, with the columns of stego, so its limits are exact.

// The limits of PostgreSQL: the columns of a table (MaxHeapAttributeNumber) and the key columns of an index
// (INDEX_MAX_KEYS).
const (
	maxTableColumns = 1600
	maxIndexColumns = 32
)

// checkStartable refuses a table with more columns than PostgreSQL takes, and a unique index with more columns than an
// index holds. It refuses no name: the tables of the entities are alone in the schema public, and those of the runtime
// library are in the schema stego, so an entity can have the name of a table of the runtime, such as Lease.
func checkStartable(models []tableModel) error {
	for _, table := range models {
		if count := len(table.columns) + len(table.prefix); count > maxTableColumns {
			return tableFault(table, fmt.Errorf("the table %s has %d columns with those of stego, and PostgreSQL takes at most %d; move fields to an entity of their own, or keep them in one field of type jsonb", table.name, count, maxTableColumns))
		}
		lists := append([][]string{}, table.unique...)
		for _, invariant := range table.invariants {
			lists = append(lists, invariant.columns)
		}
		for _, columns := range lists {
			if count := len(table.lead) + len(columns); count > maxIndexColumns {
				return tableFault(table, fmt.Errorf("a unique key of the table %s has %d columns with the tenant column of a pooled service, and an index of PostgreSQL holds at most %d; take fields out of the key %s", table.name, count, maxIndexColumns, strings.Join(columns, ", ")))
			}
		}
	}
	return nil
}
