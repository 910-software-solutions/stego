package postgresadapter

import (
	"fmt"
	"strings"
)

// This file refuses a table that PostgreSQL or the runtime library would refuse when the migration job runs
// (ST-DECL-INV135). It counts what the migration makes, with the columns of stego, so its limits are exact.

// The limits of PostgreSQL: the columns of a table (MaxHeapAttributeNumber) and the key columns of an index
// (INDEX_MAX_KEYS).
const (
	maxTableColumns = 1600
	maxIndexColumns = 32
)

// RuntimeTables are the tables that the runtime library makes in the schema public, where the tables of the entities are,
// so no entity can have one of these names. The names with the prefix RuntimeTablePrefix are of the runtime too.
var RuntimeTables = []string{"attempt_counts", "audit_anchor_boundaries", "audit_chain_heads", "audit_event", "audit_retention_checkpoints",
	"authz_floor", "authz_revocation_tuples", "authz_revocations", "idempotency_keys", "idempotency_rows", "leases"}

// RuntimeTablePrefix is the prefix of the tables of stego, such as stego_tenants.
const RuntimeTablePrefix = "stego_"

// checkStartable refuses a table with the name of a table of the runtime library, a table with more columns than
// PostgreSQL takes, and a unique index with more columns than an index holds.
func checkStartable(models []tableModel) error {
	for _, table := range models {
		if runtimeTable(table.name) {
			return tableFault(table, fmt.Errorf("the table %s of the entity %s is a table of the runtime library in the same schema; give the entity another name", table.name, table.entity))
		}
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

// runtimeTable tells whether name is a table of the runtime library in the schema public.
func runtimeTable(name string) bool {
	if strings.HasPrefix(name, RuntimeTablePrefix) {
		return true
	}
	for _, table := range RuntimeTables {
		if name == table {
			return true
		}
	}
	return false
}
