package audit

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// ActivityIndex is the index of the activity of a row on the partitioned audit table, and the suffix of the name of
// the index that BuildActivityIndex builds on a partition (ST-SUP-RC28-OC10).
const (
	ActivityIndex       = EventsTable + "_activity"
	activityIndexSuffix = "_activity"
)

// activityIndexPredicate is the predicate of ActivityIndex as pg_get_expr gives it, and activityIndexTail its
// definition after the table, as pg_get_indexdef gives it.
const (
	activityIndexPredicate = "((action <> '" + ActionRead + "'::text) AND (outcome = '" + string(OutcomeOK) + "'::text))"
	activityIndexTail      = " USING btree (tenant_id, resource_type, resource_id, recorded_at DESC, seq DESC) WHERE " + activityIndexPredicate
)

// activityIndex is ActivityIndex in the schema manifest.
var activityIndex = manifest.Index{Name: ActivityIndex, Columns: []string{"tenant_id", "resource_type", "resource_id", "recorded_at", "seq"},
	Predicate: activityIndexPredicate, Lookup: true}

// activityKeys are the keys and the predicate of the index in a CREATE INDEX statement.
const activityKeys = " (tenant_id, resource_type, resource_id, recorded_at DESC, seq DESC) WHERE " + ActivityPredicate

// indexState is what the catalog tells of an index: whether it is there, valid and of the definition of the index of
// the activity, on the table that it must be on, and whether it is attached to the index of the partitioned table.
type indexState struct{ exists, valid, defined, attached bool }

// readIndex reads the state of the index of the schema of the audit record on the table.
func readIndex(ctx context.Context, conn *sql.Conn, index, table string) (indexState, error) {
	s := indexState{exists: true}
	var definition string
	var right bool
	err := conn.QueryRowContext(ctx, `SELECT i.indisvalid, pg_catalog.pg_get_indexdef(i.indexrelid),
 i.indrelid IS NOT DISTINCT FROM pg_catalog.to_regclass($2)::pg_catalog.oid,
 EXISTS (SELECT 1 FROM pg_catalog.pg_inherits h WHERE h.inhrelid = i.indexrelid AND h.inhparent = pg_catalog.to_regclass($3))
 FROM pg_catalog.pg_index i WHERE i.indexrelid = pg_catalog.to_regclass($1)`, RecordSchema+"."+index, RecordSchema+"."+table, RecordSchema+"."+ActivityIndex).
		Scan(&s.valid, &definition, &right, &s.attached)
	if errors.Is(err, sql.ErrNoRows) {
		return indexState{}, nil
	}
	s.defined = right && strings.HasSuffix(definition, activityIndexTail)
	return s, err
}

// Locked runs run in one transaction of the owner role under a short lock timeout, and again after a pause when a
// lock wait ends at that timeout, as the migration job runs a migration text.
type Locked func(run func(tx *sql.Tx) error) error

// BuildActivityIndex builds ActivityIndex on conn, for a service that serves the activity of a row, so that no
// command waits for the build (ST-SUP-RC28-OC10): it makes the index of the partitioned table alone, a change of the
// catalog that reads no row and that PostgreSQL cannot do CONCURRENTLY, so locked bounds its wait for a lock; then the
// index of each partition with CREATE INDEX CONCURRENTLY, and attaches each to it; the index is valid when each
// partition has its own. A partition that the maintenance makes meanwhile, or later, gets its index from the
// index of the table. conn must hold no open transaction and act as the owner of the table, and locked runs the
// statements that need a short lock.
//
// It reads the catalog first: a valid index of the definition is no change, and the call then takes no lock. A run
// that stopped goes on: the partitions that have their index keep it, and an index that a build left invalid, or that
// has another definition, is dropped and built again. A partition that the retention drops meanwhile is passed over.
func BuildActivityIndex(ctx context.Context, conn *sql.Conn, locked Locked) error {
	state, err := readIndex(ctx, conn, ActivityIndex, EventsTable)
	if err != nil {
		return stmtError(ctx, "activity index state", err)
	}
	if state.valid && state.defined {
		return nil
	}
	if err := locked(func(tx *sql.Tx) error {
		if state.exists && !state.defined {
			// Another index has the name. An index of a partitioned table is not dropped CONCURRENTLY.
			if _, err := tx.ExecContext(ctx, "DROP INDEX "+RecordSchema+"."+ActivityIndex); err != nil {
				return err
			}
		}
		_, err := tx.ExecContext(ctx, "CREATE INDEX IF NOT EXISTS "+ActivityIndex+" ON ONLY "+RecordSchema+"."+EventsTable+activityKeys)
		return err
	}); err != nil {
		return err
	}
	partitions, err := withoutActivityIndex(ctx, conn)
	if err != nil {
		return err
	}
	for _, partition := range partitions {
		if err := buildPartitionIndex(ctx, conn, partition, locked); err != nil {
			gone, stateErr := noTable(ctx, conn, partition)
			if stateErr != nil {
				return errors.Join(err, stateErr)
			}
			if !gone {
				return err
			}
		}
	}
	if state, err = readIndex(ctx, conn, ActivityIndex, EventsTable); err != nil {
		return stmtError(ctx, "activity index state", err)
	}
	if !state.valid || !state.defined {
		return fmt.Errorf("audit: the index %s is not valid after its build", ActivityIndex)
	}
	return nil
}

// withoutActivityIndex gives the partitions of the audit table with no index that is attached to ActivityIndex.
func withoutActivityIndex(ctx context.Context, conn *sql.Conn) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `SELECT c.relname FROM pg_catalog.pg_inherits p JOIN pg_catalog.pg_class c ON c.oid = p.inhrelid
 WHERE p.inhparent = pg_catalog.to_regclass($1) AND NOT EXISTS (SELECT 1 FROM pg_catalog.pg_index i JOIN pg_catalog.pg_inherits h ON h.inhrelid = i.indexrelid
  WHERE i.indrelid = c.oid AND h.inhparent = pg_catalog.to_regclass($2)) ORDER BY c.relname`, RecordSchema+"."+EventsTable, RecordSchema+"."+ActivityIndex)
	if err != nil {
		return nil, stmtError(ctx, "activity index partitions", err)
	}
	defer rows.Close()
	var names []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			return nil, stmtError(ctx, "activity index partitions", err)
		}
		// audit_create_partition names each partition; another table is not one that this code builds on.
		if !plainName.MatchString(name + activityIndexSuffix) {
			return nil, fmt.Errorf("audit: a partition of %s has a name that audit_create_partition does not give", EventsTable)
		}
		names = append(names, name)
	}
	if err := rows.Err(); err != nil {
		return nil, stmtError(ctx, "activity index partitions", err)
	}
	return names, nil
}

// buildPartitionIndex builds the index of one partition, CONCURRENTLY, and attaches it to ActivityIndex.
func buildPartitionIndex(ctx context.Context, conn *sql.Conn, partition string, locked Locked) error {
	index := partition + activityIndexSuffix
	state, err := readIndex(ctx, conn, index, partition)
	if err != nil {
		return stmtError(ctx, "activity index state", err)
	}
	drop := func(ctx context.Context) error {
		_, err := conn.ExecContext(ctx, "DROP INDEX CONCURRENTLY IF EXISTS "+RecordSchema+"."+index)
		return err
	}
	if state.exists && !(state.valid && state.defined) {
		if err := drop(ctx); err != nil {
			return stmtError(ctx, "activity index drop", err)
		}
		state.exists = false
	}
	if !state.exists {
		if _, err := conn.ExecContext(ctx, "CREATE INDEX CONCURRENTLY IF NOT EXISTS "+index+" ON "+RecordSchema+"."+partition+activityKeys); err != nil {
			// The build left an invalid index, which slows each write; an index that stays, such as when the end of ctx
			// closed conn, is dropped by the next run.
			return errors.Join(stmtError(ctx, "activity index build", err), drop(context.WithoutCancel(ctx)))
		}
	}
	return locked(func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "ALTER INDEX "+RecordSchema+"."+ActivityIndex+" ATTACH PARTITION "+RecordSchema+"."+index)
		return err
	})
}

// noTable tells whether the schema of the audit record has no table of the name any more.
func noTable(ctx context.Context, conn *sql.Conn, name string) (bool, error) {
	var gone bool
	if err := conn.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass($1) IS NULL", RecordSchema+"."+name).Scan(&gone); err != nil {
		return false, stmtError(ctx, "activity index state", err)
	}
	return gone, nil
}

// HasActivityIndex tells in tx whether the audit table has ActivityIndex, which an earlier release made, or a partition
// has an index of BuildActivityIndex that no index of the table holds: a build that stopped leaves one, and it stays
// when somebody drops ActivityIndex by hand.
func HasActivityIndex(ctx context.Context, tx Tx) (bool, error) {
	var has bool
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass($1) IS NOT NULL OR EXISTS (SELECT 1 "+activityIndexesFrom+")", RecordSchema+"."+ActivityIndex).Scan(&has); err != nil {
		return false, stmtError(ctx, "activity index state", err)
	}
	return has, nil
}

// DropActivityIndex drops in tx, a transaction of the owner role, ActivityIndex and the index of each partition, one
// that a stopped build did not attach too, for a release that serves no activity, after the last process that serves
// it stopped (ST-SUP-RC28-OC10). It takes a strong lock on the audit table for the time of a catalog change, so the
// caller sets a lock timeout.
func DropActivityIndex(ctx context.Context, tx Tx) error {
	if _, err := tx.ExecContext(ctx, "DROP INDEX IF EXISTS "+RecordSchema+"."+ActivityIndex); err != nil {
		return stmtError(ctx, "activity index drop", err)
	}
	if _, err := tx.ExecContext(ctx, dropLooseActivity); err != nil {
		return stmtError(ctx, "activity index drop", err)
	}
	return nil
}

// activityIndexesFrom gives the index of BuildActivityIndex of each partition, by the name i.relname.
const activityIndexesFrom = `FROM pg_catalog.pg_inherits p JOIN pg_catalog.pg_class c ON c.oid = p.inhrelid
  JOIN pg_catalog.pg_index x ON x.indrelid = c.oid JOIN pg_catalog.pg_class i ON i.oid = x.indexrelid
  WHERE p.inhparent = '` + RecordSchema + "." + EventsTable + `'::pg_catalog.regclass AND i.relname = c.relname || '` + activityIndexSuffix + `'`

// dropLooseActivity drops the index of BuildActivityIndex of each partition, which no index of the table holds.
const dropLooseActivity = `DO $stego_activity$DECLARE r record; BEGIN
 FOR r IN SELECT i.relname ` + activityIndexesFrom + ` LOOP
  EXECUTE pg_catalog.format('DROP INDEX ` + RecordSchema + `.%I', r.relname);
 END LOOP;
END$stego_activity$`
