package auditsink

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
	"github.com/910-software-solutions/stego/registry/runtime/lease"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// The partitions of the default sink (ST-SUP-RP05-LC15, part (a) of ST-SUP-Q188). An event ID is a UUID version 7,
// whose text starts with the time of the event, so a range of the entry ID is a range of time: the table is
// partitioned by month on its primary key, which stays the entry ID alone. So the insert and the resend rule are the
// same statements as before the partitions, and a worker of an earlier release writes to the table as it did.
//
// An anchor has no time in its ID, so the anchors are in a partition of their own. The default partition takes an
// entry of a month that has no partition, such as one that waited in the outbox until its month was dropped. An entry
// of these two goes one by one when the retention ends after the sink received it. A table of a release before the
// partitions becomes the partition entries_before, up to the start of the next month.
const (
	monthPrefix     = Table + "_p"
	anchorPartition = Table + "_anchors"
	otherPartition  = Table + "_other"
	formerPartition = Table + "_before"
	// MaintainFunction is the owner function that makes the partitions of the next months and removes each entry whose
	// retention ended. It is in the schema stego, beside audit_maintain, so the runtime role, which calls it in the
	// controller mode, needs no right on the schema of the sink.
	MaintainFunction = runtimeschema.Schema + ".audit_sink_maintain"
	// expireBatch is the most entries that one call removes one by one.
	expireBatch = 5000
)

// columns are the columns of the default sink. The checks have the names that PostgreSQL gave them in the table of a
// release before the partitions, which that table needs to become a partition.
const columns = ` (
	entry_id    text        CONSTRAINT entries_pkey PRIMARY KEY CONSTRAINT entries_entry_id_check CHECK (entry_id <> ''),
	kind        text        NOT NULL CONSTRAINT entries_kind_check CHECK (kind IN ('event', 'anchor')),
	tenant_id   text        NOT NULL CONSTRAINT entries_tenant_id_check CHECK (tenant_id <> ''),
	hash        bytea       NOT NULL,
	prev_hash   bytea,
	body        bytea       NOT NULL,
	received_at timestamptz NOT NULL DEFAULT pg_catalog.now()
) PARTITION BY RANGE (entry_id)`

// sinkText gives text with the names of the default sink.
func sinkText(text string) string {
	return strings.NewReplacer("{s}", Schema, "{t}", Table, "{month}", monthPrefix, "{anchors}", anchorPartition, "{other}", otherPartition,
		"{before}", formerPartition, "{maintain}", MaintainFunction, "{batch}", strconv.Itoa(expireBatch)).Replace(text)
}

// partitionHelpers are the functions of the partitions. first_id gives the first entry ID of the UTC month: a UUID
// whose first 48 bits are the Unix milliseconds of its start. add_month makes the partition of a month, with the
// entries of that month that the default partition took, and attaches it, so a running insert waits for no more than
// the attach. Only their owner runs them.
const partitionHelpers = `CREATE OR REPLACE FUNCTION {s}.first_id(p_month date) RETURNS text LANGUAGE sql IMMUTABLE
	SET search_path = pg_catalog, pg_temp AS $$
	SELECT substr(x.h, 1, 8) || '-' || substr(x.h, 9, 4) || '-0000-0000-000000000000'
	FROM (SELECT lpad(to_hex((date_part('epoch', p_month::timestamp) * 1000)::bigint), 12, '0') AS h) AS x
$$;
REVOKE ALL ON FUNCTION {s}.first_id(date) FROM PUBLIC;
CREATE OR REPLACE FUNCTION {s}.add_month(p_month date) RETURNS void LANGUAGE plpgsql
	SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_name text := '{month}' || to_char(p_month, 'YYYYMM');
	v_from text := {s}.first_id(p_month);
	v_to text := {s}.first_id((p_month + interval '1 month')::date);
BEGIN
	EXECUTE format('CREATE TABLE {s}.%I (LIKE {s}.{t} INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', v_name);
	EXECUTE format('REVOKE ALL ON TABLE {s}.%I FROM PUBLIC', v_name);
	EXECUTE format('WITH moved AS (DELETE FROM {s}.{other} WHERE entry_id >= $1 AND entry_id < $2 RETURNING *) INSERT INTO {s}.%I SELECT * FROM moved', v_name)
		USING v_from, v_to;
	EXECUTE format('ALTER TABLE {s}.{t} ATTACH PARTITION {s}.%I FOR VALUES FROM (%L) TO (%L)', v_name, v_from, v_to);
END
$$;
REVOKE ALL ON FUNCTION {s}.add_month(date) FROM PUBLIC;
`

// tableText makes the table and its two partitions with no month, each only when it is missing.
var tableText = catalogfirst.Unless(catalogfirst.Exists("'{s}.{t}'"), "CREATE TABLE {s}.{t}"+columns+";") +
	catalogfirst.Unless(catalogfirst.Exists("'{s}.{other}'"), "CREATE TABLE {s}.{other} PARTITION OF {s}.{t} DEFAULT;\nREVOKE ALL ON TABLE {s}.{other} FROM PUBLIC;") +
	// Each anchor ID starts with "anchor-"; no UUID starts with "an", in any order of the text.
	catalogfirst.Unless(catalogfirst.Exists("'{s}.{anchors}'"), "CREATE TABLE {s}.{anchors} PARTITION OF {s}.{t} FOR VALUES FROM ('an') TO ('ao');\nREVOKE ALL ON TABLE {s}.{anchors} FROM PUBLIC;") +
	catalogfirst.Unless(catalogfirst.Exists("'{s}.{anchors}_received'"), "CREATE INDEX IF NOT EXISTS {anchors}_received ON {s}.{anchors} (received_at);")

// formerText turns the table of a release before the partitions into the partition {before}, in one transaction: the
// table gets its new name, the partitioned table its old one, and the entries that are not of a month up to this one,
// such as the anchors, move to their partitions. The attach reads the former table once and holds off the inserts of
// the sink for that time; the outbox keeps their messages and sends them again, and no command waits.
const formerText = `DO $former$
DECLARE
	v_next date := (pg_catalog.date_trunc('month', pg_catalog.now() AT TIME ZONE 'UTC') + interval '1 month')::date;
	v_end text;
	v_reads text[];
	v_read text;
	r record;
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c WHERE c.oid = pg_catalog.to_regclass('{s}.{t}') AND c.relkind = 'r') THEN
		RETURN;
	END IF;
	v_end := {s}.first_id(v_next);
	LOCK TABLE {s}.{t} IN ACCESS EXCLUSIVE MODE;
	ALTER TABLE {s}.{t} RENAME TO {before};
	ALTER TABLE {s}.{before} RENAME CONSTRAINT {t}_pkey TO {before}_pkey;
	-- The partition is for the maintenance alone: each role reaches the entries through the table. So each role that
	-- read the former table, or columns of it, such as one of an export, reads the new table, and the former one goes
	-- back to its owner. The text of a regrole is a quoted name already.
	SELECT pg_catalog.array_agg(DISTINCT pg_catalog.format('GRANT SELECT%s ON TABLE {s}.{t} TO %s', g.columns, g.grantee::pg_catalog.regrole)) INTO v_reads
		FROM (SELECT '' AS columns, a.grantee, a.privilege_type FROM pg_catalog.pg_class AS c, pg_catalog.aclexplode(c.relacl) AS a
			WHERE c.oid = '{s}.{before}'::pg_catalog.regclass
			UNION ALL SELECT pg_catalog.format(' (%I)', t.attname), a.grantee, a.privilege_type FROM pg_catalog.pg_attribute AS t, pg_catalog.aclexplode(t.attacl) AS a
			WHERE t.attrelid = '{s}.{before}'::pg_catalog.regclass AND NOT t.attisdropped) AS g
		WHERE g.grantee <> 0 AND g.privilege_type = 'SELECT';
	FOR r IN SELECT a.grantee FROM pg_catalog.pg_class AS c, pg_catalog.aclexplode(c.relacl) AS a
		WHERE c.oid = '{s}.{before}'::pg_catalog.regclass AND a.grantee <> c.relowner AND a.grantee <> 0
		UNION SELECT a.grantee FROM pg_catalog.pg_class AS c, pg_catalog.pg_attribute AS t, pg_catalog.aclexplode(t.attacl) AS a
		WHERE c.oid = '{s}.{before}'::pg_catalog.regclass AND t.attrelid = c.oid AND a.grantee <> c.relowner AND a.grantee <> 0 LOOP
		EXECUTE pg_catalog.format('REVOKE ALL ON TABLE {s}.{before} FROM %s CASCADE', r.grantee::pg_catalog.regrole);
	END LOOP;
	{table}
	FOREACH v_read IN ARRAY COALESCE(v_reads, '{}') LOOP
		EXECUTE v_read;
	END LOOP;
	FOR i IN 0..2 LOOP
		PERFORM {s}.add_month((v_next + pg_catalog.make_interval(months => i))::date);
	END LOOP;
	WITH moved AS (DELETE FROM {s}.{before} WHERE entry_id >= v_end RETURNING *) INSERT INTO {s}.{t} SELECT * FROM moved;
	EXECUTE pg_catalog.format('ALTER TABLE {s}.{t} ATTACH PARTITION {s}.{before} FOR VALUES FROM (MINVALUE) TO (%L)', v_end);
END $former$;
`

// maintainText is the owner function of the partitions. Each call does at most one step: it makes the first missing
// partition of this month and the next three, or drops the oldest partition whose last month is past the retention,
// or removes at most {batch} entries whose retention ended from the partitions with no month. It gives whether a step
// is left. The retention is the one of the audit rows: an entry goes with the month whose audit rows go.
const maintainText = `CREATE OR REPLACE FUNCTION {maintain}() RETURNS boolean LANGUAGE plpgsql SECURITY DEFINER
	SET search_path = pg_catalog, pg_temp
	SET lock_timeout = '2s' AS $$
DECLARE
	v_month date := date_trunc('month', {clock} AT TIME ZONE 'UTC')::date;
	v_cutoff date := (v_month - make_interval(months => {retention}))::date;
	v_first text := {s}.first_id(v_cutoff);
	v_end text;
	v_name text;
	v_count bigint;
	v_left boolean := false;
BEGIN
	-- The end of the former table, which covers each month before it.
	SELECT substring(pg_get_expr(c.relpartbound, c.oid) FROM 'TO \(''([^'']+)''\)$') INTO v_end
		FROM pg_class AS c WHERE c.oid = to_regclass('{s}.{before}') AND c.relispartition;
	FOR i IN 0..3 LOOP
		v_name := '{month}' || to_char(v_month + make_interval(months => i), 'YYYYMM');
		IF to_regclass('{s}.' || v_name) IS NULL
			AND (v_end IS NULL OR {s}.first_id((v_month + make_interval(months => i))::date) >= v_end) THEN
			PERFORM {s}.add_month((v_month + make_interval(months => i))::date);
			RETURN true;
		END IF;
	END LOOP;
	SELECT c.relname INTO v_name FROM pg_inherits AS i JOIN pg_class AS c ON c.oid = i.inhrelid
		WHERE i.inhparent = '{s}.{t}'::regclass AND ((c.relname ~ '^{month}[0-9]{6}$'
			AND to_date(right(c.relname, 6), 'YYYYMM') < v_cutoff) OR (c.relname = '{before}' AND v_end <= v_first))
		ORDER BY c.relname LIMIT 1;
	IF v_name IS NOT NULL THEN
		EXECUTE format('DROP TABLE {s}.%I', v_name);
		RETURN true;
	END IF;
	IF v_end IS NOT NULL THEN
		DELETE FROM {s}.{before} WHERE entry_id IN (SELECT b.entry_id FROM {s}.{before} AS b
			WHERE b.entry_id < v_first ORDER BY b.entry_id LIMIT {batch});
		GET DIAGNOSTICS v_count = ROW_COUNT;
		v_left := v_count = {batch};
	END IF;
	DELETE FROM {s}.{anchors} WHERE entry_id IN (SELECT a.entry_id FROM {s}.{anchors} AS a
		WHERE a.received_at < v_cutoff::timestamp AT TIME ZONE 'UTC' ORDER BY a.received_at LIMIT {batch});
	GET DIAGNOSTICS v_count = ROW_COUNT;
	v_left := v_left OR v_count = {batch};
	DELETE FROM {s}.{other} WHERE entry_id IN (SELECT o.entry_id FROM {s}.{other} AS o
		WHERE o.received_at < v_cutoff::timestamp AT TIME ZONE 'UTC' LIMIT {batch});
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_left OR v_count = {batch};
END
$$;
REVOKE ALL ON FUNCTION {maintain}() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {maintain}() TO "{role}";
`

// PartitionMigration gives the statements that come before Migration: the functions of the partitions, and the step
// that turns the table of a release before the partitions into one of them. The owner role runs them in the
// transaction of Migration. On a database that they made, they change nothing.
func PartitionMigration() string {
	return sinkText("CREATE SCHEMA IF NOT EXISTS {s};\nREVOKE ALL ON SCHEMA {s} FROM PUBLIC;\n" + partitionHelpers +
		strings.ReplaceAll(formerText, "{table}", strings.ReplaceAll(inBlock(tableText), "\n", "\n\t")))
}

// inBlock gives the statements of catalog-first DO blocks as statements of one PL/pgSQL block.
func inBlock(text string) string {
	return strings.ReplaceAll(strings.ReplaceAll(text, "DO $catalog$ BEGIN\n", ""), "\nEND $catalog$;", "")
}

// MaintainMigration gives the statements that come after Migration: the maintenance function for the runtime role
// runtimeRole with the retention of the audit rows in months, and its first calls, which make the partitions of this
// month and the next three.
func MaintainMigration(runtimeRole string, retentionMonths int) (string, error) {
	text, err := maintainFunction(runtimeRole, retentionMonths, "now()")
	if err != nil {
		return "", err
	}
	// Four calls make the four partitions; a call with nothing missing would remove expired entries, which is the work
	// of the controller, so the loop ends at the last partition.
	return text + sinkText(`DO $months$ BEGIN
	FOR i IN 0..3 LOOP
		EXIT WHEN pg_catalog.to_regclass('{s}.{month}' || pg_catalog.to_char(pg_catalog.date_trunc('month', pg_catalog.now() AT TIME ZONE 'UTC') + interval '3 months', 'YYYYMM')) IS NOT NULL;
		PERFORM {maintain}();
	END LOOP;
END $months$;
`), nil
}

// maintainFunction gives maintainText for the role, the retention and the SQL expression of the time now.
func maintainFunction(runtimeRole string, retentionMonths int, clock string) (string, error) {
	if !roleName.MatchString(runtimeRole) {
		return "", errors.New("auditsink: the runtime role is not a lower-case SQL name of at most 63 characters")
	}
	if retentionMonths < 1 {
		return "", errors.New("auditsink: the retention is less than one month")
	}
	return strings.NewReplacer("{role}", runtimeRole, "{retention}", strconv.Itoa(retentionMonths), "{clock}", clock).Replace(sinkText(maintainText)), nil
}

// Manifest gives what the maintenance needs of the default sink: the maintenance function as MaintainMigration makes
// it for the runtime role and the retention, which only that role runs.
func Manifest(runtimeRole string, retentionMonths int) (manifest.Manifest, error) {
	text, err := maintainFunction(runtimeRole, retentionMonths, "now()")
	if err != nil {
		return manifest.Manifest{}, err
	}
	_, rest, _ := strings.Cut(text, "AS $$")
	source, _, closed := strings.Cut(rest, "$$")
	if !closed {
		return manifest.Manifest{}, errors.New("auditsink: the migration has no maintenance function")
	}
	return manifest.Manifest{Functions: []manifest.Function{{Name: MaintainFunction, Language: "plpgsql", Source: source, SecurityDefiner: true,
		Config: []string{"search_path=pg_catalog, pg_temp", "lock_timeout=2s"}, Execute: []string{runtimeRole}, Returns: "boolean", Volatility: "v"}}}, nil
}

// maintainSteps bounds one run of the maintenance, so a run ends also when a step is always left; the next run goes on.
const maintainSteps = 256

// Maintain runs the maintenance function on db, the pool of the runtime role, until no step is left, each call in a
// transaction of its own that the controller lease held fences at its start and its end, as the maintenance of the
// audit rows does (ST-SUP-RP05-LC10). It gives the number of calls.
func Maintain(ctx context.Context, db *sql.DB, held *lease.Held) (int, error) {
	if db == nil || held == nil {
		return 0, errors.New("auditsink: the maintenance needs the database and the controller lease")
	}
	for calls := 1; calls <= maintainSteps; calls++ {
		more, err := maintainOnce(ctx, db, held)
		if err != nil || !more {
			return calls, err
		}
	}
	return maintainSteps, nil
}

func maintainOnce(ctx context.Context, db *sql.DB, held *lease.Held) (more bool, err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("auditsink: the maintenance: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `SET LOCAL lock_timeout = '2s'`); err != nil {
		return false, fmt.Errorf("auditsink: the maintenance: %w", err)
	}
	if _, err := held.Fence(ctx, tx); err != nil {
		return false, err
	}
	if err := tx.QueryRowContext(ctx, "SELECT "+MaintainFunction+"()").Scan(&more); err != nil {
		return false, fmt.Errorf("auditsink: the maintenance: %w", err)
	}
	if _, err := held.Fence(ctx, tx); err != nil {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("auditsink: the maintenance: %w", err)
	}
	return more, nil
}
