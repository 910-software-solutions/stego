package idempotency

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// RowsTable is the table that says which rows each stored answer can hold (ST-SUP-RP07-LC14): one entry for each row
// of an entity with a pii field that the answer of a key can hold. A delete of such a row reads it to close the
// answers, so a retry never gives the value of a deleted row back.
const RowsTable = "idempotency_rows"

// ProblemErased is the problem type of the 410 that a delete puts in place of a stored answer: the request ran, and
// its answer is no longer kept. The key and its fingerprint stay, so a retry neither gives the value back nor makes
// the row again (ST-SUP-RP07-LC14, ST-SUP-RC30-OC02).
const ProblemErased = "idempotency-answer-erased"

// RowEntry names one row that a stored answer can hold: the resource type of its entity and its ID. An empty RowID
// stands for each row of the entity in the tenant.
type RowEntry struct {
	ResourceType, RowID string
}

// RowsTx is the part of the open write transaction that KeepRows, LockErasures and CloseAnswers use. *sql.Tx
// satisfies it.
type RowsTx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// closeBatch is the most answers that one statement of CloseAnswers closes.
const closeBatch = 500

// The statements of the table of rows, each with {schema} for the schema of the key table.
const (
	keepRowsSQL = `INSERT INTO {schema}.idempotency_rows (tenant_id, resource_type, row_id, principal_id, key, expires_at)
SELECT $1, e.resource_type, e.row_id, $2, $3, $4
FROM ROWS FROM (pg_catalog.unnest($5::text[]), pg_catalog.unnest($6::text[])) AS e(resource_type, row_id)
ON CONFLICT DO NOTHING`
	// The two locks are of one ID for the tenant: a command that read a row with no lock takes it shared, and a
	// delete takes it alone.
	eraseSharedSQL = `SELECT pg_catalog.pg_advisory_xact_lock_shared($1::bigint # '{schema}.idempotency_rows'::pg_catalog.regclass::oid::bigint)`
	eraseAloneSQL  = `SELECT pg_catalog.pg_advisory_xact_lock($1::bigint # '{schema}.idempotency_rows'::pg_catalog.regclass::oid::bigint)`
	answersSQL     = `SELECT DISTINCT r.principal_id, r.key
FROM {schema}.idempotency_rows AS r
JOIN ROWS FROM (pg_catalog.unnest($2::text[]), pg_catalog.unnest($3::text[])) AS e(resource_type, row_id)
	ON r.resource_type = e.resource_type AND r.row_id = e.row_id
WHERE r.tenant_id = $1
ORDER BY r.principal_id, r.key`
	guestKeysSQL  = `SELECT o_principal, o_key FROM {schema}.` + guestKeysFunction + `($1::text, $2::text[])`
	guestCloseSQL = `SELECT {schema}.` + guestCloseFunction + `($1::text, $2::text[], $3::text[], $4::bytea[], $5::bytea[])`
	closeSQL      = `WITH closed AS (
	SELECT principal_id, key, headers, body
	FROM ROWS FROM (pg_catalog.unnest($2::text[]), pg_catalog.unnest($3::text[]), pg_catalog.unnest($4::bytea[]), pg_catalog.unnest($5::bytea[])) AS c(principal_id, key, headers, body)
), entries AS (
	DELETE FROM {schema}.idempotency_rows AS r USING closed AS c
	WHERE r.tenant_id = $1 AND r.principal_id = c.principal_id AND r.key = c.key
)
UPDATE {schema}.idempotency_keys AS k
SET response_code = $6, response_headers = c.headers, response_body = c.body
FROM closed AS c
WHERE k.tenant_id = $1 AND k.principal_id = c.principal_id AND k.key = c.key AND k.status = 'completed'`
)

// KeepRows writes, for the key of req, which rows its stored answer can hold, in one statement (ST-SUP-RP07-LC14).
// The caller runs it in the transaction of Wrap, before the answer is stored. It writes nothing for no entry.
func KeepRows(ctx context.Context, tx RowsTx, req Request, entries []RowEntry) error {
	if err := req.check(); err != nil {
		return err
	}
	if len(entries) == 0 {
		return nil
	}
	clock, retention := req.Clock, req.Retention
	if clock == nil {
		clock = time.Now
	}
	if retention <= 0 {
		retention = DefaultRetention
	}
	types, ids := entryColumns(entries)
	_, err := tx.ExecContext(ctx, req.statement(keepRowsSQL), req.Tenant, req.Principal, req.Key, clock().Add(retention), types, ids)
	return err
}

// LockErasures takes the erase lock of the tenant until the end of the transaction: alone for a transaction that
// closes answers, and shared for one that stores an answer with a row that it read without a lock. So of a command
// and a delete at one time, the second to take it sees what the first committed: the delete finds the entries of the
// command, or the command finds that the row is gone (ST-SUP-RP07-LC14). The caller takes it after its row locks and
// before the audit chain, runs each later statement at READ COMMITTED, and sets lock_timeout before.
func LockErasures(ctx context.Context, tx RowsTx, tenant, schema string, alone bool) error {
	statement := eraseSharedSQL
	if alone {
		statement = eraseAloneSQL
	}
	_, err := tx.ExecContext(ctx, withSchema(statement, schema), eraseLockID(tenant))
	return err
}

// Erasure is what CloseAnswers knows of one delete, or of guests whose share of a row ended: the tenant, the rows or the guests, the answer that it puts
// in place of each stored one, the sealer of the service, or nil, and the schema of the key table, or empty for KeySchema.
type Erasure struct {
	Tenant string
	Rows   []RowEntry
	// Guests, when it is not empty, closes each answer of these principals of the type guest in place of those of Rows, by
	// the functions of GuestAnswersMigration.
	Guests []string
	Answer Response
	Sealer Sealer
	Schema string
}

// CloseAnswers replaces the code, the headers and the body of each completed key whose answer can hold one of the
// rows of e, or any row of its entity, with e.Answer, sealed when there is a sealer, and deletes the entries of these
// keys (ST-SUP-RP07-LC14). The key, the fingerprint and the expiry stay. It returns how many answers it closed. The
// caller holds the erase lock alone (LockErasures).
func CloseAnswers(ctx context.Context, tx RowsTx, e Erasure) (int64, error) {
	if e.Tenant == "" || e.Answer.Status != http.StatusGone {
		return 0, errors.New("idempotency: a close needs the tenant and the 410 answer")
	}
	if e.Schema != "" && !rolePattern.MatchString(e.Schema) {
		return 0, errors.New("idempotency: the schema of the key table is not a lower-case SQL name")
	}
	if len(e.Guests) > 0 && len(e.Rows) == 0 {
		principals, keys, err := heldAnswers(ctx, tx, withSchema(guestKeysSQL, e.Schema), e.Tenant, e.Guests)
		if err != nil {
			return 0, err
		}
		return closeKeys(ctx, tx, e, principals, keys)
	}
	if len(e.Guests) > 0 {
		return 0, errors.New("idempotency: a close is of rows or of guests")
	}
	if len(e.Rows) == 0 {
		return 0, nil
	}
	rows := slices.Clone(e.Rows)
	for _, r := range e.Rows {
		if whole := (RowEntry{ResourceType: r.ResourceType}); !slices.Contains(rows[len(e.Rows):], whole) {
			rows = append(rows, whole)
		}
	}
	types, ids := entryColumns(rows)
	principals, keys, err := heldAnswers(ctx, tx, withSchema(answersSQL, e.Schema), e.Tenant, types, ids)
	if err != nil {
		return 0, err
	}
	return closeKeys(ctx, tx, e, principals, keys)
}

// closeKeys closes the answer of each of keys, a key of the principal at the same place.
func closeKeys(ctx context.Context, tx RowsTx, e Erasure, principals, keys []string) (closed int64, err error) {
	for start := 0; start < len(keys); start += closeBatch {
		end := min(start+closeBatch, len(keys))
		headers, bodies := make([][]byte, end-start), make([][]byte, end-start)
		for i := range headers {
			req := Request{Tenant: e.Tenant, Principal: principals[start+i], Key: keys[start+i], Sealer: e.Sealer}
			if headers[i], bodies[i], err = req.sealAnswer(encodeHeader(e.Answer.Header), e.Answer.Body); err != nil {
				return 0, err
			}
		}
		if len(e.Guests) > 0 {
			n, err := closeGuests(ctx, tx, e, principals[start:end], keys[start:end], headers, bodies)
			if err != nil {
				return 0, err
			}
			closed += n
			continue
		}
		result, err := tx.ExecContext(ctx, withSchema(closeSQL, e.Schema), e.Tenant, principals[start:end], keys[start:end], headers, bodies, e.Answer.Status)
		if err != nil {
			return 0, err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return 0, err
		}
		closed += n
	}
	return closed, nil
}

// closeGuests puts the closed answers in place of the stored ones of guests, and gives how many it closed.
func closeGuests(ctx context.Context, tx RowsTx, e Erasure, guests, keys []string, headers, bodies [][]byte) (closed int64, err error) {
	rows, err := tx.QueryContext(ctx, withSchema(guestCloseSQL, e.Schema), e.Tenant, guests, keys, headers, bodies)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	for rows.Next() {
		if err := rows.Scan(&closed); err != nil {
			return 0, err
		}
	}
	return closed, rows.Err()
}

// heldAnswers reads the principal and the key of each answer that statement names.
func heldAnswers(ctx context.Context, tx RowsTx, statement string, args ...any) (principals, keys []string, err error) {
	rows, err := tx.QueryContext(ctx, statement, args...)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var principal, key string
		if err := rows.Scan(&principal, &key); err != nil {
			return nil, nil, err
		}
		principals, keys = append(principals, principal), append(keys, key)
	}
	return principals, keys, rows.Err()
}

func entryColumns(entries []RowEntry) (types, ids []string) {
	types, ids = make([]string, len(entries)), make([]string, len(entries))
	for i, e := range entries {
		types[i], ids[i] = e.ResourceType, e.RowID
	}
	return types, ids
}

// eraseLockID is the ID of the erase lock of a tenant, to which the statement adds the OID of the table of rows.
func eraseLockID(tenant string) int64 {
	return Request{Tenant: tenant, Principal: "stego", Key: "erasures"}.lockID()
}

// rowsMigration makes the table of rows: tenant-owned, with the tenant policy for every role, the two policies of the
// purge role, which the purge function deletes the entries of a purged key with, SELECT, INSERT and DELETE for the
// runtime role, and no UPDATE for any role. Each object is read in the catalog first.
var rowsMigration = func() string {
	const table = "'{{schema}}.idempotency_rows'"
	policy := func(p catalogfirst.Policy, create string) string {
		p.Relation = table
		return catalogfirst.Unless(p.Holds(), "DROP POLICY IF EXISTS "+p.Name+" ON {{schema}}.idempotency_rows;\n"+create)
	}
	purge := []string{"'{{purge}}'"}
	return `
CREATE TABLE IF NOT EXISTS {{schema}}.idempotency_rows (
	tenant_id text NOT NULL,
	resource_type text NOT NULL,
	row_id text NOT NULL,
	principal_id text NOT NULL,
	key varchar(255) NOT NULL,
	expires_at timestamptz NOT NULL,
	PRIMARY KEY (tenant_id, principal_id, key, resource_type, row_id)
);
` + catalogfirst.Unless(catalogfirst.Exists("'{{schema}}.idempotency_rows_row'"),
		"CREATE INDEX IF NOT EXISTS idempotency_rows_row ON {{schema}}.idempotency_rows (tenant_id, resource_type, row_id);") +
		catalogfirst.Unless(catalogfirst.RowSecurity(table), `ALTER TABLE {{schema}}.idempotency_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE {{schema}}.idempotency_rows FORCE ROW LEVEL SECURITY;`) +
		policy(catalogfirst.Policy{Name: "idempotency_rows_tenant", Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm},
			`CREATE POLICY idempotency_rows_tenant ON {{schema}}.idempotency_rows
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));`) +
		policy(catalogfirst.Policy{Name: "idempotency_rows_purge_select", Command: "r", Roles: purge, Using: catalogfirst.TrueForm},
			`CREATE POLICY idempotency_rows_purge_select ON {{schema}}.idempotency_rows FOR SELECT TO {{purge}} USING (true);`) +
		policy(catalogfirst.Policy{Name: "idempotency_rows_purge_delete", Command: "d", Roles: purge, Using: catalogfirst.TrueForm},
			`CREATE POLICY idempotency_rows_purge_delete ON {{schema}}.idempotency_rows FOR DELETE TO {{purge}} USING (true);`) + `
REVOKE ALL ON {{schema}}.idempotency_rows FROM {{purge}};
GRANT SELECT, DELETE ON {{schema}}.idempotency_rows TO {{purge}};
GRANT SELECT, INSERT, DELETE ON {{schema}}.idempotency_rows TO {{runtime}};
`
}()

// rowsTable is the manifest of the table of rows in schema, with its exact grants.
func rowsTable(schema, purgeRole, runtimeRole string, consumerRoles []string, wall string) manifest.Table {
	grants := []manifest.Grant{{Role: purgeRole, Privileges: []string{"SELECT", "DELETE"}},
		{Role: runtimeRole, Privileges: []string{"SELECT", "INSERT", "DELETE"}}}
	for _, role := range consumerRoles {
		grants = append(grants, manifest.Grant{Role: role, Privileges: []string{"SELECT", "DELETE"}})
	}
	return manifest.Table{Schema: schema, Name: RowsTable,
		Columns: []manifest.Column{{Name: "tenant_id", Type: "text", NotNull: true}, {Name: "resource_type", Type: "text", NotNull: true},
			{Name: "row_id", Type: "text", NotNull: true}, {Name: "principal_id", Type: "text", NotNull: true},
			{Name: "key", Type: "character varying(255)", NotNull: true}, {Name: "expires_at", Type: "timestamp with time zone", NotNull: true}},
		Constraints: []manifest.Constraint{{Name: "idempotency_rows_pkey", Kind: manifest.KindPrimaryKey,
			Definition: "PRIMARY KEY (tenant_id, principal_id, key, resource_type, row_id)"}},
		Indexes: []manifest.Index{{Name: "idempotency_rows_pkey", Columns: []string{"tenant_id", "principal_id", "key", "resource_type", "row_id"}},
			{Name: "idempotency_rows_row", Columns: []string{"tenant_id", "resource_type", "row_id"}, Lookup: true}},
		RowSecurity: true,
		Policies: []manifest.Policy{{Name: "idempotency_rows_tenant", Command: catalogfirst.EveryCommand, Using: wall, WithCheck: wall},
			{Name: "idempotency_rows_purge_select", Command: "r", Using: "true", Roles: []string{purgeRole}},
			{Name: "idempotency_rows_purge_delete", Command: "d", Using: "true", Roles: []string{purgeRole}}},
		CheckGrants: true, Grants: grants}
}
