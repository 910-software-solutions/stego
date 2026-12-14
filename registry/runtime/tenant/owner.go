package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/opened"
	"github.com/910-software-solutions/stego/registry/runtime/pgconn/connector"
)

// MigrationJob is the name of the process run that migrates the schema. Only that run may open the owner
// connector (ST-SUP-RP04-LC06); the modes api, worker, controller and all may not.
const MigrationJob = connector.MigrationJob

// Opened reports whether db is a pool that Open or OpenOwner returned and that is not closed (ST-SUP-RP04-LC08): a
// pool whose connections the pooler guard checks each time they come back, so a connection with a tenant set is
// closed. It reports false for any other pool, for a copy of a pool value, whose address differs, and for a closed
// pool. The set holds weak pointers only, so it keeps no pool alive, and a pool made later at a reused address does
// not match. The command and query runtimes take only a pool for which it reports true (ST-SUP-RP10-LC30,
// ST-SUP-RP11-LC14).
func Opened(db *sql.DB) bool {
	if db == nil {
		return false
	}
	if !opened.Has(db) {
		return false
	}
	// A ping with a context that has ended reads only the closed flag of the pool: database/sql refuses a closed
	// pool before it looks at the context, and it opens no connection.
	ended, cancel := context.WithCancel(context.Background())
	cancel()
	return errors.Is(db.PingContext(ended), context.Canceled)
}

// tableNameStatement gives the count of the parts of the SQL text of a table name, and the schema and the name of
// the table that it names.
const tableNameStatement = `SELECT pg_catalog.cardinality(pg_catalog.parse_ident($1::pg_catalog.text)), n.nspname, c.relname FROM pg_catalog.pg_class c JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
WHERE c.oid = pg_catalog.to_regclass($1::pg_catalog.text)`

// ValidateForeignKey validates the foreign key key of table, which the table holds NOT VALID, in the transaction tx
// of the migration job, as the role that owns table (ST-SUP-RP04-LC10). table is the name of the table as SQL text,
// qualified with its schema, and key the name of the key with no quotes. It refuses a table name with no schema
// before it runs a statement on the table, since PostgreSQL would find such a name through the search path, temporary
// tables first (ST-SUP-RP04-LC10-T07; security review of PR #266, L4). It reads the schema and the name of table
// from the catalog and quotes each, so each statement that it runs names the table with its schema
// (ST-STD-TXN-R19).
//
// PostgreSQL 17 validates a foreign key with one query as the current role when that role can read the columns of
// the key in both tables and owns each table that has row-level security. Under FORCE ROW LEVEL SECURITY that query
// sees only the rows of the tenant setting, so the owner role would validate a key over a table with rows that the
// key refuses. When table or the table that the key refers to has row-level security, ValidateForeignKey therefore
// first revokes SELECT on table from the current role in tx, which makes PostgreSQL check each row of table past
// row-level security; when the key refers to table itself, it grants SELECT on the referenced columns again, which
// that check reads. After the validation it grants SELECT on table again. No other session sees the revoke, and a
// rollback of tx takes it back. When the current role can still read each column of the key in table, as through a
// grant to PUBLIC or a role that it inherits from, it fails and validates nothing. It runs the validation with
// row_security off, so that a PostgreSQL that takes the one query in spite of the revoke fails with SQLSTATE 42501
// and does not validate the key over rows that it does not see (security review of PR #320, L2 and info,
// orchestrator under the owner's delegation, 2026-11-14), and sets row_security back to its value before, so the
// later statements of tx run as before. A row that the key refuses fails the validation with SQLSTATE 23503.
func ValidateForeignKey(ctx context.Context, tx *sql.Tx, table, key string) error {
	return validateForeignKey(ctx, tx, table, key, true)
}

// validateForeignKey is ValidateForeignKey; with revoke false it keeps the SELECT of the current role, as a
// PostgreSQL would run the validation that takes its one query in spite of the revoke, which the test of the second
// guard needs.
func validateForeignKey(ctx context.Context, tx *sql.Tx, table, key string, revoke bool) error {
	var parts int
	var schema, name string
	err := tx.QueryRowContext(ctx, tableNameStatement, table).Scan(&parts, &schema, &name)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("tenant: %s has no foreign key %s", table, key)
	}
	if err != nil {
		return err
	}
	if parts != 2 {
		return fmt.Errorf("tenant: the table %s of the foreign key %s names no schema", table, key)
	}
	qualified := quoteIdent(schema) + "." + quoteIdent(name)
	var setting string
	if err := tx.QueryRowContext(ctx, "SELECT pg_catalog.current_setting('row_security')").Scan(&setting); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('row_security', 'off', true)"); err != nil {
		return err
	}
	var secured, self bool
	var referenced string
	err = tx.QueryRowContext(ctx, `SELECT f.relrowsecurity OR r.relrowsecurity, k.conrelid = k.confrelid,
  (SELECT pg_catalog.string_agg(pg_catalog.quote_ident(a.attname), ', ' ORDER BY c.n) FROM pg_catalog.unnest(k.confkey) WITH ORDINALITY AS c (attnum, n)
    JOIN pg_catalog.pg_attribute a ON a.attrelid = k.confrelid AND a.attnum = c.attnum)
FROM pg_catalog.pg_constraint k JOIN pg_catalog.pg_class f ON f.oid = k.conrelid JOIN pg_catalog.pg_class r ON r.oid = k.confrelid
WHERE k.conrelid = pg_catalog.to_regclass($1::pg_catalog.text) AND k.conname = $2 AND k.contype = 'f'`, qualified, key).Scan(&secured, &self, &referenced)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("tenant: %s has no foreign key %s", table, key)
	}
	if err != nil {
		return err
	}
	revoked := secured && revoke
	if revoked {
		statements := []string{"REVOKE SELECT ON TABLE " + qualified + " FROM CURRENT_USER"}
		if self {
			statements = append(statements, "GRANT SELECT ("+referenced+") ON TABLE "+qualified+" TO CURRENT_USER")
		}
		for _, statement := range statements {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
		// PostgreSQL takes its one query only when the role reads each column of the key in table.
		var reads bool
		if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.bool_and(pg_catalog.has_column_privilege(k.conrelid, c.attnum, 'SELECT'))
FROM pg_catalog.pg_constraint k, pg_catalog.unnest(k.conkey) AS c (attnum)
WHERE k.conrelid = pg_catalog.to_regclass($1::pg_catalog.text) AND k.conname = $2 AND k.contype = 'f'`, qualified, key).Scan(&reads); err != nil {
			return err
		}
		if reads {
			return fmt.Errorf("tenant: the current role reads the columns of the foreign key %s of %s after its SELECT is revoked, so the validation would not read every row", key, table)
		}
	}
	if _, err := tx.ExecContext(ctx, "ALTER TABLE "+qualified+" VALIDATE CONSTRAINT "+quoteIdent(key)); err != nil {
		return err
	}
	if revoked {
		// The revoke of SELECT on the table also takes back a SELECT on its columns.
		for _, statement := range []string{"REVOKE SELECT ON TABLE " + qualified + " FROM CURRENT_USER", "GRANT SELECT ON TABLE " + qualified + " TO CURRENT_USER"} {
			if _, err := tx.ExecContext(ctx, statement); err != nil {
				return err
			}
		}
	}
	_, err = tx.ExecContext(ctx, "SELECT pg_catalog.set_config('row_security', $1, true)", setting)
	return err
}

// quoteIdent quotes name as one SQL identifier: in double quotes, with each double quote doubled and each NUL byte
// dropped, as PostgreSQL takes no NUL byte in a name.
func quoteIdent(name string) string {
	return `"` + strings.ReplaceAll(strings.ReplaceAll(name, "\x00", ""), `"`, `""`) + `"`
}

// The connectors below moved to the connector package pgconn in runtime v0.239.0 (ST-STD-RUNTIME-R06). Each forwards
// to the leaf package pgconn/connector, which imports no package of tenant, and keeps the API of v0.238.0
// (ST-STD-RUNTIME-R03).

// Config is what a connector needs to open a database: the connection string, the extra startup parameters and the
// statements that run on each new connection. Guard checks it before a connector opens anything.
//
// pgconn.Config is the same type. It is defined here, where runtime v0.238.0 defined it, so the API of v0.238.0 stays
// (ST-STD-RUNTIME-R03); the connector of pgconn takes it.
type Config struct {
	// Conn is the connection configuration that the PostgreSQL adapter's opener builds, with its verified TLS
	// policy (ST-SUP-RP04-LC09, ST-SUP-RC01-OC01 to OC04). Open and OpenOwner open the pool with it as it is and
	// parse no DSN; they refuse a Conn whose TLS is not verified. Give Conn or DSN, not both.
	Conn *connector.ConnConfig
	// Pool are the bounds of the pool (ST-SUP-RC01-OC12), which Open sets on the pool it returns. A zero bound
	// keeps the default of database/sql.
	Pool PoolBounds
	// DSN is a PostgreSQL connection string, in URL or key=value form, for a connector with no opener, such as a
	// test. The PG* environment values apply as pgx reads them, and Guard checks the result.
	DSN string
	// Params are startup parameters to add to those of the DSN.
	Params map[string]string
	// AfterConnect are statements to run on each new connection. Guard refuses every one: a statement can set a
	// session value in more ways than a check of its text finds.
	AfterConnect []string
	// InsecureLoopback lets Conn or DSN connect without verified TLS when the host and every fallback is a loopback
	// IP address, for a local test only, as the PostgreSQL adapter's loopback test mode does. Without
	// it, Open and OpenOwner refuse a configuration or a connection string whose TLS does not verify the server,
	// such as sslmode disable, prefer or require (ST-SUP-RP04-LC09).
	InsecureLoopback bool
	// Claims is true for the pool of the worker mode, whose role may run the outbox relay functions, such as
	// stego_outbox.claim (ST-SUP-RP01-LC19). Open refuses a role of any other pool that may run them itself.
	Claims bool
}

// connector gives cfg as the configuration of the leaf package connector, which cannot import tenant. Each field
// is copied; TestConnectorConfig checks that the two types have the same fields.
func (cfg Config) connector() connector.Config {
	return connector.Config{Conn: cfg.Conn, Pool: connector.PoolBounds(cfg.Pool), DSN: cfg.DSN, Params: cfg.Params,
		AfterConnect: cfg.AfterConnect, InsecureLoopback: cfg.InsecureLoopback, Claims: cfg.Claims}
}

// PoolBounds are the bounds of a pool.
// pgconn.PoolBounds is the same type.
type PoolBounds struct {
	MaxOpen, MaxIdle         int
	MaxLifetime, MaxIdleTime time.Duration
}

// ErrRuntimeRole matches the error of Open whose runtime role fails a check of ST-SUP-RP04-LC06: see
// connector.ErrRuntimeRole.
//
// Deprecated: use pgconn.ErrRuntimeRole, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
var ErrRuntimeRole = connector.ErrRuntimeRole

// OpenOwner opens the database as the owner role, for the migration job only (ST-SUP-RP04-LC06): see
// connector.OpenOwner.
//
// Deprecated: use pgconn.OpenOwner, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func OpenOwner(ctx context.Context, run string, cfg Config) (*sql.DB, error) {
	return connector.OpenOwner(ctx, run, cfg.connector())
}

// Open opens the database as the runtime role, for the api, worker and controller modes: see connector.Open.
//
// Deprecated: use pgconn.Open, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func Open(ctx context.Context, cfg Config) (*sql.DB, error) {
	return connector.Open(ctx, cfg.connector())
}

// Connection gives the connection configuration that Open and OpenOwner open with, after their checks: see
// connector.Connection.
//
// Deprecated: use pgconn.Connection, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func Connection(cfg Config) (*connector.ConnConfig, error) {
	return connector.Connection(cfg.connector())
}

// CheckSession is the pooler guard's check of one session (ST-SUP-RP04-LC04): see connector.CheckSession.
//
// Deprecated: use pgconn.CheckSession, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func CheckSession(ctx context.Context, conn *connector.Conn) error {
	return connector.CheckSession(ctx, conn)
}

// ConnectFailure gives the error of a failed connect with no text of the connection: see connector.ConnectFailure.
//
// Deprecated: use pgconn.ConnectFailure, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func ConnectFailure(ctx context.Context, err error) error { return connector.ConnectFailure(ctx, err) }

// StalePlan reports whether err is the server's refusal of a stale prepared statement (ST-SUP-RP04-LC11): see
// connector.StalePlan.
//
// Deprecated: use pgconn.StalePlan, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func StalePlan(err error) bool { return connector.StalePlan(err) }

// ResetStatements makes each connection of each pool of Open and OpenOwner drop its prepared statements at its next
// use (ST-SUP-RP04-LC11): see connector.ResetStatements.
//
// Deprecated: use pgconn.ResetStatements, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func ResetStatements() { connector.ResetStatements() }

// Guard refuses a configuration that can set a session-scoped value (ST-SUP-RP04-LC04): see connector.Guard.
//
// Deprecated: use pgconn.Guard, where it moved in runtime v0.239.0 (ST-STD-RUNTIME-R06). This forward
// keeps the API of v0.238.0 (ST-STD-RUNTIME-R03).
func Guard(cfg Config) error { return connector.Guard(cfg.connector()) }
