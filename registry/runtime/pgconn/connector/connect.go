// Package connector is the tenant runtime's connector: Open, OpenOwner, Guard and the error readers of the pgx
// driver. pgconn gives the same names and is where new code takes them.
package connector

import (
	"context"
	"crypto/x509"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/jackc/pgx/v5"
	pgdriver "github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/internal/opened"
	"github.com/910-software-solutions/stego/registry/runtime/internal/unavailable"
)

// This file is the tenant runtime's connector (ST-SUP-RP04-LF08), the leaf package of the connector package pgconn
// that, with pgconn's listener, imports the pgx driver (ST-STD-RUNTIME-R06). Open and OpenOwner open the pool with
// the pooler guard's check on each new and each returned connection; Guard refuses a session setting
// (ST-SUP-RP04-LC04); ConnectFailure, StalePlan and Violation read the error types of pgx, so no other package of the
// runtime module reads them. It imports neither tenant nor outbox, so pgconn and the forwards of tenant, which keep
// the API of runtime v0.238.0 (ST-STD-RUNTIME-R03), both reach it with no import cycle.

// MigrationJob is the name of the process run that migrates the schema. Only that run may open the owner
// connector (ST-SUP-RP04-LC06); the modes api, worker, controller and all may not. tenant.MigrationJob is the same.
const MigrationJob = "migrate"

// SettingName is the transaction-local setting that holds the tenant of a transaction. tenant.SettingName is the
// same.
const SettingName = "app.tenant"

// ConnConfig is the connection configuration of the pgx driver, so a package that forwards to Connection names it
// with no import of the driver (ST-STD-RUNTIME-R06).
type ConnConfig = pgx.ConnConfig

// Conn is a session of the pgx driver, so a package that forwards to CheckSession names it with no import of the
// driver (ST-STD-RUNTIME-R06).
type Conn = pgx.Conn

// OpenOwner opens the database as the owner role, for the migration job only (ST-SUP-RP04-LC06). run names what the
// process runs: MigrationJob, or the mode it runs, such as api, worker, controller or all. For any run other than
// MigrationJob it refuses with an error that names the run and opens no connection. It checks cfg with Guard and
// each connection with the pooler guard's check of app.tenant before it returns.
func OpenOwner(ctx context.Context, run string, cfg Config) (*sql.DB, error) {
	if run != MigrationJob {
		return nil, fmt.Errorf("tenant: the owner connector opens only in the migration job, and this process runs %q", run)
	}
	db, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	opened.Remember(db)
	return db, nil
}

// Open opens the database as the runtime role, for the api, worker and controller modes. It checks cfg with Guard,
// each connection with the pooler guard's check of app.tenant, and that the role owns no table, is not a superuser
// and holds no BYPASSRLS, also through a role it is a member of (ST-SUP-RP04-LC06). When a check fails it closes the
// database and returns an error that names the role and each fault, so startup fails.
func Open(ctx context.Context, cfg Config) (*sql.DB, error) {
	db, err := open(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := checkRuntimeRole(ctx, db, cfg.Claims); err != nil {
		_ = db.Close()
		return nil, err
	}
	opened.Remember(db)
	return db, nil
}

// Connection gives the connection configuration that Open and OpenOwner open with, after the checks that they make
// before any connection: Guard, which refuses a session setting (ST-SUP-RP04-LC04), and the transport check, which
// refuses a configuration or a connection string whose TLS does not verify the server, unless cfg.InsecureLoopback
// holds and every target is a loopback IP address (ST-SUP-RP04-LC09). A connector that opens a session of its own,
// such as the listener of pgconn (ST-SUP-RP01-LC20), opens it with this configuration and checks each session with
// CheckSession. The result is a copy, so a change of the caller's value after the check changes nothing.
func Connection(cfg Config) (*pgx.ConnConfig, error) {
	if err := Guard(cfg); err != nil {
		return nil, err
	}
	conn, err := connConfig(cfg)
	if err != nil {
		return nil, err
	}
	// conn is a copy of the opener's configuration or the parsed connection string, made before the check, so a
	// change of the caller's value after the check changes nothing: the pool opens with the TLS policy that the
	// check saw. A connection string gets the same check as a configuration (ST-SUP-RP04-LC09).
	if err := transport(conn, cfg.InsecureLoopback); err != nil {
		return nil, err
	}
	if len(cfg.Params) > 0 && conn.RuntimeParams == nil {
		conn.RuntimeParams = map[string]string{}
	}
	for name, value := range cfg.Params {
		conn.RuntimeParams[name] = value
	}
	return conn, nil
}

// CheckSession is the pooler guard's check of one session (ST-SUP-RP04-LC04): current_setting('app.tenant', true)
// must be empty outside a transaction. Open and OpenOwner run it on each new connection and each time a connection
// comes back to the pool.
func CheckSession(ctx context.Context, conn *pgx.Conn) error { return checkConn(ctx, conn) }

func open(ctx context.Context, cfg Config) (*sql.DB, error) {
	conn, err := Connection(cfg)
	if err != nil {
		return nil, err
	}
	// The connector gives a failed connect as ConnectFailure does, so no error of a pool holds the pgx configuration
	// or a text of the connection (ST-SUP-RC01-OC13; security review sec-46b, N1).
	db := sql.OpenDB(connector{stdlib.GetConnector(*conn,
		stdlib.OptionAfterConnect(func(ctx context.Context, conn *pgx.Conn) error {
			conn.PgConn().CustomData()[planGeneration] = planResets.Load()
			return checkConn(ctx, conn)
		}),
		stdlib.OptionResetSession(func(ctx context.Context, conn *pgx.Conn) error {
			if err := checkConn(ctx, conn); err != nil {
				// The pool discards the connection, and the next request gets a new one.
				return driver.ErrBadConn
			}
			// The guard passed first, so the drop of the prepared statements runs only on a connection that the
			// pool keeps (security review of PR #466, L1).
			if err := resetPlans(ctx, conn); err != nil {
				return driver.ErrBadConn
			}
			return nil
		}),
	)})
	if b := cfg.Pool; b.MaxOpen > 0 || b.MaxIdle > 0 || b.MaxLifetime > 0 || b.MaxIdleTime > 0 {
		if b.MaxOpen > 0 {
			db.SetMaxOpenConns(b.MaxOpen)
		}
		if b.MaxIdle > 0 {
			db.SetMaxIdleConns(b.MaxIdle)
		}
		db.SetConnMaxLifetime(b.MaxLifetime)
		db.SetConnMaxIdleTime(b.MaxIdleTime)
	}
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("tenant: open the database: %w", err)
	}
	return db, nil
}

// connector is the connector of the pools of Open and OpenOwner: a failed connect, an error that holds a
// *pgdriver.ConnectError, comes back as ConnectFailure gives it. Another error, such as a refusal of the pooler guard
// after the connect, comes back as it is.
type connector struct{ driver.Connector }

func (c connector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	var failed *pgdriver.ConnectError
	if err != nil && errors.As(err, &failed) {
		if conn != nil {
			_ = conn.Close()
		}
		return nil, ConnectFailure(ctx, err)
	}
	return conn, err
}

// ConnectFailure gives the error of a failed connect of the runtime library's connectors, the pools of Open and
// OpenOwner and the listener session of pgconn (ST-SUP-RC01-OC13). It keeps no part of err: the
// *pgdriver.ConnectError of pgx holds the configuration with the password, the texts of pgx and of the server name the
// user, the database and the host, which a password that the URL does not encode can fill, and a DNS error names
// the host (security review sec-46b, N1). Its text is "tenant: the database connection failed", with
// ": SQLSTATE <code>" when the server refused the connection. Its chain holds only values with no text of the
// connection: a *pgdriver.PgError with that SQLSTATE and nothing else, the end of ctx when ctx ended, and the errors of
// the standard library that class the cause, such as syscall.ECONNREFUSED, io.ErrUnexpectedEOF and a DNS or
// certificate error without the host name. Unavailable reports it as it reports err. It gives nil for a nil err.
func ConnectFailure(ctx context.Context, err error) error {
	if err == nil {
		return nil
	}
	failure := &connectError{unavailable: unavailableAtConnect(err)}
	var refused *pgdriver.PgError
	if errors.As(err, &refused) && sqlState(refused.Code) {
		failure.code = refused.Code
		failure.causes = append(failure.causes, &pgdriver.PgError{Code: refused.Code})
	}
	if ctx != nil && ctx.Err() != nil {
		failure.causes = append(failure.causes, ctx.Err())
	}
	failure.causes = append(failure.causes, connectCauses(err)...)
	return failure
}

// connectError is the error that ConnectFailure gives.
type connectError struct {
	code        string
	causes      []error
	unavailable bool
}

func (e *connectError) Error() string {
	if e.code != "" {
		return "tenant: the database connection failed: SQLSTATE " + e.code
	}
	return "tenant: the database connection failed"
}

func (e *connectError) Unwrap() []error { return e.causes }

// Unavailable tells what Unavailable told of the error of the connect, which the chain no longer holds in full: a
// SQLSTATE 55000 counts only at connect, through the *pgdriver.ConnectError.
func (e *connectError) Unavailable() bool { return e.unavailable }

// connectCauses gives the errors of the standard library in the chain of err that class its cause, each without a
// value of the connection.
func connectCauses(err error) []error {
	var causes []error
	for _, cause := range []error{syscall.ECONNREFUSED, syscall.ECONNRESET, syscall.ECONNABORTED, syscall.EPIPE,
		syscall.EHOSTUNREACH, syscall.ENETUNREACH, syscall.EADDRNOTAVAIL, syscall.ETIMEDOUT, syscall.EACCES, io.EOF,
		io.ErrUnexpectedEOF, net.ErrClosed, os.ErrDeadlineExceeded, context.DeadlineExceeded, context.Canceled,
		driver.ErrBadConn} {
		if errors.Is(err, cause) {
			causes = append(causes, cause)
		}
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		causes = append(causes, &net.DNSError{Err: "the host name did not resolve", IsNotFound: dns.IsNotFound,
			IsTimeout: dns.IsTimeout, IsTemporary: dns.IsTemporary})
	}
	var authority x509.UnknownAuthorityError
	if errors.As(err, &authority) {
		causes = append(causes, authority)
	}
	var invalid x509.CertificateInvalidError
	if errors.As(err, &invalid) {
		causes = append(causes, x509.CertificateInvalidError{Cert: invalid.Cert, Reason: invalid.Reason})
	}
	var hostname x509.HostnameError
	if errors.As(err, &hostname) {
		causes = append(causes, x509.HostnameError{Certificate: hostname.Certificate})
	}
	return causes
}

// sqlState tells whether code has the form of a SQLSTATE, five digits or upper case letters.
func sqlState(code string) bool {
	if len(code) != 5 {
		return false
	}
	for _, r := range code {
		if (r < '0' || r > '9') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// planResets counts the calls of ResetStatements, and planGeneration is the key of the custom data of a connection
// that holds the count when the connection last dropped its prepared statements, or opened.
var planResets atomic.Int64

const planGeneration = "stego.tenant.plan_generation"

// StalePlan tells whether err is the refusal of the server to run a prepared statement whose result columns changed
// since the connection prepared it, SQLSTATE 0A000 "cached plan must not change result type", as after a column of
// its table was dropped and added again (ST-SUP-RP04-LC11). The statement wrote nothing, so the call may run again.
// The server function that gives the error, RevalidateCachedQuery, names it in every language of lc_messages; the
// English text names it when the server sends no function (security review of PR #466, L2).
func StalePlan(err error) bool {
	var pg *pgdriver.PgError
	return errors.As(err, &pg) && pg.Code == "0A000" &&
		(pg.Routine == "RevalidateCachedQuery" || strings.Contains(pg.Message, "cached plan must not change result type"))
}

// ResetStatements makes each connection of each pool that Open or OpenOwner gave drop the statements that it
// prepared, at its next use from the pool, so a statement that a change of a table made stale fails once in the
// process and not once on each connection (ST-SUP-RP04-LC11). A caller calls it when StalePlan(err) holds.
func ResetStatements() { planResets.Add(1) }

// resetPlans drops the prepared statements of conn when ResetStatements was called since conn last dropped them or
// opened. An error leaves the connection to the pool to discard.
func resetPlans(ctx context.Context, conn *pgx.Conn) error {
	now := planResets.Load()
	data := conn.PgConn().CustomData()
	if at, ok := data[planGeneration].(int64); ok && at >= now {
		return nil
	}
	if err := conn.DeallocateAll(ctx); err != nil {
		return fmt.Errorf("tenant: drop the prepared statements of the connection: %w", err)
	}
	data[planGeneration] = now
	return nil
}

// checkRuntimeRole fails when the role of db, or a role it is a member of, is a superuser, holds BYPASSRLS or owns
// a table, and when the role of db is a member of an outbox relay role, <service role prefix>_outbox_relay, which
// reads and changes the messages of every tenant (ST-SUP-RP01-LC19), or of a role that may run the outbox relay
// functions, such as their owner or a hook role, or of an idempotency purge role, <service role
// prefix>_idempotency_purge or the owner of a purge function idempotency_keys_purge, which reads and deletes the key
// rows of every tenant (ST-SUP-RP07-LC11). A member of such a role can take it with SET ROLE, so membership counts
// as holding it.
func checkRuntimeRole(ctx context.Context, db *sql.DB, claims bool) error {
	var role string
	if err := db.QueryRowContext(ctx, "SELECT current_user").Scan(&role); err != nil {
		return fmt.Errorf("tenant: read the runtime role: %w", err)
	}
	var faults []string
	privileged, err := db.QueryContext(ctx, `SELECT r.rolname, r.rolsuper, r.rolbypassrls FROM pg_roles r
WHERE (r.rolsuper OR r.rolbypassrls) AND pg_has_role(current_user, r.oid, 'MEMBER')
ORDER BY r.rolname`)
	if err != nil {
		return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
	}
	defer privileged.Close()
	for privileged.Next() {
		var name string
		var super, bypass bool
		if err := privileged.Scan(&name, &super, &bypass); err != nil {
			return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
		}
		via := ""
		if name != role {
			via = " through its membership of " + name
		}
		if super {
			faults = append(faults, "is a superuser"+via)
		}
		if bypass {
			faults = append(faults, "holds BYPASSRLS"+via)
		}
	}
	if err := privileged.Err(); err != nil {
		return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
	}
	rows, err := db.QueryContext(ctx, `SELECT format('%I.%I', n.nspname, c.relname)
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE c.relkind IN ('r', 'p')
	AND n.nspname NOT IN ('pg_catalog', 'information_schema') AND n.nspname NOT LIKE 'pg_toast%'
	AND pg_has_role(current_user, c.relowner, 'MEMBER')
ORDER BY 1`)
	if err != nil {
		return fmt.Errorf("tenant: read the tables of the runtime role %s: %w", role, err)
	}
	defer rows.Close()
	var tables []string
	for rows.Next() {
		var table string
		if err := rows.Scan(&table); err != nil {
			return fmt.Errorf("tenant: read the tables of the runtime role %s: %w", role, err)
		}
		tables = append(tables, table)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("tenant: read the tables of the runtime role %s: %w", role, err)
	}
	if len(tables) > 0 {
		faults = append(faults, "owns the tables "+strings.Join(tables, ", "))
	}
	// The runtime role must not take the outbox relay role or a hook role, the worker role that runs the relay
	// functions and the authz state function (ST-SUP-RP06-LC21), or the idempotency purge role (ST-SUP-RP07-LC11),
	// with SET ROLE.
	members, err := db.QueryContext(ctx, `SELECT r.rolname FROM pg_roles r
WHERE r.rolname <> current_user AND pg_has_role(current_user, r.oid, 'MEMBER')
	AND (r.rolname LIKE '%\_outbox\_relay' OR r.rolname LIKE '%\_idempotency\_purge'
		OR EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.proname = 'idempotency_keys_purge' AND p.proowner = r.oid)
		OR (pg_catalog.to_regprocedure('stego_outbox.claim(timestamptz, integer, uuid, bigint)') IS NOT NULL
			AND pg_catalog.has_function_privilege(r.oid, 'stego_outbox.claim(timestamptz, integer, uuid, bigint)', 'EXECUTE')))
ORDER BY r.rolname`)
	if err != nil {
		return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
	}
	defer members.Close()
	var taken []string
	for members.Next() {
		var name string
		if err := members.Scan(&name); err != nil {
			return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
		}
		taken = append(taken, name)
	}
	if err := members.Err(); err != nil {
		return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
	}
	if len(taken) > 0 {
		faults = append(faults, "is a member of the outbox relay, idempotency purge or hook roles "+strings.Join(taken, ", "))
	}
	// The role itself must not be an outbox relay or purge role by its name, and, unless it is the role of the
	// worker mode's pool, must not run the relay functions itself (ST-SUP-RP01-LC19). A role with no USAGE on the
	// schema stego_outbox, such as the relay login role, cannot run them.
	var named, runs bool
	if err := db.QueryRowContext(ctx, `SELECT current_user LIKE '%\_outbox\_relay' OR current_user LIKE '%\_idempotency\_purge',
	CASE WHEN pg_catalog.to_regnamespace('stego_outbox') IS NULL
			OR NOT pg_catalog.has_schema_privilege(current_user, 'stego_outbox', 'USAGE') THEN false
		ELSE COALESCE(pg_catalog.to_regprocedure('stego_outbox.claim(timestamptz, integer, uuid, bigint)') IS NOT NULL
			AND pg_catalog.has_function_privilege(current_user, 'stego_outbox.claim(timestamptz, integer, uuid, bigint)', 'EXECUTE'), false) END`).Scan(&named, &runs); err != nil {
		return fmt.Errorf("tenant: read the roles of the runtime role %s: %w", role, err)
	}
	if named {
		faults = append(faults, "is named as an outbox relay or idempotency purge role")
	}
	if runs && !claims {
		faults = append(faults, "may run the outbox relay function stego_outbox.claim, which only the worker mode's role may")
	}
	if len(faults) > 0 {
		return &roleFault{text: "tenant: the runtime role " + role + " " + strings.Join(faults, " and ") +
			", so the service does not start (ST-STD-TXN-R03)"}
	}
	return nil
}

// ErrRuntimeRole matches the error of Open whose runtime role fails a check of ST-SUP-RP04-LC06, such as a role that
// owns a table: the role is wrong, and the connection is not at fault (walkthrough 21, U-F).
var ErrRuntimeRole = errors.New("tenant: the runtime role fails a check")

// roleFault is the error of a runtime role that fails a check: its text names the role and each fault.
type roleFault struct{ text string }

func (e *roleFault) Error() string        { return e.text }
func (e *roleFault) Is(target error) bool { return target == ErrRuntimeRole }

// Config is what a connector needs to open a database: the connection string, the extra startup parameters and the
// statements that run on each new connection. Guard checks it before a connector opens anything.
type Config struct {
	// Conn is the connection configuration that the PostgreSQL adapter's opener builds, with its verified TLS
	// policy (ST-SUP-RP04-LC09, ST-SUP-RC01-OC01 to OC04). Open and OpenOwner open the pool with it as it is and
	// parse no DSN; they refuse a Conn whose TLS is not verified. Give Conn or DSN, not both.
	Conn *pgx.ConnConfig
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

// PoolBounds are the bounds of a pool.
type PoolBounds struct {
	MaxOpen, MaxIdle         int
	MaxLifetime, MaxIdleTime time.Duration
}

// connConfig is the connection configuration of cfg: Conn as it is, or the parsed DSN.
func connConfig(cfg Config) (*pgx.ConnConfig, error) {
	switch {
	case cfg.Conn != nil && cfg.DSN != "":
		return nil, errors.New("tenant: give a connection configuration or a connection string, not both")
	case cfg.Conn != nil:
		// A hook of the configuration runs on each new connection and can set a session value, as an after-connect
		// statement can (ST-SUP-RP04-LC04).
		if cfg.Conn.AfterConnect != nil || cfg.Conn.AfterNetConnect != nil {
			return nil, errors.New("tenant: the pooler guard refuses a connection configuration with an after-connect hook")
		}
		return cfg.Conn.Copy(), nil
	}
	parsed, err := pgx.ParseConfig(cfg.DSN)
	if err != nil {
		// The error of pgx holds the connection string, with its password, and the error of url.Parse under it holds
		// parts of it too: give neither to the caller, which may log it (security review of PR #46, sec-46c).
		return nil, ErrDSN
	}
	return parsed, nil
}

// ErrDSN is the error of a connection string that does not parse. It holds no part of the string.
var ErrDSN = errors.New("tenant: the connection string does not parse")

// ErrNoVerifiedTLS is the error of a connection configuration of the opener whose TLS is not verified.
var ErrNoVerifiedTLS = errors.New("tenant: the connection configuration does not verify TLS")

// transport refuses a connection configuration that connects without verified TLS, unless insecureLoopback is set
// and every target of it is a loopback IP address (ST-SUP-RP04-LC09).
func transport(c *pgx.ConnConfig, insecureLoopback bool) error {
	err := verifiedTLS(c)
	if err == nil || !insecureLoopback {
		return err
	}
	if !local(c.Host) {
		return fmt.Errorf("%w, and the host %q is not a loopback address", err, c.Host)
	}
	for _, f := range c.Fallbacks {
		if !local(f.Host) {
			return fmt.Errorf("%w, and the fallback host %q is not a loopback address", err, f.Host)
		}
	}
	return nil
}

// local tells whether host is a loopback IP address, as the PostgreSQL adapter's loopback test mode requires: a
// name such as localhost, which a resolver can map elsewhere, and a socket path are not.
func local(host string) bool {
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// verifiedTLS refuses a connection configuration, or one of its fallbacks, that connects without TLS or does not
// verify the server's certificate (ST-SUP-RP04-LC09).
func verifiedTLS(c *pgx.ConnConfig) error {
	if c.TLSConfig == nil || c.TLSConfig.InsecureSkipVerify {
		return ErrNoVerifiedTLS
	}
	for _, f := range c.Fallbacks {
		if f.TLSConfig == nil || f.TLSConfig.InsecureSkipVerify {
			return fmt.Errorf("%w: a fallback connects without verified TLS", ErrNoVerifiedTLS)
		}
	}
	return nil
}

// allowedStartupParams are the startup parameters that set no value which differs between clients. The pooler
// keeps application_name per client itself.
var allowedStartupParams = map[string]bool{"application_name": true}

// Guard refuses a configuration that can set a session-scoped value: a connection option (options=-c name=value),
// a startup parameter other than application_name, or any after-connect statement (ST-SUP-RP04-LC04). The error
// names each setting, and quotes each statement. A connector calls it before it opens a connection.
func Guard(cfg Config) error {
	parsed, err := connConfig(cfg)
	if err != nil {
		return err
	}
	var refused []string
	params := map[string]string{}
	for name, value := range parsed.RuntimeParams {
		params[name] = value
	}
	for name, value := range cfg.Params {
		params[name] = value
	}
	for name, value := range params {
		if name == "options" {
			for _, setting := range optionSettings(value) {
				refused = append(refused, fmt.Sprintf("the connection option sets the session value %s", setting))
			}
			continue
		}
		if !allowedStartupParams[name] {
			refused = append(refused, fmt.Sprintf("the startup parameter sets the session value %s", name))
		}
	}
	for _, statement := range cfg.AfterConnect {
		refused = append(refused, fmt.Sprintf("the after-connect statement %q can set a session value", statement))
	}
	if len(refused) == 0 {
		return nil
	}
	sort.Strings(refused)
	return fmt.Errorf("tenant: the pooler guard refuses a session setting: %s", strings.Join(refused, "; "))
}

// optionSettings returns the names of the settings in the value of the options startup parameter, which holds
// command-line switches such as -c name=value and --name=value. Every switch sets a session value; an option that
// is not one of those forms is returned whole.
func optionSettings(options string) []string {
	var names []string
	fields := strings.Fields(options)
	for i := 0; i < len(fields); i++ {
		field := fields[i]
		switch {
		case field == "-c" && i+1 < len(fields):
			i++
			names = append(names, settingName(fields[i]))
		case strings.HasPrefix(field, "-c"):
			names = append(names, settingName(strings.TrimPrefix(field, "-c")))
		case strings.HasPrefix(field, "--"):
			names = append(names, settingName(strings.TrimPrefix(field, "--")))
		default:
			names = append(names, field)
		}
	}
	return names
}

func settingName(assignment string) string {
	name, _, _ := strings.Cut(assignment, "=")
	return strings.ReplaceAll(name, "-", "_")
}

// errTenantOnConnection is the error of a connection that holds app.tenant outside a transaction.
var errTenantOnConnection = errors.New("tenant: the pooler guard refuses the connection")

// checkConn verifies that current_setting('app.tenant', true) is empty on conn outside a transaction
// (ST-SUP-RP04-LC04). The connectors run it on each new connection and each time a connection comes back to the
// pool, so a role default or a session setting never carries a tenant to the next client.
func checkConn(ctx context.Context, conn *pgx.Conn) error {
	var value *string
	if err := conn.QueryRow(ctx, readTenantStatement).Scan(&value); err != nil {
		return fmt.Errorf("tenant: read the tenant setting of the connection: %w", err)
	}
	if value != nil && *value != "" {
		return fmt.Errorf("%w: the session value %s is %q outside a transaction", errTenantOnConnection, SettingName, *value)
	}
	return nil
}

// readTenantStatement reads the tenant setting of the connection, with the function named with its schema
// (ST-STD-TXN-R19).
const readTenantStatement = "SELECT pg_catalog.current_setting('app.tenant', true)"

// unavailableAtConnect is tenant.Unavailable for the error of a connect: a SQLSTATE 55000 counts there too, as a
// database that takes no new connection, such as after ALTER DATABASE ... ALLOW_CONNECTIONS false (walkthrough 26,
// U-503). The same state of a statement, such as currval before nextval, stays an error of the statement.
func unavailableAtConnect(err error) bool {
	if unavailable.Is(err) {
		return true
	}
	var connect *pgdriver.ConnectError
	var refused *pgdriver.PgError
	return errors.As(err, &connect) && errors.As(err, &refused) && refused.Code == "55000"
}

// Violation is the part of a refusal of the server that the command runtime reads to name the field of a broken
// constraint (ST-SUP-RP10-LC37, ST-SUP-RP10-LC48): the SQLSTATE and the names of the constraint, the table and the
// column. It holds no value of a row.
type Violation struct {
	Code, Constraint, Table, Column string
}

// ViolationOf gives the Violation of err when its chain holds a refusal of the server, so a package of the runtime
// module reads it with no import of the driver (ST-STD-RUNTIME-R06).
func ViolationOf(err error) (Violation, bool) {
	var pg *pgdriver.PgError
	if !errors.As(err, &pg) {
		return Violation{}, false
	}
	return Violation{Code: pg.Code, Constraint: pg.ConstraintName, Table: pg.TableName, Column: pg.ColumnName}, true
}
