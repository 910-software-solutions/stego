package tenant

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"syscall"

	"github.com/910-software-solutions/stego/registry/runtime/internal/txhold"
)

// SettingName is the transaction-local setting that holds the tenant of a transaction. The row-level security
// policy of every tenant-owned table reads it with current_setting('app.tenant', true).
const SettingName = "app.tenant"

// setTenantStatement is the first statement of every transaction that Begin opens (ST-SUP-RP04-LC03). Its third
// argument true makes the setting transaction-local, so it ends with the transaction. The function is named with
// its schema, so a function set_config of the caller's search_path cannot stand in for it.
const setTenantStatement = "SELECT pg_catalog.set_config('app.tenant', $1, true)"

// readTenantStatement reads the tenant setting of the connection, with the function named with its schema.
const readTenantStatement = "SELECT pg_catalog.current_setting('app.tenant', true)"

// Unavailable reports whether err tells that the database cannot serve now, so a retry later may pass: a
// connection that the server refused, reset or closed, a lost or broken connection of the pool, a connection that
// could not be made in time, a server that shuts down, does not accept connections yet or ended an idle session, a
// server with no free connection or with no memory, disk or other resource now (SQLSTATE class 08, 57P01, 57P02,
// 57P03, 57P05, 53000, 53100, 53200 and 53300), and a database that takes no new connection, such as after ALTER DATABASE ...
// ALLOW_CONNECTIONS false (SQLSTATE 55000 at connect only; walkthrough 26, U-503). An error that tells so itself,
// through a method Unavailable() bool, counts too. A statement that the server refuses for its values or its schema,
// a 55000 of a statement, a conflict and a cancel of the caller are not unavailable. A handler answers it 503 with
// Retry-After, or Unavailable over gRPC (walkthrough 10, B7).
func Unavailable(err error) bool {
	if err == nil {
		return false
	}
	var marked interface{ Unavailable() bool }
	if errors.As(err, &marked) {
		return marked.Unavailable()
	}
	var coded interface{ SQLState() string }
	if errors.As(err, &coded) {
		code := coded.SQLState()
		switch {
		case strings.HasPrefix(code, "08"), code == "57P01", code == "57P02", code == "57P03", code == "57P05",
			code == "53000", code == "53100", code == "53200", code == "53300":
			return true
		case code != "":
			return false
		}
	}
	if errors.Is(err, context.Canceled) {
		return false
	}
	var opError *net.OpError
	var dnsError *net.DNSError
	switch {
	case errors.Is(err, driver.ErrBadConn), errors.Is(err, sql.ErrConnDone), errors.Is(err, net.ErrClosed),
		errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, io.EOF),
		errors.Is(err, syscall.ECONNREFUSED), errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.EPIPE),
		errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EHOSTUNREACH), errors.Is(err, syscall.ENETUNREACH),
		errors.As(err, &opError), errors.As(err, &dnsError):
		return true
	}
	return false
}

// Begin opens a transaction on db and sets its tenant with SELECT set_config('app.tenant', $1, true) as the first
// statement, before the caller's first statement (ST-SUP-RP04-LC03). It refuses the zero tenant before it sends a
// statement. The caller commits the transaction it returns with Commit, which checks the tenant setting first, or
// rolls it back.
func Begin(ctx context.Context, db *sql.DB, t Tenant, opts *sql.TxOptions) (*sql.Tx, error) {
	if t.IsZero() {
		return nil, ErrZero
	}
	if db == nil {
		return nil, errors.New("tenant: no database")
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("tenant: begin the transaction of tenant %s: %w", t.id, err)
	}
	var set string
	if err := tx.QueryRowContext(ctx, setTenantStatement, t.id).Scan(&set); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("tenant: set the tenant %s of the transaction: %w", t.id, err)
	}
	if set != t.id {
		_ = tx.Rollback()
		return nil, fmt.Errorf("tenant: the transaction holds the tenant %q, not %s", set, t.id)
	}
	return tx, nil
}

// TxBeginner is what BeginOn opens a transaction on: *sql.DB and *sql.Conn satisfy it.
type TxBeginner interface {
	BeginTx(ctx context.Context, opts *sql.TxOptions) (*sql.Tx, error)
}

// BeginOn opens a transaction on db, such as one *sql.Conn of a job that holds its session, and sets its tenant as
// Begin does: SELECT set_config('app.tenant', $1, true) is the first statement, before the caller's first statement
// (ST-SUP-RP04-LC03, ST-STD-TXN-R02). It refuses the zero tenant before it sends a statement. The caller commits the
// transaction with Commit, or rolls it back.
func BeginOn(ctx context.Context, db TxBeginner, t Tenant, opts *sql.TxOptions) (*sql.Tx, error) {
	if t.IsZero() {
		return nil, ErrZero
	}
	if db == nil {
		return nil, errors.New("tenant: no database")
	}
	tx, err := db.BeginTx(ctx, opts)
	if err != nil {
		return nil, fmt.Errorf("tenant: begin the transaction of tenant %s: %w", t.id, err)
	}
	var set string
	if err := tx.QueryRowContext(ctx, setTenantStatement, t.id).Scan(&set); err != nil {
		_ = tx.Rollback()
		return nil, fmt.Errorf("tenant: set the tenant %s of the transaction: %w", t.id, err)
	}
	if set != t.id {
		_ = tx.Rollback()
		return nil, fmt.Errorf("tenant: the transaction holds the tenant %q, not %s", set, t.id)
	}
	return tx, nil
}

// Querier is the part of a transaction that a worker function or a provisioning hook gets: it can run statements
// in the transaction, and it cannot commit or roll it back. The tenant runtime commits.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// querier hides the *sql.Tx behind Querier, so a type assertion cannot reach Commit. Only the packages of the runtime
// module reach the transaction, through the internal package txhold.
type querier struct {
	tx *sql.Tx
}

func init() {
	txhold.Register(func(q any) (*sql.Tx, bool) {
		held, ok := q.(querier)
		if !ok || held.tx == nil {
			return nil, false
		}
		return held.tx, true
	})
}

func (q querier) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return q.tx.ExecContext(ctx, query, args...)
}

func (q querier) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return q.tx.QueryContext(ctx, query, args...)
}

func (q querier) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return q.tx.QueryRowContext(ctx, query, args...)
}

// ErrNotCommitted matches each error of Commit that ends before COMMIT is sent: the transaction is rolled back and
// surely did not commit, so a caller can tell it from a COMMIT whose outcome is not known (ST-SUP-RP10-LC25).
var ErrNotCommitted = errors.New("tenant: the transaction did not commit")

// notCommitted is an error of Commit before COMMIT: it matches ErrNotCommitted and unwraps to its cause.
type notCommitted struct{ err error }

func (e *notCommitted) Error() string        { return e.err.Error() }
func (e *notCommitted) Unwrap() error        { return e.err }
func (e *notCommitted) Is(target error) bool { return target == ErrNotCommitted }

// ErrTenantChanged is the error of Commit when the tenant setting of the transaction no longer holds its tenant.
var ErrTenantChanged = errors.New("tenant: the tenant setting of the transaction changed, so the transaction is rolled back")

// Commit commits tx, which Begin opened for t, only when its tenant setting still holds t (ST-SUP-RP04-LC03). When a
// statement of the caller changed app.tenant, with is_local true or false, it rolls the transaction back and
// returns ErrTenantChanged, which names no tenant value, so no row of another tenant commits and the connection
// keeps no tenant. Each error that ends before COMMIT is sent also matches ErrNotCommitted. It refuses the zero tenant before it sends a statement.
func Commit(ctx context.Context, tx *sql.Tx, t Tenant) error {
	if t.IsZero() {
		return ErrZero
	}
	if tx == nil {
		return errors.New("tenant: no transaction")
	}
	var current sql.NullString
	if err := tx.QueryRowContext(ctx, readTenantStatement).Scan(&current); err != nil {
		_ = tx.Rollback()
		return &notCommitted{err: fmt.Errorf("tenant: read the tenant setting before the commit: %w", err)}
	}
	if current.String != t.id {
		_ = tx.Rollback()
		return &notCommitted{err: ErrTenantChanged}
	}
	if err := tx.Commit(); err != nil {
		return fmt.Errorf("tenant: commit the transaction of tenant %s: %w", t.id, err)
	}
	return nil
}
