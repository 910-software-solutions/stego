package ledger

// The fixture of the tests of the generated ledger wiring. They run in the generated package, against the PostgreSQL
// server that STEGO_TEST_POSTGRES_DSN names, a superuser URL (ST-STD-LOCAL). Each test makes a database of its own,
// owned by the owner role, applies the emitted migration there as the owner, opens the accounts of the tenant acme
// in both declared ledgers, and drops the database at the end.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/stdlib"

	"github.com/910-software-solutions/stego/registry/runtime/lease"
	rtledger "github.com/910-software-solutions/stego/registry/runtime/ledger"
	"github.com/910-software-solutions/stego/registry/runtime/money"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

const (
	ownerRole    = "stego_ledger_owner"
	runtimeRole  = "stego_ledger_runtime"
	rolePassword = "stego-ledger-test"
	leaseName    = "controller"
	acme         = "acme"
)

// The accounts of the tenant acme: ID and account code, by ledger.
var accounts = map[string][][2]string{
	WalletLedger:  {{"cw", "customer_wallet"}, {"st", "settlement"}, {"fe", "fees"}},
	LoyaltyLedger: {{"pt", "points"}, {"is", "issued"}},
}

// rtledgerTransfer is the transfer of the runtime ledger, which the ports give.
type rtledgerTransfer = rtledger.Transfer

var rolesOnce sync.Once

type fixture struct {
	t       *testing.T
	ctx     context.Context
	cfg     *pgx.ConnConfig
	db      string
	super   *sql.DB // a superuser in the test database, which row-level security does not limit
	owner   *sql.DB
	runtime *sql.DB
	trace   *statements
	traced  *sql.DB // runtime connections whose statements trace records
}

// statements records the text of each statement that a connection sends.
type statements struct {
	mu   sync.Mutex
	text []string
}

func (s *statements) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text = append(s.text, data.SQL)
	return ctx
}

func (s *statements) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func (s *statements) reset() { s.mu.Lock(); s.text = nil; s.mu.Unlock() }

func (s *statements) list() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.text...)
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	dsn := os.Getenv("STEGO_TEST_POSTGRES_DSN")
	if dsn == "" {
		if os.Getenv("STEGO_REQUIRE_POSTGRES") == "1" {
			t.Fatal("the PostgreSQL tests need STEGO_TEST_POSTGRES_DSN")
		}
		t.Skip("set STEGO_TEST_POSTGRES_DSN to run the PostgreSQL tests")
	}
	ctx := context.Background()
	base, err := pgx.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin := stdlib.OpenDB(*base)
	t.Cleanup(func() { admin.Close() })
	rolesOnce.Do(func() {
		for _, role := range []string{ownerRole, runtimeRole} {
			_, err := admin.ExecContext(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, rolePassword))
			var pgErr *pgconn.PgError
			if err != nil && !(errors.As(err, &pgErr) && pgErr.Code == "42710") {
				t.Fatalf("create the role %s: %v", role, err)
			}
		}
	})
	var suffix [6]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	f := &fixture{t: t, ctx: ctx, cfg: base, db: "ledger_" + hex.EncodeToString(suffix[:]), trace: &statements{}}
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+f.db+" OWNER "+ownerRole); err != nil {
		t.Fatalf("create the database: %v", err)
	}
	// The drop gets 30 seconds of its own, and a drop that fails is logged: the cleanup alone never fails the test.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+f.db+" WITH (FORCE)"); err != nil {
			t.Logf("pgtest: cleanup failed: drop the database %s: %v", f.db, err)
		}
	})
	superCfg := base.Copy()
	superCfg.Database = f.db
	f.super = stdlib.OpenDB(*superCfg)
	t.Cleanup(func() { f.super.Close() })
	f.owner = f.open(ownerRole, nil)
	ddl, err := Migration(runtimeRole)
	if err != nil {
		t.Fatal(err)
	}
	setup := ddl + lease.LeasesTable + `;
INSERT INTO leases (name) VALUES ('` + leaseName + `');
GRANT SELECT, UPDATE ON leases TO ` + runtimeRole + `;`
	if _, err := f.owner.ExecContext(ctx, setup); err != nil {
		t.Fatalf("apply the emitted migration: %v", err)
	}
	f.runtime = f.open(runtimeRole, nil)
	f.traced = f.open(runtimeRole, f.trace)
	ledgers, err := Ledgers()
	if err != nil {
		t.Fatal(err)
	}
	f.inTx(f.runtime, func(tx *sql.Tx) error {
		for id, list := range accounts {
			for _, a := range list {
				if err := ledgers[id].Open(ctx, tx, f.tn(), a[0], a[1]); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return f
}

func (f *fixture) open(role string, tracer pgx.QueryTracer) *sql.DB {
	cfg := f.cfg.Copy()
	cfg.Database, cfg.User, cfg.Password = f.db, role, rolePassword
	cfg.RuntimeParams = map[string]string{"TimeZone": "UTC"}
	if tracer != nil {
		cfg.Tracer = tracer
	}
	db := stdlib.OpenDB(*cfg)
	f.t.Cleanup(func() { db.Close() })
	return db
}

// tn returns the tenant acme, built as the tenant runtime builds a tenant from a column that a statement read.
func (f *fixture) tn() tenant.Tenant {
	f.t.Helper()
	rows, err := f.super.QueryContext(f.ctx, "SELECT $1::text", acme)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	if !rows.Next() {
		f.t.Fatal("no row")
	}
	t, err := tenant.ScanRows(rows)
	if err != nil {
		f.t.Fatal(err)
	}
	return t
}

// try runs fn in a transaction of acme on db and commits it when fn returns no error.
func (f *fixture) try(db *sql.DB, fn func(tx *sql.Tx) error) error {
	t := f.tn()
	tx, err := tenant.Begin(f.ctx, db, t, nil)
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tenant.Commit(f.ctx, tx, t)
}

func (f *fixture) inTx(db *sql.DB, fn func(tx *sql.Tx) error) {
	f.t.Helper()
	if err := f.try(db, fn); err != nil {
		f.t.Fatal(err)
	}
}

// ports runs fn with the emitted ports of acme on the runtime role's pool, as the service does.
func (f *fixture) ports(fn func(Ports) error) error { return InTenant(f.ctx, f.runtime, f.tn(), fn) }

func (f *fixture) wallet(fn func(Port) (rtledger.Transfer, error)) (rtledger.Transfer, error) {
	var out rtledger.Transfer
	err := f.ports(func(p Ports) error {
		var err error
		out, err = fn(p.Wallet)
		return err
	})
	return out, err
}

func (f *fixture) mustWallet(fn func(Port) (rtledger.Transfer, error)) rtledger.Transfer {
	f.t.Helper()
	out, err := f.wallet(fn)
	if err != nil {
		f.t.Fatal(err)
	}
	return out
}

func eur(n int64) money.Money {
	m, err := money.New(n, "EUR")
	if err != nil {
		panic(err)
	}
	return m
}

func dr(account string, m money.Money) rtledger.Entry {
	return rtledger.Entry{Account: account, Side: rtledger.Debit, Amount: m}
}

func cr(account string, m money.Money) rtledger.Entry {
	return rtledger.Entry{Account: account, Side: rtledger.Credit, Amount: m}
}

func posting(key string, entries ...rtledger.Entry) rtledger.Posting {
	return rtledger.Posting{Key: key, Code: "topup", Entries: entries}
}

// count is the number of rows of the table, read by the superuser.
func (f *fixture) count(table string) int {
	f.t.Helper()
	var n int
	if err := f.super.QueryRowContext(f.ctx, "SELECT count(*) FROM "+table).Scan(&n); err != nil {
		f.t.Fatal(err)
	}
	return n
}

// rows is the text of each row of the query, read by the superuser, with the columns joined by a space.
func (f *fixture) rows(query string, args ...any) []string {
	f.t.Helper()
	rows, err := f.super.QueryContext(f.ctx, query, args...)
	if err != nil {
		f.t.Fatal(err)
	}
	defer rows.Close()
	columns, err := rows.Columns()
	if err != nil {
		f.t.Fatal(err)
	}
	var out []string
	for rows.Next() {
		values := make([]sql.NullString, len(columns))
		dest := make([]any, len(columns))
		for i := range values {
			dest[i] = &values[i]
		}
		if err := rows.Scan(dest...); err != nil {
			f.t.Fatal(err)
		}
		parts := make([]string, len(values))
		for i, v := range values {
			parts[i] = v.String
		}
		out = append(out, strings.Join(parts, " "))
	}
	if err := rows.Err(); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// sqlState is the SQLSTATE of err, or "" when err is not an error of the server.
func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// constraintOf is the constraint that err names, or "".
func constraintOf(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.ConstraintName
	}
	return ""
}

// transferRow is the stored text of a transfer and its entries, which a later call must not change.
func (f *fixture) transferRow(id string) string {
	f.t.Helper()
	row := f.rows(`SELECT kind, code, amount, currency, coalesce(pending_id::text, ''), effective_at::text, posted_at::text
 FROM transfers WHERE id = $1::uuid`, id)
	entries := f.rows(`SELECT seq, account_id, side, amount, currency FROM entries WHERE transfer_id = $1::uuid ORDER BY seq`, id)
	return strings.Join(row, "") + " | " + strings.Join(entries, "; ")
}
