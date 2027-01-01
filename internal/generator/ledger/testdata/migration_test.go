package ledger

// The fixture of the tests of the generated ledger wiring. They run in the generated package, against the PostgreSQL
// server that STEGO_TEST_POSTGRES_DSN names, a superuser URL (ST-STD-LOCAL). Each test makes a database of its own,
// owned by the owner role, applies the emitted migration there as the owner, opens the accounts of the tenant acme
// in both declared ledgers, and drops the database at the end.
//
// The roles are cluster-wide. Each run of the package gives them a random suffix of its own, so that two runs on one
// server do not share them, makes them once, and drops them in TestMain after the tests and their databases. The
// URL can also name a role with CREATEROLE and CREATEDB that is not a superuser.

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"slices"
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

var (
	roleSuffix  = randomSuffix()
	ownerRole   = "stego_ledger_owner_" + roleSuffix
	runtimeRole = "stego_ledger_runtime_" + roleSuffix
)

const (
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

// TestMain runs the tests of the package, and then drops the roles of the run.
func TestMain(m *testing.M) {
	code := m.Run()
	dropRoles()
	os.Exit(code)
}

var (
	rolesOnce sync.Once
	rolesDSN  string   // the server on which rolesOnce made the roles
	rolesMade []string // the roles that rolesOnce made
)

// randomSuffix gives 12 random hexadecimal digits, as the names of the per-test databases have.
func randomSuffix() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}

// dropRoles drops the roles that rolesOnce made. It runs after m.Run, so after each test dropped its database.
// Each drop gets 30 seconds, and a drop that fails is logged: the cleanup alone never fails the run.
func dropRoles() {
	if len(rolesMade) == 0 {
		return
	}
	base, err := pgx.ParseConfig(rolesDSN)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgtest: cleanup failed: drop the roles %s: %v\n", strings.Join(rolesMade, ", "), err)
		return
	}
	admin := stdlib.OpenDB(*base)
	defer admin.Close()
	for _, role := range rolesMade {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		if _, err := admin.ExecContext(ctx, "DROP ROLE IF EXISTS "+role); err != nil {
			fmt.Fprintf(os.Stderr, "pgtest: cleanup failed: drop the role %s: %v\n", role, err)
		}
		cancel()
	}
}

type fixture struct {
	t       *testing.T
	ctx     context.Context
	cfg     *pgx.ConnConfig
	db      string
	super   *sql.DB // the admin of the URL in the test database, which sees the rows of every tenant (seeAllTenants)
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
		rolesDSN = dsn
		for _, role := range []string{ownerRole, runtimeRole} {
			if _, err := admin.ExecContext(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s'", role, rolePassword)); err != nil {
				t.Fatalf("create the role %s: %v", role, err)
			}
			rolesMade = append(rolesMade, role)
			// A role with CREATEROLE but not SUPERUSER gets only ADMIN on a role that it makes (PostgreSQL 16 and
			// later). CREATE DATABASE ... OWNER needs SET on the owner role, and DROP DATABASE ... WITH (FORCE) and
			// the reads of the admin in the test database need the privileges of the owner, so the admin takes both
			// on each role. DROP ROLE removes the grant. For a superuser the grant changes nothing.
			if _, err := admin.ExecContext(ctx, "GRANT "+role+" TO CURRENT_USER WITH INHERIT TRUE, SET TRUE"); err != nil {
				t.Fatalf("grant the role %s to the admin: %v", role, err)
			}
		}
	})
	f := &fixture{t: t, ctx: ctx, cfg: base, db: "ledger_" + randomSuffix(), trace: &statements{}}
	if _, err := admin.ExecContext(ctx, "CREATE DATABASE "+f.db+" OWNER "+ownerRole); err != nil {
		t.Fatalf("create the database: %v", err)
	}
	// The drop gets 30 seconds of its own, and a drop that fails is logged: the cleanup alone never fails the test.
	// An admin that is not a superuser cannot terminate an autovacuum worker, so FORCE fails while one runs on the
	// database; the drop without FORCE then cancels the worker itself.
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if _, err := admin.ExecContext(ctx, "DROP DATABASE "+f.db+" WITH (FORCE)"); err != nil {
			var pgErr *pgconn.PgError
			if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
				t.Logf("pgtest: cleanup failed: drop the database %s: %v", f.db, err)
			} else if _, err := admin.ExecContext(ctx, "DROP DATABASE IF EXISTS "+f.db); err != nil {
				t.Logf("pgtest: cleanup failed: drop the database %s: %v", f.db, err)
			}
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
	setup := "CREATE SCHEMA stego;\n" + ddl + lease.LeasesTable + `;
INSERT INTO stego.leases (name) VALUES ('` + leaseName + `');
GRANT SELECT, UPDATE ON stego.leases TO ` + runtimeRole + `;`
	if _, err := f.owner.ExecContext(ctx, setup); err != nil {
		t.Fatalf("apply the emitted migration: %v", err)
	}
	f.seeAllTenants()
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

// seeAllTenants lets the admin of the URL read and write the rows of every tenant, as a superuser does. Row-level
// security does not limit a superuser, so for a superuser it does nothing. An admin that is not a superuser is
// limited by the tenant wall of each table with FORCE ROW LEVEL SECURITY, and it cannot make a role with BYPASSRLS
// (PostgreSQL 16 and later), so the owner adds one more permissive policy on each such table, for the admin only.
// The policies of the owner and runtime roles do not change.
func (f *fixture) seeAllTenants() {
	f.t.Helper()
	var admin string
	var super bool
	if err := f.super.QueryRowContext(f.ctx, `SELECT current_user, rolsuper FROM pg_roles WHERE rolname = current_user`).Scan(&admin, &super); err != nil {
		f.t.Fatalf("read the admin role: %v", err)
	}
	if super {
		return
	}
	tables := f.rows(`SELECT n.nspname || '.' || c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE c.relkind = 'r' AND c.relforcerowsecurity ORDER BY 1`)
	for _, table := range tables {
		schema, name, _ := strings.Cut(table, ".")
		statement := "CREATE POLICY fixture_admin ON " + pgx.Identifier{schema, name}.Sanitize() + " TO " +
			pgx.Identifier{admin}.Sanitize() + " USING (true) WITH CHECK (true)"
		if _, err := f.owner.ExecContext(f.ctx, statement); err != nil {
			f.t.Fatalf("let the admin read %s: %v", table, err)
		}
	}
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
	if err := f.super.QueryRowContext(f.ctx, "SELECT count(*) FROM stego."+table).Scan(&n); err != nil {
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
 FROM stego.transfers WHERE id = $1::uuid`, id)
	entries := f.rows(`SELECT seq, account_id, side, amount, currency FROM stego.entries WHERE transfer_id = $1::uuid ORDER BY seq`, id)
	return strings.Join(row, "") + " | " + strings.Join(entries, "; ")
}

// ledgerTables are the four tables that every declared ledger shares.
var ledgerTables = []string{"accounts", "balance_snapshots", "entries", "transfers"}

func TestMigration(t *testing.T) {
	t.Run("ST-SUP-RC31-OC01-T01 The migration creates the four ledger tables once, shared by every declared ledger", func(t *testing.T) {
		f := newFixture(t)
		tables := f.rows(`SELECT table_name FROM information_schema.tables WHERE table_schema NOT IN ('pg_catalog', 'information_schema')
 AND table_type = 'BASE TABLE' AND table_name <> 'leases' ORDER BY table_name`)
		if !slices.Equal(tables, ledgerTables) {
			t.Fatalf("the tables of the migration are %v, want exactly %v, with no table of a ledger of its own", tables, ledgerTables)
		}
		for _, table := range ledgerTables {
			if got := f.rows(`SELECT data_type FROM information_schema.columns WHERE table_schema = 'stego' AND table_name = $1 AND column_name = 'ledger_id'`, table); len(got) != 1 {
				t.Fatalf("the table %s has no ledger_id column", table)
			}
		}
		got := f.rows(`SELECT ledger_id, id, currency FROM stego.accounts ORDER BY ledger_id, id`)
		want := []string{"loyalty is USD", "loyalty pt USD", "wallet cw EUR", "wallet fe EUR", "wallet st EUR"}
		if !slices.Equal(got, want) {
			t.Fatalf("the accounts are %v, want %v: both ledgers in the one accounts table, each row with its ledger_id", got, want)
		}
	})

	t.Run("ST-SUP-RC31-OC01-T02 An undeclared transfer code is refused by a CHECK constraint", func(t *testing.T) {
		f := newFixture(t)
		insert := func(ledgerID, code, currency string) error {
			return f.try(f.owner, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, `INSERT INTO stego.transfers (tenant_id, ledger_id, idempotency_key, fingerprint, kind, code, amount, currency, status, effective_at)
 VALUES ($1, $2, 'k-'||$3, 'f', 'transfer', $3, 5, $4, 'posted', now())`, acme, ledgerID, code, currency)
				return err
			})
		}
		for _, c := range [][3]string{{WalletLedger, "refund", "EUR"}, {WalletLedger, "earn", "EUR"}, {LoyaltyLedger, "topup", "USD"}} {
			err := insert(c[0], c[1], c[2])
			if sqlState(err) != "23514" || constraintOf(err) != "transfers_code_declared" {
				t.Fatalf("the insert of the code %s on the ledger %s as the owner: %v, want a check violation of transfers_code_declared", c[1], c[0], err)
			}
		}
		for _, code := range []string{"topup", "purchase"} {
			p := posting("ok-"+code, dr("st", eur(5)), cr("cw", eur(5)))
			p.Code = code
			if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Post(f.ctx, p) }); err != nil {
				t.Fatalf("a transfer with the declared code %s: %v", code, err)
			}
		}
		if n := f.count("transfers"); n != 2 {
			t.Fatalf("%d transfers, want the two of the declared codes", n)
		}
	})

	t.Run("ST-SUP-RC31-OC01-T03 Each account code's declared minimum is pinned by a CHECK constraint", func(t *testing.T) {
		f := newFixture(t)
		checks := f.rows(`SELECT conname || ' ' || pg_get_constraintdef(oid) FROM pg_constraint
 WHERE conrelid = 'stego.accounts'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%min_balance%'`)
		var pinned []string
		for _, c := range checks {
			if strings.Contains(c, "customer_wallet") && strings.Contains(c, "min_balance = 0") {
				pinned = append(pinned, c)
			}
			if strings.Contains(c, "fees") || strings.Contains(c, "settlement") {
				t.Fatalf("an account code with no minimum has a CHECK constraint: %s", c)
			}
		}
		if len(pinned) != 1 {
			t.Fatalf("the CHECK constraints of accounts on min_balance are %v, want one that pins 0 for customer_wallet", checks)
		}
		open := func(id, code string, minimum any) error {
			return f.try(f.owner, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, `INSERT INTO stego.accounts (tenant_id, ledger_id, id, code, normal, currency, min_balance)
 VALUES ($1, 'wallet', $2, $3, 'credit', 'EUR', $4)`, acme, id, code, minimum)
				return err
			})
		}
		for _, minimum := range []any{int64(-100), int64(5), nil} {
			if err := open("cw-other", "customer_wallet", minimum); sqlState(err) != "23514" || !strings.Contains(constraintOf(err), "customer_wallet") {
				t.Fatalf("an account customer_wallet opened with the minimum %v: %v, want a check violation of its constraint", minimum, err)
			}
		}
		if err := open("cw-2", "customer_wallet", int64(0)); err != nil {
			t.Fatalf("an account customer_wallet with the declared minimum 0: %v", err)
		}
		if err := open("fe-2", "fees", int64(-100)); err != nil {
			t.Fatalf("an account fees, which has no declared minimum: %v", err)
		}
	})

	t.Run("ST-SUP-RC31-OC02-T01 Every money column is amount bigint with currency char(3)", func(t *testing.T) {
		f := newFixture(t)
		columns := f.rows(`SELECT table_name, column_name, data_type, coalesce(character_maximum_length::text, '') FROM information_schema.columns
 WHERE table_schema = 'stego' AND table_name = ANY($1) ORDER BY table_name, column_name`, ledgerTables)
		currencyOf := map[string]bool{}
		amounts := 0
		for _, c := range columns {
			parts := strings.Fields(c)
			table, column, typ := parts[0], parts[1], strings.Join(parts[2:], " ")
			switch {
			case strings.HasPrefix(typ, "numeric"), strings.HasPrefix(typ, "real"), strings.HasPrefix(typ, "double precision"), strings.HasPrefix(typ, "money"):
				t.Fatalf("the column %s.%s has the type %s", table, column, typ)
			case column == "amount" || column == "min_balance":
				amounts++
				if typ != "bigint" {
					t.Fatalf("the money column %s.%s is %s, want bigint", table, column, typ)
				}
			case column == "currency":
				currencyOf[table] = true
				if typ != "character 3" {
					t.Fatalf("the column %s.currency is %s, want char(3)", table, typ)
				}
			}
		}
		// balance_snapshots holds a sum of the entries of one account, in the currency of that account.
		for _, table := range []string{"accounts", "entries", "transfers"} {
			if !currencyOf[table] {
				t.Fatalf("the table %s holds money with no currency column", table)
			}
		}
		if amounts != 4 {
			t.Fatalf("%d money columns, want 4: accounts.min_balance and the amount of balance_snapshots, entries and transfers", amounts)
		}
	})

	t.Run("ST-SUP-RC31-OC06-T01 The transfers table is unique on ledger_id and idempotency_key", func(t *testing.T) {
		f := newFixture(t)
		got := f.rows(`SELECT string_agg(a.attname, ',' ORDER BY k.n) FROM pg_constraint c
 CROSS JOIN LATERAL unnest(c.conkey) WITH ORDINALITY AS k(attnum, n)
 JOIN pg_attribute a ON a.attrelid = c.conrelid AND a.attnum = k.attnum
 WHERE c.conrelid = 'stego.transfers'::regclass AND c.contype = 'u' GROUP BY c.oid`)
		if !slices.Equal(got, []string{"ledger_id,idempotency_key"}) {
			t.Fatalf("the UNIQUE constraints of transfers are over %v, want exactly ledger_id, idempotency_key", got)
		}
	})

	t.Run("ST-SUP-RC31-OC08-T01 The runtime role holds SELECT only on the ledger tables", func(t *testing.T) {
		f := newFixture(t)
		for _, table := range ledgerTables {
			if err := f.try(f.runtime, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, "SELECT * FROM stego."+table)
				return err
			}); err != nil {
				t.Fatalf("SELECT on %s as the runtime role: %v", table, err)
			}
			for _, statement := range []string{
				"INSERT INTO stego." + table + " (tenant_id, ledger_id) VALUES ('acme', 'wallet')",
				"UPDATE stego." + table + " SET ledger_id = ledger_id",
				"DELETE FROM stego." + table,
				"TRUNCATE stego." + table,
			} {
				err := f.try(f.runtime, func(tx *sql.Tx) error {
					_, err := tx.ExecContext(f.ctx, statement)
					return err
				})
				if sqlState(err) != "42501" {
					t.Fatalf("%s as the runtime role: %v, want a permission error", statement, err)
				}
			}
		}
		if n := f.count("accounts"); n != 5 {
			t.Fatalf("%d accounts after the refused statements, want the 5 of the fixture", n)
		}
	})

	t.Run("ST-SUP-RC31-OC08-T02 The trigger raises on UPDATE and DELETE also for the owner role", func(t *testing.T) {
		f := newFixture(t)
		tr := f.mustWallet(func(w Port) (rtledgerTransfer, error) {
			return w.Post(f.ctx, posting("k1", dr("st", eur(5)), cr("cw", eur(5))))
		})
		before := f.transferRow(tr.ID)
		for _, statement := range []string{
			"UPDATE stego.transfers SET amount = 7",
			"DELETE FROM stego.transfers",
			"UPDATE stego.entries SET amount = 7",
			"DELETE FROM stego.entries",
		} {
			err := f.try(f.owner, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, statement)
				return err
			})
			if err == nil || !strings.Contains(err.Error(), "rejects") {
				t.Fatalf("%s as the owner role: %v, want the error of the guard trigger", statement, err)
			}
		}
		if after := f.transferRow(tr.ID); after != before {
			t.Fatalf("the transfer is %s after the refused statements, want %s", after, before)
		}
	})

	t.Run("ST-SUP-RC31-OC08-T03 The owner role owns the ledger tables", func(t *testing.T) {
		f := newFixture(t)
		got := f.rows(`SELECT tablename || ' ' || tableowner FROM pg_tables WHERE schemaname = 'stego' AND tablename = ANY($1) ORDER BY tablename`, ledgerTables)
		var want []string
		for _, table := range ledgerTables {
			want = append(want, table+" "+ownerRole)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the owners of the ledger tables are %v, want %v", got, want)
		}
	})
}
