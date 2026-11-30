package ledger

import (
	"database/sql"
	"slices"
	"strings"
	"testing"
)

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
			if got := f.rows(`SELECT data_type FROM information_schema.columns WHERE table_schema = 'public' AND table_name = $1 AND column_name = 'ledger_id'`, table); len(got) != 1 {
				t.Fatalf("the table %s has no ledger_id column", table)
			}
		}
		got := f.rows(`SELECT ledger_id, id, currency FROM accounts ORDER BY ledger_id, id`)
		want := []string{"loyalty is USD", "loyalty pt USD", "wallet cw EUR", "wallet fe EUR", "wallet st EUR"}
		if !slices.Equal(got, want) {
			t.Fatalf("the accounts are %v, want %v: both ledgers in the one accounts table, each row with its ledger_id", got, want)
		}
	})

	t.Run("ST-SUP-RC31-OC01-T02 An undeclared transfer code is refused by a CHECK constraint", func(t *testing.T) {
		f := newFixture(t)
		insert := func(ledgerID, code, currency string) error {
			return f.try(f.owner, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, `INSERT INTO transfers (tenant_id, ledger_id, idempotency_key, fingerprint, kind, code, amount, currency, status, effective_at)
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
 WHERE conrelid = 'public.accounts'::regclass AND contype = 'c' AND pg_get_constraintdef(oid) LIKE '%min_balance%'`)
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
				_, err := tx.ExecContext(f.ctx, `INSERT INTO accounts (tenant_id, ledger_id, id, code, normal, currency, min_balance)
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
 WHERE table_schema = 'public' AND table_name = ANY($1) ORDER BY table_name, column_name`, ledgerTables)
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
 WHERE c.conrelid = 'public.transfers'::regclass AND c.contype = 'u' GROUP BY c.oid`)
		if !slices.Equal(got, []string{"ledger_id,idempotency_key"}) {
			t.Fatalf("the UNIQUE constraints of transfers are over %v, want exactly ledger_id, idempotency_key", got)
		}
	})

	t.Run("ST-SUP-RC31-OC08-T01 The runtime role holds SELECT only on the ledger tables", func(t *testing.T) {
		f := newFixture(t)
		for _, table := range ledgerTables {
			if err := f.try(f.runtime, func(tx *sql.Tx) error {
				_, err := tx.ExecContext(f.ctx, "SELECT * FROM "+table)
				return err
			}); err != nil {
				t.Fatalf("SELECT on %s as the runtime role: %v", table, err)
			}
			for _, statement := range []string{
				"INSERT INTO " + table + " (tenant_id, ledger_id) VALUES ('acme', 'wallet')",
				"UPDATE " + table + " SET ledger_id = ledger_id",
				"DELETE FROM " + table,
				"TRUNCATE " + table,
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
			"UPDATE transfers SET amount = 7",
			"DELETE FROM transfers",
			"UPDATE entries SET amount = 7",
			"DELETE FROM entries",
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
		got := f.rows(`SELECT tablename || ' ' || tableowner FROM pg_tables WHERE schemaname = 'public' AND tablename = ANY($1) ORDER BY tablename`, ledgerTables)
		var want []string
		for _, table := range ledgerTables {
			want = append(want, table+" "+ownerRole)
		}
		if !slices.Equal(got, want) {
			t.Fatalf("the owners of the ledger tables are %v, want %v", got, want)
		}
	})
}
