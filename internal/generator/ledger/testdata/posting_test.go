package ledger

import (
	"context"
	"database/sql"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	rtledger "github.com/910-software-solutions/stego/registry/runtime/ledger"
	"github.com/910-software-solutions/stego/registry/runtime/money"
)

func usd(n int64) money.Money {
	m, err := money.New(n, "USD")
	if err != nil {
		panic(err)
	}
	return m
}

// nothingWritten fails when the ledger holds a transfer or an entry.
func (f *fixture) nothingWritten(what string) {
	f.t.Helper()
	if n, m := f.count("transfers"), f.count("entries"); n != 0 || m != 0 {
		f.t.Fatalf("%s wrote %d transfers and %d entries, want none", what, n, m)
	}
}

// pend pends a transfer of n from settlement to customer_wallet through the emitted port.
func (f *fixture) pend(key string, n int64) rtledgerTransfer {
	f.t.Helper()
	return f.mustWallet(func(w Port) (rtledgerTransfer, error) {
		return w.Pend(f.ctx, posting(key, dr("st", eur(n)), cr("cw", eur(n))))
	})
}

func (f *fixture) post(key string, n int64) rtledgerTransfer {
	f.t.Helper()
	return f.mustWallet(func(w Port) (rtledgerTransfer, error) {
		return w.Post(f.ctx, posting(key, dr("st", eur(n)), cr("cw", eur(n))))
	})
}

func TestPosting(t *testing.T) {
	t.Run("ST-SUP-RC31-OC02-T02 An entry in another currency than the ledger's is refused", func(t *testing.T) {
		f := newFixture(t)
		for _, entries := range [][]rtledger.Entry{
			{dr("st", usd(500)), cr("cw", usd(500))},
			{dr("st", eur(500)), cr("cw", usd(500))},
		} {
			_, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Post(f.ctx, posting("k-usd", entries...)) })
			if !errors.Is(err, rtledger.ErrInvalid) || !strings.Contains(err.Error(), "USD") {
				t.Fatalf("a post with an entry in USD on the EUR ledger: %v, want a refusal that names USD", err)
			}
		}
		f.nothingWritten("the posts in USD")
	})

	t.Run("ST-SUP-RC31-OC03-T01 A balanced transfer posts its transfer and entries in one statement", func(t *testing.T) {
		f := newFixture(t)
		f.trace.reset()
		var tr rtledgerTransfer
		err := InTenant(f.ctx, f.traced, f.tn(), func(p Ports) error {
			var err error
			tr, err = p.Wallet.Post(f.ctx, posting("k1", dr("st", eur(500)), cr("cw", eur(500))))
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		var calls []string
		for _, s := range f.trace.list() {
			upper := strings.ToUpper(s)
			if strings.Contains(upper, "INSERT") || strings.Contains(upper, "POST_TRANSFER") {
				t.Fatalf("the port sent a statement of its own that writes: %s", s)
			}
			if strings.Contains(s, "ledger_post(") {
				calls = append(calls, s)
			}
		}
		if len(calls) != 1 {
			t.Fatalf("the port sent %d calls of ledger_post, want one: %v", len(calls), calls)
		}
		if n, m := f.count("transfers"), f.count("entries"); n != 1 || m != 2 {
			t.Fatalf("%d transfers and %d entries, want one transfer and two entries", n, m)
		}
		// Rows of one statement have one xmin and one cmin.
		got := f.rows(`SELECT DISTINCT xmin::text || '/' || cmin::text FROM (
 SELECT xmin, cmin FROM stego.transfers WHERE id = $1::uuid UNION ALL SELECT xmin, cmin FROM stego.entries WHERE transfer_id = $1::uuid) r`, tr.ID)
		if len(got) != 1 {
			t.Fatalf("the transfer and its entries have the xmin/cmin %v, want one: they are not written by one statement", got)
		}
		if tr.Status != rtledger.Posted || tr.Amount != eur(500) {
			t.Fatalf("the transfer is %s of %v, want posted, 500 EUR", tr.Status, tr.Amount)
		}
	})

	t.Run("ST-SUP-RC31-OC03-T02 An unbalanced transfer writes nothing", func(t *testing.T) {
		f := newFixture(t)
		_, err := f.wallet(func(w Port) (rtledgerTransfer, error) {
			return w.Post(f.ctx, posting("k1", dr("st", eur(500)), cr("cw", eur(499))))
		})
		if !errors.Is(err, rtledger.ErrInvalid) {
			t.Fatalf("an unbalanced post: %v, want ErrInvalid", err)
		}
		f.nothingWritten("the unbalanced post")
	})

	t.Run("ST-SUP-RC31-OC03-T03 A transfer with one entry is refused", func(t *testing.T) {
		f := newFixture(t)
		zero, _ := money.New(0, "EUR")
		for _, entries := range [][]rtledger.Entry{{cr("cw", zero)}, {cr("cw", eur(5))}} {
			_, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Post(f.ctx, posting("k1", entries...)) })
			if !errors.Is(err, rtledger.ErrInvalid) {
				t.Fatalf("a post with one entry: %v, want ErrInvalid", err)
			}
		}
		f.nothingWritten("the posts with one entry")
	})

	t.Run("ST-SUP-RC31-OC04-T01 A pending transfer is posted by a new row that names it", func(t *testing.T) {
		f := newFixture(t)
		p := f.pend("hold", 300)
		before := f.transferRow(p.ID)
		post := f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.PostPending(f.ctx, p.ID, "settle", eur(300)) })
		if post.ID == p.ID || post.PendingID != p.ID || post.Kind != rtledger.Settle {
			t.Fatalf("the post is %s of kind %s with pending_id %q, want a new row of kind post that names %s", post.ID, post.Kind, post.PendingID, p.ID)
		}
		if after := f.transferRow(p.ID); after != before {
			t.Fatalf("the pending transfer is %s after the post, want its amount and entries unchanged: %s", after, before)
		}
		if n := f.count("transfers"); n != 2 {
			t.Fatalf("%d transfers, want the pending one and its post", n)
		}
	})

	t.Run("ST-SUP-RC31-OC04-T02 A pending transfer is voided by a new row that names it", func(t *testing.T) {
		f := newFixture(t)
		p := f.pend("hold", 300)
		before := f.transferRow(p.ID)
		void := f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.Void(f.ctx, p.ID, "release") })
		if void.ID == p.ID || void.PendingID != p.ID || void.Kind != rtledger.Release {
			t.Fatalf("the void is %s of kind %s with pending_id %q, want a new row of kind void that names %s", void.ID, void.Kind, void.PendingID, p.ID)
		}
		if after := f.transferRow(p.ID); after != before {
			t.Fatalf("the pending transfer is %s after the void, want it unchanged: %s", after, before)
		}
	})

	t.Run("ST-SUP-RC31-OC04-T03 A second post or void of one pending transfer is refused", func(t *testing.T) {
		f := newFixture(t)
		p := f.pend("hold", 300)
		f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.PostPending(f.ctx, p.ID, "settle", eur(300)) })
		transfers, entries := f.count("transfers"), f.count("entries")
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.PostPending(f.ctx, p.ID, "settle-2", eur(300)) }); !errors.Is(err, rtledger.ErrAlreadyPosted) {
			t.Fatalf("a second post: %v, want ErrAlreadyPosted", err)
		}
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Void(f.ctx, p.ID, "release") }); !errors.Is(err, rtledger.ErrAlreadyPosted) {
			t.Fatalf("a void of the posted transfer: %v, want ErrAlreadyPosted", err)
		}
		if n, m := f.count("transfers"), f.count("entries"); n != transfers || m != entries {
			t.Fatalf("%d transfers and %d entries after the refused calls, want %d and %d", n, m, transfers, entries)
		}
	})

	t.Run("ST-SUP-RC31-OC05-T01 A reversal is a new transfer that names the original", func(t *testing.T) {
		f := newFixture(t)
		original := f.post("k1", 500)
		reversal := f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.Reverse(f.ctx, original.ID, "undo") })
		if reversal.ID == original.ID || reversal.Reverses != original.ID || reversal.Kind != rtledger.Reversal {
			t.Fatalf("the reversal is %s of kind %s that reverses %q, want a new transfer that names %s", reversal.ID, reversal.Kind, reversal.Reverses, original.ID)
		}
		want := []rtledger.Entry{cr("st", eur(500)), dr("cw", eur(500))}
		got := slices.Clone(reversal.Entries)
		slices.SortFunc(got, func(a, b rtledger.Entry) int { return strings.Compare(b.Account, a.Account) })
		if !slices.Equal(got, want) {
			t.Fatalf("the entries of the reversal are %v, want the opposite entries %v", got, want)
		}
		if by := f.rows(`SELECT reversed_by::text FROM stego.transfers WHERE id = $1::uuid`, original.ID); !slices.Equal(by, []string{reversal.ID}) {
			t.Fatalf("the original has reversed_by %v, want %s", by, reversal.ID)
		}
	})

	t.Run("ST-SUP-RC31-OC05-T02 A second reversal of one transfer is refused", func(t *testing.T) {
		f := newFixture(t)
		original := f.post("k1", 500)
		f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.Reverse(f.ctx, original.ID, "undo") })
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Reverse(f.ctx, original.ID, "undo-2") }); !errors.Is(err, rtledger.ErrAlreadyReversed) {
			t.Fatalf("a second reversal: %v, want ErrAlreadyReversed", err)
		}
		if n := f.count("transfers"); n != 2 {
			t.Fatalf("%d transfers, want the original and one reversal", n)
		}
	})

	t.Run("ST-SUP-RC31-OC06-T02 A retry with a used key returns the original transfer", func(t *testing.T) {
		f := newFixture(t)
		first := f.post("k1", 500)
		again := f.post("k1", 500)
		if again.ID != first.ID || again.Amount != eur(500) || !again.Replayed {
			t.Fatalf("the retry gave %s of %v (replayed %t), want the first transfer %s of 500 EUR", again.ID, again.Amount, again.Replayed, first.ID)
		}
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) {
			return w.Post(f.ctx, posting("k1", dr("st", eur(700)), cr("cw", eur(700))))
		}); !errors.Is(err, rtledger.ErrKeyReused) {
			t.Fatalf("the key k1 with another amount: %v, want ErrKeyReused", err)
		}
		if n, m := f.count("transfers"), f.count("entries"); n != 1 || m != 2 {
			t.Fatalf("%d transfers and %d entries, want only the first transfer", n, m)
		}
		// The owner function inserts with ON CONFLICT DO NOTHING RETURNING, so a race of two retries finds one row.
		if src := f.rows(`SELECT prosrc FROM pg_proc WHERE proname = 'ledger_insert'`); len(src) != 1 ||
			!strings.Contains(src[0], "ON CONFLICT (ledger_id, idempotency_key) DO NOTHING RETURNING") {
			t.Fatal("the insert of the migration's owner function does not carry ON CONFLICT DO NOTHING RETURNING")
		}
	})

	t.Run("ST-SUP-RC31-OC07-T01 A post locks the row of an account with a minimum balance", func(t *testing.T) {
		f := newFixture(t)
		release := f.lock("cw")
		done := make(chan error, 1)
		go func() {
			_, err := f.wallet(func(w Port) (rtledgerTransfer, error) {
				return w.Post(f.ctx, posting("k1", dr("st", eur(5)), cr("cw", eur(5))))
			})
			done <- err
		}()
		f.awaitLockWait()
		select {
		case err := <-done:
			t.Fatalf("the post finished while the row of customer_wallet was locked: %v", err)
		default:
		}
		release()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("the post did not finish after the lock was released")
		}
	})

	t.Run("ST-SUP-RC31-OC07-T03 A post that takes an account below its declared minimum is refused and writes nothing", func(t *testing.T) {
		f := newFixture(t)
		f.post("k0", 10)
		transfers, entries := f.count("transfers"), f.count("entries")
		_, err := f.spend("k1", 11)
		if !errors.Is(err, rtledger.ErrBelowMinimum) {
			t.Fatalf("a post of 11 out of customer_wallet with the balance 10 and the minimum 0: %v, want ErrBelowMinimum", err)
		}
		if n, m := f.count("transfers"), f.count("entries"); n != transfers || m != entries {
			t.Fatalf("the refused post wrote: %d transfers and %d entries, want %d and %d", n, m, transfers, entries)
		}
		if b := f.balance("cw"); b != 10 {
			t.Fatalf("the balance of customer_wallet is %d after the refused post, want 10", b)
		}
		// Down to the minimum itself is allowed.
		if _, err := f.spend("k2", 10); err != nil {
			t.Fatalf("a post of 10 out of customer_wallet with the balance 10 and the minimum 0: %v, want it posted", err)
		}
		if b := f.balance("cw"); b != 0 {
			t.Fatalf("the balance of customer_wallet is %d, want 0", b)
		}
	})

	t.Run("ST-SUP-RC31-OC07-T04 Concurrent posts cannot take an account below its declared minimum", func(t *testing.T) {
		f := newFixture(t)
		f.post("k0", 100)
		const posts = 8
		start := make(chan struct{})
		errs := make(chan error, posts)
		for i := range posts {
			go func() {
				<-start
				_, err := f.spend("k-race-"+string(rune('a'+i)), 30)
				errs <- err
			}()
		}
		close(start)
		posted := 0
		for range posts {
			switch err := <-errs; {
			case err == nil:
				posted++
			case !errors.Is(err, rtledger.ErrBelowMinimum):
				t.Fatalf("a concurrent post was refused with %v, want ErrBelowMinimum", err)
			}
		}
		if posted != 3 {
			t.Fatalf("%d of %d concurrent posts of 30 out of the balance 100 posted, want 3", posted, posts)
		}
		if b := f.balance("cw"); b != 10 {
			t.Fatalf("the balance of customer_wallet is %d after the race, want 10", b)
		}
		if n := f.count("transfers"); n != 1+posted {
			t.Fatalf("%d transfers after the race, want %d", n, 1+posted)
		}
	})

	t.Run("ST-SUP-RC31-OC07-T02 A post does not lock a hot account or an account without a limit", func(t *testing.T) {
		f := newFixture(t)
		release := f.lock("st", "fe")
		defer release()
		ctx, cancel := context.WithTimeout(f.ctx, 10*time.Second)
		defer cancel()
		err := InTenant(ctx, f.runtime, f.tn(), func(p Ports) error {
			_, err := p.Wallet.Post(ctx, posting("k1", dr("st", eur(5)), cr("fe", eur(5))))
			return err
		})
		if err != nil {
			t.Fatalf("the post between settlement and fees while both rows are locked: %v, want it to finish without a wait", err)
		}
	})
}

// balance is the balance of the account of the wallet ledger, read through the emitted port.
func (f *fixture) balance(account string) int64 {
	f.t.Helper()
	var out int64
	if err := f.ports(func(p Ports) error {
		m, err := p.Wallet.Balance(f.ctx, account)
		out = m.Amount()
		return err
	}); err != nil {
		f.t.Fatal(err)
	}
	return out
}

// spend posts n from customer_wallet to fees through the emitted port.
func (f *fixture) spend(key string, n int64) (rtledgerTransfer, error) {
	return f.wallet(func(w Port) (rtledgerTransfer, error) {
		return w.Post(f.ctx, rtledger.Posting{Key: key, Code: "purchase", Entries: []rtledger.Entry{dr("cw", eur(n)), cr("fe", eur(n))}})
	})
}

// lock holds a FOR UPDATE lock on the account rows ids in a second session, an owner transaction of acme, until the
// returned function releases it.
func (f *fixture) lock(ids ...string) func() {
	f.t.Helper()
	conn, err := f.owner.Conn(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	tx, err := conn.BeginTx(f.ctx, nil)
	if err != nil {
		f.t.Fatal(err)
	}
	if _, err := tx.ExecContext(f.ctx, `SELECT set_config('app.tenant', $1, true)`, acme); err != nil {
		f.t.Fatal(err)
	}
	var n int
	if err := tx.QueryRowContext(f.ctx, `SELECT count(*) FROM (SELECT id FROM stego.accounts WHERE id = ANY($1) FOR UPDATE) l`, ids).Scan(&n); err != nil || n != len(ids) {
		f.t.Fatalf("lock the accounts %v: %d rows, %v", ids, n, err)
	}
	var once bool
	release := func() {
		if !once {
			once = true
			_ = tx.Rollback()
			_ = conn.Close()
		}
	}
	f.t.Cleanup(release)
	return release
}

// awaitLockWait waits until a session of the runtime role waits for a lock.
func (f *fixture) awaitLockWait() {
	f.t.Helper()
	deadline := time.Now().Add(30 * time.Second)
	for {
		var waiting int
		if err := f.super.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_stat_activity WHERE datname = $1 AND usename = $2
 AND wait_event_type = 'Lock'`, f.db, runtimeRole).Scan(&waiting); err != nil {
			f.t.Fatal(err)
		}
		if waiting > 0 {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatal("no session of the runtime role waits for a lock after 30s")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// awaitOthers waits until no transaction of another database of the server, such as one of a test of another
// package or job, that began before now is still running. A hand-written snapshot takes its through_xid from the
// oldest running transaction of the whole server (pg_snapshot_xmin), so such a transaction would put the entries
// of this test above the snapshot; the transactions of the test's own database are left as the test makes them.
// It is the wait of awaitOthers in registry/runtime/ledger/transfer_test.go, called before each hand-written
// snapshot row.
func (f *fixture) awaitOthers() {
	f.t.Helper()
	var next int64
	if err := f.super.QueryRowContext(f.ctx, `SELECT pg_catalog.pg_current_xact_id()::text::bigint & 4294967295`).Scan(&next); err != nil {
		f.t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	for {
		var older int
		if err := f.super.QueryRowContext(f.ctx, `SELECT count(*) FROM pg_catalog.pg_stat_activity
 WHERE datname IS DISTINCT FROM $1 AND backend_xid IS NOT NULL AND backend_xid::text::bigint < $2`, f.db, next).Scan(&older); err != nil {
			f.t.Fatal(err)
		}
		if older == 0 {
			return
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("%d transactions of other databases began before the snapshot and still run after a minute", older)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestAppendOnlyLedger(t *testing.T) {
	t.Run("ST-STD-TXN-R13-T01 A transfer and its entries go in one balanced statement, posted rows never change, and a balance starts at the latest snapshot", func(t *testing.T) {
		f := newFixture(t)
		ledgers := f.rows(`SELECT DISTINCT ledger_id FROM stego.accounts WHERE id = 'cw'`)
		if len(ledgers) != 1 {
			t.Fatalf("the account cw is in the ledgers %v, want one", ledgers)
		}
		ledgerID := ledgers[0]

		// One statement that rejects an unbalanced set: the owner function itself refuses a set whose debits and
		// credits differ, called straight as the runtime role, and writes nothing; a balanced transfer and its
		// entries have one xmin and one cmin, so one statement wrote them.
		err := f.try(f.runtime, func(tx *sql.Tx) error {
			_, err := tx.ExecContext(f.ctx, `SELECT * FROM stego.ledger_post($1, $2, 'k-raw', 'topup',
 '[{"account": "st", "side": "debit", "amount": 500}, {"account": "cw", "side": "credit", "amount": 499}]'::jsonb, now())`, acme, ledgerID)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "does not balance") {
			t.Fatalf("an unbalanced set sent straight to ledger_post: %v, want the refusal of the statement", err)
		}
		f.nothingWritten("the unbalanced set")
		original := f.post("k1", 500)
		if got := f.rows(`SELECT DISTINCT xmin::text || '/' || cmin::text FROM (
 SELECT xmin, cmin FROM stego.transfers WHERE id = $1::uuid UNION ALL SELECT xmin, cmin FROM stego.entries WHERE transfer_id = $1::uuid) r`, original.ID); len(got) != 1 {
			t.Fatalf("the transfer and its entries have the xmin/cmin %v, want one statement", got)
		}

		// Posted rows never change: UPDATE and DELETE of a transfer or an entry are refused, also for the owner role.
		before := f.transferRow(original.ID)
		for _, statement := range []string{"UPDATE stego.transfers SET amount = 7", "DELETE FROM stego.transfers", "UPDATE stego.entries SET amount = 7", "DELETE FROM stego.entries"} {
			if err := f.try(f.owner, func(tx *sql.Tx) error { _, err := tx.ExecContext(f.ctx, statement); return err }); err == nil || !strings.Contains(err.Error(), "rejects") {
				t.Fatalf("%s as the owner role: %v, want the refusal of the guard trigger", statement, err)
			}
		}
		// A correction is a new transfer that names the one it reverses; the original keeps its amount and entries.
		reversal := f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.Reverse(f.ctx, original.ID, "undo") })
		if reversal.ID == original.ID || reversal.Reverses != original.ID {
			t.Fatalf("the correction is %s that reverses %q, want a new transfer that names %s", reversal.ID, reversal.Reverses, original.ID)
		}
		if after := f.transferRow(original.ID); after != before {
			t.Fatalf("the original is %s after its correction, want %s", after, before)
		}

		// A pending transfer is posted or voided by a new row, and only once.
		pending := f.pend("hold", 300)
		pendingRow := f.transferRow(pending.ID)
		settle := f.mustWallet(func(w Port) (rtledgerTransfer, error) { return w.PostPending(f.ctx, pending.ID, "settle", eur(300)) })
		if settle.ID == pending.ID || settle.PendingID != pending.ID {
			t.Fatalf("the post is %s with pending_id %q, want a new row that names %s", settle.ID, settle.PendingID, pending.ID)
		}
		if f.transferRow(pending.ID) != pendingRow {
			t.Fatalf("the pending transfer changed its amount or entries when it was posted")
		}
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.Void(f.ctx, pending.ID, "release") }); !errors.Is(err, rtledger.ErrAlreadyPosted) {
			t.Fatalf("a void after the post: %v, want ErrAlreadyPosted", err)
		}
		if _, err := f.wallet(func(w Port) (rtledgerTransfer, error) { return w.PostPending(f.ctx, pending.ID, "settle-2", eur(300)) }); !errors.Is(err, rtledger.ErrAlreadyPosted) {
			t.Fatalf("a second post: %v, want ErrAlreadyPosted", err)
		}

		// A balance is the latest snapshot plus the entries posted after it. cw holds 500 - 500 + 300 = 300. A
		// snapshot of 1000 through the current transaction ID, which the superuser writes as fake data, makes
		// the balance 1000: the entries before it no longer count. A post of 5 after it makes 1005.
		if got := f.balance("cw"); got != 300 {
			t.Fatalf("the balance of cw is %d, want 300", got)
		}
		f.awaitOthers()
		if _, err := f.super.ExecContext(f.ctx, `INSERT INTO stego.balance_snapshots (tenant_id, ledger_id, account_id, through_xid, amount, entry_count, fence_token)
 VALUES ($1, $2, 'cw', pg_snapshot_xmin(pg_current_snapshot()), 1000, 4, 1)`, acme, ledgerID); err != nil {
			t.Fatal(err)
		}
		if got := f.balance("cw"); got != 1000 {
			t.Fatalf("the balance of cw after a snapshot of 1000 is %d, want 1000: it does not start at the snapshot", got)
		}
		f.post("k2", 5)
		if got := f.balance("cw"); got != 1005 {
			t.Fatalf("the balance of cw after a post of 5 is %d, want 1005: it does not add the entries after the snapshot", got)
		}
	})
}
