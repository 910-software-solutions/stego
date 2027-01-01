package idempotency

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
)

func TestGuestAnswers(t *testing.T) {
	ctx := context.Background()
	t.Run("ST-SUP-RP07-LC14-T17 The role that ends the shares of deleted rows closes the stored answers of a guest of its tenant, reads no answer, and closes none of a member", func(t *testing.T) {
		db, admin := testDB(t)
		schema := testSchema(t, db)
		role, worker := loginRole(t, admin, schema, "guest_worker")
		text, err := GuestAnswersMigration(schema, testRuntimeRole, role, true)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `GRANT USAGE ON SCHEMA `+schema+` TO `+role+";\n"+text+text); err != nil {
			t.Fatal(err)
		}
		for _, k := range [][3]string{{"t1", "guest:g", "k1"}, {"t1", "guest:g", "k2"}, {"t1", "guest:h", "k1"}, {"t1", "user:g", "k1"}, {"t2", "guest:g", "k1"}} {
			if err := insertKey(ctx, db, k[0], k[1], k[2], "completed"); err != nil {
				t.Fatal(err)
			}
		}
		if err := insertKey(ctx, db, "t1", "guest:g", "runs", "in_progress"); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, `INSERT INTO idempotency_rows (tenant_id, resource_type, row_id, principal_id, key, expires_at)
SELECT tenant_id, 'customer', 'c', principal_id, key, expires_at FROM idempotency_keys`); err != nil {
			t.Fatal(err)
		}
		closes := func(tenant string, guests ...string) (n int64, err error) {
			err = inTx(ctx, worker, func(tx *sql.Tx) error {
				if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('app.tenant', 't1', true)"); err != nil {
					return err
				}
				if err := LockErasures(ctx, tx, tenant, schema, true); err != nil {
					return err
				}
				n, err = CloseAnswers(ctx, tx, Erasure{Tenant: tenant, Guests: guests, Schema: schema, Answer: Response{Status: http.StatusGone, Body: []byte("closed")}})
				return err
			})
			return n, err
		}
		if n, err := closes("t1", "guest:g"); err != nil || n != 2 {
			t.Fatalf("CloseAnswers = %d, %v; want the two answers of the guest", n, err)
		}
		const closed = `tenant_id = 't1' AND principal_id = 'guest:g' AND status = 'completed'`
		if n := countRows(t, db, `SELECT count(*) FROM idempotency_keys WHERE response_code = 410 AND response_body = 'closed' AND `+closed); n != 2 {
			t.Errorf("%d answers of the guest are closed, want 2", n)
		}
		if n := countRows(t, db, `SELECT count(*) FROM idempotency_keys WHERE response_code = 410 AND NOT (`+closed+`)`); n != 0 {
			t.Errorf("%d answers of others are closed, want none", n)
		}
		if n := countRows(t, db, `SELECT count(*) FROM idempotency_rows`); n != 4 {
			t.Errorf("%d entries are left, want the 4 of the other keys", n)
		}
		for name, refused := range map[string]func() error{
			"a member":                func() error { _, err := closes("t1", "user:g"); return err },
			"a member beside a guest": func() error { _, err := closes("t1", "guest:g", "user:g"); return err },
			"another tenant":          func() error { _, err := closes("t2", "guest:g"); return err },
			"a member by the second function": func() error {
				_, err := inTenant(ctx, worker, "t1", `SELECT `+guestCloseFunction+`('t1', '{user:g}', '{k1}', '{x}', '{x}')`)
				return err
			},
			"no name by the second function": func() error {
				_, err := inTenant(ctx, worker, "t1", `SELECT `+guestCloseFunction+`('t1', ARRAY[NULL::text], '{k1}', '{x}', '{x}')`)
				return err
			},
			"a tenant by the second function": func() error {
				_, err := inTenant(ctx, worker, "t1", `SELECT `+guestCloseFunction+`('t2', '{guest:g}', '{k1}', '{x}', '{x}')`)
				return err
			},
		} {
			if err := refused(); pgCode(err) != "P0001" {
				t.Errorf("the close of %s gave %v, want the refusal of the function", name, err)
			}
		}
		for _, statement := range []string{`SELECT response_body FROM idempotency_keys`, `SELECT key FROM idempotency_keys`, `UPDATE idempotency_keys SET response_body = NULL`,
			`DELETE FROM idempotency_keys`, `SELECT row_id FROM idempotency_rows`, `DELETE FROM idempotency_rows`} {
			if _, err := inTenant(ctx, worker, "t1", statement); pgCode(err) != "42501" {
				t.Errorf("%s gave %v, want no privilege", statement, err)
			}
		}
		// The next release has no row that the role deletes and that can be shared.
		if text, err = GuestAnswersMigration(schema, testRuntimeRole, role, false); err != nil {
			t.Fatal(err)
		}
		if _, err := db.ExecContext(ctx, text); err != nil {
			t.Fatal(err)
		}
		if _, err := closes("t1", "guest:h"); pgCode(err) != "42501" {
			t.Errorf("the close after the grant went gave %v, want no privilege", err)
		}
	})
}
