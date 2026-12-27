package idempotency

import (
	"context"
	"database/sql"
	"net/http"
	"testing"
	"time"
)

func TestAnswerRows(t *testing.T) {
	ctx := context.Background()

	t.Run("ST-SUP-RP07-LC14-T11 The purge removes the entries of each key that it removes, and no other entry", func(t *testing.T) {
		db, _ := testDB(t)
		now := time.Now()
		insertExpiring(t, db, "old", 30, now.Add(-time.Minute))
		insertExpiring(t, db, "live", 5, now.Add(time.Hour))
		if _, err := db.ExecContext(ctx, `INSERT INTO idempotency_rows (tenant_id, resource_type, row_id, principal_id, key, expires_at)
SELECT tenant_id, 'customer', 'c' || i, principal_id, key, expires_at FROM idempotency_keys, generate_series(1, 3) AS i`); err != nil {
			t.Fatal(err)
		}
		n, err := Purge(ctx, db, PurgeOptions{Schema: testSchema(t, db), Batch: 20, Sleep: func(context.Context, time.Duration) error { return nil }})
		if err != nil || n != 30 {
			t.Fatalf("Purge = %d, %v; want the 30 keys, not their entries", n, err)
		}
		if old, live := countRows(t, db, `SELECT count(*) FROM idempotency_rows WHERE key LIKE 'old%'`),
			countRows(t, db, `SELECT count(*) FROM idempotency_rows WHERE key LIKE 'live%'`); old != 0 || live != 15 {
			t.Fatalf("%d entries of purged keys and %d of live ones are left, want 0 and 15", old, live)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T12 The table of rows is tenant-owned: a role sees, writes and deletes only the entries of its tenant, and changes none", func(t *testing.T) {
		db, admin := testDB(t)
		schema := testSchema(t, db)
		role, login := loginRole(t, admin, schema, "rows_rt")
		if _, err := db.ExecContext(ctx, `GRANT USAGE ON SCHEMA `+schema+` TO `+role+`; GRANT SELECT, INSERT, DELETE ON idempotency_rows TO `+role); err != nil {
			t.Fatal(err)
		}
		const insert = `INSERT INTO idempotency_rows (tenant_id, resource_type, row_id, principal_id, key, expires_at) VALUES ($1, 'customer', 'c1', 'p1', 'k1', now())`
		for _, tenant := range []string{"t1", "t2"} {
			if _, err := inTenant(ctx, login, tenant, insert, tenant); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := inTenant(ctx, login, "t1", insert, "t3"); pgCode(err) != "42501" {
			t.Errorf("an insert for another tenant gave %v, want the refusal of the policy", err)
		}
		if n := countIn(t, login, "t1", `SELECT count(*) FROM idempotency_rows`); n != 1 {
			t.Errorf("t1 sees %d entries, want 1", n)
		}
		if n, err := inTenant(ctx, login, "t1", `DELETE FROM idempotency_rows`); err != nil || n != 1 {
			t.Errorf("t1 deleted %d entries, %v; want its 1", n, err)
		}
		if _, err := inTenant(ctx, login, "t2", `UPDATE idempotency_rows SET row_id = 'c2'`); pgCode(err) != "42501" {
			t.Errorf("an update gave %v, want no privilege", err)
		}
		if n := countIn(t, login, "t2", `SELECT count(*) FROM idempotency_rows`); n != 1 {
			t.Errorf("t2 sees %d entries after the delete of t1, want 1", n)
		}
	})

	t.Run("ST-SUP-RP07-LC14-T13 CloseAnswers closes more answers than one statement takes, seals each at its own place, and refuses an answer that is not a 410", func(t *testing.T) {
		db, _ := testDB(t)
		schema := testSchema(t, db)
		ring := throwawayRing(t, "1")
		const n = 2*closeBatch + 1
		insertExpiring(t, db, "k", n, time.Now().Add(time.Hour))
		if _, err := db.ExecContext(ctx, `INSERT INTO idempotency_rows (tenant_id, resource_type, row_id, principal_id, key, expires_at)
SELECT tenant_id, 'customer', 'c1', principal_id, key, expires_at FROM idempotency_keys`); err != nil {
			t.Fatal(err)
		}
		gone := Response{Status: http.StatusGone, Header: http.Header{"X": {"1"}}, Body: []byte("closed")}
		err := inTx(ctx, db, func(tx *sql.Tx) error {
			if err := LockErasures(ctx, tx, "t1", schema, true); err != nil {
				return err
			}
			closed, err := CloseAnswers(ctx, tx, Erasure{Tenant: "t1", Rows: []RowEntry{{ResourceType: "customer", RowID: "c1"}}, Answer: gone,
				Sealer: ringSealer{ring}, Schema: schema})
			if err == nil && closed != n {
				t.Errorf("CloseAnswers closed %d answers, want %d", closed, n)
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		if left := countRows(t, db, `SELECT count(*) FROM idempotency_keys WHERE response_code <> 410`); left != 0 || countRows(t, db, `SELECT count(*) FROM idempotency_rows`) != 0 {
			t.Errorf("%d answers are open, or entries are left", left)
		}
		var header, body []byte
		if err := db.QueryRowContext(ctx, `SELECT response_headers, response_body FROM idempotency_keys WHERE key = 'k7'`).Scan(&header, &body); err != nil {
			t.Fatal(err)
		}
		for key, opens := range map[string]bool{"k7": true, "k8": false} {
			_, plain, err := Request{Tenant: "t1", Principal: "p1", Key: key, Sealer: ringSealer{ring}}.openAnswer(header, body)
			if (err == nil && string(plain) == "closed") != opens {
				t.Errorf("the closed answer of k7 at the place of %s: %q, %v", key, plain, err)
			}
		}
		for _, bad := range []Erasure{{Rows: []RowEntry{{ResourceType: "a"}}, Answer: gone}, {Tenant: "t1", Answer: Response{Status: 200}}, {Tenant: "t1", Answer: gone, Schema: "a b"}} {
			if _, err := CloseAnswers(ctx, nil, bad); err == nil {
				t.Errorf("CloseAnswers took %+v", bad)
			}
		}
	})
}

// inTx runs do in one transaction of db.
func inTx(ctx context.Context, db *sql.DB, do func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := do(tx); err != nil {
		return err
	}
	return tx.Commit()
}
