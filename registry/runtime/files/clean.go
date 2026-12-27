package files

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// CleanBatch is the most files that one transaction of the cleaning removes, cleanRows the most rows that one statement
// of it looks for, StagedFor how long an upload with no new
// piece stays, and ResumableFor how long one stays that its client can continue (ST-SUP-RP31-LC02).
const (
	CleanBatch   = 40
	cleanRows    = 1000
	StagedFor    = time.Hour
	ResumableFor = 24 * time.Hour
)

// Entity is an entity with a file field: its permanent ID in the declaration, which the records of its files hold, and
// the table of the schema public that holds its rows, by their tenant_id and id.
type Entity struct{ ID, Table string }

// Leave queues the removal of objects in the transaction that removes their records, as filesoutbox.Leave does.
type Leave func(ctx context.Context, tx *sql.Tx, objects []Object) error

// Clean removes files of each tenant of the tenant list of schema, a retired one too, in transactions of at most
// CleanBatch files, and gives how many it removed: the uploads that got no new piece for StagedFor, or for ResumableFor
// when the client can continue one, and the files of the entities whose row is gone. A row and its file commit together
// and go together, but a pod of a release that does not know the file field, such as during the rollout that adds it,
// deletes only the row. Such a file can be in a store outside the database too: its record and its key go in the
// transaction in which leave queues the removal of its object. With no leave, such as in a service with no object
// storage, it stays. The controller runs Clean under its lease. db is a pool that pgconn.Open returned.
func Clean(ctx context.Context, db *sql.DB, schema string, leave Leave, entities ...Entity) (int64, error) {
	tenants, err := tenant.ListAll(ctx, db, schema)
	if err != nil {
		return 0, err
	}
	var total int64
	var failed []error
	for _, t := range tenants {
		// steps runs step, which gives how many files it removed and whether more can be left, until none is left.
		steps := func(step func(tx *sql.Tx) (n int64, more bool, err error)) {
			for more := true; more && ctx.Err() == nil; {
				var n int64
				if err := inTenant(ctx, db, t, func(tx *sql.Tx) (err error) {
					n, more, err = step(tx)
					return err
				}); err != nil {
					failed = append(failed, &tenant.EachError{Failures: []tenant.Failure{{Tenant: t, Err: err}}})
					return
				}
				total += n
			}
		}
		steps(func(tx *sql.Tx) (int64, bool, error) {
			n, err := clean(ctx, tx, t.ID())
			return n, n == CleanBatch, err
		})
		for _, e := range entities {
			after := ""
			steps(func(tx *sql.Tx) (int64, bool, error) {
				n, last, err := e.clean(ctx, tx, t.ID(), after, leave)
				if n < CleanBatch {
					after = last
				}
				return n, last != "", err
			})
		}
		if err := ctx.Err(); err != nil {
			failed = append(failed, err)
			break
		}
	}
	return total, errors.Join(failed...)
}

// clean removes at most CleanBatch files whose row is gone, of the next cleanRows rows of the entity with a file after
// the row after, in the order of the row IDs, and gives the last of these rows, or none at the end. A file that another
// transaction holds stays for the next run, and so does one with bytes in a store outside the database when leave is
// nil.
func (e Entity) clean(ctx context.Context, tx *sql.Tx, tenantID, after string, leave Leave) (n int64, last string, err error) {
	var found []byte
	err = tx.QueryRowContext(ctx, `WITH step AS (
	SELECT DISTINCT row_id FROM stego_files.files
	WHERE tenant_id = $1 AND entity_id = $2 AND state <> 'staged' AND row_id > $3 ORDER BY row_id LIMIT $4
), alone AS (
	SELECT s.row_id FROM step AS s WHERE NOT EXISTS (SELECT 1 FROM public.`+manifest.QuoteIdent(e.Table)+` AS r WHERE r.tenant_id = $1 AND r.id = s.row_id::uuid)
), old AS (
	SELECT f.id FROM stego_files.files AS f JOIN alone AS a ON a.row_id = f.row_id
	WHERE f.tenant_id = $1 AND f.entity_id = $2 AND f.state <> 'staged' AND ($6 OR f.store = 'database' AND f.next_store IS NULL)
	LIMIT $5 FOR UPDATE OF f SKIP LOCKED
)
SELECT coalesce((SELECT row_id FROM step ORDER BY row_id DESC LIMIT 1), ''), (SELECT coalesce(pg_catalog.jsonb_agg(id), '[]') FROM old)`,
		tenantID, e.ID, after, cleanRows, CleanBatch, leave != nil).Scan(&last, &found)
	if err != nil {
		return 0, "", err
	}
	var ids []string
	if err := json.Unmarshal(found, &ids); err != nil {
		return 0, "", err
	}
	gone, err := Delete(ctx, tx, tenantID, ids)
	if err != nil {
		return 0, "", err
	}
	if len(gone.Outside) > 0 {
		if err := leave(ctx, tx, gone.Outside); err != nil {
			return 0, "", err
		}
	}
	return int64(len(ids)), last, Release(ctx, tx, tenantID, gone.Bytes)
}

// inTenant runs do in a transaction of the tenant, which it commits when do gives no error.
func inTenant(ctx context.Context, db *sql.DB, t tenant.Tenant, do func(tx *sql.Tx) error) error {
	tx, err := tenant.Begin(ctx, db, t, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := do(tx); err != nil {
		return err
	}
	return tenant.Commit(ctx, tx, t)
}

// clean removes at most CleanBatch old uploads of one tenant in its transaction. It passes over an upload whose record
// another transaction holds, such as one that gets a piece or ends now.
func clean(ctx context.Context, tx Tx, tenantID string) (int64, error) {
	var n, freed int64
	err := tx.QueryRowContext(ctx, `WITH old AS (
	SELECT id FROM stego_files.files
	WHERE tenant_id = $1 AND state = 'staged' AND touched_at < pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => CASE WHEN resumable THEN $4::double precision ELSE $2::double precision END)
	ORDER BY touched_at LIMIT $3 FOR UPDATE SKIP LOCKED
), gone AS (
	DELETE FROM stego_files.files AS f USING old WHERE f.tenant_id = $1 AND f.id = old.id RETURNING f.bytes
), pieces AS (
	DELETE FROM stego_files.chunks AS c USING old WHERE c.tenant_id = $1 AND c.file_id = old.id
)
SELECT pg_catalog.count(*), coalesce(pg_catalog.sum(bytes), 0)::bigint FROM gone`, tenantID, StagedFor.Seconds(), CleanBatch, ResumableFor.Seconds()).Scan(&n, &freed)
	if err != nil {
		return 0, err
	}
	return n, Release(ctx, tx, tenantID, freed)
}
