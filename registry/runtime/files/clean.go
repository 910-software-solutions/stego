package files

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// CleanBatch is the most uploads that one transaction of the cleaning removes, StagedFor how long an upload with no new
// piece stays, and ResumableFor how long one stays that its client can continue (ST-SUP-RP31-LC02).
const (
	CleanBatch   = 40
	StagedFor    = time.Hour
	ResumableFor = 24 * time.Hour
)

// Clean removes the uploads of each tenant of the tenant list of schema, a retired one too, that got no new piece for
// StagedFor, or for ResumableFor when its client can continue it, in transactions of at most CleanBatch files, and gives how many it removed. The controller runs it under
// its lease. db is a pool that pgconn.Open returned.
func Clean(ctx context.Context, db *sql.DB, schema string) (int64, error) {
	tenants, err := tenant.ListAll(ctx, db, schema)
	if err != nil {
		return 0, err
	}
	var total int64
	var failed []error
	for _, t := range tenants {
		for {
			var n int64
			err := tenant.Each(ctx, db, []tenant.Tenant{t}, func(ctx context.Context, tx tenant.Querier, t tenant.Tenant) error {
				var err error
				n, err = clean(ctx, tx, t.ID())
				return err
			})
			if err != nil {
				failed = append(failed, err)
				break
			}
			total += n
			if n < CleanBatch {
				break
			}
		}
		if ctx.Err() != nil {
			break
		}
	}
	return total, errors.Join(failed...)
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
