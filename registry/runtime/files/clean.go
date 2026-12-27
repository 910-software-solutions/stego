package files

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// CleanBatch is the most files that one transaction of the cleaning removes, cleanRows the most rows that one statement
// of it looks for, StagedFor how long an upload with no new piece stays, and ResumableFor how long one stays that its
// client can continue (ST-SUP-RP31-LC02). RowGoneFor is how long a file stays whose row is gone, when the deployment sets
// no other time, which is at most MaxRowGoneFor.
const (
	CleanBatch   = 40
	cleanRows    = 1000
	StagedFor    = time.Hour
	ResumableFor = 24 * time.Hour

	RowGoneFor    = 24 * time.Hour
	MaxRowGoneFor = 30 * 24 * time.Hour
)

// Entity is an entity with a file field: its permanent ID in the declaration, which the records of its files hold, and
// the table of the schema public that holds its rows, by their tenant_id and id.
type Entity struct{ ID, Table string }

// Leave queues the removal of objects in the transaction that removes their records, as filesoutbox.Leave does.
type Leave func(ctx context.Context, tx *sql.Tx, objects []Object) error

// Cleaning is what Clean needs beside the database.
type Cleaning struct {
	// Leave queues the removal of objects. With nil, such as in a service with no object storage, a file in a store outside
	// the database stays.
	Leave Leave
	// RowGone is how long a file whose row is gone stays from the first run that saw it so.
	RowGone time.Duration
	// Guard stops the removal of the files whose row is gone when the database hides rows, or when too many would go.
	Guard Guard
	// Stopped, when set, gets the reason of Guard for each entity whose files it kept, and Clean then gives no error for it.
	Stopped func(*StoppedError)
}

// Clean removes files of each tenant of the tenant list of schema, a retired one too, in transactions of at most
// CleanBatch files, and gives how many it removed: the uploads that got no new piece for StagedFor, or for ResumableFor
// when the client can continue one, and the files of the entities whose row is gone. A row and its file commit together
// and go together, but a pod of a release that does not know the file field, such as during the rollout that adds it,
// deletes only the row. A row can also seem to be gone by a mistake of an operator, such as a policy of its table that was
// dropped. So the file of such a row stays for c.RowGone, and for good when a run sees the row again. A delete of a row in
// this release does not wait: it removes the files of the row itself. Clean first looks at the rows of each tenant and then
// removes, so that c.Guard can stop it for an entity: then no file of the entity goes, and the error holds a *StoppedError. A file in a store outside the database goes in the
// same way: its record and its key go in the transaction in which c.Leave queues the removal of its object. The
// controller runs Clean under its lease. db is a pool that pgconn.Open returned.
func Clean(ctx context.Context, db *sql.DB, schema string, c Cleaning, entities ...Entity) (int64, error) {
	tenants, err := tenant.ListAll(ctx, db, schema)
	if err != nil {
		return 0, err
	}
	var total int64
	var failed []error
	each := func(t tenant.Tenant, step func(tx *sql.Tx) (more bool, err error)) {
		for more := true; more && ctx.Err() == nil; {
			if err := inTenant(ctx, db, t, func(tx *sql.Tx) (err error) {
				more, err = step(tx)
				return err
			}); err != nil {
				failed = append(failed, &tenant.EachError{Failures: []tenant.Failure{{Tenant: t, Err: err}}})
				return
			}
		}
	}
	// found are, for each entity, its files, those of them that would go, and the tenants of these.
	found := make([]struct {
		all, old int64
		in       []tenant.Tenant
	}, len(entities))
	for _, t := range tenants {
		each(t, func(tx *sql.Tx) (bool, error) {
			n, err := clean(ctx, tx, t.ID(), c.Leave)
			total += n
			return n == CleanBatch, err
		})
		for i, e := range entities {
			after, before := "", found[i].old
			each(t, func(tx *sql.Tx) (bool, error) {
				all, old, last, err := e.look(ctx, tx, t.ID(), after, c)
				found[i].all, found[i].old, after = found[i].all+all, found[i].old+old, last
				return last != "", err
			})
			if found[i].old > before {
				found[i].in = append(found[i].in, t)
			}
		}
	}
	for i, e := range entities {
		if err := ctx.Err(); err != nil {
			break
		}
		if err := c.Guard.allow(ctx, "files of "+e.ID+" have no row", found[i].old, found[i].all); err != nil {
			if stopped := (*StoppedError)(nil); c.Stopped != nil && errors.As(err, &stopped) {
				c.Stopped(stopped)
			} else {
				failed = append(failed, err)
			}
			continue
		}
		for _, t := range found[i].in {
			after := ""
			each(t, func(tx *sql.Tx) (bool, error) {
				n, last, err := e.clean(ctx, tx, t.ID(), after, c)
				if n < CleanBatch {
					after = last
				}
				total += n
				return last != "", err
			})
		}
	}
	return total, errors.Join(append(failed, ctx.Err())...)
}

// look writes when it saw the row of a file gone for the first time, for the next cleanRows rows of the entity with a file
// after the row after, in the order of the row IDs, and takes this back for a row that is there. It gives the files of
// these rows, those of them that clean would remove, and the last of the rows, or none at the end.
func (e Entity) look(ctx context.Context, tx *sql.Tx, tenantID, after string, c Cleaning) (all, old int64, last string, err error) {
	var seen int64
	if err = tx.QueryRowContext(ctx, `WITH step AS (
	SELECT DISTINCT row_id FROM stego_files.files
	WHERE tenant_id = $1 AND entity_id = $2 AND state <> 'staged' AND row_id > $3 ORDER BY row_id LIMIT $4
), look AS (
	SELECT s.row_id, NOT EXISTS (SELECT 1 FROM public.`+manifest.QuoteIdent(e.Table)+` AS r WHERE r.tenant_id = $1 AND r.id = s.row_id::uuid) AS gone FROM step AS s
), found AS (
	SELECT f.id, l.gone, f.row_gone_at, ($5 OR f.store = 'database' AND f.next_store IS NULL) AS goes FROM stego_files.files AS f JOIN look AS l ON l.row_id = f.row_id
	WHERE f.tenant_id = $1 AND f.entity_id = $2 AND f.state <> 'staged'
), changed AS (
	SELECT f.id, n.gone FROM stego_files.files AS f JOIN found AS n ON n.id = f.id
	WHERE f.tenant_id = $1 AND n.gone = (f.row_gone_at IS NULL) FOR UPDATE OF f SKIP LOCKED
), marked AS (
	UPDATE stego_files.files AS f SET row_gone_at = CASE WHEN c.gone THEN pg_catalog.clock_timestamp() END FROM changed AS c WHERE f.tenant_id = $1 AND f.id = c.id RETURNING c.gone
)
SELECT coalesce((SELECT row_id FROM step ORDER BY row_id DESC LIMIT 1), ''), (SELECT pg_catalog.count(*) FILTER (WHERE gone) FROM marked), pg_catalog.count(*),
	pg_catalog.count(*) FILTER (WHERE gone AND goes AND coalesce(row_gone_at, pg_catalog.now()) <= pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => $6::double precision)) FROM found`,
		tenantID, e.ID, after, cleanRows, c.Leave != nil, c.RowGone.Seconds()).Scan(&last, &seen, &all, &old); err != nil {
		return 0, 0, "", err
	}
	if seen > 0 {
		slog.WarnContext(ctx, "files wait for their removal, because their rows are gone and no delete named them", otel.SlogEventKey, "files.row.gone",
			"entity", e.ID, "files", seen, "wait", c.RowGone.String())
	}
	return all, old, last, nil
}

// clean removes at most CleanBatch files whose row is gone for c.RowGone, of the next cleanRows rows of the entity with a
// file after the row after, and gives the last of these rows, or none at the end. A file that another transaction holds
// stays for the next run, and so does one with bytes in a store outside the database when c.Leave is nil.
func (e Entity) clean(ctx context.Context, tx *sql.Tx, tenantID, after string, c Cleaning) (n int64, last string, err error) {
	var found []byte
	err = tx.QueryRowContext(ctx, `WITH step AS (
	SELECT DISTINCT row_id FROM stego_files.files
	WHERE tenant_id = $1 AND entity_id = $2 AND state <> 'staged' AND row_id > $3 ORDER BY row_id LIMIT $4
), alone AS (
	SELECT s.row_id FROM step AS s WHERE NOT EXISTS (SELECT 1 FROM public.`+manifest.QuoteIdent(e.Table)+` AS r WHERE r.tenant_id = $1 AND r.id = s.row_id::uuid)
), old AS (
	SELECT f.id FROM stego_files.files AS f JOIN alone AS a ON a.row_id = f.row_id
	WHERE f.tenant_id = $1 AND f.entity_id = $2 AND f.state <> 'staged' AND ($6 OR f.store = 'database' AND f.next_store IS NULL)
		AND f.row_gone_at <= pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => $7::double precision)
	LIMIT $5 FOR UPDATE OF f SKIP LOCKED
)
SELECT coalesce((SELECT row_id FROM step ORDER BY row_id DESC LIMIT 1), ''), (SELECT coalesce(pg_catalog.jsonb_agg(id), '[]') FROM old)`,
		tenantID, e.ID, after, cleanRows, CleanBatch, c.Leave != nil, c.RowGone.Seconds()).Scan(&last, &found)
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
		if err := c.Leave(ctx, tx, gone.Outside); err != nil {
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
// another transaction holds, such as one that gets a piece or ends now, and with no leave over one with objects in a store
// outside the database.
func clean(ctx context.Context, tx *sql.Tx, tenantID string, leave Leave) (int64, error) {
	var n, freed int64
	var found []byte
	err := tx.QueryRowContext(ctx, `WITH old AS (
	SELECT id FROM stego_files.files
	WHERE tenant_id = $1 AND state = 'staged' AND touched_at < pg_catalog.clock_timestamp() - pg_catalog.make_interval(secs => CASE WHEN resumable THEN $4::double precision ELSE $2::double precision END)
		AND ($5 OR store = 'database')
	ORDER BY touched_at LIMIT $3 FOR UPDATE SKIP LOCKED
), gone AS (
	DELETE FROM stego_files.files AS f USING old WHERE f.tenant_id = $1 AND f.id = old.id RETURNING f.bytes, f.store, f.object, f.next_store, f.next_object, f.parts, f.next_parts
), pieces AS (
	DELETE FROM stego_files.chunks AS c USING old WHERE c.tenant_id = $1 AND c.file_id = old.id
)
SELECT pg_catalog.count(*), coalesce(pg_catalog.sum(bytes), 0)::bigint, `+objectsOf("gone")+` FROM gone`, tenantID, StagedFor.Seconds(), CleanBatch, ResumableFor.Seconds(), leave != nil).Scan(&n, &freed, &found)
	if err != nil {
		return 0, err
	}
	if found != nil {
		var objects []Object
		if err := json.Unmarshal(found, &objects); err != nil {
			return 0, err
		}
		if err := leave(ctx, tx, objects); err != nil {
			return 0, err
		}
	}
	return n, Release(ctx, tx, tenantID, freed)
}
