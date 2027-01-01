package query

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/910-software-solutions/stego/registry/runtime/authz"
	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/otel"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The tables of the viewers of the rows of a service whose collection serves viewers (ST-SUP-RP11-LC28): one entry for
// each person and row, with the first and the latest view. It is not part of the audit: a view that is not written
// is a view that the service does not show, and the read audit of an entity with a pii field stays as it is
// (ST-SUP-RP11-LC08).
const (
	ViewersSchema = "stego_viewers"
	ViewersTable  = "entries"
	viewersTable  = ViewersSchema + "." + ViewersTable
	// ForgottenTable holds a mark for each person whom a command erased: no list shows an entry of the person with no
	// view after the mark, and a caller with the permission of ViewersAfterErasure reads it until its time ends.
	ForgottenTable = "forgotten"
	forgottenTable = ViewersSchema + "." + ForgottenTable
)

const (
	// ViewQuiet is the age under which an entry is not written again: a person who reads a row many times makes at
	// most one write in it.
	ViewQuiet = 15 * time.Minute
	// ViewTimeout is the most time that the write of a view takes, with its wait for a connection.
	ViewTimeout = 500 * time.Millisecond
	// MaxViewers is the most entries that one call of Viewers gives.
	MaxViewers = 100
	// ViewersBatch is the most entries, and the most marks, that one transaction of the clean-up job removes.
	ViewersBatch = 1000
)

// ViewFailedEvent is the event name of the warning that a view was not written.
const ViewFailedEvent = "query.view.failed"

// ViewersMigration gives the migration text of the tables of the viewers for the runtime role: each tenant-owned, with
// row-level security enabled and forced, the tenant policy, and SELECT, INSERT, UPDATE and DELETE for the runtime role
// alone. Each object is read in the catalog first, so a run that changes nothing takes no lock that conflicts with a
// request of the running release. The migration job runs it as the owner role only for a service whose collection
// serves viewers.
func ViewersMigration(runtimeRole string) (string, error) {
	if !plainName.MatchString(runtimeRole) {
		return "", errors.New("query: the runtime role of the viewers is not a lower-case SQL name")
	}
	text := catalogfirst.Unless("EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspname = '"+ViewersSchema+"')", "CREATE SCHEMA "+ViewersSchema+";") +
		catalogfirst.Unless(catalogfirst.Exists("'"+viewersTable+"'"), `CREATE TABLE `+viewersTable+` (
	tenant_id text NOT NULL,
	resource_type text NOT NULL,
	resource_id text NOT NULL,
	actor_id text NOT NULL,
	first_viewed_at timestamp with time zone NOT NULL,
	last_viewed_at timestamp with time zone NOT NULL,
	PRIMARY KEY (tenant_id, resource_type, resource_id, actor_id)
);`) +
		catalogfirst.Unless(catalogfirst.Column("'"+viewersTable+"'", "last_downloaded_at"), `ALTER TABLE `+viewersTable+` ADD COLUMN last_downloaded_at timestamp with time zone;`) +
		catalogfirst.Unless(catalogfirst.Exists("'"+ViewersSchema+".entries_last_viewed'"), `CREATE INDEX entries_last_viewed ON `+viewersTable+` (tenant_id, last_viewed_at);`) +
		catalogfirst.Unless(catalogfirst.Exists("'"+forgottenTable+"'"), `CREATE TABLE `+forgottenTable+` (
	tenant_id text NOT NULL,
	actor_id text NOT NULL,
	forgotten_at timestamp with time zone NOT NULL,
	PRIMARY KEY (tenant_id, actor_id)
);`) + `
GRANT USAGE ON SCHEMA ` + ViewersSchema + ` TO ` + runtimeRole + `;`
	for _, name := range []string{ViewersTable, ForgottenTable} {
		table, policy := ViewersSchema+"."+name, name+"_tenant"
		relation := "'" + table + "'"
		text += catalogfirst.Unless(catalogfirst.RowSecurity(relation), `ALTER TABLE `+table+` ENABLE ROW LEVEL SECURITY;
ALTER TABLE `+table+` FORCE ROW LEVEL SECURITY;`) +
			catalogfirst.Unless(catalogfirst.Policy{Relation: relation, Name: policy, Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm}.Holds(),
				`DROP POLICY IF EXISTS `+policy+` ON `+table+`;
CREATE POLICY `+policy+` ON `+table+`
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));`) + `
GRANT SELECT, INSERT, UPDATE, DELETE ON ` + table + ` TO ` + runtimeRole + `;
`
	}
	return text, nil
}

// viewersRemoverColumns are the columns that ForgetViews names, so a role that only removes entries reads no actor.
var viewersRemoverColumns = []string{"tenant_id", "resource_type", "resource_id"}

// ViewersRemoverGrants gives the text that the migration job runs after ViewersMigration for the worker role. When the
// worker role removes rows of an entity, as the removal below a deleted row of a tree does (ST-SUP-RP10-LC67), it
// needs the statement of ForgetViews: USAGE on the schema, DELETE on the entries and SELECT on the columns that name
// the row, and nothing on the marks of the erased persons. Otherwise the text takes back what an earlier release gave.
func ViewersRemoverGrants(workerRole string, removes bool) (string, error) {
	if !plainName.MatchString(workerRole) {
		return "", errors.New("query: the worker role of the viewers is not a lower-case SQL name")
	}
	text := `
REVOKE ALL ON ` + viewersTable + ` FROM ` + workerRole + `;
REVOKE ALL ON SCHEMA ` + ViewersSchema + ` FROM ` + workerRole + `;
`
	if removes {
		text += `GRANT USAGE ON SCHEMA ` + ViewersSchema + ` TO ` + workerRole + `;
GRANT SELECT (` + strings.Join(viewersRemoverColumns, ", ") + `), DELETE ON ` + viewersTable + ` TO ` + workerRole + `;
`
	}
	return text, nil
}

// ViewersManifest gives what the code of the viewers needs of the database that ViewersMigration makes for the role
// (ST-SUP-RP15-LC01): each table with its columns, its primary key, its tenant policy and exactly the grants of the
// runtime role, in a schema that only the runtime role uses; and the grants of ViewersRemoverGrants for each of the
// roles removers.
func ViewersManifest(runtimeRole string, removers ...string) (manifest.Manifest, error) {
	for _, role := range append([]string{runtimeRole}, removers...) {
		if !plainName.MatchString(role) {
			return manifest.Manifest{}, errors.New("query: a role of the viewers is not a lower-case SQL name")
		}
	}
	table := func(name string, key []string, times ...string) manifest.Table {
		var columns []manifest.Column
		for _, column := range key {
			columns = append(columns, manifest.Column{Name: column, Type: "text", NotNull: true})
		}
		for _, column := range times {
			columns = append(columns, manifest.Column{Name: column, Type: "timestamp with time zone", NotNull: true})
		}
		return manifest.Table{Schema: ViewersSchema, Name: name, Columns: columns,
			Constraints: []manifest.Constraint{{Name: name + "_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (" + strings.Join(key, ", ") + ")"}},
			Indexes:     []manifest.Index{{Name: name + "_pkey", Columns: key}},
			RowSecurity: true,
			Policies:    []manifest.Policy{{Name: name + "_tenant", Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, WithCheck: catalogfirst.TenantForm}},
			CheckGrants: true,
			Grants:      []manifest.Grant{{Role: runtimeRole, Privileges: []string{"SELECT", "INSERT", "UPDATE", "DELETE"}}},
		}
	}
	entries := table(ViewersTable, []string{"tenant_id", "resource_type", "resource_id", "actor_id"}, "first_viewed_at", "last_viewed_at")
	entries.Columns = append(entries.Columns, manifest.Column{Name: "last_downloaded_at", Type: "timestamp with time zone"})
	for _, role := range removers {
		entries.Grants = append(entries.Grants, manifest.Grant{Role: role, Privileges: []string{"DELETE"}},
			manifest.Grant{Role: role, Privileges: []string{"SELECT"}, Columns: viewersRemoverColumns})
	}
	return manifest.Manifest{
		Schemas: []manifest.Schema{{Name: ViewersSchema, Usage: append([]string{runtimeRole}, removers...)}},
		Tables: []manifest.Table{
			entries,
			table(ForgottenTable, []string{"tenant_id", "actor_id"}, "forgotten_at")}}, nil
}

// HasViewers tells in tx whether the database has the table of the viewers, which an earlier release made.
func HasViewers(ctx context.Context, tx *sql.Tx) (bool, error) {
	var has bool
	err := tx.QueryRowContext(ctx, "SELECT pg_catalog.to_regclass('"+viewersTable+"') IS NOT NULL").Scan(&has)
	return has, err
}

// DropViewers drops in tx, a transaction of the owner role, the tables of the viewers and their schema, for a release
// that serves no viewers, after the last process that serves them stopped. A schema that holds anything else stays,
// with an error.
func DropViewers(ctx context.Context, tx *sql.Tx) error {
	_, err := tx.ExecContext(ctx, "DROP TABLE IF EXISTS "+viewersTable+", "+forgottenTable+"; DROP SCHEMA IF EXISTS "+ViewersSchema)
	return err
}

// viewLimits bound the transaction of one view inside ViewTimeout, so that the server ends the statement before the
// client gives the connection up. No statement of a view waits for the lock of a row; the lock timeout is the bound for
// one that a change of the table takes, and for the view of the same person that a download waits for.
const viewLimits = "SET LOCAL statement_timeout = '400ms'; SET LOCAL lock_timeout = '50ms'"

// viewDue tells whether the entry of the person and the resource is to be written: it is not there or older than
// ViewQuiet or from before the mark of the person, and no other transaction writes it now. That other transaction is a
// view of the same person, whose entry says the same, so the call does not wait for it. For a download, $5, the time of
// the latest download counts in place of the one of the latest view, so a download shortly after a view is written;
// and it waits for the view that is written now, which does not say that it was a download, at most the lock timeout.
var viewDue = `SELECT NOT EXISTS (SELECT 1 FROM ` + viewersTable + ` e WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND actor_id = $4
 AND ` + viewLatest + ` > pg_catalog.now() - ` + quietInterval + `
 AND NOT EXISTS (SELECT 1 FROM ` + forgottenTable + ` f WHERE f.tenant_id = e.tenant_id AND f.actor_id = e.actor_id AND f.forgotten_at >= ` + viewLatest + `))
 AND CASE WHEN $5 THEN pg_catalog.pg_advisory_xact_lock(` + viewLock + `) IS NOT NULL ELSE pg_catalog.pg_try_advisory_xact_lock(` + viewLock + `) END`

const viewLock = `pg_catalog.hashtextextended('stego.view:' || pg_catalog.jsonb_build_array($1::pg_catalog.text, $2::pg_catalog.text, $3::pg_catalog.text, $4::pg_catalog.text)::pg_catalog.text, 0)`

const viewLatest = "CASE WHEN $5 THEN e.last_downloaded_at ELSE e.last_viewed_at END"

var quietInterval = "interval '" + strconv.Itoa(int(ViewQuiet/time.Second)) + " seconds'"

// viewWrite gives the statement that writes the entry of a view of the row $5 of the table of the entity, which is a
// download of a file of the row when $6 is true.
// It locks the row FOR KEY SHARE and passes over one that another transaction holds: a delete of the row, or a command
// that will delete it, holds the row until it commits, and then the row is gone, so no entry is written after the
// delete; and a delete that comes later waits for this transaction and removes its entry (ForgetViews). An update of
// the row does not conflict with the lock. The entry that is there is updated only when no other transaction holds
// it, such as the clean-up job, which then removes it. It gives whether nothing is left out: the entry is written, or
// the row is not there.
func viewWrite(e *entity) string {
	return `WITH row_there AS MATERIALIZED (SELECT 1 FROM ` + e.table + ` WHERE ` + TenantColumn + ` = $1 AND ` + e.spec.Key + ` = $5 FOR KEY SHARE SKIP LOCKED),
 entry AS MATERIALIZED (SELECT 1 FROM ` + viewersTable + ` WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND actor_id = $4),
 free AS MATERIALIZED (SELECT 1 FROM ` + viewersTable + ` WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND actor_id = $4 FOR UPDATE SKIP LOCKED),
 renewed AS (UPDATE ` + viewersTable + ` SET last_viewed_at = pg_catalog.now(), last_downloaded_at = CASE WHEN $6 THEN pg_catalog.now() ELSE last_downloaded_at END WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3 AND actor_id = $4
  AND EXISTS (SELECT 1 FROM row_there) AND EXISTS (SELECT 1 FROM free) RETURNING 1),
 made AS (INSERT INTO ` + viewersTable + ` (tenant_id, resource_type, resource_id, actor_id, first_viewed_at, last_viewed_at, last_downloaded_at)
  SELECT $1, $2, $3, $4, pg_catalog.now(), pg_catalog.now(), CASE WHEN $6 THEN pg_catalog.now() END FROM row_there WHERE NOT EXISTS (SELECT 1 FROM entry) RETURNING 1)
SELECT EXISTS (SELECT 1 FROM renewed) OR EXISTS (SELECT 1 FROM made)
 OR NOT EXISTS (SELECT 1 FROM ` + e.table + ` WHERE ` + TenantColumn + ` = $1 AND ` + e.spec.Key + ` = $5)`
}

// AnswerNow writes value as the JSON answer of a read and sends it at once, with its length, so that the client has the
// whole answer before the handler goes on to RecordView and does not wait for the view (ST-SUP-RP11-LC28). A writer
// that cannot send at once keeps the answer until the handler ends. It writes the bytes that a json.Encoder writes, and
// the handler sets the content type.
func AnswerNow(w http.ResponseWriter, value any) {
	var body bytes.Buffer
	if err := json.NewEncoder(&body).Encode(value); err != nil {
		return
	}
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	if _, err := w.Write(body.Bytes()); err != nil {
		return
	}
	_ = http.NewResponseController(w).Flush()
}

// RecordView writes that the principal viewed the row of the entity r with the ID id, for the generated read handler
// of a collection, after the read answered that row to them (ST-SUP-RP11-LC28). It counts a person only: a service
// account writes nothing. It writes in a short transaction of its own on the store pool, at most ViewTimeout, that
// waits for no lock of a row, and it goes on when the caller went away, since the caller got the row. It never fails
// the read: a view that was not written, or that was left out for such a lock, counts in the metric query.view.failed
// and is logged with no ID.
func (rt *Runtime) RecordView(ctx context.Context, t tenant.Tenant, p authz.Principal, r Readable, id string) {
	if rt != nil && r != nil && r.info() != nil {
		rt.countView(ctx, t, p, r.info(), id, false)
	}
}

// countView is RecordView for the entity e. A download of a file of the row is a view that the entry also keeps as a
// download, with its latest time.
func (rt *Runtime) countView(ctx context.Context, t tenant.Tenant, p authz.Principal, e *entity, id string, download bool) {
	if p.IsZero() || p.Subject().Type == authz.ServiceAccountType {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), ViewTimeout)
	defer cancel()
	if err := rt.recordView(ctx, t, p.Subject().String(), e, id, download); err != nil {
		if rt.viewsFailed != nil {
			rt.viewsFailed.Add(ctx, 1, metric.WithAttributes(attribute.String("entity", e.spec.Name)))
		}
		if ok, held := viewLog.Allow(e.spec.Name); ok {
			slog.WarnContext(ctx, "query: a view of a row was not written, so the viewers of the row do not show it", otel.SlogEventKey, ViewFailedEvent,
				"entity", e.spec.Name, "held_back", held)
		}
	}
}

// viewLog holds back the warning of a view that was not written to one line for each entity in each authz.LogEvery.
var viewLog = authz.NewCauseLog(nil)

// errViewLeftOut is the cause of a view that passed over a row or an entry that another transaction holds.
var errViewLeftOut = errors.New("query: another transaction holds the row or the entry of the view")

func (rt *Runtime) recordView(ctx context.Context, t tenant.Tenant, actor string, e *entity, id string, download bool) error {
	tx, err := tenant.Begin(ctx, rt.db, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, viewLimits); err != nil {
		return err
	}
	var due bool
	if err := tx.QueryRowContext(ctx, viewDue, t.ID(), e.spec.ResourceType, id, actor, download).Scan(&due); err != nil || !due {
		return err
	}
	var settled bool
	if err := tx.QueryRowContext(ctx, viewWrite(e), t.ID(), e.spec.ResourceType, id, actor, id, download).Scan(&settled); err != nil {
		return err
	}
	if !settled {
		return errViewLeftOut
	}
	return tenant.Commit(ctx, tx, t)
}

// ForgetViews removes in tx, the transaction of a delete of the resource after it deleted the row, each entry of the
// resource, so no entry of a row stays after its delete committed (ST-SUP-RP11-LC28).
func ForgetViews(ctx context.Context, tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, t tenant.Tenant, resourceType, id string) error {
	_, err := tx.ExecContext(ctx, "DELETE FROM "+viewersTable+" WHERE tenant_id = $1 AND resource_type = $2 AND resource_id = $3", t.ID(), resourceType, id)
	return err
}

// ForgetViewer marks in tx, the transaction of a command or a worker of the tenant t, the person as erased: from its
// commit no list of viewers shows an entry of the person with no view after the mark (ST-SUP-RP11-LC28). It writes
// one row, however many entries the person has. A later call for the same person moves the mark.
func ForgetViewer(ctx context.Context, tx interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}, t tenant.Tenant, person authz.Subject) error {
	_, err := tx.ExecContext(ctx, "INSERT INTO "+forgottenTable+" AS f (tenant_id, actor_id, forgotten_at) VALUES ($1, $2, pg_catalog.clock_timestamp())"+
		" ON CONFLICT (tenant_id, actor_id) DO UPDATE SET forgotten_at = GREATEST(f.forgotten_at, EXCLUDED.forgotten_at)", t.ID(), person.String())
	return err
}

// Viewer is one person who viewed a row, with the first and the latest view that the service still keeps. The ID of
// the actor is personal data. LastDownloaded is the latest download of a file of the row, which is also a view, and
// zero when the entry holds none. Erased is the time of the mark for an entry of ErasedViewers, and else zero.
type Viewer struct {
	Actor          authz.Subject
	FirstViewed    time.Time
	LastViewed     time.Time
	LastDownloaded time.Time
	Erased         time.Time
}

// ViewerPosition is the place of an entry in the viewers of a resource, after which the next call goes on. The zero
// position is the start, the latest view.
type ViewerPosition struct {
	at    time.Time
	actor string
}

// IsZero tells whether p is the start.
func (p ViewerPosition) IsZero() bool { return p.actor == "" }

// Text gives the text form of the position, empty for the start. It holds the ID of a person, so a caller seals it
// before a client gets it.
func (p ViewerPosition) Text() string {
	if p.IsZero() {
		return ""
	}
	return strconv.FormatInt(p.at.UnixMicro(), 10) + "." + p.actor
}

// ParseViewerPosition reads the text form of a position.
func ParseViewerPosition(text string) (ViewerPosition, error) {
	if text == "" {
		return ViewerPosition{}, nil
	}
	at, actor, found := strings.Cut(text, ".")
	micros, err := strconv.ParseInt(at, 10, 64)
	if !found || err != nil || actor == "" {
		return ViewerPosition{}, errors.New("query: the text is not a position of the viewers")
	}
	return ViewerPosition{at: time.UnixMicro(micros).UTC(), actor: actor}, nil
}

// Viewers reads in tx, a transaction of the tenant t, who viewed the resource since the time since, the latest view
// first, at most limit entries after the position. The second result is the position of the last entry when more
// follow, else zero. It leaves out an erased person (ForgetViewer). A person who came back after the mark is there with
// the views after it alone: the first one that the entry holds is from before, so the latest one stands for it. The
// caller decides the permission first.
func Viewers(ctx context.Context, tx *sql.Tx, t tenant.Tenant, resourceType, id string, since time.Time, after ViewerPosition, limit int) ([]Viewer, ViewerPosition, error) {
	return readViewers(ctx, tx, t, resourceType, id, since, after, limit, "(f.forgotten_at IS NULL OR e.last_viewed_at > f.forgotten_at)",
		"CASE WHEN e.first_viewed_at <= f.forgotten_at THEN e.last_viewed_at ELSE e.first_viewed_at END, e.last_viewed_at, CASE WHEN f.forgotten_at IS NULL OR e.last_downloaded_at > f.forgotten_at THEN e.last_downloaded_at END, NULL::timestamp with time zone")
}

// ErasedViewers is Viewers for the persons whom Viewers leaves out: those with no view after their mark, each with
// the time of the mark. Only the audit permission of the entity opens it (FeedSpec.ViewersAfterErasure).
func ErasedViewers(ctx context.Context, tx *sql.Tx, t tenant.Tenant, resourceType, id string, since time.Time, after ViewerPosition, limit int) ([]Viewer, ViewerPosition, error) {
	return readViewers(ctx, tx, t, resourceType, id, since, after, limit, "e.last_viewed_at <= f.forgotten_at", "e.first_viewed_at, e.last_viewed_at, e.last_downloaded_at, f.forgotten_at")
}

// readViewers reads the entries that keep the condition, with the columns of their times.
func readViewers(ctx context.Context, tx *sql.Tx, t tenant.Tenant, resourceType, id string, since time.Time, after ViewerPosition, limit int, condition, times string) ([]Viewer, ViewerPosition, error) {
	switch {
	case tx == nil:
		return nil, ViewerPosition{}, errors.New("query: no transaction")
	case t.IsZero():
		return nil, ViewerPosition{}, tenant.ErrZero
	case resourceType == "" || id == "":
		return nil, ViewerPosition{}, errors.New("query: the viewers need a resource type and a resource ID")
	case limit < 1 || limit > MaxViewers:
		return nil, ViewerPosition{}, fmt.Errorf("query: a page of the viewers has 1 to %d entries", MaxViewers)
	}
	text := "SELECT e.actor_id, " + times + " FROM " + viewersTable + " e LEFT JOIN " + forgottenTable + " f ON f.tenant_id = e.tenant_id AND f.actor_id = e.actor_id" +
		" WHERE e.tenant_id = $1 AND e.resource_type = $2 AND e.resource_id = $3 AND e.last_viewed_at >= $4 AND " + condition
	args := []any{t.ID(), resourceType, id, since}
	if !after.IsZero() {
		text += ` AND (e.last_viewed_at, e.actor_id COLLATE pg_catalog."C") < ($5, $6)`
		args = append(args, after.at, after.actor)
	}
	rows, err := tx.QueryContext(ctx, text+` ORDER BY e.last_viewed_at DESC, e.actor_id COLLATE pg_catalog."C" DESC LIMIT `+strconv.Itoa(limit+1), args...)
	if err != nil {
		return nil, ViewerPosition{}, fmt.Errorf("query: read the viewers: %w", err)
	}
	defer rows.Close()
	var viewers []Viewer
	var last ViewerPosition
	for rows.Next() {
		var v Viewer
		var actor string
		var downloaded, erased sql.NullTime
		if err := rows.Scan(&actor, &v.FirstViewed, &v.LastViewed, &downloaded, &erased); err != nil {
			return nil, ViewerPosition{}, fmt.Errorf("query: read the viewers: %w", err)
		}
		if len(viewers) == limit {
			return viewers, last, rows.Close()
		}
		v.Actor.Type, v.Actor.ID, _ = strings.Cut(actor, ":")
		v.FirstViewed, v.LastViewed = v.FirstViewed.UTC(), v.LastViewed.UTC()
		if downloaded.Valid {
			v.LastDownloaded = downloaded.Time.UTC()
		}
		if erased.Valid {
			v.Erased = erased.Time.UTC()
		}
		viewers, last = append(viewers, v), ViewerPosition{at: v.LastViewed, actor: actor}
	}
	if err := rows.Err(); err != nil {
		return nil, ViewerPosition{}, fmt.Errorf("query: read the viewers: %w", err)
	}
	return viewers, ViewerPosition{}, nil
}

// ViewersSince gives the time from which the viewers are kept: kept before now.
func ViewersSince(now time.Time, kept time.Duration) time.Time { return now.Add(-kept).UTC() }

// CleanViewers removes, for each tenant of the tenant list in schema, active and retired, the entries whose latest
// view is older than kept, at most ViewersBatch in one transaction, and gives their number (ST-SUP-RP11-LC28). It also
// removes a mark of ForgetViewer that is older than kept: each entry that the mark hides is then out of its time. db is
// the pool of the runtime role. It passes over an entry that another transaction holds, which the next run removes.
// Each transaction removes only what is out of its time, so two runs at once do no harm and the job needs no fence. A
// tenant that fails does not stop the others.
func CleanViewers(ctx context.Context, db *sql.DB, schema string, kept time.Duration) (int64, error) {
	if kept < 24*time.Hour {
		return 0, errors.New("query: the viewers are kept for at least a day")
	}
	tenants, err := tenant.ListAll(ctx, db, schema)
	if err != nil {
		return 0, err
	}
	var removed int64
	var failed error
	for _, t := range tenants {
		for {
			n, err := cleanViewers(ctx, db, t, kept)
			removed += n
			if ctx.Err() != nil {
				return removed, ctx.Err()
			}
			if err != nil {
				failed = errors.Join(failed, fmt.Errorf("query: clean the viewers: %w", err))
			}
			if err != nil || n < ViewersBatch {
				break
			}
		}
	}
	return removed, failed
}

func cleanViewers(ctx context.Context, db *sql.DB, t tenant.Tenant, kept time.Duration) (int64, error) {
	tx, err := tenant.Begin(ctx, db, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, "SET LOCAL statement_timeout = '30s'; SET LOCAL lock_timeout = '1s'"); err != nil {
		return 0, err
	}
	result, err := tx.ExecContext(ctx, `DELETE FROM `+viewersTable+` WHERE ctid = ANY (ARRAY(SELECT ctid FROM `+viewersTable+`
 WHERE tenant_id = $1 AND last_viewed_at < pg_catalog.now() - $2 * interval '1 second' LIMIT `+strconv.Itoa(ViewersBatch)+` FOR UPDATE SKIP LOCKED)) AND tenant_id = $1`,
		t.ID(), int64(kept/time.Second))
	if err != nil {
		return 0, err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM `+forgottenTable+` WHERE ctid = ANY (ARRAY(SELECT ctid FROM `+forgottenTable+`
 WHERE tenant_id = $1 AND forgotten_at < pg_catalog.now() - $2 * interval '1 second' LIMIT `+strconv.Itoa(ViewersBatch)+` FOR UPDATE SKIP LOCKED)) AND tenant_id = $1`,
		t.ID(), int64(kept/time.Second)); err != nil {
		return 0, err
	}
	return n, tenant.Commit(ctx, tx, t)
}
