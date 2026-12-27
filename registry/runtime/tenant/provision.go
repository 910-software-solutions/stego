package tenant

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
)

// ErrProvisioned is the error of Provision for a tenant that the tenant list already holds, retired or not.
var ErrProvisioned = errors.New("tenant: the tenant is already in the tenant list")

// ErrRetired is the error of Provision for a tenant that the tenant list holds as retired. It matches ErrProvisioned
// too: the ID of a retired tenant never serves another customer, and the caller can tell the two cases apart
// (walkthrough 8, K13).
var ErrRetired = errors.New("tenant: the tenant is retired in the tenant list")

// ErrNotProvisioned is the error of Retire for a tenant that the tenant list does not hold, or holds as retired.
var ErrNotProvisioned = errors.New("tenant: the tenant is not an active tenant of the tenant list")

// runtimeRolePlaceholder and schemaPlaceholder stand for the quoted runtime role and the quoted schema in
// migrationText.
const (
	runtimeRolePlaceholder = "{{runtime_role}}"
	schemaPlaceholder      = "{{schema}}"
	// schemaTextPlaceholder stands for the quoted schema as a SQL string, for a read of the catalog.
	schemaTextPlaceholder = "{{schema_quoted_text}}"
)

// migrationText creates the tenant list. The runtime role can only read the table; it changes the table only
// through the two functions, which run as the owner and change only the tenant of the transaction. Each function
// has the fixed search_path pg_catalog, pg_temp and names its table with its schema, so no table or function that
// a caller creates, in pg_temp or elsewhere, can stand in for them. The CHECK keeps the rule of a tenant ID, so no
// row can stop the iterator. The index serves OpenWait, which reads the tenants of the last hour (ST-SUP-RC27-OC19);
// a run that finds it takes no lock on the table, so it waits for no write of the running release (ST-SUP-RP14-LC03).
// Each statement runs again with no error on a database that the text made, so the migration job runs it on every
// release (ST-SUP-RP04-LC07).
var migrationText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_tenants (
	tenant_id text PRIMARY KEY CHECK (octet_length(tenant_id) BETWEEN 1 AND 255 AND tenant_id !~ '[\x01-\x1f\x7f]'),
	provisioned_at timestamptz NOT NULL DEFAULT now(),
	retired_at timestamptz
);
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_tenants_provisioned_at'"),
	"CREATE INDEX IF NOT EXISTS stego_tenants_provisioned_at ON {{schema}}.stego_tenants (provisioned_at);") + `
REVOKE ALL ON {{schema}}.stego_tenants FROM PUBLIC;
GRANT SELECT ON {{schema}}.stego_tenants TO {{runtime_role}};

CREATE OR REPLACE FUNCTION {{schema}}.stego_provision_tenant(p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_provision_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	INSERT INTO {{schema}}.stego_tenants (tenant_id) VALUES (p_tenant) ON CONFLICT (tenant_id) DO NOTHING;
	RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_retire_tenant(p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_retire_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	UPDATE {{schema}}.stego_tenants SET retired_at = pg_catalog.now() WHERE tenant_id = p_tenant AND retired_at IS NULL;
	RETURN FOUND;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.stego_provision_tenant(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_retire_tenant(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_provision_tenant(text) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_retire_tenant(text) TO {{runtime_role}};
`

// quoteName quotes one SQL name, such as a schema or a role, and refuses an empty name or one with a NUL.
func quoteName(kind, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("tenant: no %s", kind)
	}
	if strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("tenant: the %s holds a NUL character", kind)
	}
	return quoteIdent(name), nil
}

// Migration returns the SQL text that creates the tenant list stego_tenants and its two write functions in schema,
// for the migration job to run as the owner role. runtimeRole is the role the service runs as: it may read the
// table and call the functions, and it can write the table only through them (ST-SUP-RP04-LC07). The text runs
// again with no error on a database that it made.
func Migration(schema, runtimeRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(migrationText, schemaTextPlaceholder, catalogfirst.Text(quotedSchema))
	text = strings.ReplaceAll(text, schemaPlaceholder, quotedSchema)
	return strings.ReplaceAll(text, runtimeRolePlaceholder, quotedRole), nil
}

// List reads the tenant list of schema: the tenants of the table stego_tenants that have no retire time, in tenant
// ID order (ST-SUP-RP04-LC07). It names the table with its schema, so a temporary table of the same name is not
// read. It reads as the role of db, which is the runtime role in a service.
func List(ctx context.Context, db *sql.DB, schema string) ([]Tenant, error) {
	return list(ctx, db, schema, " WHERE retired_at IS NULL")
}

// ListAll reads every tenant of the tenant list of schema, active and retired, in tenant ID order: the tenants
// whose rows stay in the database, as a Retire deletes no row. Only a job that must reach each row that the database
// holds reads it, such as the seal job and the re-seal job of a secret column, so no clear or old sealed value of a
// retired tenant stays (decision ST-SUP-Q219 (a), ST-SUP-RP04-LC07); a job that acts for a tenant reads List.
func ListAll(ctx context.Context, db *sql.DB, schema string) ([]Tenant, error) {
	return list(ctx, db, schema, "")
}

// list reads the tenants of stego_tenants of schema that the filter where keeps, in tenant ID order.
func list(ctx context.Context, db *sql.DB, schema, where string) ([]Tenant, error) {
	if db == nil {
		return nil, errors.New("tenant: no database")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id FROM "+quotedSchema+
		".stego_tenants"+where+" ORDER BY tenant_id COLLATE \"C\"")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenant list: %w", err)
	}
	defer rows.Close()
	var tenants []Tenant
	for rows.Next() {
		t, err := ScanRows(rows)
		if err != nil {
			return nil, fmt.Errorf("tenant: read the tenant list: %w", err)
		}
		tenants = append(tenants, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read the tenant list: %w", err)
	}
	return tenants, nil
}

// ReleaseIdentity is a release identity: the release, the name of the last migration of the release (Parts.Release), and
// the workers digest of its declared workers (WorkersDigest). A binary has its own; the migration job writes the one
// of its release in the release identity row (ST-SUP-RC35-OC13, ST-SUP-RP14-LC03).
type ReleaseIdentity struct {
	Release, Workers string
}

// String gives the identity as release/workers digest, for a log line.
func (i ReleaseIdentity) String() string { return i.Release + "/" + i.Workers }

// WorkersDigest gives the workers digest of the worker names: the lower-case hex SHA-256 of the names in byte
// order, each followed by a line feed. The same set of names gives the same digest in any order.
func WorkersDigest(names []string) string {
	sorted := slices.Clone(names)
	slices.Sort(sorted)
	sum := sha256.New()
	for _, name := range sorted {
		sum.Write([]byte(name + "\n"))
	}
	return hex.EncodeToString(sum.Sum(nil))
}

// IdentityTable is the table of the release identity row, in the schema of the tenant list.
const IdentityTable = "stego_release_identity"

// identityText creates the table of the release identity row: one row, which only the owner writes; the runtime
// role may only read it. It runs again with no error on a database that it made.
const identityText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_release_identity (
	only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
	release text NOT NULL,
	workers text NOT NULL,
	written_at timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON {{schema}}.stego_release_identity FROM PUBLIC;
GRANT SELECT ON {{schema}}.stego_release_identity TO {{runtime_role}};
`

// IdentityMigration returns the SQL text that creates the table of the release identity row in schema, for the
// migration job to run as the owner role in its tables step; the runtime role may read the table only.
func IdentityMigration(schema, runtimeRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	text := strings.ReplaceAll(identityText, schemaPlaceholder, quotedSchema)
	return strings.ReplaceAll(text, runtimeRolePlaceholder, quotedRole), nil
}

// WriteIdentity writes the release identity row of schema through q, in place of the row before; the migration job
// runs it last, as the owner role (ST-SUP-RP14-LC03).
func WriteIdentity(ctx context.Context, q Querier, schema string, id ReleaseIdentity) error {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "INSERT INTO "+quotedSchema+".stego_release_identity (only_row, release, workers, written_at)"+
		" VALUES (true, $1, $2, pg_catalog.now()) ON CONFLICT (only_row) DO UPDATE SET release = EXCLUDED.release,"+
		" workers = EXCLUDED.workers, written_at = EXCLUDED.written_at", id.Release, id.Workers); err != nil {
		return fmt.Errorf("tenant: write the release identity row: %w", err)
	}
	return nil
}

// ReadIdentity reads the release identity row of schema through q, and tells whether there is one.
func ReadIdentity(ctx context.Context, q Querier, schema string) (ReleaseIdentity, bool, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return ReleaseIdentity{}, false, err
	}
	var id ReleaseIdentity
	err = q.QueryRowContext(ctx, "SELECT release, workers FROM "+quotedSchema+".stego_release_identity WHERE only_row").Scan(&id.Release, &id.Workers)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ReleaseIdentity{}, false, nil
	case err != nil:
		return ReleaseIdentity{}, false, fmt.Errorf("tenant: read the release identity row: %w", err)
	}
	return id, true, nil
}

// MaxListPage is the most tenants that one call of ListAfter gives.
const MaxListPage = 1000

// Entry is one tenant of the tenant list as the operator's list gives it (ST-SUP-RC27-OC16): its ID, when it was
// provisioned, and when it was retired, or nil for an active tenant.
type Entry struct {
	ID            string
	ProvisionedAt time.Time
	RetiredAt     *time.Time
}

// Entries reads one page of the tenant list, active and retired tenants, of at most limit tenants in tenant ID
// order after the tenant ID after, and tells whether more tenants follow (ST-SUP-RC27-OC16). An empty after starts
// at the first tenant. It refuses a limit that is not from 1 to MaxListPage.
func Entries(ctx context.Context, db *sql.DB, schema, after string, limit int) ([]Entry, bool, error) {
	if db == nil {
		return nil, false, errors.New("tenant: no database")
	}
	if limit < 1 || limit > MaxListPage {
		return nil, false, fmt.Errorf("tenant: the page of the tenant list must hold from 1 to %d tenants, not %d", MaxListPage, limit)
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, false, err
	}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id, provisioned_at, retired_at FROM "+quotedSchema+
		".stego_tenants WHERE tenant_id > $1 ORDER BY tenant_id LIMIT $2", after, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
	}
	defer rows.Close()
	var entries []Entry
	for rows.Next() {
		var e Entry
		var retired sql.NullTime
		if err := rows.Scan(&e.ID, &e.ProvisionedAt, &retired); err != nil {
			return nil, false, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
		}
		if retired.Valid {
			at := retired.Time
			e.RetiredAt = &at
		}
		entries = append(entries, e)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
	}
	more := len(entries) > limit
	if more {
		entries = entries[:limit]
	}
	return entries, more, nil
}

// ListAfter gives at most limit active tenants of the tenant list of schema whose IDs come after the ID after, in
// the order of the collation of the column, which the primary key index serves, so a job that visits the list in pages holds one page at a time and resumes after the
// last tenant of the page before (ST-SUP-RC35-OC13). An empty after starts at the first tenant. It refuses a limit
// that is not from 1 to MaxListPage.
func ListAfter(ctx context.Context, db *sql.DB, schema, after string, limit int) ([]Tenant, error) {
	if db == nil {
		return nil, errors.New("tenant: no database")
	}
	if limit < 1 || limit > MaxListPage {
		return nil, fmt.Errorf("tenant: the page of the tenant list must hold from 1 to %d tenants, not %d", MaxListPage, limit)
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id FROM "+quotedSchema+
		".stego_tenants WHERE retired_at IS NULL AND tenant_id > $1 ORDER BY tenant_id LIMIT $2", after, limit)
	if err != nil {
		return nil, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
	}
	defer rows.Close()
	var tenants []Tenant
	for rows.Next() {
		t, err := ScanRows(rows)
		if err != nil {
			return nil, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
		}
		tenants = append(tenants, t)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read a page of the tenant list: %w", err)
	}
	return tenants, nil
}

// ActiveIn tells, through q, an open transaction, whether the tenant list of schema holds t as active: listed and
// not retired. A job that read t from an earlier page reads it again so in the transaction of its write, after it
// took the lock that a Provision or Retire of t holds, so it never writes for a tenant that was retired since.
func ActiveIn(ctx context.Context, q Querier, schema string, t Tenant) (bool, error) {
	if t.IsZero() {
		return false, ErrZero
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return false, err
	}
	var active bool
	if err := q.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM "+quotedSchema+
		".stego_tenants WHERE tenant_id = $1 AND retired_at IS NULL)", t.ID()).Scan(&active); err != nil {
		return false, fmt.Errorf("tenant: read whether the tenant is active: %w", err)
	}
	return active, nil
}

// listLock is the transaction lock of one tenant of the tenant list. Provision and Retire hold it alone (%s is
// empty) before they change the tenant list; a writer for the tenant that must not write after a Retire of it
// holds it shared (%s is _shared) with HoldList, so it waits for a Retire that runs and reads ActiveIn after that
// Retire committed (security review of PR #418, L1).
const listLock = `SELECT pg_catalog.pg_advisory_xact_lock%s(pg_catalog.hashtextextended('stego.tenant-list:' || $1, 0))`

// HoldList takes, through q, an open transaction of READ COMMITTED, the shared lock of the entry of t in the tenant
// list until the transaction ends. A Retire of t that runs ends first, and a Retire of t that starts later waits for
// the transaction. A later ActiveIn in the transaction so reads the tenant list after each Retire of t that came
// first, and the transaction never writes for a tenant that was retired before it commits.
func HoldList(ctx context.Context, q Querier, t Tenant) error {
	if t.IsZero() {
		return ErrZero
	}
	if _, err := q.ExecContext(ctx, fmt.Sprintf(listLock, "_shared"), t.ID()); err != nil {
		return fmt.Errorf("tenant: take the lock of the tenant list for %s: %w", t.ID(), err)
	}
	return nil
}

// Hook is the work that the generated code registers for a tenant's provisioning or retirement. It runs in the
// transaction that writes the tenant list, with that tenant set, so its writes commit with the change of the tenant
// list or not at all. It gets the transaction as a Querier, so it cannot commit; Provision and Retire commit.
type Hook func(ctx context.Context, tx Querier, t Tenant) error

// Provision adds t to the tenant list of schema and runs hooks in order, all in one transaction with t set, and commits only
// when every hook succeeds (ST-SUP-RP04-LC07). It refuses the zero tenant before it sends a statement, and returns
// ErrProvisioned, with no hook run, when the list already holds t. The caller builds t from the Requested source,
// after the permission of the request is decided.
func Provision(ctx context.Context, db *sql.DB, schema string, t Tenant, hooks []Hook) error {
	return change(ctx, db, schema, t, 0, hooks, "stego_provision_tenant", ErrProvisioned)
}

// ProvisionOwn is Provision for a person who opens the tenant of their own claim (ST-SUP-RC27-OC19): it sets lock_timeout to
// lockTimeout before the first lock of the transaction, so the calls that one person sends at one time cannot hold the
// connections of the pool while they wait for each other. A wait that ends so is an error with the SQLSTATE 55P03, and
// changes nothing. It refuses a lockTimeout below one millisecond.
func ProvisionOwn(ctx context.Context, db *sql.DB, schema string, t Tenant, lockTimeout time.Duration, hooks []Hook) error {
	if lockTimeout < time.Millisecond {
		return errors.New("tenant: the opening of a tenant needs a lock timeout of one millisecond or more")
	}
	return change(ctx, db, schema, t, lockTimeout, hooks, "stego_provision_tenant", ErrProvisioned)
}

// OpenWindow is the time in which OpenWait counts the new tenants of a service.
const OpenWindow = time.Hour

// OpenWait tells, through q, an open transaction, how long an opening of t must wait: zero when the tenant list of
// schema holds t already, active or retired, or holds fewer than perWindow tenants that were provisioned in the last
// OpenWindow; else the time until the oldest of the last perWindow tenants leaves the window. It counts each tenant
// of the list, also one that an operator provisioned or that is retired since (ST-SUP-RC27-OC19). The openings that
// run at the same time do not see each other, so their number can pass perWindow by the openings in progress.
func OpenWait(ctx context.Context, q Querier, schema string, t Tenant, perWindow int) (time.Duration, error) {
	if t.IsZero() {
		return 0, ErrZero
	}
	if perWindow < 1 {
		return 0, errors.New("tenant: the openings in one hour must be 1 or more")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return 0, err
	}
	table := quotedSchema + ".stego_tenants"
	var seconds float64
	err = q.QueryRowContext(ctx, "SELECT EXTRACT(EPOCH FROM provisioned_at + make_interval(secs => $2) - pg_catalog.now())::float8 FROM "+table+
		" WHERE provisioned_at > pg_catalog.now() - make_interval(secs => $2)"+
		" AND NOT EXISTS (SELECT 1 FROM "+table+" WHERE tenant_id = $1)"+
		" ORDER BY provisioned_at DESC OFFSET $3 LIMIT 1", t.id, OpenWindow.Seconds(), perWindow-1).Scan(&seconds)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return 0, nil
	case err != nil:
		return 0, fmt.Errorf("tenant: count the tenants of the last hour: %w", err)
	}
	return max(time.Duration(seconds*float64(time.Second)), time.Second), nil
}

// Retire sets the retire time of t in the tenant list of schema and runs hooks in order, all in one transaction with t set,
// and commits only when every hook succeeds (ST-SUP-RP04-LC07). It deletes no row. It refuses the zero tenant before
// it sends a statement, and returns ErrNotProvisioned, with no hook run, when t is not an active tenant of the list.
func Retire(ctx context.Context, db *sql.DB, schema string, t Tenant, hooks []Hook) error {
	return change(ctx, db, schema, t, 0, hooks, "stego_retire_tenant", ErrNotProvisioned)
}

// change runs function for t and then hooks, in one transaction, with lockTimeout as its lock_timeout when it is not
// zero.
func change(ctx context.Context, db *sql.DB, schema string, t Tenant, lockTimeout time.Duration, hooks []Hook, function string, unchanged error) error {
	if t.IsZero() {
		return ErrZero
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	statement := "SELECT " + quotedSchema + "." + function + "($1)"
	tx, err := Begin(ctx, db, t, nil)
	if err != nil {
		return err
	}
	if lockTimeout > 0 {
		if err := setLockTimeout(ctx, tx, lockTimeout); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	// The lock that HoldList takes shared: a writer that holds it ends before the change, and one that comes later
	// reads the tenant list after the commit.
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(listLock, ""), t.id); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("tenant: take the lock of the tenant list for %s: %w", t.id, err)
	}
	var changed bool
	if err := tx.QueryRowContext(ctx, statement, t.id).Scan(&changed); err != nil {
		_ = tx.Rollback()
		return fmt.Errorf("tenant: change the tenant list for %s: %w", t.id, err)
	}
	if !changed {
		if errors.Is(unchanged, ErrProvisioned) {
			var retired bool
			err := tx.QueryRowContext(ctx, "SELECT retired_at IS NOT NULL FROM "+quotedSchema+".stego_tenants WHERE tenant_id = $1", t.id).Scan(&retired)
			if err == nil && retired {
				_ = tx.Rollback()
				return fmt.Errorf("%w: %w: %s", ErrProvisioned, ErrRetired, t.id)
			}
		}
		_ = tx.Rollback()
		return fmt.Errorf("%w: %s", unchanged, t.id)
	}
	if err := runHooks(ctx, tx, t, hooks); err != nil {
		_ = tx.Rollback()
		return err
	}
	return Commit(ctx, tx, t)
}

// setLockTimeout bounds each later wait for a lock of tx.
func setLockTimeout(ctx context.Context, tx *sql.Tx, lockTimeout time.Duration) error {
	if _, err := tx.ExecContext(ctx, "SELECT pg_catalog.set_config('lock_timeout', $1, true)", fmt.Sprintf("%dms", lockTimeout.Milliseconds())); err != nil {
		return fmt.Errorf("tenant: set the lock timeout of the opening of a tenant: %w", err)
	}
	return nil
}

// runHooks runs hooks in order in tx, the transaction of t, and gives the first error. The caller rolls back or commits.
func runHooks(ctx context.Context, tx *sql.Tx, t Tenant, hooks []Hook) error {
	for i, hook := range hooks {
		if hook == nil {
			return fmt.Errorf("tenant: hook %d of tenant %s is nil", i, t.id)
		}
		if err := hook(ctx, querier{tx: tx}, t); err != nil {
			return fmt.Errorf("tenant: hook %d of tenant %s: %w", i, t.id, err)
		}
	}
	return nil
}
