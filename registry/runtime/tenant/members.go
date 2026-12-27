package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// MaxMemberships is the most active tenants that one person may belong to (ST-SUP-RP04-LC12), so the read of a person's
// tenants has a bound.
const MaxMemberships = 100

// MaxTenantsPerPerson is the most tenants of their own that an Opening may let one person open (ST-DECL-INV113).
const MaxTenantsPerPerson = 10

// OpeningKeySize is the size of the digest of an idempotency key that OpenTenant takes: one SHA-256.
const OpeningKeySize = 32

var (
	// ErrTenantLimit is the error of OpenTenant for a person who has opened as many tenants that are not retired as the
	// declaration allows.
	ErrTenantLimit = errors.New("tenant: the person has opened as many tenants as the service allows")
	// ErrMemberLimit is the error of a write that would make a person a member of more than MaxMemberships tenants.
	ErrMemberLimit = errors.New("tenant: the person belongs to as many tenants as a person may")
)

// OpenBusy is the error of OpenTenant while the tenant list holds as many tenants of the last OpenWindow as the Opening allows.
// Wait is the time until the window has room again.
type OpenBusy struct{ Wait time.Duration }

func (e *OpenBusy) Error() string { return "tenant: the hour has no room for a new tenant" }

// maxMembershipsPlaceholder stands for MaxMemberships in membersText.
const maxMembershipsPlaceholder = "{{max_memberships}}"

// membersText creates the list of members: who belongs to which tenant, and who opened which (ST-SUP-RP04-LC12,
// ST-SUP-RP04-LC13). Only a service whose tenancy source is membership has it, so it is a text apart from
// migrationText.
//
// A row of stego_members says only that the person belongs to the tenant; what the person may do there is a grant of
// the authorization provider. An opening row stays when its person leaves and when its tenant is retired: it is the
// record of the idempotency key, and it counts toward the tenants that one person may open.
//
// The runtime role can neither read nor write the two tables. It reads the tenants of one person at a time, and
// changes the tables only through functions that run as the owner. Each has the fixed search_path of
// stego_provision_tenant, and each that writes changes only the tenant of the transaction, but for stego_adopt_own,
// which has no transaction of a tenant and writes only for a tenant that nobody belongs to.
//
// The locks come in one order: the lock of a tenant in the tenant list, then the lock of each person in byte order, then
// the lock of the openings of the service. An opening takes no lock of its tenant, which no other transaction can name
// yet. stego_member_room holds the limit of MaxMemberships in one place, under the lock of the person, so two writers at
// one time cannot pass it; only the other functions call it and stego_add_member.
//
// A release of the service with the source claim can retire a tenant and leave its members, so each run deletes the
// members of the retired tenants.
var membersText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_members (
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	added_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (person, tenant_id)
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_openings (
	tenant_id text PRIMARY KEY REFERENCES {{schema}}.stego_tenants (tenant_id),
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	key_digest bytea CHECK (octet_length(key_digest) = 32),
	opened_at timestamptz NOT NULL DEFAULT now(),
	UNIQUE (person, key_digest)
);
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_members_tenant_id'"),
	"CREATE INDEX IF NOT EXISTS stego_members_tenant_id ON {{schema}}.stego_members (tenant_id);") + `
REVOKE ALL ON {{schema}}.stego_members, {{schema}}.stego_openings FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_members AS m USING {{schema}}.stego_tenants AS t
	WHERE t.tenant_id = m.tenant_id AND t.retired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.stego_tenants_of(p_person text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT m.tenant_id FROM {{schema}}.stego_members AS m JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND t.retired_at IS NULL ORDER BY m.tenant_id COLLATE "C" LIMIT {{max_memberships}}
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_member_room(p_person text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || p_person, 0));
	RETURN (SELECT count(*) FROM {{schema}}.stego_members AS m JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND t.retired_at IS NULL) < {{max_memberships}};
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_add_member(p_person text, p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_room boolean := {{schema}}.stego_member_room(p_person);
BEGIN
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE person = p_person AND tenant_id = p_tenant) THEN
		RETURN true;
	END IF;
	IF NOT v_room THEN
		RETURN false;
	END IF;
	INSERT INTO {{schema}}.stego_members (person, tenant_id) VALUES (p_person, p_tenant);
	RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_open_tenant(p_tenant text, p_person text, p_key bytea, p_per_person integer, p_per_hour integer)
RETURNS TABLE (o_outcome text, o_tenant text, o_wait double precision)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_tenant text;
	v_retired boolean;
	v_wait double precision;
	v_room boolean;
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_open_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	IF p_person IS NULL OR p_key IS NULL OR p_per_person IS NULL OR p_per_person < 1 OR p_per_hour IS NULL OR p_per_hour < 1 THEN
		RAISE EXCEPTION 'stego_open_tenant: no person, no key or no limit';
	END IF;
	v_room := {{schema}}.stego_member_room(p_person);
	SELECT o.tenant_id, t.retired_at IS NOT NULL INTO v_tenant, v_retired FROM {{schema}}.stego_openings AS o
		JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = o.tenant_id WHERE o.person = p_person AND o.key_digest = p_key;
	IF FOUND THEN
		RETURN QUERY SELECT CASE WHEN v_retired THEN 'retired' ELSE 'again' END, v_tenant, 0::double precision;
		RETURN;
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_openings AS o JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = o.tenant_id
		WHERE o.person = p_person AND t.retired_at IS NULL) >= p_per_person THEN
		RETURN QUERY SELECT 'tenant_limit'::text, NULL::text, 0::double precision;
		RETURN;
	END IF;
	IF NOT v_room THEN
		RETURN QUERY SELECT 'member_limit'::text, NULL::text, 0::double precision;
		RETURN;
	END IF;
	-- One opening of the service counts the hour at a time, and holds the lock until it ends, so the next one counts it.
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.openings', 0));
	SELECT EXTRACT(EPOCH FROM t.provisioned_at + interval '1 hour' - pg_catalog.now())::double precision INTO v_wait
		FROM {{schema}}.stego_tenants AS t WHERE t.provisioned_at > pg_catalog.now() - interval '1 hour'
		ORDER BY t.provisioned_at DESC OFFSET p_per_hour - 1 LIMIT 1;
	IF FOUND THEN
		RETURN QUERY SELECT 'busy'::text, NULL::text, v_wait;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_tenants (tenant_id) VALUES (p_tenant);
	INSERT INTO {{schema}}.stego_openings (tenant_id, person, key_digest) VALUES (p_tenant, p_person, p_key);
	IF NOT {{schema}}.stego_add_member(p_person, p_tenant) THEN
		RAISE EXCEPTION 'stego_open_tenant: the limit of memberships changed under the lock of the person';
	END IF;
	RETURN QUERY SELECT 'opened'::text, p_tenant, 0::double precision;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_set_admins(p_tenant text, p_persons text[]) RETURNS TABLE (o_outcome text, o_person text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_person text;
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_set_admins: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	IF coalesce(pg_catalog.cardinality(p_persons), 0) < 1 OR pg_catalog.array_position(p_persons, NULL) IS NOT NULL THEN
		RAISE EXCEPTION 'stego_set_admins: a tenant needs one administrator or more';
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.tenant-list:' || p_tenant, 0));
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL) THEN
		RETURN QUERY SELECT 'inactive'::text, NULL::text;
		RETURN;
	END IF;
	FOR v_person IN SELECT p.person FROM (SELECT pg_catalog.unnest(p_persons) AS person
		UNION SELECT m.person FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant) AS p ORDER BY p.person COLLATE "C" LOOP
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
	END LOOP;
	RETURN QUERY DELETE FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person <> ALL (p_persons)
		RETURNING 'removed'::text, m.person;
	FOREACH v_person IN ARRAY p_persons LOOP
		IF NOT {{schema}}.stego_add_member(v_person, p_tenant) THEN
			RETURN QUERY SELECT 'member_limit'::text, v_person;
		END IF;
	END LOOP;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_members(p_tenant text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_members WHERE tenant_id = p_tenant;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.stego_member_room(text) FROM PUBLIC, {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_add_member(text, text) FROM PUBLIC, {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_tenants_of(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_open_tenant(text, text, bytea, integer, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_set_admins(text, text[]) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_end_members(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_tenants_of(text) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_open_tenant(text, text, bytea, integer, integer) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_set_admins(text, text[]) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_end_members(text) TO {{runtime_role}};
`

// adoptText creates stego_adopt_own, which makes p_person the one member of the tenant p_tenant of a service whose
// tenancy claim was the subject claim: an active tenant that nobody belongs to and that no opening made
// (ST-SUP-RP04-LC12). The caller proves that p_tenant is the subject of p_person. A tenant with a member or an opening
// is never taken, so the function gives nobody a tenant that the list of members already knows. The first read outside
// the lock keeps the usual answer free of a lock.
const adoptText = `
CREATE OR REPLACE FUNCTION {{schema}}.stego_adopt_own(p_person text, p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL) THEN
		RETURN false;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.tenant-list:' || p_tenant, 0));
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL)
		OR EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant)
		OR EXISTS (SELECT 1 FROM {{schema}}.stego_openings WHERE tenant_id = p_tenant) THEN
		RETURN false;
	END IF;
	IF NOT {{schema}}.stego_add_member(p_person, p_tenant) THEN
		RETURN false;
	END IF;
	INSERT INTO {{schema}}.stego_openings (tenant_id, person) VALUES (p_tenant, p_person);
	RETURN true;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.stego_adopt_own(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_adopt_own(text, text) TO {{runtime_role}};
`

// dropAdoptText drops stego_adopt_own, for a release that no longer fills the list of members from the subject claim.
const dropAdoptText = `
DROP FUNCTION IF EXISTS {{schema}}.stego_adopt_own(text, text);
`

// memberFunctions are the functions of membersText that the runtime role calls, with their argument types.
var memberFunctions = []string{"stego_tenants_of(text)", "stego_open_tenant(text, text, bytea, integer, integer)",
	"stego_set_admins(text, text[])", "stego_end_members(text)"}

// MembersMigration returns the SQL text that creates the list of members in schema, the tables stego_members and
// stego_openings with their functions, for the migration job to run as the owner role after the text of Migration
// (ST-SUP-RP04-LC12). With fromSubject it creates stego_adopt_own too, for a service that fills the list from its
// subject claim, and else it drops it. The text runs again with no error on a database that it made.
func MembersMigration(schema, runtimeRole string, fromSubject bool) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	text := membersText + dropAdoptText
	if fromSubject {
		text = membersText + adoptText
	}
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, maxMembershipsPlaceholder, strconv.Itoa(MaxMemberships)).Replace(text), nil
}

// MembersReady reports whether schema holds the list of members that this release reads: each function of it, which the
// role of db may call. A service whose tenancy source is membership does not start before it does.
func MembersReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, memberFunctions)
}

// functionsReady reports whether schema holds each of functions, which the role of db may call.
func functionsReady(ctx context.Context, db *sql.DB, schema string, functions []string) (bool, error) {
	if db == nil {
		return false, errors.New("tenant: no database")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return false, err
	}
	for _, function := range functions {
		var ready bool
		if err := db.QueryRowContext(ctx, "SELECT coalesce(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure($1), 'EXECUTE'), false)",
			quotedSchema+"."+function).Scan(&ready); err != nil {
			return false, fmt.Errorf("tenant: look for the list of members: %w", err)
		}
		if !ready {
			return false, nil
		}
	}
	return true, nil
}

// FillMembers gives each active tenant of the tenant list of schema that has no member and no opening its own person:
// person gives the subject of the person whose subject claim is a tenant ID, or an error for an ID that no person can
// have. The migration job of a service that fills the list of members from its subject claim runs it as the owner role
// after the text of MembersMigration, again on each release (ST-SUP-RP04-LC12). It gives how many tenants it filled, and
// how many it left with no member. Each tenant is a transaction of its own, so it holds no lock while it goes on.
func FillMembers(ctx context.Context, db Querier, schema string, person func(tenantID string) (string, error)) (filled, left int, err error) {
	if db == nil || person == nil {
		return 0, 0, errors.New("tenant: the fill of the list of members needs a database and the person of a tenant")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return 0, 0, err
	}
	next := func(after string) ([]Tenant, error) {
		rows, err := db.QueryContext(ctx, "SELECT t.tenant_id FROM "+quotedSchema+".stego_tenants AS t WHERE t.retired_at IS NULL AND t.tenant_id > $1"+
			" AND NOT EXISTS (SELECT 1 FROM "+quotedSchema+".stego_members AS m WHERE m.tenant_id = t.tenant_id)"+
			" AND NOT EXISTS (SELECT 1 FROM "+quotedSchema+".stego_openings AS o WHERE o.tenant_id = t.tenant_id)"+
			" ORDER BY t.tenant_id LIMIT $2", after, MaxListPage)
		if err != nil {
			return nil, err
		}
		return scanTenants(rows)
	}
	after := ""
	for {
		page, err := next(after)
		if err != nil {
			return filled, left, fmt.Errorf("tenant: read the tenants with no member: %w", err)
		}
		if len(page) == 0 {
			return filled, left, nil
		}
		for _, t := range page {
			after = t.id
			subject, err := person(t.id)
			if err != nil {
				left++
				continue
			}
			var adopted bool
			if err := db.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_adopt_own($1, $2)", subject, t.id).Scan(&adopted); err != nil {
				return filled, left, fmt.Errorf("tenant: fill the list of members for %s: %w", t.id, err)
			}
			if adopted {
				filled++
			} else {
				left++
			}
		}
	}
}

// scanTenants reads each row of rows, whose one column is a tenant column, and closes rows.
func scanTenants(rows *sql.Rows) ([]Tenant, error) {
	defer rows.Close()
	var tenants []Tenant
	for rows.Next() {
		t, err := ScanRows(rows)
		if err != nil {
			return nil, err
		}
		tenants = append(tenants, t)
	}
	return tenants, rows.Err()
}

// Opening is what an opening of a tenant needs beside the tenant and the person (ST-SUP-RP04-LC13, ST-DECL-INV113).
type Opening struct {
	// Schema is the schema of the tenant list.
	Schema string
	// Key is the digest of the idempotency key of the request.
	Key [OpeningKeySize]byte
	// PerPerson is the most tenants that one person may have opened and that are not retired, and PerWindow the most new
	// tenants of the service in one OpenWindow, whoever made them.
	PerPerson, PerWindow int
	// LockTimeout bounds each wait of the opening for a lock, at least one millisecond.
	LockTimeout time.Duration
}

// OpenTenant makes the new tenant t for principal in the tenant list, and runs hooks in order, all in one transaction
// with t set, and commits only when every hook succeeds (ST-SUP-RP04-LC13). The caller builds t from the Decision of the
// opening, with a random ID that no request gave. When the person has opened a tenant with the key of the opening,
// OpenTenant changes nothing, runs no hook and gives that tenant, or ErrRetired when it is retired since, so one key
// never makes two tenants. It gives ErrTenantLimit, ErrMemberLimit or *OpenBusy, and changes nothing, for an opening over
// a limit. Two openings of one person, and two that count the window, come one after the other, so no limit is passed
// when they run at one time; a wait that ends at LockTimeout is an error with the SQLSTATE 55P03.
func OpenTenant(ctx context.Context, db *sql.DB, opening Opening, t Tenant, principal seal.Principal, hooks []Hook) (Tenant, error) {
	if t.IsZero() {
		return Tenant{}, ErrZero
	}
	person, ok := seal.SubjectOf(principal)
	switch {
	case !ok:
		return Tenant{}, errors.New("tenant: the opening of a tenant needs the principal of a person")
	case opening.PerPerson < 1 || opening.PerPerson > MaxTenantsPerPerson || opening.PerWindow < 1:
		return Tenant{}, errors.New("tenant: the opening of a tenant needs its two limits")
	case opening.LockTimeout < time.Millisecond:
		return Tenant{}, errors.New("tenant: the opening of a tenant needs a lock timeout of one millisecond or more")
	}
	quotedSchema, err := quoteName("schema", opening.Schema)
	if err != nil {
		return Tenant{}, err
	}
	// Each statement of READ COMMITTED sees what committed before it, so the counts after a lock hold what the holder
	// before wrote, whatever the default isolation of the database is.
	tx, err := Begin(ctx, db, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return Tenant{}, err
	}
	fail := func(err error) (Tenant, error) {
		_ = tx.Rollback()
		return Tenant{}, err
	}
	if err := setLockTimeout(ctx, tx, opening.LockTimeout); err != nil {
		return fail(err)
	}
	var outcome string
	var opened column
	var wait float64
	if err := tx.QueryRowContext(ctx, "SELECT o_outcome, o_tenant, o_wait FROM "+quotedSchema+".stego_open_tenant($1, $2, $3, $4, $5)",
		t.id, person, opening.Key[:], opening.PerPerson, opening.PerWindow).Scan(&outcome, &opened, &wait); err != nil {
		return fail(fmt.Errorf("tenant: open the tenant %s: %w", t.id, err))
	}
	switch outcome {
	case "opened":
	case "again":
		_ = tx.Rollback()
		return New(opened)
	case "retired":
		return fail(fmt.Errorf("%w: %s", ErrRetired, opened.id))
	case "tenant_limit":
		return fail(ErrTenantLimit)
	case "member_limit":
		return fail(ErrMemberLimit)
	case "busy":
		return fail(&OpenBusy{Wait: max(time.Duration(wait*float64(time.Second)), time.Second)})
	default:
		return fail(fmt.Errorf("tenant: the opening of a tenant ended with the outcome %q", outcome))
	}
	if err := runHooks(ctx, tx, t, hooks); err != nil {
		return fail(err)
	}
	if err := Commit(ctx, tx, t); err != nil {
		return Tenant{}, err
	}
	return t, nil
}

// ChangeAdmins runs hooks in order in one transaction with t set, which holds the entry of t in the tenant list alone as
// a Provision and a Retire do, and commits only when every hook succeeds (ST-SUP-RC27-OC21). It gives ErrNotProvisioned,
// and runs no hook, when t is not an active tenant of the list. The hooks write the administrators with SetAdmins.
func ChangeAdmins(ctx context.Context, db *sql.DB, schema string, t Tenant, hooks []Hook) error {
	if t.IsZero() {
		return ErrZero
	}
	tx, err := Begin(ctx, db, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = tx.Rollback()
		return err
	}
	if _, err := tx.ExecContext(ctx, fmt.Sprintf(listLock, ""), t.id); err != nil {
		return fail(fmt.Errorf("tenant: take the lock of the tenant list for %s: %w", t.id, err))
	}
	switch active, err := ActiveIn(ctx, querier{tx: tx}, schema, t); {
	case err != nil:
		return fail(err)
	case !active:
		return fail(fmt.Errorf("%w: %s", ErrNotProvisioned, t.id))
	}
	if err := runHooks(ctx, tx, t, hooks); err != nil {
		return fail(err)
	}
	return Commit(ctx, tx, t)
}

// SetAdmins makes the members of t in schema exactly persons, through q, the transaction of a hook of Provision or
// ChangeAdmins, and gives the persons who were members and are none now. persons are the subjects of the
// administrators, as type:id. It gives ErrMemberLimit when one of them belongs to MaxMemberships other tenants, and the
// caller must then roll the transaction back.
//
// A person who is taken out belongs to the tenant no more, because each member is an administrator: the list of members
// holds no role.
func SetAdmins(ctx context.Context, q Querier, schema string, t Tenant, persons []string) (removed []string, err error) {
	if t.IsZero() {
		return nil, ErrZero
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := q.QueryContext(ctx, "SELECT o_outcome, o_person FROM "+quotedSchema+".stego_set_admins($1, $2)", t.id, persons)
	if err != nil {
		return nil, fmt.Errorf("tenant: set the administrators of %s: %w", t.id, err)
	}
	defer rows.Close()
	limited, inactive := false, false
	for rows.Next() {
		var outcome string
		var person sql.NullString
		if err := rows.Scan(&outcome, &person); err != nil {
			return nil, fmt.Errorf("tenant: set the administrators of %s: %w", t.id, err)
		}
		switch outcome {
		case "removed":
			removed = append(removed, person.String)
		case "member_limit":
			limited = true
		default:
			inactive = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: set the administrators of %s: %w", t.id, err)
	}
	switch {
	case inactive:
		return nil, fmt.Errorf("%w: %s", ErrNotProvisioned, t.id)
	case limited:
		return nil, ErrMemberLimit
	}
	return removed, nil
}

// EndMembers deletes each member of t in schema, through q, the transaction of a hook of Retire (ST-SUP-RC27-OC12). It
// is an error for a tenant that is not retired. The opening row of t stays.
func EndMembers(ctx context.Context, q Querier, schema string, t Tenant) error {
	if t.IsZero() {
		return ErrZero
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_end_members($1)", t.id); err != nil {
		return fmt.Errorf("tenant: end the members of %s: %w", t.id, err)
	}
	return nil
}

// undefinedFunction tells whether err is the answer of a database that lacks the function of the statement.
func undefinedFunction(err error) bool {
	var answer interface{ SQLState() string }
	return errors.As(err, &answer) && answer.SQLState() == "42883"
}
