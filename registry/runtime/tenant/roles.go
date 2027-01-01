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

// Limits of the roles and the invitations of a tenant (ST-DECL-INV122).
const (
	// MaxRoles is the most roles that one member holds, and that one invitation names.
	MaxRoles = 8
	// MaxMembers and MaxOpenInvitations are the largest limits that a declaration may state for one tenant.
	MaxMembers         = 10_000
	MaxOpenInvitations = 1_000
	// MinInvitationLife and MaxInvitationLife bound the life of an invitation.
	MinInvitationLife = time.Hour
	MaxInvitationLife = 7 * 24 * time.Hour
	// MaxMemberPage is the largest page of MembersOf.
	MaxMemberPage = 200
	// InvitationDigestSize is the size of the digest of the secret of an invitation: one SHA-256.
	InvitationDigestSize = 32
)

// The refusals of a change of the members of a tenant.
var (
	// ErrLastAdmin is the error of a change that would leave the tenant with no administrator.
	ErrLastAdmin = errors.New("tenant: the change would leave the tenant with no administrator")
	// ErrNoMember is the error of a change of a person who is no member of the tenant.
	ErrNoMember = errors.New("tenant: the person is no member of the tenant")
	// ErrNoInvitation is the error of a secret that admits this person to nothing, whatever the cause, and of an
	// invitation that the tenant does not have.
	ErrNoInvitation = errors.New("tenant: there is no such invitation")
	// ErrMemberExists is the error of the acceptance of an invitation by a person who is a member already.
	ErrMemberExists = errors.New("tenant: the person is a member of the tenant already")
	// ErrTenantFull is the error of the acceptance of an invitation to a tenant that has as many members as the
	// declaration allows.
	ErrTenantFull = errors.New("tenant: the tenant has as many members as the service allows")
	// ErrInvitationLimit is the error of an invitation over the number of open ones that the declaration allows.
	ErrInvitationLimit = errors.New("tenant: the tenant has as many open invitations as the service allows")
)

// adminRolePlaceholder stands for the admin relation, as an SQL text, in rolesText.
const adminRolePlaceholder = "{{admin_role}}"

// rolesText creates the roles of the members of a tenant and its invitations (ST-SUP-RP04-LC14, ST-SUP-RP04-LC15), for
// a service that declares tenancy.members. It runs after membersText, and gives the functions of that text whose
// signature it keeps a body that writes the admin role too, so a pod of the release before still works.
//
// A row of stego_member_roles is a role that a member holds, by the name of its relation, which is the one ID that the
// authorization provider has for it. It is the record of what STEGO wrote there: no decision reads it. Each member has
// one role or more. A member of a release that had no roles is an administrator, so a run of the text gives each member
// with no role the admin role.
//
// The runtime role has no privilege on the two tables, and calls the functions only. Each change takes the locks in one
// order: the lock of the tenant in the tenant list, the lock of its members, and then the lock of each person whose
// memberships it adds. stego_lock_members takes the first two, and each function that writes calls it.
var rolesText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_member_roles (
	tenant_id text NOT NULL,
	person text NOT NULL,
	role text NOT NULL CHECK (octet_length(role) BETWEEN 1 AND 64),
	PRIMARY KEY (tenant_id, person, role),
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_invitations (
	invitation_id uuid PRIMARY KEY,
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
	roles text[] NOT NULL CHECK (cardinality(roles) BETWEEN 1 AND 8),
	inviter text NOT NULL CHECK (octet_length(inviter) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL,
	accepted_by text CHECK (octet_length(accepted_by) BETWEEN 1 AND 255),
	withdrawn_at timestamptz
);
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_invitations_tenant_id'"),
	"CREATE INDEX IF NOT EXISTS stego_invitations_tenant_id ON {{schema}}.stego_invitations (tenant_id);") + `
` + admissionTables + recoveryText + `REVOKE ALL ON {{schema}}.stego_member_roles, {{schema}}.stego_invitations FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_invitations AS i USING {{schema}}.stego_tenants AS t
	WHERE t.tenant_id = i.tenant_id AND t.retired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.stego_lock_members(p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_lock_members: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('stego.tenant-list:' || p_tenant, 0));
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.members:' || p_tenant, 0));
	RETURN EXISTS (SELECT 1 FROM {{schema}}.stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL);
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_add_member(p_person text, p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_room boolean := {{schema}}.stego_member_room(p_person);
BEGIN
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE person = p_person AND tenant_id = p_tenant) THEN
		IF NOT v_room THEN
			RETURN false;
		END IF;
		INSERT INTO {{schema}}.stego_members (person, tenant_id) VALUES (p_person, p_tenant);
		-- The operator admits the person, so a block of an administrator ends.
		DELETE FROM {{schema}}.stego_join_blocks WHERE tenant_id = p_tenant AND person = p_person;
	END IF;
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) VALUES (p_tenant, p_person, {{admin_role}}) ON CONFLICT DO NOTHING;
	RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_invitations(p_tenant text, p_person text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	UPDATE {{schema}}.stego_invitations SET withdrawn_at = pg_catalog.now()
		WHERE tenant_id = p_tenant AND inviter = p_person AND accepted_by IS NULL AND withdrawn_at IS NULL;
	DELETE FROM {{schema}}.stego_recoveries WHERE tenant_id = p_tenant AND maker = p_person AND used_by IS NULL;
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_drop_member(p_tenant text, p_person text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	DELETE FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant AND accepted_by = p_person;
	DELETE FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person;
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
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN QUERY SELECT 'inactive'::text, NULL::text;
		RETURN;
	END IF;
	FOR v_person IN SELECT p.person FROM (SELECT DISTINCT pg_catalog.unnest(p_persons) AS person) AS p ORDER BY p.person COLLATE "C" LOOP
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
	END LOOP;
	FOR v_person IN DELETE FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.role = {{admin_role}}
		AND r.person <> ALL (p_persons) RETURNING r.person LOOP
		PERFORM {{schema}}.stego_end_invitations(p_tenant, v_person);
		IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = v_person) THEN
			PERFORM {{schema}}.stego_drop_member(p_tenant, v_person);
		END IF;
		RETURN QUERY SELECT 'removed'::text, v_person;
	END LOOP;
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
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_join_blocks WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_members WHERE tenant_id = p_tenant;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_roles_of(p_tenant text, p_person text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT r.role FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY r.role COLLATE "C"
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_members_page(p_tenant text, p_after text, p_limit integer)
RETURNS TABLE (o_person text, o_added_at timestamptz, o_role text, o_way text, o_source uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT m.person, m.added_at, r.role, j.way, j.source_id
	FROM (SELECT person, tenant_id, added_at FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person COLLATE "C" > p_after
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY person COLLATE "C" LIMIT p_limit) AS m
	JOIN {{schema}}.stego_member_roles AS r ON r.tenant_id = m.tenant_id AND r.person = m.person
	LEFT JOIN {{schema}}.stego_joins AS j ON j.tenant_id = m.tenant_id AND j.person = m.person
	ORDER BY m.person COLLATE "C", r.role COLLATE "C"
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_set_roles(p_tenant text, p_person text, p_roles text[]) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_lost boolean;
BEGIN
	IF p_person IS NULL OR p_roles IS NULL OR pg_catalog.array_position(p_roles, NULL) IS NOT NULL OR pg_catalog.cardinality(p_roles) > 8 THEN
		RAISE EXCEPTION 'stego_set_roles: no person or no roles';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN 'no_member';
	END IF;
	DELETE FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role <> ALL (p_roles);
	v_lost := FOUND;
	IF v_lost AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}})
		AND NOT ({{admin_role}} = ANY (p_roles)) THEN
		RETURN 'last_admin';
	END IF;
	IF v_lost THEN
		PERFORM {{schema}}.stego_end_invitations(p_tenant, p_person);
	END IF;
	IF pg_catalog.cardinality(p_roles) = 0 THEN
		PERFORM {{schema}}.stego_drop_member(p_tenant, p_person);
		RETURN 'set';
	END IF;
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM pg_catalog.unnest(p_roles) AS r (role)
		ON CONFLICT DO NOTHING;
	RETURN 'set';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invite(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_roles text[], p_life double precision, p_max_open integer)
RETURNS TABLE (o_outcome text, o_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 604800 OR p_max_open IS NULL OR p_max_open < 1
		OR {{admin_role}} = ANY (p_roles) THEN
		RAISE EXCEPTION 'stego_invite: no ID, no digest, no limit, or the admin role';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_inviter) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz;
		RETURN;
	END IF;
	-- An invitation that a member accepted stays, because the list of members names it.
	DELETE FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL AND expires_at <= pg_catalog.now();
	IF (SELECT count(*) FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL AND withdrawn_at IS NULL) >= p_max_open THEN
		RETURN QUERY SELECT 'full'::text, NULL::timestamptz;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_invitations (invitation_id, tenant_id, digest, roles, inviter, expires_at)
		VALUES (p_id, p_tenant, p_digest, p_roles, p_inviter, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)) RETURNING expires_at INTO v_expires;
	RETURN QUERY SELECT 'made'::text, v_expires;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invitations_open(p_tenant text)
RETURNS TABLE (o_id uuid, o_roles text[], o_inviter text, o_made_at timestamptz, o_expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT i.invitation_id, i.roles, i.inviter, i.made_at, i.expires_at FROM {{schema}}.stego_invitations AS i
		WHERE i.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND i.accepted_by IS NULL AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now()
		ORDER BY i.expires_at, i.invitation_id LIMIT 1000
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invitation(p_tenant text, p_id uuid) RETURNS TABLE (o_state text, o_roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT CASE WHEN i.accepted_by IS NOT NULL THEN 'accepted' WHEN i.withdrawn_at IS NOT NULL THEN 'withdrawn'
		WHEN i.expires_at <= pg_catalog.now() THEN 'expired' ELSE 'open' END, i.roles
	FROM {{schema}}.stego_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_id AND p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_withdraw(p_tenant text, p_id uuid) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	UPDATE {{schema}}.stego_invitations SET withdrawn_at = pg_catalog.now() WHERE tenant_id = p_tenant AND invitation_id = p_id
		AND accepted_by IS NULL AND withdrawn_at IS NULL AND expires_at > pg_catalog.now();
	RETURN (SELECT o_state FROM {{schema}}.stego_invitation(p_tenant, p_id));
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invitation_of(p_digest bytea, p_person text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT i.tenant_id FROM {{schema}}.stego_invitations AS i JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = i.tenant_id
		WHERE i.digest = p_digest AND t.retired_at IS NULL AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now()
		AND (i.accepted_by IS NULL OR i.accepted_by = p_person)
$$;

` + admissionText + `CREATE OR REPLACE FUNCTION {{schema}}.stego_accept(p_tenant text, p_digest bytea, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_declared text[], p_max_members integer)
RETURNS TABLE (o_outcome text, o_id uuid, o_roles text[])
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_id uuid;
	v_roles text[];
	v_accepted text;
	v_member boolean;
	v_outcome text;
BEGIN
	IF p_person IS NULL OR p_declared IS NULL THEN
		RAISE EXCEPTION 'stego_accept: no person or no roles';
	END IF;
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		SELECT i.invitation_id, i.roles, i.accepted_by INTO v_id, v_roles, v_accepted FROM {{schema}}.stego_invitations AS i
			WHERE i.tenant_id = p_tenant AND i.digest = p_digest AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now();
	END IF;
	v_member := EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person);
	IF v_id IS NULL OR v_accepted <> p_person OR (v_accepted IS NOT NULL AND NOT v_member)
		OR NOT v_roles OPERATOR(pg_catalog.<@) p_declared OR {{admin_role}} = ANY (v_roles) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid, NULL::text[];
		RETURN;
	END IF;
	IF v_accepted IS NOT NULL THEN
		RETURN QUERY SELECT 'again'::text, v_id, v_roles;
		RETURN;
	END IF;
	v_outcome := {{schema}}.stego_admit(p_tenant, p_person, p_sign_in_id, p_sign_in, 'invitation', v_id, v_roles, p_max_members);
	IF v_outcome = 'joined' THEN
		UPDATE {{schema}}.stego_invitations SET accepted_by = p_person WHERE invitation_id = v_id;
	END IF;
	RETURN QUERY SELECT v_outcome, v_id, v_roles;
END
$$;

INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) SELECT m.tenant_id, m.person, {{admin_role}} FROM {{schema}}.stego_members AS m
	WHERE NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = m.tenant_id AND r.person = m.person) ON CONFLICT DO NOTHING;

REVOKE ALL ON FUNCTION {{schema}}.stego_end_invitations(text, text) FROM PUBLIC, {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_drop_member(text, text) FROM PUBLIC, {{runtime_role}};
`

// roleFunctions are the functions of rolesText that the runtime role calls, with their argument types.
var roleFunctions = []string{"stego_lock_members(text)", "stego_roles_of(text, text)", "stego_members_page(text, text, integer)",
	"stego_set_roles(text, text, text[])", "stego_invite(text, uuid, text, bytea, text[], double precision, integer)", "stego_invitations_open(text)",
	"stego_invitation(text, uuid)", "stego_withdraw(text, uuid)", "stego_invitation_of(bytea, text)", "stego_accept(text, bytea, text, uuid, bytea, text[], integer)",
	"stego_admit(text, text, uuid, bytea, text, uuid, text[], integer)", "stego_block_join(text, text)",
	"stego_make_recovery(text, uuid, text, text, bytea, double precision, double precision)", "stego_open_recovery(text)", "stego_withdraw_recovery(text, text)", "stego_recovery_of(bytea)", "stego_recover_account(text, bytea, text, text, uuid)"}

// MemberRolesMigration returns the SQL text that creates the roles of the members and the invitations in schema, for the
// migration job to run as the owner role in the transaction of the text of MembersMigration and after it
// (ST-SUP-RP04-LC15). adminRole is the admin relation of the tenant provisioning. The text runs again with no error on a
// database that it made.
func MemberRolesMigration(schema, runtimeRole, adminRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	if !roleName(adminRole) {
		return "", fmt.Errorf("tenant: the admin role %q is no name of a relation", adminRole)
	}
	text := rolesText
	for _, function := range roleFunctions {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {{schema}}." + function + " TO {{runtime_role}};\n"
	}
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, adminRolePlaceholder, "'"+adminRole+"'::text", maxMembershipsPlaceholder, strconv.Itoa(MaxMemberships)).Replace(text), nil
}

// roleName tells whether role is a name that a relation can have, so an SQL text holds it as it is.
func roleName(role string) bool {
	if role == "" || len(role) > 64 {
		return false
	}
	for _, r := range role {
		if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '_' {
			return false
		}
	}
	return true
}

// MemberRolesReady is MembersReady for the roles of the members and the invitations.
func MemberRolesReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, roleFunctions)
}

// ChangeMembers runs hooks in order in one transaction with t set, which holds the shared lock of t in the tenant list
// and the lock of its members, so changes of the members of one tenant come one after the other, and commits only when
// every hook succeeds (ST-SUP-RP04-LC15). It gives ErrNotProvisioned, and runs no hook, when t is not an active tenant.
// lockTimeout bounds each wait for a lock; a wait that ends at it is an error with the SQLSTATE 55P03.
func ChangeMembers(ctx context.Context, db *sql.DB, schema string, t Tenant, lockTimeout time.Duration, hooks []Hook) error {
	switch {
	case t.IsZero():
		return ErrZero
	case lockTimeout < time.Millisecond:
		return errors.New("tenant: the change of the members needs a lock timeout of one millisecond or more")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return err
	}
	tx, err := Begin(ctx, db, t, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = tx.Rollback()
		return err
	}
	if err := setLockTimeout(ctx, tx, lockTimeout); err != nil {
		return fail(err)
	}
	var active bool
	if err := tx.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_lock_members($1)", t.id).Scan(&active); err != nil {
		return fail(fmt.Errorf("tenant: take the locks of the members of %s: %w", t.id, err))
	}
	if !active {
		return fail(fmt.Errorf("%w: %s", ErrNotProvisioned, t.id))
	}
	if err := runHooks(ctx, tx, t, hooks); err != nil {
		return fail(err)
	}
	return Commit(ctx, tx, t)
}

// RolesOf gives the roles that person holds in t, in byte order, through q, an open transaction of t; none for a person
// who is no member. It is what STEGO wrote, for a change of the roles; it decides nothing.
func RolesOf(ctx context.Context, q Querier, schema string, t Tenant, person string) ([]string, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_roles_of($1, $2)", "*", person)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the roles of a member: %w", err)
	}
	defer rows.Close()
	var roles []string
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, fmt.Errorf("tenant: read the roles of a member: %w", err)
		}
		roles = append(roles, role)
	}
	return roles, rows.Err()
}

// SetRoles makes the roles of person in t exactly roles, through q, the transaction of a hook of ChangeMembers, and with
// none it takes the person out of the tenant. It gives ErrNoMember for a person who is no member, and ErrLastAdmin for a
// change that leaves no administrator; the caller must then roll the transaction back. When the person loses a role,
// each open invitation that they made ends.
func SetRoles(ctx context.Context, q Querier, schema string, t Tenant, person string, roles []string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if roles == nil {
		roles = []string{}
	}
	var outcome string
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_set_roles($1, $2, $3)", t.id, person, roles).Scan(&outcome); err != nil {
		return fmt.Errorf("tenant: set the roles of a member of %s: %w", t.id, err)
	}
	switch outcome {
	case "set":
		return nil
	case "no_member":
		return ErrNoMember
	case "last_admin":
		return ErrLastAdmin
	}
	return fmt.Errorf("tenant: the change of a member ended with the outcome %q", outcome)
}

// MemberRow is one member of a tenant: the subject type:id of the person, the roles in byte order, the time of the
// membership, and the way by which they came with the ID of the invitation, the domain or the directory record, both ""
// for a member whom the opening of the tenant or the operator made.
type MemberRow struct {
	Person  string
	Roles   []string
	AddedAt time.Time
	Way     Way
	Source  string
}

// MembersOf gives, through q, an open transaction of t, a page of at most limit members of t whose persons come after
// after in byte order, and whether more come after them.
func MembersOf(ctx context.Context, q Querier, schema string, t Tenant, after string, limit int) (members []MemberRow, more bool, err error) {
	if limit < 1 || limit > MaxMemberPage {
		return nil, false, fmt.Errorf("tenant: a page of members has 1 to %d of them", MaxMemberPage)
	}
	rows, err := memberQuery(ctx, q, schema, t, "stego_members_page($1, $2, $3)", "o_person, o_added_at, o_role, o_way, o_source::text", after, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("tenant: read the members: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var row MemberRow
		var role string
		var way, source sql.NullString
		if err := rows.Scan(&row.Person, &row.AddedAt, &role, &way, &source); err != nil {
			return nil, false, fmt.Errorf("tenant: read the members: %w", err)
		}
		if n := len(members); n > 0 && members[n-1].Person == row.Person {
			members[n-1].Roles = append(members[n-1].Roles, role)
			continue
		}
		row.Roles, row.Way, row.Source = []string{role}, Way(way.String), source.String
		members = append(members, row)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("tenant: read the members: %w", err)
	}
	if len(members) > limit {
		return members[:limit], true, nil
	}
	return members, false, nil
}

// NewInvitation is an invitation to make: its ID, the digest of its secret, the roles that it gives, the person who
// makes it, its life, and the most open invitations of the tenant.
type NewInvitation struct {
	ID      string
	Digest  [InvitationDigestSize]byte
	Roles   []string
	Inviter string
	Life    time.Duration
	MaxOpen int
}

// Invite makes an invitation to t, through q, the transaction of a hook of ChangeMembers, and gives its end time
// (ST-SUP-RP04-LC14). It gives ErrNoMember when the person who makes it is no member, and ErrInvitationLimit when the
// tenant has MaxOpen open ones. It never takes the secret, only its digest.
func Invite(ctx context.Context, q Querier, schema string, t Tenant, invitation NewInvitation) (time.Time, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return time.Time{}, err
	}
	if invitation.Life <= 0 || invitation.Life > MaxInvitationLife || len(invitation.Roles) < 1 || len(invitation.Roles) > MaxRoles {
		return time.Time{}, errors.New("tenant: an invitation needs its life and 1 to 8 roles")
	}
	var outcome string
	var expires sql.NullTime
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_expires_at FROM "+quotedSchema+".stego_invite($1, $2::uuid, $3, $4, $5, $6, $7)",
		t.id, invitation.ID, invitation.Inviter, invitation.Digest[:], invitation.Roles, invitation.Life.Seconds(), invitation.MaxOpen).Scan(&outcome, &expires); err != nil {
		return time.Time{}, fmt.Errorf("tenant: make an invitation to %s: %w", t.id, err)
	}
	switch outcome {
	case "made":
		return expires.Time, nil
	case "no_member":
		return time.Time{}, ErrNoMember
	case "full":
		return time.Time{}, ErrInvitationLimit
	}
	return time.Time{}, fmt.Errorf("tenant: the making of an invitation ended with the outcome %q", outcome)
}

// InvitationRow is one open invitation of a tenant, with no digest.
type InvitationRow struct {
	ID             string
	Roles          []string
	Inviter        string
	MadeAt, EndsAt time.Time
}

// OpenInvitations gives the open invitations of t, the first to end first, through q, an open transaction of t.
func OpenInvitations(ctx context.Context, q Querier, schema string, t Tenant) ([]InvitationRow, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_invitations_open($1)", "o_id::text, pg_catalog.array_to_string(o_roles, ','), o_inviter, o_made_at, o_expires_at")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the open invitations: %w", err)
	}
	defer rows.Close()
	var invitations []InvitationRow
	for rows.Next() {
		var row InvitationRow
		var roles string
		if err := rows.Scan(&row.ID, &roles, &row.Inviter, &row.MadeAt, &row.EndsAt); err != nil {
			return nil, fmt.Errorf("tenant: read the open invitations: %w", err)
		}
		row.Roles = strings.Split(roles, ",")
		invitations = append(invitations, row)
	}
	return invitations, rows.Err()
}

// The states of an invitation that InvitationState and Withdraw give.
const (
	InvitationOpen      = "open"
	InvitationWithdrawn = "withdrawn"
	InvitationAccepted  = "accepted"
	InvitationExpired   = "expired"
)

// InvitationState gives the state and the roles of the invitation id of t, through q, an open transaction of t, or
// ErrNoInvitation when t has none of that ID.
func InvitationState(ctx context.Context, q Querier, schema string, t Tenant, id string) (state string, roles []string, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return "", nil, err
	}
	var names string
	switch err := q.QueryRowContext(ctx, "SELECT o_state, pg_catalog.array_to_string(o_roles, ',') FROM "+quotedSchema+".stego_invitation($1, $2::uuid)", t.id, id).Scan(&state, &names); {
	case errors.Is(err, sql.ErrNoRows):
		return "", nil, ErrNoInvitation
	case err != nil:
		return "", nil, fmt.Errorf("tenant: read an invitation: %w", err)
	}
	return state, strings.Split(names, ","), nil
}

// Withdraw ends the invitation id of t when it is open, through q, the transaction of a hook of ChangeMembers, and gives
// the state that it has then, or ErrNoInvitation.
func Withdraw(ctx context.Context, q Querier, schema string, t Tenant, id string) (state string, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return "", err
	}
	var after sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_withdraw($1, $2::uuid)", t.id, id).Scan(&after); err != nil {
		return "", fmt.Errorf("tenant: withdraw an invitation of %s: %w", t.id, err)
	}
	if !after.Valid {
		return "", ErrNoInvitation
	}
	return after.String, nil
}

// GivenSecret is the secret of an invitation that a person gave: its digest, and the schema of the invitations.
type GivenSecret struct {
	Schema string
	Digest [InvitationDigestSize]byte
}

// Invited gives the tenant of the invitation of secret, for principal, the person who gave it: one that is live, or one
// that this person accepted and that has not reached its end time. The tenant comes from the row, through the row reader
// (ST-SUP-RP04-LC01). For each other secret it gives ErrNoInvitation, whatever the cause (ST-SUP-RP04-LC14).
func Invited(ctx context.Context, db *sql.DB, secret GivenSecret, principal seal.Principal) (Tenant, error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return Tenant{}, errors.New("tenant: an invitation needs the principal of a person")
	}
	quotedSchema, err := quoteName("schema", secret.Schema)
	if err != nil {
		return Tenant{}, err
	}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id FROM "+quotedSchema+".stego_invitation_of($1, $2) AS i (tenant_id)", secret.Digest[:], person)
	if err != nil {
		return Tenant{}, fmt.Errorf("tenant: read the tenant of an invitation: %w", err)
	}
	tenants, err := scanTenants(rows)
	if err != nil {
		return Tenant{}, fmt.Errorf("tenant: read the tenant of an invitation: %w", err)
	}
	if len(tenants) != 1 {
		return Tenant{}, ErrNoInvitation
	}
	return tenants[0], nil
}

// Acceptance is what Accept did: the ID of the invitation and its roles, and whether the person joined by an earlier
// call, so this one changed nothing.
type Acceptance struct {
	Invitation string
	Roles      []string
	Again      bool
}

// Accept makes who a member of t with the roles of the invitation whose secret has the digest digest, as Admit does
// (ST-SUP-RP04-LC14), through q, the transaction of a hook of ChangeMembers for the tenant that Invited gave. It reads the
// invitation again under the locks. declared are the roles that the release declares: an invitation with another one is
// no longer good, and neither is one that is older than the removal of the person. It gives ErrNoInvitation,
// ErrMemberExists, ErrTenantFull for maxMembers, or ErrMemberLimit, and has then changed nothing.
func Accept(ctx context.Context, q Querier, schema string, t Tenant, digest [InvitationDigestSize]byte, who Newcomer, declared []string, maxMembers int) (Acceptance, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return Acceptance{}, err
	}
	person, ok := seal.SubjectOf(who.Principal)
	if !ok {
		return Acceptance{}, errors.New("tenant: an invitation needs the principal of a person")
	}
	var outcome string
	var id, roles sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_id::text, pg_catalog.array_to_string(o_roles, ',') FROM "+quotedSchema+".stego_accept($1, $2, $3, $4::uuid, $5, $6, $7)",
		t.id, digest[:], person, who.SignIn, who.Digest[:], declared, maxMembers).Scan(&outcome, &id, &roles); err != nil {
		return Acceptance{}, fmt.Errorf("tenant: accept an invitation to %s: %w", t.id, err)
	}
	switch outcome {
	case "joined", "again":
		return Acceptance{Invitation: id.String, Roles: strings.Split(roles.String, ","), Again: outcome == "again"}, nil
	case "gone", "blocked":
		return Acceptance{}, ErrNoInvitation
	case "already":
		return Acceptance{}, ErrMemberExists
	}
	return Acceptance{}, admissionError(outcome)
}

// memberSchema quotes schema for a statement on the members of t.
func memberSchema(schema string, t Tenant) (string, error) {
	if t.IsZero() {
		return "", ErrZero
	}
	return quoteName("schema", schema)
}

// memberQuery reads columns of call, a function on the members of t whose first argument is the tenant.
func memberQuery(ctx context.Context, q Querier, schema string, t Tenant, call, columns string, args ...any) (*sql.Rows, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return nil, err
	}
	return q.QueryContext(ctx, "SELECT "+columns+" FROM "+quotedSchema+"."+call, append([]any{t.id}, args...)...)
}
