package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// This file holds the shares: a person who is no member of a tenant, or one who is, gets one relation on one row of it, by
// an invitation to that row (ST-SUP-RP04-LC23). A person with a share and no membership is a guest: the tenant check
// admits them to the tenant, and the authorization provider alone decides what they reach there.

// Limits of the shares (ST-SUP-RP04-LC23).
const (
	// DefaultPersonShares and MaxPersonShares are the default and the largest number of the shares that one person holds
	// in one tenant.
	DefaultPersonShares = 100
	MaxPersonShares     = 1_000
	// DefaultShareTenants and MaxShareTenants are the default and the largest number of the active tenants in which one
	// person holds a share.
	DefaultShareTenants = 1_000
	MaxShareTenants     = 5_000
	// MaxGuests and MaxRowPeople are the largest limits that a declaration may state: the guests of one tenant, and the
	// people with a share on one row.
	MaxGuests    = 10_000
	MaxRowPeople = 100
	// MaxSharePage is the largest page of a list of shares.
	MaxSharePage = 200
)

// The refusals of a change of the shares of a tenant.
var (
	// ErrNoShare is the error of the end of a share that the tenant does not have.
	ErrNoShare = errors.New("tenant: there is no such share")
	// ErrShareExists is the error of the acceptance of an invitation to a row by a person who holds that share already.
	ErrShareExists = errors.New("tenant: the person holds the share already")
	// ErrShareLimit is the error of the acceptance of an invitation to a row over a limit of the service.
	ErrShareLimit = errors.New("tenant: the row, the tenant or the person has as many shares as the service allows")
)

// lockMembersText makes stego_lock_members, which takes the lock of the tenant in the tenant list and then the lock of its
// members, and tells whether the tenant is active. The roles of the members and the shares both need it, and each can be
// there without the other.
const lockMembersText = `CREATE OR REPLACE FUNCTION {{schema}}.stego_lock_members(p_tenant text) RETURNS boolean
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
`

// sharesText creates the shares of a tenant and the invitations to its rows, for a service that declares guests. It runs
// after membersText, and after rolesText in a service that declares members.
//
// A row of stego_shares says that the person holds the relation on the row, which it names by the permanent ID of the
// entity and the ID of the row. The person is in the form of the list of members, <person type>:<account>, for a guest too.
// member tells which subject the tuple of the share has: the person type for a member, else guest. So a change of the
// members needs to know no cause: stego_settle_shares compares member with the list, gives each share whose tuple must
// change, and ends each share of a person whose membership ended. Until it did, stego_guest_tenants_of gives no tenant for
// such a share, so a person who was removed does not come back as a guest.
//
// The locks of an acceptance come in one order with those of the accounts: the tenant, the members, the sign-in when it has
// no account yet, and the person last. So an acceptance and a move of the sign-in (account.Migration) never wait on each
// other in a cycle, and the one that comes second sees what the first one did.
//
// The runtime role has no privilege on the two tables, and calls the functions only. The worker role calls none of them but
// stego_guests_allowed and stego_end_shares_of, and that one only in a service where it deletes rows that can be shared (SharesWorkerGrants). Each function that writes for one
// tenant takes the tenant of the transaction, and takes the locks of stego_lock_members first, but for
// stego_end_shares_of: the delete of a row runs it, while it holds the lock of that row. An acceptance locks the row after
// the members, and before it writes the share, so the two never wait on each other in a cycle, and no share is written for a
// row that is gone.
var sharesText = lockMembersText + blocksTable + `CREATE TABLE IF NOT EXISTS {{schema}}.stego_shares (
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	entity text NOT NULL CHECK (octet_length(entity) BETWEEN 1 AND 255),
	row_id text NOT NULL CHECK (octet_length(row_id) BETWEEN 1 AND 255),
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	relation text NOT NULL CHECK (octet_length(relation) BETWEEN 1 AND 64),
	member boolean NOT NULL,
	invitation_id uuid NOT NULL,
	shared_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, entity, row_id, person, relation)
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_share_invitations (
	invitation_id uuid PRIMARY KEY,
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
	entity text NOT NULL CHECK (octet_length(entity) BETWEEN 1 AND 255),
	row_id text NOT NULL CHECK (octet_length(row_id) BETWEEN 1 AND 255),
	relation text NOT NULL CHECK (octet_length(relation) BETWEEN 1 AND 64),
	inviter text NOT NULL CHECK (octet_length(inviter) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz NOT NULL,
	accepted_by text CHECK (octet_length(accepted_by) BETWEEN 1 AND 255)
);
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_shares_person'"),
	"CREATE INDEX IF NOT EXISTS stego_shares_person ON {{schema}}.stego_shares (person, tenant_id);") + `
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_share_invitations_row'"),
	"CREATE INDEX IF NOT EXISTS stego_share_invitations_row ON {{schema}}.stego_share_invitations (tenant_id, entity, row_id);") + `
REVOKE ALL ON {{schema}}.stego_shares, {{schema}}.stego_share_invitations FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_shares AS s USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = s.tenant_id AND t.retired_at IS NOT NULL;
DELETE FROM {{schema}}.stego_share_invitations AS i USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = i.tenant_id AND t.retired_at IS NOT NULL;
` + guestChoicesText + `
CREATE OR REPLACE FUNCTION {{schema}}.stego_guest_tenants_of(p_person text) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT DISTINCT s.tenant_id COLLATE "C" FROM {{schema}}.stego_shares AS s JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = s.tenant_id
		WHERE s.person = p_person AND NOT s.member AND t.retired_at IS NULL AND ` + guestChoice("s.tenant_id") + `
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = p_person AND m.tenant_id = s.tenant_id)
		ORDER BY 1 LIMIT 5000
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_settle_shares(p_tenant text, p_persons text[])
RETURNS TABLE (o_person text, o_entity text, o_row text, o_relation text, o_member boolean, o_ended boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	PERFORM {{schema}}.stego_lock_members(p_tenant);
	DELETE FROM {{schema}}.stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.accepted_by IS NULL
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = i.inviter AND m.tenant_id = p_tenant);
	RETURN QUERY DELETE FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND s.member AND (p_persons IS NULL OR s.person = ANY (p_persons))
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = s.person AND m.tenant_id = p_tenant)
		RETURNING s.person, s.entity, s.row_id, s.relation, true, true;
	RETURN QUERY UPDATE {{schema}}.stego_shares AS s SET member = true WHERE s.tenant_id = p_tenant AND NOT s.member AND (p_persons IS NULL OR s.person = ANY (p_persons))
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = s.person AND m.tenant_id = p_tenant)
		RETURNING s.person, s.entity, s.row_id, s.relation, true, false;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_share(p_tenant text, p_entity text, p_row text, p_person text, p_relation text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_member boolean;
BEGIN
	PERFORM {{schema}}.stego_lock_members(p_tenant);
	DELETE FROM {{schema}}.stego_shares WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = p_row AND person = p_person AND relation = p_relation
		RETURNING member INTO v_member;
	RETURN v_member;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_shares_of(p_tenant text, p_entity text, p_rows text[]) RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_end_shares_of: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_share_invitations WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = ANY (p_rows);
	RETURN QUERY WITH ended AS (
		DELETE FROM {{schema}}.stego_shares WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = ANY (p_rows) RETURNING person, member
	) SELECT DISTINCT person FROM ended WHERE NOT member;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_shares(p_tenant text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_shares: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_share_invitations WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_shares WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_guest_choices WHERE tenant_id = p_tenant;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invite_to_row(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_entity text, p_row text, p_relation text,
	p_life double precision, p_max_open integer) RETURNS TABLE (o_outcome text, o_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 604800 OR p_max_open IS NULL OR p_max_open < 1 THEN
		RAISE EXCEPTION 'stego_invite_to_row: no ID, no digest or no limit';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_inviter) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz;
		RETURN;
	END IF;
	IF NOT ` + guestChoice("p_tenant") + ` THEN
		RETURN QUERY SELECT 'not_allowed'::text, NULL::timestamptz;
		RETURN;
	END IF;
	-- An accepted one stays until its end time, so that the same person with the same secret gets the same answer.
	DELETE FROM {{schema}}.stego_share_invitations WHERE tenant_id = p_tenant AND expires_at <= pg_catalog.now();
	IF (SELECT count(*) FROM {{schema}}.stego_share_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL) >= p_max_open THEN
		RETURN QUERY SELECT 'full'::text, NULL::timestamptz;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_share_invitations (invitation_id, tenant_id, digest, entity, row_id, relation, inviter, expires_at)
		VALUES (p_id, p_tenant, p_digest, p_entity, p_row, p_relation, p_inviter, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)) RETURNING expires_at INTO v_expires;
	RETURN QUERY SELECT 'made'::text, v_expires;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_withdraw_to_row(p_tenant text, p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	PERFORM {{schema}}.stego_lock_members(p_tenant);
	DELETE FROM {{schema}}.stego_share_invitations WHERE tenant_id = p_tenant AND invitation_id = p_id AND accepted_by IS NULL AND expires_at > pg_catalog.now();
	RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invitations_to_rows(p_tenant text, p_entity text, p_row text, p_id uuid)
RETURNS TABLE (o_id uuid, o_entity text, o_row text, o_relation text, o_inviter text, o_made_at timestamptz, o_expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT i.invitation_id, i.entity, i.row_id, i.relation, i.inviter, i.made_at, i.expires_at FROM {{schema}}.stego_share_invitations AS i
		WHERE i.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND i.accepted_by IS NULL AND i.expires_at > pg_catalog.now()
		AND (p_entity IS NULL OR (i.entity = p_entity AND i.row_id = p_row)) AND (p_id IS NULL OR i.invitation_id = p_id)
		ORDER BY i.expires_at, i.invitation_id LIMIT 1000
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_invitation_to_row_of(p_digest bytea, p_person text)
RETURNS TABLE (o_tenant text, o_id uuid, o_entity text, o_row text, o_relation text, o_inviter text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT i.tenant_id, i.invitation_id, i.entity, i.row_id, i.relation, i.inviter FROM {{schema}}.stego_share_invitations AS i
		JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = i.tenant_id
		WHERE i.digest = p_digest AND t.retired_at IS NULL AND ` + guestChoice("i.tenant_id") + ` AND i.expires_at > pg_catalog.now() AND (i.accepted_by IS NULL OR i.accepted_by = p_person)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_accept_to_row(p_tenant text, p_id uuid, p_person text, p_sign_in bytea, p_max_guests integer, p_max_row integer,
	p_max_person integer, p_max_tenants integer) RETURNS TABLE (o_outcome text, o_member boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v {{schema}}.stego_share_invitations;
	v_member boolean;
	v_blocked timestamptz;
	v_account uuid := pg_catalog.substring(p_person, ':([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid;
	-- Each account that this sign-in opened, now or before, as in stego_admit.
	v_persons text[] := ARRAY(SELECT p_person UNION SELECT pg_catalog.split_part(p_person, ':', 1) || ':' || a.id
		FROM {{schema}}.stego_sign_in_changes AS c CROSS JOIN LATERAL (VALUES (c.account_id), (c.from_account)) AS a (id)
		WHERE c.sign_in = p_sign_in AND a.id IS NOT NULL);
BEGIN
	IF p_person IS NULL OR p_sign_in IS NULL OR p_max_guests IS NULL OR p_max_row IS NULL OR p_max_person IS NULL OR p_max_tenants IS NULL THEN
		RAISE EXCEPTION 'stego_accept_to_row: no person, no sign-in or no limit';
	END IF;
	IF {{schema}}.stego_lock_members(p_tenant) AND ` + guestChoice("p_tenant") + ` THEN
		SELECT * INTO v FROM {{schema}}.stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_id AND i.expires_at > pg_catalog.now();
	END IF;
	v_member := EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person);
	IF v.invitation_id IS NULL OR v.accepted_by <> p_person
		OR (v.accepted_by IS NULL AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = v.inviter)) THEN
		RETURN QUERY SELECT 'gone'::text, v_member;
		RETURN;
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND s.entity = v.entity AND s.row_id = v.row_id
		AND s.person = p_person AND s.relation = v.relation) THEN
		RETURN QUERY SELECT CASE WHEN v.accepted_by IS NULL THEN 'already' ELSE 'again' END, v_member;
		RETURN;
	END IF;
	IF v.accepted_by IS NOT NULL THEN
		-- The share of this invitation ended since, and one invitation gives one share.
		RETURN QUERY SELECT 'gone'::text, v_member;
		RETURN;
	END IF;
	SELECT max(b.blocked_at) INTO v_blocked FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in);
	IF v_blocked >= v.made_at THEN
		RETURN QUERY SELECT 'blocked'::text, v_member;
		RETURN;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || p_person, 0));
	-- stego_attach_sign_in moves a sign-in under this lock, from an account that holds no share. A person whose sign-in moved
	-- after the call read their account would get a share that nobody can open, so the call starts again.
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_sign_in_changes AS c WHERE c.from_account = v_account)
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_sign_ins AS s WHERE s.account_id = v_account) THEN
		RAISE EXCEPTION 'stego_accept_to_row: the sign-in of the person opens another account now' USING ERRCODE = '40001';
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND s.person = p_person) >= p_max_person
		OR (SELECT count(DISTINCT s.person) FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND s.entity = v.entity AND s.row_id = v.row_id AND s.person <> p_person) >= p_max_row
		OR (NOT v_member AND (SELECT count(DISTINCT s.person) FROM {{schema}}.stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member AND s.person <> p_person) >= p_max_guests)
		OR (SELECT count(DISTINCT s.tenant_id) FROM {{schema}}.stego_shares AS s JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = s.tenant_id
			WHERE s.person = p_person AND s.tenant_id <> p_tenant AND t.retired_at IS NULL) >= p_max_tenants THEN
		RETURN QUERY SELECT 'full'::text, v_member;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_shares (tenant_id, entity, row_id, person, relation, member, invitation_id)
		VALUES (p_tenant, v.entity, v.row_id, p_person, v.relation, v_member, v.invitation_id);
	UPDATE {{schema}}.stego_share_invitations SET accepted_by = p_person WHERE invitation_id = v.invitation_id;
	RETURN QUERY SELECT 'shared'::text, v_member;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_shares_page(p_tenant text, p_entity text, p_row text, p_person text, p_after text[], p_limit integer)
RETURNS TABLE (o_entity text, o_row text, o_person text, o_relation text, o_member boolean, o_invitation uuid, o_shared_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT s.entity, s.row_id, s.person, s.relation, s.member, s.invitation_id, s.shared_at FROM {{schema}}.stego_shares AS s
		WHERE s.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (p_entity IS NULL OR (s.entity = p_entity AND s.row_id = p_row)) AND (p_person IS NULL OR s.person = p_person)
		AND (p_after IS NULL OR (s.entity COLLATE "C", s.row_id COLLATE "C", s.person COLLATE "C", s.relation COLLATE "C") > (p_after[1], p_after[2], p_after[3], p_after[4]))
		ORDER BY s.entity COLLATE "C", s.row_id COLLATE "C", s.person COLLATE "C", s.relation COLLATE "C" LIMIT p_limit
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_shares_of(p_person text, p_after text[], p_limit integer)
RETURNS TABLE (o_tenant text, o_entity text, o_row text, o_relation text, o_shared_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT s.tenant_id, s.entity, s.row_id, s.relation, s.shared_at FROM {{schema}}.stego_shares AS s JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = s.tenant_id
		WHERE s.person = p_person AND t.retired_at IS NULL AND (s.member OR ` + guestChoice("s.tenant_id") + `)
		AND s.member = EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = p_person AND m.tenant_id = s.tenant_id)
		AND (p_after IS NULL OR (s.tenant_id COLLATE "C", s.entity COLLATE "C", s.row_id COLLATE "C", s.relation COLLATE "C") > (p_after[1], p_after[2], p_after[3], p_after[4]))
		ORDER BY s.tenant_id COLLATE "C", s.entity COLLATE "C", s.row_id COLLATE "C", s.relation COLLATE "C" LIMIT p_limit
$$;

`

// shareFunctions are the functions of sharesText that the runtime role calls, with their argument types.
var shareFunctions = []string{"stego_lock_members(text)", "stego_guest_tenants_of(text)", "stego_settle_shares(text, text[])",
	"stego_end_share(text, text, text, text, text)", "stego_end_shares_of(text, text, text[])", "stego_end_shares(text)",
	"stego_invite_to_row(text, uuid, text, bytea, text, text, text, double precision, integer)", "stego_withdraw_to_row(text, uuid)",
	"stego_invitations_to_rows(text, text, text, uuid)", "stego_invitation_to_row_of(bytea, text)",
	"stego_accept_to_row(text, uuid, text, bytea, integer, integer, integer, integer)", "stego_shares_page(text, text, text, text, text[], integer)",
	"stego_shares_of(text, text[], integer)"}

// SharesMigration returns the SQL text that creates the shares and the invitations to rows in schema, for the migration
// job to run as the owner role after the text of MembersMigration, and after that of MemberRolesMigration in a service
// that has it (ST-SUP-RP04-LC23). inNewTenants tells whether the declaration allows guests in a new tenant
// (ST-SUP-RP04-LC24). The text runs again with no error on a database that it made.
func SharesMigration(schema, runtimeRole string, inNewTenants bool) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	text := sharesText
	for _, function := range slices.Concat(shareFunctions, guestChoiceFunctions) {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {{schema}}." + function + " TO {{runtime_role}};\n"
	}
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, newTenantsPlaceholder, strconv.FormatBool(inNewTenants)).Replace(text), nil
}

// SharesWorkerGrants gives the text that the migration job runs after SharesMigration for the worker role. The role may ask
// whether the tenant of its transaction allows guests, because the outbox worker decides again for a guest who left a
// message (ST-SUP-RP06-LC31). When the
// worker role removes rows that can be shared, as the removal of the rows that go with a deleted row does
// (ST-SUP-RP10-LC67), it may call stego_end_shares_of, which each delete of such a row runs, and no other function of the
// shares. Otherwise the text takes back what an earlier release gave.
func SharesWorkerGrants(schema, workerRole string, removes bool) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("worker role", workerRole)
	if err != nil {
		return "", err
	}
	function := quotedSchema + ".stego_end_shares_of(text, text, text[])"
	text := "GRANT EXECUTE ON FUNCTION " + quotedSchema + "." + guestsAllowedFunction + " TO " + quotedRole + ";\nREVOKE ALL ON FUNCTION " + function + " FROM " + quotedRole + ";\n"
	if removes {
		text += "GRANT EXECUTE ON FUNCTION " + function + " TO " + quotedRole + ";\n"
	}
	return text, nil
}

// SharesReady is MembersReady for the shares and the invitations to rows.
func SharesReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, slices.Concat(shareFunctions, guestChoiceFunctions))
}

// SharedRow is one relation on one row of a tenant: the permanent ID of the entity, the ID of the row and the relation.
type SharedRow struct {
	Entity, Row, Relation string
}

func (r SharedRow) valid() error {
	if r.Entity == "" || r.Row == "" || r.Relation == "" {
		return errors.New("tenant: a share needs the entity, the row and the relation")
	}
	return nil
}

// ShareChange is a share whose tuple a change of the members changed. Ended tells that the share ended with the membership
// of Person, so the tuple of the person goes; else the person became a member, so the tuple of the guest becomes one of
// the person.
type ShareChange struct {
	SharedRow
	Person string
	Ended  bool
}

// SettleShares brings the shares of persons in t in line with the list of members, through q, a transaction of t that
// changed the members, and gives each share whose tuple the caller must change in that transaction (ST-SUP-RP04-LC15). No
// persons is each person of the tenant. It ends the share of each person whose membership ended, whatever the cause, and
// each open invitation to a row whose maker is no member any more.
func SettleShares(ctx context.Context, q Querier, schema string, t Tenant, persons ...string) ([]ShareChange, error) {
	var of any
	if len(persons) > 0 {
		of = persons
	}
	rows, err := memberQuery(ctx, q, schema, t, "stego_settle_shares($1, $2::text[])", "o_person, o_entity, o_row, o_relation, o_ended", of)
	if err != nil {
		return nil, fmt.Errorf("tenant: settle the shares of %s: %w", t.id, err)
	}
	defer rows.Close()
	var changes []ShareChange
	for rows.Next() {
		var c ShareChange
		if err := rows.Scan(&c.Person, &c.Entity, &c.Row, &c.Relation, &c.Ended); err != nil {
			return nil, fmt.Errorf("tenant: settle the shares of %s: %w", t.id, err)
		}
		changes = append(changes, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: settle the shares of %s: %w", t.id, err)
	}
	return changes, nil
}

// EndShare ends the share of person on row, through q, the transaction of a hook of ChangeMembers, and tells whether the
// person is a member, whose tuple has the person type. It gives ErrNoShare when there is none.
func EndShare(ctx context.Context, q Querier, schema string, t Tenant, person string, row SharedRow) (member bool, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return false, err
	}
	var ended sql.NullBool
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_end_share($1, $2, $3, $4, $5)", t.id, row.Entity, row.Row, person, row.Relation).Scan(&ended); err != nil {
		return false, fmt.Errorf("tenant: end a share in %s: %w", t.id, err)
	}
	if !ended.Valid {
		return false, ErrNoShare
	}
	return ended.Bool, nil
}

// EndShares deletes each share and each invitation to a row of t in schema, through q, the transaction of a hook of
// Retire (ST-SUP-RC27-OC12). It is an error for a tenant that is not retired.
func EndShares(ctx context.Context, q Querier, schema string, t Tenant) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_end_shares($1)", t.id); err != nil {
		return fmt.Errorf("tenant: end the shares of %s: %w", t.id, err)
	}
	return nil
}

// EndSharesOf gives the statement that ends the shares and the invitations of rows of entity, with the tenant as $1 and
// the IDs of the rows as $2. Each delete of such a row runs it in its transaction, before it stages the delete of the
// tuples of the row, whatever deletes the row (ST-SUP-RP04-LC23). It gives each person who held one as a guest, in the form
// of the list of members, so the caller can close what is stored for them.
func EndSharesOf(schema, entity string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	if entity == "" || strings.ContainsAny(entity, "'\\\x00") {
		return "", fmt.Errorf("tenant: %q is no permanent ID of an entity", entity)
	}
	return "SELECT * FROM " + quotedSchema + ".stego_end_shares_of($1, '" + entity + "', $2)", nil
}

// RowInvitation is an invitation to one row to make: its ID, the digest of its secret, the row with its relation, the
// person who makes it, its life, and the most open invitations to rows of the tenant.
type RowInvitation struct {
	SharedRow
	ID      string
	Digest  [InvitationDigestSize]byte
	Inviter string
	Life    time.Duration
	MaxOpen int
}

// InviteToRow makes an invitation to one row of t, through q, the transaction of a hook of ChangeMembers, and gives its
// end time. It gives ErrNoMember when the person who makes it is no member, so no guest makes one, and
// ErrInvitationLimit when the tenant has MaxOpen open ones. It never takes the secret, only its digest.
func InviteToRow(ctx context.Context, q Querier, schema string, t Tenant, invitation RowInvitation) (time.Time, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return time.Time{}, err
	}
	if err := invitation.valid(); err != nil {
		return time.Time{}, err
	}
	if invitation.Life <= 0 || invitation.Life > MaxInvitationLife {
		return time.Time{}, errors.New("tenant: an invitation to a row needs its life")
	}
	var outcome string
	var expires sql.NullTime
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_expires_at FROM "+quotedSchema+".stego_invite_to_row($1, $2::uuid, $3, $4, $5, $6, $7, $8, $9)",
		t.id, invitation.ID, invitation.Inviter, invitation.Digest[:], invitation.Entity, invitation.Row, invitation.Relation, invitation.Life.Seconds(),
		invitation.MaxOpen).Scan(&outcome, &expires); err != nil {
		return time.Time{}, fmt.Errorf("tenant: make an invitation to a row of %s: %w", t.id, err)
	}
	switch outcome {
	case "made":
		return expires.Time, nil
	case "no_member":
		return time.Time{}, ErrNoMember
	case "not_allowed":
		return time.Time{}, ErrGuestsNotAllowed
	case "full":
		return time.Time{}, ErrInvitationLimit
	}
	return time.Time{}, fmt.Errorf("tenant: the making of an invitation to a row ended with the outcome %q", outcome)
}

// WithdrawToRow ends the open invitation id to a row of t, through q, the transaction of a hook of ChangeMembers. It gives
// ErrNoInvitation when t has no open one of that ID.
func WithdrawToRow(ctx context.Context, q Querier, schema string, t Tenant, id string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	var ended bool
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_withdraw_to_row($1, $2::uuid)", t.id, id).Scan(&ended); err != nil {
		return fmt.Errorf("tenant: withdraw an invitation to a row of %s: %w", t.id, err)
	}
	if !ended {
		return ErrNoInvitation
	}
	return nil
}

// OpenRowInvitation is one open invitation to a row, with no digest.
type OpenRowInvitation struct {
	SharedRow
	ID, Inviter    string
	MadeAt, EndsAt time.Time
}

// OpenInvitationsTo gives the open invitations to the row row of entity in t, or with an empty entity to each row, the
// first to end first and at most 1,000, through q, an open transaction of t. id, when it is not empty, is the one
// invitation to give.
func OpenInvitationsTo(ctx context.Context, q Querier, schema string, t Tenant, entity, row, id string) ([]OpenRowInvitation, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_invitations_to_rows($1, nullif($2, ''), $3, nullif($4, '')::uuid)",
		"o_id::text, o_entity, o_row, o_relation, o_inviter, o_made_at, o_expires_at", entity, row, id)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the open invitations to rows: %w", err)
	}
	defer rows.Close()
	var open []OpenRowInvitation
	for rows.Next() {
		var i OpenRowInvitation
		if err := rows.Scan(&i.ID, &i.Entity, &i.Row, &i.Relation, &i.Inviter, &i.MadeAt, &i.EndsAt); err != nil {
			return nil, fmt.Errorf("tenant: read the open invitations to rows: %w", err)
		}
		open = append(open, i)
	}
	return open, rows.Err()
}

// InvitedRow is what the secret of an invitation to a row opens: the tenant, the ID of the invitation, the row with its
// relation, and the person who made it.
type InvitedRow struct {
	SharedRow
	Tenant      Tenant
	ID, Inviter string
}

// InvitedTo gives the invitation to a row of secret for principal, the person who gave it: one that is live, or one that
// this person accepted and that has not reached its end time. The tenant comes from the row, through the row reader
// (ST-SUP-RP04-LC01). For each other secret it gives ErrNoInvitation, whatever the cause.
func InvitedTo(ctx context.Context, db *sql.DB, secret GivenSecret, principal seal.Principal) (InvitedRow, error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return InvitedRow{}, errors.New("tenant: an invitation needs the principal of a person")
	}
	quotedSchema, err := quoteName("schema", secret.Schema)
	if err != nil {
		return InvitedRow{}, err
	}
	var invited InvitedRow
	var id column
	switch err := db.QueryRowContext(ctx, "SELECT o_tenant, o_id::text, o_entity, o_row, o_relation, o_inviter FROM "+quotedSchema+".stego_invitation_to_row_of($1, $2)",
		secret.Digest[:], person).Scan(&id, &invited.ID, &invited.Entity, &invited.Row, &invited.Relation, &invited.Inviter); {
	case errors.Is(err, sql.ErrNoRows):
		return InvitedRow{}, ErrNoInvitation
	case err != nil:
		return InvitedRow{}, fmt.Errorf("tenant: read an invitation to a row: %w", err)
	}
	if invited.Tenant, err = New(id); err != nil {
		return InvitedRow{}, err
	}
	return invited, nil
}

// ShareLimits are the limits of an acceptance: the guests of the tenant and the people of the row, which the declaration
// gives, and the shares of the person in the tenant and the tenants in which the person holds a share, which are settings
// of the service.
type ShareLimits struct {
	Guests, RowPeople, PersonShares, Tenants int
}

// Check refuses a limit that is out of its range.
func (l ShareLimits) Check() error {
	for _, limit := range []struct {
		name       string
		value, max int
	}{{"guests of a tenant", l.Guests, MaxGuests}, {"people of a row", l.RowPeople, MaxRowPeople}, {"shares of a person in a tenant", l.PersonShares, MaxPersonShares},
		{"tenants of the shares of a person", l.Tenants, MaxShareTenants}} {
		if limit.value < 1 || limit.value > limit.max {
			return fmt.Errorf("tenant: the limit of the %s is %d, and must be 1 to %d", limit.name, limit.value, limit.max)
		}
	}
	return nil
}

// AcceptToRow writes the share of the invitation id for who, through q, the transaction of a hook of ChangeMembers for the
// tenant that InvitedTo gave, after the caller locked the row of the invitation in it. It reads the invitation again under
// the locks. again tells that an earlier call wrote the share, so this one changed nothing, and member that the person is
// a member, whose tuple has the person type. It gives ErrNoInvitation, also for a person whom an administrator removed
// after it was made, ErrShareExists or ErrShareLimit, and has then changed nothing.
func AcceptToRow(ctx context.Context, q Querier, schema string, t Tenant, id string, who Newcomer, limits ShareLimits) (member, again bool, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return false, false, err
	}
	person, ok := seal.SubjectOf(who.Principal)
	if !ok {
		return false, false, errors.New("tenant: an invitation needs the principal of a person")
	}
	if err := limits.Check(); err != nil {
		return false, false, err
	}
	var outcome string
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_member FROM "+quotedSchema+".stego_accept_to_row($1, $2::uuid, $3, $4, $5, $6, $7, $8)",
		t.id, id, person, who.Digest[:], limits.Guests, limits.RowPeople, limits.PersonShares, limits.Tenants).Scan(&outcome, &member); err != nil {
		return false, false, fmt.Errorf("tenant: accept an invitation to a row of %s: %w", t.id, err)
	}
	switch outcome {
	case "shared", "again":
		return member, outcome == "again", nil
	case "gone", "blocked":
		return false, false, ErrNoInvitation
	case "already":
		return false, false, ErrShareExists
	case "full":
		return false, false, ErrShareLimit
	}
	return false, false, fmt.Errorf("tenant: the acceptance of an invitation to a row ended with the outcome %q", outcome)
}

// ShareRow is one share of a tenant. Person is in the form of the list of members, and Member tells whether the person is
// a member.
type ShareRow struct {
	SharedRow
	Person     string
	Member     bool
	Invitation string
	SharedAt   time.Time
}

// ShareFilter names the shares of a page of SharesIn: those of the row Row of Entity, or with an empty Entity of each row,
// and those of Person, or of each person.
type ShareFilter struct {
	Entity, Row, Person string
}

// SharesIn gives, through q, an open transaction of t, a page of at most limit shares of t after after, a share that an
// earlier page gave last or the zero value, and whether more come after them.
func SharesIn(ctx context.Context, q Querier, schema string, t Tenant, filter ShareFilter, after ShareRow, limit int) (shares []ShareRow, more bool, err error) {
	if limit < 1 || limit > MaxSharePage {
		return nil, false, fmt.Errorf("tenant: a page of shares has 1 to %d of them", MaxSharePage)
	}
	var from any
	if after.Entity != "" {
		from = []string{after.Entity, after.Row, after.Person, after.Relation}
	}
	rows, err := memberQuery(ctx, q, schema, t, "stego_shares_page($1, nullif($2, ''), $3, nullif($4, ''), $5::text[], $6)",
		"o_entity, o_row, o_person, o_relation, o_member, o_invitation::text, o_shared_at", filter.Entity, filter.Row, filter.Person, from, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("tenant: read the shares: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s ShareRow
		if err := rows.Scan(&s.Entity, &s.Row, &s.Person, &s.Relation, &s.Member, &s.Invitation, &s.SharedAt); err != nil {
			return nil, false, fmt.Errorf("tenant: read the shares: %w", err)
		}
		shares = append(shares, s)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("tenant: read the shares: %w", err)
	}
	if len(shares) > limit {
		return shares[:limit], true, nil
	}
	return shares, false, nil
}

// OwnShare is one share of a person in one of the active tenants.
type OwnShare struct {
	SharedRow
	TenantID string
	SharedAt time.Time
}

// SharesOf gives a page of at most limit shares of principal in all active tenants after after, a share that an earlier
// page gave last or the zero value, and whether more come after them. The person comes from the seal mark of the
// principal, and no request names a tenant.
func SharesOf(ctx context.Context, db *sql.DB, schema string, principal seal.Principal, after OwnShare, limit int) (shares []OwnShare, more bool, err error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return nil, false, errors.New("tenant: the read of the shares needs the principal of a person")
	}
	if limit < 1 || limit > MaxSharePage {
		return nil, false, fmt.Errorf("tenant: a page of shares has 1 to %d of them", MaxSharePage)
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, false, err
	}
	var from any
	if after.TenantID != "" {
		from = []string{after.TenantID, after.Entity, after.Row, after.Relation}
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_entity, o_row, o_relation, o_shared_at FROM "+quotedSchema+".stego_shares_of($1, $2::text[], $3)", person, from, limit+1)
	if err != nil {
		return nil, false, fmt.Errorf("tenant: read the shares of a person: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var s OwnShare
		if err := rows.Scan(&s.TenantID, &s.Entity, &s.Row, &s.Relation, &s.SharedAt); err != nil {
			return nil, false, fmt.Errorf("tenant: read the shares of a person: %w", err)
		}
		shares = append(shares, s)
	}
	if err := rows.Err(); err != nil {
		return nil, false, fmt.Errorf("tenant: read the shares of a person: %w", err)
	}
	if len(shares) > limit {
		return shares[:limit], true, nil
	}
	return shares, false, nil
}
