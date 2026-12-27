package tenant

import (
	"context"
	"fmt"
)

// joinsText creates what each way to join a tenant with no invitation shares: how a member came, and who may not come
// again. It runs after rolesText.
//
// stego_joins says by which domain a member came and holds the digest of the sign-in, and goes with the membership.
// stego_join_blocks names each person whom an administrator removed: no way admits them again, and only an invitation that
// is made later does. Neither holds a name or an address. The runtime role has no privilege on the two tables.
const joinsText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_joins (
	tenant_id text NOT NULL,
	person text NOT NULL,
	domain_id uuid NOT NULL,
	sign_in bytea NOT NULL CHECK (octet_length(sign_in) = 32),
	joined_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, person),
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_join_blocks (
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	sign_in bytea CHECK (octet_length(sign_in) = 32),
	blocked_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, person)
);
REVOKE ALL ON {{schema}}.stego_joins, {{schema}}.stego_join_blocks FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_join_blocks AS b USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = b.tenant_id AND t.retired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.stego_joined_by(p_tenant text, p_persons text[]) RETURNS TABLE (o_person text, o_id uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT j.person, j.domain_id FROM {{schema}}.stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = ANY (p_persons)
		AND p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_block_join(p_tenant text, p_person text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_block_join: the tenant % is retired', p_tenant;
	END IF;
	INSERT INTO {{schema}}.stego_join_blocks (tenant_id, person, sign_in)
		SELECT p_tenant, p_person, (SELECT j.sign_in FROM {{schema}}.stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = p_person)
		ON CONFLICT (tenant_id, person) DO UPDATE SET sign_in = coalesce(excluded.sign_in, stego_join_blocks.sign_in), blocked_at = pg_catalog.now();
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_lift_block(p_tenant text, p_person text, p_sign_in bytea, p_invitation uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_made timestamptz;
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	SELECT i.made_at INTO v_made FROM {{schema}}.stego_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_invitation AND i.accepted_by = p_person;
	IF v_made IS NULL OR EXISTS (SELECT 1 FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = p_tenant
		AND (b.person = p_person OR b.sign_in = p_sign_in) AND b.blocked_at >= v_made) THEN
		RETURN false;
	END IF;
	DELETE FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = p_person OR b.sign_in = p_sign_in);
	RETURN true;
END
$$;
`

// joinFunctions are the functions of joinsText that the runtime role calls, with their argument types.
var joinFunctions = []string{"stego_joined_by(text, text[])", "stego_block_join(text, text)", "stego_lift_block(text, text, bytea, uuid)"}

// JoinedBy gives the ID of the domain by which each of persons joined t, through q, an open transaction of t; a person who
// came another way is not in it.
func JoinedBy(ctx context.Context, q Querier, schema string, t Tenant, persons []string) (map[string]string, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_joined_by($1, $2)", "o_person, o_id::text", persons)
	if err != nil {
		return nil, fmt.Errorf("tenant: read how the members joined: %w", err)
	}
	defer rows.Close()
	by := map[string]string{}
	for rows.Next() {
		var person, id string
		if err := rows.Scan(&person, &id); err != nil {
			return nil, fmt.Errorf("tenant: read how the members joined: %w", err)
		}
		by[person] = id
	}
	return by, rows.Err()
}

// BlockJoin closes t to person, whom an administrator removes, through q, the transaction of a hook of ChangeMembers. The
// caller calls it before SetRoles takes the person out, because the block also takes the sign-in of the membership.
func BlockJoin(ctx context.Context, q Querier, schema string, t Tenant, person string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_block_join($1, $2)", t.id, person); err != nil {
		return fmt.Errorf("tenant: close %s to a person: %w", t.id, err)
	}
	return nil
}

// LiftBlock opens t again to person, who accepted invitation in the same transaction. It gives ErrNoInvitation when the
// invitation is not later than the block: the caller must then roll the transaction back.
func LiftBlock(ctx context.Context, q Querier, schema string, t Tenant, person string, signIn [SignInDigestSize]byte, invitation string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	var lifted bool
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_lift_block($1, $2, $3, $4::uuid)", t.id, person, signIn[:], invitation).Scan(&lifted); err != nil {
		return fmt.Errorf("tenant: open %s again to a person: %w", t.id, err)
	}
	if !lifted {
		return ErrNoInvitation
	}
	return nil
}
