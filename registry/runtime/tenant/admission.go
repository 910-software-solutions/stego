package tenant

import (
	"context"
	"errors"
	"fmt"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// This file is the one door through which a person comes into a tenant that is there already: by an invitation, by the
// domain of a company or by its directory. The first members of a tenant do not come through it: Provision, the change of
// the administrators and OpenTenant write them.
//
// Each way proves by itself that it admits the person, and then calls Admit in the same transaction, under the locks of
// ChangeMembers. So the limits, the block of a person whom an administrator removed, the roles and the record of the way
// are the same for each way, and no way can forget one.

// Way is how a person came into a tenant. The list of members keeps it.
type Way string

// The ways that Admit takes.
const (
	ByInvitation Way = "invitation"
	ByDomain     Way = "domain"
	ByDirectory  Way = "directory"
)

// SignInDigestSize is the size of the digest of a sign-in: one SHA-256.
const SignInDigestSize = 32

// ErrBlocked is the error of a person whom an administrator removed from the tenant, and whom no invitation that is made
// after the removal admits.
var ErrBlocked = errors.New("tenant: an administrator removed the person from the tenant")

// Newcomer is the person who comes in, by the act of that person: the principal of their account, the permanent ID of the
// verified sign-in that they used, and the digest of its issuer and subject. A person is never found by an address.
type Newcomer struct {
	Principal seal.Principal
	SignIn    string
	Digest    [SignInDigestSize]byte
}

// Admission is one person who comes into a tenant.
type Admission struct {
	Newcomer
	// Way is the way that admits the person, and Source the ID of the invitation, the domain or the directory record.
	Way    Way
	Source string
	// Roles are the roles that the person gets, one to MaxRoles that the release declares. The admin role is one of them
	// only for ByDirectory, in a tenant whose administrators let the directory give it.
	Roles []string
	// MaxMembers is the most members that the declaration allows a tenant, all ways together.
	MaxMembers int
}

// Admit makes the person of a a member of t, through q, the transaction of a hook of ChangeMembers, and tells whether
// they were a member already. A member stays as they are: Admit then changes no role and no way, so a second way gives a
// member nothing.
//
// The caller proves before, in the same transaction, that the way admits the person now, and stages the tuples of the
// roles and writes the audit row after. Admit gives ErrBlocked, ErrTenantFull, ErrMemberLimit or ErrNotProvisioned, and
// has then changed nothing.
func Admit(ctx context.Context, q Querier, schema string, t Tenant, a Admission) (already bool, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return false, err
	}
	person, ok := seal.SubjectOf(a.Principal)
	if !ok {
		return false, errors.New("tenant: an admission needs the principal of a person")
	}
	var outcome string
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_admit($1, $2, $3::uuid, $4, $5, $6::uuid, $7, $8)",
		t.id, person, a.SignIn, a.Digest[:], string(a.Way), a.Source, a.Roles, a.MaxMembers).Scan(&outcome); err != nil {
		return false, fmt.Errorf("tenant: admit a person to %s: %w", t.id, err)
	}
	if outcome == "joined" || outcome == "already" {
		return outcome == "already", nil
	}
	return false, admissionError(outcome)
}

// admissionError is the error of an outcome of stego_admit that admits nobody.
func admissionError(outcome string) error {
	switch outcome {
	case "blocked":
		return ErrBlocked
	case "tenant_full":
		return ErrTenantFull
	case "member_limit":
		return ErrMemberLimit
	case "inactive":
		return ErrNotProvisioned
	}
	return fmt.Errorf("tenant: the admission of a person ended with the outcome %q", outcome)
}

// Block keeps person, whom an administrator removes from t, out of it: Admit refuses the person and the sign-in that they
// came with by each way, until an invitation that is made later admits them. The caller runs it through q, the
// transaction of a hook of ChangeMembers, before SetRoles takes the person out.
func Block(ctx context.Context, q Querier, schema string, t Tenant, person string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_block_join($1, $2)", t.id, person); err != nil {
		return fmt.Errorf("tenant: block a person in %s: %w", t.id, err)
	}
	return nil
}

// blocksTable is the table of the blocks: the people who were removed from a tenant, by an administrator or by the operator,
// and whom no older invitation brings back. A service with members has it, and one with guests. A block holds the account
// and the digest of a sign-in, and no issuer, subject, name or address. A table of a release before the directories gets
// the column by_directory.
var blocksTable = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_join_blocks (
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	sign_in bytea CHECK (octet_length(sign_in) = 32),
	blocked_at timestamptz NOT NULL DEFAULT now(),
	by_directory boolean NOT NULL DEFAULT false,
	PRIMARY KEY (tenant_id, person)
);
` + catalogfirst.Unless(catalogfirst.Column("{{schema_quoted_text}} || '.stego_join_blocks'", "by_directory"),
	"ALTER TABLE {{schema}}.stego_join_blocks ADD COLUMN IF NOT EXISTS by_directory boolean NOT NULL DEFAULT false;") + `REVOKE ALL ON {{schema}}.stego_join_blocks FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_join_blocks AS b USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = b.tenant_id AND t.retired_at IS NOT NULL;
`

// admissionTables are the way of each member and the blocks.
var admissionTables = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_joins (
	tenant_id text NOT NULL,
	person text NOT NULL,
	way text NOT NULL CHECK (way IN ('invitation', 'domain', 'directory')),
	source_id uuid NOT NULL,
	sign_in_id uuid NOT NULL,
	sign_in bytea NOT NULL CHECK (octet_length(sign_in) = 32),
	joined_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (tenant_id, person),
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
REVOKE ALL ON {{schema}}.stego_joins FROM PUBLIC, {{runtime_role}};
` + blocksTable

// admissionText creates stego_admit, which each way in calls, and stego_block_join. An invitation proves itself by its
// row, which stego_accept read under the same locks, and one that was made after a block lifts it.
const admissionText = `-- The answers of a tenant with no directory. directoryText, which runs after this text, gives both functions their real
-- bodies.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_gives_admin(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT false $$;
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_joined(p_tenant text, p_person text, p_sign_in bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$ SELECT $$;
REVOKE ALL ON FUNCTION {{schema}}.stego_directory_gives_admin(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_directory_joined(text, text, bytea) FROM PUBLIC;

CREATE OR REPLACE FUNCTION {{schema}}.stego_admit(p_tenant text, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_way text, p_source uuid, p_roles text[],
	p_max_members integer) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_made timestamptz;
	-- Each account that this sign-in opened, now or before: a person who was removed and then took a sign-in off their
	-- account, or moved it, is the same person.
	v_persons text[] := ARRAY(SELECT p_person UNION SELECT pg_catalog.split_part(p_person, ':', 1) || ':' || a.id
		FROM {{schema}}.stego_sign_in_changes AS c CROSS JOIN LATERAL (VALUES (c.account_id), (c.from_account)) AS a (id)
		WHERE c.sign_in = p_sign_in AND a.id IS NOT NULL);
BEGIN
	IF p_person IS NULL OR p_sign_in_id IS NULL OR p_sign_in IS NULL OR p_source IS NULL OR p_way IS NULL OR p_way NOT IN ('invitation', 'domain', 'directory')
		OR p_max_members IS NULL OR p_max_members < 1 THEN
		RAISE EXCEPTION 'stego_admit: no person, no sign-in, no way or no limit';
	END IF;
	IF p_roles IS NULL OR pg_catalog.cardinality(p_roles) NOT BETWEEN 1 AND 8 OR pg_catalog.array_position(p_roles, NULL) IS NOT NULL
		OR {{admin_role}} = ANY (p_roles) AND NOT (p_way = 'directory' AND {{schema}}.stego_directory_gives_admin(p_tenant)) THEN
		RAISE EXCEPTION 'stego_admit: no roles, or the admin role';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN 'inactive';
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN 'already';
	END IF;
	IF p_way = 'invitation' THEN
		SELECT i.made_at INTO v_made FROM {{schema}}.stego_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_source;
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in)
		AND (v_made IS NULL OR b.blocked_at >= v_made)) THEN
		RETURN 'blocked';
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_members WHERE tenant_id = p_tenant) >= p_max_members THEN
		RETURN 'tenant_full';
	END IF;
	IF NOT {{schema}}.stego_member_room(p_person) THEN
		RETURN 'member_limit';
	END IF;
	DELETE FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in);
	INSERT INTO {{schema}}.stego_members (person, tenant_id, added_at) VALUES (p_person, p_tenant, pg_catalog.clock_timestamp());
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM (SELECT DISTINCT pg_catalog.unnest(p_roles) AS role) AS r;
	INSERT INTO {{schema}}.stego_joins (tenant_id, person, way, source_id, sign_in_id, sign_in) VALUES (p_tenant, p_person, p_way, p_source, p_sign_in_id, p_sign_in);
	PERFORM {{schema}}.stego_directory_joined(p_tenant, p_person, p_sign_in);
	RETURN 'joined';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_block_join(p_tenant text, p_person text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_block_join: the tenant % is retired', p_tenant;
	END IF;
	-- The time is that of now and not of the start of the transaction, which can be before a join that it waited for.
	INSERT INTO {{schema}}.stego_join_blocks (tenant_id, person, blocked_at, sign_in)
		SELECT p_tenant, p_person, pg_catalog.clock_timestamp(), (SELECT j.sign_in FROM {{schema}}.stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = p_person)
		ON CONFLICT (tenant_id, person) DO UPDATE SET sign_in = coalesce(excluded.sign_in, stego_join_blocks.sign_in), blocked_at = excluded.blocked_at, by_directory = false;
END
$$;

`
