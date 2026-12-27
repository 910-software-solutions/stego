package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
)

// Limits and times of the domains of a tenant.
const (
	// MaxDomains is the most domains that one tenant has at a time, and MaxDomainTenants the most tenants that one domain
	// is proved for.
	MaxDomains       = 20
	MaxDomainTenants = 10
	// MaxDomainTitle is the longest title of a domain, in bytes.
	MaxDomainTitle = 100
	// DomainLapse is the time with no sight of the record that ends a domain, proved or not. Its token is then deleted, so
	// a later owner of the domain cannot use an old record.
	DomainLapse = 7 * 24 * time.Hour
	// DomainFresh is the most age of the last sight that admits a person.
	DomainFresh = 24 * time.Hour
	// DomainRecheck is the age of the last sight from which a join looks the record up again.
	DomainRecheck = time.Hour
	// DomainCheckEvery is the time between two checks of a domain by the controller. It is half of DomainFresh, so one
	// failed check closes nothing.
	DomainCheckEvery = 12 * time.Hour
	// domainEndShown is how long an ended domain stays in the list.
	domainEndShown = 30 * 24 * time.Hour
	// SignInDigestSize is the size of the digest of a sign-in: one SHA-256.
	SignInDigestSize = 32
)

// The refusals of a change of the domains and of a join.
var (
	// ErrNoDomain is the error of an ID that names no live domain of the tenant.
	ErrNoDomain = errors.New("tenant: the tenant has no such domain")
	// ErrDomainExists is the error of a domain that the tenant has already.
	ErrDomainExists = errors.New("tenant: the tenant has the domain already")
	// ErrDomainLimit is the error of a domain over MaxDomains, and of a proof over MaxDomainTenants.
	ErrDomainLimit = errors.New("tenant: there are as many domains as there may be")
	// ErrNotOpen is the error of a join that the tenant does not admit, whatever the cause.
	ErrNotOpen = errors.New("tenant: the tenant does not admit the person")
)

// domainsText creates the domains of the tenants, through which people of a company join (ST-SUP-RP04-LC17). It runs after
// rolesText, for a service that declares tenancy.members.join.domain.
//
// A row of stego_domains is a domain that a tenant named, with the TXT record that proves it. An ended row keeps no
// token. stego_joins says by which domain a member came and holds the digest of the sign-in, and goes with the
// membership. stego_join_blocks names each person whom an administrator removed: no domain admits them again, and only
// an invitation that is made later does. Neither holds a name or an address.
//
// The runtime role has no privilege on the three tables. Each function that writes takes the locks of stego_lock_members,
// so it changes only the tenant of the transaction. stego_joinable and stego_domains_due read more than one tenant: the
// first for one domain that the verifier read from a sign-in, and the second for the controller.
var domainsText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_domains (
	domain_id uuid PRIMARY KEY,
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	domain text NOT NULL CHECK (octet_length(domain) BETWEEN 1 AND 253),
	record text NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 253),
	token text CHECK (octet_length(token) = 43),
	role text NOT NULL CHECK (octet_length(role) BETWEEN 1 AND 64),
	title text NOT NULL CHECK (octet_length(title) <= 100),
	made_by text NOT NULL CHECK (octet_length(made_by) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	proved_at timestamptz,
	seen_at timestamptz,
	missing boolean NOT NULL DEFAULT false,
	checked_at timestamptz,
	ended_at timestamptz,
	end_cause text CHECK (end_cause IN ('administrator', 'not_proved', 'record_gone')),
	CHECK ((ended_at IS NULL) = (token IS NOT NULL) AND (ended_at IS NULL) = (end_cause IS NULL))
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_joins (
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
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_domains_live'"),
	"CREATE UNIQUE INDEX IF NOT EXISTS stego_domains_live ON {{schema}}.stego_domains (domain, tenant_id) WHERE ended_at IS NULL;") + `
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_domains_tenant_id'"),
	"CREATE INDEX IF NOT EXISTS stego_domains_tenant_id ON {{schema}}.stego_domains (tenant_id);") + `
REVOKE ALL ON {{schema}}.stego_domains, {{schema}}.stego_joins, {{schema}}.stego_join_blocks FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_domains AS d USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = d.tenant_id AND t.retired_at IS NOT NULL;
DELETE FROM {{schema}}.stego_join_blocks AS b USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = b.tenant_id AND t.retired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_members(p_tenant text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_join_blocks WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_members WHERE tenant_id = p_tenant;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_domain_add(p_tenant text, p_id uuid, p_domain text, p_record text, p_token text, p_role text, p_title text, p_person text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_role = {{admin_role}} THEN
		RAISE EXCEPTION 'stego_domain_add: a domain cannot give the admin role';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN 'inactive';
	END IF;
	DELETE FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant AND ended_at < pg_catalog.now() - interval '{{end_shown}} seconds';
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant AND domain = p_domain AND ended_at IS NULL) THEN
		RETURN 'exists';
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant AND ended_at IS NULL) >= {{max_domains}}
		OR (SELECT count(*) FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant) >= 10 * {{max_domains}} THEN
		RETURN 'full';
	END IF;
	INSERT INTO {{schema}}.stego_domains (domain_id, tenant_id, domain, record, token, role, title, made_by)
		VALUES (p_id, p_tenant, p_domain, p_record, p_token, p_role, p_title, p_person);
	RETURN 'made';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_domains_of(p_tenant text)
RETURNS TABLE (o_id uuid, o_domain text, o_record text, o_token text, o_role text, o_title text, o_made_by text, o_made_at timestamptz,
	o_proved_at timestamptz, o_seen_at timestamptz, o_missing boolean, o_ended_at timestamptz, o_end_cause text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.domain_id, d.domain, d.record, d.token, d.role, d.title, d.made_by, d.made_at, d.proved_at, d.seen_at, d.missing, d.ended_at, d.end_cause
	FROM {{schema}}.stego_domains AS d WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (d.ended_at IS NULL OR d.ended_at >= pg_catalog.now() - interval '{{end_shown}} seconds')
	ORDER BY d.ended_at IS NOT NULL, d.domain COLLATE "C", d.made_at DESC, d.domain_id LIMIT 10 * {{max_domains}}
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_domain_set(p_tenant text, p_id uuid, p_role text, p_title text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_role = {{admin_role}} THEN
		RAISE EXCEPTION 'stego_domain_set: a domain cannot give the admin role';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	UPDATE {{schema}}.stego_domains SET role = p_role, title = p_title WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL;
	RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_domain_end(p_tenant text, p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	UPDATE {{schema}}.stego_domains SET ended_at = pg_catalog.now(), end_cause = 'administrator', token = NULL
		WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL;
	RETURN FOUND;
END
$$;

-- p_sight is seen, missing (DNS says that the record is not there) or unknown (DNS gave no answer). p_token is the one that
-- was looked up.
CREATE OR REPLACE FUNCTION {{schema}}.stego_domain_checked(p_tenant text, p_id uuid, p_token text, p_sight text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_row {{schema}}.stego_domains%ROWTYPE;
BEGIN
	IF p_sight IS NULL OR p_sight NOT IN ('seen', 'missing', 'unknown') THEN
		RAISE EXCEPTION 'stego_domain_checked: no result of a check';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN 'none';
	END IF;
	SELECT * INTO v_row FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL AND token = p_token;
	IF NOT FOUND THEN
		RETURN 'none';
	END IF;
	IF coalesce(v_row.seen_at, v_row.made_at) <= pg_catalog.now() - interval '{{lapse}} seconds' THEN
		-- Too late, also when the record is there now: a later owner may have copied it.
		UPDATE {{schema}}.stego_domains SET ended_at = pg_catalog.now(), checked_at = pg_catalog.now(), token = NULL,
			end_cause = CASE WHEN v_row.proved_at IS NULL THEN 'not_proved' ELSE 'record_gone' END WHERE domain_id = p_id;
		RETURN CASE WHEN v_row.proved_at IS NULL THEN 'not_proved' ELSE 'record_gone' END;
	END IF;
	IF p_sight <> 'seen' THEN
		UPDATE {{schema}}.stego_domains SET checked_at = pg_catalog.now(), missing = missing OR p_sight = 'missing' WHERE domain_id = p_id;
		RETURN CASE WHEN v_row.proved_at IS NULL THEN 'pending' ELSE 'proved' END;
	END IF;
	IF v_row.proved_at IS NULL THEN
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.domain:' || v_row.domain, 0));
		IF (SELECT count(*) FROM {{schema}}.stego_domains WHERE domain = v_row.domain AND proved_at IS NOT NULL AND ended_at IS NULL) >= {{max_domain_tenants}} THEN
			UPDATE {{schema}}.stego_domains SET checked_at = pg_catalog.now() WHERE domain_id = p_id;
			RETURN 'full';
		END IF;
	END IF;
	UPDATE {{schema}}.stego_domains SET checked_at = pg_catalog.now(), seen_at = pg_catalog.now(), missing = false,
		proved_at = coalesce(proved_at, pg_catalog.now()) WHERE domain_id = p_id;
	RETURN CASE WHEN v_row.proved_at IS NULL THEN 'now_proved' ELSE 'proved' END;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_domains_due(p_every double precision, p_limit integer)
RETURNS TABLE (o_tenant text, o_id uuid, o_record text, o_token text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.tenant_id, d.domain_id, d.record, d.token FROM {{schema}}.stego_domains AS d JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = d.tenant_id
		WHERE d.ended_at IS NULL AND t.retired_at IS NULL AND coalesce(d.checked_at, d.made_at) <= pg_catalog.now() - pg_catalog.make_interval(secs => p_every)
		ORDER BY coalesce(d.checked_at, d.made_at), d.domain_id LIMIT p_limit
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_joinable(p_domain text, p_person text, p_sign_in bytea, p_declared text[])
RETURNS TABLE (o_tenant text, o_id uuid, o_record text, o_token text, o_role text, o_title text, o_member boolean, o_fresh boolean, o_stale boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.tenant_id, d.domain_id, d.record, d.token, d.role, d.title,
		EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.tenant_id = d.tenant_id AND m.person = p_person),
		NOT d.missing AND d.seen_at > pg_catalog.now() - interval '{{fresh}} seconds',
		d.missing OR d.seen_at <= pg_catalog.now() - interval '{{recheck}} seconds'
	FROM {{schema}}.stego_domains AS d JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = d.tenant_id
	WHERE d.domain = p_domain AND d.ended_at IS NULL AND d.proved_at IS NOT NULL AND t.retired_at IS NULL
		AND d.role = ANY (p_declared) AND d.role <> {{admin_role}}
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = d.tenant_id AND (b.person = p_person OR b.sign_in = p_sign_in))
	ORDER BY d.title COLLATE "C", d.tenant_id COLLATE "C" LIMIT {{max_domain_tenants}}
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_join(p_tenant text, p_domain text, p_person text, p_sign_in bytea, p_declared text[], p_max_members integer)
RETURNS TABLE (o_outcome text, o_id uuid, o_role text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_id uuid;
	v_role text;
	v_member boolean;
BEGIN
	IF p_domain IS NULL OR p_person IS NULL OR p_sign_in IS NULL OR p_declared IS NULL OR p_max_members IS NULL OR p_max_members < 1 THEN
		RAISE EXCEPTION 'stego_join: no domain, no person, no roles or no limit';
	END IF;
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		SELECT j.o_id, j.o_role, j.o_member INTO v_id, v_role, v_member
			FROM {{schema}}.stego_joinable(p_domain, p_person, p_sign_in, p_declared) AS j WHERE j.o_tenant = p_tenant AND j.o_fresh;
	END IF;
	IF v_id IS NULL THEN
		RETURN QUERY SELECT 'closed'::text, NULL::uuid, NULL::text;
		RETURN;
	END IF;
	IF v_member THEN
		RETURN QUERY SELECT 'again'::text, v_id, v_role;
		RETURN;
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_members WHERE tenant_id = p_tenant) >= p_max_members THEN
		RETURN QUERY SELECT 'tenant_full'::text, NULL::uuid, NULL::text;
		RETURN;
	END IF;
	IF NOT {{schema}}.stego_member_room(p_person) THEN
		RETURN QUERY SELECT 'member_limit'::text, NULL::uuid, NULL::text;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_members (person, tenant_id) VALUES (p_person, p_tenant);
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) VALUES (p_tenant, p_person, v_role);
	INSERT INTO {{schema}}.stego_joins (tenant_id, person, domain_id, sign_in) VALUES (p_tenant, p_person, v_id, p_sign_in);
	RETURN QUERY SELECT 'joined'::text, v_id, v_role;
END
$$;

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

// domainFunctions are the functions of domainsText that the runtime role calls, with their argument types.
var domainFunctions = []string{"stego_domain_add(text, uuid, text, text, text, text, text, text)", "stego_domains_of(text)", "stego_domain_set(text, uuid, text, text)",
	"stego_domain_end(text, uuid)", "stego_domain_checked(text, uuid, text, text)", "stego_domains_due(double precision, integer)",
	"stego_joinable(text, text, bytea, text[])", "stego_join(text, text, text, bytea, text[], integer)", "stego_joined_by(text, text[])",
	"stego_block_join(text, text)", "stego_lift_block(text, text, bytea, uuid)"}

// DomainsMigration gives the statements that create the domains of the tenants in schema, for the migration job, which runs
// them as the owner role after MemberRolesMigration of the same adminRole.
func DomainsMigration(schema, runtimeRole, adminRole string) (string, error) {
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
	text := domainsText
	for _, function := range domainFunctions {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {{schema}}." + function + " TO {{runtime_role}};\n"
	}
	seconds := func(d time.Duration) string { return strconv.Itoa(int(d / time.Second)) }
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, adminRolePlaceholder, "'"+adminRole+"'::text", "{{max_domains}}", strconv.Itoa(MaxDomains),
		"{{max_domain_tenants}}", strconv.Itoa(MaxDomainTenants), "{{lapse}}", seconds(DomainLapse), "{{fresh}}", seconds(DomainFresh),
		"{{recheck}}", seconds(DomainRecheck), "{{end_shown}}", seconds(domainEndShown)).Replace(text), nil
}

// DomainsReady is MembersReady for the domains of the tenants.
func DomainsReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, domainFunctions)
}

// GoodDomainTitle tells whether title can be the title of a domain: at most MaxDomainTitle bytes, with no control or
// format character and no space at an end.
func GoodDomainTitle(title string) bool {
	return len(title) <= MaxDomainTitle && strings.TrimSpace(title) == title && strings.ToValidUTF8(title, "") == title &&
		!strings.ContainsFunc(title, func(r rune) bool { return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) })
}

// NewDomain is a domain to add to a tenant: its ID, the domain and its challenge, the role that it gives, the title that a
// person sees before they join, and the person who adds it.
type NewDomain struct {
	ID        string
	Domain    companydomain.Domain
	Challenge companydomain.Challenge
	Role      string
	Title     string
	Person    string
}

// AddDomain adds a domain to t, which admits nobody until it is proved, through q, the transaction of a hook of
// ChangeMembers. It gives ErrDomainExists and ErrDomainLimit.
func AddDomain(ctx context.Context, q Querier, schema string, t Tenant, d NewDomain) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if d.Domain.Ownable() != nil || !GoodDomainTitle(d.Title) || !roleName(d.Role) {
		return errors.New("tenant: a domain needs a name that a company can own, a role and a good title")
	}
	var outcome string
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_domain_add($1, $2::uuid, $3, $4, $5, $6, $7, $8)", t.id, d.ID, d.Domain.String(),
		d.Challenge.Name, d.Challenge.Token, d.Role, d.Title, d.Person).Scan(&outcome); err != nil {
		return fmt.Errorf("tenant: add a domain to %s: %w", t.id, err)
	}
	switch outcome {
	case "made":
		return nil
	case "exists":
		return ErrDomainExists
	case "full":
		return ErrDomainLimit
	case "inactive":
		return ErrNotProvisioned
	}
	return fmt.Errorf("tenant: the adding of a domain ended with the outcome %q", outcome)
}

// The states of a domain.
const (
	DomainPending = "pending"
	DomainProved  = "proved"
	DomainEnded   = "ended"
)

// The causes of the end of a domain.
const (
	DomainEndedByAdministrator = "administrator"
	DomainNotProved            = "not_proved"
	DomainRecordGone           = "record_gone"
)

// DomainRow is one domain of a tenant. Challenge has no token when the domain is ended. Missing tells that DNS said at the
// last check that the record is not there; nobody joins until it is seen again. A zero time is one that has not come.
type DomainRow struct {
	ID, Domain, Role, Title, MadeBy   string
	Challenge                         companydomain.Challenge
	MadeAt, ProvedAt, SeenAt, EndedAt time.Time
	Missing                           bool
	EndCause                          string
}

// State gives DomainPending, DomainProved or DomainEnded.
func (d DomainRow) State() string {
	switch {
	case !d.EndedAt.IsZero():
		return DomainEnded
	case !d.ProvedAt.IsZero():
		return DomainProved
	}
	return DomainPending
}

// Domains gives the domains of t through q, an open transaction of t: the live ones, and after them each one that ended in
// the last 30 days.
func Domains(ctx context.Context, q Querier, schema string, t Tenant) ([]DomainRow, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_domains_of($1)",
		"o_id::text, o_domain, o_record, o_token, o_role, o_title, o_made_by, o_made_at, o_proved_at, o_seen_at, o_missing, o_ended_at, o_end_cause")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the domains: %w", err)
	}
	defer rows.Close()
	var domains []DomainRow
	for rows.Next() {
		var d DomainRow
		var token, cause sql.NullString
		var proved, seen, ended sql.NullTime
		if err := rows.Scan(&d.ID, &d.Domain, &d.Challenge.Name, &token, &d.Role, &d.Title, &d.MadeBy, &d.MadeAt, &proved, &seen, &d.Missing, &ended, &cause); err != nil {
			return nil, fmt.Errorf("tenant: read the domains: %w", err)
		}
		d.Challenge.Token, d.EndCause, d.ProvedAt, d.SeenAt, d.EndedAt = token.String, cause.String, proved.Time, seen.Time, ended.Time
		domains = append(domains, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read the domains: %w", err)
	}
	return domains, nil
}

// DomainOf gives the live domain id of t through q, or ErrNoDomain.
func DomainOf(ctx context.Context, q Querier, schema string, t Tenant, id string) (DomainRow, error) {
	domains, err := Domains(ctx, q, schema, t)
	if err != nil {
		return DomainRow{}, err
	}
	for _, d := range domains {
		if d.ID == id && d.State() != DomainEnded {
			return d, nil
		}
	}
	return DomainRow{}, ErrNoDomain
}

// SetDomain sets the role and the title of the live domain id of t, through q, the transaction of a hook of ChangeMembers.
// The members who came by the domain keep their roles.
func SetDomain(ctx context.Context, q Querier, schema string, t Tenant, id, role, title string) error {
	if !GoodDomainTitle(title) || !roleName(role) {
		return errors.New("tenant: a domain needs a role and a good title")
	}
	return changeDomain(ctx, q, schema, t, "stego_domain_set($1, $2::uuid, $3, $4)", id, role, title)
}

// EndDomain ends the live domain id of t and deletes its token, through q, the transaction of a hook of ChangeMembers. The
// members who came by it stay.
func EndDomain(ctx context.Context, q Querier, schema string, t Tenant, id string) error {
	return changeDomain(ctx, q, schema, t, "stego_domain_end($1, $2::uuid)", id)
}

func changeDomain(ctx context.Context, q Querier, schema string, t Tenant, call string, args ...any) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	var found bool
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+"."+call, append([]any{t.id}, args...)...).Scan(&found); err != nil {
		return fmt.Errorf("tenant: change a domain of %s: %w", t.id, err)
	}
	if !found {
		return ErrNoDomain
	}
	return nil
}

// Sight is the result of one lookup of the record of a domain.
type Sight string

// The three results. SightUnknown is a lookup with no answer: it counts as no sight and does not close the domain.
const (
	SightSeen    Sight = "seen"
	SightMissing Sight = "missing"
	SightUnknown Sight = "unknown"
)

// LookUp looks the record of c up one time.
func LookUp(ctx context.Context, r companydomain.Resolver, c companydomain.Challenge) Sight {
	seen, err := companydomain.Seen(ctx, r, c)
	switch {
	case err != nil:
		return SightUnknown
	case seen:
		return SightSeen
	}
	return SightMissing
}

// DomainCheck is what a check did: the state of the domain after it, whether the check proved it, and the cause when the
// check ended it.
type DomainCheck struct {
	State    string
	Proved   bool
	EndCause string
}

// CheckedDomain writes the result of a lookup of the token of the live domain id of t, through q, the transaction of a hook
// of ChangeMembers. It proves the domain at the first sight, and ends it when DomainLapse has passed since the last one, a
// new sight or not. It gives ErrNoDomain for a domain that ended since the lookup, and ErrDomainLimit when the domain is
// proved for as many tenants as it may be.
func CheckedDomain(ctx context.Context, q Querier, schema string, t Tenant, id, token string, sight Sight) (DomainCheck, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return DomainCheck{}, err
	}
	var outcome string
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_domain_checked($1, $2::uuid, $3, $4)", t.id, id, token, string(sight)).Scan(&outcome); err != nil {
		return DomainCheck{}, fmt.Errorf("tenant: write the check of a domain of %s: %w", t.id, err)
	}
	switch outcome {
	case "pending", "proved":
		return DomainCheck{State: outcome}, nil
	case "now_proved":
		return DomainCheck{State: DomainProved, Proved: true}, nil
	case DomainNotProved, DomainRecordGone:
		return DomainCheck{State: DomainEnded, EndCause: outcome}, nil
	case "none":
		return DomainCheck{}, ErrNoDomain
	case "full":
		return DomainCheck{}, ErrDomainLimit
	}
	return DomainCheck{}, fmt.Errorf("tenant: the check of a domain ended with the outcome %q", outcome)
}

// DueDomain is a domain whose record the controller looks up.
type DueDomain struct {
	Tenant    Tenant
	ID        string
	Challenge companydomain.Challenge
}

// DueDomains gives at most limit live domains of all active tenants whose last check is older than every, the oldest
// first.
func DueDomains(ctx context.Context, db *sql.DB, schema string, every time.Duration, limit int) ([]DueDomain, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_id::text, o_record, o_token FROM "+quotedSchema+".stego_domains_due($1, $2)", every.Seconds(), limit)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the domains to check: %w", err)
	}
	defer rows.Close()
	var due []DueDomain
	for rows.Next() {
		var d DueDomain
		if d.Tenant, err = ScanRows(rows, &d.ID, &d.Challenge.Name, &d.Challenge.Token); err != nil {
			return nil, fmt.Errorf("tenant: read the domains to check: %w", err)
		}
		due = append(due, d)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read the domains to check: %w", err)
	}
	return due, nil
}

// Joiner is the person who may join: the company domain that their verified sign-in proves, their subject type:id, and the
// digest of the sign-in. The domain opens tenants to them and says nothing of who they are.
type Joiner struct {
	Domain companydomain.Domain
	Person string
	SignIn [SignInDigestSize]byte
}

// Joinable is a tenant that proved the domain of a Joiner, and to which no block closes the way. Fresh tells that the
// record was seen in the last DomainFresh and is not missing, and Stale that a join looks it up again first.
type Joinable struct {
	Tenant               Tenant
	DomainID             string
	Challenge            companydomain.Challenge
	Role, Title          string
	Member, Fresh, Stale bool
}

// JoinableTenants gives the active tenants that proved the domain of j with a role of declared. The tenants come from the
// rows, through the row reader (ST-SUP-RP04-LC01).
func JoinableTenants(ctx context.Context, db *sql.DB, schema string, j Joiner, declared []string) ([]Joinable, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	if j.Domain.Ownable() != nil || j.Person == "" {
		return nil, nil
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_id::text, o_record, o_token, o_role, o_title, o_member, o_fresh, o_stale FROM "+quotedSchema+".stego_joinable($1, $2, $3, $4)",
		j.Domain.String(), j.Person, j.SignIn[:], declared)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenants that a person may join: %w", err)
	}
	defer rows.Close()
	var open []Joinable
	for rows.Next() {
		var o Joinable
		if o.Tenant, err = ScanRows(rows, &o.DomainID, &o.Challenge.Name, &o.Challenge.Token, &o.Role, &o.Title, &o.Member, &o.Fresh, &o.Stale); err != nil {
			return nil, fmt.Errorf("tenant: read the tenants that a person may join: %w", err)
		}
		open = append(open, o)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read the tenants that a person may join: %w", err)
	}
	return open, nil
}

// Joined is what JoinTenant did: the domain and the role, and whether the person was a member already, so this call
// changed nothing.
type Joined struct {
	DomainID, Role string
	Again          bool
}

// JoinTenant makes j a member of t with the role of the domain, through q, the transaction of a hook of ChangeMembers
// (ST-SUP-RP04-LC17). It reads the domain, its last sight and the block again under the locks. It gives ErrNotOpen,
// ErrTenantFull for maxMembers or ErrMemberLimit, and has then changed nothing. It finds and links no other person.
func JoinTenant(ctx context.Context, q Querier, schema string, t Tenant, j Joiner, declared []string, maxMembers int) (Joined, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return Joined{}, err
	}
	if j.Domain.Ownable() != nil || j.Person == "" {
		return Joined{}, ErrNotOpen
	}
	var outcome string
	var id, role sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_id::text, o_role FROM "+quotedSchema+".stego_join($1, $2, $3, $4, $5, $6)",
		t.id, j.Domain.String(), j.Person, j.SignIn[:], declared, maxMembers).Scan(&outcome, &id, &role); err != nil {
		return Joined{}, fmt.Errorf("tenant: join %s: %w", t.id, err)
	}
	switch outcome {
	case "joined", "again":
		return Joined{DomainID: id.String, Role: role.String, Again: outcome == "again"}, nil
	case "closed":
		return Joined{}, ErrNotOpen
	case "tenant_full":
		return Joined{}, ErrTenantFull
	case "member_limit":
		return Joined{}, ErrMemberLimit
	}
	return Joined{}, fmt.Errorf("tenant: the join ended with the outcome %q", outcome)
}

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
