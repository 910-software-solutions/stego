package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/companydomain"
	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// CompanyProofLife is how long the record of a CompanyProof is good, and how long another sign-in opens a tenant by it.
const CompanyProofLife = 24 * time.Hour

// MaxAdminClaimWait is the longest time that a claim of the admin role may have to wait after its record was seen.
const MaxAdminClaimWait = 14 * 24 * time.Hour

// ErrCompanySignInCode is the fixed code of the 403 of ErrCompanySignIn.
const ErrCompanySignInCode = "tenant.company_sign_in"

// ErrCompanySignIn is the error of a member who came in by another sign-in than the one of the company, in a tenant that
// opens with that one only. Only a member gets it.
var ErrCompanySignIn = errors.New("tenant: the tenant opens with the sign-in of the company only")

// companyText creates the switch of a tenant that says which sign-ins open it, and the proofs by the DNS of the company
// (ST-SUP-RP04-LC20). It runs after domainsText and directoryText, those of the two that the service has.
//
// With no row in stego_company_sign_in, a place that came by the domain or by the directory opens only with the sign-in
// that it was given to. The place of an invited person opens with each sign-in of their account, until the directory
// knows them. A person with no such sign-in in the list is refused by the reader of the members, not by a query of an app.
//
// A row of stego_company_proofs is a TXT record that a member asked for. It opens the tenant to another sign-in of an
// administrator for a day, when the sign-in of the company is broken; or it makes a member an administrator, when none is
// left. For the second, the member and the proof of the domain must both be older than the loss, and the member must be of
// the company whose directory the tenant connected, active in it, with a proof of the domain of that company: a tenant can
// prove the domain of another company too, to let its people in, and that one never gets the role. A claim is of one loss.
//
// A row of stego_company_notices tells the members for 30 days that somebody became an administrator with no
// administrator who gave the role, or that another sign-in opened the tenant.
const companyText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_company_sign_in (
	tenant_id text PRIMARY KEY REFERENCES {{schema}}.stego_tenants (tenant_id),
	any_sign_in boolean NOT NULL
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_company_proofs (
	proof_id uuid PRIMARY KEY,
	tenant_id text NOT NULL,
	person text NOT NULL,
	sign_in_id uuid NOT NULL,
	kind text NOT NULL CHECK (kind IN ('sign_in', 'admin')),
	signed_domain text NOT NULL,
	loss_id uuid,
	record text NOT NULL CHECK (octet_length(record) BETWEEN 1 AND 253),
	token text NOT NULL CHECK (octet_length(token) = 43),
	asked_at timestamptz NOT NULL DEFAULT now(),
	seen_at timestamptz,
	open_until timestamptz,
	UNIQUE (tenant_id, person),
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_company_notices (
	notice_id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	event text NOT NULL CHECK (octet_length(event) BETWEEN 1 AND 64),
	person text NOT NULL,
	domain text,
	noted_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS stego_company_notices_tenant ON {{schema}}.stego_company_notices (tenant_id, noted_at);
REVOKE ALL ON {{schema}}.stego_company_sign_in, {{schema}}.stego_company_proofs, {{schema}}.stego_company_notices FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_company_notices AS c USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = c.tenant_id AND t.retired_at IS NOT NULL;
DELETE FROM {{schema}}.stego_company_sign_in AS c USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = c.tenant_id AND t.retired_at IS NOT NULL;

-- The sign-in of the company that the place of a member was given to, or NULL for a place that no company gave.
CREATE OR REPLACE FUNCTION {{schema}}.stego_company_sign_in_of(p_tenant text, p_person text) RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT coalesce({{directory_sign_in}}, (SELECT j.sign_in_id FROM {{schema}}.stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = p_person AND j.way IN ('domain', 'directory')))
$$;

-- The tenants of a person, each with the sign-ins that open it, or NULL for each sign-in of the account.
CREATE OR REPLACE FUNCTION {{schema}}.stego_places_of(p_person text) RETURNS TABLE (o_tenant text, o_sign_ins text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT t.tenant_id, CASE WHEN NOT EXISTS (SELECT 1 FROM {{schema}}.stego_company_sign_in AS c WHERE c.tenant_id = t.tenant_id AND c.any_sign_in) THEN
		{{schema}}.stego_company_sign_in_of(t.tenant_id, p_person)::text || coalesce((SELECT ',' || p.sign_in_id::text FROM {{schema}}.stego_company_proofs AS p
			WHERE p.tenant_id = t.tenant_id AND p.person = p_person AND p.open_until > pg_catalog.now()
			AND EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p.tenant_id AND r.person = p_person AND r.role = {{admin_role}})), '') END
	FROM {{schema}}.stego_tenants_of(p_person) AS t (tenant_id)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_any_sign_in(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT coalesce((SELECT any_sign_in FROM {{schema}}.stego_company_sign_in WHERE tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)), false)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_set_any_sign_in(p_tenant text, p_any boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	INSERT INTO {{schema}}.stego_company_sign_in (tenant_id, any_sign_in) VALUES (p_tenant, p_any) ON CONFLICT (tenant_id) DO UPDATE SET any_sign_in = excluded.any_sign_in;
	RETURN true;
END
$$;

-- What a proof of the domain would do for the member now: sign_in, admin, or NULL for nothing. p_signed is the domain that
-- the sign-in proves by itself, or empty. The caller holds the locks.
CREATE OR REPLACE FUNCTION {{schema}}.stego_proof_kind(p_tenant text, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_fresh double precision) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_proved timestamptz;
	v_added timestamptz;
	v_lost timestamptz;
BEGIN
	SELECT m.added_at INTO v_added FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person;
	SELECT d.proved_at INTO v_proved FROM {{schema}}.stego_domains AS d WHERE d.tenant_id = p_tenant AND d.domain = p_domain AND d.ended_at IS NULL AND NOT d.missing
		AND d.seen_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_fresh);
	IF v_added IS NULL OR v_proved IS NULL THEN
		RETURN NULL;
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role = {{admin_role}}) THEN
		RETURN 'sign_in';
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}}) THEN
		RETURN NULL;
	END IF;
	{{read_loss}}
	-- The domain of the company itself: the one that the sign-in proves, or the only one of the tenant.
	IF p_signed <> p_domain AND (p_signed <> '' OR (SELECT count(*) FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant AND proved_at IS NOT NULL AND ended_at IS NULL) <> 1) THEN
		RETURN NULL;
	END IF;
	IF v_lost IS NULL OR v_added >= v_lost OR v_proved >= v_lost OR p_sign_in IS DISTINCT FROM {{schema}}.stego_company_sign_in_of(p_tenant, p_person) THEN
		RETURN NULL;
	END IF;
	RETURN 'admin';
END
$$;

-- One question of a member at a time: a new one takes the place of the old one, and its record.
CREATE OR REPLACE FUNCTION {{schema}}.stego_proof_ask(p_tenant text, p_id uuid, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_record text, p_token text, p_fresh double precision) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_kind text;
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	v_kind := {{schema}}.stego_proof_kind(p_tenant, p_person, p_sign_in, p_domain, p_signed, p_fresh);
	IF v_kind IS NOT NULL THEN
		DELETE FROM {{schema}}.stego_company_proofs WHERE tenant_id = p_tenant AND person = p_person;
		INSERT INTO {{schema}}.stego_company_proofs (proof_id, tenant_id, person, sign_in_id, kind, signed_domain, loss_id, record, token)
			VALUES (p_id, p_tenant, p_person, p_sign_in, v_kind, p_signed, CASE WHEN v_kind = 'admin' THEN {{open_loss}} END, p_record, p_token);
	END IF;
	RETURN v_kind;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_proof_of(p_id uuid, p_person text) RETURNS TABLE (o_tenant text, o_record text, o_token text, o_asked_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT p.tenant_id, p.record, p.token, p.asked_at FROM {{schema}}.stego_company_proofs AS p JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = p.tenant_id
		WHERE p.proof_id = p_id AND p.person = p_person AND t.retired_at IS NULL AND (p.seen_at IS NOT NULL OR p.asked_at > pg_catalog.now() - interval '{{proof_life}} seconds')
$$;

-- The caller saw the record now. The outcome is sign_in or admin for what was done, wait for a claim that is not due yet,
-- and NULL when the reason for the proof is gone. o_at is until when the sign-in opens, or when the claim is due, and
-- o_first tells that the record was not seen before.
CREATE OR REPLACE FUNCTION {{schema}}.stego_proof_seen(p_tenant text, p_id uuid, p_person text, p_domain text, p_fresh double precision, p_wait double precision)
RETURNS TABLE (o_outcome text, o_at timestamptz, o_first boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_proof {{schema}}.stego_company_proofs%ROWTYPE;
	v_first boolean;
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN;
	END IF;
	SELECT * INTO v_proof FROM {{schema}}.stego_company_proofs WHERE proof_id = p_id AND tenant_id = p_tenant AND person = p_person;
	IF NOT FOUND OR v_proof.kind IS DISTINCT FROM {{schema}}.stego_proof_kind(p_tenant, p_person, v_proof.sign_in_id, p_domain, v_proof.signed_domain, p_fresh)
		OR v_proof.kind = 'admin' AND v_proof.loss_id IS DISTINCT FROM {{open_loss}} THEN
		RETURN;
	END IF;
	v_first := v_proof.seen_at IS NULL;
	IF v_proof.kind = 'sign_in' THEN
		RETURN QUERY UPDATE {{schema}}.stego_company_proofs SET seen_at = coalesce(seen_at, pg_catalog.now()),
			open_until = coalesce(open_until, pg_catalog.now() + interval '{{proof_life}} seconds') WHERE proof_id = p_id RETURNING kind, open_until, v_first;
		RETURN;
	END IF;
	UPDATE {{schema}}.stego_company_proofs SET seen_at = coalesce(seen_at, pg_catalog.now()) WHERE proof_id = p_id RETURNING seen_at INTO v_proof.seen_at;
	IF v_proof.seen_at + pg_catalog.make_interval(secs => p_wait) > pg_catalog.now() THEN
		RETURN QUERY SELECT 'wait'::text, v_proof.seen_at + pg_catalog.make_interval(secs => p_wait), v_first;
		RETURN;
	END IF;
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) VALUES (p_tenant, p_person, {{admin_role}});
	DELETE FROM {{schema}}.stego_company_proofs WHERE proof_id = p_id;
	RETURN QUERY SELECT 'admin'::text, pg_catalog.now(), true;
END
$$;

-- The open claims of the admin role, for each member to see; one of them can end a claim before it is due.
CREATE OR REPLACE FUNCTION {{schema}}.stego_claims_of(p_tenant text) RETURNS TABLE (o_id uuid, o_person text, o_asked_at timestamptz, o_seen_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT proof_id, person, asked_at, seen_at FROM {{schema}}.stego_company_proofs WHERE tenant_id = p_tenant AND kind = 'admin' AND loss_id = {{open_loss}} AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (seen_at IS NOT NULL OR asked_at > pg_catalog.now() - interval '{{proof_life}} seconds') ORDER BY asked_at, proof_id
$$;

-- A member from before the loss refuses the claims: only the operator then names an administrator.
CREATE OR REPLACE FUNCTION {{schema}}.stego_claim_refuse(p_tenant text, p_id uuid, p_person text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_company_proofs WHERE tenant_id = p_tenant AND proof_id = p_id AND kind = 'admin' AND loss_id = {{open_loss}}) THEN
		RETURN false;
	END IF;
	UPDATE {{schema}}.stego_admin_losses AS l SET closed = true WHERE l.tenant_id = p_tenant
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person AND m.added_at < l.lost_at);
	IF FOUND THEN
		DELETE FROM {{schema}}.stego_company_proofs WHERE tenant_id = p_tenant AND kind = 'admin';
		RETURN true;
	END IF;
	RETURN false;
END
$$;

-- What the members should know for 30 days. The caller holds the locks.
CREATE OR REPLACE FUNCTION {{schema}}.stego_notice_add(p_tenant text, p_event text, p_person text, p_domain text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	DELETE FROM {{schema}}.stego_company_notices WHERE tenant_id = p_tenant AND noted_at < pg_catalog.now() - interval '30 days';
	INSERT INTO {{schema}}.stego_company_notices (tenant_id, event, person, domain, noted_at) VALUES (p_tenant, p_event, p_person, p_domain, pg_catalog.clock_timestamp());
	RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_notices_of(p_tenant text) RETURNS TABLE (o_event text, o_person text, o_domain text, o_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT event, person, domain, noted_at FROM {{schema}}.stego_company_notices WHERE tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND noted_at > pg_catalog.now() - interval '30 days' ORDER BY noted_at DESC, notice_id LIMIT 50
$$;
`

// companyFunctions are the functions of companyText that the runtime role calls, and companyInner those that only its
// other functions call.
var (
	companyFunctions = []string{"stego_places_of(text)", "stego_any_sign_in(text)", "stego_set_any_sign_in(text, boolean)",
		"stego_proof_ask(text, uuid, text, uuid, text, text, text, text, double precision)", "stego_proof_of(uuid, text)",
		"stego_proof_seen(text, uuid, text, text, double precision, double precision)", "stego_claims_of(text)", "stego_claim_refuse(text, uuid, text)",
		"stego_notice_add(text, text, text, text)", "stego_notices_of(text)"}
	companyInner = []string{"stego_company_sign_in_of(text, text)", "stego_proof_kind(text, text, uuid, text, text, double precision)"}
)

// CompanyMigration gives the statements that create the switch of the sign-ins and the proofs in schema, for the migration
// job, which runs them as the owner role after DomainsMigration and DirectoryMigration of the same adminRole.
// withDirectory tells that the service has the second. A service with a directory alone serves no proof, because a proof
// needs a domain.
func CompanyMigration(schema, runtimeRole, adminRole string, withDirectory bool) (string, error) {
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
	signIn, loss, openLoss := "NULL::uuid", "v_lost := NULL;", "NULL::uuid"
	if withDirectory {
		signIn = `(SELECT a.o_sign_in FROM {{schema}}.stego_directories AS d JOIN {{schema}}.stego_directory_users AS u ON u.directory_id = d.directory_id,
		LATERAL {{schema}}.stego_account_of(d.issuer, u.external_id) AS a WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active)`
		loss = `SELECT l.lost_at INTO v_lost FROM {{schema}}.stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_directories AS d JOIN {{schema}}.stego_directory_users AS u ON u.directory_id = d.directory_id
			WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active);`
		openLoss = "(SELECT l.loss_id FROM {{schema}}.stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed)"
	}
	text := strings.NewReplacer("{{directory_sign_in}}", signIn, "{{read_loss}}", loss, "{{open_loss}}", openLoss).Replace(companyText)
	for _, function := range companyInner {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\n"
	}
	for _, function := range companyFunctions {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {{schema}}." + function + " TO {{runtime_role}};\n"
	}
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, adminRolePlaceholder, "'"+adminRole+"'::text", "{{proof_life}}", fmt.Sprint(int(CompanyProofLife/time.Second))).Replace(text), nil
}

// CompanyReady is MembersReady for the switch of the sign-ins and the proofs.
func CompanyReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, companyFunctions)
}

// AnySignIn tells whether each sign-in of the account of a member opens t, through q, an open transaction of t. The
// default is not: a place that came by the company opens with the sign-in of the company only.
func AnySignIn(ctx context.Context, q Querier, schema string, t Tenant) (bool, error) {
	return directoryCall[bool](ctx, q, schema, t, "stego_any_sign_in($1)")
}

// SetAnySignIn sets the switch, through q, the transaction of a hook of ChangeMembers.
func SetAnySignIn(ctx context.Context, q Querier, schema string, t Tenant, on bool) error {
	set, err := directoryCall[bool](ctx, q, schema, t, "stego_set_any_sign_in($1, $2)", on)
	if err == nil && !set {
		return ErrNotProvisioned
	}
	return err
}

// The kinds of a CompanyProof: another sign-in of an administrator opens the tenant for a day, or a member becomes the
// administrator of a tenant that has none.
const (
	ProofOfSignIn = "sign_in"
	ProofOfAdmin  = "admin"
	// ProofWaits is the outcome of a proof of an administrator that is not due yet.
	ProofWaits = "wait"
)

// CompanyProof is what a member asks for: the domain of the company, which the tenant proved before, and the record that
// proves that the member acts for the company now. SignIn is the permanent ID of the sign-in of the request, and Signed the
// domain of a company that this sign-in proves by itself, or zero.
type CompanyProof struct {
	ID             string
	Person, SignIn string
	Domain, Signed companydomain.Domain
	Challenge      companydomain.Challenge
}

// AskProof stores p, and gives what it would do for the person, through q, the transaction of a hook of ChangeMembers. It
// gives ErrNotOpen when a proof would do nothing, whatever the cause. sight is that of DomainTimes.
func AskProof(ctx context.Context, q Querier, schema string, t Tenant, p CompanyProof, sight time.Duration) (kind string, err error) {
	given, err := directoryCall[sql.NullString](ctx, q, schema, t, "stego_proof_ask($1, $2::uuid, $3, $4::uuid, $5, $6, $7, $8, $9)", p.ID, p.Person, p.SignIn, p.Domain.String(), p.Signed.String(),
		p.Challenge.Name, p.Challenge.Token, sight.Seconds())
	if err == nil && given.String == "" {
		return "", ErrNotOpen
	}
	return given.String, err
}

// AskedProof is a proof that a person asked for: its tenant, as the row of the proof has it, the time and its record.
type AskedProof struct {
	Tenant    Tenant
	AskedAt   time.Time
	Challenge companydomain.Challenge
}

// ProofOf finds the proof id of the person principal, or gives ErrNotOpen, also for a proof of another person.
func ProofOf(ctx context.Context, db *sql.DB, schema, id string, principal seal.Principal) (AskedProof, error) {
	var asked AskedProof
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return asked, errors.New("tenant: a proof needs the principal of a person")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return asked, err
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_record, o_token, o_asked_at FROM "+quotedSchema+".stego_proof_of($1::uuid, $2)", id, person)
	if err != nil {
		return asked, fmt.Errorf("tenant: read a proof of a company: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return asked, fmt.Errorf("tenant: read a proof of a company: %w", err)
		}
		return asked, ErrNotOpen
	}
	if asked.Tenant, err = ScanRows(rows, &asked.Challenge.Name, &asked.Challenge.Token, &asked.AskedAt); err != nil {
		return AskedProof{}, fmt.Errorf("tenant: read a proof of a company: %w", err)
	}
	return asked, rows.Close()
}

// SeenProof does what the proof id is for, after its record was seen, through q, the transaction of a hook of
// ChangeMembers: it gives ProofOfSignIn with the time until which the sign-in opens t, ProofOfAdmin, or ProofWaits with the
// time from which the claim is due. first tells that the record was not seen before. It gives ErrNotOpen when the reason of
// the proof is gone.
func SeenProof(ctx context.Context, q Querier, schema string, t Tenant, id, person string, domain companydomain.Domain, sight, wait time.Duration) (outcome string, at time.Time, first bool, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return "", time.Time{}, false, err
	}
	err = q.QueryRowContext(ctx, "SELECT o_outcome, o_at, o_first FROM "+quotedSchema+".stego_proof_seen($1, $2::uuid, $3, $4, $5, $6)", t.id, id, person, domain.String(), sight.Seconds(), wait.Seconds()).Scan(&outcome, &at, &first)
	if errors.Is(err, sql.ErrNoRows) {
		return "", time.Time{}, false, ErrNotOpen
	}
	if err != nil {
		return "", time.Time{}, false, fmt.Errorf("tenant: use a proof of a company in %s: %w", t.id, err)
	}
	return outcome, at, first, nil
}

// Claim is an open claim of the admin role of a tenant that has no administrator. SeenAt is zero before its record was seen.
type Claim struct {
	ID, Person      string
	AskedAt, SeenAt time.Time
}

// Claims gives the open claims of t through q, an open transaction of t.
func Claims(ctx context.Context, q Querier, schema string, t Tenant) ([]Claim, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_claims_of($1)", "o_id::text, o_person, o_asked_at, o_seen_at")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the claims of the admin role: %w", err)
	}
	defer rows.Close()
	var claims []Claim
	for rows.Next() {
		var c Claim
		var seen sql.NullTime
		if err := rows.Scan(&c.ID, &c.Person, &c.AskedAt, &seen); err != nil {
			return nil, fmt.Errorf("tenant: read the claims of the admin role: %w", err)
		}
		c.SeenAt = seen.Time
		claims = append(claims, c)
	}
	return claims, rows.Err()
}

// Notice is what the members of a tenant should know for 30 days: Event happened with Person, by a proof of Domain or with
// none.
type Notice struct {
	Event, Person, Domain string
	At                    time.Time
}

// AddNotice stores n through q, the transaction of a hook of ChangeMembers. Its time is now.
func AddNotice(ctx context.Context, q Querier, schema string, t Tenant, n Notice) error {
	added, err := directoryCall[bool](ctx, q, schema, t, "stego_notice_add($1, $2, $3, $4)", n.Event, n.Person, sql.NullString{String: n.Domain, Valid: n.Domain != ""})
	if err == nil && !added {
		return ErrNotProvisioned
	}
	return err
}

// Notices gives the notices of t, the newest first and at most 50, through q, an open transaction of t.
func Notices(ctx context.Context, q Querier, schema string, t Tenant) ([]Notice, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_notices_of($1)", "o_event, o_person, coalesce(o_domain, ''), o_at")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the notices of a tenant: %w", err)
	}
	defer rows.Close()
	var notices []Notice
	for rows.Next() {
		var n Notice
		if err := rows.Scan(&n.Event, &n.Person, &n.Domain, &n.At); err != nil {
			return nil, fmt.Errorf("tenant: read the notices of a tenant: %w", err)
		}
		notices = append(notices, n)
	}
	return notices, rows.Err()
}

// Place is a tenant of a person. Open tells whether the sign-in of the request opens it.
type Place struct {
	Tenant Tenant
	Open   bool
}

// place is a tenant of a person with the sign-ins that open it; none for each one of the account.
type place struct {
	tenant  Tenant
	signIns string
	// guest tells that the person has a share there and is no member.
	guest bool
}

// opens tells whether signIn, the permanent ID of a sign-in or empty, opens p.
func (p place) opens(signIn string) bool {
	if p.signIns == "" {
		return true
	}
	if signIn == "" {
		return false
	}
	for _, one := range strings.Split(p.signIns, ",") {
		if one == signIn {
			return true
		}
	}
	return false
}

// RefuseClaims ends each open claim of t, and lets no new one be made until the operator names an administrator, for
// person, a member who was there before the loss, through q, the transaction of a hook of ChangeMembers. id is the claim
// that they saw. It gives ErrNotOpen for another person, and for a claim that is not there.
func RefuseClaims(ctx context.Context, q Querier, schema string, t Tenant, id, person string) error {
	done, err := directoryCall[bool](ctx, q, schema, t, "stego_claim_refuse($1, $2::uuid, $3)", id, person)
	if err == nil && !done {
		return ErrNotOpen
	}
	return err
}
