package tenant

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/seal"
)

// This file holds the recovery of an account: an administrator of a tenant gives a member who lost their sign-in one
// secret, and the person adds a new sign-in to their account with it (ST-SUP-RP33-LC08).

// MaxRecoveryLife is the longest life of a recovery.
const MaxRecoveryLife = 24 * time.Hour

// MaxRecoveryWait is the longest time that a recovery can wait before it is good.
const MaxRecoveryWait = 30 * 24 * time.Hour

// The refusals of a recovery.
var (
	// ErrNotAlone is the error of a recovery for a person who belongs to another tenant too, whose doors an administrator
	// of this one may not open.
	ErrNotAlone = errors.New("tenant: the person belongs to another tenant too")
	// ErrNoRecovery is the error of a secret that gives back no account, whatever the cause.
	ErrNoRecovery = errors.New("tenant: there is no such recovery")
	// ErrRecoveryWaits is the error of a secret that is good later, because the service lets a recovery wait.
	ErrRecoveryWaits = errors.New("tenant: the recovery still waits")
	// ErrSignInTaken is the error of a recovery by a sign-in that opens another account, which is in use.
	ErrSignInTaken = errors.New("tenant: the sign-in opens another account")
	// ErrSignInMoved is the error of a recovery by a sign-in whose account changed since the caller read it: it starts again.
	ErrSignInMoved = errors.New("tenant: the sign-in opens another account than the one that was read")
	// ErrCompanyMember is the error of a recovery for a member whom the domain or the directory of the tenant brought in.
	ErrCompanyMember = errors.New("tenant: the place of the member needs the sign-in of the company")
)

// recoveryText creates the recoveries. A row names the one account that the secret gives back, the tenant whose
// administrator made it, and who made it, and holds the digest of the secret only. A person of a tenant has at most one
// open recovery: a new one takes the place of the one before, and the end of the membership ends it.
//
// stego_alone counts a share of a row in another tenant as a tie to it, as a membership is.
//
// stego_recover_account checks again, under the locks, each thing that the making checked: that the person is a member of
// this tenant and of no other, and that the one who made it is an administrator still. It takes the locks in the order of
// the other changes: the tenant, its members, the sign-in, the accounts by ID, and the persons.
var recoveryText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_recoveries (
	recovery_id uuid PRIMARY KEY,
	tenant_id text NOT NULL REFERENCES {{schema}}.stego_tenants (tenant_id),
	person text NOT NULL CHECK (octet_length(person) BETWEEN 1 AND 255),
	digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
	maker text NOT NULL CHECK (octet_length(maker) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	ready_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	used_by uuid,
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
` + catalogfirst.Unless(catalogfirst.Exists(schemaTextPlaceholder+" || '.stego_recoveries_person'"),
	"CREATE INDEX IF NOT EXISTS stego_recoveries_person ON {{schema}}.stego_recoveries (person, tenant_id);") + `
REVOKE ALL ON {{schema}}.stego_recoveries FROM PUBLIC, {{runtime_role}};

CREATE OR REPLACE FUNCTION {{schema}}.stego_alone(p_tenant text, p_person text) RETURNS boolean
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND m.tenant_id <> p_tenant AND t.retired_at IS NULL) THEN
		RETURN false;
	END IF;
	-- A service with guests has the table of the shares: a guest opens a row of a tenant that they are no member of. The
	-- statement that names the table is planned only where the table is.
	IF pg_catalog.to_regclass(` + schemaTextPlaceholder + ` || '.stego_shares') IS NOT NULL THEN
		IF EXISTS (SELECT 1 FROM {{schema}}.stego_shares AS s JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = s.tenant_id
			WHERE s.person = p_person AND s.tenant_id <> p_tenant AND t.retired_at IS NULL) THEN
			RETURN false;
		END IF;
	END IF;
	RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_company_member(p_tenant text, p_person text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT EXISTS (SELECT 1 FROM {{schema}}.stego_joins WHERE tenant_id = p_tenant AND person = p_person AND way IN ('domain', 'directory'))
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_withdraw_recovery(p_tenant text, p_person text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_id uuid;
BEGIN
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		DELETE FROM {{schema}}.stego_recoveries WHERE tenant_id = p_tenant AND person = p_person AND used_by IS NULL AND expires_at > pg_catalog.now()
			RETURNING recovery_id INTO v_id;
	END IF;
	RETURN v_id;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_make_recovery(p_tenant text, p_id uuid, p_person text, p_maker text, p_digest bytea, p_wait double precision, p_life double precision)
RETURNS TABLE (o_outcome text, o_ready_at timestamptz, o_expires_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_ready timestamptz;
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 86400
		OR p_wait IS NULL OR p_wait NOT BETWEEN 0 AND 2592000 THEN
		RAISE EXCEPTION 'stego_make_recovery: no ID, no digest or no life';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant)
		OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND person = p_maker AND role = {{admin_role}})
		OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	IF NOT {{schema}}.stego_alone(p_tenant, p_person) THEN
		RETURN QUERY SELECT 'not_alone'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	IF {{schema}}.stego_company_member(p_tenant, p_person) THEN
		RETURN QUERY SELECT 'company'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	DELETE FROM {{schema}}.stego_recoveries WHERE tenant_id = p_tenant AND (expires_at <= pg_catalog.now() OR person = p_person);
	INSERT INTO {{schema}}.stego_recoveries (recovery_id, tenant_id, person, digest, maker, ready_at, expires_at)
		VALUES (p_id, p_tenant, p_person, p_digest, p_maker, pg_catalog.now() + pg_catalog.make_interval(secs => p_wait),
			pg_catalog.now() + pg_catalog.make_interval(secs => p_wait + p_life)) RETURNING ready_at, expires_at INTO v_ready, v_expires;
	RETURN QUERY SELECT 'made'::text, v_ready, v_expires;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_recovery_of(p_digest bytea) RETURNS TABLE (o_tenant text, o_person text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT r.tenant_id, r.person FROM {{schema}}.stego_recoveries AS r JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = r.tenant_id
		WHERE r.digest = p_digest AND t.retired_at IS NULL AND r.expires_at > pg_catalog.now()
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_open_recovery(p_person text) RETURNS TABLE (o_tenant text, o_ready_at timestamptz, o_expires_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT r.tenant_id, r.ready_at, r.expires_at FROM {{schema}}.stego_recoveries AS r JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = r.tenant_id
		WHERE r.person = p_person AND r.used_by IS NULL AND t.retired_at IS NULL AND r.expires_at > pg_catalog.now() ORDER BY r.expires_at LIMIT 1
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_recover_account(p_tenant text, p_digest bytea, p_issuer text, p_subject text, p_checked uuid)
RETURNS TABLE (o_outcome text, o_id uuid, o_maker text, o_sign_in uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_recovery {{schema}}.stego_recoveries%ROWTYPE;
	v_account uuid;
	v_other uuid;
	v_sign_in uuid;
	v_person text;
	v_digest bytea;
BEGIN
	IF p_issuer IS NULL OR p_subject IS NULL THEN
		RAISE EXCEPTION 'stego_recover_account: no sign-in';
	END IF;
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		SELECT * INTO v_recovery FROM {{schema}}.stego_recoveries AS r WHERE r.tenant_id = p_tenant AND r.digest = p_digest AND r.expires_at > pg_catalog.now();
	END IF;
	IF v_recovery.recovery_id IS NULL OR NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles AS m
		WHERE m.tenant_id = p_tenant AND m.person = v_recovery.maker AND m.role = {{admin_role}}) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	END IF;
	v_account := pg_catalog.substring(v_recovery.person, ':([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_other FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	PERFORM 1 FROM {{schema}}.stego_accounts AS a WHERE a.account_id IN (v_account, v_other) ORDER BY a.account_id FOR UPDATE;
	SELECT s.account_id, s.sign_in_id INTO v_other, v_sign_in FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF v_recovery.used_by IS NOT NULL THEN
		-- The same person asks again, because the first answer did not come: nothing changes. To each other one it is used.
		IF v_other = v_account AND v_sign_in = v_recovery.used_by THEN
			RETURN QUERY SELECT 'again'::text, v_recovery.recovery_id, v_recovery.maker, v_sign_in;
		ELSE
			RETURN QUERY SELECT 'gone'::text, NULL::uuid, NULL::text, NULL::uuid;
		END IF;
		RETURN;
	END IF;
	IF v_recovery.ready_at > pg_catalog.now() THEN
		RETURN QUERY SELECT 'waiting'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	END IF;
	-- The locks of the persons that stego_member_room takes, so no membership comes while the sign-in moves.
	FOR v_person IN SELECT p.person FROM (VALUES (v_recovery.person), (pg_catalog.split_part(v_recovery.person, ':', 1) || ':' || v_other)) AS p (person)
		WHERE p.person IS NOT NULL ORDER BY p.person COLLATE "C" LOOP
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
	END LOOP;
	v_person := pg_catalog.split_part(v_recovery.person, ':', 1) || ':' || v_other;
	IF NOT {{schema}}.stego_alone(p_tenant, v_recovery.person) THEN
		RETURN QUERY SELECT 'not_alone'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF v_other <> v_account AND v_other IS DISTINCT FROM p_checked THEN
		RETURN QUERY SELECT 'moved'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF v_other <> v_account AND (EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = v_person) OR NOT {{schema}}.stego_alone('', v_person)) THEN
		RETURN QUERY SELECT 'taken'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF {{schema}}.stego_company_member(p_tenant, v_recovery.person) THEN
		RETURN QUERY SELECT 'company'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	END IF;
	v_digest := pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8'));
	IF v_other IS NULL THEN
		INSERT INTO {{schema}}.stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, v_account) RETURNING sign_in_id INTO v_sign_in;
	ELSIF v_other <> v_account THEN
		UPDATE {{schema}}.stego_sign_ins AS s SET account_id = v_account, attached_at = pg_catalog.now() WHERE s.sign_in_id = v_sign_in;
	END IF;
	INSERT INTO {{schema}}.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, from_account)
		VALUES ('recovered', v_account, v_sign_in, p_issuer, v_digest, NULLIF(v_other, v_account));
	-- Each older sign-in ends, always. Else who used the secret could wait in the account beside its person, and come into
	-- each tenant that the person joins later. So a wrong use shows at once: the person is out.
	WITH ended AS (DELETE FROM {{schema}}.stego_sign_ins AS s WHERE s.account_id = v_account AND s.sign_in_id <> v_sign_in RETURNING s.sign_in_id, s.issuer, s.subject)
	INSERT INTO {{schema}}.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
		SELECT 'ended', v_account, e.sign_in_id, e.issuer,
			pg_catalog.sha256(pg_catalog.convert_to(e.issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(e.subject, 'UTF8')), v_sign_in FROM ended AS e;
	UPDATE {{schema}}.stego_recoveries SET used_by = v_sign_in WHERE recovery_id = v_recovery.recovery_id;
	RETURN QUERY SELECT 'recovered'::text, v_recovery.recovery_id, v_recovery.maker, v_sign_in;
END
$$;
REVOKE ALL ON FUNCTION {{schema}}.stego_alone(text, text) FROM PUBLIC, {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_company_member(text, text) FROM PUBLIC, {{runtime_role}};

`

// NewRecovery is a recovery to make: its ID, the digest of its secret, the person whose account it gives back, the
// administrator who makes it, how long it
// waits before it is good, and its life from then on.
type NewRecovery struct {
	ID            string
	Digest        [InvitationDigestSize]byte
	Person, Maker string
	Wait, Life    time.Duration
}

// MakeRecovery makes a recovery for a member of t, through q, the transaction of a hook of ChangeMembers, and gives the
// time from which it is good and its end time. It gives ErrNoMember when the person is no member or the maker no administrator, ErrNotAlone when the
// person belongs to another tenant too, and ErrCompanyMember when the domain or the directory of the tenant brought them in. It never takes the secret, only its digest.
func MakeRecovery(ctx context.Context, q Querier, schema string, t Tenant, recovery NewRecovery) (ready, ends time.Time, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return time.Time{}, time.Time{}, err
	}
	if recovery.Life <= 0 || recovery.Life > MaxRecoveryLife || recovery.Wait < 0 || recovery.Wait > MaxRecoveryWait {
		return time.Time{}, time.Time{}, errors.New("tenant: a recovery needs its wait and its life")
	}
	var outcome string
	var from, expires sql.NullTime
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_ready_at, o_expires_at FROM "+quotedSchema+".stego_make_recovery($1, $2::uuid, $3, $4, $5, $6, $7)",
		t.id, recovery.ID, recovery.Person, recovery.Maker, recovery.Digest[:], recovery.Wait.Seconds(), recovery.Life.Seconds()).Scan(&outcome, &from, &expires); err != nil {
		return time.Time{}, time.Time{}, fmt.Errorf("tenant: make a recovery in %s: %w", t.id, err)
	}
	switch outcome {
	case "made":
		return from.Time, expires.Time, nil
	case "no_member":
		return time.Time{}, time.Time{}, ErrNoMember
	case "not_alone":
		return time.Time{}, time.Time{}, ErrNotAlone
	case "company":
		return time.Time{}, time.Time{}, ErrCompanyMember
	}
	return time.Time{}, time.Time{}, fmt.Errorf("tenant: the making of a recovery ended with the outcome %q", outcome)
}

// OpenRecovery is the recovery of a person that is not used: its tenant, the time from which it is good and its end.
type OpenRecovery struct {
	Tenant          Tenant
	ReadyAt, EndsAt time.Time
}

// RecoveryFor gives the open recovery for the person of principal, or ErrNoRecovery.
func RecoveryFor(ctx context.Context, db *sql.DB, schema string, principal seal.Principal) (OpenRecovery, error) {
	person, ok := seal.SubjectOf(principal)
	if !ok {
		return OpenRecovery{}, errors.New("tenant: a recovery needs the principal of a person")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return OpenRecovery{}, err
	}
	var of column
	var open OpenRecovery
	err = db.QueryRowContext(ctx, "SELECT o_tenant, o_ready_at, o_expires_at FROM "+quotedSchema+".stego_open_recovery($1)", person).Scan(&of, &open.ReadyAt, &open.EndsAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OpenRecovery{}, ErrNoRecovery
	}
	if err == nil {
		open.Tenant, err = New(of)
	}
	if err != nil {
		return OpenRecovery{}, fmt.Errorf("tenant: read the open recovery of a person: %w", err)
	}
	return open, nil
}

// RecoveryOf gives the tenant and the person, as type:id, of the recovery of secret, or ErrNoRecovery. The tenant comes
// from the row, through the row reader (ST-SUP-RP04-LC01).
func RecoveryOf(ctx context.Context, db *sql.DB, secret GivenSecret) (t Tenant, person string, err error) {
	quotedSchema, err := quoteName("schema", secret.Schema)
	if err != nil {
		return Tenant{}, "", err
	}
	var of column
	err = db.QueryRowContext(ctx, "SELECT o_tenant, o_person FROM "+quotedSchema+".stego_recovery_of($1)", secret.Digest[:]).Scan(&of, &person)
	if errors.Is(err, sql.ErrNoRows) {
		return Tenant{}, "", ErrNoRecovery
	}
	if err == nil {
		t, err = New(of)
	}
	if err != nil {
		return Tenant{}, "", fmt.Errorf("tenant: read a recovery: %w", err)
	}
	return t, person, nil
}

// Recovering is the verified sign-in that a recovery adds: its issuer and subject, and the account that the caller found
// for it and checked to hold no permission, or "".
type Recovering struct {
	Issuer, Subject, Checked string
}

// Recovered is what Recover did: the ID of the recovery, who made it, the permanent ID of the sign-in, and whether an
// earlier call did it, so this one changed nothing.
type Recovered struct {
	ID, Maker, SignIn string
	Again             bool
}

// WithdrawRecovery ends the open recovery for person in t, through q, the transaction of a hook of ChangeMembers, and
// gives its ID, or ErrNoRecovery.
func WithdrawRecovery(ctx context.Context, q Querier, schema string, t Tenant, person string) (string, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return "", err
	}
	var id sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+".stego_withdraw_recovery($1, $2)::text", t.id, person).Scan(&id); err != nil {
		return "", fmt.Errorf("tenant: withdraw a recovery in %s: %w", t.id, err)
	}
	if !id.Valid {
		return "", ErrNoRecovery
	}
	return id.String, nil
}

// Recover adds a sign-in to the account of the recovery whose secret has the digest digest, through q, the transaction of
// a hook of ChangeMembers for the tenant that RecoveryOf gave (ST-SUP-RP33-LC08). It gives ErrNoRecovery, ErrNotAlone,
// ErrSignInTaken, ErrSignInMoved or ErrCompanyMember, and has then changed nothing. Each older sign-in of the account ends.
func Recover(ctx context.Context, q Querier, schema string, t Tenant, digest [InvitationDigestSize]byte, in Recovering) (Recovered, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return Recovered{}, err
	}
	var outcome string
	var id, maker, signIn sql.NullString
	if err := q.QueryRowContext(ctx, "SELECT o_outcome, o_id::text, o_maker, o_sign_in::text FROM "+quotedSchema+".stego_recover_account($1, $2, $3, $4, $5::uuid)",
		t.id, digest[:], in.Issuer, in.Subject, sql.NullString{String: in.Checked, Valid: in.Checked != ""}).Scan(&outcome, &id, &maker, &signIn); err != nil {
		return Recovered{}, fmt.Errorf("tenant: recover an account in %s: %w", t.id, err)
	}
	switch outcome {
	case "recovered", "again":
		return Recovered{ID: id.String, Maker: maker.String, SignIn: signIn.String, Again: outcome == "again"}, nil
	case "gone":
		return Recovered{}, ErrNoRecovery
	case "waiting":
		return Recovered{}, ErrRecoveryWaits
	case "not_alone":
		return Recovered{}, ErrNotAlone
	case "taken":
		return Recovered{}, ErrSignInTaken
	case "moved":
		return Recovered{}, ErrSignInMoved
	case "company":
		return Recovered{}, ErrCompanyMember
	}
	return Recovered{}, fmt.Errorf("tenant: a recovery ended with the outcome %q", outcome)
}
