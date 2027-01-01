package tenant

import (
	"context"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
)

// Limits of the directory of a tenant.
const (
	// MaxDirectorySecrets is the most secrets at one time: two, so that a company changes one with no gap.
	MaxDirectorySecrets = 2
	// MaxDirectoryUsers and MaxDirectoryGroups are the most people and groups that a directory sends.
	MaxDirectoryUsers  = 10_000
	MaxDirectoryGroups = 1_000
	// MaxBackups is the most backup persons of a tenant.
	MaxBackups = 2
	// MaxDirectoryTokenLife is the longest life of a short token that a secret gives.
	MaxDirectoryTokenLife = time.Hour
	// SecretDigestSize is the size of the digest of a secret: one SHA-256.
	SecretDigestSize = 32
)

// The refusals of a change of the directory.
var (
	// ErrNoDirectory is the error of a tenant with no connection, or with another one than that of the secret, and of a
	// secret, a person or a group that is not there.
	ErrNoDirectory = errors.New("tenant: the directory has no such thing")
	// ErrDirectoryExists is the error of a second connection, and of a person whom the directory has already.
	ErrDirectoryExists = errors.New("tenant: the directory is there already")
	// ErrDirectoryLimit is the error of one secret, person or group too many.
	ErrDirectoryLimit = errors.New("tenant: the directory is full")
	// ErrDirectoryUser is the error of a group with a member whom the directory did not send.
	ErrDirectoryUser = errors.New("tenant: the directory has no such person")
)

// directoryText creates the connection of a tenant to the directory of its company, the people and the groups that the
// directory sends, and the backup persons (ST-SUP-RP04-LC18). It runs after domainsText or joinsText, for a service that
// declares tenancy.members.join.directory.
//
// stego_directories holds one live connection for each tenant, with the issuer and the company of the sign-in of the
// administrator who made it. stego_directory_secrets holds the SHA-256 of each secret and of each short token, never the
// text. stego_directory_users and stego_directory_groups hold what SCIM reads back: they have names and addresses, so no
// app reads them, they go with the person and with the connection, and no log or audit row holds them.
//
// A person of the directory is bound to a person of the service by the digest of the issuer and the external ID, which
// must be the issuer and the subject of a verified sign-in, and by nothing else. stego_directory_grants says which roles
// of a member come from the directory, and whether the member has the role by hand too, so that a group never takes what
// an administrator gave. stego_member_roles stays the list of what a member has.
//
// The runtime role has no privilege on the tables, and calls the functions only. Each function that writes takes the
// locks of stego_lock_members. stego_directory_of_secret alone reads more than one tenant: it gives the tenant of a secret.
const directoryText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_directories (
	directory_id uuid PRIMARY KEY,
	tenant_id text NOT NULL UNIQUE REFERENCES {{schema}}.stego_tenants (tenant_id),
	issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND 2048),
	company text NOT NULL CHECK (octet_length(company) <= 512),
	default_role text CHECK (octet_length(default_role) BETWEEN 1 AND 64),
	domain_too boolean NOT NULL DEFAULT true,
	gives_admin boolean NOT NULL DEFAULT false,
	made_by text NOT NULL CHECK (octet_length(made_by) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	matched_at timestamptz
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_directory_secrets (
	secret_id uuid PRIMARY KEY,
	directory_id uuid NOT NULL REFERENCES {{schema}}.stego_directories (directory_id) ON DELETE CASCADE,
	of_secret uuid REFERENCES {{schema}}.stego_directory_secrets (secret_id) ON DELETE CASCADE,
	digest bytea NOT NULL UNIQUE CHECK (octet_length(digest) = 32),
	made_by text CHECK (octet_length(made_by) BETWEEN 1 AND 255),
	made_at timestamptz NOT NULL DEFAULT now(),
	expires_at timestamptz,
	used_at timestamptz,
	CHECK ((of_secret IS NULL) = (made_by IS NOT NULL) AND (of_secret IS NULL OR expires_at IS NOT NULL))
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_directory_users (
	user_id uuid PRIMARY KEY,
	directory_id uuid NOT NULL REFERENCES {{schema}}.stego_directories (directory_id) ON DELETE CASCADE,
	external_id text NOT NULL CHECK (octet_length(external_id) <= 255),
	user_name text NOT NULL CHECK (octet_length(user_name) BETWEEN 1 AND 255),
	name_key text NOT NULL CHECK (octet_length(name_key) BETWEEN 1 AND 1024),
	email_key text NOT NULL,
	active boolean NOT NULL,
	attributes jsonb NOT NULL,
	sign_in bytea CHECK (octet_length(sign_in) = 32),
	person text CHECK (octet_length(person) BETWEEN 1 AND 255),
	was_admin_at timestamptz,
	made_at timestamptz NOT NULL DEFAULT now(),
	changed_at timestamptz NOT NULL DEFAULT now(),
	version bigint NOT NULL DEFAULT 1,
	CHECK ((external_id = '') = (sign_in IS NULL)),
	UNIQUE (directory_id, name_key),
	UNIQUE (directory_id, sign_in),
	UNIQUE (directory_id, person)
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_directory_groups (
	group_id uuid PRIMARY KEY,
	directory_id uuid NOT NULL REFERENCES {{schema}}.stego_directories (directory_id) ON DELETE CASCADE,
	external_id text NOT NULL CHECK (octet_length(external_id) <= 255),
	display_name text NOT NULL CHECK (octet_length(display_name) BETWEEN 1 AND 512),
	roles text[] NOT NULL DEFAULT '{}' CHECK (cardinality(roles) <= 8),
	made_at timestamptz NOT NULL DEFAULT now(),
	changed_at timestamptz NOT NULL DEFAULT now(),
	version bigint NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_directory_group_members (
	group_id uuid NOT NULL REFERENCES {{schema}}.stego_directory_groups (group_id) ON DELETE CASCADE,
	user_id uuid NOT NULL REFERENCES {{schema}}.stego_directory_users (user_id) ON DELETE CASCADE,
	PRIMARY KEY (group_id, user_id)
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_directory_grants (
	tenant_id text NOT NULL,
	person text NOT NULL,
	role text NOT NULL CHECK (octet_length(role) BETWEEN 1 AND 64),
	by_hand boolean NOT NULL,
	PRIMARY KEY (tenant_id, person, role),
	FOREIGN KEY (tenant_id, person, role) REFERENCES {{schema}}.stego_member_roles (tenant_id, person, role) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_backup_persons (
	tenant_id text NOT NULL,
	person text NOT NULL,
	place integer NOT NULL CHECK (place IN (1, 2)),
	PRIMARY KEY (tenant_id, person),
	UNIQUE (tenant_id, place),
	FOREIGN KEY (person, tenant_id) REFERENCES {{schema}}.stego_members (person, tenant_id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_admin_losses (
	tenant_id text PRIMARY KEY REFERENCES {{schema}}.stego_tenants (tenant_id),
	loss_id uuid NOT NULL DEFAULT gen_random_uuid(),
	lost_at timestamptz NOT NULL,
	closed boolean NOT NULL DEFAULT false
);
CREATE INDEX IF NOT EXISTS stego_directory_users_sign_in ON {{schema}}.stego_directory_users (sign_in);
CREATE INDEX IF NOT EXISTS stego_directory_group_members_user ON {{schema}}.stego_directory_group_members (user_id);
REVOKE ALL ON {{schema}}.stego_directories, {{schema}}.stego_directory_secrets, {{schema}}.stego_directory_users, {{schema}}.stego_directory_groups,
	{{schema}}.stego_directory_group_members, {{schema}}.stego_directory_grants, {{schema}}.stego_backup_persons, {{schema}}.stego_admin_losses FROM PUBLIC, {{runtime_role}};
DELETE FROM {{schema}}.stego_directories AS d USING {{schema}}.stego_tenants AS t WHERE t.tenant_id = d.tenant_id AND t.retired_at IS NOT NULL;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_gives_admin(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT EXISTS (SELECT 1 FROM {{schema}}.stego_directories WHERE tenant_id = p_tenant AND gives_admin)
$$;

-- A person who came in by any way follows the directory from then on, when it has the sign-in that they came by.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_joined(p_tenant text, p_person text, p_sign_in bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	UPDATE {{schema}}.stego_directory_users AS u SET person = p_person FROM {{schema}}.stego_directories AS d WHERE d.tenant_id = p_tenant AND u.directory_id = d.directory_id
		AND u.sign_in = p_sign_in AND u.person IS NULL AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_directory_users AS o WHERE o.directory_id = d.directory_id AND o.person = p_person)
$$;

-- A member who is there is bound to the record of their sign-in, also of one that they did not come in by.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_bind(p_tenant text, p_directory uuid, p_id uuid, p_subject_type text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_person text;
BEGIN
	IF p_directory IS DISTINCT FROM {{schema}}.stego_hold_directory(p_tenant) THEN
		RETURN;
	END IF;
	SELECT p_subject_type || ':' || a.o_account INTO v_person FROM {{schema}}.stego_directories AS d JOIN {{schema}}.stego_directory_users AS u ON u.directory_id = d.directory_id,
		LATERAL {{schema}}.stego_account_of(d.issuer, u.external_id) AS a WHERE d.directory_id = p_directory AND u.user_id = p_id AND u.external_id <> '';
	UPDATE {{schema}}.stego_directory_users SET person = v_person WHERE directory_id = p_directory AND user_id = p_id AND person IS NULL AND v_person IS NOT NULL
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = v_person)
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_directory_users AS u WHERE u.directory_id = p_directory AND u.person = v_person);
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_end_members(p_tenant text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF {{schema}}.stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM {{schema}}.stego_directories WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_admin_losses WHERE tenant_id = p_tenant;
	{{end_domains}}
	DELETE FROM {{schema}}.stego_join_blocks WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_invitations WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_members WHERE tenant_id = p_tenant;
END
$$;

-- The live connection of the tenant of the transaction, under the locks of its members, or NULL.
CREATE OR REPLACE FUNCTION {{schema}}.stego_hold_directory(p_tenant text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	RETURN (SELECT directory_id FROM {{schema}}.stego_directories WHERE tenant_id = p_tenant);
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_connect(p_tenant text, p_id uuid, p_issuer text, p_company text, p_role text, p_person text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_role = {{admin_role}} THEN
		RAISE EXCEPTION 'stego_directory_connect: a directory has no admin role for everybody';
	END IF;
	IF {{schema}}.stego_hold_directory(p_tenant) IS NOT NULL THEN
		RETURN 'exists';
	END IF;
	INSERT INTO {{schema}}.stego_directories (directory_id, tenant_id, issuer, company, default_role, made_by)
		VALUES (p_id, p_tenant, p_issuer, p_company, p_role, p_person);
	RETURN 'made';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory(p_tenant text)
RETURNS TABLE (o_id uuid, o_issuer text, o_company text, o_role text, o_domain_too boolean, o_gives_admin boolean, o_made_by text, o_made_at timestamptz,
	o_matched_at timestamptz, o_users bigint, o_active bigint, o_waiting bigint, o_groups bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.directory_id, d.issuer, d.company, d.default_role, d.domain_too, d.gives_admin, d.made_by, d.made_at, d.matched_at, u.users, u.active, u.waiting,
		(SELECT count(*) FROM {{schema}}.stego_directory_groups AS g WHERE g.directory_id = d.directory_id)
	FROM {{schema}}.stego_directories AS d, LATERAL (SELECT count(*) AS users, count(*) FILTER (WHERE active) AS active,
		count(*) FILTER (WHERE active AND person IS NULL) AS waiting FROM {{schema}}.stego_directory_users AS u WHERE u.directory_id = d.directory_id) AS u
	WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_set(p_tenant text, p_role text, p_domain_too boolean, p_gives_admin boolean) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	IF p_role = {{admin_role}} THEN
		RAISE EXCEPTION 'stego_directory_set: a directory has no admin role for everybody';
	END IF;
	UPDATE {{schema}}.stego_directories SET default_role = p_role, domain_too = p_domain_too, gives_admin = p_gives_admin WHERE directory_id = v_directory;
	RETURN FOUND;
END
$$;

-- The secrets, and the short tokens that a secret gave.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_secret_add(p_tenant text, p_id uuid, p_digest bytea, p_person text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	IF v_directory IS NULL THEN
		RETURN 'none';
	END IF;
	IF (SELECT count(*) FROM {{schema}}.stego_directory_secrets WHERE directory_id = v_directory AND of_secret IS NULL) >= 2 THEN
		RETURN 'full';
	END IF;
	INSERT INTO {{schema}}.stego_directory_secrets (secret_id, directory_id, digest, made_by) VALUES (p_id, v_directory, p_digest, p_person);
	RETURN 'made';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_secrets_of(p_tenant text)
RETURNS TABLE (o_id uuid, o_made_by text, o_made_at timestamptz, o_used_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT s.secret_id, s.made_by, s.made_at, s.used_at FROM {{schema}}.stego_directory_secrets AS s JOIN {{schema}}.stego_directories AS d ON d.directory_id = s.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND s.of_secret IS NULL ORDER BY s.made_at, s.secret_id
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_secret_end(p_tenant text, p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	DELETE FROM {{schema}}.stego_directory_secrets WHERE directory_id = v_directory AND secret_id = p_id AND of_secret IS NULL;
	RETURN FOUND;
END
$$;

-- Which of many digests, in hex with a comma between them, are of a secret or a token: one read for the secrets of strangers.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_secrets_known(p_digests text) RETURNS TABLE (o_digest text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT pg_catalog.encode(s.digest, 'hex') FROM {{schema}}.stego_directory_secrets AS s
		WHERE s.digest = ANY (ARRAY(SELECT pg_catalog.decode(d.h, 'hex') FROM pg_catalog.unnest(pg_catalog.string_to_array(p_digests, ',')) AS d (h)))
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_of_secret(p_digest bytea)
RETURNS TABLE (o_tenant text, o_id uuid, o_secret uuid, o_issuer text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_secret {{schema}}.stego_directory_secrets%ROWTYPE;
BEGIN
	SELECT * INTO v_secret FROM {{schema}}.stego_directory_secrets WHERE digest = p_digest AND (expires_at IS NULL OR expires_at > pg_catalog.now());
	IF NOT FOUND THEN
		RETURN;
	END IF;
	-- The last use, to the hour, so a request writes nothing as a rule.
	UPDATE {{schema}}.stego_directory_secrets SET used_at = pg_catalog.now() WHERE secret_id = coalesce(v_secret.of_secret, v_secret.secret_id)
		AND (used_at IS NULL OR used_at < pg_catalog.now() - interval '1 hour');
	RETURN QUERY SELECT d.tenant_id, d.directory_id, coalesce(v_secret.of_secret, v_secret.secret_id), d.issuer FROM {{schema}}.stego_directories AS d
		JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = d.tenant_id WHERE d.directory_id = v_secret.directory_id AND t.retired_at IS NULL;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_token_add(p_tenant text, p_secret uuid, p_id uuid, p_digest bytea, p_life double precision) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	IF p_life IS NULL OR p_life NOT BETWEEN 1 AND 3600 THEN
		RAISE EXCEPTION 'stego_directory_token_add: no life of a token';
	END IF;
	DELETE FROM {{schema}}.stego_directory_secrets WHERE directory_id = v_directory AND expires_at <= pg_catalog.now();
	-- A directory asks for a token once an hour or so. The oldest goes when there are many.
	DELETE FROM {{schema}}.stego_directory_secrets WHERE secret_id IN (SELECT secret_id FROM {{schema}}.stego_directory_secrets
		WHERE of_secret = p_secret ORDER BY made_at DESC, secret_id OFFSET 49);
	INSERT INTO {{schema}}.stego_directory_secrets (secret_id, directory_id, of_secret, digest, expires_at)
		SELECT p_id, v_directory, s.secret_id, p_digest, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)
		FROM {{schema}}.stego_directory_secrets AS s WHERE s.secret_id = p_secret AND s.directory_id = v_directory AND s.of_secret IS NULL;
	RETURN FOUND;
END
$$;

-- The people. Each function checks that the connection of the secret is still the one of the tenant.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_users_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_email text, p_active boolean, p_offset bigint, p_limit integer)
RETURNS TABLE (o_total bigint, o_id uuid, o_external text, o_name text, o_active boolean, o_attributes text, o_person text, o_made_at timestamptz, o_changed_at timestamptz, o_version bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	WITH found AS (SELECT u.* FROM {{schema}}.stego_directory_users AS u JOIN {{schema}}.stego_directories AS d ON d.directory_id = u.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND d.directory_id = p_directory
		AND (p_id IS NULL OR u.user_id = p_id) AND (p_external IS NULL OR u.external_id = p_external) AND (p_name IS NULL OR u.name_key = p_name)
		AND (p_email IS NULL OR u.email_key = p_email) AND (p_active IS NULL OR u.active = p_active)),
	page AS (SELECT * FROM found ORDER BY user_id OFFSET p_offset LIMIT p_limit)
	SELECT (SELECT count(*) FROM found), p.user_id, p.external_id, p.user_name, p.active, p.attributes::text, p.person, p.made_at, p.changed_at, p.version
	FROM (SELECT 1) AS one LEFT JOIN page AS p ON true ORDER BY p.user_id
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_drop_user(p_tenant text, p_directory uuid, p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_directory IS DISTINCT FROM {{schema}}.stego_hold_directory(p_tenant) THEN
		RETURN false;
	END IF;
	-- The caller took the member out before, for a bound person.
	PERFORM {{schema}}.stego_directory_shut(p_tenant, u.sign_in) FROM {{schema}}.stego_directory_users AS u WHERE u.directory_id = p_directory AND u.user_id = p_id;
	DELETE FROM {{schema}}.stego_directory_users WHERE directory_id = p_directory AND user_id = p_id;
	RETURN FOUND;
END
$$;

-- The erasure of a person: their record goes as with a delete by the directory, also when they never came in.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_forget(p_tenant text, p_person text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
	v_user uuid;
BEGIN
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person) THEN
		RETURN false;
	END IF;
	FOR v_user IN SELECT u.user_id FROM {{schema}}.stego_directory_users AS u JOIN {{schema}}.stego_directories AS d ON d.directory_id = u.directory_id
			WHERE d.directory_id = v_directory AND (u.person = p_person OR u.person IS NULL AND EXISTS (SELECT 1 FROM {{schema}}.stego_account_of(d.issuer, u.external_id) AS a
				WHERE u.external_id <> '' AND pg_catalog.right(p_person, 37) = ':' || a.o_account)) LOOP
		PERFORM {{schema}}.stego_directory_drop_user(p_tenant, v_directory, v_user);
	END LOOP;
	RETURN true;
END
$$;

-- The groups.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_groups_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_member uuid, p_offset bigint, p_limit integer)
RETURNS TABLE (o_total bigint, o_id uuid, o_external text, o_name text, o_roles text, o_members bigint, o_made_at timestamptz, o_changed_at timestamptz, o_version bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	WITH found AS (SELECT g.* FROM {{schema}}.stego_directory_groups AS g JOIN {{schema}}.stego_directories AS d ON d.directory_id = g.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND (p_directory IS NULL OR d.directory_id = p_directory)
		AND (p_id IS NULL OR g.group_id = p_id) AND (p_external IS NULL OR g.external_id = p_external) AND (p_name IS NULL OR lower(g.display_name) = lower(p_name))
		AND (p_member IS NULL OR EXISTS (SELECT 1 FROM {{schema}}.stego_directory_group_members AS m WHERE m.group_id = g.group_id AND m.user_id = p_member))),
	page AS (SELECT * FROM found ORDER BY group_id OFFSET p_offset LIMIT p_limit)
	SELECT (SELECT count(*) FROM found), p.group_id, p.external_id, p.display_name, pg_catalog.array_to_string(p.roles, ','),
		(SELECT count(*) FROM {{schema}}.stego_directory_group_members AS m WHERE m.group_id = p.group_id), p.made_at, p.changed_at, p.version
	FROM (SELECT 1) AS one LEFT JOIN page AS p ON true ORDER BY p.group_id
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_members_of(p_tenant text, p_directory uuid, p_groups uuid[]) RETURNS TABLE (o_group uuid, o_user uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT m.group_id, m.user_id FROM {{schema}}.stego_directory_group_members AS m JOIN {{schema}}.stego_directory_groups AS g ON g.group_id = m.group_id
		JOIN {{schema}}.stego_directories AS d ON d.directory_id = g.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND d.directory_id = p_directory AND g.group_id = ANY (p_groups)
		ORDER BY m.group_id, m.user_id
$$;

-- p_reset takes each member out first. A NULL name or external ID stays as it is.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_put_group(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_reset boolean, p_add uuid[], p_remove uuid[], p_most integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_directory IS DISTINCT FROM {{schema}}.stego_hold_directory(p_tenant) THEN
		RETURN 'none';
	END IF;
	IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_add) AS a (user_id) WHERE NOT EXISTS (SELECT 1 FROM {{schema}}.stego_directory_users AS u
		WHERE u.directory_id = p_directory AND u.user_id = a.user_id)) THEN
		RETURN 'no_user';
	END IF;
	IF p_make THEN
		IF (SELECT count(*) FROM {{schema}}.stego_directory_groups WHERE directory_id = p_directory) >= p_most THEN
			RETURN 'full';
		END IF;
		INSERT INTO {{schema}}.stego_directory_groups (group_id, directory_id, external_id, display_name) VALUES (p_id, p_directory, coalesce(p_external, ''), p_name);
	ELSE
		UPDATE {{schema}}.stego_directory_groups SET external_id = coalesce(p_external, external_id), display_name = coalesce(p_name, display_name),
			changed_at = pg_catalog.now(), version = version + 1 WHERE directory_id = p_directory AND group_id = p_id;
		IF NOT FOUND THEN
			RETURN 'none';
		END IF;
	END IF;
	DELETE FROM {{schema}}.stego_directory_group_members WHERE group_id = p_id AND (p_reset AND user_id <> ALL (p_add) OR user_id = ANY (p_remove));
	INSERT INTO {{schema}}.stego_directory_group_members (group_id, user_id) SELECT p_id, a.user_id FROM pg_catalog.unnest(p_add) AS a (user_id) ON CONFLICT DO NOTHING;
	RETURN 'set';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_drop_group(p_tenant text, p_directory uuid, p_id uuid) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_directory IS DISTINCT FROM {{schema}}.stego_hold_directory(p_tenant) THEN
		RETURN false;
	END IF;
	DELETE FROM {{schema}}.stego_directory_groups WHERE directory_id = p_directory AND group_id = p_id;
	RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_group_roles(p_tenant text, p_id uuid, p_roles text[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	UPDATE {{schema}}.stego_directory_groups SET roles = p_roles WHERE directory_id = v_directory AND group_id = p_id;
	RETURN FOUND;
END
$$;

-- The roles that the directory means for each person, of p_declared, and the admin role only while the tenant lets the
-- directory give it. It gives as many as a member may hold.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_means(p_tenant text, p_declared text[])
RETURNS TABLE (o_user uuid, o_person text, o_sign_in bytea, o_active boolean, o_roles text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT u.user_id, u.person, u.sign_in, u.active, ARRAY(SELECT DISTINCT r.role COLLATE "C" FROM (
			SELECT d.default_role AS role UNION ALL
			SELECT pg_catalog.unnest(g.roles) FROM {{schema}}.stego_directory_group_members AS m JOIN {{schema}}.stego_directory_groups AS g ON g.group_id = m.group_id WHERE m.user_id = u.user_id
		) AS r WHERE u.active AND (r.role = ANY (p_declared) OR r.role = {{admin_role}} AND d.gives_admin) ORDER BY 1 LIMIT {{max_roles}})
	FROM {{schema}}.stego_directories AS d JOIN {{schema}}.stego_directory_users AS u ON u.directory_id = d.directory_id WHERE d.tenant_id = p_tenant
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_put_user(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_name_key text, p_email_key text,
	p_active boolean, p_attributes jsonb, p_sign_in bytea, p_subject_type text, p_most integer) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_before {{schema}}.stego_directory_users%ROWTYPE;
BEGIN
	IF p_directory IS DISTINCT FROM {{schema}}.stego_hold_directory(p_tenant) THEN
		RETURN 'none';
	END IF;
	IF EXISTS (SELECT 1 FROM {{schema}}.stego_directory_users WHERE directory_id = p_directory AND user_id <> p_id AND (name_key = p_name_key OR sign_in = p_sign_in)) THEN
		RETURN 'taken';
	END IF;
	IF p_make THEN
		IF (SELECT count(*) FROM {{schema}}.stego_directory_users WHERE directory_id = p_directory) >= p_most THEN
			RETURN 'full';
		END IF;
		INSERT INTO {{schema}}.stego_directory_users (user_id, directory_id, external_id, user_name, name_key, email_key, active, attributes, sign_in)
			VALUES (p_id, p_directory, p_external, p_name, p_name_key, p_email_key, p_active, p_attributes, p_sign_in);
	ELSE
		SELECT * INTO v_before FROM {{schema}}.stego_directory_users WHERE directory_id = p_directory AND user_id = p_id;
		IF NOT FOUND THEN
			RETURN 'none';
		END IF;
		IF v_before.sign_in IS DISTINCT FROM p_sign_in THEN
			-- Another external ID is another person: the binding ends, and the person before is no longer in the directory.
			PERFORM {{schema}}.stego_directory_shut(p_tenant, v_before.sign_in);
		END IF;
		UPDATE {{schema}}.stego_directory_users SET external_id = p_external, user_name = p_name, name_key = p_name_key, email_key = p_email_key, active = p_active,
			attributes = p_attributes, sign_in = p_sign_in, person = CASE WHEN sign_in IS NOT DISTINCT FROM p_sign_in THEN person END,
			was_admin_at = CASE WHEN sign_in IS NOT DISTINCT FROM p_sign_in THEN was_admin_at END,
			-- The time is after each join that this change waited for, so stego_directory_drift ends that place too.
			changed_at = pg_catalog.clock_timestamp(), version = version + 1 WHERE user_id = p_id;
	END IF;
	IF p_active THEN
		DELETE FROM {{schema}}.stego_join_blocks WHERE tenant_id = p_tenant AND by_directory AND sign_in = p_sign_in;
	ELSIF p_sign_in IS NOT NULL THEN
		PERFORM {{schema}}.stego_directory_shut(p_tenant, p_sign_in);
	END IF;
	-- A member who is there already is bound at once, so that the directory can switch them off.
	PERFORM {{schema}}.stego_directory_bind(p_tenant, p_directory, p_id, p_subject_type);
	RETURN 'set';
END
$$;

-- The block of a sign-in that the directory ended. It holds the digest alone, and the directory lifts it when it sends the
-- same person as active. A block of an administrator stays what it is.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_shut(p_tenant text, p_sign_in bytea) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	INSERT INTO {{schema}}.stego_join_blocks (tenant_id, person, sign_in, by_directory, blocked_at)
		SELECT p_tenant, 'sign-in:' || pg_catalog.encode(p_sign_in, 'hex'), p_sign_in, true, pg_catalog.clock_timestamp()
		WHERE p_sign_in IS NOT NULL ON CONFLICT (tenant_id, person) DO UPDATE SET blocked_at = excluded.blocked_at
$$;

-- The bound members whose membership is not what the directory means: the caller sets each one right. o_out tells that the
-- directory ended the person after they came in, so whom an administrator invited after the end stays.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_drift(p_tenant text, p_declared text[], p_limit integer)
RETURNS TABLE (o_person text, o_out boolean, o_roles text, o_held text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT m.o_person, NOT m.o_active, pg_catalog.array_to_string(m.o_roles, ','), (SELECT pg_catalog.string_agg(r.role, ',' ORDER BY r.role COLLATE "C") FROM {{schema}}.stego_member_roles AS r
			WHERE r.tenant_id = p_tenant AND r.person = m.o_person)
	FROM {{schema}}.stego_directory_means(p_tenant, p_declared) AS m
	JOIN {{schema}}.stego_directory_users AS u ON u.user_id = m.o_user
	JOIN {{schema}}.stego_members AS s ON s.tenant_id = p_tenant AND s.person = m.o_person
	WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND CASE WHEN m.o_active THEN m.o_roles IS DISTINCT FROM ARRAY(SELECT g.role COLLATE "C" FROM {{schema}}.stego_directory_grants AS g WHERE g.tenant_id = p_tenant AND g.person = m.o_person ORDER BY 1)
			ELSE s.added_at <= u.changed_at END
	-- Those who lose a place or the admin role come first, so one transaction sees whether an administrator is left.
	ORDER BY m.o_active AND {{admin_role}} = ANY (m.o_roles), m.o_active AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_directory_grants AS g
		WHERE g.tenant_id = p_tenant AND g.person = m.o_person AND g.role = {{admin_role}} AND NOT g.by_hand), m.o_person COLLATE "C" LIMIT p_limit
$$;

-- p_roles are the roles of the directory for a member, and p_new tells that the member came by the directory now, so each
-- role that they have is from it. It gives the role that the member has after. A role by hand stays, and with no role at all the member leaves.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_grant(p_tenant text, p_person text, p_roles text[], p_new boolean) RETURNS SETOF text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_lost boolean;
BEGIN
	IF p_roles IS NULL OR p_new IS NULL OR {{schema}}.stego_hold_directory(p_tenant) IS NULL OR {{admin_role}} = ANY (p_roles)
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_directories WHERE tenant_id = p_tenant AND gives_admin) THEN
		RAISE EXCEPTION 'stego_directory_grant: no directory, no roles, or the admin role that the directory may not give';
	END IF;
	INSERT INTO {{schema}}.stego_directory_grants (tenant_id, person, role, by_hand)
		SELECT p_tenant, p_person, r.role, NOT p_new FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person AND r.role = ANY (p_roles) ON CONFLICT DO NOTHING;
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM pg_catalog.unnest(p_roles) AS r (role) ON CONFLICT DO NOTHING;
	INSERT INTO {{schema}}.stego_directory_grants (tenant_id, person, role, by_hand) SELECT p_tenant, p_person, r.role, false FROM pg_catalog.unnest(p_roles) AS r (role) ON CONFLICT DO NOTHING;
	DELETE FROM {{schema}}.stego_member_roles AS r USING {{schema}}.stego_directory_grants AS g WHERE g.tenant_id = p_tenant AND g.person = p_person AND g.role <> ALL (p_roles)
		AND NOT g.by_hand AND r.tenant_id = p_tenant AND r.person = p_person AND r.role = g.role;
	v_lost := FOUND;
	DELETE FROM {{schema}}.stego_directory_grants WHERE tenant_id = p_tenant AND person = p_person AND role <> ALL (p_roles);
	IF v_lost THEN
		PERFORM {{schema}}.stego_end_invitations(p_tenant, p_person);
	END IF;
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND person = p_person) THEN
		PERFORM {{schema}}.stego_drop_member(p_tenant, p_person);
	END IF;
	RETURN QUERY SELECT r.role FROM {{schema}}.stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person ORDER BY r.role COLLATE "C";
END
$$;

-- The directory takes a person out with every role, also the last administrator.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_out(p_tenant text, p_person text) RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	IF v_directory IS NULL THEN
		RAISE EXCEPTION 'stego_directory_out: the tenant has no directory';
	END IF;
	UPDATE {{schema}}.stego_directory_users SET was_admin_at = pg_catalog.now() WHERE directory_id = v_directory AND person = p_person
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role = {{admin_role}});
	PERFORM {{schema}}.stego_end_invitations(p_tenant, p_person);
	PERFORM {{schema}}.stego_drop_member(p_tenant, p_person);
END
$$;

-- The directory records that name the sign-in as an active person with one role or more, of each tenant.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_joinable(p_sign_in bytea, p_company text, p_person text, p_declared text[])
RETURNS TABLE (o_tenant text, o_user uuid, o_roles text, o_member boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.tenant_id, u.user_id, pg_catalog.array_to_string(m.o_roles, ','), EXISTS (SELECT 1 FROM {{schema}}.stego_members AS s WHERE s.tenant_id = d.tenant_id AND s.person = p_person)
	FROM {{schema}}.stego_directory_users AS u JOIN {{schema}}.stego_directories AS d ON d.directory_id = u.directory_id
		JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = d.tenant_id,
		LATERAL (SELECT x.o_roles FROM {{schema}}.stego_directory_means(d.tenant_id, p_declared) AS x WHERE x.o_user = u.user_id) AS m
	WHERE u.sign_in = p_sign_in AND d.company = p_company AND u.active AND t.retired_at IS NULL AND pg_catalog.cardinality(m.o_roles) > 0
		AND (u.person IS NULL OR u.person = p_person)
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_join_blocks AS b WHERE b.tenant_id = d.tenant_id AND (b.person = p_person OR b.sign_in = p_sign_in))
	ORDER BY d.tenant_id COLLATE "C" LIMIT 100
$$;

-- The record of the tenant that admits the sign-in now, under the locks. It binds the record to the person for good. o_admin
-- tells that the directory ended the person as an administrator not longer than 30 days ago, and that nobody is one now.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_opens(p_tenant text, p_sign_in bytea, p_company text, p_person text, p_declared text[])
RETURNS TABLE (o_user uuid, o_roles text, o_admin boolean)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_user uuid;
	v_roles text;
BEGIN
	IF {{schema}}.stego_hold_directory(p_tenant) IS NULL THEN
		RETURN;
	END IF;
	SELECT j.o_user, j.o_roles INTO v_user, v_roles FROM {{schema}}.stego_directory_joinable(p_sign_in, p_company, p_person, p_declared) AS j WHERE j.o_tenant = p_tenant;
	IF v_user IS NULL THEN
		RETURN;
	END IF;
	UPDATE {{schema}}.stego_directory_users SET person = p_person WHERE user_id = v_user;
	UPDATE {{schema}}.stego_directories SET matched_at = pg_catalog.now() WHERE tenant_id = p_tenant;
	RETURN QUERY SELECT v_user, v_roles, u.was_admin_at IS NOT NULL AND u.was_admin_at > pg_catalog.now() - interval '30 days'
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}})
		FROM {{schema}}.stego_directory_users AS u WHERE u.user_id = v_user;
END
$$;

-- An administrator whom a mistake of the directory took out is one again, when nobody is one.
CREATE OR REPLACE FUNCTION {{schema}}.stego_admin_again(p_tenant text, p_person text) RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, {{admin_role}} WHERE {{schema}}.stego_lock_members(p_tenant)
		AND EXISTS (SELECT 1 FROM {{schema}}.stego_directory_users AS u JOIN {{schema}}.stego_directories AS d ON d.directory_id = u.directory_id
			WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active AND u.was_admin_at > pg_catalog.now() - interval '30 days')
		AND NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}})
$$;

-- Those of p_tenants whose administrators let nobody in by a domain, because the directory says who comes.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_alone(p_tenants text[]) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT tenant_id FROM {{schema}}.stego_directories WHERE tenant_id = ANY (p_tenants) AND NOT domain_too
$$;

-- The end of the connection. The roles that came from it stay as roles by hand; the caller takes the members out before,
-- when the administrator asks for it. The blocks of the directory stay: whom it ended does not come back by a domain.
CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_disconnect(p_tenant text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_directory uuid := {{schema}}.stego_hold_directory(p_tenant);
BEGIN
	DELETE FROM {{schema}}.stego_directory_grants WHERE tenant_id = p_tenant;
	DELETE FROM {{schema}}.stego_directories WHERE directory_id = v_directory;
	RETURN FOUND;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_members(p_tenant text, p_after text, p_limit integer) RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT j.person FROM {{schema}}.stego_joins AS j WHERE j.tenant_id = p_tenant AND j.way = 'directory' AND j.person COLLATE "C" > p_after
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY j.person COLLATE "C" LIMIT p_limit
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_directory_tenants() RETURNS SETOF text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT d.tenant_id FROM {{schema}}.stego_directories AS d JOIN {{schema}}.stego_tenants AS t ON t.tenant_id = d.tenant_id WHERE t.retired_at IS NULL ORDER BY d.tenant_id COLLATE "C"
$$;

-- The backup persons, and the one who takes over when no administrator is left.
CREATE OR REPLACE FUNCTION {{schema}}.stego_set_backups(p_tenant text, p_persons text[]) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_persons IS NULL OR pg_catalog.cardinality(p_persons) > 2 THEN
		RAISE EXCEPTION 'stego_set_backups: a tenant has at most two backup persons';
	END IF;
	IF NOT {{schema}}.stego_lock_members(p_tenant) OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_persons) AS p (person)
		WHERE NOT EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p.person)) THEN
		RETURN false;
	END IF;
	DELETE FROM {{schema}}.stego_backup_persons WHERE tenant_id = p_tenant;
	INSERT INTO {{schema}}.stego_backup_persons (tenant_id, person, place) SELECT p_tenant, p.person, p.place FROM pg_catalog.unnest(p_persons) WITH ORDINALITY AS p (person, place);
	RETURN true;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_standing(p_tenant text) RETURNS TABLE (o_admins bigint, o_backups text[])
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT (SELECT count(*) FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}}),
		ARRAY(SELECT person FROM {{schema}}.stego_backup_persons WHERE tenant_id = p_tenant ORDER BY place)
	WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

-- It also keeps since when a tenant has no administrator, which a claim by the DNS of the company compares with.
CREATE OR REPLACE FUNCTION {{schema}}.stego_raise_backup(p_tenant text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_person text;
BEGIN
	IF NOT {{schema}}.stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_member_roles WHERE tenant_id = p_tenant AND role = {{admin_role}}) THEN
		DELETE FROM {{schema}}.stego_backup_persons WHERE tenant_id = p_tenant AND place = (SELECT min(place) FROM {{schema}}.stego_backup_persons WHERE tenant_id = p_tenant)
			RETURNING person INTO v_person;
		IF v_person IS NULL THEN
			-- The time is that of the clock under the lock, as the time of each member is, so who came in after it is later.
			INSERT INTO {{schema}}.stego_admin_losses (tenant_id, lost_at) VALUES (p_tenant, pg_catalog.clock_timestamp()) ON CONFLICT DO NOTHING;
			RETURN NULL;
		END IF;
		INSERT INTO {{schema}}.stego_member_roles (tenant_id, person, role) VALUES (p_tenant, v_person, {{admin_role}});
	END IF;
	DELETE FROM {{schema}}.stego_admin_losses WHERE tenant_id = p_tenant;
	RETURN v_person;
END
$$;
`

// directoryFunctions are the functions of directoryText that the runtime role calls, with their argument types.
var directoryFunctions = []string{"stego_directory_connect(text, uuid, text, text, text, text)", "stego_directory(text)", "stego_directory_set(text, text, boolean, boolean)",
	"stego_directory_secret_add(text, uuid, bytea, text)", "stego_directory_secrets_of(text)", "stego_directory_secret_end(text, uuid)", "stego_directory_of_secret(bytea)", "stego_directory_secrets_known(text)",
	"stego_directory_token_add(text, uuid, uuid, bytea, double precision)", "stego_directory_users_page(text, uuid, uuid, text, text, text, boolean, bigint, integer)",
	"stego_directory_put_user(text, uuid, uuid, boolean, text, text, text, text, boolean, jsonb, bytea, text, integer)", "stego_directory_drop_user(text, uuid, uuid)", "stego_directory_forget(text, text)",
	"stego_directory_bind(text, uuid, uuid, text)",
	"stego_directory_groups_page(text, uuid, uuid, text, text, uuid, bigint, integer)", "stego_directory_members_of(text, uuid, uuid[])",
	"stego_directory_put_group(text, uuid, uuid, boolean, text, text, boolean, uuid[], uuid[], integer)", "stego_directory_drop_group(text, uuid, uuid)",
	"stego_directory_group_roles(text, uuid, text[])", "stego_directory_drift(text, text[], integer)", "stego_directory_grant(text, text, text[], boolean)",
	"stego_directory_out(text, text)", "stego_directory_joinable(bytea, text, text, text[])", "stego_directory_opens(text, bytea, text, text, text[])",
	"stego_admin_again(text, text)", "stego_directory_alone(text[])", "stego_directory_disconnect(text)", "stego_directory_members(text, text, integer)",
	"stego_directory_tenants()", "stego_set_backups(text, text[])", "stego_standing(text)", "stego_raise_backup(text)"}

// directoryInner are the functions of directoryText that only its other functions call.
var directoryInner = []string{"stego_hold_directory(text)", "stego_directory_gives_admin(text)", "stego_directory_means(text, text[])", "stego_directory_shut(text, bytea)",
	"stego_directory_joined(text, text, bytea)"}

// DirectoryMigration gives the statements that create the directories of the tenants in schema, for the migration job,
// which runs them as the owner role after MemberRolesMigration and, with withDomains, after DomainsMigration, of the same
// adminRole.
func DirectoryMigration(schema, runtimeRole, adminRole string, withDomains bool) (string, error) {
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
	domains := ""
	if withDomains {
		domains = "DELETE FROM {{schema}}.stego_domains WHERE tenant_id = p_tenant;"
	}
	text := strings.Replace(directoryText, "{{end_domains}}", domains, 1)
	for _, function := range directoryInner {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\n"
	}
	for _, function := range directoryFunctions {
		text += "REVOKE ALL ON FUNCTION {{schema}}." + function + " FROM PUBLIC;\nGRANT EXECUTE ON FUNCTION {{schema}}." + function + " TO {{runtime_role}};\n"
	}
	return strings.NewReplacer(schemaTextPlaceholder, catalogfirst.Text(quotedSchema), schemaPlaceholder, quotedSchema,
		runtimeRolePlaceholder, quotedRole, adminRolePlaceholder, "'"+adminRole+"'::text", "{{max_roles}}", strconv.Itoa(MaxRoles)).Replace(text), nil
}

// DirectoryReady is MembersReady for the directories of the tenants.
func DirectoryReady(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	return functionsReady(ctx, db, schema, directoryFunctions)
}

// directoryCall runs one function of directoryText that gives one value, through q.
func directoryCall[T any](ctx context.Context, q Querier, schema string, t Tenant, call string, args ...any) (value T, err error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return value, err
	}
	if err := q.QueryRowContext(ctx, "SELECT "+quotedSchema+"."+call, append([]any{t.id}, args...)...).Scan(&value); err != nil {
		name, _, _ := strings.Cut(call, "(")
		return value, fmt.Errorf("tenant: %s of %s: %w", name, t.id, err)
	}
	return value, nil
}

// directoryChange is directoryCall for a function that gives an outcome.
func directoryChange(ctx context.Context, q Querier, schema string, t Tenant, call string, args ...any) error {
	outcome, err := directoryCall[string](ctx, q, schema, t, call, args...)
	if err != nil {
		return err
	}
	return directoryOutcome(outcome)
}

func directoryOutcome(outcome string) error {
	switch outcome {
	case "made", "set":
		return nil
	case "none":
		return ErrNoDirectory
	case "exists", "taken":
		return ErrDirectoryExists
	case "full":
		return ErrDirectoryLimit
	case "no_user":
		return ErrDirectoryUser
	}
	return fmt.Errorf("tenant: a change of the directory ended with the outcome %q", outcome)
}

// directoryFound is directoryCall for a function that tells whether it found its row.
func directoryFound(ctx context.Context, q Querier, schema string, t Tenant, call string, args ...any) error {
	found, err := directoryCall[bool](ctx, q, schema, t, call, args...)
	if err == nil && !found {
		return ErrNoDirectory
	}
	return err
}

// orNull gives nil for the empty text.
func orNull(text string) any {
	if text == "" {
		return nil
	}
	return text
}

// splitRoles reads a list of roles that an SQL function gave as one text. No role holds a comma.
func splitRoles(text string) []string {
	if text == "" {
		return nil
	}
	return strings.Split(text, ",")
}

// DirectorySettings are the switches of the directory of a tenant, which its administrators set.
type DirectorySettings struct {
	// DefaultRole is the role of each active person of the directory, beside those of the groups; empty: none, so a
	// person with no group that has a role does not come in. It is never the admin role.
	DefaultRole string
	// DomainToo lets people in by a proved domain also while the tenant has a directory.
	DomainToo bool
	// GivesAdmin lets a group of the directory give the admin role.
	GivesAdmin bool
}

// Directory is the connection of a tenant to the directory of its company. Issuer and Company are those of the verified
// sign-in of the administrator who made it. Waiting are the active people who have not come in yet.
type Directory struct {
	ID, Issuer, Company, MadeBy string
	DirectorySettings
	// MatchedAt is the last time that a person of the directory came in, or zero.
	MadeAt, MatchedAt              time.Time
	Users, Active, Waiting, Groups int
}

// ConnectDirectory makes the one connection of t, with DomainToo set and GivesAdmin not, through q, the transaction of a
// hook of ChangeMembers. It gives ErrDirectoryExists.
func ConnectDirectory(ctx context.Context, q Querier, schema string, t Tenant, d Directory) error {
	if d.Issuer == "" || d.DefaultRole != "" && !roleName(d.DefaultRole) {
		return errors.New("tenant: a directory needs the issuer of a sign-in, and a role that is a name of a relation")
	}
	return directoryChange(ctx, q, schema, t, "stego_directory_connect($1, $2::uuid, $3, $4, $5, $6)", d.ID, d.Issuer, d.Company, orNull(d.DefaultRole), d.MadeBy)
}

// DirectoryOf gives the connection of t through q, an open transaction of t, or ErrNoDirectory.
func DirectoryOf(ctx context.Context, q Querier, schema string, t Tenant) (Directory, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return Directory{}, err
	}
	var d Directory
	var role sql.NullString
	var matched sql.NullTime
	err = q.QueryRowContext(ctx, "SELECT o_id::text, o_issuer, o_company, o_role, o_domain_too, o_gives_admin, o_made_by, o_made_at, o_matched_at, o_users, o_active, o_waiting, o_groups FROM "+
		quotedSchema+".stego_directory($1)", t.id).Scan(&d.ID, &d.Issuer, &d.Company, &role, &d.DomainToo, &d.GivesAdmin, &d.MadeBy, &d.MadeAt, &matched, &d.Users, &d.Active, &d.Waiting, &d.Groups)
	if errors.Is(err, sql.ErrNoRows) {
		return Directory{}, ErrNoDirectory
	}
	if err != nil {
		return Directory{}, fmt.Errorf("tenant: read the directory of %s: %w", t.id, err)
	}
	d.DefaultRole, d.MatchedAt = role.String, matched.Time
	return d, nil
}

// SetDirectory sets the switches of the connection of t, through q, the transaction of a hook of ChangeMembers. The caller
// then sets each member of Drift right.
func SetDirectory(ctx context.Context, q Querier, schema string, t Tenant, s DirectorySettings) error {
	if s.DefaultRole != "" && !roleName(s.DefaultRole) {
		return errors.New("tenant: the role of a directory is no name of a relation")
	}
	return directoryFound(ctx, q, schema, t, "stego_directory_set($1, $2, $3, $4)", orNull(s.DefaultRole), s.DomainToo, s.GivesAdmin)
}

// Disconnect ends the connection of t, with its secrets and each record of a person and a group, through q, the
// transaction of a hook of ChangeMembers. The members stay with the roles that they have.
func Disconnect(ctx context.Context, q Querier, schema string, t Tenant) error {
	return directoryFound(ctx, q, schema, t, "stego_directory_disconnect($1)")
}

// DirectoryMembers gives up to limit members of t who came by its directory, in the order of the persons, after the
// person after.
func DirectoryMembers(ctx context.Context, q Querier, schema string, t Tenant, after string, limit int) ([]string, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_members($1, $2, $3) AS p (person)", "person", after, limit)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the members of a directory: %w", err)
	}
	return scanTexts(rows)
}

// scanTexts reads the one text column of rows, and closes rows.
func scanTexts(rows *sql.Rows) ([]string, error) {
	defer rows.Close()
	var texts []string
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, fmt.Errorf("tenant: read a list of texts: %w", err)
		}
		texts = append(texts, text)
	}
	return texts, rows.Err()
}

// DirectorySecret is one secret of a connection, by its ID. UsedAt is exact to the hour, and zero for one that nobody used.
type DirectorySecret struct {
	ID, MadeBy     string
	MadeAt, UsedAt time.Time
}

// AddDirectorySecret adds the secret of digest to the connection of t, through q, the transaction of a hook of
// ChangeMembers. It gives ErrNoDirectory, and ErrDirectoryLimit over MaxDirectorySecrets.
func AddDirectorySecret(ctx context.Context, q Querier, schema string, t Tenant, id string, digest [SecretDigestSize]byte, person string) error {
	return directoryChange(ctx, q, schema, t, "stego_directory_secret_add($1, $2::uuid, $3, $4)", id, digest[:], person)
}

// DirectorySecrets gives the secrets of the connection of t through q, the oldest first.
func DirectorySecrets(ctx context.Context, q Querier, schema string, t Tenant) ([]DirectorySecret, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_secrets_of($1)", "o_id::text, o_made_by, o_made_at, o_used_at")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the secrets of a directory: %w", err)
	}
	defer rows.Close()
	var secrets []DirectorySecret
	for rows.Next() {
		var s DirectorySecret
		var used sql.NullTime
		if err := rows.Scan(&s.ID, &s.MadeBy, &s.MadeAt, &used); err != nil {
			return nil, fmt.Errorf("tenant: read the secrets of a directory: %w", err)
		}
		s.UsedAt = used.Time
		secrets = append(secrets, s)
	}
	return secrets, rows.Err()
}

// EndDirectorySecret ends the secret id and each token that it gave, through q, the transaction of a hook of
// ChangeMembers.
func EndDirectorySecret(ctx context.Context, q Querier, schema string, t Tenant, id string) error {
	return directoryFound(ctx, q, schema, t, "stego_directory_secret_end($1, $2::uuid)", id)
}

// DirectoryKey is what a secret, or a token that it gave, opens: the directory of one tenant and nothing else.
type DirectoryKey struct {
	Tenant                    Tenant
	Directory, Secret, Issuer string
}

// KnownSecrets tells which of digests are of a secret or a token of any directory, in one read. It tells nothing more of
// them: DirectoryBySecret does, for each.
func KnownSecrets(ctx context.Context, db *sql.DB, schema string, digests [][SecretDigestSize]byte) (map[[SecretDigestSize]byte]bool, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	texts := make([]string, len(digests))
	for i, digest := range digests {
		texts[i] = hex.EncodeToString(digest[:])
	}
	rows, err := db.QueryContext(ctx, "SELECT o_digest FROM "+quotedSchema+".stego_directory_secrets_known($1)", strings.Join(texts, ","))
	if err != nil {
		return nil, fmt.Errorf("tenant: read which secrets are of a directory: %w", err)
	}
	defer rows.Close()
	known := map[[SecretDigestSize]byte]bool{}
	for rows.Next() {
		var text string
		if err := rows.Scan(&text); err != nil {
			return nil, fmt.Errorf("tenant: read which secrets are of a directory: %w", err)
		}
		digest, err := hex.DecodeString(text)
		if err != nil || len(digest) != SecretDigestSize {
			return nil, errors.New("tenant: the digest of a secret is not valid")
		}
		known[[SecretDigestSize]byte(digest)] = true
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("tenant: read which secrets are of a directory: %w", err)
	}
	return known, nil
}

// DirectoryBySecret finds the connection of the secret or the token of digest, or ErrNoDirectory. The secret alone names
// the tenant.
func DirectoryBySecret(ctx context.Context, db *sql.DB, schema string, digest [SecretDigestSize]byte) (DirectoryKey, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return DirectoryKey{}, err
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_id::text, o_secret::text, o_issuer FROM "+quotedSchema+".stego_directory_of_secret($1)", digest[:])
	if err != nil {
		return DirectoryKey{}, fmt.Errorf("tenant: read the directory of a secret: %w", err)
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return DirectoryKey{}, fmt.Errorf("tenant: read the directory of a secret: %w", err)
		}
		return DirectoryKey{}, ErrNoDirectory
	}
	var key DirectoryKey
	if key.Tenant, err = ScanRows(rows, &key.Directory, &key.Secret, &key.Issuer); err != nil {
		return DirectoryKey{}, fmt.Errorf("tenant: read the directory of a secret: %w", err)
	}
	return key, rows.Close()
}

// AddDirectoryToken adds the token of digest, which the secret of key gave and which ends after life, through q, the
// transaction of a hook of ChangeMembers.
func AddDirectoryToken(ctx context.Context, q Querier, schema string, key DirectoryKey, id string, digest [SecretDigestSize]byte, life time.Duration) error {
	return directoryFound(ctx, q, schema, key.Tenant, "stego_directory_token_add($1, $2::uuid, $3::uuid, $4, $5)", key.Secret, id, digest[:], life.Seconds())
}

// DirectoryUser is one person as the directory sent them. Attributes is what SCIM reads back beside the other fields, as
// JSON. SignIn is the digest of the issuer of the connection and the external ID, and is not given for an empty one.
// Person is the member whom the record is bound to, or empty.
type DirectoryUser struct {
	ID, ExternalID, UserName string
	// NameKey and EmailKey are the user name and the work address in the form in which two are compared.
	NameKey, EmailKey string
	Active            bool
	Attributes        json.RawMessage
	SignIn            [SignInDigestSize]byte
	Person            string
	MadeAt, ChangedAt time.Time
	Version           int64
}

// DirectoryFilter picks people or groups. An empty field and a nil Active pick all.
type DirectoryFilter struct {
	ID, ExternalID, Name, Email, Member string
	Active                              *bool
	Offset, Limit                       int
}

// DirectoryUsers gives the people of the connection directory of t whom f picks, in the order of their IDs, and how many
// there are in all, through q, an open transaction of t.
func DirectoryUsers(ctx context.Context, q Querier, schema string, t Tenant, directory string, f DirectoryFilter) (users []DirectoryUser, total int, err error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_users_page($1, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9)",
		"o_total, o_id::text, o_external, o_name, o_active, o_attributes, o_person, o_made_at, o_changed_at, o_version",
		directory, orNull(f.ID), orNull(f.ExternalID), orNull(f.Name), orNull(f.Email), f.Active, f.Offset, f.Limit)
	if err != nil {
		return nil, 0, fmt.Errorf("tenant: read the people of a directory: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var u DirectoryUser
		var id, external, name, attributes, person sql.NullString
		var active sql.NullBool
		var made, changed sql.NullTime
		var version sql.NullInt64
		if err := rows.Scan(&total, &id, &external, &name, &active, &attributes, &person, &made, &changed, &version); err != nil {
			return nil, 0, fmt.Errorf("tenant: read the people of a directory: %w", err)
		}
		if !id.Valid {
			continue // The page is empty, and the row holds the total alone.
		}
		u.ID, u.ExternalID, u.UserName, u.Active, u.Person = id.String, external.String, name.String, active.Bool, person.String
		u.Attributes, u.MadeAt, u.ChangedAt, u.Version = json.RawMessage(attributes.String), made.Time, changed.Time, version.Int64
		users = append(users, u)
	}
	return users, total, rows.Err()
}

// PutDirectoryUser makes, or with made not set changes, the record of u in the connection directory of t, through q, the
// transaction of a hook of ChangeMembers. subjectType is that of the persons, and external IDs are subjects of the issuer
// of the connection: a member with that sign-in is bound at once. An inactive person is kept out by each way in until the
// directory sends them as active. The caller then sets each member of Drift right. It gives ErrNoDirectory,
// ErrDirectoryExists for a user name or an external ID of another record, and ErrDirectoryLimit.
func PutDirectoryUser(ctx context.Context, q Querier, schema string, t Tenant, directory, subjectType string, u DirectoryUser, made bool) error {
	var signIn any
	if u.ExternalID != "" {
		signIn = u.SignIn[:]
	}
	return directoryChange(ctx, q, schema, t, "stego_directory_put_user($1, $2::uuid, $3::uuid, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13)",
		directory, u.ID, made, u.ExternalID, u.UserName, u.NameKey, u.EmailKey, u.Active, string(u.Attributes), signIn, subjectType, MaxDirectoryUsers)
}

// BindDirectoryUser binds the record id to the member of t who has its sign-in, when one is there and no record is bound to
// them, through q, the transaction of a hook of ChangeMembers. A change that ends a person calls it before it reads the
// record: a person can come in by another way after the directory sent them.
func BindDirectoryUser(ctx context.Context, q Querier, schema string, t Tenant, directory, id, subjectType string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_directory_bind($1, $2::uuid, $3::uuid, $4)", t.id, directory, id, subjectType); err != nil {
		return fmt.Errorf("tenant: bind a person of the directory of %s: %w", t.id, err)
	}
	return nil
}

// DropDirectoryUser deletes the record id with each attribute, and keeps its person out by the digest alone, through q, the
// transaction of a hook of ChangeMembers. The caller takes a bound member out before, with EndByDirectory.
func DropDirectoryUser(ctx context.Context, q Querier, schema string, t Tenant, directory, id string) error {
	return directoryFound(ctx, q, schema, t, "stego_directory_drop_user($1, $2::uuid, $3::uuid)", directory, id)
}

// ErrStillMember is the error of an erasure of a person who is a member of the tenant.
var ErrStillMember = errors.New("tenant: the person is a member of the tenant: take them out before the erasure")

// ForgetDirectoryUser deletes the record that the directory of t sent of person, with each attribute, for an erasure
// through q. It keeps the person out by the digest alone, as DropDirectoryUser does. A person with no record is no error.
func ForgetDirectoryUser(ctx context.Context, q Querier, schema string, t Tenant, person string) error {
	gone, err := directoryCall[bool](ctx, q, schema, t, "stego_directory_forget($1, $2)", person)
	if err == nil && !gone {
		return ErrStillMember
	}
	return err
}

// DirectoryGroup is one group as the directory sent it, with the roles that an administrator of the tenant gave it.
type DirectoryGroup struct {
	ID, ExternalID, Name string
	Roles                []string
	Members              int
	MadeAt, ChangedAt    time.Time
	Version              int64
}

// DirectoryGroups is DirectoryUsers for the groups. An empty directory reads those of the connection of t.
func DirectoryGroups(ctx context.Context, q Querier, schema string, t Tenant, directory string, f DirectoryFilter) (groups []DirectoryGroup, total int, err error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_groups_page($1, $2::uuid, $3::uuid, $4, $5, $6::uuid, $7, $8)",
		"o_total, o_id::text, o_external, o_name, o_roles, o_members, o_made_at, o_changed_at, o_version",
		orNull(directory), orNull(f.ID), orNull(f.ExternalID), orNull(f.Name), orNull(f.Member), f.Offset, f.Limit)
	if err != nil {
		return nil, 0, fmt.Errorf("tenant: read the groups of a directory: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var g DirectoryGroup
		var id, external, name, roles sql.NullString
		var made, changed sql.NullTime
		var version sql.NullInt64
		if err := rows.Scan(&total, &id, &external, &name, &roles, &g.Members, &made, &changed, &version); err != nil {
			return nil, 0, fmt.Errorf("tenant: read the groups of a directory: %w", err)
		}
		if !id.Valid {
			continue
		}
		g.ID, g.ExternalID, g.Name, g.Roles, g.MadeAt, g.ChangedAt, g.Version = id.String, external.String, name.String, splitRoles(roles.String), made.Time, changed.Time, version.Int64
		groups = append(groups, g)
	}
	return groups, total, rows.Err()
}

// DirectoryGroupMembers gives the IDs of the people of each of groups, by the ID of the group.
func DirectoryGroupMembers(ctx context.Context, q Querier, schema string, t Tenant, directory string, groups []string) (map[string][]string, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_members_of($1, $2::uuid, $3::uuid[])", "o_group::text, o_user::text", directory, groups)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the people of a group: %w", err)
	}
	defer rows.Close()
	members := map[string][]string{}
	for rows.Next() {
		var group, user string
		if err := rows.Scan(&group, &user); err != nil {
			return nil, fmt.Errorf("tenant: read the people of a group: %w", err)
		}
		members[group] = append(members[group], user)
	}
	return members, rows.Err()
}

// GroupChange is a change of a group: a nil text stays, Reset takes each member out who is not in Add.
type GroupChange struct {
	ExternalID, Name *string
	Reset            bool
	Add, Remove      []string
}

// PutDirectoryGroup is PutDirectoryUser for the group id. It gives ErrDirectoryUser for a member whom the connection has
// not.
func PutDirectoryGroup(ctx context.Context, q Querier, schema string, t Tenant, directory, id string, c GroupChange, made bool) error {
	return directoryChange(ctx, q, schema, t, "stego_directory_put_group($1, $2::uuid, $3::uuid, $4, $5, $6, $7, $8::uuid[], $9::uuid[], $10)",
		directory, id, made, c.ExternalID, c.Name, c.Reset, append([]string{}, c.Add...), append([]string{}, c.Remove...), MaxDirectoryGroups)
}

// DropDirectoryGroup deletes the group id, through q, the transaction of a hook of ChangeMembers.
func DropDirectoryGroup(ctx context.Context, q Querier, schema string, t Tenant, directory, id string) error {
	return directoryFound(ctx, q, schema, t, "stego_directory_drop_group($1, $2::uuid, $3::uuid)", directory, id)
}

// SetGroupRoles sets the roles that the group id gives its members, none to take each one back, through q, the
// transaction of a hook of ChangeMembers.
func SetGroupRoles(ctx context.Context, q Querier, schema string, t Tenant, id string, roles []string) error {
	return directoryFound(ctx, q, schema, t, "stego_directory_group_roles($1, $2::uuid, $3)", id, append([]string{}, roles...))
}

// Drifted is a member whose place is not what the directory means. Out: the directory ended them. Else Roles are what the
// directory gives. Held are the roles that they have now.
type Drifted struct {
	Person      string
	Out         bool
	Roles, Held []string
}

// Drift gives up to limit members of t who drifted, through q. declared are the roles of the release beside the admin
// role.
func Drift(ctx context.Context, q Querier, schema string, t Tenant, declared []string, limit int) ([]Drifted, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_drift($1, $2, $3)", "o_person, o_out, o_roles, coalesce(o_held, '')", declared, limit)
	if err != nil {
		return nil, fmt.Errorf("tenant: compare the members with the directory: %w", err)
	}
	defer rows.Close()
	var drifted []Drifted
	for rows.Next() {
		var d Drifted
		var roles, held string
		if err := rows.Scan(&d.Person, &d.Out, &roles, &held); err != nil {
			return nil, fmt.Errorf("tenant: compare the members with the directory: %w", err)
		}
		d.Roles, d.Held = splitRoles(roles), splitRoles(held)
		drifted = append(drifted, d)
	}
	return drifted, rows.Err()
}

// GrantByDirectory sets the roles that person has from the directory, and gives each role that they have after, through q,
// the transaction of a hook of ChangeMembers. A role that an administrator gave by hand stays. A person with no role left
// is no member any more. joined tells that the person came in by the directory in this transaction.
func GrantByDirectory(ctx context.Context, q Querier, schema string, t Tenant, person string, roles []string, joined bool) ([]string, error) {
	rows, err := memberQuery(ctx, q, schema, t, "stego_directory_grant($1, $2, $3, $4) AS r (role)", "role", person, append([]string{}, roles...), joined)
	if err != nil {
		return nil, fmt.Errorf("tenant: give the roles of the directory: %w", err)
	}
	return scanTexts(rows)
}

// EndByDirectory takes person out of t with each role, also the last administrator, because the directory ended them,
// through q, the transaction of a hook of ChangeMembers. The caller then calls RaiseBackup.
func EndByDirectory(ctx context.Context, q Querier, schema string, t Tenant, person string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_directory_out($1, $2)", t.id, person); err != nil {
		return fmt.Errorf("tenant: end a member of %s by the directory: %w", t.id, err)
	}
	return nil
}

// DirectoryJoiner is a person who may come in by a directory: the digest and the company of their verified sign-in, and
// their account, or empty.
type DirectoryJoiner struct {
	SignIn          [SignInDigestSize]byte
	Company, Person string
}

// DirectoryJoinable is a tenant whose directory has the sign-in as an active person with a role.
type DirectoryJoinable struct {
	Tenant Tenant
	Roles  []string
	Member bool
}

// JoinableByDirectory gives the tenants whose directory admits j now. It reads more than one tenant, by the sign-in alone.
func JoinableByDirectory(ctx context.Context, db *sql.DB, schema string, j DirectoryJoiner, declared []string) ([]DirectoryJoinable, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT o_tenant, o_roles, o_member FROM "+quotedSchema+".stego_directory_joinable($1, $2, $3, $4)", j.SignIn[:], j.Company, j.Person, declared)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the directories that admit a person: %w", err)
	}
	defer rows.Close()
	var open []DirectoryJoinable
	for rows.Next() {
		var o DirectoryJoinable
		var roles string
		if o.Tenant, err = ScanRows(rows, &roles, &o.Member); err != nil {
			return nil, fmt.Errorf("tenant: read the directories that admit a person: %w", err)
		}
		o.Roles = splitRoles(roles)
		open = append(open, o)
	}
	return open, rows.Err()
}

// DirectoryAdmits is what a directory gives a person who comes in now. AdminAgain tells that they were an administrator
// when the directory ended them, not longer than 30 days ago, and that the tenant has none now: the caller calls
// AdminAgain after Admit, so a mistake of the directory heals itself.
type DirectoryAdmits struct {
	Record     string
	Roles      []string
	AdminAgain bool
}

// DirectoryOpens tells what the directory of t gives j now, or ErrNotOpen, and binds the record to the person of j for
// good, through q, the transaction of a hook of ChangeMembers. The caller then calls Admit and GrantByDirectory.
func DirectoryOpens(ctx context.Context, q Querier, schema string, t Tenant, j DirectoryJoiner, declared []string) (DirectoryAdmits, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return DirectoryAdmits{}, err
	}
	var in DirectoryAdmits
	var roles string
	err = q.QueryRowContext(ctx, "SELECT o_user::text, o_roles, o_admin FROM "+quotedSchema+".stego_directory_opens($1, $2, $3, $4, $5)", t.id, j.SignIn[:], j.Company, j.Person, declared).
		Scan(&in.Record, &roles, &in.AdminAgain)
	if errors.Is(err, sql.ErrNoRows) {
		return DirectoryAdmits{}, ErrNotOpen
	}
	if err != nil {
		return DirectoryAdmits{}, fmt.Errorf("tenant: read the directory of %s that admits a person: %w", t.id, err)
	}
	in.Roles = splitRoles(roles)
	return in, nil
}

// AdminAgain gives person the admin role again, as DirectoryAdmits says, when it still holds, through q, the transaction of
// a hook of ChangeMembers.
func AdminAgain(ctx context.Context, q Querier, schema string, t Tenant, person string) error {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return err
	}
	if _, err := q.ExecContext(ctx, "SELECT "+quotedSchema+".stego_admin_again($1, $2)", t.id, person); err != nil {
		return fmt.Errorf("tenant: make a person of %s an administrator again: %w", t.id, err)
	}
	return nil
}

// OnlyByDirectory gives those of tenants whose administrators let nobody in by a domain while they have a directory.
func OnlyByDirectory(ctx context.Context, q Querier, schema string, tenants ...Tenant) (map[string]bool, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(tenants))
	for i, t := range tenants {
		if t.IsZero() {
			return nil, ErrZero
		}
		ids[i] = t.id
	}
	rows, err := q.QueryContext(ctx, "SELECT tenant FROM "+quotedSchema+".stego_directory_alone($1) AS a (tenant)", ids)
	if err != nil {
		return nil, fmt.Errorf("tenant: read the switch of the directories: %w", err)
	}
	found, err := scanTexts(rows)
	only := map[string]bool{}
	for _, id := range found {
		only[id] = true
	}
	return only, err
}

// DirectoryTenants gives each tenant with a directory, for the controller.
func DirectoryTenants(ctx context.Context, db *sql.DB, schema string) ([]Tenant, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return nil, err
	}
	rows, err := db.QueryContext(ctx, "SELECT tenant_id FROM "+quotedSchema+".stego_directory_tenants() AS t (tenant_id)")
	if err != nil {
		return nil, fmt.Errorf("tenant: read the tenants with a directory: %w", err)
	}
	return scanTenants(rows)
}

// SetBackups names the backup persons of t, at most MaxBackups members in the order in which they take over, through q, the
// transaction of a hook of ChangeMembers. It gives ErrNoMember for one who is no member.
func SetBackups(ctx context.Context, q Querier, schema string, t Tenant, persons []string) error {
	err := directoryFound(ctx, q, schema, t, "stego_set_backups($1, $2)", append([]string{}, persons...))
	if errors.Is(err, ErrNoDirectory) {
		return ErrNoMember
	}
	return err
}

// Standing is who can administer a tenant: how many administrators it has, and its backup persons in order.
type Standing struct {
	Administrators int
	Backups        []string
}

// StandingOf gives the Standing of t through q, an open transaction of t.
func StandingOf(ctx context.Context, q Querier, schema string, t Tenant) (Standing, error) {
	quotedSchema, err := memberSchema(schema, t)
	if err != nil {
		return Standing{}, err
	}
	var s Standing
	var backups string
	if err := q.QueryRowContext(ctx, "SELECT o_admins, pg_catalog.array_to_string(o_backups, ',') FROM "+quotedSchema+".stego_standing($1)", t.id).Scan(&s.Administrators, &backups); err != nil {
		return Standing{}, fmt.Errorf("tenant: read the administrators of %s: %w", t.id, err)
	}
	s.Backups = splitRoles(backups)
	return s, nil
}

// RaiseBackup makes the first backup person of t its administrator when it has none, and gives that person, or empty,
// through q, the transaction of a hook of ChangeMembers.
func RaiseBackup(ctx context.Context, q Querier, schema string, t Tenant) (string, error) {
	person, err := directoryCall[sql.NullString](ctx, q, schema, t, "stego_raise_backup($1)")
	return person.String, err
}
