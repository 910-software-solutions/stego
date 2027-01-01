package account

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/authn"
	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
)

// migrationText creates the accounts and their sign-ins (ST-SUP-RP33-LC01). An account may have no sign-in: a person whom
// a directory names before they come.
//
// The runtime role can neither read nor write the two tables. It gives one whole sign-in and gets its one account, so it
// cannot list the people of a service. Each function runs as the owner, with a fixed search_path. Row-level security with
// no policy denies each row to every role but the owner, so a later grant by mistake shows nothing.
//
// stego_attach_sign_in and stego_detach_sign_in take the ID of the sign-in that the caller used, and check under the lock
// of the account that it still opens the account: another replica may hold a sign-in that was taken off for MaxAge. Each
// writes one row of stego_sign_in_changes with the change, so no code of the service changes a sign-in without a trace. The
// row holds the digest of the sign-in, as stego_joins does, so stego_admit knows a person whom an administrator removed
// also when their sign-in opens another account now (ST-SUP-RP04-LC22).
// The locks come in one order: the sign-in, the accounts by ID, and the person of the list of members (tenant.Migration,
// which makes stego_members in the same run of the job).
//
// stego_ensure_account reads before it locks, so a person who has an account waits for nobody. Each statement of READ
// COMMITTED sees what committed before it, so the read after the lock finds the account that the holder before made.
const migrationText = `CREATE TABLE IF NOT EXISTS {{schema}}.stego_accounts (
	account_id uuid PRIMARY KEY DEFAULT pg_catalog.gen_random_uuid(),
	created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_sign_ins (
	issuer text NOT NULL CHECK (octet_length(issuer) BETWEEN 1 AND {{max_bytes}}),
	subject text NOT NULL CHECK (octet_length(subject) BETWEEN 1 AND {{max_bytes}}),
	sign_in_id uuid NOT NULL UNIQUE DEFAULT pg_catalog.gen_random_uuid(),
	account_id uuid NOT NULL REFERENCES {{schema}}.stego_accounts (account_id),
	attached_at timestamptz NOT NULL DEFAULT now(),
	PRIMARY KEY (issuer, subject)
);
CREATE TABLE IF NOT EXISTS {{schema}}.stego_sign_in_changes (
	change_id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
	changed_at timestamptz NOT NULL DEFAULT now(),
	change text NOT NULL,
	account_id uuid NOT NULL REFERENCES {{schema}}.stego_accounts (account_id),
	sign_in_id uuid NOT NULL,
	issuer text NOT NULL,
	sign_in bytea NOT NULL CHECK (octet_length(sign_in) = 32),
	from_account uuid REFERENCES {{schema}}.stego_accounts (account_id),
	by_sign_in uuid
);
{{indexes}}{{row_security}}REVOKE ALL ON {{schema}}.stego_accounts, {{schema}}.stego_sign_ins, {{schema}}.stego_sign_in_changes FROM PUBLIC, {{runtime_role}};

CREATE OR REPLACE FUNCTION {{schema}}.stego_account_of(p_issuer text, p_subject text) RETURNS TABLE (o_account uuid, o_sign_in uuid)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT s.account_id, s.sign_in_id FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_account_exists(p_account uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT EXISTS (SELECT 1 FROM {{schema}}.stego_accounts AS a WHERE a.account_id = p_account)
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_ensure_account(p_issuer text, p_subject text) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_account uuid;
BEGIN
	SELECT s.account_id INTO v_account FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF FOUND THEN
		RETURN v_account;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_account FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF FOUND THEN
		RETURN v_account;
	END IF;
	INSERT INTO {{schema}}.stego_accounts DEFAULT VALUES RETURNING account_id INTO v_account;
	INSERT INTO {{schema}}.stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, v_account);
	RETURN v_account;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_sign_ins_of(p_account uuid) RETURNS TABLE (o_sign_in uuid, o_issuer text, o_attached_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
	SELECT s.sign_in_id, s.issuer, s.attached_at FROM {{schema}}.stego_sign_ins AS s WHERE s.account_id = p_account
		ORDER BY s.attached_at, s.sign_in_id LIMIT {{max_sign_ins}}
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_last_recovery(p_account uuid, p_issuer text, p_subject text) RETURNS TABLE (o_at timestamptz, o_sign_in uuid)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
	IF p_account IS NOT NULL THEN
		RETURN QUERY SELECT c.changed_at, c.sign_in_id FROM {{schema}}.stego_sign_in_changes AS c WHERE c.account_id = p_account AND c.change = 'recovered'
			ORDER BY c.change_id DESC LIMIT 1;
		IF FOUND THEN
			RETURN;
		END IF;
	END IF;
	-- The last thing that happened to the sign-in, when a recovery ended it. It opens no account, or a new one since.
	RETURN QUERY SELECT l.changed_at, NULL::uuid FROM (SELECT c.changed_at, c.change FROM {{schema}}.stego_sign_in_changes AS c
		WHERE c.sign_in = pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8'))
		ORDER BY c.change_id DESC LIMIT 1) AS l WHERE l.change = 'ended';
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_attach_sign_in(p_account uuid, p_via uuid, p_issuer text, p_subject text, p_type text, p_checked uuid)
RETURNS TABLE (o_outcome text, o_sign_in uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_other uuid;
	v_sign_in uuid;
	v_person text;
BEGIN
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_other FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	PERFORM 1 FROM {{schema}}.stego_accounts AS a WHERE a.account_id IN (p_account, v_other) ORDER BY a.account_id FOR UPDATE;
	-- A detach may have ended while this one waited for the accounts.
	SELECT s.account_id, s.sign_in_id INTO v_other, v_sign_in FROM {{schema}}.stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_sign_ins AS s WHERE s.sign_in_id = p_via AND s.account_id = p_account) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid;
	ELSIF v_other = p_account THEN
		RETURN QUERY SELECT 'again'::text, v_sign_in;
	ELSIF (SELECT count(*) FROM {{schema}}.stego_sign_ins AS s WHERE s.account_id = p_account) >= {{max_sign_ins}} THEN
		RETURN QUERY SELECT 'full'::text, NULL::uuid;
	ELSIF (SELECT count(*) FROM {{schema}}.stego_sign_in_changes AS c WHERE c.account_id = p_account AND c.change NOT IN ('detached', 'ended')
		AND c.changed_at > pg_catalog.now() - interval '1 day') >= {{max_changes}} THEN
		RETURN QUERY SELECT 'often'::text, NULL::uuid;
	ELSIF v_other IS NULL THEN
		INSERT INTO {{schema}}.stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, p_account) RETURNING sign_in_id INTO v_sign_in;
		INSERT INTO {{schema}}.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
			VALUES ('attached', p_account, v_sign_in, p_issuer, pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8')), p_via);
		RETURN QUERY SELECT 'attached'::text, v_sign_in;
	ELSE
		-- The lock of the person that stego_member_room takes, so no membership comes while the sign-in moves.
		v_person := p_type || ':' || v_other;
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
		IF v_other IS DISTINCT FROM p_checked OR EXISTS (SELECT 1 FROM {{schema}}.stego_members AS m WHERE m.person = v_person) THEN
			RETURN QUERY SELECT 'taken'::text, NULL::uuid;
			RETURN;
		END IF;
		-- A guest holds rows of a tenant and is no member of it. Only a service with guests has the table, and the statement
		-- that names it is planned only there.
		IF pg_catalog.to_regclass({{schema_text}} || '.stego_shares') IS NOT NULL THEN
			IF EXISTS (SELECT 1 FROM {{schema}}.stego_shares AS h WHERE h.person = v_person) THEN
				RETURN QUERY SELECT 'taken'::text, NULL::uuid;
				RETURN;
			END IF;
		END IF;
		UPDATE {{schema}}.stego_sign_ins AS s SET account_id = p_account, attached_at = pg_catalog.now() WHERE s.sign_in_id = v_sign_in;
		INSERT INTO {{schema}}.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, from_account, by_sign_in)
			VALUES ('moved', p_account, v_sign_in, p_issuer, pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8')), v_other, p_via);
		RETURN QUERY SELECT 'moved'::text, v_sign_in;
	END IF;
END
$$;

CREATE OR REPLACE FUNCTION {{schema}}.stego_detach_sign_in(p_account uuid, p_via uuid, p_sign_in uuid, p_trusted text[])
RETURNS TABLE (o_outcome text, o_issuer text, o_subject text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
	v_issuer text;
	v_subject text;
BEGIN
	PERFORM 1 FROM {{schema}}.stego_accounts AS a WHERE a.account_id = p_account FOR UPDATE;
	IF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_sign_ins AS s WHERE s.sign_in_id = p_via AND s.account_id = p_account) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::text, NULL::text;
		RETURN;
	END IF;
	SELECT s.issuer, s.subject INTO v_issuer, v_subject FROM {{schema}}.stego_sign_ins AS s WHERE s.sign_in_id = p_sign_in AND s.account_id = p_account;
	IF NOT FOUND THEN
		RETURN QUERY SELECT 'unknown'::text, NULL::text, NULL::text;
	ELSIF NOT EXISTS (SELECT 1 FROM {{schema}}.stego_sign_ins AS s WHERE s.account_id = p_account AND s.sign_in_id <> p_sign_in AND s.issuer = ANY (p_trusted)) THEN
		RETURN QUERY SELECT 'last'::text, NULL::text, NULL::text;
	ELSE
		DELETE FROM {{schema}}.stego_sign_ins AS s WHERE s.sign_in_id = p_sign_in;
		INSERT INTO {{schema}}.stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
			VALUES ('detached', p_account, p_sign_in, v_issuer, pg_catalog.sha256(pg_catalog.convert_to(v_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(v_subject, 'UTF8')), p_via);
		RETURN QUERY SELECT 'detached'::text, v_issuer, v_subject;
	END IF;
END
$$;

REVOKE ALL ON FUNCTION {{schema}}.stego_sign_ins_of(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_last_recovery(uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_last_recovery(uuid, text, text) TO {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_attach_sign_in(uuid, uuid, text, text, text, uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_detach_sign_in(uuid, uuid, uuid, text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_sign_ins_of(uuid) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_attach_sign_in(uuid, uuid, text, text, text, uuid) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_detach_sign_in(uuid, uuid, uuid, text[]) TO {{runtime_role}};
REVOKE ALL ON FUNCTION {{schema}}.stego_account_of(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_account_exists(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_ensure_account(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_account_of(text, text) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_account_exists(uuid) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_ensure_account(text, text) TO {{runtime_role}};
`

// functions are the functions of migrationText that the runtime role calls, with their argument types.
var functions = []string{"stego_account_of(text, text)", "stego_account_exists(uuid)", "stego_ensure_account(text, text)",
	"stego_sign_ins_of(uuid)", "stego_last_recovery(uuid, text, text)", "stego_attach_sign_in(uuid, uuid, text, text, text, uuid)", "stego_detach_sign_in(uuid, uuid, uuid, text[])"}

// quoteName quotes one SQL name, such as a schema or a role, and refuses an empty name or one with a NUL.
func quoteName(kind, name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("account: the %s has no valid name", kind)
	}
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`, nil
}

// rowSecurity enables the row-level security of table of the quoted schema, and takes no lock on it when it is enabled.
func rowSecurity(quotedSchema, table string) string {
	return catalogfirst.Unless("SELECT c.relrowsecurity FROM pg_catalog.pg_class AS c WHERE c.oid = "+
		catalogfirst.Text(quotedSchema+"."+table)+"::pg_catalog.regclass", "ALTER TABLE "+quotedSchema+"."+table+" ENABLE ROW LEVEL SECURITY;")
}

// index makes the index table_column, and takes no lock on the table when it is there.
func index(quotedSchema, table, column string) string {
	name := table + "_" + column
	return catalogfirst.Unless(catalogfirst.Exists(catalogfirst.Text(quotedSchema)+" || '."+name+"'"),
		"CREATE INDEX IF NOT EXISTS "+name+" ON "+quotedSchema+"."+table+" ("+column+");")
}

// Migration returns the SQL text that creates the accounts in schema, for the migration job to run as the owner role. It
// needs no other table to run; the attach of a sign-in reads the list of members. The text runs again with no error on a database that it made.
func Migration(schema, runtimeRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	return strings.NewReplacer("{{schema}}", quotedSchema, "{{schema_text}}", catalogfirst.Text(quotedSchema), "{{runtime_role}}", quotedRole,
		"{{max_bytes}}", strconv.Itoa(authn.MaxSubjectBytes), "{{max_sign_ins}}", strconv.Itoa(MaxPerAccount),
		"{{max_changes}}", strconv.Itoa(MaxPerDay), "{{indexes}}", index(quotedSchema, "stego_sign_ins", "account_id")+index(quotedSchema, "stego_sign_in_changes", "sign_in")+
			index(quotedSchema, "stego_sign_in_changes", "account_id")+index(quotedSchema, "stego_sign_in_changes", "from_account"),
		"{{row_security}}", rowSecurity(quotedSchema, "stego_accounts")+rowSecurity(quotedSchema, "stego_sign_ins")+
			rowSecurity(quotedSchema, "stego_sign_in_changes")).Replace(migrationText), nil
}

// Ready reports whether schema holds the accounts that this release reads: each function of them, which the role of db
// may call. A service does not start before it does.
func Ready(ctx context.Context, db *sql.DB, schema string) (bool, error) {
	if db == nil {
		return false, errors.New("account: no database")
	}
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return false, err
	}
	for _, function := range functions {
		var ready bool
		if err := db.QueryRowContext(ctx, "SELECT coalesce(pg_catalog.has_function_privilege(pg_catalog.to_regprocedure($1), 'EXECUTE'), false)",
			quotedSchema+"."+function).Scan(&ready); err != nil {
			return false, fmt.Errorf("account: look for the accounts: %w", err)
		}
		if !ready {
			return false, nil
		}
	}
	return true, nil
}
