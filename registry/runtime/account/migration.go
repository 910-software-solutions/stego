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
{{row_security}}REVOKE ALL ON {{schema}}.stego_accounts, {{schema}}.stego_sign_ins FROM PUBLIC, {{runtime_role}};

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

REVOKE ALL ON FUNCTION {{schema}}.stego_account_of(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_account_exists(uuid) FROM PUBLIC;
REVOKE ALL ON FUNCTION {{schema}}.stego_ensure_account(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION {{schema}}.stego_account_of(text, text) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_account_exists(uuid) TO {{runtime_role}};
GRANT EXECUTE ON FUNCTION {{schema}}.stego_ensure_account(text, text) TO {{runtime_role}};
`

// functions are the functions of migrationText that the runtime role calls, with their argument types.
var functions = []string{"stego_account_of(text, text)", "stego_account_exists(uuid)", "stego_ensure_account(text, text)"}

// quoteName quotes one SQL name, such as a schema or a role, and refuses an empty name or one with a NUL.
func quoteName(kind, name string) (string, error) {
	if name == "" || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("account: the %s has no valid name", kind)
	}
	return `"` + strings.ReplaceAll(name, `"`, `""`) + `"`, nil
}

// rowSecurity enables the row-level security of table, and takes no lock on it when it is enabled.
func rowSecurity(quotedTable string) string {
	return catalogfirst.Unless("SELECT c.relrowsecurity FROM pg_catalog.pg_class AS c WHERE c.oid = "+
		catalogfirst.Text(quotedTable)+"::pg_catalog.regclass", "ALTER TABLE "+quotedTable+" ENABLE ROW LEVEL SECURITY;")
}

// Migration returns the SQL text that creates the accounts in schema, for the migration job to run as the owner role. It
// needs no other table. The text runs again with no error on a database that it made.
func Migration(schema, runtimeRole string) (string, error) {
	quotedSchema, err := quoteName("schema", schema)
	if err != nil {
		return "", err
	}
	quotedRole, err := quoteName("runtime role", runtimeRole)
	if err != nil {
		return "", err
	}
	return strings.NewReplacer("{{schema}}", quotedSchema, "{{runtime_role}}", quotedRole,
		"{{max_bytes}}", strconv.Itoa(authn.MaxSubjectBytes),
		"{{row_security}}", rowSecurity(quotedSchema+".stego_accounts")+rowSecurity(quotedSchema+".stego_sign_ins")).Replace(migrationText), nil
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
