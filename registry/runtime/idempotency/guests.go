package idempotency

import (
	"fmt"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// The functions that close the stored answers of guests whose share of a row ended (ST-SUP-RP07-LC14). They run with the
// rights of their owner, so the role that ends a share needs no right on the key table: the worker role, which deletes the
// rows below a deleted row, reads no stored answer and closes none of a member. The service seals an answer for its
// principal and key, so the first function gives the keys, and the second one takes the closed answer of each.
const (
	guestKeysFunction  = "idempotency_guest_keys"
	guestCloseFunction = "idempotency_guest_close"
)

// guestFunction is one of these functions: its name, its parameters, their types as the manifest takes them, with _text for text[], its result as RETURNS takes it and as
// the catalog gives it, and its source, with {schema} for the schema of the key table.
type guestFunction struct{ name, parameters, types, returns, result, source string }

// guestCheck refuses a tenant that is not that of the transaction, and a principal that is no guest.
func guestCheck(name string) string {
	return `
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION '` + name + `: the tenant is not the tenant of the transaction';
	END IF;
	IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_guests) AS g (id) WHERE g.id IS NULL OR NOT pg_catalog.starts_with(g.id, 'guest:')) THEN
		RAISE EXCEPTION '` + name + `: a principal is no guest';
	END IF;`
}

var guestFunctions = []guestFunction{
	// The primary key of the key table starts with the tenant and the principal, so this reads only the keys of the guests.
	{guestKeysFunction, "p_tenant text, p_guests text[]", "text, _text", "TABLE (o_principal text, o_key text)", "TABLE(o_principal text, o_key text)", `
BEGIN` + guestCheck(guestKeysFunction) + `
	RETURN QUERY SELECT k.principal_id, k.key::text FROM {schema}.idempotency_keys AS k
		WHERE k.tenant_id = p_tenant AND k.principal_id = ANY (p_guests) AND k.status = 'completed' AND k.expires_at > pg_catalog.now()
		ORDER BY k.principal_id, k.key;
END
`},
	{guestCloseFunction, "p_tenant text, p_guests text[], p_keys text[], p_headers bytea[], p_bodies bytea[]", "text, _text, _text, _bytea, _bytea", "bigint", "bigint", `
DECLARE
	v_closed bigint;
BEGIN` + guestCheck(guestCloseFunction) + `
	WITH closed AS (
		SELECT c.principal_id, c.key, c.headers, c.body
		FROM ROWS FROM (pg_catalog.unnest(p_guests), pg_catalog.unnest(p_keys), pg_catalog.unnest(p_headers), pg_catalog.unnest(p_bodies)) AS c (principal_id, key, headers, body)
	), entries AS (
		DELETE FROM {schema}.idempotency_rows AS r USING closed AS c
		WHERE r.tenant_id = p_tenant AND r.principal_id = c.principal_id AND r.key = c.key
	)
	UPDATE {schema}.idempotency_keys AS k SET response_code = 410, response_headers = c.headers, response_body = c.body
		FROM closed AS c WHERE k.tenant_id = p_tenant AND k.principal_id = c.principal_id AND k.key = c.key AND k.status = 'completed';
	GET DIAGNOSTICS v_closed = ROW_COUNT;
	RETURN v_closed;
END
`},
}

// guestConfig is the setting of each of the functions, as the catalog gives it.
const guestConfig = "search_path=pg_catalog, pg_temp"

// GuestAnswersMigration gives the text that the migration job of a service with guests runs as the owner role after the text
// of Migration: the functions that close the stored answers of a guest, which the runtime role may call, and the worker role
// only when removes tells that it deletes rows that can be shared. Otherwise the text takes back what an earlier release
// gave it.
func GuestAnswersMigration(schema, runtimeRole, workerRole string, removes bool) (string, error) {
	for _, name := range []string{schema, runtimeRole, workerRole} {
		if !rolePattern.MatchString(name) {
			return "", fmt.Errorf("idempotency: %q is not a name that the migration of the answers of guests accepts", name)
		}
	}
	var text strings.Builder
	for _, f := range guestFunctions {
		function := schema + "." + f.name + "(" + f.types + ")"
		text.WriteString("CREATE OR REPLACE FUNCTION " + schema + "." + f.name + "(" + f.parameters + ") RETURNS " + f.returns +
			"\nLANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $fn$" + withSchema(f.source, schema) + "$fn$;\n" +
			"REVOKE ALL ON FUNCTION " + function + " FROM PUBLIC, " + workerRole + ";\nGRANT EXECUTE ON FUNCTION " + function + " TO " + runtimeRole + ";\n")
		if removes {
			text.WriteString("GRANT EXECUTE ON FUNCTION " + function + " TO " + workerRole + ";\n")
		}
	}
	return text.String(), nil
}

// GuestAnswersManifest gives what GuestAnswersMigration makes: each function with its source, and exactly the roles that may
// run it, the runtime role and the roles removers.
func GuestAnswersManifest(schema, runtimeRole string, removers ...string) (manifest.Manifest, error) {
	for _, name := range append([]string{schema, runtimeRole}, removers...) {
		if !rolePattern.MatchString(name) {
			return manifest.Manifest{}, fmt.Errorf("idempotency: %q is not a name that the manifest of the answers of guests accepts", name)
		}
	}
	var m manifest.Manifest
	for _, f := range guestFunctions {
		m.Functions = append(m.Functions, manifest.Function{Name: schema + "." + f.name, Args: f.types, Language: "plpgsql", Source: withSchema(f.source, schema),
			SecurityDefiner: true, Config: []string{guestConfig}, Execute: append([]string{runtimeRole}, removers...), Returns: f.result})
	}
	return m, nil
}
