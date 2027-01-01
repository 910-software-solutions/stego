package idempotency

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/internal/runtimeschema"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
)

// KeySchema is the schema of the key table that a service makes with its migration job, in which Wrap and Purge
// name the table and its purge function when they get no schema, and which the service checks (ST-SUP-RP14-LC06).
const KeySchema = runtimeschema.Schema

// PurgeFunction is the name of the purge function in the schema of the key table.
const PurgeFunction = "idempotency_keys_purge"

// MaxPurgeBatch is the largest batch of one call of the purge function.
const MaxPurgeBatch = 10000

// Migration gives the DDL text that creates the key table idempotency_keys (ST-SUP-RP07-LC01) in schema,
// which must exist, for the purge role purgeRole and the runtime role runtimeRole of the service. A service applies it
// with its own migrations, as the table owner, in one transaction; it runs again with no error on a database that it
// made. The primary key (tenant_id,
// principal_id, key) scopes a key to one client, so one client's key never collides with another's. A key is at
// most 255 characters, and status is in_progress or completed. response_headers keeps the stored headers in a
// length-prefixed binary form, and response_body keeps the stored body as bytes, so a replay gives both back byte for
// byte. The index on expires_at serves Purge.
//
// The text also creates the table idempotency_rows (ST-SUP-RP07-LC14), under the same rules: for each stored answer that
// can hold a row of an entity with a pii field, one entry with the row and the key, which a delete of the row finds
// through the index on (tenant_id, resource_type, row_id) to close the answer. The purge removes the entries of a key
// with the key.
//
// The table is tenant-owned (ST-SUP-RP07-LC11, ST-STD-TXN-R01): row-level security is enabled and forced, with the
// tenant policy on the transaction-local tenant setting app.tenant, USING and WITH CHECK, so a request can neither
// see nor write a key row of another tenant. The purge spans tenants only through the SECURITY DEFINER function
// idempotency_keys_purge(timestamptz, integer) of schema, owned by purgeRole, with search_path =
// pg_catalog, pg_temp and the table named with its schema. purgeRole is the NOLOGIN role of this service alone,
// <service role prefix>_idempotency_purge, which the tenancy role migration makes with NOINHERIT; it has a policy
// for SELECT and one for DELETE and holds only those two privileges on the table, so it can change no row, also with
// app.tenant set. PUBLIC gets no EXECUTE on the function; runtimeRole gets it, from purgeRole, the owner. The function takes no cut-off later than the database's clock, so a caller cannot remove a live key, and
// refuses a limit outside 1 to MaxPurgeBatch.
//
// The text makes the function as purgeRole with SET ROLE, so the role that runs it needs membership in purgeRole
// WITH SET TRUE only (INHERIT FALSE is enough), and the session user must be able to SET ROLE back to that role. It
// gives purgeRole USAGE on the schema when it has none, and CREATE only while it makes the function, which it takes
// back in the same transaction, also when purgeRole held it before; so the role that runs it must be able to grant CREATE on the schema, as its owner
// is. It makes purgeRole when it is missing, which needs CREATEROLE. Migration refuses a schema or a role name that is
// not a lower-case SQL name of at most 63 characters, and one name for both roles. Each statement names its table with
// schema (ST-STD-TXN-R19).
func Migration(schema, purgeRole, runtimeRole string) (string, error) {
	return MigrationWithConsumers(schema, purgeRole, runtimeRole, nil)
}

// MigrationWithConsumers is Migration for a service whose consumerRoles run a consuming worker's fill in their own
// transaction, such as the worker role of a service with a consuming worker (ST-SUP-RC35-OC06): each gets SELECT,
// INSERT and UPDATE on the key table and nothing more on it, under the same tenant policy as every role (decision on
// ST-SUP-Q136, orchestrator under the owner's delegation, 2026-11-15), and SELECT and DELETE on idempotency_rows, so an
// update of a consuming worker that empties a pii field closes the stored answers of its row (ST-SUP-RP07-LC14); it
// writes no entry, since the stored answer of a consumed message is empty.
func MigrationWithConsumers(schema, purgeRole, runtimeRole string, consumerRoles []string) (string, error) {
	if !rolePattern.MatchString(schema) {
		return "", fmt.Errorf("idempotency: %q is not a schema name the migration accepts", schema)
	}
	for _, role := range append([]string{purgeRole, runtimeRole}, consumerRoles...) {
		if !rolePattern.MatchString(role) {
			return "", fmt.Errorf("idempotency: %q is not a role name the migration accepts", role)
		}
	}
	if purgeRole == runtimeRole || slices.Contains(consumerRoles, purgeRole) {
		return "", fmt.Errorf("idempotency: the purge role must be a role apart from the runtime role and the consumer roles")
	}
	text := strings.NewReplacer("{{schema}}", schema, "{{purge}}", purgeRole, "{{runtime}}", runtimeRole).Replace(migration + rowsMigration + attemptsMigration)
	for _, role := range consumerRoles {
		text += "\nGRANT SELECT, INSERT, UPDATE ON " + schema + ".idempotency_keys TO " + role + ";\nGRANT SELECT, DELETE ON " + schema + ".idempotency_rows TO " + role + ";\n"
	}
	return text, nil
}

// Manifest gives what the code of the key table needs of the database that Migration makes in schema for the same
// roles (ST-SUP-RP07-LC12, ST-SUP-RP15-LC01): the table idempotency_keys with its columns, its checks and its primary
// key, row-level security with the tenant policy for every role and the two purge policies for purgeRole only, and
// exactly these grants of the table: SELECT and DELETE to purgeRole, and SELECT, INSERT and UPDATE to runtimeRole,
// which the grants of the runtime role give it; and the purge function, SECURITY DEFINER with its fixed search path,
// owned by purgeRole, with EXECUTE for runtimeRole only; purgeRole owns no other object, and CREATE on schema goes
// to no role but its owner and the owner of the manifest. schema is a lower-case SQL name that needs no quotes, such as
// stego. Manifest refuses the roles that Migration refuses.
func Manifest(schema, purgeRole, runtimeRole string) (manifest.Manifest, error) {
	return ManifestWithConsumers(schema, purgeRole, runtimeRole, nil)
}

// ManifestWithConsumers is Manifest for the database that MigrationWithConsumers makes: the consumer roles get
// SELECT, INSERT and UPDATE on the key table and SELECT and DELETE on idempotency_rows too.
func ManifestWithConsumers(schema, purgeRole, runtimeRole string, consumerRoles []string) (manifest.Manifest, error) {
	if !rolePattern.MatchString(schema) {
		return manifest.Manifest{}, fmt.Errorf("idempotency: %q is not a schema name the manifest accepts", schema)
	}
	text, err := MigrationWithConsumers(schema, purgeRole, runtimeRole, consumerRoles)
	if err != nil {
		return manifest.Manifest{}, err
	}
	_, rest, found := strings.Cut(text, "AS $fn$")
	source, _, closed := strings.Cut(rest, "$fn$")
	if !found || !closed {
		return manifest.Manifest{}, fmt.Errorf("idempotency: the migration has no function %s", PurgeFunction)
	}
	columns := []manifest.Column{
		{Name: "tenant_id", Type: "text", NotNull: true}, {Name: "principal_id", Type: "text", NotNull: true},
		{Name: "key", Type: "character varying(255)", NotNull: true}, {Name: "fingerprint", Type: "text", NotNull: true},
		{Name: "status", Type: "text", NotNull: true}, {Name: "response_code", Type: "integer"},
		{Name: "response_headers", Type: "bytea"}, {Name: "response_body", Type: "bytea"},
		{Name: "locked_at", Type: "timestamp with time zone", NotNull: true}, {Name: "expires_at", Type: "timestamp with time zone", NotNull: true},
	}
	constraints := []manifest.Constraint{
		{Name: "idempotency_keys_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, principal_id, key)"},
		{Name: "idempotency_keys_status_check", Kind: manifest.KindCheck, Definition: "CHECK ((status = ANY (ARRAY['in_progress'::text, 'completed'::text])))"},
		{Name: "idempotency_keys_check", Kind: manifest.KindCheck, Definition: "CHECK (((status <> 'completed'::text) OR (response_code IS NOT NULL)))"},
	}
	wall := "(tenant_id = current_setting('app.tenant'::text, true))"
	policies := []manifest.Policy{
		{Name: "idempotency_keys_tenant", Command: catalogfirst.EveryCommand, Using: wall, WithCheck: wall},
		{Name: "idempotency_keys_purge_select", Command: "r", Using: "true", Roles: []string{purgeRole}},
		{Name: "idempotency_keys_purge_delete", Command: "d", Using: "true", Roles: []string{purgeRole}},
	}
	grants := []manifest.Grant{
		{Role: purgeRole, Privileges: []string{"SELECT", "DELETE"}},
		{Role: runtimeRole, Privileges: []string{"SELECT", "INSERT", "UPDATE"}},
	}
	for _, role := range consumerRoles {
		grants = append(grants, manifest.Grant{Role: role, Privileges: []string{"SELECT", "INSERT", "UPDATE"}})
	}
	return manifest.Manifest{
		Tables: []manifest.Table{{Schema: schema, Name: "idempotency_keys", Columns: columns, Constraints: constraints,
			// The lookup index of the purge: a start without it alerts and starts (decision on ST-SUP-Q123 (b)).
			Indexes: []manifest.Index{{Name: "idempotency_keys_pkey", Columns: []string{"tenant_id", "principal_id", "key"}},
				{Name: "idempotency_keys_expires_at", Columns: []string{"expires_at"}, Lookup: true}},
			RowSecurity: true, Policies: policies, CheckGrants: true, Grants: grants},
			rowsTable(schema, purgeRole, runtimeRole, consumerRoles, wall), attemptsTable(schema, runtimeRole, wall)},
		Functions: []manifest.Function{{Name: schema + "." + PurgeFunction, Args: "timestamptz, integer", Language: "plpgsql",
			Source: source, SecurityDefiner: true, Config: []string{"search_path=pg_catalog, pg_temp"},
			Owner: purgeRole, Execute: []string{runtimeRole}, Returns: "bigint"}},
		// The purge function spans tenants with the rights of its owner, so the purge role owns nothing else. The
		// schema holds the tables of other packages too, so only its CREATE is checked: no other role can make an
		// overload of the function.
		Schemas:  []manifest.Schema{{Name: schema, Shared: true}},
		Confined: []string{purgeRole},
	}, nil
}

// AttemptsTable is the table of the counts of the checks of each compare-only field with a limit of wrong attempts
// and each row, which the migration of the key table makes beside it, and which the command runtime charges before
// each check (ST-SUP-RP10-LC54, security review of PR #451, H1).
const AttemptsTable = "attempt_counts"

// attemptsMigration makes the table of the counts: the tenant, the counter as <entity>.<field>, the row ID, the
// checks since the last reset, the time of the last charge, charged_at, on the clock of the database, from which a
// count decays (decision ST-SUP-Q205 (c)), and the failures since the last match or new value, which never decay
// (decision ST-SUP-Q207 (a)), under row-level security with the tenant policy, with SELECT, INSERT, UPDATE and DELETE
// for the runtime role only. Each object is read in the catalog first, so a run that changes nothing takes no lock
// that conflicts with a request of the running release.
var attemptsMigration = func() string {
	const table = "'{{schema}}.attempt_counts'"
	return `
CREATE TABLE IF NOT EXISTS {{schema}}.attempt_counts (
	tenant_id text NOT NULL,
	counter text NOT NULL,
	row_id text NOT NULL,
	checks integer NOT NULL CHECK (checks >= 0),
	charged_at timestamp with time zone,
	failures integer,
	PRIMARY KEY (tenant_id, counter, row_id)
);
` + catalogfirst.Unless(catalogfirst.Column(table, "charged_at"), `ALTER TABLE {{schema}}.attempt_counts ADD COLUMN IF NOT EXISTS charged_at timestamp with time zone;`) +
		catalogfirst.Unless(catalogfirst.Column(table, "failures"), `ALTER TABLE {{schema}}.attempt_counts ADD COLUMN IF NOT EXISTS failures integer;`) +
		catalogfirst.Unless(catalogfirst.RowSecurity(table), `ALTER TABLE {{schema}}.attempt_counts ENABLE ROW LEVEL SECURITY;
ALTER TABLE {{schema}}.attempt_counts FORCE ROW LEVEL SECURITY;`) +
		catalogfirst.Unless(catalogfirst.Policy{Relation: table, Name: "attempt_counts_tenant", Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm}.Holds(),
			`DROP POLICY IF EXISTS attempt_counts_tenant ON {{schema}}.attempt_counts;
CREATE POLICY attempt_counts_tenant ON {{schema}}.attempt_counts
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));`) + `
GRANT SELECT, INSERT, UPDATE, DELETE ON {{schema}}.attempt_counts TO {{runtime}};
`
}()

// attemptsTable is the manifest of the table of the counts in schema: its columns, its keys, the tenant policy and the
// grants of the runtime role, exactly.
func attemptsTable(schema, runtimeRole, wall string) manifest.Table {
	return manifest.Table{Schema: schema, Name: AttemptsTable,
		Columns: []manifest.Column{{Name: "tenant_id", Type: "text", NotNull: true}, {Name: "counter", Type: "text", NotNull: true},
			{Name: "row_id", Type: "text", NotNull: true}, {Name: "checks", Type: "integer", NotNull: true},
			// The time of the last charge: nullable with no default, so the manifest of a release before the decay,
			// which does not list it, still holds the table, and its charges leave it NULL (decision ST-SUP-Q205 (c)).
			{Name: "charged_at", Type: "timestamp with time zone"},
			// The failures since the last match or new value, which never decay (decision ST-SUP-Q207 (a)):
			// nullable with no default and no CHECK, as charged_at, so the manifest of a release before still holds
			// the table.
			{Name: "failures", Type: "integer"}},
		Constraints: []manifest.Constraint{
			{Name: "attempt_counts_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (tenant_id, counter, row_id)"},
			{Name: "attempt_counts_checks_check", Kind: manifest.KindCheck, Definition: "CHECK ((checks >= 0))"},
		},
		Indexes:     []manifest.Index{{Name: "attempt_counts_pkey", Columns: []string{"tenant_id", "counter", "row_id"}}},
		RowSecurity: true,
		Policies:    []manifest.Policy{{Name: "attempt_counts_tenant", Command: catalogfirst.EveryCommand, Using: wall, WithCheck: wall}},
		CheckGrants: true,
		Grants:      []manifest.Grant{{Role: runtimeRole, Privileges: []string{"SELECT", "INSERT", "UPDATE", "DELETE"}}},
	}
}

// rolePattern is a lower-case SQL name of at most 63 characters, which needs no quotes.
var rolePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// keyObjects are the row-level security and the three policies of the key table, each read in the catalog first, so
// a run of the migration job that changes nothing takes no lock on the table that conflicts with a request of the
// running release; a missing or changed policy is made again.
var keyObjects = func() string {
	const keys = "'{{schema}}.idempotency_keys'"
	policy := func(p catalogfirst.Policy, create string) string {
		p.Relation = keys
		return catalogfirst.Unless(p.Holds(), "DROP POLICY IF EXISTS "+p.Name+" ON {{schema}}.idempotency_keys;\n"+create)
	}
	purge := []string{"'{{purge}}'"}
	return catalogfirst.Unless(catalogfirst.RowSecurity(keys), `ALTER TABLE {{schema}}.idempotency_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE {{schema}}.idempotency_keys FORCE ROW LEVEL SECURITY;`) +
		policy(catalogfirst.Policy{Name: "idempotency_keys_tenant", Command: catalogfirst.EveryCommand, Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm},
			`CREATE POLICY idempotency_keys_tenant ON {{schema}}.idempotency_keys
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));`) +
		policy(catalogfirst.Policy{Name: "idempotency_keys_purge_select", Command: "r", Roles: purge, Using: catalogfirst.TrueForm},
			`CREATE POLICY idempotency_keys_purge_select ON {{schema}}.idempotency_keys FOR SELECT TO {{purge}} USING (true);`) +
		policy(catalogfirst.Policy{Name: "idempotency_keys_purge_delete", Command: "d", Roles: purge, Using: catalogfirst.TrueForm},
			`CREATE POLICY idempotency_keys_purge_delete ON {{schema}}.idempotency_keys FOR DELETE TO {{purge}} USING (true);`)
}()

var migration = `CREATE TABLE IF NOT EXISTS {{schema}}.idempotency_keys (
	tenant_id text NOT NULL,
	principal_id text NOT NULL,
	key varchar(255) NOT NULL,
	fingerprint text NOT NULL,
	status text NOT NULL CHECK (status IN ('in_progress', 'completed')),
	response_code integer,
	response_headers bytea,
	response_body bytea,
	locked_at timestamptz NOT NULL,
	expires_at timestamptz NOT NULL,
	PRIMARY KEY (tenant_id, principal_id, key),
	CHECK (status <> 'completed' OR response_code IS NOT NULL)
);
` + catalogfirst.Unless(catalogfirst.Exists("'{{schema}}.idempotency_keys_expires_at'"),
	"CREATE INDEX IF NOT EXISTS idempotency_keys_expires_at ON {{schema}}.idempotency_keys (expires_at);") + `

DO $do$ BEGIN
	-- Only a role with CREATEROLE can run CREATE ROLE, so the text creates the role only when it is missing; the
	-- tenancy role migration makes it. A run at the same time that creates it first is not an error.
	IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = '{{purge}}') THEN
		CREATE ROLE {{purge}} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
	END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $do$;

` + keyObjects + `REVOKE ALL ON {{schema}}.idempotency_keys FROM {{purge}};
GRANT SELECT, DELETE ON {{schema}}.idempotency_keys TO {{purge}};

-- The purge role makes the function itself, so the role that runs the text needs only SET on it. CREATE on the
-- schema is given for that alone and taken back below, in the same transaction.
DO $do$
DECLARE
	v_role text := current_user;
BEGIN
	IF NOT pg_catalog.has_schema_privilege('{{purge}}', '{{schema}}', 'USAGE') THEN
		GRANT USAGE ON SCHEMA {{schema}} TO {{purge}};
	END IF;
	IF NOT pg_catalog.has_schema_privilege('{{purge}}', '{{schema}}', 'CREATE') THEN
		GRANT CREATE ON SCHEMA {{schema}} TO {{purge}};
	END IF;
	SET ROLE {{purge}};
	CREATE OR REPLACE FUNCTION {{schema}}.idempotency_keys_purge(p_now timestamptz, p_limit integer)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_clock timestamptz := pg_catalog.clock_timestamp();
	v_now timestamptz := LEAST(COALESCE(p_now, v_clock), v_clock);
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
		RAISE EXCEPTION 'idempotency: the purge limit is 1 to 10000';
	END IF;
	WITH gone AS (
		DELETE FROM {{schema}}.idempotency_keys WHERE (tenant_id, principal_id, key) IN (
			SELECT k.tenant_id, k.principal_id, k.key FROM {{schema}}.idempotency_keys AS k
			WHERE k.expires_at <= v_now
			ORDER BY k.expires_at
			LIMIT p_limit)
		RETURNING tenant_id, principal_id, key
	), entries AS (
		DELETE FROM {{schema}}.idempotency_rows AS r USING gone AS g
		WHERE r.tenant_id = g.tenant_id AND r.principal_id = g.principal_id AND r.key = g.key
	)
	SELECT pg_catalog.count(*) INTO v_count FROM gone;
	RETURN v_count;
END
$fn$;
	REVOKE ALL ON FUNCTION {{schema}}.idempotency_keys_purge(timestamptz, integer) FROM PUBLIC;
	GRANT EXECUTE ON FUNCTION {{schema}}.idempotency_keys_purge(timestamptz, integer) TO {{runtime}};
	EXECUTE pg_catalog.format('SET ROLE %I', v_role);
	-- The purge role keeps no CREATE on the schema, also one that it held before the text ran.
	REVOKE CREATE ON SCHEMA {{schema}} FROM {{purge}};
END
$do$;
`
