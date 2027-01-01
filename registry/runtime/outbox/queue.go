package outbox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/910-software-solutions/stego/registry/runtime/internal/catalogfirst"
	"github.com/910-software-solutions/stego/registry/runtime/manifest"
	"github.com/910-software-solutions/stego/registry/runtime/tenant"
)

// The limits of the queue (ST-SUP-RP01-LC01, ST-SUP-RP01-LC28).
const (
	// MaxPayloadBytes is the largest payload of one message of a destination that sets no limit of its own.
	MaxPayloadBytes = 64 << 10
	// MaxDestinationPayloadBytes is the largest limit that Options.PayloadLimits may set for one destination, such
	// as audit-sink (ST-SUP-RP05-LC14).
	MaxDestinationPayloadBytes = 1 << 20
	// MaxBatchSize is the most messages of one Enqueue call, and the largest limit of a claim, a list or a purge.
	MaxBatchSize = 32
	// MaxKeyBytes is the longest outgoing idempotency key, group, principal and origin, in bytes.
	MaxKeyBytes = 255
	// MaxResourceKeyBytes is the longest resource key, in bytes.
	MaxResourceKeyBytes = 256
)

// operationTimeout bounds each statement of the queue.
const operationTimeout = 5 * time.Second

// RelaySuffix ends the name of the relay role of a service: <service role prefix>_outbox_relay, such as
// shop_outbox_relay, which the tenancy role migration makes for that service alone (ST-SUP-RP01-LC19).
const RelaySuffix = "_outbox_relay"

var rolePattern = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// Migration returns the DDL text of the queue (ST-SUP-RP01-LC19). The migration job runs it as the table owner, in
// one transaction, as a simple query of several statements runs. relayRole is the NOLOGIN relay role of this
// service alone, <service role prefix>_outbox_relay, which owns the relay functions, the only code that reads and
// changes messages of more than one tenant. The text creates relayRole only when it is missing, NOLOGIN, NOSUPERUSER,
// NOBYPASSRLS and NOINHERIT, so an owner without CREATEROLE can run it again once the tenancy role migration made
// it, and makes the relay functions under SET LOCAL ROLE relayRole, so they belong to it and a later run replaces them.
// The owner therefore needs membership in relayRole WITH SET TRUE; INHERIT FALSE is enough, and the tenancy role
// migration grants it so, so the owner does not hold the relay role's rights on the messages of every tenant.
// Without SET the text stops, before it makes the table, with an error that names that grant, and its transaction
// changes nothing. relayRole gets CREATE on the schema stego_outbox only while the functions are made; the same text
// revokes it and returns to the role that ran the text, with SET LOCAL ROLE, so a migration login with SET
// membership only in the owner runs it, and the role of the session is the same after the transaction. It gets no CREATE on any other schema.
//
// The table stego_outbox.messages holds the dispatch state, the attempt and conflict counts (ST-SUP-RC18-OC29), the
// tenant (ST-SUP-RC18-OC28), the outgoing idempotency key (ST-SUP-RP01-LC10), the group of the state hook
// (ST-SUP-RP01-LC25), the must_land flag and a short failure code, never an error text (ST-SUP-RP01-LC06).
// Row-level security is enabled and forced. runtimeRole, the request-path role, and workerRole, the role that the
// worker mode connects as, each have the tenant policy on the transaction-local tenant setting, USING and WITH
// CHECK, and SELECT, INSERT and UPDATE under it: Enqueue, Resolve and DeadLetters run in a transaction of one
// tenant. relayRole has a policy for SELECT, UPDATE and DELETE and none for INSERT, and owns the SECURITY DEFINER
// functions that span tenants: claim, move, release, purge_parked, purge_done, blocked, oldest, backlog and failed. Each has
// search_path = pg_catalog, pg_temp, names every object with its schema, checks its arguments and changes no
// setting. Only workerRole gets EXECUTE on them; runtimeRole and PUBLIC get none, so a request path can never claim,
// move or purge a message, nor pass a clock time of its own to a relay function. Migration refuses a role name that
// is not a lower-case SQL name of at most 63 characters, a relay role whose name does not end with RelaySuffix, and
// one name for two of the roles.
func Migration(relayRole, runtimeRole, workerRole string) (string, error) {
	for _, role := range []string{relayRole, runtimeRole, workerRole} {
		if !rolePattern.MatchString(role) {
			return "", fmt.Errorf("outbox: %q is not a role name the migration accepts", role)
		}
	}
	if !strings.HasSuffix(relayRole, RelaySuffix) || relayRole == RelaySuffix[1:] {
		return "", fmt.Errorf("outbox: the relay role %q is not a <service role prefix>%s role", relayRole, RelaySuffix)
	}
	if runtimeRole == workerRole || relayRole == runtimeRole || relayRole == workerRole {
		return "", errors.New("outbox: the relay, runtime and worker roles must be three roles")
	}
	return strings.NewReplacer("{{relay}}", `"`+relayRole+`"`, "{{relay_text}}", "'"+relayRole+"'",
		"{{runtime}}", `"`+runtimeRole+`"`, "{{worker}}", `"`+workerRole+`"`).Replace(migrationHead + destinationsTable + queueObjects + migrationTail), nil
}

// Manifest gives what the code of the outbox needs of the database that Migration makes for the same roles
// (ST-SUP-RP15-LC01, ST-SUP-RC01-OC12): the table stego_outbox.messages with its columns, its checks, its unique keys,
// row-level security and its four policies, each on its own roles, the exact grants of the table and its columns to
// the runtime, worker and relay roles, the table stego_outbox.destinations, and the relay functions, each SECURITY
// DEFINER with its fixed search path, owned by the relay role, with EXECUTE for the worker role and, for resolve and
// empty_private, the runtime role.
func Manifest(relayRole, runtimeRole, workerRole string) (manifest.Manifest, error) {
	text, err := Migration(relayRole, runtimeRole, workerRole)
	if err != nil {
		return manifest.Manifest{}, err
	}
	notNull := func(names ...string) []manifest.Column {
		var columns []manifest.Column
		for i := 0; i < len(names); i += 2 {
			columns = append(columns, manifest.Column{Name: names[i], Type: names[i+1], NotNull: true})
		}
		return columns
	}
	columns := notNull("id", "uuid", "sequence", "bigint", "tenant_id", "text", "destination", "text", "resource_key", "text",
		"kind", "text", "payload", "bytea", "outgoing_key", "text", "group_id", "text", "principal", "text", "origin", "text",
		"state", "text", "created_at", "timestamp with time zone", "available_at", "timestamp with time zone",
		"attempts", "bigint", "conflicts", "bigint", "lookups", "bigint", "must_land", "boolean", "idempotent", "boolean",
		"private", "boolean", "row_deleted", "boolean", "yields", "boolean", "failure_code", "text")
	for _, c := range [][2]string{{"lease_token", "uuid"}, {"lease_until", "timestamp with time zone"}, {"last_token", "uuid"},
		{"dispatched_at", "timestamp with time zone"}, {"parked_from", "text"}, {"parked_at", "timestamp with time zone"},
		{"done_at", "timestamp with time zone"}, {"resolved_by", "text"}, {"resolved_at", "timestamp with time zone"}, {"resolution", "text"},
		// The source position of a message of the Kafka inbox and its place (ST-SUP-RP01-LC03, ST-SUP-RP01-LC35).
		{"source_partition", "integer"}, {"source_offset", "bigint"}, {"place", "bigint"},
		// The cause class of a park (ST-SUP-RP01-LC16).
		{"park_cause", "text"}} {
		columns = append(columns, manifest.Column{Name: c[0], Type: c[1]})
	}
	// The defaults of the migration; an enqueue leaves these columns out.
	defaults := map[string]string{"group_id": "''::text", "principal": "''::text", "origin": "''::text", "state": "'pending'::text",
		"attempts": "0", "conflicts": "0", "lookups": "0", "must_land": "false", "idempotent": "false", "private": "false", "row_deleted": "false", "yields": "false", "failure_code": "''::text"}
	for i := range columns {
		columns[i].Default = defaults[columns[i].Name]
	}
	// The sequence of the messages orders the delivery of each key (ST-SUP-RP01-LC03), so it is the identity that
	// the migration makes, GENERATED ALWAYS, counting up by 1.
	for i := range columns {
		if columns[i].Name == "sequence" {
			columns[i].Identity = "a"
		}
	}
	check := func(name, definition string) manifest.Constraint {
		return manifest.Constraint{Name: name, Kind: manifest.KindCheck, Definition: definition}
	}
	states := "ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text, 'done'::text, 'parked'::text, 'discarded'::text]"
	constraints := []manifest.Constraint{
		{Name: "messages_pkey", Kind: manifest.KindPrimaryKey, Definition: "PRIMARY KEY (id)"},
		{Name: "messages_sequence_key", Kind: manifest.KindUnique, Definition: "UNIQUE (sequence)"},
		check("messages_attempts_check", "CHECK ((attempts >= 0))"),
		check("messages_check", "CHECK (((lease_token IS NULL) = (lease_until IS NULL)))"),
		check("messages_check1", "CHECK (((state = 'parked'::text) = (parked_from IS NOT NULL)))"),
		check("messages_conflicts_check", "CHECK ((conflicts >= 0))"),
		check("messages_destination_check", "CHECK ((destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text))"),
		check("messages_failure_code_check", "CHECK ((octet_length(failure_code) <= 128))"),
		check("messages_group_id_check", "CHECK ((octet_length(group_id) <= 255))"),
		check("messages_kind_check", "CHECK ((kind ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text))"),
		check("messages_lookups_check", "CHECK ((lookups >= 0))"),
		check("messages_origin_check", "CHECK ((octet_length(origin) <= 255))"),
		check("messages_outgoing_key_check", "CHECK (((octet_length(outgoing_key) >= 1) AND (octet_length(outgoing_key) <= 255)))"),
		check("messages_park_cause_check", "CHECK ((park_cause = ANY (ARRAY['refused'::text, 'not_understood'::text, 'attempts_exhausted'::text, 'lookups_exhausted'::text, 'outcome_unknown'::text, 'tenant_not_active'::text])))"),
		check("messages_parked_from_check", "CHECK ((parked_from = ANY (ARRAY['dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text])))"),
		check("messages_payload_check", "CHECK (((octet_length(payload) >= 1) AND (octet_length(payload) <= 1048576)))"),
		check("messages_principal_check", "CHECK ((octet_length(principal) <= 255))"),
		check("messages_resolution_check", "CHECK ((resolution = ANY (ARRAY['acted'::text, 'not_acted'::text, 'discarded'::text])))"),
		check("messages_resolved_by_check", "CHECK ((octet_length(resolved_by) <= 255))"),
		// The source position of a message of the Kafka inbox, and its place (ST-SUP-RP01-LC03, ST-SUP-RP01-LC35).
		check("messages_source_check", "CHECK ((((source_partition IS NULL) = (source_offset IS NULL)) AND (source_partition >= 0) AND (source_offset >= 0) AND ((place IS NULL) OR (source_offset IS NOT NULL)) AND (place >= 1)))"),
		check("messages_resource_key_check", "CHECK (((octet_length(resource_key) >= 1) AND (octet_length(resource_key) <= 256)))"),
		check("messages_state_check", "CHECK ((state = ANY ("+states+")))"),
		check("messages_tenant_id_check", "CHECK (((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255)))"),
	}
	wall := "(tenant_id = current_setting('app.tenant'::text, true))"
	policies := []manifest.Policy{
		{Name: "messages_tenant", Command: catalogfirst.EveryCommand, Using: wall, WithCheck: wall, Roles: []string{runtimeRole, workerRole}},
		{Name: "messages_relay_select", Command: "r", Using: "true", Roles: []string{relayRole}},
		{Name: "messages_relay_update", Command: "w", Using: "true", WithCheck: "true", Roles: []string{relayRole}},
		{Name: "messages_relay_delete", Command: "d", Using: "true", Roles: []string{relayRole}},
	}
	// The columns that an enqueue writes; the rest are the relay's.
	inserted := []string{"id", "tenant_id", "destination", "resource_key", "kind", "payload", "outgoing_key", "group_id", "principal",
		"origin", "created_at", "available_at", "must_land", "idempotent", "private", "yields"}
	// Only the worker role, which the Kafka inbox writes on, inserts the source position and the place (security review
	// of PR #457, L1).
	workerInserted := append(append([]string{}, inserted...), "source_partition", "source_offset", "place")
	grants := []manifest.Grant{
		{Role: runtimeRole, Privileges: []string{"SELECT"}}, {Role: workerRole, Privileges: []string{"SELECT"}},
		{Role: runtimeRole, Privileges: []string{"INSERT"}, Columns: inserted}, {Role: workerRole, Privileges: []string{"INSERT"}, Columns: workerInserted},
		{Role: relayRole, Privileges: []string{"SELECT", "UPDATE", "DELETE"}},
	}
	var functions []manifest.Function
	for _, signature := range relayFunctions {
		name, args, _ := strings.Cut(strings.TrimSuffix(signature, ")"), "(")
		head, body, found := functionText(text, name, strings.Count(args, ",")+1)
		source, _, closed := strings.Cut(body, "$fn$")
		if !found || !closed {
			return manifest.Manifest{}, fmt.Errorf("outbox: the migration has no function %s", name)
		}
		language := "plpgsql"
		if strings.Contains(head, "LANGUAGE sql") {
			language = "sql"
		}
		volatility := "v"
		if language == "sql" {
			volatility = "s"
		}
		execute := []string{workerRole}
		if name == "stego_outbox.resolve" || name == "stego_outbox.empty_private" || name == "stego_outbox.failed" {
			execute = append(execute, runtimeRole)
		}
		functions = append(functions, manifest.Function{Name: name, Args: args, Language: language, Source: source, SecurityDefiner: true,
			Config: []string{"search_path=pg_catalog, pg_temp"}, Owner: relayRole, Execute: execute,
			Returns: relayResults[name], Volatility: volatility})
	}
	return manifest.Manifest{Functions: functions, Tables: []manifest.Table{{Schema: "stego_outbox", Name: "messages", Columns: columns,
		Constraints: constraints, Indexes: []manifest.Index{{Name: "messages_pkey", Columns: []string{"id"}}, {Name: "messages_sequence_key", Columns: []string{"sequence"}},
			// The partial lookup indexes of the relay: on a table with row-level security, each index with a predicate
			// is the manifest's.
			{Name: "messages_open_order", Columns: []string{"tenant_id", "destination", "resource_key", "sequence"}, Lookup: true,
				Predicate: "(state <> ALL (ARRAY['done'::text, 'discarded'::text]))"},
			{Name: "messages_open_place", Columns: []string{"tenant_id", "destination", "resource_key"}, Lookup: true,
				Predicate: "((state <> ALL (ARRAY['done'::text, 'discarded'::text])) AND (place IS NOT NULL))"},
			{Name: "messages_open_private", Columns: []string{"tenant_id", "resource_key"}, Lookup: true,
				Predicate: "(private AND (state <> ALL (ARRAY['done'::text, 'discarded'::text])))"},
			{Name: "messages_due", Columns: []string{"available_at", "sequence"}, Lookup: true,
				Predicate: "(state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text]))"},
			{Name: "messages_done", Columns: []string{"done_at"}, Lookup: true, Predicate: "(state = 'done'::text)"},
			{Name: "messages_destination_due", Columns: []string{"destination", "sequence"}, Lookup: true,
				Predicate: "(state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text]))"},
			{Name: "messages_destination_ahead", Columns: []string{"destination", "sequence"}, Lookup: true,
				Predicate: "((NOT yields) AND (state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text])))"}},
		RowSecurity: true, Policies: policies, CheckGrants: true, Grants: grants}, destinationsManifest(relayRole, workerRole)},
		// The schema is the outbox's whole, so no other function, such as an overload of a relay function, is in it; and
		// the relay role owns the relay functions only, since each SECURITY DEFINER function of it spans tenants.
		Schemas:  []manifest.Schema{{Name: "stego_outbox", Usage: []string{runtimeRole, workerRole, relayRole}}},
		Confined: []string{relayRole}}, nil
}

// functionText finds the CREATE OR REPLACE FUNCTION of name with arguments parameters in the migration text, since
// move has two overloads (ST-SUP-RP01-LC16), and gives its head before "AS $fn$" and the text after it.
func functionText(text, name string, arguments int) (string, string, bool) {
	for rest := text; ; {
		_, after, found := strings.Cut(rest, "CREATE OR REPLACE FUNCTION "+name+"(")
		if !found {
			return "", "", false
		}
		rest = after
		head, body, opened := strings.Cut(after, "AS $fn$")
		parameters, _, closed := strings.Cut(head, ")")
		if opened && closed && strings.Count(parameters, ",")+1 == arguments {
			return head, body, true
		}
	}
}

// relayResults are the results of the relay functions, as pg_get_function_result gives them.
var relayResults = map[string]string{
	"stego_outbox.claim": "TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, " +
		"r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, " +
		"r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone)",
	"stego_outbox.claim_destination": "TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, " +
		"r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, " +
		"r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone, r_failure_code text)",
	"stego_outbox.claim_ahead": "TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, " +
		"r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, " +
		"r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone, r_failure_code text)",
	"stego_outbox.move":          "TABLE(r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint, r_lookups bigint)",
	"stego_outbox.release":       "bigint",
	"stego_outbox.purge_parked":  "bigint",
	"stego_outbox.purge_done":    "bigint",
	"stego_outbox.expire_leases": "bigint",
	"stego_outbox.blocked": "TABLE(r_tenant text, r_destination text, r_resource_key text, r_state text, r_attempts bigint, " +
		"r_failure_code text, r_available_at timestamp with time zone, r_created_at timestamp with time zone)",
	"stego_outbox.oldest": "TABLE(r_destination text, r_age double precision)",
	"stego_outbox.backlog": "TABLE(r_destination text, r_worker text, r_state text, r_waiting bigint, r_failed bigint, " +
		"r_retired bigint, r_age double precision)",
	"stego_outbox.failed":          "TABLE(r_failed bigint, r_last timestamp with time zone)",
	"stego_outbox.resolve":         "TABLE(o_resolved_at timestamp with time zone, o_age_seconds double precision)",
	"stego_outbox.free_successors": "TABLE(r_id uuid, r_group text)",
	"stego_outbox.empty_private":   "bigint",
}

// The relay functions, by their signature, for the grants and the checks.
var relayFunctions = []string{
	"stego_outbox.claim(timestamptz, integer, uuid, bigint)",
	"stego_outbox.claim_destination(timestamptz, integer, uuid, bigint, text)",
	"stego_outbox.claim_ahead(timestamptz, integer, uuid, bigint, text)",
	"stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint, text)",
	"stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint)",
	"stego_outbox.release(timestamptz, uuid, uuid, bigint, text)",
	"stego_outbox.purge_parked(timestamptz, integer, bigint, jsonb)",
	"stego_outbox.purge_done(timestamptz, integer, bigint)",
	"stego_outbox.expire_leases(timestamptz)",
	"stego_outbox.blocked(timestamptz, integer)",
	"stego_outbox.oldest(timestamptz)",
	"stego_outbox.backlog(timestamptz, jsonb)",
	"stego_outbox.failed(text, jsonb)",
	"stego_outbox.resolve(timestamptz, uuid, text, text, text)",
	"stego_outbox.free_successors(timestamptz, uuid, text)",
	"stego_outbox.empty_private(text)",
}

const migrationHead = `CREATE SCHEMA IF NOT EXISTS stego_outbox;

DO $do$ BEGIN
	-- Only a role with CREATEROLE can run CREATE ROLE, even for a role that exists, so the text creates the role
	-- only when it is missing; the tenancy role migration makes it. A run at the same time that creates it first is
	-- not an error.
	IF NOT EXISTS (SELECT FROM pg_catalog.pg_roles WHERE rolname = {{relay_text}}) THEN
		CREATE ROLE {{relay}} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
	END IF;
EXCEPTION WHEN duplicate_object OR unique_violation THEN NULL;
END $do$;

DO $do$ BEGIN
	-- The owner makes the relay functions as the relay role, so it needs SET membership in it; it needs no INHERIT.
	IF NOT pg_catalog.pg_has_role(CURRENT_USER, {{relay_text}}, 'SET') THEN
		RAISE EXCEPTION 'outbox: the migration role % needs membership in % WITH SET TRUE', CURRENT_USER, {{relay_text}}
			USING HINT = 'GRANT ' || pg_catalog.quote_ident({{relay_text}}) || ' TO ' || pg_catalog.quote_ident(CURRENT_USER) || ' WITH SET TRUE, INHERIT FALSE';
	END IF;
END $do$;

DO $do$ BEGIN
	-- Before v0.31.0 the relay functions belonged to the shared role stego_outbox_relay. This release has no upgrade
	-- path from it (ST-SUP-Q121 (b)): the text refuses such a queue with the remedy, before it makes anything, instead
	-- of failing on a function that it may not replace.
	IF {{relay_text}} <> 'stego_outbox_relay' AND EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p
		JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace JOIN pg_catalog.pg_roles AS r ON r.oid = p.proowner
		WHERE n.nspname = 'stego_outbox' AND r.rolname = 'stego_outbox_relay') THEN
		RAISE EXCEPTION 'outbox: the relay functions of stego_outbox belong to the shared role stego_outbox_relay of a runtime before v0.31.0, and this release has no upgrade path from it; as a superuser, run DROP OWNED BY stego_outbox_relay and DROP ROLE stego_outbox_relay in this database, then run the migration job again'
			USING ERRCODE = 'object_not_in_prerequisite_state';
	END IF;
END $do$;

CREATE TABLE IF NOT EXISTS stego_outbox.messages (
	id uuid PRIMARY KEY,
	sequence bigint GENERATED ALWAYS AS IDENTITY UNIQUE NOT NULL,
	tenant_id text NOT NULL CHECK (octet_length(tenant_id) BETWEEN 1 AND 255),
	destination text NOT NULL CHECK (destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
	resource_key text NOT NULL CHECK (octet_length(resource_key) BETWEEN 1 AND 256),
	kind text NOT NULL CHECK (kind ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'),
	payload bytea NOT NULL CONSTRAINT messages_payload_check CHECK (octet_length(payload) >= 1 AND octet_length(payload) <= 1048576),
	outgoing_key text NOT NULL CHECK (octet_length(outgoing_key) BETWEEN 1 AND 255),
	group_id text NOT NULL DEFAULT '' CHECK (octet_length(group_id) <= 255),
	principal text NOT NULL DEFAULT '' CHECK (octet_length(principal) <= 255),
	origin text NOT NULL DEFAULT '' CHECK (octet_length(origin) <= 255),
	state text NOT NULL DEFAULT 'pending' CHECK (state IN
		('pending', 'dispatching', 'outcome_unknown', 'reconciling', 'done', 'parked', 'discarded')),
	created_at timestamptz NOT NULL,
	available_at timestamptz NOT NULL,
	attempts bigint NOT NULL DEFAULT 0 CHECK (attempts >= 0),
	conflicts bigint NOT NULL DEFAULT 0 CHECK (conflicts >= 0),
	lookups bigint NOT NULL DEFAULT 0 CHECK (lookups >= 0),
	lease_token uuid,
	lease_until timestamptz,
	last_token uuid,
	must_land boolean NOT NULL DEFAULT false,
	idempotent boolean NOT NULL DEFAULT false,
	private boolean NOT NULL DEFAULT false,
	row_deleted boolean NOT NULL DEFAULT false,
	yields boolean NOT NULL DEFAULT false,
	dispatched_at timestamptz,
	failure_code text NOT NULL DEFAULT '' CHECK (octet_length(failure_code) <= 128),
	parked_from text CHECK (parked_from IN ('dispatching', 'outcome_unknown', 'reconciling')),
	parked_at timestamptz,
	park_cause text CONSTRAINT messages_park_cause_check CHECK (park_cause IN ('refused', 'not_understood', 'attempts_exhausted',
		'lookups_exhausted', 'outcome_unknown', 'tenant_not_active')),
	done_at timestamptz,
	resolved_by text CHECK (octet_length(resolved_by) <= 255),
	resolved_at timestamptz,
	resolution text CHECK (resolution IN ('acted', 'not_acted', 'discarded')),
	source_partition integer,
	source_offset bigint,
	place bigint,
	CHECK ((lease_token IS NULL) = (lease_until IS NULL)),
	CHECK ((state = 'parked') = (parked_from IS NOT NULL)),
	CONSTRAINT messages_source_check CHECK ((source_partition IS NULL) = (source_offset IS NULL)
		AND source_partition >= 0 AND source_offset >= 0 AND (place IS NULL OR source_offset IS NOT NULL) AND place >= 1)
);

-- A queue of an earlier migration gets the source position of the Kafka inbox and the place of a record that comes
-- again (ST-SUP-RP01-LC03, ST-SUP-RP01-LC35): three nullable columns with no default, which change no row, and their
-- check, which holds on each row that has them NULL. The catalog is read first, so a run that changes nothing takes
-- no lock on the queue.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'place' AND NOT a.attisdropped) THEN
		PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS source_partition integer,
			ADD COLUMN IF NOT EXISTS source_offset bigint, ADD COLUMN IF NOT EXISTS place bigint,
			ADD CONSTRAINT messages_source_check CHECK ((source_partition IS NULL) = (source_offset IS NULL)
				AND source_partition >= 0 AND source_offset >= 0 AND (place IS NULL OR source_offset IS NOT NULL) AND place >= 1);
	END IF;
END $do$;

-- A queue of an earlier migration gets the column idempotent. The catalog is read first, because ADD COLUMN IF NOT
-- EXISTS takes ACCESS EXCLUSIVE on the queue even when the column is there, and the job runs this text at each run.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'idempotent' AND NOT a.attisdropped) THEN
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS idempotent boolean NOT NULL DEFAULT false;
	END IF;
END $do$;

-- A queue of an earlier migration gets the column park_cause, the cause class of a park (ST-SUP-RP01-LC16): a
-- nullable column with no default, which changes no row. A message that an earlier release parked keeps it NULL, and
-- DeadLetters gives it the class of its failure code. The catalog is read first, so a run that changes nothing takes
-- no lock on the queue.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'park_cause' AND NOT a.attisdropped) THEN
		PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS park_cause text CONSTRAINT messages_park_cause_check
			CHECK (park_cause IN ('refused', 'not_understood', 'attempts_exhausted', 'lookups_exhausted', 'outcome_unknown',
				'tenant_not_active'));
	END IF;
END $do$;

-- A queue of an earlier migration gets the column private, which marks a message whose payload goes when it has no
-- more use, and the column row_deleted, which marks a private message whose row a delete removed while a worker ran its
-- attempt (ST-SUP-RP01-LC41): constant defaults, which rewrite no row. Each message that is there keeps false. The
-- catalog is read first, so a run that changes nothing takes no lock on the queue.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'row_deleted' AND NOT a.attisdropped) THEN
		PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS private boolean NOT NULL DEFAULT false,
			ADD COLUMN IF NOT EXISTS row_deleted boolean NOT NULL DEFAULT false;
	END IF;
END $do$;

-- A queue of an earlier migration gets the column yields, which marks a message that lets the others of its
-- destination pass (ST-SUP-RP01-LC43), as it got the column private.
DO $do$
BEGIN
	IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attribute AS a WHERE a.attrelid = 'stego_outbox.messages'::regclass
		AND a.attname = 'yields' AND NOT a.attisdropped) THEN
		PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
		ALTER TABLE stego_outbox.messages ADD COLUMN IF NOT EXISTS yields boolean NOT NULL DEFAULT false;
	END IF;
END $do$;

-- The payload is stored as bytea, exactly the bytes that Enqueue checked, and a destination may carry up to 1 MiB
-- (MaxDestinationPayloadBytes) of them (ST-SUP-RP01-LC28). A table of an earlier migration with a jsonb payload
-- column is changed to bytea, and the check is changed only when its definition differs: it is added NOT VALID and
-- then validated, and each step waits at most the lock timeout for its lock.
DO $do$
DECLARE
	want constant text := 'CHECK (((octet_length(payload) >= 1) AND (octet_length(payload) <= 1048576)))';
	have text;
BEGIN
	PERFORM pg_catalog.set_config('lock_timeout', '1s', true);
	IF (SELECT pg_catalog.format_type(a.atttypid, a.atttypmod) FROM pg_catalog.pg_attribute AS a
		WHERE a.attrelid = 'stego_outbox.messages'::regclass AND a.attname = 'payload') = 'jsonb' THEN
		-- jsonb kept the values of a payload but not its bytes, so an audit-sink message stored before this change
		-- is no longer the canonical form that the sink checks, and would park. The migration runs only when no
		-- such message is open. The owner sees every row only while row-level security is not forced on it; the
		-- change is undone with the transaction when the check fails.
		ALTER TABLE stego_outbox.messages NO FORCE ROW LEVEL SECURITY;
		IF EXISTS (SELECT 1 FROM stego_outbox.messages AS m WHERE m.destination = 'audit-sink'
			AND m.state NOT IN ('done', 'discarded')) THEN
			RAISE EXCEPTION 'outbox: open audit-sink messages are stored as jsonb; drain them first, then run this migration again'
				USING HINT = 'run the outbox worker until no audit-sink message is pending, dispatching, outcome_unknown, reconciling or parked';
		END IF;
		ALTER TABLE stego_outbox.messages FORCE ROW LEVEL SECURITY;
		ALTER TABLE stego_outbox.messages DROP CONSTRAINT IF EXISTS messages_payload_check;
		ALTER TABLE stego_outbox.messages ALTER COLUMN payload TYPE bytea
			USING pg_catalog.convert_to(payload::text, 'UTF8');
	END IF;
	SELECT pg_catalog.pg_get_constraintdef(c.oid) INTO have FROM pg_catalog.pg_constraint AS c
		WHERE c.conname = 'messages_payload_check' AND c.conrelid = 'stego_outbox.messages'::regclass;
	IF have IS DISTINCT FROM want THEN
		IF have IS NOT NULL THEN
			ALTER TABLE stego_outbox.messages DROP CONSTRAINT messages_payload_check;
		END IF;
		ALTER TABLE stego_outbox.messages ADD CONSTRAINT messages_payload_check
			CHECK (octet_length(payload) >= 1 AND octet_length(payload) <= 1048576) NOT VALID;
		ALTER TABLE stego_outbox.messages VALIDATE CONSTRAINT messages_payload_check;
	END IF;
END $do$;

`

// queueObjects are the indexes, the row-level security and the four policies of the queue, each read in the catalog
// first, so a run of the migration job that changes nothing takes no lock on the queue that conflicts with an
// enqueue or a claim of the running release; a missing or changed object is made again.
var queueObjects = func() string {
	const queue = "'stego_outbox.messages'"
	index := func(name, create string) string {
		return catalogfirst.Unless(catalogfirst.Exists("'stego_outbox."+name+"'"), create)
	}
	policy := func(p catalogfirst.Policy, create string) string {
		p.Relation = queue
		return catalogfirst.Unless(p.Holds(), "DROP POLICY IF EXISTS "+p.Name+" ON stego_outbox.messages;\n"+create)
	}
	relay := []string{"{{relay_text}}"}
	return index("messages_open_order", `CREATE INDEX IF NOT EXISTS messages_open_order ON stego_outbox.messages (tenant_id, destination, resource_key, sequence)
	WHERE state NOT IN ('done', 'discarded');`) +
		// The open messages with a place, which only a record that comes again has, so the order of a key reads
		// them apart from the sequence range of messages_open_order (security review of PR #457, L4).
		index("messages_open_place", `CREATE INDEX IF NOT EXISTS messages_open_place ON stego_outbox.messages (tenant_id, destination, resource_key)
	WHERE state NOT IN ('done', 'discarded') AND place IS NOT NULL;`) +
		// The open private messages of one resource key, which a delete of the row empties: only a private message is in
		// the index, so every other enqueue writes nothing to it (ST-SUP-RP01-LC41).
		index("messages_open_private", `CREATE INDEX IF NOT EXISTS messages_open_private ON stego_outbox.messages (tenant_id, resource_key)
	WHERE private AND state NOT IN ('done', 'discarded');`) +
		index("messages_due", `CREATE INDEX IF NOT EXISTS messages_due ON stego_outbox.messages (available_at, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');`) +
		index("messages_done", `CREATE INDEX IF NOT EXISTS messages_done ON stego_outbox.messages (done_at) WHERE state = 'done';`) +
		// The claim of one destination reads only the open messages of its destination (security review of PR #411, M2).
		index("messages_destination_due", `CREATE INDEX IF NOT EXISTS messages_destination_due ON stego_outbox.messages (destination, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');`) +
		// The claim that passes over the messages that yield reads none of them (ST-SUP-RP01-LC43).
		index("messages_destination_ahead", `CREATE INDEX IF NOT EXISTS messages_destination_ahead ON stego_outbox.messages (destination, sequence)
	WHERE NOT yields AND state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');`) +
		"\n" + catalogfirst.Unless(catalogfirst.RowSecurity(queue), `ALTER TABLE stego_outbox.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE stego_outbox.messages FORCE ROW LEVEL SECURITY;`) +
		policy(catalogfirst.Policy{Name: "messages_tenant", Command: catalogfirst.EveryCommand, Roles: []string{"'{{runtime}}'", "'{{worker}}'"},
			Using: catalogfirst.TenantForm, Check: catalogfirst.TenantForm}, `CREATE POLICY messages_tenant ON stego_outbox.messages TO {{runtime}}, {{worker}}
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));`) +
		policy(catalogfirst.Policy{Name: "messages_relay_select", Command: "r", Roles: relay, Using: catalogfirst.TrueForm},
			`CREATE POLICY messages_relay_select ON stego_outbox.messages FOR SELECT TO {{relay}} USING (true);`) +
		policy(catalogfirst.Policy{Name: "messages_relay_update", Command: "w", Roles: relay, Using: catalogfirst.TrueForm, Check: catalogfirst.TrueForm},
			`CREATE POLICY messages_relay_update ON stego_outbox.messages FOR UPDATE TO {{relay}} USING (true) WITH CHECK (true);`) +
		policy(catalogfirst.Policy{Name: "messages_relay_delete", Command: "d", Roles: relay, Using: catalogfirst.TrueForm},
			`CREATE POLICY messages_relay_delete ON stego_outbox.messages FOR DELETE TO {{relay}} USING (true);`)
}()

var migrationTail = `
REVOKE ALL ON stego_outbox.messages FROM PUBLIC;
GRANT USAGE ON SCHEMA stego_outbox TO {{runtime}}, {{worker}};
GRANT USAGE, CREATE ON SCHEMA stego_outbox TO {{relay}};
-- Neither the request-path runtime role nor the worker role can update or delete a message, and each can insert
-- only the columns that Enqueue writes, so no row starts in a state other than pending: every state change goes
-- through the relay functions (ST-SUP-RP01-LC19).
REVOKE INSERT, UPDATE, DELETE ON stego_outbox.messages FROM {{runtime}}, {{worker}};
GRANT SELECT ON stego_outbox.messages TO {{runtime}}, {{worker}};
GRANT INSERT (id, tenant_id, destination, resource_key, kind, payload, outgoing_key, group_id, principal, origin,
	must_land, idempotent, private, yields, created_at, available_at) ON stego_outbox.messages TO {{runtime}}, {{worker}};
-- Only the Kafka inbox, on the worker role, writes the source position of a record and its place (ST-SUP-RP01-LC35;
-- security review of PR #457, L1).
REVOKE INSERT (source_partition, source_offset, place) ON stego_outbox.messages FROM {{runtime}};
GRANT INSERT (source_partition, source_offset, place) ON stego_outbox.messages TO {{worker}};
GRANT SELECT, UPDATE, DELETE ON stego_outbox.messages TO {{relay}};

-- The relay functions are made as their owner, so a later run of the same text replaces them.
-- The role that runs the text is kept, so the text returns to it, not to the login of the session, which may hold
-- only SET membership in the owner.
SELECT pg_catalog.set_config('stego.outbox_migration_role', CURRENT_USER, true);
SET LOCAL ROLE {{relay}};

-- The claim gives the payload as bytea; a claim of an earlier migration gave jsonb, and a function's result type
-- changes only when the function is made again.
DO $do$ BEGIN
	IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.oid = 'stego_outbox.claim(timestamptz, integer, uuid, bigint)'::regprocedure
		AND pg_catalog.pg_get_function_result(p.oid) LIKE '%r_payload jsonb%') THEN
		DROP FUNCTION stego_outbox.claim(timestamptz, integer, uuid, bigint);
	END IF;
EXCEPTION WHEN undefined_function THEN NULL;
END $do$;

CREATE OR REPLACE FUNCTION stego_outbox.claim(p_now timestamptz, p_limit integer, p_token uuid, p_lease_ms bigint)
RETURNS TABLE (r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea,
	r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint,
	r_conflicts bigint, r_lookups bigint, r_lease_until timestamptz, r_dispatched_at timestamptz)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the claim limit is 1 to 32';
	END IF;
	IF p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000 THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_token IS NULL THEN
		RAISE EXCEPTION 'outbox: the claim needs a lease token';
	END IF;
	RETURN QUERY
	WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t),
	expired AS (
		UPDATE stego_outbox.messages AS x
		SET state = CASE WHEN x.row_deleted THEN 'discarded' ELSE 'outcome_unknown' END, lease_token = NULL,
			lease_until = NULL, failure_code = CASE WHEN x.row_deleted THEN 'row-deleted' ELSE 'lease-expired' END,
			available_at = now.t, conflicts = 0,
			-- The row of a private message is deleted, so it does not run again (ST-SUP-RP01-LC41).
			payload = CASE WHEN x.row_deleted THEN '{}'::bytea ELSE x.payload END,
			resolution = CASE WHEN x.row_deleted THEN 'discarded' ELSE x.resolution END,
			resolved_by = CASE WHEN x.row_deleted THEN NULL ELSE x.resolved_by END,
			resolved_at = CASE WHEN x.row_deleted THEN now.t ELSE x.resolved_at END
		FROM now
		WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e, now
			WHERE e.state = 'dispatching' AND e.lease_until <= now.t
			ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED)
		RETURNING x.id
	),
	ready AS (
		SELECT m.id FROM stego_outbox.messages AS m, now
		WHERE m.state IN ('pending', 'outcome_unknown', 'reconciling')
			AND m.available_at <= now.t
			AND (m.lease_until IS NULL OR m.lease_until <= now.t)
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key
					AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED
	)
	UPDATE stego_outbox.messages AS m
	SET lease_token = p_token, last_token = p_token, lease_until = now.t + p_lease_ms * interval '1 millisecond',
		state = CASE WHEN m.state = 'pending' THEN 'dispatching' ELSE m.state END,
		attempts = CASE WHEN m.state = 'pending' THEN m.attempts + 1 ELSE m.attempts END,
		dispatched_at = CASE WHEN m.state = 'pending' THEN now.t ELSE m.dispatched_at END
	FROM ready, now
	WHERE m.id = ready.id
	RETURNING m.tenant_id, m.id, m.destination, m.resource_key, m.kind, m.payload, m.outgoing_key, m.principal,
		m.origin, m.group_id, m.state, m.attempts, m.conflicts, m.lookups, m.lease_until, m.dispatched_at;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.claim_destination(p_now timestamptz, p_limit integer, p_token uuid, p_lease_ms bigint,
	p_destination text)
RETURNS TABLE (r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea,
	r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint,
	r_conflicts bigint, r_lookups bigint, r_lease_until timestamptz, r_dispatched_at timestamptz, r_failure_code text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the claim limit is 1 to 32';
	END IF;
	IF p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000 THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_token IS NULL THEN
		RAISE EXCEPTION 'outbox: the claim needs a lease token';
	END IF;
	IF p_destination IS NULL OR p_destination !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$' THEN
		RAISE EXCEPTION 'outbox: the claim needs a destination name';
	END IF;
	-- The claim of one destination reads and leases only the messages of that destination, so a destination whose
	-- attempts are slow or refused never delays the claim of another (ST-SUP-RP01-LC34).
	RETURN QUERY
	WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t),
	expired AS (
		UPDATE stego_outbox.messages AS x
		SET state = CASE WHEN x.row_deleted THEN 'discarded' ELSE 'outcome_unknown' END, lease_token = NULL,
			lease_until = NULL, failure_code = CASE WHEN x.row_deleted THEN 'row-deleted' ELSE 'lease-expired' END,
			available_at = now.t, conflicts = 0,
			-- The row of a private message is deleted, so it does not run again (ST-SUP-RP01-LC41).
			payload = CASE WHEN x.row_deleted THEN '{}'::bytea ELSE x.payload END,
			resolution = CASE WHEN x.row_deleted THEN 'discarded' ELSE x.resolution END,
			resolved_by = CASE WHEN x.row_deleted THEN NULL ELSE x.resolved_by END,
			resolved_at = CASE WHEN x.row_deleted THEN now.t ELSE x.resolved_at END
		FROM now
		WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e, now
			WHERE e.state = 'dispatching' AND e.destination = p_destination AND e.lease_until <= now.t
			ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED)
		RETURNING x.id
	),
	ready AS (
		SELECT m.id FROM stego_outbox.messages AS m, now
		WHERE m.destination = p_destination
			AND m.state IN ('pending', 'outcome_unknown', 'reconciling')
			AND m.available_at <= now.t
			AND (m.lease_until IS NULL OR m.lease_until <= now.t)
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key
					AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED
	)
	UPDATE stego_outbox.messages AS m
	SET lease_token = p_token, last_token = p_token, lease_until = now.t + p_lease_ms * interval '1 millisecond',
		state = CASE WHEN m.state = 'pending' THEN 'dispatching' ELSE m.state END,
		attempts = CASE WHEN m.state = 'pending' THEN m.attempts + 1 ELSE m.attempts END,
		dispatched_at = CASE WHEN m.state = 'pending' THEN now.t ELSE m.dispatched_at END
	FROM ready, now
	WHERE m.id = ready.id
	RETURNING m.tenant_id, m.id, m.destination, m.resource_key, m.kind, m.payload, m.outgoing_key, m.principal,
		m.origin, m.group_id, m.state, m.attempts, m.conflicts, m.lookups, m.lease_until, m.dispatched_at, m.failure_code;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.claim_ahead(p_now timestamptz, p_limit integer, p_token uuid, p_lease_ms bigint,
	p_destination text)
RETURNS TABLE (r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea,
	r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint,
	r_conflicts bigint, r_lookups bigint, r_lease_until timestamptz, r_dispatched_at timestamptz, r_failure_code text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the claim limit is 1 to 32';
	END IF;
	IF p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000 THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_token IS NULL THEN
		RAISE EXCEPTION 'outbox: the claim needs a lease token';
	END IF;
	IF p_destination IS NULL OR p_destination !~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$' THEN
		RAISE EXCEPTION 'outbox: the claim needs a destination name';
	END IF;
	-- As claim_destination, but it passes over each message that yields, so the one slot that claims with it delivers
	-- the oldest message of the others while the messages of a large delete wait (ST-SUP-RP01-LC43).
	RETURN QUERY
	WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t),
	expired AS (
		UPDATE stego_outbox.messages AS x
		SET state = CASE WHEN x.row_deleted THEN 'discarded' ELSE 'outcome_unknown' END, lease_token = NULL,
			lease_until = NULL, failure_code = CASE WHEN x.row_deleted THEN 'row-deleted' ELSE 'lease-expired' END,
			available_at = now.t, conflicts = 0,
			-- The row of a private message is deleted, so it does not run again (ST-SUP-RP01-LC41).
			payload = CASE WHEN x.row_deleted THEN '{}'::bytea ELSE x.payload END,
			resolution = CASE WHEN x.row_deleted THEN 'discarded' ELSE x.resolution END,
			resolved_by = CASE WHEN x.row_deleted THEN NULL ELSE x.resolved_by END,
			resolved_at = CASE WHEN x.row_deleted THEN now.t ELSE x.resolved_at END
		FROM now
		WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e, now
			WHERE e.state = 'dispatching' AND e.destination = p_destination AND e.lease_until <= now.t
			ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED)
		RETURNING x.id
	),
	ready AS (
		SELECT m.id FROM stego_outbox.messages AS m, now
		WHERE m.destination = p_destination AND NOT m.yields
			AND m.state IN ('pending', 'outcome_unknown', 'reconciling')
			AND m.available_at <= now.t
			AND (m.lease_until IS NULL OR m.lease_until <= now.t)
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key
					AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED
	)
	UPDATE stego_outbox.messages AS m
	SET lease_token = p_token, last_token = p_token, lease_until = now.t + p_lease_ms * interval '1 millisecond',
		state = CASE WHEN m.state = 'pending' THEN 'dispatching' ELSE m.state END,
		attempts = CASE WHEN m.state = 'pending' THEN m.attempts + 1 ELSE m.attempts END,
		dispatched_at = CASE WHEN m.state = 'pending' THEN now.t ELSE m.dispatched_at END
	FROM ready, now
	WHERE m.id = ready.id
	RETURNING m.tenant_id, m.id, m.destination, m.resource_key, m.kind, m.payload, m.outgoing_key, m.principal,
		m.origin, m.group_id, m.state, m.attempts, m.conflicts, m.lookups, m.lease_until, m.dispatched_at, m.failure_code;
END
$fn$;

-- The move of thirteen arguments has no default, so a call of twelve arguments matches only the move of twelve
-- arguments below. A move of thirteen arguments with a default for p_cause, of a build before this rule, is dropped
-- first: CREATE OR REPLACE cannot remove a default (security review sec-52, L1).
DO $do$ BEGIN
	IF EXISTS (SELECT 1 FROM pg_catalog.pg_proc AS p WHERE p.oid = pg_catalog.to_regprocedure('stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint, text)')
		AND p.pronargdefaults > 0) THEN
		DROP FUNCTION stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint, text);
	END IF;
END $do$;

-- p_cause is the cause class of a move to parked (ST-SUP-RP01-LC16), or '' for the class of the failure code. A move
-- to another state keeps no cause.
CREATE OR REPLACE FUNCTION stego_outbox.move(p_now timestamptz, p_id uuid, p_token uuid, p_from text, p_to text,
	p_delay_ms bigint, p_due timestamptz, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text,
	p_lease_ms bigint, p_cause text)
RETURNS TABLE (r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint,
	r_lookups bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_row_deleted boolean;
BEGIN
	IF p_attempts IS NULL OR p_attempts NOT IN (-1, 0, 1) THEN
		RAISE EXCEPTION 'outbox: a move adds -1, 0 or 1 attempt';
	END IF;
	IF p_delay_ms IS NULL OR p_delay_ms < 0 OR p_delay_ms > 86400000 THEN
		RAISE EXCEPTION 'outbox: the delay is 0 to 24 h';
	END IF;
	IF p_due IS NOT NULL AND (p_due < v_now - interval '1 day' OR p_due > v_now + interval '2 hours') THEN
		RAISE EXCEPTION 'outbox: the due time is out of its bounds';
	END IF;
	IF p_to = 'dispatching' AND (p_lease_ms IS NULL OR p_lease_ms < 1000 OR p_lease_ms > 300000) THEN
		RAISE EXCEPTION 'outbox: the lease is 1 s to 5 min';
	END IF;
	IF p_code IS NULL OR p_code !~ '^([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})?$' THEN
		RAISE EXCEPTION 'outbox: the failure code is not a short label';
	END IF;
	IF p_cause IS NULL OR p_cause NOT IN ('', 'refused', 'not_understood', 'attempts_exhausted', 'lookups_exhausted',
		'outcome_unknown', 'tenant_not_active') THEN
		RAISE EXCEPTION 'outbox: the park cause is not a cause class';
	END IF;
	IF NOT EXISTS (SELECT 1 FROM (VALUES ('pending', 'dispatching'), ('dispatching', 'done'),
		('dispatching', 'pending'), ('dispatching', 'outcome_unknown'), ('dispatching', 'parked'),
		('outcome_unknown', 'dispatching'), ('outcome_unknown', 'reconciling'), ('outcome_unknown', 'parked'),
		('reconciling', 'done'), ('reconciling', 'pending'), ('reconciling', 'parked'),
		('reconciling', 'reconciling')) AS t (f, s) WHERE t.f = p_from AND t.s = p_to) THEN
		RAISE EXCEPTION 'outbox: a message in % cannot move to %', p_from, p_to;
	END IF;
	UPDATE stego_outbox.messages AS m SET
		state = p_to,
		lease_token = CASE WHEN p_to = 'dispatching' THEN m.lease_token END,
		lease_until = CASE WHEN p_to = 'dispatching' THEN v_now + p_lease_ms * interval '1 millisecond' END,
		available_at = COALESCE(p_due, v_now + p_delay_ms * interval '1 millisecond'),
		attempts = GREATEST(m.attempts + p_attempts, 0),
		conflicts = CASE WHEN p_conflict THEN m.conflicts + 1 ELSE 0 END,
		lookups = CASE WHEN p_lookup THEN m.lookups + 1 ELSE m.lookups END,
		dispatched_at = CASE WHEN p_to = 'dispatching' THEN v_now ELSE m.dispatched_at END,
		failure_code = p_code,
		parked_from = CASE WHEN p_to = 'parked' THEN p_from END,
		parked_at = CASE WHEN p_to = 'parked' THEN v_now END,
		park_cause = CASE WHEN p_to = 'parked' THEN NULLIF(p_cause, '') END,
		done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END,
		-- The payload of a private message has no more use once the message is done (ST-SUP-RP01-LC41). The sink holds
		-- the entry of a delivered audit message, so its copy here goes too (part (a) of ST-SUP-Q188). The topic holds a
		-- delivered change event, and nothing reads its payload here again. A subscription with the name kafka gives
		-- its messages must land: such a message keeps its payload, which a redelivery is compared with.
		payload = CASE WHEN p_to = 'done' AND (m.private OR m.destination = 'audit-sink' OR (m.destination = 'kafka' AND NOT m.must_land)) THEN '{}'::bytea ELSE m.payload END
	WHERE m.id = p_id AND m.lease_token = p_token AND m.lease_until > v_now AND m.state = p_from
		AND (v_tenant IS NULL OR m.tenant_id = v_tenant)
	RETURNING 'moved', m.state, pg_catalog.date_part('epoch', v_now - m.created_at), m.attempts, m.conflicts,
		m.lookups, m.row_deleted
	INTO r_result, r_state, r_delay, r_attempts, r_conflicts, r_lookups, v_row_deleted;
	IF FOUND THEN
		-- An attempt that ended any other way than done, of a private message whose row a delete removed while it ran:
		-- the message neither waits, runs again nor parks (ST-SUP-RP01-LC41).
		IF v_row_deleted AND p_to <> 'done' THEN
			UPDATE stego_outbox.messages AS m SET state = 'discarded', payload = '{}'::bytea, lease_token = NULL,
				lease_until = NULL, parked_from = NULL, parked_at = NULL, park_cause = NULL, failure_code = 'row-deleted',
				resolution = 'discarded', resolved_by = NULL, resolved_at = v_now
			WHERE m.id = p_id;
			r_state := 'discarded';
		END IF;
		RETURN NEXT;
		RETURN;
	END IF;
	-- Only the holder of the message's last claim learns its state, so the function is no state oracle.
	SELECT 'not_moved', m.state, NULL, m.attempts, m.conflicts, m.lookups
	INTO r_result, r_state, r_delay, r_attempts, r_conflicts, r_lookups
	FROM stego_outbox.messages AS m WHERE m.id = p_id AND m.last_token = p_token
		AND (v_tenant IS NULL OR m.tenant_id = v_tenant);
	IF FOUND THEN
		RETURN NEXT;
	END IF;
	RETURN;
END
$fn$;

-- The move of twelve arguments is the move of the releases before the park cause. It stays, as a move with the cause
-- '', so that a worker of such a release that calls it during a rollout moves its messages (ST-SUP-RP01-LC16-T05),
-- and so that the migration of such a release, run again over this one, replaces only this function: a call of
-- twelve arguments then still matches one move, and this migration, run again, makes this function the wrapper again
-- (ST-SUP-RP01-LC16-T06; security review sec-52, L1).
CREATE OR REPLACE FUNCTION stego_outbox.move(p_now timestamptz, p_id uuid, p_token uuid, p_from text, p_to text,
	p_delay_ms bigint, p_due timestamptz, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text,
	p_lease_ms bigint)
RETURNS TABLE (r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint,
	r_lookups bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
BEGIN
	RETURN QUERY SELECT * FROM stego_outbox.move(p_now, p_id, p_token, p_from, p_to, p_delay_ms, p_due, p_attempts,
		p_conflict, p_lookup, p_code, p_lease_ms, ''::text);
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.release(p_now timestamptz, p_id uuid, p_token uuid, p_delay_ms bigint,
	p_code text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_count bigint;
BEGIN
	IF p_delay_ms IS NULL OR p_delay_ms < 0 OR p_delay_ms > 86400000 THEN
		RAISE EXCEPTION 'outbox: the delay is 0 to 24 h';
	END IF;
	IF p_code IS NULL OR p_code !~ '^([a-zA-Z0-9][a-zA-Z0-9._-]{0,127})?$' THEN
		RAISE EXCEPTION 'outbox: the failure code is not a short label';
	END IF;
	-- A release keeps the state, so it is only for a message whose next step is not a send.
	UPDATE stego_outbox.messages AS m SET lease_token = NULL, lease_until = NULL,
		available_at = v_now + p_delay_ms * interval '1 millisecond', failure_code = p_code
	WHERE m.id = p_id AND m.lease_token = p_token AND m.lease_until > v_now
		AND m.state IN ('outcome_unknown', 'reconciling') AND (v_tenant IS NULL OR m.tenant_id = v_tenant);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

-- resolve applies a person's resolution of one parked message of the transaction's tenant (ST-SUP-RP01-LC13,
-- ST-SUP-RP01-LC19). It requires the transaction-local tenant and changes only a parked message of that tenant.
CREATE OR REPLACE FUNCTION stego_outbox.resolve(p_now timestamptz, p_id uuid, p_to text, p_resolution text, p_by text)
RETURNS TABLE (o_resolved_at timestamptz, o_age_seconds double precision)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_must_land boolean;
	v_idempotent boolean;
BEGIN
	IF v_tenant IS NULL THEN
		RAISE EXCEPTION 'outbox: a resolution runs in a transaction of one tenant';
	END IF;
	IF ((p_resolution = 'acted' AND p_to = 'done') OR (p_resolution = 'not_acted' AND p_to = 'pending')
		OR (p_resolution = 'discarded' AND p_to = 'discarded')) IS NOT TRUE THEN
		-- IS NOT TRUE also refuses a NULL resolution or state, which makes the comparison NULL.
		RAISE EXCEPTION 'outbox: the resolution and the new state do not match';
	END IF;
	IF p_by IS NULL OR octet_length(p_by) NOT BETWEEN 1 AND 255 THEN
		RAISE EXCEPTION 'outbox: a resolution needs a subject';
	END IF;
	SELECT m.must_land, m.idempotent INTO v_must_land, v_idempotent FROM stego_outbox.messages AS m
		WHERE m.id = p_id AND m.state = 'parked' AND m.tenant_id = v_tenant FOR UPDATE;
	IF NOT FOUND THEN
		RETURN;
	END IF;
	-- The rules of ST-SUP-RP01-LC13, from what the row recorded at enqueue: acted is refused for an idempotent
	-- message, and discarded for a message that need not land.
	IF p_resolution = 'acted' AND v_idempotent THEN
		RAISE EXCEPTION 'outbox: a message of an idempotent destination is not resolved as acted';
	END IF;
	IF p_resolution = 'discarded' AND NOT v_must_land THEN
		RAISE EXCEPTION 'outbox: a message that need not land is not discarded';
	END IF;
	RETURN QUERY
	UPDATE stego_outbox.messages AS m SET state = p_to, resolution = p_resolution, resolved_by = p_by,
		resolved_at = v_now, parked_from = NULL, parked_at = NULL, park_cause = NULL, available_at = v_now, failure_code = '',
		conflicts = 0, lookups = 0, done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END,
		-- A private message that a person closes has no more use for its payload (ST-SUP-RP01-LC41).
		payload = CASE WHEN p_to IN ('done', 'discarded') AND m.private THEN '{}'::bytea ELSE m.payload END
	WHERE m.id = p_id AND m.state = 'parked' AND m.tenant_id = v_tenant
	RETURNING v_now, pg_catalog.date_part('epoch', v_now - m.created_at)::float8;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.purge_parked(p_now timestamptz, p_limit integer, p_older_ms bigint,
	p_destinations jsonb)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the purge limit is 1 to 32';
	END IF;
	IF p_older_ms IS NULL OR p_older_ms < 0 THEN
		RAISE EXCEPTION 'outbox: the purge age is not negative';
	END IF;
	IF p_destinations IS NULL OR pg_catalog.jsonb_typeof(p_destinations) <> 'array' THEN
		RAISE EXCEPTION 'outbox: the purge needs a list of destinations';
	END IF;
	DELETE FROM stego_outbox.messages WHERE id IN (
		SELECT m.id FROM stego_outbox.messages AS m
		WHERE m.state = 'parked' AND m.parked_from = 'dispatching' AND NOT m.must_land
			AND m.parked_at <= v_now - p_older_ms * interval '1 millisecond'
			AND m.destination IN (SELECT pg_catalog.jsonb_array_elements_text(p_destinations))
		ORDER BY m.sequence LIMIT p_limit FOR UPDATE OF m SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.purge_done(p_now timestamptz, p_limit integer, p_older_ms bigint)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 32 THEN
		RAISE EXCEPTION 'outbox: the purge limit is 1 to 32';
	END IF;
	IF p_older_ms IS NULL OR p_older_ms < 3600000 THEN
		RAISE EXCEPTION 'outbox: the retention is at least 1 hour';
	END IF;
	DELETE FROM stego_outbox.messages WHERE id IN (
		SELECT m.id FROM stego_outbox.messages AS m
		WHERE m.state = 'done' AND m.done_at <= v_now - p_older_ms * interval '1 millisecond'
		ORDER BY m.done_at LIMIT p_limit FOR UPDATE OF m SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.expire_leases(p_now timestamptz)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_count bigint;
BEGIN
	-- The claim of each destination moves its own expired leases; this pass moves the expired leases of every
	-- destination, also one that no worker registers any more, at most 32 in one call (security review of PR #411,
	-- L1). The outcome of each is not known, as for a claim.
	UPDATE stego_outbox.messages AS x
	SET state = CASE WHEN x.row_deleted THEN 'discarded' ELSE 'outcome_unknown' END, lease_token = NULL,
		lease_until = NULL, failure_code = CASE WHEN x.row_deleted THEN 'row-deleted' ELSE 'lease-expired' END,
		available_at = v_now, conflicts = 0,
		-- The row of a private message is deleted, so it does not run again (ST-SUP-RP01-LC41).
		payload = CASE WHEN x.row_deleted THEN '{}'::bytea ELSE x.payload END,
		resolution = CASE WHEN x.row_deleted THEN 'discarded' ELSE x.resolution END,
		resolved_by = CASE WHEN x.row_deleted THEN NULL ELSE x.resolved_by END,
		resolved_at = CASE WHEN x.row_deleted THEN v_now ELSE x.resolved_at END
	WHERE x.id IN (SELECT e.id FROM stego_outbox.messages AS e
		WHERE e.state = 'dispatching' AND e.lease_until <= v_now
		ORDER BY e.sequence LIMIT 32 FOR UPDATE OF e SKIP LOCKED);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_count;
END
$fn$;

-- free_successors moves, in the transaction of the tenant of a message of the Kafka inbox that is done, each later
-- message of its key that is parked as poison back to pending, as a resolution not_acted by the subject p_by, which
-- the worker gives from its own registration, and gives each one (ST-SUP-RP01-LC39; security review of PR #457, L2).
-- Later is the order of the claim (ST-SUP-RP01-LC03). The function of an earlier text with no subject goes.
DROP FUNCTION IF EXISTS stego_outbox.free_successors(timestamptz, uuid);
CREATE OR REPLACE FUNCTION stego_outbox.free_successors(p_now timestamptz, p_id uuid, p_by text)
RETURNS TABLE (r_id uuid, r_group text)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_destination text;
	v_key text;
	v_place bigint;
	v_offset bigint;
	v_sequence bigint;
BEGIN
	IF v_tenant IS NULL THEN
		RAISE EXCEPTION 'outbox: a message frees its successors in a transaction of one tenant';
	END IF;
	IF p_by IS NULL OR octet_length(p_by) NOT BETWEEN 1 AND 255 THEN
		RAISE EXCEPTION 'outbox: a resolution needs a subject';
	END IF;
	SELECT m.destination, m.resource_key, COALESCE(m.place, m.sequence), m.source_offset, m.sequence
	INTO v_destination, v_key, v_place, v_offset, v_sequence
	FROM stego_outbox.messages AS m
	WHERE m.id = p_id AND m.tenant_id = v_tenant AND m.state = 'done' AND m.source_offset IS NOT NULL;
	IF NOT FOUND THEN
		RETURN;
	END IF;
	RETURN QUERY
	UPDATE stego_outbox.messages AS x SET state = 'pending', attempts = 0, failure_code = '', resolution = 'not_acted',
		resolved_by = p_by, resolved_at = v_now, parked_from = NULL,
		parked_at = NULL, park_cause = NULL, available_at = v_now, conflicts = 0, lookups = 0
	WHERE x.tenant_id = v_tenant AND x.destination = v_destination AND x.resource_key = v_key
		AND x.state = 'parked' AND x.failure_code = 'poison' AND COALESCE(x.park_cause, 'refused') = 'refused'
		AND (COALESCE(x.place, x.sequence), COALESCE(x.source_offset, -1), x.sequence) > (v_place, v_offset, v_sequence)
	RETURNING x.id, x.group_id;
END
$fn$;

-- empty_private empties the open private messages of one resource key of the transaction's tenant and marks them
-- discarded, for the delete of the row that they are about (ST-SUP-RP01-LC41). It leaves a message that is not
-- private. A message whose attempt a worker runs under a live lease keeps its payload and its lease and gets the mark
-- row_deleted: it goes when it is done, and move, the claims and expire_leases discard it when the attempt ends in any
-- other way. A message with an ended lease, or whose last attempt has failed, is discarded also when a worker holds it:
-- the late move of that worker finds no lease, so the message does not run again. One statement does both, so a claim
-- or a move at the same time leaves no message out. It gives how many messages it discarded.
CREATE OR REPLACE FUNCTION stego_outbox.empty_private(p_resource_key text)
RETURNS bigint
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := pg_catalog.clock_timestamp();
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
	v_count bigint;
BEGIN
	IF v_tenant IS NULL THEN
		RAISE EXCEPTION 'outbox: private messages are emptied in a transaction of one tenant';
	END IF;
	IF p_resource_key IS NULL OR p_resource_key = '' THEN
		RAISE EXCEPTION 'outbox: private messages are emptied for one resource key';
	END IF;
	WITH emptied AS (
		UPDATE stego_outbox.messages AS m SET row_deleted = true,
			state = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.state ELSE 'discarded' END,
			payload = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.payload ELSE '{}'::bytea END,
			lease_token = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.lease_token END,
			lease_until = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.lease_until END,
			failure_code = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.failure_code ELSE 'row-deleted' END,
			resolution = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.resolution ELSE 'discarded' END,
			resolved_by = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.resolved_by END,
			resolved_at = CASE WHEN m.state = 'dispatching' AND m.lease_until > v_now THEN m.resolved_at ELSE v_now END,
			parked_from = NULL, parked_at = NULL, park_cause = NULL
		WHERE m.tenant_id = v_tenant AND m.resource_key = p_resource_key AND m.private
			AND m.state NOT IN ('done', 'discarded')
		RETURNING m.state
	)
	SELECT pg_catalog.count(*) INTO v_count FROM emptied AS e WHERE e.state = 'discarded';
	RETURN v_count;
END
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.blocked(p_now timestamptz, p_limit integer)
RETURNS TABLE (r_tenant text, r_destination text, r_resource_key text, r_state text, r_attempts bigint,
	r_failure_code text, r_available_at timestamptz, r_created_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t)
SELECT m.tenant_id, m.destination, m.resource_key, m.state, m.attempts, m.failure_code, m.available_at, m.created_at
FROM stego_outbox.messages AS m, now
WHERE m.state NOT IN ('done', 'discarded')
	AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
		WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
			AND earlier.resource_key = m.resource_key
			AND earlier.sequence < m.sequence AND m.place IS NULL AND earlier.place IS NULL
					AND earlier.state NOT IN ('done', 'discarded'))
			AND NOT EXISTS (SELECT 1 FROM stego_outbox.messages AS earlier
				WHERE earlier.tenant_id = m.tenant_id AND earlier.destination = m.destination
					AND earlier.resource_key = m.resource_key AND (earlier.place IS NOT NULL OR m.place IS NOT NULL)
					AND (COALESCE(earlier.place, earlier.sequence), COALESCE(earlier.source_offset, -1), earlier.sequence)
						< (COALESCE(m.place, m.sequence), COALESCE(m.source_offset, -1), m.sequence)
					AND earlier.state NOT IN ('done', 'discarded'))
	AND (m.state IN ('dispatching', 'outcome_unknown', 'reconciling', 'parked')
		OR (m.lease_until IS NOT NULL AND m.lease_until > now.t)
		OR (m.failure_code <> '' AND m.available_at > now.t))
ORDER BY m.sequence LIMIT LEAST(GREATEST(p_limit, 1), 32)
$fn$;

CREATE OR REPLACE FUNCTION stego_outbox.oldest(p_now timestamptz)
RETURNS TABLE (r_destination text, r_age double precision)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t)
SELECT m.destination, GREATEST(pg_catalog.date_part('epoch', now.t - pg_catalog.min(m.created_at)), 0)
FROM stego_outbox.messages AS m, now WHERE m.state NOT IN ('done', 'discarded')
GROUP BY m.destination, now.t
$fn$;
` + backlogFunction + `
DO $do$
DECLARE
	f text;
BEGIN
	FOREACH f IN ARRAY ARRAY[
		'stego_outbox.claim(timestamptz, integer, uuid, bigint)',
		'stego_outbox.claim_destination(timestamptz, integer, uuid, bigint, text)',
		'stego_outbox.claim_ahead(timestamptz, integer, uuid, bigint, text)',
		'stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint, text)',
		'stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint)',
		'stego_outbox.release(timestamptz, uuid, uuid, bigint, text)',
		'stego_outbox.purge_parked(timestamptz, integer, bigint, jsonb)',
		'stego_outbox.purge_done(timestamptz, integer, bigint)',
		'stego_outbox.expire_leases(timestamptz)',
		'stego_outbox.blocked(timestamptz, integer)',
		'stego_outbox.oldest(timestamptz)',
		'stego_outbox.backlog(timestamptz, jsonb)',
		'stego_outbox.failed(text, jsonb)',
		'stego_outbox.resolve(timestamptz, uuid, text, text, text)',
		'stego_outbox.free_successors(timestamptz, uuid, text)',
		'stego_outbox.empty_private(text)'] LOOP
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM PUBLIC';
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM {{runtime}}';
		EXECUTE 'GRANT EXECUTE ON FUNCTION ' || f || ' TO {{worker}}';
	END LOOP;
	-- Resolve runs on the request path too, in a transaction of the message's tenant.
	EXECUTE 'GRANT EXECUTE ON FUNCTION stego_outbox.resolve(timestamptz, uuid, text, text, text) TO {{runtime}}';
	-- A delete empties the private messages of its row in its own transaction (ST-SUP-RP01-LC41).
	EXECUTE 'GRANT EXECUTE ON FUNCTION stego_outbox.empty_private(text) TO {{runtime}}';
	-- failed gives one number and one time for one job that retires, and names no tenant and no message.
	EXECUTE 'GRANT EXECUTE ON FUNCTION stego_outbox.failed(text, jsonb) TO {{runtime}}';
END
$do$;

DO $do$ BEGIN
	EXECUTE pg_catalog.format('SET LOCAL ROLE %I', pg_catalog.current_setting('stego.outbox_migration_role'));
END $do$;
-- CREATE was only for the relay functions: the relay role keeps USAGE.
REVOKE CREATE ON SCHEMA stego_outbox FROM {{relay}};
`

var labelPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$`)

// Message is one message to enqueue. ID is its stable identity. OutgoingKey is the idempotency key that every
// attempt sends to the destination: the key that idempotency.Derive gives for the message's inputs, or, when it is
// empty, the message identity (ST-SUP-RP01-LC10). Group is the group identity that the destination's state hook
// gets (ST-SUP-RP01-LC25). Principal and Origin are the staging principal and the name of the staging command or
// worker, for a destination that a worker consumes (ST-SUP-RP10-LC16). Group, Principal and Origin may be empty.
type Message struct {
	ID          uuid.UUID
	Destination string
	ResourceKey string
	Kind        string
	Payload     json.RawMessage
	OutgoingKey string
	Group       string
	Principal   string
	Origin      string
	// MustLand is true for a message of a destination that must land, such as authz: the row keeps it, and no purge
	// removes the message while it is parked (ST-SUP-RP01-LC16).
	MustLand bool
	// Idempotent is true for a message of a destination registered as idempotent, such as authz: the row keeps it,
	// and the relay function resolve refuses to resolve it as acted (ST-SUP-RP01-LC13).
	Idempotent bool
	// Private is true for a message whose payload holds personal values, which its enqueuer sealed: the payload goes in
	// the statement that marks the message done or discarded, and EmptyPrivate empties it while it waits or is parked
	// (ST-SUP-RP01-LC41). A payload of a private message may be larger than the limit of its destination by what the
	// seal adds (PrivatePayloadLimit).
	Private bool
	// Yields is true for a message that lets the others of its destination pass: the slot of a destination with
	// Destination.Ahead delivers the oldest message that does not yield before it. The order of a key holds
	// (ST-SUP-RP01-LC43). The enqueuer marks only a message whose late delivery no other message of the destination
	// waits for, such as the removal of the relationships of a deleted row.
	Yields bool
	// Position is the partition and the offset of the Kafka record of a message that the Kafka inbox writes, or nil
	// for each other message. A message with a source that the queue writes while an open message of its key from
	// the same partition has a higher offset takes its place just before the first such message, so its key keeps
	// the order of its topic (ST-SUP-RP01-LC03, ST-SUP-RP01-LC35).
	Position *Position
}

// Position is the position of a Kafka record in its topic: its partition and its offset, each 0 or more.
type Position struct {
	Partition int32
	Offset    int64
}

// Receipt names one claim of a message: the message, the lease token of the claim, and the state the message was
// in when the receipt was given.
type Receipt struct {
	ID    uuid.UUID
	Token uuid.UUID
	State State
}

// Delivery is one claimed message. Tenant is read from the tenant column of the claimed row through the tenant
// runtime's row reader (ST-SUP-RP04-LC01), never from the payload; every later step of the message runs in a
// transaction of that tenant (ST-SUP-RP01-LC19).
type Delivery struct {
	Message
	Tenant       tenant.Tenant
	Receipt      Receipt
	Attempts     int64
	Conflicts    int64
	Lookups      int64
	LeaseUntil   time.Time
	DispatchedAt time.Time
	// FailureCode is the failure code of the message's last attempt that did not end done, such as
	// delivery-refused, or empty. ClaimDestination gives it; Claim gives none.
	FailureCode string
	// leaseEnd is the end of the lease on the local monotonic clock: the time the claim was sent plus the lease, so
	// it is never later than the lease the database holds.
	leaseEnd time.Time
}

// Clock is the clock of the queue. A nil Clock is the database clock, clock_timestamp(); a test passes a clock that
// it advances. A lease.Clock satisfies it.
type Clock interface {
	Now() time.Time
}

// Options are the settings of a queue.
type Options struct {
	// Clock is the clock of the queue; nil is the database clock.
	Clock Clock
	// LiveEvents is true when the service declares a live event source. Only then does Enqueue send a notice
	// (ST-SUP-RP01-LC01); without one, a transaction with effects takes no notify lock at its commit.
	LiveEvents bool
	// PayloadLimits sets the largest payload of the messages of a destination, from 1 byte to
	// MaxDestinationPayloadBytes. A destination it does not name takes MaxPayloadBytes.
	PayloadLimits map[string]int
}

// Queue is the queue of one database. Its pool connects as the runtime role of Migration.
type Queue struct {
	db     *sql.DB
	clock  Clock
	notify bool
	limits map[string]int
}

// New returns the queue of db with options.
func New(db *sql.DB, options Options) (*Queue, error) {
	if db == nil {
		return nil, errors.New("outbox: the queue needs a database")
	}
	limits := make(map[string]int, len(options.PayloadLimits))
	for destination, limit := range options.PayloadLimits {
		if !labelPattern.MatchString(destination) || limit < 1 || limit > MaxDestinationPayloadBytes {
			return nil, fmt.Errorf("outbox: the payload limit of %q is not a destination with 1 to %d bytes", destination, MaxDestinationPayloadBytes)
		}
		limits[destination] = limit
	}
	return &Queue{db: db, clock: options.Clock, notify: options.LiveEvents, limits: limits}, nil
}

// PayloadLimit returns the largest payload that the queue takes for a message of destination.
func (q *Queue) PayloadLimit(destination string) int {
	if limit, ok := q.limits[destination]; ok {
		return limit
	}
	return MaxPayloadBytes
}

// PrivatePayloadLimit is the largest payload of a private message of a destination that takes limit bytes: a sealed
// payload is base64 in a JSON object, so it needs a third more and the fixed parts (ST-SUP-RP01-LC41). A message that
// fits its destination unsealed so fits it sealed, up to what the queue table takes.
func PrivatePayloadLimit(limit int) int {
	return min((limit+2)/3*4+256, MaxDestinationPayloadBytes)
}

// EmptyPrivate empties, in the caller's transaction tx, which tenant.Begin opened, the private messages of each
// resource key that wait or are parked, and marks them discarded, through the function empty_private: a delete of a
// row calls it for the key of the row (ST-SUP-RP01-LC41). A message whose attempt a worker runs goes when it is done,
// and is discarded when the attempt ends in any other way. It gives how many messages it emptied.
func (q *Queue) EmptyPrivate(ctx context.Context, tx *sql.Tx, resourceKeys []string) (int64, error) {
	if q == nil || tx == nil {
		return 0, errors.New("outbox: EmptyPrivate needs the queue and the caller's transaction")
	}
	if len(resourceKeys) == 0 {
		return 0, nil
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var emptied int64
	// The keys go in their order, so two deletes of the same rows wait for each other and never in a cycle.
	keys := slices.Compact(slices.Sorted(slices.Values(resourceKeys)))
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(pg_catalog.sum(stego_outbox.empty_private(k.key)), 0)::bigint
	FROM pg_catalog.unnest($1::text[]) AS k(key)`, keys).Scan(&emptied); err != nil {
		return 0, canceled(ctx, fmt.Errorf("outbox: empty the private messages of a row: %w", err))
	}
	return emptied, nil
}

// now is the first argument of every statement that reads the time: the clock's time, or NULL for the database
// clock. Every statement and relay function reads it as COALESCE($1, clock_timestamp()).
func (q *Queue) now() any {
	if q == nil || q.clock == nil {
		return nil
	}
	return q.clock.Now()
}

const nowCTE = `now AS (SELECT COALESCE($1::timestamptz, pg_catalog.clock_timestamp()) AS t)`

// Check verifies that the queue table and the relay functions are there and that this role may run them. It
// changes no row.
func (q *Queue) Check(ctx context.Context) error {
	if ctx == nil || q == nil || q.db == nil {
		return errors.New("outbox: the check needs a context and a database")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var present bool
	if err := q.db.QueryRowContext(ctx, `SELECT pg_catalog.to_regclass('stego_outbox.messages') IS NOT NULL`).Scan(&present); err != nil || !present {
		return canceled(ctx, errors.New("outbox: the queue table is not there"))
	}
	for _, f := range relayFunctions {
		var permitted bool
		if err := q.db.QueryRowContext(ctx, `SELECT pg_catalog.has_function_privilege($1, 'EXECUTE')`, f).Scan(&permitted); err != nil || !permitted {
			return canceled(ctx, fmt.Errorf("outbox: the relay function %s is not there or may not run", f))
		}
	}
	return nil
}

// ValidateMessage checks one message with no database access (ST-SUP-RP01-LC01).
func ValidateMessage(message Message) error { return validateMessage(message, MaxPayloadBytes) }

// Enqueue writes messages inside the caller's transaction tx, which tenant.Begin opened (ST-SUP-RP01-LC01,
// ST-SUP-RP01-LC19). It checks every payload before it sends a statement, then takes a transaction-scoped advisory
// lock for each key, the tenant, the destination and the resource key, in a stable order before it allocates a
// sequence (ST-SUP-RP01-LC03), and writes each message with the tenant of the transaction under
// the tenant policy. When the queue serves a live event source, each message sends a notice through pg_notify,
// which PostgreSQL delivers only after the commit. Call Enqueue once for each transaction with the whole batch and
// commit only when it succeeds; a rollback removes the messages and their notices with the application write.
func (q *Queue) Enqueue(ctx context.Context, tx *sql.Tx, messages ...Message) error {
	_, err := q.enqueue(ctx, tx, false, messages)
	return err
}

// Received tells what Receive did with a message.
type Received int

const (
	// ReceivedWritten is a message that Receive wrote.
	ReceivedWritten Received = iota + 1
	// ReceivedDuplicate is a message whose ID the queue holds with the same kind and payload: Receive wrote nothing.
	ReceivedDuplicate
	// ReceivedDiffers is a message whose ID the queue holds with another kind or payload: Receive wrote nothing, and
	// the queue keeps the first message.
	ReceivedDiffers
)

// Receive writes one message that came from outside the service, such as a consumed Kafka record, inside the
// caller's transaction tx, as Enqueue does, but with ON CONFLICT (id) DO NOTHING: a message whose ID the queue holds
// already is not written again (ST-SUP-RP01-LC35). The caller derives the ID from the identity of the outside
// message, so a redelivery of it is a no-op while the queue keeps the first row, done or not. Receive then compares
// the kind and the payload of the row with the message, so the caller can refuse an identity used again for another
// message. It sends the notice of a live event source only for a message that it wrote.
func (q *Queue) Receive(ctx context.Context, tx *sql.Tx, message Message) (Received, error) {
	n, err := q.enqueue(ctx, tx, true, []Message{message})
	if err != nil {
		return 0, err
	}
	if n == 1 {
		return ReceivedWritten, nil
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var same bool
	err = tx.QueryRowContext(ctx, `SELECT payload = $2::bytea AND kind = $3 FROM stego_outbox.messages WHERE id = $1`,
		message.ID, []byte(message.Payload), message.Kind).Scan(&same)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return ReceivedDiffers, nil
	case err != nil:
		return 0, canceled(ctx, err)
	case same:
		return ReceivedDuplicate, nil
	}
	return ReceivedDiffers, nil
}

// enqueue writes messages in tx and gives how many it wrote. With once, a message whose ID the queue holds is left.
func (q *Queue) enqueue(ctx context.Context, tx *sql.Tx, once bool, messages []Message) (int64, error) {
	if tx == nil {
		return 0, errors.New("outbox: Enqueue needs the caller's transaction")
	}
	if len(messages) == 0 || len(messages) > MaxBatchSize {
		return 0, fmt.Errorf("outbox: a batch holds 1 to %d messages", MaxBatchSize)
	}
	seen := make(map[uuid.UUID]bool)
	for _, message := range messages {
		limit := q.PayloadLimit(message.Destination)
		if message.Private {
			limit = PrivatePayloadLimit(limit)
		}
		if err := validateMessage(message, limit); err != nil {
			return 0, err
		}
		if seen[message.ID] {
			return 0, errors.New("outbox: a message ID is twice in the batch")
		}
		seen[message.ID] = true
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var tenantID sql.NullString
	if err := tx.QueryRowContext(ctx, `SELECT pg_catalog.current_setting('app.tenant', true)`).Scan(&tenantID); err != nil {
		return 0, canceled(ctx, fmt.Errorf("outbox: read the tenant of the transaction: %w", err))
	}
	if tenantID.String == "" {
		return 0, errors.New("outbox: the transaction holds no tenant; open it with tenant.Begin")
	}
	keys := make(map[int64]bool)
	for _, message := range messages {
		keys[lockKey(tenantID.String, message.Destination, message.ResourceKey)] = true
	}
	ordered := make([]int64, 0, len(keys))
	for key := range keys {
		ordered = append(ordered, key)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i] < ordered[j] })
	for _, key := range ordered {
		if _, err := tx.ExecContext(ctx, `SELECT pg_catalog.pg_advisory_xact_lock($1)`, key); err != nil {
			return 0, canceled(ctx, err)
		}
	}
	conflict, written := "", int64(0)
	if once {
		conflict = "\n\t\t\tON CONFLICT (id) DO NOTHING"
	}
	for _, message := range messages {
		outgoing := message.OutgoingKey
		if outgoing == "" {
			outgoing = message.ID.String()
		}
		var partition, offset any
		if message.Position != nil {
			partition, offset = message.Position.Partition, message.Position.Offset
		}
		// The place of a record that comes again is the place of the first open message of its key from the same
		// partition with a higher offset, in the order of the claim; the advisory lock of the key above holds it
		// (ST-SUP-RP01-LC03).
		args := []any{q.now(), message.ID, tenantID.String, message.Destination, message.ResourceKey, message.Kind,
			[]byte(message.Payload), outgoing, message.Group, message.Principal, message.Origin, message.MustLand,
			message.Idempotent}
		statement := `WITH ` + nowCTE + `
			INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload, outgoing_key,
				group_id, principal, origin, must_land, idempotent, created_at, available_at)
			SELECT $2, $3, $4, $5, $6, $7::bytea, $8, $9, $10, $11, $12, $13, now.t, now.t FROM now`
		if message.Private {
			// Only a private message names the column private, so every other enqueue is as it was before the column.
			statement = `WITH ` + nowCTE + `
			INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload, outgoing_key,
				group_id, principal, origin, must_land, idempotent, private, created_at, available_at)
			SELECT $2, $3, $4, $5, $6, $7::bytea, $8, $9, $10, $11, $12, $13, true, now.t, now.t FROM now`
		}
		if message.Yields {
			// Only a message that yields names the column yields, as with the column private.
			statement = `WITH ` + nowCTE + `
			INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload, outgoing_key,
				group_id, principal, origin, must_land, idempotent, yields, created_at, available_at)
			SELECT $2, $3, $4, $5, $6, $7::bytea, $8, $9, $10, $11, $12, $13, true, now.t, now.t FROM now`
		}
		if message.Position != nil {
			// Only a message of the Kafka inbox, on the worker role, names the position columns (security review of
			// PR #457, L1).
			args = append(args, partition, offset)
			statement = `WITH ` + nowCTE + `
			INSERT INTO stego_outbox.messages (id, tenant_id, destination, resource_key, kind, payload, outgoing_key,
				group_id, principal, origin, must_land, idempotent, created_at, available_at, source_partition, source_offset, place)
			SELECT $2, $3, $4, $5, $6, $7::bytea, $8, $9, $10, $11, $12, $13, now.t, now.t, $14::integer, $15::bigint,
				(SELECT COALESCE(x.place, x.sequence) FROM stego_outbox.messages AS x
				WHERE x.tenant_id = $3 AND x.destination = $4 AND x.resource_key = $5
					AND x.state NOT IN ('done', 'discarded') AND x.source_partition = $14::integer AND x.source_offset > $15::bigint
				ORDER BY COALESCE(x.place, x.sequence), x.source_offset, x.sequence LIMIT 1)
			FROM now`
		}
		result, err := tx.ExecContext(ctx, statement+conflict, args...)
		if err != nil {
			return 0, canceled(ctx, err)
		}
		if n, err := result.RowsAffected(); err != nil || n != 1 {
			if err == nil && once && n == 0 {
				continue
			}
			return 0, canceled(ctx, fmt.Errorf("outbox: the insert of a message wrote %d rows", n))
		}
		written++
		if !q.notify {
			continue
		}
		// The notice is the message identity alone: any role that can connect may LISTEN (ST-SUP-RP01-LC21).
		if _, err := tx.ExecContext(ctx, `SELECT pg_catalog.pg_notify($1, $2)`, NoticeChannel, message.ID.String()); err != nil {
			return 0, canceled(ctx, err)
		}
	}
	return written, nil
}

// LockKey is the advisory lock that Enqueue takes for the messages of one key: the tenant, the destination and the
// resource key (ST-SUP-RP01-LC03). A caller that enqueues the messages of one transaction in more than one batch sorts
// them by it first, so every batch takes its locks in the one order of all transactions.
func LockKey(tenantID, destination, resourceKey string) int64 {
	return lockKey(tenantID, destination, resourceKey)
}

// lockKey is the advisory lock of one key: the tenant, the destination and the resource key (ST-SUP-RP01-LC03).
func lockKey(tenantID, destination, resourceKey string) int64 {
	hash := sha256.Sum256([]byte("stego-outbox\x00" + tenantID + "\x00" + destination + "\x00" + resourceKey))
	return int64(binary.BigEndian.Uint64(hash[:8]))
}

// Claim leases at most limit messages for lease, one for each key, through the relay function claim, the one
// statement that spans tenants (ST-SUP-RP01-LC19, ST-STD-TXN-R14). The function first moves each dispatching
// message whose lease has expired to outcome unknown, then claims, with SKIP LOCKED, the earliest message of each
// key that is not done or discarded and is due, in pending, outcome unknown or reconciling (ST-SUP-RP01-LC15). Both
// parts read one snapshot, so a key whose message the first part moves is claimed in the next claim, not in this
// one. A claim of a pending message moves it to dispatching and counts an attempt in the same statement
// (ST-SUP-RP01-LC22). Claim returns no delivery when the statement, a row scan or the row iteration fails
// (ST-SUP-RP01-LC04); the database may still hold the leases it wrote, and they expire (ST-SUP-RP01-LC04). A
// cancellation of ctx is returned as such (ST-SUP-RP01-LC05).
func (q *Queue) Claim(ctx context.Context, limit int, lease time.Duration) ([]Delivery, error) {
	return q.claim(ctx, "", false, limit, lease)
}

// ClaimDestination leases at most limit messages of destination for lease, one for each key, through the relay
// function claim_destination, as Claim does for every destination, but it reads, moves and leases only the
// messages of destination: the worker claims each registered destination with a claim of its own, so a destination
// whose attempts are slow, refused or at their deadline never delays the claim of another (ST-SUP-RP01-LC34). Each
// delivery also gives the failure code of the message's last attempt that did not end done (FailureCode).
func (q *Queue) ClaimDestination(ctx context.Context, destination string, limit int, lease time.Duration) ([]Delivery, error) {
	if !labelPattern.MatchString(destination) {
		return nil, errors.New("outbox: the claim needs a destination name")
	}
	return q.claim(ctx, destination, false, limit, lease)
}

// claim is Claim for every destination when destination is empty, and ClaimDestination otherwise. With ahead, which
// needs a destination, it passes over each message that yields, through the relay function claim_ahead
// (ST-SUP-RP01-LC43).
func (q *Queue) claim(ctx context.Context, destination string, ahead bool, limit int, lease time.Duration) ([]Delivery, error) {
	if limit < 1 || limit > MaxBatchSize || lease < time.Second || lease > 5*time.Minute {
		return nil, errors.New("outbox: the claim limit or the lease is out of its bounds")
	}
	if q == nil || q.db == nil {
		return nil, errors.New("outbox: the queue needs a database")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	token, err := uuid.NewRandom()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	sent := time.Now()
	var rows *sql.Rows
	switch {
	case destination == "":
		rows, err = q.db.QueryContext(ctx, `SELECT *, ''::text FROM stego_outbox.claim($1::timestamptz, $2::integer, $3::uuid, $4::bigint)`,
			q.now(), limit, token, lease.Milliseconds())
	case ahead:
		rows, err = q.db.QueryContext(ctx, `SELECT * FROM stego_outbox.claim_ahead($1::timestamptz, $2::integer, $3::uuid, $4::bigint, $5::text)`,
			q.now(), limit, token, lease.Milliseconds(), destination)
	default:
		rows, err = q.db.QueryContext(ctx, `SELECT * FROM stego_outbox.claim_destination($1::timestamptz, $2::integer, $3::uuid, $4::bigint, $5::text)`,
			q.now(), limit, token, lease.Milliseconds(), destination)
	}
	if err != nil {
		return nil, canceled(ctx, err)
	}
	defer rows.Close()
	var deliveries []Delivery
	for rows.Next() {
		var d Delivery
		var state string
		var dispatched sql.NullTime
		t, err := tenant.ScanRows(rows, &d.ID, &d.Destination, &d.ResourceKey, &d.Kind, &d.Payload, &d.OutgoingKey,
			&d.Principal, &d.Origin, &d.Group, &state, &d.Attempts, &d.Conflicts, &d.Lookups, &d.LeaseUntil, &dispatched,
			&d.FailureCode)
		if err != nil {
			return nil, canceled(ctx, err)
		}
		d.Tenant = t
		d.DispatchedAt = dispatched.Time
		d.Receipt = Receipt{ID: d.ID, Token: token, State: State(state)}
		d.leaseEnd = sent.Add(lease)
		deliveries = append(deliveries, d)
	}
	if err := rows.Err(); err != nil {
		return nil, canceled(ctx, err)
	}
	return deliveries, nil
}

// age gives the time from the enqueue of the claimed message d to now, on the clock of the queue, read in a short
// transaction of its tenant (ST-SUP-RP01-LC40).
func (q *Queue) age(ctx context.Context, d Delivery) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), operationTimeout)
	defer cancel()
	tx, err := tenant.Begin(ctx, q.db, d.Tenant, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return 0, err
	}
	defer func() { _ = tx.Rollback() }()
	var seconds float64
	if err := tx.QueryRowContext(ctx, `WITH `+nowCTE+` SELECT GREATEST(pg_catalog.date_part('epoch', now.t - m.created_at), 0)::float8
	FROM stego_outbox.messages AS m, now WHERE m.id = $2`, q.now(), d.ID).Scan(&seconds); err != nil {
		return 0, err
	}
	return time.Duration(seconds * float64(time.Second)), nil
}

// change is what one move of a claimed message writes besides its new state.
type change struct {
	delay       time.Duration // the wait until the message is due again
	dueAt       *time.Time    // the time the message is due again; it takes the place of delay
	attempts    int64         // added to the attempt count
	conflict    bool          // true counts one conflict in a row; false sets the count to zero
	lookup      bool          // true counts one status lookup
	failureCode string
	lease       time.Duration // for a move to dispatching: the new lease
	cause       string        // for a move to parked: the fixed cause class of the alert, or empty for the class of failureCode
}

// moved is the result of one move.
type moved struct {
	delay     time.Duration // from the enqueue to the move
	attempts  int64
	conflicts int64
	lookups   int64
	// discarded is true when the move ended a failed attempt of a private message whose row a delete removed: the
	// message is discarded instead (ST-SUP-RP01-LC41).
	discarded bool
}

// querier is the part of a *sql.DB or *sql.Tx that a move uses.
type querier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// move moves the claimed message of receipt to the state to through the relay function move, in tx when tx is not
// nil (ST-SUP-RP01-LC08). It refuses a transition that the state machine does not allow, with an error that names
// both states, and changes nothing. It returns false with no error when the lease of the receipt is no longer
// live, so a late result never counts (ST-SUP-RP01-LC02). On success it sets the receipt's state to the new state.
func (q *Queue) move(ctx context.Context, tx *sql.Tx, receipt *Receipt, to State, c change) (bool, moved, error) {
	if receipt == nil || receipt.ID == uuid.Nil || receipt.Token == uuid.Nil {
		return false, moved{}, errors.New("outbox: the receipt is not valid")
	}
	if !labelPattern.MatchString(c.failureCode) && c.failureCode != "" {
		return false, moved{}, errors.New("outbox: the failure code is not a short label")
	}
	if c.delay < 0 || c.delay > 24*time.Hour {
		return false, moved{}, errors.New("outbox: the delay is out of its bounds")
	}
	if err := Transition(receipt.State, to); err != nil {
		return false, moved{}, err
	}
	if err := ctx.Err(); err != nil {
		return false, moved{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var db querier = q.db
	if tx != nil {
		db = tx
	}
	var due any
	if c.dueAt != nil {
		due = *c.dueAt
	}
	// A park stores its cause class beside the failure code, so the dead letter gives both (ST-SUP-RP01-LC16).
	cause := ""
	if to == Parked {
		cause = parkCause(c)
	}
	var result, state string
	var seconds sql.NullFloat64
	var m moved
	err := db.QueryRowContext(ctx, `SELECT * FROM stego_outbox.move($1::timestamptz, $2::uuid, $3::uuid, $4::text, $5::text, $6::bigint, $7::timestamptz, $8::bigint, $9::boolean, $10::boolean, $11::text, $12::bigint, $13::text)`,
		q.now(), receipt.ID, receipt.Token, string(receipt.State), string(to), c.delay.Milliseconds(), due, c.attempts,
		c.conflict, c.lookup, c.failureCode, c.lease.Milliseconds(), cause).Scan(&result, &state, &seconds, &m.attempts,
		&m.conflicts, &m.lookups)
	if errors.Is(err, sql.ErrNoRows) {
		return false, moved{}, nil
	}
	if err != nil {
		return false, moved{}, canceled(ctx, err)
	}
	if result != "moved" {
		// The stored state does not allow the move: name both states (ST-SUP-RP01-LC08). Otherwise the lease is gone.
		if err := Transition(State(state), to); err != nil {
			return false, moved{}, &movedOnError{err: err}
		}
		return false, moved{}, nil
	}
	m.delay = time.Duration(seconds.Float64 * float64(time.Second))
	receipt.State = to
	m.discarded = State(state) == Discarded
	return true, m, nil
}

// movedOnError is the refusal of a move because the message moved on from the receipt's state, such as a message
// that another holder finished: the receipt's lease is gone. It names both states (ST-SUP-RP01-LC08).
type movedOnError struct{ err error }

func (e *movedOnError) Error() string { return e.err.Error() }
func (e *movedOnError) Unwrap() error { return e.err }

// release ends the lease of a claimed message and keeps its state, for a message that this worker cannot take a
// step for now, such as one whose destination it has no registration for.
func (q *Queue) release(ctx context.Context, tx *sql.Tx, receipt Receipt, delay time.Duration, failureCode string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var db querier = q.db
	if tx != nil {
		db = tx
	}
	var n int64
	err := db.QueryRowContext(ctx, `SELECT stego_outbox.release($1::timestamptz, $2::uuid, $3::uuid, $4::bigint, $5::text)`, q.now(), receipt.ID,
		receipt.Token, delay.Milliseconds(), failureCode).Scan(&n)
	if err != nil {
		return false, canceled(ctx, err)
	}
	return n == 1, nil
}

// acknowledge moves a delivered message to done, only while the receipt's lease is live, outside a tenant
// transaction and with no state hook; only the tests of the package use it. False means the lease is gone. It keeps
// the attempt count (ST-SUP-RP01-LC22).
func (q *Queue) acknowledge(ctx context.Context, receipt Receipt) (bool, error) {
	ok, _, err := q.move(ctx, nil, &receipt, Done, change{})
	return ok, err
}

// retry moves a claimed message back to pending, outside a tenant transaction and with no state hook; only the tests
// of the package use it. It moves it after a known failure, due again after delay, with the short
// failure code failureCode, never an error text that can hold a credential or the payload (ST-SUP-RP01-LC06). It
// keeps the message's identity, payload and outgoing key, and its attempt count (ST-SUP-RP01-LC03, ST-SUP-RP01-LC18). It never
// removes a message. False means the lease is gone.
func (q *Queue) retry(ctx context.Context, receipt Receipt, delay time.Duration, failureCode string) (bool, error) {
	if !labelPattern.MatchString(failureCode) {
		return false, errors.New("outbox: the failure code is not a short label")
	}
	ok, _, err := q.move(ctx, nil, &receipt, Pending, change{delay: delay, failureCode: failureCode})
	return ok, err
}

// BlockedMessage is one key whose earliest open message cannot be claimed now: it is leased, waits for its retry
// or its next step, or is parked. It holds no payload and no error text.
type BlockedMessage struct {
	TenantID     string
	Destination  string
	ResourceKey  string
	State        State
	Attempts     int64
	FailureCode  string
	AvailableAt  time.Time
	BlockedSince time.Time
}

// Blocked lists the keys that cannot progress now, oldest first, once each, through the relay function blocked
// (ST-SUP-RP01-LC06, ST-SUP-RP01-LC19). It is the operator's view of every tenant. limit is 1 to MaxBatchSize.
func (q *Queue) Blocked(ctx context.Context, limit int) ([]BlockedMessage, error) {
	if limit < 1 || limit > MaxBatchSize {
		return nil, errors.New("outbox: the blocked limit is out of its bounds")
	}
	if q == nil || q.db == nil {
		return nil, errors.New("outbox: the queue needs a database")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := q.db.QueryContext(ctx, `SELECT * FROM stego_outbox.blocked($1::timestamptz, $2::integer)`, q.now(), limit)
	if err != nil {
		return nil, canceled(ctx, err)
	}
	defer rows.Close()
	var blocked []BlockedMessage
	for rows.Next() {
		var item BlockedMessage
		var state string
		if err := rows.Scan(&item.TenantID, &item.Destination, &item.ResourceKey, &state, &item.Attempts,
			&item.FailureCode, &item.AvailableAt, &item.BlockedSince); err != nil {
			return nil, canceled(ctx, err)
		}
		item.State = State(state)
		blocked = append(blocked, item)
	}
	if err := rows.Err(); err != nil {
		return nil, canceled(ctx, err)
	}
	return blocked, nil
}

// DeadLetter is one parked message that waits for a person (ST-SUP-RP01-LC16). It holds no payload. FailureCode is
// the failure code of the message's last attempt, which is the code of the handler also when the attempts ran out, and
// Cause is the cause class of the park, one of ParkCauses.
type DeadLetter struct {
	ID          uuid.UUID
	Destination string
	ResourceKey string
	Kind        string
	ParkedFrom  State
	Attempts    int64
	FailureCode string
	Cause       string
	CreatedAt   time.Time
	ParkedAt    time.Time
}

// DeadLetters lists the parked messages of the tenant of tx, oldest first, and no message in another state
// (ST-SUP-RP01-LC16). The dead letters are the parked rows of the queue table. It runs under the tenant policy in
// the caller's transaction, which tenant.Begin opened, so it lists no message of another tenant
// (ST-SUP-RP01-LC19).
func (q *Queue) DeadLetters(ctx context.Context, tx *sql.Tx, limit int) ([]DeadLetter, error) {
	if limit < 1 || limit > MaxBatchSize {
		return nil, errors.New("outbox: the dead letter limit is out of its bounds")
	}
	if tx == nil {
		return nil, errors.New("outbox: DeadLetters needs a transaction of one tenant")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	rows, err := tx.QueryContext(ctx, `SELECT id, destination, resource_key, kind, parked_from, attempts,
		failure_code, COALESCE(park_cause, ''), created_at, parked_at
		FROM stego_outbox.messages WHERE state = 'parked' ORDER BY sequence LIMIT $1`, limit)
	if err != nil {
		return nil, canceled(ctx, err)
	}
	defer rows.Close()
	var dead []DeadLetter
	for rows.Next() {
		var item DeadLetter
		var from string
		if err := rows.Scan(&item.ID, &item.Destination, &item.ResourceKey, &item.Kind, &from, &item.Attempts,
			&item.FailureCode, &item.Cause, &item.CreatedAt, &item.ParkedAt); err != nil {
			return nil, canceled(ctx, err)
		}
		item.ParkedFrom = State(from)
		if item.Cause == "" {
			// A message that a release before the column park_cause parked: its failure code is the code of the park.
			item.Cause = parkCause(change{failureCode: item.FailureCode})
		}
		dead = append(dead, item)
	}
	if err := rows.Err(); err != nil {
		return nil, canceled(ctx, err)
	}
	return dead, nil
}

// purge removes at most limit parked messages that were parked before olderThan, only of the destinations in
// purgeable, and never one that left outcome unknown or reconciling, through the relay function purge_parked
// (ST-SUP-RP01-LC16). A discarded message is not parked, so purge never removes one.
func (q *Queue) purge(ctx context.Context, limit int, olderThan time.Duration, purgeable []string) (int64, error) {
	if limit < 1 || limit > MaxBatchSize || olderThan < 0 || olderThan > 90*24*time.Hour {
		return 0, errors.New("outbox: the purge limits are out of their bounds")
	}
	if purgeable == nil {
		purgeable = []string{}
	}
	names, err := json.Marshal(purgeable)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var n int64
	err = q.db.QueryRowContext(ctx, `SELECT stego_outbox.purge_parked($1::timestamptz, $2::integer, $3::bigint, $4::jsonb)`, q.now(), limit,
		olderThan.Milliseconds(), string(names)).Scan(&n)
	return n, canceled(ctx, err)
}

// MinRetention is the shortest retention of a done message (ST-SUP-RP01-LC24).
const MinRetention = time.Hour

// expireLeases moves at most 32 messages of any destination whose lease has expired to outcome unknown, through
// the relay function expire_leases, and returns how many it moved (security review of PR #411, L1).
func (q *Queue) expireLeases(ctx context.Context) (int64, error) {
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var n int64
	err := q.db.QueryRowContext(ctx, `SELECT stego_outbox.expire_leases($1::timestamptz)`, q.now()).Scan(&n)
	return n, canceled(ctx, err)
}

// purgeDone removes at most limit messages that reached done before the retention, through the relay function
// purge_done (ST-SUP-RP01-LC24). The function itself keeps every done message younger than MinRetention.
func (q *Queue) purgeDone(ctx context.Context, limit int, retention time.Duration) (int64, error) {
	if limit < 1 || limit > MaxBatchSize || retention < MinRetention {
		return 0, errors.New("outbox: the purge limits are out of their bounds")
	}
	ctx, cancel := context.WithTimeout(ctx, operationTimeout)
	defer cancel()
	var n int64
	err := q.db.QueryRowContext(ctx, `SELECT stego_outbox.purge_done($1::timestamptz, $2::integer, $3::bigint)`, q.now(), limit,
		retention.Milliseconds()).Scan(&n)
	return n, canceled(ctx, err)
}

// canceled returns the cancellation of ctx in the place of err when ctx ended, so a canceled queue operation
// returns the cancellation as such (ST-SUP-RP01-LC05).
func canceled(ctx context.Context, err error) error {
	if ctxErr := ctx.Err(); ctxErr != nil && err != nil {
		return ctxErr
	}
	return err
}

func validateMessage(message Message, limit int) error {
	if message.ID == uuid.Nil || !labelPattern.MatchString(message.Destination) || !labelPattern.MatchString(message.Kind) {
		return errors.New("outbox: the message identity, destination or kind is not valid")
	}
	if !validText(message.ResourceKey, MaxResourceKeyBytes) || message.ResourceKey == "" {
		return errors.New("outbox: the resource key is not valid")
	}
	if message.OutgoingKey != "" && !validText(message.OutgoingKey, MaxKeyBytes) {
		return errors.New("outbox: the outgoing idempotency key is not valid")
	}
	if !validText(message.Principal, MaxKeyBytes) || !validText(message.Origin, MaxKeyBytes) ||
		!validText(message.Group, MaxKeyBytes) {
		return errors.New("outbox: the staging principal, origin or group is not valid")
	}
	if len(message.Payload) == 0 || len(message.Payload) > limit || !utf8.Valid(message.Payload) {
		return errors.New("outbox: the payload size or encoding is not valid")
	}
	if message.Position != nil && (message.Position.Partition < 0 || message.Position.Offset < 0) {
		return errors.New("outbox: the source partition and offset are 0 or more")
	}
	if message.Position != nil && message.Private {
		return errors.New("outbox: a message of the Kafka inbox is not private")
	}
	if message.Yields && (message.Position != nil || message.Private) {
		return errors.New("outbox: a message that yields is not private and not of the Kafka inbox")
	}
	decoder := json.NewDecoder(bytes.NewReader(message.Payload))
	decoder.UseNumber()
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return errors.New("outbox: the payload is not one JSON object")
	}
	if err := validateJSONContainer(decoder, '{', 1); err != nil {
		return err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errors.New("outbox: the payload has data after the object")
	}
	return nil
}

// validText accepts valid UTF-8 of at most limit bytes with no NUL, so the text reaches a text column whole.
func validText(value string, limit int) bool {
	return len(value) <= limit && utf8.ValidString(value) && !strings.ContainsRune(value, 0)
}

func validateJSONContainer(decoder *json.Decoder, opener json.Delim, depth int) error {
	if depth > 32 {
		return errors.New("outbox: the payload nests deeper than 32 levels")
	}
	keys := make(map[string]bool)
	for decoder.More() {
		if opener == '{' {
			token, err := decoder.Token()
			if err != nil {
				return errors.New("outbox: the payload is not valid JSON")
			}
			key, ok := token.(string)
			if !ok || keys[key] || strings.ContainsRune(key, 0) {
				return errors.New("outbox: the payload has a duplicate or invalid member")
			}
			keys[key] = true
		}
		token, err := decoder.Token()
		if err != nil {
			return errors.New("outbox: the payload is not valid JSON")
		}
		if text, ok := token.(string); ok && strings.ContainsRune(text, 0) {
			// PostgreSQL keeps no NUL in a jsonb text value.
			return errors.New("outbox: the payload holds a NUL character")
		}
		if delimiter, ok := token.(json.Delim); ok {
			if delimiter != '{' && delimiter != '[' {
				return errors.New("outbox: the payload is not valid JSON")
			}
			if err := validateJSONContainer(decoder, delimiter, depth+1); err != nil {
				return err
			}
		}
	}
	closing, err := decoder.Token()
	if err != nil {
		return errors.New("outbox: the payload is not valid JSON")
	}
	if opener == '{' && closing != json.Delim('}') || opener == '[' && closing != json.Delim(']') {
		return errors.New("outbox: the payload is not valid JSON")
	}
	return nil
}
