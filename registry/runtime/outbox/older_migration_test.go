package outbox

// olderMigration is the migration text of the outbox of runtime v0.215.0, the release before the park cause (and of
// v0.216.0, whose outbox is the same), as Migration of that release gives it, with the role placeholders of
// Migration. Its move has twelve arguments. TestQueueOlderRelease runs it over the migration of this release
// (ST-SUP-RP01-LC16-T05, ST-SUP-RP01-LC16-T06; security review sec-52, L1).
const olderMigration = `CREATE SCHEMA IF NOT EXISTS stego_outbox;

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
	dispatched_at timestamptz,
	failure_code text NOT NULL DEFAULT '' CHECK (octet_length(failure_code) <= 128),
	parked_from text CHECK (parked_from IN ('dispatching', 'outcome_unknown', 'reconciling')),
	parked_at timestamptz,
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

DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_open_order') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_open_order ON stego_outbox.messages (tenant_id, destination, resource_key, sequence)
	WHERE state NOT IN ('done', 'discarded');
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_open_place') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_open_place ON stego_outbox.messages (tenant_id, destination, resource_key)
	WHERE state NOT IN ('done', 'discarded') AND place IS NOT NULL;
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_due') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_due ON stego_outbox.messages (available_at, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_done') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_done ON stego_outbox.messages (done_at) WHERE state = 'done';
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((pg_catalog.to_regclass('stego_outbox.messages_destination_due') IS NOT NULL), false) THEN
CREATE INDEX IF NOT EXISTS messages_destination_due ON stego_outbox.messages (destination, sequence)
	WHERE state IN ('pending', 'dispatching', 'outcome_unknown', 'reconciling');
END IF;
END $catalog$;

DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_class AS c WHERE c.oid = ('stego_outbox.messages')::pg_catalog.regclass AND c.relrowsecurity AND c.relforcerowsecurity)), false) THEN
ALTER TABLE stego_outbox.messages ENABLE ROW LEVEL SECURITY;
ALTER TABLE stego_outbox.messages FORCE ROW LEVEL SECURITY;
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_tenant' AND p.polcmd = '*' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[('{{runtime}}')::pg_catalog.regrole::pg_catalog.oid, ('{{worker}}')::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM '(tenant_id = current_setting(''app.tenant''::text, true))' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM '(tenant_id = current_setting(''app.tenant''::text, true))')), false) THEN
DROP POLICY IF EXISTS messages_tenant ON stego_outbox.messages;
CREATE POLICY messages_tenant ON stego_outbox.messages TO {{runtime}}, {{worker}}
	USING (tenant_id = pg_catalog.current_setting('app.tenant', true))
	WITH CHECK (tenant_id = pg_catalog.current_setting('app.tenant', true));
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_select' AND p.polcmd = 'r' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM NULL)), false) THEN
DROP POLICY IF EXISTS messages_relay_select ON stego_outbox.messages;
CREATE POLICY messages_relay_select ON stego_outbox.messages FOR SELECT TO {{relay}} USING (true);
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_update' AND p.polcmd = 'w' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM 'true')), false) THEN
DROP POLICY IF EXISTS messages_relay_update ON stego_outbox.messages;
CREATE POLICY messages_relay_update ON stego_outbox.messages FOR UPDATE TO {{relay}} USING (true) WITH CHECK (true);
END IF;
END $catalog$;
DO $catalog$ BEGIN
IF NOT coalesce((EXISTS (SELECT 1 FROM pg_catalog.pg_policy AS p WHERE p.polrelid = ('stego_outbox.messages')::pg_catalog.regclass AND p.polname = 'messages_relay_delete' AND p.polcmd = 'd' AND p.polpermissive AND (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(p.polroles) AS r) = (SELECT pg_catalog.array_agg(r ORDER BY r) FROM pg_catalog.unnest(ARRAY[({{relay_text}})::pg_catalog.regrole::pg_catalog.oid]) AS r) AND pg_catalog.pg_get_expr(p.polqual, p.polrelid) IS NOT DISTINCT FROM 'true' AND pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) IS NOT DISTINCT FROM NULL)), false) THEN
DROP POLICY IF EXISTS messages_relay_delete ON stego_outbox.messages;
CREATE POLICY messages_relay_delete ON stego_outbox.messages FOR DELETE TO {{relay}} USING (true);
END IF;
END $catalog$;

REVOKE ALL ON stego_outbox.messages FROM PUBLIC;
GRANT USAGE ON SCHEMA stego_outbox TO {{runtime}}, {{worker}};
GRANT USAGE, CREATE ON SCHEMA stego_outbox TO {{relay}};
-- Neither the request-path runtime role nor the worker role can update or delete a message, and each can insert
-- only the columns that Enqueue writes, so no row starts in a state other than pending: every state change goes
-- through the relay functions (ST-SUP-RP01-LC19).
REVOKE INSERT, UPDATE, DELETE ON stego_outbox.messages FROM {{runtime}}, {{worker}};
GRANT SELECT ON stego_outbox.messages TO {{runtime}}, {{worker}};
GRANT INSERT (id, tenant_id, destination, resource_key, kind, payload, outgoing_key, group_id, principal, origin,
	must_land, idempotent, created_at, available_at) ON stego_outbox.messages TO {{runtime}}, {{worker}};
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
		SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
			available_at = now.t, conflicts = 0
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
		SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
			available_at = now.t, conflicts = 0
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

CREATE OR REPLACE FUNCTION stego_outbox.move(p_now timestamptz, p_id uuid, p_token uuid, p_from text, p_to text,
	p_delay_ms bigint, p_due timestamptz, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text,
	p_lease_ms bigint)
RETURNS TABLE (r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint,
	r_lookups bigint)
LANGUAGE plpgsql VOLATILE SECURITY DEFINER SET search_path = pg_catalog, pg_temp
AS $fn$
DECLARE
	v_now timestamptz := COALESCE(p_now, pg_catalog.clock_timestamp());
	v_tenant text := NULLIF(pg_catalog.current_setting('app.tenant', true), '');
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
		done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END
	WHERE m.id = p_id AND m.lease_token = p_token AND m.lease_until > v_now AND m.state = p_from
		AND (v_tenant IS NULL OR m.tenant_id = v_tenant)
	RETURNING 'moved', m.state, pg_catalog.date_part('epoch', v_now - m.created_at), m.attempts, m.conflicts,
		m.lookups
	INTO r_result, r_state, r_delay, r_attempts, r_conflicts, r_lookups;
	IF FOUND THEN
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
		resolved_at = v_now, parked_from = NULL, parked_at = NULL, available_at = v_now, failure_code = '',
		conflicts = 0, lookups = 0, done_at = CASE WHEN p_to = 'done' THEN v_now ELSE m.done_at END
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
	SET state = 'outcome_unknown', lease_token = NULL, lease_until = NULL, failure_code = 'lease-expired',
		available_at = v_now, conflicts = 0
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
		parked_at = NULL, available_at = v_now, conflicts = 0, lookups = 0
	WHERE x.tenant_id = v_tenant AND x.destination = v_destination AND x.resource_key = v_key
		AND x.state = 'parked' AND x.failure_code = 'poison'
		AND (COALESCE(x.place, x.sequence), COALESCE(x.source_offset, -1), x.sequence) > (v_place, v_offset, v_sequence)
	RETURNING x.id, x.group_id;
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

DO $do$
DECLARE
	f text;
BEGIN
	FOREACH f IN ARRAY ARRAY[
		'stego_outbox.claim(timestamptz, integer, uuid, bigint)',
		'stego_outbox.claim_destination(timestamptz, integer, uuid, bigint, text)',
		'stego_outbox.move(timestamptz, uuid, uuid, text, text, bigint, timestamptz, bigint, boolean, boolean, text, bigint)',
		'stego_outbox.release(timestamptz, uuid, uuid, bigint, text)',
		'stego_outbox.purge_parked(timestamptz, integer, bigint, jsonb)',
		'stego_outbox.purge_done(timestamptz, integer, bigint)',
		'stego_outbox.expire_leases(timestamptz)',
		'stego_outbox.blocked(timestamptz, integer)',
		'stego_outbox.oldest(timestamptz)',
		'stego_outbox.resolve(timestamptz, uuid, text, text, text)',
		'stego_outbox.free_successors(timestamptz, uuid, text)'] LOOP
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM PUBLIC';
		EXECUTE 'REVOKE ALL ON FUNCTION ' || f || ' FROM {{runtime}}';
		EXECUTE 'GRANT EXECUTE ON FUNCTION ' || f || ' TO {{worker}}';
	END LOOP;
	-- Resolve runs on the request path too, in a transaction of the message's tenant.
	EXECUTE 'GRANT EXECUTE ON FUNCTION stego_outbox.resolve(timestamptz, uuid, text, text, text) TO {{runtime}}';
END
$do$;

DO $do$ BEGIN
	EXECUTE pg_catalog.format('SET LOCAL ROLE %I', pg_catalog.current_setting('stego.outbox_migration_role'));
END $do$;
-- CREATE was only for the relay functions: the relay role keeps USAGE.
REVOKE CREATE ON SCHEMA stego_outbox FROM {{relay}};
`
