-- A database that the migration job of the runtime v0.272.0, the last release with the tables of stego in the schema
-- public, made for the test service of this package, with at least one row in each table of the runtime, as pg_dump of
-- PostgreSQL 18 wrote it. TAG stands for the random part of the names of the roles. No release makes this text again, so
-- it never changes.

SET statement_timeout = 0;
SET lock_timeout = 0;
SET idle_in_transaction_session_timeout = 0;
SET transaction_timeout = 0;
SET client_encoding = 'UTF8';
SET standard_conforming_strings = on;
SELECT pg_catalog.set_config('search_path', '', false);
SET check_function_bodies = false;
SET xmloption = content;
SET client_min_messages = warning;
SET row_security = off;

CREATE SCHEMA stego_audit_sink;

ALTER SCHEMA stego_audit_sink OWNER TO svc_owner_TAG;

CREATE SCHEMA stego_outbox;

ALTER SCHEMA stego_outbox OWNER TO svc_owner_TAG;

CREATE SCHEMA stego_schema;

ALTER SCHEMA stego_schema OWNER TO svc_owner_TAG;

CREATE FUNCTION public.audit_boundary_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.boundary < OLD.boundary THEN
    RAISE EXCEPTION 'an anchor boundary only grows' USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.boundary > now() + interval '3600 seconds' THEN
    RAISE EXCEPTION 'an anchor boundary is at most one period ahead of now' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

ALTER FUNCTION public.audit_boundary_guard() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.audit_create_partition(month date) RETURNS boolean
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
  name text := 'audit_event_p' || to_char(month, 'YYYYMM');
BEGIN
  IF to_regclass(quote_ident('public') || '.' || quote_ident(name)) IS NOT NULL THEN
    RETURN false;
  END IF;
  EXECUTE format('CREATE TABLE %I.%I PARTITION OF %I.audit_event FOR VALUES FROM (%L) TO (%L)', 'public', name, 'public',
    to_char(month, 'YYYY-MM-DD') || ' 00:00:00+00', to_char(month + interval '1 month', 'YYYY-MM-DD') || ' 00:00:00+00');
  EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE OR TRUNCATE ON %I.%I FOR EACH STATEMENT EXECUTE FUNCTION %I.audit_reject_change()',
    name || '_reject_statement', 'public', name, 'public');
  RETURN true;
END
$$;

ALTER FUNCTION public.audit_create_partition(month date) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.audit_maintain() RETURNS TABLE(step_left boolean, checkpoint_tenant text, checkpoint_seq bigint, checkpoint_hash bytea)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '2s'
    AS $_$
DECLARE
  saved text := current_setting('app.tenant', true);
  today date := ((now()) AT TIME ZONE 'UTC')::date;
  cur date := date_trunc('month', today)::date;
  cutoff timestamp := date_trunc('month', today) - make_interval(months => 12);
  m date;
  i int;
  done boolean := false;
  old_name text;
  tenants text[] := '{}';
  seqs bigint[] := '{}';
  hashes bytea[] := '{}';
  t record;
  h bytea;
  left_over boolean;
BEGIN
  FOR i IN 0..3 LOOP
    m := (cur + make_interval(months => i))::date;
    IF to_regclass(quote_ident('public') || '.' || quote_ident('audit_event_p' || to_char(m, 'YYYYMM'))) IS NULL THEN
      PERFORM public.audit_create_partition(m);
      done := true;
      EXIT;
    END IF;
  END LOOP;
  IF NOT done THEN
    SELECT c.relname INTO old_name FROM pg_inherits inh JOIN pg_class c ON c.oid = inh.inhrelid
      WHERE inh.inhparent = 'public.audit_event'::regclass AND c.relname ~ '^audit_event_p[0-9]{6}$'
        AND to_date(right(c.relname, 6), 'YYYYMM') + interval '1 month' <= cutoff
      ORDER BY c.relname LIMIT 1;
    IF old_name IS NOT NULL THEN
      FOR t IN EXECUTE format('SELECT tenant_id, max(seq) AS seq FROM %I.%I GROUP BY tenant_id ORDER BY tenant_id',
          'public', old_name) LOOP
        EXECUTE format('SELECT hash FROM %I.%I WHERE tenant_id = $1 AND seq = $2', 'public', old_name)
          INTO h USING t.tenant_id, t.seq;
        PERFORM set_config('app.tenant', t.tenant_id, true);
        INSERT INTO public.audit_retention_checkpoints (tenant_id, seq, hash, partition_name) VALUES (t.tenant_id, t.seq, h, old_name);
        tenants := tenants || t.tenant_id;
        seqs := seqs || t.seq;
        hashes := hashes || h;
      END LOOP;
      EXECUTE format('DROP TABLE %I.%I', 'public', old_name);
    END IF;
  END IF;
  left_over := false;
  FOR i IN 0..3 LOOP
    m := (cur + make_interval(months => i))::date;
    IF to_regclass(quote_ident('public') || '.' || quote_ident('audit_event_p' || to_char(m, 'YYYYMM'))) IS NULL THEN
      left_over := true;
    END IF;
  END LOOP;
  IF NOT left_over THEN
    left_over := EXISTS (SELECT 1 FROM pg_inherits inh JOIN pg_class c ON c.oid = inh.inhrelid
      WHERE inh.inhparent = 'public.audit_event'::regclass AND c.relname ~ '^audit_event_p[0-9]{6}$'
        AND to_date(right(c.relname, 6), 'YYYYMM') + interval '1 month' <= cutoff);
  END IF;
  -- The caller's transaction ends with the tenant setting it had (ST-SUP-RP04-LC03).
  PERFORM set_config('app.tenant', coalesce(saved, ''), true);
  IF coalesce(array_length(tenants, 1), 0) = 0 THEN
    RETURN QUERY SELECT left_over, NULL::text, NULL::bigint, NULL::bytea;
  ELSE
    RETURN QUERY SELECT left_over, x.tenant, x.seq, x.hash
      FROM unnest(tenants, seqs, hashes) AS x(tenant, seq, hash);
  END IF;
END
$_$;

ALTER FUNCTION public.audit_maintain() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.audit_reject_change() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
  RAISE EXCEPTION 'the audit table rejects %', TG_OP USING ERRCODE = 'insufficient_privilege';
END
$$;

ALTER FUNCTION public.audit_reject_change() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.audit_sink_maintain() RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '2s'
    AS $_$
DECLARE
	v_month date := date_trunc('month', now() AT TIME ZONE 'UTC')::date;
	v_cutoff date := (v_month - make_interval(months => 12))::date;
	v_first text := stego_audit_sink.first_id(v_cutoff);
	v_end text;
	v_name text;
	v_count bigint;
	v_left boolean := false;
BEGIN
	-- The end of the former table, which covers each month before it.
	SELECT substring(pg_get_expr(c.relpartbound, c.oid) FROM 'TO \(''([^'']+)''\)$') INTO v_end
		FROM pg_class AS c WHERE c.oid = to_regclass('stego_audit_sink.entries_before') AND c.relispartition;
	FOR i IN 0..3 LOOP
		v_name := 'entries_p' || to_char(v_month + make_interval(months => i), 'YYYYMM');
		IF to_regclass('stego_audit_sink.' || v_name) IS NULL
			AND (v_end IS NULL OR stego_audit_sink.first_id((v_month + make_interval(months => i))::date) >= v_end) THEN
			PERFORM stego_audit_sink.add_month((v_month + make_interval(months => i))::date);
			RETURN true;
		END IF;
	END LOOP;
	SELECT c.relname INTO v_name FROM pg_inherits AS i JOIN pg_class AS c ON c.oid = i.inhrelid
		WHERE i.inhparent = 'stego_audit_sink.entries'::regclass AND ((c.relname ~ '^entries_p[0-9]{6}$'
			AND to_date(right(c.relname, 6), 'YYYYMM') < v_cutoff) OR (c.relname = 'entries_before' AND v_end <= v_first))
		ORDER BY c.relname LIMIT 1;
	IF v_name IS NOT NULL THEN
		EXECUTE format('DROP TABLE stego_audit_sink.%I', v_name);
		RETURN true;
	END IF;
	IF v_end IS NOT NULL THEN
		DELETE FROM stego_audit_sink.entries_before WHERE entry_id IN (SELECT b.entry_id FROM stego_audit_sink.entries_before AS b
			WHERE b.entry_id < v_first ORDER BY b.entry_id LIMIT 5000);
		GET DIAGNOSTICS v_count = ROW_COUNT;
		v_left := v_count = 5000;
	END IF;
	DELETE FROM stego_audit_sink.entries_anchors WHERE entry_id IN (SELECT a.entry_id FROM stego_audit_sink.entries_anchors AS a
		WHERE a.received_at < v_cutoff::timestamp AT TIME ZONE 'UTC' ORDER BY a.received_at LIMIT 5000);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	v_left := v_left OR v_count = 5000;
	DELETE FROM stego_audit_sink.entries_other WHERE entry_id IN (SELECT o.entry_id FROM stego_audit_sink.entries_other AS o
		WHERE o.received_at < v_cutoff::timestamp AT TIME ZONE 'UTC' LIMIT 5000);
	GET DIAGNOSTICS v_count = ROW_COUNT;
	RETURN v_left OR v_count = 5000;
END
$_$;

ALTER FUNCTION public.audit_sink_maintain() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_tenant text := pg_catalog.current_setting('app.tenant', true);
	v_old text;
	v_count bigint;
BEGIN
	IF pg_catalog.current_setting('transaction_isolation') <> 'read committed' THEN
		RAISE EXCEPTION 'authz_revocation_state: the transaction is not READ COMMITTED';
	END IF;
	IF p_state = 'done' AND NOT (SESSION_USER = ANY (ARRAY['svc_worker_TAG']::name[])) THEN
		RAISE EXCEPTION 'authz_revocation_state: only a hook role may report the state done';
	END IF;
	IF p_state IS NULL OR p_state NOT IN ('pending', 'done', 'parked', 'discarded') OR v_tenant IS NULL OR v_tenant = '' THEN
		RETURN false;
	END IF;
	PERFORM 1 FROM stego_outbox.messages AS m
		WHERE m.id = p_message AND m.destination = 'authz' AND m.state = p_state AND m.group_id = p_revocation::text
			AND m.tenant_id = v_tenant;
	IF NOT FOUND THEN
		RETURN false;
	END IF;
	SELECT t.state INTO v_old FROM "public".authz_revocation_tuples AS t
		WHERE t.message_id = p_message AND t.revocation_id = p_revocation AND t.tenant_id = v_tenant FOR UPDATE;
	IF NOT FOUND OR v_old = p_state OR v_old = 'done' OR v_old = 'discarded' THEN
		RETURN false;
	END IF;
	UPDATE "public".authz_revocation_tuples SET state = p_state WHERE message_id = p_message;
	SELECT pg_catalog.count(*) INTO v_count FROM "public".authz_revocation_tuples AS t
		WHERE t.revocation_id = p_revocation;
	UPDATE "public".authz_revocations AS r SET
		tuple_count = v_count,
		done = r.done + (p_state = 'done')::int,
		parked = r.parked + (p_state = 'parked')::int - (v_old = 'parked')::int,
		discarded = r.discarded + (p_state = 'discarded')::int
		WHERE r.id = p_revocation AND r.tenant_id = v_tenant;
	UPDATE "public".authz_revocations AS r SET
		token = (SELECT f.token FROM "public".authz_floor AS f WHERE f.only_row),
		completed_at = pg_catalog.now()
		WHERE r.id = p_revocation AND r.tenant_id = v_tenant AND r.done = r.tuple_count AND r.token = '';
	RETURN true;
END
$$;

ALTER FUNCTION public.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION public.authz_revocation_tuple_check() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_epoch bigint := (pg_catalog.pg_current_xact_id()::text::bigint >> 32) << 32;
BEGIN
	PERFORM 1 FROM stego_outbox.messages AS m, "public".authz_revocations AS r
		WHERE m.id = NEW.message_id AND m.destination = 'authz' AND m.group_id = NEW.revocation_id::text
			AND m.tenant_id = NEW.tenant_id AND r.id = NEW.revocation_id AND r.tenant_id = NEW.tenant_id
			AND pg_catalog.pg_xact_status((v_epoch | m.xmin::text::bigint)::text::xid8) = 'in progress'
			AND pg_catalog.pg_xact_status((v_epoch | r.xmin::text::bigint)::text::xid8) = 'in progress';
	IF NOT FOUND THEN
		RAISE EXCEPTION 'authz: a tuple row names no authz message of its revocation from the same transaction';
	END IF;
	RETURN NULL;
END
$$;

ALTER FUNCTION public.authz_revocation_tuple_check() OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION public.idempotency_guest_close(p_tenant text, p_guests text[], p_keys text[], p_headers bytea[], p_bodies bytea[]) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_closed bigint;
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'idempotency_guest_close: the tenant is not the tenant of the transaction';
	END IF;
	IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_guests) AS g (id) WHERE g.id IS NULL OR NOT pg_catalog.starts_with(g.id, 'guest:')) THEN
		RAISE EXCEPTION 'idempotency_guest_close: a principal is no guest';
	END IF;
	WITH closed AS (
		SELECT c.principal_id, c.key, c.headers, c.body
		FROM ROWS FROM (pg_catalog.unnest(p_guests), pg_catalog.unnest(p_keys), pg_catalog.unnest(p_headers), pg_catalog.unnest(p_bodies)) AS c (principal_id, key, headers, body)
	), entries AS (
		DELETE FROM public.idempotency_rows AS r USING closed AS c
		WHERE r.tenant_id = p_tenant AND r.principal_id = c.principal_id AND r.key = c.key
	)
	UPDATE public.idempotency_keys AS k SET response_code = 410, response_headers = c.headers, response_body = c.body
		FROM closed AS c WHERE k.tenant_id = p_tenant AND k.principal_id = c.principal_id AND k.key = c.key AND k.status = 'completed';
	GET DIAGNOSTICS v_closed = ROW_COUNT;
	RETURN v_closed;
END
$$;

ALTER FUNCTION public.idempotency_guest_close(p_tenant text, p_guests text[], p_keys text[], p_headers bytea[], p_bodies bytea[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.idempotency_guest_keys(p_tenant text, p_guests text[]) RETURNS TABLE(o_principal text, o_key text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'idempotency_guest_keys: the tenant is not the tenant of the transaction';
	END IF;
	IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_guests) AS g (id) WHERE g.id IS NULL OR NOT pg_catalog.starts_with(g.id, 'guest:')) THEN
		RAISE EXCEPTION 'idempotency_guest_keys: a principal is no guest';
	END IF;
	RETURN QUERY SELECT k.principal_id, k.key::text FROM public.idempotency_keys AS k
		WHERE k.tenant_id = p_tenant AND k.principal_id = ANY (p_guests) AND k.status = 'completed' AND k.expires_at > pg_catalog.now()
		ORDER BY k.principal_id, k.key;
END
$$;

ALTER FUNCTION public.idempotency_guest_keys(p_tenant text, p_guests text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.idempotency_keys_purge(p_now timestamp with time zone, p_limit integer) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_clock timestamptz := pg_catalog.clock_timestamp();
	v_now timestamptz := LEAST(COALESCE(p_now, v_clock), v_clock);
	v_count bigint;
BEGIN
	IF p_limit IS NULL OR p_limit < 1 OR p_limit > 10000 THEN
		RAISE EXCEPTION 'idempotency: the purge limit is 1 to 10000';
	END IF;
	WITH gone AS (
		DELETE FROM public.idempotency_keys WHERE (tenant_id, principal_id, key) IN (
			SELECT k.tenant_id, k.principal_id, k.key FROM public.idempotency_keys AS k
			WHERE k.expires_at <= v_now
			ORDER BY k.expires_at
			LIMIT p_limit)
		RETURNING tenant_id, principal_id, key
	), entries AS (
		DELETE FROM public.idempotency_rows AS r USING gone AS g
		WHERE r.tenant_id = g.tenant_id AND r.principal_id = g.principal_id AND r.key = g.key
	)
	SELECT pg_catalog.count(*) INTO v_count FROM gone;
	RETURN v_count;
END
$$;

ALTER FUNCTION public.idempotency_keys_purge(p_now timestamp with time zone, p_limit integer) OWNER TO svc_TAG_idempotency_purge;

CREATE FUNCTION public.stego_accept(p_tenant text, p_digest bytea, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_declared text[], p_max_members integer) RETURNS TABLE(o_outcome text, o_id uuid, o_roles text[])
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_id uuid;
	v_roles text[];
	v_accepted text;
	v_member boolean;
	v_outcome text;
BEGIN
	IF p_person IS NULL OR p_declared IS NULL THEN
		RAISE EXCEPTION 'stego_accept: no person or no roles';
	END IF;
	IF "public".stego_lock_members(p_tenant) THEN
		SELECT i.invitation_id, i.roles, i.accepted_by INTO v_id, v_roles, v_accepted FROM "public".stego_invitations AS i
			WHERE i.tenant_id = p_tenant AND i.digest = p_digest AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now();
	END IF;
	v_member := EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person);
	IF v_id IS NULL OR v_accepted <> p_person OR (v_accepted IS NOT NULL AND NOT v_member)
		OR NOT v_roles OPERATOR(pg_catalog.<@) p_declared OR 'admin'::text = ANY (v_roles) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid, NULL::text[];
		RETURN;
	END IF;
	IF v_accepted IS NOT NULL THEN
		RETURN QUERY SELECT 'again'::text, v_id, v_roles;
		RETURN;
	END IF;
	v_outcome := "public".stego_admit(p_tenant, p_person, p_sign_in_id, p_sign_in, 'invitation', v_id, v_roles, p_max_members);
	IF v_outcome = 'joined' THEN
		UPDATE "public".stego_invitations SET accepted_by = p_person WHERE invitation_id = v_id;
	END IF;
	RETURN QUERY SELECT v_outcome, v_id, v_roles;
END
$$;

ALTER FUNCTION public.stego_accept(p_tenant text, p_digest bytea, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_declared text[], p_max_members integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_accept_to_row(p_tenant text, p_id uuid, p_person text, p_sign_in bytea, p_max_guests integer, p_max_row integer, p_max_person integer, p_max_tenants integer) RETURNS TABLE(o_outcome text, o_member boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
	v "public".stego_share_invitations;
	v_member boolean;
	v_blocked timestamptz;
	v_account uuid := pg_catalog.substring(p_person, ':([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid;
	-- Each account that this sign-in opened, now or before, as in stego_admit.
	v_persons text[] := ARRAY(SELECT p_person UNION SELECT pg_catalog.split_part(p_person, ':', 1) || ':' || a.id
		FROM "public".stego_sign_in_changes AS c CROSS JOIN LATERAL (VALUES (c.account_id), (c.from_account)) AS a (id)
		WHERE c.sign_in = p_sign_in AND a.id IS NOT NULL);
BEGIN
	IF p_person IS NULL OR p_sign_in IS NULL OR p_max_guests IS NULL OR p_max_row IS NULL OR p_max_person IS NULL OR p_max_tenants IS NULL THEN
		RAISE EXCEPTION 'stego_accept_to_row: no person, no sign-in or no limit';
	END IF;
	IF "public".stego_lock_members(p_tenant) AND coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant), true) THEN
		SELECT * INTO v FROM "public".stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_id AND i.expires_at > pg_catalog.now();
	END IF;
	v_member := EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person);
	IF v.invitation_id IS NULL OR v.accepted_by <> p_person
		OR (v.accepted_by IS NULL AND NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = v.inviter)) THEN
		RETURN QUERY SELECT 'gone'::text, v_member;
		RETURN;
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND s.entity = v.entity AND s.row_id = v.row_id
		AND s.person = p_person AND s.relation = v.relation) THEN
		RETURN QUERY SELECT CASE WHEN v.accepted_by IS NULL THEN 'already' ELSE 'again' END, v_member;
		RETURN;
	END IF;
	IF v.accepted_by IS NOT NULL THEN
		-- The share of this invitation ended since, and one invitation gives one share.
		RETURN QUERY SELECT 'gone'::text, v_member;
		RETURN;
	END IF;
	SELECT max(b.blocked_at) INTO v_blocked FROM "public".stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in);
	IF v_blocked >= v.made_at THEN
		RETURN QUERY SELECT 'blocked'::text, v_member;
		RETURN;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || p_person, 0));
	-- stego_attach_sign_in moves a sign-in under this lock, from an account that holds no share. A person whose sign-in moved
	-- after the call read their account would get a share that nobody can open, so the call starts again.
	IF EXISTS (SELECT 1 FROM "public".stego_sign_in_changes AS c WHERE c.from_account = v_account)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_sign_ins AS s WHERE s.account_id = v_account) THEN
		RAISE EXCEPTION 'stego_accept_to_row: the sign-in of the person opens another account now' USING ERRCODE = '40001';
	END IF;
	IF (SELECT count(*) FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND s.person = p_person) >= p_max_person
		OR (SELECT count(DISTINCT s.person) FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND s.entity = v.entity AND s.row_id = v.row_id AND s.person <> p_person) >= p_max_row
		OR (NOT v_member AND (SELECT count(DISTINCT s.person) FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member AND s.person <> p_person) >= p_max_guests)
		OR (SELECT count(DISTINCT s.tenant_id) FROM "public".stego_shares AS s JOIN "public".stego_tenants AS t ON t.tenant_id = s.tenant_id
			WHERE s.person = p_person AND s.tenant_id <> p_tenant AND t.retired_at IS NULL) >= p_max_tenants THEN
		RETURN QUERY SELECT 'full'::text, v_member;
		RETURN;
	END IF;
	INSERT INTO "public".stego_shares (tenant_id, entity, row_id, person, relation, member, invitation_id)
		VALUES (p_tenant, v.entity, v.row_id, p_person, v.relation, v_member, v.invitation_id);
	UPDATE "public".stego_share_invitations SET accepted_by = p_person WHERE invitation_id = v.invitation_id;
	RETURN QUERY SELECT 'shared'::text, v_member;
END
$_$;

ALTER FUNCTION public.stego_accept_to_row(p_tenant text, p_id uuid, p_person text, p_sign_in bytea, p_max_guests integer, p_max_row integer, p_max_person integer, p_max_tenants integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_account_exists(p_account uuid) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT EXISTS (SELECT 1 FROM "public".stego_accounts AS a WHERE a.account_id = p_account)
$$;

ALTER FUNCTION public.stego_account_exists(p_account uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_account_of(p_issuer text, p_subject text) RETURNS TABLE(o_account uuid, o_sign_in uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT s.account_id, s.sign_in_id FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject
$$;

ALTER FUNCTION public.stego_account_of(p_issuer text, p_subject text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_add_member(p_person text, p_tenant text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_room boolean := "public".stego_member_room(p_person);
BEGIN
	IF NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE person = p_person AND tenant_id = p_tenant) THEN
		IF NOT v_room THEN
			RETURN false;
		END IF;
		INSERT INTO "public".stego_members (person, tenant_id, added_at) VALUES (p_person, p_tenant, pg_catalog.clock_timestamp());
		-- The operator admits the person, so a block of an administrator ends.
		DELETE FROM "public".stego_join_blocks WHERE tenant_id = p_tenant AND person = p_person;
	END IF;
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) VALUES (p_tenant, p_person, 'admin'::text) ON CONFLICT DO NOTHING;
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_add_member(p_person text, p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_admin_again(p_tenant text, p_person text) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, 'admin'::text WHERE "public".stego_lock_members(p_tenant)
		AND EXISTS (SELECT 1 FROM "public".stego_directory_users AS u JOIN "public".stego_directories AS d ON d.directory_id = u.directory_id
			WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active AND u.was_admin_at > pg_catalog.now() - interval '30 days')
		AND NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text)
$$;

ALTER FUNCTION public.stego_admin_again(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_admit(p_tenant text, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_way text, p_source uuid, p_roles text[], p_max_members integer) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_made timestamptz;
	-- Each account that this sign-in opened, now or before: a person who was removed and then took a sign-in off their
	-- account, or moved it, is the same person.
	v_persons text[] := ARRAY(SELECT p_person UNION SELECT pg_catalog.split_part(p_person, ':', 1) || ':' || a.id
		FROM "public".stego_sign_in_changes AS c CROSS JOIN LATERAL (VALUES (c.account_id), (c.from_account)) AS a (id)
		WHERE c.sign_in = p_sign_in AND a.id IS NOT NULL);
BEGIN
	IF p_person IS NULL OR p_sign_in_id IS NULL OR p_sign_in IS NULL OR p_source IS NULL OR p_way IS NULL OR p_way NOT IN ('invitation', 'domain', 'directory')
		OR p_max_members IS NULL OR p_max_members < 1 THEN
		RAISE EXCEPTION 'stego_admit: no person, no sign-in, no way or no limit';
	END IF;
	IF p_roles IS NULL OR pg_catalog.cardinality(p_roles) NOT BETWEEN 1 AND 8 OR pg_catalog.array_position(p_roles, NULL) IS NOT NULL
		OR 'admin'::text = ANY (p_roles) AND NOT (p_way = 'directory' AND "public".stego_directory_gives_admin(p_tenant)) THEN
		RAISE EXCEPTION 'stego_admit: no roles, or the admin role';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN 'inactive';
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN 'already';
	END IF;
	IF p_way = 'invitation' THEN
		SELECT i.made_at INTO v_made FROM "public".stego_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_source;
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in)
		AND (v_made IS NULL OR b.blocked_at >= v_made)) THEN
		RETURN 'blocked';
	END IF;
	IF (SELECT count(*) FROM "public".stego_members WHERE tenant_id = p_tenant) >= p_max_members THEN
		RETURN 'tenant_full';
	END IF;
	IF NOT "public".stego_member_room(p_person) THEN
		RETURN 'member_limit';
	END IF;
	DELETE FROM "public".stego_join_blocks AS b WHERE b.tenant_id = p_tenant AND (b.person = ANY (v_persons) OR b.sign_in = p_sign_in);
	INSERT INTO "public".stego_members (person, tenant_id, added_at) VALUES (p_person, p_tenant, pg_catalog.clock_timestamp());
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM (SELECT DISTINCT pg_catalog.unnest(p_roles) AS role) AS r;
	INSERT INTO "public".stego_joins (tenant_id, person, way, source_id, sign_in_id, sign_in) VALUES (p_tenant, p_person, p_way, p_source, p_sign_in_id, p_sign_in);
	PERFORM "public".stego_directory_joined(p_tenant, p_person, p_sign_in);
	RETURN 'joined';
END
$$;

ALTER FUNCTION public.stego_admit(p_tenant text, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_way text, p_source uuid, p_roles text[], p_max_members integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_allow_guests(p_tenant text, p_allowed boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_allowed IS NULL THEN
		RAISE EXCEPTION 'stego_allow_guests: no choice';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	IF coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant), true) = p_allowed THEN
		RETURN false;
	END IF;
	INSERT INTO "public".stego_guest_choices (tenant_id, allowed, changed_at) VALUES (p_tenant, p_allowed, pg_catalog.now())
		ON CONFLICT (tenant_id) DO UPDATE SET allowed = excluded.allowed, changed_at = excluded.changed_at;
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_allow_guests(p_tenant text, p_allowed boolean) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_alone(p_tenant text, p_person text) RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF EXISTS (SELECT 1 FROM "public".stego_members AS m JOIN "public".stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND m.tenant_id <> p_tenant AND t.retired_at IS NULL) THEN
		RETURN false;
	END IF;
	-- A service with guests has the table of the shares: a guest opens a row of a tenant that they are no member of. The
	-- statement that names the table is planned only where the table is.
	IF pg_catalog.to_regclass('"public"' || '.stego_shares') IS NOT NULL THEN
		IF EXISTS (SELECT 1 FROM "public".stego_shares AS s JOIN "public".stego_tenants AS t ON t.tenant_id = s.tenant_id
			WHERE s.person = p_person AND s.tenant_id <> p_tenant AND t.retired_at IS NULL) THEN
			RETURN false;
		END IF;
	END IF;
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_alone(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_any_sign_in(p_tenant text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT coalesce((SELECT any_sign_in FROM "public".stego_company_sign_in WHERE tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)), false)
$$;

ALTER FUNCTION public.stego_any_sign_in(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_attach_sign_in(p_account uuid, p_via uuid, p_issuer text, p_subject text, p_type text, p_checked uuid) RETURNS TABLE(o_outcome text, o_sign_in uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_other uuid;
	v_sign_in uuid;
	v_person text;
BEGIN
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_other FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	PERFORM 1 FROM "public".stego_accounts AS a WHERE a.account_id IN (p_account, v_other) ORDER BY a.account_id FOR UPDATE;
	-- A detach may have ended while this one waited for the accounts.
	SELECT s.account_id, s.sign_in_id INTO v_other, v_sign_in FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF NOT EXISTS (SELECT 1 FROM "public".stego_sign_ins AS s WHERE s.sign_in_id = p_via AND s.account_id = p_account) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid;
	ELSIF v_other = p_account THEN
		RETURN QUERY SELECT 'again'::text, v_sign_in;
	ELSIF (SELECT count(*) FROM "public".stego_sign_ins AS s WHERE s.account_id = p_account) >= 10 THEN
		RETURN QUERY SELECT 'full'::text, NULL::uuid;
	ELSIF (SELECT count(*) FROM "public".stego_sign_in_changes AS c WHERE c.account_id = p_account AND c.change NOT IN ('detached', 'ended')
		AND c.changed_at > pg_catalog.now() - interval '1 day') >= 20 THEN
		RETURN QUERY SELECT 'often'::text, NULL::uuid;
	ELSIF v_other IS NULL THEN
		INSERT INTO "public".stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, p_account) RETURNING sign_in_id INTO v_sign_in;
		INSERT INTO "public".stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
			VALUES ('attached', p_account, v_sign_in, p_issuer, pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8')), p_via);
		RETURN QUERY SELECT 'attached'::text, v_sign_in;
	ELSE
		-- The lock of the person that stego_member_room takes, so no membership comes while the sign-in moves.
		v_person := p_type || ':' || v_other;
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
		IF v_other IS DISTINCT FROM p_checked OR EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = v_person) THEN
			RETURN QUERY SELECT 'taken'::text, NULL::uuid;
			RETURN;
		END IF;
		-- A guest holds rows of a tenant and is no member of it. Only a service with guests has the table, and the statement
		-- that names it is planned only there.
		IF pg_catalog.to_regclass('"public"' || '.stego_shares') IS NOT NULL THEN
			IF EXISTS (SELECT 1 FROM "public".stego_shares AS h WHERE h.person = v_person) THEN
				RETURN QUERY SELECT 'taken'::text, NULL::uuid;
				RETURN;
			END IF;
		END IF;
		UPDATE "public".stego_sign_ins AS s SET account_id = p_account, attached_at = pg_catalog.now() WHERE s.sign_in_id = v_sign_in;
		INSERT INTO "public".stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, from_account, by_sign_in)
			VALUES ('moved', p_account, v_sign_in, p_issuer, pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8')), v_other, p_via);
		RETURN QUERY SELECT 'moved'::text, v_sign_in;
	END IF;
END
$$;

ALTER FUNCTION public.stego_attach_sign_in(p_account uuid, p_via uuid, p_issuer text, p_subject text, p_type text, p_checked uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_block_join(p_tenant text, p_person text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_block_join: the tenant % is retired', p_tenant;
	END IF;
	-- The time is that of now and not of the start of the transaction, which can be before a join that it waited for.
	INSERT INTO "public".stego_join_blocks (tenant_id, person, blocked_at, sign_in)
		SELECT p_tenant, p_person, pg_catalog.clock_timestamp(), (SELECT j.sign_in FROM "public".stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = p_person)
		ON CONFLICT (tenant_id, person) DO UPDATE SET sign_in = coalesce(excluded.sign_in, stego_join_blocks.sign_in), blocked_at = excluded.blocked_at, by_directory = false;
END
$$;

ALTER FUNCTION public.stego_block_join(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_claim_refuse(p_tenant text, p_id uuid, p_person text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM "public".stego_company_proofs WHERE tenant_id = p_tenant AND proof_id = p_id AND kind = 'admin' AND loss_id = (SELECT l.loss_id FROM "public".stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed)) THEN
		RETURN false;
	END IF;
	UPDATE "public".stego_admin_losses AS l SET closed = true WHERE l.tenant_id = p_tenant
		AND EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person AND m.added_at < l.lost_at);
	IF FOUND THEN
		DELETE FROM "public".stego_company_proofs WHERE tenant_id = p_tenant AND kind = 'admin';
		RETURN true;
	END IF;
	RETURN false;
END
$$;

ALTER FUNCTION public.stego_claim_refuse(p_tenant text, p_id uuid, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_claims_of(p_tenant text) RETURNS TABLE(o_id uuid, o_person text, o_asked_at timestamp with time zone, o_seen_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT proof_id, person, asked_at, seen_at FROM "public".stego_company_proofs WHERE tenant_id = p_tenant AND kind = 'admin' AND loss_id = (SELECT l.loss_id FROM "public".stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed) AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (seen_at IS NOT NULL OR asked_at > pg_catalog.now() - interval '86400 seconds') ORDER BY asked_at, proof_id
$$;

ALTER FUNCTION public.stego_claims_of(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_company_member(p_tenant text, p_person text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT EXISTS (SELECT 1 FROM "public".stego_joins WHERE tenant_id = p_tenant AND person = p_person AND way IN ('domain', 'directory'))
$$;

ALTER FUNCTION public.stego_company_member(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_company_sign_in_of(p_tenant text, p_person text) RETURNS uuid
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT coalesce((SELECT a.o_sign_in FROM "public".stego_directories AS d JOIN "public".stego_directory_users AS u ON u.directory_id = d.directory_id,
		LATERAL "public".stego_account_of(d.issuer, u.external_id) AS a WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active), (SELECT j.sign_in_id FROM "public".stego_joins AS j WHERE j.tenant_id = p_tenant AND j.person = p_person AND j.way IN ('domain', 'directory')))
$$;

ALTER FUNCTION public.stego_company_sign_in_of(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_detach_sign_in(p_account uuid, p_via uuid, p_sign_in uuid, p_trusted text[]) RETURNS TABLE(o_outcome text, o_issuer text, o_subject text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_issuer text;
	v_subject text;
BEGIN
	PERFORM 1 FROM "public".stego_accounts AS a WHERE a.account_id = p_account FOR UPDATE;
	IF NOT EXISTS (SELECT 1 FROM "public".stego_sign_ins AS s WHERE s.sign_in_id = p_via AND s.account_id = p_account) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::text, NULL::text;
		RETURN;
	END IF;
	SELECT s.issuer, s.subject INTO v_issuer, v_subject FROM "public".stego_sign_ins AS s WHERE s.sign_in_id = p_sign_in AND s.account_id = p_account;
	IF NOT FOUND THEN
		RETURN QUERY SELECT 'unknown'::text, NULL::text, NULL::text;
	ELSIF NOT EXISTS (SELECT 1 FROM "public".stego_sign_ins AS s WHERE s.account_id = p_account AND s.sign_in_id <> p_sign_in AND s.issuer = ANY (p_trusted)) THEN
		RETURN QUERY SELECT 'last'::text, NULL::text, NULL::text;
	ELSE
		DELETE FROM "public".stego_sign_ins AS s WHERE s.sign_in_id = p_sign_in;
		INSERT INTO "public".stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
			VALUES ('detached', p_account, p_sign_in, v_issuer, pg_catalog.sha256(pg_catalog.convert_to(v_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(v_subject, 'UTF8')), p_via);
		RETURN QUERY SELECT 'detached'::text, v_issuer, v_subject;
	END IF;
END
$$;

ALTER FUNCTION public.stego_detach_sign_in(p_account uuid, p_via uuid, p_sign_in uuid, p_trusted text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory(p_tenant text) RETURNS TABLE(o_id uuid, o_issuer text, o_company text, o_role text, o_domain_too boolean, o_gives_admin boolean, o_made_by text, o_made_at timestamp with time zone, o_matched_at timestamp with time zone, o_users bigint, o_active bigint, o_waiting bigint, o_groups bigint)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.directory_id, d.issuer, d.company, d.default_role, d.domain_too, d.gives_admin, d.made_by, d.made_at, d.matched_at, u.users, u.active, u.waiting,
		(SELECT count(*) FROM "public".stego_directory_groups AS g WHERE g.directory_id = d.directory_id)
	FROM "public".stego_directories AS d, LATERAL (SELECT count(*) AS users, count(*) FILTER (WHERE active) AS active,
		count(*) FILTER (WHERE active AND person IS NULL) AS waiting FROM "public".stego_directory_users AS u WHERE u.directory_id = d.directory_id) AS u
	WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

ALTER FUNCTION public.stego_directory(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_alone(p_tenants text[]) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT tenant_id FROM "public".stego_directories WHERE tenant_id = ANY (p_tenants) AND NOT domain_too
$$;

ALTER FUNCTION public.stego_directory_alone(p_tenants text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_bind(p_tenant text, p_directory uuid, p_id uuid, p_subject_type text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_person text;
BEGIN
	IF p_directory IS DISTINCT FROM "public".stego_hold_directory(p_tenant) THEN
		RETURN;
	END IF;
	SELECT p_subject_type || ':' || a.o_account INTO v_person FROM "public".stego_directories AS d JOIN "public".stego_directory_users AS u ON u.directory_id = d.directory_id,
		LATERAL "public".stego_account_of(d.issuer, u.external_id) AS a WHERE d.directory_id = p_directory AND u.user_id = p_id AND u.external_id <> '';
	UPDATE "public".stego_directory_users SET person = v_person WHERE directory_id = p_directory AND user_id = p_id AND person IS NULL AND v_person IS NOT NULL
		AND EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = v_person)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_directory_users AS u WHERE u.directory_id = p_directory AND u.person = v_person);
END
$$;

ALTER FUNCTION public.stego_directory_bind(p_tenant text, p_directory uuid, p_id uuid, p_subject_type text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_connect(p_tenant text, p_id uuid, p_issuer text, p_company text, p_role text, p_person text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_role = 'admin'::text THEN
		RAISE EXCEPTION 'stego_directory_connect: a directory has no admin role for everybody';
	END IF;
	IF "public".stego_hold_directory(p_tenant) IS NOT NULL THEN
		RETURN 'exists';
	END IF;
	INSERT INTO "public".stego_directories (directory_id, tenant_id, issuer, company, default_role, made_by)
		VALUES (p_id, p_tenant, p_issuer, p_company, p_role, p_person);
	RETURN 'made';
END
$$;

ALTER FUNCTION public.stego_directory_connect(p_tenant text, p_id uuid, p_issuer text, p_company text, p_role text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_disconnect(p_tenant text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	DELETE FROM "public".stego_directory_grants WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_directories WHERE directory_id = v_directory;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_disconnect(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_drift(p_tenant text, p_declared text[], p_limit integer) RETURNS TABLE(o_person text, o_out boolean, o_roles text, o_held text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT m.o_person, NOT m.o_active, pg_catalog.array_to_string(m.o_roles, ','), (SELECT pg_catalog.string_agg(r.role, ',' ORDER BY r.role COLLATE "C") FROM "public".stego_member_roles AS r
			WHERE r.tenant_id = p_tenant AND r.person = m.o_person)
	FROM "public".stego_directory_means(p_tenant, p_declared) AS m
	JOIN "public".stego_directory_users AS u ON u.user_id = m.o_user
	JOIN "public".stego_members AS s ON s.tenant_id = p_tenant AND s.person = m.o_person
	WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND CASE WHEN m.o_active THEN m.o_roles IS DISTINCT FROM ARRAY(SELECT g.role COLLATE "C" FROM "public".stego_directory_grants AS g WHERE g.tenant_id = p_tenant AND g.person = m.o_person ORDER BY 1)
			ELSE s.added_at <= u.changed_at END
	-- Those who lose a place or the admin role come first, so one transaction sees whether an administrator is left.
	ORDER BY m.o_active AND 'admin'::text = ANY (m.o_roles), m.o_active AND NOT EXISTS (SELECT 1 FROM "public".stego_directory_grants AS g
		WHERE g.tenant_id = p_tenant AND g.person = m.o_person AND g.role = 'admin'::text AND NOT g.by_hand), m.o_person COLLATE "C" LIMIT p_limit
$$;

ALTER FUNCTION public.stego_directory_drift(p_tenant text, p_declared text[], p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_drop_group(p_tenant text, p_directory uuid, p_id uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_directory IS DISTINCT FROM "public".stego_hold_directory(p_tenant) THEN
		RETURN false;
	END IF;
	DELETE FROM "public".stego_directory_groups WHERE directory_id = p_directory AND group_id = p_id;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_drop_group(p_tenant text, p_directory uuid, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_drop_user(p_tenant text, p_directory uuid, p_id uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_directory IS DISTINCT FROM "public".stego_hold_directory(p_tenant) THEN
		RETURN false;
	END IF;
	-- The caller took the member out before, for a bound person.
	PERFORM "public".stego_directory_shut(p_tenant, u.sign_in) FROM "public".stego_directory_users AS u WHERE u.directory_id = p_directory AND u.user_id = p_id;
	DELETE FROM "public".stego_directory_users WHERE directory_id = p_directory AND user_id = p_id;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_drop_user(p_tenant text, p_directory uuid, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_forget(p_tenant text, p_person text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
	v_user uuid;
BEGIN
	IF EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person) THEN
		RETURN false;
	END IF;
	FOR v_user IN SELECT u.user_id FROM "public".stego_directory_users AS u JOIN "public".stego_directories AS d ON d.directory_id = u.directory_id
			WHERE d.directory_id = v_directory AND (u.person = p_person OR u.person IS NULL AND EXISTS (SELECT 1 FROM "public".stego_account_of(d.issuer, u.external_id) AS a
				WHERE u.external_id <> '' AND pg_catalog.right(p_person, 37) = ':' || a.o_account)) LOOP
		PERFORM "public".stego_directory_drop_user(p_tenant, v_directory, v_user);
	END LOOP;
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_directory_forget(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_gives_admin(p_tenant text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT EXISTS (SELECT 1 FROM "public".stego_directories WHERE tenant_id = p_tenant AND gives_admin)
$$;

ALTER FUNCTION public.stego_directory_gives_admin(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_grant(p_tenant text, p_person text, p_roles text[], p_new boolean) RETURNS SETOF text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_lost boolean;
BEGIN
	IF p_roles IS NULL OR p_new IS NULL OR "public".stego_hold_directory(p_tenant) IS NULL OR 'admin'::text = ANY (p_roles)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_directories WHERE tenant_id = p_tenant AND gives_admin) THEN
		RAISE EXCEPTION 'stego_directory_grant: no directory, no roles, or the admin role that the directory may not give';
	END IF;
	INSERT INTO "public".stego_directory_grants (tenant_id, person, role, by_hand)
		SELECT p_tenant, p_person, r.role, NOT p_new FROM "public".stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person AND r.role = ANY (p_roles) ON CONFLICT DO NOTHING;
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM pg_catalog.unnest(p_roles) AS r (role) ON CONFLICT DO NOTHING;
	INSERT INTO "public".stego_directory_grants (tenant_id, person, role, by_hand) SELECT p_tenant, p_person, r.role, false FROM pg_catalog.unnest(p_roles) AS r (role) ON CONFLICT DO NOTHING;
	DELETE FROM "public".stego_member_roles AS r USING "public".stego_directory_grants AS g WHERE g.tenant_id = p_tenant AND g.person = p_person AND g.role <> ALL (p_roles)
		AND NOT g.by_hand AND r.tenant_id = p_tenant AND r.person = p_person AND r.role = g.role;
	v_lost := FOUND;
	DELETE FROM "public".stego_directory_grants WHERE tenant_id = p_tenant AND person = p_person AND role <> ALL (p_roles);
	IF v_lost THEN
		PERFORM "public".stego_end_invitations(p_tenant, p_person);
	END IF;
	IF NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND person = p_person) THEN
		PERFORM "public".stego_drop_member(p_tenant, p_person);
	END IF;
	RETURN QUERY SELECT r.role FROM "public".stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person ORDER BY r.role COLLATE "C";
END
$$;

ALTER FUNCTION public.stego_directory_grant(p_tenant text, p_person text, p_roles text[], p_new boolean) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_group_roles(p_tenant text, p_id uuid, p_roles text[]) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	UPDATE "public".stego_directory_groups SET roles = p_roles WHERE directory_id = v_directory AND group_id = p_id;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_group_roles(p_tenant text, p_id uuid, p_roles text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_groups_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_member uuid, p_offset bigint, p_limit integer) RETURNS TABLE(o_total bigint, o_id uuid, o_external text, o_name text, o_roles text, o_members bigint, o_made_at timestamp with time zone, o_changed_at timestamp with time zone, o_version bigint)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	WITH found AS (SELECT g.* FROM "public".stego_directory_groups AS g JOIN "public".stego_directories AS d ON d.directory_id = g.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND (p_directory IS NULL OR d.directory_id = p_directory)
		AND (p_id IS NULL OR g.group_id = p_id) AND (p_external IS NULL OR g.external_id = p_external) AND (p_name IS NULL OR lower(g.display_name) = lower(p_name))
		AND (p_member IS NULL OR EXISTS (SELECT 1 FROM "public".stego_directory_group_members AS m WHERE m.group_id = g.group_id AND m.user_id = p_member))),
	page AS (SELECT * FROM found ORDER BY group_id OFFSET p_offset LIMIT p_limit)
	SELECT (SELECT count(*) FROM found), p.group_id, p.external_id, p.display_name, pg_catalog.array_to_string(p.roles, ','),
		(SELECT count(*) FROM "public".stego_directory_group_members AS m WHERE m.group_id = p.group_id), p.made_at, p.changed_at, p.version
	FROM (SELECT 1) AS one LEFT JOIN page AS p ON true ORDER BY p.group_id
$$;

ALTER FUNCTION public.stego_directory_groups_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_member uuid, p_offset bigint, p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_joinable(p_sign_in bytea, p_company text, p_person text, p_declared text[]) RETURNS TABLE(o_tenant text, o_user uuid, o_roles text, o_member boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.tenant_id, u.user_id, pg_catalog.array_to_string(m.o_roles, ','), EXISTS (SELECT 1 FROM "public".stego_members AS s WHERE s.tenant_id = d.tenant_id AND s.person = p_person)
	FROM "public".stego_directory_users AS u JOIN "public".stego_directories AS d ON d.directory_id = u.directory_id
		JOIN "public".stego_tenants AS t ON t.tenant_id = d.tenant_id,
		LATERAL (SELECT x.o_roles FROM "public".stego_directory_means(d.tenant_id, p_declared) AS x WHERE x.o_user = u.user_id) AS m
	WHERE u.sign_in = p_sign_in AND d.company = p_company AND u.active AND t.retired_at IS NULL AND pg_catalog.cardinality(m.o_roles) > 0
		AND (u.person IS NULL OR u.person = p_person)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_join_blocks AS b WHERE b.tenant_id = d.tenant_id AND (b.person = p_person OR b.sign_in = p_sign_in))
	ORDER BY d.tenant_id COLLATE "C" LIMIT 100
$$;

ALTER FUNCTION public.stego_directory_joinable(p_sign_in bytea, p_company text, p_person text, p_declared text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_joined(p_tenant text, p_person text, p_sign_in bytea) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	UPDATE "public".stego_directory_users AS u SET person = p_person FROM "public".stego_directories AS d WHERE d.tenant_id = p_tenant AND u.directory_id = d.directory_id
		AND u.sign_in = p_sign_in AND u.person IS NULL AND NOT EXISTS (SELECT 1 FROM "public".stego_directory_users AS o WHERE o.directory_id = d.directory_id AND o.person = p_person)
$$;

ALTER FUNCTION public.stego_directory_joined(p_tenant text, p_person text, p_sign_in bytea) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_means(p_tenant text, p_declared text[]) RETURNS TABLE(o_user uuid, o_person text, o_sign_in bytea, o_active boolean, o_roles text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT u.user_id, u.person, u.sign_in, u.active, ARRAY(SELECT DISTINCT r.role COLLATE "C" FROM (
			SELECT d.default_role AS role UNION ALL
			SELECT pg_catalog.unnest(g.roles) FROM "public".stego_directory_group_members AS m JOIN "public".stego_directory_groups AS g ON g.group_id = m.group_id WHERE m.user_id = u.user_id
		) AS r WHERE u.active AND (r.role = ANY (p_declared) OR r.role = 'admin'::text AND d.gives_admin) ORDER BY 1 LIMIT 8)
	FROM "public".stego_directories AS d JOIN "public".stego_directory_users AS u ON u.directory_id = d.directory_id WHERE d.tenant_id = p_tenant
$$;

ALTER FUNCTION public.stego_directory_means(p_tenant text, p_declared text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_members(p_tenant text, p_after text, p_limit integer) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT j.person FROM "public".stego_joins AS j WHERE j.tenant_id = p_tenant AND j.way = 'directory' AND j.person COLLATE "C" > p_after
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY j.person COLLATE "C" LIMIT p_limit
$$;

ALTER FUNCTION public.stego_directory_members(p_tenant text, p_after text, p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_members_of(p_tenant text, p_directory uuid, p_groups uuid[]) RETURNS TABLE(o_group uuid, o_user uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT m.group_id, m.user_id FROM "public".stego_directory_group_members AS m JOIN "public".stego_directory_groups AS g ON g.group_id = m.group_id
		JOIN "public".stego_directories AS d ON d.directory_id = g.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND d.directory_id = p_directory AND g.group_id = ANY (p_groups)
		ORDER BY m.group_id, m.user_id
$$;

ALTER FUNCTION public.stego_directory_members_of(p_tenant text, p_directory uuid, p_groups uuid[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_of_secret(p_digest bytea) RETURNS TABLE(o_tenant text, o_id uuid, o_secret uuid, o_issuer text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_secret "public".stego_directory_secrets%ROWTYPE;
BEGIN
	SELECT * INTO v_secret FROM "public".stego_directory_secrets WHERE digest = p_digest AND (expires_at IS NULL OR expires_at > pg_catalog.now());
	IF NOT FOUND THEN
		RETURN;
	END IF;
	-- The last use, to the hour, so a request writes nothing as a rule.
	UPDATE "public".stego_directory_secrets SET used_at = pg_catalog.now() WHERE secret_id = coalesce(v_secret.of_secret, v_secret.secret_id)
		AND (used_at IS NULL OR used_at < pg_catalog.now() - interval '1 hour');
	RETURN QUERY SELECT d.tenant_id, d.directory_id, coalesce(v_secret.of_secret, v_secret.secret_id), d.issuer FROM "public".stego_directories AS d
		JOIN "public".stego_tenants AS t ON t.tenant_id = d.tenant_id WHERE d.directory_id = v_secret.directory_id AND t.retired_at IS NULL;
END
$$;

ALTER FUNCTION public.stego_directory_of_secret(p_digest bytea) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_opens(p_tenant text, p_sign_in bytea, p_company text, p_person text, p_declared text[]) RETURNS TABLE(o_user uuid, o_roles text, o_admin boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_user uuid;
	v_roles text;
BEGIN
	IF "public".stego_hold_directory(p_tenant) IS NULL THEN
		RETURN;
	END IF;
	SELECT j.o_user, j.o_roles INTO v_user, v_roles FROM "public".stego_directory_joinable(p_sign_in, p_company, p_person, p_declared) AS j WHERE j.o_tenant = p_tenant;
	IF v_user IS NULL THEN
		RETURN;
	END IF;
	UPDATE "public".stego_directory_users SET person = p_person WHERE user_id = v_user;
	UPDATE "public".stego_directories SET matched_at = pg_catalog.now() WHERE tenant_id = p_tenant;
	RETURN QUERY SELECT v_user, v_roles, u.was_admin_at IS NOT NULL AND u.was_admin_at > pg_catalog.now() - interval '30 days'
		AND NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text)
		FROM "public".stego_directory_users AS u WHERE u.user_id = v_user;
END
$$;

ALTER FUNCTION public.stego_directory_opens(p_tenant text, p_sign_in bytea, p_company text, p_person text, p_declared text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_out(p_tenant text, p_person text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	IF v_directory IS NULL THEN
		RAISE EXCEPTION 'stego_directory_out: the tenant has no directory';
	END IF;
	UPDATE "public".stego_directory_users SET was_admin_at = pg_catalog.now() WHERE directory_id = v_directory AND person = p_person
		AND EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role = 'admin'::text);
	PERFORM "public".stego_end_invitations(p_tenant, p_person);
	PERFORM "public".stego_drop_member(p_tenant, p_person);
END
$$;

ALTER FUNCTION public.stego_directory_out(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_put_group(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_reset boolean, p_add uuid[], p_remove uuid[], p_most integer) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_directory IS DISTINCT FROM "public".stego_hold_directory(p_tenant) THEN
		RETURN 'none';
	END IF;
	IF EXISTS (SELECT 1 FROM pg_catalog.unnest(p_add) AS a (user_id) WHERE NOT EXISTS (SELECT 1 FROM "public".stego_directory_users AS u
		WHERE u.directory_id = p_directory AND u.user_id = a.user_id)) THEN
		RETURN 'no_user';
	END IF;
	IF p_make THEN
		IF (SELECT count(*) FROM "public".stego_directory_groups WHERE directory_id = p_directory) >= p_most THEN
			RETURN 'full';
		END IF;
		INSERT INTO "public".stego_directory_groups (group_id, directory_id, external_id, display_name) VALUES (p_id, p_directory, coalesce(p_external, ''), p_name);
	ELSE
		UPDATE "public".stego_directory_groups SET external_id = coalesce(p_external, external_id), display_name = coalesce(p_name, display_name),
			changed_at = pg_catalog.now(), version = version + 1 WHERE directory_id = p_directory AND group_id = p_id;
		IF NOT FOUND THEN
			RETURN 'none';
		END IF;
	END IF;
	DELETE FROM "public".stego_directory_group_members WHERE group_id = p_id AND (p_reset AND user_id <> ALL (p_add) OR user_id = ANY (p_remove));
	INSERT INTO "public".stego_directory_group_members (group_id, user_id) SELECT p_id, a.user_id FROM pg_catalog.unnest(p_add) AS a (user_id) ON CONFLICT DO NOTHING;
	RETURN 'set';
END
$$;

ALTER FUNCTION public.stego_directory_put_group(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_reset boolean, p_add uuid[], p_remove uuid[], p_most integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_put_user(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_name_key text, p_email_key text, p_active boolean, p_attributes jsonb, p_sign_in bytea, p_subject_type text, p_most integer) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_before "public".stego_directory_users%ROWTYPE;
BEGIN
	IF p_directory IS DISTINCT FROM "public".stego_hold_directory(p_tenant) THEN
		RETURN 'none';
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_directory_users WHERE directory_id = p_directory AND user_id <> p_id AND (name_key = p_name_key OR sign_in = p_sign_in)) THEN
		RETURN 'taken';
	END IF;
	IF p_make THEN
		IF (SELECT count(*) FROM "public".stego_directory_users WHERE directory_id = p_directory) >= p_most THEN
			RETURN 'full';
		END IF;
		INSERT INTO "public".stego_directory_users (user_id, directory_id, external_id, user_name, name_key, email_key, active, attributes, sign_in)
			VALUES (p_id, p_directory, p_external, p_name, p_name_key, p_email_key, p_active, p_attributes, p_sign_in);
	ELSE
		SELECT * INTO v_before FROM "public".stego_directory_users WHERE directory_id = p_directory AND user_id = p_id;
		IF NOT FOUND THEN
			RETURN 'none';
		END IF;
		IF v_before.sign_in IS DISTINCT FROM p_sign_in THEN
			-- Another external ID is another person: the binding ends, and the person before is no longer in the directory.
			PERFORM "public".stego_directory_shut(p_tenant, v_before.sign_in);
		END IF;
		UPDATE "public".stego_directory_users SET external_id = p_external, user_name = p_name, name_key = p_name_key, email_key = p_email_key, active = p_active,
			attributes = p_attributes, sign_in = p_sign_in, person = CASE WHEN sign_in IS NOT DISTINCT FROM p_sign_in THEN person END,
			was_admin_at = CASE WHEN sign_in IS NOT DISTINCT FROM p_sign_in THEN was_admin_at END,
			-- The time is after each join that this change waited for, so stego_directory_drift ends that place too.
			changed_at = pg_catalog.clock_timestamp(), version = version + 1 WHERE user_id = p_id;
	END IF;
	IF p_active THEN
		DELETE FROM "public".stego_join_blocks WHERE tenant_id = p_tenant AND by_directory AND sign_in = p_sign_in;
	ELSIF p_sign_in IS NOT NULL THEN
		PERFORM "public".stego_directory_shut(p_tenant, p_sign_in);
	END IF;
	-- A member who is there already is bound at once, so that the directory can switch them off.
	PERFORM "public".stego_directory_bind(p_tenant, p_directory, p_id, p_subject_type);
	RETURN 'set';
END
$$;

ALTER FUNCTION public.stego_directory_put_user(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_name_key text, p_email_key text, p_active boolean, p_attributes jsonb, p_sign_in bytea, p_subject_type text, p_most integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_secret_add(p_tenant text, p_id uuid, p_digest bytea, p_person text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	IF v_directory IS NULL THEN
		RETURN 'none';
	END IF;
	IF (SELECT count(*) FROM "public".stego_directory_secrets WHERE directory_id = v_directory AND of_secret IS NULL) >= 2 THEN
		RETURN 'full';
	END IF;
	INSERT INTO "public".stego_directory_secrets (secret_id, directory_id, digest, made_by) VALUES (p_id, v_directory, p_digest, p_person);
	RETURN 'made';
END
$$;

ALTER FUNCTION public.stego_directory_secret_add(p_tenant text, p_id uuid, p_digest bytea, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_secret_end(p_tenant text, p_id uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	DELETE FROM "public".stego_directory_secrets WHERE directory_id = v_directory AND secret_id = p_id AND of_secret IS NULL;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_secret_end(p_tenant text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_secrets_known(p_digests text) RETURNS TABLE(o_digest text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT pg_catalog.encode(s.digest, 'hex') FROM "public".stego_directory_secrets AS s
		WHERE s.digest = ANY (ARRAY(SELECT pg_catalog.decode(d.h, 'hex') FROM pg_catalog.unnest(pg_catalog.string_to_array(p_digests, ',')) AS d (h)))
$$;

ALTER FUNCTION public.stego_directory_secrets_known(p_digests text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_secrets_of(p_tenant text) RETURNS TABLE(o_id uuid, o_made_by text, o_made_at timestamp with time zone, o_used_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT s.secret_id, s.made_by, s.made_at, s.used_at FROM "public".stego_directory_secrets AS s JOIN "public".stego_directories AS d ON d.directory_id = s.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND s.of_secret IS NULL ORDER BY s.made_at, s.secret_id
$$;

ALTER FUNCTION public.stego_directory_secrets_of(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_set(p_tenant text, p_role text, p_domain_too boolean, p_gives_admin boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	IF p_role = 'admin'::text THEN
		RAISE EXCEPTION 'stego_directory_set: a directory has no admin role for everybody';
	END IF;
	UPDATE "public".stego_directories SET default_role = p_role, domain_too = p_domain_too, gives_admin = p_gives_admin WHERE directory_id = v_directory;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_set(p_tenant text, p_role text, p_domain_too boolean, p_gives_admin boolean) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_shut(p_tenant text, p_sign_in bytea) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	INSERT INTO "public".stego_join_blocks (tenant_id, person, sign_in, by_directory, blocked_at)
		SELECT p_tenant, 'sign-in:' || pg_catalog.encode(p_sign_in, 'hex'), p_sign_in, true, pg_catalog.clock_timestamp()
		WHERE p_sign_in IS NOT NULL ON CONFLICT (tenant_id, person) DO UPDATE SET blocked_at = excluded.blocked_at
$$;

ALTER FUNCTION public.stego_directory_shut(p_tenant text, p_sign_in bytea) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_tenants() RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.tenant_id FROM "public".stego_directories AS d JOIN "public".stego_tenants AS t ON t.tenant_id = d.tenant_id WHERE t.retired_at IS NULL ORDER BY d.tenant_id COLLATE "C"
$$;

ALTER FUNCTION public.stego_directory_tenants() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_token_add(p_tenant text, p_secret uuid, p_id uuid, p_digest bytea, p_life double precision) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_directory uuid := "public".stego_hold_directory(p_tenant);
BEGIN
	IF p_life IS NULL OR p_life NOT BETWEEN 1 AND 3600 THEN
		RAISE EXCEPTION 'stego_directory_token_add: no life of a token';
	END IF;
	DELETE FROM "public".stego_directory_secrets WHERE directory_id = v_directory AND expires_at <= pg_catalog.now();
	-- A directory asks for a token once an hour or so. The oldest goes when there are many.
	DELETE FROM "public".stego_directory_secrets WHERE secret_id IN (SELECT secret_id FROM "public".stego_directory_secrets
		WHERE of_secret = p_secret ORDER BY made_at DESC, secret_id OFFSET 49);
	INSERT INTO "public".stego_directory_secrets (secret_id, directory_id, of_secret, digest, expires_at)
		SELECT p_id, v_directory, s.secret_id, p_digest, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)
		FROM "public".stego_directory_secrets AS s WHERE s.secret_id = p_secret AND s.directory_id = v_directory AND s.of_secret IS NULL;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_directory_token_add(p_tenant text, p_secret uuid, p_id uuid, p_digest bytea, p_life double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_directory_users_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_email text, p_active boolean, p_offset bigint, p_limit integer) RETURNS TABLE(o_total bigint, o_id uuid, o_external text, o_name text, o_active boolean, o_attributes text, o_person text, o_made_at timestamp with time zone, o_changed_at timestamp with time zone, o_version bigint)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	WITH found AS (SELECT u.* FROM "public".stego_directory_users AS u JOIN "public".stego_directories AS d ON d.directory_id = u.directory_id
		WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND d.directory_id = p_directory
		AND (p_id IS NULL OR u.user_id = p_id) AND (p_external IS NULL OR u.external_id = p_external) AND (p_name IS NULL OR u.name_key = p_name)
		AND (p_email IS NULL OR u.email_key = p_email) AND (p_active IS NULL OR u.active = p_active)),
	page AS (SELECT * FROM found ORDER BY user_id OFFSET p_offset LIMIT p_limit)
	SELECT (SELECT count(*) FROM found), p.user_id, p.external_id, p.user_name, p.active, p.attributes::text, p.person, p.made_at, p.changed_at, p.version
	FROM (SELECT 1) AS one LEFT JOIN page AS p ON true ORDER BY p.user_id
$$;

ALTER FUNCTION public.stego_directory_users_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_email text, p_active boolean, p_offset bigint, p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domain_add(p_tenant text, p_id uuid, p_domain text, p_record text, p_token text, p_role text, p_title text, p_person text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_role = 'admin'::text THEN
		RAISE EXCEPTION 'stego_domain_add: a domain cannot give the admin role';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN 'inactive';
	END IF;
	DELETE FROM "public".stego_domains WHERE tenant_id = p_tenant AND ended_at < pg_catalog.now() - interval '2592000 seconds';
	IF EXISTS (SELECT 1 FROM "public".stego_domains WHERE tenant_id = p_tenant AND domain = p_domain AND ended_at IS NULL) THEN
		RETURN 'exists';
	END IF;
	IF (SELECT count(*) FROM "public".stego_domains WHERE tenant_id = p_tenant AND ended_at IS NULL) >= 20
		OR (SELECT count(*) FROM "public".stego_domains WHERE tenant_id = p_tenant) >= 10 * 20 THEN
		RETURN 'full';
	END IF;
	INSERT INTO "public".stego_domains (domain_id, tenant_id, domain, record, token, role, title, made_by)
		VALUES (p_id, p_tenant, p_domain, p_record, p_token, p_role, p_title, p_person);
	RETURN 'made';
END
$$;

ALTER FUNCTION public.stego_domain_add(p_tenant text, p_id uuid, p_domain text, p_record text, p_token text, p_role text, p_title text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domain_checked(p_tenant text, p_id uuid, p_token text, p_sight text, p_lapse double precision) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_row "public".stego_domains%ROWTYPE;
BEGIN
	IF p_sight IS NULL OR p_sight NOT IN ('seen', 'missing', 'unknown') OR p_lapse IS NULL OR p_lapse < 1 THEN
		RAISE EXCEPTION 'stego_domain_checked: no result of a check or no time';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN 'none';
	END IF;
	SELECT * INTO v_row FROM "public".stego_domains WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL AND token = p_token;
	IF NOT FOUND THEN
		RETURN 'none';
	END IF;
	IF coalesce(v_row.seen_at, v_row.made_at) <= pg_catalog.now() - pg_catalog.make_interval(secs => p_lapse) THEN
		-- Too late, also when the record is there now: a later owner may have copied it.
		UPDATE "public".stego_domains SET ended_at = pg_catalog.now(), checked_at = pg_catalog.now(), token = NULL,
			end_cause = CASE WHEN v_row.proved_at IS NULL THEN 'not_proved' ELSE 'record_gone' END WHERE domain_id = p_id;
		RETURN CASE WHEN v_row.proved_at IS NULL THEN 'not_proved' ELSE 'record_gone' END;
	END IF;
	IF p_sight <> 'seen' THEN
		UPDATE "public".stego_domains SET checked_at = pg_catalog.now(), missing = missing OR p_sight = 'missing' WHERE domain_id = p_id;
		RETURN CASE WHEN v_row.proved_at IS NULL THEN 'pending' ELSE 'proved' END;
	END IF;
	IF v_row.proved_at IS NULL THEN
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.domain:' || v_row.domain, 0));
		IF (SELECT count(*) FROM "public".stego_domains WHERE domain = v_row.domain AND proved_at IS NOT NULL AND ended_at IS NULL) >= 10 THEN
			UPDATE "public".stego_domains SET checked_at = pg_catalog.now() WHERE domain_id = p_id;
			RETURN 'full';
		END IF;
	END IF;
	UPDATE "public".stego_domains SET checked_at = pg_catalog.now(), seen_at = pg_catalog.now(), missing = false,
		proved_at = coalesce(proved_at, pg_catalog.clock_timestamp()) WHERE domain_id = p_id;
	RETURN CASE WHEN v_row.proved_at IS NULL THEN 'now_proved' ELSE 'proved' END;
END
$$;

ALTER FUNCTION public.stego_domain_checked(p_tenant text, p_id uuid, p_token text, p_sight text, p_lapse double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domain_end(p_tenant text, p_id uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	UPDATE "public".stego_domains SET ended_at = pg_catalog.now(), end_cause = 'administrator', token = NULL
		WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_domain_end(p_tenant text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domain_opens(p_tenant text, p_domain text, p_declared text[], p_fresh double precision) RETURNS TABLE(o_id uuid, o_role text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF "public".stego_lock_members(p_tenant) THEN
		RETURN QUERY SELECT d.domain_id, d.role FROM "public".stego_domains AS d WHERE d.tenant_id = p_tenant AND d.domain = p_domain AND d.ended_at IS NULL
			AND d.proved_at IS NOT NULL AND NOT d.missing AND d.seen_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_fresh)
			AND d.role = ANY (p_declared) AND d.role <> 'admin'::text;
	END IF;
END
$$;

ALTER FUNCTION public.stego_domain_opens(p_tenant text, p_domain text, p_declared text[], p_fresh double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domain_set(p_tenant text, p_id uuid, p_role text, p_title text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_role = 'admin'::text THEN
		RAISE EXCEPTION 'stego_domain_set: a domain cannot give the admin role';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	UPDATE "public".stego_domains SET role = p_role, title = p_title WHERE tenant_id = p_tenant AND domain_id = p_id AND ended_at IS NULL;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_domain_set(p_tenant text, p_id uuid, p_role text, p_title text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domains_due(p_every double precision, p_limit integer) RETURNS TABLE(o_tenant text, o_id uuid, o_record text, o_token text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.tenant_id, d.domain_id, d.record, d.token FROM "public".stego_domains AS d JOIN "public".stego_tenants AS t ON t.tenant_id = d.tenant_id
		WHERE d.ended_at IS NULL AND t.retired_at IS NULL AND coalesce(d.checked_at, d.made_at) <= pg_catalog.now() - pg_catalog.make_interval(secs => p_every)
		ORDER BY coalesce(d.checked_at, d.made_at), d.domain_id LIMIT p_limit
$$;

ALTER FUNCTION public.stego_domains_due(p_every double precision, p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_domains_of(p_tenant text) RETURNS TABLE(o_id uuid, o_domain text, o_record text, o_token text, o_role text, o_title text, o_made_by text, o_made_at timestamp with time zone, o_proved_at timestamp with time zone, o_seen_at timestamp with time zone, o_missing boolean, o_ended_at timestamp with time zone, o_end_cause text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.domain_id, d.domain, d.record, d.token, d.role, d.title, d.made_by, d.made_at, d.proved_at, d.seen_at, d.missing, d.ended_at, d.end_cause
	FROM "public".stego_domains AS d WHERE d.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (d.ended_at IS NULL OR d.ended_at >= pg_catalog.now() - interval '2592000 seconds')
	ORDER BY d.ended_at IS NOT NULL, d.domain COLLATE "C", d.made_at DESC, d.domain_id LIMIT 10 * 20
$$;

ALTER FUNCTION public.stego_domains_of(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_drop_member(p_tenant text, p_person text) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	DELETE FROM "public".stego_invitations WHERE tenant_id = p_tenant AND accepted_by = p_person;
	DELETE FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person;
$$;

ALTER FUNCTION public.stego_drop_member(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_end_invitations(p_tenant text, p_person text) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	UPDATE "public".stego_invitations SET withdrawn_at = pg_catalog.now()
		WHERE tenant_id = p_tenant AND inviter = p_person AND accepted_by IS NULL AND withdrawn_at IS NULL;
	DELETE FROM "public".stego_recoveries WHERE tenant_id = p_tenant AND maker = p_person AND used_by IS NULL;
$$;

ALTER FUNCTION public.stego_end_invitations(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_end_members(p_tenant text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF "public".stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_members: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM "public".stego_directories WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_admin_losses WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_domains WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_join_blocks WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_invitations WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_members WHERE tenant_id = p_tenant;
END
$$;

ALTER FUNCTION public.stego_end_members(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_end_share(p_tenant text, p_entity text, p_row text, p_person text, p_relation text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_member boolean;
BEGIN
	PERFORM "public".stego_lock_members(p_tenant);
	DELETE FROM "public".stego_shares WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = p_row AND person = p_person AND relation = p_relation
		RETURNING member INTO v_member;
	RETURN v_member;
END
$$;

ALTER FUNCTION public.stego_end_share(p_tenant text, p_entity text, p_row text, p_person text, p_relation text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_end_shares(p_tenant text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF "public".stego_lock_members(p_tenant) THEN
		RAISE EXCEPTION 'stego_end_shares: the tenant % is not retired', p_tenant;
	END IF;
	DELETE FROM "public".stego_share_invitations WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_shares WHERE tenant_id = p_tenant;
	DELETE FROM "public".stego_guest_choices WHERE tenant_id = p_tenant;
END
$$;

ALTER FUNCTION public.stego_end_shares(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_end_shares_of(p_tenant text, p_entity text, p_rows text[]) RETURNS SETOF text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_end_shares_of: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	DELETE FROM "public".stego_share_invitations WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = ANY (p_rows);
	RETURN QUERY WITH ended AS (
		DELETE FROM "public".stego_shares WHERE tenant_id = p_tenant AND entity = p_entity AND row_id = ANY (p_rows) RETURNING person, member
	) SELECT DISTINCT person FROM ended WHERE NOT member;
END
$$;

ALTER FUNCTION public.stego_end_shares_of(p_tenant text, p_entity text, p_rows text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_ensure_account(p_issuer text, p_subject text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_account uuid;
BEGIN
	SELECT s.account_id INTO v_account FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF FOUND THEN
		RETURN v_account;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_account FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	IF FOUND THEN
		RETURN v_account;
	END IF;
	INSERT INTO "public".stego_accounts DEFAULT VALUES RETURNING account_id INTO v_account;
	INSERT INTO "public".stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, v_account);
	RETURN v_account;
END
$$;

ALTER FUNCTION public.stego_ensure_account(p_issuer text, p_subject text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_first_guest_choice() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	INSERT INTO "public".stego_guest_choices (tenant_id, allowed) VALUES (NEW.tenant_id, true) ON CONFLICT (tenant_id) DO NOTHING;
	RETURN NULL;
END
$$;

ALTER FUNCTION public.stego_first_guest_choice() OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_guest_sharing(p_tenant text) RETURNS TABLE(o_allowed boolean, o_guests bigint, o_shares bigint, o_open bigint, o_changed_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant), true),
		(SELECT count(DISTINCT s.person) FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member),
		(SELECT count(*) FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND NOT s.member),
		(SELECT count(*) FROM "public".stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.accepted_by IS NULL AND i.expires_at > pg_catalog.now()),
		(SELECT c.changed_at FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant)
		WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

ALTER FUNCTION public.stego_guest_sharing(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_guest_tenants_of(p_person text) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT DISTINCT s.tenant_id COLLATE "C" FROM "public".stego_shares AS s JOIN "public".stego_tenants AS t ON t.tenant_id = s.tenant_id
		WHERE s.person = p_person AND NOT s.member AND t.retired_at IS NULL AND coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = s.tenant_id), true)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = p_person AND m.tenant_id = s.tenant_id)
		ORDER BY 1 LIMIT 5000
$$;

ALTER FUNCTION public.stego_guest_tenants_of(p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_guests_allowed(p_tenant text) RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT coalesce(p_tenant = pg_catalog.current_setting('app.tenant', true), false) AND coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant), true)
$$;

ALTER FUNCTION public.stego_guests_allowed(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_hold_directory(p_tenant text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	RETURN (SELECT directory_id FROM "public".stego_directories WHERE tenant_id = p_tenant);
END
$$;

ALTER FUNCTION public.stego_hold_directory(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invitation(p_tenant text, p_id uuid) RETURNS TABLE(o_state text, o_roles text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT CASE WHEN i.accepted_by IS NOT NULL THEN 'accepted' WHEN i.withdrawn_at IS NOT NULL THEN 'withdrawn'
		WHEN i.expires_at <= pg_catalog.now() THEN 'expired' ELSE 'open' END, i.roles
	FROM "public".stego_invitations AS i WHERE i.tenant_id = p_tenant AND i.invitation_id = p_id AND p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

ALTER FUNCTION public.stego_invitation(p_tenant text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invitation_of(p_digest bytea, p_person text) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT i.tenant_id FROM "public".stego_invitations AS i JOIN "public".stego_tenants AS t ON t.tenant_id = i.tenant_id
		WHERE i.digest = p_digest AND t.retired_at IS NULL AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now()
		AND (i.accepted_by IS NULL OR i.accepted_by = p_person)
$$;

ALTER FUNCTION public.stego_invitation_of(p_digest bytea, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invitation_to_row_of(p_digest bytea, p_person text) RETURNS TABLE(o_tenant text, o_id uuid, o_entity text, o_row text, o_relation text, o_inviter text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT i.tenant_id, i.invitation_id, i.entity, i.row_id, i.relation, i.inviter FROM "public".stego_share_invitations AS i
		JOIN "public".stego_tenants AS t ON t.tenant_id = i.tenant_id
		WHERE i.digest = p_digest AND t.retired_at IS NULL AND coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = i.tenant_id), true) AND i.expires_at > pg_catalog.now() AND (i.accepted_by IS NULL OR i.accepted_by = p_person)
$$;

ALTER FUNCTION public.stego_invitation_to_row_of(p_digest bytea, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invitations_open(p_tenant text) RETURNS TABLE(o_id uuid, o_roles text[], o_inviter text, o_made_at timestamp with time zone, o_expires_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT i.invitation_id, i.roles, i.inviter, i.made_at, i.expires_at FROM "public".stego_invitations AS i
		WHERE i.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND i.accepted_by IS NULL AND i.withdrawn_at IS NULL AND i.expires_at > pg_catalog.now()
		ORDER BY i.expires_at, i.invitation_id LIMIT 1000
$$;

ALTER FUNCTION public.stego_invitations_open(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invitations_to_rows(p_tenant text, p_entity text, p_row text, p_id uuid) RETURNS TABLE(o_id uuid, o_entity text, o_row text, o_relation text, o_inviter text, o_made_at timestamp with time zone, o_expires_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT i.invitation_id, i.entity, i.row_id, i.relation, i.inviter, i.made_at, i.expires_at FROM "public".stego_share_invitations AS i
		WHERE i.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true) AND i.accepted_by IS NULL AND i.expires_at > pg_catalog.now()
		AND (p_entity IS NULL OR (i.entity = p_entity AND i.row_id = p_row)) AND (p_id IS NULL OR i.invitation_id = p_id)
		ORDER BY i.expires_at, i.invitation_id LIMIT 1000
$$;

ALTER FUNCTION public.stego_invitations_to_rows(p_tenant text, p_entity text, p_row text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invite(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_roles text[], p_life double precision, p_max_open integer) RETURNS TABLE(o_outcome text, o_expires_at timestamp with time zone)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 604800 OR p_max_open IS NULL OR p_max_open < 1
		OR 'admin'::text = ANY (p_roles) THEN
		RAISE EXCEPTION 'stego_invite: no ID, no digest, no limit, or the admin role';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_inviter) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz;
		RETURN;
	END IF;
	-- An invitation that a member accepted stays, because the list of members names it.
	DELETE FROM "public".stego_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL AND expires_at <= pg_catalog.now();
	IF (SELECT count(*) FROM "public".stego_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL AND withdrawn_at IS NULL) >= p_max_open THEN
		RETURN QUERY SELECT 'full'::text, NULL::timestamptz;
		RETURN;
	END IF;
	INSERT INTO "public".stego_invitations (invitation_id, tenant_id, digest, roles, inviter, expires_at)
		VALUES (p_id, p_tenant, p_digest, p_roles, p_inviter, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)) RETURNING expires_at INTO v_expires;
	RETURN QUERY SELECT 'made'::text, v_expires;
END
$$;

ALTER FUNCTION public.stego_invite(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_roles text[], p_life double precision, p_max_open integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_invite_to_row(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_entity text, p_row text, p_relation text, p_life double precision, p_max_open integer) RETURNS TABLE(o_outcome text, o_expires_at timestamp with time zone)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 604800 OR p_max_open IS NULL OR p_max_open < 1 THEN
		RAISE EXCEPTION 'stego_invite_to_row: no ID, no digest or no limit';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_inviter) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz;
		RETURN;
	END IF;
	IF NOT coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = p_tenant), true) THEN
		RETURN QUERY SELECT 'not_allowed'::text, NULL::timestamptz;
		RETURN;
	END IF;
	-- An accepted one stays until its end time, so that the same person with the same secret gets the same answer.
	DELETE FROM "public".stego_share_invitations WHERE tenant_id = p_tenant AND expires_at <= pg_catalog.now();
	IF (SELECT count(*) FROM "public".stego_share_invitations WHERE tenant_id = p_tenant AND accepted_by IS NULL) >= p_max_open THEN
		RETURN QUERY SELECT 'full'::text, NULL::timestamptz;
		RETURN;
	END IF;
	INSERT INTO "public".stego_share_invitations (invitation_id, tenant_id, digest, entity, row_id, relation, inviter, expires_at)
		VALUES (p_id, p_tenant, p_digest, p_entity, p_row, p_relation, p_inviter, pg_catalog.now() + pg_catalog.make_interval(secs => p_life)) RETURNING expires_at INTO v_expires;
	RETURN QUERY SELECT 'made'::text, v_expires;
END
$$;

ALTER FUNCTION public.stego_invite_to_row(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_entity text, p_row text, p_relation text, p_life double precision, p_max_open integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_joinable(p_domain text, p_person text, p_sign_in bytea, p_declared text[], p_fresh double precision) RETURNS TABLE(o_tenant text, o_id uuid, o_record text, o_token text, o_role text, o_title text, o_member boolean, o_fresh boolean, o_age double precision)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT d.tenant_id, d.domain_id, d.record, d.token, d.role, d.title,
		EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.tenant_id = d.tenant_id AND m.person = p_person),
		NOT d.missing AND d.seen_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_fresh),
		CASE WHEN d.missing THEN NULL ELSE EXTRACT(EPOCH FROM pg_catalog.now() - d.seen_at)::double precision END
	FROM "public".stego_domains AS d JOIN "public".stego_tenants AS t ON t.tenant_id = d.tenant_id
	WHERE d.domain = p_domain AND d.ended_at IS NULL AND d.proved_at IS NOT NULL AND t.retired_at IS NULL
		AND d.role = ANY (p_declared) AND d.role <> 'admin'::text
		AND NOT EXISTS (SELECT 1 FROM "public".stego_join_blocks AS b WHERE b.tenant_id = d.tenant_id AND (b.person = p_person OR b.sign_in = p_sign_in))
	ORDER BY d.title COLLATE "C", d.tenant_id COLLATE "C" LIMIT 10
$$;

ALTER FUNCTION public.stego_joinable(p_domain text, p_person text, p_sign_in bytea, p_declared text[], p_fresh double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_last_recovery(p_account uuid, p_issuer text, p_subject text) RETURNS TABLE(o_at timestamp with time zone, o_sign_in uuid)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_account IS NOT NULL THEN
		RETURN QUERY SELECT c.changed_at, c.sign_in_id FROM "public".stego_sign_in_changes AS c WHERE c.account_id = p_account AND c.change = 'recovered'
			ORDER BY c.change_id DESC LIMIT 1;
		IF FOUND THEN
			RETURN;
		END IF;
	END IF;
	-- The last thing that happened to the sign-in, when a recovery ended it. It opens no account, or a new one since.
	RETURN QUERY SELECT l.changed_at, NULL::uuid FROM (SELECT c.changed_at, c.change FROM "public".stego_sign_in_changes AS c
		WHERE c.sign_in = pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8'))
		ORDER BY c.change_id DESC LIMIT 1) AS l WHERE l.change = 'ended';
END
$$;

ALTER FUNCTION public.stego_last_recovery(p_account uuid, p_issuer text, p_subject text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_lock_members(p_tenant text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_lock_members: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock_shared(pg_catalog.hashtextextended('stego.tenant-list:' || p_tenant, 0));
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.members:' || p_tenant, 0));
	RETURN EXISTS (SELECT 1 FROM "public".stego_tenants WHERE tenant_id = p_tenant AND retired_at IS NULL);
END
$$;

ALTER FUNCTION public.stego_lock_members(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_make_recovery(p_tenant text, p_id uuid, p_person text, p_maker text, p_digest bytea, p_wait double precision, p_life double precision) RETURNS TABLE(o_outcome text, o_ready_at timestamp with time zone, o_expires_at timestamp with time zone)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_ready timestamptz;
	v_expires timestamptz;
BEGIN
	IF p_id IS NULL OR p_digest IS NULL OR p_life IS NULL OR p_life NOT BETWEEN 1 AND 86400
		OR p_wait IS NULL OR p_wait NOT BETWEEN 0 AND 2592000 THEN
		RAISE EXCEPTION 'stego_make_recovery: no ID, no digest or no life';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant)
		OR NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND person = p_maker AND role = 'admin'::text)
		OR NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN QUERY SELECT 'no_member'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	IF NOT "public".stego_alone(p_tenant, p_person) THEN
		RETURN QUERY SELECT 'not_alone'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	IF "public".stego_company_member(p_tenant, p_person) THEN
		RETURN QUERY SELECT 'company'::text, NULL::timestamptz, NULL::timestamptz;
		RETURN;
	END IF;
	DELETE FROM "public".stego_recoveries WHERE tenant_id = p_tenant AND (expires_at <= pg_catalog.now() OR person = p_person);
	INSERT INTO "public".stego_recoveries (recovery_id, tenant_id, person, digest, maker, ready_at, expires_at)
		VALUES (p_id, p_tenant, p_person, p_digest, p_maker, pg_catalog.now() + pg_catalog.make_interval(secs => p_wait),
			pg_catalog.now() + pg_catalog.make_interval(secs => p_wait + p_life)) RETURNING ready_at, expires_at INTO v_ready, v_expires;
	RETURN QUERY SELECT 'made'::text, v_ready, v_expires;
END
$$;

ALTER FUNCTION public.stego_make_recovery(p_tenant text, p_id uuid, p_person text, p_maker text, p_digest bytea, p_wait double precision, p_life double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_member_room(p_person text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
	v_account uuid := pg_catalog.substring(p_person, ':([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid;
BEGIN
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || p_person, 0));
	-- stego_attach_sign_in moves a sign-in under this lock. A person whose sign-in moved after the call read their account
	-- would get a place that nobody can open, so the call starts again and reads the account of the sign-in anew.
	IF EXISTS (SELECT 1 FROM "public".stego_sign_in_changes AS c WHERE c.from_account = v_account)
		AND NOT EXISTS (SELECT 1 FROM "public".stego_sign_ins AS s WHERE s.account_id = v_account) THEN
		RAISE EXCEPTION 'stego_member_room: the sign-in of the person opens another account now' USING ERRCODE = '40001';
	END IF;
	RETURN (SELECT count(*) FROM "public".stego_members AS m JOIN "public".stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND t.retired_at IS NULL) < 100;
END
$_$;

ALTER FUNCTION public.stego_member_room(p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_members_page(p_tenant text, p_after text, p_limit integer) RETURNS TABLE(o_person text, o_added_at timestamp with time zone, o_role text, o_way text, o_source uuid)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT m.person, m.added_at, r.role, j.way, j.source_id
	FROM (SELECT person, tenant_id, added_at FROM "public".stego_members WHERE tenant_id = p_tenant AND person COLLATE "C" > p_after
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY person COLLATE "C" LIMIT p_limit) AS m
	JOIN "public".stego_member_roles AS r ON r.tenant_id = m.tenant_id AND r.person = m.person
	LEFT JOIN "public".stego_joins AS j ON j.tenant_id = m.tenant_id AND j.person = m.person
	ORDER BY m.person COLLATE "C", r.role COLLATE "C"
$$;

ALTER FUNCTION public.stego_members_page(p_tenant text, p_after text, p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_notice_add(p_tenant text, p_event text, p_person text, p_domain text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	DELETE FROM "public".stego_company_notices WHERE tenant_id = p_tenant AND noted_at < pg_catalog.now() - interval '30 days';
	INSERT INTO "public".stego_company_notices (tenant_id, event, person, domain, noted_at) VALUES (p_tenant, p_event, p_person, p_domain, pg_catalog.clock_timestamp());
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_notice_add(p_tenant text, p_event text, p_person text, p_domain text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_notices_of(p_tenant text) RETURNS TABLE(o_event text, o_person text, o_domain text, o_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT event, person, domain, noted_at FROM "public".stego_company_notices WHERE tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND noted_at > pg_catalog.now() - interval '30 days' ORDER BY noted_at DESC, notice_id LIMIT 50
$$;

ALTER FUNCTION public.stego_notices_of(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_open_recovery(p_person text) RETURNS TABLE(o_tenant text, o_ready_at timestamp with time zone, o_expires_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT r.tenant_id, r.ready_at, r.expires_at FROM "public".stego_recoveries AS r JOIN "public".stego_tenants AS t ON t.tenant_id = r.tenant_id
		WHERE r.person = p_person AND r.used_by IS NULL AND t.retired_at IS NULL AND r.expires_at > pg_catalog.now() ORDER BY r.expires_at LIMIT 1
$$;

ALTER FUNCTION public.stego_open_recovery(p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_open_tenant(p_tenant text, p_person text, p_key bytea, p_per_person integer, p_per_hour integer) RETURNS TABLE(o_outcome text, o_tenant text, o_wait double precision)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_tenant text;
	v_retired boolean;
	v_wait double precision;
	v_room boolean;
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_open_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	IF p_person IS NULL OR p_key IS NULL OR p_per_person IS NULL OR p_per_person < 1 OR p_per_hour IS NULL OR p_per_hour < 1 THEN
		RAISE EXCEPTION 'stego_open_tenant: no person, no key or no limit';
	END IF;
	v_room := "public".stego_member_room(p_person);
	SELECT o.tenant_id, t.retired_at IS NOT NULL INTO v_tenant, v_retired FROM "public".stego_openings AS o
		JOIN "public".stego_tenants AS t ON t.tenant_id = o.tenant_id WHERE o.person = p_person AND o.key_digest = p_key;
	IF FOUND THEN
		RETURN QUERY SELECT CASE WHEN v_retired THEN 'retired' ELSE 'again' END, v_tenant, 0::double precision;
		RETURN;
	END IF;
	IF (SELECT count(*) FROM "public".stego_openings AS o JOIN "public".stego_tenants AS t ON t.tenant_id = o.tenant_id
		WHERE o.person = p_person AND t.retired_at IS NULL) >= p_per_person THEN
		RETURN QUERY SELECT 'tenant_limit'::text, NULL::text, 0::double precision;
		RETURN;
	END IF;
	IF NOT v_room THEN
		RETURN QUERY SELECT 'member_limit'::text, NULL::text, 0::double precision;
		RETURN;
	END IF;
	-- One opening of the service counts the hour at a time, and holds the lock until it ends, so the next one counts it.
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.openings', 0));
	SELECT EXTRACT(EPOCH FROM t.provisioned_at + interval '1 hour' - pg_catalog.now())::double precision INTO v_wait
		FROM "public".stego_tenants AS t WHERE t.provisioned_at > pg_catalog.now() - interval '1 hour'
		ORDER BY t.provisioned_at DESC OFFSET p_per_hour - 1 LIMIT 1;
	IF FOUND THEN
		RETURN QUERY SELECT 'busy'::text, NULL::text, v_wait;
		RETURN;
	END IF;
	INSERT INTO "public".stego_tenants (tenant_id) VALUES (p_tenant);
	INSERT INTO "public".stego_openings (tenant_id, person, key_digest) VALUES (p_tenant, p_person, p_key);
	IF NOT "public".stego_add_member(p_person, p_tenant) THEN
		RAISE EXCEPTION 'stego_open_tenant: the limit of memberships changed under the lock of the person';
	END IF;
	RETURN QUERY SELECT 'opened'::text, p_tenant, 0::double precision;
END
$$;

ALTER FUNCTION public.stego_open_tenant(p_tenant text, p_person text, p_key bytea, p_per_person integer, p_per_hour integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_places_of(p_person text) RETURNS TABLE(o_tenant text, o_sign_ins text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT t.tenant_id, CASE WHEN NOT EXISTS (SELECT 1 FROM "public".stego_company_sign_in AS c WHERE c.tenant_id = t.tenant_id AND c.any_sign_in) THEN
		"public".stego_company_sign_in_of(t.tenant_id, p_person)::text || coalesce((SELECT ',' || p.sign_in_id::text FROM "public".stego_company_proofs AS p
			WHERE p.tenant_id = t.tenant_id AND p.person = p_person AND p.open_until > pg_catalog.now()
			AND EXISTS (SELECT 1 FROM "public".stego_member_roles AS r WHERE r.tenant_id = p.tenant_id AND r.person = p_person AND r.role = 'admin'::text)), '') END
	FROM "public".stego_tenants_of(p_person) AS t (tenant_id)
$$;

ALTER FUNCTION public.stego_places_of(p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_proof_ask(p_tenant text, p_id uuid, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_record text, p_token text, p_fresh double precision) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_kind text;
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	v_kind := "public".stego_proof_kind(p_tenant, p_person, p_sign_in, p_domain, p_signed, p_fresh);
	IF v_kind IS NOT NULL THEN
		DELETE FROM "public".stego_company_proofs WHERE tenant_id = p_tenant AND person = p_person;
		INSERT INTO "public".stego_company_proofs (proof_id, tenant_id, person, sign_in_id, kind, signed_domain, loss_id, record, token)
			VALUES (p_id, p_tenant, p_person, p_sign_in, v_kind, p_signed, CASE WHEN v_kind = 'admin' THEN (SELECT l.loss_id FROM "public".stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed) END, p_record, p_token);
	END IF;
	RETURN v_kind;
END
$$;

ALTER FUNCTION public.stego_proof_ask(p_tenant text, p_id uuid, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_record text, p_token text, p_fresh double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_proof_kind(p_tenant text, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_fresh double precision) RETURNS text
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_proved timestamptz;
	v_added timestamptz;
	v_lost timestamptz;
BEGIN
	SELECT m.added_at INTO v_added FROM "public".stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p_person;
	SELECT d.proved_at INTO v_proved FROM "public".stego_domains AS d WHERE d.tenant_id = p_tenant AND d.domain = p_domain AND d.ended_at IS NULL AND NOT d.missing
		AND d.seen_at > pg_catalog.now() - pg_catalog.make_interval(secs => p_fresh);
	IF v_added IS NULL OR v_proved IS NULL THEN
		RETURN NULL;
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role = 'admin'::text) THEN
		RETURN 'sign_in';
	END IF;
	IF EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text) THEN
		RETURN NULL;
	END IF;
	SELECT l.lost_at INTO v_lost FROM "public".stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed
		AND EXISTS (SELECT 1 FROM "public".stego_directories AS d JOIN "public".stego_directory_users AS u ON u.directory_id = d.directory_id
			WHERE d.tenant_id = p_tenant AND u.person = p_person AND u.active);
	-- The domain of the company itself: the one that the sign-in proves, or the only one of the tenant.
	IF p_signed <> p_domain AND (p_signed <> '' OR (SELECT count(*) FROM "public".stego_domains WHERE tenant_id = p_tenant AND proved_at IS NOT NULL AND ended_at IS NULL) <> 1) THEN
		RETURN NULL;
	END IF;
	IF v_lost IS NULL OR v_added >= v_lost OR v_proved >= v_lost OR p_sign_in IS DISTINCT FROM "public".stego_company_sign_in_of(p_tenant, p_person) THEN
		RETURN NULL;
	END IF;
	RETURN 'admin';
END
$$;

ALTER FUNCTION public.stego_proof_kind(p_tenant text, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_fresh double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_proof_of(p_id uuid, p_person text) RETURNS TABLE(o_tenant text, o_record text, o_token text, o_asked_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT p.tenant_id, p.record, p.token, p.asked_at FROM "public".stego_company_proofs AS p JOIN "public".stego_tenants AS t ON t.tenant_id = p.tenant_id
		WHERE p.proof_id = p_id AND p.person = p_person AND t.retired_at IS NULL AND (p.seen_at IS NOT NULL OR p.asked_at > pg_catalog.now() - interval '86400 seconds')
$$;

ALTER FUNCTION public.stego_proof_of(p_id uuid, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_proof_seen(p_tenant text, p_id uuid, p_person text, p_domain text, p_fresh double precision, p_wait double precision) RETURNS TABLE(o_outcome text, o_at timestamp with time zone, o_first boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_proof "public".stego_company_proofs%ROWTYPE;
	v_first boolean;
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN;
	END IF;
	SELECT * INTO v_proof FROM "public".stego_company_proofs WHERE proof_id = p_id AND tenant_id = p_tenant AND person = p_person;
	IF NOT FOUND OR v_proof.kind IS DISTINCT FROM "public".stego_proof_kind(p_tenant, p_person, v_proof.sign_in_id, p_domain, v_proof.signed_domain, p_fresh)
		OR v_proof.kind = 'admin' AND v_proof.loss_id IS DISTINCT FROM (SELECT l.loss_id FROM "public".stego_admin_losses AS l WHERE l.tenant_id = p_tenant AND NOT l.closed) THEN
		RETURN;
	END IF;
	v_first := v_proof.seen_at IS NULL;
	IF v_proof.kind = 'sign_in' THEN
		RETURN QUERY UPDATE "public".stego_company_proofs SET seen_at = coalesce(seen_at, pg_catalog.now()),
			open_until = coalesce(open_until, pg_catalog.now() + interval '86400 seconds') WHERE proof_id = p_id RETURNING kind, open_until, v_first;
		RETURN;
	END IF;
	UPDATE "public".stego_company_proofs SET seen_at = coalesce(seen_at, pg_catalog.now()) WHERE proof_id = p_id RETURNING seen_at INTO v_proof.seen_at;
	IF v_proof.seen_at + pg_catalog.make_interval(secs => p_wait) > pg_catalog.now() THEN
		RETURN QUERY SELECT 'wait'::text, v_proof.seen_at + pg_catalog.make_interval(secs => p_wait), v_first;
		RETURN;
	END IF;
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) VALUES (p_tenant, p_person, 'admin'::text);
	DELETE FROM "public".stego_company_proofs WHERE proof_id = p_id;
	RETURN QUERY SELECT 'admin'::text, pg_catalog.now(), true;
END
$$;

ALTER FUNCTION public.stego_proof_seen(p_tenant text, p_id uuid, p_person text, p_domain text, p_fresh double precision, p_wait double precision) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_provision_tenant(p_tenant text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_provision_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	INSERT INTO "public".stego_tenants (tenant_id) VALUES (p_tenant) ON CONFLICT (tenant_id) DO NOTHING;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_provision_tenant(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_raise_backup(p_tenant text) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_person text;
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	IF NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text) THEN
		DELETE FROM "public".stego_backup_persons WHERE tenant_id = p_tenant AND place = (SELECT min(place) FROM "public".stego_backup_persons WHERE tenant_id = p_tenant)
			RETURNING person INTO v_person;
		IF v_person IS NULL THEN
			-- The time is that of the clock under the lock, as the time of each member is, so who came in after it is later.
			INSERT INTO "public".stego_admin_losses (tenant_id, lost_at) VALUES (p_tenant, pg_catalog.clock_timestamp()) ON CONFLICT DO NOTHING;
			RETURN NULL;
		END IF;
		INSERT INTO "public".stego_member_roles (tenant_id, person, role) VALUES (p_tenant, v_person, 'admin'::text);
	END IF;
	DELETE FROM "public".stego_admin_losses WHERE tenant_id = p_tenant;
	RETURN v_person;
END
$$;

ALTER FUNCTION public.stego_raise_backup(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_recover_account(p_tenant text, p_digest bytea, p_issuer text, p_subject text, p_checked uuid) RETURNS TABLE(o_outcome text, o_id uuid, o_maker text, o_sign_in uuid)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
	v_recovery "public".stego_recoveries%ROWTYPE;
	v_account uuid;
	v_other uuid;
	v_sign_in uuid;
	v_person text;
	v_digest bytea;
BEGIN
	IF p_issuer IS NULL OR p_subject IS NULL THEN
		RAISE EXCEPTION 'stego_recover_account: no sign-in';
	END IF;
	IF "public".stego_lock_members(p_tenant) THEN
		SELECT * INTO v_recovery FROM "public".stego_recoveries AS r WHERE r.tenant_id = p_tenant AND r.digest = p_digest AND r.expires_at > pg_catalog.now();
	END IF;
	IF v_recovery.recovery_id IS NULL OR NOT EXISTS (SELECT 1 FROM "public".stego_member_roles AS m
		WHERE m.tenant_id = p_tenant AND m.person = v_recovery.maker AND m.role = 'admin'::text) THEN
		RETURN QUERY SELECT 'gone'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	END IF;
	v_account := pg_catalog.substring(v_recovery.person, ':([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})$')::uuid;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended(
		'stego.sign-in:' || pg_catalog.octet_length(p_issuer) || ':' || p_issuer || p_subject, 0));
	SELECT s.account_id INTO v_other FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
	PERFORM 1 FROM "public".stego_accounts AS a WHERE a.account_id IN (v_account, v_other) ORDER BY a.account_id FOR UPDATE;
	SELECT s.account_id, s.sign_in_id INTO v_other, v_sign_in FROM "public".stego_sign_ins AS s WHERE s.issuer = p_issuer AND s.subject = p_subject;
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
	IF NOT "public".stego_alone(p_tenant, v_recovery.person) THEN
		RETURN QUERY SELECT 'not_alone'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF v_other <> v_account AND v_other IS DISTINCT FROM p_checked THEN
		RETURN QUERY SELECT 'moved'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF v_other <> v_account AND (EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = v_person) OR NOT "public".stego_alone('', v_person)) THEN
		RETURN QUERY SELECT 'taken'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	ELSIF "public".stego_company_member(p_tenant, v_recovery.person) THEN
		RETURN QUERY SELECT 'company'::text, NULL::uuid, NULL::text, NULL::uuid;
		RETURN;
	END IF;
	v_digest := pg_catalog.sha256(pg_catalog.convert_to(p_issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(p_subject, 'UTF8'));
	IF v_other IS NULL THEN
		INSERT INTO "public".stego_sign_ins (issuer, subject, account_id) VALUES (p_issuer, p_subject, v_account) RETURNING sign_in_id INTO v_sign_in;
	ELSIF v_other <> v_account THEN
		UPDATE "public".stego_sign_ins AS s SET account_id = v_account, attached_at = pg_catalog.now() WHERE s.sign_in_id = v_sign_in;
	END IF;
	INSERT INTO "public".stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, from_account)
		VALUES ('recovered', v_account, v_sign_in, p_issuer, v_digest, NULLIF(v_other, v_account));
	-- Each older sign-in ends, always. Else who used the secret could wait in the account beside its person, and come into
	-- each tenant that the person joins later. So a wrong use shows at once: the person is out.
	WITH ended AS (DELETE FROM "public".stego_sign_ins AS s WHERE s.account_id = v_account AND s.sign_in_id <> v_sign_in RETURNING s.sign_in_id, s.issuer, s.subject)
	INSERT INTO "public".stego_sign_in_changes (change, account_id, sign_in_id, issuer, sign_in, by_sign_in)
		SELECT 'ended', v_account, e.sign_in_id, e.issuer,
			pg_catalog.sha256(pg_catalog.convert_to(e.issuer, 'UTF8') || '\x00'::bytea || pg_catalog.convert_to(e.subject, 'UTF8')), v_sign_in FROM ended AS e;
	UPDATE "public".stego_recoveries SET used_by = v_sign_in WHERE recovery_id = v_recovery.recovery_id;
	RETURN QUERY SELECT 'recovered'::text, v_recovery.recovery_id, v_recovery.maker, v_sign_in;
END
$_$;

ALTER FUNCTION public.stego_recover_account(p_tenant text, p_digest bytea, p_issuer text, p_subject text, p_checked uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_recovery_of(p_digest bytea) RETURNS TABLE(o_tenant text, o_person text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT r.tenant_id, r.person FROM "public".stego_recoveries AS r JOIN "public".stego_tenants AS t ON t.tenant_id = r.tenant_id
		WHERE r.digest = p_digest AND t.retired_at IS NULL AND r.expires_at > pg_catalog.now()
$$;

ALTER FUNCTION public.stego_recovery_of(p_digest bytea) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_retire_tenant(p_tenant text) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_retire_tenant: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	UPDATE "public".stego_tenants SET retired_at = pg_catalog.now() WHERE tenant_id = p_tenant AND retired_at IS NULL;
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_retire_tenant(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_roles_of(p_tenant text, p_person text) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT r.role FROM "public".stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = p_person
		AND p_tenant = pg_catalog.current_setting('app.tenant', true) ORDER BY r.role COLLATE "C"
$$;

ALTER FUNCTION public.stego_roles_of(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_set_admins(p_tenant text, p_persons text[]) RETURNS TABLE(o_outcome text, o_person text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_person text;
BEGIN
	IF p_tenant IS NULL OR p_tenant = '' OR p_tenant IS DISTINCT FROM pg_catalog.current_setting('app.tenant', true) THEN
		RAISE EXCEPTION 'stego_set_admins: the tenant % is not the tenant of the transaction', p_tenant;
	END IF;
	IF coalesce(pg_catalog.cardinality(p_persons), 0) < 1 OR pg_catalog.array_position(p_persons, NULL) IS NOT NULL THEN
		RAISE EXCEPTION 'stego_set_admins: a tenant needs one administrator or more';
	END IF;
	PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.tenant-list:' || p_tenant, 0));
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN QUERY SELECT 'inactive'::text, NULL::text;
		RETURN;
	END IF;
	FOR v_person IN SELECT p.person FROM (SELECT DISTINCT pg_catalog.unnest(p_persons) AS person) AS p ORDER BY p.person COLLATE "C" LOOP
		PERFORM pg_catalog.pg_advisory_xact_lock(pg_catalog.hashtextextended('stego.member:' || v_person, 0));
	END LOOP;
	FOR v_person IN DELETE FROM "public".stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.role = 'admin'::text
		AND r.person <> ALL (p_persons) RETURNING r.person LOOP
		PERFORM "public".stego_end_invitations(p_tenant, v_person);
		IF NOT EXISTS (SELECT 1 FROM "public".stego_member_roles AS r WHERE r.tenant_id = p_tenant AND r.person = v_person) THEN
			-- Whom the operator takes out comes back as whom an administrator removes does: by a later invitation alone.
			PERFORM "public".stego_block_join(p_tenant, v_person);
			PERFORM "public".stego_drop_member(p_tenant, v_person);
		END IF;
		RETURN QUERY SELECT 'removed'::text, v_person;
	END LOOP;
	FOREACH v_person IN ARRAY p_persons LOOP
		IF NOT "public".stego_add_member(v_person, p_tenant) THEN
			RETURN QUERY SELECT 'member_limit'::text, v_person;
		END IF;
	END LOOP;
END
$$;

ALTER FUNCTION public.stego_set_admins(p_tenant text, p_persons text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_set_any_sign_in(p_tenant text, p_any boolean) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN false;
	END IF;
	INSERT INTO "public".stego_company_sign_in (tenant_id, any_sign_in) VALUES (p_tenant, p_any) ON CONFLICT (tenant_id) DO UPDATE SET any_sign_in = excluded.any_sign_in;
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_set_any_sign_in(p_tenant text, p_any boolean) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_set_backups(p_tenant text, p_persons text[]) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF p_persons IS NULL OR pg_catalog.cardinality(p_persons) > 2 THEN
		RAISE EXCEPTION 'stego_set_backups: a tenant has at most two backup persons';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) OR EXISTS (SELECT 1 FROM pg_catalog.unnest(p_persons) AS p (person)
		WHERE NOT EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.tenant_id = p_tenant AND m.person = p.person)) THEN
		RETURN false;
	END IF;
	DELETE FROM "public".stego_backup_persons WHERE tenant_id = p_tenant;
	INSERT INTO "public".stego_backup_persons (tenant_id, person, place) SELECT p_tenant, p.person, p.place FROM pg_catalog.unnest(p_persons) WITH ORDINALITY AS p (person, place);
	RETURN true;
END
$$;

ALTER FUNCTION public.stego_set_backups(p_tenant text, p_persons text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_set_roles(p_tenant text, p_person text, p_roles text[]) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_lost boolean;
BEGIN
	IF p_person IS NULL OR p_roles IS NULL OR pg_catalog.array_position(p_roles, NULL) IS NOT NULL OR pg_catalog.cardinality(p_roles) > 8 THEN
		RAISE EXCEPTION 'stego_set_roles: no person or no roles';
	END IF;
	IF NOT "public".stego_lock_members(p_tenant) OR NOT EXISTS (SELECT 1 FROM "public".stego_members WHERE tenant_id = p_tenant AND person = p_person) THEN
		RETURN 'no_member';
	END IF;
	DELETE FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND person = p_person AND role <> ALL (p_roles);
	v_lost := FOUND;
	IF v_lost AND NOT EXISTS (SELECT 1 FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text)
		AND NOT ('admin'::text = ANY (p_roles)) THEN
		RETURN 'last_admin';
	END IF;
	IF v_lost THEN
		PERFORM "public".stego_end_invitations(p_tenant, p_person);
	END IF;
	IF pg_catalog.cardinality(p_roles) = 0 THEN
		PERFORM "public".stego_drop_member(p_tenant, p_person);
		RETURN 'set';
	END IF;
	INSERT INTO "public".stego_member_roles (tenant_id, person, role) SELECT p_tenant, p_person, r.role FROM pg_catalog.unnest(p_roles) AS r (role)
		ON CONFLICT DO NOTHING;
	RETURN 'set';
END
$$;

ALTER FUNCTION public.stego_set_roles(p_tenant text, p_person text, p_roles text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_settle_shares(p_tenant text, p_persons text[]) RETURNS TABLE(o_person text, o_entity text, o_row text, o_relation text, o_member boolean, o_ended boolean)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	PERFORM "public".stego_lock_members(p_tenant);
	DELETE FROM "public".stego_share_invitations AS i WHERE i.tenant_id = p_tenant AND i.accepted_by IS NULL
		AND NOT EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = i.inviter AND m.tenant_id = p_tenant);
	RETURN QUERY DELETE FROM "public".stego_shares AS s WHERE s.tenant_id = p_tenant AND s.member AND (p_persons IS NULL OR s.person = ANY (p_persons))
		AND NOT EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = s.person AND m.tenant_id = p_tenant)
		RETURNING s.person, s.entity, s.row_id, s.relation, true, true;
	RETURN QUERY UPDATE "public".stego_shares AS s SET member = true WHERE s.tenant_id = p_tenant AND NOT s.member AND (p_persons IS NULL OR s.person = ANY (p_persons))
		AND EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = s.person AND m.tenant_id = p_tenant)
		RETURNING s.person, s.entity, s.row_id, s.relation, true, false;
END
$$;

ALTER FUNCTION public.stego_settle_shares(p_tenant text, p_persons text[]) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_shares_of(p_person text, p_after text[], p_limit integer) RETURNS TABLE(o_tenant text, o_entity text, o_row text, o_relation text, o_shared_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT s.tenant_id, s.entity, s.row_id, s.relation, s.shared_at FROM "public".stego_shares AS s JOIN "public".stego_tenants AS t ON t.tenant_id = s.tenant_id
		WHERE s.person = p_person AND t.retired_at IS NULL AND (s.member OR coalesce((SELECT c.allowed FROM "public".stego_guest_choices AS c WHERE c.tenant_id = s.tenant_id), true))
		AND s.member = EXISTS (SELECT 1 FROM "public".stego_members AS m WHERE m.person = p_person AND m.tenant_id = s.tenant_id)
		AND (p_after IS NULL OR (s.tenant_id COLLATE "C", s.entity COLLATE "C", s.row_id COLLATE "C", s.relation COLLATE "C") > (p_after[1], p_after[2], p_after[3], p_after[4]))
		ORDER BY s.tenant_id COLLATE "C", s.entity COLLATE "C", s.row_id COLLATE "C", s.relation COLLATE "C" LIMIT p_limit
$$;

ALTER FUNCTION public.stego_shares_of(p_person text, p_after text[], p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_shares_page(p_tenant text, p_entity text, p_row text, p_person text, p_after text[], p_limit integer) RETURNS TABLE(o_entity text, o_row text, o_person text, o_relation text, o_member boolean, o_invitation uuid, o_shared_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT s.entity, s.row_id, s.person, s.relation, s.member, s.invitation_id, s.shared_at FROM "public".stego_shares AS s
		WHERE s.tenant_id = p_tenant AND p_tenant = pg_catalog.current_setting('app.tenant', true)
		AND (p_entity IS NULL OR (s.entity = p_entity AND s.row_id = p_row)) AND (p_person IS NULL OR s.person = p_person)
		AND (p_after IS NULL OR (s.entity COLLATE "C", s.row_id COLLATE "C", s.person COLLATE "C", s.relation COLLATE "C") > (p_after[1], p_after[2], p_after[3], p_after[4]))
		ORDER BY s.entity COLLATE "C", s.row_id COLLATE "C", s.person COLLATE "C", s.relation COLLATE "C" LIMIT p_limit
$$;

ALTER FUNCTION public.stego_shares_page(p_tenant text, p_entity text, p_row text, p_person text, p_after text[], p_limit integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_sign_ins_of(p_account uuid) RETURNS TABLE(o_sign_in uuid, o_issuer text, o_attached_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT s.sign_in_id, s.issuer, s.attached_at FROM "public".stego_sign_ins AS s WHERE s.account_id = p_account
		ORDER BY s.attached_at, s.sign_in_id LIMIT 10
$$;

ALTER FUNCTION public.stego_sign_ins_of(p_account uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_standing(p_tenant text) RETURNS TABLE(o_admins bigint, o_backups text[])
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT (SELECT count(*) FROM "public".stego_member_roles WHERE tenant_id = p_tenant AND role = 'admin'::text),
		ARRAY(SELECT person FROM "public".stego_backup_persons WHERE tenant_id = p_tenant ORDER BY place)
	WHERE p_tenant = pg_catalog.current_setting('app.tenant', true)
$$;

ALTER FUNCTION public.stego_standing(p_tenant text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_tenants_of(p_person text) RETURNS SETOF text
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT m.tenant_id FROM "public".stego_members AS m JOIN "public".stego_tenants AS t ON t.tenant_id = m.tenant_id
		WHERE m.person = p_person AND t.retired_at IS NULL ORDER BY m.tenant_id COLLATE "C" LIMIT 100
$$;

ALTER FUNCTION public.stego_tenants_of(p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_withdraw(p_tenant text, p_id uuid) RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	IF NOT "public".stego_lock_members(p_tenant) THEN
		RETURN NULL;
	END IF;
	UPDATE "public".stego_invitations SET withdrawn_at = pg_catalog.now() WHERE tenant_id = p_tenant AND invitation_id = p_id
		AND accepted_by IS NULL AND withdrawn_at IS NULL AND expires_at > pg_catalog.now();
	RETURN (SELECT o_state FROM "public".stego_invitation(p_tenant, p_id));
END
$$;

ALTER FUNCTION public.stego_withdraw(p_tenant text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_withdraw_recovery(p_tenant text, p_person text) RETURNS uuid
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
DECLARE
	v_id uuid;
BEGIN
	IF "public".stego_lock_members(p_tenant) THEN
		DELETE FROM "public".stego_recoveries WHERE tenant_id = p_tenant AND person = p_person AND used_by IS NULL AND expires_at > pg_catalog.now()
			RETURNING recovery_id INTO v_id;
	END IF;
	RETURN v_id;
END
$$;

ALTER FUNCTION public.stego_withdraw_recovery(p_tenant text, p_person text) OWNER TO svc_owner_TAG;

CREATE FUNCTION public.stego_withdraw_to_row(p_tenant text, p_id uuid) RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	PERFORM "public".stego_lock_members(p_tenant);
	DELETE FROM "public".stego_share_invitations WHERE tenant_id = p_tenant AND invitation_id = p_id AND accepted_by IS NULL AND expires_at > pg_catalog.now();
	RETURN FOUND;
END
$$;

ALTER FUNCTION public.stego_withdraw_to_row(p_tenant text, p_id uuid) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_audit_sink.add_month(p_month date) RETURNS void
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
DECLARE
	v_name text := 'entries_p' || to_char(p_month, 'YYYYMM');
	v_from text := stego_audit_sink.first_id(p_month);
	v_to text := stego_audit_sink.first_id((p_month + interval '1 month')::date);
BEGIN
	EXECUTE format('CREATE TABLE stego_audit_sink.%I (LIKE stego_audit_sink.entries INCLUDING DEFAULTS INCLUDING CONSTRAINTS)', v_name);
	EXECUTE format('REVOKE ALL ON TABLE stego_audit_sink.%I FROM PUBLIC', v_name);
	EXECUTE format('WITH moved AS (DELETE FROM stego_audit_sink.entries_other WHERE entry_id >= $1 AND entry_id < $2 RETURNING *) INSERT INTO stego_audit_sink.%I SELECT * FROM moved', v_name)
		USING v_from, v_to;
	EXECUTE format('ALTER TABLE stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.%I FOR VALUES FROM (%L) TO (%L)', v_name, v_from, v_to);
END
$_$;

ALTER FUNCTION stego_audit_sink.add_month(p_month date) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_audit_sink.first_id(p_month date) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
	SELECT substr(x.h, 1, 8) || '-' || substr(x.h, 9, 4) || '-0000-0000-000000000000'
	FROM (SELECT lpad(to_hex((date_part('epoch', p_month::timestamp) * 1000)::bigint), 12, '0') AS h) AS x
$$;

ALTER FUNCTION stego_audit_sink.first_id(p_month date) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_outbox.backlog(p_now timestamp with time zone, p_retired jsonb) RETURNS TABLE(r_destination text, r_worker text, r_state text, r_waiting bigint, r_failed bigint, r_retired bigint, r_age double precision)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
WITH open AS (SELECT m.destination,
		pg_catalog.count(*) FILTER (WHERE NOT m.retired AND m.state <> 'parked') AS waiting,
		pg_catalog.count(*) FILTER (WHERE NOT m.retired AND m.state = 'parked') AS failed,
		pg_catalog.count(*) FILTER (WHERE m.retired) AS retired,
		pg_catalog.min(m.created_at) FILTER (WHERE NOT m.retired) AS oldest
	FROM (SELECT x.destination, x.state, x.created_at, x.tenant_id IN (SELECT pg_catalog.jsonb_array_elements_text(COALESCE(p_retired, '[]'::jsonb))) AS retired
		FROM stego_outbox.messages AS x WHERE x.state NOT IN ('done', 'discarded')) AS m
	GROUP BY m.destination)
SELECT COALESCE(d.destination, o.destination), COALESCE(d.worker, ''),
	CASE WHEN d.declared IS NOT TRUE THEN 'unknown' WHEN d.sends THEN 'active' WHEN d.sent THEN 'retiring' ELSE 'new' END,
	COALESCE(o.waiting, 0), COALESCE(o.failed, 0), COALESCE(o.retired, 0),
	COALESCE(GREATEST(pg_catalog.date_part('epoch', COALESCE(p_now, pg_catalog.clock_timestamp()) - o.oldest), 0), 0)
FROM stego_outbox.destinations AS d FULL JOIN open AS o ON o.destination = d.destination
WHERE d.declared OR o.destination IS NOT NULL
ORDER BY 1
$$;

ALTER FUNCTION stego_outbox.backlog(p_now timestamp with time zone, p_retired jsonb) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.blocked(p_now timestamp with time zone, p_limit integer) RETURNS TABLE(r_tenant text, r_destination text, r_resource_key text, r_state text, r_attempts bigint, r_failure_code text, r_available_at timestamp with time zone, r_created_at timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.blocked(p_now timestamp with time zone, p_limit integer) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.claim(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint) RETURNS TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.claim(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.claim_ahead(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) RETURNS TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone, r_failure_code text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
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
$_$;

ALTER FUNCTION stego_outbox.claim_ahead(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.claim_destination(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) RETURNS TABLE(r_tenant text, r_id uuid, r_destination text, r_resource_key text, r_kind text, r_payload bytea, r_outgoing_key text, r_principal text, r_origin text, r_group text, r_state text, r_attempts bigint, r_conflicts bigint, r_lookups bigint, r_lease_until timestamp with time zone, r_dispatched_at timestamp with time zone, r_failure_code text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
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
$_$;

ALTER FUNCTION stego_outbox.claim_destination(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.empty_private(p_resource_key text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.empty_private(p_resource_key text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.expire_leases(p_now timestamp with time zone) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.expire_leases(p_now timestamp with time zone) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb) RETURNS TABLE(r_failed bigint, r_last timestamp with time zone)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
SELECT pg_catalog.count(*), pg_catalog.max(m.parked_at) FROM stego_outbox.messages AS m
WHERE m.destination = p_destination AND m.state = 'parked'
	AND m.tenant_id NOT IN (SELECT pg_catalog.jsonb_array_elements_text(COALESCE(p_retired, '[]'::jsonb)))
HAVING EXISTS (SELECT 1 FROM stego_outbox.destinations AS d
	WHERE d.destination = p_destination AND d.declared AND d.sent AND NOT d.sends)
$$;

ALTER FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.free_successors(p_now timestamp with time zone, p_id uuid, p_by text) RETURNS TABLE(r_id uuid, r_group text)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.free_successors(p_now timestamp with time zone, p_id uuid, p_by text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint) RETURNS TABLE(r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint, r_lookups bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
BEGIN
	RETURN QUERY SELECT * FROM stego_outbox.move(p_now, p_id, p_token, p_from, p_to, p_delay_ms, p_due, p_attempts,
		p_conflict, p_lookup, p_code, p_lease_ms, ''::text);
END
$$;

ALTER FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint, p_cause text) RETURNS TABLE(r_result text, r_state text, r_delay double precision, r_attempts bigint, r_conflicts bigint, r_lookups bigint)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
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
$_$;

ALTER FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint, p_cause text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.oldest(p_now timestamp with time zone) RETURNS TABLE(r_destination text, r_age double precision)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
WITH now AS (SELECT COALESCE(p_now, pg_catalog.clock_timestamp()) AS t)
SELECT m.destination, GREATEST(pg_catalog.date_part('epoch', now.t - pg_catalog.min(m.created_at)), 0)
FROM stego_outbox.messages AS m, now WHERE m.state NOT IN ('done', 'discarded')
GROUP BY m.destination, now.t
$$;

ALTER FUNCTION stego_outbox.oldest(p_now timestamp with time zone) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.purge_done(p_now timestamp with time zone, p_limit integer, p_older_ms bigint) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.purge_done(p_now timestamp with time zone, p_limit integer, p_older_ms bigint) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.purge_parked(p_now timestamp with time zone, p_limit integer, p_older_ms bigint, p_destinations jsonb) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.purge_parked(p_now timestamp with time zone, p_limit integer, p_older_ms bigint, p_destinations jsonb) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.release(p_now timestamp with time zone, p_id uuid, p_token uuid, p_delay_ms bigint, p_code text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$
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
$_$;

ALTER FUNCTION stego_outbox.release(p_now timestamp with time zone, p_id uuid, p_token uuid, p_delay_ms bigint, p_code text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_outbox.resolve(p_now timestamp with time zone, p_id uuid, p_to text, p_resolution text, p_by text) RETURNS TABLE(o_resolved_at timestamp with time zone, o_age_seconds double precision)
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$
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
$$;

ALTER FUNCTION stego_outbox.resolve(p_now timestamp with time zone, p_id uuid, p_to text, p_resolution text, p_by text) OWNER TO svc_TAG_outbox_relay;

CREATE FUNCTION stego_schema.backfill_checkpoint(text, bytea, bigint, bigint, bigint, text, boolean, bigint, text, text, text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$DECLARE n bigint;
BEGIN
  PERFORM 1 FROM public.leases l WHERE l.name = $10 AND $10 = 'stego.backfill.' || $1 AND l.holder = $11 AND l.token = $8 AND l.expires_at > pg_catalog.clock_timestamp() FOR SHARE;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  WITH changed AS (UPDATE stego_schema.backfills b SET last_key = $2, last_key_type = $9, rows_moved = $3, failed_rows = $4,
   duplicate_groups = $5, fill_digest = $6, completed_at = CASE WHEN $7 THEN coalesce(b.completed_at, pg_catalog.now()) END, token = $8
   WHERE b.change_id = $1 AND b.token <= $8 RETURNING 1) SELECT pg_catalog.count(*) INTO n FROM changed;
  RETURN n;
END$_$;

ALTER FUNCTION stego_schema.backfill_checkpoint(text, bytea, bigint, bigint, bigint, text, boolean, bigint, text, text, text) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.backfill_read(text) RETURNS TABLE(last_key bytea, last_key_type text, rows_moved bigint, failed_rows bigint, duplicate_groups bigint, fill_digest text, token bigint, completed boolean)
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $_$SELECT b.last_key, b.last_key_type, b.rows_moved, b.failed_rows, b.duplicate_groups, b.fill_digest, b.token, b.completed_at IS NOT NULL
  FROM stego_schema.backfills b WHERE b.change_id = $1 FOR UPDATE$_$;

ALTER FUNCTION stego_schema.backfill_read(text) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.release_beat(text, text, text, integer) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '1s'
    AS $_$BEGIN
  IF $1 IS NULL OR $2 IS NULL OR $3 IS NULL OR $4 IS NULL OR $1 !~ '^[0-9a-f]{32}$' OR $2 !~ '^[0-9a-z_-]{1,200}$'
   OR $3 !~ '^[ -~]{0,64}$' OR $4 < 1000 OR $4 > 60000 THEN
    RAISE EXCEPTION USING ERRCODE = '22023', MESSAGE = 'stego release report: an argument is out of range';
  END IF;
  INSERT INTO stego_schema.releases AS r (holder, release, version, every_ms, seen_at)
   VALUES ($1, $2, $3, $4, pg_catalog.clock_timestamp())
   ON CONFLICT (holder) DO UPDATE SET release = EXCLUDED.release, version = EXCLUDED.version, every_ms = EXCLUDED.every_ms,
   seen_at = EXCLUDED.seen_at;
END$_$;

ALTER FUNCTION stego_schema.release_beat(text, text, text, integer) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.release_stop(text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '1s'
    AS $_$BEGIN
  DELETE FROM stego_schema.releases r WHERE r.holder = $1
   AND NOT EXISTS (SELECT 1 FROM stego_schema.seals s WHERE r.release COLLATE "C" < s.expand COLLATE "C");
END$_$;

ALTER FUNCTION stego_schema.release_stop(text) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.seal_checkpoint(text, text, uuid, bigint, bigint, boolean, text, text, bigint) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '1s'
    AS $_$DECLARE n bigint;
BEGIN
  PERFORM 1 FROM public.leases l WHERE l.name = $7 AND $7 = 'stego.backfill.' || $1 AND l.holder = $8 AND l.token = $9 AND l.expires_at > pg_catalog.clock_timestamp() FOR SHARE;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  IF $6 THEN
    UPDATE stego_schema.seals s SET armed_in = stego_schema.seal_instance(), armed_at = pg_catalog.clock_timestamp(),
     last_tenant = NULL, last_id = NULL, sealed_rows = 0, checked_rows = 0, pass_started = NULL, completed_at = NULL
     WHERE s.change_id = $1 AND s.token <= $9 AND s.armed_in IS DISTINCT FROM stego_schema.seal_instance();
    IF FOUND THEN
      RETURN -1;
    END IF;
    IF EXISTS (SELECT 1 FROM stego_schema.seals s WHERE s.change_id = $1 AND GREATEST(s.created_at, s.armed_at) + interval '3 minutes' > pg_catalog.clock_timestamp())
     OR EXISTS (SELECT 1 FROM stego_schema.seals s JOIN stego_schema.releases r ON r.release COLLATE "C" < s.expand COLLATE "C"
     WHERE s.change_id = $1 AND r.seen_at + r.every_ms * 3 * interval '1 millisecond' > pg_catalog.clock_timestamp()) THEN
      RETURN -1;
    END IF;
    WITH changed AS (UPDATE stego_schema.seals s SET last_tenant = NULL, last_id = NULL, sealed_rows = 0, checked_rows = 0,
     pass_started = pg_catalog.clock_timestamp(), completed_at = NULL, token = $9 WHERE s.change_id = $1 AND s.token <= $9 RETURNING 1)
    SELECT pg_catalog.count(*) INTO n FROM changed;
    RETURN n;
  END IF;
  WITH changed AS (UPDATE stego_schema.seals s SET last_tenant = $2, last_id = $3, sealed_rows = $4, checked_rows = $5, token = $9
   WHERE s.change_id = $1 AND s.token <= $9 AND s.pass_started IS NOT NULL AND s.completed_at IS NULL RETURNING 1)
  SELECT pg_catalog.count(*) INTO n FROM changed;
  RETURN n;
END$_$;

ALTER FUNCTION stego_schema.seal_checkpoint(text, text, uuid, bigint, bigint, boolean, text, text, bigint) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.seal_complete(text, text, text, bigint) RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '1s'
    AS $_$DECLARE n bigint;
BEGIN
  PERFORM 1 FROM public.leases l WHERE l.name = $2 AND $2 = 'stego.backfill.' || $1 AND l.holder = $3 AND l.token = $4 AND l.expires_at > pg_catalog.clock_timestamp() FOR SHARE;
  IF NOT FOUND THEN
    RETURN 0;
  END IF;
  IF EXISTS (SELECT 1 FROM stego_schema.seals s WHERE s.change_id = $1 AND s.armed_in IS DISTINCT FROM stego_schema.seal_instance())
   OR EXISTS (SELECT 1 FROM stego_schema.seals s JOIN stego_schema.releases r ON r.release COLLATE "C" < s.expand COLLATE "C"
   WHERE s.change_id = $1 AND r.seen_at + r.every_ms * 3 * interval '1 millisecond' > s.pass_started) THEN
    UPDATE stego_schema.seals s SET last_tenant = NULL, last_id = NULL, pass_started = NULL, completed_at = NULL, token = $4
     WHERE s.change_id = $1 AND s.token <= $4;
    RETURN -1;
  END IF;
  WITH changed AS (UPDATE stego_schema.seals s SET completed_at = pg_catalog.clock_timestamp(), token = $4
   WHERE s.change_id = $1 AND s.token <= $4 AND s.pass_started IS NOT NULL RETURNING 1)
  SELECT pg_catalog.count(*) INTO n FROM changed;
  RETURN n;
END$_$;

ALTER FUNCTION stego_schema.seal_complete(text, text, text, bigint) OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.seal_instance() RETURNS text
    LANGUAGE sql STABLE
    SET search_path TO 'pg_catalog', 'pg_temp'
    AS $$SELECT d.oid::text || '/' || pg_catalog.to_char(pg_catalog.pg_postmaster_start_time() AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISSUS')
  || '/' || 'stego_schema.seals'::pg_catalog.regclass::pg_catalog.oid::text || '/' || pg_catalog.pg_relation_filenode('stego_schema.seals'::pg_catalog.regclass)::text
  FROM pg_catalog.pg_database d WHERE d.datname = pg_catalog.current_database()$$;

ALTER FUNCTION stego_schema.seal_instance() OWNER TO svc_owner_TAG;

CREATE FUNCTION stego_schema.seal_read(text) RETURNS TABLE(last_tenant text, last_id text, sealed_rows bigint, checked_rows bigint, started boolean, completed boolean, waiting boolean, stale boolean)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'pg_temp'
    SET lock_timeout TO '1s'
    AS $_$SELECT s.last_tenant, s.last_id::text, s.sealed_rows, s.checked_rows, s.pass_started IS NOT NULL, s.completed_at IS NOT NULL,
  GREATEST(s.created_at, s.armed_at) + interval '3 minutes' > pg_catalog.clock_timestamp() OR EXISTS (SELECT 1 FROM stego_schema.releases r WHERE r.release COLLATE "C" < s.expand COLLATE "C"
   AND r.seen_at + r.every_ms * 3 * interval '1 millisecond' > pg_catalog.clock_timestamp()),
  s.pass_started IS NOT NULL AND (s.armed_in IS DISTINCT FROM stego_schema.seal_instance() OR EXISTS (SELECT 1 FROM stego_schema.releases r
   WHERE r.release COLLATE "C" < s.expand COLLATE "C" AND r.seen_at + r.every_ms * 3 * interval '1 millisecond' > s.pass_started))
  FROM stego_schema.seals s WHERE s.change_id = $1$_$;

ALTER FUNCTION stego_schema.seal_read(text) OWNER TO svc_owner_TAG;

SET default_tablespace = '';

SET default_table_access_method = heap;

CREATE TABLE public.attempt_counts (
    tenant_id text NOT NULL,
    counter text NOT NULL,
    row_id text NOT NULL,
    checks integer NOT NULL,
    charged_at timestamp with time zone,
    failures integer,
    CONSTRAINT attempt_counts_checks_check CHECK ((checks >= 0))
);

ALTER TABLE ONLY public.attempt_counts FORCE ROW LEVEL SECURITY;

ALTER TABLE public.attempt_counts OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_anchor_boundaries (
    tenant_id text NOT NULL,
    boundary timestamp with time zone NOT NULL
);

ALTER TABLE ONLY public.audit_anchor_boundaries FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_anchor_boundaries OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_chain_heads (
    tenant_id text NOT NULL,
    seq bigint NOT NULL,
    head bytea NOT NULL,
    last_recorded_at timestamp with time zone NOT NULL
);

ALTER TABLE ONLY public.audit_chain_heads FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_chain_heads OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_event (
    tenant_id text NOT NULL,
    seq bigint NOT NULL,
    id uuid NOT NULL,
    occurred_at timestamp with time zone NOT NULL,
    recorded_at timestamp with time zone NOT NULL,
    actor_id text NOT NULL,
    actor_kind text NOT NULL,
    actor_ip text NOT NULL,
    user_agent text NOT NULL,
    action text NOT NULL,
    operation text DEFAULT ''::text NOT NULL,
    on_behalf_of text DEFAULT ''::text NOT NULL,
    resource_type text NOT NULL,
    resource_id text NOT NULL,
    outcome text NOT NULL,
    error_code text NOT NULL,
    request_id text NOT NULL,
    trace_id text NOT NULL,
    span_id text NOT NULL,
    idempotency_key text NOT NULL,
    before jsonb,
    after jsonb,
    patch jsonb,
    service text NOT NULL,
    service_version text NOT NULL,
    declaration_version text NOT NULL,
    hash_version smallint DEFAULT 1 NOT NULL,
    prev_hash bytea NOT NULL,
    hash bytea NOT NULL,
    CONSTRAINT audit_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'service'::text, 'system'::text, 'impersonated_by'::text]))),
    CONSTRAINT audit_event_check CHECK (((hash_version >= 2) OR (operation = ''::text))),
    CONSTRAINT audit_event_check1 CHECK (((hash_version = 3) OR (on_behalf_of = ''::text))),
    CONSTRAINT audit_event_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2, 3]))),
    CONSTRAINT audit_event_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'denied'::text, 'failed'::text])))
)
PARTITION BY RANGE (recorded_at);

ALTER TABLE ONLY public.audit_event FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_event OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_event_p202701 (
    tenant_id text CONSTRAINT audit_event_tenant_id_not_null NOT NULL,
    seq bigint CONSTRAINT audit_event_seq_not_null NOT NULL,
    id uuid CONSTRAINT audit_event_id_not_null NOT NULL,
    occurred_at timestamp with time zone CONSTRAINT audit_event_occurred_at_not_null NOT NULL,
    recorded_at timestamp with time zone CONSTRAINT audit_event_recorded_at_not_null NOT NULL,
    actor_id text CONSTRAINT audit_event_actor_id_not_null NOT NULL,
    actor_kind text CONSTRAINT audit_event_actor_kind_not_null NOT NULL,
    actor_ip text CONSTRAINT audit_event_actor_ip_not_null NOT NULL,
    user_agent text CONSTRAINT audit_event_user_agent_not_null NOT NULL,
    action text CONSTRAINT audit_event_action_not_null NOT NULL,
    operation text DEFAULT ''::text CONSTRAINT audit_event_operation_not_null NOT NULL,
    on_behalf_of text DEFAULT ''::text CONSTRAINT audit_event_on_behalf_of_not_null NOT NULL,
    resource_type text CONSTRAINT audit_event_resource_type_not_null NOT NULL,
    resource_id text CONSTRAINT audit_event_resource_id_not_null NOT NULL,
    outcome text CONSTRAINT audit_event_outcome_not_null NOT NULL,
    error_code text CONSTRAINT audit_event_error_code_not_null NOT NULL,
    request_id text CONSTRAINT audit_event_request_id_not_null NOT NULL,
    trace_id text CONSTRAINT audit_event_trace_id_not_null NOT NULL,
    span_id text CONSTRAINT audit_event_span_id_not_null NOT NULL,
    idempotency_key text CONSTRAINT audit_event_idempotency_key_not_null NOT NULL,
    before jsonb,
    after jsonb,
    patch jsonb,
    service text CONSTRAINT audit_event_service_not_null NOT NULL,
    service_version text CONSTRAINT audit_event_service_version_not_null NOT NULL,
    declaration_version text CONSTRAINT audit_event_declaration_version_not_null NOT NULL,
    hash_version smallint DEFAULT 1 CONSTRAINT audit_event_hash_version_not_null NOT NULL,
    prev_hash bytea CONSTRAINT audit_event_prev_hash_not_null NOT NULL,
    hash bytea CONSTRAINT audit_event_hash_not_null NOT NULL,
    CONSTRAINT audit_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'service'::text, 'system'::text, 'impersonated_by'::text]))),
    CONSTRAINT audit_event_check CHECK (((hash_version >= 2) OR (operation = ''::text))),
    CONSTRAINT audit_event_check1 CHECK (((hash_version = 3) OR (on_behalf_of = ''::text))),
    CONSTRAINT audit_event_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2, 3]))),
    CONSTRAINT audit_event_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'denied'::text, 'failed'::text])))
);

ALTER TABLE public.audit_event_p202701 OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_event_p202702 (
    tenant_id text CONSTRAINT audit_event_tenant_id_not_null NOT NULL,
    seq bigint CONSTRAINT audit_event_seq_not_null NOT NULL,
    id uuid CONSTRAINT audit_event_id_not_null NOT NULL,
    occurred_at timestamp with time zone CONSTRAINT audit_event_occurred_at_not_null NOT NULL,
    recorded_at timestamp with time zone CONSTRAINT audit_event_recorded_at_not_null NOT NULL,
    actor_id text CONSTRAINT audit_event_actor_id_not_null NOT NULL,
    actor_kind text CONSTRAINT audit_event_actor_kind_not_null NOT NULL,
    actor_ip text CONSTRAINT audit_event_actor_ip_not_null NOT NULL,
    user_agent text CONSTRAINT audit_event_user_agent_not_null NOT NULL,
    action text CONSTRAINT audit_event_action_not_null NOT NULL,
    operation text DEFAULT ''::text CONSTRAINT audit_event_operation_not_null NOT NULL,
    on_behalf_of text DEFAULT ''::text CONSTRAINT audit_event_on_behalf_of_not_null NOT NULL,
    resource_type text CONSTRAINT audit_event_resource_type_not_null NOT NULL,
    resource_id text CONSTRAINT audit_event_resource_id_not_null NOT NULL,
    outcome text CONSTRAINT audit_event_outcome_not_null NOT NULL,
    error_code text CONSTRAINT audit_event_error_code_not_null NOT NULL,
    request_id text CONSTRAINT audit_event_request_id_not_null NOT NULL,
    trace_id text CONSTRAINT audit_event_trace_id_not_null NOT NULL,
    span_id text CONSTRAINT audit_event_span_id_not_null NOT NULL,
    idempotency_key text CONSTRAINT audit_event_idempotency_key_not_null NOT NULL,
    before jsonb,
    after jsonb,
    patch jsonb,
    service text CONSTRAINT audit_event_service_not_null NOT NULL,
    service_version text CONSTRAINT audit_event_service_version_not_null NOT NULL,
    declaration_version text CONSTRAINT audit_event_declaration_version_not_null NOT NULL,
    hash_version smallint DEFAULT 1 CONSTRAINT audit_event_hash_version_not_null NOT NULL,
    prev_hash bytea CONSTRAINT audit_event_prev_hash_not_null NOT NULL,
    hash bytea CONSTRAINT audit_event_hash_not_null NOT NULL,
    CONSTRAINT audit_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'service'::text, 'system'::text, 'impersonated_by'::text]))),
    CONSTRAINT audit_event_check CHECK (((hash_version >= 2) OR (operation = ''::text))),
    CONSTRAINT audit_event_check1 CHECK (((hash_version = 3) OR (on_behalf_of = ''::text))),
    CONSTRAINT audit_event_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2, 3]))),
    CONSTRAINT audit_event_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'denied'::text, 'failed'::text])))
);

ALTER TABLE public.audit_event_p202702 OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_event_p202703 (
    tenant_id text CONSTRAINT audit_event_tenant_id_not_null NOT NULL,
    seq bigint CONSTRAINT audit_event_seq_not_null NOT NULL,
    id uuid CONSTRAINT audit_event_id_not_null NOT NULL,
    occurred_at timestamp with time zone CONSTRAINT audit_event_occurred_at_not_null NOT NULL,
    recorded_at timestamp with time zone CONSTRAINT audit_event_recorded_at_not_null NOT NULL,
    actor_id text CONSTRAINT audit_event_actor_id_not_null NOT NULL,
    actor_kind text CONSTRAINT audit_event_actor_kind_not_null NOT NULL,
    actor_ip text CONSTRAINT audit_event_actor_ip_not_null NOT NULL,
    user_agent text CONSTRAINT audit_event_user_agent_not_null NOT NULL,
    action text CONSTRAINT audit_event_action_not_null NOT NULL,
    operation text DEFAULT ''::text CONSTRAINT audit_event_operation_not_null NOT NULL,
    on_behalf_of text DEFAULT ''::text CONSTRAINT audit_event_on_behalf_of_not_null NOT NULL,
    resource_type text CONSTRAINT audit_event_resource_type_not_null NOT NULL,
    resource_id text CONSTRAINT audit_event_resource_id_not_null NOT NULL,
    outcome text CONSTRAINT audit_event_outcome_not_null NOT NULL,
    error_code text CONSTRAINT audit_event_error_code_not_null NOT NULL,
    request_id text CONSTRAINT audit_event_request_id_not_null NOT NULL,
    trace_id text CONSTRAINT audit_event_trace_id_not_null NOT NULL,
    span_id text CONSTRAINT audit_event_span_id_not_null NOT NULL,
    idempotency_key text CONSTRAINT audit_event_idempotency_key_not_null NOT NULL,
    before jsonb,
    after jsonb,
    patch jsonb,
    service text CONSTRAINT audit_event_service_not_null NOT NULL,
    service_version text CONSTRAINT audit_event_service_version_not_null NOT NULL,
    declaration_version text CONSTRAINT audit_event_declaration_version_not_null NOT NULL,
    hash_version smallint DEFAULT 1 CONSTRAINT audit_event_hash_version_not_null NOT NULL,
    prev_hash bytea CONSTRAINT audit_event_prev_hash_not_null NOT NULL,
    hash bytea CONSTRAINT audit_event_hash_not_null NOT NULL,
    CONSTRAINT audit_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'service'::text, 'system'::text, 'impersonated_by'::text]))),
    CONSTRAINT audit_event_check CHECK (((hash_version >= 2) OR (operation = ''::text))),
    CONSTRAINT audit_event_check1 CHECK (((hash_version = 3) OR (on_behalf_of = ''::text))),
    CONSTRAINT audit_event_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2, 3]))),
    CONSTRAINT audit_event_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'denied'::text, 'failed'::text])))
);

ALTER TABLE public.audit_event_p202703 OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_event_p202704 (
    tenant_id text CONSTRAINT audit_event_tenant_id_not_null NOT NULL,
    seq bigint CONSTRAINT audit_event_seq_not_null NOT NULL,
    id uuid CONSTRAINT audit_event_id_not_null NOT NULL,
    occurred_at timestamp with time zone CONSTRAINT audit_event_occurred_at_not_null NOT NULL,
    recorded_at timestamp with time zone CONSTRAINT audit_event_recorded_at_not_null NOT NULL,
    actor_id text CONSTRAINT audit_event_actor_id_not_null NOT NULL,
    actor_kind text CONSTRAINT audit_event_actor_kind_not_null NOT NULL,
    actor_ip text CONSTRAINT audit_event_actor_ip_not_null NOT NULL,
    user_agent text CONSTRAINT audit_event_user_agent_not_null NOT NULL,
    action text CONSTRAINT audit_event_action_not_null NOT NULL,
    operation text DEFAULT ''::text CONSTRAINT audit_event_operation_not_null NOT NULL,
    on_behalf_of text DEFAULT ''::text CONSTRAINT audit_event_on_behalf_of_not_null NOT NULL,
    resource_type text CONSTRAINT audit_event_resource_type_not_null NOT NULL,
    resource_id text CONSTRAINT audit_event_resource_id_not_null NOT NULL,
    outcome text CONSTRAINT audit_event_outcome_not_null NOT NULL,
    error_code text CONSTRAINT audit_event_error_code_not_null NOT NULL,
    request_id text CONSTRAINT audit_event_request_id_not_null NOT NULL,
    trace_id text CONSTRAINT audit_event_trace_id_not_null NOT NULL,
    span_id text CONSTRAINT audit_event_span_id_not_null NOT NULL,
    idempotency_key text CONSTRAINT audit_event_idempotency_key_not_null NOT NULL,
    before jsonb,
    after jsonb,
    patch jsonb,
    service text CONSTRAINT audit_event_service_not_null NOT NULL,
    service_version text CONSTRAINT audit_event_service_version_not_null NOT NULL,
    declaration_version text CONSTRAINT audit_event_declaration_version_not_null NOT NULL,
    hash_version smallint DEFAULT 1 CONSTRAINT audit_event_hash_version_not_null NOT NULL,
    prev_hash bytea CONSTRAINT audit_event_prev_hash_not_null NOT NULL,
    hash bytea CONSTRAINT audit_event_hash_not_null NOT NULL,
    CONSTRAINT audit_event_actor_kind_check CHECK ((actor_kind = ANY (ARRAY['user'::text, 'service'::text, 'system'::text, 'impersonated_by'::text]))),
    CONSTRAINT audit_event_check CHECK (((hash_version >= 2) OR (operation = ''::text))),
    CONSTRAINT audit_event_check1 CHECK (((hash_version = 3) OR (on_behalf_of = ''::text))),
    CONSTRAINT audit_event_hash_version_check CHECK ((hash_version = ANY (ARRAY[1, 2, 3]))),
    CONSTRAINT audit_event_outcome_check CHECK ((outcome = ANY (ARRAY['ok'::text, 'denied'::text, 'failed'::text])))
);

ALTER TABLE public.audit_event_p202704 OWNER TO svc_owner_TAG;

CREATE TABLE public.audit_retention_checkpoints (
    tenant_id text NOT NULL,
    seq bigint NOT NULL,
    hash bytea NOT NULL,
    partition_name text NOT NULL,
    written_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE ONLY public.audit_retention_checkpoints FORCE ROW LEVEL SECURITY;

ALTER TABLE public.audit_retention_checkpoints OWNER TO svc_owner_TAG;

CREATE TABLE public.authz_floor (
    only_row boolean DEFAULT true NOT NULL,
    token text DEFAULT ''::text NOT NULL,
    sequence bigint DEFAULT 0 NOT NULL,
    CONSTRAINT authz_floor_only_row_check CHECK (only_row),
    CONSTRAINT authz_floor_token_check CHECK ((octet_length(token) <= 4096))
);

ALTER TABLE public.authz_floor OWNER TO svc_owner_TAG;

CREATE TABLE public.authz_revocation_tuples (
    message_id uuid NOT NULL,
    revocation_id uuid NOT NULL,
    tenant_id text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    CONSTRAINT authz_revocation_tuples_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'done'::text, 'parked'::text, 'discarded'::text]))),
    CONSTRAINT authz_revocation_tuples_tenant_id_check CHECK (((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255)))
);

ALTER TABLE ONLY public.authz_revocation_tuples FORCE ROW LEVEL SECURITY;

ALTER TABLE public.authz_revocation_tuples OWNER TO svc_owner_TAG;

CREATE TABLE public.authz_revocations (
    id uuid NOT NULL,
    tenant_id text NOT NULL,
    principal text NOT NULL,
    tuple_count bigint,
    done bigint DEFAULT 0 NOT NULL,
    parked bigint DEFAULT 0 NOT NULL,
    discarded bigint DEFAULT 0 NOT NULL,
    token text DEFAULT ''::text NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    completed_at timestamp with time zone,
    CONSTRAINT authz_revocations_discarded_check CHECK ((discarded >= 0)),
    CONSTRAINT authz_revocations_done_check CHECK ((done >= 0)),
    CONSTRAINT authz_revocations_parked_check CHECK ((parked >= 0)),
    CONSTRAINT authz_revocations_principal_check CHECK (((octet_length(principal) >= 1) AND (octet_length(principal) <= 1200))),
    CONSTRAINT authz_revocations_tenant_id_check CHECK (((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255))),
    CONSTRAINT authz_revocations_token_check CHECK ((octet_length(token) <= 4096)),
    CONSTRAINT authz_revocations_tuple_count_check CHECK ((tuple_count >= 1))
);

ALTER TABLE ONLY public.authz_revocations FORCE ROW LEVEL SECURITY;

ALTER TABLE public.authz_revocations OWNER TO svc_owner_TAG;

CREATE TABLE public.idempotency_keys (
    tenant_id text NOT NULL,
    principal_id text NOT NULL,
    key character varying(255) NOT NULL,
    fingerprint text NOT NULL,
    status text NOT NULL,
    response_code integer,
    response_headers bytea,
    response_body bytea,
    locked_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    CONSTRAINT idempotency_keys_check CHECK (((status <> 'completed'::text) OR (response_code IS NOT NULL))),
    CONSTRAINT idempotency_keys_status_check CHECK ((status = ANY (ARRAY['in_progress'::text, 'completed'::text])))
);

ALTER TABLE ONLY public.idempotency_keys FORCE ROW LEVEL SECURITY;

ALTER TABLE public.idempotency_keys OWNER TO svc_owner_TAG;

CREATE TABLE public.idempotency_rows (
    tenant_id text NOT NULL,
    resource_type text NOT NULL,
    row_id text NOT NULL,
    principal_id text NOT NULL,
    key character varying(255) NOT NULL,
    expires_at timestamp with time zone NOT NULL
);

ALTER TABLE ONLY public.idempotency_rows FORCE ROW LEVEL SECURITY;

ALTER TABLE public.idempotency_rows OWNER TO svc_owner_TAG;

CREATE TABLE public.leases (
    name text NOT NULL,
    holder text DEFAULT ''::text NOT NULL,
    expires_at timestamp with time zone DEFAULT '-infinity'::timestamp with time zone NOT NULL,
    token bigint DEFAULT 0 NOT NULL
);

ALTER TABLE public.leases OWNER TO svc_owner_TAG;

CREATE TABLE public.orders (
    tenant_id text NOT NULL,
    id text NOT NULL,
    status text NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    authz_token text DEFAULT ''::text NOT NULL
);

ALTER TABLE ONLY public.orders FORCE ROW LEVEL SECURITY;

ALTER TABLE public.orders OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_accounts (
    account_id uuid DEFAULT gen_random_uuid() NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL
);

ALTER TABLE public.stego_accounts OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_admin_losses (
    tenant_id text NOT NULL,
    loss_id uuid DEFAULT gen_random_uuid() NOT NULL,
    lost_at timestamp with time zone NOT NULL,
    closed boolean DEFAULT false NOT NULL
);

ALTER TABLE public.stego_admin_losses OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_backup_persons (
    tenant_id text NOT NULL,
    person text NOT NULL,
    place integer NOT NULL,
    CONSTRAINT stego_backup_persons_place_check CHECK ((place = ANY (ARRAY[1, 2])))
);

ALTER TABLE public.stego_backup_persons OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_company_notices (
    notice_id uuid DEFAULT gen_random_uuid() NOT NULL,
    tenant_id text NOT NULL,
    event text NOT NULL,
    person text NOT NULL,
    domain text,
    noted_at timestamp with time zone NOT NULL,
    CONSTRAINT stego_company_notices_event_check CHECK (((octet_length(event) >= 1) AND (octet_length(event) <= 64)))
);

ALTER TABLE public.stego_company_notices OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_company_proofs (
    proof_id uuid NOT NULL,
    tenant_id text NOT NULL,
    person text NOT NULL,
    sign_in_id uuid NOT NULL,
    kind text NOT NULL,
    signed_domain text NOT NULL,
    loss_id uuid,
    record text NOT NULL,
    token text NOT NULL,
    asked_at timestamp with time zone DEFAULT now() NOT NULL,
    seen_at timestamp with time zone,
    open_until timestamp with time zone,
    CONSTRAINT stego_company_proofs_kind_check CHECK ((kind = ANY (ARRAY['sign_in'::text, 'admin'::text]))),
    CONSTRAINT stego_company_proofs_record_check CHECK (((octet_length(record) >= 1) AND (octet_length(record) <= 253))),
    CONSTRAINT stego_company_proofs_token_check CHECK ((octet_length(token) = 43))
);

ALTER TABLE public.stego_company_proofs OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_company_sign_in (
    tenant_id text NOT NULL,
    any_sign_in boolean NOT NULL
);

ALTER TABLE public.stego_company_sign_in OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directories (
    directory_id uuid NOT NULL,
    tenant_id text NOT NULL,
    issuer text NOT NULL,
    company text NOT NULL,
    default_role text,
    domain_too boolean DEFAULT true NOT NULL,
    gives_admin boolean DEFAULT false NOT NULL,
    made_by text NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    matched_at timestamp with time zone,
    CONSTRAINT stego_directories_company_check CHECK ((octet_length(company) <= 512)),
    CONSTRAINT stego_directories_default_role_check CHECK (((octet_length(default_role) >= 1) AND (octet_length(default_role) <= 64))),
    CONSTRAINT stego_directories_issuer_check CHECK (((octet_length(issuer) >= 1) AND (octet_length(issuer) <= 2048))),
    CONSTRAINT stego_directories_made_by_check CHECK (((octet_length(made_by) >= 1) AND (octet_length(made_by) <= 255)))
);

ALTER TABLE public.stego_directories OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directory_grants (
    tenant_id text NOT NULL,
    person text NOT NULL,
    role text NOT NULL,
    by_hand boolean NOT NULL,
    CONSTRAINT stego_directory_grants_role_check CHECK (((octet_length(role) >= 1) AND (octet_length(role) <= 64)))
);

ALTER TABLE public.stego_directory_grants OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directory_group_members (
    group_id uuid NOT NULL,
    user_id uuid NOT NULL
);

ALTER TABLE public.stego_directory_group_members OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directory_groups (
    group_id uuid NOT NULL,
    directory_id uuid NOT NULL,
    external_id text NOT NULL,
    display_name text NOT NULL,
    roles text[] DEFAULT '{}'::text[] NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT stego_directory_groups_display_name_check CHECK (((octet_length(display_name) >= 1) AND (octet_length(display_name) <= 512))),
    CONSTRAINT stego_directory_groups_external_id_check CHECK ((octet_length(external_id) <= 255)),
    CONSTRAINT stego_directory_groups_roles_check CHECK ((cardinality(roles) <= 8))
);

ALTER TABLE public.stego_directory_groups OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directory_secrets (
    secret_id uuid NOT NULL,
    directory_id uuid NOT NULL,
    of_secret uuid,
    digest bytea NOT NULL,
    made_by text,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone,
    used_at timestamp with time zone,
    CONSTRAINT stego_directory_secrets_check CHECK ((((of_secret IS NULL) = (made_by IS NOT NULL)) AND ((of_secret IS NULL) OR (expires_at IS NOT NULL)))),
    CONSTRAINT stego_directory_secrets_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT stego_directory_secrets_made_by_check CHECK (((octet_length(made_by) >= 1) AND (octet_length(made_by) <= 255)))
);

ALTER TABLE public.stego_directory_secrets OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_directory_users (
    user_id uuid NOT NULL,
    directory_id uuid NOT NULL,
    external_id text NOT NULL,
    user_name text NOT NULL,
    name_key text NOT NULL,
    email_key text NOT NULL,
    active boolean NOT NULL,
    attributes jsonb NOT NULL,
    sign_in bytea,
    person text,
    was_admin_at timestamp with time zone,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    version bigint DEFAULT 1 NOT NULL,
    CONSTRAINT stego_directory_users_check CHECK (((external_id = ''::text) = (sign_in IS NULL))),
    CONSTRAINT stego_directory_users_external_id_check CHECK ((octet_length(external_id) <= 255)),
    CONSTRAINT stego_directory_users_name_key_check CHECK (((octet_length(name_key) >= 1) AND (octet_length(name_key) <= 1024))),
    CONSTRAINT stego_directory_users_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255))),
    CONSTRAINT stego_directory_users_sign_in_check CHECK ((octet_length(sign_in) = 32)),
    CONSTRAINT stego_directory_users_user_name_check CHECK (((octet_length(user_name) >= 1) AND (octet_length(user_name) <= 255)))
);

ALTER TABLE public.stego_directory_users OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_domains (
    domain_id uuid NOT NULL,
    tenant_id text NOT NULL,
    domain text NOT NULL,
    record text NOT NULL,
    token text,
    role text NOT NULL,
    title text NOT NULL,
    made_by text NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    proved_at timestamp with time zone,
    seen_at timestamp with time zone,
    missing boolean DEFAULT false NOT NULL,
    checked_at timestamp with time zone,
    ended_at timestamp with time zone,
    end_cause text,
    CONSTRAINT stego_domains_check CHECK ((((ended_at IS NULL) = (token IS NOT NULL)) AND ((ended_at IS NULL) = (end_cause IS NULL)))),
    CONSTRAINT stego_domains_domain_check CHECK (((octet_length(domain) >= 1) AND (octet_length(domain) <= 253))),
    CONSTRAINT stego_domains_end_cause_check CHECK ((end_cause = ANY (ARRAY['administrator'::text, 'not_proved'::text, 'record_gone'::text]))),
    CONSTRAINT stego_domains_made_by_check CHECK (((octet_length(made_by) >= 1) AND (octet_length(made_by) <= 255))),
    CONSTRAINT stego_domains_record_check CHECK (((octet_length(record) >= 1) AND (octet_length(record) <= 253))),
    CONSTRAINT stego_domains_role_check CHECK (((octet_length(role) >= 1) AND (octet_length(role) <= 64))),
    CONSTRAINT stego_domains_title_check CHECK ((octet_length(title) <= 100)),
    CONSTRAINT stego_domains_token_check CHECK ((octet_length(token) = 43))
);

ALTER TABLE public.stego_domains OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_guest_choices (
    tenant_id text NOT NULL,
    allowed boolean NOT NULL,
    changed_at timestamp with time zone
);

ALTER TABLE public.stego_guest_choices OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_invitations (
    invitation_id uuid NOT NULL,
    tenant_id text NOT NULL,
    digest bytea NOT NULL,
    roles text[] NOT NULL,
    inviter text NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    accepted_by text,
    withdrawn_at timestamp with time zone,
    CONSTRAINT stego_invitations_accepted_by_check CHECK (((octet_length(accepted_by) >= 1) AND (octet_length(accepted_by) <= 255))),
    CONSTRAINT stego_invitations_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT stego_invitations_inviter_check CHECK (((octet_length(inviter) >= 1) AND (octet_length(inviter) <= 255))),
    CONSTRAINT stego_invitations_roles_check CHECK (((cardinality(roles) >= 1) AND (cardinality(roles) <= 8)))
);

ALTER TABLE public.stego_invitations OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_join_blocks (
    tenant_id text NOT NULL,
    person text NOT NULL,
    sign_in bytea,
    blocked_at timestamp with time zone DEFAULT now() NOT NULL,
    by_directory boolean DEFAULT false NOT NULL,
    CONSTRAINT stego_join_blocks_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255))),
    CONSTRAINT stego_join_blocks_sign_in_check CHECK ((octet_length(sign_in) = 32))
);

ALTER TABLE public.stego_join_blocks OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_joins (
    tenant_id text NOT NULL,
    person text NOT NULL,
    way text NOT NULL,
    source_id uuid NOT NULL,
    sign_in_id uuid NOT NULL,
    sign_in bytea NOT NULL,
    joined_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_joins_sign_in_check CHECK ((octet_length(sign_in) = 32)),
    CONSTRAINT stego_joins_way_check CHECK ((way = ANY (ARRAY['invitation'::text, 'domain'::text, 'directory'::text])))
);

ALTER TABLE public.stego_joins OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_member_roles (
    tenant_id text NOT NULL,
    person text NOT NULL,
    role text NOT NULL,
    CONSTRAINT stego_member_roles_role_check CHECK (((octet_length(role) >= 1) AND (octet_length(role) <= 64)))
);

ALTER TABLE public.stego_member_roles OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_members (
    person text NOT NULL,
    tenant_id text NOT NULL,
    added_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_members_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255)))
);

ALTER TABLE public.stego_members OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_openings (
    tenant_id text NOT NULL,
    person text NOT NULL,
    key_digest bytea NOT NULL,
    opened_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_openings_key_digest_check CHECK ((octet_length(key_digest) = 32)),
    CONSTRAINT stego_openings_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255)))
);

ALTER TABLE public.stego_openings OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_recoveries (
    recovery_id uuid NOT NULL,
    tenant_id text NOT NULL,
    person text NOT NULL,
    digest bytea NOT NULL,
    maker text NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    ready_at timestamp with time zone NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    used_by uuid,
    CONSTRAINT stego_recoveries_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT stego_recoveries_maker_check CHECK (((octet_length(maker) >= 1) AND (octet_length(maker) <= 255))),
    CONSTRAINT stego_recoveries_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255)))
);

ALTER TABLE public.stego_recoveries OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_release_identity (
    only_row boolean DEFAULT true NOT NULL,
    release text NOT NULL,
    workers text NOT NULL,
    written_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_release_identity_only_row_check CHECK (only_row)
);

ALTER TABLE public.stego_release_identity OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_share_invitations (
    invitation_id uuid NOT NULL,
    tenant_id text NOT NULL,
    digest bytea NOT NULL,
    entity text NOT NULL,
    row_id text NOT NULL,
    relation text NOT NULL,
    inviter text NOT NULL,
    made_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    accepted_by text,
    CONSTRAINT stego_share_invitations_accepted_by_check CHECK (((octet_length(accepted_by) >= 1) AND (octet_length(accepted_by) <= 255))),
    CONSTRAINT stego_share_invitations_digest_check CHECK ((octet_length(digest) = 32)),
    CONSTRAINT stego_share_invitations_entity_check CHECK (((octet_length(entity) >= 1) AND (octet_length(entity) <= 255))),
    CONSTRAINT stego_share_invitations_inviter_check CHECK (((octet_length(inviter) >= 1) AND (octet_length(inviter) <= 255))),
    CONSTRAINT stego_share_invitations_relation_check CHECK (((octet_length(relation) >= 1) AND (octet_length(relation) <= 64))),
    CONSTRAINT stego_share_invitations_row_id_check CHECK (((octet_length(row_id) >= 1) AND (octet_length(row_id) <= 255)))
);

ALTER TABLE public.stego_share_invitations OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_shares (
    tenant_id text NOT NULL,
    entity text NOT NULL,
    row_id text NOT NULL,
    person text NOT NULL,
    relation text NOT NULL,
    member boolean NOT NULL,
    invitation_id uuid NOT NULL,
    shared_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_shares_entity_check CHECK (((octet_length(entity) >= 1) AND (octet_length(entity) <= 255))),
    CONSTRAINT stego_shares_person_check CHECK (((octet_length(person) >= 1) AND (octet_length(person) <= 255))),
    CONSTRAINT stego_shares_relation_check CHECK (((octet_length(relation) >= 1) AND (octet_length(relation) <= 64))),
    CONSTRAINT stego_shares_row_id_check CHECK (((octet_length(row_id) >= 1) AND (octet_length(row_id) <= 255)))
);

ALTER TABLE public.stego_shares OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_sign_in_changes (
    change_id bigint NOT NULL,
    changed_at timestamp with time zone DEFAULT now() NOT NULL,
    change text NOT NULL,
    account_id uuid NOT NULL,
    sign_in_id uuid NOT NULL,
    issuer text NOT NULL,
    sign_in bytea NOT NULL,
    from_account uuid,
    by_sign_in uuid,
    CONSTRAINT stego_sign_in_changes_sign_in_check CHECK ((octet_length(sign_in) = 32))
);

ALTER TABLE public.stego_sign_in_changes OWNER TO svc_owner_TAG;

ALTER TABLE public.stego_sign_in_changes ALTER COLUMN change_id ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME public.stego_sign_in_changes_change_id_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE public.stego_sign_ins (
    issuer text NOT NULL,
    subject text NOT NULL,
    sign_in_id uuid DEFAULT gen_random_uuid() NOT NULL,
    account_id uuid NOT NULL,
    attached_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT stego_sign_ins_issuer_check CHECK (((octet_length(issuer) >= 1) AND (octet_length(issuer) <= 1024))),
    CONSTRAINT stego_sign_ins_subject_check CHECK (((octet_length(subject) >= 1) AND (octet_length(subject) <= 1024)))
);

ALTER TABLE public.stego_sign_ins OWNER TO svc_owner_TAG;

CREATE TABLE public.stego_tenants (
    tenant_id text NOT NULL,
    provisioned_at timestamp with time zone DEFAULT now() NOT NULL,
    retired_at timestamp with time zone,
    CONSTRAINT stego_tenants_tenant_id_check CHECK ((((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255)) AND (tenant_id !~ '[\x01-\x1f\x7f]'::text)))
);

ALTER TABLE public.stego_tenants OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries (
    entry_id text NOT NULL,
    kind text NOT NULL,
    tenant_id text NOT NULL,
    hash bytea NOT NULL,
    prev_hash bytea,
    body bytea NOT NULL,
    received_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
)
PARTITION BY RANGE (entry_id);

ALTER TABLE stego_audit_sink.entries OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_anchors (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_anchors OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_other (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_other OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_p202701 (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_p202701 OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_p202702 (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_p202702 OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_p202703 (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_p202703 OWNER TO svc_owner_TAG;

CREATE TABLE stego_audit_sink.entries_p202704 (
    entry_id text CONSTRAINT entries_entry_id_not_null NOT NULL,
    kind text CONSTRAINT entries_kind_not_null NOT NULL,
    tenant_id text CONSTRAINT entries_tenant_id_not_null NOT NULL,
    hash bytea CONSTRAINT entries_hash_not_null NOT NULL,
    prev_hash bytea,
    body bytea CONSTRAINT entries_body_not_null NOT NULL,
    received_at timestamp with time zone DEFAULT now() CONSTRAINT entries_received_at_not_null NOT NULL,
    CONSTRAINT entries_entry_id_check CHECK ((entry_id <> ''::text)),
    CONSTRAINT entries_kind_check CHECK ((kind = ANY (ARRAY['event'::text, 'anchor'::text]))),
    CONSTRAINT entries_tenant_id_check CHECK ((tenant_id <> ''::text))
);

ALTER TABLE stego_audit_sink.entries_p202704 OWNER TO svc_owner_TAG;

CREATE TABLE stego_outbox.destinations (
    destination text NOT NULL,
    worker text NOT NULL,
    declared boolean NOT NULL,
    sends boolean NOT NULL,
    sent boolean NOT NULL,
    senders jsonb NOT NULL,
    since timestamp with time zone NOT NULL,
    CONSTRAINT destinations_destination_check CHECK ((destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text)),
    CONSTRAINT destinations_senders_check CHECK ((jsonb_typeof(senders) = 'object'::text))
);

ALTER TABLE stego_outbox.destinations OWNER TO svc_owner_TAG;

CREATE TABLE stego_outbox.messages (
    id uuid NOT NULL,
    sequence bigint NOT NULL,
    tenant_id text NOT NULL,
    destination text NOT NULL,
    resource_key text NOT NULL,
    kind text NOT NULL,
    payload bytea NOT NULL,
    outgoing_key text NOT NULL,
    group_id text DEFAULT ''::text NOT NULL,
    principal text DEFAULT ''::text NOT NULL,
    origin text DEFAULT ''::text NOT NULL,
    state text DEFAULT 'pending'::text NOT NULL,
    created_at timestamp with time zone NOT NULL,
    available_at timestamp with time zone NOT NULL,
    attempts bigint DEFAULT 0 NOT NULL,
    conflicts bigint DEFAULT 0 NOT NULL,
    lookups bigint DEFAULT 0 NOT NULL,
    lease_token uuid,
    lease_until timestamp with time zone,
    last_token uuid,
    must_land boolean DEFAULT false NOT NULL,
    idempotent boolean DEFAULT false NOT NULL,
    private boolean DEFAULT false NOT NULL,
    row_deleted boolean DEFAULT false NOT NULL,
    yields boolean DEFAULT false NOT NULL,
    dispatched_at timestamp with time zone,
    failure_code text DEFAULT ''::text NOT NULL,
    parked_from text,
    parked_at timestamp with time zone,
    park_cause text,
    done_at timestamp with time zone,
    resolved_by text,
    resolved_at timestamp with time zone,
    resolution text,
    source_partition integer,
    source_offset bigint,
    place bigint,
    CONSTRAINT messages_attempts_check CHECK ((attempts >= 0)),
    CONSTRAINT messages_check CHECK (((lease_token IS NULL) = (lease_until IS NULL))),
    CONSTRAINT messages_check1 CHECK (((state = 'parked'::text) = (parked_from IS NOT NULL))),
    CONSTRAINT messages_conflicts_check CHECK ((conflicts >= 0)),
    CONSTRAINT messages_destination_check CHECK ((destination ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text)),
    CONSTRAINT messages_failure_code_check CHECK ((octet_length(failure_code) <= 128)),
    CONSTRAINT messages_group_id_check CHECK ((octet_length(group_id) <= 255)),
    CONSTRAINT messages_kind_check CHECK ((kind ~ '^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$'::text)),
    CONSTRAINT messages_lookups_check CHECK ((lookups >= 0)),
    CONSTRAINT messages_origin_check CHECK ((octet_length(origin) <= 255)),
    CONSTRAINT messages_outgoing_key_check CHECK (((octet_length(outgoing_key) >= 1) AND (octet_length(outgoing_key) <= 255))),
    CONSTRAINT messages_park_cause_check CHECK ((park_cause = ANY (ARRAY['refused'::text, 'not_understood'::text, 'attempts_exhausted'::text, 'lookups_exhausted'::text, 'outcome_unknown'::text, 'tenant_not_active'::text]))),
    CONSTRAINT messages_parked_from_check CHECK ((parked_from = ANY (ARRAY['dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text]))),
    CONSTRAINT messages_payload_check CHECK (((octet_length(payload) >= 1) AND (octet_length(payload) <= 1048576))),
    CONSTRAINT messages_principal_check CHECK ((octet_length(principal) <= 255)),
    CONSTRAINT messages_resolution_check CHECK ((resolution = ANY (ARRAY['acted'::text, 'not_acted'::text, 'discarded'::text]))),
    CONSTRAINT messages_resolved_by_check CHECK ((octet_length(resolved_by) <= 255)),
    CONSTRAINT messages_resource_key_check CHECK (((octet_length(resource_key) >= 1) AND (octet_length(resource_key) <= 256))),
    CONSTRAINT messages_source_check CHECK ((((source_partition IS NULL) = (source_offset IS NULL)) AND (source_partition >= 0) AND (source_offset >= 0) AND ((place IS NULL) OR (source_offset IS NOT NULL)) AND (place >= 1))),
    CONSTRAINT messages_state_check CHECK ((state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text, 'done'::text, 'parked'::text, 'discarded'::text]))),
    CONSTRAINT messages_tenant_id_check CHECK (((octet_length(tenant_id) >= 1) AND (octet_length(tenant_id) <= 255)))
);

ALTER TABLE ONLY stego_outbox.messages FORCE ROW LEVEL SECURITY;

ALTER TABLE stego_outbox.messages OWNER TO svc_owner_TAG;

ALTER TABLE stego_outbox.messages ALTER COLUMN sequence ADD GENERATED ALWAYS AS IDENTITY (
    SEQUENCE NAME stego_outbox.messages_sequence_seq
    START WITH 1
    INCREMENT BY 1
    NO MINVALUE
    NO MAXVALUE
    CACHE 1
);

CREATE TABLE stego_schema.backfills (
    change_id text NOT NULL,
    last_key bytea,
    last_key_type text,
    rows_moved bigint DEFAULT 0 NOT NULL,
    failed_rows bigint DEFAULT 0 NOT NULL,
    duplicate_groups bigint DEFAULT 0 NOT NULL,
    fill_digest text DEFAULT ''::text NOT NULL,
    token bigint DEFAULT 0 NOT NULL,
    completed_at timestamp with time zone
);

ALTER TABLE stego_schema.backfills OWNER TO svc_owner_TAG;

CREATE TABLE stego_schema.releases (
    holder text NOT NULL,
    release text NOT NULL,
    version text NOT NULL,
    every_ms integer NOT NULL,
    seen_at timestamp with time zone NOT NULL
);

ALTER TABLE stego_schema.releases OWNER TO svc_owner_TAG;

CREATE TABLE stego_schema.seals (
    change_id text NOT NULL,
    expand text NOT NULL,
    last_tenant text,
    last_id uuid,
    sealed_rows bigint DEFAULT 0 NOT NULL,
    checked_rows bigint DEFAULT 0 NOT NULL,
    pass_started timestamp with time zone,
    completed_at timestamp with time zone,
    token bigint DEFAULT 0 NOT NULL,
    created_at timestamp with time zone DEFAULT clock_timestamp() NOT NULL,
    armed_in text DEFAULT stego_schema.seal_instance(),
    armed_at timestamp with time zone
);

ALTER TABLE stego_schema.seals OWNER TO svc_owner_TAG;

ALTER TABLE ONLY public.audit_event ATTACH PARTITION public.audit_event_p202701 FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');

ALTER TABLE ONLY public.audit_event ATTACH PARTITION public.audit_event_p202702 FOR VALUES FROM ('2027-02-01 00:00:00+00') TO ('2027-03-01 00:00:00+00');

ALTER TABLE ONLY public.audit_event ATTACH PARTITION public.audit_event_p202703 FOR VALUES FROM ('2027-03-01 00:00:00+00') TO ('2027-04-01 00:00:00+00');

ALTER TABLE ONLY public.audit_event ATTACH PARTITION public.audit_event_p202704 FOR VALUES FROM ('2027-04-01 00:00:00+00') TO ('2027-05-01 00:00:00+00');

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_anchors FOR VALUES FROM ('an') TO ('ao');

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_other DEFAULT;

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_p202701 FOR VALUES FROM ('01a2ce8b-d400-0000-0000-000000000000') TO ('01a36e30-f800-0000-0000-000000000000');

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_p202702 FOR VALUES FROM ('01a36e30-f800-0000-0000-000000000000') TO ('01a3fe63-0800-0000-0000-000000000000');

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_p202703 FOR VALUES FROM ('01a3fe63-0800-0000-0000-000000000000') TO ('01a49e08-2c00-0000-0000-000000000000');

ALTER TABLE ONLY stego_audit_sink.entries ATTACH PARTITION stego_audit_sink.entries_p202704 FOR VALUES FROM ('01a49e08-2c00-0000-0000-000000000000') TO ('01a53886-f400-0000-0000-000000000000');

INSERT INTO public.attempt_counts VALUES ('t1', 'code', 'o1', 2, '2026-12-03 00:00:00+00', 1);

INSERT INTO public.audit_anchor_boundaries VALUES ('t1', '2026-12-31 00:00:00+00');

INSERT INTO public.audit_chain_heads VALUES ('t1', 3, '\xd6931009116b4e82baa736c321d5257c7a4b642b2c96714a17365bfb84facd75', '2027-01-01 23:19:14.156193+00');
INSERT INTO public.audit_chain_heads VALUES ('t2', 1, '\xcbbab97a7c20b31c02bcb1693f637c10aa614880c282f2b527fad4eb40247e1b', '2027-01-01 23:19:14.158253+00');

INSERT INTO public.audit_event_p202701 VALUES ('t1', 1, '01a2d38c-dde2-7a3a-8ebd-570d33b4a855', '2027-01-01 23:19:14.146623+00', '2027-01-01 23:19:14.148831+00', 'user:ann', 'user', '203.0.113.9', 'test', 'update', '', '', 'order', 'o1', 'ok', '', 'r-1', '', '', '', NULL, NULL, NULL, 'todo-svc', '', '', 3, '\x0000000000000000000000000000000000000000000000000000000000000000', '\x8c0e012ac564f9a6d02b0039831049bddfc3e4ade8271eacade2613e7d55b9d2');
INSERT INTO public.audit_event_p202701 VALUES ('t1', 2, '01a2d38c-dde9-789c-ae06-5937d6377dcc', '2027-01-01 23:19:14.153724+00', '2027-01-01 23:19:14.153997+00', 'user:ann', 'user', '203.0.113.9', 'test', 'update', '', '', 'order', 'o1', 'ok', '', 'r-1', '', '', '', NULL, NULL, NULL, 'todo-svc', '', '', 3, '\x8c0e012ac564f9a6d02b0039831049bddfc3e4ade8271eacade2613e7d55b9d2', '\xa6a371e7fc58b922dffb726936a32d2720629d1076492b1daea6d1519b701eaf');
INSERT INTO public.audit_event_p202701 VALUES ('t1', 3, '01a2d38c-ddeb-72ad-9ed9-59bf1e42cc46', '2027-01-01 23:19:14.155939+00', '2027-01-01 23:19:14.156193+00', 'user:ann', 'user', '203.0.113.9', 'test', 'update', '', '', 'order', 'o1', 'ok', '', 'r-1', '', '', '', NULL, NULL, NULL, 'todo-svc', '', '', 3, '\xa6a371e7fc58b922dffb726936a32d2720629d1076492b1daea6d1519b701eaf', '\xd6931009116b4e82baa736c321d5257c7a4b642b2c96714a17365bfb84facd75');
INSERT INTO public.audit_event_p202701 VALUES ('t2', 1, '01a2d38c-dded-7b77-a82d-4a4feb890f00', '2027-01-01 23:19:14.157992+00', '2027-01-01 23:19:14.158253+00', 'user:ann', 'user', '203.0.113.9', 'test', 'update', '', '', 'order', 'o1', 'ok', '', 'r-1', '', '', '', NULL, NULL, NULL, 'todo-svc', '', '', 3, '\x0000000000000000000000000000000000000000000000000000000000000000', '\xcbbab97a7c20b31c02bcb1693f637c10aa614880c282f2b527fad4eb40247e1b');

INSERT INTO public.audit_retention_checkpoints VALUES ('t3', 4, '\x47320987f9a49d5b00119b960f247a956773f57543982b8bfcb6da5bb3afd9ef', 'audit_event_p202511', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.authz_floor VALUES (true, 'floor-token', 7);

INSERT INTO public.authz_revocation_tuples VALUES ('00000000-0000-4000-8000-000000000012', '00000000-0000-4000-8000-000000000011', 't1', 'pending');

INSERT INTO public.authz_revocations VALUES ('00000000-0000-4000-8000-000000000011', 't1', 'user:cid', 1, 0, 0, 0, '', '2027-01-01 23:19:14.099586+00', NULL);

INSERT INTO public.idempotency_keys VALUES ('t1', 'user:ann', 'key-1', 'print-1', 'completed', 201, NULL, '\x6b657074', '2026-12-30 00:00:00+00', '2099-01-01 00:00:00+00');

INSERT INTO public.idempotency_rows VALUES ('t1', 'order', 'o1', 'user:ann', 'key-1', '2099-01-01 00:00:00+00');

INSERT INTO public.leases VALUES ('stego.controller', '', '-infinity', 0);
INSERT INTO public.leases VALUES ('billing', 'pod-1', '2026-12-30 00:00:00+00', 41);

INSERT INTO public.orders VALUES ('t1', 'o1', 'open', 1, '');

INSERT INTO public.stego_accounts VALUES ('25967acf-42b8-48ce-b6af-c5c99f56c9c8', '2027-01-01 23:19:14.099586+00');
INSERT INTO public.stego_accounts VALUES ('3ad67e70-99ef-47a7-87df-ea3ae964dcc1', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_admin_losses VALUES ('t1', 'aad50055-32b9-4a31-9f6d-9271353d66cc', '2026-12-03 00:00:00+00', true);

INSERT INTO public.stego_backup_persons VALUES ('t1', 'user:ben', 1);

INSERT INTO public.stego_company_notices VALUES ('6263b780-4ae0-4e2d-96f2-30f3db6e0f46', 't1', 'admin.lost', 'user:ann', NULL, '2026-12-03 00:00:00+00');

INSERT INTO public.stego_company_proofs VALUES ('00000000-0000-4000-8000-000000000001', 't1', 'user:ann', '00000000-0000-4000-8000-000000000002', 'sign_in', 'example.test', NULL, '_stego.example.test', 'ppppppppppppppppppppppppppppppppppppppppppp', '2027-01-01 23:19:14.099586+00', NULL, NULL);

INSERT INTO public.stego_company_sign_in VALUES ('t1', true);

INSERT INTO public.stego_directories VALUES ('00000000-0000-4000-8000-000000000003', 't1', 'https://issuer.test', 'example', 'editor', false, false, 'user:ann', '2027-01-01 23:19:14.099586+00', NULL);

INSERT INTO public.stego_directory_grants VALUES ('t1', 'user:ben', 'editor', false);

INSERT INTO public.stego_directory_group_members VALUES ('00000000-0000-4000-8000-000000000005', '00000000-0000-4000-8000-000000000004');

INSERT INTO public.stego_directory_groups VALUES ('00000000-0000-4000-8000-000000000005', '00000000-0000-4000-8000-000000000003', 'g1', 'Editors', '{editor}', '2027-01-01 23:19:14.099586+00', '2027-01-01 23:19:14.099586+00', 1);

INSERT INTO public.stego_directory_secrets VALUES ('00000000-0000-4000-8000-000000000006', '00000000-0000-4000-8000-000000000003', NULL, '\x2bb80d537b1da3e38bd30361aa855686bde0eacd7162fef6a25fe97bf527a25b', 'user:ann', '2027-01-01 23:19:14.099586+00', NULL, NULL);

INSERT INTO public.stego_directory_users VALUES ('00000000-0000-4000-8000-000000000004', '00000000-0000-4000-8000-000000000003', 'ben', 'ben', 'ben', 'ben@example.test', true, '{}', '\x6700869c8ff7480e34a70a708b028700dbaa3a033b5652b903afe89f49a31456', 'user:ben', NULL, '2027-01-01 23:19:14.099586+00', '2027-01-01 23:19:14.099586+00', 1);

INSERT INTO public.stego_domains VALUES ('00000000-0000-4000-8000-000000000007', 't1', 'example.test', '_stego.example.test', 'ttttttttttttttttttttttttttttttttttttttttttt', 'editor', 'Example', 'user:ann', '2027-01-01 23:19:14.099586+00', NULL, NULL, false, NULL, NULL, NULL);

INSERT INTO public.stego_guest_choices VALUES ('t1', true, NULL);
INSERT INTO public.stego_guest_choices VALUES ('t2', true, NULL);

INSERT INTO public.stego_invitations VALUES ('00000000-0000-4000-8000-000000000008', 't1', '\xa3013c082c75edc913598c3baac1afa18f7633fe8f014896ab2f1a72ff83d8ba', '{editor}', 'user:ann', '2027-01-01 23:19:14.099586+00', '2099-01-01 00:00:00+00', NULL, NULL);

INSERT INTO public.stego_join_blocks VALUES ('t1', 'user:cid', '\x5424626b932a2ff9d191f0982447a979fddd8b4be251e924370cb66900df018e', '2027-01-01 23:19:14.099586+00', false);

INSERT INTO public.stego_joins VALUES ('t1', 'user:ben', 'directory', '00000000-0000-4000-8000-000000000003', '00000000-0000-4000-8000-000000000009', '\x6700869c8ff7480e34a70a708b028700dbaa3a033b5652b903afe89f49a31456', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_member_roles VALUES ('t1', 'user:ann', 'admin');
INSERT INTO public.stego_member_roles VALUES ('t1', 'user:ben', 'editor');
INSERT INTO public.stego_member_roles VALUES ('t2', 'user:ann', 'admin');

INSERT INTO public.stego_members VALUES ('user:ann', 't1', '2027-01-01 23:19:14.099586+00');
INSERT INTO public.stego_members VALUES ('user:ben', 't1', '2027-01-01 23:19:14.099586+00');
INSERT INTO public.stego_members VALUES ('user:ann', 't2', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_openings VALUES ('t2', 'user:ann', '\x2c70e12b7a0646f92279f427c7b38e7334d8e5389cff167a1dc30e73f826b683', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_recoveries VALUES ('00000000-0000-4000-8000-000000000013', 't1', 'user:ben', '\x8c585378513f5f7a2e1456ee54042605fdb890392becefadd2ab180fd02fb341', 'user:ann', '2027-01-01 23:19:14.099586+00', '2098-01-01 00:00:00+00', '2099-01-01 00:00:00+00', NULL);

INSERT INTO public.stego_release_identity VALUES (true, '', 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855', '2027-01-01 23:19:14.095034+00');

INSERT INTO public.stego_share_invitations VALUES ('00000000-0000-4000-8000-000000000010', 't1', '\xc3bc45ac352fe43ff8f0a1cc26d6cc29f71f536dc417906f8513ea44ed4bb161', 'order', 'o1', 'viewer', 'user:ann', '2027-01-01 23:19:14.099586+00', '2099-01-01 00:00:00+00', NULL);

INSERT INTO public.stego_shares VALUES ('t1', 'order', 'o1', 'user:dan', 'viewer', false, '00000000-0000-4000-8000-000000000010', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_sign_in_changes OVERRIDING SYSTEM VALUE VALUES (1, '2027-01-01 23:19:14.099586+00', 'attach', '25967acf-42b8-48ce-b6af-c5c99f56c9c8', 'e8a237a5-1728-4070-9679-09484af5326e', 'https://issuer.test', '\x49915e0d7d4b402e3017d010bc1c0e83cac6c797d6c16e66340fe3268693a6a1', NULL, NULL);

INSERT INTO public.stego_sign_ins VALUES ('https://issuer.test', 'ann', 'e8a237a5-1728-4070-9679-09484af5326e', '25967acf-42b8-48ce-b6af-c5c99f56c9c8', '2027-01-01 23:19:14.099586+00');
INSERT INTO public.stego_sign_ins VALUES ('https://issuer.test', 'ben', '5edd2740-083b-481a-889e-c21bb4a6b120', '3ad67e70-99ef-47a7-87df-ea3ae964dcc1', '2027-01-01 23:19:14.099586+00');

INSERT INTO public.stego_tenants VALUES ('t1', '2026-12-01 00:00:00+00', NULL);
INSERT INTO public.stego_tenants VALUES ('t2', '2026-12-02 00:00:00+00', NULL);

INSERT INTO stego_outbox.destinations VALUES ('authz', '', true, true, true, '{}', '2027-01-01 23:19:14.095034+00');

INSERT INTO stego_schema.backfills VALUES ('board-code-retype', NULL, NULL, 0, 0, 0, '', 0, NULL);

SELECT pg_catalog.setval('public.stego_sign_in_changes_change_id_seq', 1, true);

SELECT pg_catalog.setval('stego_outbox.messages_sequence_seq', 1, false);

ALTER TABLE ONLY public.attempt_counts
    ADD CONSTRAINT attempt_counts_pkey PRIMARY KEY (tenant_id, counter, row_id);

ALTER TABLE ONLY public.audit_anchor_boundaries
    ADD CONSTRAINT audit_anchor_boundaries_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.audit_chain_heads
    ADD CONSTRAINT audit_chain_heads_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.audit_event
    ADD CONSTRAINT audit_event_pkey PRIMARY KEY (tenant_id, seq, recorded_at);

ALTER TABLE ONLY public.audit_event_p202701
    ADD CONSTRAINT audit_event_p202701_pkey PRIMARY KEY (tenant_id, seq, recorded_at);

ALTER TABLE ONLY public.audit_event_p202702
    ADD CONSTRAINT audit_event_p202702_pkey PRIMARY KEY (tenant_id, seq, recorded_at);

ALTER TABLE ONLY public.audit_event_p202703
    ADD CONSTRAINT audit_event_p202703_pkey PRIMARY KEY (tenant_id, seq, recorded_at);

ALTER TABLE ONLY public.audit_event_p202704
    ADD CONSTRAINT audit_event_p202704_pkey PRIMARY KEY (tenant_id, seq, recorded_at);

ALTER TABLE ONLY public.audit_retention_checkpoints
    ADD CONSTRAINT audit_retention_checkpoints_pkey PRIMARY KEY (tenant_id, seq);

ALTER TABLE ONLY public.authz_floor
    ADD CONSTRAINT authz_floor_pkey PRIMARY KEY (only_row);

ALTER TABLE ONLY public.authz_revocation_tuples
    ADD CONSTRAINT authz_revocation_tuples_pkey PRIMARY KEY (message_id);

ALTER TABLE ONLY public.authz_revocations
    ADD CONSTRAINT authz_revocations_pkey PRIMARY KEY (id);

ALTER TABLE ONLY public.idempotency_keys
    ADD CONSTRAINT idempotency_keys_pkey PRIMARY KEY (tenant_id, principal_id, key);

ALTER TABLE ONLY public.idempotency_rows
    ADD CONSTRAINT idempotency_rows_pkey PRIMARY KEY (tenant_id, principal_id, key, resource_type, row_id);

ALTER TABLE ONLY public.leases
    ADD CONSTRAINT leases_pkey PRIMARY KEY (name);

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_pkey PRIMARY KEY (tenant_id, id);

ALTER TABLE ONLY public.stego_accounts
    ADD CONSTRAINT stego_accounts_pkey PRIMARY KEY (account_id);

ALTER TABLE ONLY public.stego_admin_losses
    ADD CONSTRAINT stego_admin_losses_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.stego_backup_persons
    ADD CONSTRAINT stego_backup_persons_pkey PRIMARY KEY (tenant_id, person);

ALTER TABLE ONLY public.stego_backup_persons
    ADD CONSTRAINT stego_backup_persons_tenant_id_place_key UNIQUE (tenant_id, place);

ALTER TABLE ONLY public.stego_company_notices
    ADD CONSTRAINT stego_company_notices_pkey PRIMARY KEY (notice_id);

ALTER TABLE ONLY public.stego_company_proofs
    ADD CONSTRAINT stego_company_proofs_pkey PRIMARY KEY (proof_id);

ALTER TABLE ONLY public.stego_company_proofs
    ADD CONSTRAINT stego_company_proofs_tenant_id_person_key UNIQUE (tenant_id, person);

ALTER TABLE ONLY public.stego_company_sign_in
    ADD CONSTRAINT stego_company_sign_in_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.stego_directories
    ADD CONSTRAINT stego_directories_pkey PRIMARY KEY (directory_id);

ALTER TABLE ONLY public.stego_directories
    ADD CONSTRAINT stego_directories_tenant_id_key UNIQUE (tenant_id);

ALTER TABLE ONLY public.stego_directory_grants
    ADD CONSTRAINT stego_directory_grants_pkey PRIMARY KEY (tenant_id, person, role);

ALTER TABLE ONLY public.stego_directory_group_members
    ADD CONSTRAINT stego_directory_group_members_pkey PRIMARY KEY (group_id, user_id);

ALTER TABLE ONLY public.stego_directory_groups
    ADD CONSTRAINT stego_directory_groups_pkey PRIMARY KEY (group_id);

ALTER TABLE ONLY public.stego_directory_secrets
    ADD CONSTRAINT stego_directory_secrets_digest_key UNIQUE (digest);

ALTER TABLE ONLY public.stego_directory_secrets
    ADD CONSTRAINT stego_directory_secrets_pkey PRIMARY KEY (secret_id);

ALTER TABLE ONLY public.stego_directory_users
    ADD CONSTRAINT stego_directory_users_directory_id_name_key_key UNIQUE (directory_id, name_key);

ALTER TABLE ONLY public.stego_directory_users
    ADD CONSTRAINT stego_directory_users_directory_id_person_key UNIQUE (directory_id, person);

ALTER TABLE ONLY public.stego_directory_users
    ADD CONSTRAINT stego_directory_users_directory_id_sign_in_key UNIQUE (directory_id, sign_in);

ALTER TABLE ONLY public.stego_directory_users
    ADD CONSTRAINT stego_directory_users_pkey PRIMARY KEY (user_id);

ALTER TABLE ONLY public.stego_domains
    ADD CONSTRAINT stego_domains_pkey PRIMARY KEY (domain_id);

ALTER TABLE ONLY public.stego_guest_choices
    ADD CONSTRAINT stego_guest_choices_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.stego_invitations
    ADD CONSTRAINT stego_invitations_digest_key UNIQUE (digest);

ALTER TABLE ONLY public.stego_invitations
    ADD CONSTRAINT stego_invitations_pkey PRIMARY KEY (invitation_id);

ALTER TABLE ONLY public.stego_join_blocks
    ADD CONSTRAINT stego_join_blocks_pkey PRIMARY KEY (tenant_id, person);

ALTER TABLE ONLY public.stego_joins
    ADD CONSTRAINT stego_joins_pkey PRIMARY KEY (tenant_id, person);

ALTER TABLE ONLY public.stego_member_roles
    ADD CONSTRAINT stego_member_roles_pkey PRIMARY KEY (tenant_id, person, role);

ALTER TABLE ONLY public.stego_members
    ADD CONSTRAINT stego_members_pkey PRIMARY KEY (person, tenant_id);

ALTER TABLE ONLY public.stego_openings
    ADD CONSTRAINT stego_openings_person_key_digest_key UNIQUE (person, key_digest);

ALTER TABLE ONLY public.stego_openings
    ADD CONSTRAINT stego_openings_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.stego_recoveries
    ADD CONSTRAINT stego_recoveries_digest_key UNIQUE (digest);

ALTER TABLE ONLY public.stego_recoveries
    ADD CONSTRAINT stego_recoveries_pkey PRIMARY KEY (recovery_id);

ALTER TABLE ONLY public.stego_release_identity
    ADD CONSTRAINT stego_release_identity_pkey PRIMARY KEY (only_row);

ALTER TABLE ONLY public.stego_share_invitations
    ADD CONSTRAINT stego_share_invitations_digest_key UNIQUE (digest);

ALTER TABLE ONLY public.stego_share_invitations
    ADD CONSTRAINT stego_share_invitations_pkey PRIMARY KEY (invitation_id);

ALTER TABLE ONLY public.stego_shares
    ADD CONSTRAINT stego_shares_pkey PRIMARY KEY (tenant_id, entity, row_id, person, relation);

ALTER TABLE ONLY public.stego_sign_in_changes
    ADD CONSTRAINT stego_sign_in_changes_pkey PRIMARY KEY (change_id);

ALTER TABLE ONLY public.stego_sign_ins
    ADD CONSTRAINT stego_sign_ins_pkey PRIMARY KEY (issuer, subject);

ALTER TABLE ONLY public.stego_sign_ins
    ADD CONSTRAINT stego_sign_ins_sign_in_id_key UNIQUE (sign_in_id);

ALTER TABLE ONLY public.stego_tenants
    ADD CONSTRAINT stego_tenants_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY stego_audit_sink.entries
    ADD CONSTRAINT entries_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_anchors
    ADD CONSTRAINT entries_anchors_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_other
    ADD CONSTRAINT entries_other_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_p202701
    ADD CONSTRAINT entries_p202701_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_p202702
    ADD CONSTRAINT entries_p202702_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_p202703
    ADD CONSTRAINT entries_p202703_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_audit_sink.entries_p202704
    ADD CONSTRAINT entries_p202704_pkey PRIMARY KEY (entry_id);

ALTER TABLE ONLY stego_outbox.destinations
    ADD CONSTRAINT destinations_pkey PRIMARY KEY (destination);

ALTER TABLE ONLY stego_outbox.messages
    ADD CONSTRAINT messages_pkey PRIMARY KEY (id);

ALTER TABLE ONLY stego_outbox.messages
    ADD CONSTRAINT messages_sequence_key UNIQUE (sequence);

ALTER TABLE ONLY stego_schema.backfills
    ADD CONSTRAINT backfills_pkey PRIMARY KEY (change_id);

ALTER TABLE ONLY stego_schema.releases
    ADD CONSTRAINT releases_pkey PRIMARY KEY (holder);

ALTER TABLE ONLY stego_schema.seals
    ADD CONSTRAINT seals_pkey PRIMARY KEY (change_id);

CREATE INDEX authz_revocation_tuples_revocation ON public.authz_revocation_tuples USING btree (revocation_id);

CREATE INDEX authz_revocations_pending ON public.authz_revocations USING btree (tenant_id, principal, created_at DESC) WHERE ((completed_at IS NULL) AND (parked = 0) AND (discarded = 0));

CREATE INDEX idempotency_keys_expires_at ON public.idempotency_keys USING btree (expires_at);

CREATE INDEX idempotency_rows_row ON public.idempotency_rows USING btree (tenant_id, resource_type, row_id);

CREATE INDEX stego_company_notices_tenant ON public.stego_company_notices USING btree (tenant_id, noted_at);

CREATE INDEX stego_directory_group_members_user ON public.stego_directory_group_members USING btree (user_id);

CREATE INDEX stego_directory_users_sign_in ON public.stego_directory_users USING btree (sign_in);

CREATE UNIQUE INDEX stego_domains_live ON public.stego_domains USING btree (domain, tenant_id) WHERE (ended_at IS NULL);

CREATE INDEX stego_domains_tenant_id ON public.stego_domains USING btree (tenant_id);

CREATE INDEX stego_invitations_tenant_id ON public.stego_invitations USING btree (tenant_id);

CREATE INDEX stego_members_tenant_id ON public.stego_members USING btree (tenant_id);

CREATE INDEX stego_recoveries_person ON public.stego_recoveries USING btree (person, tenant_id);

CREATE INDEX stego_share_invitations_row ON public.stego_share_invitations USING btree (tenant_id, entity, row_id);

CREATE INDEX stego_shares_person ON public.stego_shares USING btree (person, tenant_id);

CREATE INDEX stego_sign_in_changes_account_id ON public.stego_sign_in_changes USING btree (account_id);

CREATE INDEX stego_sign_in_changes_from_account ON public.stego_sign_in_changes USING btree (from_account);

CREATE INDEX stego_sign_in_changes_sign_in ON public.stego_sign_in_changes USING btree (sign_in);

CREATE INDEX stego_sign_ins_account_id ON public.stego_sign_ins USING btree (account_id);

CREATE INDEX stego_tenants_provisioned_at ON public.stego_tenants USING btree (provisioned_at);

CREATE INDEX entries_anchors_received ON stego_audit_sink.entries_anchors USING btree (received_at);

CREATE INDEX messages_destination_ahead ON stego_outbox.messages USING btree (destination, sequence) WHERE ((NOT yields) AND (state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text])));

CREATE INDEX messages_destination_due ON stego_outbox.messages USING btree (destination, sequence) WHERE (state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text]));

CREATE INDEX messages_done ON stego_outbox.messages USING btree (done_at) WHERE (state = 'done'::text);

CREATE INDEX messages_due ON stego_outbox.messages USING btree (available_at, sequence) WHERE (state = ANY (ARRAY['pending'::text, 'dispatching'::text, 'outcome_unknown'::text, 'reconciling'::text]));

CREATE INDEX messages_open_order ON stego_outbox.messages USING btree (tenant_id, destination, resource_key, sequence) WHERE (state <> ALL (ARRAY['done'::text, 'discarded'::text]));

CREATE INDEX messages_open_place ON stego_outbox.messages USING btree (tenant_id, destination, resource_key) WHERE ((state <> ALL (ARRAY['done'::text, 'discarded'::text])) AND (place IS NOT NULL));

CREATE INDEX messages_open_private ON stego_outbox.messages USING btree (tenant_id, resource_key) WHERE (private AND (state <> ALL (ARRAY['done'::text, 'discarded'::text])));

CREATE INDEX releases_seen_at ON stego_schema.releases USING btree (seen_at);

ALTER INDEX public.audit_event_pkey ATTACH PARTITION public.audit_event_p202701_pkey;

ALTER INDEX public.audit_event_pkey ATTACH PARTITION public.audit_event_p202702_pkey;

ALTER INDEX public.audit_event_pkey ATTACH PARTITION public.audit_event_p202703_pkey;

ALTER INDEX public.audit_event_pkey ATTACH PARTITION public.audit_event_p202704_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_anchors_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_other_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_p202701_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_p202702_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_p202703_pkey;

ALTER INDEX stego_audit_sink.entries_pkey ATTACH PARTITION stego_audit_sink.entries_p202704_pkey;

CREATE TRIGGER audit_anchor_boundaries_guard BEFORE INSERT OR UPDATE ON public.audit_anchor_boundaries FOR EACH ROW EXECUTE FUNCTION public.audit_boundary_guard();

CREATE TRIGGER audit_event_p202701_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_event_p202701 FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_event_p202702_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_event_p202702 FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_event_p202703_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_event_p202703 FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_event_p202704_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_event_p202704 FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_event_reject_row BEFORE DELETE OR UPDATE ON public.audit_event FOR EACH ROW EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_event_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_event FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_retention_checkpoints_reject_row BEFORE DELETE OR UPDATE ON public.audit_retention_checkpoints FOR EACH ROW EXECUTE FUNCTION public.audit_reject_change();

CREATE TRIGGER audit_retention_checkpoints_reject_statement BEFORE DELETE OR UPDATE OR TRUNCATE ON public.audit_retention_checkpoints FOR EACH STATEMENT EXECUTE FUNCTION public.audit_reject_change();

CREATE CONSTRAINT TRIGGER authz_revocation_tuple_check AFTER INSERT ON public.authz_revocation_tuples DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.authz_revocation_tuple_check();

CREATE TRIGGER stego_first_guest_choice AFTER INSERT ON public.stego_tenants FOR EACH ROW EXECUTE FUNCTION public.stego_first_guest_choice();

ALTER TABLE ONLY public.authz_revocation_tuples
    ADD CONSTRAINT authz_revocation_tuples_revocation_id_fkey FOREIGN KEY (revocation_id) REFERENCES public.authz_revocations(id);

ALTER TABLE ONLY public.orders
    ADD CONSTRAINT orders_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_admin_losses
    ADD CONSTRAINT stego_admin_losses_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_backup_persons
    ADD CONSTRAINT stego_backup_persons_person_tenant_id_fkey FOREIGN KEY (person, tenant_id) REFERENCES public.stego_members(person, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_company_notices
    ADD CONSTRAINT stego_company_notices_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_company_proofs
    ADD CONSTRAINT stego_company_proofs_person_tenant_id_fkey FOREIGN KEY (person, tenant_id) REFERENCES public.stego_members(person, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_company_sign_in
    ADD CONSTRAINT stego_company_sign_in_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_directories
    ADD CONSTRAINT stego_directories_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_directory_grants
    ADD CONSTRAINT stego_directory_grants_tenant_id_person_role_fkey FOREIGN KEY (tenant_id, person, role) REFERENCES public.stego_member_roles(tenant_id, person, role) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_group_members
    ADD CONSTRAINT stego_directory_group_members_group_id_fkey FOREIGN KEY (group_id) REFERENCES public.stego_directory_groups(group_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_group_members
    ADD CONSTRAINT stego_directory_group_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES public.stego_directory_users(user_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_groups
    ADD CONSTRAINT stego_directory_groups_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES public.stego_directories(directory_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_secrets
    ADD CONSTRAINT stego_directory_secrets_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES public.stego_directories(directory_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_secrets
    ADD CONSTRAINT stego_directory_secrets_of_secret_fkey FOREIGN KEY (of_secret) REFERENCES public.stego_directory_secrets(secret_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_directory_users
    ADD CONSTRAINT stego_directory_users_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES public.stego_directories(directory_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_domains
    ADD CONSTRAINT stego_domains_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_guest_choices
    ADD CONSTRAINT stego_guest_choices_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_invitations
    ADD CONSTRAINT stego_invitations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_join_blocks
    ADD CONSTRAINT stego_join_blocks_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_joins
    ADD CONSTRAINT stego_joins_person_tenant_id_fkey FOREIGN KEY (person, tenant_id) REFERENCES public.stego_members(person, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_member_roles
    ADD CONSTRAINT stego_member_roles_person_tenant_id_fkey FOREIGN KEY (person, tenant_id) REFERENCES public.stego_members(person, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_members
    ADD CONSTRAINT stego_members_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_openings
    ADD CONSTRAINT stego_openings_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_recoveries
    ADD CONSTRAINT stego_recoveries_person_tenant_id_fkey FOREIGN KEY (person, tenant_id) REFERENCES public.stego_members(person, tenant_id) ON DELETE CASCADE;

ALTER TABLE ONLY public.stego_recoveries
    ADD CONSTRAINT stego_recoveries_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_share_invitations
    ADD CONSTRAINT stego_share_invitations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_shares
    ADD CONSTRAINT stego_shares_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.stego_tenants(tenant_id);

ALTER TABLE ONLY public.stego_sign_in_changes
    ADD CONSTRAINT stego_sign_in_changes_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.stego_accounts(account_id);

ALTER TABLE ONLY public.stego_sign_in_changes
    ADD CONSTRAINT stego_sign_in_changes_from_account_fkey FOREIGN KEY (from_account) REFERENCES public.stego_accounts(account_id);

ALTER TABLE ONLY public.stego_sign_ins
    ADD CONSTRAINT stego_sign_ins_account_id_fkey FOREIGN KEY (account_id) REFERENCES public.stego_accounts(account_id);

ALTER TABLE public.attempt_counts ENABLE ROW LEVEL SECURITY;

CREATE POLICY attempt_counts_tenant ON public.attempt_counts USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.audit_anchor_boundaries ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.audit_chain_heads ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.audit_event ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.audit_retention_checkpoints ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.authz_revocation_tuples ENABLE ROW LEVEL SECURITY;

CREATE POLICY authz_revocation_tuples_tenant ON public.authz_revocation_tuples USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.authz_revocations ENABLE ROW LEVEL SECURITY;

CREATE POLICY authz_revocations_tenant ON public.authz_revocations USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.idempotency_keys ENABLE ROW LEVEL SECURITY;

CREATE POLICY idempotency_keys_purge_delete ON public.idempotency_keys FOR DELETE TO svc_TAG_idempotency_purge USING (true);

CREATE POLICY idempotency_keys_purge_select ON public.idempotency_keys FOR SELECT TO svc_TAG_idempotency_purge USING (true);

CREATE POLICY idempotency_keys_tenant ON public.idempotency_keys USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.idempotency_rows ENABLE ROW LEVEL SECURITY;

CREATE POLICY idempotency_rows_purge_delete ON public.idempotency_rows FOR DELETE TO svc_TAG_idempotency_purge USING (true);

CREATE POLICY idempotency_rows_purge_select ON public.idempotency_rows FOR SELECT TO svc_TAG_idempotency_purge USING (true);

CREATE POLICY idempotency_rows_tenant ON public.idempotency_rows USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.orders ENABLE ROW LEVEL SECURITY;

CREATE POLICY orders_tenant ON public.orders USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE public.stego_accounts ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.stego_sign_in_changes ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.stego_sign_ins ENABLE ROW LEVEL SECURITY;

CREATE POLICY tenant_wall ON public.audit_anchor_boundaries USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

CREATE POLICY tenant_wall ON public.audit_chain_heads USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

CREATE POLICY tenant_wall ON public.audit_event USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

CREATE POLICY tenant_wall ON public.audit_retention_checkpoints USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

ALTER TABLE stego_outbox.messages ENABLE ROW LEVEL SECURITY;

CREATE POLICY messages_relay_delete ON stego_outbox.messages FOR DELETE TO svc_TAG_outbox_relay USING (true);

CREATE POLICY messages_relay_select ON stego_outbox.messages FOR SELECT TO svc_TAG_outbox_relay USING (true);

CREATE POLICY messages_relay_update ON stego_outbox.messages FOR UPDATE TO svc_TAG_outbox_relay USING (true) WITH CHECK (true);

CREATE POLICY messages_tenant ON stego_outbox.messages TO svc_rt_TAG, svc_worker_TAG USING ((tenant_id = current_setting('app.tenant'::text, true))) WITH CHECK ((tenant_id = current_setting('app.tenant'::text, true)));

GRANT CREATE ON SCHEMA public TO svc_owner_TAG WITH GRANT OPTION;

GRANT USAGE ON SCHEMA stego_audit_sink TO svc_worker_TAG;

GRANT USAGE ON SCHEMA stego_outbox TO svc_rt_TAG;
GRANT USAGE ON SCHEMA stego_outbox TO svc_worker_TAG;
GRANT USAGE ON SCHEMA stego_outbox TO svc_TAG_outbox_relay;

GRANT USAGE ON SCHEMA stego_schema TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.audit_create_partition(month date) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.audit_maintain() FROM PUBLIC;
GRANT ALL ON FUNCTION public.audit_maintain() TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.audit_sink_maintain() FROM PUBLIC;
GRANT ALL ON FUNCTION public.audit_sink_maintain() TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) TO svc_rt_TAG;
GRANT ALL ON FUNCTION public.authz_revocation_state(p_message uuid, p_revocation uuid, p_state text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION public.authz_revocation_tuple_check() FROM PUBLIC;
GRANT ALL ON FUNCTION public.authz_revocation_tuple_check() TO svc_owner_TAG;

REVOKE ALL ON FUNCTION public.idempotency_guest_close(p_tenant text, p_guests text[], p_keys text[], p_headers bytea[], p_bodies bytea[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.idempotency_guest_close(p_tenant text, p_guests text[], p_keys text[], p_headers bytea[], p_bodies bytea[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.idempotency_guest_keys(p_tenant text, p_guests text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.idempotency_guest_keys(p_tenant text, p_guests text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.idempotency_keys_purge(p_now timestamp with time zone, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.idempotency_keys_purge(p_now timestamp with time zone, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_accept(p_tenant text, p_digest bytea, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_declared text[], p_max_members integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_accept(p_tenant text, p_digest bytea, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_declared text[], p_max_members integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_accept_to_row(p_tenant text, p_id uuid, p_person text, p_sign_in bytea, p_max_guests integer, p_max_row integer, p_max_person integer, p_max_tenants integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_accept_to_row(p_tenant text, p_id uuid, p_person text, p_sign_in bytea, p_max_guests integer, p_max_row integer, p_max_person integer, p_max_tenants integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_account_exists(p_account uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_account_exists(p_account uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_account_of(p_issuer text, p_subject text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_account_of(p_issuer text, p_subject text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_add_member(p_person text, p_tenant text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_admin_again(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_admin_again(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_admit(p_tenant text, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_way text, p_source uuid, p_roles text[], p_max_members integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_admit(p_tenant text, p_person text, p_sign_in_id uuid, p_sign_in bytea, p_way text, p_source uuid, p_roles text[], p_max_members integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_allow_guests(p_tenant text, p_allowed boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_allow_guests(p_tenant text, p_allowed boolean) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_alone(p_tenant text, p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_any_sign_in(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_any_sign_in(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_attach_sign_in(p_account uuid, p_via uuid, p_issuer text, p_subject text, p_type text, p_checked uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_attach_sign_in(p_account uuid, p_via uuid, p_issuer text, p_subject text, p_type text, p_checked uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_block_join(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_block_join(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_claim_refuse(p_tenant text, p_id uuid, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_claim_refuse(p_tenant text, p_id uuid, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_claims_of(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_claims_of(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_company_member(p_tenant text, p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_company_sign_in_of(p_tenant text, p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_detach_sign_in(p_account uuid, p_via uuid, p_sign_in uuid, p_trusted text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_detach_sign_in(p_account uuid, p_via uuid, p_sign_in uuid, p_trusted text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_alone(p_tenants text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_alone(p_tenants text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_bind(p_tenant text, p_directory uuid, p_id uuid, p_subject_type text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_bind(p_tenant text, p_directory uuid, p_id uuid, p_subject_type text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_connect(p_tenant text, p_id uuid, p_issuer text, p_company text, p_role text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_connect(p_tenant text, p_id uuid, p_issuer text, p_company text, p_role text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_disconnect(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_disconnect(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_drift(p_tenant text, p_declared text[], p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_drift(p_tenant text, p_declared text[], p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_drop_group(p_tenant text, p_directory uuid, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_drop_group(p_tenant text, p_directory uuid, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_drop_user(p_tenant text, p_directory uuid, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_drop_user(p_tenant text, p_directory uuid, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_forget(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_forget(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_gives_admin(p_tenant text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_directory_grant(p_tenant text, p_person text, p_roles text[], p_new boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_grant(p_tenant text, p_person text, p_roles text[], p_new boolean) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_group_roles(p_tenant text, p_id uuid, p_roles text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_group_roles(p_tenant text, p_id uuid, p_roles text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_groups_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_member uuid, p_offset bigint, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_groups_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_member uuid, p_offset bigint, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_joinable(p_sign_in bytea, p_company text, p_person text, p_declared text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_joinable(p_sign_in bytea, p_company text, p_person text, p_declared text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_joined(p_tenant text, p_person text, p_sign_in bytea) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_directory_means(p_tenant text, p_declared text[]) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_directory_members(p_tenant text, p_after text, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_members(p_tenant text, p_after text, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_members_of(p_tenant text, p_directory uuid, p_groups uuid[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_members_of(p_tenant text, p_directory uuid, p_groups uuid[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_of_secret(p_digest bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_of_secret(p_digest bytea) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_opens(p_tenant text, p_sign_in bytea, p_company text, p_person text, p_declared text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_opens(p_tenant text, p_sign_in bytea, p_company text, p_person text, p_declared text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_out(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_out(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_put_group(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_reset boolean, p_add uuid[], p_remove uuid[], p_most integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_put_group(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_reset boolean, p_add uuid[], p_remove uuid[], p_most integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_put_user(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_name_key text, p_email_key text, p_active boolean, p_attributes jsonb, p_sign_in bytea, p_subject_type text, p_most integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_put_user(p_tenant text, p_directory uuid, p_id uuid, p_make boolean, p_external text, p_name text, p_name_key text, p_email_key text, p_active boolean, p_attributes jsonb, p_sign_in bytea, p_subject_type text, p_most integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_secret_add(p_tenant text, p_id uuid, p_digest bytea, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_secret_add(p_tenant text, p_id uuid, p_digest bytea, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_secret_end(p_tenant text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_secret_end(p_tenant text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_secrets_known(p_digests text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_secrets_known(p_digests text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_secrets_of(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_secrets_of(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_set(p_tenant text, p_role text, p_domain_too boolean, p_gives_admin boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_set(p_tenant text, p_role text, p_domain_too boolean, p_gives_admin boolean) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_shut(p_tenant text, p_sign_in bytea) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_directory_tenants() FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_tenants() TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_token_add(p_tenant text, p_secret uuid, p_id uuid, p_digest bytea, p_life double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_token_add(p_tenant text, p_secret uuid, p_id uuid, p_digest bytea, p_life double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_directory_users_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_email text, p_active boolean, p_offset bigint, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_directory_users_page(p_tenant text, p_directory uuid, p_id uuid, p_external text, p_name text, p_email text, p_active boolean, p_offset bigint, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domain_add(p_tenant text, p_id uuid, p_domain text, p_record text, p_token text, p_role text, p_title text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domain_add(p_tenant text, p_id uuid, p_domain text, p_record text, p_token text, p_role text, p_title text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domain_checked(p_tenant text, p_id uuid, p_token text, p_sight text, p_lapse double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domain_checked(p_tenant text, p_id uuid, p_token text, p_sight text, p_lapse double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domain_end(p_tenant text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domain_end(p_tenant text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domain_opens(p_tenant text, p_domain text, p_declared text[], p_fresh double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domain_opens(p_tenant text, p_domain text, p_declared text[], p_fresh double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domain_set(p_tenant text, p_id uuid, p_role text, p_title text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domain_set(p_tenant text, p_id uuid, p_role text, p_title text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domains_due(p_every double precision, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domains_due(p_every double precision, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_domains_of(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_domains_of(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_drop_member(p_tenant text, p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_end_invitations(p_tenant text, p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_end_members(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_end_members(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_end_share(p_tenant text, p_entity text, p_row text, p_person text, p_relation text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_end_share(p_tenant text, p_entity text, p_row text, p_person text, p_relation text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_end_shares(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_end_shares(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_end_shares_of(p_tenant text, p_entity text, p_rows text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_end_shares_of(p_tenant text, p_entity text, p_rows text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_ensure_account(p_issuer text, p_subject text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_ensure_account(p_issuer text, p_subject text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_first_guest_choice() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_guest_sharing(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_guest_sharing(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_guest_tenants_of(p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_guest_tenants_of(p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_guests_allowed(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_guests_allowed(p_tenant text) TO svc_rt_TAG;
GRANT ALL ON FUNCTION public.stego_guests_allowed(p_tenant text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION public.stego_hold_directory(p_tenant text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_invitation(p_tenant text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invitation(p_tenant text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invitation_of(p_digest bytea, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invitation_of(p_digest bytea, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invitation_to_row_of(p_digest bytea, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invitation_to_row_of(p_digest bytea, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invitations_open(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invitations_open(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invitations_to_rows(p_tenant text, p_entity text, p_row text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invitations_to_rows(p_tenant text, p_entity text, p_row text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invite(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_roles text[], p_life double precision, p_max_open integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invite(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_roles text[], p_life double precision, p_max_open integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_invite_to_row(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_entity text, p_row text, p_relation text, p_life double precision, p_max_open integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_invite_to_row(p_tenant text, p_id uuid, p_inviter text, p_digest bytea, p_entity text, p_row text, p_relation text, p_life double precision, p_max_open integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_joinable(p_domain text, p_person text, p_sign_in bytea, p_declared text[], p_fresh double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_joinable(p_domain text, p_person text, p_sign_in bytea, p_declared text[], p_fresh double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_last_recovery(p_account uuid, p_issuer text, p_subject text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_last_recovery(p_account uuid, p_issuer text, p_subject text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_lock_members(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_lock_members(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_make_recovery(p_tenant text, p_id uuid, p_person text, p_maker text, p_digest bytea, p_wait double precision, p_life double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_make_recovery(p_tenant text, p_id uuid, p_person text, p_maker text, p_digest bytea, p_wait double precision, p_life double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_member_room(p_person text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_members_page(p_tenant text, p_after text, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_members_page(p_tenant text, p_after text, p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_notice_add(p_tenant text, p_event text, p_person text, p_domain text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_notice_add(p_tenant text, p_event text, p_person text, p_domain text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_notices_of(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_notices_of(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_open_recovery(p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_open_recovery(p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_open_tenant(p_tenant text, p_person text, p_key bytea, p_per_person integer, p_per_hour integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_open_tenant(p_tenant text, p_person text, p_key bytea, p_per_person integer, p_per_hour integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_places_of(p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_places_of(p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_proof_ask(p_tenant text, p_id uuid, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_record text, p_token text, p_fresh double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_proof_ask(p_tenant text, p_id uuid, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_record text, p_token text, p_fresh double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_proof_kind(p_tenant text, p_person text, p_sign_in uuid, p_domain text, p_signed text, p_fresh double precision) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.stego_proof_of(p_id uuid, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_proof_of(p_id uuid, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_proof_seen(p_tenant text, p_id uuid, p_person text, p_domain text, p_fresh double precision, p_wait double precision) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_proof_seen(p_tenant text, p_id uuid, p_person text, p_domain text, p_fresh double precision, p_wait double precision) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_provision_tenant(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_provision_tenant(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_raise_backup(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_raise_backup(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_recover_account(p_tenant text, p_digest bytea, p_issuer text, p_subject text, p_checked uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_recover_account(p_tenant text, p_digest bytea, p_issuer text, p_subject text, p_checked uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_recovery_of(p_digest bytea) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_recovery_of(p_digest bytea) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_retire_tenant(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_retire_tenant(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_roles_of(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_roles_of(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_set_admins(p_tenant text, p_persons text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_set_admins(p_tenant text, p_persons text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_set_any_sign_in(p_tenant text, p_any boolean) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_set_any_sign_in(p_tenant text, p_any boolean) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_set_backups(p_tenant text, p_persons text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_set_backups(p_tenant text, p_persons text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_set_roles(p_tenant text, p_person text, p_roles text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_set_roles(p_tenant text, p_person text, p_roles text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_settle_shares(p_tenant text, p_persons text[]) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_settle_shares(p_tenant text, p_persons text[]) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_shares_of(p_person text, p_after text[], p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_shares_of(p_person text, p_after text[], p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_shares_page(p_tenant text, p_entity text, p_row text, p_person text, p_after text[], p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_shares_page(p_tenant text, p_entity text, p_row text, p_person text, p_after text[], p_limit integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_sign_ins_of(p_account uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_sign_ins_of(p_account uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_standing(p_tenant text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_standing(p_tenant text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_tenants_of(p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_tenants_of(p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_withdraw(p_tenant text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_withdraw(p_tenant text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_withdraw_recovery(p_tenant text, p_person text) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_withdraw_recovery(p_tenant text, p_person text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION public.stego_withdraw_to_row(p_tenant text, p_id uuid) FROM PUBLIC;
GRANT ALL ON FUNCTION public.stego_withdraw_to_row(p_tenant text, p_id uuid) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_audit_sink.add_month(p_month date) FROM PUBLIC;

REVOKE ALL ON FUNCTION stego_audit_sink.first_id(p_month date) FROM PUBLIC;

REVOKE ALL ON FUNCTION stego_outbox.backlog(p_now timestamp with time zone, p_retired jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.backlog(p_now timestamp with time zone, p_retired jsonb) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.blocked(p_now timestamp with time zone, p_limit integer) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.blocked(p_now timestamp with time zone, p_limit integer) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.claim(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.claim(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.claim_ahead(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.claim_ahead(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.claim_destination(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.claim_destination(p_now timestamp with time zone, p_limit integer, p_token uuid, p_lease_ms bigint, p_destination text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.empty_private(p_resource_key text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.empty_private(p_resource_key text) TO svc_worker_TAG;
GRANT ALL ON FUNCTION stego_outbox.empty_private(p_resource_key text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_outbox.expire_leases(p_now timestamp with time zone) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.expire_leases(p_now timestamp with time zone) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb) TO svc_worker_TAG;
GRANT ALL ON FUNCTION stego_outbox.failed(p_destination text, p_retired jsonb) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_outbox.free_successors(p_now timestamp with time zone, p_id uuid, p_by text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.free_successors(p_now timestamp with time zone, p_id uuid, p_by text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint, p_cause text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.move(p_now timestamp with time zone, p_id uuid, p_token uuid, p_from text, p_to text, p_delay_ms bigint, p_due timestamp with time zone, p_attempts bigint, p_conflict boolean, p_lookup boolean, p_code text, p_lease_ms bigint, p_cause text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.oldest(p_now timestamp with time zone) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.oldest(p_now timestamp with time zone) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.purge_done(p_now timestamp with time zone, p_limit integer, p_older_ms bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.purge_done(p_now timestamp with time zone, p_limit integer, p_older_ms bigint) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.purge_parked(p_now timestamp with time zone, p_limit integer, p_older_ms bigint, p_destinations jsonb) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.purge_parked(p_now timestamp with time zone, p_limit integer, p_older_ms bigint, p_destinations jsonb) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.release(p_now timestamp with time zone, p_id uuid, p_token uuid, p_delay_ms bigint, p_code text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.release(p_now timestamp with time zone, p_id uuid, p_token uuid, p_delay_ms bigint, p_code text) TO svc_worker_TAG;

REVOKE ALL ON FUNCTION stego_outbox.resolve(p_now timestamp with time zone, p_id uuid, p_to text, p_resolution text, p_by text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_outbox.resolve(p_now timestamp with time zone, p_id uuid, p_to text, p_resolution text, p_by text) TO svc_worker_TAG;
GRANT ALL ON FUNCTION stego_outbox.resolve(p_now timestamp with time zone, p_id uuid, p_to text, p_resolution text, p_by text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_schema.backfill_checkpoint(text, bytea, bigint, bigint, bigint, text, boolean, bigint, text, text, text) FROM PUBLIC;

REVOKE ALL ON FUNCTION stego_schema.backfill_read(text) FROM PUBLIC;

REVOKE ALL ON FUNCTION stego_schema.release_beat(text, text, text, integer) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_schema.release_beat(text, text, text, integer) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_schema.release_stop(text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_schema.release_stop(text) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_schema.seal_checkpoint(text, text, uuid, bigint, bigint, boolean, text, text, bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_schema.seal_checkpoint(text, text, uuid, bigint, bigint, boolean, text, text, bigint) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_schema.seal_complete(text, text, text, bigint) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_schema.seal_complete(text, text, text, bigint) TO svc_rt_TAG;

REVOKE ALL ON FUNCTION stego_schema.seal_instance() FROM PUBLIC;

REVOKE ALL ON FUNCTION stego_schema.seal_read(text) FROM PUBLIC;
GRANT ALL ON FUNCTION stego_schema.seal_read(text) TO svc_rt_TAG;

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.attempt_counts TO svc_rt_TAG;

GRANT SELECT,INSERT,UPDATE ON TABLE public.audit_anchor_boundaries TO svc_rt_TAG;

GRANT SELECT,INSERT,UPDATE ON TABLE public.audit_chain_heads TO svc_rt_TAG;

GRANT SELECT,INSERT ON TABLE public.audit_event TO svc_rt_TAG;

GRANT SELECT ON TABLE public.audit_retention_checkpoints TO svc_rt_TAG;

GRANT SELECT ON TABLE public.authz_floor TO svc_rt_TAG;
GRANT SELECT ON TABLE public.authz_floor TO svc_relay_TAG;
GRANT SELECT ON TABLE public.authz_floor TO svc_TAG_outbox_relay;

GRANT UPDATE(token) ON TABLE public.authz_floor TO svc_relay_TAG;

GRANT UPDATE(sequence) ON TABLE public.authz_floor TO svc_relay_TAG;

GRANT SELECT ON TABLE public.authz_revocation_tuples TO svc_rt_TAG;
GRANT SELECT ON TABLE public.authz_revocation_tuples TO svc_TAG_outbox_relay;

GRANT INSERT(message_id) ON TABLE public.authz_revocation_tuples TO svc_rt_TAG;

GRANT INSERT(revocation_id) ON TABLE public.authz_revocation_tuples TO svc_rt_TAG;

GRANT INSERT(tenant_id) ON TABLE public.authz_revocation_tuples TO svc_rt_TAG;

GRANT UPDATE(state) ON TABLE public.authz_revocation_tuples TO svc_TAG_outbox_relay;

GRANT SELECT ON TABLE public.authz_revocations TO svc_rt_TAG;
GRANT SELECT ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT INSERT(id) ON TABLE public.authz_revocations TO svc_rt_TAG;

GRANT INSERT(tenant_id) ON TABLE public.authz_revocations TO svc_rt_TAG;

GRANT INSERT(principal) ON TABLE public.authz_revocations TO svc_rt_TAG;

GRANT INSERT(tuple_count) ON TABLE public.authz_revocations TO svc_rt_TAG;
GRANT UPDATE(tuple_count) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT UPDATE(done) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT UPDATE(parked) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT UPDATE(discarded) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT UPDATE(token) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT UPDATE(completed_at) ON TABLE public.authz_revocations TO svc_TAG_outbox_relay;

GRANT SELECT,DELETE ON TABLE public.idempotency_keys TO svc_TAG_idempotency_purge;
GRANT SELECT,INSERT,UPDATE ON TABLE public.idempotency_keys TO svc_rt_TAG;

GRANT SELECT,DELETE ON TABLE public.idempotency_rows TO svc_TAG_idempotency_purge;
GRANT SELECT,INSERT,DELETE ON TABLE public.idempotency_rows TO svc_rt_TAG;

GRANT SELECT,UPDATE ON TABLE public.leases TO svc_rt_TAG;

GRANT SELECT,INSERT,DELETE,UPDATE ON TABLE public.orders TO svc_rt_TAG;

GRANT SELECT ON TABLE public.stego_release_identity TO svc_rt_TAG;

GRANT SELECT ON TABLE public.stego_tenants TO svc_rt_TAG;

GRANT SELECT,INSERT ON TABLE stego_audit_sink.entries TO svc_worker_TAG;

GRANT SELECT ON TABLE stego_outbox.destinations TO svc_worker_TAG;
GRANT SELECT ON TABLE stego_outbox.destinations TO svc_TAG_outbox_relay;

GRANT SELECT ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT SELECT ON TABLE stego_outbox.messages TO svc_worker_TAG;
GRANT SELECT,DELETE,UPDATE ON TABLE stego_outbox.messages TO svc_TAG_outbox_relay;

GRANT INSERT(id) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(id) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(tenant_id) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(tenant_id) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(destination) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(destination) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(resource_key) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(resource_key) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(kind) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(kind) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(payload) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(payload) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(outgoing_key) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(outgoing_key) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(group_id) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(group_id) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(principal) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(principal) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(origin) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(origin) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(created_at) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(created_at) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(available_at) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(available_at) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(must_land) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(must_land) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(idempotent) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(idempotent) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(private) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(private) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(yields) ON TABLE stego_outbox.messages TO svc_rt_TAG;
GRANT INSERT(yields) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(source_partition) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(source_offset) ON TABLE stego_outbox.messages TO svc_worker_TAG;

GRANT INSERT(place) ON TABLE stego_outbox.messages TO svc_worker_TAG;

