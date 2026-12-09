-- Migration 004: Tamper-Evident Audit Logs, Chain State, and Authoritative Append Mechanism
-- Target database: trustvault_db

CREATE TABLE public.audit_chain_state (
    id SMALLINT PRIMARY KEY DEFAULT 1,
    genesis_hash CHAR(64) NOT NULL,
    last_sequence_number BIGINT NOT NULL DEFAULT 0,
    last_entry_hash CHAR(64) NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT chk_audit_chain_state_singleton CHECK (id = 1),
    CONSTRAINT chk_audit_chain_state_genesis_hex CHECK (genesis_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT chk_audit_chain_state_last_hash_hex CHECK (last_entry_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT chk_audit_chain_state_seq_non_negative CHECK (last_sequence_number >= 0)
);

-- Seed deterministic singleton genesis state
INSERT INTO public.audit_chain_state (id, genesis_hash, last_sequence_number, last_entry_hash)
VALUES (
    1,
    REPEAT('0', 64),
    0,
    REPEAT('0', 64)
);

-- Append-only, hash-linked audit ledger.
-- Note: actor_user_id, document_id, and target_user_id intentionally have NO cascading
-- foreign keys (neither ON DELETE CASCADE nor ON DELETE SET NULL) so that deleting users
-- or documents never deletes or mutates audit rows and never invalidates entry_hash.
CREATE TABLE public.audit_logs (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    sequence_number BIGINT NOT NULL,
    actor_user_id UUID NULL,
    actor_email_snapshot VARCHAR(254) NULL,
    actor_name_snapshot VARCHAR(120) NULL,
    action VARCHAR(50) NOT NULL,
    status VARCHAR(20) NOT NULL,
    document_id UUID NULL,
    document_title_snapshot VARCHAR(255) NULL,
    document_filename_snapshot VARCHAR(255) NULL,
    target_user_id UUID NULL,
    target_email_snapshot VARCHAR(254) NULL,
    ip_address INET NULL,
    user_agent VARCHAR(512) NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    previous_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_audit_logs_sequence_number UNIQUE (sequence_number),
    CONSTRAINT uq_audit_logs_entry_hash UNIQUE (entry_hash),
    CONSTRAINT chk_audit_logs_sequence_positive CHECK (sequence_number > 0),
    CONSTRAINT chk_audit_logs_action CHECK (
        action IN (
            'signup',
            'login',
            'login_failed',
            'logout',
            'upload',
            'share',
            'permission_update',
            'revoke',
            'view',
            'download',
            'delete',
            'access_denied'
        )
    ),
    CONSTRAINT chk_audit_logs_status CHECK (
        status IN ('success', 'denied', 'failure')
    ),
    CONSTRAINT chk_audit_logs_previous_hash_hex CHECK (previous_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT chk_audit_logs_entry_hash_hex CHECK (entry_hash ~ '^[a-f0-9]{64}$'),
    CONSTRAINT chk_audit_logs_hash_distinct CHECK (entry_hash <> previous_hash)
);

CREATE INDEX idx_audit_logs_document_created
    ON public.audit_logs (document_id, created_at DESC)
    WHERE document_id IS NOT NULL;

CREATE INDEX idx_audit_logs_actor_created
    ON public.audit_logs (actor_user_id, created_at DESC)
    WHERE actor_user_id IS NOT NULL;

CREATE INDEX idx_audit_logs_target_created
    ON public.audit_logs (target_user_id, created_at DESC)
    WHERE target_user_id IS NOT NULL;

CREATE INDEX idx_audit_logs_action_created
    ON public.audit_logs (action, created_at DESC);

CREATE INDEX idx_audit_logs_created_at
    ON public.audit_logs (created_at DESC);

-- Deterministic recursive JSONB serializer (lexicographically sorted keys, no extra spaces)
-- so hash verification matches across SQL and external verifiers.
CREATE OR REPLACE FUNCTION public.canonical_jsonb(val JSONB)
RETURNS TEXT
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public
AS $$
    SELECT CASE pg_catalog.jsonb_typeof(val)
        WHEN 'object' THEN
            '{' || COALESCE(
                (
                    SELECT pg_catalog.string_agg(
                        pg_catalog.to_json(k)::text || ':' || public.canonical_jsonb(v),
                        ',' ORDER BY k COLLATE "C"
                    )
                    FROM pg_catalog.jsonb_each(val) AS t(k, v)
                ),
                ''
            ) || '}'
        WHEN 'array' THEN
            '[' || COALESCE(
                (
                    SELECT pg_catalog.string_agg(
                        public.canonical_jsonb(elem),
                        ',' ORDER BY ord
                    )
                    FROM pg_catalog.jsonb_array_elements(val) WITH ORDINALITY AS t(elem, ord)
                ),
                ''
            ) || ']'
        ELSE
            val::text
    END;
$$;

-- Authoritative SHA-256 entry_hash calculation over canonical JSON payload.
-- Normalizes created_at to UTC microseconds, ip_address via host(), and metadata via canonical_jsonb().
CREATE OR REPLACE FUNCTION public.compute_audit_entry_hash(
    p_id UUID,
    p_sequence_number BIGINT,
    p_created_at TIMESTAMPTZ,
    p_actor_user_id UUID,
    p_actor_email_snapshot VARCHAR(254),
    p_actor_name_snapshot VARCHAR(120),
    p_action VARCHAR(50),
    p_status VARCHAR(20),
    p_document_id UUID,
    p_document_title_snapshot VARCHAR(255),
    p_document_filename_snapshot VARCHAR(255),
    p_target_user_id UUID,
    p_target_email_snapshot VARCHAR(254),
    p_ip_address INET,
    p_user_agent VARCHAR(512),
    p_metadata JSONB,
    p_previous_hash CHAR(64)
)
RETURNS CHAR(64)
LANGUAGE sql
IMMUTABLE
SET search_path = pg_catalog, public
AS $$
    SELECT pg_catalog.encode(
        pg_catalog.sha256(
            pg_catalog.convert_to(
                public.canonical_jsonb(
                    pg_catalog.jsonb_build_object(
                        'v', 1,
                        'id', p_id::text,
                        'sequence_number', p_sequence_number,
                        'created_at_utc', pg_catalog.to_char(
                            p_created_at AT TIME ZONE 'UTC',
                            'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'
                        ),
                        'actor_user_id', p_actor_user_id::text,
                        'actor_email_snapshot', p_actor_email_snapshot,
                        'actor_name_snapshot', p_actor_name_snapshot,
                        'action', p_action,
                        'status', p_status,
                        'document_id', p_document_id::text,
                        'document_title_snapshot', p_document_title_snapshot,
                        'document_filename_snapshot', p_document_filename_snapshot,
                        'target_user_id', p_target_user_id::text,
                        'target_email_snapshot', p_target_email_snapshot,
                        'ip_address', pg_catalog.host(p_ip_address),
                        'user_agent', p_user_agent,
                        'metadata', COALESCE(p_metadata, '{}'::jsonb),
                        'previous_hash', p_previous_hash::text
                    )
                ),
                'UTF8'
            )
        ),
        'hex'
    )::CHAR(64);
$$;

-- Prevent deletion, truncation, genesis tampering, or orphaned chain-head updates
CREATE OR REPLACE FUNCTION public.guard_audit_chain_state()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'audit_chain_state cannot be deleted or truncated'
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'UPDATE' THEN
        IF NEW.id <> OLD.id OR NEW.genesis_hash <> OLD.genesis_hash THEN
            RAISE EXCEPTION 'audit_chain_state genesis anchor is immutable'
                USING ERRCODE = '42501';
        END IF;

        IF NEW.last_sequence_number <> OLD.last_sequence_number + 1 THEN
            RAISE EXCEPTION 'audit_chain_state sequence must advance strictly by 1 (expected %, got %)',
                OLD.last_sequence_number + 1, NEW.last_sequence_number
                USING ERRCODE = '23514';
        END IF;

        IF NOT EXISTS (
            SELECT 1
            FROM public.audit_logs AS al
            WHERE al.sequence_number = NEW.last_sequence_number
              AND al.entry_hash = NEW.last_entry_hash
        ) THEN
            RAISE EXCEPTION 'audit_chain_state update requires a matching inserted audit_logs row'
                USING ERRCODE = '23514';
        END IF;

        RETURN NEW;
    END IF;

    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_audit_chain_state_guard
    BEFORE UPDATE OR DELETE ON public.audit_chain_state
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_audit_chain_state();

CREATE TRIGGER trg_audit_chain_state_no_truncate
    BEFORE TRUNCATE ON public.audit_chain_state
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.guard_audit_chain_state();

-- Enforce strict append-only behavior, chain-head alignment, and hash integrity on audit_logs
CREATE OR REPLACE FUNCTION public.enforce_audit_logs_append_only()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_current_seq BIGINT;
    v_current_hash CHAR(64);
    v_expected_entry_hash CHAR(64);
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE', 'TRUNCATE') THEN
        RAISE EXCEPTION 'audit_logs is append-only: % operations are prohibited', TG_OP
            USING ERRCODE = '42501';
    END IF;

    IF TG_OP = 'INSERT' THEN
        SELECT acs.last_sequence_number, acs.last_entry_hash
        INTO v_current_seq, v_current_hash
        FROM public.audit_chain_state AS acs
        WHERE acs.id = 1
        FOR UPDATE;

        IF NOT FOUND THEN
            RAISE EXCEPTION 'audit_chain_state singleton row (id=1) is missing'
                USING ERRCODE = 'P0002';
        END IF;

        IF NEW.sequence_number <> v_current_seq + 1 THEN
            RAISE EXCEPTION 'audit_logs sequence_number mismatch: expected %, got %',
                v_current_seq + 1, NEW.sequence_number
                USING ERRCODE = '23514';
        END IF;

        IF NEW.previous_hash <> v_current_hash THEN
            RAISE EXCEPTION 'audit_logs previous_hash does not match audit_chain_state head'
                USING ERRCODE = '23514';
        END IF;

        v_expected_entry_hash := public.compute_audit_entry_hash(
            NEW.id,
            NEW.sequence_number,
            NEW.created_at,
            NEW.actor_user_id,
            NEW.actor_email_snapshot,
            NEW.actor_name_snapshot,
            NEW.action,
            NEW.status,
            NEW.document_id,
            NEW.document_title_snapshot,
            NEW.document_filename_snapshot,
            NEW.target_user_id,
            NEW.target_email_snapshot,
            NEW.ip_address,
            NEW.user_agent,
            NEW.metadata,
            NEW.previous_hash
        );

        IF NEW.entry_hash <> v_expected_entry_hash THEN
            RAISE EXCEPTION 'audit_logs entry_hash does not match canonical payload hash'
                USING ERRCODE = '23514';
        END IF;

        RETURN NEW;
    END IF;

    RETURN NULL;
END;
$$;

CREATE TRIGGER trg_audit_logs_append_only_row
    BEFORE INSERT OR UPDATE OR DELETE ON public.audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION public.enforce_audit_logs_append_only();

CREATE TRIGGER trg_audit_logs_no_truncate
    BEFORE TRUNCATE ON public.audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION public.enforce_audit_logs_append_only();

-- Authoritative database-side audit append entry point.
-- Runs as SECURITY DEFINER (owned by non-superuser audit writer/migrator) so trustvault_app
-- requires zero INSERT privilege on audit_logs and zero UPDATE privilege on audit_chain_state.
CREATE OR REPLACE FUNCTION public.append_audit_log(
    p_action VARCHAR(50),
    p_status VARCHAR(20),
    p_actor_user_id UUID DEFAULT NULL,
    p_actor_email_snapshot VARCHAR(254) DEFAULT NULL,
    p_actor_name_snapshot VARCHAR(120) DEFAULT NULL,
    p_document_id UUID DEFAULT NULL,
    p_document_title_snapshot VARCHAR(255) DEFAULT NULL,
    p_document_filename_snapshot VARCHAR(255) DEFAULT NULL,
    p_target_user_id UUID DEFAULT NULL,
    p_target_email_snapshot VARCHAR(254) DEFAULT NULL,
    p_ip_address INET DEFAULT NULL,
    p_user_agent VARCHAR(512) DEFAULT NULL,
    p_metadata JSONB DEFAULT '{}'::jsonb
)
RETURNS TABLE (
    audit_id UUID,
    audit_sequence_number BIGINT,
    audit_previous_hash CHAR(64),
    audit_entry_hash CHAR(64),
    audit_created_at TIMESTAMPTZ
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, pg_temp
AS $$
DECLARE
    v_id UUID;
    v_last_seq BIGINT;
    v_last_hash CHAR(64);
    v_sequence_number BIGINT;
    v_previous_hash CHAR(64);
    v_created_at TIMESTAMPTZ;
    v_metadata JSONB;
    v_entry_hash CHAR(64);
BEGIN
    SELECT acs.last_sequence_number, acs.last_entry_hash
    INTO v_last_seq, v_last_hash
    FROM public.audit_chain_state AS acs
    WHERE acs.id = 1
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit_chain_state singleton row (id=1) is missing'
            USING ERRCODE = 'P0002';
    END IF;

    v_id := pg_catalog.gen_random_uuid();
    v_sequence_number := v_last_seq + 1;
    v_previous_hash := v_last_hash;
    v_created_at := pg_catalog.date_trunc('microsecond', pg_catalog.clock_timestamp());
    v_metadata := COALESCE(p_metadata, '{}'::jsonb);

    v_entry_hash := public.compute_audit_entry_hash(
        v_id,
        v_sequence_number,
        v_created_at,
        p_actor_user_id,
        p_actor_email_snapshot,
        p_actor_name_snapshot,
        p_action,
        p_status,
        p_document_id,
        p_document_title_snapshot,
        p_document_filename_snapshot,
        p_target_user_id,
        p_target_email_snapshot,
        p_ip_address,
        p_user_agent,
        v_metadata,
        v_previous_hash
    );

    -- Insert first: if any constraint check fails, the chain state is never advanced.
    INSERT INTO public.audit_logs (
        id,
        sequence_number,
        actor_user_id,
        actor_email_snapshot,
        actor_name_snapshot,
        action,
        status,
        document_id,
        document_title_snapshot,
        document_filename_snapshot,
        target_user_id,
        target_email_snapshot,
        ip_address,
        user_agent,
        metadata,
        previous_hash,
        entry_hash,
        created_at
    ) VALUES (
        v_id,
        v_sequence_number,
        p_actor_user_id,
        p_actor_email_snapshot,
        p_actor_name_snapshot,
        p_action,
        p_status,
        p_document_id,
        p_document_title_snapshot,
        p_document_filename_snapshot,
        p_target_user_id,
        p_target_email_snapshot,
        p_ip_address,
        p_user_agent,
        v_metadata,
        v_previous_hash,
        v_entry_hash,
        v_created_at
    );

    UPDATE public.audit_chain_state AS acs
    SET last_sequence_number = v_sequence_number,
        last_entry_hash = v_entry_hash,
        updated_at = v_created_at
    WHERE acs.id = 1;

    RETURN QUERY
    SELECT v_id, v_sequence_number, v_previous_hash, v_entry_hash, v_created_at;
END;
$$;

REVOKE ALL ON FUNCTION public.append_audit_log(
    VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB
) FROM PUBLIC;

-- Read-only integrity verification routine across the full audit chain
CREATE OR REPLACE FUNCTION public.verify_audit_chain()
RETURNS TABLE (
    is_valid BOOLEAN,
    checked_entries BIGINT,
    broken_sequence_number BIGINT,
    failure_reason TEXT
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, public
AS $$
DECLARE
    v_state RECORD;
    v_row RECORD;
    v_expected_seq BIGINT := 1;
    v_expected_prev_hash CHAR(64);
    v_checked BIGINT := 0;
    v_recomputed_hash CHAR(64);
BEGIN
    SELECT acs.genesis_hash, acs.last_sequence_number, acs.last_entry_hash
    INTO v_state
    FROM public.audit_chain_state AS acs
    WHERE acs.id = 1;

    IF NOT FOUND THEN
        RETURN QUERY SELECT FALSE, 0::BIGINT, NULL::BIGINT, 'audit_chain_state singleton row is missing';
        RETURN;
    END IF;

    v_expected_prev_hash := v_state.genesis_hash;

    FOR v_row IN
        SELECT al.*
        FROM public.audit_logs AS al
        ORDER BY al.sequence_number ASC
    LOOP
        IF v_row.sequence_number <> v_expected_seq THEN
            RETURN QUERY SELECT FALSE, v_checked, v_row.sequence_number, 'sequence_number gap or out-of-order entry';
            RETURN;
        END IF;

        IF v_row.previous_hash <> v_expected_prev_hash THEN
            RETURN QUERY SELECT FALSE, v_checked, v_row.sequence_number, 'previous_hash link mismatch';
            RETURN;
        END IF;

        v_recomputed_hash := public.compute_audit_entry_hash(
            v_row.id,
            v_row.sequence_number,
            v_row.created_at,
            v_row.actor_user_id,
            v_row.actor_email_snapshot,
            v_row.actor_name_snapshot,
            v_row.action,
            v_row.status,
            v_row.document_id,
            v_row.document_title_snapshot,
            v_row.document_filename_snapshot,
            v_row.target_user_id,
            v_row.target_email_snapshot,
            v_row.ip_address,
            v_row.user_agent,
            v_row.metadata,
            v_row.previous_hash
        );

        IF v_row.entry_hash <> v_recomputed_hash THEN
            RETURN QUERY SELECT FALSE, v_checked, v_row.sequence_number, 'entry_hash mismatch against canonical payload';
            RETURN;
        END IF;

        v_expected_prev_hash := v_row.entry_hash;
        v_expected_seq := v_expected_seq + 1;
        v_checked := v_checked + 1;
    END LOOP;

    IF v_checked <> v_state.last_sequence_number OR v_expected_prev_hash <> v_state.last_entry_hash THEN
        RETURN QUERY SELECT FALSE, v_checked, v_state.last_sequence_number, 'audit_chain_state head does not match audit_logs tail';
        RETURN;
    END IF;

    RETURN QUERY SELECT TRUE, v_checked, NULL::BIGINT, NULL::TEXT;
END;
$$;
