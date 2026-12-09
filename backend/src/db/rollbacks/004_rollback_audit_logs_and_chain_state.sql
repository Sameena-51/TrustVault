-- Rollback 004: Remove Audit Logs, Audit Chain State, and Audit Chain Functions
-- WARNING: DESTRUCTIVE OPERATION. Drops tamper-evident audit history.
-- Permitted ONLY for pre-production/development environment teardown or failed initial setup.
-- NEVER execute against a live production trustvault_db instance.
-- Requires explicit session confirmation:
--   SET trustvault.confirm_dev_audit_drop = 'YES_DROP_DEV_AUDIT';

BEGIN;

DO $$
BEGIN
    IF pg_catalog.current_setting('trustvault.confirm_dev_audit_drop', true) IS DISTINCT FROM 'YES_DROP_DEV_AUDIT' THEN
        RAISE EXCEPTION
            'Refusing destructive audit rollback. In non-production dev/test only, run: SET trustvault.confirm_dev_audit_drop = ''YES_DROP_DEV_AUDIT'';'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

DROP FUNCTION IF EXISTS public.verify_audit_chain();
DROP FUNCTION IF EXISTS public.append_audit_log(
    VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB
);

DROP TRIGGER IF EXISTS trg_audit_logs_no_truncate ON public.audit_logs;
DROP TRIGGER IF EXISTS trg_audit_logs_append_only_row ON public.audit_logs;
DROP FUNCTION IF EXISTS public.enforce_audit_logs_append_only();
DROP TABLE IF EXISTS public.audit_logs;

DROP TRIGGER IF EXISTS trg_audit_chain_state_no_truncate ON public.audit_chain_state;
DROP TRIGGER IF EXISTS trg_audit_chain_state_guard ON public.audit_chain_state;
DROP FUNCTION IF EXISTS public.guard_audit_chain_state();
DROP TABLE IF EXISTS public.audit_chain_state;

DROP FUNCTION IF EXISTS public.compute_audit_entry_hash(
    UUID, BIGINT, TIMESTAMPTZ, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR,
    UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB, CHAR
);
DROP FUNCTION IF EXISTS public.canonical_jsonb(JSONB);

DO $$
BEGIN
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
        DELETE FROM public.schema_migrations
        WHERE version IN ('004', '004_create_audit_logs_and_chain_state');
    END IF;
END;
$$;

COMMIT;
