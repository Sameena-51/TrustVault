-- Managed-PostgreSQL Least-Privilege Runtime Hardening Script for trustvault_db
-- Target: Managed non-superuser PostgreSQL providers (e.g., Neon Free) where the
--         provisioning DBA role holds CREATEROLE / ownership privileges rather than
--         true SUPERUSER, preventing unmodified security_roles.sql (Step 2b) from
--         creating an isolated role free of pg_auth_members entries.
--
-- IMPORTANT SECURITY DIFFERENCE VS. security_roles.sql:
--   - On self-hosted PostgreSQL 19 (security_roles.sql), a true superuser transfers
--     public.append_audit_log() ownership to a locked NOLOGIN role
--     (trustvault_audit_owner) with zero inward pg_auth_members grants.
--   - On Neon Free and similar managed PostgreSQL platforms without SUPERUSER,
--     migrations 001-004 are executed by the Neon DBA/database-owner role, which
--     retains ownership of tables, triggers, and SECURITY DEFINER append_audit_log().
--   - Consequently, anyone holding the Neon DBA/dashboard credential can modify DB
--     objects or audit_logs directly, whereas the Express runtime role (trustvault_app)
--     retains the exact same strict least-privilege isolation as self-hosted setups.
--
-- PREREQUISITES:
--   1. Execute migrations 001-004 against trustvault_db as the Neon database owner/DBA role.
--   2. Pre-create runtime role 'trustvault_app' using a strong secret:
--      CREATE ROLE trustvault_app LOGIN PASSWORD '<STRONG_SECRET_FROM_VAULT>'
--          NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
--   3. Never execute this script as trustvault_app.

BEGIN;

-- 1. Refuse execution as the runtime application role itself:
DO $$
BEGIN
    IF current_user = 'trustvault_app' THEN
        RAISE EXCEPTION
            'security_roles_managed.sql must be executed by the database owner / DBA role, not trustvault_app.'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 2. Verify trustvault_app exists and satisfies strict non-privileged attributes:
DO $$
DECLARE
    v_app RECORD;
BEGIN
    SELECT
        rolcanlogin,
        rolsuper,
        rolcreatedb,
        rolcreaterole,
        rolreplication,
        rolbypassrls
    INTO v_app
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_app';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Role trustvault_app does not exist. Provision trustvault_app with a vault password as DBA before running security_roles_managed.sql.'
            USING ERRCODE = '42704';
    END IF;

    IF NOT v_app.rolcanlogin
       OR v_app.rolsuper
       OR v_app.rolcreatedb
       OR v_app.rolcreaterole
       OR v_app.rolreplication
       OR v_app.rolbypassrls THEN
        RAISE EXCEPTION
            'Unsafe role trustvault_app detected (requires LOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS). Refusing to proceed.'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 3. Verify trustvault_app holds ZERO direct or indirect outward role memberships:
--    Note: Under PostgreSQL 16+ CREATEROLE rules on managed PaaS, the creating DBA role
--    receives ADMIN OPTION membership IN trustvault_app (member = DBA, roleid = trustvault_app),
--    which is DBA administration downward and does NOT grant trustvault_app privileges upward.
--    This guard blocks any grant where trustvault_app is the MEMBER receiving elevated roles.
DO $$
DECLARE
    v_app_oid OID;
    v_outward_violations TEXT;
BEGIN
    SELECT oid INTO v_app_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_app';

    WITH RECURSIVE outward_memberships AS (
        SELECT
            m.member AS subject_oid,
            m.roleid AS granted_role_oid,
            m.inherit_option,
            m.set_option,
            m.admin_option,
            ARRAY[m.member, m.roleid] AS visited_oids
        FROM pg_catalog.pg_auth_members AS m
        WHERE m.member = v_app_oid
        UNION ALL
        SELECT
            om.subject_oid,
            m.roleid AS granted_role_oid,
            m.inherit_option,
            m.set_option,
            m.admin_option,
            om.visited_oids || m.roleid
        FROM pg_catalog.pg_auth_members AS m
        JOIN outward_memberships AS om ON m.member = om.granted_role_oid
        WHERE NOT (m.roleid = ANY(om.visited_oids))
    )
    SELECT pg_catalog.string_agg(
        DISTINCT subj.rolname || ' -> ' || tgt.rolname
        || ' (inherit=' || om.inherit_option
        || ', set=' || om.set_option
        || ', admin=' || om.admin_option || ')',
        ', '
    )
    INTO v_outward_violations
    FROM outward_memberships AS om
    JOIN pg_catalog.pg_roles AS subj ON subj.oid = om.subject_oid
    JOIN pg_catalog.pg_roles AS tgt ON tgt.oid = om.granted_role_oid;

    IF v_outward_violations IS NOT NULL THEN
        RAISE EXCEPTION
            'Unsafe outward role memberships held by trustvault_app: %. trustvault_app must not hold memberships in other roles.',
            v_outward_violations
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 4. Verify append_audit_log() exists as SECURITY DEFINER and is not owned by trustvault_app:
DO $$
DECLARE
    v_proc RECORD;
    v_app_oid OID;
BEGIN
    SELECT oid INTO v_app_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_app';

    SELECT p.prosecdef, p.proowner
    INTO v_proc
    FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
    WHERE n.nspname = 'public'
      AND p.proname = 'append_audit_log';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Function public.append_audit_log(...) was not found. Apply migrations 001-004 first.'
            USING ERRCODE = '42883';
    END IF;

    IF NOT v_proc.prosecdef THEN
        RAISE EXCEPTION
            'Function public.append_audit_log(...) must be SECURITY DEFINER.'
            USING ERRCODE = '42501';
    END IF;

    IF v_proc.proowner = v_app_oid THEN
        RAISE EXCEPTION
            'Unsafe ownership: trustvault_app must never own public.append_audit_log(...).'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 5. Restrict default public schema privileges:
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO trustvault_app;

-- 6. Operational privileges for trustvault_app:
--    Full CRUD on users, sessions, documents.
--    No DELETE/TRUNCATE on document_permissions so historical grants/revocations cannot be erased.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.users,
    public.sessions,
    public.documents
TO trustvault_app;

REVOKE ALL ON TABLE public.document_permissions FROM trustvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.document_permissions
TO trustvault_app;

-- 7. Strictly read-only table privileges for trustvault_app on audit_logs and audit_chain_state:
--    All audit writes go exclusively through SECURITY DEFINER public.append_audit_log().
REVOKE ALL ON TABLE public.audit_logs FROM trustvault_app;
GRANT SELECT ON TABLE public.audit_logs TO trustvault_app;

REVOKE ALL ON TABLE public.audit_chain_state FROM trustvault_app;
GRANT SELECT ON TABLE public.audit_chain_state TO trustvault_app;

-- 8. Function execution grants for trustvault_app:
REVOKE ALL ON FUNCTION public.append_audit_log(
    VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.append_audit_log(
    VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB
) TO trustvault_app;

REVOKE ALL ON FUNCTION public.verify_audit_chain() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.verify_audit_chain() TO trustvault_app;
GRANT EXECUTE ON FUNCTION public.canonical_jsonb(JSONB) TO trustvault_app;
GRANT EXECUTE ON FUNCTION public.compute_audit_entry_hash(
    UUID, BIGINT, TIMESTAMPTZ, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR,
    UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB, CHAR
) TO trustvault_app;

-- 9. Migration ledger remains inaccessible to runtime role:
REVOKE ALL ON TABLE public.schema_migrations FROM trustvault_app;

COMMIT;
