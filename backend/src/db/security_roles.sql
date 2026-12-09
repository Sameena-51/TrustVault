-- Least-Privilege Role & Ownership Hardening Script for trustvault_db
-- Reference script (NOT an auto-run migration).
-- PREREQUISITES:
--   1. Must be executed by a PostgreSQL SUPERUSER / DBA after migrations 001-004.
--      (Superuser/DBA privileges are required to create roles and run
--      ALTER FUNCTION ... OWNER TO trustvault_audit_owner without granting
--      trustvault_audit_owner CREATE privileges on schema public.)
--   2. Pre-create runtime role 'trustvault_app' using a strong secret from your
--      secrets manager/environment before running this script:
--      CREATE ROLE trustvault_app LOGIN PASSWORD '<STRONG_SECRET_FROM_VAULT>'
--          NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

-- 1. Idempotently create dedicated NOLOGIN, non-superuser owner role for append_audit_log():
BEGIN;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'trustvault_audit_owner'
    ) THEN
        CREATE ROLE trustvault_audit_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
    END IF;
END;
$$;

-- 1b. Explicitly validate trustvault_audit_owner attributes (reject unsafe pre-existing roles):
DO $$
DECLARE
    v_role RECORD;
BEGIN
    SELECT
        rolcanlogin,
        rolsuper,
        rolcreatedb,
        rolcreaterole,
        rolreplication,
        rolbypassrls
    INTO v_role
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_audit_owner';

    IF NOT FOUND THEN
        RAISE EXCEPTION
            'Role trustvault_audit_owner was not found after creation step.'
            USING ERRCODE = '42704';
    END IF;

    IF v_role.rolcanlogin
       OR v_role.rolsuper
       OR v_role.rolcreatedb
       OR v_role.rolcreaterole
       OR v_role.rolreplication
       OR v_role.rolbypassrls THEN
        RAISE EXCEPTION
            'Unsafe pre-existing role trustvault_audit_owner detected (requires NOLOGIN, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION, NOBYPASSRLS). Refusing to proceed.'
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 2. Verify trustvault_app was provisioned by the DBA and validate its attributes:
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
            'Role trustvault_app does not exist. Provision trustvault_app with a vault password as DBA/superuser before running security_roles.sql.'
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

-- 2b. Cycle-safe recursive role-membership isolation checks (pg_catalog.pg_auth_members):
--     - Note: roleid is the granted role; member is the role receiving membership.
--     - Reject ANY direct or indirect membership INTO trustvault_audit_owner (regardless of
--       inherit_option, set_option, or admin_option) to prevent SET ROLE or inheritance escalation.
--     - Reject ANY direct or indirect membership HELD BY trustvault_audit_owner or trustvault_app.
DO $$
DECLARE
    v_audit_owner_oid OID;
    v_app_oid OID;
    v_inward_violations TEXT;
    v_outward_violations TEXT;
BEGIN
    SELECT oid INTO v_audit_owner_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_audit_owner';

    SELECT oid INTO v_app_oid
    FROM pg_catalog.pg_roles
    WHERE rolname = 'trustvault_app';

    -- Direction 1: Any role that is directly or indirectly a member of trustvault_audit_owner
    WITH RECURSIVE inward_members AS (
        SELECT
            m.member AS member_oid,
            m.inherit_option,
            m.set_option,
            m.admin_option,
            ARRAY[m.roleid, m.member] AS visited_oids
        FROM pg_catalog.pg_auth_members AS m
        WHERE m.roleid = v_audit_owner_oid
        UNION ALL
        SELECT
            m.member AS member_oid,
            m.inherit_option,
            m.set_option,
            m.admin_option,
            im.visited_oids || m.member
        FROM pg_catalog.pg_auth_members AS m
        JOIN inward_members AS im ON m.roleid = im.member_oid
        WHERE NOT (m.member = ANY(im.visited_oids))
    )
    SELECT pg_catalog.string_agg(
        DISTINCT r.rolname
        || ' (inherit=' || im.inherit_option
        || ', set=' || im.set_option
        || ', admin=' || im.admin_option || ')',
        ', '
    )
    INTO v_inward_violations
    FROM inward_members AS im
    JOIN pg_catalog.pg_roles AS r ON r.oid = im.member_oid;

    IF v_inward_violations IS NOT NULL THEN
        RAISE EXCEPTION
            'Unsafe role membership detected into trustvault_audit_owner: %. Direct and indirect memberships into trustvault_audit_owner are prohibited.',
            v_inward_violations
            USING ERRCODE = '42501';
    END IF;

    -- Direction 2: Any role granted directly or indirectly to trustvault_audit_owner or trustvault_app
    WITH RECURSIVE outward_memberships AS (
        SELECT
            m.member AS subject_oid,
            m.roleid AS granted_role_oid,
            m.inherit_option,
            m.set_option,
            m.admin_option,
            ARRAY[m.member, m.roleid] AS visited_oids
        FROM pg_catalog.pg_auth_members AS m
        WHERE m.member IN (v_audit_owner_oid, v_app_oid)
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
            'Unsafe role memberships held by protected roles: %. trustvault_audit_owner and trustvault_app must not hold memberships in other roles.',
            v_outward_violations
            USING ERRCODE = '42501';
    END IF;
END;
$$;

-- 3. Restrict default public schema privileges:
REVOKE ALL ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO trustvault_audit_owner;
GRANT USAGE ON SCHEMA public TO trustvault_app;

-- 4. Least-privilege grants for trustvault_audit_owner (ONLY audit tables):
REVOKE ALL ON TABLE
    public.users,
    public.sessions,
    public.documents,
    public.document_permissions,
    public.schema_migrations
FROM trustvault_audit_owner;

REVOKE ALL ON TABLE public.audit_logs FROM trustvault_audit_owner;
GRANT SELECT, INSERT ON TABLE public.audit_logs TO trustvault_audit_owner;

REVOKE ALL ON TABLE public.audit_chain_state FROM trustvault_audit_owner;
GRANT SELECT, UPDATE (last_sequence_number, last_entry_hash, updated_at)
ON TABLE public.audit_chain_state TO trustvault_audit_owner;

GRANT EXECUTE ON FUNCTION public.canonical_jsonb(JSONB) TO trustvault_audit_owner;
GRANT EXECUTE ON FUNCTION public.compute_audit_entry_hash(
    UUID, BIGINT, TIMESTAMPTZ, UUID, VARCHAR, VARCHAR, VARCHAR, VARCHAR,
    UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB, CHAR
) TO trustvault_audit_owner;

-- Transfer ownership of the SECURITY DEFINER append function to trustvault_audit_owner
-- so it never executes with superuser or migration-DDL privileges:
ALTER FUNCTION public.append_audit_log(
    VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, VARCHAR, UUID, VARCHAR, INET, VARCHAR, JSONB
) OWNER TO trustvault_audit_owner;

-- 5. Operational privileges for trustvault_app:
--    Full CRUD on users, sessions, documents.
--    No DELETE/TRUNCATE on document_permissions so historical grants/revocations cannot be erased;
--    revocation uses UPDATE (is_active = FALSE) and re-sharing uses INSERT.
GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    public.users,
    public.sessions,
    public.documents
TO trustvault_app;

REVOKE ALL ON TABLE public.document_permissions FROM trustvault_app;
GRANT SELECT, INSERT, UPDATE ON TABLE
    public.document_permissions
TO trustvault_app;

-- 6. Strictly read-only table privileges for trustvault_app on audit_logs and audit_chain_state:
--    NO INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, or TRIGGER privileges.
--    All writes must go through public.append_audit_log().
REVOKE ALL ON TABLE public.audit_logs FROM trustvault_app;
GRANT SELECT ON TABLE public.audit_logs TO trustvault_app;

REVOKE ALL ON TABLE public.audit_chain_state FROM trustvault_app;
GRANT SELECT ON TABLE public.audit_chain_state TO trustvault_app;

-- 7. Function execution grants for trustvault_app:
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

-- 8. Migration ledger is reserved for the separate migration role, never runtime:
REVOKE ALL ON TABLE public.schema_migrations FROM trustvault_app;

COMMIT;
