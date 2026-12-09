-- Rollback 002: Remove Sessions and Users
-- Note: Dev/pre-production teardown only.

DROP TABLE IF EXISTS public.sessions;

DROP TRIGGER IF EXISTS trg_users_set_updated_at ON public.users;
DROP TABLE IF EXISTS public.users;

DO $$
BEGIN
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
        DELETE FROM public.schema_migrations
        WHERE version IN ('002', '002_create_users_and_sessions');
    END IF;
END;
$$;
