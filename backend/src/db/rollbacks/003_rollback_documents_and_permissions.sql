-- Rollback 003: Remove Document Permissions and Documents Metadata
-- Note: Must run before 002_rollback_users_and_sessions.sql due to foreign keys.
-- Note: Dev/pre-production teardown only.

DROP TRIGGER IF EXISTS trg_document_permissions_history_guard ON public.document_permissions;
DROP FUNCTION IF EXISTS public.guard_document_permissions_history();
DROP TRIGGER IF EXISTS trg_document_permissions_set_updated_at ON public.document_permissions;
DROP TABLE IF EXISTS public.document_permissions;

DROP TRIGGER IF EXISTS trg_documents_set_updated_at ON public.documents;
DROP TABLE IF EXISTS public.documents;

DO $$
BEGIN
    IF pg_catalog.to_regclass('public.schema_migrations') IS NOT NULL THEN
        DELETE FROM public.schema_migrations
        WHERE version IN ('003', '003_create_documents_and_permissions');
    END IF;
END;
$$;
