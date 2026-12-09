-- Rollback 001: Remove Migration Metadata and Shared Trigger Function
-- Note: Leaves pgcrypto extension if shared; uncomment DROP EXTENSION only if dedicated.

DROP TABLE IF EXISTS schema_migrations;
DROP FUNCTION IF EXISTS set_updated_at();
-- DROP EXTENSION IF EXISTS pgcrypto;
