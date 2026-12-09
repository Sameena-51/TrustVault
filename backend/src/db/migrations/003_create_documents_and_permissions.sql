-- Migration 003: Documents (Metadata Only) and Document Permissions
-- Target database: trustvault_db

CREATE TABLE documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL,
    title VARCHAR(255) NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    original_filename VARCHAR(255) NOT NULL,
    -- Opaque server-generated storage identifier; file bytes reside outside public web root
    storage_key VARCHAR(255) NOT NULL,
    mime_type VARCHAR(127) NOT NULL,
    size_bytes BIGINT NOT NULL,
    sha256_checksum CHAR(64) NOT NULL,
    visibility VARCHAR(20) NOT NULL DEFAULT 'private',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_documents_storage_key UNIQUE (storage_key),
    -- RESTRICT prevents deleting a user while private files still exist on disk
    CONSTRAINT fk_documents_owner FOREIGN KEY (owner_id)
        REFERENCES users(id) ON DELETE RESTRICT,
    CONSTRAINT chk_documents_title_non_empty CHECK (BTRIM(title) <> ''),
    CONSTRAINT chk_documents_original_filename_non_empty CHECK (BTRIM(original_filename) <> ''),
    CONSTRAINT chk_documents_storage_key_safe CHECK (
        storage_key ~ '^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(\.[a-z0-9]{1,16})?$'
        AND storage_key NOT LIKE '%/%'
        AND storage_key NOT LIKE '%\\%'
        AND storage_key NOT LIKE '%..%'
    ),
    CONSTRAINT chk_documents_mime_type_non_empty CHECK (BTRIM(mime_type) <> ''),
    CONSTRAINT chk_documents_size_positive CHECK (size_bytes > 0),
    CONSTRAINT chk_documents_checksum_hex CHECK (sha256_checksum ~ '^[a-f0-9]{64}$'),
    -- Private-by-default: no public visibility state exists
    CONSTRAINT chk_documents_private_only CHECK (visibility = 'private')
);

CREATE INDEX idx_documents_owner_created
    ON documents (owner_id, created_at DESC);

CREATE INDEX idx_documents_sha256_checksum
    ON documents (sha256_checksum);

CREATE TRIGGER trg_documents_set_updated_at
    BEFORE UPDATE ON documents
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

CREATE TABLE document_permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL,
    grantee_user_id UUID NOT NULL,
    granted_by_user_id UUID NOT NULL,
    can_view BOOLEAN NOT NULL DEFAULT FALSE,
    can_download BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ NULL,
    revoked_by_user_id UUID NULL,
    revoke_reason VARCHAR(255) NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT fk_document_permissions_document FOREIGN KEY (document_id)
        REFERENCES documents(id) ON DELETE CASCADE,
    CONSTRAINT fk_document_permissions_grantee FOREIGN KEY (grantee_user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT fk_document_permissions_granted_by FOREIGN KEY (granted_by_user_id)
        REFERENCES users(id) ON DELETE RESTRICT,
    CONSTRAINT fk_document_permissions_revoked_by FOREIGN KEY (revoked_by_user_id)
        REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT chk_document_permissions_not_self_grant CHECK (
        grantee_user_id <> granted_by_user_id
    ),
    CONSTRAINT chk_document_permissions_at_least_one_right CHECK (
        can_view = TRUE OR can_download = TRUE
    ),
    CONSTRAINT chk_document_permissions_lifecycle_state CHECK (
        (
            is_active = TRUE
            AND revoked_at IS NULL
            AND revoked_by_user_id IS NULL
            AND revoke_reason IS NULL
        )
        OR
        (
            is_active = FALSE
            AND revoked_at IS NOT NULL
        )
    ),
    CONSTRAINT chk_document_permissions_revoked_after_granted CHECK (
        revoked_at IS NULL OR revoked_at >= granted_at
    )
);

-- Enforce at most one active permission row per (document_id, grantee_user_id)
-- while retaining historical revoked rows and supporting re-sharing as new rows.
CREATE UNIQUE INDEX uq_document_permissions_active_grant
    ON document_permissions (document_id, grantee_user_id)
    WHERE is_active = TRUE;

CREATE INDEX idx_document_permissions_grantee_active
    ON document_permissions (grantee_user_id, granted_at DESC)
    WHERE is_active = TRUE;

CREATE INDEX idx_document_permissions_document_history
    ON document_permissions (document_id, granted_at DESC);

CREATE TRIGGER trg_document_permissions_set_updated_at
    BEFORE UPDATE ON document_permissions
    FOR EACH ROW
    EXECUTE FUNCTION public.set_updated_at();

-- Enforce immutable permission history:
-- Active grants may only transition from is_active = TRUE -> FALSE (revoked/superseded);
-- granted rights (can_view, can_download) and historical rows cannot be altered in place.
CREATE OR REPLACE FUNCTION public.guard_document_permissions_history()
RETURNS TRIGGER
LANGUAGE plpgsql
SET search_path = pg_catalog, public
AS $$
BEGIN
    IF OLD.is_active = FALSE THEN
        RAISE EXCEPTION 'Historical revoked/superseded document_permissions rows are immutable'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.document_id <> OLD.document_id
       OR NEW.grantee_user_id <> OLD.grantee_user_id
       OR NEW.granted_by_user_id <> OLD.granted_by_user_id
       OR NEW.can_view <> OLD.can_view
       OR NEW.can_download <> OLD.can_download
       OR NEW.granted_at <> OLD.granted_at THEN
        RAISE EXCEPTION 'Cannot mutate granted permission rights in place; revoke/supersede and insert a new permission row'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.is_active = TRUE THEN
        RAISE EXCEPTION 'Active document_permissions rows may only be updated to revoke or supersede (is_active = FALSE)'
            USING ERRCODE = '42501';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_document_permissions_history_guard
    BEFORE UPDATE ON document_permissions
    FOR EACH ROW
    EXECUTE FUNCTION public.guard_document_permissions_history();
