-- Migration 002: Users and Server-Side Sessions
-- Target database: trustvault_db

CREATE TABLE users (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    email VARCHAR(254) NOT NULL,
    full_name VARCHAR(120) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user',
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_users_email UNIQUE (email),
    CONSTRAINT chk_users_email_normalized CHECK (
        email = LOWER(BTRIM(email))
        AND BTRIM(email) <> ''
        AND email ~* '^[^@[:space:]]+@[^@[:space:]]+\.[^@[:space:]]+$'
    ),
    CONSTRAINT chk_users_full_name_non_empty CHECK (BTRIM(full_name) <> ''),
    -- Enforce bcrypt modular crypt format; never store plaintext passwords
    CONSTRAINT chk_users_password_bcrypt CHECK (
        password_hash ~ '^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$'
    ),
    CONSTRAINT chk_users_role CHECK (role IN ('user', 'admin'))
);

CREATE TRIGGER trg_users_set_updated_at
    BEFORE UPDATE ON users
    FOR EACH ROW
    EXECUTE FUNCTION set_updated_at();

CREATE TABLE sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    -- SHA-256 hex digest of the opaque session cookie token (never store raw cookie token)
    session_token_hash CHAR(64) NOT NULL,
    user_id UUID NOT NULL,
    session_data JSONB NOT NULL DEFAULT '{}'::jsonb,
    ip_address INET NULL,
    user_agent VARCHAR(512) NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT uq_sessions_token_hash UNIQUE (session_token_hash),
    CONSTRAINT fk_sessions_user FOREIGN KEY (user_id)
        REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT chk_sessions_token_hash_hex CHECK (
        session_token_hash ~ '^[a-f0-9]{64}$'
    ),
    CONSTRAINT chk_sessions_expiry_after_creation CHECK (
        expires_at > created_at
    ),
    CONSTRAINT chk_sessions_revoked_after_creation CHECK (
        revoked_at IS NULL OR revoked_at >= created_at
    )
);

CREATE INDEX idx_sessions_user_id
    ON sessions (user_id);

CREATE INDEX idx_sessions_expires_at
    ON sessions (expires_at);

CREATE INDEX idx_sessions_active_token_lookup
    ON sessions (session_token_hash)
    WHERE revoked_at IS NULL;
