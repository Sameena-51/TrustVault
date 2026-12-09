import net from 'node:net';
import { query } from '../db/pool.js';
import { AppError } from '../utils/appError.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

const TOKEN_HASH_HEX_PATTERN = /^[a-f0-9]{64}$/;

const INET_ALLOWED_CHARS_PATTERN = /^[0-9a-fA-F:.]+$/;

/**
 * Validate an IPv4/IPv6 literal cleanly for PostgreSQL INET parameter binding; returns null otherwise.
 * Rejects RFC 4007 zone IDs (e.g. %eth0) that Node net.isIP permits but PostgreSQL INET rejects.
 */
export function sanitizeIpAddress(rawIp) {
  if (typeof rawIp !== 'string') {
    return null;
  }
  const trimmed = rawIp.trim();
  if (trimmed.length === 0 || !INET_ALLOWED_CHARS_PATTERN.test(trimmed)) {
    return null;
  }
  return net.isIP(trimmed) !== 0 ? trimmed : null;
}

/**
 * Strip sensitive credential columns and return a safe public user object.
 */
export function toPublicUser(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }
  return {
    id: row.user_id ?? row.id,
    email: row.email,
    fullName: row.full_name,
    role: row.role,
    isActive: row.is_active,
    createdAt: row.user_created_at ?? row.created_at,
  };
}

/**
 * Normalize an email input consistently with chk_users_email_normalized.
 */
export function normalizeEmail(email) {
  if (typeof email !== 'string') {
    return '';
  }
  return email.trim().toLowerCase();
}

/**
 * Create a repository backed by parameterized queries on public.users and public.sessions.
 */
export function createAuthRepository({ pool, queryFn = query, logger } = {}) {
  if (!pool) {
    throw new Error('Auth repository configuration error: pool instance is required.');
  }

  async function findUserByEmail(email) {
    const normalizedEmail = normalizeEmail(email);
    if (!normalizedEmail) {
      return null;
    }

    const sql = `
      SELECT id, email, full_name, password_hash, role, is_active, created_at, updated_at
      FROM public.users
      WHERE email = $1
      LIMIT 1
    `;

    try {
      const result = await queryFn(pool, sql, [normalizedEmail], { logger });
      return result?.rows?.[0] ?? null;
    } catch (err) {
      logger?.error('Failed querying user by email', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Authentication service temporarily unavailable.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function createUser({ email, fullName, passwordHash }, { client } = {}) {
    const normalizedEmail = normalizeEmail(email);
    const sql = `
      INSERT INTO public.users (email, full_name, password_hash, role)
      VALUES ($1, $2, $3, 'user')
      RETURNING id, email, full_name, role, is_active, created_at, updated_at
    `;

    try {
      const result = await queryFn(client ?? pool, sql, [normalizedEmail, fullName, passwordHash], {
        logger,
      });
      const created = result?.rows?.[0];
      if (!created) {
        throw new AppError('Unable to create user account.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      return toPublicUser(created);
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      if (err?.code === '23505') {
        throw new AppError('An account with that email already exists.', {
          statusCode: 409,
          code: 'EMAIL_ALREADY_EXISTS',
        });
      }
      if (err?.code === '23514') {
        throw new AppError('Submitted registration values violate account constraints.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }
      logger?.error('Failed creating user account', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to complete registration.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function createSession(
    {
      sessionTokenHash,
      userId,
      expiresAt,
      createdAt = new Date(),
      ipAddress = null,
      userAgent = null,
      sessionData = {},
    },
    { client } = {}
  ) {
    if (!TOKEN_HASH_HEX_PATTERN.test(sessionTokenHash)) {
      throw new Error('Auth repository error: invalid sessionTokenHash format.');
    }

    const sql = `
      INSERT INTO public.sessions (
        session_token_hash,
        user_id,
        session_data,
        ip_address,
        user_agent,
        expires_at,
        created_at,
        last_seen_at
      )
      VALUES ($1, $2, $3::jsonb, $4::inet, $5, $6, $7, $7)
      RETURNING id, user_id, expires_at, revoked_at, created_at, last_seen_at
    `;

    const safeIpAddress = sanitizeIpAddress(ipAddress);
    const params = [
      sessionTokenHash,
      userId,
      JSON.stringify(sessionData ?? {}),
      safeIpAddress,
      userAgent ?? null,
      expiresAt,
      createdAt,
    ];

    try {
      const result = await queryFn(client ?? pool, sql, params, { logger });
      const created = result?.rows?.[0];
      if (!created) {
        throw new AppError('Unable to create session.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      return created;
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed creating session record', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to establish session.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findActiveSessionByTokenHash(sessionTokenHash, { now = new Date() } = {}) {
    if (!TOKEN_HASH_HEX_PATTERN.test(sessionTokenHash)) {
      return null;
    }

    const sql = `
      SELECT
        s.id AS session_id,
        s.user_id,
        s.expires_at,
        s.revoked_at,
        s.created_at AS session_created_at,
        s.last_seen_at,
        u.id AS id,
        u.email,
        u.full_name,
        u.role,
        u.is_active,
        u.created_at AS user_created_at
      FROM public.sessions s
      JOIN public.users u ON u.id = s.user_id
      WHERE s.session_token_hash = $1
        AND s.revoked_at IS NULL
        AND s.expires_at > $2
      LIMIT 1
    `;

    try {
      const result = await queryFn(pool, sql, [sessionTokenHash, now], { logger });
      return result?.rows?.[0] ?? null;
    } catch (err) {
      logger?.error('Failed looking up active session', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Authentication service temporarily unavailable.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function revokeSessionByTokenHash(
    sessionTokenHash,
    { revokedAt = new Date(), client } = {}
  ) {
    if (!TOKEN_HASH_HEX_PATTERN.test(sessionTokenHash)) {
      return null;
    }

    const sql = `
      UPDATE public.sessions
      SET revoked_at = GREATEST($2::timestamptz, created_at)
      WHERE session_token_hash = $1
        AND revoked_at IS NULL
      RETURNING id, user_id, revoked_at
    `;

    try {
      const result = await queryFn(client ?? pool, sql, [sessionTokenHash, revokedAt], { logger });
      return result?.rows?.[0] ?? null;
    } catch (err) {
      logger?.error('Failed revoking session', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to revoke session.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  return Object.freeze({
    findUserByEmail,
    createUser,
    createSession,
    findActiveSessionByTokenHash,
    revokeSessionByTokenHash,
  });
}
