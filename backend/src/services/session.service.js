import crypto from 'node:crypto';
import { sanitizeIpAddress, toPublicUser } from '../repositories/auth.repository.js';

export const MIN_SESSION_TOKEN_BYTES = 32;
export const TOKEN_HASH_HEX_PATTERN = /^[a-f0-9]{64}$/;
const RAW_TOKEN_PATTERN = /^[A-Za-z0-9_-]{43,128}$/;

/**
 * Derive a lowercase 64-character SHA-256 hex digest matching sessions.chk_sessions_token_hash_hex.
 */
export function hashSessionToken(rawToken) {
  if (typeof rawToken !== 'string' || rawToken.length === 0) {
    throw new Error('Session token error: raw token must be a non-empty string.');
  }
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Validate structural safety of an opaque raw session token before hashing or DB lookup.
 */
export function isValidRawSessionToken(rawToken) {
  return typeof rawToken === 'string' && RAW_TOKEN_PATTERN.test(rawToken);
}

function sanitizeUserAgent(userAgent) {
  if (typeof userAgent !== 'string' || userAgent.trim().length === 0) {
    return null;
  }
  return userAgent.trim().slice(0, 512);
}

/**
 * Create the server-side session token generation, hashing, lookup, and revocation service.
 */
export function createSessionService({
  authRepository,
  sessionTtlMs,
  tokenBytes = MIN_SESSION_TOKEN_BYTES,
  randomBytesFn = crypto.randomBytes,
  nowFn = () => new Date(),
  logger,
} = {}) {
  if (!authRepository) {
    throw new Error('Session service configuration error: authRepository is required.');
  }
  if (!Number.isSafeInteger(sessionTtlMs) || sessionTtlMs < 60000) {
    throw new Error('Session service configuration error: sessionTtlMs must be >= 60000.');
  }
  if (!Number.isSafeInteger(tokenBytes) || tokenBytes < MIN_SESSION_TOKEN_BYTES) {
    throw new Error(
      `Session service configuration error: tokenBytes must be >= ${MIN_SESSION_TOKEN_BYTES}.`
    );
  }

  function generateSessionToken() {
    const rawBytes = randomBytesFn(tokenBytes);
    if (!Buffer.isBuffer(rawBytes) || rawBytes.length < MIN_SESSION_TOKEN_BYTES) {
      throw new Error('Session generation error: insufficient random bytes generated.');
    }
    return rawBytes.toString('hex');
  }

  async function createSessionForUser(
    { userId, ipAddress = null, userAgent = null } = {},
    { client } = {}
  ) {
    if (typeof userId !== 'string' || userId.trim().length === 0) {
      throw new Error('Session creation error: userId is required.');
    }

    const rawToken = generateSessionToken();
    const sessionTokenHash = hashSessionToken(rawToken);
    const createdAt = nowFn();
    const expiresAt = new Date(createdAt.getTime() + sessionTtlMs);

    const createdSession = await authRepository.createSession(
      {
        sessionTokenHash,
        userId,
        expiresAt,
        createdAt,
        ipAddress: sanitizeIpAddress(ipAddress),
        userAgent: sanitizeUserAgent(userAgent),
        sessionData: {},
      },
      { client }
    );

    logger?.info('Created user session', {
      sessionId: createdSession.id,
      userId,
      expiresAt: expiresAt.toISOString(),
    });

    return {
      token: rawToken,
      session: {
        id: createdSession.id,
        userId: createdSession.user_id ?? userId,
        expiresAt:
          createdSession.expires_at instanceof Date
            ? createdSession.expires_at
            : new Date(createdSession.expires_at ?? expiresAt),
      },
    };
  }

  async function validateSessionToken(rawToken) {
    if (!isValidRawSessionToken(rawToken)) {
      return { valid: false, reason: 'INVALID_TOKEN' };
    }

    const tokenHash = hashSessionToken(rawToken);
    const now = nowFn();
    const record = await authRepository.findActiveSessionByTokenHash(tokenHash, { now });

    if (!record) {
      return { valid: false, reason: 'SESSION_NOT_FOUND' };
    }

    if (record.revoked_at !== null && record.revoked_at !== undefined) {
      return { valid: false, reason: 'SESSION_REVOKED' };
    }

    const expiresAt =
      record.expires_at instanceof Date ? record.expires_at : new Date(record.expires_at);
    if (Number.isNaN(expiresAt.getTime()) || expiresAt.getTime() <= now.getTime()) {
      return { valid: false, reason: 'SESSION_EXPIRED' };
    }

    if (record.is_active !== true) {
      return { valid: false, reason: 'USER_INACTIVE' };
    }

    return {
      valid: true,
      session: {
        id: record.session_id,
        userId: record.user_id,
        expiresAt,
      },
      user: toPublicUser(record),
    };
  }

  async function revokeSessionToken(rawToken, { client } = {}) {
    if (!isValidRawSessionToken(rawToken)) {
      return { revoked: false };
    }

    const tokenHash = hashSessionToken(rawToken);
    const revokedRecord = await authRepository.revokeSessionByTokenHash(tokenHash, {
      revokedAt: nowFn(),
      client,
    });

    if (revokedRecord) {
      logger?.info('Revoked user session', {
        sessionId: revokedRecord.id,
        userId: revokedRecord.user_id,
      });
    }

    return { revoked: Boolean(revokedRecord) };
  }

  return Object.freeze({
    generateSessionToken,
    hashSessionToken,
    isValidRawSessionToken,
    createSessionForUser,
    validateSessionToken,
    revokeSessionToken,
  });
}
