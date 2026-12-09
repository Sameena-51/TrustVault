import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createSessionService,
  hashSessionToken,
  TOKEN_HASH_HEX_PATTERN,
} from '../src/services/session.service.js';

function createFakeRepo() {
  const sessionsByHash = new Map();
  return {
    sessionsByHash,
    async createSession({ sessionTokenHash, userId, expiresAt, createdAt }) {
      const rec = {
        id: 'sess-uuid-1',
        session_token_hash: sessionTokenHash,
        user_id: userId,
        expires_at: expiresAt,
        revoked_at: null,
        created_at: createdAt,
      };
      sessionsByHash.set(sessionTokenHash, rec);
      return { id: rec.id, user_id: rec.user_id, expires_at: rec.expires_at, revoked_at: null };
    },
    async findActiveSessionByTokenHash(tokenHash) {
      return sessionsByHash.get(tokenHash) ?? null;
    },
    async revokeSessionByTokenHash(tokenHash, { revokedAt }) {
      const rec = sessionsByHash.get(tokenHash);
      if (!rec || rec.revoked_at !== null) {
        return null;
      }
      rec.revoked_at = revokedAt;
      return { id: rec.id, user_id: rec.user_id, revoked_at: revokedAt };
    },
  };
}

test('sessionService generates high-entropy tokens, stores only SHA-256 hashes, and never logs tokens or hashes', async () => {
  const repo = createFakeRepo();
  const logs = [];
  const fakeLogger = {
    info: (msg, meta) => logs.push(JSON.stringify({ msg, meta })),
  };

  let currentTime = new Date('2026-12-08T10:00:00Z');
  const sessionService = createSessionService({
    authRepository: repo,
    sessionTtlMs: 3600000,
    nowFn: () => currentTime,
    logger: fakeLogger,
  });

  const { token, session } = await sessionService.createSessionForUser({
    userId: 'user-uuid-1',
    ipAddress: '192.0.2.10',
    userAgent: 'TestAgent/1.0',
  });

  assert.equal(token.length >= 64, true);
  const expectedHash = hashSessionToken(token);
  assert.match(expectedHash, TOKEN_HASH_HEX_PATTERN);
  assert.equal(expectedHash === token, false);
  assert.equal(repo.sessionsByHash.has(token), false);
  assert.equal(repo.sessionsByHash.has(expectedHash), true);
  assert.equal(session.expiresAt.toISOString(), '2026-12-08T11:00:00.000Z');

  // Attach user record fields for lookup validation
  Object.assign(repo.sessionsByHash.get(expectedHash), {
    session_id: 'sess-uuid-1',
    id: 'user-uuid-1',
    email: 'alice@example.com',
    full_name: 'Alice Example',
    role: 'user',
    is_active: true,
    user_created_at: new Date('2026-12-08T09:00:00Z'),
  });

  const validCheck = await sessionService.validateSessionToken(token);
  assert.equal(validCheck.valid, true);
  assert.equal(validCheck.user.id, 'user-uuid-1');
  assert.equal(validCheck.user.password_hash, undefined);

  const logText = logs.join('\n');
  assert.equal(logText.includes(token), false);
  assert.equal(logText.includes(expectedHash), false);
});

test('sessionService rejects expired, revoked, and inactive-user sessions deterministically using injected clock', async () => {
  const repo = createFakeRepo();
  let currentTime = new Date('2026-12-08T10:00:00Z');
  const sessionService = createSessionService({
    authRepository: repo,
    sessionTtlMs: 3600000,
    nowFn: () => currentTime,
  });

  const { token } = await sessionService.createSessionForUser({ userId: 'user-uuid-1' });
  const hash = hashSessionToken(token);
  Object.assign(repo.sessionsByHash.get(hash), {
    session_id: 'sess-uuid-1',
    id: 'user-uuid-1',
    email: 'alice@example.com',
    full_name: 'Alice Example',
    role: 'user',
    is_active: true,
    user_created_at: new Date('2026-12-08T09:00:00Z'),
  });

  // Expired strictly at/after expires_at even if DB query returned the row
  currentTime = new Date('2026-12-08T11:00:00Z');
  assert.deepEqual(await sessionService.validateSessionToken(token), {
    valid: false,
    reason: 'SESSION_EXPIRED',
  });

  // Inactive user rejected
  currentTime = new Date('2026-12-08T10:30:00Z');
  repo.sessionsByHash.get(hash).is_active = false;
  assert.deepEqual(await sessionService.validateSessionToken(token), {
    valid: false,
    reason: 'USER_INACTIVE',
  });

  // Revocation blocks subsequent use cleanly
  repo.sessionsByHash.get(hash).is_active = true;
  assert.deepEqual(await sessionService.revokeSessionToken(token), { revoked: true });
  assert.deepEqual(await sessionService.validateSessionToken(token), {
    valid: false,
    reason: 'SESSION_REVOKED',
  });
  assert.deepEqual(await sessionService.revokeSessionToken(token), { revoked: false });
});
