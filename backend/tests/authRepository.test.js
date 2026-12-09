import test from 'node:test';
import assert from 'node:assert/strict';
import {
  createAuthRepository,
  normalizeEmail,
  sanitizeIpAddress,
} from '../src/repositories/auth.repository.js';
import { AppError } from '../src/utils/appError.js';

function createCapturingPool(handler) {
  const calls = [];
  return {
    calls,
    async query(sql, params) {
      calls.push({ sql, params });
      return handler(sql, params);
    },
  };
}

test('normalizeEmail trims and lowercases emails consistently', () => {
  assert.equal(normalizeEmail('  Alice.Smith@Example.COM '), 'alice.smith@example.com');
  assert.equal(normalizeEmail(null), '');
});

test('createUser uses parameterized SQL, hardcodes role=user, omits password_hash, and maps unique violation cleanly', async () => {
  const pool = createCapturingPool(async () => ({
    rows: [
      {
        id: '11111111-1111-1111-1111-111111111111',
        email: 'alice@example.com',
        full_name: 'Alice Example',
        role: 'user',
        is_active: true,
        created_at: new Date('2026-12-08T10:00:00Z'),
        updated_at: new Date('2026-12-08T10:00:00Z'),
      },
    ],
  }));

  const repo = createAuthRepository({ pool });
  const created = await repo.createUser({
    email: '  Alice@Example.COM ',
    fullName: 'Alice Example',
    passwordHash: '$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1',
  });

  assert.equal(pool.calls.length, 1);
  assert.match(pool.calls[0].sql, /VALUES \(\$1, \$2, \$3, 'user'\)/);
  assert.equal(pool.calls[0].params[0], 'alice@example.com');
  assert.equal(created.role, 'user');
  assert.equal(created.password_hash, undefined);
  assert.equal(created.passwordHash, undefined);

  const dupPool = createCapturingPool(async () => {
    const err = new Error('duplicate key value violates unique constraint "uq_users_email"');
    err.code = '23505';
    throw err;
  });
  const dupRepo = createAuthRepository({ pool: dupPool });

  await assert.rejects(
    () =>
      dupRepo.createUser({
        email: 'alice@example.com',
        fullName: 'Alice',
        passwordHash: '$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1',
      }),
    (err) => err instanceof AppError && err.statusCode === 409 && err.code === 'EMAIL_ALREADY_EXISTS'
  );
});

test('createSession, findActiveSessionByTokenHash, and revokeSessionByTokenHash use parameterized SQL and hide raw SQL errors', async () => {
  const tokenHash = 'a'.repeat(64);
  const pool = createCapturingPool(async (sql) => {
    if (sql.includes('INSERT INTO public.sessions')) {
      return {
        rows: [
          {
            id: '22222222-2222-2222-2222-222222222222',
            user_id: '11111111-1111-1111-1111-111111111111',
            expires_at: new Date('2026-12-09T10:00:00Z'),
            revoked_at: null,
            created_at: new Date('2026-12-08T10:00:00Z'),
            last_seen_at: new Date('2026-12-08T10:00:00Z'),
          },
        ],
      };
    }
    if (sql.includes('FROM public.sessions s')) {
      return {
        rows: [
          {
            session_id: '22222222-2222-2222-2222-222222222222',
            user_id: '11111111-1111-1111-1111-111111111111',
            expires_at: new Date('2026-12-09T10:00:00Z'),
            revoked_at: null,
            id: '11111111-1111-1111-1111-111111111111',
            email: 'alice@example.com',
            full_name: 'Alice Example',
            role: 'user',
            is_active: true,
            user_created_at: new Date('2026-12-08T10:00:00Z'),
          },
        ],
      };
    }
    return {
      rows: [
        {
          id: '22222222-2222-2222-2222-222222222222',
          user_id: '11111111-1111-1111-1111-111111111111',
          revoked_at: new Date('2026-12-08T12:00:00Z'),
        },
      ],
    };
  });

  const repo = createAuthRepository({ pool });
  const sess = await repo.createSession({
    sessionTokenHash: tokenHash,
    userId: '11111111-1111-1111-1111-111111111111',
    expiresAt: new Date('2026-12-09T10:00:00Z'),
    createdAt: new Date('2026-12-08T10:00:00Z'),
  });
  assert.equal(sess.id, '22222222-2222-2222-2222-222222222222');

  const active = await repo.findActiveSessionByTokenHash(tokenHash, {
    now: new Date('2026-12-08T11:00:00Z'),
  });
  assert.equal(active.email, 'alice@example.com');
  assert.equal(active.password_hash, undefined);
  assert.equal(active.session_token_hash, undefined);

  const revoked = await repo.revokeSessionByTokenHash(tokenHash, {
    revokedAt: new Date('2026-12-08T12:00:00Z'),
  });
  assert.equal(revoked.id, '22222222-2222-2222-2222-222222222222');

  assert.equal(await repo.findActiveSessionByTokenHash('invalid-not-hex'), null);

  const errorPool = createCapturingPool(async () => {
    throw new Error('ERROR: relation "public.users" permission denied details');
  });
  const errorRepo = createAuthRepository({ pool: errorPool });
  await assert.rejects(
    () => errorRepo.findUserByEmail('alice@example.com'),
    (err) => err instanceof AppError && !err.message.includes('public.users')
  );
  await assert.rejects(
    () => errorRepo.createSession({ sessionTokenHash: tokenHash, userId: 'u1', expiresAt: new Date() }),
    (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'DATABASE_ERROR'
  );
  await assert.rejects(
    () => errorRepo.findActiveSessionByTokenHash(tokenHash),
    (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'DATABASE_ERROR'
  );
  await assert.rejects(
    () => errorRepo.revokeSessionByTokenHash(tokenHash),
    (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'DATABASE_ERROR'
  );

  const checkPool = createCapturingPool(async () => {
    const err = new Error('violates check constraint "chk_users_full_name_non_empty"');
    err.code = '23514';
    throw err;
  });
  const checkRepo = createAuthRepository({ pool: checkPool });
  await assert.rejects(
    () =>
      checkRepo.createUser({
        email: 'alice@example.com',
        fullName: '   ',
        passwordHash: '$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1',
      }),
    (err) => err instanceof AppError && err.statusCode === 400 && err.code === 'VALIDATION_ERROR'
  );
});

test('sanitizeIpAddress validates IPv4/IPv6 literals and nullifies malformed INET inputs in createSession', async () => {
  assert.equal(sanitizeIpAddress('127.0.0.1'), '127.0.0.1');
  assert.equal(sanitizeIpAddress('::1'), '::1');
  assert.equal(sanitizeIpAddress('::ffff:192.0.2.10'), '::ffff:192.0.2.10');
  assert.equal(sanitizeIpAddress('fe80::1%eth0'), null);
  assert.equal(sanitizeIpAddress('127.0.0.1:4000'), null);
  assert.equal(sanitizeIpAddress('not-an-ip'), null);
  assert.equal(sanitizeIpAddress(''), null);

  const pool = createCapturingPool(async () => ({
    rows: [
      {
        id: 'sess-1',
        user_id: 'u1',
        expires_at: new Date('2026-12-09T10:00:00Z'),
        revoked_at: null,
        created_at: new Date('2026-12-08T10:00:00Z'),
        last_seen_at: new Date('2026-12-08T10:00:00Z'),
      },
    ],
  }));

  const repo = createAuthRepository({ pool });
  await repo.createSession({
    sessionTokenHash: 'b'.repeat(64),
    userId: 'u1',
    expiresAt: new Date('2026-12-09T10:00:00Z'),
    ipAddress: 'invalid%zone-or-garbage',
    userAgent: 'Agent/1.0',
  });
  assert.equal(pool.calls[0].params[3], null);

  await repo.createSession({
    sessionTokenHash: 'c'.repeat(64),
    userId: 'u1',
    expiresAt: new Date('2026-12-09T10:00:00Z'),
    ipAddress: '192.0.2.44',
    userAgent: 'Agent/1.0',
  });
  assert.equal(pool.calls[1].params[3], '192.0.2.44');
});
