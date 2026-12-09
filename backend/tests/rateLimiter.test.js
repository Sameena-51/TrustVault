import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import {
  createFixedWindowRateLimiter,
  extractTrustedClientIp,
} from '../src/middleware/rateLimiter.js';
import { normalizeEmail, toPublicUser } from '../src/repositories/auth.repository.js';
import { createAuthRouter } from '../src/routes/auth.routes.js';
import { createPasswordService } from '../src/services/password.service.js';
import { createSessionService } from '../src/services/session.service.js';
import { createLogger } from '../src/utils/logger.js';

function createRateLimitConfig(overrides = {}) {
  return verifyConfig({
    NODE_ENV: 'development',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'http://localhost:5173',
    LOG_LEVEL: 'warn',
    TRUST_PROXY: 'false',
    PGHOST: '127.0.0.1',
    PGPORT: '5432',
    PGDATABASE: 'trustvault_db',
    PGUSER: 'trustvault_app',
    PGPASSWORD: 'fixture-only-non-secret-value',
    DB_SSL: 'false',
    DB_POOL_MAX: '10',
    DB_IDLE_TIMEOUT_MS: '30000',
    DB_CONNECTION_TIMEOUT_MS: '5000',
    DB_STATEMENT_TIMEOUT_MS: '10000',
    AUTH_RATE_LIMIT_WINDOW_MS: '60000',
    AUTH_LOGIN_IP_MAX: '10',
    AUTH_LOGIN_EMAIL_MAX: '3',
    AUTH_REGISTER_IP_MAX: '3',
    AUTH_RATE_LIMIT_MAX_ENTRIES: '100',
    ...overrides,
  });
}

function createRateLimitHarness(configOverrides = {}) {
  const config = createRateLimitConfig(configOverrides);
  const logLines = [];
  const logger = createLogger({
    level: 'warn',
    stream: { write: (chunk) => logLines.push(String(chunk)) },
  });

  const usersByEmail = new Map();
  const repo = {
    async findUserByEmail(email) {
      return usersByEmail.get(normalizeEmail(email)) ?? null;
    },
    async createUser({ email, fullName, passwordHash }) {
      const normalized = normalizeEmail(email);
      const row = {
        id: `00000000-0000-4000-8000-00000000000${usersByEmail.size + 1}`,
        email: normalized,
        full_name: fullName,
        password_hash: passwordHash,
        role: 'user',
        is_active: true,
        created_at: new Date('2026-12-08T12:00:00Z'),
      };
      usersByEmail.set(normalized, row);
      return toPublicUser(row);
    },
    async createSession({ sessionTokenHash, userId, expiresAt, createdAt }) {
      return {
        id: '10000000-0000-4000-8000-000000000001',
        session_token_hash: sessionTokenHash,
        user_id: userId,
        expires_at: expiresAt,
        revoked_at: null,
        created_at: createdAt,
      };
    },
    async findActiveSessionByTokenHash() {
      return null;
    },
    async revokeSessionByTokenHash() {
      return null;
    },
  };

  const passwordService = createPasswordService({ bcryptCost: 12 });
  const sessionService = createSessionService({
    authRepository: repo,
    sessionTtlMs: config.auth.sessionTtlMs,
    logger,
  });

  const authRouter = createAuthRouter({
    config,
    authRepository: repo,
    passwordService,
    sessionService,
    logger,
  });

  const app = createApp({
    config,
    authRouter,
    checkHealth: async () => ({ healthy: true }),
    logger,
  });

  return { app, config, logLines, usersByEmail };
}

test('Fixed-window limiter enforces maxRequests, cleans expired keys, bounds memory, and supports reset', () => {
  let nowMs = 1_000_000;
  const limiter = createFixedWindowRateLimiter({
    windowMs: 5000,
    maxRequests: 2,
    maxEntries: 3,
    nowFn: () => nowMs,
  });

  assert.equal(limiter.consume('ip-1').allowed, true);
  assert.equal(limiter.consume('ip-1').allowed, true);
  const blocked = limiter.consume('ip-1');
  assert.equal(blocked.allowed, false);
  assert.equal(blocked.retryAfterSeconds, 5);

  limiter.reset('ip-1');
  assert.equal(limiter.consume('ip-1').allowed, true);

  // Fill to maxEntries=3, expire two entries, and confirm expired entries are swept before eviction
  limiter.consume('ip-2');
  nowMs += 3000;
  limiter.consume('ip-3');
  nowMs += 3000; // ip-1 and ip-2 expired at 1,005,000 and 1,005,000; ip-3 still active until 1,008,000
  limiter.consume('ip-4');
  assert.equal(limiter.size() <= 3, true);
  assert.equal(limiter.check('ip-3').blocked, false);

  // Fill beyond maxEntries=3 with active entries; size never exceeds maxEntries
  limiter.consume('ip-5');
  limiter.consume('ip-6');
  assert.equal(limiter.size(), 3);
});

test('POST /api/auth/register enforces IP limit including malformed inputs without revealing info', async () => {
  const { app, config } = createRateLimitHarness({ AUTH_REGISTER_IP_MAX: '2' });
  const origin = config.cors.origin;
  const csrf = config.csrf.headerName;

  // Malformed email payload still consumes IP budget (cannot bypass limiter via bad input)
  const bad1 = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'A', email: 'not-an-email', password: 'correct-horse-battery-staple' });
  assert.equal(bad1.status, 400);

  const ok2 = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Alice', email: 'alice@example.com', password: 'correct-horse-battery-staple' });
  assert.equal(ok2.status, 201);

  const blocked3 = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Bob', email: 'bob@example.com', password: 'correct-horse-battery-staple' });
  assert.equal(blocked3.status, 429);
  assert.equal(blocked3.body.error.code, 'RATE_LIMIT_EXCEEDED');
  assert.ok(Number(blocked3.headers['retry-after']) >= 1);
});

test('POST /api/auth/login enforces failed-email limit identically for existing and unknown emails, resets on success, and enforces IP limit', async () => {
  const { app, config, logLines } = createRateLimitHarness({
    AUTH_LOGIN_IP_MAX: '20',
    AUTH_LOGIN_EMAIL_MAX: '2',
  });
  const origin = config.cors.origin;
  const csrf = config.csrf.headerName;
  const validPassword = 'correct-horse-battery-staple';

  await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Alice', email: 'alice@example.com', password: validPassword })
    .expect(201);

  // 1 failed attempt (mixed case / whitespace normalized to alice@example.com)
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: '  Alice@Example.COM ', password: 'wrong-password-1234' })
    .expect(401);

  // Successful login resets failed-email counter
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: validPassword })
    .expect(200);

  // Two more failures trigger 429 on 3rd attempt even with correct password
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: 'wrong-password-1234' })
    .expect(401);
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'ALICE@example.com', password: 'wrong-password-1234' })
    .expect(401);

  const blockedAlice = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: validPassword });
  assert.equal(blockedAlice.status, 429);
  assert.equal(blockedAlice.body.error.code, 'RATE_LIMIT_EXCEEDED');
  assert.ok(Number(blockedAlice.headers['retry-after']) >= 1);

  // Unknown email enforces the same threshold so 429 never reveals account existence
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'unknown@example.com', password: 'wrong-password-1234' })
    .expect(401);
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'unknown@example.com', password: 'wrong-password-1234' })
    .expect(401);
  const blockedUnknown = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'unknown@example.com', password: 'wrong-password-1234' });
  assert.equal(blockedUnknown.status, 429);

  // Rate limit warnings never log emails or passwords
  const logsText = logLines.join('\n');
  assert.equal(logsText.includes('alice@example.com'), false);
  assert.equal(logsText.includes('unknown@example.com'), false);
  assert.equal(logsText.includes('wrong-password-1234'), false);
});

test('Login IP limit ignores spoofed X-Forwarded-For when TRUST_PROXY=false and respects Express validated req.ip', async () => {
  const { app, config } = createRateLimitHarness({ AUTH_LOGIN_IP_MAX: '2' });
  const origin = config.cors.origin;
  const csrf = config.csrf.headerName;

  assert.equal(
    extractTrustedClientIp({ ip: '::ffff:192.0.2.5', headers: { 'x-forwarded-for': '198.51.100.99' } }),
    '192.0.2.5'
  );

  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .set('X-Forwarded-For', '203.0.113.1')
    .send({ email: 'a@example.com', password: 'wrong-password-1234' })
    .expect(401);

  // Different spoofed X-Forwarded-For still hits same 127.0.0.1 IP bucket because trustProxy=false
  await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .set('X-Forwarded-For', '203.0.113.2')
    .send({ email: 'b@example.com', password: 'wrong-password-1234' })
    .expect(401);

  const blockedByIp = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .set('X-Forwarded-For', '203.0.113.3')
    .send({ email: 'c@example.com', password: 'wrong-password-1234' });
  assert.equal(blockedByIp.status, 429);
  assert.equal(blockedByIp.body.error.code, 'RATE_LIMIT_EXCEEDED');
});
