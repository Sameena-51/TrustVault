import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { createRequireAuth } from '../src/middleware/requireAuth.js';
import { createAuthRepository, normalizeEmail, toPublicUser } from '../src/repositories/auth.repository.js';
import { createAuthRouter } from '../src/routes/auth.routes.js';
import { createPasswordService } from '../src/services/password.service.js';
import { createSessionService, hashSessionToken } from '../src/services/session.service.js';
import { AppError } from '../src/utils/appError.js';
import { createLogger } from '../src/utils/logger.js';

function createAuthTestConfig(overrides = {}) {
  return verifyConfig({
    NODE_ENV: 'production',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'https://app.trustvault.example',
    LOG_LEVEL: 'info',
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
    SESSION_COOKIE_NAME: 'tv_sid',
    SESSION_TTL_MS: '3600000',
    COOKIE_SAME_SITE: 'lax',
    COOKIE_SECURE: 'true',
    COOKIE_PATH: '/',
    BCRYPT_COST: '12',
    CSRF_HEADER_NAME: 'x-csrf-protection',
    ...overrides,
  });
}

function createInMemoryAuthHarness({ configOverrides = {}, initialTime = '2026-12-08T12:00:00Z' } = {}) {
  const config = createAuthTestConfig(configOverrides);
  const logLines = [];
  const logger = createLogger({
    level: 'info',
    stream: { write: (chunk) => logLines.push(String(chunk)) },
  });

  const usersByEmail = new Map();
  const usersById = new Map();
  const sessionsByHash = new Map();
  let userSeq = 0;
  let sessionSeq = 0;
  let now = new Date(initialTime);

  const authRepository = {
    async findUserByEmail(email) {
      return usersByEmail.get(normalizeEmail(email)) ?? null;
    },
    async createUser({ email, fullName, passwordHash }) {
      const normalized = normalizeEmail(email);
      if (usersByEmail.has(normalized)) {
        throw new AppError('An account with that email already exists.', {
          statusCode: 409,
          code: 'EMAIL_ALREADY_EXISTS',
        });
      }
      userSeq += 1;
      const row = {
        id: `00000000-0000-4000-8000-${String(userSeq).padStart(12, '0')}`,
        email: normalized,
        full_name: fullName,
        password_hash: passwordHash,
        role: 'user',
        is_active: true,
        created_at: new Date(now),
        updated_at: new Date(now),
      };
      usersByEmail.set(normalized, row);
      usersById.set(row.id, row);
      return toPublicUser(row);
    },
    async createSession({ sessionTokenHash, userId, expiresAt, createdAt }) {
      sessionSeq += 1;
      const sess = {
        id: `10000000-0000-4000-8000-${String(sessionSeq).padStart(12, '0')}`,
        session_token_hash: sessionTokenHash,
        user_id: userId,
        expires_at: expiresAt,
        revoked_at: null,
        created_at: createdAt,
        last_seen_at: createdAt,
      };
      sessionsByHash.set(sessionTokenHash, sess);
      return sess;
    },
    async findActiveSessionByTokenHash(tokenHash, { now: queryNow }) {
      const sess = sessionsByHash.get(tokenHash);
      if (!sess || sess.revoked_at !== null || sess.expires_at <= queryNow) {
        return null;
      }
      const user = usersById.get(sess.user_id);
      if (!user) {
        return null;
      }
      return {
        session_id: sess.id,
        user_id: sess.user_id,
        expires_at: sess.expires_at,
        revoked_at: sess.revoked_at,
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        role: user.role,
        is_active: user.is_active,
        user_created_at: user.created_at,
      };
    },
    async revokeSessionByTokenHash(tokenHash, { revokedAt }) {
      const sess = sessionsByHash.get(tokenHash);
      if (!sess || sess.revoked_at !== null) {
        return null;
      }
      sess.revoked_at = revokedAt;
      return { id: sess.id, user_id: sess.user_id, revoked_at: revokedAt };
    },
  };

  const passwordService = createPasswordService({ bcryptCost: config.auth.bcryptCost });
  const sessionService = createSessionService({
    authRepository,
    sessionTtlMs: config.auth.sessionTtlMs,
    nowFn: () => now,
    logger,
  });

  const authRouter = createAuthRouter({
    config,
    authRepository,
    passwordService,
    sessionService,
  });

  const app = createApp({
    config,
    authRouter,
    checkHealth: async () => ({ healthy: true }),
    logger,
  });

  return {
    app,
    config,
    logger,
    logLines,
    usersByEmail,
    sessionsByHash,
    authRepository,
    passwordService,
    sessionService,
    setNow(nextDate) {
      now = new Date(nextDate);
    },
  };
}

function extractCookieToken(setCookieHeader, cookieName = 'tv_sid') {
  assert.ok(Array.isArray(setCookieHeader) && setCookieHeader.length > 0);
  const target = setCookieHeader.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(target);
  const value = target.slice(`${cookieName}=`.length).split(';')[0];
  return { rawHeader: target, token: decodeURIComponent(value) };
}

test('POST /api/auth/register validates fullName, email, password, duplicate email, role rejection, and omits password hash', async () => {
  const { app, config, usersByEmail } = createInMemoryAuthHarness();
  const origin = config.cors.origin;
  const csrf = config.csrf.headerName;

  const missingFullName = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: 'correct-horse-battery-staple' });
  assert.equal(missingFullName.status, 400);

  const blankFullName = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: '   ', email: 'alice@example.com', password: 'correct-horse-battery-staple' });
  assert.equal(blankFullName.status, 400);

  const longFullName = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'A'.repeat(121), email: 'alice@example.com', password: 'correct-horse-battery-staple' });
  assert.equal(longFullName.status, 400);

  const badEmail = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Alice', email: 'not-an-email', password: 'correct-horse-battery-staple' });
  assert.equal(badEmail.status, 400);

  const badPassword = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Alice', email: 'alice@example.com', password: 'short' });
  assert.equal(badPassword.status, 400);

  const roleSupply = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({
      fullName: 'Alice',
      email: 'alice@example.com',
      password: 'correct-horse-battery-staple',
      role: 'admin',
    });
  assert.equal(roleSupply.status, 400);

  const okRes = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({
      fullName: '  Alice Example  ',
      email: '  Alice@Example.COM  ',
      password: 'correct-horse-battery-staple',
    });
  assert.equal(okRes.status, 201);
  assert.equal(okRes.headers['set-cookie'], undefined);
  assert.equal(okRes.body.user.email, 'alice@example.com');
  assert.equal(okRes.body.user.fullName, 'Alice Example');
  assert.equal(okRes.body.user.role, 'user');
  assert.equal(okRes.body.user.password_hash, undefined);
  assert.equal(okRes.body.user.passwordHash, undefined);
  assert.equal(usersByEmail.has('alice@example.com'), true);

  const dupRes = await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({
      fullName: 'Alice Clone',
      email: 'ALICE@example.com',
      password: 'correct-horse-battery-staple',
    });
  assert.equal(dupRes.status, 409);
  assert.equal(dupRes.body.error.code, 'EMAIL_ALREADY_EXISTS');
});

test('Login, cookie flags, /api/auth/me, inactive/unknown generic errors, expiry, and logout revocation behave securely', async () => {
  const harness = createInMemoryAuthHarness();
  const { app, config, usersByEmail, sessionsByHash, logLines } = harness;
  const origin = config.cors.origin;
  const csrf = config.csrf.headerName;
  const validPassword = 'correct-horse-battery-staple';

  await request(app)
    .post('/api/auth/register')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ fullName: 'Alice Example', email: 'alice@example.com', password: validPassword });

  // Generic identical failures for unknown email vs wrong password vs inactive account
  const unknownRes = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'nobody@example.com', password: validPassword });
  const wrongPwRes = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: 'wrong-password-123456' });

  usersByEmail.get('alice@example.com').is_active = false;
  const inactiveRes = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'alice@example.com', password: validPassword });
  usersByEmail.get('alice@example.com').is_active = true;

  assert.equal(unknownRes.status, 401);
  assert.equal(wrongPwRes.status, 401);
  assert.equal(inactiveRes.status, 401);
  assert.equal(unknownRes.body.error.code, 'INVALID_CREDENTIALS');
  assert.equal(wrongPwRes.body.error.code, 'INVALID_CREDENTIALS');
  assert.equal(inactiveRes.body.error.code, 'INVALID_CREDENTIALS');
  assert.equal(unknownRes.body.error.message, wrongPwRes.body.error.message);
  assert.equal(unknownRes.body.error.message, inactiveRes.body.error.message);

  // Successful login
  const loginRes = await request(app)
    .post('/api/auth/login')
    .set('Origin', origin)
    .set(csrf, '1')
    .send({ email: 'ALICE@Example.com', password: validPassword });

  assert.equal(loginRes.status, 200);
  assert.equal(loginRes.body.user.email, 'alice@example.com');
  assert.equal(loginRes.body.user.password_hash, undefined);
  assert.equal(loginRes.body.token, undefined);

  const { rawHeader, token } = extractCookieToken(loginRes.headers['set-cookie'], 'tv_sid');
  assert.match(rawHeader, /HttpOnly/i);
  assert.match(rawHeader, /Secure/i);
  assert.match(rawHeader, /SameSite=Lax/i);
  assert.match(rawHeader, /Path=\//i);
  assert.equal(JSON.stringify(loginRes.body).includes(token), false);

  const tokenHash = hashSessionToken(token);
  assert.equal(sessionsByHash.has(tokenHash), true);
  assert.equal(sessionsByHash.has(token), false);

  // Authenticated GET /api/auth/me succeeds
  const meRes = await request(app)
    .get('/api/auth/me')
    .set('Cookie', `tv_sid=${token}`);
  assert.equal(meRes.status, 200);
  assert.equal(meRes.body.user.email, 'alice@example.com');
  assert.equal(meRes.body.user.password_hash, undefined);

  // Client-supplied user ID header cannot forge authentication without valid session
  const unauthSpoof = await request(app)
    .get('/api/auth/me')
    .set('X-User-Id', meRes.body.user.id);
  assert.equal(unauthSpoof.status, 401);

  // Duplicate session cookies rejected cleanly
  const dupCookieRes = await request(app)
    .get('/api/auth/me')
    .set('Cookie', `tv_sid=${token}; tv_sid=${token}`);
  assert.equal(dupCookieRes.status, 401);

  // Malformed cookies rejected cleanly
  const malformedCookieRes = await request(app)
    .get('/api/auth/me')
    .set('Cookie', 'tv_sid=%E0%A4%A');
  assert.equal(malformedCookieRes.status, 401);

  // Expired session rejected
  harness.setNow('2026-12-08T13:30:00Z');
  const expiredRes = await request(app)
    .get('/api/auth/me')
    .set('Cookie', `tv_sid=${token}`);
  assert.equal(expiredRes.status, 401);

  // Restore time inside TTL, then revoke via logout
  harness.setNow('2026-12-08T12:15:00Z');
  const logoutRes = await request(app)
    .post('/api/auth/logout')
    .set('Origin', origin)
    .set(csrf, '1')
    .set('Cookie', `tv_sid=${token}`);
  assert.equal(logoutRes.status, 200);
  assert.deepEqual(logoutRes.body, { loggedOut: true });

  const clearedCookie = logoutRes.headers['set-cookie'][0];
  assert.match(clearedCookie, /^tv_sid=;/);
  assert.match(clearedCookie, /HttpOnly/i);
  assert.match(clearedCookie, /Secure/i);
  assert.match(clearedCookie, /SameSite=Lax/i);
  assert.match(clearedCookie, /Path=\//i);

  // Reusing revoked session fails (both /me and repeated /logout)
  const afterLogoutMe = await request(app)
    .get('/api/auth/me')
    .set('Cookie', `tv_sid=${token}`);
  assert.equal(afterLogoutMe.status, 401);

  const repeatedLogout = await request(app)
    .post('/api/auth/logout')
    .set('Origin', origin)
    .set(csrf, '1')
    .set('Cookie', `tv_sid=${token}`);
  assert.equal(repeatedLogout.status, 401);

  // Verify neither password nor session token nor token hash appeared in logs
  const combinedLogs = logLines.join('\n');
  assert.equal(combinedLogs.includes(validPassword), false);
  assert.equal(combinedLogs.includes(token), false);
  assert.equal(combinedLogs.includes(tokenHash), false);
});

test('requireAuth forwards unexpected database errors cleanly to centralized error handler', async () => {
  const config = createAuthTestConfig();
  const brokenSessionService = {
    async validateSessionToken() {
      throw new AppError('Authentication service temporarily unavailable.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    },
  };

  const requireAuth = createRequireAuth({
    sessionService: brokenSessionService,
    cookieName: config.auth.cookieName,
  });

  const app = createApp({
    config,
    checkHealth: async () => ({ healthy: true }),
    registerTestRoutes(expressApp) {
      expressApp.get('/test-protected', requireAuth, (_req, res) => res.json({ ok: true }));
    },
  });

  const res = await request(app)
    .get('/test-protected')
    .set('Cookie', `tv_sid=${'a'.repeat(64)}`);

  assert.equal(res.status, 500);
  assert.equal(res.body.error.code, 'DATABASE_ERROR');
});

test('Login forwards sanitized IP and truncated User-Agent, uses configured bcrypt cost dummy hash, and surfaces logout DB errors safely', async () => {
  const capturedSessions = [];
  const verifiedDummyHashes = [];
  let forceLogoutError = false;
  const config = createAuthTestConfig({ BCRYPT_COST: '13' });

  const passwordService = createPasswordService({ bcryptCost: 13 });
  const originalVerify = passwordService.verifyPassword;
  const instrumentedPasswordService = {
    ...passwordService,
    async verifyPassword(raw, hash) {
      verifiedDummyHashes.push(hash);
      return originalVerify(raw, hash);
    },
  };

  const storedHash = await passwordService.hashPassword('correct-horse-battery-staple');
  const users = new Map([
    [
      'alice@example.com',
      {
        id: '00000000-0000-4000-8000-000000000001',
        email: 'alice@example.com',
        full_name: 'Alice Example',
        password_hash: storedHash,
        role: 'user',
        is_active: true,
        created_at: new Date('2026-12-08T09:00:00Z'),
      },
    ],
  ]);

  const activeByHash = new Map();
  const repo = {
    async findUserByEmail(email) {
      return users.get(normalizeEmail(email)) ?? null;
    },
    async createUser() {
      throw new Error('unused');
    },
    async createSession(record) {
      capturedSessions.push(record);
      const sess = {
        id: 'sess-meta-1',
        user_id: record.userId,
        expires_at: record.expiresAt,
        revoked_at: null,
        created_at: record.createdAt,
      };
      activeByHash.set(record.sessionTokenHash, sess);
      return sess;
    },
    async findActiveSessionByTokenHash(tokenHash) {
      const sess = activeByHash.get(tokenHash);
      if (!sess || sess.revoked_at) {
        return null;
      }
      const user = users.get('alice@example.com');
      return {
        session_id: sess.id,
        user_id: user.id,
        expires_at: sess.expires_at,
        revoked_at: null,
        id: user.id,
        email: user.email,
        full_name: user.full_name,
        role: user.role,
        is_active: user.is_active,
        user_created_at: user.created_at,
      };
    },
    async revokeSessionByTokenHash() {
      if (forceLogoutError) {
        throw new AppError('Unable to revoke session.', { statusCode: 500, code: 'DATABASE_ERROR' });
      }
      return { id: 'sess-meta-1', user_id: '00000000-0000-4000-8000-000000000001', revoked_at: new Date() };
    },
  };

  const sessionService = createSessionService({ authRepository: repo, sessionTtlMs: 3600000 });
  const app = createApp({
    config,
    authRouter: createAuthRouter({
      config,
      authRepository: repo,
      passwordService: instrumentedPasswordService,
      sessionService,
    }),
    checkHealth: async () => ({ healthy: true }),
  });

  // Unknown user triggers dummy comparison matching configured bcryptCost=13
  await request(app)
    .post('/api/auth/login')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .send({ email: 'missing@example.com', password: 'wrong-password-12345' })
    .expect(401);
  assert.equal(verifiedDummyHashes[0].startsWith('$2b$13$'), true);

  // Login forwards IPv4/IPv6 client IP and truncates oversized User-Agent cleanly to 512 chars
  const longUa = 'U'.repeat(650);
  const okLogin = await request(app)
    .post('/api/auth/login')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .set('User-Agent', longUa)
    .send({ email: 'alice@example.com', password: 'correct-horse-battery-staple' });

  assert.equal(okLogin.status, 200);
  assert.equal(capturedSessions.length, 1);
  assert.ok(capturedSessions[0].ipAddress === '127.0.0.1' || capturedSessions[0].ipAddress === '::ffff:127.0.0.1' || capturedSessions[0].ipAddress === '::1');
  assert.equal(capturedSessions[0].userAgent.length, 512);

  // Logout DB error propagates safely through centralized error handler
  const { token } = extractCookieToken(okLogin.headers['set-cookie'], config.auth.cookieName);
  forceLogoutError = true;
  const logoutErrRes = await request(app)
    .post('/api/auth/logout')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .set('Cookie', `${config.auth.cookieName}=${token}`);
  assert.equal(logoutErrRes.status, 500);
  assert.equal(logoutErrRes.body.error.code, 'DATABASE_ERROR');
});

test('createApp wires /api/auth automatically when pool is supplied directly', async () => {
  const config = createAuthTestConfig();
  const usersByEmail = new Map();
  const sessionsByHash = new Map();

  const fakePool = {
    async query(sql, params) {
      if (sql.includes('INSERT INTO public.users')) {
        const row = {
          id: '00000000-0000-4000-8000-000000000099',
          email: params[0],
          full_name: params[1],
          password_hash: params[2],
          role: 'user',
          is_active: true,
          created_at: new Date('2026-12-08T12:00:00Z'),
          updated_at: new Date('2026-12-08T12:00:00Z'),
        };
        usersByEmail.set(row.email, row);
        return { rows: [row] };
      }
      if (sql.includes('FROM public.users')) {
        const row = usersByEmail.get(params[0]);
        return { rows: row ? [row] : [] };
      }
      if (sql.includes('INSERT INTO public.sessions')) {
        const sess = {
          id: '10000000-0000-4000-8000-000000000099',
          session_token_hash: params[0],
          user_id: params[1],
          expires_at: params[5],
          revoked_at: null,
          created_at: params[6],
          last_seen_at: params[6],
        };
        sessionsByHash.set(sess.session_token_hash, sess);
        return { rows: [sess] };
      }
      if (sql.includes('FROM public.sessions s')) {
        const sess = sessionsByHash.get(params[0]);
        if (!sess || sess.revoked_at !== null) {
          return { rows: [] };
        }
        const user = usersByEmail.get('auto@example.com');
        return {
          rows: [
            {
              session_id: sess.id,
              user_id: user.id,
              expires_at: sess.expires_at,
              revoked_at: null,
              id: user.id,
              email: user.email,
              full_name: user.full_name,
              role: user.role,
              is_active: user.is_active,
              user_created_at: user.created_at,
            },
          ],
        };
      }
      return { rows: [] };
    },
  };

  const app = createApp({
    config,
    pool: fakePool,
    checkHealth: async () => ({ healthy: true }),
  });

  const reg = await request(app)
    .post('/api/auth/register')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .send({
      fullName: 'Auto Wired',
      email: 'auto@example.com',
      password: 'correct-horse-battery-staple',
    });
  assert.equal(reg.status, 201);

  const login = await request(app)
    .post('/api/auth/login')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .send({
      email: 'auto@example.com',
      password: 'correct-horse-battery-staple',
    });
  assert.equal(login.status, 200);

  const { token } = extractCookieToken(login.headers['set-cookie'], config.auth.cookieName);
  const me = await request(app).get('/api/auth/me').set('Cookie', `${config.auth.cookieName}=${token}`);
  assert.equal(me.status, 200);
  assert.equal(me.body.user.email, 'auto@example.com');
});
