import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { createCsrfProtection } from '../src/middleware/csrfProtection.js';
import { createAuthRouter } from '../src/routes/auth.routes.js';
import { createPasswordService } from '../src/services/password.service.js';
import { createSessionService } from '../src/services/session.service.js';

function createCsrfTestConfig() {
  return verifyConfig({
    NODE_ENV: 'development',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'http://localhost:5173',
    LOG_LEVEL: 'error',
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
  });
}

test('createCsrfProtection rejects wildcard config and allows safe methods without mutating state', () => {
  assert.throws(
    () => createCsrfProtection({ allowedOrigin: '*', csrfHeaderName: 'x-csrf-protection' }),
    /non-wildcard/
  );

  const config = createCsrfTestConfig();
  const app = createApp({
    config,
    checkHealth: async () => ({ healthy: true }),
    registerTestRoutes(expressApp) {
      const csrf = createCsrfProtection({
        allowedOrigin: config.cors.origin,
        csrfHeaderName: config.csrf.headerName,
      });
      expressApp.get('/csrf-get-check', csrf, (_req, res) => res.json({ ok: true }));
    },
  });

  return request(app)
    .get('/csrf-get-check')
    .expect(200)
    .then((res) => {
      assert.deepEqual(res.body, { ok: true });
    });
});

test('State-changing auth routes enforce exact Origin and custom CSRF header on all mutation paths', async () => {
  const config = createCsrfTestConfig();
  let createUserCalled = 0;

  const fakeRepo = {
    async findUserByEmail() {
      return null;
    },
    async createUser() {
      createUserCalled += 1;
      return { id: 'u1', email: 'a@b.com', fullName: 'A', role: 'user', isActive: true, createdAt: new Date() };
    },
    async createSession() {
      throw new Error('should not reach createSession');
    },
    async findActiveSessionByTokenHash() {
      return null;
    },
    async revokeSessionByTokenHash() {
      return null;
    },
  };

  const authRouter = createAuthRouter({
    config,
    authRepository: fakeRepo,
    passwordService: createPasswordService({ bcryptCost: 12 }),
    sessionService: createSessionService({ authRepository: fakeRepo, sessionTtlMs: 3600000 }),
  });

  const app = createApp({
    config,
    authRouter,
    checkHealth: async () => ({ healthy: true }),
  });

  const payload = {
    fullName: 'Alice Example',
    email: 'alice@example.com',
    password: 'correct-horse-battery-staple',
  };

  // Missing Origin header rejected (prevents missing-Origin bypass on browser mutations)
  const missingOrigin = await request(app)
    .post('/api/auth/register')
    .set(config.csrf.headerName, '1')
    .send(payload);
  assert.equal(missingOrigin.status, 403);
  assert.equal(missingOrigin.body.error.code, 'CSRF_VALIDATION_FAILED');

  // Missing custom CSRF header rejected even when Origin is exact
  const missingCsrfHeader = await request(app)
    .post('/api/auth/login')
    .set('Origin', config.cors.origin)
    .send({ email: payload.email, password: payload.password });
  assert.equal(missingCsrfHeader.status, 403);
  assert.equal(missingCsrfHeader.body.error.code, 'CSRF_VALIDATION_FAILED');

  // Malformed Origin rejected
  const malformedOrigin = await request(app)
    .post('/api/auth/logout')
    .set('Origin', 'not a valid origin url')
    .set(config.csrf.headerName, '1');
  assert.equal(malformedOrigin.status, 403);

  // Wildcard / unexpected Origin rejected (CORS rejects with 403 CORS_ORIGIN_DENIED before CSRF too)
  const untrustedOrigin = await request(app)
    .post('/api/auth/register')
    .set('Origin', 'https://attacker.example')
    .set(config.csrf.headerName, '1')
    .send(payload);
  assert.equal(untrustedOrigin.status, 403);

  const wildcardOrigin = await request(app)
    .post('/api/auth/register')
    .set('Origin', '*')
    .set(config.csrf.headerName, '1')
    .send(payload);
  assert.equal(wildcardOrigin.status, 403);

  assert.equal(createUserCalled, 0);

  // Preflight exposes configured CSRF header cleanly
  const preflight = await request(app)
    .options('/api/auth/login')
    .set('Origin', config.cors.origin)
    .set('Access-Control-Request-Method', 'POST')
    .set('Access-Control-Request-Headers', `content-type, ${config.csrf.headerName}`);
  assert.equal(preflight.status, 204);
  assert.match(preflight.headers['access-control-allow-headers'], new RegExp(config.csrf.headerName, 'i'));

  // Exact Origin + custom CSRF header succeeds
  const validRegister = await request(app)
    .post('/api/auth/register')
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .send(payload);
  assert.equal(validRegister.status, 201);
  assert.equal(createUserCalled, 1);
});
