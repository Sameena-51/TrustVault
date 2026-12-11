import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs/promises';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { Readable } from 'node:stream';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { normalizeEmail } from '../src/repositories/auth.repository.js';
import { createAuthRouter } from '../src/routes/auth.routes.js';
import { createDocumentsRouter } from '../src/routes/documents.routes.js';
import { createPasswordService } from '../src/services/password.service.js';
import { createSessionService } from '../src/services/session.service.js';
import { createStorageService } from '../src/services/storage.service.js';
import { startServer } from '../src/server.js';
import { AppError } from '../src/utils/appError.js';
import { createLogger } from '../src/utils/logger.js';

function createTestConfig(overrides = {}) {
  return verifyConfig({
    NODE_ENV: 'production',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'http://localhost:5173',
    LOG_LEVEL: 'info',
    TRUST_PROXY: 'false',
    PGHOST: 'db.internal.local',
    PGPORT: '5432',
    PGDATABASE: 'trustvault_db',
    PGUSER: 'trustvault_app',
    PGPASSWORD: 'fixture-only-non-secret-value',
    DB_SSL: 'false',
    DB_POOL_MAX: '10',
    DB_IDLE_TIMEOUT_MS: '30000',
    DB_CONNECTION_TIMEOUT_MS: '5000',
    DB_STATEMENT_TIMEOUT_MS: '10000',
    ...overrides,
  });
}

function createCaptureStream() {
  const lines = [];
  return {
    lines,
    write(chunk) {
      lines.push(String(chunk));
    },
  };
}

test('GET /api/health returns 200 and expected payload when database check succeeds', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });

  const res = await request(app).get('/api/health');

  assert.equal(res.status, 200);
  assert.equal(res.body.status, 'ok');
  assert.equal(res.body.service, 'trustvault-api');
  assert.equal(res.body.database, 'up');
  assert.equal(Number.isNaN(Date.parse(res.body.timestamp)), false);
});

test('GET /api/health returns 503 degraded without leaking database host, user, SQL, or credentials', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => {
      const err = new Error(
        'connect ECONNREFUSED postgres://trustvault_app:secret@db.internal.local:5432/trustvault_db'
      );
      err.code = 'ECONNREFUSED';
      throw err;
    },
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });

  const res = await request(app).get('/api/health');
  const rawBody = JSON.stringify(res.body);

  assert.equal(res.status, 503);
  assert.deepEqual(Object.keys(res.body).sort(), ['database', 'service', 'status', 'timestamp']);
  assert.equal(res.body.status, 'degraded');
  assert.equal(res.body.service, 'trustvault-api');
  assert.equal(res.body.database, 'down');
  assert.equal(rawBody.includes('db.internal.local'), false);
  assert.equal(rawBody.includes('trustvault_app'), false);
  assert.equal(rawBody.includes('ECONNREFUSED'), false);
  assert.equal(rawBody.includes('SELECT'), false);
  assert.equal(rawBody.includes('secret'), false);
});

test('Helmet headers are set and X-Powered-By is removed', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
  });

  const res = await request(app).get('/api/health');

  assert.equal(res.headers['x-powered-by'], undefined);
  assert.equal(res.headers['x-content-type-options'], 'nosniff');
  assert.equal(res.headers['x-frame-options'], 'SAMEORIGIN');
  assert.equal(res.headers['cross-origin-resource-policy'], 'cross-origin');
  assert.ok(res.headers['referrer-policy']);
});

test('CORS allows configured FRONTEND_ORIGIN, supports preflight, permits no-Origin calls, and denies unknown origins', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });

  const allowedRes = await request(app)
    .get('/api/health')
    .set('Origin', 'http://localhost:5173');
  assert.equal(allowedRes.status, 200);
  assert.equal(allowedRes.headers['access-control-allow-origin'], 'http://localhost:5173');
  assert.equal(allowedRes.headers['access-control-allow-credentials'], 'true');
  assert.equal(allowedRes.headers['access-control-expose-headers'], 'Content-Disposition,Retry-After');

  const preflightRes = await request(app)
    .options('/api/health')
    .set('Origin', 'http://localhost:5173')
    .set('Access-Control-Request-Method', 'GET');
  assert.equal(preflightRes.status, 204);
  assert.equal(preflightRes.headers['access-control-allow-origin'], 'http://localhost:5173');

  const noOriginRes = await request(app).get('/api/health');
  assert.equal(noOriginRes.status, 200);

  const deniedRes = await request(app)
    .get('/api/health')
    .set('Origin', 'https://untrusted.example');
  assert.equal(deniedRes.status, 403);
  assert.equal(deniedRes.headers['access-control-allow-origin'], undefined);
  assert.equal(deniedRes.body.error.code, 'CORS_ORIGIN_DENIED');

  // Verify HTTPS deployment origin preserves CORS allow-origin/credentials even on 503 degraded health
  const prodApp = createApp({
    config: createTestConfig({
      FRONTEND_ORIGIN: 'https://trust-dgsh.vercel.app',
      COOKIE_SAME_SITE: 'none',
      COOKIE_SECURE: 'true',
      TRUST_PROXY: '1',
    }),
    checkHealth: async () => ({ healthy: false }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });
  const degradedCorsRes = await request(prodApp)
    .get('/api/health')
    .set('Origin', 'https://trust-dgsh.vercel.app');
  assert.equal(degradedCorsRes.status, 503);
  assert.equal(degradedCorsRes.headers['access-control-allow-origin'], 'https://trust-dgsh.vercel.app');
  assert.equal(degradedCorsRes.headers['access-control-allow-credentials'], 'true');
  assert.equal(degradedCorsRes.headers['cross-origin-resource-policy'], 'cross-origin');
});

test('Request ID middleware preserves safe IDs, replaces unsafe IDs, and redacts query strings and headers from logs', async () => {
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'info', stream });
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger,
  });

  const validRes = await request(app)
    .get('/api/health?token=topsecretqueryvalue')
    .set('X-Request-Id', 'req-valid_01')
    .set('Authorization', 'Bearer super-secret-auth')
    .set('Cookie', 'tv_sid=secret-cookie');

  assert.equal(validRes.headers['x-request-id'], 'req-valid_01');

  const invalidIdRes = await request(app)
    .get('/api/health')
    .set('X-Request-Id', 'bad id with spaces / <script>');
  assert.match(
    invalidIdRes.headers['x-request-id'],
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i
  );

  const combinedLogs = stream.lines.join('\n');
  assert.equal(combinedLogs.includes('topsecretqueryvalue'), false);
  assert.equal(combinedLogs.includes('super-secret-auth'), false);
  assert.equal(combinedLogs.includes('secret-cookie'), false);

  const firstLog = JSON.parse(stream.lines[0]);
  assert.equal(firstLog.meta.requestId, 'req-valid_01');
  assert.equal(firstLog.meta.path, '/api/health');
  assert.equal(firstLog.meta.statusCode, 200);
});

test('Importing createApp and constructing app opens zero listeners and zero DB connections', async () => {
  let checkHealthCalled = false;
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => {
      checkHealthCalled = true;
      return { healthy: true };
    },
  });

  assert.equal(typeof app, 'function');
  assert.equal(checkHealthCalled, false);
});

test('startServer closes server before closeIdleConnections and deduplicates repeated shutdown signals cleanly', async () => {
  const config = createTestConfig({ PORT: '4123' });
  const stream = createCaptureStream();
  const signalListeners = new Map();
  const callOrder = [];
  let serverCloseCount = 0;
  let idleClosedCount = 0;
  let poolEndCount = 0;

  const fakeServer = {
    address: () => ({ port: 4123 }),
    once() {},
    closeIdleConnections() {
      idleClosedCount += 1;
      callOrder.push('closeIdleConnections');
    },
    close(cb) {
      serverCloseCount += 1;
      callOrder.push('close');
      cb();
    },
  };

  const fakePool = {
    async end() {
      poolEndCount += 1;
    },
  };

  const fakeProcess = {
    exitCode: undefined,
    on(sig, handler) {
      signalListeners.set(sig, handler);
    },
  };

  const handle = await startServer({
    loadConfigFn: () => config,
    createPoolFn: () => fakePool,
    createAppFn: () => ({
      listen(_port, _host, onListen) {
        queueMicrotask(onListen);
        return fakeServer;
      },
    }),
    closePoolFn: async (p) => p.end(),
    loggerFactory: () => createLogger({ level: 'info', stream }),
    processObj: fakeProcess,
  });

  assert.equal(signalListeners.has('SIGINT'), true);
  assert.equal(signalListeners.has('SIGTERM'), true);

  signalListeners.get('SIGTERM')();
  signalListeners.get('SIGINT')();
  await handle.shutdown('SIGINT');
  await new Promise((resolve) => setImmediate(resolve));

  assert.deepEqual(callOrder, ['close', 'closeIdleConnections']);
  assert.equal(idleClosedCount, 1);
  assert.equal(serverCloseCount, 1);
  assert.equal(poolEndCount, 1);
  assert.equal(fakeProcess.exitCode, 0);
  assert.equal(stream.lines.join('\n').includes(config.db.password), false);
});

test('startServer cleans up database pool and rejects when HTTP server listen emits error', async () => {
  const config = createTestConfig({ PORT: '4123' });
  const listenErr = new Error('listen EADDRINUSE: address already in use');
  listenErr.code = 'EADDRINUSE';
  let poolEndCount = 0;

  const fakePool = {
    async end() {
      poolEndCount += 1;
    },
  };

  const fakeServer = {
    once(event, handler) {
      if (event === 'error') {
        queueMicrotask(() => handler(listenErr));
      }
    },
  };

  await assert.rejects(
    () =>
      startServer({
        loadConfigFn: () => config,
        createPoolFn: () => fakePool,
        createAppFn: () => ({
          listen() {
            return fakeServer;
          },
        }),
        closePoolFn: async (p) => p.end(),
        registerSignalHandlers: false,
        loggerFactory: () => createLogger({ level: 'error', stream: createCaptureStream() }),
      }),
    (err) => err === listenErr
  );

  assert.equal(poolEndCount, 1);
});

test('startServer signal listener sets exitCode=1 if shutdown fails', async () => {
  const config = createTestConfig({ PORT: '4124' });
  const signalListeners = new Map();
  const fakeProcess = {
    exitCode: undefined,
    on(sig, handler) {
      signalListeners.set(sig, handler);
    },
  };

  const fakeServer = {
    address: () => ({ port: 4124 }),
    once() {},
    closeIdleConnections() {},
    close(cb) {
      cb(new Error('close failure'));
    },
  };

  await startServer({
    loadConfigFn: () => config,
    createPoolFn: () => ({ async end() {} }),
    createAppFn: () => ({
      listen(_port, _host, onListen) {
        queueMicrotask(onListen);
        return fakeServer;
      },
    }),
    closePoolFn: async () => {},
    loggerFactory: () => createLogger({ level: 'error', stream: createCaptureStream() }),
    processObj: fakeProcess,
  });

  signalListeners.get('SIGINT')();
  await new Promise((resolve) => setImmediate(resolve));
  assert.equal(fakeProcess.exitCode, 1);
});

test('Same-origin reverse proxy forwards Origin, CSRF, cookies, Set-Cookie, multipart uploads, binary downloads, and JSON errors cleanly', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-proxy-test-'));
  const privateDir = path.join(tempRoot, 'private');
  await fs.mkdir(privateDir, { recursive: true });

  const config = createTestConfig({
    FRONTEND_ORIGIN: 'https://trust-dgsh.vercel.app',
    COOKIE_SAME_SITE: 'lax',
    COOKIE_SECURE: 'true',
    COOKIE_PATH: '/',
    BCRYPT_COST: '12',
    PRIVATE_STORAGE_DIR: privateDir,
  });

  const passwordService = createPasswordService({ bcryptCost: 12 });
  const alicePasswordHash = await passwordService.hashPassword('ValidProxyPassword!234');
  const usersByEmail = new Map([
    [
      'alice@example.com',
      {
        id: '11111111-1111-4111-8111-111111111111',
        email: 'alice@example.com',
        full_name: 'Alice Owner',
        password_hash: alicePasswordHash,
        role: 'user',
        is_active: true,
        created_at: new Date('2026-12-10T00:00:00.000Z'),
      },
    ],
  ]);
  const usersById = new Map([[ '11111111-1111-4111-8111-111111111111', usersByEmail.get('alice@example.com') ]]);
  const sessionsByHash = new Map();
  const docsById = new Map();

  const authRepository = {
    async findUserByEmail(email) {
      return usersByEmail.get(normalizeEmail(email)) ?? null;
    },
    async createSession({ sessionTokenHash, userId, expiresAt, createdAt }) {
      const sess = {
        id: '22222222-2222-4222-8222-222222222222',
        session_token_hash: sessionTokenHash,
        user_id: userId,
        expires_at: expiresAt,
        revoked_at: null,
        created_at: createdAt,
      };
      sessionsByHash.set(sessionTokenHash, sess);
      return sess;
    },
    async findActiveSessionByTokenHash(tokenHash, { now }) {
      const sess = sessionsByHash.get(tokenHash);
      if (!sess || sess.revoked_at !== null || sess.expires_at <= now) {
        return null;
      }
      const user = usersById.get(sess.user_id);
      return {
        session_id: sess.id,
        user_id: user.id,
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
      return { id: sess.id, user_id: sess.user_id, revoked_at: sess.revoked_at };
    },
  };

  const sessionService = createSessionService({
    authRepository,
    sessionTtlMs: config.auth.sessionTtlMs,
  });
  const storageService = createStorageService({
    driver: 'local',
    privateDir,
    maxDocumentSizeBytes: config.storage.maxDocumentSizeBytes,
  });

  const documentService = {
    async uploadDocument({ actor, metadata, file }) {
      const buf = await fs.readFile(file.stagedFilePath);
      await fs.rm(file.stagedFilePath, { force: true });
      const docId = '33333333-3333-4333-8333-333333333333';
      const record = {
        id: docId,
        ownerId: actor.id,
        title: metadata?.title || file.originalFilename,
        originalFilename: file.originalFilename,
        mimeType: file.declaredMimeType,
        sizeBytes: buf.length,
        content: buf,
      };
      docsById.set(docId, record);
      return {
        document: {
          id: record.id,
          title: record.title,
          originalFilename: record.originalFilename,
          mimeType: record.mimeType,
          sizeBytes: record.sizeBytes,
        },
      };
    },
  };

  const documentContentService = {
    async openAuthorizedDocumentContent({ actor, documentId }) {
      const doc = docsById.get(documentId);
      if (!doc || doc.ownerId !== actor.id) {
        throw new AppError('Access denied.', { statusCode: 403, code: 'ACCESS_DENIED' });
      }
      return {
        stream: Readable.from([doc.content]),
        headers: {
          'Content-Type': doc.mimeType,
          'Content-Length': String(doc.content.length),
          'Content-Disposition': `attachment; filename="${doc.originalFilename}"`,
          'Cache-Control': 'no-store',
        },
      };
    },
  };

  const fakePool = {
    async connect() {
      return {
        async query() {
          return { rows: [] };
        },
        release() {},
      };
    },
  };

  const app = createApp({
    config,
    authRouter: createAuthRouter({
      config,
      authRepository,
      passwordService,
      sessionService,
      pool: fakePool,
    }),
    documentsRouter: createDocumentsRouter({
      config,
      sessionService,
      documentService,
      documentContentService,
      storageService,
    }),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });

  const backendServer = await new Promise((resolve) => {
    const srv = http.createServer(app);
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const backendPort = backendServer.address().port;

  // Ephemeral reverse proxy simulating Vercel /api/:path* rewrite forwarding headers, body, and Set-Cookie
  const proxyServer = await new Promise((resolve) => {
    const srv = http.createServer((clientReq, clientRes) => {
      if (!clientReq.url?.startsWith('/api/')) {
        clientRes.statusCode = 404;
        clientRes.end('SPA fallback not under test');
        return;
      }
      const forwardHeaders = { ...clientReq.headers, host: `127.0.0.1:${backendPort}` };
      const upstreamReq = http.request(
        {
          hostname: '127.0.0.1',
          port: backendPort,
          path: clientReq.url,
          method: clientReq.method,
          headers: forwardHeaders,
        },
        (upstreamRes) => {
          clientRes.writeHead(upstreamRes.statusCode, upstreamRes.headers);
          upstreamRes.pipe(clientRes);
        }
      );
      clientReq.pipe(upstreamReq);
    });
    srv.listen(0, '127.0.0.1', () => resolve(srv));
  });
  const proxyBaseUrl = `http://127.0.0.1:${proxyServer.address().port}`;
  const vercelOrigin = 'https://trust-dgsh.vercel.app';

  try {
    // 1. Login via proxy forwards Origin & CSRF header and returns SameSite=Lax; Secure; HttpOnly host-only Set-Cookie
    const loginRes = await fetch(`${proxyBaseUrl}/api/auth/login`, {
      method: 'POST',
      headers: {
        Origin: vercelOrigin,
        'Content-Type': 'application/json',
        'x-csrf-protection': '1',
      },
      body: JSON.stringify({
        email: 'alice@example.com',
        password: 'ValidProxyPassword!234',
      }),
    });
    assert.equal(loginRes.status, 200);
    const setCookies = loginRes.headers.getSetCookie?.() ?? [];
    assert.equal(setCookies.length, 1);
    const cookieHeader = setCookies[0];
    assert.match(cookieHeader, /^tv_sid=[a-f0-9]{64};/i);
    assert.match(cookieHeader, /\bHttpOnly\b/i);
    assert.match(cookieHeader, /\bSecure\b/i);
    assert.match(cookieHeader, /\bSameSite=Lax\b/i);
    assert.match(cookieHeader, /\bPath=\//i);
    assert.equal(/\bDomain=/i.test(cookieHeader), false);

    const cookiePair = cookieHeader.split(';')[0];

    // 2. Authenticated /api/auth/me through proxy with forwarded Cookie succeeds
    const meOkRes = await fetch(`${proxyBaseUrl}/api/auth/me`, {
      method: 'GET',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
      },
    });
    assert.equal(meOkRes.status, 200);
    const meJson = await meOkRes.json();
    assert.equal(meJson.user.email, 'alice@example.com');

    // 3. Unauthenticated /api/auth/me through proxy returns clean JSON 401 AUTH_REQUIRED
    const meMissingRes = await fetch(`${proxyBaseUrl}/api/auth/me`, {
      method: 'GET',
      headers: { Origin: vercelOrigin },
    });
    assert.equal(meMissingRes.status, 401);
    const meErrJson = await meMissingRes.json();
    assert.equal(meErrJson.error.code, 'AUTH_REQUIRED');

    // 4. Mutation without CSRF header through proxy returns 403 CSRF_VALIDATION_FAILED
    const noCsrfForm = new FormData();
    noCsrfForm.append('title', 'No CSRF');
    noCsrfForm.append('file', new Blob(['hello'], { type: 'text/plain' }), 'hello.txt');
    const noCsrfRes = await fetch(`${proxyBaseUrl}/api/documents`, {
      method: 'POST',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
      },
      body: noCsrfForm,
    });
    assert.equal(noCsrfRes.status, 403);
    assert.equal((await noCsrfRes.json()).error.code, 'CSRF_VALIDATION_FAILED');

    // 5. Wrong Origin through proxy returns 403 CORS_ORIGIN_DENIED
    const badOriginRes = await fetch(`${proxyBaseUrl}/api/documents`, {
      method: 'POST',
      headers: {
        Origin: 'https://evil.example',
        Cookie: cookiePair,
        'x-csrf-protection': '1',
      },
      body: new FormData(),
    });
    assert.equal(badOriginRes.status, 403);
    assert.equal((await badOriginRes.json()).error.code, 'CORS_ORIGIN_DENIED');

    // 6. Multipart upload through proxy with Origin + x-csrf-protection + Cookie succeeds
    const uploadForm = new FormData();
    uploadForm.append('title', 'Proxy Note');
    uploadForm.append('file', new Blob(['TrustVault same-origin proxy body'], { type: 'text/plain' }), 'note.txt');
    const uploadRes = await fetch(`${proxyBaseUrl}/api/documents`, {
      method: 'POST',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
        'x-csrf-protection': '1',
      },
      body: uploadForm,
    });
    assert.equal(uploadRes.status, 201);
    const uploaded = await uploadRes.json();
    assert.equal(uploaded.document.id, '33333333-3333-4333-8333-333333333333');

    // 7. Binary download through proxy preserves Content-Disposition and exact file bytes
    const downloadRes = await fetch(`${proxyBaseUrl}/api/documents/${uploaded.document.id}/download`, {
      method: 'GET',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
      },
    });
    assert.equal(downloadRes.status, 200);
    assert.equal(downloadRes.headers.get('content-disposition'), 'attachment; filename="note.txt"');
    assert.equal(await downloadRes.text(), 'TrustVault same-origin proxy body');

    // 8. Logout through proxy revokes session and subsequent /api/auth/me returns 401
    const logoutRes = await fetch(`${proxyBaseUrl}/api/auth/logout`, {
      method: 'POST',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
        'x-csrf-protection': '1',
      },
    });
    assert.equal(logoutRes.status, 200);

    const meAfterLogoutRes = await fetch(`${proxyBaseUrl}/api/auth/me`, {
      method: 'GET',
      headers: {
        Origin: vercelOrigin,
        Cookie: cookiePair,
      },
    });
    assert.equal(meAfterLogoutRes.status, 401);
  } finally {
    await new Promise((resolve) => proxyServer.close(resolve));
    await new Promise((resolve) => backendServer.close(resolve));
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});
