import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { startServer } from '../src/server.js';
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
