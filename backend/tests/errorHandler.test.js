import test from 'node:test';
import assert from 'node:assert/strict';
import request from 'supertest';
import multer from 'multer';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { AppError } from '../src/utils/appError.js';
import { createLogger } from '../src/utils/logger.js';

function createTestConfig() {
  return verifyConfig({
    NODE_ENV: 'production',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'http://localhost:5173',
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

test('Unmatched routes return consistent 404 NOT_FOUND JSON response', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
  });

  const res = await request(app)
    .get('/api/does-not-exist')
    .set('X-Request-Id', 'req-404-check');

  assert.equal(res.status, 404);
  assert.deepEqual(res.body, {
    error: {
      code: 'NOT_FOUND',
      message: 'The requested resource was not found.',
      requestId: 'req-404-check',
    },
  });
});

test('Malformed JSON requests return 400 INVALID_JSON without stack traces', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
    registerTestRoutes(expressApp) {
      expressApp.post('/test-json', (_req, res) => res.json({ ok: true }));
    },
  });

  const res = await request(app)
    .post('/test-json')
    .set('Content-Type', 'application/json')
    .send('{"broken":');

  assert.equal(res.status, 400);
  assert.equal(res.body.error.code, 'INVALID_JSON');
  assert.equal(res.body.error.stack, undefined);
});

test('Oversized JSON payloads exceeding 100kb return 413 PAYLOAD_TOO_LARGE', async () => {
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream: createCaptureStream() }),
    registerTestRoutes(expressApp) {
      expressApp.post('/test-json', (_req, res) => res.json({ ok: true }));
    },
  });

  const oversizedBody = JSON.stringify({ data: 'a'.repeat(110 * 1024) });
  const res = await request(app)
    .post('/test-json')
    .set('Content-Type', 'application/json')
    .send(oversizedBody);

  assert.equal(res.status, 413);
  assert.equal(res.body.error.code, 'PAYLOAD_TOO_LARGE');
});

test('Unexpected internal errors and SQL errors return safe 500 JSON without leaking details', async () => {
  const stream = createCaptureStream();
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'info', stream }),
    registerTestRoutes(expressApp) {
      expressApp.get('/boom-internal', () => {
        throw new Error('FATAL: password authentication failed for user trustvault_app at /secret/path');
      });
      expressApp.get('/boom-operational', () => {
        throw new AppError('Validation failed.', { statusCode: 422, code: 'VALIDATION_ERROR' });
      });
    },
  });

  const internalRes = await request(app).get('/boom-internal');
  const serialized = JSON.stringify(internalRes.body);
  assert.equal(internalRes.status, 500);
  assert.equal(internalRes.body.error.code, 'INTERNAL_ERROR');
  assert.equal(internalRes.body.error.message, 'An unexpected error occurred.');
  assert.equal(serialized.includes('trustvault_app'), false);
  assert.equal(serialized.includes('/secret/path'), false);
  assert.equal(internalRes.body.error.stack, undefined);

  const opRes = await request(app).get('/boom-operational');
  assert.equal(opRes.status, 422);
  assert.equal(opRes.body.error.code, 'VALIDATION_ERROR');
  assert.equal(opRes.body.error.message, 'Validation failed.');
});

test('Multer errors and upload status codes map cleanly without hardcoded 100kb text or path leaks', async () => {
  const stream = createCaptureStream();
  const app = createApp({
    config: createTestConfig(),
    checkHealth: async () => ({ healthy: true }),
    logger: createLogger({ level: 'error', stream }),
    registerTestRoutes(expressApp) {
      expressApp.post('/multer-size', () => {
        throw new multer.MulterError('LIMIT_FILE_SIZE', 'file');
      });
      expressApp.post('/multer-count', () => {
        throw new multer.MulterError('LIMIT_FILE_COUNT', 'file');
      });
      expressApp.post('/multer-fields', () => {
        throw new multer.MulterError('LIMIT_FIELD_COUNT');
      });
      expressApp.post('/multer-parts', () => {
        throw new multer.MulterError('LIMIT_PART_COUNT');
      });
      expressApp.post('/multer-unexpected', () => {
        throw new multer.MulterError('LIMIT_UNEXPECTED_FILE', 'other');
      });
      expressApp.post('/multer-boundary', () => {
        throw new Error('Multipart: Boundary not found');
      });
      expressApp.post('/unsupported-type', () => {
        throw new AppError('Unsupported file type.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      });
      expressApp.post('/upload-413-app', () => {
        throw new AppError('Uploaded file exceeds the maximum allowed document size.', {
          statusCode: 413,
          code: 'PAYLOAD_TOO_LARGE',
        });
      });
    },
  });

  const sizeRes = await request(app).post('/multer-size');
  assert.equal(sizeRes.status, 413);
  assert.equal(sizeRes.body.error.code, 'PAYLOAD_TOO_LARGE');
  assert.equal(sizeRes.body.error.message.includes('100kb'), false);
  assert.equal(sizeRes.body.error.stack, undefined);

  const app413Res = await request(app).post('/upload-413-app');
  assert.equal(app413Res.status, 413);
  assert.equal(app413Res.body.error.message.includes('100kb'), false);

  for (const routePath of ['/multer-count', '/multer-fields', '/multer-parts', '/multer-unexpected', '/multer-boundary']) {
    const r = await request(app).post(routePath);
    assert.equal(r.status, 400, `Expected 400 on ${routePath}`);
    assert.equal(r.body.error.code, 'VALIDATION_ERROR');
    assert.equal(r.body.error.stack, undefined);
  }

  const unsupportedRes = await request(app).post('/unsupported-type');
  assert.equal(unsupportedRes.status, 415);
  assert.equal(unsupportedRes.body.error.code, 'UNSUPPORTED_MEDIA_TYPE');
});
