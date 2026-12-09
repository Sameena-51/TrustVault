import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { createAuthRepository } from '../src/repositories/auth.repository.js';
import { createDocumentRepository } from '../src/repositories/document.repository.js';
import { createDocumentsRouter } from '../src/routes/documents.routes.js';
import { createDocumentService } from '../src/services/document.service.js';
import { createSessionService, hashSessionToken } from '../src/services/session.service.js';
import { createStorageService } from '../src/services/storage.service.js';

const USER_A = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'alice@example.com',
  full_name: 'Alice Owner',
  role: 'user',
  is_active: true,
  created_at: new Date('2026-12-01T10:00:00.000Z'),
};

const USER_B = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'bob@example.com',
  full_name: 'Bob Stranger',
  role: 'user',
  is_active: true,
  created_at: new Date('2026-12-01T10:05:00.000Z'),
};

const USER_INACTIVE = {
  id: '33333333-3333-4333-8333-333333333333',
  email: 'inactive@example.com',
  full_name: 'Inactive User',
  role: 'user',
  is_active: false,
  created_at: new Date('2026-12-01T10:10:00.000Z'),
};

function makeRawSessionToken(seedChar) {
  return seedChar.repeat(64);
}

function makePdfBuffer(bodyText = 'TrustVault Confidential PDF') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n(${bodyText})\nendobj\n%%EOF\n`, 'utf8');
}

function makePngBuffer() {
  return Buffer.from([
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
    0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
    0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
    0xde, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
    0x44, 0xae, 0x42, 0x60, 0x82,
  ]);
}

function makeJpegBuffer() {
  return Buffer.from([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46,
    0x49, 0x46, 0x00, 0x01, 0x01, 0x01, 0x00, 0x48,
    0x00, 0x48, 0x00, 0x00, 0xff, 0xd9,
  ]);
}

function makeTextBuffer(text = 'TrustVault UTF-8 text record: line 1\nline 2\n') {
  return Buffer.from(text, 'utf8');
}

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function createCaptureLogger() {
  const entries = [];
  const record = (level) => (message, meta) => {
    entries.push({ level, message, meta });
  };
  return {
    entries,
    logger: {
      debug: record('debug'),
      info: record('info'),
      warn: record('warn'),
      error: record('error'),
    },
  };
}

function createDocumentsTestConfig(privateDir, overrides = {}) {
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
    PRIVATE_STORAGE_DIR: privateDir,
    ...overrides,
  });
}

function cloneMapOfObjects(sourceMap) {
  const cloned = new Map();
  for (const [key, value] of sourceMap.entries()) {
    cloned.set(key, { ...value });
  }
  return cloned;
}

function createFakeDocumentsPool({
  failOnInsert = false,
  failOnAudit = false,
} = {}) {
  const usersById = new Map([
    [USER_A.id, { ...USER_A }],
    [USER_B.id, { ...USER_B }],
    [USER_INACTIVE.id, { ...USER_INACTIVE }],
  ]);
  const sessionsByHash = new Map();
  let documentsById = new Map();
  let auditLog = [];
  let docSeq = 0;

  const hooks = {
    failOnInsert,
    failOnAudit,
    queryCalls: 0,
    connectCalls: 0,
  };

  function seedSession({
    rawToken,
    userId,
    sessionId = crypto.randomUUID(),
    expiresAt = new Date(Date.now() + 3600000),
    revokedAt = null,
  }) {
    const tokenHash = hashSessionToken(rawToken);
    sessionsByHash.set(tokenHash, {
      id: sessionId,
      session_token_hash: tokenHash,
      user_id: userId,
      expires_at: expiresAt,
      revoked_at: revokedAt,
      created_at: new Date('2026-12-08T00:00:00.000Z'),
      last_seen_at: new Date('2026-12-08T00:00:00.000Z'),
    });
    return { token: rawToken, tokenHash, sessionId };
  }

  function runSql(sql, params = []) {
    hooks.queryCalls += 1;

    if (sql.trim() === 'SELECT 1 AS ok') {
      return { rows: [{ ok: 1 }] };
    }

    if (sql.includes('FROM public.sessions s') && sql.includes('JOIN public.users u')) {
      const [tokenHash, now] = params;
      const session = sessionsByHash.get(tokenHash);
      if (!session || session.revoked_at !== null || session.expires_at <= now) {
        return { rows: [] };
      }
      const user = usersById.get(session.user_id);
      if (!user) {
        return { rows: [] };
      }
      return {
        rows: [
          {
            session_id: session.id,
            user_id: session.user_id,
            expires_at: session.expires_at,
            revoked_at: session.revoked_at,
            session_created_at: session.created_at,
            last_seen_at: session.last_seen_at,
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

    if (sql.includes('INSERT INTO public.documents')) {
      if (hooks.failOnInsert) {
        const dbErr = new Error('Simulated INSERT failure');
        dbErr.code = 'XX000';
        throw dbErr;
      }
      docSeq += 1;
      const [
        ownerId,
        title,
        description,
        originalFilename,
        storageKey,
        mimeType,
        sizeBytes,
        sha256Checksum,
      ] = params;
      const now = new Date(Date.UTC(2026, 11, 8, 12, 0, docSeq));
      const row = {
        id: crypto.randomUUID(),
        owner_id: ownerId,
        title,
        description,
        original_filename: originalFilename,
        storage_key: storageKey,
        mime_type: mimeType,
        size_bytes: String(sizeBytes),
        sha256_checksum: sha256Checksum,
        visibility: 'private',
        created_at: now,
        updated_at: now,
      };
      documentsById.set(row.id, row);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('FROM public.documents') && sql.includes('ORDER BY created_at DESC')) {
      const [ownerId, limit, offset] = params;
      const matching = [...documentsById.values()]
        .filter((row) => row.owner_id === ownerId)
        .sort((a, b) => {
          const timeDiff = b.created_at.getTime() - a.created_at.getTime();
          return timeDiff !== 0 ? timeDiff : b.id.localeCompare(a.id);
        });
      return {
        rows: matching.slice(offset, offset + limit).map((row) => ({ ...row })),
      };
    }

    if (sql.includes('COUNT(*)::int AS total') && sql.includes('FROM public.documents')) {
      const [ownerId] = params;
      let total = 0;
      for (const row of documentsById.values()) {
        if (row.owner_id === ownerId) {
          total += 1;
        }
      }
      return { rows: [{ total }] };
    }

    if (sql.includes('DELETE FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
      const [documentId, ownerId] = params;
      const row = documentsById.get(documentId);
      if (!row || row.owner_id !== ownerId) {
        return { rows: [] };
      }
      documentsById.delete(documentId);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
      const [documentId, ownerId] = params;
      const row = documentsById.get(documentId);
      if (!row || row.owner_id !== ownerId) {
        return { rows: [] };
      }
      return { rows: [{ ...row }] };
    }

    if (sql.includes('SELECT id, owner_id') && sql.includes('FROM public.documents')) {
      const [documentId] = params;
      const row = documentsById.get(documentId);
      return {
        rows: row ? [{ id: row.id, owner_id: row.owner_id }] : [],
      };
    }

    if (sql.includes('FROM public.append_audit_log')) {
      if (hooks.failOnAudit) {
        throw new Error('Simulated append_audit_log failure');
      }
      const [
        action,
        status,
        actorUserId,
        actorRole,
        actorEmailSnapshot,
        documentId,
        documentTitleSnapshot,
        resourceType,
        resourceId,
        requestId,
        ipAddress,
        userAgent,
        detailsJson,
      ] = params;
      const seq = auditLog.length + 1;
      const entry = {
        audit_id: crypto.randomUUID(),
        audit_sequence_number: seq,
        audit_previous_hash: seq === 1 ? '0'.repeat(64) : auditLog[seq - 2].audit_entry_hash,
        audit_entry_hash: crypto
          .createHash('sha256')
          .update(`${seq}:${action}:${documentId}:${actorUserId}`)
          .digest('hex'),
        audit_created_at: new Date(),
        action,
        status,
        actorUserId,
        actorRole,
        actorEmailSnapshot,
        documentId,
        documentTitleSnapshot,
        resourceType,
        resourceId,
        requestId,
        ipAddress,
        userAgent,
        details: JSON.parse(detailsJson),
      };
      auditLog.push(entry);
      return { rows: [entry] };
    }

    throw new Error(`Unsupported fake pool SQL: ${sql}`);
  }

  return {
    hooks,
    seedSession,
    getDocumentsById: () => documentsById,
    getAuditLog: () => auditLog,
    async query(sql, params = []) {
      return runSql(sql, params);
    },
    async connect() {
      hooks.connectCalls += 1;
      let txSnapshot = null;
      return {
        async query(sql, params = []) {
          const normalized = sql.trim().toUpperCase();
          if (normalized.startsWith('BEGIN')) {
            txSnapshot = {
              documentsById: cloneMapOfObjects(documentsById),
              auditLog: auditLog.map((entry) => ({ ...entry })),
            };
            return { rows: [] };
          }
          if (normalized === 'COMMIT') {
            txSnapshot = null;
            return { rows: [] };
          }
          if (normalized === 'ROLLBACK') {
            if (txSnapshot) {
              documentsById = txSnapshot.documentsById;
              auditLog = txSnapshot.auditLog;
              txSnapshot = null;
            }
            return { rows: [] };
          }
          return runSql(sql, params);
        },
        release() {},
      };
    },
    async end() {},
  };
}

async function listNonStageFiles(privateDir) {
  const entries = await fs.readdir(privateDir, { withFileTypes: true });
  return entries.filter((entry) => entry.name !== '_staging' && entry.name !== '.gitkeep').map((e) => e.name);
}

async function assertStagingEmpty(privateDir) {
  const stagingDir = path.join(privateDir, '_staging');
  try {
    const entries = await fs.readdir(stagingDir);
    assert.deepEqual(entries, [], `Expected empty _staging directory, found: ${entries.join(', ')}`);
  } catch (err) {
    if (err?.code !== 'ENOENT') {
      throw err;
    }
  }
}

function assertNoSensitiveLeak(payloadOrText, { privateDir, tokens = [], storageKeys = [] }) {
  const text = typeof payloadOrText === 'string' ? payloadOrText : JSON.stringify(payloadOrText);
  assert.equal(text.includes(privateDir), false, 'Response/log must not expose privateDir path');
  assert.equal(text.includes('_staging'), false, 'Response/log must not expose _staging path');
  assert.equal(text.includes('storage_key'), false, 'Response must not include storage_key');
  assert.equal(text.includes('storageKey'), false, 'Response must not include storageKey');
  assert.equal(
    text.includes('storageCleanupPending'),
    false,
    'Response must not expose internal storageCleanupPending flag'
  );
  assert.equal(/\bat\s+[A-Za-z0-9_.]+\s+\(/.test(text), false, 'Response must not leak stack trace');
  for (const token of tokens) {
    assert.equal(text.includes(token), false, 'Response/log must not leak raw session token');
  }
  for (const storageKey of storageKeys) {
    assert.equal(text.includes(storageKey), false, 'Response must not leak internal storageKey');
  }
}

async function withDocumentsHarness(fn, { configOverrides = {}, poolOptions = {}, customStorageWrapper = null } = {}) {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'trustvault-doc-routes-'));
  const privateDir = path.join(tempRoot, 'private-storage');
  await fs.mkdir(privateDir, { recursive: true });

  try {
    const config = createDocumentsTestConfig(privateDir, configOverrides);
    const pool = createFakeDocumentsPool(poolOptions);
    const { logger, entries: logEntries } = createCaptureLogger();

    const tokenA = makeRawSessionToken('a');
    const tokenB = makeRawSessionToken('b');
    const tokenInactive = makeRawSessionToken('c');
    const tokenExpired = makeRawSessionToken('d');
    const tokenRevoked = makeRawSessionToken('e');

    pool.seedSession({ rawToken: tokenA, userId: USER_A.id });
    pool.seedSession({ rawToken: tokenB, userId: USER_B.id });
    pool.seedSession({ rawToken: tokenInactive, userId: USER_INACTIVE.id });
    pool.seedSession({
      rawToken: tokenExpired,
      userId: USER_A.id,
      expiresAt: new Date(Date.now() - 60000),
    });
    pool.seedSession({
      rawToken: tokenRevoked,
      userId: USER_A.id,
      revokedAt: new Date(Date.now() - 10000),
    });

    let app;
    if (customStorageWrapper) {
      const baseStorage = createStorageService({
        privateDir: config.storage.privateDir,
        maxDocumentSizeBytes: config.storage.maxDocumentSizeBytes,
        logger,
      });
      const storageService = customStorageWrapper(baseStorage);
      const authRepository = createAuthRepository({ pool, logger });
      const sessionService = createSessionService({
        authRepository,
        sessionTtlMs: config.auth.sessionTtlMs,
        logger,
      });
      const documentRepository = createDocumentRepository({ pool, logger });
      const documentService = createDocumentService({
        pool,
        documentRepository,
        storageService,
        logger,
      });
      const documentsRouter = createDocumentsRouter({
        config,
        sessionService,
        documentService,
        storageService,
        logger,
      });
      app = createApp({ config, pool, documentsRouter, logger });
    } else {
      app = createApp({ config, pool, logger });
    }

    await fn({
      app,
      config,
      pool,
      privateDir,
      logEntries,
      origin: config.cors.origin,
      csrfHeader: config.csrf.headerName,
      tokens: {
        userA: tokenA,
        userB: tokenB,
        inactive: tokenInactive,
        expired: tokenExpired,
        revoked: tokenRevoked,
      },
    });
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
}

test('createApp wires /api/documents offline without DB sockets or static storage exposure', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'trustvault-app-init-'));
  const privateDir = path.join(tempRoot, 'private');
  await fs.mkdir(privateDir, { recursive: true });
  try {
    const config = createDocumentsTestConfig(privateDir);
    const pool = createFakeDocumentsPool();
    const { logger } = createCaptureLogger();

    const app = createApp({ config, pool, logger });
    assert.equal(pool.hooks.queryCalls, 0);
    assert.equal(pool.hooks.connectCalls, 0);

    const healthRes = await request(app).get('/api/health');
    assert.equal(healthRes.status, 503);
    assert.equal(pool.hooks.queryCalls, 0);
    assert.equal(pool.hooks.connectCalls, 0);

    const staticLeakRes = await request(app).get('/storage/private/secret.pdf');
    assert.equal(staticLeakRes.status, 404);
    assert.equal(staticLeakRes.body.error.code, 'NOT_FOUND');

    const unauthDownloadRes = await request(app).get(`/api/documents/${USER_A.id}/download`);
    assert.equal(unauthDownloadRes.status, 401);
    assert.equal(unauthDownloadRes.body.error.code, 'AUTH_REQUIRED');

    const unsupportedSubrouteRes = await request(app).get(`/api/documents/${USER_A.id}/unknown-subresource`);
    assert.equal(unsupportedSubrouteRes.status, 404);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('9.A Unauthenticated requests to all /api/documents routes fail 401 and leave _staging clean', async () => {
  await withDocumentsHarness(async ({ app, privateDir, origin, csrfHeader, tokens }) => {
    const pdf = makePdfBuffer();
    const docId = USER_A.id;

    const authChecks = [
      () => request(app).get('/api/documents'),
      () => request(app).get(`/api/documents/${docId}`),
      () =>
        request(app)
          .delete(`/api/documents/${docId}`)
          .set('Origin', origin)
          .set(csrfHeader, '1'),
      () =>
        request(app)
          .post('/api/documents')
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .field('title', 'No Auth Upload')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      () =>
        request(app)
          .get('/api/documents')
          .set('X-User-Id', USER_A.id),
      () =>
        request(app)
          .post('/api/documents')
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .set('Cookie', 'tv_sid=bad-token')
          .field('title', 'Malformed Session')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      () =>
        request(app)
          .get('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}; tv_sid=${tokens.userA}`),
      () =>
        request(app)
          .get('/api/documents')
          .set('Cookie', `tv_sid=${tokens.expired}`),
      () =>
        request(app)
          .get('/api/documents')
          .set('Cookie', `tv_sid=${tokens.revoked}`),
      () =>
        request(app)
          .get('/api/documents')
          .set('Cookie', `tv_sid=${tokens.inactive}`),
    ];

    for (const runReq of authChecks) {
      const res = await runReq();
      assert.equal(res.status, 401);
      assert.equal(res.body.error.code, 'AUTH_REQUIRED');
    }

    await assertStagingEmpty(privateDir);
    assert.deepEqual(await listNonStageFiles(privateDir), []);
  });
});

test('9.B CSRF failures on POST and DELETE return 403 and prevent staging/file mutation', async () => {
  await withDocumentsHarness(async ({ app, privateDir, origin, csrfHeader, tokens }) => {
    const pdf = makePdfBuffer();

    const uploadCases = [
      {
        expectedCode: 'CSRF_VALIDATION_FAILED',
        req: request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set(csrfHeader, '1')
          .field('title', 'Missing Origin')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      },
      {
        expectedCode: 'CORS_ORIGIN_DENIED',
        req: request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set('Origin', 'https://evil.example')
          .set(csrfHeader, '1')
          .field('title', 'Wrong Origin')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      },
      {
        expectedCode: 'CORS_ORIGIN_DENIED',
        req: request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set('Origin', 'null')
          .set(csrfHeader, '1')
          .field('title', 'Null Origin')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      },
      {
        expectedCode: 'CSRF_VALIDATION_FAILED',
        req: request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set('Origin', origin)
          .field('title', 'Missing CSRF Header')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' }),
      },
    ];

    for (const testCase of uploadCases) {
      const res = await testCase.req;
      assert.equal(res.status, 403);
      assert.equal(res.body.error.code, testCase.expectedCode);
    }

    const deleteMissingCsrf = await request(app)
      .delete(`/api/documents/${USER_A.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin);
    assert.equal(deleteMissingCsrf.status, 403);
    assert.equal(deleteMissingCsrf.body.error.code, 'CSRF_VALIDATION_FAILED');

    const deleteBadOrigin = await request(app)
      .delete(`/api/documents/${USER_A.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', 'https://attacker.example')
      .set(csrfHeader, '1');
    assert.equal(deleteBadOrigin.status, 403);
    assert.equal(deleteBadOrigin.body.error.code, 'CORS_ORIGIN_DENIED');

    await assertStagingEmpty(privateDir);
    assert.deepEqual(await listNonStageFiles(privateDir), []);
  });
});

test('9.C Valid uploads for PDF, PNG, JPEG, UTF-8 text persist cleanly with audit and empty _staging', async () => {
  await withDocumentsHarness(async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
    const fixtures = [
      {
        title: 'Quarterly Report',
        description: 'Audited PDF file',
        filename: 'report.pdf',
        mimeType: 'application/pdf',
        buffer: makePdfBuffer('Valid PDF content'),
      },
      {
        title: 'Identity Badge',
        description: '',
        filename: 'badge.png',
        mimeType: 'image/png',
        buffer: makePngBuffer(),
      },
      {
        title: 'Passport Scan',
        description: 'Front side scan',
        filename: 'scan.jpg',
        mimeType: 'image/jpeg',
        buffer: makeJpegBuffer(),
      },
      {
        title: 'Recovery Instructions',
        description: 'Plain text notes',
        filename: 'notes.txt',
        mimeType: 'text/plain',
        buffer: makeTextBuffer('UTF-8 safe note\n'),
      },
    ];

    for (const item of fixtures) {
      const req = request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', item.title);
      if (item.description) {
        req.field('description', item.description);
      }
      const res = await req.attach('file', item.buffer, {
        filename: item.filename,
        contentType: item.mimeType,
      });

      assert.equal(res.status, 201);
      const doc = res.body.document;
      assert.ok(doc);
      assert.equal(doc.ownerId, USER_A.id);
      assert.equal(doc.title, item.title);
      assert.equal(doc.description, item.description);
      assert.equal(doc.originalFilename, item.filename);
      assert.equal(doc.mimeType, item.mimeType);
      assert.equal(doc.sizeBytes, item.buffer.length);
      assert.equal(doc.sha256Checksum, sha256Hex(item.buffer));
      assert.equal(doc.visibility, 'private');

      const storedRow = pool.getDocumentsById().get(doc.id);
      assert.ok(storedRow);
      assertNoSensitiveLeak(res.body, {
        privateDir,
        tokens: [tokens.userA],
        storageKeys: [storedRow.storage_key],
      });

      const storedFileBytes = await fs.readFile(path.join(privateDir, storedRow.storage_key));
      assert.deepEqual(storedFileBytes, item.buffer);
      await assertStagingEmpty(privateDir);
    }

    assert.equal(pool.getDocumentsById().size, 4);
    assert.equal(pool.getAuditLog().length, 4);
    assert.equal(pool.getAuditLog().every((entry) => entry.action === 'upload' && entry.status === 'success'), true);
  });
});

test('9.D Upload input validation rejects malformed requests, spoofed files, oversize files, and leaves _staging clean', async () => {
  await withDocumentsHarness(
    async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
      const pdf = makePdfBuffer();

      // Missing file
      const noFile = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Missing File');
      assert.equal(noFile.status, 400);
      assert.equal(noFile.body.error.code, 'VALIDATION_ERROR');

      // Unexpected file field name
      const wrongFileField = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Wrong Field')
        .attach('attachment', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
      assert.equal(wrongFileField.status, 400);

      // More than 1 file uploaded
      const twoFiles = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Two Files')
        .attach('file', pdf, { filename: 'one.pdf', contentType: 'application/pdf' })
        .attach('file', pdf, { filename: 'two.pdf', contentType: 'application/pdf' });
      assert.equal(twoFiles.status, 400);

      // Unexpected metadata field and reserved server-only fields
      for (const badField of ['extraField', 'storageKey', 'storage_key', 'storagePath', 'ownerId', 'owner_id', 'visibility']) {
        const res = await request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .field('title', 'Reserved Check')
          .field(badField, 'attacker-value')
          .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
        assert.equal(res.status, 400, `Expected 400 for field ${badField}`);
      }

      // Too many metadata fields (> 5)
      const tooManyFields = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('f1', '1')
        .field('f2', '2')
        .field('f3', '3')
        .field('f4', '4')
        .field('f5', '5')
        .field('f6', '6')
        .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
      assert.equal(tooManyFields.status, 400);

      // Malformed multipart boundary
      const badBoundary = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .set('Content-Type', 'multipart/form-data; boundary=----broken-boundary')
        .send('------broken-boundary\r\nContent-Disposition: form-data; name="title"\r\n\r\nNo End');
      assert.equal(badBoundary.status, 400);

      // Oversized file (limit is 1024 bytes in this harness)
      const oversizeRes = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Too Big')
        .attach('file', Buffer.alloc(1200, 0x41), { filename: 'big.txt', contentType: 'text/plain' });
      assert.equal(oversizeRes.status, 413);
      assert.equal(oversizeRes.body.error.code, 'PAYLOAD_TOO_LARGE');

      // Spoofed/disallowed file contents (HTML, SVG, JS, PE executable, spoofed PDF magic, NUL text)
      const maliciousUploads = [
        { name: 'evil.html', mime: 'text/html', buf: Buffer.from('<script>alert(1)</script>') },
        { name: 'evil.svg', mime: 'image/svg+xml', buf: Buffer.from('<svg onload="alert(1)"/>') },
        { name: 'evil.js', mime: 'application/javascript', buf: Buffer.from('console.log(1);') },
        { name: 'evil.exe', mime: 'application/octet-stream', buf: Buffer.from([0x4d, 0x5a, 0x90, 0x00]) },
        { name: 'spoof.pdf', mime: 'application/pdf', buf: Buffer.from('<svg>not pdf</svg>') },
        { name: 'bad-png.pdf', mime: 'application/pdf', buf: makePngBuffer() },
        { name: 'nul-byte.txt', mime: 'text/plain', buf: Buffer.from([0x61, 0x00, 0x62]) },
      ];
      for (const bad of maliciousUploads) {
        const res = await request(app)
          .post('/api/documents')
          .set('Cookie', `tv_sid=${tokens.userA}`)
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .field('title', 'Rejected File')
          .attach('file', bad.buf, { filename: bad.name, contentType: bad.mime });
        assert.equal(res.status, 415, `Expected 415 for ${bad.name}, got ${res.status}`);
      }

      // Invalid filenames (traversal sanitized to invalid/reserved device name, reserved name)
      const reservedRes = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Reserved Name')
        .attach('file', makeTextBuffer('ok'), { filename: 'CON.txt', contentType: 'text/plain' });
      assert.equal(reservedRes.status, 400);

      // Invalid metadata (empty title, too-long title, too-long description)
      const emptyTitle = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', '   ')
        .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
      assert.equal(emptyTitle.status, 400);

      const longTitle = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'A'.repeat(256))
        .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
      assert.equal(longTitle.status, 400);

      const longDesc = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Valid')
        .field('description', 'D'.repeat(2001))
        .attach('file', pdf, { filename: 'doc.pdf', contentType: 'application/pdf' });
      assert.equal(longDesc.status, 400);

      await assertStagingEmpty(privateDir);
      assert.deepEqual(await listNonStageFiles(privateDir), []);
      assert.equal(pool.getDocumentsById().size, 0);
      assert.equal(pool.getAuditLog().length, 0);
    },
    { configOverrides: { MAX_DOCUMENT_SIZE_BYTES: '1024' } }
  );
});

test('9.E & 9.F Listing pagination, owner isolation, metadata retrieval, and leak-free non-owner denial work properly', async () => {
  await withDocumentsHarness(async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
    const emptyList = await request(app)
      .get('/api/documents')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(emptyList.status, 200);
    assert.deepEqual(emptyList.body, {
      documents: [],
      pagination: { limit: 20, offset: 0, total: 0 },
    });

    const userADocs = [];
    for (const label of ['Doc 1', 'Doc 2', 'Doc 3']) {
      const res = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', label)
        .attach('file', makePdfBuffer(label), { filename: `${label}.pdf`, contentType: 'application/pdf' });
      assert.equal(res.status, 201);
      userADocs.push(res.body.document);
    }

    const userBRes = await request(app)
      .post('/api/documents')
      .set('Cookie', `tv_sid=${tokens.userB}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .field('title', 'Bob Secret')
      .attach('file', makeTextBuffer('bob only'), { filename: 'bob.txt', contentType: 'text/plain' });
    assert.equal(userBRes.status, 201);

    // Owner A list shows newest first and zero Bob docs
    const listA = await request(app)
      .get('/api/documents?limit=2&offset=1')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(listA.status, 200);
    assert.deepEqual(
      listA.body.documents.map((d) => d.title),
      ['Doc 2', 'Doc 1']
    );
    assert.deepEqual(listA.body.pagination, {
      limit: 2,
      offset: 1,
      total: 3,
    });

    // Strict query parameter validation
    const invalidQueries = [
      'limit=0',
      'limit=-5',
      'limit=101',
      'limit=abc',
      'limit=1.5',
      'offset=-1',
      'offset=1000001',
      'offset=xyz',
      'limit=5&limit=10',
      'offset=0&offset=2',
    ];
    for (const q of invalidQueries) {
      const badQueryRes = await request(app)
        .get(`/api/documents?${q}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(badQueryRes.status, 400, `Expected 400 for query ?${q}`);
      assert.equal(badQueryRes.body.error.code, 'VALIDATION_ERROR');
    }

    // 9.F Owner GET metadata succeeds
    const targetDoc = userADocs[0];
    const ownerGet = await request(app)
      .get(`/api/documents/${targetDoc.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(ownerGet.status, 200);
    assert.equal(ownerGet.body.document.id, targetDoc.id);
    assertNoSensitiveLeak(ownerGet.body, {
      privateDir,
      storageKeys: [pool.getDocumentsById().get(targetDoc.id).storage_key],
    });

    // Invalid UUID -> 400
    const badIdRes = await request(app)
      .get('/api/documents/not-a-uuid')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(badIdRes.status, 400);

    // Non-existent UUID -> 404
    const missingIdRes = await request(app)
      .get('/api/documents/99999999-9999-4999-8999-999999999999')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(missingIdRes.status, 404);

    // Non-owner User B attempting GET -> 403 without leaking target document metadata
    const nonOwnerGet = await request(app)
      .get(`/api/documents/${targetDoc.id}`)
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(nonOwnerGet.status, 403);
    assert.equal(JSON.stringify(nonOwnerGet.body).includes(targetDoc.title), false);
    assert.equal(JSON.stringify(nonOwnerGet.body).includes(targetDoc.originalFilename), false);
    assert.equal(JSON.stringify(nonOwnerGet.body).includes(USER_A.id), false);
  });
});

test('9.G Owner deletion removes DB row & stored file and records delete audit; non-owner blocked', async () => {
  await withDocumentsHarness(async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
    const uploadRes = await request(app)
      .post('/api/documents')
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .field('title', 'To Delete')
      .attach('file', makePngBuffer(), { filename: 'remove.png', contentType: 'image/png' });
    assert.equal(uploadRes.status, 201);
    const docId = uploadRes.body.document.id;
    const storageKey = pool.getDocumentsById().get(docId).storage_key;
    const storedPath = path.join(privateDir, storageKey);

    // Non-owner DELETE -> 403, DB & disk intact
    const nonOwnerDelete = await request(app)
      .delete(`/api/documents/${docId}`)
      .set('Cookie', `tv_sid=${tokens.userB}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(nonOwnerDelete.status, 403);
    assert.ok(pool.getDocumentsById().has(docId));
    await fs.stat(storedPath);

    // Invalid UUID -> 400
    const badDelete = await request(app)
      .delete('/api/documents/bad-id')
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(badDelete.status, 400);

    // Missing UUID -> 404
    const missingDelete = await request(app)
      .delete('/api/documents/99999999-9999-4999-8999-999999999999')
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(missingDelete.status, 404);

    // Owner DELETE -> 200
    const ownerDelete = await request(app)
      .delete(`/api/documents/${docId}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(ownerDelete.status, 200);
    assert.equal(ownerDelete.body.deleted, true);
    assert.equal(ownerDelete.body.document.id, docId);
    assertNoSensitiveLeak(ownerDelete.body, { privateDir, storageKeys: [storageKey] });

    assert.equal(pool.getDocumentsById().has(docId), false);
    await assert.rejects(() => fs.stat(storedPath), { code: 'ENOENT' });

    const deleteAudits = pool
      .getAuditLog()
      .filter((entry) => entry.action === 'delete' && entry.status === 'success' && entry.documentId === docId);
    assert.equal(deleteAudits.length, 1);

    // Repeated DELETE -> 404, no extra delete success audit
    const repeatDelete = await request(app)
      .delete(`/api/documents/${docId}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(repeatDelete.status, 404);
    assert.equal(
      pool.getAuditLog().filter((entry) => entry.action === 'delete' && entry.status === 'success').length,
      1
    );
  });
});

test('9.H Upload failure atomicity rolls back promoted file/DB/audit; post-commit delete unlink failure stays safe', async () => {
  // 1. DB insert failure compensates promoted private file and cleans staging
  await withDocumentsHarness(
    async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
      const res = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'DB Failure')
        .attach('file', makePdfBuffer(), { filename: 'fail.pdf', contentType: 'application/pdf' });
      assert.equal(res.status, 500);
      assertNoSensitiveLeak(res.body, { privateDir, tokens: [tokens.userA] });
      assert.equal(pool.getDocumentsById().size, 0);
      assert.equal(pool.getAuditLog().length, 0);
      await assertStagingEmpty(privateDir);
      assert.deepEqual(await listNonStageFiles(privateDir), []);
    },
    { poolOptions: { failOnInsert: true } }
  );

  // 2. Audit failure rolls back document row and compensates promoted private file
  await withDocumentsHarness(
    async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
      const res = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Audit Failure')
        .attach('file', makePdfBuffer(), { filename: 'audit-fail.pdf', contentType: 'application/pdf' });
      assert.equal(res.status, 500);
      assertNoSensitiveLeak(res.body, { privateDir, tokens: [tokens.userA] });
      assert.equal(pool.getDocumentsById().size, 0);
      assert.equal(pool.getAuditLog().length, 0);
      await assertStagingEmpty(privateDir);
      assert.deepEqual(await listNonStageFiles(privateDir), []);
    },
    { poolOptions: { failOnAudit: true } }
  );

  // 3. Storage promotion failure keeps DB/audit clean and leaves staging empty
  await withDocumentsHarness(
    async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
      const res = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Storage Promote Failure')
        .attach('file', makePdfBuffer(), { filename: 'store-fail.pdf', contentType: 'application/pdf' });
      assert.equal(res.status, 500);
      assertNoSensitiveLeak(res.body, { privateDir, tokens: [tokens.userA] });
      assert.equal(pool.getDocumentsById().size, 0);
      assert.equal(pool.getAuditLog().length, 0);
      await assertStagingEmpty(privateDir);
      assert.deepEqual(await listNonStageFiles(privateDir), []);
    },
    {
      customStorageWrapper: (base) => ({
        ...base,
        async storeStagedFile(params) {
          await base.cleanupStagedFile(params.stagedFilePath);
          throw new Error('Simulated promotion disk failure');
        },
      }),
    }
  );

  // 4. Post-commit delete unlink failure still returns safe 200 without leaking storage details
  await withDocumentsHarness(
    async ({ app, pool, privateDir, logEntries, origin, csrfHeader, tokens }) => {
      const uploadRes = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Unlink Warn Case')
        .attach('file', makeTextBuffer('persist'), { filename: 'warn.txt', contentType: 'text/plain' });
      assert.equal(uploadRes.status, 201);
      const docId = uploadRes.body.document.id;
      const storageKey = pool.getDocumentsById().get(docId).storage_key;

      const delRes = await request(app)
        .delete(`/api/documents/${docId}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1');
      assert.equal(delRes.status, 200);
      assert.equal(delRes.body.deleted, true);
      assertNoSensitiveLeak(delRes.body, { privateDir, storageKeys: [storageKey], tokens: [tokens.userA] });
      assert.equal(pool.getDocumentsById().has(docId), false);
      assert.equal(logEntries.some((entry) => entry.level === 'warn' || entry.level === 'error'), true);
    },
    {
      customStorageWrapper: (base) => ({
        ...base,
        async deleteStoredFile() {
          const err = new Error('Simulated EBUSY unlink failure');
          err.code = 'EBUSY';
          throw err;
        },
      }),
    }
  );
});

test('9.I & 9.J Upload rate limit enforces 429 with Retry-After before staging, and logs stay secret-free', async () => {
  await withDocumentsHarness(
    async ({ app, privateDir, logEntries, origin, csrfHeader, tokens }) => {
      const pdf = makePdfBuffer();

      const r1 = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'First Allowed')
        .attach('file', pdf, { filename: 'one.pdf', contentType: 'application/pdf' });
      assert.equal(r1.status, 201);

      const r2 = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Second Allowed')
        .attach('file', pdf, { filename: 'two.pdf', contentType: 'application/pdf' });
      assert.equal(r2.status, 201);

      const r3 = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Rate Limited')
        .attach('file', pdf, { filename: 'three.pdf', contentType: 'application/pdf' });
      assert.equal(r3.status, 429);
      assert.equal(r3.body.error.code, 'RATE_LIMIT_EXCEEDED');
      const retryAfter = Number.parseInt(r3.headers['retry-after'], 10);
      assert.equal(Number.isInteger(retryAfter) && retryAfter >= 1, true);
      assertNoSensitiveLeak(r3.body, { privateDir, tokens: [tokens.userA] });

      await assertStagingEmpty(privateDir);
      assert.equal((await listNonStageFiles(privateDir)).length, 2);

      const serializedLogs = JSON.stringify(logEntries);
      assert.equal(serializedLogs.includes(tokens.userA), false, 'Logs must never contain raw session tokens');
      assert.equal(serializedLogs.includes(tokens.userB), false, 'Logs must never contain raw session tokens');
    },
    { configOverrides: { UPLOAD_RATE_LIMIT_MAX: '2', UPLOAD_RATE_LIMIT_WINDOW_MS: '60000' } }
  );
});
