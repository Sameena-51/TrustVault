import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { EventEmitter } from 'node:events';
import { PassThrough, Readable } from 'node:stream';
import test from 'node:test';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { createAuditRepository } from '../src/repositories/audit.repository.js';
import { createAuthRepository } from '../src/repositories/auth.repository.js';
import { createDocumentRepository } from '../src/repositories/document.repository.js';
import { createPermissionRepository } from '../src/repositories/permission.repository.js';
import { createDocumentsRouter } from '../src/routes/documents.routes.js';
import { createPermissionsRouter } from '../src/routes/permissions.routes.js';
import { createDocumentService } from '../src/services/document.service.js';
import { createDocumentAccessService } from '../src/services/documentAccess.service.js';
import {
  buildSafeContentDisposition,
  createDocumentContentService,
  sanitizeHeaderFilename,
} from '../src/services/documentContent.service.js';
import { createPermissionService } from '../src/services/permission.service.js';
import { createSessionService, hashSessionToken } from '../src/services/session.service.js';
import { createStorageService } from '../src/services/storage.service.js';

const USER_A = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'alice@example.com',
  full_name: 'Alice Owner',
  role: 'user',
  is_active: true,
  password_hash: '$2b$12$fixturehashvaluealice00000000000000000000000000000',
  created_at: new Date('2026-12-01T10:00:00.000Z'),
};

const USER_B = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'bob@example.com',
  full_name: 'Bob Recipient',
  role: 'user',
  is_active: true,
  password_hash: '$2b$12$fixturehashvaluebob0000000000000000000000000000000',
  created_at: new Date('2026-12-01T10:05:00.000Z'),
};

const USER_C = {
  id: '33333333-3333-4333-8333-333333333333',
  email: 'charlie@example.com',
  full_name: 'Charlie Outsider',
  role: 'user',
  is_active: true,
  password_hash: '$2b$12$fixturehashvaluecharlie000000000000000000000000000',
  created_at: new Date('2026-12-01T10:10:00.000Z'),
};

const USER_INACTIVE = {
  id: '44444444-4444-4444-8444-444444444444',
  email: 'inactive@example.com',
  full_name: 'Inactive User',
  role: 'user',
  is_active: false,
  password_hash: '$2b$12$fixturehashvalueinactive00000000000000000000000000',
  created_at: new Date('2026-12-01T10:15:00.000Z'),
};

function makeRawToken(ch) {
  return ch.repeat(64);
}

function makePdfBuffer(body = 'Phase 7 Confidential Content') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n(${body})\nendobj\n%%EOF\n`, 'utf8');
}

function makeLargePdfBuffer(targetBytes = 150000) {
  const header = '%PDF-1.4\n1 0 obj\n(';
  const footer = ')\nendobj\n%%EOF\n';
  const fillerLen = Math.max(1024, targetBytes - header.length - footer.length);
  return Buffer.from(`${header}${'A'.repeat(fillerLen)}${footer}`, 'ascii');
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

function sha256Hex(buffer) {
  return crypto.createHash('sha256').update(buffer).digest('hex');
}

function createCaptureLogger() {
  const entries = [];
  const log = (level) => (message, meta) => {
    entries.push({ level, message, meta });
  };
  return {
    entries,
    logger: {
      debug: log('debug'),
      info: log('info'),
      warn: log('warn'),
      error: log('error'),
    },
  };
}

function createTestConfig(privateDir, overrides = {}) {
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

function createFullPhase7FakePool() {
  const usersById = new Map([
    [USER_A.id, { ...USER_A }],
    [USER_B.id, { ...USER_B }],
    [USER_C.id, { ...USER_C }],
    [USER_INACTIVE.id, { ...USER_INACTIVE }],
  ]);
  const sessionsByHash = new Map();
  let documentsById = new Map();
  let permissionRows = [];
  let auditRows = [];
  let docSeq = 0;
  let permSeq = 0;

  const hooks = {
    failOnAudit: false,
    failOnAuditActions: new Set(),
    queryCalls: 0,
    accessContextQueries: 0,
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
      docSeq += 1;
      const [ownerId, title, description, originalFilename, storageKey, mimeType, sizeBytes, sha256Checksum] = params;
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

    if (sql.includes('DELETE FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
      const [docId, ownerId] = params;
      const row = documentsById.get(docId);
      if (!row || row.owner_id !== ownerId) {
        return { rows: [] };
      }
      documentsById.delete(docId);
      permissionRows = permissionRows.filter((p) => p.document_id !== docId);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('FROM public.documents d') && sql.includes('LEFT JOIN public.document_permissions p')) {
      hooks.accessContextQueries += 1;
      const [docId, userId] = params;
      const doc = documentsById.get(docId);
      if (!doc) {
        return { rows: [] };
      }
      const perm = permissionRows.find(
        (p) => p.document_id === docId && p.grantee_user_id === userId && p.is_active === true
      );
      const granteeUser = perm ? usersById.get(perm.grantee_user_id) : null;
      return {
        rows: [
          {
            ...doc,
            permission_id: perm?.id ?? null,
            can_view: perm?.can_view ?? null,
            can_download: perm?.can_download ?? null,
            granted_at: perm?.granted_at ?? null,
            grantee_is_active: granteeUser && granteeUser.is_active === true ? true : null,
          },
        ],
      };
    }

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
      const [docId, ownerId] = params;
      const row = documentsById.get(docId);
      return { rows: row && row.owner_id === ownerId ? [{ ...row }] : [] };
    }

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1')) {
      const [docId] = params;
      const row = documentsById.get(docId);
      return { rows: row ? [{ ...row }] : [] };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE email = $1')) {
      const [email] = params;
      for (const user of usersById.values()) {
        if (user.email === email) {
          return { rows: [{ id: user.id, email: user.email, full_name: user.full_name, is_active: user.is_active }] };
        }
      }
      return { rows: [] };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE id = $1')) {
      const [id] = params;
      const user = usersById.get(id);
      return {
        rows: user ? [{ id: user.id, email: user.email, full_name: user.full_name, is_active: user.is_active }] : [],
      };
    }

    if (
      sql.includes('FROM public.document_permissions p') &&
      sql.includes('p.grantee_user_id = $2') &&
      sql.includes('p.is_active = TRUE')
    ) {
      const [docId, granteeId] = params;
      const row = permissionRows.find(
        (p) => p.document_id === docId && p.grantee_user_id === granteeId && p.is_active === true
      );
      if (!row) {
        return { rows: [] };
      }
      const u = usersById.get(row.grantee_user_id);
      return { rows: [{ ...row, grantee_email: u.email, grantee_full_name: u.full_name }] };
    }

    if (sql.includes('INSERT INTO public.document_permissions')) {
      const [documentId, granteeUserId, grantedByUserId, canView, canDownload] = params;
      const dup = permissionRows.find(
        (p) => p.document_id === documentId && p.grantee_user_id === granteeUserId && p.is_active === true
      );
      if (dup) {
        const err = new Error('duplicate key value violates unique constraint');
        err.code = '23505';
        err.constraint = 'uq_document_permissions_active_grant';
        throw err;
      }
      permSeq += 1;
      const now = new Date(Date.UTC(2026, 11, 8, 13, 0, permSeq));
      const row = {
        id: crypto.randomUUID(),
        document_id: documentId,
        grantee_user_id: granteeUserId,
        granted_by_user_id: grantedByUserId,
        can_view: canView,
        can_download: canDownload,
        is_active: true,
        granted_at: now,
        revoked_at: null,
        revoked_by_user_id: null,
        revoke_reason: null,
        updated_at: now,
      };
      permissionRows.push(row);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('UPDATE public.document_permissions')) {
      const activeId = params[0];
      const idx = permissionRows.findIndex((r) => r.id === activeId);
      if (idx === -1) {
        return { rows: [] };
      }
      const existing = permissionRows[idx];
      const now = new Date();
      if (sql.includes("revoke_reason = 'superseded'")) {
        const [, actorId, documentId, granteeUserId] = params;
        if (existing.document_id !== documentId || existing.grantee_user_id !== granteeUserId) {
          return { rows: [] };
        }
        permissionRows[idx] = {
          ...existing,
          is_active: false,
          revoked_at: now < existing.granted_at ? existing.granted_at : now,
          revoked_by_user_id: actorId,
          revoke_reason: 'superseded',
          updated_at: now,
        };
        return { rows: [{ id: existing.id }] };
      }
      const [, documentId, granteeUserId, revokedByUserId, revokeReason] = params;
      if (existing.document_id !== documentId || existing.grantee_user_id !== granteeUserId) {
        return { rows: [] };
      }
      permissionRows[idx] = {
        ...existing,
        is_active: false,
        revoked_at: now < existing.granted_at ? existing.granted_at : now,
        revoked_by_user_id: revokedByUserId,
        revoke_reason: revokeReason,
        updated_at: now,
      };
      return { rows: [{ ...permissionRows[idx] }] };
    }

    if (sql.includes('FROM public.append_audit_log')) {
      const action = params[0];
      if (hooks.failOnAudit || hooks.failOnAuditActions.has(action)) {
        throw new Error(`Simulated append_audit_log failure for action=${action}`);
      }
      const entry = {
        audit_id: crypto.randomUUID(),
        audit_sequence_number: auditRows.length + 1,
        audit_previous_hash: '0'.repeat(64),
        audit_entry_hash: 'f'.repeat(64),
        audit_created_at: new Date(),
        action,
        status: params[1],
        actorUserId: params[2],
        documentId: params[5],
        targetUserId: params[8],
        targetEmailSnapshot: params[9],
        ipAddress: params[10],
        userAgent: params[11],
        metadata: JSON.parse(params[12]),
      };
      auditRows.push(entry);
      return { rows: [entry] };
    }

    throw new Error(`Unsupported fake SQL query: ${sql}`);
  }

  return {
    hooks,
    seedSession,
    getUsersById: () => usersById,
    getDocumentsById: () => documentsById,
    getPermissionRows: () => permissionRows,
    getAuditRows: () => auditRows,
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
              documentsById: new Map([...documentsById.entries()].map(([k, v]) => [k, { ...v }])),
              permissionRows: permissionRows.map((p) => ({ ...p })),
              auditRows: auditRows.map((a) => ({ ...a })),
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
              permissionRows = txSnapshot.permissionRows;
              auditRows = txSnapshot.auditRows;
              txSnapshot = null;
            }
            return { rows: [] };
          }
          return runSql(sql, params);
        },
        release() {},
      };
    },
  };
}

function createPhase7Harness(privateDir, configOverrides = {}) {
  const config = createTestConfig(privateDir, configOverrides);
  const { entries: logEntries, logger } = createCaptureLogger();
  const pool = createFullPhase7FakePool();

  const auditRepository = createAuditRepository({ logger });
  const storageService = createStorageService({
    privateDir: config.storage.privateDir,
    maxDocumentSizeBytes: config.storage.maxDocumentSizeBytes,
    logger,
  });
  const permissionRepository = createPermissionRepository({ pool, logger });
  const documentAccessService = createDocumentAccessService({
    pool,
    permissionRepository,
    logger,
  });
  const documentContentService = createDocumentContentService({
    pool,
    documentAccessService,
    storageService,
    auditRepository,
    logger,
  });

  // Construct Express app directly via createApp() to verify real Phase 7 production wiring.
  const app = createApp({
    config,
    pool,
    logger,
  });

  const aliceToken = makeRawToken('a');
  const bobToken = makeRawToken('b');
  const charlieToken = makeRawToken('c');
  const inactiveToken = makeRawToken('i');
  const expiredToken = makeRawToken('e');
  const revokedToken = makeRawToken('r');

  pool.seedSession({ rawToken: aliceToken, userId: USER_A.id });
  pool.seedSession({ rawToken: bobToken, userId: USER_B.id });
  pool.seedSession({ rawToken: charlieToken, userId: USER_C.id });
  pool.seedSession({ rawToken: inactiveToken, userId: USER_INACTIVE.id });
  pool.seedSession({ rawToken: expiredToken, userId: USER_A.id, expiresAt: new Date(Date.now() - 10000) });
  pool.seedSession({ rawToken: revokedToken, userId: USER_A.id, revokedAt: new Date('2026-12-08T01:00:00.000Z') });

  return {
    app,
    config,
    pool,
    logEntries,
    storageService,
    documentAccessService,
    documentContentService,
    tokens: { aliceToken, bobToken, charlieToken, inactiveToken, expiredToken, revokedToken },
  };
}

function binaryParser(res, callback) {
  const chunks = [];
  res.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
  res.on('end', () => callback(null, Buffer.concat(chunks)));
}

async function uploadFixture(app, config, token, { filename, mimeType, buffer, title = 'Fixture Doc' }) {
  const res = await request(app)
    .post('/api/documents')
    .set('Cookie', `${config.auth.cookieName}=${token}`)
    .set('Origin', config.cors.origin)
    .set(config.csrf.headerName, '1')
    .field('title', title)
    .attach('file', buffer, { filename, contentType: mimeType });
  assert.equal(res.status, 201, `Upload failed unexpectedly: ${JSON.stringify(res.body)}`);
  return res.body.document;
}

test('sanitizeHeaderFilename and buildSafeContentDisposition eliminate header/bidi/path injection', () => {
  assert.equal(sanitizeHeaderFilename('report\r\nX-Evil: true.pdf', '.pdf'), 'report__X-Evil: true.pdf');
  assert.equal(sanitizeHeaderFilename('..\\..\\evil"name;.pdf', '.pdf'), 'evil_name_.pdf');
  assert.equal(sanitizeHeaderFilename('../../etc/evil"name;/sub.pdf', '.pdf'), 'sub.pdf');
  assert.equal(sanitizeHeaderFilename('\u202Egpj.exe.pdf', '.pdf'), 'gpj.exe.pdf');
  assert.equal(sanitizeHeaderFilename('...', '.txt'), 'document.txt');
  assert.equal(sanitizeHeaderFilename(null, '.png'), 'document.png');
  assert.equal(
    buildSafeContentDisposition('inline', 'Q4 Report (Final).pdf', '.pdf'),
    'inline; filename="Q4 Report (Final).pdf"'
  );
  assert.equal(
    buildSafeContentDisposition('attachment', 'my\n"bad".txt', '.txt'),
    'attachment; filename="my__bad_.txt"'
  );
  assert.throws(() => buildSafeContentDisposition('form-data', 'doc.pdf', '.pdf'), /Invalid Content-Disposition/);
});

test('Phase 7 Groups A, B, C, E: authentication, ownership, full permission matrix, all 4 content types, and headers', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase7-matrix-'));
  try {
    const { app, config, pool, tokens } = createPhase7Harness(tempRoot);

    const pdfBuf = makePdfBuffer('Alice Secret PDF');
    const pngBuf = makePngBuffer();
    const jpegBuf = makeJpegBuffer();
    const txtBuf = Buffer.from('Plain UTF-8 confidential text: αβγ €\nLine 2', 'utf8');

    const pdfDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'Quarterly Report.pdf',
      mimeType: 'application/pdf',
      buffer: pdfBuf,
      title: 'PDF Doc',
    });
    // Defense-in-depth check: even if DB metadata contained quotes/CR/LF/semicolon, header output is sanitized
    pool.getDocumentsById().get(pdfDoc.id).original_filename = 'Quarterly "Report"\r\n;.pdf';
    const pngDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'diagram.png',
      mimeType: 'image/png',
      buffer: pngBuf,
      title: 'PNG Doc',
    });
    const jpegDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'scan.jpg',
      mimeType: 'image/jpeg',
      buffer: jpegBuf,
      title: 'JPEG Doc',
    });
    const txtDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'notes.txt',
      mimeType: 'text/plain',
      buffer: txtBuf,
      title: 'Text Doc',
    });

    // A: Unauthenticated, expired, revoked, inactive, malformed ID, unknown ID
    for (const suffix of ['view', 'download']) {
      const unauth = await request(app).get(`/api/documents/${pdfDoc.id}/${suffix}`);
      assert.equal(unauth.status, 401);
      assert.equal(unauth.body.error.code, 'AUTH_REQUIRED');

      for (const badToken of [tokens.expiredToken, tokens.revokedToken, tokens.inactiveToken]) {
        const res = await request(app)
          .get(`/api/documents/${pdfDoc.id}/${suffix}`)
          .set('Cookie', `${config.auth.cookieName}=${badToken}`);
        assert.equal(res.status, 401);
      }

      const malformed = await request(app)
        .get(`/api/documents/not-a-uuid/${suffix}`)
        .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
      assert.equal(malformed.status, 400);
      assert.equal(malformed.body.error.code, 'VALIDATION_ERROR');

      const missing = await request(app)
        .get(`/api/documents/99999999-9999-4999-8999-999999999999/${suffix}`)
        .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
      assert.equal(missing.status, 404);
    }

    // B: Owner access across all 4 formats + headers check
    for (const [doc, expectedBuf, expectedType, dispositionPrefix] of [
      [pdfDoc, pdfBuf, 'application/pdf', 'inline; filename="Quarterly _Report____.pdf"'],
      [pngDoc, pngBuf, 'image/png', 'inline; filename="diagram.png"'],
      [jpegDoc, jpegBuf, 'image/jpeg', 'inline; filename="scan.jpg"'],
      [txtDoc, txtBuf, 'text/plain; charset=utf-8', 'inline; filename="notes.txt"'],
    ]) {
      const viewRes = await request(app)
        .get(`/api/documents/${doc.id}/view`)
        .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
        .buffer(true)
        .parse(binaryParser);
      assert.equal(viewRes.status, 200);
      assert.deepEqual(viewRes.body, expectedBuf);
      assert.equal(viewRes.headers['content-type'], expectedType);
      assert.equal(viewRes.headers['content-disposition'], dispositionPrefix);
      assert.equal(viewRes.headers['content-length'], String(expectedBuf.length));
      assert.equal(viewRes.headers['x-content-type-options'], 'nosniff');
      assert.equal(viewRes.headers['cache-control'], 'private, no-store');
      assert.equal(viewRes.headers.pragma, 'no-cache');
      assert.equal(viewRes.headers['cross-origin-resource-policy'], 'same-origin');
      assert.equal(
        viewRes.headers['content-security-policy'],
        "sandbox; default-src 'none'; frame-ancestors 'none'"
      );
      assert.equal(viewRes.headers['x-download-options'], 'noopen');
    }

    const ownerDlRes = await request(app)
      .get(`/api/documents/${pdfDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(ownerDlRes.status, 200);
    assert.deepEqual(ownerDlRes.body, pdfBuf);
    assert.equal(
      ownerDlRes.headers['content-disposition'],
      'attachment; filename="Quarterly _Report____.pdf"'
    );
    assert.equal(ownerDlRes.headers['content-security-policy'], "default-src 'none'");
    assert.equal(ownerDlRes.headers['x-download-options'], 'noopen');

    // Unrelated user denied without permission
    const outsiderView = await request(app)
      .get(`/api/documents/${pdfDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.charlieToken}`);
    assert.equal(outsiderView.status, 403);
    assert.equal(outsiderView.body.error.code, 'FORBIDDEN');

    const outsiderDl = await request(app)
      .get(`/api/documents/${pdfDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.charlieToken}`);
    assert.equal(outsiderDl.status, 403);
    assert.equal(outsiderDl.body.error.code, 'FORBIDDEN');

    // C: Share view-only -> can view, cannot download
    const grantViewOnly = await request(app)
      .post(`/api/documents/${pdfDoc.id}/permissions`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    assert.equal(grantViewOnly.status, 201);

    const bobViewOk = await request(app)
      .get(`/api/documents/${pdfDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(bobViewOk.status, 200);
    assert.deepEqual(bobViewOk.body, pdfBuf);

    const bobDlDenied = await request(app)
      .get(`/api/documents/${pdfDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`);
    assert.equal(bobDlDenied.status, 403);

    // Update to download-only -> can download, cannot view
    const patchDlOnly = await request(app)
      .patch(`/api/documents/${pdfDoc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1')
      .send({ canView: false, canDownload: true });
    assert.equal(patchDlOnly.status, 200);

    const bobViewDenied = await request(app)
      .get(`/api/documents/${pdfDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`);
    assert.equal(bobViewDenied.status, 403);

    const bobDlOk = await request(app)
      .get(`/api/documents/${pdfDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(bobDlOk.status, 200);
    assert.deepEqual(bobDlOk.body, pdfBuf);

    // Update to view + download -> both allowed
    const patchBoth = await request(app)
      .patch(`/api/documents/${pdfDoc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchBoth.status, 200);

    assert.equal(
      (
        await request(app)
          .get(`/api/documents/${pdfDoc.id}/view`)
          .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
          .buffer(true)
          .parse(binaryParser)
      ).status,
      200
    );
    assert.equal(
      (
        await request(app)
          .get(`/api/documents/${pdfDoc.id}/download`)
          .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
          .buffer(true)
          .parse(binaryParser)
      ).status,
      200
    );
    // Shared grantee with full permissions still cannot access owner-only metadata endpoint
    const bobOwnerMetaDenied = await request(app)
      .get(`/api/documents/${pdfDoc.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`);
    assert.equal(bobOwnerMetaDenied.status, 403);
    assert.equal(pool.hooks.accessContextQueries >= 10, true);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 7 Group D: immediate revocation, permission tampering resistance, inactive grantee, document deletion, unsupported methods', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase7-revoke-'));
  try {
    const { app, config, pool, documentContentService, tokens } = createPhase7Harness(tempRoot);
    const pdfBuf = makePdfBuffer('Revocation Integrity Check');
    const doc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'contract.pdf',
      mimeType: 'application/pdf',
      buffer: pdfBuf,
    });

    const grantRes = await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: true });
    assert.equal(grantRes.status, 201);

    const beforeRevokeQueries = pool.hooks.accessContextQueries;
    assert.equal(
      (
        await request(app)
          .get(`/api/documents/${doc.id}/view`)
          .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
          .buffer(true)
          .parse(binaryParser)
      ).status,
      200
    );
    assert.equal(pool.hooks.accessContextQueries, beforeRevokeQueries + 1);

    // Revoke Bob immediately
    const revokeRes = await request(app)
      .delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1');
    assert.equal(revokeRes.status, 200);

    // Subsequent requests using stale URLs and spoofed headers/query params are immediately denied
    const afterView = await request(app)
      .get(`/api/documents/${doc.id}/view?canView=true&ownerId=${USER_A.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
      .set('x-owner-id', USER_A.id)
      .set('x-can-view', 'true');
    assert.equal(afterView.status, 403);
    assert.equal(pool.hooks.accessContextQueries, beforeRevokeQueries + 2);

    const afterDl = await request(app)
      .get(`/api/documents/${doc.id}/download?canDownload=true`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`);
    assert.equal(afterDl.status, 403);

    // Direct content service call with stale actor object for inactive grantee denies even with active permission row
    pool.getPermissionRows().push({
      id: crypto.randomUUID(),
      document_id: doc.id,
      grantee_user_id: USER_INACTIVE.id,
      granted_by_user_id: USER_A.id,
      can_view: true,
      can_download: true,
      is_active: true,
      granted_at: new Date(),
      revoked_at: null,
      revoked_by_user_id: null,
      revoke_reason: null,
      updated_at: new Date(),
    });
    await assert.rejects(
      () =>
        documentContentService.openAuthorizedDocumentContent({
          actor: { id: USER_INACTIVE.id, email: USER_INACTIVE.email, isActive: true },
          documentId: doc.id,
          mode: 'view',
        }),
      { statusCode: 403, code: 'FORBIDDEN' }
    );

    // Unsupported HTTP methods on /view and /download
    const postView = await request(app)
      .post(`/api/documents/${doc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1');
    assert.equal(postView.status, 404);

    // Delete document -> stale URL now 404
    const delRes = await request(app)
      .delete(`/api/documents/${doc.id}`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1');
    assert.equal(delRes.status, 200);

    const deletedView = await request(app)
      .get(`/api/documents/${doc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
    assert.equal(deletedView.status, 404);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 7 Groups E, F, G: >64KB chunked streaming, tampered content/MIME 415, missing file 500, audit success & fail-closed rollback, and leak-free errors', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase7-stream-'));
  try {
    const { app, config, pool, logEntries, tokens } = createPhase7Harness(tempRoot, {
      MAX_DOCUMENT_SIZE_BYTES: String(2 * 1024 * 1024),
    });

    // Large >64KB PDF streaming
    const largePdf = makeLargePdfBuffer(150000);
    const largeDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'large-audit-file.pdf',
      mimeType: 'application/pdf',
      buffer: largePdf,
    });

    const largeView = await request(app)
      .get(`/api/documents/${largeDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(largeView.status, 200);
    assert.equal(sha256Hex(largeView.body), sha256Hex(largePdf));
    assert.equal(largeView.headers['content-length'], String(largePdf.length));

    // Verify 'view' audit event recorded with 'stream_initiated'
    const viewAudits = pool.getAuditRows().filter((a) => a.action === 'view' && a.documentId === largeDoc.id);
    assert.equal(viewAudits.length, 1);
    assert.equal(viewAudits[0].status, 'success');
    assert.equal(viewAudits[0].actorUserId, USER_A.id);
    assert.equal(viewAudits[0].metadata.eventStage, 'stream_initiated');
    assert.equal(viewAudits[0].metadata.accessType, 'owner');
    assert.equal(viewAudits[0].metadata.disposition, 'inline');

    // Audit failure fails closed -> 500, zero file bytes streamed, no new audit row
    const auditCountBeforeFail = pool.getAuditRows().length;
    pool.hooks.failOnAuditActions.add('download');
    const auditFailRes = await request(app)
      .get(`/api/documents/${largeDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
    assert.equal(auditFailRes.status, 500);
    assert.equal(pool.getAuditRows().length, auditCountBeforeFail);
    assert.equal(JSON.stringify(auditFailRes.body).includes(tempRoot), false);
    assert.equal(JSON.stringify(auditFailRes.body).includes(pool.getDocumentsById().get(largeDoc.id).storage_key), false);
    pool.hooks.failOnAuditActions.delete('download');

    // Download audit success (shared grantee)
    await request(app)
      .post(`/api/documents/${largeDoc.id}/permissions`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`)
      .set('Origin', config.cors.origin)
      .set(config.csrf.headerName, '1')
      .send({ granteeEmail: USER_B.email, canView: false, canDownload: true });

    const bobDl = await request(app)
      .get(`/api/documents/${largeDoc.id}/download`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(bobDl.status, 200);
    const dlAudits = pool.getAuditRows().filter((a) => a.action === 'download' && a.documentId === largeDoc.id);
    assert.equal(dlAudits.length, 1);
    assert.equal(dlAudits[0].actorUserId, USER_B.id);
    assert.equal(dlAudits[0].metadata.accessType, 'shared');
    assert.equal(dlAudits[0].metadata.disposition, 'attachment');

    // Tampered DB MIME type -> 415 and NO success audit row
    const storedDocRow = pool.getDocumentsById().get(largeDoc.id);
    const origMime = storedDocRow.mime_type;
    storedDocRow.mime_type = 'text/html';
    const beforeTamperAudits = pool.getAuditRows().length;
    const tamperedMimeRes = await request(app)
      .get(`/api/documents/${largeDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
    assert.equal(tamperedMimeRes.status, 415);
    assert.equal(tamperedMimeRes.body.error.code, 'UNSUPPORTED_MEDIA_TYPE');
    assert.equal(pool.getAuditRows().length, beforeTamperAudits);
    storedDocRow.mime_type = origMime;

    // Missing physical file -> 500 STORAGE_ERROR and NO success audit row, NO path/storageKey leak
    await fs.rm(path.join(tempRoot, storedDocRow.storage_key));
    const missingFileRes = await request(app)
      .get(`/api/documents/${largeDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
    assert.equal(missingFileRes.status, 500);
    assert.equal(missingFileRes.body.error.code, 'STORAGE_ERROR');
    assert.equal(pool.getAuditRows().length, beforeTamperAudits);
    assert.equal(JSON.stringify(missingFileRes.body).includes(tempRoot), false);
    assert.equal(JSON.stringify(missingFileRes.body).includes(storedDocRow.storage_key), false);

    // Tampered stored bytes on disk inside a text document -> 415 UNSUPPORTED_MEDIA_TYPE
    const txtDoc = await uploadFixture(app, config, tokens.aliceToken, {
      filename: 'safe.txt',
      mimeType: 'text/plain',
      buffer: Buffer.from('innocent text', 'utf8'),
    });
    const txtRow = pool.getDocumentsById().get(txtDoc.id);
    const xssPayload = Buffer.from('<svg onload=alert(1)>', 'utf8');
    await fs.writeFile(path.join(tempRoot, txtRow.storage_key), xssPayload);
    txtRow.size_bytes = String(xssPayload.length);
    const tamperedTxtRes = await request(app)
      .get(`/api/documents/${txtDoc.id}/view`)
      .set('Cookie', `${config.auth.cookieName}=${tokens.aliceToken}`);
    assert.equal(tamperedTxtRes.status, 415);

    // Ensure logs and audit metadata never contain privateDir, storage_key, raw tokens, or document body
    const serializedLogs = JSON.stringify(logEntries);
    const serializedAudits = JSON.stringify(pool.getAuditRows());
    assert.equal(serializedLogs.includes(tempRoot), false);
    assert.equal(serializedLogs.includes(tokens.aliceToken), false);
    assert.equal(serializedAudits.includes(tempRoot), false);
    assert.equal(serializedAudits.includes(storedDocRow.storage_key), false);
    assert.equal(serializedAudits.includes(tokens.aliceToken), false);
    assert.equal(serializedAudits.includes('AAAA'), false);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 7 Group F: router stream failure pre-headers, post-headers, and client abort cleanup', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase7-stream-err-'));
  try {
    const config = createTestConfig(tempRoot);
    const { entries: logEntries, logger } = createCaptureLogger();
    const docId = '77777777-7777-4777-8777-777777777777';

    // 1. Direct Express error-before-headers verification (async stream error before any bytes flush)
    const preHeaderStream = new Readable({
      read() {
        process.nextTick(() => {
          this.destroy(Object.assign(new Error('Disk read EIO'), { code: 'EIO' }));
        });
      },
    });
    let preHeaderApp;
    {
      const stubContentService = {
        async openAuthorizedDocumentContent() {
          return {
            stream: preHeaderStream,
            headers: {
              'Content-Type': 'application/pdf',
              'Content-Disposition': 'inline; filename="doc.pdf"',
              'Content-Length': '999',
              'X-Content-Type-Options': 'nosniff',
            },
            sizeBytes: 999,
            mimeType: 'application/pdf',
          };
        },
      };
      const fakeSessionService = {
        async validateSessionToken() {
          return {
            valid: true,
            session: { id: crypto.randomUUID() },
            user: { id: USER_A.id, email: USER_A.email, isActive: true, role: 'user' },
          };
        },
      };
      const documentsRouter = createDocumentsRouter({
        config,
        sessionService: fakeSessionService,
        documentService: {},
        documentContentService: stubContentService,
        storageService: { async cleanupStagedFile() {} },
        logger,
      });
      preHeaderApp = createApp({ config, pool: { query: async () => ({ rows: [{ ok: 1 }] }) }, documentsRouter, logger });
    }

    const preErrRes = await request(preHeaderApp)
      .get(`/api/documents/${docId}/view`)
      .set('Cookie', `${config.auth.cookieName}=${makeRawToken('z')}`);
    assert.equal(preErrRes.status, 500);
    assert.equal(preErrRes.body.error.code, 'STORAGE_ERROR');
    assert.equal(preErrRes.headers['content-disposition'], undefined);
    assert.equal(preHeaderStream.destroyed, true);

    // 2. Post-headers stream failure & client premature abort via router dispatch
    const postErrStream = new PassThrough();
    const abortStream = new PassThrough();
    let modeToggle = 'post-error';
    const router = createDocumentsRouter({
      config,
      sessionService: {
        async validateSessionToken() {
          return {
            valid: true,
            session: { id: crypto.randomUUID() },
            user: { id: USER_A.id, email: USER_A.email, isActive: true, role: 'user' },
          };
        },
      },
      documentService: {},
      documentContentService: {
        async openAuthorizedDocumentContent() {
          return {
            stream: modeToggle === 'post-error' ? postErrStream : abortStream,
            headers: {
              'Content-Type': 'text/plain; charset=utf-8',
              'Content-Disposition': 'attachment; filename="big.txt"',
              'Content-Length': '100',
            },
            sizeBytes: 100,
            mimeType: 'text/plain',
          };
        },
      },
      storageService: { async cleanupStagedFile() {} },
      logger,
    });

    // Simulate post-headers mid-stream error directly through the route handler stack
    const reqPost = new EventEmitter();
    reqPost.method = 'GET';
    reqPost.url = `/${docId}/download`;
    reqPost.headers = { cookie: `${config.auth.cookieName}=${makeRawToken('y')}` };
    reqPost.requestId = 'req-post-err';
    reqPost.destroyed = false;

    const resPost = new PassThrough();
    resPost.headersSent = false;
    resPost._headers = new Map();
    resPost.status = (code) => {
      resPost.statusCode = code;
      return resPost;
    };
    resPost.setHeader = (k, v) => {
      resPost._headers.set(k.toLowerCase(), v);
    };
    resPost.getHeader = (k) => resPost._headers.get(k.toLowerCase());
    resPost.removeHeader = (k) => resPost._headers.delete(k.toLowerCase());

    const postErrPromise = new Promise((resolve, reject) => {
      resPost.once('close', resolve);
      router(reqPost, resPost, (err) => {
        if (err) reject(err);
      });
    });

    await new Promise((r) => setTimeout(r, 20));
    resPost.headersSent = true;
    postErrStream.write('partial-chunk');
    postErrStream.destroy(Object.assign(new Error('Disk I/O mid-stream'), { code: 'EIO' }));
    await postErrPromise;
    assert.equal(postErrStream.destroyed, true);
    assert.equal(resPost.destroyed, true);
    assert.equal(
      logEntries.some((e) => e.level === 'error' && e.message.includes('after headers were sent')),
      true
    );

    // Simulate client disconnect mid-stream -> upstream abortStream must be destroyed
    modeToggle = 'abort';
    const reqAbort = new EventEmitter();
    reqAbort.method = 'GET';
    reqAbort.url = `/${docId}/download`;
    reqAbort.headers = { cookie: `${config.auth.cookieName}=${makeRawToken('x')}` };
    reqAbort.requestId = 'req-abort';
    reqAbort.destroyed = false;

    const resAbort = new PassThrough();
    resAbort.headersSent = false;
    resAbort._headers = new Map();
    resAbort.status = (code) => {
      resAbort.statusCode = code;
      return resAbort;
    };
    resAbort.setHeader = (k, v) => resAbort._headers.set(k.toLowerCase(), v);
    resAbort.getHeader = (k) => resAbort._headers.get(k.toLowerCase());
    resAbort.removeHeader = (k) => resAbort._headers.delete(k.toLowerCase());

    const abortClosePromise = new Promise((resolve, reject) => {
      abortStream.once('close', resolve);
      router(reqAbort, resAbort, (err) => {
        if (err) reject(err);
      });
    });

    await new Promise((r) => setTimeout(r, 20));
    resAbort.headersSent = true;
    reqAbort.emit('aborted');
    await abortClosePromise;
    assert.equal(abortStream.destroyed, true);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 7 Group G: audit failure inside createDocumentContentService destroys opened stream and aborts fail-closed', async () => {
  let destroyed = false;
  const fakeStream = new PassThrough();
  fakeStream.on('close', () => {
    destroyed = true;
  });
  const origDestroy = fakeStream.destroy.bind(fakeStream);
  fakeStream.destroy = (...args) => {
    destroyed = true;
    return origDestroy(...args);
  };

  const docContentService = createDocumentContentService({
    pool: {},
    documentAccessService: {
      async verifyDocumentAccess({ actor, documentId }) {
        return {
          accessType: 'owner',
          document: {
            id: documentId,
            ownerId: actor.id,
            title: 'Test',
            originalFilename: 'test.pdf',
            mimeType: 'application/pdf',
            sizeBytes: 12,
            sha256Checksum: 'a'.repeat(64),
            storageKey: '55555555-5555-4555-8555-555555555555.pdf',
            visibility: 'private',
          },
        };
      },
    },
    storageService: {
      async openStoredFileStream() {
        return {
          stream: fakeStream,
          sizeBytes: 12,
          mimeType: 'application/pdf',
          storageKey: '55555555-5555-4555-8555-555555555555.pdf',
        };
      },
    },
    auditRepository: {
      async appendAuditEvent() {
        throw new Error('Audit append failure');
      },
    },
    withTransactionFn: async (_pool, fn) => fn({ query: async () => ({ rows: [] }) }),
  });

  await assert.rejects(
    () =>
      docContentService.openAuthorizedDocumentContent({
        actor: { id: USER_A.id, email: USER_A.email, isActive: true },
        documentId: '66666666-6666-4666-8666-666666666666',
        mode: 'view',
      }),
    /Audit append failure/
  );
  assert.equal(destroyed, true);
});

test('Phase 7 Low-1 remediation: async stream error during audit transaction is caught fail-closed without unhandled error', async () => {
  const preAuditErrorStream = new PassThrough();
  const docContentService = createDocumentContentService({
    pool: {},
    documentAccessService: {
      async verifyDocumentAccess({ actor, documentId }) {
        return {
          accessType: 'owner',
          document: {
            id: documentId,
            ownerId: actor.id,
            title: 'Pre-Audit Stream Err',
            originalFilename: 'test.pdf',
            mimeType: 'application/pdf',
            sizeBytes: 12,
            sha256Checksum: 'b'.repeat(64),
            storageKey: '55555555-5555-4555-8555-555555555555.pdf',
            visibility: 'private',
          },
        };
      },
    },
    storageService: {
      async openStoredFileStream() {
        return {
          stream: preAuditErrorStream,
          sizeBytes: 12,
          mimeType: 'application/pdf',
          storageKey: '55555555-5555-4555-8555-555555555555.pdf',
        };
      },
    },
    auditRepository: {
      async appendAuditEvent() {
        // Trigger an async disk read error while audit transaction is still in flight
        preAuditErrorStream.emit('error', Object.assign(new Error('Mid-audit EIO'), { code: 'EIO' }));
        return {
          auditId: crypto.randomUUID(),
          sequenceNumber: 1,
        };
      },
    },
    withTransactionFn: async (_pool, fn) => fn({ query: async () => ({ rows: [] }) }),
  });

  await assert.rejects(
    () =>
      docContentService.openAuthorizedDocumentContent({
        actor: { id: USER_A.id, email: USER_A.email, isActive: true },
        documentId: '66666666-6666-4666-8666-666666666666',
        mode: 'download',
      }),
    (err) => err.statusCode === 500 && err.code === 'STORAGE_ERROR'
  );
  assert.equal(preAuditErrorStream.destroyed, true);
});
