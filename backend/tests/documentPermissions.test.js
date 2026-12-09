import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import request from 'supertest';
import { createApp } from '../src/app.js';
import { verifyConfig } from '../src/config/env.js';
import { createFixedWindowRateLimiter } from '../src/middleware/rateLimiter.js';
import { createAuditRepository } from '../src/repositories/audit.repository.js';
import { createAuthRepository } from '../src/repositories/auth.repository.js';
import { createDocumentRepository } from '../src/repositories/document.repository.js';
import {
  ACTIVE_GRANT_UNIQUE_CONSTRAINT,
  createPermissionRepository,
} from '../src/repositories/permission.repository.js';
import { createDocumentsRouter } from '../src/routes/documents.routes.js';
import { createPermissionsRouter } from '../src/routes/permissions.routes.js';
import { createDocumentService } from '../src/services/document.service.js';
import { createDocumentAccessService } from '../src/services/documentAccess.service.js';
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

function makePdfBuffer(label = 'Phase 6 Test PDF') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n(${label})\nendobj\n%%EOF\n`, 'utf8');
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

function createFullPhase6FakePool({ failOnAudit = false, uniqueViolationConstraint = false } = {}) {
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
    failOnAudit,
    uniqueViolationConstraint,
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
  }

  function runSql(sql, params = []) {
    hooks.queryCalls += 1;

    if (/^DELETE\s+FROM\s+public\.document_permissions/i.test(sql.trim())) {
      throw new Error('trustvault_app cannot DELETE from document_permissions');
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
      // Simulate ON DELETE CASCADE on document_permissions
      permissionRows = permissionRows.filter((p) => p.document_id !== docId);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('FROM public.documents d') && sql.includes('LEFT JOIN public.document_permissions p')) {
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

    if (sql.includes('FROM public.documents') && sql.includes('ORDER BY created_at DESC')) {
      const [ownerId, limit, offset] = params;
      const rows = [...documentsById.values()]
        .filter((d) => d.owner_id === ownerId)
        .sort((a, b) => b.created_at.getTime() - a.created_at.getTime() || b.id.localeCompare(a.id));
      return { rows: rows.slice(offset, offset + limit).map((r) => ({ ...r })) };
    }

    if (sql.includes('COUNT(*)::int AS total') && sql.includes('FROM public.documents') && !sql.includes('document_permissions')) {
      const [ownerId] = params;
      let total = 0;
      for (const row of documentsById.values()) {
        if (row.owner_id === ownerId) {
          total += 1;
        }
      }
      return { rows: [{ total }] };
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
      if (hooks.uniqueViolationConstraint !== false) {
        const err = new Error('Simulated 23505 error');
        err.code = '23505';
        if (typeof hooks.uniqueViolationConstraint === 'string') {
          err.constraint = hooks.uniqueViolationConstraint;
        }
        throw err;
      }
      const [documentId, granteeUserId, grantedByUserId, canView, canDownload] = params;
      const dup = permissionRows.find(
        (p) => p.document_id === documentId && p.grantee_user_id === granteeUserId && p.is_active === true
      );
      if (dup) {
        const err = new Error('duplicate key value violates unique constraint');
        err.code = '23505';
        err.constraint = ACTIVE_GRANT_UNIQUE_CONSTRAINT;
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
      if (existing.is_active === false) {
        const err = new Error('Historical rows are immutable');
        err.code = '42501';
        throw err;
      }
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

    if (sql.includes('FROM public.document_permissions p') && sql.includes('d.owner_id = $2') && sql.includes('LIMIT $3 OFFSET $4')) {
      const [docId, ownerId, limit, offset] = params;
      const doc = documentsById.get(docId);
      const rows =
        doc && doc.owner_id === ownerId
          ? permissionRows
              .filter((p) => p.document_id === docId && p.is_active === true)
              .sort((a, b) => b.granted_at.getTime() - a.granted_at.getTime() || b.id.localeCompare(a.id))
          : [];
      return {
        rows: rows.slice(offset, offset + limit).map((r) => {
          const u = usersById.get(r.grantee_user_id);
          return { ...r, grantee_email: u.email, grantee_full_name: u.full_name };
        }),
      };
    }

    if (sql.includes('COUNT(*)::int AS total') && sql.includes('d.owner_id = $2')) {
      const [docId, ownerId] = params;
      const doc = documentsById.get(docId);
      const total =
        doc && doc.owner_id === ownerId
          ? permissionRows.filter((p) => p.document_id === docId && p.is_active === true).length
          : 0;
      return { rows: [{ total }] };
    }

    if (sql.includes('FROM public.document_permissions p') && sql.includes('p.grantee_user_id = $1') && sql.includes('LIMIT $2 OFFSET $3')) {
      const [granteeId, limit, offset] = params;
      const rows = permissionRows
        .filter((p) => p.grantee_user_id === granteeId && p.is_active === true && documentsById.has(p.document_id))
        .sort((a, b) => b.granted_at.getTime() - a.granted_at.getTime() || b.id.localeCompare(a.id));
      return {
        rows: rows.slice(offset, offset + limit).map((r) => {
          const doc = documentsById.get(r.document_id);
          const owner = usersById.get(doc.owner_id);
          return {
            document_id: doc.id,
            document_title: doc.title,
            original_filename: doc.original_filename,
            mime_type: doc.mime_type,
            size_bytes: doc.size_bytes,
            document_created_at: doc.created_at,
            document_updated_at: doc.updated_at,
            owner_id: owner.id,
            owner_email: owner.email,
            owner_full_name: owner.full_name,
            permission_id: r.id,
            can_view: r.can_view,
            can_download: r.can_download,
            granted_at: r.granted_at,
            permission_updated_at: r.updated_at,
          };
        }),
      };
    }

    if (sql.includes('COUNT(*)::int AS total') && sql.includes('p.grantee_user_id = $1')) {
      const [granteeId] = params;
      const total = permissionRows.filter(
        (p) => p.grantee_user_id === granteeId && p.is_active === true && documentsById.has(p.document_id)
      ).length;
      return { rows: [{ total }] };
    }

    if (sql.includes('FROM public.append_audit_log')) {
      if (hooks.failOnAudit) {
        throw new Error('Simulated append_audit_log failure');
      }
      const entry = {
        audit_id: crypto.randomUUID(),
        audit_sequence_number: auditRows.length + 1,
        audit_previous_hash: '0'.repeat(64),
        audit_entry_hash: 'f'.repeat(64),
        audit_created_at: new Date(),
        action: params[0],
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

function assertNoSecretOrInternalLeak(payloadOrText, { privateDir, storageKeys = [], tokens = [] }) {
  const serialized = typeof payloadOrText === 'string' ? payloadOrText : JSON.stringify(payloadOrText);
  assert.equal(serialized.includes('password_hash'), false);
  assert.equal(serialized.includes('passwordHash'), false);
  assert.equal(serialized.includes('$2b$12$'), false);
  assert.equal(serialized.includes('storage_key'), false);
  assert.equal(serialized.includes('storageKey'), false);
  assert.equal(serialized.includes(privateDir), false);
  assert.equal(/\bat\s+[A-Za-z0-9_.]+\s+\(/.test(serialized), false);
  for (const key of storageKeys) {
    assert.equal(serialized.includes(key), false);
  }
  for (const token of tokens) {
    assert.equal(serialized.includes(token), false);
  }
}

async function withPhase6Harness(fn, { poolOptions = {}, customRateLimiters = null } = {}) {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'trustvault-phase6-'));
  const privateDir = path.join(tempRoot, 'private');
  await fs.mkdir(privateDir, { recursive: true });

  try {
    const config = createTestConfig(privateDir);
    const pool = createFullPhase6FakePool(poolOptions);
    const { logger, entries: logEntries } = createCaptureLogger();

    const tokenA = makeRawToken('a');
    const tokenB = makeRawToken('b');
    const tokenC = makeRawToken('c');
    const tokenInactive = makeRawToken('d');
    const tokenExpired = makeRawToken('e');
    const tokenRevoked = makeRawToken('f');

    pool.seedSession({ rawToken: tokenA, userId: USER_A.id });
    pool.seedSession({ rawToken: tokenB, userId: USER_B.id });
    pool.seedSession({ rawToken: tokenC, userId: USER_C.id });
    pool.seedSession({ rawToken: tokenInactive, userId: USER_INACTIVE.id });
    pool.seedSession({ rawToken: tokenExpired, userId: USER_A.id, expiresAt: new Date(Date.now() - 60000) });
    pool.seedSession({ rawToken: tokenRevoked, userId: USER_A.id, revokedAt: new Date(Date.now() - 10000) });

    const permissionRepository = createPermissionRepository({ pool, logger });
    const accessService = createDocumentAccessService({ pool, permissionRepository, logger });

    let app;
    if (customRateLimiters) {
      const authRepository = createAuthRepository({ pool, logger });
      const sessionService = createSessionService({
        authRepository,
        sessionTtlMs: config.auth.sessionTtlMs,
        logger,
      });
      const auditRepository = createAuditRepository({ logger });
      const permissionService = createPermissionService({
        pool,
        permissionRepository,
        auditRepository,
        logger,
      });
      const permissionsRouter = createPermissionsRouter({
        config,
        sessionService,
        permissionService,
        rateLimiters: customRateLimiters,
        logger,
      });
      const storageService = createStorageService({
        privateDir: config.storage.privateDir,
        maxDocumentSizeBytes: config.storage.maxDocumentSizeBytes,
        logger,
      });
      const documentRepository = createDocumentRepository({ pool, auditRepository, logger });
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
      app = createApp({ config, pool, permissionsRouter, documentsRouter, logger });
    } else {
      app = createApp({ config, pool, logger });
    }

    async function uploadAs(token, title = 'Confidential Report') {
      const res = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${token}`)
        .set('Origin', config.cors.origin)
        .set(config.csrf.headerName, '1')
        .field('title', title)
        .attach('file', makePdfBuffer(title), {
          filename: `${title.toLowerCase().replace(/\s+/g, '-')}.pdf`,
          contentType: 'application/pdf',
        });
      assert.equal(res.status, 201);
      return res.body.document;
    }

    await fn({
      app,
      config,
      pool,
      privateDir,
      logEntries,
      accessService,
      uploadAs,
      origin: config.cors.origin,
      csrfHeader: config.csrf.headerName,
      tokens: {
        userA: tokenA,
        userB: tokenB,
        userC: tokenC,
        inactive: tokenInactive,
        expired: tokenExpired,
        revoked: tokenRevoked,
      },
    });
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
}

test('Task 6.4 route ordering, auth, and CSRF protections enforce boundaries across all 6 endpoints', async () => {
  await withPhase6Harness(async ({ app, pool, uploadAs, origin, csrfHeader, tokens }) => {
    assert.equal(pool.hooks.queryCalls, 0);
    assert.equal(pool.hooks.connectCalls, 0);

    const doc = await uploadAs(tokens.userA, 'Route Test Doc');

    // /api/documents/shared must NOT hit GET /:documentId UUID validation
    const sharedEmpty = await request(app)
      .get('/api/documents/shared')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(sharedEmpty.status, 200);
    assert.deepEqual(sharedEmpty.body, {
      documents: [],
      pagination: { limit: 20, offset: 0, total: 0 },
    });

    // Non-shared single segment still reaches /:documentId UUID validation cleanly
    const badDocId = await request(app)
      .get('/api/documents/not-a-uuid')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(badDocId.status, 400);

    // 401 on unauthenticated, malformed, duplicate, expired, revoked, inactive sessions
    const badAuthCookies = [
      null,
      'tv_sid=bad-token',
      `tv_sid=${tokens.userA}; tv_sid=${tokens.userA}`,
      `tv_sid=${tokens.expired}`,
      `tv_sid=${tokens.revoked}`,
      `tv_sid=${tokens.inactive}`,
    ];
    for (const cookie of badAuthCookies) {
      const checks = [
        request(app).get('/api/documents/shared'),
        request(app).get(`/api/documents/${doc.id}/recipients/lookup?email=bob@example.com`),
        request(app).get(`/api/documents/${doc.id}/permissions`),
        request(app)
          .post(`/api/documents/${doc.id}/permissions`)
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .send({ granteeEmail: USER_B.email, canView: true, canDownload: false }),
        request(app)
          .patch(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
          .set('Origin', origin)
          .set(csrfHeader, '1')
          .send({ canView: true, canDownload: true }),
        request(app)
          .delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
          .set('Origin', origin)
          .set(csrfHeader, '1'),
      ];
      for (const r of checks) {
        if (cookie) {
          r.set('Cookie', cookie);
        }
        const res = await r;
        assert.equal(res.status, 401);
        assert.equal(res.body.error.code, 'AUTH_REQUIRED');
      }
    }

    // 403 CSRF/CORS protections on POST, PATCH, DELETE mutations
    const mutationRequests = [
      () => request(app).post(`/api/documents/${doc.id}/permissions`).set('Cookie', `tv_sid=${tokens.userA}`),
      () => request(app).patch(`/api/documents/${doc.id}/permissions/${USER_B.id}`).set('Cookie', `tv_sid=${tokens.userA}`),
      () => request(app).delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`).set('Cookie', `tv_sid=${tokens.userA}`),
    ];
    for (const makeReq of mutationRequests) {
      const noOrigin = await makeReq().set(csrfHeader, '1').send({ canView: true, canDownload: false });
      assert.equal(noOrigin.status, 403);
      assert.equal(noOrigin.body.error.code, 'CSRF_VALIDATION_FAILED');

      const badOrigin = await makeReq().set('Origin', 'https://evil.example').set(csrfHeader, '1').send({});
      assert.equal(badOrigin.status, 403);
      assert.equal(badOrigin.body.error.code, 'CORS_ORIGIN_DENIED');

      const noCsrfHeader = await makeReq().set('Origin', origin).send({});
      assert.equal(noCsrfHeader.status, 403);
      assert.equal(noCsrfHeader.body.error.code, 'CSRF_VALIDATION_FAILED');
    }
  });
});

test('Phase 6 sharing, independent view/download permissions, strict shared allowlist, owner-only guards, and immediate revocation work end-to-end', async () => {
  await withPhase6Harness(async ({ app, pool, privateDir, uploadAs, accessService, origin, csrfHeader, tokens }) => {
    const docA = await uploadAs(tokens.userA, 'Board Deck');
    const docC = await uploadAs(tokens.userC, 'Charlie Private');
    const docAStorageKey = pool.getDocumentsById().get(docA.id).storage_key;

    // 1. Recipient lookup: owner succeeds, non-owners blocked 403, self/unknown/inactive handled safely
    const lookupOk = await request(app)
      .get(`/api/documents/${docA.id}/recipients/lookup?email=BOB@example.com`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(lookupOk.status, 200);
    assert.deepEqual(lookupOk.body, {
      user: { id: USER_B.id, email: USER_B.email, fullName: USER_B.full_name },
    });
    assertNoSecretOrInternalLeak(lookupOk.body, { privateDir, tokens: [tokens.userA] });

    const lookupUnknown = await request(app)
      .get(`/api/documents/${docA.id}/recipients/lookup?email=nobody@example.com`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    const lookupInactive = await request(app)
      .get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_INACTIVE.email}`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(lookupUnknown.status, 404);
    assert.equal(lookupInactive.status, 404);
    assert.equal(lookupUnknown.body.error.code, 'USER_NOT_FOUND');
    assert.equal(lookupInactive.body.error.code, 'USER_NOT_FOUND');
    assert.equal(lookupUnknown.body.error.message, lookupInactive.body.error.message);

    const lookupByOutsider = await request(app)
      .get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_B.email}`)
      .set('Cookie', `tv_sid=${tokens.userC}`);
    assert.equal(lookupByOutsider.status, 403);

    // 2. Owner shares docA with Bob (view-only) and Charlie (download-only)
    const shareBob = await request(app)
      .post(`/api/documents/${docA.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    assert.equal(shareBob.status, 201);
    assert.equal(shareBob.body.permission.canView, true);
    assert.equal(shareBob.body.permission.canDownload, false);
    assertNoSecretOrInternalLeak(shareBob.body, { privateDir, storageKeys: [docAStorageKey] });

    const shareCharlie = await request(app)
      .post(`/api/documents/${docA.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_C.email, canView: false, canDownload: true });
    assert.equal(shareCharlie.status, 201);
    assert.equal(shareCharlie.body.permission.canView, false);
    assert.equal(shareCharlie.body.permission.canDownload, true);

    // Duplicate POST -> 409 PERMISSION_ALREADY_EXISTS
    const dupShare = await request(app)
      .post(`/api/documents/${docA.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: true });
    assert.equal(dupShare.status, 409);
    assert.equal(dupShare.body.error.code, 'PERMISSION_ALREADY_EXISTS');

    // 3. Shared recipient CANNOT access owner's detail metadata route GET /api/documents/:documentId in Phase 6
    const bobDetailDenied = await request(app)
      .get(`/api/documents/${docA.id}`)
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(bobDetailDenied.status, 403);

    // 4. Shared listing matches Decision 1 explicit allowlist & excludes Charlie's unshared doc
    const bobShared = await request(app)
      .get(`/api/documents/shared?ownerId=${USER_C.id}`)
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(bobShared.status, 200);
    assert.equal(bobShared.body.documents.length, 1);
    assert.equal(bobShared.body.documents[0].document.id, docA.id);
    assert.deepEqual(Object.keys(bobShared.body.documents[0].document).sort(), [
      'createdAt',
      'id',
      'mimeType',
      'originalFilename',
      'sizeBytes',
      'title',
      'updatedAt',
    ]);
    assert.deepEqual(bobShared.body.documents[0].owner, {
      id: USER_A.id,
      email: USER_A.email,
      fullName: USER_A.full_name,
    });
    assert.equal(bobShared.body.documents[0].permission.canView, true);
    assert.equal(bobShared.body.documents[0].permission.canDownload, false);
    assertNoSecretOrInternalLeak(bobShared.body, { privateDir, storageKeys: [docAStorageKey] });
    assert.equal(JSON.stringify(bobShared.body).includes(docC.id), false);

    // 5. Download-only Charlie verification via DocumentAccessService & owner-detail denial
    await assert.rejects(
      () => accessService.verifyDocumentAccess({ actor: { id: USER_C.id }, documentId: docA.id, requiredPermission: 'view' }),
      { statusCode: 403 }
    );
    assert.equal(
      (await accessService.verifyDocumentAccess({ actor: { id: USER_C.id }, documentId: docA.id, requiredPermission: 'download' })).allowed,
      true
    );
    const charlieDetailDenied = await request(app)
      .get(`/api/documents/${docA.id}`)
      .set('Cookie', `tv_sid=${tokens.userC}`);
    assert.equal(charlieDetailDenied.status, 403);

    // 6. Owner permission list works for owner, denied 403 for recipients even with view+download
    const patchBobBoth = await request(app)
      .patch(`/api/documents/${docA.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchBobBoth.status, 200);
    assert.equal(patchBobBoth.body.permission.canView, true);
    assert.equal(patchBobBoth.body.permission.canDownload, true);

    const ownerPermList = await request(app)
      .get(`/api/documents/${docA.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(ownerPermList.status, 200);
    assert.equal(ownerPermList.body.permissions.length, 2);

    // Non-owner recipient with BOTH view + download STILL blocked 403 on all management endpoints
    const nonOwnerMgmt = [
      request(app).get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_C.email}`).set('Cookie', `tv_sid=${tokens.userB}`),
      request(app).get(`/api/documents/${docA.id}/permissions`).set('Cookie', `tv_sid=${tokens.userB}`),
      request(app)
        .post(`/api/documents/${docA.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userB}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_INACTIVE.email, canView: true, canDownload: false }),
      request(app)
        .patch(`/api/documents/${docA.id}/permissions/${USER_C.id}`)
        .set('Cookie', `tv_sid=${tokens.userB}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ canView: true, canDownload: true }),
      request(app)
        .delete(`/api/documents/${docA.id}/permissions/${USER_C.id}`)
        .set('Cookie', `tv_sid=${tokens.userB}`)
        .set('Origin', origin)
        .set(csrfHeader, '1'),
    ];
    for (const r of nonOwnerMgmt) {
      const res = await r;
      assert.equal(res.status, 403);
      assert.equal(res.body.error.code, 'FORBIDDEN');
    }

    // Unchanged PATCH does not create redundant history/audit
    const historyLenBeforeNoop = pool.getPermissionRows().length;
    const auditLenBeforeNoop = pool.getAuditRows().length;
    const noopRes = await request(app)
      .patch(`/api/documents/${docA.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(noopRes.status, 200);
    assert.equal(pool.getPermissionRows().length, historyLenBeforeNoop);
    assert.equal(pool.getAuditRows().length, auditLenBeforeNoop);

    // 7. Immediate revocation -> active session Bob loses shared list visibility & access immediately
    const revokeRes = await request(app)
      .delete(`/api/documents/${docA.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ reason: 'Review complete' });
    assert.equal(revokeRes.status, 200);
    assert.equal(revokeRes.body.revoked, true);
    assert.equal(revokeRes.body.permission.isActive, false);
    assert.equal(revokeRes.body.permission.revokeReason, 'Review complete');
    assert.deepEqual(revokeRes.body.permission.grantee, {
      id: USER_B.id,
      email: USER_B.email,
      fullName: USER_B.full_name,
    });
    assert.equal(revokeRes.body.permission.granteeUserId, undefined);

    // Immediate next check fails 403 and disappears from /shared
    await assert.rejects(
      () => accessService.verifyDocumentAccess({ actor: { id: USER_B.id }, documentId: docA.id, requiredPermission: 'view' }),
      { statusCode: 403 }
    );
    await assert.rejects(
      () => accessService.verifyDocumentAccess({ actor: { id: USER_B.id }, documentId: docA.id, requiredPermission: 'download' }),
      { statusCode: 403 }
    );
    const bobSharedAfterRevoke = await request(app)
      .get('/api/documents/shared')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(bobSharedAfterRevoke.status, 200);
    assert.deepEqual(bobSharedAfterRevoke.body.documents, []);

    // Repeated revocation returns 404 PERMISSION_NOT_FOUND
    const repeatRevoke = await request(app)
      .delete(`/api/documents/${docA.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(repeatRevoke.status, 404);
    assert.equal(repeatRevoke.body.error.code, 'PERMISSION_NOT_FOUND');

    // Revoke with NO body also succeeds for Charlie
    const revokeCharlieNoBody = await request(app)
      .delete(`/api/documents/${docA.id}/permissions/${USER_C.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(revokeCharlieNoBody.status, 200);
    assert.equal(revokeCharlieNoBody.body.permission.revokeReason, null);

    // Re-share after revocation creates a fresh active grant (201)
    const reshareBob = await request(app)
      .post(`/api/documents/${docA.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    assert.equal(reshareBob.status, 201);

    // Deleting the document removes it cleanly from shared listing
    const deleteDocA = await request(app)
      .delete(`/api/documents/${docA.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(deleteDocA.status, 200);

    const bobAfterDelete = await request(app)
      .get('/api/documents/shared')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(bobAfterDelete.status, 200);
    assert.deepEqual(bobAfterDelete.body.documents, []);
  });
});

test('Input validation, adversarial IDOR/body manipulation, audit rollback, Decision 3, and rate limiting behave safely without leaks', async () => {
  // 1. Validation & adversarial body/query checks
  await withPhase6Harness(async ({ app, uploadAs, origin, csrfHeader, tokens }) => {
    const doc = await uploadAs(tokens.userA, 'Validation Doc');

    // Invalid body shapes / fields on POST & PATCH & DELETE
    const invalidPosts = [
      [],
      'not-json-object',
      { granteeEmail: USER_B.email, canView: false, canDownload: false },
      { granteeEmail: USER_B.email, canView: 'true', canDownload: false },
      { granteeEmail: USER_B.email, canView: true },
      { granteeEmail: USER_B.email, canView: true, canDownload: false, granteeUserId: USER_B.id },
      { granteeEmail: USER_B.email, canView: true, canDownload: false, ownerId: USER_B.id },
      { granteeEmail: USER_A.email, canView: true, canDownload: false },
      { granteeEmail: 'invalid-email', canView: true, canDownload: false },
    ];
    for (const payload of invalidPosts) {
      const res = await request(app)
        .post(`/api/documents/${doc.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send(payload);
      assert.equal(res.status, 400);
    }

    // Invalid Content-Type on DELETE with payload
    const badDeleteContentType = await request(app)
      .delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('Content-Type', 'text/plain')
      .send('reason=invalid');
    assert.equal(badDeleteContentType.status, 400);

    // Overlong reason / control chars on DELETE
    const longReason = await request(app)
      .delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ reason: 'R'.repeat(256) });
    assert.equal(longReason.status, 400);

    // Invalid UUID path params & query pagination
    const invalidId = await request(app)
      .get('/api/documents/not-a-uuid/permissions')
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(invalidId.status, 400);

    const invalidSharedPagination = await request(app)
      .get('/api/documents/shared?limit=0')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(invalidSharedPagination.status, 400);

    const dupSharedPagination = await request(app)
      .get('/api/documents/shared?limit=5&limit=10')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(dupSharedPagination.status, 400);
  });

  // 2. Audit failure rolls back share mutation cleanly
  await withPhase6Harness(
    async ({ app, pool, privateDir, origin, csrfHeader, tokens }) => {
      const uploadRes = await request(app)
        .post('/api/documents')
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .field('title', 'Rollback Check')
        .attach('file', makePdfBuffer('Rollback'), { filename: 'rb.pdf', contentType: 'application/pdf' });
      // Upload itself calls append_audit_log; enable failOnAudit AFTER upload
      assert.equal(uploadRes.status, 201);
      const doc = uploadRes.body.document;

      pool.hooks.failOnAudit = true;
      const shareFail = await request(app)
        .post(`/api/documents/${doc.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: true });
      assert.equal(shareFail.status, 500);
      assert.equal(shareFail.body.error.code, 'DATABASE_ERROR');
      assert.equal(pool.getPermissionRows().length, 0);
      assertNoSecretOrInternalLeak(shareFail.body, { privateDir, tokens: [tokens.userA] });
    }
  );

  // 3. Decision 3: non-target 23505 HTTP response is 500 DATABASE_ERROR, not 409 PERMISSION_ALREADY_EXISTS
  await withPhase6Harness(async ({ app, pool, uploadAs, origin, csrfHeader, tokens }) => {
    const doc = await uploadAs(tokens.userA, 'Constraint Test');
    pool.hooks.uniqueViolationConstraint = 'unrelated_unique_constraint';

    const res = await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    assert.equal(res.status, 500);
    assert.equal(res.body.error.code, 'DATABASE_ERROR');
  });

  // 4. Rate limiting on lookup & mutations enforces 429 + Retry-After and leaks zero emails/tokens in logs
  await withPhase6Harness(
    async ({ app, uploadAs, logEntries, privateDir, origin, csrfHeader, tokens }) => {
      const doc = await uploadAs(tokens.userA, 'Rate Limit Doc');

      // Lookup limit max = 2
      const l1 = await request(app)
        .get(`/api/documents/${doc.id}/recipients/lookup?email=${USER_B.email}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(l1.status, 200);
      const l2 = await request(app)
        .get(`/api/documents/${doc.id}/recipients/lookup?email=${USER_C.email}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(l2.status, 200);
      const l3 = await request(app)
        .get(`/api/documents/${doc.id}/recipients/lookup?email=other@example.com`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(l3.status, 429);
      assert.equal(l3.body.error.code, 'RATE_LIMIT_EXCEEDED');
      assert.equal(Number.parseInt(l3.headers['retry-after'], 10) >= 1, true);

      // Mutation limit max = 2
      const m1 = await request(app)
        .post(`/api/documents/${doc.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
      assert.equal(m1.status, 201);
      const m2 = await request(app)
        .patch(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ canView: true, canDownload: true });
      assert.equal(m2.status, 200);
      const m3 = await request(app)
        .delete(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1');
      assert.equal(m3.status, 429);
      assert.equal(m3.body.error.code, 'RATE_LIMIT_EXCEEDED');
      assert.equal(Number.parseInt(m3.headers['retry-after'], 10) >= 1, true);

      // Verify logs never contain session tokens, passwords, or target lookup email
      const logSerialized = JSON.stringify(logEntries);
      assertNoSecretOrInternalLeak(logSerialized, {
        privateDir,
        tokens: [tokens.userA, tokens.userB, tokens.userC],
      });
      assert.equal(logSerialized.includes('other@example.com'), false);
    },
    {
      customRateLimiters: {
        lookupActorLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 2, maxEntries: 100 }),
        lookupIpLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 10, maxEntries: 100 }),
        mutationActorLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 2, maxEntries: 100 }),
        mutationIpLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 10, maxEntries: 100 }),
      },
    }
  );
});


test('Task 6.6 adversarial checks: spoofed headers, method tampering, missing/ineligible documents, and PATCH validation fail closed', async () => {
  await withPhase6Harness(async ({ app, pool, uploadAs, origin, csrfHeader, tokens }) => {
    const doc = await uploadAs(tokens.userA, 'Adversarial Doc');

    // Spoofed identity/permission headers cannot authorize unauthenticated or non-owner requests
    const spoofedUnauth = await request(app)
      .get('/api/documents/shared')
      .set('X-User-Id', USER_A.id)
      .set('X-Permissions', 'view,download,manage');
    assert.equal(spoofedUnauth.status, 401);

    const spoofedOwnerShare = await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userB}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('X-User-Id', USER_A.id)
      .set('X-Owner-Id', USER_A.id)
      .send({ granteeEmail: USER_C.email, canView: true, canDownload: true });
    assert.equal(spoofedOwnerShare.status, 403);

    // Unsupported HTTP method PUT does not bypass PATCH/POST guards
    const putAttempt = await request(app)
      .put(`/api/documents/${doc.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(putAttempt.status, 404);

    // PATCH validation: false/false, non-boolean, unexpected fields, bad granteeUserId
    const badPatchCases = [
      { path: `/api/documents/${doc.id}/permissions/not-uuid`, body: { canView: true, canDownload: false } },
      { path: `/api/documents/${doc.id}/permissions/${USER_B.id}`, body: { canView: false, canDownload: false } },
      { path: `/api/documents/${doc.id}/permissions/${USER_B.id}`, body: { canView: 1, canDownload: false } },
      { path: `/api/documents/${doc.id}/permissions/${USER_B.id}`, body: { canView: true, canDownload: true, extra: true } },
    ];
    for (const c of badPatchCases) {
      const res = await request(app)
        .patch(c.path)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send(c.body);
      assert.equal(res.status, 400);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }

    // Missing document returns 404 across lookup, list, share, patch, delete
    const missingDocId = '99999999-9999-4999-8999-999999999999';
    const missingChecks = [
      request(app).get(`/api/documents/${missingDocId}/recipients/lookup?email=${USER_B.email}`).set('Cookie', `tv_sid=${tokens.userA}`),
      request(app).get(`/api/documents/${missingDocId}/permissions`).set('Cookie', `tv_sid=${tokens.userA}`),
      request(app)
        .post(`/api/documents/${missingDocId}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: false }),
      request(app)
        .patch(`/api/documents/${missingDocId}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ canView: true, canDownload: true }),
      request(app)
        .delete(`/api/documents/${missingDocId}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1'),
    ];
    for (const r of missingChecks) {
      const res = await r;
      assert.equal(res.status, 404);
      assert.equal(res.body.error.code, 'DOCUMENT_NOT_FOUND');
    }

    // Ineligible document visibility (!== 'private') returns 409 DOCUMENT_NOT_ELIGIBLE
    pool.getDocumentsById().get(doc.id).visibility = 'public';
    const ineligibleShare = await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    assert.equal(ineligibleShare.status, 409);
    assert.equal(ineligibleShare.body.error.code, 'DOCUMENT_NOT_ELIGIBLE');
  });
});


test('L-05: IP and actor quotas do not consume each other when blocked, enforce IP limits across actors, and support bounded expiry', async () => {
  let currentNowMs = 1700000000000;
  const nowFn = () => currentNowMs;

  const lookupIpLimiter = createFixedWindowRateLimiter({
    windowMs: 60000,
    maxRequests: 2,
    maxEntries: 2,
    nowFn,
  });
  const lookupActorLimiter = createFixedWindowRateLimiter({
    windowMs: 60000,
    maxRequests: 2,
    maxEntries: 2,
    nowFn,
  });
  const mutationIpLimiter = createFixedWindowRateLimiter({
    windowMs: 60000,
    maxRequests: 2,
    maxEntries: 2,
    nowFn,
  });
  const mutationActorLimiter = createFixedWindowRateLimiter({
    windowMs: 60000,
    maxRequests: 2,
    maxEntries: 2,
    nowFn,
  });

  await withPhase6Harness(
    async ({ app, uploadAs, origin, csrfHeader, tokens }) => {
      const docA = await uploadAs(tokens.userA, 'Alice Doc');
      const docC = await uploadAs(tokens.userC, 'Charlie Doc');

      // Exhaust lookup IP limit (max=2) across 2 distinct actors (User A then User C)
      const la = await request(app)
        .get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_B.email}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(la.status, 200);
      const lc = await request(app)
        .get(`/api/documents/${docC.id}/recipients/lookup?email=${USER_B.email}`)
        .set('Cookie', `tv_sid=${tokens.userC}`);
      assert.equal(lc.status, 200);

      // 3rd request from User A hits IP limit (count=2); User A actor count MUST remain 1 (not incremented to 2)
      const ipBlockedLookup = await request(app)
        .get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_B.email}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(ipBlockedLookup.status, 429);
      assert.equal(ipBlockedLookup.body.error.code, 'RATE_LIMIT_EXCEEDED');
      assert.equal(lookupActorLimiter.check(`actor:${USER_A.id}`).count, 1);

      // Advance window -> expired entries cleared; now exhaust User A actor quota while IP max=10 or reset
      currentNowMs += 61000;
      const la1 = await request(app)
        .get(`/api/documents/${docA.id}/recipients/lookup?email=${USER_B.email}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(la1.status, 200);
      assert.equal(lookupIpLimiter.check('ip:127.0.0.1').count, 1);

      // Simulate IP quota remaining = 10 by creating a separate harness where actor=1, ip=5
    },
    {
      customRateLimiters: {
        lookupActorLimiter,
        lookupIpLimiter,
        mutationActorLimiter,
        mutationIpLimiter,
      },
    }
  );

  // Verify actor-blocked request does NOT consume IP quota, and mutation IP limit enforces across distinct users
  await withPhase6Harness(
    async ({ app, uploadAs, origin, csrfHeader, tokens }) => {
      const docA = await uploadAs(tokens.userA, 'Quota Doc A');
      const docC = await uploadAs(tokens.userC, 'Quota Doc C');

      // Actor max = 1, IP max = 3: first mutation uses actor(A)=1, ip=1
      const mA1 = await request(app)
        .post(`/api/documents/${docA.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
      assert.equal(mA1.status, 201);

      // Second mutation by User A blocked by actor limiter -> must NOT consume IP quota (IP count stays 1)
      const mA2Blocked = await request(app)
        .patch(`/api/documents/${docA.id}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ canView: true, canDownload: true });
      assert.equal(mA2Blocked.status, 429);
      assert.equal(mA2Blocked.body.error.code, 'RATE_LIMIT_EXCEEDED');

      // User C still has full actor quota AND IP still has 2 slots left (slots 2 & 3 succeed, then IP blocks on 4th)
      const mC1 = await request(app)
        .post(`/api/documents/${docC.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userC}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
      assert.equal(mC1.status, 201);

      // Distinct actor User B consumes IP slot 3 (e.g., on lookup if shared IP limiter or User B doc mutation)
      const docB = await uploadAs(tokens.userB, 'Quota Doc B');
      const mB1 = await request(app)
        .post(`/api/documents/${docB.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userB}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_A.email, canView: true, canDownload: false });
      assert.equal(mB1.status, 201);

      // 4th total request across actors hits IP max=3
      const mB2IpBlocked = await request(app)
        .delete(`/api/documents/${docB.id}/permissions/${USER_A.id}`)
        .set('Cookie', `tv_sid=${tokens.userB}`)
        .set('Origin', origin)
        .set(csrfHeader, '1');
      assert.equal(mB2IpBlocked.status, 429);
    },
    {
      customRateLimiters: {
        lookupActorLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 5, maxEntries: 2 }),
        lookupIpLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 5, maxEntries: 2 }),
        mutationActorLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 1, maxEntries: 2 }),
        mutationIpLimiter: createFixedWindowRateLimiter({ windowMs: 60000, maxRequests: 3, maxEntries: 2 }),
      },
    }
  );
});

test('Section 9 missing HTTP & lifecycle scenarios: lookup validation, inactive grantee, pagination/ordering, PATCH/DELETE edges, audit fields, log hygiene, and eligibility', async () => {
  await withPhase6Harness(async ({ app, pool, privateDir, logEntries, uploadAs, origin, csrfHeader, tokens }) => {
    const doc1 = await uploadAs(tokens.userA, 'First Doc');
    const doc2 = await uploadAs(tokens.userA, 'Second Doc');
    const doc3 = await uploadAs(tokens.userA, 'Third Doc');

    // 9.1 Lookup HTTP validation cases
    const badLookupQueries = [
      `/api/documents/${doc1.id}/recipients/lookup`,
      `/api/documents/${doc1.id}/recipients/lookup?email=`,
      `/api/documents/${doc1.id}/recipients/lookup?email=a@example.com&email=b@example.com`,
      `/api/documents/${doc1.id}/recipients/lookup?email[a]=b@example.com`,
      `/api/documents/${doc1.id}/recipients/lookup?email=*@example.com`,
      `/api/documents/${doc1.id}/recipients/lookup?email=%25@example.com`,
      `/api/documents/${doc1.id}/recipients/lookup?email=${USER_A.email}`,
      `/api/documents/not-a-uuid/recipients/lookup?email=${USER_B.email}`,
    ];
    for (const url of badLookupQueries) {
      const res = await request(app).get(url).set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(res.status, 400, `Expected 400 for lookup URL ${url}, got ${res.status}`);
      assert.equal(res.body.error.code, 'VALIDATION_ERROR');
    }

    // POST sharing to inactive vs unknown returns identical 404 USER_NOT_FOUND
    const postUnknown = await request(app)
      .post(`/api/documents/${doc1.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: 'noone@example.com', canView: true, canDownload: false });
    const postInactive = await request(app)
      .post(`/api/documents/${doc1.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_INACTIVE.email, canView: true, canDownload: false });
    assert.equal(postUnknown.status, 404);
    assert.equal(postInactive.status, 404);
    assert.equal(postUnknown.body.error.code, 'USER_NOT_FOUND');
    assert.equal(postInactive.body.error.code, 'USER_NOT_FOUND');
    assert.equal(postUnknown.body.error.message, postInactive.body.error.message);

    // 9.3 Pagination & newest-first ordering across GET /shared and GET /:docId/permissions
    for (const d of [doc1, doc2, doc3]) {
      const sRes = await request(app)
        .post(`/api/documents/${d.id}/permissions`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
      assert.equal(sRes.status, 201);
    }
    // Also share doc1 with Charlie so doc1 has 2 grantees for owner permissions pagination test
    const sCharlie = await request(app)
      .post(`/api/documents/${doc1.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_C.email, canView: false, canDownload: true });
    assert.equal(sCharlie.status, 201);

    const sharedDefault = await request(app).get('/api/documents/shared').set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(sharedDefault.status, 200);
    assert.deepEqual(sharedDefault.body.documents.map((x) => x.document.title), ['Third Doc', 'Second Doc', 'First Doc']);
    assert.deepEqual(sharedDefault.body.pagination, { limit: 20, offset: 0, total: 3 });

    const sharedSliced = await request(app)
      .get('/api/documents/shared?limit=1&offset=1')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(sharedSliced.status, 200);
    assert.deepEqual(sharedSliced.body.documents.map((x) => x.document.title), ['Second Doc']);
    assert.deepEqual(sharedSliced.body.pagination, { limit: 1, offset: 1, total: 3 });

    const sharedEmptyPage = await request(app)
      .get('/api/documents/shared?limit=20&offset=50')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(sharedEmptyPage.status, 200);
    assert.deepEqual(sharedEmptyPage.body.documents, []);

    const ownerPermsSlice = await request(app)
      .get(`/api/documents/${doc1.id}/permissions?limit=1&offset=1`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(ownerPermsSlice.status, 200);
    assert.equal(ownerPermsSlice.body.permissions.length, 1);
    assert.deepEqual(ownerPermsSlice.body.pagination, { limit: 1, offset: 1, total: 2 });

    for (const q of ['limit=-1', 'limit=101', 'limit=abc', 'limit=1.5', 'limit=0', 'offset=-1', 'offset=1000001', 'offset=0&offset=1']) {
      const rOwner = await request(app)
        .get(`/api/documents/${doc1.id}/permissions?${q}`)
        .set('Cookie', `tv_sid=${tokens.userA}`);
      assert.equal(rOwner.status, 400);
      const rShared = await request(app)
        .get(`/api/documents/shared?${q}`)
        .set('Cookie', `tv_sid=${tokens.userB}`);
      assert.equal(rShared.status, 400);
    }

    // 9.2 Inactive grantee lifecycle: Bob deactivated after active share
    pool.getUsersById().get(USER_B.id).is_active = false;
    const patchInactiveBob = await request(app)
      .patch(`/api/documents/${doc1.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchInactiveBob.status, 404);
    assert.equal(patchInactiveBob.body.error.code, 'USER_NOT_FOUND');

    const bobInactiveHttpDenied = await request(app)
      .get('/api/documents/shared')
      .set('Cookie', `tv_sid=${tokens.userB}`);
    assert.equal(bobInactiveHttpDenied.status, 401);

    const ownerSeesBeforeRevoke = await request(app)
      .get(`/api/documents/${doc1.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`);
    assert.equal(ownerSeesBeforeRevoke.status, 200);
    assert.equal(ownerSeesBeforeRevoke.body.permissions.some((p) => p.grantee.id === USER_B.id), true);

    const revokeInactiveBob = await request(app)
      .delete(`/api/documents/${doc1.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(revokeInactiveBob.status, 200);
    assert.equal(revokeInactiveBob.body.permission.grantee.id, USER_B.id);

    // Re-activate Bob for further tests on doc2/doc3
    pool.getUsersById().get(USER_B.id).is_active = true;

    // 9.4 PATCH & DELETE edge cases
    // PATCH when no active permission (Bob on doc1 was just revoked) -> 404 PERMISSION_NOT_FOUND
    const patchRevoked = await request(app)
      .patch(`/api/documents/${doc1.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchRevoked.status, 404);
    assert.equal(patchRevoked.body.error.code, 'PERMISSION_NOT_FOUND');

    // PATCH for nonexistent user UUID -> 404 USER_NOT_FOUND
    const patchNoUser = await request(app)
      .patch(`/api/documents/${doc1.id}/permissions/99999999-9999-4999-8999-999999999999`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchNoUser.status, 404);

    // Self-target on PATCH & DELETE -> 400
    const patchSelf = await request(app)
      .patch(`/api/documents/${doc1.id}/permissions/${USER_A.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchSelf.status, 400);
    const deleteSelf = await request(app)
      .delete(`/api/documents/${doc1.id}/permissions/${USER_A.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1');
    assert.equal(deleteSelf.status, 400);

    // DELETE invalid body variants -> 400
    const badDeleteBodies = [
      { reason: 'bad\nreason' },
      { reason: 123 },
      { reason: 'ok', extra: 1 },
      [],
    ];
    for (const body of badDeleteBodies) {
      const res = await request(app)
        .delete(`/api/documents/${doc2.id}/permissions/${USER_B.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send(body);
      assert.equal(res.status, 400);
    }

    // DELETE valid body variants: {}, whitespace reason -> null, { reason: null }, empty JSON content-type
    const delEmptyObj = await request(app)
      .delete(`/api/documents/${doc2.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({});
    assert.equal(delEmptyObj.status, 200);
    assert.equal(delEmptyObj.body.permission.revokeReason, null);

    // Re-share doc2 -> revoke whitespace reason
    await request(app)
      .post(`/api/documents/${doc2.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    const delWsReason = await request(app)
      .delete(`/api/documents/${doc2.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ reason: '   ' });
    assert.equal(delWsReason.status, 200);
    assert.equal(delWsReason.body.permission.revokeReason, null);

    // Re-share doc2 -> revoke { reason: null }
    await request(app)
      .post(`/api/documents/${doc2.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });
    const delNullReason = await request(app)
      .delete(`/api/documents/${doc2.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ reason: null });
    assert.equal(delNullReason.status, 200);
    assert.equal(delNullReason.body.permission.revokeReason, null);

    // Empty body with Content-Type: application/json on doc3
    const delEmptyJsonHeader = await request(app)
      .delete(`/api/documents/${doc3.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('Content-Type', 'application/json');
    assert.equal(delEmptyJsonHeader.status, 200);
    assert.equal(delEmptyJsonHeader.body.permission.revokeReason, null);

    // Non-JSON Content-Type on POST & PATCH rejected cleanly 400 (I-03)
    const postNonJson = await request(app)
      .post(`/api/documents/${doc3.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('Content-Type', 'text/plain')
      .send('granteeEmail=bob@example.com');
    assert.equal(postNonJson.status, 400);
    const patchNonJson = await request(app)
      .patch(`/api/documents/${doc1.id}/permissions/${USER_C.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('Content-Type', 'text/plain')
      .send('canView=true');
    assert.equal(patchNonJson.status, 400);

    // HTTP-level audit failure rollback on PATCH & DELETE
    await request(app)
      .post(`/api/documents/${doc3.id}/permissions`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('User-Agent', 'AuditClient/2.0')
      .send({ granteeEmail: USER_B.email, canView: true, canDownload: false });

    const rowsBeforeAuditFail = pool.getPermissionRows().map((r) => ({ ...r }));
    pool.hooks.failOnAudit = true;

    const patchAuditFail = await request(app)
      .patch(`/api/documents/${doc3.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ canView: true, canDownload: true });
    assert.equal(patchAuditFail.status, 500);
    assert.deepEqual(pool.getPermissionRows(), rowsBeforeAuditFail);

    const deleteAuditFail = await request(app)
      .delete(`/api/documents/${doc3.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .send({ reason: 'Should rollback' });
    assert.equal(deleteAuditFail.status, 500);
    assert.deepEqual(pool.getPermissionRows(), rowsBeforeAuditFail);
    pool.hooks.failOnAudit = false;

    // 9.5 Audit field completeness on share, permission_update, revoke
    const patchComplete = await request(app)
      .patch(`/api/documents/${doc3.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('User-Agent', 'AuditClient/3.0')
      .send({ canView: false, canDownload: true });
    assert.equal(patchComplete.status, 200);

    const revokeComplete = await request(app)
      .delete(`/api/documents/${doc3.id}/permissions/${USER_B.id}`)
      .set('Cookie', `tv_sid=${tokens.userA}`)
      .set('Origin', origin)
      .set(csrfHeader, '1')
      .set('User-Agent', 'AuditClient/4.0')
      .send({ reason: 'Audit Check Complete' });
    assert.equal(revokeComplete.status, 200);

    const shareAudit = pool.getAuditRows().find((a) => a.action === 'share' && a.documentId === doc3.id && a.userAgent === 'AuditClient/2.0');
    assert.ok(shareAudit);
    assert.equal(shareAudit.targetUserId, USER_B.id);
    assert.equal(shareAudit.targetEmailSnapshot, USER_B.email);
    assert.equal(shareAudit.ipAddress !== null, true);
    assert.equal(shareAudit.metadata.canView, true);
    assert.equal(shareAudit.metadata.canDownload, false);
    assert.equal(typeof shareAudit.metadata.permissionId, 'string');

    const updateAudit = pool.getAuditRows().find((a) => a.action === 'permission_update' && a.documentId === doc3.id);
    assert.ok(updateAudit);
    assert.equal(updateAudit.targetEmailSnapshot, USER_B.email);
    assert.equal(updateAudit.userAgent, 'AuditClient/3.0');
    assert.equal(typeof updateAudit.metadata.previousPermissionId, 'string');
    assert.equal(updateAudit.metadata.revokeReason, 'superseded');

    const revokeAudit = pool.getAuditRows().find((a) => a.action === 'revoke' && a.documentId === doc3.id && a.userAgent === 'AuditClient/4.0');
    assert.ok(revokeAudit);
    assert.equal(revokeAudit.targetEmailSnapshot, USER_B.email);
    assert.equal(revokeAudit.metadata.revokeReason, 'Audit Check Complete');

    // 9.6 Non-private document eligibility -> 409 DOCUMENT_NOT_ELIGIBLE across lookup, list, PATCH, DELETE
    pool.getDocumentsById().get(doc1.id).visibility = 'public';
    const ineligibleEndpoints = [
      request(app).get(`/api/documents/${doc1.id}/recipients/lookup?email=${USER_B.email}`).set('Cookie', `tv_sid=${tokens.userA}`),
      request(app).get(`/api/documents/${doc1.id}/permissions`).set('Cookie', `tv_sid=${tokens.userA}`),
      request(app)
        .patch(`/api/documents/${doc1.id}/permissions/${USER_C.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1')
        .send({ canView: true, canDownload: true }),
      request(app)
        .delete(`/api/documents/${doc1.id}/permissions/${USER_C.id}`)
        .set('Cookie', `tv_sid=${tokens.userA}`)
        .set('Origin', origin)
        .set(csrfHeader, '1'),
    ];
    for (const r of ineligibleEndpoints) {
      const res = await r;
      assert.equal(res.status, 409);
      assert.equal(res.body.error.code, 'DOCUMENT_NOT_ELIGIBLE');
    }

    // 9.5 Error log hygiene across 400, 403, 404, 500 paths
    const docKey = pool.getDocumentsById().get(doc3.id).storage_key;
    const logSerialized = JSON.stringify(logEntries);
    assertNoSecretOrInternalLeak(logSerialized, {
      privateDir,
      storageKeys: [docKey],
      tokens: [tokens.userA, tokens.userB, tokens.userC, tokens.inactive],
    });
    assert.equal(logSerialized.includes('fixture-only-non-secret-value'), false);
    assert.equal(logSerialized.includes('noone@example.com'), false);
  });
});
