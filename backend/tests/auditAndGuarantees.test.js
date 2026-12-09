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
import { createAuditRouter } from '../src/routes/audit.routes.js';
import { createAuthRouter } from '../src/routes/auth.routes.js';
import {
  canonicalJsonSerialize,
  computeCanonicalAuditEntryHash,
  createAuditChainService,
  verifyAuditEntriesLocally,
} from '../src/services/auditChain.service.js';
import { createSessionService } from '../src/services/session.service.js';

function createPhase8Config(privateDir, overrides = {}) {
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

function makePdfBuffer(label = 'Phase 8 Confidential') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n(${label})\nendobj\n%%EOF\n`, 'utf8');
}

function binaryParser(res, callback) {
  const chunks = [];
  res.on('data', (chunk) => chunks.push(Buffer.from(chunk)));
  res.on('end', () => callback(null, Buffer.concat(chunks)));
}

function extractCookieToken(setCookieHeader, cookieName = 'tv_sid') {
  assert.ok(Array.isArray(setCookieHeader) && setCookieHeader.length > 0);
  const target = setCookieHeader.find((c) => c.startsWith(`${cookieName}=`));
  assert.ok(target);
  return decodeURIComponent(target.slice(`${cookieName}=`.length).split(';')[0]);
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

/**
 * Full offline PostgreSQL simulation pool supporting Phase 4-8 SQL patterns,
 * transactional snapshots (BEGIN/COMMIT/ROLLBACK), append_audit_log(), and verify_audit_chain().
 * Note: This verifies application integration offline; live PostgreSQL 19 triggers/locks still
 * require separately authorized database testing.
 */
function createFullPhase8OfflinePool() {
  let usersById = new Map();
  let sessionsByHash = new Map();
  let documentsById = new Map();
  let permissionRows = [];
  let auditRows = [];
  let chainState = {
    genesisHash: '0'.repeat(64),
    lastSequenceNumber: 0,
    lastEntryHash: '0'.repeat(64),
  };

  let docSeq = 0;
  let permSeq = 0;
  let clockOffsetMs = 0;

  const hooks = {
    failOnAuditActions: new Set(),
    failOnVerifyChain: false,
    accessContextQueries: 0,
  };

  function nextTimestamp() {
    clockOffsetMs += 1000;
    return new Date(Date.UTC(2026, 11, 9, 10, 0, 0, clockOffsetMs % 1000));
  }

  function findUserByEmail(email) {
    for (const user of usersById.values()) {
      if (user.email === email) {
        return user;
      }
    }
    return null;
  }

  function appendSimulatedAudit(params) {
    const action = params[0];
    if (hooks.failOnAuditActions.has(action)) {
      throw new Error(`Simulated append_audit_log failure for action=${action}`);
    }

    const id = crypto.randomUUID();
    const sequenceNumber = chainState.lastSequenceNumber + 1;
    const previousHash = chainState.lastEntryHash;
    const createdAt = nextTimestamp();
    const createdAtUtc = `${createdAt.toISOString().slice(0, -1)}456Z`;
    const metadata = JSON.parse(params[12]);

    const candidate = {
      id,
      sequenceNumber,
      actorUserId: params[2],
      actorEmailSnapshot: params[3],
      actorNameSnapshot: params[4],
      action,
      status: params[1],
      documentId: params[5],
      documentTitleSnapshot: params[6],
      documentFilenameSnapshot: params[7],
      targetUserId: params[8],
      targetEmailSnapshot: params[9],
      ipAddress: params[10],
      userAgent: params[11],
      metadata,
      previousHash,
      createdAt,
      createdAtUtc,
    };

    const entryHash = computeCanonicalAuditEntryHash(candidate);
    const storedRow = {
      id,
      sequence_number: String(sequenceNumber),
      actor_user_id: candidate.actorUserId,
      actor_email_snapshot: candidate.actorEmailSnapshot,
      actor_name_snapshot: candidate.actorNameSnapshot,
      action: candidate.action,
      status: candidate.status,
      document_id: candidate.documentId,
      document_title_snapshot: candidate.documentTitleSnapshot,
      document_filename_snapshot: candidate.documentFilenameSnapshot,
      target_user_id: candidate.targetUserId,
      target_email_snapshot: candidate.targetEmailSnapshot,
      ip_address: candidate.ipAddress,
      ip_address_host: candidate.ipAddress,
      user_agent: candidate.userAgent,
      metadata: candidate.metadata,
      previous_hash: previousHash,
      entry_hash: entryHash,
      created_at: createdAt,
      created_at_utc: createdAtUtc,
    };

    auditRows.push(storedRow);
    chainState = {
      ...chainState,
      lastSequenceNumber: sequenceNumber,
      lastEntryHash: entryHash,
    };

    return {
      audit_id: id,
      audit_sequence_number: String(sequenceNumber),
      audit_previous_hash: previousHash,
      audit_entry_hash: entryHash,
      audit_created_at: createdAt,
    };
  }

  function runSql(sql, params = []) {
    const trimmed = sql.trim();

    if (trimmed === 'SELECT 1 AS ok') {
      return { rows: [{ ok: 1 }] };
    }

    if (sql.includes('INSERT INTO public.users')) {
      const [email, fullName, passwordHash] = params;
      if (findUserByEmail(email)) {
        const err = new Error('duplicate user email');
        err.code = '23505';
        throw err;
      }
      const now = nextTimestamp();
      const row = {
        id: crypto.randomUUID(),
        email,
        full_name: fullName,
        password_hash: passwordHash,
        role: 'user',
        is_active: true,
        created_at: now,
        updated_at: now,
      };
      usersById.set(row.id, row);
      return { rows: [{ ...row }] };
    }

    if (sql.includes('FROM public.users') && sql.includes('password_hash')) {
      const user = findUserByEmail(params[0]);
      return { rows: user ? [{ ...user }] : [] };
    }

    if (sql.includes('INSERT INTO public.sessions')) {
      const [tokenHash, userId, , ipAddress, userAgent, expiresAt, createdAt] = params;
      const sess = {
        id: crypto.randomUUID(),
        session_token_hash: tokenHash,
        user_id: userId,
        ip_address: ipAddress,
        user_agent: userAgent,
        expires_at: expiresAt,
        revoked_at: null,
        created_at: createdAt,
        last_seen_at: createdAt,
      };
      sessionsByHash.set(tokenHash, sess);
      return { rows: [{ ...sess }] };
    }

    if (sql.includes('FROM public.sessions s') && sql.includes('JOIN public.users u')) {
      const [tokenHash, now] = params;
      const sess = sessionsByHash.get(tokenHash);
      if (!sess || sess.revoked_at !== null || sess.expires_at <= now) {
        return { rows: [] };
      }
      const user = usersById.get(sess.user_id);
      if (!user) {
        return { rows: [] };
      }
      return {
        rows: [
          {
            session_id: sess.id,
            user_id: sess.user_id,
            expires_at: sess.expires_at,
            revoked_at: sess.revoked_at,
            session_created_at: sess.created_at,
            last_seen_at: sess.last_seen_at,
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

    if (sql.includes('UPDATE public.sessions') && sql.includes('SET revoked_at')) {
      const [tokenHash, revokedAt] = params;
      const sess = sessionsByHash.get(tokenHash);
      if (!sess || sess.revoked_at !== null) {
        return { rows: [] };
      }
      sess.revoked_at = revokedAt < sess.created_at ? sess.created_at : revokedAt;
      return { rows: [{ id: sess.id, user_id: sess.user_id, revoked_at: sess.revoked_at }] };
    }

    if (sql.includes('INSERT INTO public.documents')) {
      docSeq += 1;
      const [ownerId, title, description, originalFilename, storageKey, mimeType, sizeBytes, sha256Checksum] =
        params;
      const now = nextTimestamp();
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
      const grantee = perm ? usersById.get(perm.grantee_user_id) : null;
      return {
        rows: [
          {
            ...doc,
            permission_id: perm?.id ?? null,
            can_view: perm?.can_view ?? null,
            can_download: perm?.can_download ?? null,
            granted_at: perm?.granted_at ?? null,
            grantee_is_active: grantee && grantee.is_active === true ? true : null,
          },
        ],
      };
    }

    if (sql.includes('SELECT id, owner_id FROM public.documents WHERE id = $1 LIMIT 1')) {
      const doc = documentsById.get(params[0]);
      return { rows: doc ? [{ id: doc.id, owner_id: doc.owner_id }] : [] };
    }

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
      const [docId, ownerId] = params;
      const row = documentsById.get(docId);
      return { rows: row && row.owner_id === ownerId ? [{ ...row }] : [] };
    }

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1')) {
      const row = documentsById.get(params[0]);
      return { rows: row ? [{ ...row }] : [] };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE email = $1')) {
      const user = findUserByEmail(params[0]);
      return {
        rows: user ? [{ id: user.id, email: user.email, full_name: user.full_name, is_active: user.is_active }] : [],
      };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE id = $1')) {
      const user = usersById.get(params[0]);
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
        const err = new Error('duplicate grant');
        err.code = '23505';
        err.constraint = 'uq_document_permissions_active_grant';
        throw err;
      }
      permSeq += 1;
      const now = nextTimestamp();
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
      const now = nextTimestamp();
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
      return { rows: [appendSimulatedAudit(params)] };
    }

    if (sql.includes('FROM public.verify_audit_chain()')) {
      if (hooks.failOnVerifyChain) {
        throw new Error('Simulated verify_audit_chain DB failure');
      }
      const localEntries = auditRows.map((r) => ({
        id: r.id,
        sequenceNumber: Number(r.sequence_number),
        actorUserId: r.actor_user_id,
        actorEmailSnapshot: r.actor_email_snapshot,
        actorNameSnapshot: r.actor_name_snapshot,
        action: r.action,
        status: r.status,
        documentId: r.document_id,
        documentTitleSnapshot: r.document_title_snapshot,
        documentFilenameSnapshot: r.document_filename_snapshot,
        targetUserId: r.target_user_id,
        targetEmailSnapshot: r.target_email_snapshot,
        ipAddress: r.ip_address_host ?? r.ip_address,
        userAgent: r.user_agent,
        metadata: r.metadata,
        previousHash: r.previous_hash,
        entryHash: r.entry_hash,
        createdAt: r.created_at,
        createdAtUtc: r.created_at_utc,
      }));
      const res = verifyAuditEntriesLocally({
        genesisHash: chainState.genesisHash,
        chainState,
        entries: localEntries,
      });
      return {
        rows: [
          {
            is_valid: res.valid,
            checked_entries: String(res.checkedEntries),
            broken_sequence_number:
              res.brokenSequenceNumber !== null ? String(res.brokenSequenceNumber) : null,
            failure_reason: res.failureReason,
          },
        ],
      };
    }

    if (sql.includes('FROM public.audit_logs al')) {
      // Simulate parameterized WHERE clauses built by auditRepository.listScopedAuditLogs
      let idx = 0;
      const isScopedOwner = sql.includes('al.actor_user_id = $1');
      const actorId = isScopedOwner ? params[idx++] : null;
      const action = sql.includes('al.action =') ? params[idx++] : null;
      const status = sql.includes('al.status =') ? params[idx++] : null;
      const documentId = sql.includes('al.document_id = $') ? params[idx++] : null;
      const from = sql.includes('al.created_at >=') ? new Date(params[idx++]) : null;
      const to = sql.includes('al.created_at <=') ? new Date(params[idx++]) : null;

      const filtered = auditRows
        .filter((row) => {
          if (isScopedOwner) {
            const ownsDoc =
              row.document_id !== null && documentsById.get(row.document_id)?.owner_id === actorId;
            if (row.actor_user_id !== actorId && !ownsDoc) {
              return false;
            }
          }
          if (action !== null && row.action !== action) return false;
          if (status !== null && row.status !== status) return false;
          if (documentId !== null && row.document_id !== documentId) return false;
          if (from !== null && new Date(row.created_at).getTime() < from.getTime()) return false;
          if (to !== null && new Date(row.created_at).getTime() > to.getTime()) return false;
          return true;
        })
        .sort((a, b) => Number(b.sequence_number) - Number(a.sequence_number));

      if (sql.includes('COUNT(*)::int AS total')) {
        return { rows: [{ total: filtered.length }] };
      }

      const limit = Number(params[idx++]);
      const offset = Number(params[idx++]);
      return { rows: filtered.slice(offset, offset + limit).map((r) => ({ ...r })) };
    }

    throw new Error(`Unsupported Phase 8 fake SQL query: ${sql}`);
  }

  return {
    hooks,
    getUsersById: () => usersById,
    getSessionsByHash: () => sessionsByHash,
    getDocumentsById: () => documentsById,
    getPermissionRows: () => permissionRows,
    getAuditRows: () => auditRows,
    getChainState: () => chainState,
    async query(sql, params = []) {
      return runSql(sql, params);
    },
    async connect() {
      let txSnapshot = null;
      return {
        async query(sql, params = []) {
          const normalized = sql.trim().toUpperCase();
          if (normalized.startsWith('BEGIN')) {
            txSnapshot = {
              usersById: new Map([...usersById.entries()].map(([k, v]) => [k, { ...v }])),
              sessionsByHash: new Map([...sessionsByHash.entries()].map(([k, v]) => [k, { ...v }])),
              documentsById: new Map([...documentsById.entries()].map(([k, v]) => [k, { ...v }])),
              permissionRows: permissionRows.map((p) => ({ ...p })),
              auditRows: auditRows.map((a) => ({ ...a })),
              chainState: { ...chainState },
            };
            return { rows: [] };
          }
          if (normalized === 'COMMIT') {
            txSnapshot = null;
            return { rows: [] };
          }
          if (normalized === 'ROLLBACK') {
            if (txSnapshot) {
              usersById = txSnapshot.usersById;
              sessionsByHash = txSnapshot.sessionsByHash;
              documentsById = txSnapshot.documentsById;
              permissionRows = txSnapshot.permissionRows;
              auditRows = txSnapshot.auditRows;
              chainState = txSnapshot.chainState;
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

test('Phase 8 offline E2E: full operation-to-audit lifecycle, chain continuity, post-delete preservation, and zero secret leaks', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase8-e2e-'));
  try {
    const config = createPhase8Config(tempRoot);
    const { entries: logEntries, logger } = createCaptureLogger();
    const pool = createFullPhase8OfflinePool();
    const app = createApp({ config, pool, logger });
    const origin = config.cors.origin;
    const csrf = config.csrf.headerName;
    const cookieName = config.auth.cookieName;
    const password = 'correct-horse-battery-staple';

    // 1. Signup Alice, Bob, Charlie -> 3 'signup' audit rows
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Alice Owner', email: 'alice@example.com', password })
      .expect(201);
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Bob Grantee', email: 'bob@example.com', password })
      .expect(201);
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Charlie Outsider', email: 'charlie@example.com', password })
      .expect(201);

    // 2. Failed logins -> 'login_failed' 'denied' with nullable actor for unknown email
    await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'ghost@example.com', password })
      .expect(401);
    await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'alice@example.com', password: 'wrong-password-123' })
      .expect(401);

    // 3. Logins -> 'login' 'success'
    const aliceLogin = await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'alice@example.com', password })
      .expect(200);
    const bobLogin = await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'bob@example.com', password })
      .expect(200);
    const aliceToken = extractCookieToken(aliceLogin.headers['set-cookie'], cookieName);
    const bobToken = extractCookieToken(bobLogin.headers['set-cookie'], cookieName);

    // 4. Upload PDF -> 'upload' 'success'
    const pdfBuf = makePdfBuffer('Audit Lifecycle Payload');
    const uploadRes = await request(app)
      .post('/api/documents')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .field('title', 'Board Report')
      .attach('file', pdfBuf, { filename: 'board.pdf', contentType: 'application/pdf' })
      .expect(201);
    const docId = uploadRes.body.document.id;
    const storedKey = pool.getDocumentsById().get(docId).storage_key;

    // 5. Share view-only -> 'share' 'success'
    await request(app)
      .post(`/api/documents/${docId}/permissions`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'bob@example.com', canView: true, canDownload: false })
      .expect(201);

    // 6. Bob views -> 'view' 'success' with eventStage='stream_initiated'
    const bobView = await request(app)
      .get(`/api/documents/${docId}/view`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(bobView.status, 200);

    // 7. Bob denied download -> zero 'download' success rows
    await request(app)
      .get(`/api/documents/${docId}/download`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);

    // 8. Permission update -> 'permission_update' 'success', then Bob downloads -> 'download' 'success'
    const bobUser = [...pool.getUsersById().values()].find((u) => u.email === 'bob@example.com');
    await request(app)
      .patch(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ canView: false, canDownload: true })
      .expect(200);
    const bobDl = await request(app)
      .get(`/api/documents/${docId}/download`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(bobDl.status, 200);

    // 9. Revoke -> 'revoke' 'success'
    await request(app)
      .delete(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(200);

    // Verify all 12 audit rows before delete & chain intact
    const preDeleteVerify = await request(app)
      .get('/api/audit-logs/verify')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(200);
    assert.equal(preDeleteVerify.body.verification.valid, true);
    assert.equal(preDeleteVerify.body.verification.checkedEntries, pool.getAuditRows().length);

    // 10. Delete document -> 'delete' 'success'; prior doc audit rows preserved!
    await request(app)
      .delete(`/api/documents/${docId}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(200);

    const preservedDocAudits = pool.getAuditRows().filter((a) => a.document_id === docId);
    assert.deepEqual(
      preservedDocAudits.map((a) => a.action),
      ['upload', 'share', 'view', 'permission_update', 'download', 'revoke', 'delete']
    );

    // 11. Logout -> 'logout' 'success', replay fails 401 with no duplicate logout audit
    await request(app)
      .post('/api/auth/logout')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(200);
    await request(app)
      .post('/api/auth/logout')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(401);

    const actions = pool.getAuditRows().map((r) => `${r.action}:${r.status}`);
    assert.deepEqual(actions, [
      'signup:success',
      'signup:success',
      'signup:success',
      'login_failed:denied',
      'login_failed:denied',
      'login:success',
      'login:success',
      'upload:success',
      'share:success',
      'view:success',
      'permission_update:success',
      'download:success',
      'revoke:success',
      'delete:success',
      'logout:success',
    ]);

    // Check unknown login_failed row stored null actor_user_id safely
    const ghostAudit = pool.getAuditRows()[3];
    assert.equal(ghostAudit.actor_user_id, null);
    assert.equal(ghostAudit.actor_email_snapshot, 'ghost@example.com');

    // Check streaming event semantics
    const viewRow = pool.getAuditRows().find((r) => r.action === 'view');
    const dlRow = pool.getAuditRows().find((r) => r.action === 'download');
    assert.equal(viewRow.metadata.eventStage, 'stream_initiated');
    assert.equal(dlRow.metadata.eventStage, 'stream_initiated');

    // Final chain verification via Bob's active session
    const verifyRes = await request(app)
      .get('/api/audit-logs/verify')
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(200);
    assert.equal(verifyRes.body.verification.valid, true);
    assert.equal(verifyRes.body.verification.checkedEntries, 15);
    assert.equal(verifyRes.body.verification.brokenSequenceNumber, null);

    // Zero leakage of secrets/paths/storage_key/content in audit rows and logs
    const serializedAudits = JSON.stringify(pool.getAuditRows());
    const serializedLogs = JSON.stringify(logEntries);
    for (const sensitive of [password, aliceToken, bobToken, storedKey, tempRoot, 'Audit Lifecycle Payload']) {
      assert.equal(serializedAudits.includes(sensitive), false, `Audit leaked: ${sensitive}`);
      assert.equal(serializedLogs.includes(sensitive), false, `Log leaked: ${sensitive}`);
    }
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 8 Task 8.3.B & F-05 (mocked/offline): audit failure rolls back signup, login, login_failed, logout, upload, share, permission_update, revoke, view, download, and delete cleanly', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase8-rollback-'));
  try {
    const config = createPhase8Config(tempRoot);
    const pool = createFullPhase8OfflinePool();
    const app = createApp({ config, pool });
    const origin = config.cors.origin;
    const csrf = config.csrf.headerName;
    const cookieName = config.auth.cookieName;
    const password = 'correct-horse-battery-staple';

    // Rollback on signup
    pool.hooks.failOnAuditActions.add('signup');
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Rollback User', email: 'rollback@example.com', password })
      .expect(500);
    assert.equal(pool.getUsersById().size, 0);
    assert.equal(pool.getAuditRows().length, 0);
    pool.hooks.failOnAuditActions.delete('signup');

    // Register & verify fail-closed login_failed audit failure (never leaks account existence)
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Rollback User', email: 'rollback@example.com', password })
      .expect(201);
    await request(app)
      .post('/api/auth/register')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ fullName: 'Bob Grantee', email: 'bob-rb@example.com', password })
      .expect(201);

    pool.hooks.failOnAuditActions.add('login_failed');
    await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'rollback@example.com', password: 'wrong-password-123' })
      .expect(500);
    await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'nobody@example.com', password: 'wrong-password-123' })
      .expect(500);
    pool.hooks.failOnAuditActions.delete('login_failed');

    pool.hooks.failOnAuditActions.add('login');
    const failedAuditLogin = await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'rollback@example.com', password })
      .expect(500);
    assert.equal(failedAuditLogin.headers['set-cookie'], undefined);
    assert.equal(pool.getSessionsByHash().size, 0);
    pool.hooks.failOnAuditActions.delete('login');

    // Successful login, then test logout rollback
    const loginRes = await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'rollback@example.com', password })
      .expect(200);
    const token = extractCookieToken(loginRes.headers['set-cookie'], cookieName);
    const bobLoginRes = await request(app)
      .post('/api/auth/login')
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ email: 'bob-rb@example.com', password })
      .expect(200);
    const bobToken = extractCookieToken(bobLoginRes.headers['set-cookie'], cookieName);
    const bobUser = [...pool.getUsersById().values()].find((u) => u.email === 'bob-rb@example.com');

    pool.hooks.failOnAuditActions.add('logout');
    await request(app)
      .post('/api/auth/logout')
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(500);
    await request(app).get('/api/auth/me').set('Cookie', `${cookieName}=${token}`).expect(200);
    pool.hooks.failOnAuditActions.delete('logout');

    // Upload rollback also removes promoted physical file
    pool.hooks.failOnAuditActions.add('upload');
    await request(app)
      .post('/api/documents')
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .field('title', 'Will Rollback')
      .attach('file', makePdfBuffer(), { filename: 'rb.pdf', contentType: 'application/pdf' })
      .expect(500);
    assert.equal(pool.getDocumentsById().size, 0);
    assert.deepEqual(await fs.readdir(tempRoot), ['_staging']);
    pool.hooks.failOnAuditActions.delete('upload');

    // Valid upload for permission, view/download, and delete rollback checks
    const doc = (
      await request(app)
        .post('/api/documents')
        .set('Cookie', `${cookieName}=${token}`)
        .set('Origin', origin)
        .set(csrf, '1')
        .field('title', 'Rollback Doc')
        .attach('file', makePdfBuffer('Secret RB Bytes'), {
          filename: 'rb-ok.pdf',
          contentType: 'application/pdf',
        })
        .expect(201)
    ).body.document;
    const storedKey = pool.getDocumentsById().get(doc.id).storage_key;

    // Share rollback leaves permissionRows unchanged
    pool.hooks.failOnAuditActions.add('share');
    await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'bob-rb@example.com', canView: true, canDownload: false })
      .expect(500);
    assert.equal(pool.getPermissionRows().length, 0);
    pool.hooks.failOnAuditActions.delete('share');

    // Create active share, then fail permission_update audit -> original view-only grant preserved
    await request(app)
      .post(`/api/documents/${doc.id}/permissions`)
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'bob-rb@example.com', canView: true, canDownload: false })
      .expect(201);

    pool.hooks.failOnAuditActions.add('permission_update');
    await request(app)
      .patch(`/api/documents/${doc.id}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ canView: true, canDownload: true })
      .expect(500);
    assert.equal(pool.getPermissionRows().length, 1);
    assert.equal(pool.getPermissionRows()[0].is_active, true);
    assert.equal(pool.getPermissionRows()[0].can_download, false);
    pool.hooks.failOnAuditActions.delete('permission_update');

    // View & download audit failure -> fail closed with 0 bytes streamed
    pool.hooks.failOnAuditActions.add('view');
    const viewFail = await request(app)
      .get(`/api/documents/${doc.id}/view`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(500);
    assert.equal(JSON.stringify(viewFail.body).includes('Secret RB Bytes'), false);
    pool.hooks.failOnAuditActions.delete('view');

    pool.hooks.failOnAuditActions.add('download');
    const dlFail = await request(app)
      .get(`/api/documents/${doc.id}/download`)
      .set('Cookie', `${cookieName}=${token}`)
      .expect(500);
    assert.equal(JSON.stringify(dlFail.body).includes('Secret RB Bytes'), false);
    pool.hooks.failOnAuditActions.delete('download');

    // Revoke audit failure -> active grant stays intact
    pool.hooks.failOnAuditActions.add('revoke');
    await request(app)
      .delete(`/api/documents/${doc.id}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(500);
    assert.equal(pool.getPermissionRows()[0].is_active, true);
    pool.hooks.failOnAuditActions.delete('revoke');

    // Delete audit failure -> document row and stored physical file stay intact
    pool.hooks.failOnAuditActions.add('delete');
    await request(app)
      .delete(`/api/documents/${doc.id}`)
      .set('Cookie', `${cookieName}=${token}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(500);
    assert.equal(pool.getDocumentsById().has(doc.id), true);
    const stat = await fs.stat(path.join(tempRoot, storedKey));
    assert.equal(stat.isFile(), true);
    pool.hooks.failOnAuditActions.delete('delete');
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 8 AuditChainService, canonical tampering checks, owner/admin audit routes, and pagination/rate limits', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase8-audit-api-'));
  try {
    const config = createPhase8Config(tempRoot);
    const pool = createFullPhase8OfflinePool();
    const { logger } = createCaptureLogger();
    const authRepo = createAuthRepository({ pool, logger });
    const sessionService = createSessionService({
      authRepository: authRepo,
      sessionTtlMs: config.auth.sessionTtlMs,
      logger,
    });
    const auditRepo = createAuditRepository({ pool, logger });
    const auditChainService = createAuditChainService({ pool, auditRepository: auditRepo, logger });

    const auditActorLimiter = createFixedWindowRateLimiter({
      windowMs: 60000,
      maxRequests: 4,
      maxEntries: 100,
    });
    const auditRouter = createAuditRouter({
      config,
      sessionService,
      auditChainService,
      rateLimiters: { auditActorLimiter },
      logger,
    });
    const app = createApp({ config, pool, auditRouter, logger });
    const origin = config.cors.origin;
    const csrf = config.csrf.headerName;
    const cookieName = config.auth.cookieName;
    const password = 'correct-horse-battery-staple';

    // Seed Alice (owner), Bob (grantee), Charlie (outsider), Admin
    for (const [fullName, email] of [
      ['Alice Owner', 'alice@example.com'],
      ['Bob Grantee', 'bob@example.com'],
      ['Charlie Outsider', 'charlie@example.com'],
      ['Admin Auditor', 'admin@example.com'],
    ]) {
      await request(app)
        .post('/api/auth/register')
        .set('Origin', origin)
        .set(csrf, '1')
        .send({ fullName, email, password })
        .expect(201);
    }
    const adminRow = [...pool.getUsersById().values()].find((u) => u.email === 'admin@example.com');
    adminRow.role = 'admin';

    const aliceToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'alice@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );
    const bobToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'bob@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );
    const charlieToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'charlie@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );
    const adminToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'admin@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );

    const docRes = await request(app)
      .post('/api/documents')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .field('title', 'Secret Audit Doc')
      .attach('file', makePdfBuffer(), { filename: 'audit-doc.pdf', contentType: 'application/pdf' })
      .expect(201);
    const docId = docRes.body.document.id;

    await request(app)
      .post(`/api/documents/${docId}/permissions`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'bob@example.com', canView: true, canDownload: false })
      .expect(201);
    await request(app)
      .get(`/api/documents/${docId}/view`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .buffer(true)
      .parse(binaryParser)
      .expect(200);

    // Unauthenticated rejected
    await request(app).get('/api/audit-logs').expect(401);
    await request(app).get('/api/audit-logs/verify').expect(401);

    // Owner Alice sees her own events AND Bob's view event on her owned document
    const aliceLogs = await request(app)
      .get(`/api/audit-logs?documentId=${docId}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(200);
    assert.deepEqual(
      aliceLogs.body.auditLogs.map((l) => l.action),
      ['view', 'share', 'upload']
    );

    // Non-owner Bob cannot query Alice's documentId filter OR a nonexistent UUID (uniform 403 prevents oracle)
    await request(app)
      .get(`/api/audit-logs?documentId=${docId}`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);
    await request(app)
      .get('/api/audit-logs?documentId=99999999-9999-4999-8999-999999999999')
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);

    // Bob's unfiltered listing omits Alice's upload/share and Admin's login
    const bobLogs = await request(app)
      .get('/api/audit-logs')
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(200);
    assert.equal(bobLogs.body.auditLogs.some((l) => l.action === 'upload'), false);
    assert.equal(bobLogs.body.auditLogs.some((l) => l.action === 'share'), false);
    assert.equal(bobLogs.body.auditLogs.some((l) => l.action === 'view'), true);
    assert.equal(
      bobLogs.body.auditLogs.some((l) => l.actorEmailSnapshot === 'admin@example.com'),
      false
    );

    // Admin sees global scoped logs + filters + pagination
    const adminLogs = await request(app)
      .get('/api/audit-logs?limit=5&offset=0')
      .set('Cookie', `${cookieName}=${adminToken}`)
      .expect(200);
    assert.equal(adminLogs.body.pagination.limit, 5);
    assert.equal(adminLogs.body.auditLogs.length, 5);
    assert.equal(adminLogs.body.pagination.total, pool.getAuditRows().length);

    // Validation edge checks (unsupported query param, bad action, inverted dates, bounds, duplicate params, invalid calendar date, verify DB error)
    await request(app)
      .get('/api/audit-logs?actorUserId=evil')
      .set('Cookie', `${cookieName}=${adminToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs?action=drop_table')
      .set('Cookie', `${cookieName}=${adminToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs?from=2026-12-10T00:00:00Z&to=2026-12-09T00:00:00Z')
      .set('Cookie', `${cookieName}=${adminToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs?from=12345')
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs?from=2026-02-30T00:00:00Z')
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs/verify?extra=1')
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(400);
    await request(app)
      .get('/api/audit-logs?limit=0')
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(400);
    // Charlie has used 4 calls above; register/use auditAdmin or check remaining edge cases directly via service
    await assert.rejects(
      () => auditChainService.listAuditLogs({ actor: { id: adminRow.id, role: 'admin' }, limit: 101 }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
    await assert.rejects(
      () => auditChainService.listAuditLogs({ actor: { id: adminRow.id, role: 'admin' }, offset: -1 }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
    await assert.rejects(
      () => auditChainService.listAuditLogs({ actor: { id: adminRow.id, role: 'admin' }, documentId: 'bad-id' }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
    await request(app)
      .get('/api/audit-logs?action=login&action=logout')
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(400);

    // Verify endpoint succeeds initially, returns createdAtUtc with non-zero microseconds, and detects DB verify failure
    assert.match(aliceLogs.body.auditLogs[0].createdAtUtc, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}456Z$/);
    await request(app)
      .get('/api/audit-logs/verify')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(200);

    pool.hooks.failOnVerifyChain = true;
    await assert.rejects(
      () => auditChainService.verifyChainIntegrity({ actor: { id: adminRow.id, role: 'admin' } }),
      { statusCode: 500, code: 'DATABASE_ERROR' }
    );
    pool.hooks.failOnVerifyChain = false;

    // Canonical serializer UTF-8 byte-order COLLATE "C" parity check (BMP + supplementary Unicode)
    // U+FF01 (UTF-8: EF BC 81) precedes U+1F600 (UTF-8: F0 9F 98 80) in UTF-8 bytes, whereas UTF-16 D83D < FF01.
    assert.equal(
      canonicalJsonSerialize({ '\u{1F600}': 'emoji', '\uFF01': 'fullwidth', z: 1, a: { b: 2, a: [3, null, 'ok'] } }),
      '{"a":{"a":[3,null,"ok"],"b":2},"z":1,"\uFF01":"fullwidth","\u{1F600}":"emoji"}'
    );

    // Mutate row 3's action directly (simulating out-of-band tampering in mocked store)
    const targetRow = pool.getAuditRows()[2];
    const savedAction = targetRow.action;
    targetRow.action = 'delete';
    const tamperedVerify = await request(app)
      .get('/api/audit-logs/verify')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(200);
    assert.equal(tamperedVerify.body.verification.valid, false);
    assert.equal(tamperedVerify.body.verification.brokenSequenceNumber, 3);
    assert.match(tamperedVerify.body.verification.failureReason, /entry_hash mismatch/);
    targetRow.action = savedAction;

    // Also test sequence gap and previous_hash mismatch in verifyAuditEntriesLocally
    const validEntries = pool.getAuditRows().map((r) => ({
      id: r.id,
      sequenceNumber: Number(r.sequence_number),
      actorUserId: r.actor_user_id,
      actorEmailSnapshot: r.actor_email_snapshot,
      actorNameSnapshot: r.actor_name_snapshot,
      action: r.action,
      status: r.status,
      documentId: r.document_id,
      documentTitleSnapshot: r.document_title_snapshot,
      documentFilenameSnapshot: r.document_filename_snapshot,
      targetUserId: r.target_user_id,
      targetEmailSnapshot: r.target_email_snapshot,
      ipAddress: r.ip_address,
      userAgent: r.user_agent,
      metadata: r.metadata,
      previousHash: r.previous_hash,
      entryHash: r.entry_hash,
      createdAt: r.created_at,
      createdAtUtc: r.created_at_utc,
    }));
    assert.equal(verifyAuditEntriesLocally({ entries: validEntries }).valid, true);

    // F-01: JSON rows fetched via listScopedAuditLogs verify locally even with non-zero .456 microseconds
    const allAdminRes = await auditChainService.listAuditLogs({
      actor: { id: adminRow.id, role: 'admin', isActive: true },
      limit: 100,
      offset: 0,
    });
    assert.equal(verifyAuditEntriesLocally({ entries: allAdminRes.items }).valid, true);

    // F-03: Supplying auditRepository to createAuthRouter without transactional pool.connect throws fail-closed
    assert.throws(
      () =>
        createAuthRouter({
          config,
          authRepository: authRepo,
          passwordService: { async hashPassword() {}, async verifyPassword() {} },
          sessionService,
          pool: { query: async () => ({ rows: [] }) },
          auditRepository: auditRepo,
        }),
      /transactional pool or withTransactionFn is required/
    );
    const gapCheck = verifyAuditEntriesLocally({ entries: validEntries.slice(1) });
    assert.equal(gapCheck.valid, false);
    assert.equal(gapCheck.failureReason, 'sequence_number gap or out-of-order entry');

    const prevBreakEntries = validEntries.map((e, i) =>
      i === 1 ? { ...e, previousHash: 'e'.repeat(64) } : e
    );
    const prevBreakCheck = verifyAuditEntriesLocally({ entries: prevBreakEntries });
    assert.equal(prevBreakCheck.valid, false);
    assert.equal(prevBreakCheck.failureReason, 'previous_hash link mismatch');

    // Audit rate limit (Alice consumed 3 requests: list + verify + tampered verify; 4th ok, 5th -> 429)
    await request(app)
      .get('/api/audit-logs/verify')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(200);
    const rateLimited = await request(app)
      .get('/api/audit-logs')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(429);
    assert.equal(rateLimited.body.error.code, 'RATE_LIMIT_EXCEEDED');
    assert.ok(Number(rateLimited.headers['retry-after']) >= 1);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});

test('Phase 8 G1-G4 Security Guarantee Matrix (offline HTTP verification)', async () => {
  const tempRoot = await fs.mkdtemp(path.join(os.tmpdir(), 'tv-phase8-g14-'));
  try {
    const config = createPhase8Config(tempRoot);
    const pool = createFullPhase8OfflinePool();
    const app = createApp({ config, pool });
    const origin = config.cors.origin;
    const csrf = config.csrf.headerName;
    const cookieName = config.auth.cookieName;
    const password = 'correct-horse-battery-staple';

    for (const [fullName, email] of [
      ['Alice Owner', 'alice@example.com'],
      ['Bob Recipient', 'bob@example.com'],
      ['Charlie Outsider', 'charlie@example.com'],
    ]) {
      await request(app)
        .post('/api/auth/register')
        .set('Origin', origin)
        .set(csrf, '1')
        .send({ fullName, email, password })
        .expect(201);
    }

    const aliceToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'alice@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );
    const bobToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'bob@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );
    const charlieToken = extractCookieToken(
      (
        await request(app)
          .post('/api/auth/login')
          .set('Origin', origin)
          .set(csrf, '1')
          .send({ email: 'charlie@example.com', password })
          .expect(200)
      ).headers['set-cookie'],
      cookieName
    );

    const docRes = await request(app)
      .post('/api/documents')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .field('title', 'G1-G4 Matrix Doc')
      .attach('file', makePdfBuffer('Matrix bytes'), {
        filename: 'matrix.pdf',
        contentType: 'application/pdf',
      })
      .expect(201);
    const docId = docRes.body.document.id;
    const bobUser = [...pool.getUsersById().values()].find((u) => u.email === 'bob@example.com');
    const storedKey = pool.getDocumentsById().get(docId).storage_key;

    // G1: No unauthorized access
    await request(app).get(`/api/documents/${docId}`).expect(401);
    await request(app).get(`/api/documents/${docId}/view`).expect(401);
    await request(app).get(`/api/documents/${docId}/download`).expect(401);
    await request(app).get(`/storage/private/${storedKey}`).expect(404);
    await request(app)
      .get(`/api/documents/${docId}/view`)
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(403);
    await request(app)
      .get(`/api/documents/${docId}/download`)
      .set('Cookie', `${cookieName}=${charlieToken}`)
      .expect(403);
    await request(app)
      .get('/api/documents/99999999-9999-4999-8999-999999999999/view')
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .expect(404);

    // G3: View-only cannot download; metadata remains owner-only; attachment query param cannot bypass
    await request(app)
      .post(`/api/documents/${docId}/permissions`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'bob@example.com', canView: true, canDownload: false })
      .expect(201);
    const viewOnlyRes = await request(app)
      .get(`/api/documents/${docId}/view?disposition=attachment&canDownload=true`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .buffer(true)
      .parse(binaryParser);
    assert.equal(viewOnlyRes.status, 200);
    assert.match(viewOnlyRes.headers['content-disposition'], /^inline;/);
    await request(app)
      .get(`/api/documents/${docId}/download`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);
    await request(app)
      .get(`/api/documents/${docId}`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);

    // G4: Grantee with BOTH view + download still cannot manage, share, update, revoke, or delete
    await request(app)
      .patch(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ canView: true, canDownload: true })
      .expect(200);
    await request(app)
      .get(`/api/documents/${docId}/recipients/lookup?email=charlie@example.com`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);
    await request(app)
      .post(`/api/documents/${docId}/permissions`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ granteeEmail: 'charlie@example.com', canView: true, canDownload: false })
      .expect(403);
    await request(app)
      .patch(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .send({ canView: true, canDownload: false })
      .expect(403);
    await request(app)
      .delete(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(403);
    await request(app)
      .delete(`/api/documents/${docId}`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(403);

    // G2: Immediate revocation blocks active session immediately on next view/download
    await request(app)
      .delete(`/api/documents/${docId}/permissions/${bobUser.id}`)
      .set('Cookie', `${cookieName}=${aliceToken}`)
      .set('Origin', origin)
      .set(csrf, '1')
      .expect(200);
    await request(app)
      .get(`/api/documents/${docId}/view`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);
    await request(app)
      .get(`/api/documents/${docId}/download`)
      .set('Cookie', `${cookieName}=${bobToken}`)
      .expect(403);
  } finally {
    await fs.rm(tempRoot, { recursive: true, force: true });
  }
});
