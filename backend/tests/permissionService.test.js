import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import test from 'node:test';
import { createAuditRepository, sanitizeSnapshot } from '../src/repositories/audit.repository.js';
import { createDocumentRepository } from '../src/repositories/document.repository.js';
import {
  ACTIVE_GRANT_UNIQUE_CONSTRAINT,
  createPermissionRepository,
} from '../src/repositories/permission.repository.js';
import { createDocumentAccessService } from '../src/services/documentAccess.service.js';
import { createPermissionService } from '../src/services/permission.service.js';

const ALICE = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'alice@example.com',
  fullName: 'Alice Owner',
  isActive: true,
};

const BOB = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'bob@example.com',
  fullName: 'Bob Recipient',
  isActive: true,
};

const INACTIVE_CAROL = {
  id: '33333333-3333-4333-8333-333333333333',
  email: 'carol@example.com',
  fullName: 'Carol Inactive',
  isActive: false,
};

const DOC_ID = '44444444-4444-4444-8444-444444444444';

function createPermissionsFakePool({
  failAudit = false,
  customUniqueErrorConstraint = false,
} = {}) {
  const users = new Map([
    [ALICE.id, { id: ALICE.id, email: ALICE.email, full_name: ALICE.fullName, is_active: true, password_hash: '$2b$12$secret' }],
    [BOB.id, { id: BOB.id, email: BOB.email, full_name: BOB.fullName, is_active: true, password_hash: '$2b$12$secret' }],
    [INACTIVE_CAROL.id, { id: INACTIVE_CAROL.id, email: INACTIVE_CAROL.email, full_name: INACTIVE_CAROL.fullName, is_active: false, password_hash: '$2b$12$secret' }],
  ]);
  const docs = new Map([
    [
      DOC_ID,
      {
        id: DOC_ID,
        owner_id: ALICE.id,
        title: 'Quarterly Ledger',
        description: 'Sensitive owner note',
        original_filename: 'ledger.pdf',
        storage_key: '99999999-9999-4999-8999-999999999999.pdf',
        mime_type: 'application/pdf',
        size_bytes: '4096',
        sha256_checksum: 'b'.repeat(64),
        visibility: 'private',
        created_at: new Date('2026-12-08T10:00:00.000Z'),
        updated_at: new Date('2026-12-08T10:00:00.000Z'),
      },
    ],
  ]);

  let permissionRows = [];
  let auditRows = [];
  const recordedEvents = [];
  const stateFlags = {
    failAudit: false,
    customUniqueErrorConstraint: false,
    forceUpdateError: null,
  };
  stateFlags.failAudit = failAudit;
  stateFlags.customUniqueErrorConstraint = customUniqueErrorConstraint;

  function runSql(sql, params = [], inTx = false) {
    recordedEvents.push({ sql: sql.replace(/\s+/g, ' ').trim(), params, inTx });

    if (/^DELETE\s+FROM\s+public\.document_permissions/i.test(sql.trim())) {
      throw new Error('Forbidden DELETE on document_permissions');
    }

    if (sql.includes('FROM public.documents d') && sql.includes('LEFT JOIN public.document_permissions p')) {
      const [docId, userId] = params;
      const doc = docs.get(docId);
      if (!doc) {
        return { rows: [] };
      }
      const perm = permissionRows.find(
        (r) => r.document_id === docId && r.grantee_user_id === userId && r.is_active === true
      );
      const granteeUser = perm ? users.get(perm.grantee_user_id) : null;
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

    if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1') && sql.includes('visibility')) {
      const [docId] = params;
      const doc = docs.get(docId);
      return { rows: doc ? [{ ...doc }] : [] };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE email = $1')) {
      const [email] = params;
      for (const user of users.values()) {
        if (user.email === email) {
          return { rows: [{ id: user.id, email: user.email, full_name: user.full_name, is_active: user.is_active }] };
        }
      }
      return { rows: [] };
    }

    if (sql.includes('FROM public.users') && sql.includes('WHERE id = $1')) {
      const [id] = params;
      const user = users.get(id);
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
        (r) => r.document_id === docId && r.grantee_user_id === granteeId && r.is_active === true
      );
      if (!row) {
        return { rows: [] };
      }
      const grantee = users.get(row.grantee_user_id);
      return {
        rows: [
          {
            ...row,
            grantee_email: grantee.email,
            grantee_full_name: grantee.full_name,
          },
        ],
      };
    }

    if (sql.includes('INSERT INTO public.document_permissions')) {
      if (stateFlags.customUniqueErrorConstraint !== false) {
        const pgErr = new Error('Simulated 23505');
        pgErr.code = '23505';
        if (typeof stateFlags.customUniqueErrorConstraint === 'string') {
          pgErr.constraint = stateFlags.customUniqueErrorConstraint;
        }
        throw pgErr;
      }

      const [documentId, granteeUserId, grantedByUserId, canView, canDownload] = params;
      const activeCollision = permissionRows.find(
        (r) => r.document_id === documentId && r.grantee_user_id === granteeUserId && r.is_active === true
      );
      if (activeCollision) {
        const dupErr = new Error('duplicate key value violates unique constraint');
        dupErr.code = '23505';
        dupErr.constraint = ACTIVE_GRANT_UNIQUE_CONSTRAINT;
        throw dupErr;
      }

      const now = new Date();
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
      if (stateFlags.forceUpdateError) {
        throw stateFlags.forceUpdateError;
      }
      const id = params[0];
      const idx = permissionRows.findIndex((r) => r.id === id);
      if (idx === -1) {
        return { rows: [] };
      }
      const existing = permissionRows[idx];
      // Simulate PostgreSQL guard_document_permissions_history trigger
      if (existing.is_active === false) {
        const err = new Error('Historical revoked/superseded document_permissions rows are immutable');
        err.code = '42501';
        throw err;
      }

      if (sql.includes("revoke_reason = 'superseded'")) {
        const [, actorId, documentId, granteeUserId] = params;
        if (existing.document_id !== documentId || existing.grantee_user_id !== granteeUserId) {
          return { rows: [] };
        }
        const now = new Date();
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
      const now = new Date();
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
      const doc = docs.get(docId);
      const filtered =
        doc && doc.owner_id === ownerId
          ? permissionRows
              .filter((r) => r.document_id === docId && r.is_active === true)
              .sort((a, b) => b.granted_at.getTime() - a.granted_at.getTime())
          : [];
      return {
        rows: filtered.slice(offset, offset + limit).map((r) => {
          const u = users.get(r.grantee_user_id);
          return { ...r, grantee_email: u.email, grantee_full_name: u.full_name };
        }),
      };
    }

    if (sql.includes('COUNT(*)::int AS total') && sql.includes('d.owner_id = $2')) {
      const [docId, ownerId] = params;
      const doc = docs.get(docId);
      const total =
        doc && doc.owner_id === ownerId
          ? permissionRows.filter((r) => r.document_id === docId && r.is_active === true).length
          : 0;
      return { rows: [{ total }] };
    }

    if (sql.includes('FROM public.document_permissions p') && sql.includes('p.grantee_user_id = $1') && sql.includes('LIMIT $2 OFFSET $3')) {
      // Assert SQL itself does NOT select excluded fields (Decision 1)
      assert.equal(sql.includes('description'), false);
      assert.equal(sql.includes('sha256_checksum'), false);
      assert.equal(sql.includes('visibility'), false);
      assert.equal(sql.includes('storage_key'), false);

      const [granteeId, limit, offset] = params;
      const filtered = permissionRows
        .filter((r) => r.grantee_user_id === granteeId && r.is_active === true && docs.has(r.document_id))
        .sort((a, b) => b.granted_at.getTime() - a.granted_at.getTime());
      return {
        rows: filtered.slice(offset, offset + limit).map((r) => {
          const doc = docs.get(r.document_id);
          const owner = users.get(doc.owner_id);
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
        (r) => r.grantee_user_id === granteeId && r.is_active === true && docs.has(r.document_id)
      ).length;
      return { rows: [{ total }] };
    }

    if (sql.includes('FROM public.append_audit_log')) {
      if (stateFlags.failAudit) {
        throw new Error('Simulated append_audit_log failure');
      }
      const entry = {
        audit_id: crypto.randomUUID(),
        audit_sequence_number: auditRows.length + 1,
        audit_previous_hash: '0'.repeat(64),
        audit_entry_hash: 'a'.repeat(64),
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

    throw new Error(`Unexpected fake SQL: ${sql}`);
  }

  return {
    stateFlags,
    getPermissionRows: () => permissionRows,
    getAuditRows: () => auditRows,
    getRecordedEvents: () => recordedEvents,
    async query(sql, params = []) {
      return runSql(sql, params, false);
    },
    async connect() {
      let snapshot = null;
      return {
        async query(sql, params = []) {
          const normalized = sql.trim().toUpperCase();
          if (normalized === 'BEGIN') {
            recordedEvents.push({ sql: 'BEGIN' });
            snapshot = {
              permissionRows: permissionRows.map((r) => ({ ...r })),
              auditRows: auditRows.map((r) => ({ ...r })),
            };
            return { rows: [] };
          }
          if (normalized === 'COMMIT') {
            recordedEvents.push({ sql: 'COMMIT' });
            snapshot = null;
            return { rows: [] };
          }
          if (normalized === 'ROLLBACK') {
            recordedEvents.push({ sql: 'ROLLBACK' });
            if (snapshot) {
              permissionRows = snapshot.permissionRows;
              auditRows = snapshot.auditRows;
              snapshot = null;
            }
            return { rows: [] };
          }
          return runSql(sql, params, true);
        },
        release() {},
      };
    },
  };
}

test('Shared auditRepository works for permission actions and preserves documentRepository upload/delete audit', async () => {
  const pool = createPermissionsFakePool();
  const auditRepository = createAuditRepository();
  const documentRepository = createDocumentRepository({ pool, auditRepository });

  const client = await pool.connect();
  await client.query('BEGIN');
  const entry = await documentRepository.appendDocumentAuditEvent(
    {
      action: 'upload',
      status: 'success',
      actor: ALICE,
      document: {
        id: DOC_ID,
        title: 'Quarterly Ledger',
        originalFilename: 'ledger.pdf',
        mimeType: 'application/pdf',
        sizeBytes: 4096,
        sha256Checksum: 'b'.repeat(64),
        visibility: 'private',
      },
      requestContext: { ipAddress: '127.0.0.1', userAgent: 'UnitTest' },
    },
    { client }
  );
  await client.query('COMMIT');
  client.release();

  assert.equal(entry.action, 'upload');
  assert.equal(entry.targetUserId, null);
  await assert.rejects(
    () =>
      documentRepository.appendDocumentAuditEvent(
        { action: 'share', status: 'success', actor: ALICE, document: { id: DOC_ID } },
        { client }
      ),
    /unsupported document action/
  );
});

test('PermissionService follows document-first lock order, preserves history, supports no-op update, re-share, and immediate revocation', async () => {
  const pool = createPermissionsFakePool();
  const auditRepository = createAuditRepository();
  const permissionRepository = createPermissionRepository({ pool });
  const permissionService = createPermissionService({ pool, permissionRepository, auditRepository });
  const accessService = createDocumentAccessService({ pool, permissionRepository });

  // Grant view-only to Bob
  const shareRes = await permissionService.shareDocument({
    actor: ALICE,
    documentId: DOC_ID,
    payload: { granteeEmail: '  BOB@example.com ', canView: true, canDownload: false },
    requestContext: { ipAddress: '192.0.2.10', userAgent: 'Agent/1.0' },
  });
  assert.equal(shareRes.permission.canView, true);
  assert.equal(shareRes.permission.canDownload, false);
  assert.equal(shareRes.permission.isActive, true);
  assert.equal(shareRes.permission.grantee.email, 'bob@example.com');

  // Verify exact lock ordering: BEGIN -> documents FOR UPDATE -> users FOR SHARE -> INSERT -> append_audit_log -> COMMIT
  const txSqls = pool.getRecordedEvents().map((e) => e.sql);
  assert.equal(txSqls[0], 'BEGIN');
  assert.equal(txSqls[1].includes('FROM public.documents') && txSqls[1].includes('FOR UPDATE'), true);
  assert.equal(txSqls[2].includes('FROM public.users') && txSqls[2].includes('FOR SHARE'), true);
  assert.equal(txSqls[3].includes('INSERT INTO public.document_permissions'), true);
  assert.equal(txSqls[4].includes('FROM public.append_audit_log'), true);
  assert.equal(txSqls[5], 'COMMIT');

  // Duplicate active POST rejected with 409 PERMISSION_ALREADY_EXISTS
  await assert.rejects(
    () =>
      permissionService.shareDocument({
        actor: ALICE,
        documentId: DOC_ID,
        payload: { granteeEmail: BOB.email, canView: true, canDownload: true },
      }),
    { statusCode: 409, code: 'PERMISSION_ALREADY_EXISTS' }
  );

  // Unchanged PATCH returns deterministic no-op without new history or audit row
  const beforeNoopAuditCount = pool.getAuditRows().length;
  const beforeNoopPermCount = pool.getPermissionRows().length;
  const noopUpdate = await permissionService.updateDocumentPermission({
    actor: ALICE,
    documentId: DOC_ID,
    granteeUserId: BOB.id,
    payload: { canView: true, canDownload: false },
  });
  assert.equal(noopUpdate.unchanged, true);
  assert.equal(pool.getAuditRows().length, beforeNoopAuditCount);
  assert.equal(pool.getPermissionRows().length, beforeNoopPermCount);

  // Changed PATCH supersedes old row and inserts new active row (download-only)
  const changedUpdate = await permissionService.updateDocumentPermission({
    actor: ALICE,
    documentId: DOC_ID,
    granteeUserId: BOB.id,
    payload: { canView: false, canDownload: true },
  });
  assert.equal(changedUpdate.unchanged, false);
  assert.equal(changedUpdate.permission.canView, false);
  assert.equal(changedUpdate.permission.canDownload, true);
  assert.equal(pool.getPermissionRows().length, 2);
  assert.equal(pool.getPermissionRows()[0].is_active, false);
  assert.equal(pool.getPermissionRows()[0].revoke_reason, 'superseded');
  assert.equal(pool.getPermissionRows()[1].is_active, true);
  assert.equal(pool.getAuditRows().at(-1).action, 'permission_update');

  // Shared listing uses strict Decision 1 allowlist only
  const shared = await permissionService.listSharedWithMe({ actor: BOB, limit: 20, offset: 0 });
  assert.equal(shared.items.length, 1);
  assert.deepEqual(Object.keys(shared.items[0].document).sort(), [
    'createdAt',
    'id',
    'mimeType',
    'originalFilename',
    'sizeBytes',
    'title',
    'updatedAt',
  ]);
  assert.equal(shared.items[0].document.description, undefined);
  assert.equal(shared.items[0].document.sha256Checksum, undefined);
  assert.equal(shared.items[0].document.visibility, undefined);
  assert.equal(shared.items[0].document.storageKey, undefined);

  // Download-only enforcement verified immediately
  await assert.rejects(
    () => accessService.verifyDocumentAccess({ actor: BOB, documentId: DOC_ID, requiredPermission: 'view' }),
    { statusCode: 403 }
  );
  assert.equal(
    (await accessService.verifyDocumentAccess({ actor: BOB, documentId: DOC_ID, requiredPermission: 'download' })).allowed,
    true
  );

  // Owner revokes access -> immediate 403 on next check, history preserved, zero DELETE queries
  const revoked = await permissionService.revokeDocumentPermission({
    actor: ALICE,
    documentId: DOC_ID,
    granteeUserId: BOB.id,
    payload: { reason: '  Project ended  ' },
  });
  assert.equal(revoked.revoked, true);
  assert.equal(revoked.permission.isActive, false);
  assert.deepEqual(revoked.permission.grantee, {
    id: BOB.id,
    email: BOB.email,
    fullName: BOB.fullName,
  });
  assert.equal(revoked.permission.revokeReason, 'Project ended');
  assert.equal(pool.getAuditRows().at(-1).action, 'revoke');

  await assert.rejects(
    () => accessService.verifyDocumentAccess({ actor: BOB, documentId: DOC_ID, requiredPermission: 'download' }),
    { statusCode: 403 }
  );

  // Repeated revocation returns 404 PERMISSION_NOT_FOUND without new audit entries
  const auditsBeforeRepeat = pool.getAuditRows().length;
  await assert.rejects(
    () =>
      permissionService.revokeDocumentPermission({
        actor: ALICE,
        documentId: DOC_ID,
        granteeUserId: BOB.id,
      }),
    { statusCode: 404, code: 'PERMISSION_NOT_FOUND' }
  );
  assert.equal(pool.getAuditRows().length, auditsBeforeRepeat);

  // Re-sharing after revocation creates a 3rd permission row while preserving history
  const reshared = await permissionService.shareDocument({
    actor: ALICE,
    documentId: DOC_ID,
    payload: { granteeEmail: BOB.email, canView: true, canDownload: true },
  });
  assert.equal(reshared.permission.isActive, true);
  assert.equal(pool.getPermissionRows().length, 3);
  assert.equal(pool.getPermissionRows().filter((r) => !r.is_active).length, 2);
});

test('Audit failure rolls back permission mutations and Decision 3 maps only uq_document_permissions_active_grant to 409', async () => {
  // 1. Audit failure rollback
  const failAuditPool = createPermissionsFakePool({ failAudit: true });
  const permissionServiceFailAudit = createPermissionService({
    pool: failAuditPool,
    permissionRepository: createPermissionRepository({ pool: failAuditPool }),
    auditRepository: createAuditRepository(),
  });

  await assert.rejects(
    () =>
      permissionServiceFailAudit.shareDocument({
        actor: ALICE,
        documentId: DOC_ID,
        payload: { granteeEmail: BOB.email, canView: true, canDownload: false },
      }),
    { statusCode: 500, code: 'DATABASE_ERROR' }
  );
  assert.equal(failAuditPool.getPermissionRows().length, 0);
  assert.equal(failAuditPool.getAuditRows().length, 0);
  assert.equal(failAuditPool.getRecordedEvents().some((e) => e.sql === 'ROLLBACK'), true);

  // 2. Non-target 23505 constraint does NOT map to 409 PERMISSION_ALREADY_EXISTS
  for (const bogusConstraint of ['some_other_unique_constraint', null]) {
    const otherUniquePool = createPermissionsFakePool({
      customUniqueErrorConstraint: bogusConstraint,
    });
    const service = createPermissionService({
      pool: otherUniquePool,
      permissionRepository: createPermissionRepository({ pool: otherUniquePool }),
      auditRepository: createAuditRepository(),
    });
    await assert.rejects(
      () =>
        service.shareDocument({
          actor: ALICE,
          documentId: DOC_ID,
          payload: { granteeEmail: BOB.email, canView: true, canDownload: false },
        }),
      (err) => {
        assert.equal(err.statusCode, 500);
        assert.equal(err.code, 'DATABASE_ERROR');
        assert.notEqual(err.code, 'PERMISSION_ALREADY_EXISTS');
        return true;
      }
    );
  }
});

test('Recipient lookup rejects non-owners, self-share, wildcards, and unknown/inactive users identically without leaking password_hash', async () => {
  const pool = createPermissionsFakePool();
  const permissionService = createPermissionService({
    pool,
    permissionRepository: createPermissionRepository({ pool }),
    auditRepository: createAuditRepository(),
  });

  // Non-owner blocked with 403 BEFORE lookup
  await assert.rejects(
    () =>
      permissionService.lookupShareRecipient({
        actor: BOB,
        documentId: DOC_ID,
        email: INACTIVE_CAROL.email,
      }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );

  // Self-lookup rejected
  await assert.rejects(
    () =>
      permissionService.lookupShareRecipient({
        actor: ALICE,
        documentId: DOC_ID,
        email: ALICE.email,
      }),
    { statusCode: 400, code: 'VALIDATION_ERROR' }
  );

  // Wildcard lookup rejected
  await assert.rejects(
    () =>
      permissionService.lookupShareRecipient({
        actor: ALICE,
        documentId: DOC_ID,
        email: '%@example.com',
      }),
    { statusCode: 400, code: 'VALIDATION_ERROR' }
  );

  // Unknown and inactive users return identical 404 USER_NOT_FOUND
  let unknownErr;
  let inactiveErr;
  try {
    await permissionService.lookupShareRecipient({
      actor: ALICE,
      documentId: DOC_ID,
      email: 'nobody@example.com',
    });
  } catch (err) {
    unknownErr = err;
  }
  try {
    await permissionService.lookupShareRecipient({
      actor: ALICE,
      documentId: DOC_ID,
      email: INACTIVE_CAROL.email,
    });
  } catch (err) {
    inactiveErr = err;
  }
  assert.equal(unknownErr.statusCode, 404);
  assert.equal(inactiveErr.statusCode, 404);
  assert.equal(unknownErr.code, 'USER_NOT_FOUND');
  assert.equal(inactiveErr.code, 'USER_NOT_FOUND');
  assert.equal(unknownErr.message, inactiveErr.message);

  // Active recipient returns safe projection only (no password_hash)
  const found = await permissionService.lookupShareRecipient({
    actor: ALICE,
    documentId: DOC_ID,
    email: '  BoB@example.com ',
  });
  assert.deepEqual(found, {
    user: {
      id: BOB.id,
      email: BOB.email,
      fullName: BOB.fullName,
    },
  });
});


test('Update and revoke lock order and audit-failure rollback preserve active permission integrity', async () => {
  const pool = createPermissionsFakePool();
  const auditRepository = createAuditRepository();
  const permissionRepository = createPermissionRepository({ pool });
  const permissionService = createPermissionService({ pool, permissionRepository, auditRepository });

  await permissionService.shareDocument({
    actor: ALICE,
    documentId: DOC_ID,
    payload: { granteeEmail: BOB.email, canView: true, canDownload: false },
  });

  // Verify update lock order
  const startUpdateIdx = pool.getRecordedEvents().length;
  await permissionService.updateDocumentPermission({
    actor: ALICE,
    documentId: DOC_ID,
    granteeUserId: BOB.id,
    payload: { canView: true, canDownload: true },
  });
  const updateSqls = pool.getRecordedEvents().slice(startUpdateIdx).map((e) => e.sql);
  assert.equal(updateSqls[0], 'BEGIN');
  assert.equal(updateSqls[1].includes('FROM public.documents') && updateSqls[1].includes('FOR UPDATE'), true);
  assert.equal(updateSqls[2].includes('FROM public.users') && updateSqls[2].includes('FOR SHARE'), true);
  assert.equal(
    updateSqls[3].includes('FROM public.document_permissions') && updateSqls[3].includes('FOR UPDATE OF p'),
    true
  );
  assert.equal(updateSqls[4].includes('UPDATE public.document_permissions'), true);
  assert.equal(updateSqls[5].includes('INSERT INTO public.document_permissions'), true);
  assert.equal(updateSqls[6].includes('FROM public.append_audit_log'), true);
  assert.equal(updateSqls[7], 'COMMIT');

  // Audit failure on update rolls back supersede + insert cleanly
  pool.stateFlags.failAudit = true;
  const rowsBeforeFailedUpdate = pool.getPermissionRows().map((r) => ({ ...r }));
  await assert.rejects(
    () =>
      permissionService.updateDocumentPermission({
        actor: ALICE,
        documentId: DOC_ID,
        granteeUserId: BOB.id,
        payload: { canView: false, canDownload: true },
      }),
    { statusCode: 500, code: 'DATABASE_ERROR' }
  );
  assert.deepEqual(pool.getPermissionRows(), rowsBeforeFailedUpdate);

  // Audit failure on revoke rolls back revocation cleanly
  await assert.rejects(
    () =>
      permissionService.revokeDocumentPermission({
        actor: ALICE,
        documentId: DOC_ID,
        granteeUserId: BOB.id,
        payload: { reason: 'Should rollback' },
      }),
    { statusCode: 500, code: 'DATABASE_ERROR' }
  );
  assert.deepEqual(pool.getPermissionRows(), rowsBeforeFailedUpdate);

  // Successful revoke lock order
  pool.stateFlags.failAudit = false;
  const startRevokeIdx = pool.getRecordedEvents().length;
  await permissionService.revokeDocumentPermission({
    actor: ALICE,
    documentId: DOC_ID,
    granteeUserId: BOB.id,
  });
  const revokeSqls = pool.getRecordedEvents().slice(startRevokeIdx).map((e) => e.sql);
  assert.equal(revokeSqls[0], 'BEGIN');
  assert.equal(revokeSqls[1].includes('FROM public.documents') && revokeSqls[1].includes('FOR UPDATE'), true);
  assert.equal(
    revokeSqls[2].includes('FROM public.document_permissions') && revokeSqls[2].includes('FOR UPDATE OF p'),
    true
  );
  assert.equal(revokeSqls[3].includes('UPDATE public.document_permissions'), true);
  assert.equal(revokeSqls[4].includes('FROM public.append_audit_log'), true);
  assert.equal(revokeSqls[5], 'COMMIT');
});


test('L-03: permissionRepository enforces pagination bounds directly without clamping', async () => {
  const pool = createPermissionsFakePool();
  const permissionRepository = createPermissionRepository({ pool });

  const badLimits = [NaN, 1.5, '10', -1, Infinity, 0, 101, null];
  for (const limit of badLimits) {
    await assert.rejects(
      () =>
        permissionRepository.listDocumentPermissionsByOwner({
          documentId: DOC_ID,
          ownerId: ALICE.id,
          limit,
          offset: 0,
        }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
    await assert.rejects(
      () =>
        permissionRepository.listSharedDocumentsForGrantee({
          granteeUserId: BOB.id,
          limit,
          offset: 0,
        }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }

  const badOffsets = [NaN, 0.5, '0', -1, Infinity, 1000001, null];
  for (const offset of badOffsets) {
    await assert.rejects(
      () =>
        permissionRepository.listDocumentPermissionsByOwner({
          documentId: DOC_ID,
          ownerId: ALICE.id,
          limit: 20,
          offset,
        }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
    await assert.rejects(
      () =>
        permissionRepository.listSharedDocumentsForGrantee({
          granteeUserId: BOB.id,
          limit: 20,
          offset,
        }),
      { statusCode: 400, code: 'VALIDATION_ERROR' }
    );
  }

  // Valid boundary values succeed
  const emptyOwner = await permissionRepository.listDocumentPermissionsByOwner({
    documentId: DOC_ID,
    ownerId: ALICE.id,
    limit: 100,
    offset: 1000000,
  });
  assert.deepEqual(emptyOwner.pagination, { limit: 100, offset: 1000000, total: 0 });
  const emptyShared = await permissionRepository.listSharedDocumentsForGrantee({
    granteeUserId: BOB.id,
    limit: 1,
    offset: 0,
  });
  assert.deepEqual(emptyShared.pagination, { limit: 1, offset: 0, total: 0 });
});

test('L-04: UPDATE constraint/trigger failures, unrelated 23505, and unknown DB errors map safely and roll back cleanly', async () => {
  const pool = createPermissionsFakePool();
  const auditRepository = createAuditRepository();
  const permissionRepository = createPermissionRepository({ pool });
  const permissionService = createPermissionService({ pool, permissionRepository, auditRepository });

  await permissionService.shareDocument({
    actor: ALICE,
    documentId: DOC_ID,
    payload: { granteeEmail: BOB.email, canView: true, canDownload: false },
  });
  const snapshotBeforeFailures = pool.getPermissionRows().map((r) => ({ ...r }));

  const cases = [
    {
      label: 'guard_document_permissions_history trigger 42501',
      err: Object.assign(new Error('Historical revoked/superseded document_permissions rows are immutable'), {
        code: '42501',
      }),
      expectedStatus: 409,
      expectedCode: 'PERMISSION_STATE_CONFLICT',
    },
    {
      label: 'generic privilege 42501 stays 500 DATABASE_ERROR',
      err: Object.assign(new Error('permission denied for table document_permissions'), {
        code: '42501',
      }),
      expectedStatus: 500,
      expectedCode: 'DATABASE_ERROR',
    },
    {
      label: 'lifecycle CHECK 23514 maps to 409 PERMISSION_STATE_CONFLICT',
      err: Object.assign(new Error('new row violates check constraint'), {
        code: '23514',
        constraint: 'chk_document_permissions_lifecycle_state',
      }),
      expectedStatus: 409,
      expectedCode: 'PERMISSION_STATE_CONFLICT',
    },
    {
      label: 'unknown CHECK 23514 maps safely to 500 DATABASE_ERROR',
      err: Object.assign(new Error('unexpected check violation'), {
        code: '23514',
        constraint: 'unknown_check',
      }),
      expectedStatus: 500,
      expectedCode: 'DATABASE_ERROR',
    },
    {
      label: 'unrelated 23505 during UPDATE does not misclassify as 409 PERMISSION_ALREADY_EXISTS',
      err: Object.assign(new Error('other unique violation'), {
        code: '23505',
        constraint: 'some_other_constraint',
      }),
      expectedStatus: 500,
      expectedCode: 'DATABASE_ERROR',
    },
    {
      label: 'unknown XX000 error maps to 500 DATABASE_ERROR',
      err: Object.assign(new Error('internal error'), { code: 'XX000' }),
      expectedStatus: 500,
      expectedCode: 'DATABASE_ERROR',
    },
  ];

  for (const tc of cases) {
    pool.stateFlags.forceUpdateError = tc.err;
    await assert.rejects(
      () =>
        permissionService.updateDocumentPermission({
          actor: ALICE,
          documentId: DOC_ID,
          granteeUserId: BOB.id,
          payload: { canView: true, canDownload: true },
        }),
      (err) => {
        assert.equal(err.statusCode, tc.expectedStatus, `${tc.label}: status`);
        assert.equal(err.code, tc.expectedCode, `${tc.label}: code`);
        return true;
      }
    );
    assert.deepEqual(pool.getPermissionRows(), snapshotBeforeFailures);

    await assert.rejects(
      () =>
        permissionService.revokeDocumentPermission({
          actor: ALICE,
          documentId: DOC_ID,
          granteeUserId: BOB.id,
        }),
      (err) => {
        assert.equal(err.statusCode, tc.expectedStatus, `${tc.label} revoke: status`);
        assert.equal(err.code, tc.expectedCode, `${tc.label} revoke: code`);
        return true;
      }
    );
    assert.deepEqual(pool.getPermissionRows(), snapshotBeforeFailures);
  }
});

test('I-02: sanitizeSnapshot strips NUL, CR, LF, tab, and ASCII control characters without corrupting text', () => {
  assert.equal(sanitizeSnapshot('  Alice\u0000Owner\r\nAgent\t\u001B[31m\u007F  ', 64), 'AliceOwnerAgent[31m');
  assert.equal(sanitizeSnapshot('\u0000\r\n\t\u007F', 64), null);
  assert.equal(sanitizeSnapshot('bob@example.com', 254), 'bob@example.com');
});
