import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { createDocumentRepository } from '../src/repositories/document.repository.js';
import { createDocumentService } from '../src/services/document.service.js';
import { createStorageService } from '../src/services/storage.service.js';
import { AppError } from '../src/utils/appError.js';
import { createLogger } from '../src/utils/logger.js';

const USER_A = {
  id: '11111111-1111-4111-8111-111111111111',
  email: 'alice@example.com',
  fullName: 'Alice Example',
};
const USER_B = {
  id: '22222222-2222-4222-8222-222222222222',
  email: 'bob@example.com',
  fullName: 'Bob Example',
};

function createValidPdfBuffer(label = 'doc') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n(${label})\nendobj\n%%EOF\n`, 'ascii');
}

function createFakePool(executorFn) {
  const txEvents = [];
  let releasedCount = 0;
  let connectFail = false;

  const client = {
    async query(sql, params = []) {
      const text = typeof sql === 'string' ? sql.trim() : '';
      if (text === 'BEGIN' || text === 'COMMIT' || text === 'ROLLBACK') {
        txEvents.push(text);
        return { rows: [] };
      }
      txEvents.push({ sql: text, params });
      return executorFn(text, params, client);
    },
    release() {
      releasedCount += 1;
    },
  };

  return {
    txEvents,
    getReleasedCount: () => releasedCount,
    setConnectFail(val) {
      connectFail = val;
    },
    async connect() {
      if (connectFail) {
        throw new Error('ECONNREFUSED');
      }
      return client;
    },
    async query(sql, params = []) {
      const text = typeof sql === 'string' ? sql.trim() : '';
      txEvents.push({ poolQuery: text, params });
      return executorFn(text, params, null);
    },
  };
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

test('documentRepository uses parameterized SQL, owner-scoped WHERE clauses, and strips storage_key from public output', async () => {
  const queries = [];
  const docId = '33333333-3333-4333-8333-333333333333';
  const storageKey = '44444444-4444-4444-8444-444444444444.pdf';

  const pool = createFakePool(async (sql, params) => {
    queries.push({ sql, params });
    if (sql.includes('INSERT INTO public.documents')) {
      return {
        rows: [
          {
            id: docId,
            owner_id: params[0],
            title: params[1],
            description: params[2],
            original_filename: params[3],
            mime_type: params[5],
            size_bytes: String(params[6]),
            sha256_checksum: params[7],
            visibility: 'private',
            created_at: new Date('2026-12-08T10:00:00Z'),
            updated_at: new Date('2026-12-08T10:00:00Z'),
          },
        ],
      };
    }
    if (sql.includes('COUNT(*)::int AS total')) {
      return { rows: [{ total: 1 }] };
    }
    if (sql.includes('DELETE FROM public.documents')) {
      return {
        rows: [
          {
            id: docId,
            owner_id: USER_A.id,
            title: 'Plan',
            description: '',
            original_filename: 'plan.pdf',
            storage_key: storageKey,
            mime_type: 'application/pdf',
            size_bytes: 120,
            sha256_checksum: 'a'.repeat(64),
            visibility: 'private',
            created_at: new Date('2026-12-08T10:00:00Z'),
            updated_at: new Date('2026-12-08T10:00:00Z'),
          },
        ],
      };
    }
    if (sql.includes('FROM public.documents')) {
      return {
        rows: [
          {
            id: docId,
            owner_id: USER_A.id,
            title: 'Plan',
            description: '',
            original_filename: 'plan.pdf',
            mime_type: 'application/pdf',
            size_bytes: '120',
            sha256_checksum: 'a'.repeat(64),
            visibility: 'private',
            created_at: new Date('2026-12-08T10:00:00Z'),
            updated_at: new Date('2026-12-08T10:00:00Z'),
          },
        ],
      };
    }
    return { rows: [] };
  });

  const repo = createDocumentRepository({ pool });

  const created = await repo.createDocument({
    ownerId: USER_A.id,
    title: 'Plan',
    description: '',
    originalFilename: 'plan.pdf',
    storageKey,
    mimeType: 'application/pdf',
    sizeBytes: 120,
    sha256Checksum: 'a'.repeat(64),
  });
  assert.equal(created.id, docId);
  assert.equal(created.storageKey, undefined);
  assert.equal(created.storage_key, undefined);
  assert.equal(created.sizeBytes, 120);

  const listRes = await repo.listOwnedDocuments({ ownerId: USER_A.id, limit: 10, offset: 0 });
  assert.equal(listRes.items.length, 1);
  assert.equal(listRes.pagination.total, 1);
  assert.match(queries.find((q) => q.sql.includes('LIMIT $2 OFFSET $3')).sql, /WHERE owner_id = \$1/);

  const owned = await repo.findOwnedDocumentById({ documentId: docId, ownerId: USER_A.id });
  assert.equal(owned.id, docId);
  assert.match(queries.at(-1).sql, /WHERE id = \$1 AND owner_id = \$2/);

  const deleted = await repo.deleteOwnedDocument({ documentId: docId, ownerId: USER_A.id });
  assert.equal(deleted.storageKey, storageKey);
  assert.equal(deleted.document.storageKey, undefined);
  assert.match(queries.at(-1).sql, /WHERE id = \$1 AND owner_id = \$2/);

  await assert.rejects(
    () => repo.listOwnedDocuments({ ownerId: 'bad-uuid' }),
    (err) => err instanceof AppError && err.statusCode === 400
  );
  await assert.rejects(
    () => repo.listOwnedDocuments({ ownerId: USER_A.id, limit: 101 }),
    (err) => err instanceof AppError && err.statusCode === 400
  );
});

test('documentService uploadDocument commits cleanly and rolls back + cleans up file if DB/audit fails', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-docsvc-up-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'info', stream });

  try {
    const storageService = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });

    const docs = new Map();
    let shouldFailInsert = false;
    const pool = createFakePool(async (sql, params) => {
      if (sql.includes('INSERT INTO public.documents')) {
        if (shouldFailInsert) {
          throw new Error('DB_INSERT_BROKEN');
        }
        const row = {
          id: '55555555-5555-4555-8555-555555555555',
          owner_id: params[0],
          title: params[1],
          description: params[2],
          original_filename: params[3],
          storage_key: params[4],
          mime_type: params[5],
          size_bytes: params[6],
          sha256_checksum: params[7],
          visibility: 'private',
          created_at: new Date('2026-12-08T10:00:00Z'),
          updated_at: new Date('2026-12-08T10:00:00Z'),
        };
        docs.set(row.id, row);
        return { rows: [row] };
      }
      if (sql.includes('FROM public.append_audit_log')) {
        return {
          rows: [
            {
              audit_id: '77777777-7777-4777-8777-777777777777',
              audit_sequence_number: 1,
              audit_previous_hash: '0'.repeat(64),
              audit_entry_hash: 'b'.repeat(64),
              audit_created_at: new Date('2026-12-08T10:00:00Z'),
            },
          ],
        };
      }
      return { rows: [] };
    });

    const documentRepository = createDocumentRepository({ pool, logger });
    const service = createDocumentService({
      pool,
      documentRepository,
      storageService,
      logger,
    });

    const uploaded = await service.uploadDocument({
      actor: USER_A,
      metadata: { title: 'Security Policy', description: 'Internal v1' },
      file: {
        buffer: createValidPdfBuffer('ok'),
        originalFilename: 'policy.pdf',
        declaredMimeType: 'application/pdf',
      },
    });
    assert.equal(uploaded.document.title, 'Security Policy');
    assert.equal(uploaded.document.ownerId, USER_A.id);
    assert.equal(pool.txEvents[0], 'BEGIN');
    assert.equal(pool.txEvents.at(-1), 'COMMIT');
    assert.equal(pool.getReleasedCount(), 1);
    const storedFiles = fs.readdirSync(privateDir).filter((f) => f !== '_staging');
    assert.equal(storedFiles.length, 1);

    // DB insert failure must rollback and delete the newly promoted file (no orphan left)
    shouldFailInsert = true;
    await assert.rejects(
      () =>
        service.uploadDocument({
          actor: USER_A,
          metadata: { title: 'Fails DB' },
          file: {
            buffer: createValidPdfBuffer('fail-db'),
            originalFilename: 'fail.pdf',
            declaredMimeType: 'application/pdf',
          },
        }),
      (err) => err instanceof AppError && err.statusCode === 500
    );
    assert.equal(pool.txEvents.includes('ROLLBACK'), true);
    assert.equal(pool.getReleasedCount(), 2);
    assert.equal(fs.readdirSync(privateDir).filter((f) => f !== '_staging').length, 1);

    assert.equal(stream.lines.join('\n').includes(privateDir), false);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('documentService deleteDocument enforces ownership, removes file only post-commit, and records cleanup-pending on fs error', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-docsvc-del-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });

  try {
    const storageService = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });
    const stored = await storageService.storeBuffer({
      buffer: createValidPdfBuffer('delete-me'),
      originalFilename: 'delete-me.pdf',
      declaredMimeType: 'application/pdf',
    });

    const docId = '66666666-6666-4666-8666-666666666666';
    const docs = new Map([
      [
        docId,
        {
          id: docId,
          owner_id: USER_A.id,
          title: 'Delete Target',
          description: '',
          original_filename: 'delete-me.pdf',
          storage_key: stored.storageKey,
          mime_type: 'application/pdf',
          size_bytes: stored.sizeBytes,
          sha256_checksum: stored.sha256Checksum,
          visibility: 'private',
          created_at: new Date(),
          updated_at: new Date(),
        },
      ],
    ]);

    let failDbDelete = false;
    const pool = createFakePool(async (sql, params) => {
      if (sql.includes('SELECT id, owner_id')) {
        const row = docs.get(params[0]);
        return { rows: row ? [{ id: row.id, owner_id: row.owner_id }] : [] };
      }
      if (sql.includes('DELETE FROM public.documents')) {
        if (failDbDelete) {
          throw new Error('DB_DELETE_ERROR');
        }
        const row = docs.get(params[0]);
        if (!row || row.owner_id !== params[1]) {
          return { rows: [] };
        }
        docs.delete(row.id);
        return { rows: [row] };
      }
      if (sql.includes('FROM public.append_audit_log')) {
        return {
          rows: [
            {
              audit_id: '88888888-8888-4888-8888-888888888888',
              audit_sequence_number: 2,
              audit_previous_hash: '0'.repeat(64),
              audit_entry_hash: 'c'.repeat(64),
              audit_created_at: new Date('2026-12-08T10:01:00Z'),
            },
          ],
        };
      }
      return { rows: [] };
    });

    const documentRepository = createDocumentRepository({ pool, logger });
    const service = createDocumentService({
      pool,
      documentRepository,
      storageService,
      logger,
    });

    // Non-owner delete rejected with 403; file & DB untouched
    await assert.rejects(
      () => service.deleteDocument({ actor: USER_B, documentId: docId }),
      (err) => err instanceof AppError && err.statusCode === 403
    );
    assert.equal(docs.has(docId), true);
    assert.equal(fs.existsSync(path.join(privateDir, stored.storageKey)), true);

    // DB delete failure must NOT unlink disk file
    failDbDelete = true;
    await assert.rejects(() => service.deleteDocument({ actor: USER_A, documentId: docId }));
    assert.equal(pool.txEvents.includes('ROLLBACK'), true);
    assert.equal(pool.getReleasedCount(), 1);
    assert.equal(fs.existsSync(path.join(privateDir, stored.storageKey)), true);

    // Commit succeeds, then unlink fails -> cleanup-pending recorded without restoring DB row
    failDbDelete = false;
    const failingStorage = {
      ...storageService,
      async deleteStoredFile() {
        throw new AppError('Document storage operation failed.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      },
    };
    const cleanupPendingService = createDocumentService({
      pool,
      documentRepository,
      storageService: failingStorage,
      logger,
    });

    const delRes = await cleanupPendingService.deleteDocument({ actor: USER_A, documentId: docId });
    assert.equal(delRes.deleted, true);
    assert.equal(delRes.storageCleanupPending, true);
    assert.equal(docs.has(docId), false);
    assert.equal(cleanupPendingService.getPendingCleanupRecords().length, 1);
    assert.equal(
      cleanupPendingService.getPendingCleanupRecords()[0].type,
      'DELETE_POST_COMMIT_CLEANUP_PENDING'
    );
    assert.equal(pool.getReleasedCount(), 2);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('appendDocumentAuditEvent invokes public.append_audit_log via tx client, sanitizes IP/UA/metadata, and rolls back on audit error', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-doc-audit-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'info', stream });

  try {
    const storageService = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });

    const docs = new Map();
    const auditCalls = [];
    const directAuditTableDml = [];
    let failAuditAction = null;

    const pool = createFakePool(async (sql, params) => {
      if (
        /\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+(?:public\.)?audit_logs\b/i.test(sql)
      ) {
        directAuditTableDml.push(sql);
      }

      if (sql.includes('INSERT INTO public.documents')) {
        const row = {
          id: '99999999-9999-4999-8999-999999999999',
          owner_id: params[0],
          title: params[1],
          description: params[2],
          original_filename: params[3],
          storage_key: params[4],
          mime_type: params[5],
          size_bytes: params[6],
          sha256_checksum: params[7],
          visibility: 'private',
          created_at: new Date('2026-12-08T10:00:00Z'),
          updated_at: new Date('2026-12-08T10:00:00Z'),
        };
        docs.set(row.id, row);
        return { rows: [row] };
      }

      if (sql.includes('SELECT id, owner_id')) {
        const row = docs.get(params[0]);
        return { rows: row ? [{ id: row.id, owner_id: row.owner_id }] : [] };
      }

      if (sql.includes('FROM public.documents') && sql.includes('WHERE id = $1 AND owner_id = $2')) {
        const row = docs.get(params[0]);
        return { rows: row && row.owner_id === params[1] ? [row] : [] };
      }

      if (sql.includes('DELETE FROM public.documents')) {
        const row = docs.get(params[0]);
        if (!row || row.owner_id !== params[1]) {
          return { rows: [] };
        }
        docs.delete(row.id);
        return { rows: [row] };
      }

      if (sql.includes('FROM public.append_audit_log')) {
        auditCalls.push({ sql, params });
        if (failAuditAction === params[0]) {
          throw new Error('AUDIT_CHAIN_ERROR');
        }
        return {
          rows: [
            {
              audit_id: 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa',
              audit_sequence_number: auditCalls.length,
              audit_previous_hash: '0'.repeat(64),
              audit_entry_hash: 'd'.repeat(64),
              audit_created_at: new Date('2026-12-08T10:02:00Z'),
            },
          ],
        };
      }

      return { rows: [] };
    });

    const documentRepository = createDocumentRepository({ pool, logger });
    const service = createDocumentService({
      pool,
      documentRepository,
      storageService,
      logger,
    });

    // Requires active transaction client when calling appendDocumentAuditEvent directly
    await assert.rejects(
      () =>
        documentRepository.appendDocumentAuditEvent({
          action: 'upload',
          status: 'success',
          actor: USER_A,
          document: { id: '99999999-9999-4999-8999-999999999999' },
        }),
      /active transaction client is required/
    );

    const longUserAgent = 'UA-Agent/1.0 ' + 'x'.repeat(600);
    const up = await service.uploadDocument({
      actor: USER_A,
      metadata: { title: 'Audited File' },
      file: {
        buffer: createValidPdfBuffer('audit-body-secret-marker'),
        originalFilename: 'audited.pdf',
        declaredMimeType: 'application/pdf',
      },
      requestContext: {
        ipAddress: 'fe80::1%eth0', // Invalid INET zone ID -> sanitized to null
        userAgent: longUserAgent,
      },
    });

    assert.equal(directAuditTableDml.length, 0);
    assert.equal(auditCalls.length, 1);
    const upAudit = auditCalls[0].params;
    assert.equal(upAudit[0], 'upload');
    assert.equal(upAudit[1], 'success');
    assert.equal(upAudit[2], USER_A.id);
    assert.equal(upAudit[3], USER_A.email);
    assert.equal(upAudit[4], USER_A.fullName);
    assert.equal(upAudit[5], up.document.id);
    assert.equal(upAudit[6], 'Audited File');
    assert.equal(upAudit[7], 'audited.pdf');
    assert.equal(upAudit[10], null); // sanitized zone-ID IP
    assert.equal(upAudit[11].length, 512);
    const upMetaJson = upAudit[12];
    assert.equal(upMetaJson.includes('audit-body-secret-marker'), false);
    assert.equal(upMetaJson.includes(privateDir), false);
    assert.equal(upMetaJson.includes('storageKey'), false);

    // Owner metadata succeeds; non-owner receives 403
    const metaRes = await service.getOwnedDocumentMetadata({
      actor: USER_A,
      documentId: up.document.id,
    });
    assert.equal(metaRes.document.id, up.document.id);
    await assert.rejects(
      () => service.getOwnedDocumentMetadata({ actor: USER_B, documentId: up.document.id }),
      (err) => err instanceof AppError && err.statusCode === 403
    );

    // Audit failure during upload -> transaction rolls back + promoted file deleted
    failAuditAction = 'upload';
    const beforeFiles = fs.readdirSync(privateDir).filter((f) => f !== '_staging');
    await assert.rejects(
      () =>
        service.uploadDocument({
          actor: USER_A,
          metadata: { title: 'Audit Fails Upload' },
          file: {
            buffer: createValidPdfBuffer('audit-fail-up'),
            originalFilename: 'fail-up.pdf',
            declaredMimeType: 'application/pdf',
          },
          requestContext: { ipAddress: '192.0.2.10', userAgent: 'Mozilla/5.0' },
        }),
      (err) => err instanceof AppError && err.statusCode === 500
    );
    assert.equal(pool.txEvents.includes('ROLLBACK'), true);
    assert.deepEqual(
      fs.readdirSync(privateDir).filter((f) => f !== '_staging'),
      beforeFiles
    );

    // Audit failure during delete -> rollback & file must NOT be deleted (restore doc in mock on rollback)
    failAuditAction = 'delete';
    // Capture delete rollback cleanly by checking storage file stays intact and ROLLBACK occurs
    await assert.rejects(
      () =>
        service.deleteDocument({
          actor: USER_A,
          documentId: up.document.id,
          requestContext: { ipAddress: '192.0.2.10', userAgent: 'Mozilla/5.0' },
        }),
      (err) => err instanceof AppError && err.statusCode === 500
    );
    assert.equal(fs.readdirSync(privateDir).filter((f) => f !== '_staging').length, 1);

    // Successful delete with valid audit
    failAuditAction = null;
    docs.set(up.document.id, {
      id: up.document.id,
      owner_id: USER_A.id,
      title: 'Audited File',
      description: '',
      original_filename: 'audited.pdf',
      storage_key: beforeFiles[0],
      mime_type: 'application/pdf',
      size_bytes: up.document.sizeBytes,
      sha256_checksum: up.document.sha256Checksum,
      visibility: 'private',
      created_at: new Date(),
      updated_at: new Date(),
    });
    const delOk = await service.deleteDocument({
      actor: USER_A,
      documentId: up.document.id,
      requestContext: { ipAddress: '192.0.2.10', userAgent: 'Mozilla/5.0' },
    });
    assert.equal(delOk.deleted, true);
    assert.equal(delOk.storageCleanupPending, false);
    assert.equal(auditCalls.at(-1).params[0], 'delete');
    assert.equal(auditCalls.at(-1).params[1], 'success');
    assert.equal(auditCalls.at(-1).params[10], '192.0.2.10');
    assert.equal(fs.readdirSync(privateDir).filter((f) => f !== '_staging').length, 0);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('M1/L4: uploadDocument cleans staged files on pre-promotion failures, handles connect failure, and tracks UPLOAD_COMPENSATION_ORPHAN', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-doc-m1-l4-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });

  try {
    const storageService = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });

    const docs = new Map();
    let txSnapshot = null;

    const pool = {
      txEvents: [],
      releasedCount: 0,
      connectFail: false,
      async connect() {
        if (this.connectFail) {
          throw new Error('ECONNREFUSED');
        }
        const self = this;
        return {
          async query(sql, params = []) {
            const text = typeof sql === 'string' ? sql.trim() : '';
            if (text === 'BEGIN') {
              txSnapshot = new Map(docs);
              self.txEvents.push('BEGIN');
              return { rows: [] };
            }
            if (text === 'COMMIT') {
              txSnapshot = null;
              self.txEvents.push('COMMIT');
              return { rows: [] };
            }
            if (text === 'ROLLBACK') {
              if (txSnapshot) {
                docs.clear();
                for (const [k, v] of txSnapshot.entries()) {
                  docs.set(k, v);
                }
                txSnapshot = null;
              }
              self.txEvents.push('ROLLBACK');
              return { rows: [] };
            }
            if (text.includes('INSERT INTO public.documents')) {
              const row = {
                id: 'cccccccc-cccc-4ccc-8ccc-cccccccccccc',
                owner_id: params[0],
                title: params[1],
                description: params[2],
                original_filename: params[3],
                storage_key: params[4],
                mime_type: params[5],
                size_bytes: params[6],
                sha256_checksum: params[7],
                visibility: 'private',
                created_at: new Date(),
                updated_at: new Date(),
              };
              docs.set(row.id, row);
              return { rows: [row] };
            }
            if (text.includes('DELETE FROM public.documents')) {
              const row = docs.get(params[0]);
              if (!row || row.owner_id !== params[1]) return { rows: [] };
              docs.delete(row.id);
              return { rows: [row] };
            }
            if (text.includes('FROM public.append_audit_log')) {
              if (params[0] === 'delete') {
                throw new Error('AUDIT_DELETE_FAIL');
              }
              return { rows: [{ audit_id: 'dddddddd-dddd-4ddd-8ddd-dddddddddddd' }] };
            }
            return { rows: [] };
          },
          release() {
            self.releasedCount += 1;
          },
        };
      },
      async query(sql, params = []) {
        const text = typeof sql === 'string' ? sql.trim() : '';
        if (text.includes('SELECT id, owner_id')) {
          const row = docs.get(params[0]);
          return { rows: row ? [{ id: row.id, owner_id: row.owner_id }] : [] };
        }
        return { rows: [] };
      },
    };

    const documentRepository = createDocumentRepository({ pool, logger });
    const service = createDocumentService({
      pool,
      documentRepository,
      storageService,
      logger,
    });

    // Repeated invalid staged uploads must NOT accumulate files in _staging
    for (let i = 0; i < 3; i += 1) {
      const stagedPath = await storageService.createStagingFilePath();
      fs.writeFileSync(stagedPath, createValidPdfBuffer(`pre-fail-${i}`));
      await assert.rejects(
        () =>
          service.uploadDocument({
            actor: null,
            metadata: { title: 'Valid Title' },
            file: { stagedFilePath: stagedPath, originalFilename: 'a.pdf', declaredMimeType: 'application/pdf' },
          }),
        (err) => err instanceof AppError && err.statusCode === 401
      );
    }
    for (const badMeta of [{ title: '   ' }, { title: 'Ok', storageKey: 'override' }]) {
      const stagedPath = await storageService.createStagingFilePath();
      fs.writeFileSync(stagedPath, createValidPdfBuffer('bad-meta'));
      await assert.rejects(
        () =>
          service.uploadDocument({
            actor: USER_A,
            metadata: badMeta,
            file: { stagedFilePath: stagedPath, originalFilename: 'a.pdf', declaredMimeType: 'application/pdf' },
          }),
        (err) => err instanceof AppError && err.statusCode === 400
      );
    }
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // Promotion failure (disallowed content) cleans staged file cleanly without double-cleanup error
    const badContentStage = await storageService.createStagingFilePath();
    fs.writeFileSync(badContentStage, Buffer.from('<svg onload=1></svg>', 'utf8'));
    await assert.rejects(
      () =>
        service.uploadDocument({
          actor: USER_A,
          metadata: { title: 'SVG Attempt' },
          file: {
            stagedFilePath: badContentStage,
            originalFilename: 'bad.txt',
            declaredMimeType: 'text/plain',
          },
        }),
      (err) => err instanceof AppError && err.statusCode === 415
    );
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // Pre-promotion cleanup failure preserves original validation error and logs/records safely
    const failCleanupStage = await storageService.createStagingFilePath();
    fs.writeFileSync(failCleanupStage, createValidPdfBuffer('cleanup-fail'));
    const failCleanupService = createDocumentService({
      pool,
      documentRepository,
      storageService: {
        ...storageService,
        async cleanupStagedFile() {
          throw new AppError('Document storage operation failed.', {
            statusCode: 500,
            code: 'STORAGE_ERROR',
          });
        },
      },
      logger,
    });
    await assert.rejects(
      () =>
        failCleanupService.uploadDocument({
          actor: USER_A,
          metadata: { title: '' },
          file: {
            stagedFilePath: failCleanupStage,
            originalFilename: 'x.pdf',
            declaredMimeType: 'application/pdf',
          },
        }),
      (err) => err instanceof AppError && err.statusCode === 400 && err.code === 'VALIDATION_ERROR'
    );
    assert.equal(failCleanupService.getPendingCleanupRecords().length, 1);
    assert.equal(
      failCleanupService.getPendingCleanupRecords()[0].type,
      'STAGING_CLEANUP_FAILED'
    );
    fs.unlinkSync(failCleanupStage);

    // pool.connect() failure compensates by deleting promoted file without releasing non-existent client
    pool.connectFail = true;
    await assert.rejects(() =>
      service.uploadDocument({
        actor: USER_A,
        metadata: { title: 'Connect Fail' },
        file: {
          buffer: createValidPdfBuffer('connect-fail'),
          originalFilename: 'connect-fail.pdf',
          declaredMimeType: 'application/pdf',
        },
      })
    );
    assert.equal(pool.releasedCount, 0);
    assert.equal(fs.readdirSync(privateDir).filter((f) => f !== '_staging').length, 0);

    // Successful upload, then delete audit failure restores DB state cleanly via fake ROLLBACK
    pool.connectFail = false;
    const okUp = await service.uploadDocument({
      actor: USER_A,
      metadata: { title: 'Rollback Fidelity' },
      file: {
        buffer: createValidPdfBuffer('rollback-fidelity'),
        originalFilename: 'rb.pdf',
        declaredMimeType: 'application/pdf',
      },
    });
    assert.equal(docs.has(okUp.document.id), true);

    await assert.rejects(() =>
      service.deleteDocument({ actor: USER_A, documentId: okUp.document.id })
    );
    assert.equal(pool.txEvents.includes('ROLLBACK'), true);
    assert.equal(docs.has(okUp.document.id), true, 'ROLLBACK must restore document row in fake DB');
    assert.equal(fs.readdirSync(privateDir).filter((f) => f !== '_staging').length, 1);

    // Upload rollback followed by failed file compensation records UPLOAD_COMPENSATION_ORPHAN
    pool.connectFail = true;
    const orphanCompService = createDocumentService({
      pool,
      documentRepository,
      storageService: {
        ...storageService,
        async deleteStoredFile() {
          throw new AppError('Document storage operation failed.', {
            statusCode: 500,
            code: 'STORAGE_ERROR',
          });
        },
      },
      logger,
    });
    await assert.rejects(() =>
      orphanCompService.uploadDocument({
        actor: USER_A,
        metadata: { title: 'Orphan Compensation' },
        file: {
          buffer: createValidPdfBuffer('orphan-comp'),
          originalFilename: 'orphan-comp.pdf',
          declaredMimeType: 'application/pdf',
        },
      })
    );
    const orphanRecs = orphanCompService.getPendingCleanupRecords();
    assert.equal(orphanRecs.length, 1);
    assert.equal(orphanRecs[0].type, 'UPLOAD_COMPENSATION_ORPHAN');
    assert.equal(typeof orphanRecs[0].storageKey, 'string');
    assert.equal(stream.lines.join('\n').includes(privateDir), false);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});
