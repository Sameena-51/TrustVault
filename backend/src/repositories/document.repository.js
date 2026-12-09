import { query } from '../db/pool.js';
import {
  assertValidUuid,
  createAuditRepository,
  UUID_PATTERN,
} from './audit.repository.js';
import { assertValidStorageKey } from '../services/storage.service.js';
import { AppError } from '../utils/appError.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

export { assertValidUuid, UUID_PATTERN };

const SHA256_HEX_PATTERN = /^[a-f0-9]{64}$/;
const ALLOWED_DOCUMENT_AUDIT_ACTIONS = new Set(['upload', 'delete']);
const ALLOWED_AUDIT_STATUSES = new Set(['success', 'denied', 'failure']);

function sanitizeSafeAuditMetadata(document) {
  if (!document || typeof document !== 'object') {
    return {};
  }
  const metadata = {};
  if (typeof document.mimeType === 'string') {
    metadata.mimeType = document.mimeType;
  }
  if (Number.isSafeInteger(document.sizeBytes)) {
    metadata.sizeBytes = document.sizeBytes;
  }
  if (typeof document.sha256Checksum === 'string' && SHA256_HEX_PATTERN.test(document.sha256Checksum)) {
    metadata.sha256Checksum = document.sha256Checksum;
  }
  if (typeof document.visibility === 'string') {
    metadata.visibility = document.visibility;
  }
  return metadata;
}

const PUBLIC_DOCUMENT_COLUMNS = `
  id,
  owner_id,
  title,
  description,
  original_filename,
  mime_type,
  size_bytes,
  sha256_checksum,
  visibility,
  created_at,
  updated_at
`;

/**
 * Map a database documents row to a safe public JSON object without internal storage paths or storage_key.
 */
export function toPublicDocument(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }
  const sizeNum =
    typeof row.size_bytes === 'string' ? Number.parseInt(row.size_bytes, 10) : Number(row.size_bytes);

  return {
    id: row.id,
    ownerId: row.owner_id,
    title: row.title,
    description: row.description ?? '',
    originalFilename: row.original_filename,
    mimeType: row.mime_type,
    sizeBytes: sizeNum,
    sha256Checksum: row.sha256_checksum,
    visibility: row.visibility,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

/**
 * Create the parameterized repository for public.documents.
 */
export function createDocumentRepository({ pool, queryFn = query, auditRepository, logger } = {}) {
  if (!pool) {
    throw new Error('Document repository configuration error: pool instance is required.');
  }
  const sharedAuditRepository = auditRepository ?? createAuditRepository({ queryFn, logger });

  function resolveExecutor(client) {
    return client ?? pool;
  }

  async function createDocument(
    {
      ownerId,
      title,
      description = '',
      originalFilename,
      storageKey,
      mimeType,
      sizeBytes,
      sha256Checksum,
    } = {},
    { client } = {}
  ) {
    assertValidUuid(ownerId, 'ownerId');
    assertValidStorageKey(storageKey);

    if (typeof sha256Checksum !== 'string' || !SHA256_HEX_PATTERN.test(sha256Checksum)) {
      throw new AppError('Invalid SHA-256 document checksum.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (!Number.isSafeInteger(sizeBytes) || sizeBytes <= 0) {
      throw new AppError('Document size must be a positive integer.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const sql = `
      INSERT INTO public.documents (
        owner_id,
        title,
        description,
        original_filename,
        storage_key,
        mime_type,
        size_bytes,
        sha256_checksum,
        visibility
      )
      VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'private')
      RETURNING ${PUBLIC_DOCUMENT_COLUMNS}
    `;

    const params = [
      ownerId,
      title,
      description,
      originalFilename,
      storageKey,
      mimeType,
      sizeBytes,
      sha256Checksum,
    ];

    try {
      const result = await queryFn(resolveExecutor(client), sql, params, { logger });
      const created = result?.rows?.[0];
      if (!created) {
        throw new AppError('Unable to persist document metadata.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      return toPublicDocument(created);
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      if (err?.code === '23505') {
        throw new AppError('Document storage identifier conflict.', {
          statusCode: 409,
          code: 'STORAGE_CONFLICT',
        });
      }
      if (err?.code === '23514' || err?.code === '23503') {
        throw new AppError('Submitted document metadata violates storage constraints.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }
      logger?.error('Failed inserting document metadata', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to save document metadata.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function listOwnedDocuments({ ownerId, limit = 20, offset = 0 } = {}, { client } = {}) {
    assertValidUuid(ownerId, 'ownerId');
    if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) {
      throw new AppError('Pagination limit must be between 1 and 100.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (!Number.isSafeInteger(offset) || offset < 0 || offset > 1000000) {
      throw new AppError('Pagination offset must be between 0 and 1000000.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const listSql = `
      SELECT ${PUBLIC_DOCUMENT_COLUMNS}
      FROM public.documents
      WHERE owner_id = $1
      ORDER BY created_at DESC, id DESC
      LIMIT $2 OFFSET $3
    `;
    const countSql = `
      SELECT COUNT(*)::int AS total
      FROM public.documents
      WHERE owner_id = $1
    `;

    try {
      const executor = resolveExecutor(client);
      const listRes = await queryFn(executor, listSql, [ownerId, limit, offset], { logger });
      const countRes = await queryFn(executor, countSql, [ownerId], { logger });
      const rows = listRes?.rows ?? [];
      const total = countRes?.rows?.[0]?.total ?? rows.length;

      return {
        items: rows.map((row) => toPublicDocument(row)),
        pagination: {
          limit,
          offset,
          total: Number(total),
        },
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed listing owned documents', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to list documents.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findOwnedDocumentById({ documentId, ownerId } = {}, { client } = {}) {
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(ownerId, 'ownerId');

    const sql = `
      SELECT ${PUBLIC_DOCUMENT_COLUMNS}
      FROM public.documents
      WHERE id = $1 AND owner_id = $2
      LIMIT 1
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId, ownerId], { logger });
      const row = result?.rows?.[0];
      return row ? toPublicDocument(row) : null;
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed querying owned document metadata', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to retrieve document metadata.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findDocumentOwnershipById(documentId, { client } = {}) {
    assertValidUuid(documentId, 'documentId');

    const sql = `
      SELECT id, owner_id
      FROM public.documents
      WHERE id = $1
      LIMIT 1
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId], { logger });
      const row = result?.rows?.[0];
      return row ? { id: row.id, ownerId: row.owner_id } : null;
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed checking document ownership', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to retrieve document metadata.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function deleteOwnedDocument({ documentId, ownerId } = {}, { client } = {}) {
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(ownerId, 'ownerId');

    const sql = `
      DELETE FROM public.documents
      WHERE id = $1 AND owner_id = $2
      RETURNING ${PUBLIC_DOCUMENT_COLUMNS}, storage_key
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId, ownerId], { logger });
      const deleted = result?.rows?.[0];
      if (!deleted) {
        return null;
      }
      return {
        document: toPublicDocument(deleted),
        storageKey: deleted.storage_key,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed deleting owned document', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to delete document.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function appendDocumentAuditEvent(
    { action, status = 'success', actor, document, requestContext = {} } = {},
    { client } = {}
  ) {
    if (!client || typeof client.query !== 'function') {
      throw new Error('Audit integration error: active transaction client is required.');
    }
    if (!ALLOWED_DOCUMENT_AUDIT_ACTIONS.has(action)) {
      throw new Error(`Audit integration error: unsupported document action "${action}".`);
    }
    if (!ALLOWED_AUDIT_STATUSES.has(status)) {
      throw new Error(`Audit integration error: unsupported audit status "${status}".`);
    }

    return sharedAuditRepository.appendAuditEvent(
      {
        action,
        status,
        actor,
        document,
        targetUser: null,
        metadata: sanitizeSafeAuditMetadata(document),
        requestContext,
      },
      { client }
    );
  }

  return Object.freeze({
    createDocument,
    listOwnedDocuments,
    findOwnedDocumentById,
    findDocumentOwnershipById,
    deleteOwnedDocument,
    appendDocumentAuditEvent,
  });
}
