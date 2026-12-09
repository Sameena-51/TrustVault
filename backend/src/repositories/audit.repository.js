import { query } from '../db/pool.js';
import { sanitizeIpAddress } from './auth.repository.js';
import { AppError } from '../utils/appError.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

export const UUID_PATTERN =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export const ALLOWED_AUDIT_ACTIONS = new Set([
  'signup',
  'login',
  'login_failed',
  'logout',
  'upload',
  'share',
  'permission_update',
  'revoke',
  'view',
  'download',
  'delete',
  'access_denied',
]);

export const ALLOWED_AUDIT_STATUSES = new Set(['success', 'denied', 'failure']);
const MIN_LIST_LIMIT = 1;
const MAX_LIST_LIMIT = 100;
const MIN_LIST_OFFSET = 0;
const MAX_LIST_OFFSET = 1000000;

export function assertValidUuid(value, fieldName = 'id') {
  if (typeof value !== 'string' || !UUID_PATTERN.test(value)) {
    throw new AppError(`Invalid ${fieldName} identifier.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
}

const ASCII_CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F]/g;

export function sanitizeSnapshot(value, maxLength) {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.replace(ASCII_CONTROL_CHAR_PATTERN, '').trim();
  if (trimmed.length === 0) {
    return null;
  }
  return Array.from(trimmed).slice(0, maxLength).join('');
}

function sanitizeAuditMetadata(rawMetadata) {
  if (!rawMetadata || typeof rawMetadata !== 'object' || Array.isArray(rawMetadata)) {
    return {};
  }
  const sanitized = {};
  for (const [key, value] of Object.entries(rawMetadata)) {
    if (
      value === null ||
      typeof value === 'string' ||
      typeof value === 'boolean' ||
      (typeof value === 'number' && Number.isFinite(value))
    ) {
      sanitized[key] = value;
    }
  }
  return sanitized;
}

export function toPublicAuditLog(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }
  const sequenceNumber =
    typeof row.sequence_number === 'string'
      ? Number.parseInt(row.sequence_number, 10)
      : Number(row.sequence_number);

  return {
    id: row.id,
    sequenceNumber: Number.isSafeInteger(sequenceNumber) ? sequenceNumber : null,
    actorUserId: row.actor_user_id ?? null,
    actorEmailSnapshot: row.actor_email_snapshot ?? null,
    actorNameSnapshot: row.actor_name_snapshot ?? null,
    action: row.action,
    status: row.status,
    documentId: row.document_id ?? null,
    documentTitleSnapshot: row.document_title_snapshot ?? null,
    documentFilenameSnapshot: row.document_filename_snapshot ?? null,
    targetUserId: row.target_user_id ?? null,
    targetEmailSnapshot: row.target_email_snapshot ?? null,
    ipAddress: row.ip_address_host ?? row.ip_address ?? null,
    userAgent: row.user_agent ?? null,
    metadata:
      row.metadata && typeof row.metadata === 'object' && !Array.isArray(row.metadata)
        ? row.metadata
        : {},
    previousHash: row.previous_hash,
    entryHash: row.entry_hash,
    createdAt: row.created_at,
    createdAtUtc: row.created_at_utc ?? null,
  };
}

function assertValidAuditPagination(limit, offset) {
  if (!Number.isSafeInteger(limit) || limit < MIN_LIST_LIMIT || limit > MAX_LIST_LIMIT) {
    throw new AppError(
      `Pagination limit must be an integer between ${MIN_LIST_LIMIT} and ${MAX_LIST_LIMIT}.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }
  if (!Number.isSafeInteger(offset) || offset < MIN_LIST_OFFSET || offset > MAX_LIST_OFFSET) {
    throw new AppError(
      `Pagination offset must be an integer between ${MIN_LIST_OFFSET} and ${MAX_LIST_OFFSET}.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }
}

/**
 * Create the shared parameterized audit repository backed by public.append_audit_log(),
 * scoped SELECT queries on public.audit_logs, and public.verify_audit_chain().
 * Must invoke appendAuditEvent inside an active transaction client so audit failure rolls back mutations.
 */
export function createAuditRepository({ pool = null, queryFn = query, logger } = {}) {
  async function appendAuditEvent(
    {
      action,
      status = 'success',
      actor,
      document = null,
      targetUser = null,
      metadata = {},
      requestContext = {},
    } = {},
    { client } = {}
  ) {
    if (!client || typeof client.query !== 'function') {
      throw new Error('Audit integration error: active transaction client is required.');
    }
    if (!ALLOWED_AUDIT_ACTIONS.has(action)) {
      throw new Error(`Audit integration error: unsupported audit action "${action}".`);
    }
    if (!ALLOWED_AUDIT_STATUSES.has(status)) {
      throw new Error(`Audit integration error: unsupported audit status "${status}".`);
    }

    const allowNullActorId = action === 'login_failed';
    const hasActorId = actor?.id !== undefined && actor?.id !== null;
    if (hasActorId || !allowNullActorId) {
      assertValidUuid(actor?.id, 'actorId');
    }
    if (document?.id !== undefined && document?.id !== null) {
      assertValidUuid(document.id, 'documentId');
    }
    if (targetUser?.id !== undefined && targetUser?.id !== null) {
      assertValidUuid(targetUser.id, 'targetUserId');
    }

    const sql = `
      SELECT
        audit_id,
        audit_sequence_number,
        audit_previous_hash,
        audit_entry_hash,
        audit_created_at
      FROM public.append_audit_log(
        $1::varchar,
        $2::varchar,
        $3::uuid,
        $4::varchar,
        $5::varchar,
        $6::uuid,
        $7::varchar,
        $8::varchar,
        $9::uuid,
        $10::varchar,
        $11::inet,
        $12::varchar,
        $13::jsonb
      )
    `;

    const params = [
      action,
      status,
      hasActorId ? actor.id : null,
      sanitizeSnapshot(actor?.email, 254),
      sanitizeSnapshot(actor?.fullName, 120),
      document?.id ?? null,
      sanitizeSnapshot(document?.title, 255),
      sanitizeSnapshot(document?.originalFilename, 255),
      targetUser?.id ?? null,
      sanitizeSnapshot(targetUser?.email, 254),
      sanitizeIpAddress(requestContext?.ipAddress ?? null),
      sanitizeSnapshot(requestContext?.userAgent, 512),
      JSON.stringify(sanitizeAuditMetadata(metadata)),
    ];

    try {
      const result = await queryFn(client, sql, params, { logger });
      const entry = result?.rows?.[0];
      if (!entry) {
        throw new AppError('Unable to record security audit event.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      return entry;
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed appending security audit event', {
        action,
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to record security audit event.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function listScopedAuditLogs({
    pool: overridePool,
    actor,
    action = null,
    status = null,
    documentId = null,
    from = null,
    to = null,
    limit = 20,
    offset = 0,
  } = {}) {
    const db = overridePool ?? pool;
    if (!db) {
      throw new Error('Audit repository configuration error: pool is required for queries.');
    }
    assertValidUuid(actor?.id, 'actorId');
    assertValidAuditPagination(limit, offset);

    if (action !== null && !ALLOWED_AUDIT_ACTIONS.has(action)) {
      throw new AppError('Invalid audit action filter.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (status !== null && !ALLOWED_AUDIT_STATUSES.has(status)) {
      throw new AppError('Invalid audit status filter.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (documentId !== null) {
      assertValidUuid(documentId, 'documentId');
    }

    const isAdmin = actor.role === 'admin';

    try {
      if (documentId !== null && !isAdmin) {
        const docRes = await queryFn(
          db,
          `SELECT id, owner_id FROM public.documents WHERE id = $1 LIMIT 1`,
          [documentId],
          { logger }
        );
        const docRow = docRes?.rows?.[0];
        // Uniformly deny non-admin ?documentId filters whenever the actor is not the live owner
        // (avoids distinguishing non-owned existing documents from nonexistent/deleted UUIDs).
        if (!docRow || docRow.owner_id !== actor.id) {
          throw new AppError('You do not have permission to access audit logs for this document.', {
            statusCode: 403,
            code: 'FORBIDDEN',
          });
        }
      }

      const conditions = [];
      const params = [];

      if (!isAdmin) {
        params.push(actor.id);
        const actorParam = `$${params.length}`;
        conditions.push(
          `(al.actor_user_id = ${actorParam} OR (al.document_id IS NOT NULL AND EXISTS (SELECT 1 FROM public.documents d WHERE d.id = al.document_id AND d.owner_id = ${actorParam})))`
        );
      }
      if (action !== null) {
        params.push(action);
        conditions.push(`al.action = $${params.length}`);
      }
      if (status !== null) {
        params.push(status);
        conditions.push(`al.status = $${params.length}`);
      }
      if (documentId !== null) {
        params.push(documentId);
        conditions.push(`al.document_id = $${params.length}`);
      }
      if (from !== null) {
        params.push(from);
        conditions.push(`al.created_at >= $${params.length}::timestamptz`);
      }
      if (to !== null) {
        params.push(to);
        conditions.push(`al.created_at <= $${params.length}::timestamptz`);
      }

      const whereClause = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
      const countSql = `
        SELECT COUNT(*)::int AS total
        FROM public.audit_logs al
        ${whereClause}
      `;

      const listParams = [...params, limit, offset];
      const limitParam = `$${params.length + 1}`;
      const offsetParam = `$${params.length + 2}`;

      const listSql = `
        SELECT
          al.id,
          al.sequence_number,
          al.actor_user_id,
          al.actor_email_snapshot,
          al.actor_name_snapshot,
          al.action,
          al.status,
          al.document_id,
          al.document_title_snapshot,
          al.document_filename_snapshot,
          al.target_user_id,
          al.target_email_snapshot,
          pg_catalog.host(al.ip_address) AS ip_address_host,
          al.ip_address,
          al.user_agent,
          al.metadata,
          al.previous_hash,
          al.entry_hash,
          al.created_at,
          pg_catalog.to_char(al.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"') AS created_at_utc
        FROM public.audit_logs al
        ${whereClause}
        ORDER BY al.sequence_number DESC
        LIMIT ${limitParam} OFFSET ${offsetParam}
      `;

      const [listRes, countRes] = await Promise.all([
        queryFn(db, listSql, listParams, { logger }),
        queryFn(db, countSql, params, { logger }),
      ]);

      return {
        items: (listRes?.rows ?? []).map(toPublicAuditLog),
        total: Number(countRes?.rows?.[0]?.total ?? 0),
        limit,
        offset,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed querying scoped audit logs', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to retrieve audit logs.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function verifyAuditChainInDb({ pool: overridePool } = {}) {
    const db = overridePool ?? pool;
    if (!db) {
      throw new Error('Audit repository configuration error: pool is required for verification.');
    }

    const sql = `
      SELECT
        is_valid,
        checked_entries,
        broken_sequence_number,
        failure_reason
      FROM public.verify_audit_chain()
    `;

    try {
      const result = await queryFn(db, sql, [], { logger });
      const row = result?.rows?.[0];
      if (!row || typeof row.is_valid !== 'boolean') {
        throw new AppError('Unable to verify audit chain integrity.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      const checkedEntries =
        typeof row.checked_entries === 'string'
          ? Number.parseInt(row.checked_entries, 10)
          : Number(row.checked_entries ?? 0);
      const brokenSeqRaw = row.broken_sequence_number;
      const brokenSequenceNumber =
        brokenSeqRaw === null || brokenSeqRaw === undefined
          ? null
          : typeof brokenSeqRaw === 'string'
            ? Number.parseInt(brokenSeqRaw, 10)
            : Number(brokenSeqRaw);

      return {
        valid: row.is_valid,
        checkedEntries: Number.isSafeInteger(checkedEntries) ? checkedEntries : 0,
        brokenSequenceNumber:
          brokenSequenceNumber !== null && Number.isSafeInteger(brokenSequenceNumber)
            ? brokenSequenceNumber
            : null,
        failureReason: row.failure_reason ?? null,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed verifying audit chain', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to verify audit chain integrity.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  return Object.freeze({
    appendAuditEvent,
    listScopedAuditLogs,
    verifyAuditChainInDb,
  });
}
