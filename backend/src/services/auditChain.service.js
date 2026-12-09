import crypto from 'node:crypto';
import {
  ALLOWED_AUDIT_ACTIONS,
  ALLOWED_AUDIT_STATUSES,
  assertValidUuid,
} from '../repositories/audit.repository.js';
import { AppError } from '../utils/appError.js';

const GENESIS_HEX_PATTERN = /^[a-f0-9]{64}$/;
const ISO_TIMESTAMP_PATTERN =
  /^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2}))?$/;
const MIN_LIMIT = 1;
const MAX_LIMIT = 100;
const MIN_OFFSET = 0;
const MAX_OFFSET = 1000000;

/**
 * Deterministic recursive JSON serializer matching PostgreSQL public.canonical_jsonb()
 * (lexicographical key order using UTF-16 code-unit order compatible with ASCII "C" collation).
 */
export function canonicalJsonSerialize(value) {
  if (value === null || value === undefined) {
    return 'null';
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJsonSerialize(item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const keys = Object.keys(value)
      .filter((key) => value[key] !== undefined)
      // Compare raw UTF-8 bytes so key sorting matches PostgreSQL canonical_jsonb (COLLATE "C").
      .sort((a, b) => Buffer.compare(Buffer.from(a, 'utf8'), Buffer.from(b, 'utf8')));
    const pairs = keys.map(
      (key) => `${JSON.stringify(key)}:${canonicalJsonSerialize(value[key])}`
    );
    return `{${pairs.join(',')}}`;
  }
  return JSON.stringify(value);
}

/**
 * Format a Date or ISO timestamp into PostgreSQL microsecond UTC representation
 * matching to_char(ts AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"').
 */
export function formatUtcTimestampMicros(timestamp) {
  if (typeof timestamp === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(timestamp)) {
    return timestamp;
  }
  const date = timestamp instanceof Date ? timestamp : new Date(timestamp);
  if (Number.isNaN(date.getTime())) {
    throw new Error('Invalid audit timestamp for canonical hash computation.');
  }
  const iso = date.toISOString();
  return `${iso.slice(0, -1)}000Z`;
}

/**
 * Compute the SHA-256 entry_hash matching PostgreSQL public.compute_audit_entry_hash().
 */
export function computeCanonicalAuditEntryHash(entry) {
  const createdAtUtc =
    typeof entry.createdAtUtc === 'string' &&
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$/.test(entry.createdAtUtc)
      ? entry.createdAtUtc
      : formatUtcTimestampMicros(entry.createdAt);

  const payload = {
    v: 1,
    id: entry.id,
    sequence_number: Number(entry.sequenceNumber),
    created_at_utc: createdAtUtc,
    actor_user_id: entry.actorUserId ?? null,
    actor_email_snapshot: entry.actorEmailSnapshot ?? null,
    actor_name_snapshot: entry.actorNameSnapshot ?? null,
    action: entry.action,
    status: entry.status,
    document_id: entry.documentId ?? null,
    document_title_snapshot: entry.documentTitleSnapshot ?? null,
    document_filename_snapshot: entry.documentFilenameSnapshot ?? null,
    target_user_id: entry.targetUserId ?? null,
    target_email_snapshot: entry.targetEmailSnapshot ?? null,
    ip_address: entry.ipAddress ?? null,
    user_agent: entry.userAgent ?? null,
    metadata:
      entry.metadata && typeof entry.metadata === 'object' && !Array.isArray(entry.metadata)
        ? entry.metadata
        : {},
    previous_hash: entry.previousHash,
  };

  return crypto
    .createHash('sha256')
    .update(canonicalJsonSerialize(payload), 'utf8')
    .digest('hex');
}

/**
 * Secondary application-level audit-chain verifier matching PostgreSQL public.verify_audit_chain().
 * Detects sequence gaps, broken previous_hash links, payload/hash tampering, and chain_state drift.
 */
export function verifyAuditEntriesLocally({
  genesisHash = '0'.repeat(64),
  chainState = null,
  entries = [],
} = {}) {
  if (!GENESIS_HEX_PATTERN.test(genesisHash)) {
    return {
      valid: false,
      checkedEntries: 0,
      brokenSequenceNumber: null,
      failureReason: 'invalid genesis_hash format',
    };
  }

  let expectedSeq = 1;
  let expectedPrevHash = genesisHash;
  let checkedEntries = 0;

  const sorted = [...entries].sort((a, b) => Number(a.sequenceNumber) - Number(b.sequenceNumber));
  for (const row of sorted) {
    const seq = Number(row.sequenceNumber);
    if (!Number.isSafeInteger(seq) || seq !== expectedSeq) {
      return {
        valid: false,
        checkedEntries,
        brokenSequenceNumber: Number.isSafeInteger(seq) ? seq : expectedSeq,
        failureReason: 'sequence_number gap or out-of-order entry',
      };
    }

    if (row.previousHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedEntries,
        brokenSequenceNumber: seq,
        failureReason: 'previous_hash link mismatch',
      };
    }

    const expectedHash = computeCanonicalAuditEntryHash(row);
    if (row.entryHash !== expectedHash) {
      return {
        valid: false,
        checkedEntries,
        brokenSequenceNumber: seq,
        failureReason: 'entry_hash mismatch against canonical payload',
      };
    }

    expectedPrevHash = row.entryHash;
    expectedSeq += 1;
    checkedEntries += 1;
  }

  if (chainState) {
    const stateSeq = Number(chainState.lastSequenceNumber);
    if (stateSeq !== checkedEntries || chainState.lastEntryHash !== expectedPrevHash) {
      return {
        valid: false,
        checkedEntries,
        brokenSequenceNumber: Number.isSafeInteger(stateSeq) ? stateSeq : null,
        failureReason: 'audit_chain_state head does not match audit_logs tail',
      };
    }
  }

  return {
    valid: true,
    checkedEntries,
    brokenSequenceNumber: null,
    failureReason: null,
  };
}

function validateActor(actor) {
  if (!actor || typeof actor.id !== 'string') {
    throw new AppError('Authentication required.', {
      statusCode: 401,
      code: 'AUTH_REQUIRED',
    });
  }
  assertValidUuid(actor.id, 'actorId');
  if (actor.isActive === false) {
    throw new AppError('Account is inactive.', {
      statusCode: 403,
      code: 'FORBIDDEN',
    });
  }
  return actor;
}

function parseOptionalDateFilter(rawDate, fieldName) {
  if (rawDate === undefined || rawDate === null || rawDate === '') {
    return null;
  }
  if (typeof rawDate !== 'string' || !ISO_TIMESTAMP_PATTERN.test(rawDate)) {
    throw new AppError(`Filter "${fieldName}" must be a valid ISO-8601 timestamp.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const [datePart] = rawDate.split('T');
  const [year, month, day] = datePart.split('-').map((n) => Number.parseInt(n, 10));
  const checkCalendar = new Date(Date.UTC(year, month - 1, day));
  if (
    checkCalendar.getUTCFullYear() !== year ||
    checkCalendar.getUTCMonth() !== month - 1 ||
    checkCalendar.getUTCDate() !== day
  ) {
    throw new AppError(`Filter "${fieldName}" contains an invalid calendar date.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const parsed = new Date(rawDate);
  if (Number.isNaN(parsed.getTime())) {
    throw new AppError(`Filter "${fieldName}" must be a valid ISO-8601 timestamp.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  return parsed;
}

/**
 * Create the Phase 8 AuditChainService handling owner/admin-scoped audit log listing
 * and tamper-evident audit hash-chain integrity verification via public.verify_audit_chain().
 */
export function createAuditChainService({ pool, auditRepository, logger } = {}) {
  if (!pool) {
    throw new Error('AuditChainService configuration error: pool is required.');
  }
  if (
    !auditRepository ||
    typeof auditRepository.listScopedAuditLogs !== 'function' ||
    typeof auditRepository.verifyAuditChainInDb !== 'function'
  ) {
    throw new Error(
      'AuditChainService configuration error: auditRepository with query and verification methods is required.'
    );
  }

  async function listAuditLogs({
    actor,
    action = null,
    status = null,
    documentId = null,
    from = null,
    to = null,
    limit = 20,
    offset = 0,
  } = {}) {
    const authenticatedActor = validateActor(actor);

    if (action !== null && action !== undefined) {
      if (typeof action !== 'string' || !ALLOWED_AUDIT_ACTIONS.has(action)) {
        throw new AppError('Invalid audit action filter.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }
    }
    if (status !== null && status !== undefined) {
      if (typeof status !== 'string' || !ALLOWED_AUDIT_STATUSES.has(status)) {
        throw new AppError('Invalid audit status filter.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }
    }
    if (documentId !== null && documentId !== undefined) {
      assertValidUuid(documentId, 'documentId');
    }

    const fromDate = parseOptionalDateFilter(from, 'from');
    const toDate = parseOptionalDateFilter(to, 'to');
    if (fromDate && toDate && fromDate.getTime() > toDate.getTime()) {
      throw new AppError('Filter "from" must not be later than "to".', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    if (!Number.isSafeInteger(limit) || limit < MIN_LIMIT || limit > MAX_LIMIT) {
      throw new AppError(`Pagination limit must be between ${MIN_LIMIT} and ${MAX_LIMIT}.`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (!Number.isSafeInteger(offset) || offset < MIN_OFFSET || offset > MAX_OFFSET) {
      throw new AppError(`Pagination offset must be between ${MIN_OFFSET} and ${MAX_OFFSET}.`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const result = await auditRepository.listScopedAuditLogs({
      pool,
      actor: authenticatedActor,
      action: action ?? null,
      status: status ?? null,
      documentId: documentId ?? null,
      from: fromDate,
      to: toDate,
      limit,
      offset,
    });

    return {
      items: result.items,
      pagination: {
        limit: result.limit,
        offset: result.offset,
        total: result.total,
      },
    };
  }

  async function verifyChainIntegrity({ actor } = {}) {
    validateActor(actor);
    const verification = await auditRepository.verifyAuditChainInDb({ pool });
    if (!verification.valid) {
      logger?.warn('Audit hash chain verification reported an integrity mismatch', {
        checkedEntries: verification.checkedEntries,
        brokenSequenceNumber: verification.brokenSequenceNumber,
      });
    }
    return {
      valid: verification.valid,
      checkedEntries: verification.checkedEntries,
      brokenSequenceNumber: verification.brokenSequenceNumber,
      failureReason: verification.failureReason,
      checkedAt: new Date().toISOString(),
    };
  }

  return Object.freeze({
    listAuditLogs,
    verifyChainIntegrity,
  });
}
