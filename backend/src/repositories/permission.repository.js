import { query } from '../db/pool.js';
import { assertValidUuid } from './audit.repository.js';
import { AppError } from '../utils/appError.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

export const ACTIVE_GRANT_UNIQUE_CONSTRAINT = 'uq_document_permissions_active_grant';

const GUARD_TRIGGER_MESSAGE_PATTERN =
  /Historical revoked\/superseded document_permissions rows|Active document_permissions rows may only be updated|Cannot mutate granted permission rights in place/i;

function isDuplicateActiveGrantError(err) {
  return err?.code === '23505' && err?.constraint === ACTIVE_GRANT_UNIQUE_CONSTRAINT;
}

function assertValidPagination(limit, offset) {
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
}

function mapPermissionMutationDbError(err, fallbackMessage, logMessage, logger) {
  if (err instanceof AppError) {
    return err;
  }
  if (isDuplicateActiveGrantError(err)) {
    return new AppError('Active permission already exists for this recipient.', {
      statusCode: 409,
      code: 'PERMISSION_ALREADY_EXISTS',
    });
  }
  if (err?.code === '42501' && GUARD_TRIGGER_MESSAGE_PATTERN.test(String(err?.message ?? ''))) {
    return new AppError('Permission state cannot be modified in its current lifecycle state.', {
      statusCode: 409,
      code: 'PERMISSION_STATE_CONFLICT',
    });
  }
  if (
    err?.code === '23514' &&
    (err?.constraint === 'chk_document_permissions_not_self_grant' ||
      err?.constraint === 'chk_document_permissions_at_least_one_right')
  ) {
    return new AppError('Submitted permission values violate sharing rules.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (
    err?.code === '23514' &&
    (err?.constraint === 'chk_document_permissions_lifecycle_state' ||
      err?.constraint === 'chk_document_permissions_revoked_after_granted')
  ) {
    return new AppError('Permission state cannot be modified in its current lifecycle state.', {
      statusCode: 409,
      code: 'PERMISSION_STATE_CONFLICT',
    });
  }
  if (err?.code === '23503' && err?.constraint === 'fk_document_permissions_document') {
    return new AppError('Document not found.', {
      statusCode: 404,
      code: 'DOCUMENT_NOT_FOUND',
    });
  }
  if (err?.code === '23503' && err?.constraint === 'fk_document_permissions_grantee') {
    return new AppError('Active registered recipient user not found.', {
      statusCode: 404,
      code: 'USER_NOT_FOUND',
    });
  }

  logger?.error(logMessage, {
    databaseError: sanitizeDatabaseError(err),
  });
  return new AppError(fallbackMessage, {
    statusCode: 500,
    code: 'DATABASE_ERROR',
  });
}

function parseSafeSizeBytes(rawSize) {
  return typeof rawSize === 'string' ? Number.parseInt(rawSize, 10) : Number(rawSize);
}

/**
 * Project an active permission row joined with safe grantee identity.
 */
export function toPublicPermission(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }
  const hasGranteeIdentity =
    row.grantee_email !== undefined || row.grantee_full_name !== undefined;

  const base = {
    id: row.id,
    documentId: row.document_id,
    ...(hasGranteeIdentity
      ? {
          grantee: {
            id: row.grantee_user_id,
            email: row.grantee_email,
            fullName: row.grantee_full_name,
          },
        }
      : { granteeUserId: row.grantee_user_id }),
    grantedByUserId: row.granted_by_user_id,
    canView: row.can_view === true,
    canDownload: row.can_download === true,
    isActive: row.is_active === true,
    grantedAt: row.granted_at,
    updatedAt: row.updated_at,
  };

  if (row.is_active === false) {
    base.revokedAt = row.revoked_at ?? null;
    base.revokedByUserId = row.revoked_by_user_id ?? null;
    base.revokeReason = row.revoke_reason ?? null;
  }

  return base;
}

/**
 * Strict explicit metadata allowlist for GET /api/documents/shared.
 * Excludes description, sha256Checksum, visibility, storage_key, paths, contents, and credentials.
 */
export function toSharedDocumentItem(row) {
  if (!row || typeof row !== 'object') {
    return null;
  }

  return {
    document: {
      id: row.document_id,
      title: row.document_title,
      originalFilename: row.original_filename,
      mimeType: row.mime_type,
      sizeBytes: parseSafeSizeBytes(row.size_bytes),
      createdAt: row.document_created_at,
      updatedAt: row.document_updated_at,
    },
    owner: {
      id: row.owner_id,
      email: row.owner_email,
      fullName: row.owner_full_name,
    },
    permission: {
      id: row.permission_id,
      canView: row.can_view === true,
      canDownload: row.can_download === true,
      grantedAt: row.granted_at,
      updatedAt: row.permission_updated_at,
    },
  };
}

/**
 * Create the parameterized repository for sharing and document_permissions operations.
 */
export function createPermissionRepository({ pool, queryFn = query, logger } = {}) {
  if (!pool) {
    throw new Error('Permission repository configuration error: pool instance is required.');
  }

  function resolveExecutor(client) {
    return client ?? pool;
  }

  function assertValidRightPair(canView, canDownload) {
    if (typeof canView !== 'boolean' || typeof canDownload !== 'boolean') {
      throw new AppError('Permission flags canView and canDownload must be booleans.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (!canView && !canDownload) {
      throw new AppError('At least one of canView or canDownload must be true.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
  }

  async function findDocumentForPermissionOp(
    documentId,
    { forUpdate = false, client } = {}
  ) {
    assertValidUuid(documentId, 'documentId');
    const sql = `
      SELECT id, owner_id, title, original_filename, visibility
      FROM public.documents
      WHERE id = $1
      LIMIT 1
      ${forUpdate ? 'FOR UPDATE' : ''}
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId], { logger });
      const row = result?.rows?.[0];
      if (!row) {
        return null;
      }
      return {
        id: row.id,
        ownerId: row.owner_id,
        title: row.title,
        originalFilename: row.original_filename,
        visibility: row.visibility,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed inspecting document for permission operation', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to verify document access state.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findActiveRecipientByEmail(
    normalizedEmail,
    { forShare = false, client } = {}
  ) {
    if (typeof normalizedEmail !== 'string' || normalizedEmail.length === 0) {
      return null;
    }

    const sql = `
      SELECT id, email, full_name, is_active
      FROM public.users
      WHERE email = $1
      LIMIT 1
      ${forShare ? 'FOR SHARE' : ''}
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [normalizedEmail], { logger });
      const row = result?.rows?.[0];
      if (!row || row.is_active !== true) {
        return null;
      }
      return {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed looking up active recipient by email', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to verify recipient user.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findActiveRecipientById(userId, { forShare = false, client } = {}) {
    assertValidUuid(userId, 'granteeUserId');

    const sql = `
      SELECT id, email, full_name, is_active
      FROM public.users
      WHERE id = $1
      LIMIT 1
      ${forShare ? 'FOR SHARE' : ''}
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [userId], { logger });
      const row = result?.rows?.[0];
      if (!row || row.is_active !== true) {
        return null;
      }
      return {
        id: row.id,
        email: row.email,
        fullName: row.full_name,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed verifying active recipient by id', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to verify recipient user.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findActivePermission(
    { documentId, granteeUserId } = {},
    { forUpdate = false, client } = {}
  ) {
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');

    const sql = `
      SELECT
        p.id,
        p.document_id,
        p.grantee_user_id,
        p.granted_by_user_id,
        p.can_view,
        p.can_download,
        p.is_active,
        p.granted_at,
        p.revoked_at,
        p.revoked_by_user_id,
        p.revoke_reason,
        p.updated_at,
        u.email AS grantee_email,
        u.full_name AS grantee_full_name
      FROM public.document_permissions p
      JOIN public.users u ON u.id = p.grantee_user_id
      WHERE p.document_id = $1
        AND p.grantee_user_id = $2
        AND p.is_active = TRUE
      LIMIT 1
      ${forUpdate ? 'FOR UPDATE OF p' : ''}
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId, granteeUserId], {
        logger,
      });
      const row = result?.rows?.[0];
      return row ? toPublicPermission(row) : null;
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed querying active document permission', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to retrieve document permission.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function insertPermissionGrant(
    { documentId, granteeUserId, grantedByUserId, canView, canDownload, granteeUser } = {},
    { client } = {}
  ) {
    if (!client || typeof client.query !== 'function') {
      throw new Error('Permission repository error: active transaction client is required.');
    }
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');
    assertValidUuid(grantedByUserId, 'grantedByUserId');
    if (granteeUserId === grantedByUserId) {
      throw new AppError('Document owner cannot share a document with themselves.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    assertValidRightPair(canView, canDownload);

    const sql = `
      INSERT INTO public.document_permissions (
        document_id,
        grantee_user_id,
        granted_by_user_id,
        can_view,
        can_download,
        is_active
      )
      VALUES ($1, $2, $3, $4, $5, TRUE)
      RETURNING
        id,
        document_id,
        grantee_user_id,
        granted_by_user_id,
        can_view,
        can_download,
        is_active,
        granted_at,
        revoked_at,
        revoked_by_user_id,
        revoke_reason,
        updated_at
    `;

    try {
      const result = await queryFn(
        client,
        sql,
        [documentId, granteeUserId, grantedByUserId, canView, canDownload],
        { logger }
      );
      const inserted = result?.rows?.[0];
      if (!inserted) {
        throw new AppError('Unable to persist document permission.', {
          statusCode: 500,
          code: 'DATABASE_ERROR',
        });
      }
      return toPublicPermission({
        ...inserted,
        ...(granteeUser
          ? { grantee_email: granteeUser.email, grantee_full_name: granteeUser.fullName }
          : {}),
      });
    } catch (err) {
      throw mapPermissionMutationDbError(
        err,
        'Unable to save document permission.',
        'Failed inserting document permission grant',
        logger
      );
    }
  }

  async function supersedeAndInsertPermissionGrant(
    {
      activePermissionId,
      documentId,
      granteeUserId,
      grantedByUserId,
      canView,
      canDownload,
      granteeUser,
    } = {},
    { client } = {}
  ) {
    if (!client || typeof client.query !== 'function') {
      throw new Error('Permission repository error: active transaction client is required.');
    }
    assertValidUuid(activePermissionId, 'permissionId');
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');
    assertValidUuid(grantedByUserId, 'grantedByUserId');
    assertValidRightPair(canView, canDownload);

    const supersedeSql = `
      UPDATE public.document_permissions
      SET
        is_active = FALSE,
        revoked_at = GREATEST(NOW(), granted_at),
        revoked_by_user_id = $2,
        revoke_reason = 'superseded'
      WHERE id = $1
        AND document_id = $3
        AND grantee_user_id = $4
        AND is_active = TRUE
      RETURNING id
    `;

    try {
      const supersedeRes = await queryFn(
        client,
        supersedeSql,
        [activePermissionId, grantedByUserId, documentId, granteeUserId],
        { logger }
      );
      if (!supersedeRes?.rows?.[0]) {
        throw new AppError('Active permission not found for this recipient.', {
          statusCode: 404,
          code: 'PERMISSION_NOT_FOUND',
        });
      }

      return await insertPermissionGrant(
        {
          documentId,
          granteeUserId,
          grantedByUserId,
          canView,
          canDownload,
          granteeUser,
        },
        { client }
      );
    } catch (err) {
      throw mapPermissionMutationDbError(
        err,
        'Unable to update document permission.',
        'Failed superseding document permission grant',
        logger
      );
    }
  }

  async function revokeActivePermission(
    {
      activePermissionId,
      documentId,
      granteeUserId,
      revokedByUserId,
      revokeReason = null,
      granteeUser,
    } = {},
    { client } = {}
  ) {
    if (!client || typeof client.query !== 'function') {
      throw new Error('Permission repository error: active transaction client is required.');
    }
    assertValidUuid(activePermissionId, 'permissionId');
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');
    assertValidUuid(revokedByUserId, 'revokedByUserId');

    const sql = `
      UPDATE public.document_permissions
      SET
        is_active = FALSE,
        revoked_at = GREATEST(NOW(), granted_at),
        revoked_by_user_id = $4,
        revoke_reason = $5
      WHERE id = $1
        AND document_id = $2
        AND grantee_user_id = $3
        AND is_active = TRUE
      RETURNING
        id,
        document_id,
        grantee_user_id,
        granted_by_user_id,
        can_view,
        can_download,
        is_active,
        granted_at,
        revoked_at,
        revoked_by_user_id,
        revoke_reason,
        updated_at
    `;

    try {
      const result = await queryFn(
        client,
        sql,
        [activePermissionId, documentId, granteeUserId, revokedByUserId, revokeReason],
        { logger }
      );
      const revoked = result?.rows?.[0];
      if (!revoked) {
        return null;
      }
      return toPublicPermission({
        ...revoked,
        ...(granteeUser
          ? { grantee_email: granteeUser.email, grantee_full_name: granteeUser.fullName }
          : {}),
      });
    } catch (err) {
      throw mapPermissionMutationDbError(
        err,
        'Unable to revoke document permission.',
        'Failed revoking active document permission',
        logger
      );
    }
  }

  async function listDocumentPermissionsByOwner(
    { documentId, ownerId, limit = 20, offset = 0 } = {},
    { client } = {}
  ) {
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(ownerId, 'ownerId');
    assertValidPagination(limit, offset);

    const listSql = `
      SELECT
        p.id,
        p.document_id,
        p.grantee_user_id,
        p.granted_by_user_id,
        p.can_view,
        p.can_download,
        p.is_active,
        p.granted_at,
        p.revoked_at,
        p.revoked_by_user_id,
        p.revoke_reason,
        p.updated_at,
        u.email AS grantee_email,
        u.full_name AS grantee_full_name
      FROM public.document_permissions p
      JOIN public.documents d ON d.id = p.document_id
      JOIN public.users u ON u.id = p.grantee_user_id
      WHERE p.document_id = $1
        AND d.owner_id = $2
        AND p.is_active = TRUE
      ORDER BY p.granted_at DESC, p.id DESC
      LIMIT $3 OFFSET $4
    `;
    const countSql = `
      SELECT COUNT(*)::int AS total
      FROM public.document_permissions p
      JOIN public.documents d ON d.id = p.document_id
      WHERE p.document_id = $1
        AND d.owner_id = $2
        AND p.is_active = TRUE
    `;

    try {
      const executor = resolveExecutor(client);
      const listRes = await queryFn(executor, listSql, [documentId, ownerId, limit, offset], {
        logger,
      });
      const countRes = await queryFn(executor, countSql, [documentId, ownerId], { logger });
      const rows = listRes?.rows ?? [];
      const total = countRes?.rows?.[0]?.total ?? rows.length;
      return {
        items: rows.map((row) => toPublicPermission(row)),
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
      logger?.error('Failed listing document permissions for owner', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to list document permissions.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function listSharedDocumentsForGrantee(
    { granteeUserId, limit = 20, offset = 0 } = {},
    { client } = {}
  ) {
    assertValidUuid(granteeUserId, 'granteeUserId');
    assertValidPagination(limit, offset);

    const listSql = `
      SELECT
        d.id AS document_id,
        d.title AS document_title,
        d.original_filename,
        d.mime_type,
        d.size_bytes,
        d.created_at AS document_created_at,
        d.updated_at AS document_updated_at,
        owner_u.id AS owner_id,
        owner_u.email AS owner_email,
        owner_u.full_name AS owner_full_name,
        p.id AS permission_id,
        p.can_view,
        p.can_download,
        p.granted_at,
        p.updated_at AS permission_updated_at
      FROM public.document_permissions p
      JOIN public.documents d ON d.id = p.document_id
      JOIN public.users owner_u ON owner_u.id = d.owner_id
      WHERE p.grantee_user_id = $1
        AND p.is_active = TRUE
      ORDER BY p.granted_at DESC, p.id DESC
      LIMIT $2 OFFSET $3
    `;
    const countSql = `
      SELECT COUNT(*)::int AS total
      FROM public.document_permissions p
      JOIN public.documents d ON d.id = p.document_id
      WHERE p.grantee_user_id = $1
        AND p.is_active = TRUE
    `;

    try {
      const executor = resolveExecutor(client);
      const listRes = await queryFn(executor, listSql, [granteeUserId, limit, offset], { logger });
      const countRes = await queryFn(executor, countSql, [granteeUserId], { logger });
      const rows = listRes?.rows ?? [];
      const total = countRes?.rows?.[0]?.total ?? rows.length;
      return {
        items: rows.map((row) => toSharedDocumentItem(row)),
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
      logger?.error('Failed listing documents shared with user', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to list shared documents.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  async function findDocumentAccessContext(
    { documentId, userId } = {},
    { client } = {}
  ) {
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(userId, 'userId');

    const sql = `
      SELECT
        d.id,
        d.owner_id,
        d.title,
        d.original_filename,
        d.mime_type,
        d.size_bytes,
        d.sha256_checksum,
        d.storage_key,
        d.visibility,
        p.id AS permission_id,
        p.can_view,
        p.can_download,
        p.granted_at,
        grantee_u.is_active AS grantee_is_active
      FROM public.documents d
      LEFT JOIN public.document_permissions p
        ON p.document_id = d.id
       AND p.grantee_user_id = $2
       AND p.is_active = TRUE
      LEFT JOIN public.users grantee_u
        ON grantee_u.id = p.grantee_user_id
       AND grantee_u.is_active = TRUE
      WHERE d.id = $1
      LIMIT 1
    `;

    try {
      const result = await queryFn(resolveExecutor(client), sql, [documentId, userId], { logger });
      const row = result?.rows?.[0];
      if (!row) {
        return null;
      }
      return {
        document: {
          id: row.id,
          ownerId: row.owner_id,
          title: row.title,
          originalFilename: row.original_filename,
          mimeType: row.mime_type,
          sizeBytes: parseSafeSizeBytes(row.size_bytes),
          sha256Checksum: row.sha256_checksum,
          storageKey: row.storage_key,
          visibility: row.visibility,
        },
        permission: row.permission_id
          ? {
              id: row.permission_id,
              canView: row.can_view === true,
              canDownload: row.can_download === true,
              grantedAt: row.granted_at,
              granteeIsActive: row.grantee_is_active === true,
            }
          : null,
      };
    } catch (err) {
      if (err instanceof AppError) {
        throw err;
      }
      logger?.error('Failed querying live document access context', {
        databaseError: sanitizeDatabaseError(err),
      });
      throw new AppError('Unable to verify document authorization.', {
        statusCode: 500,
        code: 'DATABASE_ERROR',
      });
    }
  }

  return Object.freeze({
    findDocumentForPermissionOp,
    findActiveRecipientByEmail,
    findActiveRecipientById,
    findActivePermission,
    insertPermissionGrant,
    supersedeAndInsertPermissionGrant,
    revokeActivePermission,
    listDocumentPermissionsByOwner,
    listSharedDocumentsForGrantee,
    findDocumentAccessContext,
  });
}
