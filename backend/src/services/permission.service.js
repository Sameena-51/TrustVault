import { withTransaction } from '../db/pool.js';
import { assertValidUuid } from '../repositories/audit.repository.js';
import { normalizeEmail } from '../repositories/auth.repository.js';
import { AppError } from '../utils/appError.js';

const EMAIL_FORMAT_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F]/;
const WILDCARD_EMAIL_CHARS = /[*%?]/;
const MAX_EMAIL_LENGTH = 254;
const MAX_REVOKE_REASON_LENGTH = 255;

const GRANT_BODY_FIELDS = new Set(['granteeEmail', 'canView', 'canDownload']);
const UPDATE_BODY_FIELDS = new Set(['canView', 'canDownload']);
const REVOKE_BODY_FIELDS = new Set(['reason']);

function assertPlainObject(value, message) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) {
    throw new AppError(message, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
}

function assertAllowedFields(obj, allowedSet) {
  for (const key of Object.keys(obj)) {
    if (!allowedSet.has(key)) {
      throw new AppError(`Unexpected field "${key}".`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
  }
}

function validateLookupOrGrantEmail(rawEmail) {
  if (typeof rawEmail !== 'string') {
    throw new AppError('A valid recipient email address is required.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (CONTROL_CHAR_PATTERN.test(rawEmail) || WILDCARD_EMAIL_CHARS.test(rawEmail)) {
    throw new AppError('A valid exact recipient email address is required.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const normalized = normalizeEmail(rawEmail);
  if (
    normalized.length === 0 ||
    normalized.length > MAX_EMAIL_LENGTH ||
    !EMAIL_FORMAT_PATTERN.test(normalized)
  ) {
    throw new AppError('A valid recipient email address is required.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  return normalized;
}

function validateStrictPermissionFlags(canView, canDownload) {
  if (typeof canView !== 'boolean' || typeof canDownload !== 'boolean') {
    throw new AppError('Both canView and canDownload must be explicit booleans.', {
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
  return { canView, canDownload };
}

function validateRevokeReason(payload) {
  if (payload === undefined || payload === null) {
    return null;
  }
  assertPlainObject(payload, 'Revocation payload must be a JSON object.');
  assertAllowedFields(payload, REVOKE_BODY_FIELDS);

  if (payload.reason === undefined || payload.reason === null) {
    return null;
  }
  if (typeof payload.reason !== 'string') {
    throw new AppError('Revocation reason must be a string.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (CONTROL_CHAR_PATTERN.test(payload.reason)) {
    throw new AppError('Revocation reason contains unsupported control characters.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const trimmed = payload.reason.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (Array.from(trimmed).length > MAX_REVOKE_REASON_LENGTH) {
    throw new AppError(
      `Revocation reason must not exceed ${MAX_REVOKE_REASON_LENGTH} characters.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }
  return trimmed;
}

function validatePagination(limit, offset) {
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

/**
 * Create the Phase 6 sharing & permission service implementing owner-only sharing,
 * immutable history supersession, immediate revocation, and transactional audit appends.
 */
export function createPermissionService({
  pool,
  permissionRepository,
  auditRepository,
  withTransactionFn = withTransaction,
  logger,
} = {}) {
  if (!pool) {
    throw new Error('Permission service configuration error: pool is required.');
  }
  if (!permissionRepository) {
    throw new Error('Permission service configuration error: permissionRepository is required.');
  }
  if (!auditRepository || typeof auditRepository.appendAuditEvent !== 'function') {
    throw new Error('Permission service configuration error: auditRepository is required.');
  }

  function assertActor(actor) {
    if (!actor || typeof actor.id !== 'string') {
      throw new AppError('Authentication required.', {
        statusCode: 401,
        code: 'AUTH_REQUIRED',
      });
    }
    assertValidUuid(actor.id, 'actorId');
    return actor;
  }

  function assertDocumentOwnerAndEligible(doc, actorId) {
    if (!doc) {
      throw new AppError('Document not found.', {
        statusCode: 404,
        code: 'DOCUMENT_NOT_FOUND',
      });
    }
    if (doc.ownerId !== actorId) {
      throw new AppError('You do not have permission to manage sharing for this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }
    if (doc.visibility !== 'private') {
      throw new AppError('Document is not eligible for sharing.', {
        statusCode: 409,
        code: 'DOCUMENT_NOT_ELIGIBLE',
      });
    }
  }

  async function lookupShareRecipient({ actor, documentId, email } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');
    const normalizedEmail = validateLookupOrGrantEmail(email);

    const doc = await permissionRepository.findDocumentForPermissionOp(documentId);
    assertDocumentOwnerAndEligible(doc, authenticatedActor.id);

    if (
      typeof authenticatedActor.email === 'string' &&
      normalizedEmail === normalizeEmail(authenticatedActor.email)
    ) {
      throw new AppError('Document owner cannot share a document with themselves.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const recipient = await permissionRepository.findActiveRecipientByEmail(normalizedEmail);
    if (!recipient) {
      throw new AppError('No active registered user matched that email address.', {
        statusCode: 404,
        code: 'USER_NOT_FOUND',
      });
    }
    if (recipient.id === authenticatedActor.id) {
      throw new AppError('Document owner cannot share a document with themselves.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    return {
      user: {
        id: recipient.id,
        email: recipient.email,
        fullName: recipient.fullName,
      },
    };
  }

  async function shareDocument({ actor, documentId, payload, requestContext = {} } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');
    assertPlainObject(payload, 'Share permission payload must be a JSON object.');
    assertAllowedFields(payload, GRANT_BODY_FIELDS);

    const normalizedEmail = validateLookupOrGrantEmail(payload.granteeEmail);
    const { canView, canDownload } = validateStrictPermissionFlags(
      payload.canView,
      payload.canDownload
    );

    const permission = await withTransactionFn(
      pool,
      async (client) => {
        const doc = await permissionRepository.findDocumentForPermissionOp(documentId, {
          forUpdate: true,
          client,
        });
        assertDocumentOwnerAndEligible(doc, authenticatedActor.id);

        if (
          typeof authenticatedActor.email === 'string' &&
          normalizedEmail === normalizeEmail(authenticatedActor.email)
        ) {
          throw new AppError('Document owner cannot share a document with themselves.', {
            statusCode: 400,
            code: 'VALIDATION_ERROR',
          });
        }

        // Lock active recipient row FOR SHARE so concurrent user deactivation or deletion cannot race INSERT.
        const recipient = await permissionRepository.findActiveRecipientByEmail(normalizedEmail, {
          forShare: true,
          client,
        });
        if (!recipient) {
          throw new AppError('No active registered user matched that email address.', {
            statusCode: 404,
            code: 'USER_NOT_FOUND',
          });
        }
        if (recipient.id === authenticatedActor.id) {
          throw new AppError('Document owner cannot share a document with themselves.', {
            statusCode: 400,
            code: 'VALIDATION_ERROR',
          });
        }

        const created = await permissionRepository.insertPermissionGrant(
          {
            documentId: doc.id,
            granteeUserId: recipient.id,
            grantedByUserId: authenticatedActor.id,
            canView,
            canDownload,
            granteeUser: recipient,
          },
          { client }
        );

        await auditRepository.appendAuditEvent(
          {
            action: 'share',
            status: 'success',
            actor: authenticatedActor,
            document: doc,
            targetUser: recipient,
            metadata: {
              permissionId: created.id,
              canView: created.canView,
              canDownload: created.canDownload,
            },
            requestContext,
          },
          { client }
        );

        return created;
      },
      { logger }
    );

    return { permission };
  }

  async function updateDocumentPermission({
    actor,
    documentId,
    granteeUserId,
    payload,
    requestContext = {},
  } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');
    assertPlainObject(payload, 'Permission update payload must be a JSON object.');
    assertAllowedFields(payload, UPDATE_BODY_FIELDS);

    const { canView, canDownload } = validateStrictPermissionFlags(
      payload.canView,
      payload.canDownload
    );

    return withTransactionFn(
      pool,
      async (client) => {
        const doc = await permissionRepository.findDocumentForPermissionOp(documentId, {
          forUpdate: true,
          client,
        });
        assertDocumentOwnerAndEligible(doc, authenticatedActor.id);

        if (granteeUserId === authenticatedActor.id) {
          throw new AppError('Document owner cannot hold recipient permissions on own document.', {
            statusCode: 400,
            code: 'VALIDATION_ERROR',
          });
        }

        const recipient = await permissionRepository.findActiveRecipientById(granteeUserId, {
          forShare: true,
          client,
        });
        if (!recipient) {
          throw new AppError('Active registered recipient user not found.', {
            statusCode: 404,
            code: 'USER_NOT_FOUND',
          });
        }

        const existing = await permissionRepository.findActivePermission(
          { documentId: doc.id, granteeUserId: recipient.id },
          { forUpdate: true, client }
        );
        if (!existing) {
          throw new AppError('Active permission not found for this recipient.', {
            statusCode: 404,
            code: 'PERMISSION_NOT_FOUND',
          });
        }

        if (existing.canView === canView && existing.canDownload === canDownload) {
          return {
            permission: existing,
            unchanged: true,
          };
        }

        const updated = await permissionRepository.supersedeAndInsertPermissionGrant(
          {
            activePermissionId: existing.id,
            documentId: doc.id,
            granteeUserId: recipient.id,
            grantedByUserId: authenticatedActor.id,
            canView,
            canDownload,
            granteeUser: recipient,
          },
          { client }
        );

        await auditRepository.appendAuditEvent(
          {
            action: 'permission_update',
            status: 'success',
            actor: authenticatedActor,
            document: doc,
            targetUser: recipient,
            metadata: {
              previousPermissionId: existing.id,
              permissionId: updated.id,
              canView: updated.canView,
              canDownload: updated.canDownload,
              revokeReason: 'superseded',
            },
            requestContext,
          },
          { client }
        );

        return {
          permission: updated,
          unchanged: false,
        };
      },
      { logger }
    );
  }

  async function revokeDocumentPermission({
    actor,
    documentId,
    granteeUserId,
    payload,
    requestContext = {},
  } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');
    assertValidUuid(granteeUserId, 'granteeUserId');
    const revokeReason = validateRevokeReason(payload);

    const revokedPermission = await withTransactionFn(
      pool,
      async (client) => {
        const doc = await permissionRepository.findDocumentForPermissionOp(documentId, {
          forUpdate: true,
          client,
        });
        assertDocumentOwnerAndEligible(doc, authenticatedActor.id);

        if (granteeUserId === authenticatedActor.id) {
          throw new AppError('Document owner cannot revoke recipient permissions on own document.', {
            statusCode: 400,
            code: 'VALIDATION_ERROR',
          });
        }

        const existing = await permissionRepository.findActivePermission(
          { documentId: doc.id, granteeUserId },
          { forUpdate: true, client }
        );
        if (!existing) {
          throw new AppError('Active permission not found for this recipient.', {
            statusCode: 404,
            code: 'PERMISSION_NOT_FOUND',
          });
        }

        const revoked = await permissionRepository.revokeActivePermission(
          {
            activePermissionId: existing.id,
            documentId: doc.id,
            granteeUserId,
            revokedByUserId: authenticatedActor.id,
            revokeReason,
            granteeUser: existing.grantee,
          },
          { client }
        );
        if (!revoked) {
          throw new AppError('Active permission not found for this recipient.', {
            statusCode: 404,
            code: 'PERMISSION_NOT_FOUND',
          });
        }

        await auditRepository.appendAuditEvent(
          {
            action: 'revoke',
            status: 'success',
            actor: authenticatedActor,
            document: doc,
            targetUser: existing.grantee ?? { id: granteeUserId },
            metadata: {
              permissionId: revoked.id,
              canView: revoked.canView,
              canDownload: revoked.canDownload,
              revokeReason,
            },
            requestContext,
          },
          { client }
        );

        return revoked;
      },
      { logger }
    );

    return {
      revoked: true,
      permission: revokedPermission,
    };
  }

  async function listDocumentPermissions({
    actor,
    documentId,
    limit = 20,
    offset = 0,
  } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');
    validatePagination(limit, offset);

    const doc = await permissionRepository.findDocumentForPermissionOp(documentId);
    assertDocumentOwnerAndEligible(doc, authenticatedActor.id);

    const result = await permissionRepository.listDocumentPermissionsByOwner({
      documentId: doc.id,
      ownerId: authenticatedActor.id,
      limit,
      offset,
    });

    return {
      documentId: doc.id,
      items: result.items,
      pagination: result.pagination,
    };
  }

  async function listSharedWithMe({ actor, limit = 20, offset = 0 } = {}) {
    const authenticatedActor = assertActor(actor);
    validatePagination(limit, offset);

    return permissionRepository.listSharedDocumentsForGrantee({
      granteeUserId: authenticatedActor.id,
      limit,
      offset,
    });
  }

  return Object.freeze({
    lookupShareRecipient,
    shareDocument,
    updateDocumentPermission,
    revokeDocumentPermission,
    listDocumentPermissions,
    listSharedWithMe,
  });
}
