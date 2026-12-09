import { assertValidUuid } from '../repositories/audit.repository.js';
import { AppError } from '../utils/appError.js';

const ALLOWED_ACCESS_PERMISSIONS = new Set(['view', 'download', 'manage']);

/**
 * Create the authoritative server-side DocumentAccessService.
 * Queries live PostgreSQL document and active permission state on every call without caching.
 */
export function createDocumentAccessService({ pool, permissionRepository, logger } = {}) {
  if (!pool) {
    throw new Error('Document access service configuration error: pool is required.');
  }
  if (!permissionRepository || typeof permissionRepository.findDocumentAccessContext !== 'function') {
    throw new Error(
      'Document access service configuration error: permissionRepository is required.'
    );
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

  /**
   * Verify whether the authenticated actor may perform requiredPermission ('view' | 'download' | 'manage')
   * against the current database state of documentId.
   */
  async function verifyDocumentAccess(
    { actor, documentId, requiredPermission } = {},
    { client } = {}
  ) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');

    if (
      typeof requiredPermission !== 'string' ||
      !ALLOWED_ACCESS_PERMISSIONS.has(requiredPermission)
    ) {
      throw new AppError('Invalid requested document permission.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const context = await permissionRepository.findDocumentAccessContext(
      { documentId, userId: authenticatedActor.id },
      { client }
    );
    if (!context || !context.document) {
      throw new AppError('Document not found.', {
        statusCode: 404,
        code: 'DOCUMENT_NOT_FOUND',
      });
    }

    const { document, permission } = context;
    if (document.visibility !== 'private') {
      logger?.warn('Ineligible document visibility encountered during access check', {
        documentId: document.id,
      });
      throw new AppError('You do not have permission to access this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    if (document.ownerId === authenticatedActor.id) {
      return {
        allowed: true,
        accessType: 'owner',
        document,
        permission: null,
      };
    }

    if (requiredPermission === 'manage') {
      throw new AppError('You do not have permission to manage this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    if (authenticatedActor.isActive === false || !permission || permission.granteeIsActive !== true) {
      throw new AppError('You do not have permission to access this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    const granted =
      requiredPermission === 'view' ? permission.canView === true : permission.canDownload === true;
    if (!granted) {
      throw new AppError('You do not have permission to access this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    return {
      allowed: true,
      accessType: 'shared',
      document,
      permission,
    };
  }

  return Object.freeze({
    verifyDocumentAccess,
  });
}
