import path from 'node:path';
import { withTransaction } from '../db/pool.js';
import { assertValidUuid } from '../repositories/document.repository.js';
import { AppError } from '../utils/appError.js';
import { validateDocumentMetadata } from '../utils/fileValidation.js';

const SAFE_STAGE_NAME_PATTERN =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.stage$/;

/**
 * Create the Phase 5 document management service coordinating private storage,
 * PostgreSQL transactions, explicit failure compensation, and cleanup reconciliation.
 *
 * Note: PostgreSQL and filesystem storage do not form a single atomic transaction;
 * upload and deletion workflows enforce explicit rollback and compensating cleanup rules.
 */
export function createDocumentService({
  pool,
  documentRepository,
  storageService,
  withTransactionFn = withTransaction,
  auditHook,
  logger,
} = {}) {
  if (!pool) {
    throw new Error('Document service configuration error: pool is required.');
  }
  if (!documentRepository) {
    throw new Error('Document service configuration error: documentRepository is required.');
  }
  if (!storageService) {
    throw new Error('Document service configuration error: storageService is required.');
  }

  const effectiveAuditHook =
    auditHook !== undefined
      ? auditHook
      : async (event, txOptions) => documentRepository.appendDocumentAuditEvent(event, txOptions);

  if (effectiveAuditHook !== null && typeof effectiveAuditHook !== 'function') {
    throw new Error('Document service configuration error: auditHook must be a function or null.');
  }

  const pendingCleanupRecords = [];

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

  async function uploadDocument({ actor, metadata, file, requestContext = {} } = {}) {
    let authenticatedActor;
    let validatedMeta;
    let storedFile;
    let handedOffToStore = false;

    try {
      authenticatedActor = assertActor(actor);
      validatedMeta = validateDocumentMetadata(metadata);

      if (!file || (!file.stagedFilePath && !Buffer.isBuffer(file.buffer))) {
        throw new AppError('Uploaded document file is required.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }

      if (file.stagedFilePath) {
        handedOffToStore = true;
        storedFile = await storageService.storeStagedFile({
          stagedFilePath: file.stagedFilePath,
          originalFilename: file.originalFilename,
          declaredMimeType: file.declaredMimeType,
        });
      } else {
        storedFile = await storageService.storeBuffer({
          buffer: file.buffer,
          originalFilename: file.originalFilename,
          declaredMimeType: file.declaredMimeType,
        });
      }
    } catch (prePromotionError) {
      if (
        !handedOffToStore &&
        typeof file?.stagedFilePath === 'string' &&
        typeof storageService.cleanupStagedFile === 'function'
      ) {
        try {
          await storageService.cleanupStagedFile(file.stagedFilePath);
        } catch (cleanupError) {
          const baseName = path.basename(file.stagedFilePath);
          pendingCleanupRecords.push(
            Object.freeze({
              type: 'STAGING_CLEANUP_FAILED',
              ...(SAFE_STAGE_NAME_PATTERN.test(baseName) ? { stagedFileName: baseName } : {}),
              recordedAt: new Date().toISOString(),
            })
          );
          logger?.error('Pre-promotion staging file cleanup failed', {
            errorCode: cleanupError?.code ?? 'STORAGE_ERROR',
          });
        }
      }
      throw prePromotionError;
    }

    try {
      const persistedDocument = await withTransactionFn(
        pool,
        async (client) => {
          const created = await documentRepository.createDocument(
            {
              ownerId: authenticatedActor.id,
              title: validatedMeta.title,
              description: validatedMeta.description,
              originalFilename: storedFile.originalFilename,
              storageKey: storedFile.storageKey,
              mimeType: storedFile.mimeType,
              sizeBytes: storedFile.sizeBytes,
              sha256Checksum: storedFile.sha256Checksum,
            },
            { client }
          );

          if (typeof effectiveAuditHook === 'function') {
            await effectiveAuditHook(
              {
                action: 'upload',
                status: 'success',
                actor: authenticatedActor,
                document: created,
                requestContext,
              },
              { client }
            );
          }

          return created;
        },
        { logger }
      );

      return { document: persistedDocument };
    } catch (dbOrAuditError) {
      let compensationFailed = false;
      try {
        await storageService.deleteStoredFile(storedFile.storageKey);
      } catch (cleanupError) {
        compensationFailed = true;
        pendingCleanupRecords.push(
          Object.freeze({
            type: 'UPLOAD_COMPENSATION_ORPHAN',
            storageKey: storedFile.storageKey,
            recordedAt: new Date().toISOString(),
          })
        );
        logger?.error('Upload rollback compensation failed; private file orphaned for reconciliation', {
          storageKey: storedFile.storageKey,
          errorCode: cleanupError?.code ?? 'STORAGE_ERROR',
        });
      }

      if (!compensationFailed) {
        logger?.warn('Rolled back promoted upload file after database transaction failure', {
          storageKey: storedFile.storageKey,
        });
      }

      throw dbOrAuditError;
    }
  }

  async function listOwnedDocuments({ actor, limit = 20, offset = 0 } = {}) {
    const authenticatedActor = assertActor(actor);
    return documentRepository.listOwnedDocuments({
      ownerId: authenticatedActor.id,
      limit,
      offset,
    });
  }

  async function getOwnedDocumentMetadata({ actor, documentId } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');

    const ownership = await documentRepository.findDocumentOwnershipById(documentId);
    if (!ownership) {
      throw new AppError('Document not found.', {
        statusCode: 404,
        code: 'DOCUMENT_NOT_FOUND',
      });
    }
    if (ownership.ownerId !== authenticatedActor.id) {
      throw new AppError('You do not have permission to access this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    const doc = await documentRepository.findOwnedDocumentById({
      documentId,
      ownerId: authenticatedActor.id,
    });
    if (!doc) {
      throw new AppError('Document not found.', {
        statusCode: 404,
        code: 'DOCUMENT_NOT_FOUND',
      });
    }

    return { document: doc };
  }

  async function deleteDocument({ actor, documentId, requestContext = {} } = {}) {
    const authenticatedActor = assertActor(actor);
    assertValidUuid(documentId, 'documentId');

    const ownership = await documentRepository.findDocumentOwnershipById(documentId);
    if (!ownership) {
      throw new AppError('Document not found.', {
        statusCode: 404,
        code: 'DOCUMENT_NOT_FOUND',
      });
    }
    if (ownership.ownerId !== authenticatedActor.id) {
      throw new AppError('You do not have permission to delete this document.', {
        statusCode: 403,
        code: 'FORBIDDEN',
      });
    }

    const deletedResult = await withTransactionFn(
      pool,
      async (client) => {
        const deleted = await documentRepository.deleteOwnedDocument(
          {
            documentId,
            ownerId: authenticatedActor.id,
          },
          { client }
        );
        if (!deleted) {
          throw new AppError('Document not found.', {
            statusCode: 404,
            code: 'DOCUMENT_NOT_FOUND',
          });
        }

        if (typeof effectiveAuditHook === 'function') {
          await effectiveAuditHook(
            {
              action: 'delete',
              status: 'success',
              actor: authenticatedActor,
              document: deleted.document,
              requestContext,
            },
            { client }
          );
        }

        return deleted;
      },
      { logger }
    );

    let storageCleanupPending = false;
    try {
      await storageService.deleteStoredFile(deletedResult.storageKey);
    } catch (cleanupError) {
      storageCleanupPending = true;
      pendingCleanupRecords.push(
        Object.freeze({
          type: 'DELETE_POST_COMMIT_CLEANUP_PENDING',
          documentId: deletedResult.document.id,
          storageKey: deletedResult.storageKey,
          recordedAt: new Date().toISOString(),
        })
      );
      logger?.error('Post-commit document file cleanup pending reconciliation', {
        documentId: deletedResult.document.id,
        storageKey: deletedResult.storageKey,
        cleanupPending: true,
        errorCode: cleanupError?.code ?? 'STORAGE_ERROR',
      });
    }

    return {
      deleted: true,
      document: deletedResult.document,
      storageCleanupPending,
    };
  }

  function getPendingCleanupRecords() {
    return pendingCleanupRecords.map((item) => ({ ...item }));
  }

  return Object.freeze({
    uploadDocument,
    listOwnedDocuments,
    getOwnedDocumentMetadata,
    deleteDocument,
    getPendingCleanupRecords,
  });
}
