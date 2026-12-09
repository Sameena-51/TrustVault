import path from 'node:path';
import { withTransaction } from '../db/pool.js';
import { assertValidUuid } from '../repositories/audit.repository.js';
import { AppError } from '../utils/appError.js';
import {
  ALLOWED_DOCUMENT_TYPES,
  normalizeDeclaredMimeType,
} from '../utils/fileValidation.js';

const ALLOWED_CONTENT_MODES = new Set(['view', 'download']);
const SAFE_DELIVERY_TYPES = new Map([
  [
    ALLOWED_DOCUMENT_TYPES.pdf.mimeType,
    Object.freeze({
      mimeType: ALLOWED_DOCUMENT_TYPES.pdf.mimeType,
      contentTypeHeader: 'application/pdf',
      defaultExtension: '.pdf',
      allowInline: true,
    }),
  ],
  [
    ALLOWED_DOCUMENT_TYPES.png.mimeType,
    Object.freeze({
      mimeType: ALLOWED_DOCUMENT_TYPES.png.mimeType,
      contentTypeHeader: 'image/png',
      defaultExtension: '.png',
      allowInline: true,
    }),
  ],
  [
    ALLOWED_DOCUMENT_TYPES.jpeg.mimeType,
    Object.freeze({
      mimeType: ALLOWED_DOCUMENT_TYPES.jpeg.mimeType,
      contentTypeHeader: 'image/jpeg',
      defaultExtension: '.jpg',
      allowInline: true,
    }),
  ],
  [
    ALLOWED_DOCUMENT_TYPES.text.mimeType,
    Object.freeze({
      mimeType: ALLOWED_DOCUMENT_TYPES.text.mimeType,
      contentTypeHeader: 'text/plain; charset=utf-8',
      defaultExtension: '.txt',
      allowInline: true,
    }),
  ],
]);

const HEADER_UNSAFE_CHARS_PATTERN = /[\u0000-\u001F\u007F-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069"\\;/]/g;

/**
 * Sanitize a server-stored original filename before placing it in Content-Disposition.
 * Eliminates CR/LF header injection, quotes, backslashes, semicolons, path separators, and bidi controls.
 */
export function sanitizeHeaderFilename(rawFilename, fallbackExtension = '') {
  const safeExt =
    typeof fallbackExtension === 'string' && /^\.[a-z0-9]{1,8}$/i.test(fallbackExtension)
      ? fallbackExtension.toLowerCase()
      : '';

  if (typeof rawFilename !== 'string') {
    return `document${safeExt}`;
  }

  const base = path.win32.basename(path.posix.basename(rawFilename));
  const stripped = base.replace(HEADER_UNSAFE_CHARS_PATTERN, '_').trim();
  const collapsed = stripped.replace(/^\.+/, '').trim();
  const bounded = Array.from(collapsed).slice(0, 180).join('');

  const asciiSafe = bounded.replace(/[^\x20-\x7E]/g, '_').replace(/^[._\s]+|[._\s]+$/g, '');
  if (!asciiSafe || asciiSafe === '.' || asciiSafe === '..') {
    return `document${safeExt}`;
  }
  return asciiSafe;
}

/**
 * Build a safe Content-Disposition header for inline viewing or attachment downloads.
 */
export function buildSafeContentDisposition(dispositionType, rawFilename, fallbackExtension = '') {
  if (dispositionType !== 'inline' && dispositionType !== 'attachment') {
    throw new Error(`Invalid Content-Disposition type "${dispositionType}".`);
  }
  const safeAsciiFilename = sanitizeHeaderFilename(rawFilename, fallbackExtension);
  return `${dispositionType}; filename="${safeAsciiFilename}"`;
}

/**
 * Create the Phase 7 DocumentContentService coordinating live access enforcement,
 * safe private stream opening, defensive HTTP security headers, and fail-closed audit appends.
 */
export function createDocumentContentService({
  pool,
  documentAccessService,
  storageService,
  auditRepository,
  withTransactionFn = withTransaction,
  logger,
} = {}) {
  if (!pool) {
    throw new Error('Document content service configuration error: pool is required.');
  }
  if (!documentAccessService || typeof documentAccessService.verifyDocumentAccess !== 'function') {
    throw new Error(
      'Document content service configuration error: documentAccessService is required.'
    );
  }
  if (!storageService || typeof storageService.openStoredFileStream !== 'function') {
    throw new Error('Document content service configuration error: storageService is required.');
  }
  if (!auditRepository || typeof auditRepository.appendAuditEvent !== 'function') {
    throw new Error('Document content service configuration error: auditRepository is required.');
  }

  function resolveSafeDeliverySpec(rawMimeType) {
    const normalized = normalizeDeclaredMimeType(rawMimeType);
    const spec = SAFE_DELIVERY_TYPES.get(normalized);
    if (!spec) {
      throw new AppError('Document media type is not permitted for delivery.', {
        statusCode: 415,
        code: 'UNSUPPORTED_MEDIA_TYPE',
      });
    }
    return spec;
  }

  /**
   * Authorize access against live database state, verify and open the private storage stream,
   * record the transactional audit event before streaming begins, and return safe HTTP headers.
   *
   * Audit semantics: records that authorized content streaming was initiated ('stream_initiated'),
   * not guaranteed client receipt after network transfer.
   */
  async function openAuthorizedDocumentContent({
    actor,
    documentId,
    mode,
    requestContext = {},
  } = {}) {
    if (!actor || typeof actor.id !== 'string') {
      throw new AppError('Authentication required.', {
        statusCode: 401,
        code: 'AUTH_REQUIRED',
      });
    }
    assertValidUuid(actor.id, 'actorId');
    assertValidUuid(documentId, 'documentId');

    if (typeof mode !== 'string' || !ALLOWED_CONTENT_MODES.has(mode)) {
      throw new AppError('Invalid document delivery mode.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const accessResult = await documentAccessService.verifyDocumentAccess({
      actor,
      documentId,
      requiredPermission: mode,
    });
    const { document, accessType } = accessResult;

    const deliverySpec = resolveSafeDeliverySpec(document.mimeType);
    if (mode === 'view' && !deliverySpec.allowInline) {
      throw new AppError('Document format cannot be viewed inline.', {
        statusCode: 415,
        code: 'UNSUPPORTED_MEDIA_TYPE',
      });
    }

    const opened = await storageService.openStoredFileStream({
      storageKey: document.storageKey,
      expectedMimeType: deliverySpec.mimeType,
      expectedSizeBytes: document.sizeBytes,
    });

    let preStreamError = null;
    const onPreStreamError = (streamErr) => {
      preStreamError = streamErr;
      if (opened.stream && !opened.stream.destroyed) {
        opened.stream.destroy();
      }
    };
    opened.stream?.on?.('error', onPreStreamError);

    const safeDestroyOpenedStream = () => {
      if (!opened.stream) {
        return;
      }
      const noopStreamError = () => {};
      if (!opened.stream.destroyed) {
        opened.stream.on?.('error', noopStreamError);
        opened.stream.once?.('close', () => {
          opened.stream?.off?.('error', noopStreamError);
        });
      }
      opened.stream.off?.('error', onPreStreamError);
      if (!opened.stream.destroyed) {
        opened.stream.destroy?.();
      }
    };

    try {
      await withTransactionFn(
        pool,
        async (client) => {
          await auditRepository.appendAuditEvent(
            {
              action: mode,
              status: 'success',
              actor,
              document,
              targetUser: null,
              metadata: {
                accessType,
                eventStage: 'stream_initiated',
                disposition: mode === 'view' ? 'inline' : 'attachment',
                mimeType: opened.mimeType,
                sizeBytes: opened.sizeBytes,
              },
              requestContext,
            },
            { client }
          );
          if (preStreamError) {
            throw preStreamError instanceof AppError
              ? preStreamError
              : new AppError('Document content streaming failed.', {
                  statusCode: 500,
                  code: 'STORAGE_ERROR',
                });
          }
        },
        { logger }
      );
    } catch (auditErr) {
      safeDestroyOpenedStream();
      throw auditErr;
    }

    if (preStreamError) {
      safeDestroyOpenedStream();
      throw preStreamError instanceof AppError
        ? preStreamError
        : new AppError('Document content streaming failed.', {
            statusCode: 500,
            code: 'STORAGE_ERROR',
          });
    }

    opened.stream?.off?.('error', onPreStreamError);

    const dispositionType = mode === 'view' ? 'inline' : 'attachment';
    const headers = {
      'Content-Type': deliverySpec.contentTypeHeader,
      'Content-Disposition': buildSafeContentDisposition(
        dispositionType,
        document.originalFilename,
        deliverySpec.defaultExtension
      ),
      'Content-Length': String(opened.sizeBytes),
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'private, no-store',
      Pragma: 'no-cache',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Content-Security-Policy':
        mode === 'view'
          ? "sandbox; default-src 'none'; frame-ancestors 'none'"
          : "default-src 'none'",
      ...(mode === 'download' ? { 'X-Download-Options': 'noopen' } : {}),
    };

    return {
      stream: opened.stream,
      headers,
      sizeBytes: opened.sizeBytes,
      mimeType: opened.mimeType,
    };
  }

  return Object.freeze({
    openAuthorizedDocumentContent,
  });
}
