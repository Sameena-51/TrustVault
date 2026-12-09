import path from 'node:path';
import { Router } from 'express';
import multer from 'multer';
import { createCsrfProtection } from '../middleware/csrfProtection.js';
import {
  createFixedWindowRateLimiter,
  createIpRateLimitMiddleware,
} from '../middleware/rateLimiter.js';
import { createRequireAuth } from '../middleware/requireAuth.js';
import { AppError } from '../utils/appError.js';
import { validateMimeAndExtension } from '../utils/fileValidation.js';

const DEFAULT_LIST_LIMIT = 20;
const MIN_LIST_LIMIT = 1;
const MAX_LIST_LIMIT = 100;
const DEFAULT_LIST_OFFSET = 0;
const MIN_LIST_OFFSET = 0;
const MAX_LIST_OFFSET = 1000000;

const ALLOWED_UPLOAD_BODY_FIELDS = new Set(['title', 'description']);
const RESERVED_UPLOAD_BODY_FIELDS = new Set([
  'storageKey',
  'storage_key',
  'storagePath',
  'storage_path',
  'filePath',
  'file_path',
  'ownerId',
  'owner_id',
  'visibility',
]);

function parseBoundedQueryInteger(rawValue, fieldName, min, max, defaultValue) {
  if (rawValue === undefined) {
    return defaultValue;
  }
  if (typeof rawValue !== 'string') {
    throw new AppError(`Query parameter "${fieldName}" must not be duplicated or non-scalar.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const trimmed = rawValue.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new AppError(
      `Query parameter "${fieldName}" must be an integer between ${min} and ${max}.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new AppError(
      `Query parameter "${fieldName}" must be between ${min} and ${max}.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }
  return parsed;
}

function assertAllowedUploadBodyFields(rawBody) {
  if (rawBody === undefined || rawBody === null) {
    return {};
  }
  if (typeof rawBody !== 'object' || Array.isArray(rawBody)) {
    throw new AppError('Document metadata must be provided as key/value fields.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  for (const key of Object.keys(rawBody)) {
    if (RESERVED_UPLOAD_BODY_FIELDS.has(key)) {
      throw new AppError(`Field "${key}" cannot be supplied by client requests.`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (!ALLOWED_UPLOAD_BODY_FIELDS.has(key)) {
      throw new AppError(`Unexpected upload metadata field "${key}".`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
  }

  return rawBody;
}

function streamContentToResponse({ req, res, stream, headers, mode, logger }) {
  return new Promise((resolve, reject) => {
    let settled = false;

    const cleanup = () => {
      req.off?.('aborted', onDisconnect);
      res.off('close', onClose);
      res.off('finish', onFinish);
      stream.off('error', onStreamError);
    };

    const destroyStream = () => {
      if (!stream.destroyed) {
        // Keep a bounded trailing error swallow until 'close' settles so destroy() or in-flight read errors never go unhandled.
        const swallowTrailingError = () => {};
        stream.on('error', swallowTrailingError);
        stream.once('close', () => {
          stream.off('error', swallowTrailingError);
        });
        stream.destroy();
      }
    };

    const onDisconnect = () => {
      destroyStream();
      if (!settled) {
        settled = true;
        cleanup();
        resolve();
      }
    };

    const onClose = () => {
      if (!res.writableFinished) {
        destroyStream();
      }
      if (!settled) {
        settled = true;
        cleanup();
        resolve();
      }
    };

    const onFinish = () => {
      if (!settled) {
        settled = true;
        cleanup();
        resolve();
      }
    };

    const onStreamError = (streamErr) => {
      stream.unpipe?.(res);
      destroyStream();
      if (settled) {
        return;
      }
      settled = true;
      cleanup();

      if (!res.headersSent) {
        for (const headerName of Object.keys(headers)) {
          res.removeHeader(headerName);
        }
        reject(
          streamErr instanceof AppError
            ? streamErr
            : new AppError('Document content streaming failed.', {
                statusCode: 500,
                code: 'STORAGE_ERROR',
              })
        );
        return;
      }

      logger?.error('Document content stream failed after headers were sent', {
        requestId: req.requestId ?? null,
        mode,
        errorCode: typeof streamErr?.code === 'string' ? streamErr.code : 'STREAM_ERROR',
      });
      res.destroy();
      resolve();
    };

    if (req.destroyed || res.destroyed) {
      destroyStream();
      resolve();
      return;
    }

    req.on?.('aborted', onDisconnect);
    res.on('close', onClose);
    res.on('finish', onFinish);
    stream.on('error', onStreamError);

    res.status(200);
    for (const [headerName, headerValue] of Object.entries(headers)) {
      res.setHeader(headerName, headerValue);
    }
    stream.pipe(res);
  });
}

/**
 * Create the Phase 5 documents HTTP router implementing private upload, owner listing,
 * owner metadata lookup, owner deletion, and Phase 7 authorized view/download streaming.
 */
export function createDocumentsRouter({
  config,
  sessionService,
  documentService,
  documentContentService,
  storageService,
  uploadRateLimiter,
  logger,
} = {}) {
  if (!config || !sessionService || !documentService || !storageService) {
    throw new Error(
      'Documents router configuration error: config, sessionService, documentService, and storageService are required.'
    );
  }

  const router = Router();
  const requireAuth = createRequireAuth({
    sessionService,
    cookieName: config.auth.cookieName,
  });
  const csrfProtection = createCsrfProtection({
    allowedOrigin: config.cors.origin,
    csrfHeaderName: config.csrf.headerName,
  });

  const rateLimitCfg = config.upload?.rateLimit ?? {
    windowMs: 900000,
    maxRequests: 30,
    maxEntries: 10000,
  };
  const uploadLimiter =
    uploadRateLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateLimitCfg.windowMs,
      maxRequests: rateLimitCfg.maxRequests,
      maxEntries: rateLimitCfg.maxEntries,
    });
  const uploadIpRateLimit = createIpRateLimitMiddleware({
    limiter: uploadLimiter,
    scope: 'document_upload_ip',
    logger,
  });

  // Use custom diskStorage (never os.tmpdir or memoryStorage) so staging writes strictly inside _staging.
  const stagingDiskStorage = multer.diskStorage({
    destination(_req, _file, cb) {
      storageService
        .ensureStorageReady()
        .then(({ stagingReal }) => cb(null, stagingReal))
        .catch((err) => cb(err));
    },
    filename(_req, _file, cb) {
      storageService
        .createStagingFilePath()
        .then((stagedPath) => cb(null, path.basename(stagedPath)))
        .catch((err) => cb(err));
    },
  });

  const uploadMiddleware = multer({
    storage: stagingDiskStorage,
    limits: {
      fileSize: config.storage.maxDocumentSizeBytes,
      files: 1,
      fields: 5,
      parts: 6,
      fieldNameSize: 100,
      fieldSize: 8192,
    },
    // Synchronous fileFilter only (mitigates aborted-stream race / CVE-2026-113872).
    fileFilter(_req, file, cb) {
      try {
        if (!file || file.fieldname !== 'file') {
          cb(
            new AppError('Unexpected upload file field.', {
              statusCode: 400,
              code: 'VALIDATION_ERROR',
            })
          );
          return;
        }
        validateMimeAndExtension({
          originalFilename: file.originalname,
          declaredMimeType: file.mimetype,
        });
        cb(null, true);
      } catch (err) {
        cb(err);
      }
    },
  }).single('file');

  async function safeCleanupStagedFile(stagedFilePath) {
    if (typeof stagedFilePath !== 'string' || stagedFilePath.length === 0) {
      return;
    }
    try {
      await storageService.cleanupStagedFile(stagedFilePath);
    } catch (cleanupErr) {
      logger?.error('Route-level staging cleanup failed', {
        errorCode: cleanupErr?.code ?? 'STORAGE_ERROR',
      });
    }
  }

  function parseMultipartUpload(req, res, next) {
    uploadMiddleware(req, res, async (uploadErr) => {
      if (uploadErr) {
        if (req.file?.path) {
          await safeCleanupStagedFile(req.file.path);
        }
        next(uploadErr);
        return;
      }
      next();
    });
  }

  router.post(
    '/',
    requireAuth,
    csrfProtection,
    uploadIpRateLimit,
    parseMultipartUpload,
    async (req, res) => {
      const stagedPath = req.file?.path ?? null;
      let handedToService = false;

      try {
        const metadata = assertAllowedUploadBodyFields(req.body);
        if (!req.file || typeof stagedPath !== 'string') {
          throw new AppError('Uploaded document file is required.', {
            statusCode: 400,
            code: 'VALIDATION_ERROR',
          });
        }

        handedToService = true;
        const result = await documentService.uploadDocument({
          actor: req.auth.user,
          metadata,
          file: {
            stagedFilePath: stagedPath,
            originalFilename: req.file.originalname,
            declaredMimeType: req.file.mimetype,
          },
          requestContext: {
            ipAddress: req.ip ?? null,
            userAgent: req.get?.('user-agent') ?? null,
          },
        });

        res.status(201).json({
          document: result.document,
        });
      } finally {
        if (!handedToService && stagedPath) {
          await safeCleanupStagedFile(stagedPath);
        }
      }
    }
  );

  router.get('/', requireAuth, async (req, res) => {
    const limit = parseBoundedQueryInteger(
      req.query?.limit,
      'limit',
      MIN_LIST_LIMIT,
      MAX_LIST_LIMIT,
      DEFAULT_LIST_LIMIT
    );
    const offset = parseBoundedQueryInteger(
      req.query?.offset,
      'offset',
      MIN_LIST_OFFSET,
      MAX_LIST_OFFSET,
      DEFAULT_LIST_OFFSET
    );

    const result = await documentService.listOwnedDocuments({
      actor: req.auth.user,
      limit,
      offset,
    });

    res.status(200).json({
      documents: result.items,
      pagination: result.pagination,
    });
  });

  async function handleAuthorizedContentRequest(req, res, mode) {
    const opened = await documentContentService.openAuthorizedDocumentContent({
      actor: req.auth.user,
      documentId: req.params.documentId,
      mode,
      requestContext: {
        ipAddress: req.ip ?? null,
        userAgent: req.get?.('user-agent') ?? null,
      },
    });
    await streamContentToResponse({
      req,
      res,
      stream: opened.stream,
      headers: opened.headers,
      mode,
      logger,
    });
  }

  if (documentContentService) {
    router.get('/:documentId/view', requireAuth, async (req, res) => {
      await handleAuthorizedContentRequest(req, res, 'view');
    });

    router.get('/:documentId/download', requireAuth, async (req, res) => {
      await handleAuthorizedContentRequest(req, res, 'download');
    });
  }

  router.get('/:documentId', requireAuth, async (req, res) => {
    const result = await documentService.getOwnedDocumentMetadata({
      actor: req.auth.user,
      documentId: req.params.documentId,
    });

    res.status(200).json({
      document: result.document,
    });
  });

  router.delete('/:documentId', requireAuth, csrfProtection, async (req, res) => {
    const result = await documentService.deleteDocument({
      actor: req.auth.user,
      documentId: req.params.documentId,
      requestContext: {
        ipAddress: req.ip ?? null,
        userAgent: req.get?.('user-agent') ?? null,
      },
    });

    res.status(200).json({
      deleted: true,
      document: result.document,
    });
  });

  return router;
}
