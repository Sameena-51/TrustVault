import { AppError } from '../utils/appError.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

/**
 * Forward unmatched routes to the centralized error handler as a safe 404 AppError.
 */
export function notFoundHandler(req, _res, next) {
  next(
    new AppError('The requested resource was not found.', {
      statusCode: 404,
      code: 'NOT_FOUND',
    })
  );
}

const MULTIPART_MALFORMED_PATTERN =
  /^(?:Multipart:\s*Boundary not found|Unexpected end of (?:form|multipart)|Malformed part header)/i;

function mapMulterError(err) {
  switch (err.code) {
    case 'LIMIT_FILE_SIZE':
      return {
        statusCode: 413,
        code: 'PAYLOAD_TOO_LARGE',
        message: 'Uploaded file exceeds the maximum allowed document size.',
      };
    case 'LIMIT_FILE_COUNT':
      return {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
        message: 'Only one file may be uploaded per request.',
      };
    case 'LIMIT_UNEXPECTED_FILE':
      return {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
        message: 'Unexpected upload file field.',
      };
    case 'LIMIT_FIELD_COUNT':
    case 'LIMIT_PART_COUNT':
    case 'LIMIT_FIELD_KEY':
    case 'LIMIT_FIELD_VALUE':
      return {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
        message: 'Multipart upload exceeds allowed field limits.',
      };
    default:
      return {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
        message: 'Invalid multipart upload request.',
      };
  }
}

/**
 * Centralized Express error middleware returning uniform, leak-free JSON error responses.
 */
export function createErrorHandler({ logger, nodeEnv = 'production' } = {}) {
  return function errorHandler(err, req, res, next) {
    if (res.headersSent) {
      next(err);
      return;
    }

    const requestId = req.requestId ?? null;
    let statusCode = 500;
    let code = 'INTERNAL_ERROR';
    let message = 'An unexpected error occurred.';

    if (err instanceof AppError && err.isOperational) {
      statusCode = err.statusCode;
      code = err.code;
      message = err.message;
    } else if (err?.name === 'MulterError') {
      ({ statusCode, code, message } = mapMulterError(err));
    } else if (err?.type === 'entity.too.large') {
      statusCode = 413;
      code = 'PAYLOAD_TOO_LARGE';
      message = 'Request body exceeds the 100kb size limit.';
    } else if (err?.status === 413 || err?.statusCode === 413) {
      statusCode = 413;
      code = 'PAYLOAD_TOO_LARGE';
      message = 'Uploaded payload exceeds the maximum allowed size.';
    } else if (
      err instanceof SyntaxError &&
      (err.status === 400 || err.statusCode === 400 || err.type === 'entity.parse.failed')
    ) {
      statusCode = 400;
      code = 'INVALID_JSON';
      message = 'Malformed JSON request body.';
    } else if (
      typeof err?.message === 'string' &&
      MULTIPART_MALFORMED_PATTERN.test(err.message)
    ) {
      statusCode = 400;
      code = 'VALIDATION_ERROR';
      message = 'Malformed multipart upload request.';
    }

    const safePath = (
      typeof req.originalUrl === 'string' ? req.originalUrl : (req.path ?? '/')
    ).split('?')[0];

    const safeMeta = {
      requestId,
      method: req.method,
      path: safePath,
      statusCode,
      code,
      environment: nodeEnv,
      error: sanitizeDatabaseError(err),
    };

    if (statusCode >= 500) {
      logger?.error('Unhandled request error', safeMeta);
    } else {
      logger?.warn('Operational request error', safeMeta);
    }

    res.status(statusCode).json({
      error: {
        code,
        message,
        requestId,
      },
    });
  };
}
