import { AppError } from '../utils/appError.js';

const SAFE_METHODS = new Set(['GET', 'HEAD', 'OPTIONS']);

/**
 * Enforce strict Origin match and custom CSRF header presence on browser mutation requests.
 * Rejects missing, malformed, wildcard, or cross-origin requests even without Origin header.
 */
export function createCsrfProtection({ allowedOrigin, csrfHeaderName } = {}) {
  if (typeof allowedOrigin !== 'string' || allowedOrigin.includes('*')) {
    throw new Error('CSRF middleware configuration error: exact non-wildcard allowedOrigin is required.');
  }
  if (typeof csrfHeaderName !== 'string' || csrfHeaderName.trim().length === 0) {
    throw new Error('CSRF middleware configuration error: csrfHeaderName is required.');
  }
  const normalizedHeaderName = csrfHeaderName.trim().toLowerCase();

  return function csrfProtection(req, _res, next) {
    if (SAFE_METHODS.has(req.method)) {
      next();
      return;
    }

    const rawOrigin = req.headers?.origin;
    if (typeof rawOrigin !== 'string' || rawOrigin.trim().length === 0 || rawOrigin.includes('*')) {
      next(
        new AppError('Cross-site request validation failed.', {
          statusCode: 403,
          code: 'CSRF_VALIDATION_FAILED',
        })
      );
      return;
    }

    let parsedOrigin;
    try {
      parsedOrigin = new URL(rawOrigin);
    } catch {
      next(
        new AppError('Cross-site request validation failed.', {
          statusCode: 403,
          code: 'CSRF_VALIDATION_FAILED',
        })
      );
      return;
    }

    if (parsedOrigin.origin !== rawOrigin || parsedOrigin.origin !== allowedOrigin) {
      next(
        new AppError('Cross-site request validation failed.', {
          statusCode: 403,
          code: 'CSRF_VALIDATION_FAILED',
        })
      );
      return;
    }

    const csrfHeaderValue = req.get?.(normalizedHeaderName) ?? req.headers?.[normalizedHeaderName];
    if (typeof csrfHeaderValue !== 'string' || csrfHeaderValue.trim().length === 0) {
      next(
        new AppError('Cross-site request validation failed.', {
          statusCode: 403,
          code: 'CSRF_VALIDATION_FAILED',
        })
      );
      return;
    }

    next();
  };
}
