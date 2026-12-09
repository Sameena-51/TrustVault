import { AppError } from '../utils/appError.js';

const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F]/;

/**
 * Extract a single, unambiguous cookie value from the Cookie request header.
 * Rejects malformed headers or duplicate cookie names to prevent cookie-smuggling ambiguity.
 */
export function extractSingleSessionCookie(req, cookieName) {
  const rawHeader = req?.headers?.cookie;
  if (rawHeader === undefined || rawHeader === null || rawHeader === '') {
    return { status: 'MISSING', value: null };
  }
  if (typeof rawHeader !== 'string' || CONTROL_CHAR_PATTERN.test(rawHeader)) {
    return { status: 'MALFORMED', value: null };
  }

  const matches = [];
  const pairs = rawHeader.split(';');
  for (const segment of pairs) {
    const trimmed = segment.trim();
    if (!trimmed) {
      continue;
    }
    const separatorIndex = trimmed.indexOf('=');
    if (separatorIndex <= 0) {
      return { status: 'MALFORMED', value: null };
    }
    const name = trimmed.slice(0, separatorIndex).trim();
    const rawValue = trimmed.slice(separatorIndex + 1).trim();
    if (name !== cookieName) {
      continue;
    }
    if (!rawValue || rawValue.startsWith('"') || rawValue.endsWith('"')) {
      return { status: 'MALFORMED', value: null };
    }
    try {
      const decoded = decodeURIComponent(rawValue);
      matches.push(decoded);
    } catch {
      return { status: 'MALFORMED', value: null };
    }
  }

  if (matches.length === 0) {
    return { status: 'MISSING', value: null };
  }
  if (matches.length > 1) {
    return { status: 'DUPLICATE', value: null };
  }
  return { status: 'OK', value: matches[0] };
}

/**
 * Middleware requiring a valid, active, unrevoked, unexpired server-side session cookie.
 */
export function createRequireAuth({ sessionService, cookieName } = {}) {
  if (!sessionService || typeof sessionService.validateSessionToken !== 'function') {
    throw new Error('Auth middleware configuration error: sessionService is required.');
  }
  if (typeof cookieName !== 'string' || cookieName.length === 0) {
    throw new Error('Auth middleware configuration error: cookieName is required.');
  }

  return async function requireAuth(req, _res, next) {
    const extraction = extractSingleSessionCookie(req, cookieName);
    if (extraction.status !== 'OK') {
      next(
        new AppError('Authentication required.', {
          statusCode: 401,
          code: 'AUTH_REQUIRED',
        })
      );
      return;
    }

    const validation = await sessionService.validateSessionToken(extraction.value);
    if (!validation || validation.valid !== true) {
      next(
        new AppError('Authentication required.', {
          statusCode: 401,
          code: 'AUTH_REQUIRED',
        })
      );
      return;
    }

    req.auth = Object.freeze({
      user: Object.freeze({ ...validation.user }),
      session: Object.freeze({
        id: validation.session.id,
        expiresAt: validation.session.expiresAt,
      }),
    });
    next();
  };
}
