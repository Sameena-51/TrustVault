import { AppError } from '../utils/appError.js';

/**
 * Extract the client IP strictly from Express's validated trustProxy calculation (req.ip)
 * or raw socket remoteAddress; never reads untrusted X-Forwarded-For headers directly.
 */
export function extractTrustedClientIp(req) {
  const raw = req?.ip || req?.socket?.remoteAddress || '';
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return 'unknown';
  }
  const trimmed = raw.trim();
  if (trimmed.startsWith('::ffff:')) {
    return trimmed.slice('::ffff:'.length);
  }
  return trimmed;
}

/**
 * Create a bounded per-process in-memory fixed-window rate limiter.
 *
 * Operational limitation: enforces limits within a single Node.js process only and does
 * not provide shared enforcement across multiple worker processes or scaled instances.
 */
export function createFixedWindowRateLimiter({
  windowMs = 900000,
  maxRequests = 10,
  maxEntries = 10000,
  nowFn = () => Date.now(),
} = {}) {
  if (!Number.isSafeInteger(windowMs) || windowMs < 1000) {
    throw new Error('Rate limiter configuration error: windowMs must be >= 1000.');
  }
  if (!Number.isSafeInteger(maxRequests) || maxRequests < 1) {
    throw new Error('Rate limiter configuration error: maxRequests must be >= 1.');
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new Error('Rate limiter configuration error: maxEntries must be >= 1.');
  }

  const entries = new Map();

  function evictExpiredAndBound(nowMs) {
    for (const [k, record] of entries.entries()) {
      if (record.resetAt <= nowMs) {
        entries.delete(k);
      }
    }
    while (entries.size >= maxEntries) {
      const oldestKey = entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      entries.delete(oldestKey);
    }
  }

  function getActiveEntry(key, nowMs) {
    const record = entries.get(key);
    if (!record) {
      return null;
    }
    if (record.resetAt <= nowMs) {
      entries.delete(key);
      return null;
    }
    return record;
  }

  function consume(key) {
    const normalizedKey = String(key);
    const nowMs = nowFn();
    let record = getActiveEntry(normalizedKey, nowMs);

    if (!record) {
      if (entries.size >= maxEntries) {
        evictExpiredAndBound(nowMs);
      }
      record = { count: 0, resetAt: nowMs + windowMs };
      entries.set(normalizedKey, record);
    }

    const retryAfterSeconds = Math.max(1, Math.ceil((record.resetAt - nowMs) / 1000));
    if (record.count >= maxRequests) {
      return {
        allowed: false,
        count: record.count,
        remaining: 0,
        retryAfterSeconds,
        resetAt: record.resetAt,
      };
    }

    record.count += 1;
    // Refresh insertion order on active key updates to retain busy windows over stale ones.
    entries.delete(normalizedKey);
    entries.set(normalizedKey, record);

    return {
      allowed: true,
      count: record.count,
      remaining: Math.max(0, maxRequests - record.count),
      retryAfterSeconds,
      resetAt: record.resetAt,
    };
  }

  function check(key) {
    const normalizedKey = String(key);
    const nowMs = nowFn();
    const record = getActiveEntry(normalizedKey, nowMs);
    if (!record) {
      return {
        blocked: false,
        count: 0,
        remaining: maxRequests,
        retryAfterSeconds: Math.ceil(windowMs / 1000),
      };
    }
    const retryAfterSeconds = Math.max(1, Math.ceil((record.resetAt - nowMs) / 1000));
    return {
      blocked: record.count >= maxRequests,
      count: record.count,
      remaining: Math.max(0, maxRequests - record.count),
      retryAfterSeconds,
    };
  }

  function reset(key) {
    entries.delete(String(key));
  }

  function size() {
    return entries.size;
  }

  return Object.freeze({
    consume,
    recordFailure: consume,
    check,
    reset,
    size,
  });
}

/**
 * Build Express middleware applying IP rate limiting without exposing identifiers or secrets in logs.
 */
export function createIpRateLimitMiddleware({ limiter, scope, logger } = {}) {
  if (!limiter || typeof limiter.consume !== 'function') {
    throw new Error('Rate limit middleware error: limiter instance is required.');
  }

  return function ipRateLimitMiddleware(req, res, next) {
    const clientIp = extractTrustedClientIp(req);
    const decision = limiter.consume(clientIp);
    if (!decision.allowed) {
      res.setHeader('Retry-After', String(decision.retryAfterSeconds));
      logger?.warn('Authentication rate limit exceeded', {
        requestId: req.requestId ?? null,
        scope,
        retryAfterSeconds: decision.retryAfterSeconds,
      });
      next(
        new AppError('Too many requests. Please try again later.', {
          statusCode: 429,
          code: 'RATE_LIMIT_EXCEEDED',
        })
      );
      return;
    }

    next();
  };
}
