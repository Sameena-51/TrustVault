import { Router } from 'express';
import {
  createFixedWindowRateLimiter,
  extractTrustedClientIp,
} from '../middleware/rateLimiter.js';
import { createRequireAuth } from '../middleware/requireAuth.js';
import { AppError } from '../utils/appError.js';

const DEFAULT_LIST_LIMIT = 20;
const MIN_LIST_LIMIT = 1;
const MAX_LIST_LIMIT = 100;
const DEFAULT_LIST_OFFSET = 0;
const MIN_LIST_OFFSET = 0;
const MAX_LIST_OFFSET = 1000000;

const DEFAULT_RATE_WINDOW_MS = 900000;
const DEFAULT_AUDIT_ACTOR_MAX = 60;
const DEFAULT_AUDIT_IP_MAX = 120;
const DEFAULT_RATE_MAX_ENTRIES = 10000;

const ALLOWED_QUERY_KEYS = new Set([
  'action',
  'status',
  'documentId',
  'from',
  'to',
  'limit',
  'offset',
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

function parseOptionalScalarQueryString(rawValue, fieldName) {
  if (rawValue === undefined) {
    return null;
  }
  if (typeof rawValue !== 'string') {
    throw new AppError(`Query parameter "${fieldName}" must be a single string value.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const trimmed = rawValue.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function rejectRateLimited(next, res, logger, requestId, scope, retryAfterSeconds) {
  res.setHeader('Retry-After', String(retryAfterSeconds));
  logger?.warn('Audit query rate limit exceeded', {
    requestId: requestId ?? null,
    scope,
    retryAfterSeconds,
  });
  next(
    new AppError('Too many requests. Please try again later.', {
      statusCode: 429,
      code: 'RATE_LIMIT_EXCEEDED',
    })
  );
}

function createActorAndIpRateLimit({ actorLimiter, ipLimiter, scopePrefix, logger }) {
  return function rateLimitActorAndIp(req, res, next) {
    const clientIp = extractTrustedClientIp(req);
    const ipKey = `ip:${clientIp}`;
    const actorId = req.auth?.user?.id;
    const hasActorKey = typeof actorId === 'string' && actorId.length > 0;
    const actorKey = hasActorKey ? `actor:${actorId}` : null;

    if (typeof ipLimiter.check === 'function') {
      const ipPrecheck = ipLimiter.check(ipKey);
      if (ipPrecheck.blocked) {
        rejectRateLimited(next, res, logger, req.requestId, `${scopePrefix}_ip`, ipPrecheck.retryAfterSeconds);
        return;
      }
    }
    if (actorKey && typeof actorLimiter.check === 'function') {
      const actorPrecheck = actorLimiter.check(actorKey);
      if (actorPrecheck.blocked) {
        rejectRateLimited(
          next,
          res,
          logger,
          req.requestId,
          `${scopePrefix}_actor`,
          actorPrecheck.retryAfterSeconds
        );
        return;
      }
    }

    const ipDecision = ipLimiter.consume(ipKey);
    if (!ipDecision.allowed) {
      rejectRateLimited(next, res, logger, req.requestId, `${scopePrefix}_ip`, ipDecision.retryAfterSeconds);
      return;
    }

    if (actorKey) {
      const actorDecision = actorLimiter.consume(actorKey);
      if (!actorDecision.allowed) {
        rejectRateLimited(
          next,
          res,
          logger,
          req.requestId,
          `${scopePrefix}_actor`,
          actorDecision.retryAfterSeconds
        );
        return;
      }
    }

    next();
  };
}

/**
 * Create the Phase 8 audit HTTP router exposing owner/admin-scoped audit logs
 * and tamper-evident audit-chain verification under /api/audit-logs.
 */
export function createAuditRouter({
  config,
  sessionService,
  auditChainService,
  rateLimiters,
  logger,
} = {}) {
  if (!config || !sessionService || !auditChainService) {
    throw new Error(
      'Audit router configuration error: config, sessionService, and auditChainService are required.'
    );
  }

  const router = Router();
  const requireAuth = createRequireAuth({
    sessionService,
    cookieName: config.auth.cookieName,
  });

  const actorLimiter =
    rateLimiters?.auditActorLimiter ??
    createFixedWindowRateLimiter({
      windowMs: DEFAULT_RATE_WINDOW_MS,
      maxRequests: DEFAULT_AUDIT_ACTOR_MAX,
      maxEntries: DEFAULT_RATE_MAX_ENTRIES,
    });
  const ipLimiter =
    rateLimiters?.auditIpLimiter ??
    createFixedWindowRateLimiter({
      windowMs: DEFAULT_RATE_WINDOW_MS,
      maxRequests: DEFAULT_AUDIT_IP_MAX,
      maxEntries: DEFAULT_RATE_MAX_ENTRIES,
    });

  const auditRateLimit = createActorAndIpRateLimit({
    actorLimiter,
    ipLimiter,
    scopePrefix: 'audit_read',
    logger,
  });

  router.get('/', requireAuth, auditRateLimit, async (req, res) => {
    for (const key of Object.keys(req.query ?? {})) {
      if (!ALLOWED_QUERY_KEYS.has(key)) {
        throw new AppError(`Unsupported query parameter "${key}".`, {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }
    }

    const action = parseOptionalScalarQueryString(req.query?.action, 'action');
    const status = parseOptionalScalarQueryString(req.query?.status, 'status');
    const documentId = parseOptionalScalarQueryString(req.query?.documentId, 'documentId');
    const from = parseOptionalScalarQueryString(req.query?.from, 'from');
    const to = parseOptionalScalarQueryString(req.query?.to, 'to');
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

    const result = await auditChainService.listAuditLogs({
      actor: req.auth.user,
      action,
      status,
      documentId,
      from,
      to,
      limit,
      offset,
    });

    res.status(200).json({
      auditLogs: result.items,
      pagination: result.pagination,
    });
  });

  router.get('/verify', requireAuth, auditRateLimit, async (req, res) => {
    if (Object.keys(req.query ?? {}).length > 0) {
      throw new AppError('Verification endpoint does not accept query parameters.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const verification = await auditChainService.verifyChainIntegrity({
      actor: req.auth.user,
    });

    res.status(200).json({
      verification,
    });
  });

  return router;
}
