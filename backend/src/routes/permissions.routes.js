import { Router } from 'express';
import { createCsrfProtection } from '../middleware/csrfProtection.js';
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
const DEFAULT_LOOKUP_ACTOR_MAX = 30;
const DEFAULT_LOOKUP_IP_MAX = 60;
const DEFAULT_MUTATION_ACTOR_MAX = 60;
const DEFAULT_MUTATION_IP_MAX = 120;
const DEFAULT_RATE_MAX_ENTRIES = 10000;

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

function parseScalarEmailQuery(rawEmail) {
  if (typeof rawEmail !== 'string') {
    throw new AppError('Query parameter "email" must be a single valid email address.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  return rawEmail;
}

function rejectRateLimited(next, res, logger, requestId, scope, retryAfterSeconds) {
  res.setHeader('Retry-After', String(retryAfterSeconds));
  logger?.warn('Sharing rate limit exceeded', {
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

    // Non-consuming check first ensures an IP block never consumes actor quota, and vice versa.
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
 * Create the Phase 6 sharing & document-permissions HTTP router mounted under /api/documents.
 * Registers /shared before any parameterized /:documentId handler in app middleware ordering.
 */
export function createPermissionsRouter({
  config,
  sessionService,
  permissionService,
  rateLimiters,
  logger,
} = {}) {
  if (!config || !sessionService || !permissionService) {
    throw new Error(
      'Permissions router configuration error: config, sessionService, and permissionService are required.'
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

  const sharingLimits = config.sharing?.rateLimit ?? {};
  const rateWindowMs = sharingLimits.windowMs ?? DEFAULT_RATE_WINDOW_MS;
  const maxEntries = sharingLimits.maxEntries ?? DEFAULT_RATE_MAX_ENTRIES;

  const lookupActorLimiter =
    rateLimiters?.lookupActorLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateWindowMs,
      maxRequests: sharingLimits.lookupActorMax ?? DEFAULT_LOOKUP_ACTOR_MAX,
      maxEntries,
    });
  const lookupIpLimiter =
    rateLimiters?.lookupIpLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateWindowMs,
      maxRequests: sharingLimits.lookupIpMax ?? DEFAULT_LOOKUP_IP_MAX,
      maxEntries,
    });
  const mutationActorLimiter =
    rateLimiters?.mutationActorLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateWindowMs,
      maxRequests: sharingLimits.mutationActorMax ?? DEFAULT_MUTATION_ACTOR_MAX,
      maxEntries,
    });
  const mutationIpLimiter =
    rateLimiters?.mutationIpLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateWindowMs,
      maxRequests: sharingLimits.mutationIpMax ?? DEFAULT_MUTATION_IP_MAX,
      maxEntries,
    });

  const lookupRateLimit = createActorAndIpRateLimit({
    actorLimiter: lookupActorLimiter,
    ipLimiter: lookupIpLimiter,
    scopePrefix: 'sharing_lookup',
    logger,
  });
  const mutationRateLimit = createActorAndIpRateLimit({
    actorLimiter: mutationActorLimiter,
    ipLimiter: mutationIpLimiter,
    scopePrefix: 'sharing_mutation',
    logger,
  });

  // Registered before generic GET /:documentId in documents.routes.js.
  router.get('/shared', requireAuth, async (req, res) => {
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

    const result = await permissionService.listSharedWithMe({
      actor: req.auth.user,
      limit,
      offset,
    });

    res.status(200).json({
      documents: result.items,
      pagination: result.pagination,
    });
  });

  router.get(
    '/:documentId/recipients/lookup',
    requireAuth,
    lookupRateLimit,
    async (req, res) => {
      const email = parseScalarEmailQuery(req.query?.email);
      const result = await permissionService.lookupShareRecipient({
        actor: req.auth.user,
        documentId: req.params.documentId,
        email,
      });

      res.status(200).json({
        user: result.user,
      });
    }
  );

  router.get('/:documentId/permissions', requireAuth, async (req, res) => {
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

    const result = await permissionService.listDocumentPermissions({
      actor: req.auth.user,
      documentId: req.params.documentId,
      limit,
      offset,
    });

    res.status(200).json({
      documentId: result.documentId,
      permissions: result.items,
      pagination: result.pagination,
    });
  });

  router.post(
    '/:documentId/permissions',
    requireAuth,
    csrfProtection,
    mutationRateLimit,
    async (req, res) => {
      const result = await permissionService.shareDocument({
        actor: req.auth.user,
        documentId: req.params.documentId,
        payload: req.body,
        requestContext: {
          ipAddress: req.ip ?? null,
          userAgent: req.get?.('user-agent') ?? null,
        },
      });

      res.status(201).json({
        permission: result.permission,
      });
    }
  );

  router.patch(
    '/:documentId/permissions/:granteeUserId',
    requireAuth,
    csrfProtection,
    mutationRateLimit,
    async (req, res) => {
      const result = await permissionService.updateDocumentPermission({
        actor: req.auth.user,
        documentId: req.params.documentId,
        granteeUserId: req.params.granteeUserId,
        payload: req.body,
        requestContext: {
          ipAddress: req.ip ?? null,
          userAgent: req.get?.('user-agent') ?? null,
        },
      });

      res.status(200).json({
        permission: result.permission,
      });
    }
  );

  router.delete(
    '/:documentId/permissions/:granteeUserId',
    requireAuth,
    csrfProtection,
    mutationRateLimit,
    async (req, res) => {
      const contentType = req.get?.('content-type');
      const mediaType =
        typeof contentType === 'string' ? contentType.split(';')[0].trim().toLowerCase() : '';
      const isJsonContentType =
        mediaType === '' || /^application\/([a-z0-9.+-]+\+)?json$/.test(mediaType);
      const hasBodyPayload =
        req.headers?.['transfer-encoding'] !== undefined ||
        (req.headers?.['content-length'] !== undefined && req.headers['content-length'] !== '0');
      if (req.body === undefined && (hasBodyPayload || !isJsonContentType)) {
        throw new AppError('Revocation payload must be a JSON object.', {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        });
      }

      const result = await permissionService.revokeDocumentPermission({
        actor: req.auth.user,
        documentId: req.params.documentId,
        granteeUserId: req.params.granteeUserId,
        payload: req.body,
        requestContext: {
          ipAddress: req.ip ?? null,
          userAgent: req.get?.('user-agent') ?? null,
        },
      });

      res.status(200).json({
        revoked: result.revoked,
        permission: result.permission,
      });
    }
  );

  return router;
}
