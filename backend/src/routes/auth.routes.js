import { Router } from 'express';
import { withTransaction } from '../db/pool.js';
import { createCsrfProtection } from '../middleware/csrfProtection.js';
import {
  createFixedWindowRateLimiter,
  createIpRateLimitMiddleware,
} from '../middleware/rateLimiter.js';
import { createRequireAuth, extractSingleSessionCookie } from '../middleware/requireAuth.js';
import { normalizeEmail, toPublicUser } from '../repositories/auth.repository.js';
import { AppError } from '../utils/appError.js';

const EMAIL_FORMAT_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const MAX_EMAIL_LENGTH = 254;
const MAX_FULL_NAME_LENGTH = 120;
const FALLBACK_DUMMY_HASH = '$2b$12$CwTycUXWue0Thq9StjUM0uJ8w5mB1Q2xY9fC0sM8nL3pK7rP5dT6S';

function assertJsonObjectBody(body) {
  if (!body || typeof body !== 'object' || Array.isArray(body)) {
    throw new AppError('Request body must be a JSON object.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
}

function validateFullName(rawFullName) {
  if (typeof rawFullName !== 'string') {
    throw new AppError('fullName must be a non-empty string.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const trimmed = rawFullName.trim();
  if (trimmed.length === 0 || Array.from(trimmed).length > MAX_FULL_NAME_LENGTH) {
    throw new AppError(`fullName must be between 1 and ${MAX_FULL_NAME_LENGTH} characters.`, {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  return trimmed;
}

function validateEmail(rawEmail) {
  if (typeof rawEmail !== 'string') {
    throw new AppError('A valid email address is required.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const normalized = normalizeEmail(rawEmail);
  if (
    normalized.length === 0 ||
    normalized.length > MAX_EMAIL_LENGTH ||
    !EMAIL_FORMAT_PATTERN.test(normalized)
  ) {
    throw new AppError('A valid email address is required.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  return normalized;
}

/**
 * Create the Phase 4 authentication router: register, login, me, and logout.
 */
export function createAuthRouter({
  config,
  authRepository,
  passwordService,
  sessionService,
  pool = null,
  auditRepository = null,
  withTransactionFn = withTransaction,
  rateLimiters,
  logger,
} = {}) {
  if (!config || !authRepository || !passwordService || !sessionService) {
    throw new Error(
      'Auth router configuration error: config, authRepository, passwordService, and sessionService are required.'
    );
  }

  const hasAuditRepo = Boolean(
    auditRepository && typeof auditRepository.appendAuditEvent === 'function'
  );
  const hasTransactionCapability = Boolean(
    (pool && typeof pool.connect === 'function') || withTransactionFn !== withTransaction
  );
  if (hasAuditRepo && !hasTransactionCapability) {
    throw new Error(
      'Auth router configuration error: transactional pool or withTransactionFn is required when auditRepository is supplied.'
    );
  }
  const shouldRecordAudit = hasAuditRepo && hasTransactionCapability;

  const router = Router();
  const csrfProtection = createCsrfProtection({
    allowedOrigin: config.cors.origin,
    csrfHeaderName: config.csrf.headerName,
  });
  const requireAuth = createRequireAuth({
    sessionService,
    cookieName: config.auth.cookieName,
  });

  const rateLimitCfg = config.auth.rateLimit ?? {
    windowMs: 900000,
    loginIpMax: 20,
    loginEmailMax: 10,
    registerIpMax: 10,
    maxEntries: 10000,
  };

  const registerIpLimiter =
    rateLimiters?.registerIpLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateLimitCfg.windowMs,
      maxRequests: rateLimitCfg.registerIpMax,
      maxEntries: rateLimitCfg.maxEntries,
    });
  const loginIpLimiter =
    rateLimiters?.loginIpLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateLimitCfg.windowMs,
      maxRequests: rateLimitCfg.loginIpMax,
      maxEntries: rateLimitCfg.maxEntries,
    });
  const loginEmailLimiter =
    rateLimiters?.loginEmailLimiter ??
    createFixedWindowRateLimiter({
      windowMs: rateLimitCfg.windowMs,
      maxRequests: rateLimitCfg.loginEmailMax,
      maxEntries: rateLimitCfg.maxEntries,
    });

  const registerIpRateLimit = createIpRateLimitMiddleware({
    limiter: registerIpLimiter,
    scope: 'register_ip',
    logger,
  });
  const loginIpRateLimit = createIpRateLimitMiddleware({
    limiter: loginIpLimiter,
    scope: 'login_ip',
    logger,
  });

  function buildRequestContext(req) {
    return {
      ipAddress: req.ip ?? null,
      userAgent: req.get?.('user-agent') ?? null,
    };
  }

  router.post('/register', csrfProtection, registerIpRateLimit, async (req, res) => {
    assertJsonObjectBody(req.body);

    if (req.body.role !== undefined) {
      throw new AppError('Role cannot be supplied during registration.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const fullName = validateFullName(req.body.fullName);
    const email = validateEmail(req.body.email);
    const passwordHash = await passwordService.hashPassword(req.body.password);
    const requestContext = buildRequestContext(req);

    const user = shouldRecordAudit
      ? await withTransactionFn(
          pool,
          async (client) => {
            const createdUser = await authRepository.createUser(
              {
                email,
                fullName,
                passwordHash,
              },
              { client }
            );
            await auditRepository.appendAuditEvent(
              {
                action: 'signup',
                status: 'success',
                actor: createdUser,
                metadata: { role: createdUser.role },
                requestContext,
              },
              { client }
            );
            return createdUser;
          },
          { logger }
        )
      : await authRepository.createUser({
          email,
          fullName,
          passwordHash,
        });

    res.status(201).json({ user });
  });

  router.post('/login', csrfProtection, loginIpRateLimit, async (req, res) => {
    assertJsonObjectBody(req.body);

    const email = validateEmail(req.body.email);
    const rawPassword = req.body.password;
    if (typeof rawPassword !== 'string' || rawPassword.length === 0) {
      throw new AppError('Email and password are required.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const emailLimitState = loginEmailLimiter.check(email);
    if (emailLimitState.blocked) {
      res.setHeader('Retry-After', String(emailLimitState.retryAfterSeconds));
      logger?.warn('Authentication failed-attempt limit exceeded', {
        requestId: req.requestId ?? null,
        scope: 'login_email',
        retryAfterSeconds: emailLimitState.retryAfterSeconds,
      });
      throw new AppError('Too many requests. Please try again later.', {
        statusCode: 429,
        code: 'RATE_LIMIT_EXCEEDED',
      });
    }

    const requestContext = buildRequestContext(req);
    const account = await authRepository.findUserByEmail(email);
    const dummyHash = passwordService.getDummyHash?.() ?? FALLBACK_DUMMY_HASH;
    const candidateHash =
      account && account.is_active === true ? account.password_hash : dummyHash;
    const passwordValid = await passwordService.verifyPassword(rawPassword, candidateHash);

    if (!account || account.is_active !== true || !passwordValid) {
      loginEmailLimiter.recordFailure(email);
      if (shouldRecordAudit) {
        const failureReason = !account
          ? 'unknown_account'
          : account.is_active !== true
            ? 'inactive_account'
            : 'invalid_password';
        await withTransactionFn(
          pool,
          async (client) => {
            await auditRepository.appendAuditEvent(
              {
                action: 'login_failed',
                status: 'denied',
                actor: account
                  ? {
                      id: account.id,
                      email: account.email,
                      fullName: account.full_name,
                    }
                  : {
                      id: null,
                      email,
                      fullName: null,
                    },
                metadata: { reason: failureReason },
                requestContext,
              },
              { client }
            );
          },
          { logger }
        );
      }
      throw new AppError('Invalid email or password.', {
        statusCode: 401,
        code: 'INVALID_CREDENTIALS',
      });
    }

    loginEmailLimiter.reset(email);

    const publicUser = toPublicUser(account);
    const { token, session } = shouldRecordAudit
      ? await withTransactionFn(
          pool,
          async (client) => {
            const created = await sessionService.createSessionForUser(
              {
                userId: account.id,
                ...requestContext,
              },
              { client }
            );
            await auditRepository.appendAuditEvent(
              {
                action: 'login',
                status: 'success',
                actor: publicUser,
                metadata: { sessionId: created.session.id },
                requestContext,
              },
              { client }
            );
            return created;
          },
          { logger }
        )
      : await sessionService.createSessionForUser({
          userId: account.id,
          ...requestContext,
        });

    res.cookie(config.auth.cookieName, token, {
      ...config.auth.cookieOptions,
      maxAge: config.auth.sessionTtlMs,
    });

    res.status(200).json({
      user: publicUser,
      expiresAt: session.expiresAt.toISOString(),
    });
  });

  router.get('/me', requireAuth, (req, res) => {
    res.status(200).json({
      user: req.auth.user,
      session: {
        id: req.auth.session.id,
        expiresAt:
          req.auth.session.expiresAt instanceof Date
            ? req.auth.session.expiresAt.toISOString()
            : req.auth.session.expiresAt,
      },
    });
  });

  router.post('/logout', csrfProtection, requireAuth, async (req, res) => {
    const extraction = extractSingleSessionCookie(req, config.auth.cookieName);
    const requestContext = buildRequestContext(req);

    if (extraction.status === 'OK') {
      if (shouldRecordAudit) {
        await withTransactionFn(
          pool,
          async (client) => {
            const revocation = await sessionService.revokeSessionToken(extraction.value, {
              client,
            });
            if (revocation.revoked) {
              await auditRepository.appendAuditEvent(
                {
                  action: 'logout',
                  status: 'success',
                  actor: req.auth.user,
                  metadata: { sessionId: req.auth.session.id },
                  requestContext,
                },
                { client }
              );
            }
          },
          { logger }
        );
      } else {
        await sessionService.revokeSessionToken(extraction.value);
      }
    }

    res.clearCookie(config.auth.cookieName, {
      ...config.auth.cookieOptions,
    });

    res.status(200).json({
      loggedOut: true,
    });
  });

  return router;
}
