import express from 'express';
import { createErrorHandler, notFoundHandler } from './middleware/errorHandler.js';
import { createRequestLoggerMiddleware } from './middleware/requestLogger.js';
import { applySecurityMiddleware } from './middleware/security.js';
import { createAuditRepository } from './repositories/audit.repository.js';
import { createAuthRepository } from './repositories/auth.repository.js';
import { createDocumentRepository } from './repositories/document.repository.js';
import { createPermissionRepository } from './repositories/permission.repository.js';
import { createAuthRouter } from './routes/auth.routes.js';
import { createAuditRouter } from './routes/audit.routes.js';
import { createDocumentsRouter } from './routes/documents.routes.js';
import { createHealthRouter } from './routes/health.routes.js';
import { createPermissionsRouter } from './routes/permissions.routes.js';
import { createAuditChainService } from './services/auditChain.service.js';
import { createDocumentService } from './services/document.service.js';
import { createDocumentAccessService } from './services/documentAccess.service.js';
import { createDocumentContentService } from './services/documentContent.service.js';
import { createPasswordService } from './services/password.service.js';
import { createPermissionService } from './services/permission.service.js';
import { createSessionService } from './services/session.service.js';
import { createStorageService } from './services/storage.service.js';

/**
 * Construct and configure the Express application without opening a listening socket or DB pool.
 */
export function createApp({
  config,
  pool,
  authRouter,
  documentsRouter,
  permissionsRouter,
  auditRouter,
  checkHealth,
  logger,
  registerTestRoutes,
} = {}) {
  if (!config || typeof config !== 'object') {
    throw new Error('Application error: validated config object is required to create app.');
  }

  const app = express();

  app.use(createRequestLoggerMiddleware({ logger }));
  applySecurityMiddleware(app, config);

  app.use('/api/health', createHealthRouter({ checkHealth }));

  let sharedSessionService = null;
  let sharedAuditRepository = null;
  let sharedPermissionRepository = null;

  if (pool) {
    const authRepository = createAuthRepository({ pool, logger });
    sharedSessionService = createSessionService({
      authRepository,
      sessionTtlMs: config.auth.sessionTtlMs,
      logger,
    });
    sharedAuditRepository = createAuditRepository({ pool, logger });
    sharedPermissionRepository = createPermissionRepository({ pool, logger });

    if (!authRouter) {
      const passwordService = createPasswordService({ bcryptCost: config.auth.bcryptCost });
      const supportsTransactionalAuthAudit = typeof pool.connect === 'function';
      if (!supportsTransactionalAuthAudit) {
        logger?.warn(
          'Authentication audit logging skipped because supplied pool lacks connect() transaction support'
        );
      }
      app.use(
        '/api/auth',
        createAuthRouter({
          config,
          authRepository,
          passwordService,
          sessionService: sharedSessionService,
          pool: supportsTransactionalAuthAudit ? pool : null,
          auditRepository: supportsTransactionalAuthAudit ? sharedAuditRepository : null,
          logger,
        })
      );
    }
  }

  if (authRouter) {
    app.use('/api/auth', authRouter);
  }

  if (permissionsRouter) {
    app.use('/api/documents', permissionsRouter);
  } else if (pool && sharedSessionService) {
    const permissionService = createPermissionService({
      pool,
      permissionRepository: sharedPermissionRepository,
      auditRepository: sharedAuditRepository,
      logger,
    });
    app.use(
      '/api/documents',
      createPermissionsRouter({
        config,
        sessionService: sharedSessionService,
        permissionService,
        logger,
      })
    );
  }

  if (documentsRouter) {
    app.use('/api/documents', documentsRouter);
  } else if (pool && sharedSessionService) {
    const storageService = createStorageService({
      driver: config.storage.driver,
      privateDir: config.storage.privateDir,
      maxDocumentSizeBytes: config.storage.maxDocumentSizeBytes,
      s3: config.storage.s3,
      logger,
    });
    const documentRepository = createDocumentRepository({
      pool,
      auditRepository: sharedAuditRepository,
      logger,
    });
    const documentService = createDocumentService({
      pool,
      documentRepository,
      storageService,
      logger,
    });
    const documentAccessService = createDocumentAccessService({
      pool,
      permissionRepository: sharedPermissionRepository,
      logger,
    });
    const documentContentService = createDocumentContentService({
      pool,
      documentAccessService,
      storageService,
      auditRepository: sharedAuditRepository,
      logger,
    });
    app.use(
      '/api/documents',
      createDocumentsRouter({
        config,
        sessionService: sharedSessionService,
        documentService,
        documentContentService,
        storageService,
        logger,
      })
    );
  }

  if (auditRouter) {
    app.use('/api/audit-logs', auditRouter);
  } else if (pool && sharedSessionService && sharedAuditRepository) {
    const auditChainService = createAuditChainService({
      pool,
      auditRepository: sharedAuditRepository,
      logger,
    });
    app.use(
      '/api/audit-logs',
      createAuditRouter({
        config,
        sessionService: sharedSessionService,
        auditChainService,
        logger,
      })
    );
  }

  if (typeof registerTestRoutes === 'function') {
    registerTestRoutes(app);
  }

  app.use(notFoundHandler);
  app.use(createErrorHandler({ logger, nodeEnv: config.nodeEnv }));

  return app;
}
