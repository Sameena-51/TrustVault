import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createApp } from './app.js';
import { loadConfig } from './config/env.js';
import { checkDatabaseHealth, closePool, createPool } from './db/pool.js';
import { createLogger, sanitizeDatabaseError } from './utils/logger.js';

function closeHttpServer(server) {
  return new Promise((resolve, reject) => {
    server.close((err) => {
      if (err) {
        reject(err);
      } else {
        resolve();
      }
    });
    server.closeIdleConnections?.();
  });
}

/**
 * Validate config, initialize Express app and PostgreSQL pool, start HTTP listener,
 * and register idempotent graceful SIGINT/SIGTERM shutdown handlers.
 */
export async function startServer({
  loadConfigFn = loadConfig,
  createPoolFn = createPool,
  createAppFn = createApp,
  checkHealthFn = checkDatabaseHealth,
  closePoolFn = closePool,
  loggerFactory = createLogger,
  registerSignalHandlers = true,
  processObj = process,
} = {}) {
  const config = loadConfigFn();
  const logger = loggerFactory({ level: config.logging.level });
  const pool = createPoolFn(config.db, { logger });

  const healthCheckTimeoutMs = Math.max(
    3000,
    Math.min(config.db.connectionTimeoutMillis ?? 5000, 15000)
  );
  const app = createAppFn({
    config,
    pool,
    logger,
    checkHealth: () => checkHealthFn(pool, { timeoutMs: healthCheckTimeoutMs, logger }),
  });

  const server = await new Promise((resolve, reject) => {
    let settled = false;
    const httpServer = app.listen(config.app.port, config.app.host, () => {
      if (!settled) {
        settled = true;
        resolve(httpServer);
      }
    });
    httpServer.once('error', async (listenError) => {
      if (!settled) {
        settled = true;
        try {
          await closePoolFn(pool, { logger });
        } catch {
          // Ignore secondary cleanup error; surface original startup failure.
        }
        reject(listenError);
      }
    });
  });

  logger.info('TrustVault API server started', {
    environment: config.nodeEnv,
    host: config.app.host,
    port: server.address()?.port ?? config.app.port,
  });

  let shutdownPromise = null;

  async function shutdown(signal) {
    if (shutdownPromise) {
      return shutdownPromise;
    }
    shutdownPromise = (async () => {
      logger.info('Graceful shutdown initiated', { signal });
      let serverCloseError = null;
      let poolCloseError = null;

      try {
        await closeHttpServer(server);
      } catch (err) {
        serverCloseError = err;
        logger.error('Failed closing HTTP server', { error: sanitizeDatabaseError(err) });
      }

      try {
        await closePoolFn(pool, { logger });
      } catch (err) {
        poolCloseError = err;
      }

      if (serverCloseError || poolCloseError) {
        throw serverCloseError ?? poolCloseError;
      }

      logger.info('Graceful shutdown completed', { signal });
    })();
    return shutdownPromise;
  }

  if (registerSignalHandlers && typeof processObj?.on === 'function') {
    for (const signal of ['SIGINT', 'SIGTERM']) {
      processObj.on(signal, () => {
        shutdown(signal)
          .then(() => {
            processObj.exitCode = 0;
          })
          .catch(() => {
            processObj.exitCode = 1;
          });
      });
    }
  }

  return { app, server, pool, config, logger, shutdown };
}

function isDirectEntryPoint() {
  if (!process.argv[1]) {
    return false;
  }
  return path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
}

if (isDirectEntryPoint()) {
  startServer().catch((err) => {
    const logger = createLogger({ level: 'error' });
    logger.error('TrustVault API failed to start', {
      error: sanitizeDatabaseError(err),
    });
    process.exit(1);
  });
}
