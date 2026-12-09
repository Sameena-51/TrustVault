import pg from 'pg';
import { REQUIRED_PG_DATABASE, REQUIRED_PG_USER } from '../config/env.js';
import { sanitizeDatabaseError } from '../utils/logger.js';

const { Pool } = pg;

export const ALLOWED_ISOLATION_LEVELS = Object.freeze([
  'READ COMMITTED',
  'REPEATABLE READ',
  'SERIALIZABLE',
]);

function assertSafeDbConfig(dbConfig) {
  if (!dbConfig || typeof dbConfig !== 'object') {
    throw new Error('Database configuration error: dbConfig object is required.');
  }
  if (dbConfig.database !== REQUIRED_PG_DATABASE) {
    throw new Error(
      `Database configuration error: database must be "${REQUIRED_PG_DATABASE}".`
    );
  }
  if (dbConfig.user !== REQUIRED_PG_USER) {
    throw new Error(
      `Database configuration error: role must be least-privilege "${REQUIRED_PG_USER}".`
    );
  }
  if (typeof dbConfig.password !== 'string' || dbConfig.password.trim().length === 0) {
    throw new Error('Database configuration error: non-empty runtime password is required.');
  }
}

function buildBeginSql({ isolationLevel, readOnly } = {}) {
  const parts = ['BEGIN'];
  if (isolationLevel !== undefined) {
    if (typeof isolationLevel !== 'string') {
      throw new Error('Transaction error: isolationLevel must be a string.');
    }
    const normalized = isolationLevel.trim().toUpperCase().replace(/\s+/g, ' ');
    if (!ALLOWED_ISOLATION_LEVELS.includes(normalized)) {
      throw new Error(
        `Transaction error: unsupported isolation level "${isolationLevel}".`
      );
    }
    parts.push(`ISOLATION LEVEL ${normalized}`);
  }
  if (readOnly !== undefined) {
    if (typeof readOnly !== 'boolean') {
      throw new Error('Transaction error: readOnly option must be a boolean.');
    }
    if (readOnly) {
      parts.push('READ ONLY');
    }
  }
  return parts.join(' ');
}

/**
 * Create a PostgreSQL connection pool from validated configuration without opening a live socket.
 */
export function createPool(dbConfig, { PoolClass = Pool, logger } = {}) {
  assertSafeDbConfig(dbConfig);

  const pool = new PoolClass({
    host: dbConfig.host,
    port: dbConfig.port,
    database: dbConfig.database,
    user: dbConfig.user,
    password: dbConfig.password,
    ssl: dbConfig.ssl,
    max: dbConfig.max,
    idleTimeoutMillis: dbConfig.idleTimeoutMillis,
    connectionTimeoutMillis: dbConfig.connectionTimeoutMillis,
    statement_timeout: dbConfig.statementTimeoutMillis,
  });

  if (typeof pool.on === 'function') {
    pool.on('error', (err) => {
      logger?.error('Idle PostgreSQL pool client error', {
        databaseError: sanitizeDatabaseError(err),
      });
    });
  }

  return pool;
}

/**
 * Execute a parameterized SQL query against the supplied pool.
 * Callers remain responsible for passing SQL with $1..$N placeholders and parameter values.
 */
export async function query(pool, text, params = [], { logger } = {}) {
  if (!pool || typeof pool.query !== 'function') {
    throw new Error('Database error: valid pool instance is required.');
  }
  if (typeof text !== 'string' || text.trim().length === 0) {
    throw new Error('Database error: SQL query text must be a non-empty string.');
  }
  if (!Array.isArray(params)) {
    throw new Error('Database error: query parameters must be an array.');
  }

  try {
    return await pool.query(text, params);
  } catch (err) {
    logger?.error('PostgreSQL query execution failed', {
      databaseError: sanitizeDatabaseError(err),
    });
    throw err;
  }
}

/**
 * Run a callback inside an explicit PostgreSQL transaction on a single checked-out client.
 * Guarantees COMMIT on success, ROLLBACK on error (preserving original error), and single release.
 */
export async function withTransaction(pool, callback, options = {}) {
  if (!pool || typeof pool.connect !== 'function') {
    throw new Error('Transaction error: valid pool instance is required.');
  }
  if (typeof callback !== 'function') {
    throw new Error('Transaction error: callback function is required.');
  }

  const beginSql = buildBeginSql({
    isolationLevel: options.isolationLevel,
    readOnly: options.readOnly,
  });

  const client = await pool.connect();
  let released = false;
  const releaseOnce = () => {
    if (!released) {
      released = true;
      client.release();
    }
  };

  try {
    await client.query(beginSql);
    const result = await callback(client);
    await client.query('COMMIT');
    return result;
  } catch (originalError) {
    try {
      await client.query('ROLLBACK');
    } catch (rollbackError) {
      options.logger?.error('PostgreSQL transaction rollback failed', {
        databaseError: sanitizeDatabaseError(rollbackError),
      });
    }
    throw originalError;
  } finally {
    releaseOnce();
  }
}

/**
 * Execute a bounded readiness check against PostgreSQL without exposing internal details to HTTP callers.
 */
export async function checkDatabaseHealth(pool, { timeoutMs = 3000, logger } = {}) {
  if (!pool || typeof pool.query !== 'function') {
    return { healthy: false };
  }

  let timerId = null;
  const timeoutPromise = new Promise((_, reject) => {
    timerId = setTimeout(() => {
      reject(new Error('Database health check timed out'));
    }, timeoutMs);
    timerId.unref?.();
  });

  try {
    const result = await Promise.race([
      pool.query('SELECT 1 AS ok', []),
      timeoutPromise,
    ]);
    return { healthy: result?.rows?.[0]?.ok === 1 };
  } catch (err) {
    logger?.warn('PostgreSQL health check failed', {
      databaseError: sanitizeDatabaseError(err),
    });
    return { healthy: false };
  } finally {
    if (timerId !== null) {
      clearTimeout(timerId);
    }
  }
}

const poolClosePromises = new WeakMap();

/**
 * Idempotently drain and close all connections in the supplied pool.
 * Concurrent or repeated calls for the same pool share the initial close promise.
 */
export async function closePool(pool, { logger } = {}) {
  if (!pool || typeof pool.end !== 'function') {
    return;
  }

  let closePromise = poolClosePromises.get(pool);
  if (!closePromise) {
    closePromise = (async () => {
      try {
        await pool.end();
      } catch (err) {
        logger?.error('Error closing PostgreSQL pool', {
          databaseError: sanitizeDatabaseError(err),
        });
        throw err;
      }
    })();
    poolClosePromises.set(pool, closePromise);
  }

  return closePromise;
}
