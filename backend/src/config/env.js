import fs from 'node:fs';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

export const ALLOWED_NODE_ENVS = Object.freeze(['development', 'test', 'production']);
export const ALLOWED_LOG_LEVELS = Object.freeze(['error', 'warn', 'info', 'debug']);
export const ALLOWED_SAME_SITE_POLICIES = Object.freeze(['strict', 'lax', 'none']);
export const ALLOWED_STORAGE_DRIVERS = Object.freeze(['local', 's3']);
export const DEFAULT_STORAGE_DRIVER = 'local';
export const REQUIRED_PG_DATABASE = 'trustvault_db';
export const REQUIRED_PG_USER = 'trustvault_app';
export const PRIVILEGED_PG_USERS = Object.freeze([
  'postgres',
  'trustvault_audit_owner',
  'root',
  'admin',
  'superuser',
]);
export const MAX_JSON_BODY_SIZE = '100kb';
export const DEFAULT_SESSION_COOKIE_NAME = 'tv_sid';
export const DEFAULT_SESSION_TTL_MS = 86400000;
export const DEFAULT_COOKIE_SAME_SITE = 'lax';
export const DEFAULT_COOKIE_PATH = '/';
export const DEFAULT_BCRYPT_COST = 12;
export const DEFAULT_CSRF_HEADER_NAME = 'x-csrf-protection';
export const DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS = 900000;
export const DEFAULT_AUTH_LOGIN_IP_MAX = 20;
export const DEFAULT_AUTH_LOGIN_EMAIL_MAX = 10;
export const DEFAULT_AUTH_REGISTER_IP_MAX = 10;
export const DEFAULT_AUTH_RATE_LIMIT_MAX_ENTRIES = 10000;
export const DEFAULT_MAX_DOCUMENT_SIZE_BYTES = 10 * 1024 * 1024;
export const DEFAULT_UPLOAD_RATE_LIMIT_WINDOW_MS = 900000;
export const DEFAULT_UPLOAD_RATE_LIMIT_MAX = 30;
export const DEFAULT_UPLOAD_RATE_LIMIT_MAX_ENTRIES = 10000;

const THIS_DIR = path.dirname(fileURLToPath(import.meta.url));
const BACKEND_ROOT_DIR = path.resolve(THIS_DIR, '..', '..');
const REPO_ROOT_DIR = path.resolve(BACKEND_ROOT_DIR, '..');
const DEFAULT_ENV_FILE_PATH = path.resolve(BACKEND_ROOT_DIR, '.env');
const DEFAULT_PRIVATE_STORAGE_DIR = path.resolve(BACKEND_ROOT_DIR, 'storage', 'private');
const CONTROL_CHAR_PATTERN = /[\u0000-\u001F\u007F]/;
const FORBIDDEN_STORAGE_SEGMENTS = new Set([
  'public',
  'wwwroot',
  'htdocs',
  'static',
  'dist',
  'dist-ssr',
  'build',
  'assets',
  'frontend',
  'node_modules',
  '.git',
]);

function deepFreeze(target) {
  if (target === null || typeof target !== 'object') {
    return target;
  }
  for (const key of Object.keys(target)) {
    deepFreeze(target[key]);
  }
  return Object.freeze(target);
}

function readRequiredString(rawEnv, key, { secret = false } = {}) {
  const rawValue = rawEnv[key];
  if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
    throw new Error(`Configuration error: missing or empty required environment variable "${key}".`);
  }
  return secret ? rawValue : rawValue.trim();
}

function parseStrictInteger(rawEnv, key, min, max) {
  const value = readRequiredString(rawEnv, key);
  if (!/^\d+$/.test(value)) {
    throw new Error(`Configuration error: "${key}" must be an integer between ${min} and ${max}.`);
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    throw new Error(`Configuration error: "${key}" must be between ${min} and ${max}.`);
  }
  return parsed;
}

function parseStrictBoolean(rawEnv, key) {
  const value = readRequiredString(rawEnv, key).toLowerCase();
  if (value === 'true') {
    return true;
  }
  if (value === 'false') {
    return false;
  }
  throw new Error(`Configuration error: "${key}" must be strictly "true" or "false".`);
}

function parseEnum(rawEnv, key, allowedValues) {
  const value = readRequiredString(rawEnv, key).toLowerCase();
  if (!allowedValues.includes(value)) {
    throw new Error(
      `Configuration error: "${key}" must be one of: ${allowedValues.join(', ')}.`
    );
  }
  return value;
}

function parseFrontendOrigin(rawEnv) {
  const value = readRequiredString(rawEnv, 'FRONTEND_ORIGIN');
  if (value.includes('*')) {
    throw new Error(
      'Configuration error: "FRONTEND_ORIGIN" cannot use wildcards when credentialed CORS is enabled.'
    );
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new Error('Configuration error: "FRONTEND_ORIGIN" must be a valid HTTP or HTTPS origin URL.');
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('Configuration error: "FRONTEND_ORIGIN" must use http: or https: protocol.');
  }
  if (parsed.username || parsed.password) {
    throw new Error('Configuration error: "FRONTEND_ORIGIN" must not include URL credentials.');
  }
  if (parsed.origin !== value) {
    throw new Error(
      'Configuration error: "FRONTEND_ORIGIN" must be an exact origin without trailing slash, path, query, or fragment.'
    );
  }
  return parsed.origin;
}

function parseTrustProxy(rawEnv) {
  const value = readRequiredString(rawEnv, 'TRUST_PROXY').toLowerCase();
  if (value === 'false') {
    return false;
  }
  if (value === 'loopback') {
    return 'loopback';
  }
  if (/^\d+$/.test(value)) {
    const hops = Number.parseInt(value, 10);
    if (hops >= 1 && hops <= 5) {
      return hops;
    }
  }
  throw new Error(
    'Configuration error: "TRUST_PROXY" must be "false", "loopback", or an explicit hop count (1..5); blanket "true" is rejected.'
  );
}

function parseHost(rawEnv, key) {
  const value = readRequiredString(rawEnv, key);
  if (!/^[a-zA-Z0-9._:-]+$/.test(value)) {
    throw new Error(`Configuration error: "${key}" contains invalid characters.`);
  }
  return value;
}

function parseOptionalString(rawEnv, key, defaultValue) {
  const rawValue = rawEnv[key];
  if (rawValue === undefined) {
    return defaultValue;
  }
  if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
    throw new Error(`Configuration error: "${key}" cannot be empty when provided.`);
  }
  return rawValue.trim();
}

function parseOptionalStrictInteger(rawEnv, key, min, max, defaultValue) {
  if (rawEnv[key] === undefined) {
    return defaultValue;
  }
  return parseStrictInteger(rawEnv, key, min, max);
}

function parseOptionalStrictBoolean(rawEnv, key, defaultValue) {
  if (rawEnv[key] === undefined) {
    return defaultValue;
  }
  return parseStrictBoolean(rawEnv, key);
}

function parseOptionalEnum(rawEnv, key, allowedValues, defaultValue) {
  if (rawEnv[key] === undefined) {
    return defaultValue;
  }
  return parseEnum(rawEnv, key, allowedValues);
}

function parseSessionCookieName(rawEnv) {
  const value = parseOptionalString(rawEnv, 'SESSION_COOKIE_NAME', DEFAULT_SESSION_COOKIE_NAME);
  if (!/^[a-zA-Z0-9_-]{3,64}$/.test(value)) {
    throw new Error(
      'Configuration error: "SESSION_COOKIE_NAME" must be 3..64 safe ASCII characters ([a-zA-Z0-9_-]).'
    );
  }
  return value;
}

function parseCookiePath(rawEnv) {
  const value = parseOptionalString(rawEnv, 'COOKIE_PATH', DEFAULT_COOKIE_PATH);
  if (!value.startsWith('/') || /[\s;,]/.test(value)) {
    throw new Error(
      'Configuration error: "COOKIE_PATH" must start with "/" and contain no whitespace or delimiters.'
    );
  }
  return value;
}

function parseCsrfHeaderName(rawEnv) {
  const value = parseOptionalString(rawEnv, 'CSRF_HEADER_NAME', DEFAULT_CSRF_HEADER_NAME).toLowerCase();
  if (!/^x-[a-z0-9-]{2,62}$/.test(value)) {
    throw new Error(
      'Configuration error: "CSRF_HEADER_NAME" must be an "x-..." custom header name (4..64 chars).'
    );
  }
  return value;
}

function stripExtendedLocalDrivePrefix(targetPath) {
  if (process.platform !== 'win32') {
    return targetPath;
  }
  // Convert only genuine Win32 extended local-drive paths (\\?\C:\...), never \\?\UNC\ or \\.\.
  const match = /^\\\\\?\\([a-zA-Z]:[\\/].*)$/.exec(targetPath);
  return match ? path.resolve(match[1]) : targetPath;
}

function normalizePathForCompare(targetPath) {
  const resolved = stripExtendedLocalDrivePrefix(path.resolve(targetPath));
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function resolveCanonicalPath(targetPath) {
  const resolved = path.resolve(targetPath);
  const missingSegments = [];
  let cursor = resolved;

  while (!fs.existsSync(cursor)) {
    const parent = path.dirname(cursor);
    if (parent === cursor) {
      return stripExtendedLocalDrivePrefix(resolved);
    }
    missingSegments.unshift(path.basename(cursor));
    cursor = parent;
  }

  const realExisting = stripExtendedLocalDrivePrefix(
    fs.realpathSync.native?.(cursor) ?? fs.realpathSync(cursor)
  );
  return missingSegments.length > 0
    ? path.resolve(realExisting, ...missingSegments)
    : realExisting;
}

function isSameOrSubPath(parentPath, candidatePath) {
  const parent = normalizePathForCompare(parentPath);
  const candidate = normalizePathForCompare(candidatePath);
  const relative = path.relative(parent, candidate);
  return relative === '' || (!relative.startsWith('..') && !path.isAbsolute(relative));
}

function pathsOverlap(pathA, pathB) {
  return isSameOrSubPath(pathA, pathB) || isSameOrSubPath(pathB, pathA);
}

function parsePrivateStorageDir(rawEnv) {
  const rawValue = rawEnv.PRIVATE_STORAGE_DIR;
  let candidateResolved;

  if (rawValue === undefined) {
    candidateResolved = DEFAULT_PRIVATE_STORAGE_DIR;
  } else {
    if (typeof rawValue !== 'string' || rawValue.trim().length === 0) {
      throw new Error('Configuration error: "PRIVATE_STORAGE_DIR" cannot be empty when provided.');
    }
    if (CONTROL_CHAR_PATTERN.test(rawValue)) {
      throw new Error('Configuration error: "PRIVATE_STORAGE_DIR" contains invalid control characters.');
    }
    const trimmed = rawValue.trim();
    if (/^(?:\\\\|\/\/)/.test(trimmed)) {
      throw new Error(
        'Configuration error: "PRIVATE_STORAGE_DIR" cannot use UNC, network, or Windows device paths.'
      );
    }
    if (/^[a-zA-Z]:(?![\\/])/.test(trimmed)) {
      throw new Error(
        'Configuration error: "PRIVATE_STORAGE_DIR" cannot use ambiguous Windows drive-relative paths.'
      );
    }
    const rawSegments = trimmed.split(/[\\/]+/).filter(Boolean);
    if (rawSegments.includes('..')) {
      throw new Error(
        'Configuration error: "PRIVATE_STORAGE_DIR" must not contain ".." path traversal segments.'
      );
    }
    candidateResolved = path.isAbsolute(trimmed)
      ? path.resolve(trimmed)
      : path.resolve(BACKEND_ROOT_DIR, trimmed);
  }

  const canonicalCandidate = resolveCanonicalPath(candidateResolved);
  if (/^(?:\\\\|\/\/)/.test(canonicalCandidate)) {
    throw new Error(
      'Configuration error: "PRIVATE_STORAGE_DIR" cannot resolve to a UNC, network, or Windows device path.'
    );
  }
  if (process.platform === 'win32' && !/^[a-zA-Z]:[\\/]/.test(canonicalCandidate)) {
    throw new Error(
      'Configuration error: "PRIVATE_STORAGE_DIR" must resolve to a local Windows drive path.'
    );
  }
  if (fs.existsSync(canonicalCandidate) && !fs.statSync(canonicalCandidate).isDirectory()) {
    throw new Error(
      'Configuration error: "PRIVATE_STORAGE_DIR" points to an existing non-directory path.'
    );
  }
  const parsedRoot = path.parse(canonicalCandidate).root;
  if (normalizePathForCompare(canonicalCandidate) === normalizePathForCompare(parsedRoot)) {
    throw new Error('Configuration error: "PRIVATE_STORAGE_DIR" cannot be a filesystem root directory.');
  }

  const candidateSegments = canonicalCandidate
    .slice(parsedRoot.length)
    .split(/[\\/]+/)
    .filter(Boolean)
    .map((segment) => segment.toLowerCase());
  for (const segment of candidateSegments) {
    if (FORBIDDEN_STORAGE_SEGMENTS.has(segment)) {
      throw new Error(
        `Configuration error: "PRIVATE_STORAGE_DIR" cannot reside inside or reference forbidden web/source directory "${segment}".`
      );
    }
  }

  const canonicalRepoRoot = resolveCanonicalPath(REPO_ROOT_DIR);
  const canonicalBackendRoot = resolveCanonicalPath(BACKEND_ROOT_DIR);
  // Reject setting private storage at or above repo/backend root, which would encompass source/web trees.
  if (
    isSameOrSubPath(canonicalCandidate, canonicalRepoRoot) ||
    isSameOrSubPath(canonicalCandidate, canonicalBackendRoot)
  ) {
    throw new Error(
      'Configuration error: "PRIVATE_STORAGE_DIR" cannot be set to or above the repository or backend root directory.'
    );
  }

  const forbiddenOverlapRoots = [
    path.resolve(canonicalBackendRoot, 'src'),
    path.resolve(canonicalBackendRoot, 'tests'),
    path.resolve(canonicalBackendRoot, 'node_modules'),
    path.resolve(canonicalBackendRoot, 'public'),
    path.resolve(canonicalBackendRoot, 'dist'),
    path.resolve(canonicalBackendRoot, 'build'),
    path.resolve(canonicalRepoRoot, 'frontend'),
    path.resolve(canonicalRepoRoot, 'public'),
    path.resolve(canonicalRepoRoot, 'dist'),
    path.resolve(canonicalRepoRoot, 'build'),
  ];

  for (const forbiddenRoot of forbiddenOverlapRoots) {
    if (pathsOverlap(canonicalCandidate, resolveCanonicalPath(forbiddenRoot))) {
      throw new Error(
        'Configuration error: "PRIVATE_STORAGE_DIR" must remain strictly outside source, test, and web-served directories.'
      );
    }
  }

  return canonicalCandidate;
}

function parseS3StorageConfig(rawEnv, nodeEnv) {
  const endpointRaw = readRequiredString(rawEnv, 'STORAGE_S3_ENDPOINT');
  if (endpointRaw.includes('*')) {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" cannot contain wildcards.');
  }
  let parsedEndpoint;
  try {
    parsedEndpoint = new URL(endpointRaw);
  } catch {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" must be a valid HTTP or HTTPS URL.');
  }
  if (parsedEndpoint.protocol !== 'https:' && parsedEndpoint.protocol !== 'http:') {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" must use https: or http: protocol.');
  }
  if (nodeEnv === 'production' && parsedEndpoint.protocol !== 'https:') {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" must use https: in production.');
  }
  if (parsedEndpoint.username || parsedEndpoint.password) {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" must not include URL credentials.');
  }
  if (parsedEndpoint.search || parsedEndpoint.hash) {
    throw new Error('Configuration error: "STORAGE_S3_ENDPOINT" must not include query or fragment components.');
  }
  const normalizedEndpoint = parsedEndpoint.pathname === '/' ? parsedEndpoint.origin : parsedEndpoint.toString().replace(/\/+$/, '');

  const region = readRequiredString(rawEnv, 'STORAGE_S3_REGION');
  if (!/^[a-zA-Z0-9-]{2,64}$/.test(region)) {
    throw new Error('Configuration error: "STORAGE_S3_REGION" contains invalid characters.');
  }

  const bucket = readRequiredString(rawEnv, 'STORAGE_S3_BUCKET');
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(bucket) || bucket.includes('..')) {
    throw new Error('Configuration error: "STORAGE_S3_BUCKET" must be a valid private bucket name.');
  }

  const accessKeyId = readRequiredString(rawEnv, 'STORAGE_S3_ACCESS_KEY_ID', { secret: true }).trim();
  const secretAccessKey = readRequiredString(rawEnv, 'STORAGE_S3_SECRET_ACCESS_KEY', { secret: true });
  if (secretAccessKey.trim().length === 0) {
    throw new Error('Configuration error: missing or empty required environment variable "STORAGE_S3_SECRET_ACCESS_KEY".');
  }

  let keyPrefix = '';
  const rawPrefix = rawEnv.STORAGE_S3_KEY_PREFIX;
  if (rawPrefix !== undefined) {
    if (typeof rawPrefix !== 'string') {
      throw new Error('Configuration error: "STORAGE_S3_KEY_PREFIX" must be a string.');
    }
    if (CONTROL_CHAR_PATTERN.test(rawPrefix)) {
      throw new Error('Configuration error: "STORAGE_S3_KEY_PREFIX" contains invalid control characters.');
    }
    const trimmedPrefix = rawPrefix.trim();
    if (trimmedPrefix.length > 0) {
      if (
        trimmedPrefix.startsWith('/') ||
        trimmedPrefix.endsWith('/') ||
        trimmedPrefix.includes('\\') ||
        trimmedPrefix.includes('..') ||
        !/^[a-zA-Z0-9_-]+(?:\/[a-zA-Z0-9_-]+)*$/.test(trimmedPrefix)
      ) {
        throw new Error(
          'Configuration error: "STORAGE_S3_KEY_PREFIX" must be a clean relative prefix (e.g., "trustvault/documents").'
        );
      }
      keyPrefix = trimmedPrefix;
    }
  }

  const forcePathStyle = parseOptionalStrictBoolean(rawEnv, 'STORAGE_S3_FORCE_PATH_STYLE', true);

  return {
    endpoint: normalizedEndpoint,
    region,
    bucket,
    accessKeyId,
    secretAccessKey,
    keyPrefix,
    forcePathStyle,
  };
}

/**
 * Validate raw environment variables fail-closed and return a deeply frozen configuration object.
 * Never logs or echoes secret values on failure.
 */
export function verifyConfig(rawEnv) {
  if (!rawEnv || typeof rawEnv !== 'object') {
    throw new Error('Configuration error: environment map must be an object.');
  }

  const nodeEnv = parseEnum(rawEnv, 'NODE_ENV', ALLOWED_NODE_ENVS);
  const host = parseHost(rawEnv, 'HOST');
  const port = parseStrictInteger(rawEnv, 'PORT', 1, 65535);
  const frontendOrigin = parseFrontendOrigin(rawEnv);
  const logLevel = parseEnum(rawEnv, 'LOG_LEVEL', ALLOWED_LOG_LEVELS);
  const trustProxy = parseTrustProxy(rawEnv);

  const pgHost = parseHost(rawEnv, 'PGHOST');
  const pgPort = parseStrictInteger(rawEnv, 'PGPORT', 1, 65535);
  const pgDatabase = readRequiredString(rawEnv, 'PGDATABASE');
  if (pgDatabase !== REQUIRED_PG_DATABASE) {
    throw new Error(`Configuration error: "PGDATABASE" must be "${REQUIRED_PG_DATABASE}".`);
  }

  const pgUser = readRequiredString(rawEnv, 'PGUSER');
  const normalizedPgUser = pgUser.toLowerCase();
  if (
    PRIVILEGED_PG_USERS.includes(normalizedPgUser) ||
    normalizedPgUser.includes('super') ||
    normalizedPgUser.includes('admin')
  ) {
    throw new Error(
      `Configuration error: privileged or administrative PostgreSQL role rejected; "PGUSER" must be "${REQUIRED_PG_USER}".`
    );
  }
  if (pgUser !== REQUIRED_PG_USER) {
    throw new Error(`Configuration error: "PGUSER" must be "${REQUIRED_PG_USER}".`);
  }

  const pgPassword = readRequiredString(rawEnv, 'PGPASSWORD', { secret: true });
  const dbSsl = parseStrictBoolean(rawEnv, 'DB_SSL');
  const dbPoolMax = parseStrictInteger(rawEnv, 'DB_POOL_MAX', 1, 100);
  const dbIdleTimeoutMs = parseStrictInteger(rawEnv, 'DB_IDLE_TIMEOUT_MS', 1000, 300000);
  const dbConnectionTimeoutMs = parseStrictInteger(rawEnv, 'DB_CONNECTION_TIMEOUT_MS', 500, 60000);
  const dbStatementTimeoutMs = parseStrictInteger(rawEnv, 'DB_STATEMENT_TIMEOUT_MS', 500, 300000);

  const sessionCookieName = parseSessionCookieName(rawEnv);
  const sessionTtlMs = parseOptionalStrictInteger(
    rawEnv,
    'SESSION_TTL_MS',
    60000,
    604800000,
    DEFAULT_SESSION_TTL_MS
  );
  const cookieSameSite = parseOptionalEnum(
    rawEnv,
    'COOKIE_SAME_SITE',
    ALLOWED_SAME_SITE_POLICIES,
    DEFAULT_COOKIE_SAME_SITE
  );
  const cookieSecure = parseOptionalStrictBoolean(
    rawEnv,
    'COOKIE_SECURE',
    nodeEnv === 'production'
  );
  const cookiePath = parseCookiePath(rawEnv);
  const bcryptCost = parseOptionalStrictInteger(
    rawEnv,
    'BCRYPT_COST',
    12,
    15,
    DEFAULT_BCRYPT_COST
  );
  const csrfHeaderName = parseCsrfHeaderName(rawEnv);
  const authRateLimitWindowMs = parseOptionalStrictInteger(
    rawEnv,
    'AUTH_RATE_LIMIT_WINDOW_MS',
    1000,
    86400000,
    DEFAULT_AUTH_RATE_LIMIT_WINDOW_MS
  );
  const authLoginIpMax = parseOptionalStrictInteger(
    rawEnv,
    'AUTH_LOGIN_IP_MAX',
    1,
    10000,
    DEFAULT_AUTH_LOGIN_IP_MAX
  );
  const authLoginEmailMax = parseOptionalStrictInteger(
    rawEnv,
    'AUTH_LOGIN_EMAIL_MAX',
    1,
    1000,
    DEFAULT_AUTH_LOGIN_EMAIL_MAX
  );
  const authRegisterIpMax = parseOptionalStrictInteger(
    rawEnv,
    'AUTH_REGISTER_IP_MAX',
    1,
    10000,
    DEFAULT_AUTH_REGISTER_IP_MAX
  );
  const authRateLimitMaxEntries = parseOptionalStrictInteger(
    rawEnv,
    'AUTH_RATE_LIMIT_MAX_ENTRIES',
    100,
    1000000,
    DEFAULT_AUTH_RATE_LIMIT_MAX_ENTRIES
  );
  const storageDriver = parseOptionalEnum(
    rawEnv,
    'STORAGE_DRIVER',
    ALLOWED_STORAGE_DRIVERS,
    DEFAULT_STORAGE_DRIVER
  );
  const privateStorageDir = parsePrivateStorageDir(rawEnv);
  const s3StorageConfig = storageDriver === 's3' ? parseS3StorageConfig(rawEnv, nodeEnv) : null;
  const maxDocumentSizeBytes = parseOptionalStrictInteger(
    rawEnv,
    'MAX_DOCUMENT_SIZE_BYTES',
    1024,
    104857600,
    DEFAULT_MAX_DOCUMENT_SIZE_BYTES
  );
  const uploadRateLimitWindowMs = parseOptionalStrictInteger(
    rawEnv,
    'UPLOAD_RATE_LIMIT_WINDOW_MS',
    1000,
    86400000,
    DEFAULT_UPLOAD_RATE_LIMIT_WINDOW_MS
  );
  const uploadRateLimitMax = parseOptionalStrictInteger(
    rawEnv,
    'UPLOAD_RATE_LIMIT_MAX',
    1,
    10000,
    DEFAULT_UPLOAD_RATE_LIMIT_MAX
  );
  const uploadRateLimitMaxEntries = parseOptionalStrictInteger(
    rawEnv,
    'UPLOAD_RATE_LIMIT_MAX_ENTRIES',
    100,
    1000000,
    DEFAULT_UPLOAD_RATE_LIMIT_MAX_ENTRIES
  );

  if (nodeEnv === 'production' && cookieSecure !== true) {
    throw new Error('Configuration error: "COOKIE_SECURE" must be true in production.');
  }
  if (cookieSameSite === 'none' && cookieSecure !== true) {
    throw new Error(
      'Configuration error: "COOKIE_SECURE" must be true when "COOKIE_SAME_SITE" is "none".'
    );
  }

  return deepFreeze({
    nodeEnv,
    app: {
      nodeEnv,
      host,
      port,
      trustProxy,
      jsonBodyLimit: MAX_JSON_BODY_SIZE,
    },
    cors: {
      origin: frontendOrigin,
      credentials: true,
    },
    csrf: {
      headerName: csrfHeaderName,
    },
    auth: {
      bcryptCost,
      sessionTtlMs,
      cookieName: sessionCookieName,
      cookieOptions: {
        httpOnly: true,
        secure: cookieSecure,
        sameSite: cookieSameSite,
        path: cookiePath,
      },
      rateLimit: {
        windowMs: authRateLimitWindowMs,
        loginIpMax: authLoginIpMax,
        loginEmailMax: authLoginEmailMax,
        registerIpMax: authRegisterIpMax,
        maxEntries: authRateLimitMaxEntries,
      },
    },
    logging: {
      level: logLevel,
    },
    storage: {
      driver: storageDriver,
      privateDir: privateStorageDir,
      maxDocumentSizeBytes,
      s3: s3StorageConfig,
    },
    upload: {
      rateLimit: {
        windowMs: uploadRateLimitWindowMs,
        maxRequests: uploadRateLimitMax,
        maxEntries: uploadRateLimitMaxEntries,
      },
    },
    db: {
      host: pgHost,
      port: pgPort,
      database: pgDatabase,
      user: pgUser,
      password: pgPassword,
      ssl: dbSsl ? { rejectUnauthorized: true } : false,
      max: dbPoolMax,
      idleTimeoutMillis: dbIdleTimeoutMs,
      connectionTimeoutMillis: dbConnectionTimeoutMs,
      statementTimeoutMillis: dbStatementTimeoutMs,
    },
  });
}

/**
 * Load environment variables (using Node native loadEnvFile when local .env exists)
 * and return the validated, frozen configuration object without performing any DB connection.
 */
export function loadConfig({ envFilePath = DEFAULT_ENV_FILE_PATH, env } = {}) {
  if (!env && envFilePath && fs.existsSync(envFilePath)) {
    process.loadEnvFile(envFilePath);
  }
  return verifyConfig(env ?? process.env);
}
