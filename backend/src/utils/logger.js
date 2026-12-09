const LEVEL_PRIORITY = Object.freeze({
  error: 0,
  warn: 1,
  info: 2,
  debug: 3,
});

const REDACTED_VALUE = '[REDACTED]';
const SENSITIVE_NORMALIZED_KEYS = new Set([
  'password',
  'passwordhash',
  'passphrase',
  'authorization',
  'cookie',
  'setcookie',
  'token',
  'accesstoken',
  'refreshtoken',
  'secret',
  'clientsecret',
  'privatekey',
  'apikey',
  'sessionid',
  'connectionstring',
  'pgpass',
  'pgpassword',
]);

function normalizeKey(key) {
  return String(key).toLowerCase().replace(/[^a-z0-9]/g, '');
}

function isSensitiveKey(key) {
  const normalized = normalizeKey(key);
  if (SENSITIVE_NORMALIZED_KEYS.has(normalized)) {
    return true;
  }
  return (
    normalized.includes('password') ||
    normalized.includes('passphrase') ||
    normalized.includes('secret') ||
    normalized.includes('token') ||
    normalized.includes('cookie') ||
    normalized.includes('authorization') ||
    normalized.includes('privatekey') ||
    normalized.includes('apikey') ||
    normalized.includes('sessionid') ||
    normalized.includes('connectionstring')
  );
}

/**
 * Strip embedded user:password@ credentials from URI/URL strings before logging.
 */
export function sanitizeString(value) {
  return String(value).replace(
    /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/)([^/\s:@?#]+)(?::([^/\s@?#]*))?@/g,
    '$1[REDACTED]@'
  );
}

/**
 * Recursively clone and redact sensitive fields cleanly without failing on circular graphs.
 */
export function redactValue(input, seen = new WeakSet(), depth = 0) {
  if (input === null || input === undefined) {
    return input;
  }
  if (typeof input === 'string') {
    return sanitizeString(input);
  }
  if (typeof input === 'number' || typeof input === 'boolean') {
    return input;
  }
  if (typeof input === 'bigint') {
    return input.toString();
  }
  if (typeof input === 'symbol' || typeof input === 'function') {
    return `[${typeof input}]`;
  }
  if (input instanceof Date) {
    return Number.isNaN(input.getTime()) ? 'Invalid Date' : input.toISOString();
  }
  if (Buffer.isBuffer(input)) {
    return `[Buffer length=${input.length}]`;
  }
  if (depth >= 8) {
    return '[MaxDepth]';
  }
  if (typeof input !== 'object') {
    return sanitizeString(input);
  }
  if (seen.has(input)) {
    return '[Circular]';
  }
  seen.add(input);

  if (Array.isArray(input)) {
    return input.map((item) => redactValue(item, seen, depth + 1));
  }

  if (input instanceof Error) {
    const safeError = {
      name: input.name,
      message: sanitizeString(input.message),
    };
    if (input.code !== undefined) {
      safeError.code = input.code;
    }
    if (input.statusCode !== undefined) {
      safeError.statusCode = input.statusCode;
    }
    return safeError;
  }

  const output = {};
  for (const [key, val] of Object.entries(input)) {
    if (isSensitiveKey(key)) {
      output[key] = REDACTED_VALUE;
    } else {
      output[key] = redactValue(val, seen, depth + 1);
    }
  }
  return output;
}

/**
 * Extract safe, non-secret metadata from a PostgreSQL or operational error for internal logs.
 */
export function sanitizeDatabaseError(error) {
  if (!error || typeof error !== 'object') {
    return { message: sanitizeString(error ?? 'Unknown database error') };
  }
  const safe = {
    name: error.name ?? 'Error',
    message: sanitizeString(error.message ?? 'Unknown database error'),
  };
  if (error.code !== undefined) {
    safe.code = String(error.code);
  }
  if (error.severity !== undefined) {
    safe.severity = String(error.severity);
  }
  return safe;
}

/**
 * Create a structured JSON logger with recursive redaction and safe stream output.
 */
export function createLogger({ level = 'info', service = 'trustvault-api', stream } = {}) {
  const normalizedLevel = LEVEL_PRIORITY[level] !== undefined ? level : 'info';
  const minPriority = LEVEL_PRIORITY[normalizedLevel];

  function write(entryLevel, message, meta) {
    if (LEVEL_PRIORITY[entryLevel] > minPriority) {
      return false;
    }
    const record = {
      timestamp: new Date().toISOString(),
      level: entryLevel,
      service,
      message: sanitizeString(message),
    };
    if (meta !== undefined) {
      record.meta = redactValue(meta);
    }
    const line = `${JSON.stringify(record)}\n`;
    if (stream) {
      stream.write(line);
    } else if (entryLevel === 'error' || entryLevel === 'warn') {
      process.stderr.write(line);
    } else {
      process.stdout.write(line);
    }
    return true;
  }

  return Object.freeze({
    level: normalizedLevel,
    error: (message, meta) => write('error', message, meta),
    warn: (message, meta) => write('warn', message, meta),
    info: (message, meta) => write('info', message, meta),
    debug: (message, meta) => write('debug', message, meta),
  });
}
