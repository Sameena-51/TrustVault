import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { loadConfig, verifyConfig } from '../src/config/env.js';

function createValidEnv(overrides = {}) {
  return {
    NODE_ENV: 'test',
    HOST: '127.0.0.1',
    PORT: '4000',
    FRONTEND_ORIGIN: 'http://localhost:5173',
    LOG_LEVEL: 'info',
    TRUST_PROXY: 'false',
    PGHOST: '127.0.0.1',
    PGPORT: '5432',
    PGDATABASE: 'trustvault_db',
    PGUSER: 'trustvault_app',
    PGPASSWORD: 'fixture-only-non-secret-value',
    DB_SSL: 'false',
    DB_POOL_MAX: '10',
    DB_IDLE_TIMEOUT_MS: '30000',
    DB_CONNECTION_TIMEOUT_MS: '5000',
    DB_STATEMENT_TIMEOUT_MS: '10000',
    ...overrides,
  };
}

test('verifyConfig accepts valid environment and returns deeply frozen config', () => {
  const config = verifyConfig(createValidEnv());

  assert.equal(config.app.nodeEnv, 'test');
  assert.equal(config.app.host, '127.0.0.1');
  assert.equal(config.app.port, 4000);
  assert.equal(config.app.trustProxy, false);
  assert.equal(config.app.jsonBodyLimit, '100kb');
  assert.equal(config.cors.origin, 'http://localhost:5173');
  assert.equal(config.cors.credentials, true);
  assert.equal(config.logging.level, 'info');
  assert.equal(config.db.database, 'trustvault_db');
  assert.equal(config.db.user, 'trustvault_app');
  assert.equal(config.db.ssl, false);
  assert.equal(config.db.max, 10);

  assert.equal(Object.isFrozen(config), true);
  assert.equal(Object.isFrozen(config.app), true);
  assert.equal(Object.isFrozen(config.cors), true);
  assert.equal(Object.isFrozen(config.db), true);
  assert.throws(() => {
    config.db.user = 'postgres';
  }, TypeError);
});

test('verifyConfig rejects missing mandatory variables without exposing secrets', () => {
  const env = createValidEnv();
  delete env.PGHOST;
  assert.throws(() => verifyConfig(env), /missing or empty required environment variable "PGHOST"/);

  const missingPassword = createValidEnv({ PGPASSWORD: '   ' });
  assert.throws(() => verifyConfig(missingPassword), /missing or empty required environment variable "PGPASSWORD"/);
});

test('verifyConfig rejects invalid application port and database port', () => {
  assert.throws(() => verifyConfig(createValidEnv({ PORT: '0' })), /"PORT"/);
  assert.throws(() => verifyConfig(createValidEnv({ PORT: '70000' })), /"PORT"/);
  assert.throws(() => verifyConfig(createValidEnv({ PORT: '4000abc' })), /"PORT"/);
  assert.throws(() => verifyConfig(createValidEnv({ PGPORT: '99999' })), /"PGPORT"/);
  assert.throws(() => verifyConfig(createValidEnv({ PGPORT: '-1' })), /"PGPORT"/);
});

test('verifyConfig rejects invalid NODE_ENV and LOG_LEVEL', () => {
  assert.throws(() => verifyConfig(createValidEnv({ NODE_ENV: 'staging' })), /"NODE_ENV"/);
  assert.throws(() => verifyConfig(createValidEnv({ LOG_LEVEL: 'verbose' })), /"LOG_LEVEL"/);
});

test('verifyConfig validates FRONTEND_ORIGIN and rejects wildcards for credentialed CORS', () => {
  assert.throws(() => verifyConfig(createValidEnv({ FRONTEND_ORIGIN: '*' })), /wildcards/);
  assert.throws(() => verifyConfig(createValidEnv({ FRONTEND_ORIGIN: 'https://*.example.com' })), /wildcards/);
  assert.throws(() => verifyConfig(createValidEnv({ FRONTEND_ORIGIN: 'http://localhost:5173/' })), /exact origin/);
  assert.throws(() => verifyConfig(createValidEnv({ FRONTEND_ORIGIN: 'ftp://localhost:5173' })), /http: or https:/);
  assert.throws(() => verifyConfig(createValidEnv({ FRONTEND_ORIGIN: 'not-a-url' })), /valid HTTP or HTTPS origin/);
});

test('verifyConfig enforces strict boolean and timeout/pool bounds and rejects blanket TRUST_PROXY=true', () => {
  assert.throws(() => verifyConfig(createValidEnv({ DB_SSL: '1' })), /"DB_SSL"/);
  assert.throws(() => verifyConfig(createValidEnv({ TRUST_PROXY: 'true' })), /"TRUST_PROXY"/);
  assert.throws(() => verifyConfig(createValidEnv({ DB_POOL_MAX: '0' })), /"DB_POOL_MAX"/);
  assert.throws(() => verifyConfig(createValidEnv({ DB_POOL_MAX: '500' })), /"DB_POOL_MAX"/);
  assert.throws(() => verifyConfig(createValidEnv({ DB_IDLE_TIMEOUT_MS: '100' })), /"DB_IDLE_TIMEOUT_MS"/);
  assert.throws(() => verifyConfig(createValidEnv({ DB_CONNECTION_TIMEOUT_MS: '10' })), /"DB_CONNECTION_TIMEOUT_MS"/);
  assert.throws(() => verifyConfig(createValidEnv({ DB_STATEMENT_TIMEOUT_MS: '50' })), /"DB_STATEMENT_TIMEOUT_MS"/);

  const hopConfig = verifyConfig(createValidEnv({ TRUST_PROXY: '1', DB_SSL: 'true' }));
  assert.equal(hopConfig.app.trustProxy, 1);
  assert.deepEqual(hopConfig.db.ssl, { rejectUnauthorized: true });
});

test('verifyConfig enforces trustvault_db and trustvault_app and rejects privileged identities', () => {
  assert.throws(() => verifyConfig(createValidEnv({ PGDATABASE: 'postgres' })), /"PGDATABASE" must be "trustvault_db"/);
  assert.throws(() => verifyConfig(createValidEnv({ PGUSER: 'postgres' })), /privileged or administrative/);
  assert.throws(() => verifyConfig(createValidEnv({ PGUSER: 'trustvault_audit_owner' })), /privileged or administrative/);
  assert.throws(() => verifyConfig(createValidEnv({ PGUSER: 'other_user' })), /"PGUSER" must be "trustvault_app"/);
});

test('loadConfig uses isolated missing env file safely without leaking password values in errors', () => {
  const missingEnvFile = path.join(os.tmpdir(), `trustvault-nonexistent-${Date.now()}.env`);
  const secretSentinel = 'do-not-leak-secret-xyz';
  assert.equal(fs.existsSync(missingEnvFile), false);

  assert.throws(
    () =>
      loadConfig({
        envFilePath: missingEnvFile,
        env: createValidEnv({ PGUSER: 'postgres', PGPASSWORD: secretSentinel }),
      }),
    (err) => !err.message.includes(secretSentinel)
  );
});

test('loadConfig loads temporary env file via Node native loadEnvFile when present', () => {
  const validFixture = createValidEnv();
  const keys = Object.keys(validFixture);
  const previousValues = new Map(keys.map((k) => [k, process.env[k]]));
  const tempEnvPath = path.join(os.tmpdir(), `trustvault-native-loadenv-${Date.now()}.env`);

  try {
    for (const k of keys) {
      delete process.env[k];
    }
    const content = Object.entries(validFixture)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n');
    fs.writeFileSync(tempEnvPath, content, 'utf8');

    const loaded = loadConfig({ envFilePath: tempEnvPath });
    assert.equal(loaded.db.database, 'trustvault_db');
    assert.equal(loaded.db.user, 'trustvault_app');
    assert.equal(loaded.app.port, 4000);
  } finally {
    fs.rmSync(tempEnvPath, { force: true });
    for (const k of keys) {
      const prev = previousValues.get(k);
      if (prev === undefined) {
        delete process.env[k];
      } else {
        process.env[k] = prev;
      }
    }
  }
});

test('verifyConfig validates auth, session cookie, bcrypt cost, and CSRF configuration safely', () => {
  const devDefaults = verifyConfig(createValidEnv({ NODE_ENV: 'development' }));
  assert.equal(devDefaults.auth.cookieName, 'tv_sid');
  assert.equal(devDefaults.auth.sessionTtlMs, 86400000);
  assert.equal(devDefaults.auth.cookieOptions.httpOnly, true);
  assert.equal(devDefaults.auth.cookieOptions.secure, false);
  assert.equal(devDefaults.auth.cookieOptions.sameSite, 'lax');
  assert.equal(devDefaults.auth.cookieOptions.path, '/');
  assert.equal(devDefaults.auth.bcryptCost, 12);
  assert.equal(devDefaults.csrf.headerName, 'x-csrf-protection');
  assert.equal(Object.isFrozen(devDefaults.auth.cookieOptions), true);

  const prodDefaults = verifyConfig(createValidEnv({ NODE_ENV: 'production' }));
  assert.equal(prodDefaults.auth.cookieOptions.secure, true);

  assert.throws(
    () => verifyConfig(createValidEnv({ NODE_ENV: 'production', COOKIE_SECURE: 'false' })),
    /"COOKIE_SECURE" must be true in production/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ NODE_ENV: 'development', COOKIE_SAME_SITE: 'none', COOKIE_SECURE: 'false' })),
    /"COOKIE_SECURE" must be true when "COOKIE_SAME_SITE" is "none"/
  );
  assert.throws(() => verifyConfig(createValidEnv({ BCRYPT_COST: '11' })), /"BCRYPT_COST"/);
  assert.throws(() => verifyConfig(createValidEnv({ BCRYPT_COST: '20' })), /"BCRYPT_COST"/);
  assert.throws(() => verifyConfig(createValidEnv({ SESSION_TTL_MS: '1000' })), /"SESSION_TTL_MS"/);
  assert.throws(() => verifyConfig(createValidEnv({ COOKIE_SAME_SITE: 'invalid' })), /"COOKIE_SAME_SITE"/);
  assert.throws(() => verifyConfig(createValidEnv({ SESSION_COOKIE_NAME: 'bad;name' })), /"SESSION_COOKIE_NAME"/);
  assert.throws(() => verifyConfig(createValidEnv({ COOKIE_PATH: 'no-leading-slash' })), /"COOKIE_PATH"/);
  assert.throws(() => verifyConfig(createValidEnv({ CSRF_HEADER_NAME: 'authorization' })), /"CSRF_HEADER_NAME"/);

  assert.equal(devDefaults.auth.rateLimit.windowMs, 900000);
  assert.equal(devDefaults.auth.rateLimit.loginIpMax, 20);
  assert.equal(devDefaults.auth.rateLimit.loginEmailMax, 10);
  assert.equal(devDefaults.auth.rateLimit.registerIpMax, 10);
  assert.equal(devDefaults.auth.rateLimit.maxEntries, 10000);
  assert.equal(Object.isFrozen(devDefaults.auth.rateLimit), true);

  assert.throws(() => verifyConfig(createValidEnv({ AUTH_RATE_LIMIT_WINDOW_MS: '500' })), /"AUTH_RATE_LIMIT_WINDOW_MS"/);
  assert.throws(() => verifyConfig(createValidEnv({ AUTH_LOGIN_IP_MAX: '0' })), /"AUTH_LOGIN_IP_MAX"/);
  assert.throws(() => verifyConfig(createValidEnv({ AUTH_LOGIN_EMAIL_MAX: '2000' })), /"AUTH_LOGIN_EMAIL_MAX"/);
  assert.throws(() => verifyConfig(createValidEnv({ AUTH_REGISTER_IP_MAX: '0' })), /"AUTH_REGISTER_IP_MAX"/);
  assert.throws(() => verifyConfig(createValidEnv({ AUTH_RATE_LIMIT_MAX_ENTRIES: '10' })), /"AUTH_RATE_LIMIT_MAX_ENTRIES"/);
});

test('verifyConfig validates private storage directory, max document size, and upload rate-limit defaults', () => {
  const defaults = verifyConfig(createValidEnv());
  const expectedDefaultDir = path.resolve(process.cwd(), 'storage', 'private');

  assert.equal(
    defaults.storage.privateDir.toLowerCase(),
    (fs.realpathSync.native?.(expectedDefaultDir) ?? expectedDefaultDir).toLowerCase()
  );
  assert.equal(defaults.storage.maxDocumentSizeBytes, 10 * 1024 * 1024);
  assert.equal(defaults.upload.rateLimit.windowMs, 900000);
  assert.equal(defaults.upload.rateLimit.maxRequests, 30);
  assert.equal(defaults.upload.rateLimit.maxEntries, 10000);
  assert.equal(Object.isFrozen(defaults.storage), true);
  assert.equal(Object.isFrozen(defaults.upload), true);
  assert.equal(Object.isFrozen(defaults.upload.rateLimit), true);

  const customDir = path.join(os.tmpdir(), `trustvault-cfg-storage-${Date.now()}`);
  const custom = verifyConfig(
    createValidEnv({
      PRIVATE_STORAGE_DIR: customDir,
      MAX_DOCUMENT_SIZE_BYTES: '5242880',
      UPLOAD_RATE_LIMIT_WINDOW_MS: '60000',
      UPLOAD_RATE_LIMIT_MAX: '12',
      UPLOAD_RATE_LIMIT_MAX_ENTRIES: '500',
    })
  );
  assert.equal(custom.storage.maxDocumentSizeBytes, 5242880);
  assert.equal(custom.upload.rateLimit.windowMs, 60000);
  assert.equal(custom.upload.rateLimit.maxRequests, 12);
  assert.equal(custom.upload.rateLimit.maxEntries, 500);
  assert.equal(
    custom.storage.privateDir.toLowerCase().includes('trustvault-cfg-storage-'),
    true
  );

  // L2-A: Valid clean relative path resolves strictly inside backend root.
  const relativeCustom = verifyConfig(
    createValidEnv({ PRIVATE_STORAGE_DIR: 'storage/custom-private' })
  );
  const expectedRelative = path.resolve(process.cwd(), 'storage', 'custom-private');
  assert.equal(
    relativeCustom.storage.privateDir.toLowerCase(),
    expectedRelative.toLowerCase()
  );

  // M1/L1: Valid existing local absolute directory (and canonical drive path) remains accepted.
  const existingLocalDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-valid-local-'));
  try {
    const localCfg = verifyConfig(createValidEnv({ PRIVATE_STORAGE_DIR: existingLocalDir }));
    const canonicalLocal = fs.realpathSync.native?.(existingLocalDir) ?? fs.realpathSync(existingLocalDir);
    assert.equal(localCfg.storage.privateDir.toLowerCase(), canonicalLocal.toLowerCase());
  } finally {
    fs.rmSync(existingLocalDir, { recursive: true, force: true });
  }

  if (process.platform === 'win32') {
    const winAbsBackslash = verifyConfig(
      createValidEnv({ PRIVATE_STORAGE_DIR: 'C:\\private-vault-test' })
    );
    assert.equal(winAbsBackslash.storage.privateDir.toLowerCase(), 'c:\\private-vault-test');

    const winAbsSlash = verifyConfig(
      createValidEnv({ PRIVATE_STORAGE_DIR: 'D:/private-vault-test' })
    );
    assert.equal(winAbsSlash.storage.privateDir.toLowerCase(), 'd:\\private-vault-test');
  }

  // L2-C: Exact MAX_DOCUMENT_SIZE_BYTES inclusive/exclusive bounds (1024..104857600).
  assert.equal(
    verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '1024' })).storage.maxDocumentSizeBytes,
    1024
  );
  assert.equal(
    verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '104857600' })).storage
      .maxDocumentSizeBytes,
    104857600
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '1023' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '104857601' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );

  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '0' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '512' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '10mb' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ MAX_DOCUMENT_SIZE_BYTES: '209715200' })),
    /"MAX_DOCUMENT_SIZE_BYTES"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ UPLOAD_RATE_LIMIT_WINDOW_MS: '500' })),
    /"UPLOAD_RATE_LIMIT_WINDOW_MS"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ UPLOAD_RATE_LIMIT_MAX: '0' })),
    /"UPLOAD_RATE_LIMIT_MAX"/
  );
  assert.throws(
    () => verifyConfig(createValidEnv({ UPLOAD_RATE_LIMIT_MAX_ENTRIES: '10' })),
    /"UPLOAD_RATE_LIMIT_MAX_ENTRIES"/
  );
});

test('verifyConfig rejects path traversal, UNC/device/drive-relative paths, source overlap, web roots, and non-directory paths', () => {
  const backendRoot = path.resolve(process.cwd());
  const repoRoot = path.resolve(backendRoot, '..');
  const fsRoot = path.parse(backendRoot).root;

  const rejectedPaths = [
    '',
    '   ',
    123,
    'storage/private\u0000',
    '../private',
    'storage/../../outside',
    '..\\frontend\\uploads',
    '\\\\server\\share\\private',
    '//server/share/private',
    '\\\\localhost\\e$\\trustvault\\backend\\src',
    '\\\\?\\E:\\private',
    '\\\\.\\C:\\private',
    'E:private',
    'C:uploads',
    'E:',
    'C:',
    '.',
    backendRoot,
    repoRoot,
    fsRoot,
    'src',
    'src/uploads',
    'tests',
    'node_modules/uploads',
    'public',
    'storage/public',
    'storage/dist',
    path.join(os.tmpdir(), 'wwwroot', 'uploads'),
    path.join(repoRoot, 'frontend'),
    path.join(repoRoot, 'public'),
    path.join(backendRoot, 'package.json'),
  ];

  if (process.platform === 'win32') {
    rejectedPaths.push(
      path.join(backendRoot, 'SRC').toUpperCase(),
      path.join(backendRoot, 'TESTS').toUpperCase(),
      path.join(repoRoot, 'FRONTEND', 'uploads')
    );
  }

  for (const unsafePath of rejectedPaths) {
    assert.throws(
      () => verifyConfig(createValidEnv({ PRIVATE_STORAGE_DIR: unsafePath })),
      /Configuration error: "PRIVATE_STORAGE_DIR"/,
      `Expected PRIVATE_STORAGE_DIR="${unsafePath}" to be rejected`
    );
  }

  // Verify symlink/junction canonicalization blocks aliasing into forbidden backend source trees.
  const aliasParent = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-alias-'));
  const aliasPath = path.join(aliasParent, 'private-link');
  try {
    const linkType = process.platform === 'win32' ? 'junction' : 'dir';
    fs.symlinkSync(path.join(backendRoot, 'src'), aliasPath, linkType);
    assert.throws(
      () => verifyConfig(createValidEnv({ PRIVATE_STORAGE_DIR: aliasPath })),
      /Configuration error: "PRIVATE_STORAGE_DIR"/
    );
  } finally {
    fs.rmSync(aliasParent, { recursive: true, force: true });
  }
});

test('verifyConfig validates STORAGE_DRIVER=local default and fail-closed S3 settings without leaking secrets', () => {
  const localCfg = verifyConfig(createValidEnv());
  assert.equal(localCfg.storage.driver, 'local');
  assert.equal(localCfg.storage.s3, null);

  assert.throws(
    () => verifyConfig(createValidEnv({ STORAGE_DRIVER: 'gcs' })),
    /Configuration error: "STORAGE_DRIVER"/
  );

  const s3Secret = 'b2-super-secret-application-key-sentinel';
  const s3Cfg = verifyConfig(
    createValidEnv({
      NODE_ENV: 'production',
      COOKIE_SAME_SITE: 'none',
      COOKIE_SECURE: 'true',
      STORAGE_DRIVER: 's3',
      STORAGE_S3_ENDPOINT: 'https://s3.us-west-004.backblazeb2.com',
      STORAGE_S3_REGION: 'us-west-004',
      STORAGE_S3_BUCKET: 'trustvault-private-docs',
      STORAGE_S3_ACCESS_KEY_ID: '004fixturekeyid',
      STORAGE_S3_SECRET_ACCESS_KEY: s3Secret,
      STORAGE_S3_KEY_PREFIX: 'prod/documents',
      STORAGE_S3_FORCE_PATH_STYLE: 'true',
    })
  );

  assert.equal(s3Cfg.storage.driver, 's3');
  assert.equal(Object.isFrozen(s3Cfg.storage.s3), true);
  assert.equal(s3Cfg.storage.s3.endpoint, 'https://s3.us-west-004.backblazeb2.com');
  assert.equal(s3Cfg.storage.s3.region, 'us-west-004');
  assert.equal(s3Cfg.storage.s3.bucket, 'trustvault-private-docs');
  assert.equal(s3Cfg.storage.s3.keyPrefix, 'prod/documents');
  assert.equal(s3Cfg.storage.s3.forcePathStyle, true);

  // Empty prefix is normalized cleanly to empty string.
  const emptyPrefixCfg = verifyConfig(
    createValidEnv({
      STORAGE_DRIVER: 's3',
      STORAGE_S3_ENDPOINT: 'https://s3.us-west-004.backblazeb2.com',
      STORAGE_S3_REGION: 'us-west-004',
      STORAGE_S3_BUCKET: 'trustvault-private-docs',
      STORAGE_S3_ACCESS_KEY_ID: '004fixturekeyid',
      STORAGE_S3_SECRET_ACCESS_KEY: s3Secret,
      STORAGE_S3_KEY_PREFIX: '',
    })
  );
  assert.equal(emptyPrefixCfg.storage.s3.keyPrefix, '');

  // Production must reject non-TLS HTTP S3 endpoints.
  assert.throws(
    () =>
      verifyConfig(
        createValidEnv({
          NODE_ENV: 'production',
          STORAGE_DRIVER: 's3',
          STORAGE_S3_ENDPOINT: 'http://s3.us-west-004.backblazeb2.com',
          STORAGE_S3_REGION: 'us-west-004',
          STORAGE_S3_BUCKET: 'trustvault-private-docs',
          STORAGE_S3_ACCESS_KEY_ID: '004fixturekeyid',
          STORAGE_S3_SECRET_ACCESS_KEY: s3Secret,
        })
      ),
    /"STORAGE_S3_ENDPOINT" must use https: in production/
  );

  // Reject traversal prefixes, credentialed endpoints, and missing S3 secrets without echoing secrets.
  assert.throws(
    () =>
      verifyConfig(
        createValidEnv({
          STORAGE_DRIVER: 's3',
          STORAGE_S3_ENDPOINT: 'https://s3.us-west-004.backblazeb2.com',
          STORAGE_S3_REGION: 'us-west-004',
          STORAGE_S3_BUCKET: 'trustvault-private-docs',
          STORAGE_S3_ACCESS_KEY_ID: '004fixturekeyid',
          STORAGE_S3_SECRET_ACCESS_KEY: s3Secret,
          STORAGE_S3_KEY_PREFIX: '../escape',
        })
      ),
    /"STORAGE_S3_KEY_PREFIX"/
  );

  assert.throws(
    () =>
      verifyConfig(
        createValidEnv({
          STORAGE_DRIVER: 's3',
          STORAGE_S3_ENDPOINT: 'https://s3.us-west-004.backblazeb2.com',
          STORAGE_S3_REGION: 'us-west-004',
          STORAGE_S3_BUCKET: 'trustvault-private-docs',
          STORAGE_S3_ACCESS_KEY_ID: '004fixturekeyid',
          STORAGE_S3_SECRET_ACCESS_KEY: '   ',
        })
      ),
    /"STORAGE_S3_SECRET_ACCESS_KEY"/
  );
});
