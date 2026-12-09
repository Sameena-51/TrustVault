import test from 'node:test';
import assert from 'node:assert/strict';
import { createLogger, redactValue, sanitizeString } from '../src/utils/logger.js';

function createMemoryStream() {
  const lines = [];
  return {
    lines,
    write(chunk) {
      lines.push(String(chunk));
    },
  };
}

test('redactValue recursively redacts sensitive keys and credentialed URIs', () => {
  const secretToken = 'secret-token-value-123';
  const rawPassword = 'super-secret-password';
  const payload = {
    requestId: 'req-123',
    password: rawPassword,
    passwordHash: 'hash-abc',
    authorization: `Bearer ${secretToken}`,
    cookie: 'tv_sid=abc123',
    'set-cookie': 'tv_sid=abc123; HttpOnly',
    token: secretToken,
    accessToken: secretToken,
    refreshToken: secretToken,
    secret: secretToken,
    clientSecret: secretToken,
    connectionString: `postgres://trustvault_app:${rawPassword}@127.0.0.1:5432/trustvault_db`,
    pgpass: '127.0.0.1:5432:trustvault_db:trustvault_app:pw',
    nested: {
      headers: {
        Authorization: `Bearer ${secretToken}`,
        Cookie: 'session=xyz',
        'x-safe': 'ok',
      },
    },
  };

  const redacted = redactValue(payload);
  const serialized = JSON.stringify(redacted);

  assert.equal(redacted.requestId, 'req-123');
  assert.equal(redacted.nested.headers['x-safe'], 'ok');
  assert.equal(serialized.includes(secretToken), false);
  assert.equal(serialized.includes(rawPassword), false);
  assert.equal(redacted.password, '[REDACTED]');
  assert.equal(redacted.connectionString, '[REDACTED]');
  assert.equal(
    sanitizeString(`Failed connecting postgres://trustvault_app:${rawPassword}@localhost:5432/trustvault_db`),
    'Failed connecting postgres://[REDACTED]@localhost:5432/trustvault_db'
  );
});

test('logger handles circular references cleanly and emits structured JSON respecting log level', () => {
  const stream = createMemoryStream();
  const logger = createLogger({ level: 'info', stream });

  const circular = { safe: 'value', password: 'do-not-print-password' };
  circular.self = circular;

  const debugEmitted = logger.debug('debug skipped', { a: 1 });
  const infoEmitted = logger.info('test event', circular);

  assert.equal(debugEmitted, false);
  assert.equal(infoEmitted, true);
  assert.equal(stream.lines.length, 1);

  const parsed = JSON.parse(stream.lines[0]);
  assert.equal(parsed.level, 'info');
  assert.equal(parsed.service, 'trustvault-api');
  assert.equal(parsed.message, 'test event');
  assert.equal(parsed.meta.safe, 'value');
  assert.equal(parsed.meta.password, '[REDACTED]');
  assert.equal(parsed.meta.self, '[Circular]');
});

test('logger redacts passphrase, privateKey, apiKey, and sessionId case-insensitively in nested objects', () => {
  const stream = createMemoryStream();
  const logger = createLogger({ level: 'info', stream });

  const secretPassphrase = 'fixture-passphrase-never-print';
  const secretPrivateKey = 'fixture-private-key-never-print';
  const secretApiKey = 'fixture-api-key-never-print';
  const secretSessionId = 'fixture-session-id-never-print';

  logger.info('sensitive key coverage check', {
    nested: {
      passphrase: secretPassphrase,
      PASSPHRASE: secretPassphrase,
      privateKey: secretPrivateKey,
      private_key: secretPrivateKey,
      apiKey: secretApiKey,
      'X-API-KEY': secretApiKey,
      sessionId: secretSessionId,
      SESSION_ID: secretSessionId,
      safeField: 'visible-value',
    },
  });

  assert.equal(stream.lines.length, 1);
  const rawLine = stream.lines[0];
  assert.equal(rawLine.includes(secretPassphrase), false);
  assert.equal(rawLine.includes(secretPrivateKey), false);
  assert.equal(rawLine.includes(secretApiKey), false);
  assert.equal(rawLine.includes(secretSessionId), false);

  const parsed = JSON.parse(rawLine);
  assert.equal(parsed.meta.nested.passphrase, '[REDACTED]');
  assert.equal(parsed.meta.nested.PASSPHRASE, '[REDACTED]');
  assert.equal(parsed.meta.nested.privateKey, '[REDACTED]');
  assert.equal(parsed.meta.nested.private_key, '[REDACTED]');
  assert.equal(parsed.meta.nested.apiKey, '[REDACTED]');
  assert.equal(parsed.meta.nested['X-API-KEY'], '[REDACTED]');
  assert.equal(parsed.meta.nested.sessionId, '[REDACTED]');
  assert.equal(parsed.meta.nested.SESSION_ID, '[REDACTED]');
  assert.equal(parsed.meta.nested.safeField, 'visible-value');
});
