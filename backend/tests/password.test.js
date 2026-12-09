import test from 'node:test';
import assert from 'node:assert/strict';
import {
  BCRYPT_HASH_PATTERN,
  createPasswordService,
  isValidBcryptHashFormat,
  MAX_BCRYPT_INPUT_BYTES,
  MAX_PASSWORD_LENGTH,
  MIN_BCRYPT_COST,
  MIN_PASSWORD_LENGTH,
} from '../src/services/password.service.js';

const POSTGRES_BCRYPT_CONSTRAINT_REGEX = /^\$2[aby]\$[0-9]{2}\$[./A-Za-z0-9]{53}$/;

test('password service hashes passwords asynchronously with cost >= 12 matching PostgreSQL chk_users_password_bcrypt', async () => {
  const passwordService = createPasswordService({ bcryptCost: 12 });
  const password = 'correct-horse-battery-staple';

  const hashPromise = passwordService.hashPassword(password);
  assert.ok(hashPromise instanceof Promise);
  const hashA = await hashPromise;
  const hashB = await passwordService.hashPassword(password);

  assert.notEqual(hashA, hashB);
  assert.equal(hashA.length, 60);
  assert.match(hashA, POSTGRES_BCRYPT_CONSTRAINT_REGEX);
  assert.match(hashA, BCRYPT_HASH_PATTERN);
  assert.equal(hashA.startsWith('$2b$12$') || hashA.startsWith('$2a$12$') || hashA.startsWith('$2y$12$'), true);
  assert.equal(hashA.includes(password), false);

  assert.equal(await passwordService.verifyPassword(password, hashA), true);
  assert.equal(await passwordService.verifyPassword('wrong-password-12345', hashA), false);
});

test('password service enforces cost factor >= 12 and rejects malformed stored hashes safely', async () => {
  assert.throws(() => createPasswordService({ bcryptCost: 10 }), /bcryptCost/);

  const passwordService = createPasswordService({ bcryptCost: MIN_BCRYPT_COST });
  const lowCostHash = '$2b$10$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1';
  assert.equal(isValidBcryptHashFormat(lowCostHash), false);
  assert.equal(isValidBcryptHashFormat('$scrypt$n=16384$r=8$p=1$abc$def'), false);
  assert.equal(isValidBcryptHashFormat('plaintext'), false);
  assert.equal(isValidBcryptHashFormat(null), false);

  assert.equal(await passwordService.verifyPassword('valid-password-123', lowCostHash), false);
  assert.equal(await passwordService.verifyPassword('valid-password-123', 'not-a-hash'), false);
  assert.equal(await passwordService.verifyPassword('', '$2b$12$abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ1'), false);
});

test('password service preserves whitespace, enforces min/max boundaries, and prevents silent truncation', async () => {
  const passwordService = createPasswordService({ bcryptCost: 12 });

  const paddedPassword = '  spaced-passphrase-12  ';
  const paddedHash = await passwordService.hashPassword(paddedPassword);
  assert.equal(await passwordService.verifyPassword(paddedPassword, paddedHash), true);
  assert.equal(await passwordService.verifyPassword(paddedPassword.trim(), paddedHash), false);

  await assert.rejects(() => passwordService.hashPassword(null), /non-empty string/);
  await assert.rejects(() => passwordService.hashPassword(''), /non-empty string/);
  await assert.rejects(() => passwordService.hashPassword('a'.repeat(MIN_PASSWORD_LENGTH - 1)), /between 12 and 128/);
  await assert.rejects(() => passwordService.hashPassword('a'.repeat(MAX_PASSWORD_LENGTH + 1)), /between 12 and 128/);

  // 72 UTF-8 bytes succeeds cleanly; 73 bytes or multibyte >72 bytes is rejected rather than silently truncated.
  const exact72 = 'a'.repeat(MAX_BCRYPT_INPUT_BYTES);
  const hash72 = await passwordService.hashPassword(exact72);
  assert.equal(await passwordService.verifyPassword(exact72, hash72), true);

  await assert.rejects(() => passwordService.hashPassword('a'.repeat(MAX_BCRYPT_INPUT_BYTES + 1)), /effective bcrypt limit of 72 UTF-8 bytes/);
  await assert.rejects(() => passwordService.hashPassword('é'.repeat(37)), /effective bcrypt limit of 72 UTF-8 bytes/);
  assert.equal(await passwordService.verifyPassword('a'.repeat(MAX_BCRYPT_INPUT_BYTES) + 'extra', hash72), false);
});

test('password service dummy compare hash matches configured bcrypt cost factor dynamically', async () => {
  const service12 = createPasswordService({ bcryptCost: 12 });
  const service13 = createPasswordService({ bcryptCost: 13 });

  assert.equal(service12.getDummyHash().startsWith('$2b$12$'), true);
  assert.equal(service13.getDummyHash().startsWith('$2b$13$'), true);
  assert.equal(isValidBcryptHashFormat(service13.getDummyHash()), true);
  assert.equal(await service13.verifyPassword('any-valid-candidate-12', service13.getDummyHash()), false);
});
