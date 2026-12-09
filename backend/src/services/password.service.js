import bcrypt from 'bcryptjs';
import { AppError } from '../utils/appError.js';

/**
 * Password service enforcing 12..128 characters AND the effective 72 UTF-8 byte ceiling imposed
 * by bcryptjs (rejecting >72 UTF-8 bytes explicitly rather than silently truncating trailing bytes).
 */
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;
export const MAX_BCRYPT_INPUT_BYTES = 72;
export const MIN_BCRYPT_COST = 12;
export const BCRYPT_HASH_PATTERN = /^\$2[aby]\$([0-9]{2})\$[./A-Za-z0-9]{53}$/;
const DUMMY_BCRYPT_SALT_AND_BODY = 'CwTycUXWue0Thq9StjUM0uJ8w5mB1Q2xY9fC0sM8nL3pK7rP5dT6S';

/**
 * Extract the numeric bcrypt cost factor if hash matches the PostgreSQL chk_users_password_bcrypt constraint.
 */
export function isValidBcryptHashFormat(storedHash) {
  if (typeof storedHash !== 'string') {
    return false;
  }
  const match = BCRYPT_HASH_PATTERN.exec(storedHash);
  if (!match) {
    return false;
  }
  const cost = Number.parseInt(match[1], 10);
  return Number.isSafeInteger(cost) && cost >= MIN_BCRYPT_COST;
}

/**
 * Validate a candidate password without trimming or silently truncating.
 * Enforces the 12..128 character range and bcrypt's effective 72 UTF-8 byte limit.
 */
export function validatePasswordInput(password) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new AppError('Password must be a non-empty string.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  const charLength = Array.from(password).length;
  if (charLength < MIN_PASSWORD_LENGTH || charLength > MAX_PASSWORD_LENGTH) {
    throw new AppError(
      `Password must be between ${MIN_PASSWORD_LENGTH} and ${MAX_PASSWORD_LENGTH} characters (max ${MAX_BCRYPT_INPUT_BYTES} UTF-8 bytes).`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }

  const byteLength = Buffer.byteLength(password, 'utf8');
  if (byteLength > MAX_BCRYPT_INPUT_BYTES || bcrypt.truncates(password)) {
    throw new AppError(
      `Password must not exceed the effective bcrypt limit of ${MAX_BCRYPT_INPUT_BYTES} UTF-8 bytes.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }

  return password;
}

/**
 * Create the asynchronous bcryptjs password hashing and verification service.
 */
export function createPasswordService({ bcryptCost = MIN_BCRYPT_COST } = {}) {
  if (!Number.isSafeInteger(bcryptCost) || bcryptCost < MIN_BCRYPT_COST || bcryptCost > 15) {
    throw new Error(`Password service configuration error: bcryptCost must be between ${MIN_BCRYPT_COST} and 15.`);
  }

  async function hashPassword(rawPassword) {
    const validatedPassword = validatePasswordInput(rawPassword);
    const derivedHash = await bcrypt.hash(validatedPassword, bcryptCost);
    if (!isValidBcryptHashFormat(derivedHash)) {
      throw new AppError('Unable to process password safely.', {
        statusCode: 500,
        code: 'INTERNAL_ERROR',
        isOperational: false,
      });
    }
    return derivedHash;
  }

  async function verifyPassword(rawPassword, storedHash) {
    if (typeof rawPassword !== 'string' || rawPassword.length === 0) {
      return false;
    }
    if (!isValidBcryptHashFormat(storedHash)) {
      return false;
    }
    if (Buffer.byteLength(rawPassword, 'utf8') > MAX_BCRYPT_INPUT_BYTES || bcrypt.truncates(rawPassword)) {
      return false;
    }
    try {
      return await bcrypt.compare(rawPassword, storedHash);
    } catch {
      return false;
    }
  }

  const dummyCompareHash = `$2b$${String(bcryptCost).padStart(2, '0')}$${DUMMY_BCRYPT_SALT_AND_BODY}`;

  function getDummyHash() {
    return dummyCompareHash;
  }

  return Object.freeze({
    bcryptCost,
    hashPassword,
    verifyPassword,
    getDummyHash,
    isValidBcryptHashFormat,
    validatePasswordInput,
  });
}
