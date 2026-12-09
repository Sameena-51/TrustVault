import { utf8ByteLength } from './formatters.js';

export const MAX_FULL_NAME_LENGTH = 120;
export const MAX_EMAIL_LENGTH = 254;
export const MIN_PASSWORD_LENGTH = 12;
export const MAX_PASSWORD_LENGTH = 128;
export const MAX_BCRYPT_BYTES = 72;
export const MAX_DOCUMENT_TITLE_LENGTH = 255;
export const MAX_DOCUMENT_DESCRIPTION_LENGTH = 2000;
export const DEFAULT_MAX_UPLOAD_BYTES = Number(
  import.meta.env?.VITE_MAX_DOCUMENT_SIZE_BYTES || 10 * 1024 * 1024
);

const EMAIL_PATTERN = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const ALLOWED_MIME_TYPES = new Set([
  'application/pdf',
  'image/png',
  'image/jpeg',
  'text/plain',
]);
const ALLOWED_EXTENSIONS = ['.pdf', '.png', '.jpg', '.jpeg', '.txt'];

export function validateFullName(rawName) {
  if (typeof rawName !== 'string' || rawName.trim().length === 0) {
    return 'Full name is required.';
  }
  if (Array.from(rawName.trim()).length > MAX_FULL_NAME_LENGTH) {
    return `Full name must not exceed ${MAX_FULL_NAME_LENGTH} characters.`;
  }
  return '';
}

export function validateEmail(rawEmail) {
  if (typeof rawEmail !== 'string' || rawEmail.trim().length === 0) {
    return 'Email address is required.';
  }
  const normalized = rawEmail.trim().toLowerCase();
  if (normalized.length > MAX_EMAIL_LENGTH || !EMAIL_PATTERN.test(normalized)) {
    return 'Enter a valid email address.';
  }
  return '';
}

export function validatePasswordForSignup(password) {
  if (typeof password !== 'string' || password.length === 0) {
    return 'Password is required.';
  }
  const chars = Array.from(password).length;
  if (chars < MIN_PASSWORD_LENGTH || chars > MAX_PASSWORD_LENGTH) {
    return `Password must be ${MIN_PASSWORD_LENGTH}–${MAX_PASSWORD_LENGTH} characters.`;
  }
  if (utf8ByteLength(password) > MAX_BCRYPT_BYTES) {
    return `Password must not exceed ${MAX_BCRYPT_BYTES} UTF-8 bytes.`;
  }
  return '';
}

export function validateDocumentTitle(rawTitle) {
  if (typeof rawTitle !== 'string' || rawTitle.trim().length === 0) {
    return 'Document title is required.';
  }
  if (Array.from(rawTitle.trim()).length > MAX_DOCUMENT_TITLE_LENGTH) {
    return `Title must not exceed ${MAX_DOCUMENT_TITLE_LENGTH} characters.`;
  }
  return '';
}

export function validateDocumentDescription(rawDescription) {
  if (!rawDescription) {
    return '';
  }
  if (Array.from(rawDescription).length > MAX_DOCUMENT_DESCRIPTION_LENGTH) {
    return `Description must not exceed ${MAX_DOCUMENT_DESCRIPTION_LENGTH} characters.`;
  }
  return '';
}

/**
 * Advisory client-side pre-check matching backend allowed formats and size cap.
 * Backend magic-byte, MIME/extension, UTF-8, and quota verification remains authoritative.
 */
export function validateUploadFile(file, maxBytes = DEFAULT_MAX_UPLOAD_BYTES) {
  if (!file) {
    return 'Please choose a file to upload.';
  }
  if (file.size <= 0) {
    return 'Uploaded files cannot be empty.';
  }
  if (file.size > maxBytes) {
    return `File exceeds the maximum allowed size (${Math.round(maxBytes / (1024 * 1024))} MB).`;
  }
  const lowerName = (file.name || '').toLowerCase();
  const hasAllowedExt = ALLOWED_EXTENSIONS.some((ext) => lowerName.endsWith(ext));
  const normalizedMime = (file.type || '').split(';')[0].trim().toLowerCase();
  const mimeOk = normalizedMime === '' || ALLOWED_MIME_TYPES.has(normalizedMime);
  if (!hasAllowedExt || !mimeOk) {
    return 'Only PDF, PNG, JPEG, or UTF-8 plain-text (.txt) files are supported.';
  }
  return '';
}

export function validatePermissionPair(canView, canDownload) {
  if (!canView && !canDownload) {
    return 'Enable at least View or Download access.';
  }
  return '';
}
