import path from 'node:path';
import { AppError } from './appError.js';

export const MAX_DOCUMENT_TITLE_LENGTH = 255;
export const MAX_ORIGINAL_FILENAME_LENGTH = 255;
export const MAX_MIME_TYPE_LENGTH = 127;
export const MAX_DOCUMENT_DESCRIPTION_LENGTH = 2000;

const C0_C1_CONTROL_PATTERN = /[\u0000-\u001F\u007F-\u009F]/;
const UNICODE_BIDI_CONTROL_PATTERN = /[\u200E\u200F\u202A-\u202E\u2066-\u2069]/;
const WINDOWS_UNSAFE_FILENAME_CHARS_PATTERN = /[<>:"|?*]/;
const WINDOWS_RESERVED_DEVICE_NAME_PATTERN = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])$/i;
const RESERVED_CLIENT_METADATA_FIELDS = Object.freeze([
  'storageKey',
  'storage_key',
  'storagePath',
  'storage_path',
  'filePath',
  'file_path',
  'ownerId',
  'owner_id',
  'visibility',
]);

export const ALLOWED_DOCUMENT_TYPES = Object.freeze({
  pdf: Object.freeze({
    kind: 'pdf',
    mimeType: 'application/pdf',
    canonicalExtension: '.pdf',
    allowedExtensions: Object.freeze(['.pdf']),
  }),
  png: Object.freeze({
    kind: 'png',
    mimeType: 'image/png',
    canonicalExtension: '.png',
    allowedExtensions: Object.freeze(['.png']),
  }),
  jpeg: Object.freeze({
    kind: 'jpeg',
    mimeType: 'image/jpeg',
    canonicalExtension: '.jpg',
    allowedExtensions: Object.freeze(['.jpg', '.jpeg']),
  }),
  text: Object.freeze({
    kind: 'text',
    mimeType: 'text/plain',
    canonicalExtension: '.txt',
    allowedExtensions: Object.freeze(['.txt']),
  }),
});

const MIME_TO_TYPE = new Map(
  Object.values(ALLOWED_DOCUMENT_TYPES).map((entry) => [entry.mimeType, entry])
);

const EXTENSION_TO_TYPE = new Map();
for (const entry of Object.values(ALLOWED_DOCUMENT_TYPES)) {
  for (const ext of entry.allowedExtensions) {
    EXTENSION_TO_TYPE.set(ext, entry);
  }
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_IHDR = Buffer.from('IHDR', 'ascii');
const PDF_MAGIC = Buffer.from('%PDF-', 'ascii');
const PDF_EOF = Buffer.from('%%EOF', 'ascii');
const UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

const DISALLOWED_ACTIVE_TEXT_PREFIX_PATTERN =
  /^(?:<!doctype\s+html\b|<html\b|<head\b|<body\b|<script\b|<svg\b|<iframe\b|<\?xml\b)/i;

function hasForbiddenControlChars(value, { allowWhitespaceControls = false } = {}) {
  if (UNICODE_BIDI_CONTROL_PATTERN.test(value)) {
    return true;
  }
  if (!allowWhitespaceControls) {
    return C0_C1_CONTROL_PATTERN.test(value);
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    const isAllowedControl = code === 0x09 || code === 0x0a || code === 0x0d;
    const isUnsafeControl =
      (code >= 0x00 && code <= 0x1f && !isAllowedControl) ||
      (code >= 0x7f && code <= 0x9f);
    if (isUnsafeControl) {
      return true;
    }
  }
  return false;
}

/**
 * Normalize an HTTP declared MIME type by trimming and dropping parameters such as charset.
 */
export function normalizeDeclaredMimeType(rawMimeType) {
  if (typeof rawMimeType !== 'string') {
    return '';
  }
  const base = rawMimeType.split(';')[0].trim().toLowerCase();
  if (base.length === 0 || base.length > MAX_MIME_TYPE_LENGTH || !base.includes('/')) {
    return '';
  }
  return base;
}

/**
 * Sanitize and strictly validate a client-supplied original filename without deriving any disk path from it.
 * Rejects path traversal segments, control characters, Unicode bidi overrides, and oversized names.
 */
export function sanitizeOriginalFilename(rawFilename) {
  if (typeof rawFilename !== 'string') {
    throw new AppError('Original filename must be a non-empty string.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (hasForbiddenControlChars(rawFilename)) {
    throw new AppError('Original filename contains prohibited control or bidirectional characters.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  const trimmed = rawFilename.trim();
  if (trimmed.length === 0) {
    throw new AppError('Original filename must not be empty.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  if (trimmed.endsWith('/') || trimmed.endsWith('\\')) {
    throw new AppError('Original filename is invalid.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  const segments = trimmed.split(/[\\/]+/);
  if (segments.some((segment) => segment === '..')) {
    throw new AppError('Original filename must not contain path traversal segments.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  const basename = path.win32.basename(path.posix.basename(trimmed)).trim();
  if (
    basename.length === 0 ||
    basename === '.' ||
    basename === '..' ||
    basename.includes('..') ||
    WINDOWS_UNSAFE_FILENAME_CHARS_PATTERN.test(basename)
  ) {
    throw new AppError('Original filename contains unsafe path or filename characters.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  const firstDotIndex = basename.indexOf('.');
  const deviceStem = (firstDotIndex === -1 ? basename : basename.slice(0, firstDotIndex)).trim();
  if (WINDOWS_RESERVED_DEVICE_NAME_PATTERN.test(deviceStem)) {
    throw new AppError('Original filename uses a reserved device name.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  if (Array.from(basename).length > MAX_ORIGINAL_FILENAME_LENGTH) {
    throw new AppError(
      `Original filename must not exceed ${MAX_ORIGINAL_FILENAME_LENGTH} characters.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }

  const ext = path.extname(basename).toLowerCase();
  if (!ext || basename === ext) {
    throw new AppError('Original filename must include a supported file extension.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  return basename;
}

/**
 * Validate document metadata (title and optional description) and reject client-supplied internal fields.
 */
export function validateDocumentMetadata(rawMetadata) {
  if (!rawMetadata || typeof rawMetadata !== 'object' || Array.isArray(rawMetadata)) {
    throw new AppError('Document metadata must be provided as key/value fields.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }

  for (const forbiddenField of RESERVED_CLIENT_METADATA_FIELDS) {
    if (Object.hasOwn(rawMetadata, forbiddenField) && rawMetadata[forbiddenField] !== undefined) {
      throw new AppError(`Field "${forbiddenField}" cannot be supplied by client requests.`, {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
  }

  if (typeof rawMetadata.title !== 'string') {
    throw new AppError('Document title must be a non-empty string.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (hasForbiddenControlChars(rawMetadata.title)) {
    throw new AppError('Document title contains prohibited control characters.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  const title = rawMetadata.title.trim();
  const titleCharCount = Array.from(title).length;
  if (titleCharCount === 0 || titleCharCount > MAX_DOCUMENT_TITLE_LENGTH) {
    throw new AppError(
      `Document title must be between 1 and ${MAX_DOCUMENT_TITLE_LENGTH} characters.`,
      {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      }
    );
  }

  let description = '';
  if (rawMetadata.description !== undefined && rawMetadata.description !== null) {
    if (typeof rawMetadata.description !== 'string') {
      throw new AppError('Document description must be a string.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (hasForbiddenControlChars(rawMetadata.description, { allowWhitespaceControls: true })) {
      throw new AppError('Document description contains prohibited control characters.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    const trimmedDescription = rawMetadata.description.trim();
    if (Array.from(trimmedDescription).length > MAX_DOCUMENT_DESCRIPTION_LENGTH) {
      throw new AppError(
        `Document description must not exceed ${MAX_DOCUMENT_DESCRIPTION_LENGTH} characters.`,
        {
          statusCode: 400,
          code: 'VALIDATION_ERROR',
        }
      );
    }
    description = trimmedDescription;
  }

  return Object.freeze({ title, description });
}

export function isValidPdfHeader(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 8) {
    return false;
  }
  if (!buffer.subarray(0, PDF_MAGIC.length).equals(PDF_MAGIC)) {
    return false;
  }
  const headerSlice = buffer.subarray(0, Math.min(16, buffer.length)).toString('ascii');
  return /^%PDF-[12]\.[0-9](?:[\r\n\s]|$)/.test(headerSlice);
}

export function isValidPdfTail(tailBuffer) {
  return Buffer.isBuffer(tailBuffer) && tailBuffer.includes(PDF_EOF);
}

function isValidPdfBuffer(buffer) {
  if (buffer.length < 16 || !isValidPdfHeader(buffer)) {
    return false;
  }
  const tailStart = Math.max(0, buffer.length - 1024);
  return isValidPdfTail(buffer.subarray(tailStart));
}

export function isValidPngHeader(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 24) {
    return false;
  }
  if (!buffer.subarray(0, PNG_SIGNATURE.length).equals(PNG_SIGNATURE)) {
    return false;
  }
  // Immediately following the 8-byte PNG signature must be the IHDR chunk header (length=13, type='IHDR').
  const ihdrLength = buffer.readUInt32BE(8);
  const ihdrType = buffer.subarray(12, 16);
  return ihdrLength === 13 && ihdrType.equals(PNG_IHDR);
}

function isValidPngBuffer(buffer) {
  return buffer.length >= 29 && isValidPngHeader(buffer);
}

export function isValidJpegHeader(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 4) {
    return false;
  }
  return buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff && buffer[3] >= 0xc0;
}

export function isValidJpegTail(tailBuffer) {
  return (
    Buffer.isBuffer(tailBuffer) &&
    tailBuffer.length >= 2 &&
    tailBuffer[tailBuffer.length - 2] === 0xff &&
    tailBuffer[tailBuffer.length - 1] === 0xd9
  );
}

function isValidJpegBuffer(buffer) {
  return buffer.length >= 6 && isValidJpegHeader(buffer) && isValidJpegTail(buffer);
}

function stripLeadingHtmlCommentsAndWhitespace(sample) {
  let cursor = sample.trimStart();
  while (cursor.startsWith('<!--')) {
    const closeIdx = cursor.indexOf('-->', 4);
    if (closeIdx === -1) {
      return cursor;
    }
    cursor = cursor.slice(closeIdx + 3).trimStart();
  }
  return cursor;
}

/**
 * Validate leading UTF-8 plain text content against active HTML/SVG/XML signatures,
 * including comment-prefixed active markup, without rejecting ordinary prose containing angle brackets.
 */
export function isValidTextLeadingSample(textChunk) {
  const normalized = textChunk.startsWith('\uFEFF') ? textChunk.slice(1) : textChunk;
  const leadingSample = stripLeadingHtmlCommentsAndWhitespace(normalized.slice(0, 512)).slice(0, 128);
  return !DISALLOWED_ACTIVE_TEXT_PREFIX_PATTERN.test(leadingSample);
}

function isValidStrictUtf8PlainText(buffer) {
  if (buffer.length === 0) {
    return false;
  }
  for (let i = 0; i < buffer.length; i += 1) {
    if (buffer[i] === 0x00) {
      return false;
    }
  }
  let decoded;
  try {
    decoded = UTF8_DECODER.decode(buffer);
  } catch {
    return false;
  }

  const normalized = decoded.startsWith('\uFEFF') ? decoded.slice(1) : decoded;
  if (hasForbiddenControlChars(normalized, { allowWhitespaceControls: true })) {
    return false;
  }

  // Reject HTML/SVG/XML active markup documents even if labeled as text/plain.
  return isValidTextLeadingSample(normalized);
}

export { hasForbiddenControlChars };

/**
 * Validate filename, extension, and declared MIME parity prior to examining file bytes.
 */
export function validateMimeAndExtension({ originalFilename, declaredMimeType } = {}) {
  const safeOriginalFilename = sanitizeOriginalFilename(originalFilename);
  const ext = path.extname(safeOriginalFilename).toLowerCase();
  const normalizedDeclaredMime = normalizeDeclaredMimeType(declaredMimeType);

  const expectedFromMime = MIME_TO_TYPE.get(normalizedDeclaredMime);
  const expectedFromExt = EXTENSION_TO_TYPE.get(ext);
  if (!expectedFromMime || !expectedFromExt) {
    throw new AppError('Unsupported file type. Allowed formats: PDF, PNG, JPEG, UTF-8 text.', {
      statusCode: 415,
      code: 'UNSUPPORTED_MEDIA_TYPE',
    });
  }

  if (expectedFromMime.kind !== expectedFromExt.kind) {
    throw new AppError('File extension does not match declared MIME type.', {
      statusCode: 415,
      code: 'UNSUPPORTED_MEDIA_TYPE',
    });
  }

  return Object.freeze({
    originalFilename: safeOriginalFilename,
    expectedType: expectedFromMime,
  });
}

/**
 * Inspect raw file bytes and return the strictly verified document type, or null if unsupported/malformed.
 * Note: text/plain is evaluated only when claimed MIME/extension indicates plain text so corrupted
 * binary headers (e.g. truncated PDF/PNG/JPEG) are never misclassified as plain text.
 */
export function detectDocumentType(buffer, { allowPlainText = false } = {}) {
  if (!Buffer.isBuffer(buffer) || buffer.length === 0) {
    return null;
  }
  if (isValidPdfBuffer(buffer)) {
    return ALLOWED_DOCUMENT_TYPES.pdf;
  }
  if (isValidPngBuffer(buffer)) {
    return ALLOWED_DOCUMENT_TYPES.png;
  }
  if (isValidJpegBuffer(buffer)) {
    return ALLOWED_DOCUMENT_TYPES.jpeg;
  }
  if (allowPlainText && isValidStrictUtf8PlainText(buffer)) {
    return ALLOWED_DOCUMENT_TYPES.text;
  }
  return null;
}

/**
 * Perform full server-side validation on an uploaded file buffer and metadata.
 * Validates bounds, sanitized original filename, declared MIME parity, extension parity, and file bytes.
 */
export function validateUploadedFile({
  buffer,
  originalFilename,
  declaredMimeType,
  maxSizeBytes,
} = {}) {
  if (!Number.isSafeInteger(maxSizeBytes) || maxSizeBytes <= 0) {
    throw new Error('File validation configuration error: maxSizeBytes must be a positive integer.');
  }
  if (!Buffer.isBuffer(buffer)) {
    throw new AppError('Uploaded file bytes are missing.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (buffer.length === 0) {
    throw new AppError('Uploaded file must not be empty.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
  if (buffer.length > maxSizeBytes) {
    throw new AppError('Uploaded file exceeds the maximum allowed document size.', {
      statusCode: 413,
      code: 'PAYLOAD_TOO_LARGE',
    });
  }

  const { originalFilename: safeOriginalFilename, expectedType } = validateMimeAndExtension({
    originalFilename,
    declaredMimeType,
  });

  const detected = detectDocumentType(buffer, {
    allowPlainText: expectedType.kind === 'text',
  });
  if (!detected || detected.kind !== expectedType.kind) {
    throw new AppError('File content signature does not match an allowed document format.', {
      statusCode: 415,
      code: 'UNSUPPORTED_MEDIA_TYPE',
    });
  }

  return Object.freeze({
    originalFilename: safeOriginalFilename,
    mimeType: detected.mimeType,
    canonicalExtension: detected.canonicalExtension,
    sizeBytes: buffer.length,
    kind: detected.kind,
  });
}
