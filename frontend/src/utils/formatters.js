/**
 * Shared formatting helpers preserving safe display semantics without exposing storage paths.
 */

export function formatBytes(rawBytes) {
  const bytes = Number(rawBytes);
  if (!Number.isFinite(bytes) || bytes < 0) {
    return '0 B';
  }
  if (bytes < 1024) {
    return `${bytes} B`;
  }
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(1)} KB`;
  }
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export function formatTimestamp(value) {
  if (!value) {
    return '—';
  }
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return '—';
  }
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function formatMimeLabel(mimeType) {
  switch ((mimeType || '').toLowerCase()) {
    case 'application/pdf':
      return 'PDF';
    case 'image/png':
      return 'PNG';
    case 'image/jpeg':
      return 'JPEG';
    case 'text/plain':
      return 'UTF-8 Text';
    default:
      return mimeType || 'Unknown';
  }
}

export function utf8ByteLength(text) {
  if (typeof text !== 'string') {
    return 0;
  }
  return new TextEncoder().encode(text).length;
}

export function extractFilenameFromDisposition(headerValue, fallbackName = 'document') {
  if (typeof headerValue !== 'string' || !headerValue.trim()) {
    return fallbackName;
  }
  const match = /filename="([^"]+)"/i.exec(headerValue);
  if (!match || !match[1]) {
    return fallbackName;
  }
  // Strip path separators, C0/C1 control characters, and Unicode bidirectional override characters.
  const cleaned = match[1]
    .replace(/[\\/\u0000-\u001F\u007F-\u009F\u200E\u200F\u202A-\u202E\u2066-\u2069]/g, '_')
    .trim();
  if (!cleaned || cleaned === '.' || cleaned === '..') {
    return fallbackName;
  }
  return cleaned;
}
