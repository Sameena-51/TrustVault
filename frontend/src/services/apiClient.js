import { extractFilenameFromDisposition } from '../utils/formatters.js';

const CONFIGURED_API_BASE_URL = (import.meta.env?.VITE_API_BASE_URL || '').replace(/\/+$/, '');
const VERCEL_PRODUCTION_HOSTNAME = 'trust-dgsh.vercel.app';

export function resolveDefaultApiBaseUrl({
  configuredApiBaseUrl = CONFIGURED_API_BASE_URL,
  hostname = typeof window !== 'undefined' ? window.location?.hostname : '',
} = {}) {
  if (hostname === VERCEL_PRODUCTION_HOSTNAME) {
    // Route /api/* same-origin via Vercel rewrites so session cookies remain first-party (SameSite=Lax).
    return '';
  }
  return (configuredApiBaseUrl || '').replace(/\/+$/, '');
}

const DEFAULT_API_BASE_URL = resolveDefaultApiBaseUrl();
const DEFAULT_CSRF_HEADER_NAME = import.meta.env?.VITE_CSRF_HEADER_NAME || 'x-csrf-protection';
const MUTATION_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

export class ApiError extends Error {
  constructor(message, { status = 0, code = 'NETWORK_ERROR', requestId = null, retryAfterSeconds = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.requestId = requestId;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

export function formatFriendlyApiError(err, fallback = 'An unexpected error occurred.') {
  if (!(err instanceof ApiError)) {
    return fallback;
  }
  if (err.status === 429 && err.retryAfterSeconds) {
    return `${err.message} Retry in ${err.retryAfterSeconds}s.`;
  }
  return err.message || fallback;
}

function parseRetryAfter(headers) {
  const raw = headers?.get?.('retry-after');
  if (!raw) {
    return null;
  }
  const parsed = Number.parseInt(raw, 10);
  return Number.isSafeInteger(parsed) && parsed > 0 ? parsed : null;
}

function defaultMapStatusMessage(status) {
  switch (status) {
    case 400:
      return 'Invalid request input.';
    case 401:
      return 'Your session is missing or expired. Please sign in again.';
    case 403:
      return 'You do not have permission to perform this action.';
    case 404:
      return 'The requested resource was not found.';
    case 409:
      return 'The operation conflicted with existing resource state.';
    case 413:
      return 'Uploaded file exceeds the maximum allowed document size.';
    case 415:
      return 'Unsupported or unsafe file type.';
    case 429:
      return 'Too many requests. Please try again later.';
    case 502:
    case 503:
    case 504:
      return 'TrustVault backend is starting up or temporarily unavailable. Please wait a few seconds and try again.';
    default:
      return status >= 500
        ? 'A server error occurred while processing your request.'
        : 'Unable to complete the request.';
  }
}

async function parseErrorResponse(response) {
  const status = response.status;
  const retryAfterSeconds = parseRetryAfter(response.headers);
  let code = 'HTTP_ERROR';
  let message = defaultMapStatusMessage(status);
  let requestId = null;

  try {
    const contentType = response.headers?.get?.('content-type') || '';
    if (contentType.includes('application/json')) {
      const payload = await response.json();
      if (payload?.error) {
        if (typeof payload.error.code === 'string') {
          code = payload.error.code;
        }
        if (typeof payload.error.message === 'string' && payload.error.message.length > 0) {
          message = payload.error.message;
        }
        if (typeof payload.error.requestId === 'string') {
          requestId = payload.error.requestId;
        }
      }
    }
  } catch {
    // Keep safe generic fallback if response body cannot be parsed as JSON.
  }

  return new ApiError(message, { status, code, requestId, retryAfterSeconds });
}

/**
 * Create centralized TrustVault API client enforcing cookie credentials, CSRF header
 * on state-changing methods, safe JSON/multipart/binary parsing, and unauthorized callbacks.
 */
export function createApiClient({
  baseUrl = DEFAULT_API_BASE_URL,
  csrfHeaderName = DEFAULT_CSRF_HEADER_NAME,
  fetchFn = (...args) => globalThis.fetch(...args),
  xhrFactory = typeof XMLHttpRequest !== 'undefined' ? () => new XMLHttpRequest() : null,
  onUnauthorized = null,
} = {}) {
  function buildUrl(path) {
    return `${baseUrl}${path}`;
  }

  async function requestJson(path, { method = 'GET', body, skipUnauthorizedHook = false } = {}) {
    const headers = new Headers();
    const isMutation = MUTATION_METHODS.has(method.toUpperCase());
    if (isMutation) {
      headers.set(csrfHeaderName, '1');
    }

    let serializedBody;
    if (body !== undefined) {
      headers.set('Content-Type', 'application/json');
      serializedBody = JSON.stringify(body);
    }

    let response;
    try {
      response = await fetchFn(buildUrl(path), {
        method,
        credentials: 'include',
        headers,
        ...(serializedBody !== undefined ? { body: serializedBody } : {}),
      });
    } catch {
      throw new ApiError('Unable to reach TrustVault API. Check your network connection.', {
        status: 0,
        code: 'NETWORK_ERROR',
      });
    }

    if (!response.ok) {
      const apiErr = await parseErrorResponse(response);
      if (apiErr.status === 401 && !skipUnauthorizedHook && typeof onUnauthorized === 'function') {
        onUnauthorized(apiErr);
      }
      throw apiErr;
    }

    if (response.status === 204) {
      return null;
    }
    return response.json();
  }

  async function fetchDocumentBinary(documentId, mode) {
    const endpoint = mode === 'download' ? 'download' : 'view';
    let response;
    try {
      response = await fetchFn(buildUrl(`/api/documents/${encodeURIComponent(documentId)}/${endpoint}`), {
        method: 'GET',
        credentials: 'include',
      });
    } catch {
      throw new ApiError('Unable to reach TrustVault API during document retrieval.', {
        status: 0,
        code: 'NETWORK_ERROR',
      });
    }

    if (!response.ok) {
      const apiErr = await parseErrorResponse(response);
      if (apiErr.status === 401 && typeof onUnauthorized === 'function') {
        onUnauthorized(apiErr);
      }
      throw apiErr;
    }

    const contentType = response.headers?.get?.('content-type') || 'application/octet-stream';
    const disposition = response.headers?.get?.('content-disposition') || '';
    const filename = extractFilenameFromDisposition(disposition, `document-${documentId}`);
    const blob = await response.blob();

    return {
      blob,
      contentType,
      filename,
    };
  }

  function uploadDocument({ file, title, description = '', onProgress = null } = {}) {
    const formData = new FormData();
    formData.append('title', title);
    if (description) {
      formData.append('description', description);
    }
    formData.append('file', file);

    // Prefer XHR when available so upload progress reflects real transmitted bytes cleanly.
    if (typeof xhrFactory === 'function') {
      return new Promise((resolve, reject) => {
        const xhr = xhrFactory();
        xhr.open('POST', buildUrl('/api/documents'), true);
        xhr.withCredentials = true;
        xhr.setRequestHeader(csrfHeaderName, '1');
        // Never set multipart Content-Type manually; browser sets boundary automatically.

        if (xhr.upload && typeof onProgress === 'function') {
          xhr.upload.onprogress = (event) => {
            if (event.lengthComputable && event.total > 0) {
              onProgress(Math.min(100, Math.round((event.loaded / event.total) * 100)));
            }
          };
        }

        xhr.onload = () => {
          let payload = null;
          try {
            payload = xhr.responseText ? JSON.parse(xhr.responseText) : null;
          } catch {
            payload = null;
          }
          if (xhr.status >= 200 && xhr.status < 300) {
            onProgress?.(100);
            resolve(payload);
            return;
          }
          const retryRaw = xhr.getResponseHeader?.('retry-after');
          const retryAfterSeconds = retryRaw ? Number.parseInt(retryRaw, 10) : null;
          const apiErr = new ApiError(
            payload?.error?.message || defaultMapStatusMessage(xhr.status),
            {
              status: xhr.status,
              code: payload?.error?.code || 'HTTP_ERROR',
              requestId: payload?.error?.requestId || null,
              retryAfterSeconds:
                Number.isSafeInteger(retryAfterSeconds) && retryAfterSeconds > 0
                  ? retryAfterSeconds
                  : null,
            }
          );
          if (apiErr.status === 401 && typeof onUnauthorized === 'function') {
            onUnauthorized(apiErr);
          }
          reject(apiErr);
        };

        xhr.onerror = () => {
          reject(
            new ApiError('Network failure during file upload.', {
              status: 0,
              code: 'NETWORK_ERROR',
            })
          );
        };

        xhr.send(formData);
      });
    }

    return (async () => {
      let response;
      try {
        response = await fetchFn(buildUrl('/api/documents'), {
          method: 'POST',
          credentials: 'include',
          headers: new Headers({ [csrfHeaderName]: '1' }),
          body: formData,
        });
      } catch {
        throw new ApiError('Network failure during file upload.', {
          status: 0,
          code: 'NETWORK_ERROR',
        });
      }
      if (!response.ok) {
        const apiErr = await parseErrorResponse(response);
        if (apiErr.status === 401 && typeof onUnauthorized === 'function') {
          onUnauthorized(apiErr);
        }
        throw apiErr;
      }
      return response.json();
    })();
  }

  return Object.freeze({
    register: (payload) =>
      requestJson('/api/auth/register', { method: 'POST', body: payload, skipUnauthorizedHook: true }),
    login: (payload) =>
      requestJson('/api/auth/login', { method: 'POST', body: payload, skipUnauthorizedHook: true }),
    getCurrentUser: () => requestJson('/api/auth/me', { skipUnauthorizedHook: true }),
    logout: () => requestJson('/api/auth/logout', { method: 'POST' }),

    listOwnedDocuments: ({ limit = 20, offset = 0 } = {}) =>
      requestJson(`/api/documents?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`),
    listSharedDocuments: ({ limit = 20, offset = 0 } = {}) =>
      requestJson(
        `/api/documents/shared?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`
      ),
    getOwnedDocument: (documentId) =>
      requestJson(`/api/documents/${encodeURIComponent(documentId)}`),
    uploadDocument,
    deleteDocument: (documentId) =>
      requestJson(`/api/documents/${encodeURIComponent(documentId)}`, { method: 'DELETE' }),
    fetchDocumentBinary,

    lookupRecipient: (documentId, email) =>
      requestJson(
        `/api/documents/${encodeURIComponent(documentId)}/recipients/lookup?email=${encodeURIComponent(
          email
        )}`
      ),
    listDocumentPermissions: (documentId, { limit = 50, offset = 0 } = {}) =>
      requestJson(
        `/api/documents/${encodeURIComponent(
          documentId
        )}/permissions?limit=${encodeURIComponent(limit)}&offset=${encodeURIComponent(offset)}`
      ),
    grantPermission: (documentId, payload) =>
      requestJson(`/api/documents/${encodeURIComponent(documentId)}/permissions`, {
        method: 'POST',
        body: payload,
      }),
    updatePermission: (documentId, granteeUserId, payload) =>
      requestJson(
        `/api/documents/${encodeURIComponent(documentId)}/permissions/${encodeURIComponent(
          granteeUserId
        )}`,
        {
          method: 'PATCH',
          body: payload,
        }
      ),
    revokePermission: (documentId, granteeUserId, payload) =>
      requestJson(
        `/api/documents/${encodeURIComponent(documentId)}/permissions/${encodeURIComponent(
          granteeUserId
        )}`,
        {
          method: 'DELETE',
          ...(payload !== undefined ? { body: payload } : {}),
        }
      ),

    listAuditLogs: ({ action, status, documentId, from, to, limit = 20, offset = 0 } = {}) => {
      const search = new URLSearchParams();
      if (action) search.set('action', action);
      if (status) search.set('status', status);
      if (documentId) search.set('documentId', documentId);
      if (from) search.set('from', from);
      if (to) search.set('to', to);
      search.set('limit', String(limit));
      search.set('offset', String(offset));
      return requestJson(`/api/audit-logs?${search.toString()}`);
    },
    verifyAuditChain: () => requestJson('/api/audit-logs/verify'),
  });
}
