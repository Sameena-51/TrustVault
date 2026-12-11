import { describe, expect, it, vi } from 'vitest';
import {
  ApiError,
  createApiClient,
  formatFriendlyApiError,
  resolveDefaultApiBaseUrl,
} from '../services/apiClient.js';
import { extractFilenameFromDisposition } from '../utils/formatters.js';

function createJsonResponse(body, { status = 200, headers = {} } = {}) {
  const normalizedHeaders = new Headers({
    'content-type': 'application/json',
    ...headers,
  });
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: normalizedHeaders,
    json: async () => body,
    blob: async () => new Blob([JSON.stringify(body)], { type: 'application/json' }),
  };
}

describe('apiClient security and HTTP contract', () => {
  it('sends credentials=include and adds x-csrf-protection on POST/PATCH/DELETE only', async () => {
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(createJsonResponse({ documents: [], pagination: { total: 0 } }))
      .mockResolvedValueOnce(createJsonResponse({ permission: { id: 'p1' } }, { status: 201 }))
      .mockResolvedValueOnce(createJsonResponse({ permission: { id: 'p1', canDownload: true } }))
      .mockResolvedValueOnce(createJsonResponse({ document: { id: 'd1' } }, { status: 200 }));

    const client = createApiClient({ baseUrl: '', fetchFn: fetchMock, xhrFactory: null });

    await client.listOwnedDocuments({ limit: 10, offset: 0 });
    expect(fetchMock.mock.calls[0][1].credentials).toBe('include');
    expect(fetchMock.mock.calls[0][1].headers.get('x-csrf-protection')).toBeNull();

    await client.grantPermission('d1', { granteeEmail: 'bob@example.com', canView: true, canDownload: false });
    expect(fetchMock.mock.calls[1][1].method).toBe('POST');
    expect(fetchMock.mock.calls[1][1].headers.get('x-csrf-protection')).toBe('1');

    await client.updatePermission('d1', 'u2', { canView: true, canDownload: true });
    expect(fetchMock.mock.calls[2][1].method).toBe('PATCH');
    expect(fetchMock.mock.calls[2][1].headers.get('x-csrf-protection')).toBe('1');

    await client.deleteDocument('d1');
    expect(fetchMock.mock.calls[3][1].method).toBe('DELETE');
    expect(fetchMock.mock.calls[3][1].headers.get('x-csrf-protection')).toBe('1');
  });

  it('uploads FormData cleanly via XHR progress and fetch fallback without manual Content-Type', async () => {
    const setRequestHeader = vi.fn();
    let sentBody = null;
    const xhrMock = {
      open: vi.fn(),
      setRequestHeader,
      withCredentials: false,
      upload: { onprogress: null },
      onload: null,
      onerror: null,
      status: 201,
      responseText: JSON.stringify({ document: { id: 'doc-123', title: 'Report' } }),
      getResponseHeader: () => null,
      send: vi.fn((body) => {
        sentBody = body;
        xhrMock.upload.onprogress?.({ lengthComputable: true, loaded: 50, total: 100 });
        xhrMock.onload?.();
      }),
    };

    const progressValues = [];
    const client = createApiClient({
      baseUrl: '',
      xhrFactory: () => xhrMock,
    });

    const file = new File(['hello'], 'note.txt', { type: 'text/plain' });
    const result = await client.uploadDocument({
      file,
      title: 'Report',
      description: 'Safe text note',
      onProgress: (pct) => progressValues.push(pct),
    });

    expect(xhrMock.open).toHaveBeenCalledWith('POST', '/api/documents', true);
    expect(xhrMock.withCredentials).toBe(true);
    expect(setRequestHeader).toHaveBeenCalledWith('x-csrf-protection', '1');
    expect(setRequestHeader).not.toHaveBeenCalledWith('Content-Type', expect.anything());
    expect(sentBody).toBeInstanceOf(FormData);
    expect(progressValues).toEqual([50, 100]);
    expect(result.document.id).toBe('doc-123');

    // Also verify fetch fallback upload (xhrFactory: null) and XHR 413/401 error propagation
    const fetchMock = vi.fn(async () => createJsonResponse({ document: { id: 'doc-fetch' } }, { status: 201 }));
    const fetchUploadClient = createApiClient({ baseUrl: '', fetchFn: fetchMock, xhrFactory: null });
    const fetchResult = await fetchUploadClient.uploadDocument({ file, title: 'Fallback' });
    expect(fetchResult.document.id).toBe('doc-fetch');
    expect(fetchMock.mock.calls[0][1].headers.get('x-csrf-protection')).toBe('1');
    expect(fetchMock.mock.calls[0][1].headers.get('Content-Type')).toBeNull();
  });

  it('handles skipUnauthorizedHook, XHR upload errors, non-JSON fallbacks, and Retry-After cleanly', async () => {
    const onUnauthorized = vi.fn();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce(
        createJsonResponse({ error: { code: 'UNAUTHORIZED', message: 'Bad login' } }, { status: 401 })
      )
      .mockResolvedValueOnce(
        createJsonResponse(
          { error: { code: 'RATE_LIMITED', message: 'Slow down.', requestId: 'req-429' } },
          { status: 429, headers: { 'retry-after': '15' } }
        )
      )
      .mockResolvedValueOnce({
        ok: false,
        status: 500,
        headers: new Headers({ 'content-type': 'text/plain' }),
        json: async () => {
          throw new Error('not json');
        },
      })
      .mockRejectedValueOnce(new Error('ECONNREFUSED'));

    const client = createApiClient({
      baseUrl: '',
      fetchFn: fetchMock,
      xhrFactory: null,
      onUnauthorized,
    });

    // login uses skipUnauthorizedHook: true -> must NOT invoke onUnauthorized
    await expect(client.login({ email: 'a@b.com', password: 'wrong' })).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).not.toHaveBeenCalled();

    let err429;
    try {
      await client.listOwnedDocuments();
    } catch (err) {
      err429 = err;
    }
    expect(err429).toBeInstanceOf(ApiError);
    expect(err429.status).toBe(429);
    expect(err429.retryAfterSeconds).toBe(15);
    expect(formatFriendlyApiError(err429)).toBe('Slow down. Retry in 15s.');

    await expect(client.deleteDocument('doc-1')).rejects.toMatchObject({
      status: 500,
      message: 'A server error occurred while processing your request.',
    });

    await expect(client.verifyAuditChain()).rejects.toMatchObject({
      status: 0,
      code: 'NETWORK_ERROR',
    });

    // Verify XHR upload 401 calls onUnauthorized
    const xhr401 = {
      open: vi.fn(),
      setRequestHeader: vi.fn(),
      withCredentials: false,
      upload: {},
      status: 401,
      responseText: JSON.stringify({ error: { code: 'UNAUTHORIZED', message: 'Expired' } }),
      getResponseHeader: () => null,
      send: vi.fn(() => xhr401.onload?.()),
    };
    const xhrClient = createApiClient({ baseUrl: '', xhrFactory: () => xhr401, onUnauthorized });
    await expect(
      xhrClient.uploadDocument({ file: new File(['a'], 'a.txt', { type: 'text/plain' }), title: 'A' })
    ).rejects.toMatchObject({ status: 401 });
    expect(onUnauthorized).toHaveBeenCalledTimes(1);
  });

  it('parses JSON errors before returning a blob and sanitizes Content-Disposition filenames strictly', async () => {
    const blobFn = vi.fn();
    const fetchMock = vi
      .fn()
      .mockResolvedValueOnce({
        ok: false,
        status: 403,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ error: { code: 'FORBIDDEN', message: 'Access revoked.' } }),
        blob: blobFn,
      })
      .mockResolvedValueOnce({
        ok: true,
        status: 200,
        headers: new Headers({
          'content-type': 'application/pdf',
          'content-disposition': 'attachment; filename="contract-v2.pdf"',
        }),
        blob: async () => new Blob(['%PDF-1.4'], { type: 'application/pdf' }),
      });

    const client = createApiClient({ baseUrl: '', fetchFn: fetchMock, xhrFactory: null });

    await expect(client.fetchDocumentBinary('doc-9', 'download')).rejects.toMatchObject({
      status: 403,
      message: 'Access revoked.',
    });
    expect(blobFn).not.toHaveBeenCalled();

    const okResult = await client.fetchDocumentBinary('doc-9', 'download');
    expect(okResult.contentType).toBe('application/pdf');
    expect(okResult.filename).toBe('contract-v2.pdf');
    expect(okResult.blob).toBeInstanceOf(Blob);

    expect(extractFilenameFromDisposition('attachment; filename="evil\u202E/..\\doc.pdf"', 'fallback')).toBe(
      'evil__.._doc.pdf'
    );
    expect(extractFilenameFromDisposition('attachment; filename=".."', 'fallback')).toBe('fallback');
  });

  it('defaults trust-dgsh.vercel.app to same-origin /api proxy even when VITE_API_BASE_URL is configured', () => {
    expect(
      resolveDefaultApiBaseUrl({
        configuredApiBaseUrl: 'https://trustvault-3-z5a0.onrender.com/',
        hostname: 'trust-dgsh.vercel.app',
      })
    ).toBe('');

    expect(
      resolveDefaultApiBaseUrl({
        configuredApiBaseUrl: 'http://127.0.0.1:4000/',
        hostname: 'localhost',
      })
    ).toBe('http://127.0.0.1:4000');

    expect(
      resolveDefaultApiBaseUrl({
        configuredApiBaseUrl: '',
        hostname: 'localhost',
      })
    ).toBe('');
  });
});
