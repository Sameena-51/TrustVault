import crypto from 'node:crypto';

const SAFE_REQUEST_ID_PATTERN = /^[a-zA-Z0-9._-]{1,64}$/;

/**
 * Attach a validated or generated requestId and emit redacted request completion logs.
 */
export function createRequestLoggerMiddleware({ logger } = {}) {
  return function requestLoggerMiddleware(req, res, next) {
    const incomingId = req.get?.('x-request-id');
    const requestId =
      typeof incomingId === 'string' && SAFE_REQUEST_ID_PATTERN.test(incomingId)
        ? incomingId
        : crypto.randomUUID();

    req.requestId = requestId;
    res.setHeader('X-Request-Id', requestId);

    const safePath = (
      typeof req.originalUrl === 'string' ? req.originalUrl : (req.url ?? req.path ?? '/')
    ).split('?')[0];

    const startedAt = process.hrtime.bigint();
    res.on('finish', () => {
      const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6;
      logger?.info('HTTP request completed', {
        requestId,
        method: req.method,
        path: safePath,
        statusCode: res.statusCode,
        durationMs: Number(elapsedMs.toFixed(2)),
      });
    });

    next();
  };
}
