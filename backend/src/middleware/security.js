import cors from 'cors';
import express from 'express';
import helmet from 'helmet';
import { AppError } from '../utils/appError.js';

/**
 * Configure baseline HTTP security middleware (disabled X-Powered-By, Helmet, strict CORS, JSON cap).
 */
export function applySecurityMiddleware(app, config) {
  app.disable('x-powered-by');

  if (config.app.trustProxy !== false) {
    app.set('trust proxy', config.app.trustProxy);
  } else {
    app.set('trust proxy', false);
  }

  app.use(
    helmet({
      crossOriginResourcePolicy: { policy: 'cross-origin' },
    })
  );

  const corsOptions = {
    origin(origin, callback) {
      // Allow non-browser or same-origin callers that do not send an Origin header.
      if (!origin) {
        callback(null, true);
        return;
      }
      if (origin === config.cors.origin) {
        callback(null, true);
        return;
      }
      callback(
        new AppError('Origin is not allowed by CORS policy.', {
          statusCode: 403,
          code: 'CORS_ORIGIN_DENIED',
        })
      );
    },
    credentials: config.cors.credentials,
    methods: ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
    allowedHeaders: [
      'Content-Type',
      'Authorization',
      'X-Request-Id',
      ...(config.csrf?.headerName ? [config.csrf.headerName] : []),
    ],
    exposedHeaders: ['Content-Disposition', 'Retry-After'],
    optionsSuccessStatus: 204,
  };

  app.use(cors(corsOptions));
  app.use(express.json({ limit: config.app.jsonBodyLimit }));
}
