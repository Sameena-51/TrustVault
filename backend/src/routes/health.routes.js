import { Router } from 'express';

/**
 * Create the health-check router using an injectable database health-check function.
 */
export function createHealthRouter({ checkHealth } = {}) {
  const router = Router();

  router.get('/', async (_req, res) => {
    let healthy = false;
    if (typeof checkHealth === 'function') {
      try {
        const result = await checkHealth();
        healthy = result?.healthy === true;
      } catch {
        healthy = false;
      }
    }

    const timestamp = new Date().toISOString();
    if (healthy) {
      res.status(200).json({
        status: 'ok',
        service: 'trustvault-api',
        database: 'up',
        timestamp,
      });
      return;
    }

    res.status(503).json({
      status: 'degraded',
      service: 'trustvault-api',
      database: 'down',
      timestamp,
    });
  });

  return router;
}
