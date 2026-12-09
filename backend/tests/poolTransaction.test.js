import test from 'node:test';
import assert from 'node:assert/strict';
import {
  checkDatabaseHealth,
  closePool,
  createPool,
  query,
  withTransaction,
} from '../src/db/pool.js';

function createSafeDbConfig(overrides = {}) {
  return {
    host: '127.0.0.1',
    port: 5432,
    database: 'trustvault_db',
    user: 'trustvault_app',
    password: 'fixture-only-non-secret-value',
    ssl: false,
    max: 10,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000,
    statementTimeoutMillis: 10000,
    ...overrides,
  };
}

function createFakeClient({ onQuery } = {}) {
  const executed = [];
  let releaseCount = 0;
  return {
    executed,
    get releaseCount() {
      return releaseCount;
    },
    async query(sql, params = []) {
      executed.push({ sql, params });
      if (onQuery) {
        return onQuery(sql, params, executed.length);
      }
      return { rows: [{ ok: 1 }], rowCount: 1 };
    },
    release() {
      releaseCount += 1;
    },
  };
}

test('createPool validates configuration, passes expected pg.Pool options, and sanitizes pool error logs', () => {
  let capturedOptions = null;
  let errorListener = null;
  const logged = [];
  const fakeLogger = {
    error: (msg, meta) => logged.push({ msg, meta }),
  };

  class FakePool {
    constructor(opts) {
      capturedOptions = opts;
    }
    on(event, fn) {
      if (event === 'error') {
        errorListener = fn;
      }
    }
  }

  const pool = createPool(createSafeDbConfig(), { PoolClass: FakePool, logger: fakeLogger });
  assert.ok(pool instanceof FakePool);
  assert.equal(capturedOptions.host, '127.0.0.1');
  assert.equal(capturedOptions.port, 5432);
  assert.equal(capturedOptions.database, 'trustvault_db');
  assert.equal(capturedOptions.user, 'trustvault_app');
  assert.equal(capturedOptions.max, 10);
  assert.equal(capturedOptions.idleTimeoutMillis, 30000);
  assert.equal(capturedOptions.connectionTimeoutMillis, 5000);
  assert.equal(capturedOptions.statement_timeout, 10000);
  assert.equal(capturedOptions.ssl, false);

  errorListener(new Error('failed postgres://trustvault_app:secret123@localhost/trustvault_db'));
  assert.equal(logged.length, 1);
  assert.equal(JSON.stringify(logged[0]).includes('secret123'), false);

  assert.throws(() => createPool(createSafeDbConfig({ user: 'postgres' }), { PoolClass: FakePool }), /least-privilege/);
  assert.throws(() => createPool(createSafeDbConfig({ database: 'postgres' }), { PoolClass: FakePool }), /trustvault_db/);
});

test('query forwards parameterized SQL and parameters cleanly', async () => {
  const calls = [];
  const fakePool = {
    async query(sql, params) {
      calls.push({ sql, params });
      return { rows: [{ id: 1 }], rowCount: 1 };
    },
  };

  const res = await query(fakePool, 'SELECT $1::text AS val', ['hello']);
  assert.deepEqual(res.rows, [{ id: 1 }]);
  assert.deepEqual(calls, [{ sql: 'SELECT $1::text AS val', params: ['hello'] }]);

  await assert.rejects(() => query(fakePool, 'SELECT 1', 'not-an-array'), /must be an array/);
});

test('withTransaction commits on success and releases client once', async () => {
  const client = createFakeClient();
  const fakePool = { async connect() { return client; } };

  const result = await withTransaction(fakePool, async (tx) => {
    await tx.query('SELECT $1::int', [42]);
    return 'committed-ok';
  });

  assert.equal(result, 'committed-ok');
  assert.deepEqual(
    client.executed.map((c) => c.sql),
    ['BEGIN', 'SELECT $1::int', 'COMMIT']
  );
  assert.equal(client.releaseCount, 1);
});

test('withTransaction supports validated isolation level and readOnly mode and rejects invalid isolation levels', async () => {
  const client = createFakeClient();
  const fakePool = { async connect() { return client; } };

  await withTransaction(
    fakePool,
    async () => 'ok',
    { isolationLevel: 'repeatable read', readOnly: true }
  );
  assert.equal(client.executed[0].sql, 'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY');

  let connectCalled = false;
  const strictPool = {
    async connect() {
      connectCalled = true;
      return client;
    },
  };
  await assert.rejects(
    () => withTransaction(strictPool, async () => 'never', { isolationLevel: 'READ UNCOMMITTED; DROP TABLE users' }),
    /unsupported isolation level/
  );
  assert.equal(connectCalled, false);
});

test('withTransaction rolls back and releases client on callback failure', async () => {
  const client = createFakeClient();
  const fakePool = { async connect() { return client; } };
  const boom = new Error('callback failure');

  await assert.rejects(
    () =>
      withTransaction(fakePool, async () => {
        throw boom;
      }),
    (err) => err === boom
  );

  assert.deepEqual(
    client.executed.map((c) => c.sql),
    ['BEGIN', 'ROLLBACK']
  );
  assert.equal(client.releaseCount, 1);
});

test('withTransaction rolls back on COMMIT failure and preserves original error when ROLLBACK also fails', async () => {
  const commitErr = new Error('serialization conflict on commit');
  const rollbackErr = new Error('connection dropped during rollback');
  const logged = [];
  const fakeLogger = { error: (msg, meta) => logged.push({ msg, meta }) };

  const client = createFakeClient({
    onQuery(sql) {
      if (sql === 'COMMIT') {
        throw commitErr;
      }
      if (sql === 'ROLLBACK') {
        throw rollbackErr;
      }
      return { rows: [] };
    },
  });
  const fakePool = { async connect() { return client; } };

  await assert.rejects(
    () => withTransaction(fakePool, async () => 'done', { logger: fakeLogger }),
    (err) => err === commitErr
  );

  assert.deepEqual(
    client.executed.map((c) => c.sql),
    ['BEGIN', 'COMMIT', 'ROLLBACK']
  );
  assert.equal(client.releaseCount, 1);
  assert.equal(logged.length, 1);
});

test('withTransaction does not invoke callback or release when pool.connect fails', async () => {
  const connectErr = new Error('pool exhausted');
  let callbackInvoked = false;
  const fakePool = {
    async connect() {
      throw connectErr;
    },
  };

  await assert.rejects(
    () =>
      withTransaction(fakePool, async () => {
        callbackInvoked = true;
      }),
    (err) => err === connectErr
  );
  assert.equal(callbackInvoked, false);
});

test('checkDatabaseHealth and closePool behave safely on success, failure, and timeout', async () => {
  const healthyPool = {
    async query(sql) {
      assert.equal(sql, 'SELECT 1 AS ok');
      return { rows: [{ ok: 1 }] };
    },
    ended: false,
    async end() {
      this.ended = true;
    },
  };
  assert.deepEqual(await checkDatabaseHealth(healthyPool, { timeoutMs: 200 }), { healthy: true });
  await closePool(healthyPool);
  assert.equal(healthyPool.ended, true);

  const failingPool = {
    async query() {
      throw new Error('ECONNREFUSED postgres://trustvault_app:pw@localhost:5432/trustvault_db');
    },
  };
  assert.deepEqual(await checkDatabaseHealth(failingPool, { timeoutMs: 200 }), { healthy: false });

  const hangingPool = {
    query() {
      return new Promise(() => {});
    },
  };
  assert.deepEqual(await checkDatabaseHealth(hangingPool, { timeoutMs: 30 }), { healthy: false });
});

test('closePool is idempotent across concurrent and repeated calls', async () => {
  let endCalls = 0;
  let resolveEnd;
  const pendingEnd = new Promise((resolve) => {
    resolveEnd = resolve;
  });

  const pool = {
    async end() {
      endCalls += 1;
      await pendingEnd;
    },
  };

  let firstSettled = false;
  let secondSettled = false;
  const firstCall = closePool(pool).then(() => {
    firstSettled = true;
  });
  const secondCall = closePool(pool).then(() => {
    secondSettled = true;
  });

  await Promise.resolve();
  assert.equal(endCalls, 1);
  assert.equal(firstSettled, false);
  assert.equal(secondSettled, false);

  resolveEnd();
  await Promise.all([firstCall, secondCall]);
  assert.equal(firstSettled, true);
  assert.equal(secondSettled, true);

  await closePool(pool);
  assert.equal(endCalls, 1);
});
