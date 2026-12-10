import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { AppError } from '../src/utils/appError.js';
import { createLogger } from '../src/utils/logger.js';
import {
  assertValidStorageKey,
  createStorageService,
  STORAGE_KEY_PATTERN,
} from '../src/services/storage.service.js';

function createValidPdfBuffer(extraText = '') {
  return Buffer.from(`%PDF-1.4\n1 0 obj\n<<>>\nendobj\n${extraText}\n%%EOF\n`, 'ascii');
}

function createCaptureStream() {
  const lines = [];
  return {
    lines,
    write(chunk) {
      lines.push(String(chunk));
    },
  };
}

test('storeBuffer persists private file outside web root with accurate SHA-256, byte count, and UUID storageKey', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-ok-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });

  try {
    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });

    const payload = createValidPdfBuffer('Confidential Audit Payload');
    const expectedSha = crypto.createHash('sha256').update(payload).digest('hex');

    const result = await storage.storeBuffer({
      buffer: payload,
      originalFilename: 'C:\\Users\\Alice\\..\\Docs\\Quarterly.pdf', // Wait: '..' must fail; test valid first below.
      declaredMimeType: 'application/pdf',
    }).catch((err) => err);
    assert.equal(result instanceof AppError, true);
    assert.equal(result.statusCode, 400);

    const stored = await storage.storeBuffer({
      buffer: payload,
      originalFilename: 'C:\\Users\\Alice\\Quarterly.pdf',
      declaredMimeType: 'application/pdf',
    });

    assert.equal(STORAGE_KEY_PATTERN.test(stored.storageKey), true);
    assert.equal(stored.storageKey.endsWith('.pdf'), true);
    assert.equal(stored.originalFilename, 'Quarterly.pdf');
    assert.equal(stored.mimeType, 'application/pdf');
    assert.equal(stored.sizeBytes, payload.length);
    assert.equal(stored.sha256Checksum, expectedSha);
    assert.equal(Object.hasOwn(stored, 'path'), false);
    assert.equal(Object.hasOwn(stored, 'fullPath'), false);

    const fileOnDisk = path.join(privateDir, stored.storageKey);
    assert.equal(fs.existsSync(fileOnDisk), true);
    assert.deepEqual(fs.readFileSync(fileOnDisk), payload);

    // Ensure staging directory is clean after promotion
    const stagingFiles = fs.readdirSync(path.join(privateDir, '_staging'));
    assert.deepEqual(stagingFiles, []);

    // Delete succeeds and is idempotent
    assert.deepEqual(await storage.deleteStoredFile(stored.storageKey), { deleted: true });
    assert.equal(fs.existsSync(fileOnDisk), false);
    assert.deepEqual(await storage.deleteStoredFile(stored.storageKey), {
      deleted: false,
      reason: 'NOT_FOUND',
    });
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('storage service handles storage-key collisions without overwriting existing files', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-collision-'));
  try {
    const collidingUuid = '11111111-1111-4111-8111-111111111111';
    const freshUuid = '22222222-2222-4222-8222-222222222222';
    let callCount = 0;

    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      uuidFn: () => {
        callCount += 1;
        // First uuid call allocates staging file; second generates colliding key; third generates fresh key.
        if (callCount === 2) return collidingUuid;
        if (callCount === 3) return freshUuid;
        return crypto.randomUUID();
      },
    });

    await storage.ensureStorageReady();
    const existingSentinel = createValidPdfBuffer('EXISTING DO NOT OVERWRITE');
    const existingPath = path.join(privateDir, `${collidingUuid}.pdf`);
    fs.writeFileSync(existingPath, existingSentinel);

    const newPayload = createValidPdfBuffer('NEW UPLOAD');
    const stored = await storage.storeBuffer({
      buffer: newPayload,
      originalFilename: 'new.pdf',
      declaredMimeType: 'application/pdf',
    });

    assert.equal(stored.storageKey, `${freshUuid}.pdf`);
    assert.deepEqual(fs.readFileSync(existingPath), existingSentinel);
    assert.deepEqual(fs.readFileSync(path.join(privateDir, stored.storageKey)), newPayload);

    // Exhausted retries fail safely without overwriting existing file
    const exhaustedStorage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      uuidFn: () => collidingUuid,
    });
    // Staging uses randomUUID too if same uuidFn; give unique staging first then colliding final keys:
    let seq = 0;
    const alwaysCollidingFinal = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      uuidFn: () => {
        seq += 1;
        return seq === 1 ? '33333333-3333-4333-8333-333333333333' : collidingUuid;
      },
    });
    assert.ok(exhaustedStorage);
    await assert.rejects(
      () =>
        alwaysCollidingFinal.storeBuffer({
          buffer: newPayload,
          originalFilename: 'collide.pdf',
          declaredMimeType: 'application/pdf',
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
    );
    assert.deepEqual(fs.readFileSync(existingPath), existingSentinel);
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('storage service rejects invalid storage keys, traversal, symlink/junction escapes, and cleans temp files on error', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-sec-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-outside-target-'));
  const outsideFile = path.join(outsideDir, 'victim.txt');
  fs.writeFileSync(outsideFile, 'do not delete');

  try {
    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 2048,
    });

    for (const badKey of ['../secret.pdf', 'sub/file.pdf', 'sub\\file.pdf', 'not-a-uuid.pdf', '']) {
      assert.throws(() => assertValidStorageKey(badKey), (err) => err instanceof AppError);
      await assert.rejects(() => storage.deleteStoredFile(badKey), (err) => err instanceof AppError);
    }

    // Invalid content cleans up staging file automatically
    await assert.rejects(
      () =>
        storage.storeBuffer({
          buffer: Buffer.from('<html>xss</html>', 'utf8'),
          originalFilename: 'bad.txt',
          declaredMimeType: 'text/plain',
        }),
      (err) => err instanceof AppError && err.statusCode === 415
    );
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // Symlink/junction root attack blocked
    const linkParent = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-link-root-'));
    const linkRoot = path.join(linkParent, 'alias');
    try {
      fs.symlinkSync(outsideDir, linkRoot, process.platform === 'win32' ? 'junction' : 'dir');
      const linkStorage = createStorageService({
        privateDir: linkRoot,
        maxDocumentSizeBytes: 2048,
      });
      await assert.rejects(
        () => linkStorage.ensureStorageReady(),
        (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
      );
    } finally {
      fs.rmSync(linkParent, { recursive: true, force: true });
    }

    // Filesystem symlink placed inside private dir cannot be deleted to reach outside target
    await storage.ensureStorageReady();
    const evilKey = '44444444-4444-4444-8444-444444444444.txt';
    const evilLinkPath = path.join(privateDir, evilKey);
    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, evilLinkPath, 'file');
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments without Developer Mode may forbid file symlinks (EPERM).
    }
    if (symlinkCreated) {
      await assert.rejects(
        () => storage.deleteStoredFile(evilKey),
        (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
      );
      assert.equal(fs.existsSync(outsideFile), true);
    }
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('storage service maps ENOSPC/EACCES/EIO cleanly without leaking paths and detects orphan files safely', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-err-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });

  try {
    for (const fsCode of ['ENOSPC', 'EACCES', 'EIO']) {
      const failingFsPromises = {
        ...fsp,
        async link() {
          const e = new Error(`${fsCode}: disk failure at ${privateDir}`);
          e.code = fsCode;
          throw e;
        },
      };
      const storage = createStorageService({
        privateDir,
        maxDocumentSizeBytes: 1024 * 1024,
        fsPromises: failingFsPromises,
        logger,
      });

      await assert.rejects(
        () =>
          storage.storeBuffer({
            buffer: createValidPdfBuffer('Disk error test'),
            originalFilename: 'disk-fail.pdf',
            declaredMimeType: 'application/pdf',
          }),
        (err) =>
          err instanceof AppError &&
          err.statusCode === 500 &&
          err.code === 'STORAGE_ERROR' &&
          !err.message.includes(privateDir)
      );
      assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);
    }

    const joinedLogs = stream.lines.join('\n');
    assert.equal(joinedLogs.includes(privateDir), false, 'Private dir path must never appear in logs');

    // Orphan reconciliation reports untracked & stale staging files without auto-deleting them
    const orphanKey = '55555555-5555-4555-8555-555555555555.pdf';
    const trackedKey = '66666666-6666-4666-8666-666666666666.pdf';
    const staleStage = '77777777-7777-4777-8777-777777777777.stage';
    const ambiguousFile = 'readme-ambiguous.bin';

    fs.writeFileSync(path.join(privateDir, orphanKey), 'orphan');
    fs.writeFileSync(path.join(privateDir, trackedKey), 'tracked');
    fs.writeFileSync(path.join(privateDir, '_staging', staleStage), 'stale');
    fs.writeFileSync(path.join(privateDir, ambiguousFile), 'ambiguous');

    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      nowFn: () => Date.now() + 7200000, // 2 hours ahead so mtimes exceed 1h grace period
    });

    const report = await storage.detectOrphanFiles({
      knownStorageKeys: new Set([trackedKey]),
      gracePeriodMs: 3600000,
    });
    assert.deepEqual(report.untrackedStorageKeys, [orphanKey]);
    assert.deepEqual(report.staleStagingFiles, [staleStage]);
    assert.deepEqual(report.unexpectedEntries, [ambiguousFile]);
    // Files remain preserved for explicit operator review
    assert.equal(fs.existsSync(path.join(privateDir, orphanKey)), true);
    assert.equal(fs.existsSync(path.join(privateDir, ambiguousFile)), true);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('M1/L4: cleanupStagedFile and storeStagedFile enforce _staging containment, idempotency, and size-change checks', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-stage-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-stage-outside-'));

  try {
    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
    });

    const stagedPath = await storage.createStagingFilePath();
    fs.writeFileSync(stagedPath, createValidPdfBuffer('valid staged'));

    // Cleanup works and is idempotent on ENOENT
    assert.deepEqual(await storage.cleanupStagedFile(stagedPath), { deleted: true });
    assert.equal(fs.existsSync(stagedPath), false);
    assert.deepEqual(await storage.cleanupStagedFile(stagedPath), {
      deleted: false,
      reason: 'NOT_FOUND',
    });

    // Reject traversal, arbitrary filenames, and outside paths without deleting anything outside
    const outsideStage = path.join(outsideDir, '11111111-1111-4111-8111-111111111111.stage');
    fs.writeFileSync(outsideStage, 'keep-outside');

    for (const badPath of [
      '',
      path.join(privateDir, '_staging', 'not-a-uuid.txt'),
      path.join(privateDir, '22222222-2222-4222-8222-222222222222.stage'),
      path.join(privateDir, '_staging', '..', '33333333-3333-4333-8333-333333333333.stage'),
      outsideStage,
    ]) {
      await assert.rejects(
        () => storage.cleanupStagedFile(badPath),
        (err) => err instanceof AppError && err.statusCode === 400
      );
      await assert.rejects(
        () =>
          storage.storeStagedFile({
            stagedFilePath: badPath,
            originalFilename: 'doc.pdf',
            declaredMimeType: 'application/pdf',
          }),
        (err) => err instanceof AppError && err.statusCode === 400
      );
    }
    assert.equal(fs.existsSync(outsideStage), true);

    // Symlink inside _staging rejected without deleting target
    const linkStage = await storage.createStagingFilePath();
    let stageSymlinkCreated = false;
    try {
      fs.symlinkSync(outsideStage, linkStage, 'file');
      stageSymlinkCreated = true;
    } catch {
      // Unprivileged Windows without Developer Mode may forbid file symlinks.
    }
    if (stageSymlinkCreated) {
      await assert.rejects(() => storage.cleanupStagedFile(linkStage));
      await assert.rejects(() =>
        storage.storeStagedFile({
          stagedFilePath: linkStage,
          originalFilename: 'doc.pdf',
          declaredMimeType: 'application/pdf',
        })
      );
      assert.equal(fs.existsSync(outsideStage), true);
      fs.unlinkSync(linkStage);
    }

    // Source size mismatch during read stream rejects cleanly and cleans staging file
    const sizeChangingStage = await storage.createStagingFilePath();
    const pdfPayload = createValidPdfBuffer('size-mismatch');
    fs.writeFileSync(sizeChangingStage, pdfPayload);
    const mismatchFsSync = {
      ...fs,
      createReadStream(p, opts) {
        const stream = fs.createReadStream(p, opts);
        return stream;
      },
    };
    const mismatchFsPromises = {
      ...fsp,
      async lstat(p) {
        const st = await fsp.lstat(p);
        if (p === path.resolve(sizeChangingStage)) {
          return {
            size: st.size + 10,
            isSymbolicLink: () => st.isSymbolicLink(),
            isFile: () => st.isFile(),
            isDirectory: () => st.isDirectory(),
          };
        }
        return st;
      },
    };
    const mismatchStorage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      fsPromises: mismatchFsPromises,
      fsSync: mismatchFsSync,
    });
    await assert.rejects(
      () =>
        mismatchStorage.storeStagedFile({
          stagedFilePath: sizeChangingStage,
          originalFilename: 'changed.pdf',
          declaredMimeType: 'application/pdf',
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
    );
    assert.equal(fs.existsSync(sizeChangingStage), false);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

test('L2/L4: concurrent uploads succeed without collision loss, and wx fallback handles success, collisions, stream errors, and cleanup errors', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-wx-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });

  try {
    // 1. Concurrent Promise.all uploads
    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      logger,
    });
    const payloads = Array.from({ length: 8 }, (_, idx) => createValidPdfBuffer(`parallel-${idx}`));
    const results = await Promise.all(
      payloads.map((buf, idx) =>
        storage.storeBuffer({
          buffer: buf,
          originalFilename: `doc-${idx}.pdf`,
          declaredMimeType: 'application/pdf',
        })
      )
    );
    const uniqueKeys = new Set(results.map((r) => r.storageKey));
    assert.equal(uniqueKeys.size, 8);
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // 2. EXDEV triggers wx fallback and collision retry succeeds cleanly
    const collidingUuid = 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa';
    const freshUuid = 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb';
    let uuidSeq = 0;
    const exdevFsPromises = {
      ...fsp,
      async link() {
        const err = new Error('EXDEV: cross-device link not permitted');
        err.code = 'EXDEV';
        throw err;
      },
    };
    const wxStorage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      fsPromises: exdevFsPromises,
      uuidFn: () => {
        uuidSeq += 1;
        if (uuidSeq === 2) return collidingUuid;
        if (uuidSeq === 3) return freshUuid;
        return crypto.randomUUID();
      },
      logger,
    });

    const existingSentinel = createValidPdfBuffer('KEEP EXISTING WX');
    fs.writeFileSync(path.join(privateDir, `${collidingUuid}.pdf`), existingSentinel);

    const wxPayload = createValidPdfBuffer('WX FALLBACK OK');
    const wxStored = await wxStorage.storeBuffer({
      buffer: wxPayload,
      originalFilename: 'fallback.pdf',
      declaredMimeType: 'application/pdf',
    });
    assert.equal(wxStored.storageKey, `${freshUuid}.pdf`);
    assert.deepEqual(fs.readFileSync(path.join(privateDir, `${collidingUuid}.pdf`)), existingSentinel);
    assert.deepEqual(fs.readFileSync(path.join(privateDir, wxStored.storageKey)), wxPayload);

    // 3. Source read stream error during wx fallback cleans partial target file safely
    const { Readable } = await import('node:stream');
    const failingReadStorage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      fsPromises: exdevFsPromises,
      fsSync: {
        ...fs,
        createReadStream(p, opts) {
          // Only fail on the promotion read stream (no highWaterMark option), allow inspectStagedContent first.
          if (opts?.highWaterMark) {
            return fs.createReadStream(p, opts);
          }
          return new Readable({
            read() {
              this.destroy(Object.assign(new Error('EIO: read broken'), { code: 'EIO' }));
            },
          });
        },
      },
      logger,
    });
    const beforeFiles = new Set(fs.readdirSync(privateDir));
    await assert.rejects(
      () =>
        failingReadStorage.storeBuffer({
          buffer: createValidPdfBuffer('read-fail'),
          originalFilename: 'read-fail.pdf',
          declaredMimeType: 'application/pdf',
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
    );
    assert.deepEqual(new Set(fs.readdirSync(privateDir)), beforeFiles);
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // 4. Destination write stream error + partial unlink failure logs safely without masking error
    const { Writable } = await import('node:stream');
    const failingWriteAndUnlinkFs = {
      ...exdevFsPromises,
      async open(p, flags, mode) {
        if (String(flags) === 'wx' && p.endsWith('.pdf')) {
          return {
            createWriteStream() {
              return new Writable({
                write(_chunk, _enc, cb) {
                  cb(Object.assign(new Error('ENOSPC: write broken'), { code: 'ENOSPC' }));
                },
              });
            },
            async close() {},
          };
        }
        return fsp.open(p, flags, mode);
      },
      async unlink(p) {
        if (p.endsWith('.pdf')) {
          throw Object.assign(new Error(`EACCES: cannot unlink ${p}`), { code: 'EACCES' });
        }
        return fsp.unlink(p);
      },
    };
    const writeErrStorage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      fsPromises: failingWriteAndUnlinkFs,
      logger,
    });
    await assert.rejects(
      () =>
        writeErrStorage.storeBuffer({
          buffer: createValidPdfBuffer('write-fail'),
          originalFilename: 'write-fail.pdf',
          declaredMimeType: 'application/pdf',
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
    );
    assert.equal(stream.lines.join('\n').includes('cleanup_partial_fallback'), true);
    assert.equal(stream.lines.join('\n').includes(privateDir), false);
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});

test('Phase 7: openStoredFileStream streams validated PDF, PNG, JPEG, and multi-byte UTF-8 and blocks tampered/missing/symlink targets', async () => {
  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-storage-open-'));
  const outsideDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-open-outside-'));
  const outsideFile = path.join(outsideDir, 'outside.pdf');
  fs.writeFileSync(outsideFile, createValidPdfBuffer('outside secret'));

  async function collectStream(readStream) {
    const chunks = [];
    for await (const chunk of readStream) {
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  try {
    const storage = createStorageService({
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
    });

    const pngBuf = Buffer.from([
      0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
      0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
      0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01,
      0x08, 0x02, 0x00, 0x00, 0x00, 0x90, 0x77, 0x53,
      0xde, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e,
      0x44, 0xae, 0x42, 0x60, 0x82,
    ]);
    const jpegBuf = Buffer.from([
      0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46,
      0x49, 0x46, 0x00, 0x01, 0x01, 0x01, 0x00, 0x48,
      0x00, 0x48, 0x00, 0x00, 0xff, 0xd9,
    ]);
    // Split a 3-byte UTF-8 Euro sign across byte index 1024 (the head probe boundary)
    const multiByteUtf8 = Buffer.from(`${'a'.repeat(1023)}€${'z'.repeat(200)}`, 'utf8');
    const pdfBuf = createValidPdfBuffer('Phase 7 Stream OK');

    const storedPdf = await storage.storeBuffer({
      buffer: pdfBuf,
      originalFilename: 'doc.pdf',
      declaredMimeType: 'application/pdf',
    });
    const storedPng = await storage.storeBuffer({
      buffer: pngBuf,
      originalFilename: 'img.png',
      declaredMimeType: 'image/png',
    });
    const storedJpeg = await storage.storeBuffer({
      buffer: jpegBuf,
      originalFilename: 'photo.jpg',
      declaredMimeType: 'image/jpeg',
    });
    const storedTxt = await storage.storeBuffer({
      buffer: multiByteUtf8,
      originalFilename: 'notes.txt',
      declaredMimeType: 'text/plain',
    });

    for (const [stored, expectedMime, expectedBuf] of [
      [storedPdf, 'application/pdf', pdfBuf],
      [storedPng, 'image/png', pngBuf],
      [storedJpeg, 'image/jpeg', jpegBuf],
      [storedTxt, 'text/plain', multiByteUtf8],
    ]) {
      const opened = await storage.openStoredFileStream({
        storageKey: stored.storageKey,
        expectedMimeType: expectedMime,
        expectedSizeBytes: expectedBuf.length,
      });
      assert.equal(opened.sizeBytes, expectedBuf.length);
      const streamedBytes = await collectStream(opened.stream);
      assert.deepEqual(streamedBytes, expectedBuf);
    }

    // Missing physical file -> 500 STORAGE_ERROR
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: '88888888-8888-4888-8888-888888888888.pdf',
          expectedMimeType: 'application/pdf',
          expectedSizeBytes: 100,
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR' && !err.message.includes(privateDir)
    );

    // Invalid storageKey -> 400 VALIDATION_ERROR
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: '../escape.pdf',
          expectedMimeType: 'application/pdf',
          expectedSizeBytes: 10,
        }),
      (err) => err instanceof AppError && err.statusCode === 400 && err.code === 'VALIDATION_ERROR'
    );

    // Size mismatch -> 500 STORAGE_ERROR
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: storedPdf.storageKey,
          expectedMimeType: 'application/pdf',
          expectedSizeBytes: pdfBuf.length + 1,
        }),
      (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
    );

    // Disallowed MIME / metadata tampering -> 415 UNSUPPORTED_MEDIA_TYPE
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: storedPdf.storageKey,
          expectedMimeType: 'text/html',
          expectedSizeBytes: pdfBuf.length,
        }),
      (err) => err instanceof AppError && err.statusCode === 415 && err.code === 'UNSUPPORTED_MEDIA_TYPE'
    );

    // Tampered stored bytes masquerading as text/plain (active HTML) -> 415 UNSUPPORTED_MEDIA_TYPE
    const htmlAttack = Buffer.from('<!-- bypass --><script>alert(1)</script>', 'utf8');
    fs.writeFileSync(path.join(privateDir, storedTxt.storageKey), htmlAttack);
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: storedTxt.storageKey,
          expectedMimeType: 'text/plain',
          expectedSizeBytes: htmlAttack.length,
        }),
      (err) => err instanceof AppError && err.statusCode === 415 && err.code === 'UNSUPPORTED_MEDIA_TYPE'
    );

    // Tampered PDF missing EOF trailer -> 415 UNSUPPORTED_MEDIA_TYPE
    const truncatedPdf = Buffer.from('%PDF-1.4\n1 0 obj\n', 'ascii');
    fs.writeFileSync(path.join(privateDir, storedPdf.storageKey), truncatedPdf);
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: storedPdf.storageKey,
          expectedMimeType: 'application/pdf',
          expectedSizeBytes: truncatedPdf.length,
        }),
      (err) => err instanceof AppError && err.statusCode === 415 && err.code === 'UNSUPPORTED_MEDIA_TYPE'
    );

    // Symlink target rejection (where OS permits creating symlinks)
    const symlinkKey = '99999999-9999-4999-8999-999999999999.pdf';
    const symlinkPath = path.join(privateDir, symlinkKey);
    let symlinkCreated = false;
    try {
      fs.symlinkSync(outsideFile, symlinkPath, 'file');
      symlinkCreated = true;
    } catch {
      // Unprivileged Windows environments may forbid file symlinks.
    }
    if (symlinkCreated) {
      await assert.rejects(
        () =>
          storage.openStoredFileStream({
            storageKey: symlinkKey,
            expectedMimeType: 'application/pdf',
            expectedSizeBytes: fs.statSync(outsideFile).size,
          }),
        (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
      );
    }

    // Junction directory root rejection
    const linkParent = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-open-junc-'));
    const linkRoot = path.join(linkParent, 'alias');
    try {
      fs.symlinkSync(privateDir, linkRoot, process.platform === 'win32' ? 'junction' : 'dir');
      const linkStorage = createStorageService({ privateDir: linkRoot, maxDocumentSizeBytes: 1024 * 1024 });
      await assert.rejects(
        () =>
          linkStorage.openStoredFileStream({
            storageKey: storedPng.storageKey,
            expectedMimeType: 'image/png',
            expectedSizeBytes: pngBuf.length,
          }),
        (err) => err instanceof AppError && err.statusCode === 500 && err.code === 'STORAGE_ERROR'
      );
    } finally {
      fs.rmSync(linkParent, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
    fs.rmSync(outsideDir, { recursive: true, force: true });
  }
});

function createFakeS3Client({ objects = new Map(), forcePutPreconditionFailures = 0 } = {}) {
  const recordedCommands = [];
  let remainingPreconditionFailures = forcePutPreconditionFailures;

  async function readBodyToBuffer(body) {
    if (Buffer.isBuffer(body)) return body;
    const chunks = [];
    for await (const chunk of body) {
      chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  return {
    objects,
    recordedCommands,
    async send(command) {
      const name = command?.constructor?.name;
      const input = command?.input ?? {};
      recordedCommands.push({ name, input });

      if (name === 'HeadObjectCommand') {
        const entry = objects.get(input.Key);
        if (!entry) {
          const err = new Error('NotFound');
          err.name = 'NotFound';
          err.$metadata = { httpStatusCode: 404 };
          throw err;
        }
        return {
          ContentLength: entry.buffer.length,
          ContentType: entry.contentType,
        };
      }

      if (name === 'PutObjectCommand') {
        if (remainingPreconditionFailures > 0) {
          remainingPreconditionFailures -= 1;
          const err = new Error('PreconditionFailed');
          err.name = 'PreconditionFailed';
          err.$metadata = { httpStatusCode: 412 };
          throw err;
        }
        if (input.IfNoneMatch === '*' && objects.has(input.Key)) {
          const err = new Error('PreconditionFailed');
          err.name = 'PreconditionFailed';
          err.$metadata = { httpStatusCode: 412 };
          throw err;
        }
        const buf = await readBodyToBuffer(input.Body);
        objects.set(input.Key, {
          buffer: buf,
          contentType: input.ContentType,
          lastModified: new Date(Date.now() - 7200000),
        });
        return { ETag: '"fixture-etag"' };
      }

      if (name === 'GetObjectCommand') {
        const entry = objects.get(input.Key);
        if (!entry) {
          const err = new Error('NoSuchKey');
          err.name = 'NoSuchKey';
          err.$metadata = { httpStatusCode: 404 };
          throw err;
        }
        let slice = entry.buffer;
        if (typeof input.Range === 'string') {
          const match = /^bytes=(\d+)-(\d+)$/.exec(input.Range);
          if (match) {
            const start = Number.parseInt(match[1], 10);
            const end = Number.parseInt(match[2], 10);
            slice = entry.buffer.subarray(start, end + 1);
          }
        }
        const { Readable } = await import('node:stream');
        return {
          ContentLength: slice.length,
          Body: Readable.from([slice]),
        };
      }

      if (name === 'DeleteObjectCommand') {
        objects.delete(input.Key);
        return {};
      }

      if (name === 'ListObjectsV2Command') {
        const prefix = input.Prefix ?? '';
        const contents = [];
        for (const [key, entry] of objects.entries()) {
          if (key.startsWith(prefix)) {
            contents.push({ Key: key, LastModified: entry.lastModified ?? new Date(0) });
          }
        }
        return {
          Contents: contents,
          IsTruncated: false,
        };
      }

      throw new Error(`Unexpected S3 command in test fake: ${name}`);
    },
  };
}

test('S3 private storage driver supports upload, conditional no-overwrite, verified range/stream read, idempotent delete, and orphan scan', async () => {
  async function collectStream(readStream) {
    const chunks = [];
    for await (const chunk of readStream) {
      chunks.push(Buffer.from(chunk));
    }
    return Buffer.concat(chunks);
  }

  const privateDir = fs.mkdtempSync(path.join(os.tmpdir(), 'tv-s3-stage-'));
  const stream = createCaptureStream();
  const logger = createLogger({ level: 'error', stream });
  const objects = new Map();

  try {
    // Verify default S3Client construction succeeds with Backblaze B2 options (without making network calls)
    const defaultClientStorage = createStorageService({
      driver: 's3',
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      s3: {
        endpoint: 'https://s3.us-west-004.backblazeb2.com',
        region: 'us-west-004',
        bucket: 'trustvault-private-bucket',
        accessKeyId: '004fixturekeyid',
        secretAccessKey: 'fixture-secret-key',
        forcePathStyle: true,
      },
      logger,
    });
    assert.equal(typeof defaultClientStorage.storeBuffer, 'function');

    const collidingUuid = '11111111-1111-4111-8111-111111111111';
    const secondUuid = '22222222-2222-4222-8222-222222222222';
    const thirdUuid = '33333333-3333-4333-8333-333333333333';
    let uuidSeq = 0;

    // Pre-populate first key to test HeadObject collision avoidance without overwriting
    const existingSentinel = createValidPdfBuffer('EXISTING SENTINEL IN S3');
    objects.set(`documents/${collidingUuid}.pdf`, {
      buffer: existingSentinel,
      contentType: 'application/pdf',
      lastModified: new Date(0),
    });

    // Also force one PutObject 412 PreconditionFailed race on secondUuid so retry moves to thirdUuid
    const fakeS3Client = createFakeS3Client({ objects, forcePutPreconditionFailures: 1 });
    const storage = createStorageService({
      driver: 's3',
      privateDir,
      maxDocumentSizeBytes: 1024 * 1024,
      s3: {
        bucket: 'trustvault-private-bucket',
        keyPrefix: 'documents',
      },
      s3Client: fakeS3Client,
      uuidFn: () => {
        uuidSeq += 1;
        // call 1 = staging uuid, call 2 = collidingUuid (HeadObject hit), call 3 = secondUuid (412 race), call 4 = thirdUuid
        if (uuidSeq === 2) return collidingUuid;
        if (uuidSeq === 3) return secondUuid;
        if (uuidSeq === 4) return thirdUuid;
        return crypto.randomUUID();
      },
      logger,
    });

    const pdfBuf = createValidPdfBuffer('Private Backblaze B2 Payload');
    const expectedSha = crypto.createHash('sha256').update(pdfBuf).digest('hex');

    const stored = await storage.storeBuffer({
      buffer: pdfBuf,
      originalFilename: 'Board-Report.pdf',
      declaredMimeType: 'application/pdf',
    });

    assert.equal(stored.storageKey, `${thirdUuid}.pdf`);
    assert.equal(stored.sha256Checksum, expectedSha);
    assert.equal(stored.sizeBytes, pdfBuf.length);
    assert.deepEqual(objects.get(`documents/${collidingUuid}.pdf`).buffer, existingSentinel);
    assert.deepEqual(objects.get(`documents/${thirdUuid}.pdf`).buffer, pdfBuf);

    // Local staging directory must be completely clean after upload
    assert.deepEqual(fs.readdirSync(path.join(privateDir, '_staging')), []);

    // Verify PutObject used private bucket + IfNoneMatch: '*'
    const putCmd = fakeS3Client.recordedCommands.filter((c) => c.name === 'PutObjectCommand').at(-1);
    assert.equal(putCmd.input.Bucket, 'trustvault-private-bucket');
    assert.equal(putCmd.input.Key, `documents/${thirdUuid}.pdf`);
    assert.equal(putCmd.input.IfNoneMatch, '*');
    assert.equal(putCmd.input.ContentLength, pdfBuf.length);

    // Verified S3 stream read works and streams exact bytes
    const opened = await storage.openStoredFileStream({
      storageKey: stored.storageKey,
      expectedMimeType: 'application/pdf',
      expectedSizeBytes: pdfBuf.length,
    });
    assert.equal(opened.sizeBytes, pdfBuf.length);
    assert.deepEqual(await collectStream(opened.stream), pdfBuf);

    // Tampered object content masquerading as text/plain must fail before stream returns -> 415
    const txtKey = '44444444-4444-4444-8444-444444444444.txt';
    const xssBuf = Buffer.from('<script>alert(1)</script>', 'utf8');
    objects.set(`documents/${txtKey}`, {
      buffer: xssBuf,
      contentType: 'text/plain',
      lastModified: new Date(0),
    });
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: txtKey,
          expectedMimeType: 'text/plain',
          expectedSizeBytes: xssBuf.length,
        }),
      (err) => err instanceof AppError && err.statusCode === 415 && err.code === 'UNSUPPORTED_MEDIA_TYPE'
    );

    // Orphan scan reports untracked keys read-only without deleting
    const orphans = await storage.detectOrphanFiles({
      knownStorageKeys: new Set([stored.storageKey]),
    });
    assert.equal(orphans.untrackedStorageKeys.includes(`${collidingUuid}.pdf`), true);
    assert.equal(orphans.untrackedStorageKeys.includes(txtKey), true);
    assert.equal(orphans.untrackedStorageKeys.includes(stored.storageKey), false);

    // Delete succeeds and is idempotent
    assert.deepEqual(await storage.deleteStoredFile(stored.storageKey), { deleted: true });
    assert.equal(objects.has(`documents/${stored.storageKey}`), false);
    assert.deepEqual(await storage.deleteStoredFile(stored.storageKey), {
      deleted: false,
      reason: 'NOT_FOUND',
    });

    // Missing object stream returns 500 STORAGE_ERROR safely without leaking bucket/key details
    await assert.rejects(
      () =>
        storage.openStoredFileStream({
          storageKey: stored.storageKey,
          expectedMimeType: 'application/pdf',
          expectedSizeBytes: pdfBuf.length,
        }),
      (err) =>
        err instanceof AppError &&
        err.statusCode === 500 &&
        err.code === 'STORAGE_ERROR' &&
        !err.message.includes('trustvault-private-bucket')
    );
  } finally {
    fs.rmSync(privateDir, { recursive: true, force: true });
  }
});
