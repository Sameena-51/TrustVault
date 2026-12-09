import crypto from 'node:crypto';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { pipeline } from 'node:stream/promises';
import { AppError } from '../utils/appError.js';
import {
  ALLOWED_DOCUMENT_TYPES,
  hasForbiddenControlChars,
  isValidJpegHeader,
  isValidJpegTail,
  isValidPdfHeader,
  isValidPdfTail,
  isValidPngHeader,
  isValidTextLeadingSample,
  normalizeDeclaredMimeType,
  validateMimeAndExtension,
} from '../utils/fileValidation.js';

export const STORAGE_KEY_PATTERN =
  /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}(\.[a-z0-9]{1,16})?$/;

const STAGING_DIR_NAME = '_staging';
const STAGING_FILE_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.stage$/;
const MAX_COLLISION_RETRIES = 3;
const HEADER_CAPTURE_BYTES = 1024;
const TAIL_CAPTURE_BYTES = 1024;

function normalizeForCompare(targetPath) {
  const resolved = path.resolve(targetPath);
  return process.platform === 'win32' ? resolved.toLowerCase() : resolved;
}

function isStrictlyInsideDir(rootDir, candidatePath) {
  const rel = path.relative(normalizeForCompare(rootDir), normalizeForCompare(candidatePath));
  return rel !== '' && !rel.startsWith('..') && !path.isAbsolute(rel);
}

function mapStorageFailure(err, operation, logger) {
  if (err instanceof AppError) {
    return err;
  }
  const errorCode = typeof err?.code === 'string' ? err.code : 'UNKNOWN';
  // Never include absolute filesystem paths in error messages or log metadata.
  logger?.error('Private storage operation failed', {
    operation,
    errorCode,
  });
  return new AppError('Document storage operation failed.', {
    statusCode: 500,
    code: 'STORAGE_ERROR',
  });
}

/**
 * Validate a server-generated storage key against documents.chk_documents_storage_key_safe.
 */
export function assertValidStorageKey(storageKey) {
  if (
    typeof storageKey !== 'string' ||
    storageKey.length > 255 ||
    storageKey.includes('/') ||
    storageKey.includes('\\') ||
    storageKey.includes('..') ||
    !STORAGE_KEY_PATTERN.test(storageKey)
  ) {
    throw new AppError('Invalid document storage key.', {
      statusCode: 400,
      code: 'VALIDATION_ERROR',
    });
  }
}

/**
 * Create the private document storage service.
 *
 * Security note (Windows NTFS): POSIX mode flags (0o700/0o600) are advisory on Windows NTFS and do not
 * isolate service accounts. Production Windows deployments must configure explicit NTFS ACLs on
 * PRIVATE_STORAGE_DIR restricting access solely to the runtime service account and administrators.
 */
export function createStorageService({
  privateDir,
  maxDocumentSizeBytes,
  uuidFn = crypto.randomUUID,
  fsPromises = fsp,
  fsSync = fs,
  nowFn = () => Date.now(),
  logger,
} = {}) {
  if (typeof privateDir !== 'string' || privateDir.trim().length === 0) {
    throw new Error('Storage service configuration error: privateDir is required.');
  }
  if (!Number.isSafeInteger(maxDocumentSizeBytes) || maxDocumentSizeBytes <= 0) {
    throw new Error('Storage service configuration error: maxDocumentSizeBytes must be a positive integer.');
  }
  if (typeof uuidFn !== 'function') {
    throw new Error('Storage service configuration error: uuidFn must be a function.');
  }

  const configuredRoot = path.resolve(privateDir);
  let verifiedRootRealPath = null;
  let verifiedStagingRealPath = null;

  async function verifyDirectoryNotSymlink(dirPath, expectedRealPath = null) {
    const stat = await fsPromises.lstat(dirPath);
    if (stat.isSymbolicLink() || !stat.isDirectory()) {
      throw new AppError('Storage root integrity check failed.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
    const real = await fsPromises.realpath(dirPath);
    if (
      expectedRealPath !== null &&
      normalizeForCompare(real) !== normalizeForCompare(expectedRealPath)
    ) {
      throw new AppError('Storage root path changed unexpectedly.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
    return real;
  }

  async function ensureStorageReady() {
    try {
      await fsPromises.mkdir(configuredRoot, { recursive: true, mode: 0o700 });
      const rootReal = await verifyDirectoryNotSymlink(configuredRoot, verifiedRootRealPath);
      if (verifiedRootRealPath === null) {
        verifiedRootRealPath = rootReal;
      }

      const stagingCandidate = path.join(rootReal, STAGING_DIR_NAME);
      if (!isStrictlyInsideDir(rootReal, stagingCandidate)) {
        throw new AppError('Storage staging containment check failed.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      await fsPromises.mkdir(stagingCandidate, { recursive: true, mode: 0o700 });
      const stagingReal = await verifyDirectoryNotSymlink(
        stagingCandidate,
        verifiedStagingRealPath
      );
      if (verifiedStagingRealPath === null) {
        verifiedStagingRealPath = stagingReal;
      }

      return { rootReal, stagingReal };
    } catch (err) {
      throw mapStorageFailure(err, 'ensure_storage_ready', logger);
    }
  }

  async function assertValidStagedFilePath(stagedFilePath) {
    if (typeof stagedFilePath !== 'string' || stagedFilePath.trim().length === 0) {
      throw new AppError('Staged file reference is missing.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    const { stagingReal } = await ensureStorageReady();
    const basename = path.basename(stagedFilePath);
    if (!STAGING_FILE_PATTERN.test(basename)) {
      throw new AppError('Invalid staging file reference.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    const resolved = path.resolve(stagedFilePath);
    if (!isStrictlyInsideDir(stagingReal, resolved)) {
      throw new AppError('Staging file path escapes private storage boundary.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    const st = await fsPromises.lstat(resolved);
    if (st.isSymbolicLink() || !st.isFile()) {
      throw new AppError('Staged upload is not a regular file.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    const realStaged = await fsPromises.realpath(resolved);
    if (normalizeForCompare(realStaged) !== normalizeForCompare(resolved)) {
      throw new AppError('Staged upload symlink resolution rejected.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    return { stagedPath: realStaged, initialSize: st.size };
  }

  async function resolveContainedTargetPath(storageKey) {
    assertValidStorageKey(storageKey);
    const { rootReal } = await ensureStorageReady();
    const candidate = path.resolve(rootReal, storageKey);
    if (
      !isStrictlyInsideDir(rootReal, candidate) ||
      normalizeForCompare(path.dirname(candidate)) !== normalizeForCompare(rootReal)
    ) {
      throw new AppError('Storage key escapes private root boundary.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    return { rootReal, targetPath: candidate };
  }

  async function safeUnlinkNonSymlink(filePath, expectedParentDir, operation) {
    try {
      const resolved = path.resolve(filePath);
      if (!isStrictlyInsideDir(expectedParentDir, resolved)) {
        throw new AppError('Cleanup path escapes private storage boundary.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      const st = await fsPromises.lstat(resolved);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new AppError('Refusing to remove non-regular file or symlink.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      await fsPromises.unlink(resolved);
      return { deleted: true };
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return { deleted: false, reason: 'NOT_FOUND' };
      }
      throw mapStorageFailure(err, operation, logger);
    }
  }

  /**
   * Allocate an isolated temporary file path inside the private staging directory.
   */
  async function createStagingFilePath() {
    const { stagingReal } = await ensureStorageReady();
    const id = String(uuidFn()).toLowerCase();
    const name = `${id}.stage`;
    if (!STAGING_FILE_PATTERN.test(name)) {
      throw new AppError('Generated staging key failed format check.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
    const stagedPath = path.join(stagingReal, name);
    if (!isStrictlyInsideDir(stagingReal, stagedPath)) {
      throw new AppError('Staging path containment check failed.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
    return stagedPath;
  }

  async function inspectStagedContent({ stagedPath, initialSize, expectedKind }) {
    if (initialSize === 0) {
      throw new AppError('Uploaded file must not be empty.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (initialSize > maxDocumentSizeBytes) {
      throw new AppError('Uploaded file exceeds the maximum allowed document size.', {
        statusCode: 413,
        code: 'PAYLOAD_TOO_LARGE',
      });
    }

    const hash = crypto.createHash('sha256');
    const textDecoder = expectedKind === 'text' ? new TextDecoder('utf-8', { fatal: true }) : null;
    let totalBytes = 0;
    let headerBuffer = Buffer.alloc(0);
    let tailBuffer = Buffer.alloc(0);
    let leadingTextChecked = false;
    let leadingTextPrefix = '';

    await new Promise((resolve, reject) => {
      const stream = fsSync.createReadStream(stagedPath, { highWaterMark: 64 * 1024 });
      stream.on('data', (chunk) => {
        try {
          totalBytes += chunk.length;
          if (totalBytes > maxDocumentSizeBytes) {
            stream.destroy(
              new AppError('Uploaded file exceeds the maximum allowed document size.', {
                statusCode: 413,
                code: 'PAYLOAD_TOO_LARGE',
              })
            );
            return;
          }

          hash.update(chunk);

          if (headerBuffer.length < HEADER_CAPTURE_BYTES) {
            const needed = HEADER_CAPTURE_BYTES - headerBuffer.length;
            headerBuffer = Buffer.concat([headerBuffer, chunk.subarray(0, needed)]);
          }

          if (chunk.length >= TAIL_CAPTURE_BYTES) {
            tailBuffer = Buffer.from(chunk.subarray(chunk.length - TAIL_CAPTURE_BYTES));
          } else {
            const combined = Buffer.concat([tailBuffer, chunk]);
            tailBuffer =
              combined.length > TAIL_CAPTURE_BYTES
                ? combined.subarray(combined.length - TAIL_CAPTURE_BYTES)
                : combined;
          }

          if (textDecoder) {
            if (chunk.includes(0x00)) {
              stream.destroy(
                new AppError('File content signature does not match an allowed document format.', {
                  statusCode: 415,
                  code: 'UNSUPPORTED_MEDIA_TYPE',
                })
              );
              return;
            }
            const decodedPart = textDecoder.decode(chunk, { stream: true });
            if (hasForbiddenControlChars(decodedPart, { allowWhitespaceControls: true })) {
              stream.destroy(
                new AppError('File content signature does not match an allowed document format.', {
                  statusCode: 415,
                  code: 'UNSUPPORTED_MEDIA_TYPE',
                })
              );
              return;
            }
            if (!leadingTextChecked) {
              leadingTextPrefix += decodedPart;
              if (leadingTextPrefix.trimStart().length >= 512) {
                leadingTextChecked = true;
                if (!isValidTextLeadingSample(leadingTextPrefix)) {
                  stream.destroy(
                    new AppError(
                      'File content signature does not match an allowed document format.',
                      {
                        statusCode: 415,
                        code: 'UNSUPPORTED_MEDIA_TYPE',
                      }
                    )
                  );
                }
              }
            }
          }
        } catch (err) {
          stream.destroy(err);
        }
      });

      stream.on('error', (err) => {
        if (err instanceof AppError) {
          reject(err);
        } else if (err instanceof TypeError) {
          reject(
            new AppError('File content signature does not match an allowed document format.', {
              statusCode: 415,
              code: 'UNSUPPORTED_MEDIA_TYPE',
            })
          );
        } else {
          reject(mapStorageFailure(err, 'read_staged_stream', logger));
        }
      });

      stream.on('end', resolve);
    });

    if (totalBytes === 0) {
      throw new AppError('Uploaded file must not be empty.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }
    if (totalBytes !== initialSize) {
      throw new AppError('Uploaded file changed unexpectedly during verification.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }

    if (textDecoder) {
      let trailing;
      try {
        trailing = textDecoder.decode();
      } catch {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      if (hasForbiddenControlChars(trailing, { allowWhitespaceControls: true })) {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      if (!leadingTextChecked && !isValidTextLeadingSample(leadingTextPrefix + trailing)) {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
    } else if (expectedKind === 'pdf') {
      if (totalBytes < 16 || !isValidPdfHeader(headerBuffer) || !isValidPdfTail(tailBuffer)) {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
    } else if (expectedKind === 'png') {
      if (totalBytes < 29 || !isValidPngHeader(headerBuffer)) {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
    } else if (expectedKind === 'jpeg') {
      if (totalBytes < 6 || !isValidJpegHeader(headerBuffer) || !isValidJpegTail(tailBuffer)) {
        throw new AppError('File content signature does not match an allowed document format.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
    }

    return {
      sha256Checksum: hash.digest('hex'),
      sizeBytes: totalBytes,
    };
  }

  async function promoteWithoutOverwrite(stagedPath, targetPath, expectedBytes) {
    // Re-verify root directory before atomic link/create so directory replacement is detected.
    await verifyDirectoryNotSymlink(configuredRoot, verifiedRootRealPath);

    try {
      await fsPromises.link(stagedPath, targetPath);
    } catch (err) {
      if (err?.code === 'EEXIST') {
        throw err;
      }
      // Fallback for filesystems disallowing hardlinks: exclusive open (wx) + pipeline copy.
      if (err?.code === 'EXDEV' || err?.code === 'EPERM' || err?.code === 'ENOTSUP') {
        const handle = await fsPromises.open(targetPath, 'wx', 0o600);
        let copyCompleted = false;
        try {
          const reader = fsSync.createReadStream(stagedPath);
          const writer = handle.createWriteStream();
          await pipeline(reader, writer);
          copyCompleted = true;
        } finally {
          await handle.close().catch(() => {});
          if (!copyCompleted) {
            await fsPromises.unlink(targetPath).catch((unlinkErr) => {
              if (unlinkErr?.code !== 'ENOENT') {
                logger?.error('Failed removing partial target file after copy error', {
                  operation: 'cleanup_partial_fallback',
                  errorCode: typeof unlinkErr?.code === 'string' ? unlinkErr.code : 'UNKNOWN',
                });
              }
            });
          }
        }
      } else {
        throw err;
      }
    }

    const promotedStat = await fsPromises.lstat(targetPath);
    if (promotedStat.isSymbolicLink() || !promotedStat.isFile() || promotedStat.size !== expectedBytes) {
      await fsPromises.unlink(targetPath).catch(() => {});
      throw new AppError('Promoted private file verification failed.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
  }

  /**
   * Validate a staged upload file on disk, compute SHA-256 checksum & size, and promote atomically
   * without overwriting existing files. Cleans up staging files in all outcomes.
   */
  async function storeStagedFile({ stagedFilePath, originalFilename, declaredMimeType } = {}) {
    let stagingRootForCleanup = null;
    try {
      const { stagingReal } = await ensureStorageReady();
      stagingRootForCleanup = stagingReal;

      const { originalFilename: safeOriginalFilename, expectedType } = validateMimeAndExtension({
        originalFilename,
        declaredMimeType,
      });

      const { stagedPath, initialSize } = await assertValidStagedFilePath(stagedFilePath);
      const { sha256Checksum, sizeBytes } = await inspectStagedContent({
        stagedPath,
        initialSize,
        expectedKind: expectedType.kind,
      });

      let lastCollisionErr = null;
      for (let attempt = 0; attempt < MAX_COLLISION_RETRIES; attempt += 1) {
        const candidateKey = `${String(uuidFn()).toLowerCase()}${expectedType.canonicalExtension}`;
        assertValidStorageKey(candidateKey);
        const { targetPath } = await resolveContainedTargetPath(candidateKey);

        try {
          await promoteWithoutOverwrite(stagedPath, targetPath, sizeBytes);
          return Object.freeze({
            storageKey: candidateKey,
            originalFilename: safeOriginalFilename,
            mimeType: expectedType.mimeType,
            sizeBytes,
            sha256Checksum,
          });
        } catch (err) {
          if (err?.code === 'EEXIST') {
            lastCollisionErr = err;
            continue;
          }
          throw mapStorageFailure(err, 'promote', logger);
        }
      }

      throw mapStorageFailure(lastCollisionErr ?? new Error('Storage key collision'), 'promote_collision', logger);
    } catch (err) {
      throw mapStorageFailure(err, 'store_staged_file', logger);
    } finally {
      if (typeof stagedFilePath === 'string' && stagingRootForCleanup) {
        await safeUnlinkNonSymlink(stagedFilePath, stagingRootForCleanup, 'cleanup_staging').catch(
          () => {}
        );
      }
    }
  }

  /**
   * Stage an in-memory buffer safely via staging file and execute the same validation & promotion flow.
   */
  async function storeBuffer({ buffer, originalFilename, declaredMimeType } = {}) {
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
    if (buffer.length > maxDocumentSizeBytes) {
      throw new AppError('Uploaded file exceeds the maximum allowed document size.', {
        statusCode: 413,
        code: 'PAYLOAD_TOO_LARGE',
      });
    }

    const stagedPath = await createStagingFilePath();
    try {
      const handle = await fsPromises.open(stagedPath, 'wx', 0o600);
      try {
        await handle.writeFile(buffer);
      } finally {
        await handle.close();
      }
    } catch (err) {
      const { stagingReal } = await ensureStorageReady().catch(() => ({ stagingReal: null }));
      if (stagingReal) {
        await safeUnlinkNonSymlink(stagedPath, stagingReal, 'cleanup_stage_write_error').catch(() => {});
      }
      throw mapStorageFailure(err, 'stage_buffer_write', logger);
    }

    return storeStagedFile({
      stagedFilePath: stagedPath,
      originalFilename,
      declaredMimeType,
    });
  }

  /**
   * Idempotently remove a temporary staged upload file after validating canonical _staging containment
   * and rejecting symlinks or arbitrary paths.
   */
  async function cleanupStagedFile(stagedFilePath) {
    if (typeof stagedFilePath !== 'string' || stagedFilePath.trim().length === 0) {
      throw new AppError('Invalid staging file reference.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    const { stagingReal } = await ensureStorageReady();
    const resolved = path.resolve(stagedFilePath);
    const basename = path.basename(resolved);
    if (
      !STAGING_FILE_PATTERN.test(basename) ||
      !isStrictlyInsideDir(stagingReal, resolved) ||
      normalizeForCompare(path.dirname(resolved)) !== normalizeForCompare(stagingReal)
    ) {
      throw new AppError('Staging file path escapes private storage boundary.', {
        statusCode: 400,
        code: 'VALIDATION_ERROR',
      });
    }

    try {
      const st = await fsPromises.lstat(resolved);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new AppError('Refusing to remove non-regular file or symlink.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      const realStaged = await fsPromises.realpath(resolved);
      if (normalizeForCompare(realStaged) !== normalizeForCompare(resolved)) {
        throw new AppError('Staged upload symlink resolution rejected.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      await fsPromises.unlink(resolved);
      return { deleted: true };
    } catch (err) {
      if (err?.code === 'ENOENT') {
        return { deleted: false, reason: 'NOT_FOUND' };
      }
      throw mapStorageFailure(err, 'cleanup_staged_file', logger);
    }
  }

  /**
   * Idempotently remove a promoted private file by validated storageKey without following symlinks.
   */
  async function deleteStoredFile(storageKey) {
    try {
      const { rootReal, targetPath } = await resolveContainedTargetPath(storageKey);
      return await safeUnlinkNonSymlink(targetPath, rootReal, 'delete_stored_file');
    } catch (err) {
      throw mapStorageFailure(err, 'delete_stored_file', logger);
    }
  }

  /**
   * Inspect private storage read-only to report stale staging artifacts, untracked UUID storage files,
   * or unexpected entries without automatically deleting ambiguous files.
   */
  async function detectOrphanFiles({
    knownStorageKeys = new Set(),
    gracePeriodMs = 3600000,
  } = {}) {
    const knownSet = knownStorageKeys instanceof Set ? knownStorageKeys : new Set(knownStorageKeys);
    const { rootReal, stagingReal } = await ensureStorageReady();
    const cutoffMs = nowFn() - gracePeriodMs;

    const untrackedStorageKeys = [];
    const staleStagingFiles = [];
    const unexpectedEntries = [];

    const rootEntries = await fsPromises.readdir(rootReal, { withFileTypes: true });
    for (const entry of rootEntries) {
      if (entry.name === STAGING_DIR_NAME || entry.name === '.gitkeep') {
        continue;
      }
      const fullPath = path.join(rootReal, entry.name);
      const st = await fsPromises.lstat(fullPath);
      if (st.isSymbolicLink() || !st.isFile() || !STORAGE_KEY_PATTERN.test(entry.name)) {
        unexpectedEntries.push(entry.name);
        continue;
      }
      if (!knownSet.has(entry.name) && st.mtimeMs <= cutoffMs) {
        untrackedStorageKeys.push(entry.name);
      }
    }

    const stagingEntries = await fsPromises.readdir(stagingReal, { withFileTypes: true });
    for (const entry of stagingEntries) {
      const fullPath = path.join(stagingReal, entry.name);
      const st = await fsPromises.lstat(fullPath);
      if (!st.isSymbolicLink() && st.isFile() && STAGING_FILE_PATTERN.test(entry.name)) {
        if (st.mtimeMs <= cutoffMs) {
          staleStagingFiles.push(entry.name);
        }
      } else {
        unexpectedEntries.push(`${STAGING_DIR_NAME}/${entry.name}`);
      }
    }

    return Object.freeze({
      untrackedStorageKeys: Object.freeze(untrackedStorageKeys),
      staleStagingFiles: Object.freeze(staleStagingFiles),
      unexpectedEntries: Object.freeze(unexpectedEntries),
    });
  }

  const ALLOWED_STREAM_MIME_MAP = new Map(
    Object.values(ALLOWED_DOCUMENT_TYPES).map((entry) => [entry.mimeType, entry])
  );

  async function verifyStoredFileHandle({ handle, size, expectedKind }) {
    if (size <= 0) {
      throw new AppError('Stored document content is empty.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }
    if (size > maxDocumentSizeBytes) {
      throw new AppError('Stored document exceeds the maximum allowed document size.', {
        statusCode: 500,
        code: 'STORAGE_ERROR',
      });
    }

    const headLen = Math.min(HEADER_CAPTURE_BYTES, size);
    const headBuf = Buffer.alloc(headLen);
    const { bytesRead: headRead } = await handle.read(headBuf, 0, headLen, 0);
    const headSlice = headBuf.subarray(0, headRead);

    let tailSlice = headSlice;
    if (expectedKind === 'pdf' || expectedKind === 'jpeg') {
      if (size > headLen) {
        const tailLen = Math.min(TAIL_CAPTURE_BYTES, size);
        const tailOffset = size - tailLen;
        const tailBuf = Buffer.alloc(tailLen);
        const { bytesRead: tailRead } = await handle.read(tailBuf, 0, tailLen, tailOffset);
        tailSlice = tailBuf.subarray(0, tailRead);
      }
    }

    if (expectedKind === 'pdf') {
      if (size < 16 || !isValidPdfHeader(headSlice) || !isValidPdfTail(tailSlice)) {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      return;
    }

    if (expectedKind === 'png') {
      if (size < 29 || !isValidPngHeader(headSlice)) {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      return;
    }

    if (expectedKind === 'jpeg') {
      if (size < 6 || !isValidJpegHeader(headSlice) || !isValidJpegTail(tailSlice)) {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      return;
    }

    if (expectedKind === 'text') {
      if (headSlice.includes(0x00)) {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      let decoded;
      try {
        // Streaming decode prevents throwing on a multi-byte UTF-8 sequence split at HEADER_CAPTURE_BYTES.
        const textDecoder = new TextDecoder('utf-8', { fatal: true });
        decoded = textDecoder.decode(headSlice, { stream: size > headLen });
      } catch {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
      if (
        hasForbiddenControlChars(decoded, { allowWhitespaceControls: true }) ||
        !isValidTextLeadingSample(decoded)
      ) {
        throw new AppError('Stored document failed format verification.', {
          statusCode: 415,
          code: 'UNSUPPORTED_MEDIA_TYPE',
        });
      }
    }
  }

  /**
   * Open a verified read-only stream for an existing private stored document using a contained
   * server-generated storageKey, re-verifying non-symlink integrity, size, and safe file header bytes.
   */
  async function openStoredFileStream({
    storageKey,
    expectedMimeType,
    expectedSizeBytes,
  } = {}) {
    const normalizedMime = normalizeDeclaredMimeType(expectedMimeType);
    const typeSpec = ALLOWED_STREAM_MIME_MAP.get(normalizedMime);
    if (!typeSpec) {
      throw new AppError('Stored document MIME type is not permitted for delivery.', {
        statusCode: 415,
        code: 'UNSUPPORTED_MEDIA_TYPE',
      });
    }

    const { rootReal, targetPath } = await resolveContainedTargetPath(storageKey);

    let handle = null;
    try {
      await verifyDirectoryNotSymlink(configuredRoot, verifiedRootRealPath);
      const st = await fsPromises.lstat(targetPath);
      if (st.isSymbolicLink() || !st.isFile()) {
        throw new AppError('Stored document target is not a regular file.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      const realTarget = await fsPromises.realpath(targetPath);
      if (
        !isStrictlyInsideDir(rootReal, realTarget) ||
        normalizeForCompare(realTarget) !== normalizeForCompare(targetPath)
      ) {
        throw new AppError('Stored document symlink resolution rejected.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }

      handle = await fsPromises.open(realTarget, 'r');
      const fdStat = await handle.stat();
      if (!fdStat.isFile()) {
        throw new AppError('Stored document handle is not a regular file.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }
      if (
        expectedSizeBytes !== undefined &&
        (!Number.isSafeInteger(expectedSizeBytes) || fdStat.size !== expectedSizeBytes)
      ) {
        throw new AppError('Stored document size does not match verified metadata.', {
          statusCode: 500,
          code: 'STORAGE_ERROR',
        });
      }

      await verifyStoredFileHandle({
        handle,
        size: fdStat.size,
        expectedKind: typeSpec.kind,
      });

      const stream = handle.createReadStream({ start: 0, highWaterMark: 64 * 1024 });
      // Stream owns closing the underlying handle once returned (default autoClose: true).
      handle = null;

      return {
        stream,
        sizeBytes: fdStat.size,
        mimeType: typeSpec.mimeType,
        kind: typeSpec.kind,
      };
    } catch (err) {
      if (handle) {
        await handle.close().catch(() => {});
      }
      throw mapStorageFailure(err, 'open_stored_file_stream', logger);
    }
  }

  return Object.freeze({
    ensureStorageReady,
    createStagingFilePath,
    cleanupStagedFile,
    storeStagedFile,
    storeBuffer,
    deleteStoredFile,
    openStoredFileStream,
    detectOrphanFiles,
    assertValidStorageKey,
  });
}
