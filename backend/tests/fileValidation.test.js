import test from 'node:test';
import assert from 'node:assert/strict';
import { AppError } from '../src/utils/appError.js';
import {
  MAX_DOCUMENT_DESCRIPTION_LENGTH,
  MAX_DOCUMENT_TITLE_LENGTH,
  MAX_ORIGINAL_FILENAME_LENGTH,
  sanitizeOriginalFilename,
  validateDocumentMetadata,
  validateUploadedFile,
} from '../src/utils/fileValidation.js';

function createValidPdfBuffer() {
  return Buffer.from('%PDF-1.4\n1 0 obj\n<<>>\nendobj\n%%EOF\n', 'ascii');
}

function createValidPngBuffer() {
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrLen = Buffer.from([0x00, 0x00, 0x00, 0x0d]);
  const ihdrType = Buffer.from('IHDR', 'ascii');
  const ihdrData = Buffer.alloc(13, 0x01);
  const crc = Buffer.from([0x12, 0x34, 0x56, 0x78]);
  return Buffer.concat([sig, ihdrLen, ihdrType, ihdrData, crc]);
}

function createValidJpegBuffer() {
  return Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0xff, 0xd9]);
}

test('validateUploadedFile accepts valid PDF, PNG, JPEG, and UTF-8 plain text formats', () => {
  const pdf = validateUploadedFile({
    buffer: createValidPdfBuffer(),
    originalFilename: 'Quarterly Report.pdf',
    declaredMimeType: 'application/pdf',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(pdf.mimeType, 'application/pdf');
  assert.equal(pdf.canonicalExtension, '.pdf');
  assert.equal(pdf.originalFilename, 'Quarterly Report.pdf');

  const png = validateUploadedFile({
    buffer: createValidPngBuffer(),
    originalFilename: 'C:\\fakepath\\diagram.PNG',
    declaredMimeType: 'image/png',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(png.mimeType, 'image/png');
  assert.equal(png.canonicalExtension, '.png');
  assert.equal(png.originalFilename, 'diagram.PNG');

  const jpeg = validateUploadedFile({
    buffer: createValidJpegBuffer(),
    originalFilename: 'folder/scan.jpeg',
    declaredMimeType: 'image/jpeg',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(jpeg.mimeType, 'image/jpeg');
  assert.equal(jpeg.canonicalExtension, '.jpg');
  assert.equal(jpeg.originalFilename, 'scan.jpeg');

  const text = validateUploadedFile({
    buffer: Buffer.from('Meeting notes\tline 1\r\nLine 2 — unicode ok\n', 'utf8'),
    originalFilename: 'notes.txt',
    declaredMimeType: 'text/plain; charset=utf-8',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(text.mimeType, 'text/plain');
  assert.equal(text.canonicalExtension, '.txt');
});

test('validateUploadedFile rejects spoofed MIMEs, extension mismatches, HTML/SVG/JS/EXE, and malformed signatures', () => {
  const pdfBuf = createValidPdfBuffer();
  const pngBuf = createValidPngBuffer();
  const jpegBuf = createValidJpegBuffer();

  // Extension vs declared MIME mismatch
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: pngBuf,
        originalFilename: 'trick.pdf',
        declaredMimeType: 'image/png',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );

  // Content signature vs declared MIME spoofing
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: pngBuf,
        originalFilename: 'fake.pdf',
        declaredMimeType: 'application/pdf',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: pdfBuf,
        originalFilename: 'fake.jpg',
        declaredMimeType: 'image/jpeg',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );

  // HTML, SVG, JavaScript, and Windows PE executable uploads
  const dangerousCases = [
    {
      buffer: Buffer.from('<!DOCTYPE html><html><script>alert(1)</script></html>', 'utf8'),
      originalFilename: 'evil.html',
      declaredMimeType: 'text/html',
    },
    {
      buffer: Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', 'utf8'),
      originalFilename: 'evil.svg',
      declaredMimeType: 'image/svg+xml',
    },
    {
      buffer: Buffer.from('console.log("evil");', 'utf8'),
      originalFilename: 'evil.js',
      declaredMimeType: 'application/javascript',
    },
    {
      buffer: Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]),
      originalFilename: 'payload.exe',
      declaredMimeType: 'application/x-msdownload',
    },
    // Active HTML/SVG disguised as .txt and text/plain
    {
      buffer: Buffer.from('  <!DOCTYPE html><html><body>xss</body></html>', 'utf8'),
      originalFilename: 'disguised.txt',
      declaredMimeType: 'text/plain',
    },
    {
      buffer: Buffer.from('<svg onload="alert(1)"></svg>', 'utf8'),
      originalFilename: 'disguised-svg.txt',
      declaredMimeType: 'text/plain',
    },
  ];
  for (const c of dangerousCases) {
    assert.throws(
      () => validateUploadedFile({ ...c, maxSizeBytes: 1024 * 1024 }),
      (err) => err instanceof AppError && err.statusCode === 415
    );
  }

  // Malformed PDF, PNG, JPEG, and invalid UTF-8 / control / NUL text
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: Buffer.from('%PDF-1.4\ntruncated without eof', 'ascii'),
        originalFilename: 'broken.pdf',
        declaredMimeType: 'application/pdf',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: pngBuf.subarray(0, 12),
        originalFilename: 'broken.png',
        declaredMimeType: 'image/png',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: jpegBuf.subarray(0, jpegBuf.length - 2),
        originalFilename: 'broken.jpg',
        declaredMimeType: 'image/jpeg',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: Buffer.from([0x68, 0x69, 0xff, 0xfe, 0x80]),
        originalFilename: 'bad-utf8.txt',
        declaredMimeType: 'text/plain',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: Buffer.from('hello\u0000world', 'utf8'),
        originalFilename: 'nul-byte.txt',
        declaredMimeType: 'text/plain',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: Buffer.from('hello\u0007bell', 'utf8'),
        originalFilename: 'ctrl.txt',
        declaredMimeType: 'text/plain',
        maxSizeBytes: 1024 * 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 415
  );
});

test('validateUploadedFile rejects empty and oversized files accurately', () => {
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: Buffer.alloc(0),
        originalFilename: 'empty.pdf',
        declaredMimeType: 'application/pdf',
        maxSizeBytes: 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 400
  );

  const oversized = Buffer.concat([createValidPdfBuffer(), Buffer.alloc(2000, 0x20)]);
  assert.throws(
    () =>
      validateUploadedFile({
        buffer: oversized,
        originalFilename: 'big.pdf',
        declaredMimeType: 'application/pdf',
        maxSizeBytes: 1024,
      }),
    (err) => err instanceof AppError && err.statusCode === 413 && err.code === 'PAYLOAD_TOO_LARGE'
  );
});

test('sanitizeOriginalFilename rejects traversal, control, bidi overrides, and oversized filenames', () => {
  const rejectedFilenames = [
    '',
    '   ',
    '../../etc/passwd.txt',
    '..\\..\\secret.pdf',
    'folder/../escape.pdf',
    'report\u0000.pdf',
    'report\n.pdf',
    'report\u202Efdp.txt',
    'report\u2066override.pdf',
    'noextension',
    '.pdf',
    'bad<name>.pdf',
    `${'a'.repeat(MAX_ORIGINAL_FILENAME_LENGTH - 3)}.pdf`,
  ];

  for (const bad of rejectedFilenames) {
    assert.throws(
      () => sanitizeOriginalFilename(bad),
      (err) => err instanceof AppError && err.statusCode === 400,
      `Expected filename "${bad}" to be rejected`
    );
  }

  assert.equal(sanitizeOriginalFilename('C:\\Users\\Alice\\My Doc.pdf'), 'My Doc.pdf');
  assert.equal(sanitizeOriginalFilename('/tmp/uploads/My Doc.pdf'), 'My Doc.pdf');
});

test('validateDocumentMetadata enforces bounds and rejects reserved internal client fields', () => {
  const clean = validateDocumentMetadata({
    title: '  Board Resolution 2026  ',
    description: '  Confidential summary  ',
  });
  assert.equal(clean.title, 'Board Resolution 2026');
  assert.equal(clean.description, 'Confidential summary');

  assert.throws(
    () => validateDocumentMetadata({ title: '   ' }),
    (err) => err instanceof AppError && err.statusCode === 400
  );
  assert.throws(
    () => validateDocumentMetadata({ title: 'x'.repeat(MAX_DOCUMENT_TITLE_LENGTH + 1) }),
    (err) => err instanceof AppError && err.statusCode === 400
  );
  assert.throws(
    () =>
      validateDocumentMetadata({
        title: 'Ok',
        description: 'd'.repeat(MAX_DOCUMENT_DESCRIPTION_LENGTH + 1),
      }),
    (err) => err instanceof AppError && err.statusCode === 400
  );
  assert.throws(
    () => validateDocumentMetadata({ title: 'Ok', description: { nested: true } }),
    (err) => err instanceof AppError && err.statusCode === 400
  );

  for (const reservedField of ['storageKey', 'storage_key', 'ownerId', 'filePath', 'visibility']) {
    assert.throws(
      () => validateDocumentMetadata({ title: 'Ok', [reservedField]: 'override' }),
      (err) => err instanceof AppError && err.statusCode === 400
    );
  }
});

test('L1: sanitizeOriginalFilename rejects Windows reserved device stems case-insensitively while keeping ordinary names', () => {
  const reservedNames = [
    'CON.pdf',
    'con.txt',
    'PRN.png',
    'Aux.jpg',
    'NUL.pdf',
    'CON .pdf',
    'COM1.pdf',
    'com9.txt',
    'LPT1.png',
    'lpt9.jpg',
    'folder/NUL.txt',
    'C:\\docs\\COM3.pdf',
  ];

  for (const bad of reservedNames) {
    assert.throws(
      () => sanitizeOriginalFilename(bad),
      (err) => err instanceof AppError && err.statusCode === 400,
      `Expected Windows reserved filename "${bad}" to be rejected`
    );
  }

  for (const ok of [
    'console.txt',
    'icon.png',
    'aux1.pdf',
    'com10.txt',
    'lpt0.pdf',
    'my-con-notes.pdf',
    'report-nul.pdf',
  ]) {
    assert.equal(sanitizeOriginalFilename(ok), ok);
  }
});

test('L3: comment-prefixed active markup and non-delimited PDF headers are rejected without false positives on ordinary notes', () => {
  const rejectedPayloads = [
    {
      buffer: Buffer.from('<!-- comment --><script>alert(1)</script>', 'utf8'),
      originalFilename: 'comment-script.txt',
      declaredMimeType: 'text/plain',
    },
    {
      buffer: Buffer.from('  <!-- c1 -->\n<!-- c2 -->\n<html><body>hi</body></html>', 'utf8'),
      originalFilename: 'comment-html.txt',
      declaredMimeType: 'text/plain',
    },
    {
      buffer: Buffer.from('<!-- x --><svg onload="alert(1)"></svg>', 'utf8'),
      originalFilename: 'comment-svg.txt',
      declaredMimeType: 'text/plain',
    },
    {
      buffer: Buffer.from('<!-- x --><iframe src="https://example.com"></iframe>', 'utf8'),
      originalFilename: 'comment-iframe.txt',
      declaredMimeType: 'text/plain',
    },
    {
      buffer: Buffer.from('%PDF-1.4<html><script>alert(1)</script>%%EOF', 'ascii'),
      originalFilename: 'polyglot.pdf',
      declaredMimeType: 'application/pdf',
    },
    {
      buffer: Buffer.from('%PDF-1.7abc\n1 0 obj\n%%EOF\n', 'ascii'),
      originalFilename: 'bad-header.pdf',
      declaredMimeType: 'application/pdf',
    },
  ];

  for (const sample of rejectedPayloads) {
    assert.throws(
      () => validateUploadedFile({ ...sample, maxSizeBytes: 1024 * 1024 }),
      (err) => err instanceof AppError && err.statusCode === 415,
      `Expected ${sample.originalFilename} to be rejected`
    );
  }

  // Ordinary plain-text notes mentioning angle brackets / markup words mid-text must remain accepted
  const legitText = validateUploadedFile({
    buffer: Buffer.from(
      'Security training notes: enforce x < y and z > 1; escape <div> and <script> in UI.\n',
      'utf8'
    ),
    originalFilename: 'training-notes.txt',
    declaredMimeType: 'text/plain',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(legitText.mimeType, 'text/plain');

  const commentTextOnly = validateUploadedFile({
    buffer: Buffer.from('<!-- note -->\nApproved Q4 meeting agenda.\n', 'utf8'),
    originalFilename: 'agenda.txt',
    declaredMimeType: 'text/plain',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(commentTextOnly.mimeType, 'text/plain');

  const crlfPdf = validateUploadedFile({
    buffer: Buffer.from('%PDF-1.7\r\n1 0 obj\r\n<<>>\r\nendobj\r\n%%EOF\r\n', 'ascii'),
    originalFilename: 'crlf.pdf',
    declaredMimeType: 'application/pdf',
    maxSizeBytes: 1024 * 1024,
  });
  assert.equal(crlfPdf.mimeType, 'application/pdf');
});
