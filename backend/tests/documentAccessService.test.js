import assert from 'node:assert/strict';
import test from 'node:test';
import { createPermissionRepository } from '../src/repositories/permission.repository.js';
import { createDocumentAccessService } from '../src/services/documentAccess.service.js';

const OWNER = { id: '11111111-1111-4111-8111-111111111111', email: 'owner@example.com', isActive: true };
const RECIPIENT = { id: '22222222-2222-4222-8222-222222222222', email: 'recipient@example.com', isActive: true };
const OTHER_USER = { id: '33333333-3333-4333-8333-333333333333', email: 'other@example.com', isActive: true };
const DOC_ID = '44444444-4444-4444-8444-444444444444';

function createAccessHarness() {
  const users = new Map([
    [OWNER.id, { id: OWNER.id, is_active: true }],
    [RECIPIENT.id, { id: RECIPIENT.id, is_active: true }],
    [OTHER_USER.id, { id: OTHER_USER.id, is_active: true }],
  ]);
  const docs = new Map([
    [
      DOC_ID,
      {
        id: DOC_ID,
        owner_id: OWNER.id,
        title: 'Design Spec',
        original_filename: 'spec.pdf',
        mime_type: 'application/pdf',
        size_bytes: '2048',
        sha256_checksum: 'a'.repeat(64),
        storage_key: '55555555-5555-4555-8555-555555555555.pdf',
        visibility: 'private',
      },
    ],
  ]);
  const permissions = [];
  let queryCalls = 0;

  const pool = {
    async query(sql, params = []) {
      queryCalls += 1;
      assert.equal(sql.includes('FROM public.documents d'), true);
      assert.equal(sql.includes('LEFT JOIN public.document_permissions p'), true);
      assert.equal(sql.includes('AND p.is_active = TRUE'), true);
      assert.equal(sql.includes('LEFT JOIN public.users grantee_u'), true);

      const [documentId, userId] = params;
      const doc = docs.get(documentId);
      if (!doc) {
        return { rows: [] };
      }
      const activePerm = permissions.find(
        (p) => p.document_id === documentId && p.grantee_user_id === userId && p.is_active === true
      );
      const granteeUser = activePerm ? users.get(activePerm.grantee_user_id) : null;
      return {
        rows: [
          {
            ...doc,
            permission_id: activePerm?.id ?? null,
            can_view: activePerm?.can_view ?? null,
            can_download: activePerm?.can_download ?? null,
            granted_at: activePerm?.granted_at ?? null,
            grantee_is_active: granteeUser && granteeUser.is_active === true ? true : null,
          },
        ],
      };
    },
  };

  const permissionRepository = createPermissionRepository({ pool });
  const documentAccessService = createDocumentAccessService({ pool, permissionRepository });

  return {
    users,
    docs,
    permissions,
    getQueryCalls: () => queryCalls,
    documentAccessService,
  };
}

test('DocumentAccessService enforces owner, view-only, download-only, combined, revoked, inactive-grantee, and unrelated matrix', async () => {
  const { users, docs, permissions, getQueryCalls, documentAccessService } = createAccessHarness();

  // Invalid inputs & unauthenticated caller
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: null, documentId: DOC_ID, requiredPermission: 'view' }),
    { statusCode: 401, code: 'AUTH_REQUIRED' }
  );
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: OWNER, documentId: 'bad-id', requiredPermission: 'view' }),
    { statusCode: 400, code: 'VALIDATION_ERROR' }
  );
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: OWNER, documentId: DOC_ID, requiredPermission: 'execute' }),
    { statusCode: 400, code: 'VALIDATION_ERROR' }
  );
  await assert.rejects(
    () =>
      documentAccessService.verifyDocumentAccess({
        actor: OWNER,
        documentId: '99999999-9999-4999-8999-999999999999',
        requiredPermission: 'view',
      }),
    { statusCode: 404, code: 'DOCUMENT_NOT_FOUND' }
  );

  // Owner allowed for view, download, manage
  for (const right of ['view', 'download', 'manage']) {
    const res = await documentAccessService.verifyDocumentAccess({
      actor: OWNER,
      documentId: DOC_ID,
      requiredPermission: right,
    });
    assert.equal(res.allowed, true);
    assert.equal(res.accessType, 'owner');
  }

  // Unrelated user denied for view, download, manage
  for (const right of ['view', 'download', 'manage']) {
    await assert.rejects(
      () =>
        documentAccessService.verifyDocumentAccess({
          actor: OTHER_USER,
          documentId: DOC_ID,
          requiredPermission: right,
        }),
      { statusCode: 403, code: 'FORBIDDEN' }
    );
  }

  // View-only recipient: view allowed, download denied, manage denied
  permissions.push({
    id: '66666666-6666-4666-8666-666666666666',
    document_id: DOC_ID,
    grantee_user_id: RECIPIENT.id,
    can_view: true,
    can_download: false,
    is_active: true,
    granted_at: new Date(),
  });
  const viewRes = await documentAccessService.verifyDocumentAccess({
    actor: RECIPIENT,
    documentId: DOC_ID,
    requiredPermission: 'view',
  });
  assert.equal(viewRes.allowed, true);
  assert.equal(viewRes.accessType, 'shared');
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'download' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'manage' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );

  // Download-only recipient: view denied, download allowed, manage denied
  permissions[0].can_view = false;
  permissions[0].can_download = true;
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'view' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  const dlRes = await documentAccessService.verifyDocumentAccess({
    actor: RECIPIENT,
    documentId: DOC_ID,
    requiredPermission: 'download',
  });
  assert.equal(dlRes.allowed, true);

  // View + download recipient: both allowed, manage still denied
  permissions[0].can_view = true;
  permissions[0].can_download = true;
  assert.equal(
    (
      await documentAccessService.verifyDocumentAccess({
        actor: RECIPIENT,
        documentId: DOC_ID,
        requiredPermission: 'view',
      })
    ).allowed,
    true
  );
  assert.equal(
    (
      await documentAccessService.verifyDocumentAccess({
        actor: RECIPIENT,
        documentId: DOC_ID,
        requiredPermission: 'download',
      })
    ).allowed,
    true
  );
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'manage' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );

  // L-02: Inactive grantee with an active DB permission row is denied even with a stale active actor object
  users.get(RECIPIENT.id).is_active = false;
  await assert.rejects(
    () =>
      documentAccessService.verifyDocumentAccess({
        actor: { id: RECIPIENT.id, email: RECIPIENT.email, isActive: true },
        documentId: DOC_ID,
        requiredPermission: 'view',
      }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  await assert.rejects(
    () =>
      documentAccessService.verifyDocumentAccess({
        actor: { id: RECIPIENT.id },
        documentId: DOC_ID,
        requiredPermission: 'download',
      }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  // Stale inactive flag on actor denied as well
  users.get(RECIPIENT.id).is_active = true;
  await assert.rejects(
    () =>
      documentAccessService.verifyDocumentAccess({
        actor: { id: RECIPIENT.id, isActive: false },
        documentId: DOC_ID,
        requiredPermission: 'view',
      }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );

  // Immediate revocation without caching: live DB change immediately yields 403
  const callsBeforeRevoke = getQueryCalls();
  permissions[0].is_active = false;
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'view' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: RECIPIENT, documentId: DOC_ID, requiredPermission: 'download' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
  assert.equal(getQueryCalls(), callsBeforeRevoke + 2);

  // Non-private document visibility fails closed
  docs.get(DOC_ID).visibility = 'public';
  await assert.rejects(
    () => documentAccessService.verifyDocumentAccess({ actor: OWNER, documentId: DOC_ID, requiredPermission: 'view' }),
    { statusCode: 403, code: 'FORBIDDEN' }
  );
});
