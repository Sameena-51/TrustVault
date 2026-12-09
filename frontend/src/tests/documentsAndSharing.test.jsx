import React from 'react';
import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App.jsx';
import { AuthProvider } from '../context/AuthContext.jsx';
import { ToastProvider } from '../context/ToastContext.jsx';
import { ApiError } from '../services/apiClient.js';

const ALICE = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user' };
const BOB = { id: 'user-bob', email: 'bob@example.com', fullName: 'Bob Recipient', role: 'user' };

function createMockClient(overrides = {}) {
  return {
    register: vi.fn(),
    login: vi.fn(),
    getCurrentUser: vi.fn().mockResolvedValue({ user: ALICE, session: { id: 'sess-1', expiresAt: '2026-12-10T10:00:00.000Z' } }),
    logout: vi.fn(),
    listOwnedDocuments: vi.fn().mockResolvedValue({ documents: [], pagination: { limit: 20, offset: 0, total: 0 } }),
    listSharedDocuments: vi.fn().mockResolvedValue({ documents: [], pagination: { limit: 20, offset: 0, total: 0 } }),
    getOwnedDocument: vi.fn(),
    uploadDocument: vi.fn(),
    deleteDocument: vi.fn(),
    fetchDocumentBinary: vi.fn(),
    lookupRecipient: vi.fn(),
    listDocumentPermissions: vi.fn(),
    grantPermission: vi.fn(),
    updatePermission: vi.fn(),
    revokePermission: vi.fn(),
    listAuditLogs: vi.fn().mockResolvedValue({ auditLogs: [], pagination: { limit: 20, offset: 0, total: 0 } }),
    verifyAuditChain: vi.fn(),
    ...overrides,
  };
}

function renderAt(path, apiClient) {
  return render(
    <ToastProvider>
      <AuthProvider apiClient={apiClient}>
        <MemoryRouter initialEntries={[path]}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ToastProvider>
  );
}

describe('Documents, upload, sharing, permission enforcement, and safe preview', () => {
  it('renders owned documents, opens viewer, and deletes only after explicit confirmation', async () => {
    const user = userEvent.setup();
    const doc = {
      id: 'doc-1',
      ownerId: ALICE.id,
      title: 'Quarterly Ledger',
      originalFilename: 'ledger.txt',
      mimeType: 'text/plain',
      sizeBytes: 256,
      sha256Checksum: 'a'.repeat(64),
      visibility: 'private',
      createdAt: '2026-12-09T12:00:00.000Z',
      updatedAt: '2026-12-09T12:00:00.000Z',
    };

    const client = createMockClient({
      listOwnedDocuments: vi
        .fn()
        .mockResolvedValueOnce({ documents: [doc], pagination: { limit: 20, offset: 0, total: 1 } })
        .mockResolvedValueOnce({ documents: [], pagination: { limit: 20, offset: 0, total: 0 } }),
      fetchDocumentBinary: vi.fn().mockResolvedValue({
        blob: new Blob(['<script>alert(1)</script> plain ledger'], { type: 'text/plain' }),
        contentType: 'text/plain',
        filename: 'ledger.txt',
      }),
      deleteDocument: vi.fn().mockResolvedValue({ document: doc }),
    });

    renderAt('/documents/owned', client);

    expect(await screen.findByText('Quarterly Ledger')).toBeInTheDocument();

    // Open secure preview and confirm text is escaped inside <pre>, not interpreted as HTML
    await user.click(screen.getByRole('button', { name: /View Quarterly Ledger/i }));
    const dialog = await screen.findByRole('dialog');
    expect(within(dialog).getByTestId('text-preview')).toHaveTextContent(
      '<script>alert(1)</script> plain ledger'
    );
    await user.click(within(dialog).getByRole('button', { name: /Close document preview/i }));

    // Delete with confirmation modal
    await user.click(screen.getByRole('button', { name: /Delete Quarterly Ledger/i }));
    const confirmModal = await screen.findByRole('dialog');
    await user.click(within(confirmModal).getByRole('button', { name: /^Delete Document$/i }));

    await waitFor(() => {
      expect(client.deleteDocument).toHaveBeenCalledWith('doc-1');
    });
    expect(await screen.findByText(/No documents uploaded yet/i)).toBeInTheDocument();
  });

  it('pre-validates upload extension/type/empty files and submits valid multipart upload cleanly', async () => {
    const user = userEvent.setup();
    const uploadedDoc = {
      id: 'doc-uploaded-1',
      ownerId: ALICE.id,
      title: 'Signed Policy',
      originalFilename: 'policy.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 1024,
      sha256Checksum: 'b'.repeat(64),
      visibility: 'private',
      createdAt: '2026-12-09T12:00:00.000Z',
      updatedAt: '2026-12-09T12:00:00.000Z',
    };

    const client = createMockClient({
      uploadDocument: vi.fn().mockResolvedValue({ document: uploadedDoc }),
      getOwnedDocument: vi.fn().mockResolvedValue({ document: uploadedDoc }),
    });

    const { container } = renderAt('/documents/upload', client);
    await screen.findByRole('heading', { name: /Upload Private Document/i });

    const fileInput = container.querySelector('input[type="file"]');
    const unsafeFile = new File(['<svg></svg>'], 'evil.svg', { type: 'image/svg+xml' });
    fireEvent.change(fileInput, { target: { files: [unsafeFile] } });

    await user.click(screen.getByRole('button', { name: /Upload Private Document/i }));
    expect(await screen.findByText(/Only PDF, PNG, JPEG, or UTF-8 plain-text \(\.txt\) files are supported/i)).toBeInTheDocument();
    expect(client.uploadDocument).not.toHaveBeenCalled();

    const validFile = new File(['%PDF-1.4\n'], 'policy.pdf', { type: 'application/pdf' });
    fireEvent.change(fileInput, { target: { files: [validFile] } });
    const titleInput = screen.getByLabelText(/Title/i);
    await user.clear(titleInput);
    await user.type(titleInput, 'Signed Policy');
    await user.click(screen.getByRole('button', { name: /Upload Private Document/i }));

    await waitFor(() => {
      expect(client.uploadDocument).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByRole('heading', { name: /Signed Policy/i })).toBeInTheDocument();
  });

  it('enforces view-only vs download-only actions on SharedDocumentsPage and handles 403 owner-detail fallback', async () => {
    const sharedEntries = [
      {
        document: {
          id: 'doc-view-only',
          title: 'View Only Notes',
          originalFilename: 'notes.txt',
          mimeType: 'text/plain',
          sizeBytes: 120,
          createdAt: '2026-12-09T12:00:00.000Z',
          updatedAt: '2026-12-09T12:00:00.000Z',
        },
        owner: ALICE,
        permission: { id: 'perm-1', canView: true, canDownload: false, grantedAt: '2026-12-09T12:00:00.000Z', updatedAt: '2026-12-09T12:00:00.000Z' },
      },
      {
        document: {
          id: 'doc-dl-only',
          title: 'Download Only Archive',
          originalFilename: 'archive.pdf',
          mimeType: 'application/pdf',
          sizeBytes: 2048,
          createdAt: '2026-12-09T12:00:00.000Z',
          updatedAt: '2026-12-09T12:00:00.000Z',
        },
        owner: ALICE,
        permission: { id: 'perm-2', canView: false, canDownload: true, grantedAt: '2026-12-09T12:00:00.000Z', updatedAt: '2026-12-09T12:00:00.000Z' },
      },
    ];

    const client = createMockClient({
      getCurrentUser: vi.fn().mockResolvedValue({ user: BOB, session: { id: 'sess-bob', expiresAt: '2026-12-10T10:00:00.000Z' } }),
      listSharedDocuments: vi.fn().mockResolvedValue({
        documents: sharedEntries,
        pagination: { limit: 20, offset: 0, total: 2 },
      }),
      getOwnedDocument: vi.fn().mockRejectedValue(new ApiError('Forbidden', { status: 403 })),
    });

    renderAt('/documents/shared', client);

    const viewRow = (await screen.findByText('View Only Notes')).closest('tr');
    const dlRow = screen.getByText('Download Only Archive').closest('tr');

    expect(within(viewRow).getByRole('button', { name: /^View View Only Notes$/i })).toBeInTheDocument();
    expect(within(viewRow).queryByRole('button', { name: /^Download/i })).toBeNull();

    expect(within(dlRow).queryByRole('button', { name: /^View/i })).toBeNull();
    expect(within(dlRow).getByRole('button', { name: /^Download Download Only Archive$/i })).toBeInTheDocument();
  });

  it('supports recipient lookup, independent toggles guard, grant, update, and revocation confirmation on SharingPage', async () => {
    const user = userEvent.setup();
    const doc = {
      id: 'doc-share-1',
      ownerId: ALICE.id,
      title: 'Shared Spec',
      originalFilename: 'spec.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 512,
      visibility: 'private',
      createdAt: '2026-12-09T12:00:00.000Z',
      updatedAt: '2026-12-09T12:00:00.000Z',
    };
    const activePerm = {
      id: 'perm-bob-1',
      documentId: doc.id,
      grantee: BOB,
      grantedByUserId: ALICE.id,
      canView: true,
      canDownload: false,
      isActive: true,
      grantedAt: '2026-12-09T12:00:00.000Z',
      updatedAt: '2026-12-09T12:00:00.000Z',
    };
    const updatedPerm = { ...activePerm, canDownload: true };

    const client = createMockClient({
      getOwnedDocument: vi.fn().mockResolvedValue({ document: doc }),
      listDocumentPermissions: vi
        .fn()
        .mockResolvedValueOnce({ permissions: [], pagination: { limit: 50, offset: 0, total: 0 } })
        .mockResolvedValueOnce({ permissions: [activePerm], pagination: { limit: 50, offset: 0, total: 1 } })
        .mockResolvedValueOnce({ permissions: [updatedPerm], pagination: { limit: 50, offset: 0, total: 1 } })
        .mockResolvedValueOnce({ permissions: [], pagination: { limit: 50, offset: 0, total: 0 } }),
      lookupRecipient: vi.fn().mockResolvedValue({ user: BOB }),
      grantPermission: vi.fn().mockResolvedValue({ permission: activePerm }),
      updatePermission: vi.fn().mockResolvedValue({ permission: updatedPerm }),
      revokePermission: vi.fn().mockResolvedValue({ permission: { ...activePerm, isActive: false } }),
    });

    renderAt(`/documents/${doc.id}/sharing`, client);
    await screen.findByRole('heading', { name: /Sharing: Shared Spec/i });

    // Verify recipient
    await user.type(screen.getByLabelText(/Recipient email address/i), 'bob@example.com');
    await user.click(screen.getByRole('button', { name: /Verify User/i }));
    expect(await screen.findByText(/Verified active user:/i)).toBeInTheDocument();

    // Turning off both toggles must block grant submission cleanly
    const canViewCheckbox = screen.getByLabelText(/Can view inline/i);
    await user.click(canViewCheckbox);
    await user.click(screen.getByRole('button', { name: /Grant Permission/i }));
    expect(await screen.findByText(/Enable at least View or Download access\./i)).toBeInTheDocument();
    expect(client.grantPermission).not.toHaveBeenCalled();

    // Re-enable View and submit
    await user.click(canViewCheckbox);
    await user.click(screen.getByRole('button', { name: /Grant Permission/i }));

    await waitFor(() => {
      expect(client.grantPermission).toHaveBeenCalledWith(doc.id, {
        granteeEmail: 'bob@example.com',
        canView: true,
        canDownload: false,
      });
    });
    expect(await screen.findByText('Bob Recipient')).toBeInTheDocument();

    // Attempting to disable last active right (Disable View while Download is false) must be blocked without PATCH
    await user.click(screen.getByRole('button', { name: /^Disable View$/i }));
    expect(client.updatePermission).not.toHaveBeenCalled();

    // Enabling Download must issue PATCH /permissions/:granteeUserId and refresh table
    await user.click(screen.getByRole('button', { name: /^Enable Download$/i }));
    await waitFor(() => {
      expect(client.updatePermission).toHaveBeenCalledWith(doc.id, BOB.id, {
        canView: true,
        canDownload: true,
      });
    });
    expect(await screen.findByRole('button', { name: /^Disable Download$/i })).toBeInTheDocument();

    // Revoke permission with confirmation dialog
    await user.click(screen.getByRole('button', { name: /^Revoke$/i }));
    const dialog = await screen.findByRole('dialog');
    await user.click(within(dialog).getByRole('button', { name: /^Revoke Access$/i }));

    await waitFor(() => {
      expect(client.revokePermission).toHaveBeenCalledWith(doc.id, BOB.id, {
        reason: 'Owner revoked via sharing panel',
      });
    });
    expect(await screen.findByText(/Private — Not shared with anyone/i)).toBeInTheDocument();
  });

  it('loads DocumentDetailsPage safely when owner detail endpoint returns 403 for shared recipient', async () => {
    const sharedEntry = {
      document: {
        id: 'doc-shared-detail',
        title: 'Shared Roadmap',
        originalFilename: 'roadmap.pdf',
        mimeType: 'application/pdf',
        sizeBytes: 4096,
        createdAt: '2026-12-09T12:00:00.000Z',
        updatedAt: '2026-12-09T12:00:00.000Z',
      },
      owner: ALICE,
      permission: {
        id: 'perm-shared-detail',
        canView: true,
        canDownload: false,
        grantedAt: '2026-12-09T12:00:00.000Z',
        updatedAt: '2026-12-09T12:00:00.000Z',
      },
    };

    const client = createMockClient({
      getCurrentUser: vi.fn().mockResolvedValue({ user: BOB, session: { id: 'sess-bob', expiresAt: '2026-12-10T10:00:00.000Z' } }),
      getOwnedDocument: vi.fn().mockRejectedValue(new ApiError('Forbidden', { status: 403 })),
      listSharedDocuments: vi.fn().mockResolvedValue({
        documents: [sharedEntry],
        pagination: { limit: 100, offset: 0, total: 1 },
      }),
    });

    renderAt('/documents/doc-shared-detail', client);

    expect(await screen.findByRole('heading', { name: /Shared Roadmap/i })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /View Content/i })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /^Download/i })).toBeNull();
    expect(screen.queryByRole('link', { name: /Manage Sharing/i })).toBeNull();
  });

  it('clears stale shared state when revoked (403) and safely handles image/pdf viewer + download blob lifecycle', async () => {
    const user = userEvent.setup();
    const revokeSpy = vi.spyOn(URL, 'revokeObjectURL');
    const createSpy = vi.spyOn(URL, 'createObjectURL').mockReturnValue('blob:mock-doc-url');
    const clickSpy = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});

    const revokedId = 'doc-revoked-1';
    const revokedClient = createMockClient({
      getCurrentUser: vi.fn().mockResolvedValue({ user: BOB, session: { id: 'sess-bob', expiresAt: '2026-12-10T10:00:00.000Z' } }),
      getOwnedDocument: vi.fn().mockRejectedValue(new ApiError('Access denied.', { status: 403 })),
      listSharedDocuments: vi.fn().mockResolvedValue({ documents: [], pagination: { limit: 100, offset: 0, total: 0 } }),
    });

    const staleLocationState = {
      pathname: `/documents/${revokedId}`,
      state: {
        sharedEntry: {
          document: { id: revokedId, title: 'Stale Secret Doc', originalFilename: 'secret.pdf', mimeType: 'application/pdf', sizeBytes: 100 },
          owner: ALICE,
          permission: { id: 'perm-stale', canView: true, canDownload: true },
        },
      },
    };

    render(
      <ToastProvider>
        <AuthProvider apiClient={revokedClient}>
          <MemoryRouter initialEntries={[staleLocationState]}>
            <AppRoutes />
          </MemoryRouter>
        </AuthProvider>
      </ToastProvider>
    );

    expect(await screen.findByRole('alert')).toHaveTextContent(/Access denied\./i);
    expect(screen.queryByRole('heading', { name: /Stale Secret Doc/i })).toBeNull();
    expect(screen.queryByRole('button', { name: /View Content/i })).toBeNull();

    // Now test image/pdf preview blob URL creation/revocation + failed & successful download via Owned Documents
    const pdfDoc = {
      id: 'doc-pdf-1',
      ownerId: ALICE.id,
      title: 'Diagram PDF',
      originalFilename: 'diagram.pdf',
      mimeType: 'application/pdf',
      sizeBytes: 2048,
      sha256Checksum: 'c'.repeat(64),
      visibility: 'private',
      createdAt: '2026-12-09T12:00:00.000Z',
      updatedAt: '2026-12-09T12:00:00.000Z',
    };

    const mediaClient = createMockClient({
      listOwnedDocuments: vi.fn().mockResolvedValue({ documents: [pdfDoc], pagination: { limit: 20, offset: 0, total: 1 } }),
      fetchDocumentBinary: vi
        .fn()
        .mockResolvedValueOnce({ blob: new Blob(['%PDF-1.4'], { type: 'application/pdf' }), contentType: 'application/pdf', filename: 'diagram.pdf' })
        .mockRejectedValueOnce(new ApiError('Download forbidden.', { status: 403 }))
        .mockResolvedValueOnce({ blob: new Blob(['%PDF-1.4'], { type: 'application/pdf' }), contentType: 'application/pdf', filename: 'diagram.pdf' }),
    });

    renderAt('/documents/owned', mediaClient);
    await screen.findByText('Diagram PDF');

    // View PDF creates blob URL inside iframe and revokes on close
    await user.click(screen.getByRole('button', { name: /View Diagram PDF/i }));
    const iframe = await screen.findByTestId('pdf-preview');
    expect(iframe).toHaveAttribute('src', 'blob:mock-doc-url');
    await user.click(screen.getByRole('button', { name: /Close document preview/i }));
    expect(revokeSpy).toHaveBeenCalledWith('blob:mock-doc-url');

    // Failed download must surface error toast without triggering browser file download
    const priorClicks = clickSpy.mock.calls.length;
    await user.click(screen.getByRole('button', { name: /Download Diagram PDF/i }));
    expect(await screen.findByText(/Download forbidden\./i)).toBeInTheDocument();
    expect(clickSpy.mock.calls.length).toBe(priorClicks);

    // Successful download creates object URL, triggers download, and revokes object URL
    await user.click(screen.getByRole('button', { name: /Download Diagram PDF/i }));
    await waitFor(() => {
      expect(clickSpy.mock.calls.length).toBe(priorClicks + 1);
    });
    expect(createSpy).toHaveBeenCalled();
    expect(revokeSpy).toHaveBeenCalled();

    createSpy.mockRestore();
    revokeSpy.mockRestore();
    clickSpy.mockRestore();
  });
});
