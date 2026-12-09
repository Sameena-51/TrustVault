import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App.jsx';
import { AuthProvider } from '../context/AuthContext.jsx';
import { ToastProvider } from '../context/ToastContext.jsx';
import { ApiError } from '../services/apiClient.js';

const ALICE = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user' };

function createAuditClient(overrides = {}) {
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
    listAuditLogs: vi.fn().mockResolvedValue({
      auditLogs: [
        {
          id: 'log-1',
          sequenceNumber: 42,
          action: 'share',
          status: 'success',
          actorUserId: ALICE.id,
          actorEmailSnapshot: ALICE.email,
          documentId: 'doc-1',
          documentTitleSnapshot: 'Board Minutes',
          createdAt: '2026-12-09T12:10:00.000Z',
          entryHash: 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789',
        },
      ],
      pagination: { limit: 20, offset: 0, total: 1 },
    }),
    verifyAuditChain: vi.fn().mockResolvedValue({
      verification: {
        valid: true,
        checkedEntries: 42,
        lastSequenceNumber: 42,
        checkedAt: '2026-12-09T12:15:00.000Z',
        brokenSequenceNumber: null,
        failureReason: null,
      },
    }),
    ...overrides,
  };
}

function renderAuditPage(apiClient) {
  return render(
    <ToastProvider>
      <AuthProvider apiClient={apiClient}>
        <MemoryRouter initialEntries={['/audit-logs']}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ToastProvider>
  );
}

describe('Audit logs, hash-chain verification states, and accessibility navigation', () => {
  it('renders audit ledger entries, supports filtering, and displays valid vs broken audit-chain banners honestly', async () => {
    const user = userEvent.setup();
    const client = createAuditClient({
      verifyAuditChain: vi
        .fn()
        .mockResolvedValueOnce({
          verification: {
            valid: true,
            checkedEntries: 42,
            lastSequenceNumber: 42,
            checkedAt: '2026-12-09T12:15:00.000Z',
            brokenSequenceNumber: null,
            failureReason: null,
          },
        })
        .mockResolvedValueOnce({
          verification: {
            valid: false,
            checkedEntries: 41,
            lastSequenceNumber: 41,
            checkedAt: '2026-12-09T12:16:00.000Z',
            brokenSequenceNumber: 19,
            failureReason: 'ENTRY_HASH_MISMATCH',
          },
        }),
    });

    renderAuditPage(client);

    expect(await screen.findByText('Board Minutes')).toBeInTheDocument();
    expect(screen.getByText('#42')).toBeInTheDocument();

    // Trigger action filter
    await user.selectOptions(screen.getByLabelText(/^Action$/i), 'share');
    await waitFor(() => {
      expect(client.listAuditLogs).toHaveBeenCalledWith(
        expect.objectContaining({ action: 'share', limit: 20, offset: 0 })
      );
    });

    // Partial documentId must NOT fire invalid 400 API requests; complete valid UUID triggers query cleanly
    const callsBeforeDocFilter = client.listAuditLogs.mock.calls.length;
    const docFilterInput = screen.getByLabelText(/Owned Document UUID/i);
    await user.type(docFilterInput, '1234');
    expect(await screen.findByText(/Enter a complete valid UUID to filter by document/i)).toBeInTheDocument();
    expect(client.listAuditLogs.mock.calls.length).toBe(callsBeforeDocFilter);

    const validDocUuid = '11111111-1111-4111-8111-111111111111';
    await user.clear(docFilterInput);
    await user.type(docFilterInput, validDocUuid);
    await waitFor(() => {
      expect(client.listAuditLogs).toHaveBeenLastCalledWith(
        expect.objectContaining({ documentId: validDocUuid, limit: 20, offset: 0 })
      );
    });

    // Verify valid chain
    await user.click(screen.getByRole('button', { name: /Verify Chain Integrity/i }));
    expect(await screen.findByText(/Valid hash chain verified\./i)).toBeInTheDocument();
    expect(screen.getByText(/Checked 42 sequential entries/i)).toBeInTheDocument();

    // Verify broken chain alert surfaces exact sequence and reason
    await user.click(screen.getByRole('button', { name: /Verify Chain Integrity/i }));
    expect(await screen.findByText(/Integrity mismatch detected!/i)).toBeInTheDocument();
    expect(screen.getByText(/Broken sequence: 19/i)).toBeInTheDocument();
    expect(screen.getByText(/ENTRY_HASH_MISMATCH/i)).toBeInTheDocument();
  });

  it('surfaces backend unavailability cleanly when audit-chain verification fails', async () => {
    const user = userEvent.setup();
    const client = createAuditClient({
      verifyAuditChain: vi
        .fn()
        .mockRejectedValue(new ApiError('Database ledger verification unreachable.', { status: 503 })),
    });

    renderAuditPage(client);
    await screen.findByText('Board Minutes');

    await user.click(screen.getByRole('button', { name: /Verify Chain Integrity/i }));
    expect(await screen.findByText(/Database ledger verification unreachable\./i)).toBeInTheDocument();
  });

  it('provides accessible navigation landmarks and responsive drawer toggle controls', async () => {
    const user = userEvent.setup();
    const client = createAuditClient();
    renderAuditPage(client);

    await screen.findByRole('heading', { name: /Audit Ledger & Integrity/i });
    const nav = screen.getByRole('navigation', { name: /Main navigation/i });
    expect(nav).toBeInTheDocument();

    const menuButton = screen.getByRole('button', { name: /Open navigation menu/i });
    expect(menuButton).toHaveAttribute('aria-expanded', 'false');

    await user.click(menuButton);
    expect(screen.getByRole('button', { name: /Close navigation menu/i })).toBeInTheDocument();
  });
});
