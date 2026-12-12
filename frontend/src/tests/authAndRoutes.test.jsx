import React from 'react';
import { render, screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { MemoryRouter } from 'react-router-dom';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { AppRoutes } from '../App.jsx';
import { AuthProvider } from '../context/AuthContext.jsx';
import { ToastProvider } from '../context/ToastContext.jsx';
import { ApiError } from '../services/apiClient.js';

function createMockApiClient(overrides = {}) {
  return {
    register: vi.fn(),
    login: vi.fn(),
    getCurrentUser: vi.fn().mockRejectedValue(new ApiError('Unauthorized', { status: 401 })),
    logout: vi.fn().mockResolvedValue({ loggedOut: true }),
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

function renderApp({ initialEntries = ['/'], apiClient }) {
  return render(
    <ToastProvider>
      <AuthProvider apiClient={apiClient}>
        <MemoryRouter initialEntries={initialEntries}>
          <AppRoutes />
        </MemoryRouter>
      </AuthProvider>
    </ToastProvider>
  );
}

describe('Authentication, routing, and session lifecycle', () => {
  beforeEach(() => {
    window.localStorage.clear();
    window.sessionStorage.clear();
  });

  it('redirects unauthenticated users from protected routes to /login and performs login without web storage tokens', async () => {
    const user = userEvent.setup();
    const alice = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user' };

    const client = createMockApiClient({
      getCurrentUser: vi
        .fn()
        .mockRejectedValueOnce(new ApiError('Missing session', { status: 401 }))
        .mockResolvedValueOnce({ user: alice, session: { id: 'sess-1', expiresAt: '2026-12-10T10:00:00.000Z' } }),
      login: vi.fn().mockResolvedValueOnce({ user: alice, expiresAt: '2026-12-10T10:00:00.000Z' }),
    });

    renderApp({ initialEntries: ['/dashboard'], apiClient: client });

    expect(await screen.findByRole('heading', { name: /Sign in to your vault/i })).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Email address/i), 'alice@example.com');
    await user.type(screen.getByLabelText(/^Password$/i, { selector: 'input' }), 'ValidPassword!234');
    await user.click(screen.getByRole('button', { name: /^Sign in$/i }));

    expect(await screen.findByRole('heading', { name: /Welcome back, Alice Owner/i })).toBeInTheDocument();
    expect(client.login).toHaveBeenCalledWith({
      email: 'alice@example.com',
      password: 'ValidPassword!234',
    });
    expect(window.localStorage.length).toBe(0);
    expect(window.sessionStorage.length).toBe(0);
  });

  it('validates signup password constraints (12 chars, <=72 UTF-8 bytes, confirm match) before API submission', async () => {
    const user = userEvent.setup();
    const client = createMockApiClient({ register: vi.fn() });

    renderApp({ initialEntries: ['/signup'], apiClient: client });
    await screen.findByRole('heading', { name: /Create TrustVault account/i });

    await user.type(screen.getByLabelText(/Full name/i), 'Bob Recipient');
    await user.type(screen.getByLabelText(/Email address/i), 'bob@example.com');
    await user.type(screen.getByLabelText(/^Password$/i, { selector: 'input' }), 'short123');
    await user.type(screen.getByLabelText(/^Confirm password$/i, { selector: 'input' }), 'short123');
    await user.click(screen.getByRole('button', { name: /Create Account/i }));

    expect(await screen.findByText(/Password must be 12–128 characters/i)).toBeInTheDocument();
    expect(client.register).not.toHaveBeenCalled();

    // Multi-byte UTF-8 password (>72 bytes even if <=128 characters) must be rejected cleanly
    const emojiPassword = '🔐'.repeat(20); // 20 chars, 80 UTF-8 bytes
    const pwInput = screen.getByLabelText(/^Password$/i, { selector: 'input' });
    const confirmInput = screen.getByLabelText(/^Confirm password$/i, { selector: 'input' });
    await user.clear(pwInput);
    await user.clear(confirmInput);
    await user.type(pwInput, emojiPassword);
    await user.type(confirmInput, emojiPassword);
    await user.click(screen.getByRole('button', { name: /Create Account/i }));

    expect(await screen.findByText(/Password must not exceed 72 UTF-8 bytes/i)).toBeInTheDocument();
    expect(client.register).not.toHaveBeenCalled();
  });

  it('restores active session via GET /api/auth/me and clears session cleanly on logout', async () => {
    const user = userEvent.setup();
    const alice = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user', isActive: true };

    const client = createMockApiClient({
      getCurrentUser: vi.fn().mockResolvedValue({
        user: alice,
        session: { id: 'sess-1', expiresAt: '2026-12-10T10:00:00.000Z' },
      }),
    });

    renderApp({ initialEntries: ['/settings'], apiClient: client });

    expect(await screen.findByRole('heading', { name: /Account & Session Security/i })).toBeInTheDocument();
    expect(screen.getAllByText('alice@example.com').length).toBeGreaterThanOrEqual(1);

    await user.click(screen.getByRole('button', { name: /Logout/i }));

    await waitFor(() => {
      expect(client.logout).toHaveBeenCalledTimes(1);
    });
    expect(await screen.findByRole('heading', { name: /Sign in to your vault/i })).toBeInTheDocument();
  });

  it('redirects already-authenticated users away from /login and renders DashboardPage metrics cleanly', async () => {
    const alice = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user' };
    const client = createMockApiClient({
      getCurrentUser: vi.fn().mockResolvedValue({
        user: alice,
        session: { id: 'sess-1', expiresAt: '2026-12-10T10:00:00.000Z' },
      }),
      listOwnedDocuments: vi.fn().mockResolvedValue({ documents: [], pagination: { limit: 5, offset: 0, total: 3 } }),
      listSharedDocuments: vi.fn().mockResolvedValue({ documents: [], pagination: { limit: 5, offset: 0, total: 2 } }),
      listAuditLogs: vi.fn().mockResolvedValue({ auditLogs: [], pagination: { limit: 5, offset: 0, total: 7 } }),
    });

    renderApp({ initialEntries: ['/login'], apiClient: client });
    expect(await screen.findByRole('heading', { name: /Welcome back, Alice Owner/i })).toBeInTheDocument();
    expect(await screen.findByText('3')).toBeInTheDocument();
    expect(screen.getByText('2')).toBeInTheDocument();
    expect(screen.getByText('7')).toBeInTheDocument();
  });

  it('surfaces an explicit session-cookie error if /api/auth/me returns 401 immediately after login', async () => {
    const user = userEvent.setup();
    const alice = { id: 'user-alice', email: 'alice@example.com', fullName: 'Alice Owner', role: 'user' };

    const client = createMockApiClient({
      getCurrentUser: vi.fn().mockRejectedValue(new ApiError('Missing session', { status: 401 })),
      login: vi.fn().mockResolvedValueOnce({ user: alice, expiresAt: '2026-12-10T10:00:00.000Z' }),
    });

    renderApp({ initialEntries: ['/login'], apiClient: client });
    await screen.findByRole('heading', { name: /Sign in to your vault/i });

    await user.type(screen.getByLabelText(/Email address/i), 'alice@example.com');
    await user.type(screen.getByLabelText(/^Password$/i, { selector: 'input' }), 'ValidPassword!234');
    await user.click(screen.getByRole('button', { name: /^Sign in$/i }));

    expect(
      await screen.findByText(/your browser did not retain the session cookie/i)
    ).toBeInTheDocument();
  });

  it('displays neutral "Verifying active session..." loading message on / before redirecting to /login', async () => {
    let rejectMe;
    const client = createMockApiClient({
      getCurrentUser: vi.fn().mockImplementation(
        () =>
          new Promise((_, reject) => {
            rejectMe = reject;
          })
      ),
    });

    renderApp({ initialEntries: ['/'], apiClient: client });

    expect(await screen.findByText(/Verifying active session\.\.\./i)).toBeInTheDocument();
    expect(screen.queryByText(/Restoring secure session/i)).not.toBeInTheDocument();

    rejectMe(new ApiError('Unauthorized', { status: 401 }));
    expect(await screen.findByRole('heading', { name: /Sign in to your vault/i })).toBeInTheDocument();
  });
});
