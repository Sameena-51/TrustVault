import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { CheckCircle2, LogOut, ShieldCheck } from 'lucide-react';
import { PageHeader } from '../components/common/StateFeedback.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { formatTimestamp } from '../utils/formatters.js';

export function AccountPage() {
  const { user, session, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [signingOut, setSigningOut] = useState(false);

  const handleLogout = async () => {
    setSigningOut(true);
    try {
      await logout();
      showToast('Session revoked cleanly.', 'success');
      navigate('/login', { replace: true });
    } catch (err) {
      showToast(err.message || 'Unable to sign out cleanly.', 'danger');
    } finally {
      setSigningOut(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Account & Session Security"
        subtitle="Live server-verified identity and active session state restored from /api/auth/me."
      />

      <div className="tv-grid tv-grid-2">
        <section className="tv-card" aria-labelledby="account-identity-heading">
          <h2 id="account-identity-heading" style={{ margin: '0 0 1rem', fontSize: '1.05rem' }}>
            Authenticated Identity
          </h2>
          <dl style={{ margin: 0, display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: '0.65rem', fontSize: '0.9rem' }}>
            <dt className="tv-field-hint">Full name</dt>
            <dd style={{ margin: 0 }}>{user?.fullName || '—'}</dd>

            <dt className="tv-field-hint">Email</dt>
            <dd style={{ margin: 0 }}>{user?.email || '—'}</dd>

            <dt className="tv-field-hint">Role</dt>
            <dd style={{ margin: 0 }}>
              <span className="tv-badge tv-badge-info">{user?.role || 'user'}</span>
            </dd>

            <dt className="tv-field-hint">Account status</dt>
            <dd style={{ margin: 0 }}>
              <span className="tv-badge tv-badge-success">
                <CheckCircle2 size={13} aria-hidden="true" />
                {user?.isActive ? 'Active' : 'Inactive'}
              </span>
            </dd>

            <dt className="tv-field-hint">User ID</dt>
            <dd style={{ margin: 0 }} className="tv-mono">
              {user?.id || '—'}
            </dd>
          </dl>
        </section>

        <section className="tv-card" aria-labelledby="session-posture-heading">
          <h2 id="session-posture-heading" style={{ margin: '0 0 1rem', fontSize: '1.05rem' }}>
            Active Server Session
          </h2>
          <dl style={{ margin: '0 0 1.25rem', display: 'grid', gridTemplateColumns: '140px 1fr', rowGap: '0.65rem', fontSize: '0.9rem' }}>
            <dt className="tv-field-hint">Session ID</dt>
            <dd style={{ margin: 0 }} className="tv-mono">
              {session?.id || 'Managed via HttpOnly cookie'}
            </dd>

            <dt className="tv-field-hint">Expires at</dt>
            <dd style={{ margin: 0 }}>{formatTimestamp(session?.expiresAt)}</dd>

            <dt className="tv-field-hint">Storage model</dt>
            <dd style={{ margin: 0 }}>
              <span style={{ display: 'inline-flex', alignItems: 'center', gap: '0.35rem' }}>
                <ShieldCheck size={15} color="var(--tv-success-fg)" aria-hidden="true" />
                HttpOnly server cookie · 0 client token storage
              </span>
            </dd>
          </dl>

          <button
            type="button"
            className="tv-btn tv-btn-danger"
            onClick={handleLogout}
            disabled={signingOut}
          >
            <LogOut size={16} aria-hidden="true" />
            {signingOut ? 'Revoking session...' : 'Sign Out & Revoke Session'}
          </button>
        </section>
      </div>
    </div>
  );
}
