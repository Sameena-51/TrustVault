import React, { useState } from 'react';
import { NavLink, useNavigate } from 'react-router-dom';
import {
  FileText,
  LayoutDashboard,
  LogOut,
  Menu,
  ScrollText,
  Share2,
  Shield,
  UploadCloud,
  UserCheck,
  X,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext.jsx';
import { useToast } from '../../context/ToastContext.jsx';

const NAV_ITEMS = [
  { to: '/dashboard', label: 'Overview', icon: LayoutDashboard },
  { to: '/documents/owned', label: 'My Documents', icon: FileText },
  { to: '/documents/shared', label: 'Shared With Me', icon: Share2 },
  { to: '/documents/upload', label: 'Upload Document', icon: UploadCloud },
  { to: '/audit-logs', label: 'Audit Logs', icon: ScrollText },
  { to: '/settings', label: 'Account / Profile', icon: UserCheck },
];

export function AppLayout({ children }) {
  const { user, logout } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const [mobileNavOpen, setMobileNavOpen] = useState(false);
  const [signingOut, setSigningOut] = useState(false);

  const handleLogout = async () => {
    setSigningOut(true);
    try {
      await logout();
      showToast('Signed out cleanly.', 'success');
      navigate('/login', { replace: true });
    } catch (err) {
      showToast(err.message || 'Unable to sign out.', 'danger');
    } finally {
      setSigningOut(false);
    }
  };

  return (
    <div className="tv-layout">
      <div
        className={`tv-sidebar-backdrop ${mobileNavOpen ? 'open' : ''}`}
        onClick={() => setMobileNavOpen(false)}
        aria-hidden="true"
      />
      <aside
        className={`tv-sidebar ${mobileNavOpen ? 'open' : ''}`}
        aria-label="Primary sidebar navigation"
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <div className="tv-brand">
            <span className="tv-brand-mark" aria-hidden="true">
              <Shield size={19} />
            </span>
            <span>TrustVault</span>
          </div>
          {mobileNavOpen ? (
            <button
              type="button"
              className="tv-btn tv-btn-secondary tv-btn-sm"
              onClick={() => setMobileNavOpen(false)}
              aria-label="Close navigation menu"
            >
              <X size={16} aria-hidden="true" />
            </button>
          ) : null}
        </div>

        <nav className="tv-sidebar-nav" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              className={({ isActive }) => `tv-nav-link ${isActive ? 'active' : ''}`}
              onClick={() => setMobileNavOpen(false)}
            >
              <Icon size={17} aria-hidden="true" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div style={{ borderTop: '1px solid var(--tv-border-subtle)', paddingTop: '0.85rem' }}>
          <button
            type="button"
            className="tv-nav-link"
            onClick={handleLogout}
            disabled={signingOut}
          >
            <LogOut size={17} aria-hidden="true" />
            <span>{signingOut ? 'Signing out...' : 'Logout'}</span>
          </button>
        </div>
      </aside>

      <div className="tv-main-column">
        <header className="tv-topbar">
          <div className="tv-topbar-left">
            <button
              type="button"
              className="tv-menu-toggle"
              onClick={() => setMobileNavOpen(true)}
              aria-label="Open navigation menu"
              aria-expanded={mobileNavOpen}
            >
              <Menu size={19} aria-hidden="true" />
            </button>
            <span className="tv-badge tv-badge-info">Private-by-Default Security Console</span>
          </div>

          <div className="tv-topbar-right">
            <div style={{ textAlign: 'right' }}>
              <div style={{ fontSize: '0.88rem', fontWeight: 600 }}>{user?.fullName || 'User'}</div>
              <div className="tv-field-hint" style={{ fontSize: '0.76rem' }}>
                {user?.email} · {user?.role === 'admin' ? 'Admin' : 'Owner/User'}
              </div>
            </div>
          </div>
        </header>

        <main className="tv-content" id="main-content">
          {children}
        </main>
      </div>
    </div>
  );
}
