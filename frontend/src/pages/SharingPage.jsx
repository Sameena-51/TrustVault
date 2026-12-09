import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Search, ShieldCheck, Trash2, UserPlus } from 'lucide-react';
import { ConfirmDialog } from '../components/common/ConfirmDialog.jsx';
import { EmptyState, ErrorState, LoadingState, PageHeader } from '../components/common/StateFeedback.jsx';
import { PermissionBadge } from '../components/sharing/PermissionBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatTimestamp } from '../utils/formatters.js';
import { validateEmail, validatePermissionPair } from '../utils/validation.js';

const SHARE_PAGE_LIMIT = 50;

export function SharingPage() {
  const { documentId } = useParams();
  const { apiClient } = useAuth();
  const { showToast } = useToast();

  const [documentMeta, setDocumentMeta] = useState(null);
  const [permissions, setPermissions] = useState([]);
  const [pagination, setPagination] = useState({ limit: SHARE_PAGE_LIMIT, offset: 0, total: 0 });
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [granteeEmail, setGranteeEmail] = useState('');
  const [canView, setCanView] = useState(true);
  const [canDownload, setCanDownload] = useState(false);
  const [lookupResult, setLookupResult] = useState(null);
  const [lookupError, setLookupError] = useState('');
  const [lookingUp, setLookingUp] = useState(false);
  const [grantError, setGrantError] = useState('');
  const [granting, setGranting] = useState(false);

  const [updatingGranteeId, setUpdatingGranteeId] = useState(null);
  const [revokeTarget, setRevokeTarget] = useState(null);
  const [revoking, setRevoking] = useState(false);

  const loadSharingState = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [docRes, permRes] = await Promise.all([
        apiClient.getOwnedDocument(documentId),
        apiClient.listDocumentPermissions(documentId, { limit: SHARE_PAGE_LIMIT, offset }),
      ]);
      setDocumentMeta(docRes.document);
      setPermissions(permRes.permissions ?? []);
      setPagination(permRes.pagination ?? { limit: SHARE_PAGE_LIMIT, offset, total: 0 });
    } catch (err) {
      setError(formatFriendlyApiError(err, 'Unable to load sharing settings for this document.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient, documentId, offset]);

  useEffect(() => {
    loadSharingState();
  }, [loadSharingState]);

  const handleLookup = async () => {
    setLookupError('');
    setLookupResult(null);
    const emailErr = validateEmail(granteeEmail);
    if (emailErr) {
      setLookupError(emailErr);
      return;
    }

    setLookingUp(true);
    try {
      const res = await apiClient.lookupRecipient(documentId, granteeEmail.trim().toLowerCase());
      setLookupResult(res.user);
    } catch (err) {
      setLookupError(formatFriendlyApiError(err, 'Unable to verify recipient user.'));
    } finally {
      setLookingUp(false);
    }
  };

  const handleGrant = async (event) => {
    event.preventDefault();
    setGrantError('');

    const emailErr = validateEmail(granteeEmail);
    const permErr = validatePermissionPair(canView, canDownload);
    if (emailErr || permErr) {
      setGrantError(emailErr || permErr);
      return;
    }

    setGranting(true);
    try {
      await apiClient.grantPermission(documentId, {
        granteeEmail: granteeEmail.trim().toLowerCase(),
        canView,
        canDownload,
      });
      showToast('Permission granted cleanly.', 'success');
      setGranteeEmail('');
      setLookupResult(null);
      setCanView(true);
      setCanDownload(false);
      await loadSharingState();
    } catch (err) {
      setGrantError(formatFriendlyApiError(err, 'Unable to grant permission.'));
    } finally {
      setGranting(false);
    }
  };

  const handleToggleFlag = async (perm, nextView, nextDownload) => {
    const pairErr = validatePermissionPair(nextView, nextDownload);
    if (pairErr) {
      showToast('At least one right must remain enabled. Use Revoke to remove all access.', 'warn');
      return;
    }
    setUpdatingGranteeId(perm.grantee.id);
    try {
      await apiClient.updatePermission(documentId, perm.grantee.id, {
        canView: nextView,
        canDownload: nextDownload,
      });
      showToast(`Updated permissions for ${perm.grantee.email}.`, 'success');
      await loadSharingState();
    } catch (err) {
      showToast(formatFriendlyApiError(err, 'Unable to update permission.'), 'danger');
    } finally {
      setUpdatingGranteeId(null);
    }
  };

  const handleConfirmRevoke = async () => {
    if (!revokeTarget) {
      return;
    }
    setRevoking(true);
    try {
      await apiClient.revokePermission(documentId, revokeTarget.grantee.id, {
        reason: 'Owner revoked via sharing panel',
      });
      showToast(`Revoked access for ${revokeTarget.grantee.email} immediately.`, 'success');
      setRevokeTarget(null);
      await loadSharingState();
    } catch (err) {
      showToast(formatFriendlyApiError(err, 'Unable to revoke permission.'), 'danger');
    } finally {
      setRevoking(false);
    }
  };

  return (
    <div>
      <PageHeader
        title={documentMeta ? `Sharing: ${documentMeta.title}` : 'Sharing & Permissions'}
        subtitle="Grant independent View or Download access to registered users, or revoke permissions immediately."
        actions={
          <Link to={`/documents/${documentId}`} className="tv-btn tv-btn-secondary">
            <ArrowLeft size={15} aria-hidden="true" />
            Back to Document
          </Link>
        }
      />

      {loading ? <LoadingState message="Verifying document ownership and permissions..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadSharingState} /> : null}

      {!loading && !error ? (
        <div className="tv-grid" style={{ gap: '1.25rem' }}>
          <section className="tv-card" aria-labelledby="grant-form-heading">
            <h2 id="grant-form-heading" style={{ margin: '0 0 0.85rem', fontSize: '1.05rem' }}>
              Grant Access to Registered Recipient
            </h2>

            {grantError ? (
              <div className="tv-alert tv-alert-danger" role="alert" style={{ marginBottom: '1rem' }}>
                <span>{grantError}</span>
              </div>
            ) : null}

            {lookupError ? (
              <div className="tv-alert tv-alert-warn" role="alert" style={{ marginBottom: '1rem' }}>
                <span>{lookupError}</span>
              </div>
            ) : null}

            {lookupResult ? (
              <div className="tv-alert tv-alert-success" role="status" style={{ marginBottom: '1rem' }}>
                <ShieldCheck size={17} aria-hidden="true" />
                <span>
                  Verified active user: <strong>{lookupResult.fullName}</strong> ({lookupResult.email})
                </span>
              </div>
            ) : null}

            <form className="tv-form" onSubmit={handleGrant} noValidate>
              <div className="tv-field">
                <label className="tv-label" htmlFor="share-recipient-email">
                  Recipient email address
                </label>
                <div style={{ display: 'flex', gap: '0.5rem', flexWrap: 'wrap' }}>
                  <input
                    id="share-recipient-email"
                    type="email"
                    className="tv-input"
                    style={{ flex: '1 1 240px' }}
                    value={granteeEmail}
                    onChange={(e) => {
                      setGranteeEmail(e.target.value);
                      setLookupResult(null);
                      setLookupError('');
                    }}
                    placeholder="colleague@example.com"
                    required
                    disabled={granting}
                  />
                  <button
                    type="button"
                    className="tv-btn tv-btn-secondary"
                    onClick={handleLookup}
                    disabled={lookingUp || granting}
                  >
                    <Search size={15} aria-hidden="true" />
                    {lookingUp ? 'Verifying...' : 'Verify User'}
                  </button>
                </div>
              </div>

              <fieldset
                style={{
                  border: '1px solid var(--tv-border-subtle)',
                  borderRadius: 'var(--tv-radius-sm)',
                  padding: '0.85rem 1rem',
                }}
              >
                <legend style={{ padding: '0 0.4rem', fontSize: '0.85rem', fontWeight: 600 }}>
                  Granted Permissions
                </legend>
                <div style={{ display: 'flex', gap: '1.5rem', flexWrap: 'wrap', alignItems: 'center' }}>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={canView}
                      onChange={(e) => setCanView(e.target.checked)}
                      disabled={granting}
                    />
                    <span>Can view inline</span>
                  </label>
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: '0.45rem', cursor: 'pointer' }}>
                    <input
                      type="checkbox"
                      checked={canDownload}
                      onChange={(e) => setCanDownload(e.target.checked)}
                      disabled={granting}
                    />
                    <span>Can download copy</span>
                  </label>
                  <PermissionBadge canView={canView} canDownload={canDownload} isActive={canView || canDownload} />
                </div>
              </fieldset>

              <div>
                <button type="submit" className="tv-btn tv-btn-primary" disabled={granting}>
                  <UserPlus size={16} aria-hidden="true" />
                  {granting ? 'Granting permission...' : 'Grant Permission'}
                </button>
              </div>
            </form>
          </section>

          <section className="tv-card" aria-labelledby="active-perms-heading">
            <h2 id="active-perms-heading" style={{ margin: '0 0 0.85rem', fontSize: '1.05rem' }}>
              Active Recipient Permissions ({pagination.total})
            </h2>

            {permissions.length === 0 ? (
              <EmptyState
                title="Private — Not shared with anyone"
                description="Only you, the document owner, can access this private document."
              />
            ) : (
              <div>
              <div className="tv-table-scroll">
                <table className="tv-table">
                  <thead>
                    <tr>
                      <th scope="col">Recipient</th>
                      <th scope="col">Effective Access</th>
                      <th scope="col">Granted</th>
                      <th scope="col">Modify / Revoke</th>
                    </tr>
                  </thead>
                  <tbody>
                    {permissions.map((perm) => {
                      const busy = updatingGranteeId === perm.grantee.id;
                      return (
                        <tr key={perm.id}>
                          <td>
                            <div style={{ fontWeight: 600 }}>{perm.grantee.fullName}</div>
                            <div className="tv-field-hint">{perm.grantee.email}</div>
                          </td>
                          <td>
                            <PermissionBadge canView={perm.canView} canDownload={perm.canDownload} />
                          </td>
                          <td>{formatTimestamp(perm.grantedAt)}</td>
                          <td>
                            <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                              <button
                                type="button"
                                className="tv-btn tv-btn-secondary tv-btn-sm"
                                disabled={busy}
                                onClick={() => handleToggleFlag(perm, !perm.canView, perm.canDownload)}
                              >
                                {perm.canView ? 'Disable View' : 'Enable View'}
                              </button>
                              <button
                                type="button"
                                className="tv-btn tv-btn-secondary tv-btn-sm"
                                disabled={busy}
                                onClick={() => handleToggleFlag(perm, perm.canView, !perm.canDownload)}
                              >
                                {perm.canDownload ? 'Disable Download' : 'Enable Download'}
                              </button>
                              <button
                                type="button"
                                className="tv-btn tv-btn-danger tv-btn-sm"
                                disabled={busy}
                                onClick={() => setRevokeTarget(perm)}
                              >
                                <Trash2 size={14} aria-hidden="true" />
                                Revoke
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div
                style={{
                  display: 'flex',
                  justifyContent: 'space-between',
                  alignItems: 'center',
                  marginTop: '1rem',
                  gap: '0.75rem',
                  flexWrap: 'wrap',
                }}
              >
                <span className="tv-field-hint">
                  Showing {permissions.length} of {pagination.total} active recipients
                </span>
                <div style={{ display: 'flex', gap: '0.5rem' }}>
                  <button
                    type="button"
                    className="tv-btn tv-btn-secondary tv-btn-sm"
                    disabled={offset <= 0}
                    onClick={() => setOffset((prev) => Math.max(0, prev - SHARE_PAGE_LIMIT))}
                  >
                    Previous
                  </button>
                  <button
                    type="button"
                    className="tv-btn tv-btn-secondary tv-btn-sm"
                    disabled={offset + permissions.length >= pagination.total}
                    onClick={() => setOffset((prev) => prev + SHARE_PAGE_LIMIT)}
                  >
                    Next
                  </button>
                </div>
              </div>
            </div>
            )}
          </section>
        </div>
      ) : null}

      <ConfirmDialog
        open={Boolean(revokeTarget)}
        title="Revoke document access immediately?"
        message={
          revokeTarget
            ? `Revoking ${revokeTarget.grantee.email} immediately invalidates all future view and download requests from their account.`
            : ''
        }
        confirmLabel="Revoke Access"
        danger
        busy={revoking}
        onCancel={() => setRevokeTarget(null)}
        onConfirm={handleConfirmRevoke}
      />
    </div>
  );
}
