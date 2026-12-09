import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { FileText, RefreshCw, ScrollText, Share2, ShieldCheck, UploadCloud } from 'lucide-react';
import { ErrorState, LoadingState, PageHeader, StatCard } from '../components/common/StateFeedback.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatBytes, formatMimeLabel, formatTimestamp } from '../utils/formatters.js';

export function DashboardPage() {
  const { apiClient, user } = useAuth();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [overview, setOverview] = useState({
    ownedTotal: 0,
    sharedTotal: 0,
    recentOwned: [],
    recentAudit: [],
    auditTotal: 0,
  });

  const loadDashboard = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const [ownedRes, sharedRes, auditRes] = await Promise.all([
        apiClient.listOwnedDocuments({ limit: 5, offset: 0 }),
        apiClient.listSharedDocuments({ limit: 5, offset: 0 }),
        apiClient.listAuditLogs({ limit: 5, offset: 0 }),
      ]);
      setOverview({
        ownedTotal: ownedRes.pagination?.total ?? (ownedRes.documents?.length || 0),
        sharedTotal: sharedRes.pagination?.total ?? (sharedRes.documents?.length || 0),
        recentOwned: ownedRes.documents ?? [],
        recentAudit: auditRes.auditLogs ?? [],
        auditTotal: auditRes.pagination?.total ?? (auditRes.auditLogs?.length || 0),
      });
    } catch (err) {
      setError(formatFriendlyApiError(err, 'Unable to load dashboard overview.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient]);

  useEffect(() => {
    loadDashboard();
  }, [loadDashboard]);

  return (
    <div>
      <PageHeader
        title={`Welcome back, ${user?.fullName || 'User'}`}
        subtitle="Real-time server-verified counts and recent scoped security activity."
        actions={
          <>
            <button type="button" className="tv-btn tv-btn-secondary" onClick={loadDashboard} disabled={loading}>
              <RefreshCw size={15} aria-hidden="true" />
              Refresh
            </button>
            <Link to="/documents/upload" className="tv-btn tv-btn-primary">
              <UploadCloud size={16} aria-hidden="true" />
              Upload Document
            </Link>
          </>
        }
      />

      {loading ? <LoadingState message="Loading vault overview..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadDashboard} /> : null}

      {!loading && !error ? (
        <>
          <div className="tv-grid tv-grid-3" style={{ marginBottom: '1.5rem' }}>
            <StatCard
              label="Owned Documents"
              value={overview.ownedTotal}
              hint="Private-by-default files you own"
              icon={FileText}
            />
            <StatCard
              label="Shared With Me"
              value={overview.sharedTotal}
              hint="Active permissions granted to you"
              icon={Share2}
            />
            <StatCard
              label="Scoped Audit Events"
              value={overview.auditTotal}
              hint="Visible records in tamper-evident ledger"
              icon={ScrollText}
            />
          </div>

          <div className="tv-grid tv-grid-2">
            <section className="tv-card" aria-labelledby="recent-docs-heading">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem' }}>
                <h2 id="recent-docs-heading" style={{ margin: 0, fontSize: '1.05rem' }}>
                  Recent Owned Documents
                </h2>
                <Link to="/documents/owned" style={{ fontSize: '0.85rem' }}>
                  View all
                </Link>
              </div>
              {overview.recentOwned.length === 0 ? (
                <p className="tv-field-hint" style={{ margin: 0 }}>
                  No owned documents uploaded yet.
                </p>
              ) : (
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                  {overview.recentOwned.map((doc) => (
                    <li
                      key={doc.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: '0.75rem',
                        borderBottom: '1px solid var(--tv-border-subtle)',
                        paddingBottom: '0.55rem',
                      }}
                    >
                      <div style={{ minWidth: 0 }}>
                        <Link to={`/documents/${doc.id}`} style={{ fontWeight: 600 }}>
                          {doc.title}
                        </Link>
                        <div className="tv-field-hint">
                          {formatMimeLabel(doc.mimeType)} · {formatBytes(doc.sizeBytes)}
                        </div>
                      </div>
                      <span className="tv-field-hint">{formatTimestamp(doc.createdAt)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="tv-card" aria-labelledby="recent-audit-heading">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '0.85rem' }}>
                <h2 id="recent-audit-heading" style={{ margin: 0, fontSize: '1.05rem' }}>
                  Recent Scoped Audit Activity
                </h2>
                <Link to="/audit-logs" style={{ fontSize: '0.85rem' }}>
                  Open Audit Ledger
                </Link>
              </div>
              {overview.recentAudit.length === 0 ? (
                <p className="tv-field-hint" style={{ margin: 0 }}>
                  No scoped audit events available.
                </p>
              ) : (
                <ul style={{ listStyle: 'none', margin: 0, padding: 0, display: 'flex', flexDirection: 'column', gap: '0.65rem' }}>
                  {overview.recentAudit.map((entry) => (
                    <li
                      key={entry.id}
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        gap: '0.75rem',
                        borderBottom: '1px solid var(--tv-border-subtle)',
                        paddingBottom: '0.55rem',
                      }}
                    >
                      <div>
                        <span className="tv-badge tv-badge-neutral" style={{ marginRight: '0.5rem' }}>
                          {entry.action}
                        </span>
                        <span style={{ fontSize: '0.86rem' }}>
                          {entry.documentTitleSnapshot || entry.actorEmailSnapshot || entry.status}
                        </span>
                      </div>
                      <span className="tv-field-hint">#{entry.sequenceNumber}</span>
                    </li>
                  ))}
                </ul>
              )}
              <div style={{ marginTop: '0.85rem', display: 'flex', alignItems: 'center', gap: '0.45rem' }} className="tv-field-hint">
                <ShieldCheck size={15} color="var(--tv-indigo-400)" aria-hidden="true" />
                Run cryptographic chain verification on the Audit Logs screen.
              </div>
            </section>
          </div>
        </>
      ) : null}
    </div>
  );
}
