import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, CheckCircle2, RefreshCw, ShieldAlert, ShieldCheck } from 'lucide-react';
import { EmptyState, ErrorState, LoadingState, PageHeader } from '../components/common/StateFeedback.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatTimestamp } from '../utils/formatters.js';

const PAGE_LIMIT = 20;
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const AUDIT_ACTION_OPTIONS = [
  'signup',
  'login',
  'login_failed',
  'logout',
  'upload',
  'share',
  'permission_update',
  'revoke',
  'view',
  'download',
  'access_denied',
  'delete',
];

function StatusBadge({ status }) {
  if (status === 'success') {
    return <span className="tv-badge tv-badge-success">success</span>;
  }
  if (status === 'denied') {
    return <span className="tv-badge tv-badge-warn">denied</span>;
  }
  return <span className="tv-badge tv-badge-danger">{status}</span>;
}

export function AuditLogsPage() {
  const { apiClient, user } = useAuth();

  const [logs, setLogs] = useState([]);
  const [pagination, setPagination] = useState({ limit: PAGE_LIMIT, offset: 0, total: 0 });
  const [offset, setOffset] = useState(0);
  const [actionFilter, setActionFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [documentIdFilter, setDocumentIdFilter] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [verifying, setVerifying] = useState(false);
  const [verificationResult, setVerificationResult] = useState(null);
  const [verificationError, setVerificationError] = useState('');

  const trimmedDocumentId = documentIdFilter.trim();
  const documentIdInvalid = trimmedDocumentId.length > 0 && !UUID_PATTERN.test(trimmedDocumentId);
  const validDocumentId = UUID_PATTERN.test(trimmedDocumentId) ? trimmedDocumentId : undefined;

  const loadAuditLogs = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await apiClient.listAuditLogs({
        action: actionFilter || undefined,
        status: statusFilter || undefined,
        documentId: validDocumentId,
        limit: PAGE_LIMIT,
        offset,
      });
      setLogs(data.auditLogs ?? []);
      setPagination(data.pagination ?? { limit: PAGE_LIMIT, offset, total: 0 });
    } catch (err) {
      setError(formatFriendlyApiError(err, 'Unable to load audit logs.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient, actionFilter, statusFilter, validDocumentId, offset]);

  useEffect(() => {
    loadAuditLogs();
  }, [loadAuditLogs]);

  const handleVerifyChain = async () => {
    setVerifying(true);
    setVerificationError('');
    setVerificationResult(null);
    try {
      const res = await apiClient.verifyAuditChain();
      setVerificationResult(res.verification);
    } catch (err) {
      setVerificationError(
        formatFriendlyApiError(err, 'Audit chain verification service is currently unavailable.')
      );
    } finally {
      setVerifying(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Audit Ledger & Integrity"
        subtitle={
          user?.role === 'admin'
            ? 'Global administrator audit scope backed by hash-chained PostgreSQL ledger.'
            : 'Scoped to your own actions and documents you currently own.'
        }
        actions={
          <button type="button" className="tv-btn tv-btn-secondary" onClick={loadAuditLogs} disabled={loading}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <section className="tv-card" style={{ marginBottom: '1.25rem' }} aria-labelledby="chain-verify-heading">
        <div
          style={{
            display: 'flex',
            justifyContent: 'space-between',
            alignItems: 'center',
            gap: '1rem',
            flexWrap: 'wrap',
          }}
        >
          <div>
            <h2 id="chain-verify-heading" style={{ margin: '0 0 0.25rem', fontSize: '1.05rem' }}>
              Cryptographic Hash-Chain Verification
            </h2>
            <p className="tv-field-hint" style={{ margin: 0 }}>
              Runs server-side <code>public.verify_audit_chain()</code> checking sequence continuity, SHA-256 links, and chain state.
            </p>
          </div>
          <button
            type="button"
            className="tv-btn tv-btn-primary"
            onClick={handleVerifyChain}
            disabled={verifying}
          >
            <ShieldCheck size={16} aria-hidden="true" />
            {verifying ? 'Verifying chain...' : 'Verify Chain Integrity'}
          </button>
        </div>

        {verificationResult ? (
          <div
            className={`tv-alert ${verificationResult.valid ? 'tv-alert-success' : 'tv-alert-danger'}`}
            role="status"
            style={{ marginTop: '1rem' }}
          >
            {verificationResult.valid ? (
              <CheckCircle2 size={18} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
            ) : (
              <ShieldAlert size={18} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
            )}
            <div>
              {verificationResult.valid ? (
                <div>
                  <strong>Valid hash chain verified.</strong> Checked {verificationResult.checkedEntries} sequential entries at{' '}
                  {formatTimestamp(verificationResult.checkedAt)}.
                </div>
              ) : (
                <div>
                  <strong>Integrity mismatch detected!</strong> Broken sequence:{' '}
                  {verificationResult.brokenSequenceNumber ?? 'unknown'}. Reason:{' '}
                  {verificationResult.failureReason || 'hash verification failed'}.
                </div>
              )}
            </div>
          </div>
        ) : null}

        {verificationError ? (
          <div className="tv-alert tv-alert-warn" role="alert" style={{ marginTop: '1rem' }}>
            <AlertTriangle size={18} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
            <span>Verification unavailable: {verificationError}</span>
          </div>
        ) : null}
      </section>

      <section className="tv-card" style={{ marginBottom: '1rem' }} aria-label="Audit filters">
        <div
          style={{
            display: 'grid',
            gridTemplateColumns: 'repeat(auto-fit, minmax(180px, 1fr))',
            gap: '0.75rem',
          }}
        >
          <div className="tv-field">
            <label className="tv-label" htmlFor="audit-action-filter">
              Action
            </label>
            <select
              id="audit-action-filter"
              className="tv-select"
              value={actionFilter}
              onChange={(e) => {
                setOffset(0);
                setActionFilter(e.target.value);
              }}
            >
              <option value="">All actions</option>
              {AUDIT_ACTION_OPTIONS.map((action) => (
                <option key={action} value={action}>
                  {action}
                </option>
              ))}
            </select>
          </div>

          <div className="tv-field">
            <label className="tv-label" htmlFor="audit-status-filter">
              Status
            </label>
            <select
              id="audit-status-filter"
              className="tv-select"
              value={statusFilter}
              onChange={(e) => {
                setOffset(0);
                setStatusFilter(e.target.value);
              }}
            >
              <option value="">All statuses</option>
              <option value="success">success</option>
              <option value="denied">denied</option>
              <option value="failure">failure</option>
            </select>
          </div>

          <div className="tv-field">
            <label className="tv-label" htmlFor="audit-doc-filter">
              Owned Document UUID (optional)
            </label>
              <input
                id="audit-doc-filter"
                type="text"
                className="tv-input tv-mono"
                value={documentIdFilter}
                onChange={(e) => {
                  setOffset(0);
                  setDocumentIdFilter(e.target.value);
                }}
                placeholder="UUID of owned document"
                aria-invalid={documentIdInvalid ? 'true' : 'false'}
                aria-describedby={documentIdInvalid ? 'audit-doc-filter-hint' : undefined}
              />
              {documentIdInvalid ? (
                <span id="audit-doc-filter-hint" className="tv-field-hint">
                  Enter a complete valid UUID to filter by document.
                </span>
              ) : null}
          </div>
        </div>
      </section>

      {loading ? <LoadingState message="Loading scoped audit events..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadAuditLogs} /> : null}

      {!loading && !error && logs.length === 0 ? (
        <EmptyState
          title="No matching audit records"
          description="No security audit records matched your current scope and filter settings."
        />
      ) : null}

      {!loading && !error && logs.length > 0 ? (
        <div className="tv-card">
          <div className="tv-table-scroll">
            <table className="tv-table">
              <thead>
                <tr>
                  <th scope="col">Seq #</th>
                  <th scope="col">Timestamp</th>
                  <th scope="col">Actor</th>
                  <th scope="col">Action</th>
                  <th scope="col">Result</th>
                  <th scope="col">Document</th>
                  <th scope="col">Entry Hash</th>
                </tr>
              </thead>
              <tbody>
                {logs.map((entry) => (
                  <tr key={entry.id}>
                    <td className="tv-mono">#{entry.sequenceNumber}</td>
                    <td>{formatTimestamp(entry.createdAt)}</td>
                    <td>
                      <div>{entry.actorEmailSnapshot || 'anonymous'}</div>
                      {entry.targetEmailSnapshot ? (
                        <div className="tv-field-hint">Target: {entry.targetEmailSnapshot}</div>
                      ) : null}
                    </td>
                    <td>
                      <span className="tv-badge tv-badge-neutral">{entry.action}</span>
                    </td>
                    <td>
                      <StatusBadge status={entry.status} />
                    </td>
                    <td>
                      <div>{entry.documentTitleSnapshot || '—'}</div>
                      {entry.metadata?.eventStage ? (
                        <div className="tv-field-hint">{entry.metadata.eventStage}</div>
                      ) : null}
                    </td>
                    <td className="tv-mono" title={entry.entryHash}>
                      {entry.entryHash ? `${entry.entryHash.slice(0, 12)}…` : '—'}
                    </td>
                  </tr>
                ))}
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
              Showing {logs.length} of {pagination.total} audit entries
            </span>
            <div style={{ display: 'flex', gap: '0.5rem' }}>
              <button
                type="button"
                className="tv-btn tv-btn-secondary tv-btn-sm"
                disabled={offset <= 0}
                onClick={() => setOffset((prev) => Math.max(0, prev - PAGE_LIMIT))}
              >
                Previous
              </button>
              <button
                type="button"
                className="tv-btn tv-btn-secondary tv-btn-sm"
                disabled={offset + logs.length >= pagination.total}
                onClick={() => setOffset((prev) => prev + PAGE_LIMIT)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      ) : null}
    </div>
  );
}
