import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, RefreshCw } from 'lucide-react';
import { EmptyState, ErrorState, LoadingState, PageHeader } from '../components/common/StateFeedback.jsx';
import { DocumentViewerModal } from '../components/documents/DocumentViewerModal.jsx';
import { PermissionBadge } from '../components/sharing/PermissionBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useDocumentTransfer } from '../hooks/useDocumentTransfer.js';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatBytes, formatMimeLabel, formatTimestamp } from '../utils/formatters.js';

const PAGE_LIMIT = 20;

export function SharedDocumentsPage() {
  const { apiClient } = useAuth();
  const { downloadingId, downloadDocument } = useDocumentTransfer();

  const [entries, setEntries] = useState([]);
  const [pagination, setPagination] = useState({ limit: PAGE_LIMIT, offset: 0, total: 0 });
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [previewDoc, setPreviewDoc] = useState(null);

  const loadShared = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await apiClient.listSharedDocuments({ limit: PAGE_LIMIT, offset });
      setEntries(data.documents ?? []);
      setPagination(data.pagination ?? { limit: PAGE_LIMIT, offset, total: 0 });
    } catch (err) {
      setError(formatFriendlyApiError(err, 'Unable to load shared documents.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient, offset]);

  useEffect(() => {
    loadShared();
  }, [loadShared]);

  return (
    <div>
      <PageHeader
        title="Shared With Me"
        subtitle="Documents shared directly with your account. Every view or download check queries live server permissions."
        actions={
          <button type="button" className="tv-btn tv-btn-secondary" onClick={loadShared} disabled={loading}>
            <RefreshCw size={15} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {loading ? <LoadingState message="Loading shared documents..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadShared} /> : null}

      {!loading && !error && entries.length === 0 ? (
        <EmptyState
          title="No active shared documents"
          description="When a document owner grants you view or download permission, it will appear here immediately."
        />
      ) : null}

      {!loading && !error && entries.length > 0 ? (
        <div className="tv-card">
          <div className="tv-table-scroll">
            <table className="tv-table">
              <thead>
                <tr>
                  <th scope="col">Document</th>
                  <th scope="col">Owner</th>
                  <th scope="col">Permission</th>
                  <th scope="col">Size &amp; Type</th>
                  <th scope="col">Granted</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((item) => {
                  const doc = item.document;
                  const perm = item.permission;
                  const owner = item.owner;
                  return (
                    <tr key={perm.id}>
                      <td>
                        <Link
                          to={`/documents/${doc.id}`}
                          state={{ sharedEntry: item }}
                          style={{ fontWeight: 600 }}
                        >
                          {doc.title}
                        </Link>
                        <div className="tv-field-hint">{doc.originalFilename}</div>
                      </td>
                      <td>
                        <div>{owner.fullName}</div>
                        <div className="tv-field-hint">{owner.email}</div>
                      </td>
                      <td>
                        <PermissionBadge canView={perm.canView} canDownload={perm.canDownload} />
                      </td>
                      <td>
                        {formatMimeLabel(doc.mimeType)} · {formatBytes(doc.sizeBytes)}
                      </td>
                      <td>{formatTimestamp(perm.grantedAt)}</td>
                      <td>
                        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                          {perm.canView ? (
                            <button
                              type="button"
                              className="tv-btn tv-btn-secondary tv-btn-sm"
                              onClick={() => setPreviewDoc(doc)}
                              aria-label={`View ${doc.title}`}
                            >
                              <Eye size={14} aria-hidden="true" />
                              View
                            </button>
                          ) : null}
                          {perm.canDownload ? (
                            <button
                              type="button"
                              className="tv-btn tv-btn-secondary tv-btn-sm"
                              onClick={() => downloadDocument(doc.id, doc.originalFilename)}
                              disabled={downloadingId === doc.id}
                              aria-label={`Download ${doc.title}`}
                            >
                              <Download size={14} aria-hidden="true" />
                              {downloadingId === doc.id ? 'Downloading...' : 'Download'}
                            </button>
                          ) : null}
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
              Showing {entries.length} of {pagination.total} shared documents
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
                disabled={offset + entries.length >= pagination.total}
                onClick={() => setOffset((prev) => prev + PAGE_LIMIT)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      ) : null}

      <DocumentViewerModal documentItem={previewDoc} onClose={() => setPreviewDoc(null)} />
    </div>
  );
}
