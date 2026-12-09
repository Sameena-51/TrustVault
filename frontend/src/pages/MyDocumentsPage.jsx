import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Download, Eye, Plus, RefreshCw, Share2, Trash2 } from 'lucide-react';
import { ConfirmDialog } from '../components/common/ConfirmDialog.jsx';
import { EmptyState, ErrorState, LoadingState, PageHeader } from '../components/common/StateFeedback.jsx';
import { DocumentViewerModal } from '../components/documents/DocumentViewerModal.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { useDocumentTransfer } from '../hooks/useDocumentTransfer.js';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatBytes, formatMimeLabel, formatTimestamp } from '../utils/formatters.js';

const PAGE_LIMIT = 20;

export function MyDocumentsPage() {
  const { apiClient } = useAuth();
  const { showToast } = useToast();
  const { downloadingId, downloadDocument } = useDocumentTransfer();

  const [documents, setDocuments] = useState([]);
  const [pagination, setPagination] = useState({ limit: PAGE_LIMIT, offset: 0, total: 0 });
  const [offset, setOffset] = useState(0);
  const [searchQuery, setSearchQuery] = useState('');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');

  const [previewDoc, setPreviewDoc] = useState(null);
  const [deleteTarget, setDeleteTarget] = useState(null);
  const [deleting, setDeleting] = useState(false);

  const loadDocuments = useCallback(async () => {
    setLoading(true);
    setError('');
    try {
      const data = await apiClient.listOwnedDocuments({ limit: PAGE_LIMIT, offset });
      setDocuments(data.documents ?? []);
      setPagination(data.pagination ?? { limit: PAGE_LIMIT, offset, total: 0 });
    } catch (err) {
      setError(formatFriendlyApiError(err, 'Unable to load your documents.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient, offset]);

  useEffect(() => {
    loadDocuments();
  }, [loadDocuments]);

  const filteredDocuments = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) {
      return documents;
    }
    return documents.filter(
      (doc) =>
        (doc.title || '').toLowerCase().includes(q) ||
        (doc.originalFilename || '').toLowerCase().includes(q)
    );
  }, [documents, searchQuery]);

  const handleConfirmDelete = async () => {
    if (!deleteTarget) {
      return;
    }
    setDeleting(true);
    try {
      await apiClient.deleteDocument(deleteTarget.id);
      showToast(`Deleted "${deleteTarget.title}" cleanly.`, 'success');
      setDeleteTarget(null);
      await loadDocuments();
    } catch (err) {
      showToast(formatFriendlyApiError(err, 'Unable to delete document.'), 'danger');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="My Documents"
        subtitle="Private documents uploaded under your ownership. Storage locations remain isolated server-side."
        actions={
          <>
            <button type="button" className="tv-btn tv-btn-secondary" onClick={loadDocuments} disabled={loading}>
              <RefreshCw size={15} aria-hidden="true" />
              Refresh
            </button>
            <Link to="/documents/upload" className="tv-btn tv-btn-primary">
              <Plus size={16} aria-hidden="true" />
              Upload Document
            </Link>
          </>
        }
      />

      {!loading && !error && documents.length > 0 ? (
        <div className="tv-card" style={{ marginBottom: '1rem', padding: '0.85rem 1rem' }}>
          <label className="sr-only" htmlFor="owned-docs-filter">
            Filter loaded documents
          </label>
          <input
            id="owned-docs-filter"
            type="search"
            className="tv-input"
            placeholder="Filter current page by title or filename..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
          />
        </div>
      ) : null}

      {loading ? <LoadingState message="Loading your private documents..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadDocuments} /> : null}

      {!loading && !error && documents.length === 0 ? (
        <EmptyState
          title="No documents uploaded yet"
          description="Upload a PDF, PNG, JPEG, or UTF-8 plain text document into private TrustVault storage."
          action={
            <Link to="/documents/upload" className="tv-btn tv-btn-primary">
              Upload Your First Document
            </Link>
          }
        />
      ) : null}

      {!loading && !error && documents.length > 0 ? (
        <div className="tv-card">
          <div className="tv-table-scroll">
            <table className="tv-table">
              <thead>
                <tr>
                  <th scope="col">Title &amp; Filename</th>
                  <th scope="col">Type</th>
                  <th scope="col">Size</th>
                  <th scope="col">Uploaded</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {filteredDocuments.length === 0 ? (
                  <tr>
                    <td colSpan={5} style={{ textAlign: 'center', color: 'var(--tv-text-muted)' }}>
                      No documents on this page match your filter.
                    </td>
                  </tr>
                ) : (
                  filteredDocuments.map((doc) => (
                    <tr key={doc.id}>
                      <td>
                        <Link to={`/documents/${doc.id}`} style={{ fontWeight: 600 }}>
                          {doc.title}
                        </Link>
                        <div className="tv-field-hint">{doc.originalFilename}</div>
                      </td>
                      <td>
                        <span className="tv-badge tv-badge-neutral">{formatMimeLabel(doc.mimeType)}</span>
                      </td>
                      <td>{formatBytes(doc.sizeBytes)}</td>
                      <td>{formatTimestamp(doc.createdAt)}</td>
                      <td>
                        <div style={{ display: 'flex', gap: '0.4rem', flexWrap: 'wrap' }}>
                          <button
                            type="button"
                            className="tv-btn tv-btn-secondary tv-btn-sm"
                            onClick={() => setPreviewDoc(doc)}
                            aria-label={`View ${doc.title}`}
                          >
                            <Eye size={14} aria-hidden="true" />
                            View
                          </button>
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
                          <Link
                            to={`/documents/${doc.id}/sharing`}
                            className="tv-btn tv-btn-secondary tv-btn-sm"
                            aria-label={`Share ${doc.title}`}
                          >
                            <Share2 size={14} aria-hidden="true" />
                            Share
                          </Link>
                          <button
                            type="button"
                            className="tv-btn tv-btn-danger tv-btn-sm"
                            onClick={() => setDeleteTarget(doc)}
                            aria-label={`Delete ${doc.title}`}
                          >
                            <Trash2 size={14} aria-hidden="true" />
                            Delete
                          </button>
                        </div>
                      </td>
                    </tr>
                  ))
                )}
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
              Showing {documents.length} of {pagination.total} owned documents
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
                disabled={offset + documents.length >= pagination.total}
                onClick={() => setOffset((prev) => prev + PAGE_LIMIT)}
              >
                Next
              </button>
            </div>
          </div>
        </div>
      ) : null}

      <DocumentViewerModal documentItem={previewDoc} onClose={() => setPreviewDoc(null)} />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Delete document permanently?"
        message={
          deleteTarget
            ? `Deleting "${deleteTarget.title}" permanently removes its private file and active sharing permissions. Audit ledger history remains preserved.`
            : ''
        }
        confirmLabel="Delete Document"
        danger
        busy={deleting}
        onCancel={() => setDeleteTarget(null)}
        onConfirm={handleConfirmDelete}
      />
    </div>
  );
}
