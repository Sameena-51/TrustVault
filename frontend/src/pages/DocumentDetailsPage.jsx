import React, { useCallback, useEffect, useState } from 'react';
import { Link, useLocation, useNavigate, useParams } from 'react-router-dom';
import { Download, Eye, Share2, Trash2 } from 'lucide-react';
import { ConfirmDialog } from '../components/common/ConfirmDialog.jsx';
import { ErrorState, LoadingState, PageHeader } from '../components/common/StateFeedback.jsx';
import { DocumentViewerModal } from '../components/documents/DocumentViewerModal.jsx';
import { PermissionBadge } from '../components/sharing/PermissionBadge.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { useDocumentTransfer } from '../hooks/useDocumentTransfer.js';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatBytes, formatMimeLabel, formatTimestamp } from '../utils/formatters.js';

export function DocumentDetailsPage() {
  const { documentId } = useParams();
  const location = useLocation();
  const navigate = useNavigate();
  const { apiClient, user } = useAuth();
  const { showToast } = useToast();
  const { downloadingId, downloadDocument } = useDocumentTransfer();

  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [ownerDoc, setOwnerDoc] = useState(null);
  const [sharedEntry, setSharedEntry] = useState(location.state?.sharedEntry || null);
  const [viewerOpen, setViewerOpen] = useState(false);
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const loadDetails = useCallback(async () => {
    setLoading(true);
    setError('');
    setOwnerDoc(null);
    setSharedEntry(null);

    try {
      const data = await apiClient.getOwnedDocument(documentId);
      setOwnerDoc(data.document);
      setSharedEntry(null);
    } catch (err) {
      if (err?.status === 403) {
        // Non-owners do not have access to GET /api/documents/:id; check shared listing allowlist safely.
        try {
          let sharedOffset = 0;
          const pageLimit = 100;
          for (let page = 0; page < 10; page += 1) {
            const sharedRes = await apiClient.listSharedDocuments({ limit: pageLimit, offset: sharedOffset });
            const items = sharedRes.documents || [];
            const matched = items.find((entry) => entry.document?.id === documentId);
            if (matched) {
              setSharedEntry(matched);
              setError('');
              return;
            }
            const total = sharedRes.pagination?.total ?? items.length;
            sharedOffset += items.length;
            if (items.length === 0 || sharedOffset >= total) {
              break;
            }
          }
        } catch {
          // Fall through to authoritative 403 message below.
        }
      }
      setError(formatFriendlyApiError(err, 'Unable to load document details.'));
    } finally {
      setLoading(false);
    }
  }, [apiClient, documentId]);

  useEffect(() => {
    loadDetails();
  }, [loadDetails]);

  const handleDelete = async () => {
    setDeleting(true);
    try {
      await apiClient.deleteDocument(documentId);
      showToast('Document deleted cleanly.', 'success');
      navigate('/documents/owned', { replace: true });
    } catch (err) {
      showToast(formatFriendlyApiError(err, 'Unable to delete document.'), 'danger');
    } finally {
      setDeleting(false);
      setDeleteConfirmOpen(false);
    }
  };

  const activeDoc = ownerDoc || sharedEntry?.document || null;
  const isOwner = Boolean(ownerDoc && ownerDoc.ownerId === user?.id);
  const canView = isOwner || Boolean(sharedEntry?.permission?.canView);
  const canDownload = isOwner || Boolean(sharedEntry?.permission?.canDownload);

  return (
    <div>
      <PageHeader
        title={activeDoc?.title || 'Document Details'}
        subtitle={
          isOwner
            ? 'Owner document overview and access controls.'
            : sharedEntry
              ? 'Shared document view scoped strictly to granted permissions.'
              : 'Private document authorization verification.'
        }
        actions={
          !loading && !error && activeDoc ? (
            <>
              {canView ? (
                <button
                  type="button"
                  className="tv-btn tv-btn-secondary"
                  onClick={() => setViewerOpen(true)}
                >
                  <Eye size={15} aria-hidden="true" />
                  View Content
                </button>
              ) : null}
              {canDownload ? (
                <button
                  type="button"
                  className="tv-btn tv-btn-secondary"
                  onClick={() => downloadDocument(activeDoc.id, activeDoc.originalFilename)}
                  disabled={downloadingId === activeDoc.id}
                >
                  <Download size={15} aria-hidden="true" />
                  {downloadingId === activeDoc.id ? 'Downloading...' : 'Download'}
                </button>
              ) : null}
              {isOwner ? (
                <>
                  <Link to={`/documents/${activeDoc.id}/sharing`} className="tv-btn tv-btn-primary">
                    <Share2 size={15} aria-hidden="true" />
                    Manage Sharing
                  </Link>
                  <button
                    type="button"
                    className="tv-btn tv-btn-danger"
                    onClick={() => setDeleteConfirmOpen(true)}
                  >
                    <Trash2 size={15} aria-hidden="true" />
                    Delete
                  </button>
                </>
              ) : null}
            </>
          ) : null
        }
      />

      {loading ? <LoadingState message="Loading authorized metadata..." /> : null}
      {!loading && error ? <ErrorState message={error} onRetry={loadDetails} /> : null}

      {!loading && !error && activeDoc ? (
        <section className="tv-card" aria-labelledby="doc-meta-heading">
          <h2 id="doc-meta-heading" style={{ margin: '0 0 1rem', fontSize: '1.05rem' }}>
            Document Metadata
          </h2>
          <dl
            style={{
              margin: 0,
              display: 'grid',
              gridTemplateColumns: 'minmax(140px, 180px) 1fr',
              rowGap: '0.7rem',
              columnGap: '1rem',
              fontSize: '0.9rem',
            }}
          >
            <dt className="tv-field-hint">Original filename</dt>
            <dd style={{ margin: 0 }}>{activeDoc.originalFilename}</dd>

            <dt className="tv-field-hint">Format</dt>
            <dd style={{ margin: 0 }}>{formatMimeLabel(activeDoc.mimeType)}</dd>

            <dt className="tv-field-hint">Size</dt>
            <dd style={{ margin: 0 }}>{formatBytes(activeDoc.sizeBytes)}</dd>

            <dt className="tv-field-hint">Created</dt>
            <dd style={{ margin: 0 }}>{formatTimestamp(activeDoc.createdAt)}</dd>

            {isOwner ? (
              <>
                <dt className="tv-field-hint">Visibility</dt>
                <dd style={{ margin: 0 }}>
                  <span className="tv-badge tv-badge-neutral">{ownerDoc.visibility}</span>
                </dd>

                <dt className="tv-field-hint">SHA-256 checksum</dt>
                <dd style={{ margin: 0, wordBreak: 'break-all' }} className="tv-mono">
                  {ownerDoc.sha256Checksum}
                </dd>

                <dt className="tv-field-hint">Description</dt>
                <dd style={{ margin: 0 }}>{ownerDoc.description || '—'}</dd>
              </>
            ) : (
              <>
                <dt className="tv-field-hint">Owner</dt>
                <dd style={{ margin: 0 }}>
                  {sharedEntry.owner.fullName} ({sharedEntry.owner.email})
                </dd>

                <dt className="tv-field-hint">Your permission</dt>
                <dd style={{ margin: 0 }}>
                  <PermissionBadge
                    canView={sharedEntry.permission.canView}
                    canDownload={sharedEntry.permission.canDownload}
                  />
                </dd>
              </>
            )}
          </dl>
        </section>
      ) : null}

      <DocumentViewerModal
        documentItem={viewerOpen ? activeDoc : null}
        onClose={() => setViewerOpen(false)}
      />

      <ConfirmDialog
        open={deleteConfirmOpen}
        title="Delete document permanently?"
        message="This permanently removes the private file and revokes all active shares while preserving audit logs."
        confirmLabel="Delete Document"
        danger
        busy={deleting}
        onCancel={() => setDeleteConfirmOpen(false)}
        onConfirm={handleDelete}
      />
    </div>
  );
}
