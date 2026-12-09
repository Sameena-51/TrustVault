import React, { useEffect, useRef, useState } from 'react';
import { X } from 'lucide-react';
import { useAuth } from '../../context/AuthContext.jsx';
import { useModalFocusTrap } from '../../hooks/useModalFocusTrap.js';
import { formatFriendlyApiError } from '../../services/apiClient.js';
import { ErrorState, LoadingState } from '../common/StateFeedback.jsx';

async function readBlobAsUtf8Text(blob) {
  if (typeof blob.text === 'function') {
    return blob.text();
  }
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(typeof reader.result === 'string' ? reader.result : '');
    reader.onerror = () => reject(reader.error || new Error('Unable to read text content.'));
    reader.readAsText(blob, 'utf-8');
  });
}

/**
 * Secure inline document preview modal calling GET /api/documents/:documentId/view.
 * Renders UTF-8 text as escaped React text nodes and PDF/PNG/JPEG via scoped blob URLs
 * revoked immediately on close/unmount; never uses dangerouslySetInnerHTML.
 */
export function DocumentViewerModal({ documentItem, onClose }) {
  const { apiClient } = useAuth();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [preview, setPreview] = useState(null);
  const dialogRef = useRef(null);

  const documentId = documentItem?.id;

  useEffect(() => {
    if (!documentId) {
      return undefined;
    }

    let cancelled = false;
    let activeBlobUrl = null;

    (async () => {
      setLoading(true);
      setError('');
      setPreview(null);

      try {
        const { blob, contentType, filename } = await apiClient.fetchDocumentBinary(documentId, 'view');
        if (cancelled) {
          return;
        }
        const baseType = (contentType || '').split(';')[0].trim().toLowerCase();

        if (baseType === 'text/plain') {
          const textContent = await readBlobAsUtf8Text(blob);
          if (!cancelled) {
            setPreview({ kind: 'text', filename, textContent });
          }
          return;
        }

        if (baseType === 'image/png' || baseType === 'image/jpeg') {
          activeBlobUrl = URL.createObjectURL(blob);
          setPreview({ kind: 'image', filename, url: activeBlobUrl });
          return;
        }

        if (baseType === 'application/pdf') {
          activeBlobUrl = URL.createObjectURL(blob);
          setPreview({ kind: 'pdf', filename, url: activeBlobUrl });
          return;
        }

        setError('Inline preview is unavailable for this media type.');
      } catch (err) {
        if (!cancelled) {
          setError(formatFriendlyApiError(err, 'Unable to load secure document preview.'));
        }
      } finally {
        if (!cancelled) {
          setLoading(false);
        }
      }
    })();

    return () => {
      cancelled = true;
      if (activeBlobUrl) {
        URL.revokeObjectURL(activeBlobUrl);
      }
    };
  }, [apiClient, documentId]);

  useModalFocusTrap({
    active: Boolean(documentItem),
    containerRef: dialogRef,
    onClose,
  });

  if (!documentItem) {
    return null;
  }

  return (
    <div className="tv-modal-backdrop" role="presentation">
      <div
        ref={dialogRef}
        className="tv-modal"
        style={{ maxWidth: '900px' }}
        role="dialog"
        aria-modal="true"
        aria-labelledby="tv-viewer-title"
        tabIndex={-1}
      >
        <div
          style={{
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: '1rem',
            marginBottom: '1rem',
          }}
        >
          <div>
            <h2 id="tv-viewer-title" style={{ margin: 0, fontSize: '1.1rem' }}>
              {documentItem.title || 'Secure Preview'}
            </h2>
            <div className="tv-field-hint">{documentItem.originalFilename}</div>
          </div>
          <button
            type="button"
            className="tv-btn tv-btn-secondary tv-btn-sm"
            onClick={onClose}
            aria-label="Close document preview"
          >
            <X size={16} aria-hidden="true" />
            Close
          </button>
        </div>

        {loading ? <LoadingState message="Verifying access and streaming document..." /> : null}
        {!loading && error ? <ErrorState message={error} /> : null}

        {!loading && !error && preview?.kind === 'text' ? (
          <pre className="tv-preview-text" data-testid="text-preview">
            {preview.textContent}
          </pre>
        ) : null}

        {!loading && !error && preview?.kind === 'image' ? (
          <img
            src={preview.url}
            alt={preview.filename}
            className="tv-preview-img"
            data-testid="image-preview"
          />
        ) : null}

        {!loading && !error && preview?.kind === 'pdf' ? (
          <iframe
            src={preview.url}
            title={`PDF preview: ${preview.filename}`}
            className="tv-preview-frame"
            data-testid="pdf-preview"
          />
        ) : null}
      </div>
    </div>
  );
}
