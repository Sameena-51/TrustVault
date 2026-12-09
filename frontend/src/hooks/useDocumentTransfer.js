import { useCallback, useState } from 'react';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';

/**
 * Shared binary download helper ensuring server errors display cleanly
 * without saving error JSON as a corrupted file.
 */
export function useDocumentTransfer() {
  const { apiClient } = useAuth();
  const { showToast } = useToast();
  const [downloadingId, setDownloadingId] = useState(null);

  const downloadDocument = useCallback(
    async (documentId, fallbackFilename = 'document') => {
      setDownloadingId(documentId);
      let objectUrl = null;
      try {
        const result = await apiClient.fetchDocumentBinary(documentId, 'download');
        objectUrl = URL.createObjectURL(result.blob);
        const link = document.createElement('a');
        link.href = objectUrl;
        link.download = result.filename || fallbackFilename;
        link.rel = 'noopener noreferrer';
        document.body.appendChild(link);
        link.click();
        link.remove();
        showToast(`Download started: ${link.download}`, 'success');
      } catch (err) {
        showToast(formatFriendlyApiError(err, 'Unable to download this document.'), 'danger');
      } finally {
        if (objectUrl) {
          const toRevoke = objectUrl;
          setTimeout(() => URL.revokeObjectURL(toRevoke), 1500);
        }
        setDownloadingId((prev) => (prev === documentId ? null : prev));
      }
    },
    [apiClient, showToast]
  );

  return {
    downloadingId,
    downloadDocument,
  };
}
