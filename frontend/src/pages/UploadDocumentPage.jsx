import React, { useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { FileCheck2, ShieldAlert, UploadCloud } from 'lucide-react';
import { PageHeader } from '../components/common/StateFeedback.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { formatBytes } from '../utils/formatters.js';
import {
  DEFAULT_MAX_UPLOAD_BYTES,
  MAX_DOCUMENT_DESCRIPTION_LENGTH,
  MAX_DOCUMENT_TITLE_LENGTH,
  validateDocumentDescription,
  validateDocumentTitle,
  validateUploadFile,
} from '../utils/validation.js';

export function UploadDocumentPage() {
  const { apiClient } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();
  const fileInputRef = useRef(null);

  const [selectedFile, setSelectedFile] = useState(null);
  const [title, setTitle] = useState('');
  const [description, setDescription] = useState('');
  const [dragActive, setDragActive] = useState(false);
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState('');
  const [uploadProgress, setUploadProgress] = useState(null);
  const [uploading, setUploading] = useState(false);

  const pickFile = (file) => {
    setSubmitError('');
    setSelectedFile(file || null);
    if (file && !title.trim()) {
      const stem = (file.name || '').replace(/\.[^.]+$/, '');
      setTitle(stem.slice(0, MAX_DOCUMENT_TITLE_LENGTH));
    }
    const fileErr = validateUploadFile(file);
    setFieldErrors((prev) => ({ ...prev, file: fileErr }));
  };

  const handleDrop = (event) => {
    event.preventDefault();
    setDragActive(false);
    const dropped = event.dataTransfer?.files?.[0];
    if (dropped) {
      pickFile(dropped);
    }
  };

  const handleSubmit = async (event) => {
    event.preventDefault();
    setSubmitError('');

    const nextErrors = {};
    const fileErr = validateUploadFile(selectedFile);
    if (fileErr) nextErrors.file = fileErr;

    const titleErr = validateDocumentTitle(title);
    if (titleErr) nextErrors.title = titleErr;

    const descErr = validateDocumentDescription(description);
    if (descErr) nextErrors.description = descErr;

    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setUploading(true);
    setUploadProgress(0);
    try {
      const res = await apiClient.uploadDocument({
        file: selectedFile,
        title: title.trim(),
        description: description.trim(),
        onProgress: (pct) => setUploadProgress(pct),
      });
      showToast(`Uploaded "${res.document.title}" privately.`, 'success');
      navigate(`/documents/${res.document.id}`, { replace: true });
    } catch (err) {
      setSubmitError(formatFriendlyApiError(err, 'Unable to upload document.'));
      setUploadProgress(null);
    } finally {
      setUploading(false);
    }
  };

  return (
    <div>
      <PageHeader
        title="Upload Private Document"
        subtitle="Uploaded files are stored outside public web directories with server-verified magic bytes and SHA-256 checksums."
      />

      <div className="tv-card" style={{ maxWidth: '720px' }}>
        <div className="tv-alert tv-alert-info" style={{ marginBottom: '1.25rem' }}>
          <ShieldAlert size={18} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
          <div>
            Accepted formats: <strong>PDF, PNG, JPEG, UTF-8 text (.txt)</strong> up to{' '}
            <strong>{formatBytes(DEFAULT_MAX_UPLOAD_BYTES)}</strong>. Client checks are advisory; backend signature and content verification are authoritative.
          </div>
        </div>

        {submitError ? (
          <div className="tv-alert tv-alert-danger" role="alert" style={{ marginBottom: '1rem' }}>
            <span>{submitError}</span>
          </div>
        ) : null}

        <form className="tv-form" onSubmit={handleSubmit} noValidate>
          <div className="tv-field">
            <span className="tv-label">Document File</span>
            <div
              className={`tv-dropzone ${dragActive ? 'active' : ''}`}
              onClick={() => fileInputRef.current?.click()}
              onDragOver={(e) => {
                e.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={handleDrop}
              role="button"
              tabIndex={0}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              aria-label="Choose or drop a document file"
              aria-invalid={fieldErrors.file ? 'true' : 'false'}
              aria-describedby={fieldErrors.file ? 'upload-file-err' : undefined}
            >
              <input
                ref={fileInputRef}
                id="upload-file-input"
                type="file"
                accept=".pdf,.png,.jpg,.jpeg,.txt,application/pdf,image/png,image/jpeg,text/plain"
                className="sr-only"
                onChange={(e) => pickFile(e.target.files?.[0] || null)}
                disabled={uploading}
              />
              {selectedFile ? (
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.35rem' }}>
                  <FileCheck2 size={28} color="var(--tv-indigo-400)" aria-hidden="true" />
                  <strong>{selectedFile.name}</strong>
                  <span className="tv-field-hint">{formatBytes(selectedFile.size)}</span>
                </div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', gap: '0.4rem' }}>
                  <UploadCloud size={28} color="var(--tv-text-muted)" aria-hidden="true" />
                  <span>Click to browse or drag and drop a file here</span>
                </div>
              )}
            </div>
            {fieldErrors.file ? (
              <span id="upload-file-err" className="tv-field-error" role="alert">
                {fieldErrors.file}
              </span>
            ) : null}
          </div>

          <div className="tv-field">
            <label className="tv-label" htmlFor="upload-title">
              Title
            </label>
            <input
              id="upload-title"
              type="text"
              className="tv-input"
              maxLength={MAX_DOCUMENT_TITLE_LENGTH}
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              required
              disabled={uploading}
              aria-invalid={fieldErrors.title ? 'true' : 'false'}
              aria-describedby={fieldErrors.title ? 'upload-title-err' : undefined}
            />
            {fieldErrors.title ? (
              <span id="upload-title-err" className="tv-field-error" role="alert">
                {fieldErrors.title}
              </span>
            ) : null}
          </div>

          <div className="tv-field">
            <label className="tv-label" htmlFor="upload-desc">
              Description (optional)
            </label>
            <textarea
              id="upload-desc"
              className="tv-textarea"
              rows={3}
              maxLength={MAX_DOCUMENT_DESCRIPTION_LENGTH}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              disabled={uploading}
              aria-invalid={fieldErrors.description ? 'true' : 'false'}
              aria-describedby={fieldErrors.description ? 'upload-desc-err' : undefined}
            />
            {fieldErrors.description ? (
              <span id="upload-desc-err" className="tv-field-error" role="alert">
                {fieldErrors.description}
              </span>
            ) : null}
          </div>

          {uploadProgress !== null ? (
            <div className="tv-field" aria-live="polite">
              <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.84rem' }}>
                <span>Transfer progress</span>
                <span>{uploadProgress}%</span>
              </div>
              <div className="tv-progress-track">
                <div className="tv-progress-fill" style={{ width: `${uploadProgress}%` }} />
              </div>
            </div>
          ) : null}

          <div style={{ display: 'flex', gap: '0.65rem' }}>
            <button type="submit" className="tv-btn tv-btn-primary" disabled={uploading}>
              <UploadCloud size={16} aria-hidden="true" />
              {uploading ? 'Uploading securely...' : 'Upload Private Document'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
