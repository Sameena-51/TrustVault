import React, { useRef } from 'react';
import { useModalFocusTrap } from '../../hooks/useModalFocusTrap.js';

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = 'Confirm',
  cancelLabel = 'Cancel',
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}) {
  const dialogRef = useRef(null);

  useModalFocusTrap({
    active: open,
    containerRef: dialogRef,
    onClose: onCancel,
    closeDisabled: busy,
  });

  if (!open) {
    return null;
  }

  return (
    <div className="tv-modal-backdrop" role="presentation">
      <div
        ref={dialogRef}
        className="tv-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby="tv-confirm-title"
        aria-describedby="tv-confirm-desc"
        tabIndex={-1}
      >
        <h2 id="tv-confirm-title" style={{ margin: '0 0 0.5rem', fontSize: '1.1rem' }}>
          {title}
        </h2>
        <p id="tv-confirm-desc" style={{ margin: 0, color: 'var(--tv-text-secondary)', fontSize: '0.92rem' }}>
          {message}
        </p>
        <div className="tv-modal-actions">
          <button
            type="button"
            className="tv-btn tv-btn-secondary"
            onClick={onCancel}
            disabled={busy}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className={`tv-btn ${danger ? 'tv-btn-danger' : 'tv-btn-primary'}`}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
