import React from 'react';
import { Download, Eye, Lock, ShieldCheck } from 'lucide-react';

/**
 * Render an accessible permission status badge using both icon and explicit text
 * rather than relying on color alone.
 */
export function PermissionBadge({ canView, canDownload, isActive = true }) {
  if (!isActive || (!canView && !canDownload)) {
    return (
      <span className="tv-badge tv-badge-neutral">
        <Lock size={13} aria-hidden="true" />
        No active access
      </span>
    );
  }
  if (canView && canDownload) {
    return (
      <span className="tv-badge tv-badge-success">
        <ShieldCheck size={13} aria-hidden="true" />
        View and download
      </span>
    );
  }
  if (canView) {
    return (
      <span className="tv-badge tv-badge-info">
        <Eye size={13} aria-hidden="true" />
        View only
      </span>
    );
  }
  return (
    <span className="tv-badge tv-badge-warn">
      <Download size={13} aria-hidden="true" />
      Download only
    </span>
  );
}
