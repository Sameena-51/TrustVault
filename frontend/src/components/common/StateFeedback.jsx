import React from 'react';
import { AlertCircle, Inbox, Loader2 } from 'lucide-react';

export function PageHeader({ title, subtitle, actions = null }) {
  return (
    <header className="tv-page-header">
      <div>
        <h1 className="tv-page-title">{title}</h1>
        {subtitle ? <p className="tv-page-subtitle">{subtitle}</p> : null}
      </div>
      {actions ? <div style={{ display: 'flex', gap: '0.6rem', flexWrap: 'wrap' }}>{actions}</div> : null}
    </header>
  );
}

export function StatCard({ label, value, hint = null, icon: Icon = null }) {
  return (
    <div className="tv-card tv-stat-card">
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
        <span className="tv-stat-label">{label}</span>
        {Icon ? <Icon size={18} color="var(--tv-indigo-400)" aria-hidden="true" /> : null}
      </div>
      <div className="tv-stat-value">{value}</div>
      {hint ? <div className="tv-field-hint">{hint}</div> : null}
    </div>
  );
}

export function LoadingState({ message = 'Loading data securely...' }) {
  return (
    <div className="tv-card" role="status" aria-live="polite" style={{ display: 'flex', alignItems: 'center', gap: '0.75rem' }}>
      <Loader2 size={20} aria-hidden="true" />
      <span>{message}</span>
    </div>
  );
}

export function EmptyState({ title, description, action = null }) {
  return (
    <div className="tv-card" style={{ textAlign: 'center', padding: '2.25rem 1.25rem' }}>
      <Inbox size={32} color="var(--tv-text-muted)" aria-hidden="true" style={{ marginBottom: '0.6rem' }} />
      <h2 style={{ margin: '0 0 0.4rem', fontSize: '1.05rem' }}>{title}</h2>
      {description ? <p style={{ margin: '0 0 1rem', color: 'var(--tv-text-muted)', fontSize: '0.9rem' }}>{description}</p> : null}
      {action}
    </div>
  );
}

export function ErrorState({ message, onRetry = null }) {
  return (
    <div className="tv-alert tv-alert-danger" role="alert">
      <AlertCircle size={18} aria-hidden="true" style={{ flexShrink: 0, marginTop: '2px' }} />
      <div style={{ flex: 1 }}>
        <div>{message}</div>
        {onRetry ? (
          <button
            type="button"
            className="tv-btn tv-btn-secondary tv-btn-sm"
            onClick={onRetry}
            style={{ marginTop: '0.6rem' }}
          >
            Retry
          </button>
        ) : null}
      </div>
    </div>
  );
}
