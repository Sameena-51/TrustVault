import React, { useState } from 'react';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { PasswordField } from '../components/common/PasswordField.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import { validateEmail } from '../utils/validation.js';

export function LoginPage() {
  const { login, sessionExpiredMessage, clearSessionExpiredMessage } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();

  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const fromPath = location.state?.from?.pathname || '/dashboard';

  const handleSubmit = async (event) => {
    event.preventDefault();
    clearSessionExpiredMessage();
    setSubmitError('');

    const nextErrors = {};
    const emailErr = validateEmail(email);
    if (emailErr) nextErrors.email = emailErr;
    if (!password) nextErrors.password = 'Password is required.';

    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      await login({ email: email.trim().toLowerCase(), password });
      navigate(fromPath, { replace: true });
    } catch (err) {
      setSubmitError(formatFriendlyApiError(err, 'Unable to sign in with those credentials.'));
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <div className="tv-auth-shell">
      <div className="tv-auth-card">
        <div className="tv-brand" style={{ marginBottom: '1rem' }}>
          <span className="tv-brand-mark" aria-hidden="true">
            <Shield size={19} />
          </span>
          <span>TrustVault</span>
        </div>

        <h1 style={{ margin: '0 0 0.35rem', fontSize: '1.35rem' }}>Sign in to your vault</h1>
        <p style={{ margin: '0 0 1.25rem', color: 'var(--tv-text-muted)', fontSize: '0.9rem' }}>
          Authenticated sessions use HttpOnly server-side cookies with CSRF protection.
        </p>

        {sessionExpiredMessage ? (
          <div className="tv-alert tv-alert-warn" role="alert" style={{ marginBottom: '1rem' }}>
            <span>{sessionExpiredMessage}</span>
          </div>
        ) : null}

        {submitError ? (
          <div className="tv-alert tv-alert-danger" role="alert" style={{ marginBottom: '1rem' }}>
            <span>{submitError}</span>
          </div>
        ) : null}

        <form className="tv-form" onSubmit={handleSubmit} noValidate>
          <div className="tv-field">
            <label className="tv-label" htmlFor="login-email">
              Email address
            </label>
            <input
              id="login-email"
              type="email"
              className="tv-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              required
              disabled={submitting}
              aria-invalid={fieldErrors.email ? 'true' : 'false'}
              aria-describedby={fieldErrors.email ? 'login-email-err' : undefined}
            />
            {fieldErrors.email ? (
              <span id="login-email-err" className="tv-field-error" role="alert">
                {fieldErrors.email}
              </span>
            ) : null}
          </div>

          <PasswordField
            id="login-password"
            label="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="current-password"
            error={fieldErrors.password || ''}
            disabled={submitting}
          />

          <button type="submit" className="tv-btn tv-btn-primary" disabled={submitting}>
            {submitting ? 'Signing in...' : 'Sign In'}
          </button>
        </form>

        <p style={{ margin: '1.25rem 0 0', fontSize: '0.88rem', color: 'var(--tv-text-muted)' }}>
          Need a TrustVault account? <Link to="/signup">Create account</Link>
        </p>
      </div>
    </div>
  );
}
