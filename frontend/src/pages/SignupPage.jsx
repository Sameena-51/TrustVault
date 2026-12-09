import React, { useState } from 'react';
import { Link, useNavigate } from 'react-router-dom';
import { Shield } from 'lucide-react';
import { PasswordField } from '../components/common/PasswordField.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useToast } from '../context/ToastContext.jsx';
import { formatFriendlyApiError } from '../services/apiClient.js';
import {
  MAX_BCRYPT_BYTES,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  validateEmail,
  validateFullName,
  validatePasswordForSignup,
} from '../utils/validation.js';

export function SignupPage() {
  const { register } = useAuth();
  const { showToast } = useToast();
  const navigate = useNavigate();

  const [fullName, setFullName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [fieldErrors, setFieldErrors] = useState({});
  const [submitError, setSubmitError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const handleSubmit = async (event) => {
    event.preventDefault();
    setSubmitError('');

    const nextErrors = {};
    const nameErr = validateFullName(fullName);
    if (nameErr) nextErrors.fullName = nameErr;

    const emailErr = validateEmail(email);
    if (emailErr) nextErrors.email = emailErr;

    const pwErr = validatePasswordForSignup(password);
    if (pwErr) nextErrors.password = pwErr;

    if (confirmPassword !== password) {
      nextErrors.confirmPassword = 'Passwords do not match.';
    }

    setFieldErrors(nextErrors);
    if (Object.keys(nextErrors).length > 0) {
      return;
    }

    setSubmitting(true);
    try {
      await register({
        fullName: fullName.trim(),
        email: email.trim().toLowerCase(),
        password,
      });
      showToast('Account registered cleanly. Please sign in to continue.', 'success');
      navigate('/login', { replace: true });
    } catch (err) {
      setSubmitError(formatFriendlyApiError(err, 'Unable to complete registration.'));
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

        <h1 style={{ margin: '0 0 0.35rem', fontSize: '1.35rem' }}>Create TrustVault account</h1>
        <p style={{ margin: '0 0 1.25rem', color: 'var(--tv-text-muted)', fontSize: '0.9rem' }}>
          Accounts default strictly to standard non-privileged permissions and private document isolation.
        </p>

        {submitError ? (
          <div className="tv-alert tv-alert-danger" role="alert" style={{ marginBottom: '1rem' }}>
            <span>{submitError}</span>
          </div>
        ) : null}

        <form className="tv-form" onSubmit={handleSubmit} noValidate>
          <div className="tv-field">
            <label className="tv-label" htmlFor="signup-name">
              Full name
            </label>
            <input
              id="signup-name"
              type="text"
              className="tv-input"
              value={fullName}
              onChange={(e) => setFullName(e.target.value)}
              autoComplete="name"
              required
              disabled={submitting}
              aria-invalid={fieldErrors.fullName ? 'true' : 'false'}
              aria-describedby={fieldErrors.fullName ? 'signup-name-err' : undefined}
            />
            {fieldErrors.fullName ? (
              <span id="signup-name-err" className="tv-field-error" role="alert">
                {fieldErrors.fullName}
              </span>
            ) : null}
          </div>

          <div className="tv-field">
            <label className="tv-label" htmlFor="signup-email">
              Email address
            </label>
            <input
              id="signup-email"
              type="email"
              className="tv-input"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              autoComplete="email"
              required
              disabled={submitting}
              aria-invalid={fieldErrors.email ? 'true' : 'false'}
              aria-describedby={fieldErrors.email ? 'signup-email-err' : undefined}
            />
            {fieldErrors.email ? (
              <span id="signup-email-err" className="tv-field-error" role="alert">
                {fieldErrors.email}
              </span>
            ) : null}
          </div>

          <PasswordField
            id="signup-password"
            label="Password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoComplete="new-password"
            hint={`Use ${MIN_PASSWORD_LENGTH}–${MAX_PASSWORD_LENGTH} characters (max ${MAX_BCRYPT_BYTES} UTF-8 bytes).`}
            error={fieldErrors.password || ''}
            disabled={submitting}
          />

          <PasswordField
            id="signup-confirm"
            label="Confirm password"
            value={confirmPassword}
            onChange={(e) => setConfirmPassword(e.target.value)}
            autoComplete="new-password"
            error={fieldErrors.confirmPassword || ''}
            disabled={submitting}
          />

          <button type="submit" className="tv-btn tv-btn-primary" disabled={submitting}>
            {submitting ? 'Creating account...' : 'Create Account'}
          </button>
        </form>

        <p style={{ margin: '1.25rem 0 0', fontSize: '0.88rem', color: 'var(--tv-text-muted)' }}>
          Already have an account? <Link to="/login">Sign in</Link>
        </p>
      </div>
    </div>
  );
}
