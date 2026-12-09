import React, { useState } from 'react';
import { Eye, EyeOff } from 'lucide-react';

export function PasswordField({
  id,
  label,
  value,
  onChange,
  autoComplete = 'current-password',
  placeholder = '',
  hint = '',
  error = '',
  required = true,
  disabled = false,
}) {
  const [visible, setVisible] = useState(false);

  return (
    <div className="tv-field">
      <label className="tv-label" htmlFor={id}>
        {label}
      </label>
      <div className="tv-input-wrap">
        <input
          id={id}
          type={visible ? 'text' : 'password'}
          className="tv-input tv-input-with-toggle"
          value={value}
          onChange={onChange}
          autoComplete={autoComplete}
          placeholder={placeholder}
          required={required}
          disabled={disabled}
          aria-invalid={error ? 'true' : 'false'}
          aria-describedby={error ? `${id}-error` : hint ? `${id}-hint` : undefined}
        />
        <button
          type="button"
          className="tv-password-toggle"
          onClick={() => setVisible((prev) => !prev)}
          aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`}
          aria-pressed={visible ? 'true' : 'false'}
          disabled={disabled}
        >
          {visible ? <EyeOff size={17} aria-hidden="true" /> : <Eye size={17} aria-hidden="true" />}
        </button>
      </div>
      {hint && !error ? (
        <span id={`${id}-hint`} className="tv-field-hint">
          {hint}
        </span>
      ) : null}
      {error ? (
        <span id={`${id}-error`} className="tv-field-error" role="alert">
          {error}
        </span>
      ) : null}
    </div>
  );
}
