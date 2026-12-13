import { useState, type FormEvent } from 'react';
import { api, ApiError } from '../api/client';
import type { AuthUser } from '../types';

export function LoginScreen({
  onSuccess,
}: {
  onSuccess: (user: AuthUser) => void;
}) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [challengeToken, setChallengeToken] = useState<string | null>(null);
  const [mfaCode, setMfaCode] = useState('');
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  async function handlePasswordSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.login(username.trim(), password);
      if (res.mfa_required) {
        setChallengeToken(res.challenge_token);
        setPassword('');
        setMfaCode('');
      }
    } catch (err) {
      if (err instanceof ApiError) {
        setError(
          err.retryAfter
            ? `${err.message} Retry in ${err.retryAfter}s.`
            : err.message,
        );
      } else {
        setError('Unable to reach authentication service.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  async function handleMfaSubmit(e: FormEvent) {
    e.preventDefault();
    if (!challengeToken) return;
    setError(null);
    setSubmitting(true);
    try {
      const res = await api.verifyMfa(challengeToken, mfaCode.trim());
      onSuccess(res.user);
    } catch (err) {
      if (err instanceof ApiError) {
        setError(
          err.retryAfter
            ? `${err.message} Retry in ${err.retryAfter}s.`
            : err.message,
        );
      } else {
        setError('MFA verification failed.');
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="login-page">
      <div className="login-card" role="main">
        <div className="login-brand">
          <svg width="28" height="28" viewBox="0 0 24 24" aria-hidden="true" className="brand-mark">
            <path
              d="M12 2L4 5.5v6.2c0 5 3.4 9.6 8 10.8 4.6-1.2 8-5.8 8-10.8V5.5L12 2z"
              fill="none"
              stroke="#38BDF8"
              strokeWidth="1.8"
            />
            <circle cx="12" cy="11.5" r="3" fill="#38BDF8" />
          </svg>
          <div>
            <h1>Hybrid SIEM</h1>
            <p className="muted">Security Operations Center · Sign in</p>
          </div>
        </div>

        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}

        {challengeToken === null ? (
          <form onSubmit={handlePasswordSubmit} className="stack-md">
            <div className="field">
              <label htmlFor="login-username">Username</label>
              <input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="analyst1"
              />
            </div>
            <div className="field">
              <label htmlFor="login-password">Password</label>
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
            </div>
            <button type="submit" className="btn btn-primary full-width" disabled={submitting}>
              {submitting ? 'Verifying...' : 'Continue to MFA'}
            </button>
          </form>
        ) : (
          <form onSubmit={handleMfaSubmit} className="stack-md">
            <p className="muted">
              Enter the 6-digit TOTP verification code for <strong>{username}</strong>.
            </p>
            <div className="field">
              <label htmlFor="mfa-code">Authenticator code</label>
              <input
                id="mfa-code"
                name="code"
                type="text"
                inputMode="numeric"
                autoComplete="one-time-code"
                pattern="[0-9]{6}"
                maxLength={6}
                required
                autoFocus
                value={mfaCode}
                onChange={(e) => setMfaCode(e.target.value)}
                placeholder="123456"
              />
            </div>
            <div className="row-actions">
              <button
                type="button"
                className="btn btn-secondary"
                onClick={() => {
                  setChallengeToken(null);
                  setError(null);
                  setMfaCode('');
                }}
              >
                Back
              </button>
              <button type="submit" className="btn btn-primary" disabled={submitting}>
                {submitting ? 'Signing in...' : 'Verify & Sign In'}
              </button>
            </div>
          </form>
        )}
      </div>
    </div>
  );
}
