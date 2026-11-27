import React, { useState } from 'react';
import {
  ShieldCheck,
  Eye,
  EyeOff,
  Activity,
  ArchiveRestore,
  FileText,
  HardDrive,
  Lock,
  AlertCircle,
  ArrowRight,
} from 'lucide-react';

export function AuthPage({ mode, onSwitchMode, onAuthSuccess }) {
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [submitting, setSubmitting] = useState(false);

  const isSignup = mode === 'signup';

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError('');

    if (isSignup) {
      if (name.trim().length < 2) {
        setError('Please enter your full name (at least 2 characters).');
        return;
      }
      if (password.length < 6) {
        setError('Password must be at least 6 characters.');
        return;
      }
      if (password !== confirmPassword) {
        setError('Passwords do not match.');
        return;
      }
    }

    setSubmitting(true);
    try {
      const endpoint = isSignup ? '/api/auth/signup' : '/api/auth/signin';
      const body = isSignup
        ? { name: name.trim(), email: email.trim(), password }
        : { email: email.trim(), password };
      const res = await fetch(endpoint, {
        method: 'POST',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const text = await res.text();
      let data = null;
      try {
        data = text ? JSON.parse(text) : null;
      } catch {
        data = { detail: text };
      }
      if (!res.ok) {
        throw new Error(data?.detail || data?.error || 'Authentication failed.');
      }
      onAuthSuccess(data);
    } catch (err) {
      setError(err.message || 'Authentication failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const passwordStrength = (() => {
    if (!password) return null;
    let score = 0;
    if (password.length >= 6) score++;
    if (password.length >= 10) score++;
    if (/[A-Z]/.test(password) && /[a-z]/.test(password)) score++;
    if (/[0-9]/.test(password) || /[^A-Za-z0-9]/.test(password)) score++;
    if (score <= 1) return { label: 'Weak', color: '#dc2626', width: '25%' };
    if (score === 2) return { label: 'Fair', color: '#d97706', width: '55%' };
    if (score === 3) return { label: 'Good', color: '#2563eb', width: '80%' };
    return { label: 'Strong', color: '#059669', width: '100%' };
  })();

  return (
    <div className="auth-shell">
      <div className="auth-hero">
        <div className="auth-brand">
          <div
            style={{
              width: 40,
              height: 40,
              borderRadius: 12,
              background: 'rgba(255,255,255,0.16)',
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
            }}
          >
            <ShieldCheck size={24} color="#fff" />
          </div>
          <div>
            <div>VeriTrace</div>
            <div style={{ fontSize: 12, fontWeight: 500, opacity: 0.85 }}>Every Action Leaves Evidence.</div>
          </div>
        </div>

        <div className="auth-hero-copy">
          <h1>Forensic cloud monitoring and digital evidence preservation for CloudTrace.</h1>
          <p>
            Monitor live CloudTrace user activity, classify suspicious attacks and alerts with NLP,
            automatically back up deleted files, and generate detailed PDF forensic disclosure reports.
          </p>

          <div className="auth-features">
            <div className="auth-feature-card">
              <strong>
                <Activity size={16} /> Live CloudTrace Watch
              </strong>
              <span>Real-time monitoring of uploads, downloads, edits, renames, moves, and shares.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <ArchiveRestore size={16} /> Deleted-File Backup
              </strong>
              <span>Every deleted CloudTrace file is backed up and downloadable in Retrieved Files.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <FileText size={16} /> Evidence PDF Reports
              </strong>
              <span>Structured forensic examination disclosures with timelines, hashes, and XAI attribution.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <HardDrive size={16} /> Autopsy Validation
              </strong>
              <span>Export ready-to-verify bundles cleanly into Autopsy for independent examination.</span>
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 13, opacity: 0.85 }}>
          <Lock size={16} />
          <span>End-to-end salted scrypt authentication &amp; immutable SHA-256 chain of custody</span>
        </div>
      </div>

      <div className="auth-form-pane">
        <div className="auth-card">
          <div className="auth-tabs">
            <button
              type="button"
              className={`auth-tab ${!isSignup ? 'active' : ''}`}
              onClick={() => {
                setError('');
                onSwitchMode('signin');
              }}
            >
              Sign In
            </button>
            <button
              type="button"
              className={`auth-tab ${isSignup ? 'active' : ''}`}
              onClick={() => {
                setError('');
                onSwitchMode('signup');
              }}
            >
              Sign Up
            </button>
          </div>

          <h2>{isSignup ? 'Create your VeriTrace account' : 'Sign in to VeriTrace'}</h2>
          <p className="auth-sub">
            {isSignup
              ? 'Register your forensic workstation account to monitor CloudTrace and review evidence.'
              : 'Access your CloudTrace live watch, security alerts, retrieved deleted files, and PDF reports.'}
          </p>

          {error && (
            <div className="error-banner" role="alert">
              <AlertCircle size={16} style={{ flexShrink: 0 }} />
              <span>{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit}>
            {isSignup && (
              <div className="field-group">
                <label htmlFor="vt-auth-name">Full Name</label>
                <div className="input-wrap">
                  <input
                    id="vt-auth-name"
                    type="text"
                    placeholder="e.g., Preethika Burla"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    required
                    autoComplete="name"
                  />
                </div>
              </div>
            )}

            <div className="field-group">
              <label htmlFor="vt-auth-email">Email Address</label>
              <div className="input-wrap">
                <input
                  id="vt-auth-email"
                  type="email"
                  placeholder="you@example.com"
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  required
                  autoComplete="email"
                />
              </div>
            </div>

            <div className="field-group">
              <label htmlFor="vt-auth-password">Password</label>
              <div className="input-wrap">
                <input
                  id="vt-auth-password"
                  type={showPassword ? 'text' : 'password'}
                  className="has-toggle"
                  placeholder={isSignup ? 'At least 6 characters' : 'Enter your password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  required
                  autoComplete={isSignup ? 'new-password' : 'current-password'}
                />
                <button
                  type="button"
                  className="eye-btn"
                  onClick={() => setShowPassword((v) => !v)}
                  aria-label={showPassword ? 'Hide password' : 'Show password'}
                >
                  {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
                </button>
              </div>
              {isSignup && passwordStrength && (
                <div style={{ marginTop: 7 }}>
                  <div
                    style={{
                      height: 4,
                      borderRadius: 99,
                      background: '#e2e8f0',
                      overflow: 'hidden',
                    }}
                  >
                    <div
                      style={{
                        height: '100%',
                        width: passwordStrength.width,
                        background: passwordStrength.color,
                        transition: 'width 0.2s',
                      }}
                    />
                  </div>
                  <div style={{ fontSize: 11.5, color: passwordStrength.color, marginTop: 3 }}>
                    Strength: {passwordStrength.label}
                  </div>
                </div>
              )}
            </div>

            {isSignup && (
              <div className="field-group">
                <label htmlFor="vt-auth-confirm">Confirm Password</label>
                <div className="input-wrap">
                  <input
                    id="vt-auth-confirm"
                    type={showPassword ? 'text' : 'password'}
                    placeholder="Re-enter your password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    required
                    autoComplete="new-password"
                  />
                </div>
              </div>
            )}

            <button
              type="submit"
              className="btn btn-primary"
              style={{ width: '100%', padding: '11px 18px', marginTop: 4, justifyContent: 'center' }}
              disabled={submitting}
            >
              <span>
                {submitting
                  ? isSignup
                    ? 'Creating Account...'
                    : 'Signing in...'
                  : isSignup
                  ? 'Create Account'
                  : 'Sign In'}
              </span>
              <ArrowRight size={16} />
            </button>
          </form>
        </div>
      </div>
    </div>
  );
}
