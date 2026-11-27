import React, { useState } from 'react';
import {
  Cloud,
  Eye,
  EyeOff,
  HardDrive,
  Zap,
  ShieldCheck,
  Filter,
  Trash2,
  AlertCircle,
  ArrowRight,
} from 'lucide-react';
import { api } from '../api/client.js';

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
      const res = isSignup
        ? await api.auth.signup({ name: name.trim(), email: email.trim(), password })
        : await api.auth.signin({ email: email.trim(), password });
      onAuthSuccess(res);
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
    if (score <= 1) return { label: 'Weak', color: '#d93025', width: '25%' };
    if (score === 2) return { label: 'Fair', color: '#e37400', width: '55%' };
    if (score === 3) return { label: 'Good', color: '#1a73e8', width: '80%' };
    return { label: 'Strong', color: '#0b8043', width: '100%' };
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
            <Cloud size={24} color="#fff" />
          </div>
          <span>CloudTrace</span>
        </div>

        <div className="auth-hero-copy">
          <h1>Traceable real-time cloud storage for every file and folder.</h1>
          <p>
            Store any file type or entire folder trees in CloudTrace, edit documents live, track every
            rename, move, share, and update with transparent file history, and recover deleted files
            from the Bin.
          </p>

          <div className="auth-features">
            <div className="auth-feature-card">
              <strong>
                <HardDrive size={16} /> Traceable Activity Log
              </strong>
              <span>Every rename, move, download, edit, and share stays accounted for per file.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <Zap size={16} /> Real-Time Cloud Sync
              </strong>
              <span>Live Server-Sent Events keep every open CloudTrace session synchronized.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <Filter size={16} /> Smart Filtering & Sort
              </strong>
              <span>Filter by Modified, Source, Type & sort A–Z, Date, or Storage Occupied.</span>
            </div>
            <div className="auth-feature-card">
              <strong>
                <Trash2 size={16} /> Bin & Instant Recovery
              </strong>
              <span>Restore deleted folders and files or erase forever to reclaim space.</span>
            </div>
          </div>
        </div>

        <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontSize: 13, opacity: 0.85 }}>
          <ShieldCheck size={16} />
          <span>End-to-end salted scrypt authentication &amp; traceable persistent cloud storage</span>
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

          <h2>{isSignup ? 'Create your CloudTrace account' : 'Sign in to CloudTrace'}</h2>
          <p className="auth-sub">
            {isSignup
              ? 'Get started with traceable cloud storage and real-time file management.'
              : 'Access your CloudTrace files, folders, storage meter, and activity history.'}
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
                <label htmlFor="auth-name">Full Name</label>
                <div className="input-wrap">
                  <input
                    id="auth-name"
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
              <label htmlFor="auth-email">Email Address</label>
              <div className="input-wrap">
                <input
                  id="auth-email"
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
              <label htmlFor="auth-password">Password</label>
              <div className="input-wrap">
                <input
                  id="auth-password"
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
                      background: 'var(--bg-search)',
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
                <label htmlFor="auth-confirm">Confirm Password</label>
                <div className="input-wrap">
                  <input
                    id="auth-confirm"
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
              className="btn-primary"
              style={{ width: '100%', padding: '11px 18px', marginTop: 4 }}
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
