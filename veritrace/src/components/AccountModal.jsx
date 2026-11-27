import React, { useState } from 'react';
import { LogOut, Trash2, X } from 'lucide-react';

export function AccountModal({ user, onClose, onProfileUpdated, onSignOut, onDeleteAccount }) {
  const [name, setName] = useState(user?.name || '');
  const [avatarColor, setAvatarColor] = useState(user?.avatarColor || '#1d4ed8');
  const [saving, setSaving] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [error, setError] = useState('');
  const [deleting, setDeleting] = useState(false);

  const colors = ['#1d4ed8', '#0f172a', '#059669', '#dc2626', '#7c3aed', '#0284c7', '#d97706'];

  const handleSave = async (e) => {
    e.preventDefault();
    setError('');
    setSaving(true);
    try {
      const res = await fetch('/api/auth/profile', {
        method: 'PATCH',
        credentials: 'include',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ name: name.trim(), avatarColor }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data?.detail || 'Failed to update profile');
      onProfileUpdated(data.user);
      onClose();
    } catch (err) {
      setError(err.message);
    } finally {
      setSaving(false);
    }
  };

  const handleConfirmDelete = async () => {
    if (!deletePassword) {
      setError('Enter your password to permanently delete your VeriTrace account.');
      return;
    }
    setError('');
    setDeleting(true);
    try {
      await onDeleteAccount(deletePassword);
      onClose();
    } catch (err) {
      setError(err.message || 'Could not delete account.');
    } finally {
      setDeleting(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>VeriTrace Account</h3>
          <button type="button" className="btn btn-outline" style={{ padding: 5 }} onClick={onClose}>
            <X size={16} />
          </button>
        </div>

        <form onSubmit={handleSave}>
          <div className="modal-body">
            <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 16 }}>
              <div
                className="avatar-btn"
                style={{ width: 48, height: 48, fontSize: 18, background: avatarColor }}
              >
                {(name || user?.email || 'V').charAt(0).toUpperCase()}
              </div>
              <div>
                <div style={{ fontWeight: 700, fontSize: 15.5 }}>{user?.name}</div>
                <div style={{ fontSize: 12.5, color: 'var(--muted)' }}>{user?.email}</div>
              </div>
            </div>

            {error && <div className="error-banner">{error}</div>}

            <div className="field-group">
              <label htmlFor="vt-profile-name">Display Name</label>
              <input
                id="vt-profile-name"
                type="text"
                className="input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>

            <div className="field-group">
              <label>Badge Color</label>
              <div style={{ display: 'flex', gap: 8 }}>
                {colors.map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => setAvatarColor(c)}
                    style={{
                      width: 26,
                      height: 26,
                      borderRadius: '50%',
                      background: c,
                      border: avatarColor === c ? '3px solid var(--text)' : '2px solid transparent',
                    }}
                    aria-label={`Color ${c}`}
                  />
                ))}
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 10,
                background: 'var(--danger-soft)',
                border: '1px solid #fecaca',
                marginTop: 8,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                <div>
                  <div style={{ fontWeight: 700, fontSize: 13, color: 'var(--danger)' }}>Delete VeriTrace Account</div>
                  <div style={{ fontSize: 12, color: 'var(--text-sec)', marginTop: 2 }}>
                    Permanently deletes your login credentials and active sessions.
                  </div>
                </div>
                {!confirmDeleteOpen && (
                  <button
                    type="button"
                    className="btn btn-xs btn-danger-outline"
                    onClick={() => {
                      setConfirmDeleteOpen(true);
                      setError('');
                    }}
                  >
                    <Trash2 size={13} />
                    <span>Delete Account</span>
                  </button>
                )}
              </div>

              {confirmDeleteOpen && (
                <div style={{ marginTop: 10 }}>
                  <input
                    type="password"
                    className="input"
                    placeholder="Enter password to confirm permanent deletion"
                    value={deletePassword}
                    onChange={(e) => setDeletePassword(e.target.value)}
                    style={{ marginBottom: 8 }}
                  />
                  <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="btn btn-xs btn-outline"
                      onClick={() => {
                        setConfirmDeleteOpen(false);
                        setDeletePassword('');
                        setError('');
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="btn btn-xs btn-danger-outline"
                      style={{ background: '#dc2626', color: '#fff', borderColor: '#dc2626' }}
                      onClick={handleConfirmDelete}
                      disabled={deleting}
                    >
                      {deleting ? 'Deleting...' : 'Confirm Delete Forever'}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="modal-footer" style={{ justifyContent: 'space-between' }}>
            <button type="button" className="btn btn-danger-outline" onClick={onSignOut}>
              <LogOut size={14} />
              <span>Log Out</span>
            </button>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="btn btn-outline" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn btn-primary" disabled={saving}>
                {saving ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}
