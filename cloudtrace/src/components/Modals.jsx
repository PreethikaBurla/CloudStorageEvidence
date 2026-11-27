import React, { useEffect, useState } from 'react';
import {
  X,
  Folder,
  Copy,
  Check,
  Link2,
  Trash2,
  UserPlus,
  LogOut,
  HardDrive,
} from 'lucide-react';
import { api } from '../api/client.js';
import { formatBytes, TEN_GB_BYTES } from '../utils/format.js';

export function NewFolderModal({ onClose, onSubmit }) {
  const [name, setName] = useState('Untitled folder');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await onSubmit(name.trim());
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>New folder</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            <label style={{ display: 'block', fontSize: 13, fontWeight: 600, marginBottom: 8 }}>
              Folder name
            </label>
            <input
              type="text"
              className="text-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoFocus
              onFocus={(e) => e.target.select()}
              required
            />
          </div>
          <div className="modal-footer">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={busy || !name.trim()}>
              {busy ? 'Creating...' : 'Create'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function NewDocumentModal({ onClose, onSubmit }) {
  const [name, setName] = useState('notes.md');
  const [content, setContent] = useState('# New Cloud Document\n\nWrite notes, JSON, code, or CSV here.\n');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await onSubmit(name.trim(), content);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" style={{ maxWidth: 560 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Create document / code file</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            <div className="field-group">
              <label>File name (with extension, e.g. .md, .txt, .json, .csv, .js)</label>
              <input
                type="text"
                className="text-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
                autoFocus
              />
            </div>
            <div className="field-group" style={{ marginBottom: 0 }}>
              <label>Initial content</label>
              <textarea
                className="text-input"
                rows={8}
                style={{ fontFamily: 'monospace', fontSize: 13 }}
                value={content}
                onChange={(e) => setContent(e.target.value)}
              />
            </div>
          </div>
          <div className="modal-footer">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={busy || !name.trim()}>
              {busy ? 'Creating...' : 'Create File'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function RenameModal({ item, onClose, onSubmit }) {
  const [name, setName] = useState(item?.name || '');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async (e) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await onSubmit(item.id, name.trim());
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Rename</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <form onSubmit={handleSubmit}>
          <div className="modal-body">
            <input
              type="text"
              className="text-input"
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoFocus
              onFocus={(e) => e.target.select()}
              required
            />
          </div>
          <div className="modal-footer">
            <button type="button" className="btn-secondary" onClick={onClose}>
              Cancel
            </button>
            <button type="submit" className="btn-primary" disabled={busy || !name.trim()}>
              {busy ? 'Saving...' : 'OK'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}

export function MoveModal({ itemIds, onClose, onMove }) {
  const [folders, setFolders] = useState([]);
  const [selectedFolderId, setSelectedFolderId] = useState(null);
  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    api.items
      .folderTree()
      .then((res) => setFolders(res.folders || []))
      .finally(() => setLoading(false));
  }, []);

  const validFolders = folders.filter((f) => !itemIds.includes(f.id));

  const renderTree = (parentId = null, depth = 0) => {
    const children = validFolders.filter((f) => (f.parentId || null) === parentId);
    return children.map((folder) => (
      <React.Fragment key={folder.id}>
        <button
          type="button"
          className="dropdown-item"
          style={{
            paddingLeft: 14 + depth * 18,
            background: selectedFolderId === folder.id ? 'var(--bg-selected-row)' : undefined,
            fontWeight: selectedFolderId === folder.id ? 600 : 400,
          }}
          onClick={() => setSelectedFolderId(folder.id)}
        >
          <Folder size={16} color="var(--text-secondary)" />
          <span>{folder.name}</span>
        </button>
        {renderTree(folder.id, depth + 1)}
      </React.Fragment>
    ));
  };

  const handleConfirm = async () => {
    setBusy(true);
    try {
      await onMove(itemIds, selectedFolderId);
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Move {itemIds.length === 1 ? 'item' : `${itemIds.length} items`} to</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <div className="modal-body" style={{ maxHeight: 340 }}>
          {loading ? (
            <p style={{ color: 'var(--text-muted)' }}>Loading folders...</p>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              <button
                type="button"
                className="dropdown-item"
                style={{
                  background: selectedFolderId === null ? 'var(--bg-selected-row)' : undefined,
                  fontWeight: selectedFolderId === null ? 600 : 400,
                }}
                onClick={() => setSelectedFolderId(null)}
              >
                <HardDrive size={16} color="var(--accent)" />
                <span>My Drive (Root)</span>
              </button>
              {renderTree(null, 1)}
            </div>
          )}
        </div>
        <div className="modal-footer">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button type="button" className="btn-primary" onClick={handleConfirm} disabled={busy}>
            {busy ? 'Moving...' : 'Move here'}
          </button>
        </div>
      </div>
    </div>
  );
}

export function ShareModal({ item, onClose, onNotify }) {
  const [email, setEmail] = useState('');
  const [permission, setPermission] = useState('view');
  const [shares, setShares] = useState([]);
  const [publicEnabled, setPublicEnabled] = useState(false);
  const [publicToken, setPublicToken] = useState('');
  const [copied, setCopied] = useState(false);
  const [loading, setLoading] = useState(true);

  const loadShares = async () => {
    setLoading(true);
    try {
      const res = await api.items.getShares(item.id);
      setShares(res.shares || []);
      setPublicEnabled(res.publicShareEnabled);
      setPublicToken(res.publicShareToken || '');
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadShares();
  }, [item.id]);

  const handleAddShare = async (e) => {
    e.preventDefault();
    if (!email.trim()) return;
    try {
      await api.items.addShare(item.id, { email: email.trim(), permission });
      setEmail('');
      await loadShares();
      onNotify?.(`Shared "${item.name}" with ${email.trim()}`);
    } catch (err) {
      onNotify?.(err.message || 'Share failed', 'error');
    }
  };

  const handleRemoveShare = async (shareId) => {
    await api.items.removeShare(item.id, shareId);
    await loadShares();
  };

  const handleTogglePublic = async () => {
    const res = await api.items.addShare(item.id, { publicShareEnabled: !publicEnabled });
    setPublicEnabled(res.publicShareEnabled);
    setPublicToken(res.publicShareToken || '');
  };

  const sharePath = publicToken ? `/share/${publicToken}` : '';
  const shareUrl = publicToken ? `${window.location.origin}${sharePath}` : '';

  const copyLink = () => {
    if (!shareUrl) return;
    navigator.clipboard.writeText(shareUrl);
    setCopied(true);
    setTimeout(() => setCopied(false), 1800);
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" style={{ maxWidth: 520 }} onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3 className="name-text">Share "{item.name}"</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>

        <div className="modal-body">
          <form onSubmit={handleAddShare} style={{ display: 'flex', gap: 8, marginBottom: 18 }}>
            <input
              type="email"
              className="text-input"
              placeholder="Share with user email (e.g. alex@cloudtrace.app)"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
            />
            <select
              className="select-input"
              style={{ width: 110 }}
              value={permission}
              onChange={(e) => setPermission(e.target.value)}
            >
              <option value="view">Viewer</option>
              <option value="edit">Editor</option>
            </select>
            <button type="submit" className="btn-primary" style={{ whiteSpace: 'nowrap' }}>
              <UserPlus size={15} />
              <span>Share</span>
            </button>
          </form>

          <div style={{ marginBottom: 18 }}>
            <div style={{ fontSize: 12.5, fontWeight: 600, color: 'var(--text-muted)', marginBottom: 8 }}>
              People with access
            </div>
            {loading ? (
              <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Loading collaborators...</div>
            ) : shares.length === 0 ? (
              <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>Only you have access right now.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
                {shares.map((s) => (
                  <div
                    key={s.id}
                    style={{
                      display: 'flex',
                      alignItems: 'center',
                      justifyContent: 'space-between',
                      padding: '8px 10px',
                      borderRadius: 10,
                      background: 'var(--bg-subtle)',
                    }}
                  >
                    <div>
                      <div style={{ fontWeight: 600, fontSize: 13.5 }}>{s.name}</div>
                      <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                        {s.email} • {s.permission === 'edit' ? 'Editor' : 'Viewer'}
                      </div>
                    </div>
                    <button
                      type="button"
                      className="icon-btn"
                      onClick={() => handleRemoveShare(s.id)}
                      title="Remove access"
                    >
                      <Trash2 size={15} color="var(--danger)" />
                    </button>
                  </div>
                ))}
              </div>
            )}
          </div>

          <div
            style={{
              padding: 14,
              borderRadius: 12,
              background: 'var(--bg-subtle)',
              border: '1px solid var(--border-color)',
            }}
          >
            <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
              <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                <Link2 size={17} color="var(--accent)" />
                <div>
                  <div style={{ fontWeight: 600, fontSize: 13.5 }}>Public share link</div>
                  <div style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                    {publicEnabled ? 'Anyone with the link can view & download' : 'Restricted to collaborators'}
                  </div>
                </div>
              </div>
              <button
                type="button"
                className={publicEnabled ? 'btn-primary' : 'btn-secondary'}
                onClick={handleTogglePublic}
              >
                {publicEnabled ? 'Enabled' : 'Enable link'}
              </button>
            </div>

            {publicEnabled && sharePath && (
              <div style={{ display: 'flex', gap: 8, marginTop: 12 }}>
                <input
                  type="text"
                  className="text-input"
                  readOnly
                  value={sharePath}
                  title="CloudTrace public share path (copies full link)"
                />
                <button type="button" className="btn-secondary" onClick={copyLink}>
                  {copied ? <Check size={15} color="var(--success)" /> : <Copy size={15} />}
                  <span>{copied ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
            )}
          </div>
        </div>

        <div className="modal-footer">
          <button type="button" className="btn-primary" onClick={onClose}>
            Done
          </button>
        </div>
      </div>
    </div>
  );
}

export function AccountModal({ user, storage, onClose, onProfileUpdated, onSignOut, onDeleteAccount }) {
  const [name, setName] = useState(user?.name || '');
  const [saving, setSaving] = useState(false);
  const [confirmDeleteOpen, setConfirmDeleteOpen] = useState(false);
  const [deletePassword, setDeletePassword] = useState('');
  const [deleteError, setDeleteError] = useState('');
  const [deletingAccount, setDeletingAccount] = useState(false);
  const colors = ['#1a73e8', '#0b8043', '#d93025', '#f29900', '#8e24aa', '#00897b', '#3949ab'];
  const [avatarColor, setAvatarColor] = useState(user?.avatarColor || '#1a73e8');

  const handleSave = async (e) => {
    e.preventDefault();
    setSaving(true);
    try {
      const res = await api.auth.updateProfile({ name, avatarColor });
      onProfileUpdated(res.user);
      onClose();
    } finally {
      setSaving(false);
    }
  };

  const handleDeleteAccount = async () => {
    if (!deletePassword) {
      setDeleteError('Please enter your current password to confirm account deletion.');
      return;
    }
    setDeleteError('');
    setDeletingAccount(true);
    try {
      await onDeleteAccount?.(deletePassword);
      onClose();
    } catch (err) {
      setDeleteError(err.message || 'Could not delete account.');
    } finally {
      setDeletingAccount(false);
    }
  };

  const quota = storage?.quotaBytes || TEN_GB_BYTES;
  const used = storage?.usedBytes || 0;

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>Account &amp; Cloud Storage</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <form onSubmit={handleSave}>
          <div className="modal-body">
            <div style={{ display: 'flex', alignItems: 'center', gap: 14, marginBottom: 18 }}>
              <div
                className="avatar-btn"
                style={{ width: 52, height: 52, fontSize: 20, background: avatarColor }}
              >
                {(name || user?.email || 'U').charAt(0).toUpperCase()}
              </div>
              <div>
                <div style={{ fontWeight: 700, fontSize: 16 }}>{user?.name}</div>
                <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>{user?.email}</div>
              </div>
            </div>

            <div className="field-group">
              <label>Display Name</label>
              <input
                type="text"
                className="text-input"
                value={name}
                onChange={(e) => setName(e.target.value)}
                required
              />
            </div>

            <div className="field-group">
              <label>Avatar Color</label>
              <div style={{ display: 'flex', gap: 8 }}>
                {colors.map((c) => (
                  <button
                    key={c}
                    type="button"
                    onClick={() => setAvatarColor(c)}
                    style={{
                      width: 28,
                      height: 28,
                      borderRadius: '50%',
                      background: c,
                      border: avatarColor === c ? '3px solid var(--text-primary)' : '2px solid transparent',
                    }}
                    aria-label={`Color ${c}`}
                  />
                ))}
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 12,
                background: 'var(--bg-subtle)',
                fontSize: 13,
                marginBottom: 14,
              }}
            >
              <div style={{ fontWeight: 600, marginBottom: 4 }}>Cloud Storage Quota</div>
              <div className="tabular" style={{ color: 'var(--text-secondary)' }}>
                {formatBytes(used)} used • {formatBytes(Math.max(0, quota - used))} free of{' '}
                {formatBytes(quota, 0)}
              </div>
            </div>

            <div
              style={{
                padding: 12,
                borderRadius: 12,
                background: 'var(--danger-soft)',
                border: '1px solid rgba(217, 48, 37, 0.25)',
                fontSize: 13,
              }}
            >
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 10 }}>
                <div>
                  <div style={{ fontWeight: 700, color: 'var(--danger)' }}>Delete CloudTrace Account</div>
                  <div style={{ fontSize: 12, color: 'var(--text-secondary)', marginTop: 2 }}>
                    Permanently removes your account and all cloud files.
                  </div>
                </div>
                {!confirmDeleteOpen && (
                  <button
                    type="button"
                    className="btn-danger"
                    onClick={() => {
                      setConfirmDeleteOpen(true);
                      setDeleteError('');
                    }}
                  >
                    <Trash2 size={14} />
                    <span>Delete Account</span>
                  </button>
                )}
              </div>

              {confirmDeleteOpen && (
                <div style={{ marginTop: 10 }}>
                  <input
                    type="password"
                    className="text-input"
                    placeholder="Enter password to confirm permanent deletion"
                    value={deletePassword}
                    onChange={(e) => setDeletePassword(e.target.value)}
                    style={{ marginBottom: 8 }}
                  />
                  {deleteError && (
                    <div style={{ color: 'var(--danger)', fontSize: 12, marginBottom: 8, fontWeight: 600 }}>
                      {deleteError}
                    </div>
                  )}
                  <div style={{ display: 'flex', gap: 8, justifyContent: 'flex-end' }}>
                    <button
                      type="button"
                      className="btn-secondary"
                      onClick={() => {
                        setConfirmDeleteOpen(false);
                        setDeletePassword('');
                        setDeleteError('');
                      }}
                    >
                      Cancel
                    </button>
                    <button
                      type="button"
                      className="btn-danger"
                      onClick={handleDeleteAccount}
                      disabled={deletingAccount}
                    >
                      {deletingAccount ? 'Deleting...' : 'Confirm Delete Forever'}
                    </button>
                  </div>
                </div>
              )}
            </div>
          </div>

          <div className="modal-footer" style={{ justifyContent: 'space-between' }}>
            <button type="button" className="btn-secondary" onClick={onSignOut} style={{ color: 'var(--danger)' }}>
              <LogOut size={15} />
              <span>Log Out</span>
            </button>
            <div style={{ display: 'flex', gap: 8 }}>
              <button type="button" className="btn-secondary" onClick={onClose}>
                Cancel
              </button>
              <button type="submit" className="btn-primary" disabled={saving}>
                {saving ? 'Saving...' : 'Save Changes'}
              </button>
            </div>
          </div>
        </form>
      </div>
    </div>
  );
}

export function ConfirmModal({ title, message, confirmLabel = 'Delete', danger = true, onClose, onConfirm }) {
  const [busy, setBusy] = useState(false);

  const handleConfirm = async () => {
    setBusy(true);
    try {
      await onConfirm();
      onClose();
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <h3>{title}</h3>
          <button type="button" className="icon-btn" onClick={onClose}>
            <X size={18} />
          </button>
        </div>
        <div className="modal-body">
          <p style={{ margin: 0, fontSize: 14, color: 'var(--text-secondary)', lineHeight: 1.5 }}>{message}</p>
        </div>
        <div className="modal-footer">
          <button type="button" className="btn-secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            className={danger ? 'btn-danger' : 'btn-primary'}
            onClick={handleConfirm}
            disabled={busy}
          >
            {busy ? 'Working...' : confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
