import React, { useEffect, useRef, useState } from 'react';
import {
  Plus,
  HardDrive,
  Users,
  Clock,
  Star,
  Trash2,
  Cloud,
  FolderPlus,
  FileUp,
  FolderUp,
  FilePlus2,
  Share2,
} from 'lucide-react';
import { formatBytes, TEN_GB_BYTES } from '../utils/format.js';

export function Sidebar({
  activeView,
  onNavigate,
  onNewFolder,
  onNewDocument,
  onTriggerFileUpload,
  onTriggerFolderUpload,
  storage,
  mobileOpen,
  onCloseMobile,
}) {
  const [newMenuOpen, setNewMenuOpen] = useState(false);
  const menuRef = useRef(null);

  useEffect(() => {
    const onDocClick = (e) => {
      if (menuRef.current && !menuRef.current.contains(e.target)) {
        setNewMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', onDocClick);
    return () => document.removeEventListener('mousedown', onDocClick);
  }, []);

  const quotaBytes = storage?.quotaBytes || TEN_GB_BYTES;
  const usedBytes = storage?.usedBytes || 0;
  const trashedBytes = storage?.trashedBytes || 0;
  const trashedCount = storage?.trashedItemCount || 0;
  const usedPct = Math.min(100, (usedBytes / quotaBytes) * 100);
  const fillClass = usedPct >= 90 ? 'critical' : usedPct >= 75 ? 'warn' : '';

  const navItems = [
    { id: 'drive', label: 'My Drive', icon: HardDrive },
    { id: 'shared_with_me', label: 'Shared with me', icon: Users },
    { id: 'shared_by_me', label: 'Shared by me', icon: Share2 },
    { id: 'recent', label: 'Recent', icon: Clock },
    { id: 'starred', label: 'Starred', icon: Star },
    { id: 'bin', label: 'Bin', icon: Trash2, badge: trashedCount > 0 ? trashedCount : null },
    { id: 'storage', label: 'Storage', icon: Cloud },
  ];

  const handleNav = (id) => {
    onNavigate(id);
    onCloseMobile?.();
  };

  return (
    <aside className={`sidebar ${mobileOpen ? 'open' : ''}`}>
      <div>
        <div className="new-btn-wrap" ref={menuRef}>
          <button
            type="button"
            className="new-btn"
            onClick={() => setNewMenuOpen((o) => !o)}
            aria-expanded={newMenuOpen}
          >
            <Plus size={20} strokeWidth={2.5} />
            <span>New</span>
          </button>

          {newMenuOpen && (
            <div className="dropdown-menu" role="menu">
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setNewMenuOpen(false);
                  onNewFolder();
                }}
              >
                <FolderPlus size={17} color="var(--accent)" />
                <span>New folder</span>
              </button>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setNewMenuOpen(false);
                  onNewDocument();
                }}
              >
                <FilePlus2 size={17} color="#0b8043" />
                <span>New document / code file</span>
              </button>
              <div className="dropdown-divider" />
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setNewMenuOpen(false);
                  onTriggerFileUpload();
                }}
              >
                <FileUp size={17} color="#e37400" />
                <span>File upload (any file type)</span>
              </button>
              <button
                type="button"
                className="dropdown-item"
                onClick={() => {
                  setNewMenuOpen(false);
                  onTriggerFolderUpload();
                }}
              >
                <FolderUp size={17} color="#9334e6" />
                <span>Folder upload</span>
              </button>
            </div>
          )}
        </div>

        <nav className="nav-list" aria-label="Primary Drive Navigation">
          {navItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                type="button"
                className={`nav-item ${activeView === item.id ? 'active' : ''}`}
                onClick={() => handleNav(item.id)}
              >
                <Icon size={18} />
                <span>{item.label}</span>
                {item.badge !== null && item.badge !== undefined && (
                  <span className="nav-badge tabular">{item.badge}</span>
                )}
              </button>
            );
          })}
        </nav>
      </div>

      <div
        className="sidebar-storage"
        onClick={() => handleNav('storage')}
        role="button"
        tabIndex={0}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') handleNav('storage');
        }}
        title="Click to inspect full 10 GB storage breakdown"
      >
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between' }}>
          <span style={{ fontSize: 13, fontWeight: 600 }}>Cloud Storage</span>
          <span className="tabular" style={{ fontSize: 12, color: 'var(--accent)', fontWeight: 600 }}>
            {usedPct.toFixed(1)}%
          </span>
        </div>

        <div className="storage-bar-track">
          <div
            className={`storage-bar-fill ${fillClass}`}
            style={{ width: `${Math.max(usedBytes > 0 ? 2 : 0, usedPct)}%` }}
          />
        </div>

        <div className="tabular" style={{ fontSize: 12.5, color: 'var(--text-secondary)' }}>
          <strong>{formatBytes(usedBytes)}</strong> of <strong>{formatBytes(quotaBytes, 0)}</strong> used
        </div>
        {trashedBytes > 0 && (
          <div className="tabular" style={{ fontSize: 11.5, color: 'var(--text-muted)', marginTop: 4 }}>
            Includes {formatBytes(trashedBytes)} in Bin
          </div>
        )}
      </div>
    </aside>
  );
}
