import React, { useState } from 'react';
import { CheckCircle2, AlertCircle, ChevronDown, ChevronUp, X, Loader2 } from 'lucide-react';
import { formatBytes } from '../utils/format.js';

export function UploadTray({ uploads, onDismissAll, onDismissOne }) {
  const [collapsed, setCollapsed] = useState(false);
  if (!uploads || uploads.length === 0) return null;

  const activeCount = uploads.filter((u) => u.status === 'uploading').length;

  return (
    <div className="upload-tray" role="status" aria-live="polite">
      <div className="upload-tray-header">
        <span>
          {activeCount > 0
            ? `Uploading ${activeCount} batch${activeCount > 1 ? 'es' : ''}...`
            : `${uploads.length} upload${uploads.length > 1 ? 's' : ''} finished`}
        </span>
        <div style={{ display: 'flex', alignItems: 'center', gap: 4 }}>
          <button
            type="button"
            onClick={() => setCollapsed((c) => !c)}
            style={{ background: 'transparent', border: 'none', color: '#fff', padding: 4 }}
            aria-label="Toggle upload panel"
          >
            {collapsed ? <ChevronUp size={16} /> : <ChevronDown size={16} />}
          </button>
          {activeCount === 0 && (
            <button
              type="button"
              onClick={onDismissAll}
              style={{ background: 'transparent', border: 'none', color: '#fff', padding: 4 }}
              aria-label="Close upload panel"
            >
              <X size={16} />
            </button>
          )}
        </div>
      </div>

      {!collapsed && (
        <div className="upload-tray-list">
          {uploads.map((u) => (
            <div key={u.id} className="upload-item">
              <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', gap: 8 }}>
                <span className="name-text" style={{ fontWeight: 500, flex: 1 }}>
                  {u.label}
                </span>
                {u.status === 'uploading' && <Loader2 size={15} color="var(--accent)" />}
                {u.status === 'done' && <CheckCircle2 size={16} color="#0b8043" />}
                {u.status === 'error' && <AlertCircle size={16} color="var(--danger)" />}
                {u.status !== 'uploading' && (
                  <button
                    type="button"
                    onClick={() => onDismissOne(u.id)}
                    style={{ background: 'transparent', border: 'none', color: 'var(--text-muted)', padding: 2 }}
                  >
                    <X size={13} />
                  </button>
                )}
              </div>

              {u.status === 'uploading' && (
                <div style={{ marginTop: 6 }}>
                  <div className="storage-bar-track" style={{ margin: '0 0 4px' }}>
                    <div className="storage-bar-fill" style={{ width: `${u.percent}%` }} />
                  </div>
                  <div className="tabular" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                    {u.percent}% • {formatBytes(u.loaded)} / {formatBytes(u.total)}
                    {u.bytesPerSec > 0 ? ` (${formatBytes(u.bytesPerSec)}/s)` : ''}
                  </div>
                </div>
              )}

              {u.status === 'error' && (
                <div style={{ fontSize: 11.5, color: 'var(--danger)', marginTop: 4 }}>{u.error}</div>
              )}
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
