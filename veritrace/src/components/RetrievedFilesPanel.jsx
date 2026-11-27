import React, { useState } from 'react';
import { ArchiveRestore, Download, Eye, RefreshCw, Search, Trash2, ShieldCheck } from 'lucide-react';
import { formatSystemTime, getSystemTimezoneLabel } from '../utils/formatTime.js';

function formatBytes(bytes) {
  const n = Number(bytes || 0);
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function actionLabel(act) {
  const a = String(act || '').toLowerCase();
  if (a === 'file_delete_permanent') return 'Deleted Forever';
  if (a === 'bin_empty') return 'Bin Emptied';
  if (a === 'file_trash' || a === 'file_delete') return 'Moved to Bin';
  return act || 'Deleted';
}

export function RetrievedFilesPanel({ files = [], loading = false, onRefresh, onRemoveBackup }) {
  const [query, setQuery] = useState('');
  const tz = getSystemTimezoneLabel();

  const filtered = files.filter((f) => {
    if (!query.trim()) return true;
    const q = query.trim().toLowerCase();
    return `${f.file_name} ${f.original_path} ${f.deleted_by} ${f.ip_address} ${f.sha256}`
      .toLowerCase()
      .includes(q);
  });

  const totalBytes = files.reduce((acc, f) => acc + Number(f.size_bytes || 0), 0);

  return (
    <div>
      <div className="legal-note">
        <strong>Automatic Deleted-File Backup:</strong> Whenever any file or folder is deleted in your connected{' '}
        <strong>CloudTrace</strong> workspace (moved to Bin, deleted forever, or Bin emptied),{' '}
        <strong>VeriTrace</strong> automatically downloads a preserved copy with its SHA-256 hash so the file can still be inspected or recovered here.
      </div>

      <div className="card">
        <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', flexWrap: 'wrap', gap: 12, marginBottom: 14 }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
            <ArchiveRestore size={19} color="var(--primary)" />
            <div>
              <h3 style={{ margin: 0, fontSize: 16 }}>
                Retrieved CloudTrace Deleted Files ({filtered.length})
              </h3>
              <div style={{ fontSize: 12.5, color: 'var(--muted)', marginTop: 2 }}>
                Total preserved backup size: <strong className="tabular">{formatBytes(totalBytes)}</strong>
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
            <div style={{ position: 'relative' }}>
              <Search size={14} style={{ position: 'absolute', left: 10, top: 10, color: 'var(--muted)' }} />
              <input
                type="search"
                className="input"
                style={{ paddingLeft: 30, width: 220 }}
                placeholder="Search file name, user, IP..."
                value={query}
                onChange={(e) => setQuery(e.target.value)}
              />
            </div>
            <button type="button" className="btn btn-outline" onClick={onRefresh} disabled={loading}>
              <RefreshCw size={14} />
              <span>{loading ? 'Syncing...' : 'Refresh Backups'}</span>
            </button>
          </div>
        </div>

        {filtered.length === 0 ? (
          <div style={{ padding: '40px 16px', textAlign: 'center', color: 'var(--muted)' }}>
            {files.length === 0
              ? 'No deleted CloudTrace files have been backed up yet. When a file is deleted in CloudTrace while connected, it will appear here automatically.'
              : 'No retrieved files match your current search filter.'}
          </div>
        ) : (
          <div className="table-wrap" style={{ maxHeight: 560, overflowY: 'auto' }}>
            <table className="data-table">
              <thead>
                <tr>
                  <th>File Name &amp; Original Path</th>
                  <th>Originally Uploaded</th><th>Deleted By</th>
                  <th>IP Address</th>
                  <th>Deletion Type</th>
                  <th>Deleted At ({tz})</th>
                  <th>Size</th>
                  <th>SHA-256 Digest</th>
                  <th>Download / Recover</th>
                </tr>
              </thead>
              <tbody>
                {filtered.map((f) => (
                  <tr key={f.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{f.file_name}</div>
                      <div className="mono" style={{ fontSize: 11.5, color: 'var(--muted)' }}>{f.original_path}</div>
                    </td>
                    <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap', color: 'var(--muted)' }}>
                      {f.item_created_at ? formatSystemTime(f.item_created_at) : '—'}
                    </td>
                    <td style={{ fontWeight: 500 }}>{f.deleted_by}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{f.ip_address}</td>
                    <td>
                      <span className={`badge ${String(f.delete_action).includes('permanent') || f.delete_action === 'bin_empty' ? 'badge-suspicious' : 'badge-warn'}`}>
                        {actionLabel(f.delete_action)}
                      </span>
                    </td>
                    <td className="mono" style={{ fontSize: 12, whiteSpace: 'nowrap' }}>
                      {formatSystemTime(f.deleted_at)}
                    </td>
                    <td className="tabular">{formatBytes(f.size_bytes)}</td>
                    <td className="mono" style={{ fontSize: 11 }} title={f.sha256}>
                      <span style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <ShieldCheck size={13} color="var(--success)" />
                        {(f.sha256 || '').slice(0, 18)}â€¦
                      </span>
                    </td>
                    <td>
                      <div style={{ display: 'flex', gap: 6, flexWrap: 'nowrap' }}>
                        <a
                          href={`/api/retrieved-files/${encodeURIComponent(f.id)}/download?inline=1`}
                          target="_blank"
                          rel="noreferrer"
                          className="btn btn-xs btn-outline"
                          style={{ textDecoration: 'none' }}
                          title="Preview file in browser"
                        >
                          <Eye size={12} />
                          <span>View</span>
                        </a>
                        <a
                          href={`/api/retrieved-files/${encodeURIComponent(f.id)}/download`}
                          download={f.file_name}
                          className="btn btn-xs btn-primary"
                          style={{ textDecoration: 'none' }}
                          title="Download backed-up file to your computer"
                        >
                          <Download size={12} />
                          <span>Download</span>
                        </a>
                        {onRemoveBackup && (
                          <button
                            type="button"
                            className="btn btn-xs btn-outline"
                            style={{ color: 'var(--danger)' }}
                            onClick={() => onRemoveBackup(f)}
                            title="Delete backup copy from VeriTrace"
                          >
                            <Trash2 size={12} />
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}
