import React, { useEffect, useState } from 'react';
import { X, Activity, Shield, Clock, User } from 'lucide-react';
import { FileIcon } from './FileIcon.jsx';
import {
  formatBytes,
  formatExactBytes,
  formatDateTime,
  getSourceLabel,
  getCategoryLabel,
} from '../utils/format.js';
import { api } from '../api/client.js';

function formatActionLabel(act) {
  const a = String(act || '').toLowerCase();
  const map = {
    upload: 'Uploaded',
    file_upload: 'Uploaded',
    folder_upload: 'Folder Uploaded',
    create: 'Created',
    file_create: 'Created',
    folder_create: 'Folder Created',
    edit: 'Updated Content',
    file_edit: 'Updated Content',
    file_modify_content: 'Updated Content',
    modified: 'Updated / Modified',
    rename: 'Renamed',
    file_rename: 'Renamed',
    move: 'Moved',
    file_move: 'Moved',
    copy: 'Copied',
    file_copy: 'Copied',
    share: 'Shared',
    file_share: 'Shared',
    share_user: 'Shared with User',
    share_public_enable: 'Public Link Enabled',
    share_public_disable: 'Public Link Disabled',
    trash: 'Moved to Bin',
    file_trash: 'Moved to Bin',
    restore: 'Restored from Bin',
    file_restore: 'Restored from Bin',
    file_download: 'Downloaded',
    public_link_download: 'Public Link Download',
  };
  return map[a] || a.replace(/_/g, ' ').replace(/\b\w/g, (c) => c.toUpperCase());
}

export function DetailsDrawer({ item, activities = [], refreshTrigger = 0, onClose }) {
  const [itemTimeline, setItemTimeline] = useState([]);
  const [timelineMeta, setTimelineMeta] = useState(null);
  const [loadingTimeline, setLoadingTimeline] = useState(false);

  useEffect(() => {
    if (!item?.id) {
      setItemTimeline([]);
      setTimelineMeta(null);
      return;
    }
    let active = true;
    setLoadingTimeline(true);
    api.items
      .timeline(item.id)
      .then((res) => {
        if (!active) return;
        setItemTimeline(res.timeline || []);
        setTimelineMeta({
          item: res.item || item,
          lastModifiedByEmail: res.lastModifiedByEmail,
          lastModifiedIp: res.lastModifiedIp,
        });
      })
      .catch(() => {
        if (active) setItemTimeline([]);
      })
      .finally(() => {
        if (active) setLoadingTimeline(false);
      });
    return () => {
      active = false;
    };
  }, [item?.id, item?.modifiedAt, item?.trashedAt, refreshTrigger]);

  const activeItem = timelineMeta?.item || item;

  return (
    <aside className="details-drawer" aria-label="File Info and India Timeline">
      <div className="drawer-header">
        <div style={{ display: 'flex', alignItems: 'center', gap: 9, minWidth: 0 }}>
          {activeItem ? <FileIcon item={activeItem} size={20} /> : <Activity size={19} color="var(--accent)" />}
          <strong className="name-text" style={{ fontSize: 15 }}>
            {activeItem ? 'File Info' : 'Workspace Activity'}
          </strong>
        </div>
        <button type="button" className="icon-btn" onClick={onClose} aria-label="Close inspector">
          <X size={18} />
        </button>
      </div>

      <div className="drawer-body">
        {activeItem ? (
          <div>
            <div
              style={{
                padding: '14px 12px',
                borderRadius: 12,
                background: 'var(--bg-subtle)',
                textAlign: 'center',
                marginBottom: 16,
              }}
            >
              <FileIcon item={activeItem} size={44} />
              <div style={{ fontWeight: 600, fontSize: 14, marginTop: 8, wordBreak: 'break-word' }}>
                {activeItem.name}
              </div>
              <div className="tabular" style={{ fontSize: 12.5, color: 'var(--text-muted)', marginTop: 3 }}>
                {formatBytes(activeItem.sizeBytes)} • {getCategoryLabel(activeItem.category)}
              </div>
            </div>

            <div className="meta-row">
              <span className="meta-label">Uploaded / Created (India Time)</span>
              <span className="meta-value tabular">{formatDateTime(activeItem.createdAt)}</span>
            </div>

            <div className="meta-row">
              <span className="meta-label">Last Updated / Modified (India Time)</span>
              <span className="meta-value tabular">{formatDateTime(activeItem.modifiedAt)}</span>
            </div>

            {activeItem.trashedAt && (
              <div className="meta-row">
                <span className="meta-label">Moved to Bin (India Time)</span>
                <span className="meta-value tabular">{formatDateTime(activeItem.trashedAt)}</span>
              </div>
            )}

            <div className="meta-row">
              <span className="meta-label">Last Updated By</span>
              <span className="meta-value">
                {timelineMeta?.lastModifiedByEmail || activeItem.ownerEmail || activeItem.ownerName}
              </span>
            </div>

            <div className="meta-row">
              <span className="meta-label">Storage Occupied</span>
              <span className="meta-value tabular">
                {formatBytes(activeItem.sizeBytes)} ({formatExactBytes(activeItem.sizeBytes)})
              </span>
            </div>

            <div className="meta-row">
              <span className="meta-label">Location</span>
              <span className="meta-value">{activeItem.pathString}</span>
            </div>

            <div className="meta-row">
              <span className="meta-label">Source</span>
              <span className="meta-value">{getSourceLabel(activeItem.source)}</span>
            </div>

            {activeItem.sha256 && (
              <div className="meta-row">
                <span className="meta-label">
                  <Shield size={11} style={{ marginRight: 4 }} />
                  SHA-256 Checksum
                </span>
                <span
                  className="meta-value"
                  style={{ fontFamily: 'monospace', fontSize: 11, color: 'var(--text-muted)', wordBreak: 'break-all' }}
                >
                  {activeItem.sha256}
                </span>
              </div>
            )}

            <div style={{ marginTop: 18, paddingTop: 14, borderTop: '1px solid var(--border-color)' }}>
              <h4
                style={{
                  fontSize: 12,
                  textTransform: 'uppercase',
                  letterSpacing: '0.05em',
                  color: 'var(--text-muted)',
                  margin: '0 0 10px',
                }}
              >
                Action Timeline (India · IST)
              </h4>

              {loadingTimeline ? (
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>Loading file timeline...</div>
              ) : itemTimeline.length === 0 ? (
                <div style={{ fontSize: 12.5, color: 'var(--text-muted)' }}>No timeline events recorded yet.</div>
              ) : (
                <div style={{ display: 'flex', flexDirection: 'column', gap: 9 }}>
                  {itemTimeline.map((entry) => (
                    <div
                      key={entry.id}
                      style={{
                        padding: '9px 11px',
                        borderRadius: 10,
                        background: 'var(--bg-subtle)',
                        border: '1px solid var(--border-color)',
                        fontSize: 12.5,
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', gap: 6 }}>
                        <strong>{formatActionLabel(entry.action)}</strong>
                      </div>
                      {entry.details && (
                        <div style={{ color: 'var(--text-secondary)', marginTop: 2 }}>{entry.details}</div>
                      )}
                      <div
                        className="tabular"
                        style={{
                          display: 'flex',
                          alignItems: 'center',
                          gap: 5,
                          fontSize: 11,
                          color: 'var(--text-muted)',
                          marginTop: 5,
                        }}
                      >
                        <Clock size={11} />
                        <span>{formatDateTime(entry.timestamp)}</span>
                      </div>
                      {entry.actorEmail && (
                        <div
                          style={{
                            display: 'flex',
                            alignItems: 'center',
                            gap: 5,
                            fontSize: 11,
                            color: 'var(--text-muted)',
                            marginTop: 2,
                          }}
                        >
                          <User size={11} />
                          <span>{entry.actorEmail}</span>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              )}
            </div>
          </div>
        ) : (
          <div>
            <p style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 0 }}>
              Click the 3 dots on any file or folder and choose <strong>File info</strong> to view its exact India (IST) upload, modification, and action timeline.
            </p>
            <h4 style={{ fontSize: 12.5, textTransform: 'uppercase', color: 'var(--text-muted)', marginBottom: 12 }}>
              Recent Cloud Events (India · IST)
            </h4>
            {activities.length === 0 ? (
              <div style={{ fontSize: 13, color: 'var(--text-muted)' }}>No activity recorded yet.</div>
            ) : (
              <div style={{ display: 'flex', flexDirection: 'column', gap: 10 }}>
                {activities.slice(0, 20).map((act) => (
                  <div
                    key={act.id}
                    style={{
                      padding: '9px 11px',
                      borderRadius: 10,
                      background: 'var(--bg-subtle)',
                      border: '1px solid var(--border-color)',
                      fontSize: 12.5,
                    }}
                  >
                    <div style={{ fontWeight: 600 }}>{act.item_name}</div>
                    <div style={{ color: 'var(--text-secondary)', marginTop: 2 }}>{act.details || act.action}</div>
                    <div
                      className="tabular"
                      style={{
                        display: 'flex',
                        alignItems: 'center',
                        gap: 4,
                        fontSize: 11,
                        color: 'var(--text-muted)',
                        marginTop: 4,
                      }}
                    >
                      <Clock size={11} />
                      <span>{formatDateTime(act.created_at)}</span>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </aside>
  );
}
