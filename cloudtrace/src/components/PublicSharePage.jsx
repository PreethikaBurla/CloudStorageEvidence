import React, { useEffect, useState } from 'react';
import { Cloud, Download, AlertCircle, ArrowLeft } from 'lucide-react';
import { api } from '../api/client.js';
import { formatBytes, formatDateTime } from '../utils/format.js';
import { FileIcon } from './FileIcon.jsx';

export function PublicSharePage({ token, onBackToDrive }) {
  const [item, setItem] = useState(null);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.publicShare
      .get(token)
      .then((data) => {
        if (active) setItem(data);
      })
      .catch((err) => {
        if (active) setError(err.message || 'Shared link is invalid or expired.');
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [token]);

  const contentUrl = api.publicShare.contentUrl(token, false);
  const downloadUrl = api.publicShare.contentUrl(token, true);

  return (
    <div style={{ minHeight: '100vh', background: 'var(--bg-canvas)', padding: '24px 20px' }}>
      <div
        style={{
          maxWidth: 880,
          margin: '0 auto',
          background: 'var(--bg-surface)',
          border: '1px solid var(--border-color)',
          borderRadius: 18,
          overflow: 'hidden',
          boxShadow: 'var(--shadow-lg)',
        }}
      >
        <div
          style={{
            padding: '16px 22px',
            borderBottom: '1px solid var(--border-color)',
            display: 'flex',
            alignItems: 'center',
            justifyContent: 'space-between',
            gap: 12,
          }}
        >
          <div style={{ display: 'flex', alignItems: 'center', gap: 10, fontWeight: 700, fontSize: 18 }}>
            <Cloud size={22} color="var(--accent)" />
            <span>CloudTrace Shared Link</span>
          </div>
          <button type="button" className="btn-secondary" onClick={onBackToDrive}>
            <ArrowLeft size={16} />
            <span>Open CloudTrace</span>
          </button>
        </div>

        <div style={{ padding: 26 }}>
          {loading ? (
            <p style={{ color: 'var(--text-muted)' }}>Loading shared item...</p>
          ) : error ? (
            <div className="error-banner">
              <AlertCircle size={18} />
              <span>{error}</span>
            </div>
          ) : (
            <div>
              <div
                style={{
                  display: 'flex',
                  alignItems: 'center',
                  justifyContent: 'space-between',
                  gap: 16,
                  flexWrap: 'wrap',
                  marginBottom: 20,
                }}
              >
                <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
                  <FileIcon item={item} size={36} />
                  <div>
                    <h2 style={{ margin: 0, fontSize: 20 }}>{item.name}</h2>
                    <div style={{ fontSize: 13, color: 'var(--text-muted)', marginTop: 4 }}>
                      Shared by {item.ownerName} • {formatBytes(item.sizeBytes)} • Modified{' '}
                      {formatDateTime(item.modifiedAt)}
                    </div>
                  </div>
                </div>
                <a
                  href={downloadUrl}
                  className="btn-primary"
                  style={{ textDecoration: 'none' }}
                >
                  <Download size={16} />
                  <span>{item.isFolder ? 'Download ZIP' : 'Download File'}</span>
                </a>
              </div>

              {!item.isFolder && item.category === 'image' && (
                <div
                  style={{
                    background: '#0f172a',
                    borderRadius: 12,
                    padding: 16,
                    textAlign: 'center',
                  }}
                >
                  <img
                    src={contentUrl}
                    alt={item.name}
                    style={{ maxWidth: '100%', maxHeight: 480, borderRadius: 8 }}
                  />
                </div>
              )}

              {!item.isFolder && item.category === 'video' && (
                <video
                  controls
                  src={contentUrl}
                  style={{ width: '100%', maxHeight: 480, borderRadius: 12, background: '#000' }}
                />
              )}

              {!item.isFolder && item.category === 'audio' && (
                <audio controls src={contentUrl} style={{ width: '100%' }} />
              )}

              {!item.isFolder && item.mimeType === 'application/pdf' && (
                <iframe
                  title={item.name}
                  src={contentUrl}
                  style={{ width: '100%', height: 520, border: '1px solid var(--border-color)', borderRadius: 12 }}
                />
              )}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
