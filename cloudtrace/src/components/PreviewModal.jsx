import React, { useEffect, useState } from 'react';
import {
  X,
  Download,
  Save,
  Edit3,
  ChevronLeft,
  ChevronRight,
  ZoomIn,
  ZoomOut,
  Share2,
} from 'lucide-react';
import { api } from '../api/client.js';
import { formatBytes, formatDateTime } from '../utils/format.js';
import { FileIcon } from './FileIcon.jsx';

export function PreviewModal({
  item,
  filesList = [],
  onSelectFile,
  onClose,
  onDownload,
  onShare,
  onSavedContent,
  onNotify,
}) {
  const [textContent, setTextContent] = useState('');
  const [loadingText, setLoadingText] = useState(false);
  const [editing, setEditing] = useState(false);
  const [saving, setSaving] = useState(false);
  const [zoom, setZoom] = useState(1);

  const previewableFiles = filesList.filter((f) => !f.isFolder);
  const currentIdx = previewableFiles.findIndex((f) => f.id === item?.id);

  useEffect(() => {
    setEditing(false);
    setZoom(1);
    if (!item || !item.isTextEditable) {
      setTextContent('');
      return;
    }
    let active = true;
    setLoadingText(true);
    api.items
      .readText(item.id)
      .then((txt) => {
        if (active) setTextContent(txt);
      })
      .catch(() => {
        if (active) setTextContent('Unable to load text preview.');
      })
      .finally(() => {
        if (active) setLoadingText(false);
      });
    return () => {
      active = false;
    };
  }, [item?.id]);

  if (!item) return null;

  const contentUrl = api.items.contentUrl(item.id, false);
  const canEditText =
    item.isTextEditable && (item.isOwner || item.sharePermission === 'edit') && !item.isTrashed;

  const handleSave = async () => {
    setSaving(true);
    try {
      const res = await api.items.saveContent(item.id, textContent);
      setEditing(false);
      onSavedContent?.(res);
      onNotify?.(`Saved changes to "${item.name}"`);
    } catch (err) {
      onNotify?.(err.message || 'Failed to save file', 'error');
    } finally {
      setSaving(false);
    }
  };

  return (
    <div className="modal-backdrop" onClick={onClose}>
      <div className="modal-card wide" onClick={(e) => e.stopPropagation()}>
        <div className="modal-header">
          <div style={{ display: 'flex', alignItems: 'center', gap: 11, minWidth: 0 }}>
            <FileIcon item={item} size={22} />
            <div style={{ minWidth: 0 }}>
              <h3 className="name-text" style={{ margin: 0 }}>
                {item.name}
              </h3>
              <div className="tabular" style={{ fontSize: 12, color: 'var(--text-muted)' }}>
                {formatBytes(item.sizeBytes)} • Modified {formatDateTime(item.modifiedAt)}
              </div>
            </div>
          </div>

          <div style={{ display: 'flex', alignItems: 'center', gap: 6 }}>
            {currentIdx > 0 && (
              <button
                type="button"
                className="icon-btn"
                title="Previous file"
                onClick={() => onSelectFile(previewableFiles[currentIdx - 1])}
              >
                <ChevronLeft size={19} />
              </button>
            )}
            {currentIdx >= 0 && currentIdx < previewableFiles.length - 1 && (
              <button
                type="button"
                className="icon-btn"
                title="Next file"
                onClick={() => onSelectFile(previewableFiles[currentIdx + 1])}
              >
                <ChevronRight size={19} />
              </button>
            )}

            {item.category === 'image' && (
              <>
                <button
                  type="button"
                  className="icon-btn"
                  title="Zoom out"
                  onClick={() => setZoom((z) => Math.max(0.4, Number((z - 0.2).toFixed(1))))}
                >
                  <ZoomOut size={17} />
                </button>
                <button
                  type="button"
                  className="icon-btn"
                  title="Zoom in"
                  onClick={() => setZoom((z) => Math.min(3, Number((z + 0.2).toFixed(1))))}
                >
                  <ZoomIn size={17} />
                </button>
              </>
            )}

            {canEditText && !editing && (
              <button type="button" className="btn-secondary" onClick={() => setEditing(true)}>
                <Edit3 size={15} />
                <span>Edit</span>
              </button>
            )}

            {editing && (
              <button type="button" className="btn-primary" onClick={handleSave} disabled={saving}>
                <Save size={15} />
                <span>{saving ? 'Saving...' : 'Save to Cloud'}</span>
              </button>
            )}

            {item.isOwner && (
              <button type="button" className="icon-btn" title="Share" onClick={() => onShare(item)}>
                <Share2 size={17} />
              </button>
            )}

            <button type="button" className="icon-btn" title="Download" onClick={() => onDownload(item)}>
              <Download size={18} />
            </button>

            <button type="button" className="icon-btn" title="Close" onClick={onClose}>
              <X size={19} />
            </button>
          </div>
        </div>

        <div className={`preview-stage ${item.isTextEditable ? 'light-editor' : ''}`}>
          {item.category === 'image' ? (
            <img
              src={contentUrl}
              alt={item.name}
              style={{
                maxWidth: '100%',
                maxHeight: '100%',
                transform: `scale(${zoom})`,
                transition: 'transform 0.15s ease',
                borderRadius: 8,
              }}
            />
          ) : item.category === 'video' ? (
            <video controls src={contentUrl} style={{ maxWidth: '100%', maxHeight: '100%', borderRadius: 10 }} />
          ) : item.category === 'audio' ? (
            <div style={{ width: '100%', maxWidth: 520, textAlign: 'center', color: '#fff' }}>
              <FileIcon item={item} size={56} />
              <p style={{ marginBottom: 16 }}>{item.name}</p>
              <audio controls src={contentUrl} style={{ width: '100%' }} />
            </div>
          ) : item.mimeType === 'application/pdf' ? (
            <iframe
              title={item.name}
              src={contentUrl}
              style={{ width: '100%', height: '100%', border: 'none', background: '#fff', borderRadius: 8 }}
            />
          ) : item.isTextEditable ? (
            loadingText ? (
              <div style={{ padding: 24, color: 'var(--text-muted)' }}>Loading file content...</div>
            ) : editing ? (
              <textarea
                className="code-editor-area"
                value={textContent}
                onChange={(e) => setTextContent(e.target.value)}
                spellCheck={false}
              />
            ) : (
              <pre
                style={{
                  margin: 0,
                  padding: '20px 24px',
                  width: '100%',
                  height: '100%',
                  overflow: 'auto',
                  fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                  fontSize: 13.5,
                  lineHeight: 1.55,
                  whiteSpace: 'pre-wrap',
                  wordBreak: 'break-word',
                  color: 'var(--text-primary)',
                }}
              >
                {textContent}
              </pre>
            )
          ) : (
            <div style={{ textAlign: 'center', color: '#e2e8f0', padding: 28 }}>
              <FileIcon item={item} size={64} />
              <h3 style={{ color: '#fff', marginTop: 14 }}>{item.name}</h3>
              <p style={{ color: '#94a3b8', fontSize: 13.5, marginBottom: 18 }}>
                Preview is not available for this binary format ({item.mimeType}). You can download the file directly.
              </p>
              <button type="button" className="btn-primary" onClick={() => onDownload(item)}>
                <Download size={16} />
                <span>Download ({formatBytes(item.sizeBytes)})</span>
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
