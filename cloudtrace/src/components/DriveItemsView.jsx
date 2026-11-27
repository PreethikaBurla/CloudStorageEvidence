import React, { useEffect, useRef, useState } from 'react';
import {
  ChevronRight,
  Star,
  MoreVertical,
  Download,
  Share2,
  Trash2,
  RotateCcw,
  FolderInput,
  ArrowUp,
  ArrowDown,
  FolderOpen,
  Users,
  Link2,
  CheckSquare,
  XCircle,
} from 'lucide-react';
import { FileIcon } from './FileIcon.jsx';
import { formatBytes, formatShortDate, getSourceLabel } from '../utils/format.js';
import { api } from '../api/client.js';

export function DriveItemsView({
  view,
  items,
  breadcrumbs,
  viewMode,
  selectedIds,
  onToggleSelect,
  onSelectAll,
  onClearSelection,
  onSetSelectedIds,
  onOpenItem,
  onContextMenu,
  onToggleStar,
  onDownload,
  onDownloadBatch,
  onShare,
  onTrash,
  onRestore,
  onDeletePermanent,
  onMoveSelected,
  onNavigateBreadcrumb,
  onMoveItems,
  sort,
  onChangeSort,
  loading,
}) {
  const [dragOverId, setDragOverId] = useState(null);
  const [dragOverCrumb, setDragOverCrumb] = useState(undefined);
  const [lassoRect, setLassoRect] = useState(null);

  const containerRef = useRef(null);
  const lassoStateRef = useRef(null);
  const suppressClickRef = useRef(false);
  const itemsRef = useRef(items);
  const selectedRef = useRef(selectedIds);
  itemsRef.current = items;
  selectedRef.current = selectedIds;

  const isBin = view === 'bin';
  const isShared = view === 'shared_with_me' || view === 'shared_by_me';
  const allSelected = items.length > 0 && selectedIds.length === items.length;

  useEffect(() => {
    const computeHits = (rect) => {
      const root = containerRef.current;
      if (!root) return [];
      const nodes = root.querySelectorAll('[data-selectable-id]');
      const hits = [];
      for (const el of nodes) {
        const b = el.getBoundingClientRect();
        const intersects =
          rect.left <= b.right &&
          rect.right >= b.left &&
          rect.top <= b.bottom &&
          rect.bottom >= b.top;
        if (intersects) {
          const id = el.getAttribute('data-selectable-id');
          if (id) hits.push(id);
        }
      }
      return hits;
    };

    const handleMouseMove = (e) => {
      const st = lassoStateRef.current;
      if (!st) return;
      const dx = e.clientX - st.startX;
      const dy = e.clientY - st.startY;
      if (!st.active && Math.hypot(dx, dy) < 6) return;
      st.active = true;
      suppressClickRef.current = true;

      const rect = {
        left: Math.min(st.startX, e.clientX),
        top: Math.min(st.startY, e.clientY),
        right: Math.max(st.startX, e.clientX),
        bottom: Math.max(st.startY, e.clientY),
      };
      setLassoRect({
        left: rect.left,
        top: rect.top,
        width: rect.right - rect.left,
        height: rect.bottom - rect.top,
      });

      const hits = computeHits(rect);
      const next = st.additive ? [...new Set([...st.initialSelected, ...hits])] : hits;
      if (onSetSelectedIds) {
        onSetSelectedIds(next);
      }
    };

    const handleMouseUp = () => {
      const st = lassoStateRef.current;
      if (!st) return;
      const wasActive = st.active;
      lassoStateRef.current = null;
      setLassoRect(null);
      if (wasActive) {
        setTimeout(() => {
          suppressClickRef.current = false;
        }, 60);
      }
    };

    window.addEventListener('mousemove', handleMouseMove);
    window.addEventListener('mouseup', handleMouseUp);
    window.addEventListener('blur', handleMouseUp);
    return () => {
      window.removeEventListener('mousemove', handleMouseMove);
      window.removeEventListener('mouseup', handleMouseUp);
      window.removeEventListener('blur', handleMouseUp);
    };
  }, [onSetSelectedIds]);

  const handleContainerMouseDown = (e) => {
    if (e.button !== 0) return;
    // Let native interaction happen on interactive controls or when dragging an already-selected item to move
    if (e.target.closest('button, input, a, select, textarea, th')) return;
    const rowOrCard = e.target.closest('[data-selectable-id]');
    if (rowOrCard && !e.shiftKey && !e.ctrlKey && !e.metaKey) {
      const sid = rowOrCard.getAttribute('data-selectable-id');
      if (sid && selectedRef.current.includes(sid)) {
        // Clicking/dragging an already-selected item lets native drag-to-folder operate cleanly
        return;
      }
    }
    lassoStateRef.current = {
      startX: e.clientX,
      startY: e.clientY,
      active: false,
      additive: e.shiftKey || e.ctrlKey || e.metaKey,
      initialSelected: [...selectedRef.current],
    };
  };

  const guardItemClick = (item) => {
    if (suppressClickRef.current) return;
    if (!isBin) onOpenItem(item);
  };

  const handleSortHeader = (field) => {
    if (sort.sortBy === field) {
      onChangeSort({ sortDir: sort.sortDir === 'asc' ? 'desc' : 'asc' });
    } else {
      onChangeSort({ sortBy: field, sortDir: field === 'name' ? 'asc' : 'desc' });
    }
  };

  const renderSortIcon = (field) => {
    if (sort.sortBy !== field) return null;
    return sort.sortDir === 'asc' ? (
      <ArrowUp size={13} style={{ marginLeft: 4, verticalAlign: 'middle' }} />
    ) : (
      <ArrowDown size={13} style={{ marginLeft: 4, verticalAlign: 'middle' }} />
    );
  };

  const handleInternalDragStart = (e, item) => {
    const ids = selectedIds.includes(item.id) ? selectedIds : [item.id];
    e.dataTransfer.setData('application/x-nimbus-items', JSON.stringify(ids));
    e.dataTransfer.effectAllowed = 'move';
  };

  const handleFolderDrop = (e, targetFolderId) => {
    const raw = e.dataTransfer.getData('application/x-nimbus-items');
    if (!raw) return;
    e.preventDefault();
    e.stopPropagation();
    setDragOverId(null);
    setDragOverCrumb(undefined);
    try {
      const ids = JSON.parse(raw);
      if (Array.isArray(ids) && ids.length > 0 && !ids.includes(targetFolderId)) {
        onMoveItems(ids, targetFolderId);
      }
    } catch {
      // ignore
    }
  };

  const viewTitles = {
    drive: null,
    shared_with_me: 'Shared with me',
    shared_by_me: 'Shared by me',
    recent: 'Recent files',
    starred: 'Starred',
    bin: 'Bin',
  };

  const folders = items.filter((i) => i.isFolder);
  const files = items.filter((i) => !i.isFolder);

  return (
    <>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 10, flexWrap: 'wrap', gap: 10 }}>
        {view === 'drive' ? (
          <nav className="breadcrumbs" aria-label="Folder breadcrumbs">
            {breadcrumbs.map((crumb, idx) => {
              const isLast = idx === breadcrumbs.length - 1;
              return (
                <React.Fragment key={crumb.id || 'root'}>
                  {idx > 0 && <ChevronRight size={16} color="var(--text-muted)" />}
                  <button
                    type="button"
                    className={`crumb-btn ${isLast ? 'current' : ''} ${dragOverCrumb === crumb.id ? 'drag-target' : ''}`}
                    onClick={() => onNavigateBreadcrumb(crumb.id)}
                    onDragOver={(e) => {
                      if (e.dataTransfer.types.includes('application/x-nimbus-items')) {
                        e.preventDefault();
                        setDragOverCrumb(crumb.id);
                      }
                    }}
                    onDragLeave={() => setDragOverCrumb(undefined)}
                    onDrop={(e) => handleFolderDrop(e, crumb.id)}
                  >
                    {crumb.name}
                  </button>
                </React.Fragment>
              );
            })}
          </nav>
        ) : (
          <h2 style={{ margin: 0, fontSize: 19, fontWeight: 600 }}>{viewTitles[view] || 'Files'}</h2>
        )}
      </div>

      {/* Multi-select action bar */}
      {selectedIds.length > 0 && (
        <div className="selection-bar" style={{ marginBottom: 12 }}>
          <strong className="tabular" style={{ fontSize: 13.5 }}>
            {selectedIds.length} selected
          </strong>
          {!isBin ? (
            <>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => {
                  if (selectedIds.length === 1) {
                    const first = items.find((i) => i.id === selectedIds[0]);
                    if (first) onDownload(first);
                  } else if (selectedIds.length > 1) {
                    if (onDownloadBatch) {
                      onDownloadBatch(selectedIds);
                    } else {
                      const first = items.find((i) => i.id === selectedIds[0]);
                      if (first) onDownload(first);
                    }
                  }
                }}
                disabled={selectedIds.length === 0}
                title={selectedIds.length > 1 ? `Download ${selectedIds.length} selected items as ZIP` : 'Download'}
              >
                <Download size={15} />
                <span>{selectedIds.length > 1 ? `Download ZIP (${selectedIds.length})` : 'Download'}</span>
              </button>
              <button type="button" className="btn-ghost" onClick={() => onMoveSelected(selectedIds)}>
                <FolderInput size={15} />
                <span>Move to</span>
              </button>
              <button type="button" className="btn-ghost" onClick={() => onTrash(selectedIds)} style={{ color: 'var(--danger)' }}>
                <Trash2 size={15} />
                <span>Move to Bin</span>
              </button>
            </>
          ) : (
            <>
              <button type="button" className="btn-ghost" onClick={() => onRestore(selectedIds)}>
                <RotateCcw size={15} />
                <span>Restore</span>
              </button>
              <button
                type="button"
                className="btn-ghost"
                onClick={() => onDeletePermanent(selectedIds)}
                style={{ color: 'var(--danger)' }}
              >
                <Trash2 size={15} />
                <span>Delete forever</span>
              </button>
            </>
          )}
          <div style={{ marginLeft: 'auto', display: 'flex', alignItems: 'center', gap: 6 }}>
            <button
              type="button"
              className="btn-ghost"
              onClick={onSelectAll}
              disabled={allSelected}
              title={`Select all ${items.length} items`}
            >
              <CheckSquare size={15} />
              <span>Select all ({items.length})</span>
            </button>
            <button type="button" className="btn-ghost" onClick={onClearSelection} title="Deselect all items">
              <XCircle size={15} />
              <span>Deselect all</span>
            </button>
          </div>
        </div>
      )}

      {loading && items.length === 0 ? (
        <div className="empty-state">
          <p>Loading your cloud files...</p>
        </div>
      ) : items.length === 0 ? (
        <div className="empty-state">
          <FolderOpen size={46} strokeWidth={1.5} color="var(--text-muted)" />
          <h3>{isBin ? 'Your Bin is empty' : 'No matching files or folders'}</h3>
          <p style={{ maxWidth: 420, margin: '0 auto', fontSize: 13.5 }}>
            {isBin
              ? 'Files and folders you move to the Bin appear here until you restore them or permanently free up your 10 GB storage.'
              : 'Use "+ New" or drag and drop any file or folder anywhere here to upload to CloudTrace.'}
          </p>
        </div>
      ) : (
        <div
          ref={containerRef}
          className={`items-lasso-container ${lassoRect ? 'lasso-dragging' : ''}`}
          onMouseDown={handleContainerMouseDown}
        >
          {lassoRect && (
            <div
              className="selection-lasso"
              style={{
                left: lassoRect.left,
                top: lassoRect.top,
                width: lassoRect.width,
                height: lassoRect.height,
              }}
            />
          )}

          {viewMode === 'list' ? (
            <div className="table-scroll">
              <table className="drive-table">
                <thead>
                  <tr>
                    <th style={{ width: 36 }}>
                      <input
                        type="checkbox"
                        aria-label="Select all items"
                        checked={allSelected}
                        onChange={(e) => (e.target.checked ? onSelectAll() : onClearSelection())}
                      />
                    </th>
                    <th className="sortable" onClick={() => handleSortHeader('name')}>
                      Name {renderSortIcon('name')}
                    </th>
                    <th className="hide-sm">Source</th>
                    <th className="sortable hide-sm" onClick={() => handleSortHeader('created_at')}>
                      Date uploaded {renderSortIcon('created_at')}
                    </th>
                    {isBin && (
                       <th className="sortable hide-sm" onClick={() => handleSortHeader('trashed_at')}>
                         Date deleted {renderSortIcon('trashed_at')}
                       </th>
                     )}
                     <th className="sortable" onClick={() => handleSortHeader('size_bytes')}>
                      Storage used {renderSortIcon('size_bytes')}
                    </th>
                    <th style={{ textAlign: 'right', width: 120 }}>Actions</th>
                  </tr>
                </thead>
                <tbody>
                  {items.map((item) => {
                    const selected = selectedIds.includes(item.id);
                    const isDropTarget = item.isFolder && dragOverId === item.id;
                    return (
                      <tr
                        key={item.id}
                        data-selectable-id={item.id}
                        className={`drive-row ${selected ? 'selected' : ''} ${isDropTarget ? 'drag-over' : ''}`}
                        draggable={selected && item.isOwner && !isBin}
                        onDragStart={(e) => handleInternalDragStart(e, item)}
                        onDragOver={(e) => {
                          if (item.isFolder && !isBin && e.dataTransfer.types.includes('application/x-nimbus-items')) {
                            e.preventDefault();
                            setDragOverId(item.id);
                          }
                        }}
                        onDragLeave={() => setDragOverId(null)}
                        onDrop={(e) => item.isFolder && !isBin && handleFolderDrop(e, item.id)}
                        onDoubleClick={() => guardItemClick(item)}
                        onContextMenu={(e) => onContextMenu(e, item)}
                      >
                        <td>
                          <input
                            type="checkbox"
                            aria-label={`Select ${item.name}`}
                            checked={selected}
                            onChange={() => onToggleSelect(item.id)}
                          />
                        </td>
                        <td>
                          <div
                            className="name-cell"
                            style={{ cursor: isBin ? 'default' : 'pointer' }}
                            onClick={() => guardItemClick(item)}
                          >
                            <FileIcon item={item} size={20} />
                            <span className="name-text" title={item.name}>
                              {item.name}
                            </span>
                            {item.isStarred && <Star size={14} color="#f29900" fill="#f29900" style={{ flexShrink: 0 }} />}
                            {(item.sharedWithCount > 0 || isShared) && (
                              <Users size={14} color="var(--accent)" title="Shared" style={{ flexShrink: 0 }} />
                            )}
                            {item.publicShareEnabled && (
                              <Link2 size={14} color="#0b8043" title="Public link enabled" style={{ flexShrink: 0 }} />
                            )}
                          </div>
                        </td>
                        <td className="hide-sm">
                          <span className="source-pill">{getSourceLabel(item.source)}</span>
                        </td>
                        <td className="tabular hide-sm" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                          {formatShortDate(item.createdAt)}
                        </td>
                         {isBin && (
                           <td className="tabular hide-sm" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                             {formatShortDate(item.trashedAt)}
                           </td>
                         )}
                        <td className="tabular" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                          {item.isFolder ? (
                            <span>
                              {formatBytes(item.sizeBytes)}{' '}
                              <span style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                                ({item.childCount} {item.childCount === 1 ? 'file' : 'files'})
                              </span>
                            </span>
                          ) : (
                            formatBytes(item.sizeBytes)
                          )}
                        </td>
                        <td>
                          <div className="row-actions">
                            {isBin ? (
                              <>
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="Restore"
                                  onClick={() => onRestore([item.id])}
                                >
                                  <RotateCcw size={16} color="var(--accent)" />
                                </button>
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="Delete forever"
                                  onClick={() => onDeletePermanent([item.id])}
                                >
                                  <Trash2 size={16} color="var(--danger)" />
                                </button>
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="File info & options"
                                  onClick={(e) => onContextMenu(e, item, true)}
                                >
                                  <MoreVertical size={16} />
                                </button>
                              </>
                            ) : (
                              <>
                                {item.isOwner && (
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    title={item.isStarred ? 'Remove star' : 'Add star'}
                                    onClick={() => onToggleStar(item)}
                                  >
                                    <Star
                                      size={16}
                                      color={item.isStarred ? '#f29900' : 'currentColor'}
                                      fill={item.isStarred ? '#f29900' : 'none'}
                                    />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title={item.isFolder ? 'Download as ZIP' : 'Download'}
                                  onClick={() => onDownload(item)}
                                >
                                  <Download size={16} />
                                </button>
                                {item.isOwner && (
                                  <button
                                    type="button"
                                    className="icon-btn"
                                    title="Share"
                                    onClick={() => onShare(item)}
                                  >
                                    <Share2 size={16} />
                                  </button>
                                )}
                                <button
                                  type="button"
                                  className="icon-btn"
                                  title="More actions"
                                  onClick={(e) => onContextMenu(e, item, true)}
                                >
                                  <MoreVertical size={16} />
                                </button>
                              </>
                            )}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            /* Grid View */
            <div>
              {folders.length > 0 && (
                <>
                  <div className="grid-section-title">Folders ({folders.length})</div>
                  <div className="folder-grid">
                    {folders.map((folder) => {
                      const selected = selectedIds.includes(folder.id);
                      return (
                        <div
                          key={folder.id}
                          data-selectable-id={folder.id}
                          className={`folder-card ${selected ? 'selected' : ''}`}
                          draggable={selected && folder.isOwner && !isBin}
                          onDragStart={(e) => handleInternalDragStart(e, folder)}
                          onDragOver={(e) => {
                            if (!isBin && e.dataTransfer.types.includes('application/x-nimbus-items')) {
                              e.preventDefault();
                              setDragOverId(folder.id);
                            }
                          }}
                          onDragLeave={() => setDragOverId(null)}
                          onDrop={(e) => !isBin && handleFolderDrop(e, folder.id)}
                          onClick={(e) => {
                            if (suppressClickRef.current) return;
                            if (e.ctrlKey || e.metaKey) onToggleSelect(folder.id);
                          }}
                          onDoubleClick={() => guardItemClick(folder)}
                          onContextMenu={(e) => onContextMenu(e, folder)}
                        >
                          <div
                            style={{ display: 'flex', alignItems: 'center', gap: 10, minWidth: 0 }}
                            onClick={() => guardItemClick(folder)}
                          >
                            <FileIcon item={folder} size={22} />
                            <div style={{ minWidth: 0 }}>
                              <div className="name-text" style={{ fontSize: 13.5 }} title={folder.name}>
                                {folder.name}
                              </div>
                              <div className="tabular" style={{ fontSize: 11.5, color: 'var(--text-muted)' }}>
                                {formatBytes(folder.sizeBytes)} • {folder.childCount} files
                              </div>
                            </div>
                          </div>
                          <button
                            type="button"
                            className="icon-btn"
                            onClick={(e) => {
                              e.stopPropagation();
                              onContextMenu(e, folder, true);
                            }}
                            aria-label="Folder options"
                          >
                            <MoreVertical size={16} />
                          </button>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}

              {files.length > 0 && (
                <>
                  <div className="grid-section-title">Files ({files.length})</div>
                  <div className="file-grid">
                    {files.map((file) => {
                      const selected = selectedIds.includes(file.id);
                      const isImage = file.category === 'image';
                      return (
                        <div
                          key={file.id}
                          data-selectable-id={file.id}
                          className={`file-card ${selected ? 'selected' : ''}`}
                          draggable={selected && file.isOwner && !isBin}
                          onDragStart={(e) => handleInternalDragStart(e, file)}
                          onClick={(e) => {
                            if (suppressClickRef.current) return;
                            if (e.ctrlKey || e.metaKey) {
                              onToggleSelect(file.id);
                            } else {
                              guardItemClick(file);
                            }
                          }}
                          onContextMenu={(e) => onContextMenu(e, file)}
                        >
                          <div className="file-card-header">
                            <input
                              type="checkbox"
                              checked={selected}
                              onClick={(e) => e.stopPropagation()}
                              onChange={() => onToggleSelect(file.id)}
                              aria-label={`Select ${file.name}`}
                            />
                            <FileIcon item={file} size={18} />
                            <span className="name-text" style={{ flex: 1, fontSize: 13.5 }} title={file.name}>
                              {file.name}
                            </span>
                            <button
                              type="button"
                              className="icon-btn"
                              style={{ width: 28, height: 28 }}
                              onClick={(e) => {
                                e.stopPropagation();
                                onContextMenu(e, file, true);
                              }}
                              aria-label="File actions"
                            >
                              <MoreVertical size={15} />
                            </button>
                          </div>

                          <div className="file-card-preview">
                            {isImage ? (
                              <img src={api.items.contentUrl(file.id, false)} alt={file.name} loading="lazy" />
                            ) : (
                              <div style={{ textAlign: 'center', padding: 10 }}>
                                <FileIcon item={file} size={42} />
                                <div
                                  style={{
                                    marginTop: 6,
                                    fontSize: 11,
                                    textTransform: 'uppercase',
                                    color: 'var(--text-muted)',
                                    fontWeight: 600,
                                  }}
                                >
                                  {file.extension ? file.extension.slice(1) : file.category}
                                </div>
                              </div>
                            )}
                          </div>

                          <div className="file-card-footer tabular">
                            <span>{formatBytes(file.sizeBytes)}</span>
                            <span style={{ color: 'var(--text-muted)', fontSize: 11 }}>
                              {isBin
                                ? `Deleted ${formatShortDate(file.trashedAt)}`
                                : `Uploaded ${formatShortDate(file.createdAt)}`}
                            </span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                </>
              )}
            </div>
          )}
        </div>
      )}
    </>
  );
}
