import React, { useEffect, useState } from 'react';
import {
  HardDrive,
  Trash2,
  Download,
  Eye,
  RotateCcw,
  AlertTriangle,
  ArrowUp,
  ArrowDown,
} from 'lucide-react';
import { api } from '../api/client.js';
import {
  CATEGORY_META,
  TEN_GB_BYTES,
  formatBytes,
  formatExactBytes,
  formatShortDate,
  getSourceLabel,
} from '../utils/format.js';
import { FileIcon } from './FileIcon.jsx';
import { FilterBar } from './FilterBar.jsx';

export function StorageView({
  storage,
  refreshTrigger,
  globalSearch,
  onPreview,
  onDownload,
  onTrash,
  onRestore,
  onDeletePermanent,
  onEmptyBin,
  onSelectInspector,
}) {
  const [statusFilter, setStatusFilter] = useState('all'); // all | active | trashed
  const [filters, setFilters] = useState({
    type: 'all',
    modified: 'any',
    modifiedFrom: '',
    modifiedTo: '',
    source: 'all',
  });
  const [sort, setSort] = useState({ sortBy: 'size_bytes', sortDir: 'desc', foldersFirst: false });
  const [data, setData] = useState({ items: [], storage: storage || null, totalCount: 0 });
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    let active = true;
    setLoading(true);
    api.storage
      .get({
        status: statusFilter,
        search: globalSearch,
        type: filters.type,
        modified: filters.modified,
        modifiedFrom: filters.modifiedFrom,
        modifiedTo: filters.modifiedTo,
        source: filters.source,
        sortBy: sort.sortBy,
        sortDir: sort.sortDir,
      })
      .then((res) => {
        if (active) setData(res);
      })
      .catch(() => {})
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [statusFilter, globalSearch, filters, sort, refreshTrigger]);

  const s = data.storage || storage || {
    quotaBytes: TEN_GB_BYTES,
    usedBytes: 0,
    activeBytes: 0,
    trashedBytes: 0,
    freeBytes: TEN_GB_BYTES,
    activeFileCount: 0,
    byCategory: [],
  };

  const quotaBytes = s.quotaBytes || TEN_GB_BYTES;
  const usedPct = Math.min(100, (s.usedBytes / quotaBytes) * 100);

  const toggleHeaderSort = (field) => {
    setSort((prev) => ({
      ...prev,
      sortBy: field,
      sortDir: prev.sortBy === field ? (prev.sortDir === 'asc' ? 'desc' : 'asc') : field === 'name' ? 'asc' : 'desc',
    }));
  };

  const renderSortIcon = (field) => {
    if (sort.sortBy !== field) return null;
    return sort.sortDir === 'asc' ? (
      <ArrowUp size={13} style={{ marginLeft: 4, verticalAlign: 'middle' }} />
    ) : (
      <ArrowDown size={13} style={{ marginLeft: 4, verticalAlign: 'middle' }} />
    );
  };

  return (
    <div>
      <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: 14, flexWrap: 'wrap', gap: 10 }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <HardDrive size={22} color="var(--accent)" />
          <h2 style={{ margin: 0, fontSize: 20 }}>Cloud Storage (10 GB Quota)</h2>
        </div>

        <div className="segmented">
          {[
            { id: 'all', label: 'All files in storage' },
            { id: 'active', label: 'Active files' },
            { id: 'trashed', label: 'In Bin' },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              className={`seg-btn ${statusFilter === tab.id ? 'active' : ''}`}
              onClick={() => setStatusFilter(tab.id)}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      <div className="storage-hero">
        <div className="storage-summary-grid">
          <div className="stat-card">
            <div className="label">Total Storage Used</div>
            <div className="value tabular" style={{ color: 'var(--accent)' }}>
              {formatBytes(s.usedBytes)}
            </div>
            <div className="tabular" style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
              of {formatBytes(quotaBytes, 0)} ({usedPct.toFixed(2)}%)
            </div>
          </div>
          <div className="stat-card">
            <div className="label">Available Free Space</div>
            <div className="value tabular" style={{ color: '#0b8043' }}>
              {formatBytes(s.freeBytes)}
            </div>
            <div className="tabular" style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
              {formatExactBytes(s.freeBytes)}
            </div>
          </div>
          <div className="stat-card">
            <div className="label">Active Files Storage</div>
            <div className="value tabular">{formatBytes(s.activeBytes)}</div>
            <div className="tabular" style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
              {s.activeFileCount} active {s.activeFileCount === 1 ? 'file' : 'files'}
            </div>
          </div>
          <div className="stat-card">
            <div className="label">Space Used in Bin</div>
            <div className="value tabular" style={{ color: s.trashedBytes > 0 ? '#e37400' : 'inherit' }}>
              {formatBytes(s.trashedBytes)}
            </div>
            <div style={{ fontSize: 12, color: 'var(--text-muted)', marginTop: 3 }}>
              {s.trashedItemCount || 0} deleted root items
            </div>
          </div>
        </div>

        {/* Multi-segment category quota bar */}
        <div className="multi-bar" title={`${formatBytes(s.usedBytes)} used of 10 GB`}>
          {(s.byCategory || []).map((cat) => {
            const pct = (cat.bytes / quotaBytes) * 100;
            if (pct <= 0) return null;
            const meta = CATEGORY_META[cat.category] || CATEGORY_META.other;
            return (
              <div
                key={cat.category}
                style={{
                  width: `${Math.max(0.6, pct)}%`,
                  background: meta.color,
                  height: '100%',
                }}
                title={`${meta.label}: ${formatBytes(cat.bytes)} (${cat.count} files)`}
              />
            );
          })}
          {s.trashedBytes > 0 && (
            <div
              style={{
                width: `${Math.max(0.6, (s.trashedBytes / quotaBytes) * 100)}%`,
                background: '#9aa0a6',
                height: '100%',
              }}
              title={`Bin: ${formatBytes(s.trashedBytes)}`}
            />
          )}
        </div>

        <div className="legend-list">
          {(s.byCategory || []).map((cat) => {
            const meta = CATEGORY_META[cat.category] || CATEGORY_META.other;
            const isSelected = filters.type === cat.category;
            return (
              <button
                key={cat.category}
                type="button"
                className={`legend-chip ${isSelected ? 'active' : ''}`}
                onClick={() =>
                  setFilters((f) => ({ ...f, type: f.type === cat.category ? 'all' : cat.category }))
                }
              >
                <span className="legend-dot" style={{ background: meta.color }} />
                <span>{meta.label}</span>
                <strong className="tabular">{formatBytes(cat.bytes)}</strong>
              </button>
            );
          })}
        </div>
      </div>

      {s.trashedBytes > 0 && (
        <div className="info-banner">
          <div style={{ display: 'flex', alignItems: 'center', gap: 9 }}>
            <AlertTriangle size={18} color="#e37400" />
            <span>
              Items in your Bin still occupy <strong className="tabular">{formatBytes(s.trashedBytes)}</strong> of your
              10 GB storage. Empty the Bin to reclaim this space.
            </span>
          </div>
          <button type="button" className="btn-secondary" onClick={onEmptyBin}>
            <Trash2 size={15} color="var(--danger)" />
            <span>Empty Bin</span>
          </button>
        </div>
      )}

      <div style={{ marginBottom: 14 }}>
        <FilterBar
          filters={{ ...filters, search: globalSearch }}
          onChangeFilters={(patch) => setFilters((f) => ({ ...f, ...patch }))}
          onResetFilters={() =>
            setFilters({ type: 'all', modified: 'any', modifiedFrom: '', modifiedTo: '', source: 'all' })
          }
          sort={sort}
          onChangeSort={(patch) => setSort((prev) => ({ ...prev, ...patch }))}
          isStorageView
          totalCount={data.totalCount}
        />
      </div>

      {loading && data.items.length === 0 ? (
        <div className="empty-state">Loading storage inventory...</div>
      ) : data.items.length === 0 ? (
        <div className="empty-state">
          <HardDrive size={40} color="var(--text-muted)" />
          <h3>No files match these storage filters</h3>
        </div>
      ) : (
        <div className="table-scroll">
          <table className="drive-table">
            <thead>
              <tr>
                <th className="sortable" onClick={() => toggleHeaderSort('name')}>
                  File Name {renderSortIcon('name')}
                </th>
                <th className="hide-sm">Location</th>
                <th className="hide-sm">Source</th>
                <th className="sortable hide-sm" onClick={() => toggleHeaderSort('created_at')}>
                  Uploaded {renderSortIcon('created_at')}
                </th>
                <th className="sortable" onClick={() => toggleHeaderSort('size_bytes')}>
                  Storage Occupied {renderSortIcon('size_bytes')}
                </th>
                <th style={{ textAlign: 'right' }}>Actions</th>
              </tr>
            </thead>
            <tbody>
              {data.items.map((item) => (
                <tr
                  key={item.id}
                  className="drive-row"
                  onClick={() => onSelectInspector(item)}
                  onDoubleClick={() => !item.isTrashed && onPreview(item)}
                >
                  <td>
                    <div className="name-cell">
                      <FileIcon item={item} size={20} />
                      <span className="name-text" title={item.name}>
                        {item.name}
                      </span>
                      {item.isTrashed && (
                        <span
                          className="source-pill"
                          style={{ background: 'var(--danger-soft)', color: 'var(--danger)' }}
                        >
                          In Bin
                        </span>
                      )}
                    </div>
                  </td>
                  <td className="hide-sm" style={{ color: 'var(--text-muted)', fontSize: 12.5 }}>
                    {item.pathString}
                  </td>
                  <td className="hide-sm">
                    <span className="source-pill">{getSourceLabel(item.source)}</span>
                  </td>
                  <td className="tabular hide-sm" style={{ color: 'var(--text-secondary)', whiteSpace: 'nowrap' }}>
                    {formatShortDate(item.createdAt)}
                  </td>
                  <td className="tabular" style={{ whiteSpace: 'nowrap' }}>
                    <div style={{ fontWeight: 600 }}>{formatBytes(item.sizeBytes)}</div>
                    <div style={{ fontSize: 11, color: 'var(--text-muted)' }}>
                      {item.percentOfQuota.toFixed(3)}% of 10 GB
                    </div>
                  </td>
                  <td>
                    <div className="row-actions" onClick={(e) => e.stopPropagation()}>
                      {!item.isTrashed ? (
                        <>
                          <button type="button" className="icon-btn" title="Preview" onClick={() => onPreview(item)}>
                            <Eye size={16} />
                          </button>
                          <button type="button" className="icon-btn" title="Download" onClick={() => onDownload(item)}>
                            <Download size={16} />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            title="Move to Bin"
                            onClick={() => onTrash([item.id])}
                          >
                            <Trash2 size={16} color="var(--danger)" />
                          </button>
                        </>
                      ) : (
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
                        </>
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
  );
}
